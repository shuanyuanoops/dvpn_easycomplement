package onioncircuit

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

// These terminal subcommands live *inside* the existing authenticated onion.
// Legacy terminals cannot interpret a prepare as an immediate renewal. A
// staged request binds the order to the previous grant of this exact link.
// Only the redeeming relay and the client retain a standby, never a second
// spending meter. The peer still requires the normal signed install exchange.
const (
	prepareVoucher  byte = 4
	activateVoucher byte = 5
	parentSize           = 64 // canonical grant hash in hex
)

type standbySlot struct {
	mu     sync.Mutex
	parent string
	grant  *onionmeter.LinkGrant
	order  []byte // exact public order validated on redemption, no wallet key
}

type preparedGrant struct {
	parent   string
	grant    *onionmeter.LinkGrant
	activate func() (*onionmeter.LinkGrant, error)
}

func wrapPhase(phase byte, parent string, order []byte) []byte {
	if phase == 0 {
		return order
	}
	out := make([]byte, 1+len(parent)+len(order))
	out[0] = phase
	copy(out[1:], parent)
	copy(out[1+len(parent):], order)
	return out
}

func (st *circuitHop) activePaid(slot int) *onionmeter.LinkGrant {
	st.meterMu.RLock()
	defer st.meterMu.RUnlock()
	switch slot {
	case 0:
		if st.upRevSend != nil {
			return st.upRevSend.Grant()
		}
	case 1:
		if st.downFwdSend != nil {
			return st.downFwdSend.Grant()
		}
	case 2:
		if st.downRevRecv != nil {
			return st.downRevRecv.Grant()
		}
	}
	return nil
}

var errStandby = errors.New("onioncircuit: stale or unconfirmed standby grant")

// Caller holds the slot through the install ACK. A retry cannot buy another
// grant or reinstall a retired generation. Expired standbys remain funded in
// the journal, and can only be refunded by the original refund procedure.
func (s *standbySlot) selectGrant(active *onionmeter.LinkGrant, phase byte, parent string, order *blindvoucher.FundedVoucherOrder, redeem func() (*onionmeter.LinkGrant, error)) (*onionmeter.LinkGrant, error) {
	if order == nil || order.Auth == nil || order.Voucher == nil || active == nil || active.Epoch != order.Auth.Epoch || active.Direction != order.Auth.Direction ||
		!bytes.Equal(active.NodePub, order.Auth.NodePub) || !bytes.Equal(active.PeerPub, order.Auth.PeerPub) {
		return nil, errStandby
	}
	bin, err := order.MarshalBinary()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if phase == activateVoucher {
		if !bytes.Equal(bin, s.order) || s.grant == nil || s.parent != parent || (active.GrantHash != parent && active.GrantHash != s.grant.GrantHash) ||
			s.grant.VoucherNullifier != order.Voucher.Nullifier || !now.Before(time.Unix(s.grant.ExpiresAt, 0)) {
			return nil, errStandby
		}
		return s.grant, nil
	}
	if phase != prepareVoucher || active.GrantHash != parent || active.VoucherNullifier == order.Voucher.Nullifier {
		return nil, errStandby
	}
	if s.grant != nil && s.grant.GrantHash != parent && now.Before(time.Unix(s.grant.ExpiresAt, 0)) {
		if !bytes.Equal(bin, s.order) || s.parent != parent || s.grant.VoucherNullifier != order.Voucher.Nullifier {
			return nil, errStandby
		}
		return s.grant, nil
	}
	g, err := redeem()
	if err != nil {
		return nil, err
	}
	if g == nil || g.GrantHash == parent || g.VoucherNullifier != order.Voucher.Nullifier || g.CircID != active.CircID ||
		g.LinkID != active.LinkID || g.Direction != active.Direction || g.Epoch != active.Epoch ||
		g.MaxBytes != order.Auth.MaxBytes || g.PricePerByte != order.Auth.PricePerByte || g.ExpiresAt != order.Auth.ExpiresAt ||
		!bytes.Equal(g.NodePub, active.NodePub) || !bytes.Equal(g.PeerPub, active.PeerPub) || g.Verify(time.Now()) != nil {
		return nil, errStandby
	}
	s.parent, s.grant, s.order = parent, g, bin
	return g, nil
}

func (r *RelayNode) voucherGrant(st *circuitHop, slot int, phase byte, parent string, order *blindvoucher.FundedVoucherOrder, cid string) (*onionmeter.LinkGrant, error) {
	redeem := func() (*onionmeter.LinkGrant, error) {
		g, err := r.Meter.EscrowRedeemer.RedeemVoucherForGrant(st.ctx, order, cid)
		if err != nil {
			return nil, err
		}
		if g == nil || g.VerifyEscrowBacking(r.Meter.EscrowPub) != nil {
			return nil, errStandby
		}
		return g, nil
	}
	if phase == 0 {
		return redeem()
	}
	return st.standby[slot].selectGrant(st.activePaid(slot), phase, parent, order, redeem)
}

// Never wait for an old data ACK in a receive loop. Probes use the original
// grant hash; a timeout aborts the activation rather than guessing a boundary.
func (r *RelayNode) drained(st *circuitHop, sm *onionmeter.SenderMeter, addr *net.UDPAddr, cid CircID, pad int) bool {
	if !r.Meter.DoubleBuffer {
		return true
	}
	if sm == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(st.ctx, 300*time.Millisecond)
	defer cancel()
	return sm.WaitDelivered(ctx, func(hash string) { r.sendMeterFlushProbe(addr, cid, hash, pad) }) == nil
}

// A complete old grant leaves no room for any further old cell. Arm the
// reverse receiver first, even if the next control ACK needs retransmission.
// For an early TTL rollover the receiver follows the verified installation
// ACK in transport order, after the sender's delivery barrier.
func armFullReceiver(rm *onionmeter.ReceiverMeter, g *onionmeter.LinkGrant, pin []byte, ack func(*onionmeter.LinkReceipt)) error {
	used, limit, _ := rm.Progress()
	if used != limit {
		return nil
	}
	last, err := rm.RenewGrant(g, pin)
	if err == nil && last != nil {
		ack(last)
	}
	return err
}

// Installation replies are encrypted, so the mux never guesses a link from
// plaintext metadata. Each of the at most three waiters independently opens
// and verifies its own ACK, including the funded nullifier and grant hash.
type activationInbox struct {
	mu     sync.Mutex
	target [3]chan []byte
}

func (a *activationInbox) listen(hop int) (chan []byte, func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ch := make(chan []byte, 8)
	a.target[hop] = ch
	return ch, func() {
		a.mu.Lock()
		a.target[hop] = nil
		a.mu.Unlock()
	}
}

func (a *activationInbox) deliver(payload []byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	found := false
	for _, ch := range a.target {
		if ch != nil {
			found = true
			select {
			case ch <- payload:
			default:
			}
		}
	}
	return found
}
