package onioncircuit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
)

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

// ---------------------------------------------------------------------------
// RelayNode Reliable Grant Install Confirmation (D-2) & Scheme A Handlers
// ---------------------------------------------------------------------------

func (r *RelayNode) handleGrantInstallAck(raw []byte) {
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	r.mu.RLock()
	st, ok := r.byDown[cid]
	r.mu.RUnlock()
	if !ok {
		return
	}
	st.reverseInstall.apply(payload)
	select {
	case st.installAckCh <- append([]byte(nil), payload...):
	default:
	}
}

// sendAndWaitInstallAck reliably delivers a CmdLinkHello or CmdGrantRenew cell
// downstream over UDP, retransmitting on timeout until the downstream peer
// returns a valid signed CmdGrantInstallAck matching (wantKind, wantHashA, wantHashB).
func (r *RelayNode) sendAndWaitInstallAck(
	st *circuitHop,
	dstAddr *net.UDPAddr,
	downCID CircID,
	cell []byte,
	peerPub ed25519.PublicKey,
	wantKind byte,
	wantHashA, wantHashB string,
) error {
	st.downInstallMu.Lock()
	defer st.downInstallMu.Unlock()

	interval := r.Meter.controlRetryInterval()
	maxAttempts := r.Meter.controlMaxRetries()

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := r.writeUDP(cell, dstAddr); err != nil {
			return err
		}
		timer := time.NewTimer(interval)
		for {
			select {
			case <-st.ctx.Done():
				timer.Stop()
				return st.ctx.Err()
			case pl := <-st.installAckCh:
				kind, status, gotA, gotB, err := decodeAndVerifyGrantInstallAck(downCID, peerPub, pl)
				if err != nil || status != installAckStatusOK || kind != wantKind {
					continue
				}
				if strings.EqualFold(gotA, wantHashA) && strings.EqualFold(gotB, wantHashB) {
					timer.Stop()
					return nil
				}
			case <-timer.C:
				goto retry
			}
		}
	retry:
	}
	return fmt.Errorf("onioncircuit: downstream install ack timeout (kind=%d hash=%s)", wantKind, wantHashA)
}

// handleVoucherFund processes a CmdVoucherFund cell asynchronously so Escrow
// HTTP redemption and downstream install confirmation never stall serve().
// Both Escrow redemption (D-1) and local meter installation (D-2) are strictly
// idempotent so retried CmdVoucherFund cells safely recover lost CmdVoucherAcks.
func (r *RelayNode) handleVoucherFund(raw []byte) {
	if r.Meter == nil || len(r.Meter.ReceiptPriv) != ed25519.PrivateKeySize {
		return
	}
	_, upCircID, encBody, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	r.mu.RLock()
	st, ok := r.byUp[upCircID]
	var downReady bool
	var downCircID CircID
	var downAddr *net.UDPAddr
	if ok {
		downReady = st.downReady
		downCircID = st.downCircID
		downAddr = st.downAddr
	}
	r.mu.RUnlock()
	if !ok {
		return
	}
	plain, err := openControl(&st.keys.FwdKey, st.hop, dirForward, encBody)
	if err != nil || len(plain) < 2 {
		r.Stats.DroppedAuth.Add(1)
		return
	}
	st.lastActive.Store(time.Now().UnixNano())
	var phase byte
	var parent string
	if plain[0] == prepareVoucher || plain[0] == activateVoucher {
		if !r.Meter.DoubleBuffer || len(plain) != 1+parentSize+2+blindvoucher.OrderBinarySize {
			return
		}
		phase, parent, plain = plain[0], string(plain[1:1+parentSize]), plain[1+parentSize:]
		if (plain[0] != voucherSubLink0 && plain[0] != voucherSubDownLink) || plain[1] != voucherFlagRenew {
			return
		}
	}
	subCmd := plain[0]

	switch subCmd {
	case voucherSubForward:
		// Peel one onion layer and forward opaque inner voucher order downstream.
		if st.hop >= privroute.HopExit || downAddr == nil || !downReady {
			return
		}
		cell, err := EncodeControlCell(CmdVoucherFund, downCircID, plain[1:], 0)
		if err != nil {
			return
		}
		_ = r.writeUDP(cell, downAddr)

	case voucherSubLink0:
		// Terminal at Entry (hop 0): redeem client blind voucher for Link 0 (upCircID).
		if st.hop != privroute.HopEntry || r.Meter.EscrowRedeemer == nil || len(plain) < 2+blindvoucher.OrderBinarySize {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		renew := (plain[1] & voucherFlagRenew) != 0
		order, err := blindvoucher.UnmarshalFundedVoucherOrderBinary(plain[2:])
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		selfPub := r.Meter.ReceiptPriv.Public().(ed25519.PublicKey)
		if order.Auth.Epoch != st.epoch {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		switch order.Auth.Direction {
		case onionmeter.DirectionForward:
			if !bytes.Equal(order.Auth.PeerPub, selfPub) {
				r.Stats.DroppedAuth.Add(1)
				return
			}
		case onionmeter.DirectionReverse:
			if !bytes.Equal(order.Auth.NodePub, selfPub) {
				r.Stats.DroppedAuth.Add(1)
				return
			}
		default:
			r.Stats.DroppedAuth.Add(1)
			return
		}

		cidHex := hex.EncodeToString(st.upCircID[:])
		slot := 0
		if phase != 0 {
			st.standby[slot].mu.Lock()
			defer st.standby[slot].mu.Unlock()
		} else if renew && r.Meter.DoubleBuffer {
			return
		}
		if err := r.checkVoucherOrderFloor(st, voucherSubLink0, cidHex, slot, phase, parent, renew, selfPub, nil, order); err != nil {
			r.Stats.DroppedAuth.Add(1)
			log.Printf("onion relay %s: link-0 voucher floor rejected: %v", r.Label, err)
			return
		}
		grant, err := r.voucherGrant(st, slot, phase, parent, order, cidHex)
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			log.Printf("onion relay %s: link-0 voucher redeem failed: %v", r.Label, err)
			return
		}
		r.archiveGrant(grant)
		if phase == prepareVoucher {
			r.sendVoucherAckUpstream(st, grant, phase)
			return
		}
		r.flushReceiptBatch()

		if st.streaming && renew && grant.Direction == onionmeter.DirectionReverse {
			st.streamRev.Lock()
			defer st.streamRev.Unlock() // install ACK precedes the first new data cell
			if !r.drained(st, st.upRevSend, st.upAddr, st.upCircID, st.ctrlPadLen) {
				return
			}
		}
		var closingAck *onionmeter.LinkReceipt
		var startWorker bool
		var workerQ chan []byte
		var workerSender *onionmeter.SenderMeter

		st.meterMu.Lock()
		if !renew {
			switch grant.Direction {
			case onionmeter.DirectionForward:
				if st.upFwdRecv == nil {
					if rm, merr := r.Meter.newReceiverMeter(grant, r.Meter.ReceiptPriv); merr == nil {
						st.upReceiptPub = append([]byte(nil), grant.NodePub...)
						st.upFwdRecv = rm
					}
				}
			case onionmeter.DirectionReverse:
				if st.upRevSend == nil {
					if sm, merr := r.newSenderMeter(grant, ""); merr == nil {
						st.upReceiptPub = append([]byte(nil), grant.PeerPub...)
						st.upRevSend = sm
						st.upRevQ = make(chan []byte, r.Meter.queueDepth())
						workerQ = st.upRevQ
						workerSender = sm
						startWorker = true
					}
				}
			}
		} else {
			st.meterMu.Unlock()
			r.flushReceiptBatch()
			st.meterMu.Lock()
			var renewErr error
			var flushOnFull []*onionmeter.LinkReceipt
			switch grant.Direction {
			case onionmeter.DirectionForward:
				if st.upFwdRecv != nil {
					ack, rerr := st.upFwdRecv.RenewGrant(grant, r.Meter.EscrowPub)
					if rerr != nil {
						renewErr = rerr
						if errors.Is(rerr, onionmeter.ErrRetiringSlotsFull) {
							flushOnFull, _ = st.upFwdRecv.FlushAllAcks()
						}
					} else {
						closingAck = ack
					}
				}
			case onionmeter.DirectionReverse:
				if st.upRevSend != nil {
					if _, rerr := st.upRevSend.RenewGrant(grant, r.Meter.EscrowPub); rerr != nil {
						renewErr = rerr
					}
				}
			}
			if renewErr != nil {
				st.meterMu.Unlock()
				for _, a := range flushOnFull {
					r.sendMeterAck(st.upAddr, st.upCircID, a, st.ctrlPadLen)
				}
				if errors.Is(renewErr, onionmeter.ErrRetiringSlotsFull) && grant.Direction == onionmeter.DirectionReverse {
					r.sendMeterFlushProbe(st.upAddr, st.upCircID, "", st.ctrlPadLen)
				}
				log.Printf("onion relay %s: Link-0 RenewGrant rejected (fail-closed): %v", r.Label, renewErr)
				return
			}
		}
		st.meterMu.Unlock()

		if startWorker {
			go r.runMeteredSendWorker(st, workerQ, workerSender, st.upAddr, st.upCircID, "reverse")
		}
		if closingAck != nil {
			r.sendMeterAck(st.upAddr, st.upCircID, closingAck, st.ctrlPadLen)
		}
		r.sendVoucherAckUpstream(st, grant, phase)

	case voucherSubDownLink:
		// Terminal at Entry (Link 1) or Middle (Link 2): redeem client blind
		// voucher on downCircID and confirm downstream installation BEFORE
		// switching SenderMeter or acknowledging to Client (D-2).
		if st.hop >= privroute.HopExit || !downReady || downAddr == nil ||
			r.Meter.Directory == nil || r.Meter.EscrowRedeemer == nil ||
			len(plain) < 2+blindvoucher.OrderBinarySize {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		renew := (plain[1] & voucherFlagRenew) != 0
		order, err := blindvoucher.UnmarshalFundedVoucherOrderBinary(plain[2:])
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		desc, found := r.Meter.Directory.Lookup(st.nextPub)
		if !found || len(desc.ReceiptPub) != ed25519.PublicKeySize {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		selfPub := r.Meter.ReceiptPriv.Public().(ed25519.PublicKey)
		if order.Auth.Epoch != st.epoch {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		switch order.Auth.Direction {
		case onionmeter.DirectionForward:
			if !bytes.Equal(order.Auth.NodePub, selfPub) || !bytes.Equal(order.Auth.PeerPub, desc.ReceiptPub) {
				r.Stats.DroppedAuth.Add(1)
				return
			}
		case onionmeter.DirectionReverse:
			if !bytes.Equal(order.Auth.NodePub, desc.ReceiptPub) || !bytes.Equal(order.Auth.PeerPub, selfPub) {
				r.Stats.DroppedAuth.Add(1)
				return
			}
		default:
			r.Stats.DroppedAuth.Add(1)
			return
		}

		cidHex := hex.EncodeToString(downCircID[:])
		slot := 1
		if order.Auth.Direction == onionmeter.DirectionReverse {
			slot = 2
		}
		if phase != 0 {
			st.standby[slot].mu.Lock()
			defer st.standby[slot].mu.Unlock()
		} else if renew && r.Meter.DoubleBuffer {
			return
		}
		if err := r.checkVoucherOrderFloor(st, voucherSubDownLink, cidHex, slot, phase, parent, renew, selfPub, desc.ReceiptPub, order); err != nil {
			r.Stats.DroppedAuth.Add(1)
			log.Printf("onion relay %s: down-link voucher floor rejected: %v", r.Label, err)
			return
		}
		grant, err := r.voucherGrant(st, slot, phase, parent, order, cidHex)
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			log.Printf("onion relay %s: down-link voucher redeem failed: %v", r.Label, err)
			return
		}
		r.archiveGrant(grant)
		if phase == prepareVoucher {
			r.sendVoucherAckUpstream(st, grant, phase)
			return
		}
		r.flushReceiptBatch()

		if !renew {
			var fwdG, revG *onionmeter.LinkGrant
			var alreadyInstalled bool

			st.meterMu.Lock()
			if grant.Direction == onionmeter.DirectionForward {
				st.pendingDownFwd = grant.Clone()
			} else {
				st.pendingDownRev = grant.Clone()
			}
			if st.downFwdSend != nil {
				// Idempotent retry after lost CmdVoucherAck: verify same Grant already active.
				if (grant.Direction == onionmeter.DirectionForward && st.downFwdSend.Grant().GrantHash == grant.GrantHash) ||
					(grant.Direction == onionmeter.DirectionReverse && st.downRevRecv != nil && st.downRevRecv.Grant().GrantHash == grant.GrantHash) {
					alreadyInstalled = true
				}
			} else if st.pendingDownFwd != nil && st.pendingDownRev != nil {
				fwdG = st.pendingDownFwd.Clone()
				revG = st.pendingDownRev.Clone()
			}
			st.meterMu.Unlock()

			if !alreadyInstalled && fwdG != nil && revG != nil {
				// D-2: Reliably confirm downstream installation of BOTH Grants via
				// CmdLinkHello -> CmdGrantInstallAck BEFORE activating SenderMeter!
				hello, herr := encodeLinkHelloWithGrants(r.Meter.ReceiptPriv, downCircID, fwdG, revG)
				if herr != nil {
					return
				}
				hcell, cerr := EncodeControlCell(CmdLinkHello, downCircID, hello, 0)
				if cerr != nil {
					return
				}
				if err := r.sendAndWaitInstallAck(st, downAddr, downCircID, hcell, desc.ReceiptPub, installAckKindHello, fwdG.GrantHash, revG.GrantHash); err != nil {
					log.Printf("onion relay %s: downstream LinkHello install failed: %v", r.Label, err)
					return
				}

				fwdSend, err1 := r.newSenderMeter(fwdG, desc.Status)
				revRecv, err2 := r.Meter.newReceiverMeter(revG, r.Meter.ReceiptPriv)
				if err1 != nil || err2 != nil {
					return
				}
				q := make(chan []byte, r.Meter.queueDepth())
				var startWorker bool
				st.meterMu.Lock()
				if st.downFwdSend == nil {
					st.downReceiptPub = append([]byte(nil), desc.ReceiptPub...)
					st.downFwdSend = fwdSend
					st.downFwdQ = q
					st.downRevRecv = revRecv
					startWorker = true
				}
				st.meterMu.Unlock()
				if startWorker {
					go r.runMeteredSendWorker(st, q, fwdSend, downAddr, downCircID, "forward")
				}
			}
		} else {
			r.flushReceiptBatch()
			// D-4B Pre-check: ensure local meter can accept renewal BEFORE asking
			// downstream to switch, so neither side diverges on ErrRetiringSlotsFull!
			var localPreErr error
			var flushOnFull []*onionmeter.LinkReceipt
			st.meterMu.RLock()
			if grant.Direction == onionmeter.DirectionForward && st.downFwdSend != nil {
				localPreErr = st.downFwdSend.CanAcceptRenewal(grant.GrantHash)
			} else if grant.Direction == onionmeter.DirectionReverse && st.downRevRecv != nil {
				localPreErr = st.downRevRecv.CanAcceptRenewal(grant.GrantHash)
				if errors.Is(localPreErr, onionmeter.ErrRetiringSlotsFull) {
					flushOnFull, _ = st.downRevRecv.FlushAllAcks()
				}
			}
			st.meterMu.RUnlock()
			if localPreErr != nil {
				for _, a := range flushOnFull {
					r.sendMeterAck(downAddr, downCircID, a, 0)
				}
				if errors.Is(localPreErr, onionmeter.ErrRetiringSlotsFull) && grant.Direction == onionmeter.DirectionForward {
					r.sendMeterFlushProbe(downAddr, downCircID, "", 0)
				}
				log.Printf("onion relay %s: local down-link RenewGrant rejected before downstream switch (fail-closed): %v", r.Label, localPreErr)
				return
			}

			// D-2: Seamless live Grant renewal on downCircID:
			// FIRST reliably confirm downstream installation via CmdGrantRenew -> CmdGrantInstallAck;
			// ONLY AFTER downstream confirms do we switch local SenderMeter / ReceiverMeter!
			renewPayload, rerr := encodeGrantRenew(r.Meter.ReceiptPriv, downCircID, grant)
			if rerr != nil {
				return
			}
			rcell, cerr := EncodeControlCell(CmdGrantRenew, downCircID, renewPayload, 0)
			if cerr != nil {
				return
			}
			if st.streaming {
				if grant.Direction == onionmeter.DirectionForward {
					st.streamFwd.Lock()
					defer st.streamFwd.Unlock()
					if !r.drained(st, st.downFwdSend, downAddr, downCircID, 0) {
						return
					}
				} else {
					st.streamInstall.Lock()
					defer st.streamInstall.Unlock()
					if phase == activateVoucher {
						if err := armFullReceiver(st.downRevRecv, grant, r.Meter.EscrowPub, func(a *onionmeter.LinkReceipt) { r.sendMeterAck(downAddr, downCircID, a, 0) }); err != nil {
							return
						}
					}
					st.reverseInstall.set(func(payload []byte) {
						kind, status, h, other, err := decodeAndVerifyGrantInstallAck(downCircID, desc.ReceiptPub, payload)
						if err != nil || status != installAckStatusOK || kind != installAckKindRenew || !strings.EqualFold(h, grant.GrantHash) || other != "" {
							return
						}
						st.meterMu.RLock()
						rm := st.downRevRecv
						st.meterMu.RUnlock()
						if rm != nil {
							if ack, err := rm.RenewGrant(grant, r.Meter.EscrowPub); err == nil && ack != nil {
								r.sendMeterAck(downAddr, downCircID, ack, 0)
							}
						}
					})
					defer st.reverseInstall.set(nil)
				}
			}
			if err := r.sendAndWaitInstallAck(st, downAddr, downCircID, rcell, desc.ReceiptPub, installAckKindRenew, grant.GrantHash, ""); err != nil {
				log.Printf("onion relay %s: downstream GrantRenew install failed (keeping old Grant): %v", r.Label, err)
				return
			}

			var closingAck *onionmeter.LinkReceipt
			var renewErr error
			st.meterMu.Lock()
			if grant.Direction == onionmeter.DirectionForward && st.downFwdSend != nil {
				_, renewErr = st.downFwdSend.RenewGrant(grant, r.Meter.EscrowPub)
			} else if grant.Direction == onionmeter.DirectionReverse && st.downRevRecv != nil {
				closingAck, renewErr = st.downRevRecv.RenewGrant(grant, r.Meter.EscrowPub)
			}
			st.meterMu.Unlock()
			if renewErr != nil {
				log.Printf("onion relay %s: local down-link RenewGrant failed after downstream ack: %v", r.Label, renewErr)
				return
			}
			if closingAck != nil {
				r.sendMeterAck(downAddr, downCircID, closingAck, 0)
			}
		}

		r.sendVoucherAckUpstream(st, grant, phase)

	case voucherSubExitFwd:
		// Terminal at Exit (hop 2): redeem client's 6th blind voucher for
		// response-coupled Exit FORWARD billing (NodePub=Exit, PeerPub=Client exitAckPub).
		if st.hop != privroute.HopExit || r.Meter.EscrowRedeemer == nil || len(plain) < 2+blindvoucher.OrderBinarySize {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		renew := (plain[1] & voucherFlagRenew) != 0
		order, err := blindvoucher.UnmarshalFundedVoucherOrderBinary(plain[2:])
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		selfPub := r.Meter.ReceiptPriv.Public().(ed25519.PublicKey)
		if order.Auth.Epoch != st.epoch || order.Auth.Direction != onionmeter.DirectionForward ||
			!bytes.Equal(order.Auth.NodePub, selfPub) || bytes.Equal(order.Auth.PeerPub, selfPub) {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		cidHex := hex.EncodeToString(st.exitFwdCircID[:])
		if err := r.checkVoucherOrderFloor(st, voucherSubExitFwd, cidHex, 0, 0, "", renew, selfPub, nil, order); err != nil {
			r.Stats.DroppedAuth.Add(1)
			log.Printf("onion relay %s: exit-forward voucher floor rejected: %v", r.Label, err)
			return
		}
		grant, err := r.voucherGrant(st, 0, 0, "", order, cidHex)
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			log.Printf("onion relay %s: exit-forward voucher redeem failed: %v", r.Label, err)
			return
		}
		r.archiveGrant(grant)
		r.flushReceiptBatch()

		st.meterMu.Lock()
		if !renew {
			if st.exitFwdSend == nil {
				wcfg := r.Meter.creditWindowFor("")
				wcfg.MinWindowBytes = grant.MaxBytes
				wcfg.MaxWindowBytes = grant.MaxBytes
				if b := r.getReceiptBatcher(); b != nil {
					wcfg.ArchiveLookup = b.LookupByGrant
				}
				if sm, merr := onionmeter.NewSenderMeterForGrant(grant, wcfg, r.Meter.ReceiptPriv); merr == nil {
					st.exitFwdSend = sm
				}
			}
		} else if st.exitFwdSend != nil {
			if _, rerr := st.exitFwdSend.RenewGrant(grant, r.Meter.EscrowPub); rerr != nil {
				st.meterMu.Unlock()
				log.Printf("onion relay %s: exit-forward RenewGrant rejected: %v", r.Label, rerr)
				return
			}
		}
		st.meterMu.Unlock()
		r.sendVoucherAckUpstream(st, grant, 0)
	}
}

// handleExitFwdAck forwards or terminates a 3-layer onion-wrapped
// response-coupled Exit FORWARD LinkReceipt signed by the client.
// Entry and Middle only see opaque ciphertext; Exit verifies Client's
// signature and sent-to-TUN upper bound, countersigns, and archives it into
// the standard receipt WAL/map for settlement.
func (r *RelayNode) handleExitFwdAck(raw []byte) {
	if r.Meter == nil || len(r.Meter.ReceiptPriv) != ed25519.PrivateKeySize {
		return
	}
	_, upCircID, encBody, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	r.mu.RLock()
	st, ok := r.byUp[upCircID]
	var downReady bool
	var downCircID CircID
	var downAddr *net.UDPAddr
	if ok {
		downReady = st.downReady
		downCircID = st.downCircID
		downAddr = st.downAddr
	}
	r.mu.RUnlock()
	if !ok {
		return
	}
	plain, err := openControl(&st.keys.FwdKey, st.hop, dirForward, encBody)
	if err != nil || len(plain) < 2 {
		r.Stats.DroppedAuth.Add(1)
		return
	}
	st.lastActive.Store(time.Now().UnixNano())
	switch plain[0] {
	case exitFwdAckForward:
		if st.hop >= privroute.HopExit || !downReady || downAddr == nil {
			return
		}
		cell, err := EncodeControlCell(CmdExitFwdAck, downCircID, plain[1:], 0)
		if err != nil {
			return
		}
		_ = r.writeUDP(cell, downAddr)
	case exitFwdAckHere:
		if st.hop != privroute.HopExit {
			return
		}
		var ack onionmeter.LinkReceipt
		if err := json.Unmarshal(plain[1:], &ack); err != nil {
			return
		}
		st.meterMu.RLock()
		sender := st.exitFwdSend
		st.meterMu.RUnlock()
		if sender == nil {
			return
		}
		dual, err := sender.AcceptReceiverAck(&ack)
		if err != nil {
			if strings.Contains(err.Error(), "signature") {
				r.Stats.DroppedAuth.Add(1)
			}
			return
		}
		if b := r.getReceiptBatcher(); b != nil {
			b.Enqueue(pendingReceiptItem{
				receipt: dual.Clone(),
				onCommitted: func(committed *onionmeter.LinkReceipt) {
					r.storeArchivedReceiptMemory(committed)
					sender.MarkReceiptArchived(committed)
				},
			})
			return
		}
		if err := r.archiveReceipt(dual); err != nil {
			log.Printf("onion relay %s: archive exit-forward receipt failed: %v", r.Label, err)
			return
		}
		sender.MarkReceiptArchived(dual)
	}
}

func (r *RelayNode) sendVoucherAckUpstream(st *circuitHop, grant *onionmeter.LinkGrant, phase byte) {
	gBin, err := grant.MarshalBinary()
	if err != nil {
		return
	}
	if phase != 0 {
		gBin = append([]byte{phase}, gBin...)
	}
	wrapped, err := sealControl(&st.keys.RevKey, st.hop, dirReverse, gBin)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdVoucherAck, st.upCircID, wrapped, st.ctrlPadLen)
	if err != nil {
		return
	}
	_ = r.writeUDP(cell, st.upAddr)
}

func (r *RelayNode) handleDownstreamVoucherAck(raw []byte) {
	_, downCircID, innerWrapped, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	r.mu.RLock()
	st, ok := r.byDown[downCircID]
	r.mu.RUnlock()
	if !ok {
		return
	}
	wrapped, err := sealControl(&st.keys.RevKey, st.hop, dirReverse, innerWrapped)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdVoucherAck, st.upCircID, wrapped, st.ctrlPadLen)
	if err != nil {
		return
	}
	_ = r.writeUDP(cell, st.upAddr)
}

func (r *RelayNode) handleGrantRenew(raw []byte) {
	if r.Meter == nil || len(r.Meter.ReceiptPriv) != ed25519.PrivateKeySize {
		return
	}
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	r.mu.RLock()
	st, ok := r.byUp[cid]
	r.mu.RUnlock()
	if !ok {
		return
	}
	st.meterMu.RLock()
	upPeerPub := append([]byte(nil), st.upReceiptPub...)
	upRecv := st.upFwdRecv
	upSend := st.upRevSend
	st.meterMu.RUnlock()
	if len(upPeerPub) != ed25519.PublicKeySize {
		r.Stats.DroppedAuth.Add(1)
		return
	}
	requireEscrow := r.Meter.RequireEscrowBacked && !(st.hop == privroute.HopEntry && isForwardGrantRenew(payload))
	grant, err := decodeAndVerifyGrantRenew(cid, upPeerPub, requireEscrow, r.Meter.EscrowPub, payload, r.meterNow())
	if err != nil {
		r.Stats.DroppedAuth.Add(1)
		return
	}
	if grant.Direction == onionmeter.DirectionReverse {
		var existingRevHash string
		if upSend != nil && upSend.Grant() != nil {
			existingRevHash = upSend.Grant().GrantHash
		}
		if err := r.checkInstalledGrantFloor(st, grant, true, existingRevHash); err != nil {
			r.Stats.DroppedAuth.Add(1)
			return
		}
	}
	r.archiveGrant(grant)
	r.flushReceiptBatch()

	var installed bool
	switch grant.Direction {
	case onionmeter.DirectionForward:
		if upRecv != nil {
			reqEscrow := r.Meter.EscrowPub
			if st.hop == privroute.HopEntry {
				reqEscrow = nil // Link 0 FORWARD is client-to-entry flow-control only
			}
			closingAck, rerr := upRecv.RenewGrant(grant, reqEscrow)
			if rerr != nil {
				if errors.Is(rerr, onionmeter.ErrRetiringSlotsFull) {
					if acks, ferr := upRecv.FlushAllAcks(); ferr == nil {
						for _, a := range acks {
							r.sendMeterAck(st.upAddr, st.upCircID, a, st.ctrlPadLen)
						}
					}
					log.Printf("onion relay %s: reject CmdGrantRenew forward (fail-closed): %v", r.Label, rerr)
				} else {
					r.Stats.DroppedAuth.Add(1)
				}
				return
			}
			installed = true
			if closingAck != nil {
				r.sendMeterAck(st.upAddr, st.upCircID, closingAck, st.ctrlPadLen)
			}
		}
	case onionmeter.DirectionReverse:
		if upSend != nil {
			if st.streaming {
				st.streamRev.Lock()
				defer st.streamRev.Unlock()
				if !r.drained(st, upSend, st.upAddr, st.upCircID, st.ctrlPadLen) {
					return
				}
			}
			if _, rerr := upSend.RenewGrant(grant, r.Meter.EscrowPub); rerr != nil {
				if errors.Is(rerr, onionmeter.ErrRetiringSlotsFull) {
					r.sendMeterFlushProbe(st.upAddr, st.upCircID, "", st.ctrlPadLen)
					log.Printf("onion relay %s: reject CmdGrantRenew reverse (fail-closed): %v", r.Label, rerr)
				} else {
					r.Stats.DroppedAuth.Add(1)
				}
				return
			}
			installed = true
		}
	}
	if installed {
		// D-2: Always send signed installation confirmation (idempotent on duplicates)!
		r.sendGrantInstallAck(st.upAddr, st.upCircID, installAckKindRenew, grant.GrantHash, "", st.ctrlPadLen)
	}
}

func isForwardGrantRenew(payload []byte) bool {
	if len(payload) < 1+onionmeter.GrantBinarySizeV2 {
		return false
	}
	// Direction byte is at offset 1(renewVer) + 1(grantVer) + 16(gid) + 8(epoch) + 16(cid) = 42.
	return payload[42] == 0
}

// ---------------------------------------------------------------------------
// ClientCircuit Scheme A: Reliable Control ACKs, Journaled Funding & AutoRenew
// ---------------------------------------------------------------------------

// sendAndWaitInstallAck reliably delivers a Link-0 CmdLinkHello or CmdGrantRenew
// cell to Entry and waits for Entry's signed CmdGrantInstallAck (retransmitting
// on UDP loss both during Dial and during live traffic).
func (c *ClientCircuit) sendAndWaitInstallAck(
	cell []byte,
	entryPub ed25519.PublicKey,
	wantKind byte,
	wantHashA, wantHashB string,
) error {
	interval := c.meterCfg.controlRetryInterval()
	maxAttempts := c.meterCfg.controlMaxRetries()
	dl, hasDeadline := c.Conn.(readDeadliner)

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := c.writeFrame(cell); err != nil {
			return err
		}
		if c.recvStarted.Load() {
			sendCtx := c.sendOpCtx()
			timer := time.NewTimer(interval)
			for {
				select {
				case <-sendCtx.Done():
					timer.Stop()
					return sendCtx.Err()
				case pl := <-c.installAckCh:
					kind, status, gotA, gotB, err := decodeAndVerifyGrantInstallAck(c.CircID, entryPub, pl)
					if err != nil || status != installAckStatusOK || kind != wantKind {
						continue
					}
					if strings.EqualFold(gotA, wantHashA) && strings.EqualFold(gotB, wantHashB) {
						timer.Stop()
						return nil
					}
				case <-timer.C:
					goto nextAttempt
				}
			}
		} else {
			deadline := time.Now().Add(interval)
			if hasDeadline {
				_ = dl.SetReadDeadline(deadline)
			}
			for {
				respRaw, rerr := c.Conn.ReadFrame()
				if rerr != nil {
					if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
						break
					}
					if hasDeadline {
						_ = dl.SetReadDeadline(time.Time{})
					}
					return fmt.Errorf("onioncircuit: read CmdGrantInstallAck: %w", rerr)
				}
				cmd, gotID, pl, derr := DecodeControlCell(respRaw)
				if derr != nil || gotID != c.CircID {
					continue
				}
				switch cmd {
				case CmdGrantInstallAck:
					kind, status, gotA, gotB, err := decodeAndVerifyGrantInstallAck(c.CircID, entryPub, pl)
					if err == nil && status == installAckStatusOK && kind == wantKind &&
						strings.EqualFold(gotA, wantHashA) && strings.EqualFold(gotB, wantHashB) {
						if hasDeadline {
							_ = dl.SetReadDeadline(time.Time{})
						}
						return nil
					}
				case CmdMeterAck:
					c.handleMeterAck(respRaw)
				case CmdMeterAckConfirm:
					c.handleMeterAckConfirm(respRaw)
				}
				if time.Now().After(deadline) {
					break
				}
			}
			if hasDeadline {
				_ = dl.SetReadDeadline(time.Time{})
			}
		}
	nextAttempt:
	}
	return fmt.Errorf("onioncircuit: timeout waiting for Entry CmdGrantInstallAck (kind=%d)", wantKind)
}

// FundedGrants returns a snapshot of all Escrow-backed LinkGrants funded by
// this client across all 3 hops along with their client-local redeemPriv keys
// (used to claim unused post-expiry Grant balances from Escrow).
func (c *ClientCircuit) FundedGrants() []*ClientFundedGrant {
	c.fundedMu.Lock()
	defer c.fundedMu.Unlock()
	out := make([]*ClientFundedGrant, 0, len(c.fundedGrants))
	for _, fg := range c.fundedGrants {
		out = append(out, &ClientFundedGrant{
			Hop:        fg.Hop,
			Grant:      fg.Grant.Clone(),
			RedeemPriv: append([]byte(nil), fg.RedeemPriv...),
		})
	}
	return out
}

func (c *ClientCircuit) fundAllLinksEscrow(vouchers []*blindvoucher.WalletEntry) error {
	if err := validateClientMeterConfig(c.meterCfg); err != nil {
		return err
	}
	var avail []*blindvoucher.WalletEntry
	for _, e := range vouchers {
		if e != nil && !e.Spent && !e.Pending && e.Voucher != nil {
			avail = append(avail, e)
		}
	}
	// Paid relay-forwarding directed links requiring Escrow-backed blind vouchers:
	//   [0] Link 0 REVERSE  (Entry  -> Client, Entry earns)
	//   [1] Link 1 FORWARD  (Entry  -> Middle, Entry earns)
	//   [2] Link 1 REVERSE  (Middle -> Entry,  Middle earns)
	//   [3] Link 2 FORWARD  (Middle -> Exit,   Middle earns)
	//   [4] Link 2 REVERSE  (Exit   -> Middle, Exit earns)
	//   [5] Link 3 FORWARD  (Exit   -> Dest,   Exit earns — optional when PayExitForward is true,
	//                        response-coupled so blackhole Exit earns 0!)
	needVouchers := 5
	if c.meterCfg != nil && c.meterCfg.PayExitForward {
		needVouchers = 6
	}
	if len(avail) < needVouchers {
		return fmt.Errorf("onioncircuit: Scheme A requires at least %d unspent blind vouchers (one per paid relay link), got %d", needVouchers, len(avail))
	}
	if err := c.prepareInitialSyncRoundCap(avail[:needVouchers]); err != nil {
		return err
	}

	// 1. Fund Link 0 REVERSE (Entry -> Client) via Escrow.
	rev0, err := c.fundLinkOrder(0, onionmeter.DirectionReverse, avail[0], false)
	if err != nil {
		return fmt.Errorf("onioncircuit: fund link 0 REVERSE: %w", err)
	}
	// 2. Fund Link 1 (Entry <-> Middle) via Escrow (1-layer onion to Entry; Entry confirms Middle LinkHello!).
	fwd1, err := c.fundLinkOrder(1, onionmeter.DirectionForward, avail[1], false)
	if err != nil {
		return fmt.Errorf("onioncircuit: fund link 1 FORWARD: %w", err)
	}
	if _, err := c.fundLinkOrder(1, onionmeter.DirectionReverse, avail[2], false); err != nil {
		return fmt.Errorf("onioncircuit: fund link 1 REVERSE: %w", err)
	}
	// 3. Fund Link 2 (Middle <-> Exit) via Escrow (2-layer onion to Middle; Middle confirms Exit LinkHello!).
	if _, err := c.fundLinkOrder(2, onionmeter.DirectionForward, avail[3], false); err != nil {
		return fmt.Errorf("onioncircuit: fund link 2 FORWARD: %w", err)
	}
	if _, err := c.fundLinkOrder(2, onionmeter.DirectionReverse, avail[4], false); err != nil {
		return fmt.Errorf("onioncircuit: fund link 2 REVERSE: %w", err)
	}
	// 3b. Optional 6th link: Exit FORWARD (3-layer onion to Exit; response-coupled receipts!).
	if c.meterCfg != nil && c.meterCfg.PayExitForward {
		exitFwdGrant, err := c.fundLinkOrder(3, onionmeter.DirectionForward, avail[5], false)
		if err != nil {
			return fmt.Errorf("onioncircuit: fund exit FORWARD: %w", err)
		}
		rm, err := c.meterCfg.newReceiverMeter(exitFwdGrant, c.exitAckPriv)
		if err != nil {
			return err
		}
		c.exitFwdMu.Lock()
		c.exitFwdRecv = rm
		c.exitFwdMu.Unlock()
	}

	// 4. Create Link 0 FORWARD local flow-control Grant mirroring fwd1's cap
	//    and reliably confirm installation with Entry via CmdLinkHello -> CmdGrantInstallAck!
	now := c.meterCfg.now()
	cidHex := hex.EncodeToString(c.CircID[:])
	fwd0, err := onionmeter.NewLinkGrant(
		c.bundle.Epoch, cidHex, onionmeter.DirectionForward,
		c.receiptPub, ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub),
		fwd1.MaxBytes, fwd1.PricePerByte, now, now.Add(c.meterCfg.grantTTL()), c.receiptPriv,
	)
	if err != nil {
		return err
	}
	hello, err := encodeLinkHelloWithGrants(c.receiptPriv, c.CircID, fwd0, rev0)
	if err != nil {
		return err
	}
	hcell, err := EncodeControlCell(CmdLinkHello, c.CircID, hello, c.FixedCellSize)
	if err != nil {
		return err
	}
	if err := c.sendAndWaitInstallAck(hcell, ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub), installAckKindHello, fwd0.GrantHash, rev0.GrantHash); err != nil {
		return fmt.Errorf("onioncircuit: install LinkHello hop 0: %w", err)
	}

	c.fwdSend, err = c.newSenderMeter(fwd0)
	if err != nil {
		return err
	}
	c.revRecv, err = c.meterCfg.newReceiverMeter(rev0, c.receiptPriv)
	if err != nil {
		return err
	}
	c.grantsMu.Lock()
	c.grants[fwd0.GrantHash] = fwd0.Clone()
	c.grantsMu.Unlock()

	// Retain remaining unspent vouchers for seamless proactive AutoRenew.
	if len(avail) > needVouchers {
		c.spareMu.Lock()
		c.spareVouchers = append(c.spareVouchers, avail[needVouchers:]...)
		c.spareMu.Unlock()
	}
	return nil
}

type pendingExitCell struct {
	grantHash string
	bytes     uint64
	sentAt    time.Time
}

const (
	maxPendingExitCells       = 2048
	exitTrailingTeardownLimit = 2
	exitTrailingTeardownWin   = 500 * time.Millisecond
)

func (c *ClientCircuit) recordExitFwdSent(cellBytes uint64) {
	c.exitFwdMu.Lock()
	defer c.exitFwdMu.Unlock()
	if c.exitFwdRecv == nil || cellBytes == 0 {
		return
	}
	g := c.exitFwdRecv.Grant()
	if g == nil {
		return
	}
	if len(c.exitFwdPending) >= maxPendingExitCells {
		c.exitFwdPending = c.exitFwdPending[1:]
	}
	c.exitFwdPending = append(c.exitFwdPending, pendingExitCell{
		grantHash: g.GrantHash,
		bytes:     cellBytes,
		sentAt:    time.Now(),
	})
}

func (c *ClientCircuit) drainEligibleExitCellsLocked(trailingOnly bool) *onionmeter.LinkReceipt {
	if c.exitFwdRecv == nil || len(c.exitFwdPending) == 0 {
		return nil
	}
	g := c.exitFwdRecv.Grant()
	if g == nil {
		return nil
	}
	var latestAck *onionmeter.LinkReceipt
	rem := c.exitFwdPending[:0]
	for _, cell := range c.exitFwdPending {
		if cell.grantHash != g.GrantHash {
			// Belongs to a retired Grant; drop without confirming.
			continue
		}
		if trailingOnly {
			// Only confirm up to 2 trailing teardown cells (e.g. final TCP ACK/FIN)
			// sent immediately after a genuine reverse packet from Exit.
			// If Exit blackholed the request (lastRevAt is zero or > 1.5s earlier),
			// keep cells unconfirmed so a blackhole Exit earns 0!
			if c.exitFwdLastRevAt.IsZero() || c.exitFwdTrailing >= exitTrailingTeardownLimit ||
				cell.sentAt.Sub(c.exitFwdLastRevAt) > exitTrailingTeardownWin {
				rem = append(rem, cell)
				continue
			}
			c.exitFwdTrailing++
		}
		ack, err := c.exitFwdRecv.RecordReceived(cell.bytes)
		if err != nil {
			// Grant full or expired; keep cell unconfirmed until renewal or drop.
			continue
		}
		if ack != nil {
			latestAck = ack
		}
	}
	c.exitFwdPending = rem
	return latestAck
}

func (c *ClientCircuit) onExitResponseObserved() {
	c.exitFwdMu.Lock()
	if c.exitFwdRecv == nil {
		c.exitFwdMu.Unlock()
		return
	}
	c.exitFwdLastRevAt = time.Now()
	c.exitFwdTrailing = 0
	ack := c.drainEligibleExitCellsLocked(false)
	c.exitFwdMu.Unlock()
	if ack != nil {
		c.sendExitFwdAck(ack)
	}
}

func (c *ClientCircuit) flushExitFwdAcks() {
	c.exitFwdMu.Lock()
	if c.exitFwdRecv == nil {
		c.exitFwdMu.Unlock()
		return
	}
	_ = c.drainEligibleExitCellsLocked(true)
	acks, _ := c.exitFwdRecv.FlushAllAcks()
	c.exitFwdMu.Unlock()
	for _, ack := range acks {
		c.sendExitFwdAck(ack)
	}
}

func (c *ClientCircuit) sendExitFwdAck(ack *onionmeter.LinkReceipt) {
	if ack == nil || (c.meterCfg != nil && c.meterCfg.DisableAcks) {
		return
	}
	raw, err := json.Marshal(ack)
	if err != nil {
		return
	}
	inner2 := make([]byte, 1+len(raw))
	inner2[0] = exitFwdAckHere
	copy(inner2[1:], raw)
	enc2, err := sealControl(&c.Keys[2].FwdKey, 2, dirForward, inner2)
	if err != nil {
		return
	}
	inner1 := make([]byte, 1+len(enc2))
	inner1[0] = exitFwdAckForward
	copy(inner1[1:], enc2)
	enc1, err := sealControl(&c.Keys[1].FwdKey, 1, dirForward, inner1)
	if err != nil {
		return
	}
	inner0 := make([]byte, 1+len(enc1))
	inner0[0] = exitFwdAckForward
	copy(inner0[1:], enc1)
	enc0, err := sealControl(&c.Keys[0].FwdKey, 0, dirForward, inner0)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdExitFwdAck, c.CircID, enc0, c.FixedCellSize)
	if err != nil {
		return
	}
	_ = c.writeFrame(cell)
}

func (c *ClientCircuit) popSpareVouchers(n int) []*blindvoucher.WalletEntry {
	c.spareMu.Lock()
	defer c.spareMu.Unlock()
	var picked []*blindvoucher.WalletEntry
	for _, e := range c.spareVouchers {
		if e != nil && !e.Spent && !e.Pending && e.Voucher != nil {
			picked = append(picked, e)
			if len(picked) == n {
				break
			}
		}
	}
	if len(picked) < n {
		return nil
	}
	rem := c.spareVouchers[:0]
	for _, e := range c.spareVouchers {
		used := false
		for _, p := range picked {
			if e == p {
				used = true
				break
			}
		}
		if !used {
			rem = append(rem, e)
		}
	}
	c.spareVouchers = rem
	return picked
}

func (c *ClientCircuit) returnSpareVouchers(entries []*blindvoucher.WalletEntry) {
	if len(entries) == 0 {
		return
	}
	c.spareMu.Lock()
	for _, e := range entries {
		if e != nil && !e.Spent && !e.Pending {
			c.spareVouchers = append(c.spareVouchers, e)
		}
	}
	c.spareMu.Unlock()
}

// SpareVoucherCount returns the number of unused spare blind vouchers currently
// retained by this circuit for mid-stream auto-renewal.
func (c *ClientCircuit) SpareVoucherCount() int {
	c.spareMu.Lock()
	defer c.spareMu.Unlock()
	n := 0
	for _, e := range c.spareVouchers {
		if e != nil && !e.Spent && !e.Pending && e.Voucher != nil {
			n++
		}
	}
	return n
}

// LastRenewError returns the most recent non-empty auto-renewal diagnostic
// (e.g. spare blind vouchers exhausted), cleared once a renewal succeeds.
func (c *ClientCircuit) LastRenewError() string {
	c.spareMu.Lock()
	defer c.spareMu.Unlock()
	return c.lastRenewErr
}

func (c *ClientCircuit) setRenewErr(msg string) {
	c.spareMu.Lock()
	c.lastRenewErr = msg
	c.spareMu.Unlock()
}

// maybeAutoRenewForward proactively renews (Link 3 ->) Link 2 -> Link 1 (+ Link 0) FORWARD
// Grants when active forward capacity cannot fit the next cell and AutoRenew
// has enough spare blind vouchers (2 in 5-link mode, 3 when PayExitForward is enabled).
func (c *ClientCircuit) maybeAutoRenewForward(needBytes uint64) bool {
	if c.meterCfg == nil || !c.meterCfg.AutoRenew || !c.meterCfg.escrowEnabled() || c.fwdSend == nil || !c.recvStarted.Load() || c.sendOpCtx().Err() != nil {
		return false
	}
	qs := c.fwdSend.QuotaSnapshot()
	if qs.AvailableBytes >= needBytes {
		return false
	}
	c.exitFwdMu.Lock()
	hasExitFwd := c.meterCfg.PayExitForward && c.exitFwdRecv != nil
	c.exitFwdMu.Unlock()

	needSpares := 2
	hops := []int{2, 1}
	if hasExitFwd {
		needSpares = 3
		hops = []int{3, 2, 1}
	}
	spares := c.popSpareVouchers(needSpares)
	if len(spares) < needSpares {
		rem := c.SpareVoucherCount()
		c.setRenewErr(fmt.Sprintf("可用备用盲券不足（剩余 %d 张，上行自动续期需 %d 张），当前授权额度耗尽后传输将暂停；请先断开连接并补购盲券，或选择更大单券授权额度", rem, needSpares))
		return false
	}
	for i, hop := range hops {
		if _, err := c.RenewLinkGrant(hop, onionmeter.DirectionForward, spares[i]); err != nil {
			c.returnSpareVouchers(spares[i:])
			c.setRenewErr("上行自动续期失败：" + err.Error())
			return false
		}
	}
	c.setRenewErr("")
	return true
}

// maybeAutoRenewReverse triggers a single-flight asynchronous renewal of
// Link 0 -> Link 1 -> Link 2 REVERSE Grants when received reverse bytes cross
// 60% of the active reverse Grant cap.
func (c *ClientCircuit) maybeAutoRenewReverse() {
	if c.meterCfg == nil || !c.meterCfg.AutoRenew || !c.meterCfg.escrowEnabled() || c.revRecv == nil || c.sendOpCtx().Err() != nil {
		return
	}
	recvB, maxB, gh := c.revRecv.Progress()
	if maxB == 0 || recvB*10 < maxB*6 {
		return
	}
	if !c.revRenewing.CompareAndSwap(false, true) {
		return
	}
	c.spareMu.Lock()
	already := c.lastRevRenewHash == gh
	c.spareMu.Unlock()
	if already {
		c.revRenewing.Store(false)
		return
	}
	spares := c.popSpareVouchers(3)
	if len(spares) < 3 {
		rem := c.SpareVoucherCount()
		c.setRenewErr(fmt.Sprintf("可用备用盲券不足（剩余 %d 张，下行自动续期需 3 张），下行授权额度耗尽后将暂停传输；请先断开连接并补购盲券", rem))
		c.revRenewing.Store(false)
		return
	}
	c.spareMu.Lock()
	c.lastRevRenewHash = gh
	c.spareMu.Unlock()

	go func() {
		defer c.revRenewing.Store(false)
		if _, err := c.RenewLinkGrant(0, onionmeter.DirectionReverse, spares[0]); err != nil {
			// Clear lastRevRenewHash before returning spares so a transient failure
			// does not permanently suppress retries for this Grant.
			c.spareMu.Lock()
			if c.lastRevRenewHash == gh {
				c.lastRevRenewHash = ""
			}
			c.lastRenewErr = "下行自动续期失败：" + err.Error()
			c.spareMu.Unlock()
			c.returnSpareVouchers(spares)
			return
		}
		if _, err := c.RenewLinkGrant(1, onionmeter.DirectionReverse, spares[1]); err != nil {
			c.setRenewErr("下行自动续期失败：" + err.Error())
			c.returnSpareVouchers(spares[1:])
			return
		}
		if _, err := c.RenewLinkGrant(2, onionmeter.DirectionReverse, spares[2]); err != nil {
			c.setRenewErr("下行自动续期失败：" + err.Error())
			c.returnSpareVouchers(spares[2:])
			return
		}
		c.setRenewErr("")
	}()
}

// RenewLinkGrant seamlessly funds and installs a fresh Escrow-backed LinkGrant
// on any of the 5 paid relay links WITHOUT tearing down the active circuit.
func (c *ClientCircuit) RenewLinkGrant(hop int, dir string, entry *blindvoucher.WalletEntry) (*onionmeter.LinkGrant, error) {
	if err := c.sendOpCtx().Err(); err != nil {
		return nil, err
	}
	if c.meterCfg == nil || !c.meterCfg.escrowEnabled() {
		return nil, errors.New("onioncircuit: RenewLinkGrant requires Scheme A Escrow metering")
	}
	if hop == 0 && dir == onionmeter.DirectionForward {
		return nil, errors.New("onioncircuit: Link 0 FORWARD is flow-control only; renew hop 1 FORWARD instead")
	}
	if entry == nil || entry.Voucher == nil || entry.Spent {
		return nil, errors.New("onioncircuit: unspent blind voucher entry required for renewal")
	}
	if c.receiptBatcher != nil {
		_ = c.receiptBatcher.Flush()
	}
	// D-4B Pre-check: avoid consuming a blind voucher if local Link-0 retiring
	// capacity is already full (emit Flush to clear unconfirmed historical ACKs).
	if hop == 0 && dir == onionmeter.DirectionReverse && c.revRecv != nil {
		if cerr := c.revRecv.CanAcceptRenewal(""); cerr != nil {
			if errors.Is(cerr, onionmeter.ErrRetiringSlotsFull) {
				if acks, aerr := c.revRecv.FlushAllAcks(); aerr == nil {
					for _, a := range acks {
						c.sendMeterAck(a)
					}
				}
			}
			return nil, cerr
		}
	}
	if hop == 1 && dir == onionmeter.DirectionForward && c.fwdSend != nil {
		if cerr := c.fwdSend.CanAcceptRenewal(""); cerr != nil {
			if errors.Is(cerr, onionmeter.ErrRetiringSlotsFull) {
				c.sendMeterFlushProbe("")
			}
			return nil, cerr
		}
	}
	grant, err := c.fundLinkOrder(hop, dir, entry, true)
	if err != nil {
		return nil, err
	}
	return c.finishFlowControl(hop, dir, grant)
}

func (c *ClientCircuit) finishFlowControl(hop int, dir string, grant *onionmeter.LinkGrant) (*onionmeter.LinkGrant, error) {
	// When Link 1 FORWARD (Entry -> Middle) is renewed with a fresh Escrow Grant,
	// reliably install a matching Link 0 FORWARD flow-control Grant on Entry
	// BEFORE switching c.fwdSend (D-2).
	if hop == 1 && dir == onionmeter.DirectionForward && c.fwdSend != nil {
		now := c.meterCfg.now()
		cidHex := hex.EncodeToString(c.CircID[:])
		newFwd0, gerr := onionmeter.NewLinkGrant(
			c.bundle.Epoch, cidHex, onionmeter.DirectionForward,
			c.receiptPub, ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub),
			grant.MaxBytes, grant.PricePerByte, now, now.Add(c.meterCfg.grantTTL()), c.receiptPriv,
		)
		if gerr != nil {
			return grant, gerr
		}
		if cerr := c.fwdSend.CanAcceptRenewal(newFwd0.GrantHash); cerr != nil {
			if errors.Is(cerr, onionmeter.ErrRetiringSlotsFull) {
				c.sendMeterFlushProbe("")
			}
			return grant, cerr
		}
		rp, rerr := encodeGrantRenew(c.receiptPriv, c.CircID, newFwd0)
		if rerr != nil {
			return grant, rerr
		}
		rcell, cerr := EncodeControlCell(CmdGrantRenew, c.CircID, rp, c.FixedCellSize)
		if cerr != nil {
			return grant, cerr
		}
		if err := c.sendAndWaitInstallAck(rcell, ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub), installAckKindRenew, newFwd0.GrantHash, ""); err != nil {
			return grant, fmt.Errorf("onioncircuit: Entry did not confirm Link-0 GrantRenew (keeping old Grant): %w", err)
		}
		if _, serr := c.fwdSend.RenewGrant(newFwd0, nil); serr != nil {
			return grant, serr
		}
		c.grantsMu.Lock()
		c.grants[newFwd0.GrantHash] = newFwd0.Clone()
		c.grantsMu.Unlock()
	}
	return grant, nil
}

func (c *ClientCircuit) persistWalletLocked() error {
	if c.meterCfg != nil && c.meterCfg.WalletRef != nil && strings.TrimSpace(c.meterCfg.WalletPath) != "" {
		return blindvoucher.SaveWalletJSON(c.meterCfg.WalletPath, c.meterCfg.WalletRef)
	}
	return nil
}

func (c *ClientCircuit) fundLinkOrder(hop int, dir string, entry *blindvoucher.WalletEntry, renew bool) (*onionmeter.LinkGrant, error) {
	return c.fundOrPrepare(hop, dir, entry, renew, nil)
}

func (c *ClientCircuit) fundOrPrepare(hop int, dir string, entry *blindvoucher.WalletEntry, renew bool, staged *preparedGrant) (*onionmeter.LinkGrant, error) {
	c.fundMu.Lock()
	defer c.fundMu.Unlock()
	if err := c.sendOpCtx().Err(); err != nil {
		return nil, err
	}
	if staged != nil && (!renew || !c.meterCfg.DoubleBuffer || len(staged.parent) != parentSize) {
		return nil, errStandby
	}
	if hop < 0 || hop > 3 {
		return nil, fmt.Errorf("onioncircuit: invalid link hop %d (want 0..3)", hop)
	}
	if dir != onionmeter.DirectionForward && dir != onionmeter.DirectionReverse {
		return nil, fmt.Errorf("onioncircuit: invalid direction %q", dir)
	}
	if hop == 3 && dir != onionmeter.DirectionForward {
		return nil, errors.New("onioncircuit: hop 3 only supports FORWARD exit link")
	}
	redeemPriv, err := entry.PrivateKey()
	if err != nil {
		return nil, err
	}

	var nodePub, peerPub ed25519.PublicKey
	switch hop {
	case 0:
		if dir == onionmeter.DirectionForward {
			nodePub, peerPub = c.receiptPub, ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub)
		} else {
			nodePub, peerPub = ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub), c.receiptPub
		}
	case 1:
		if dir == onionmeter.DirectionForward {
			nodePub, peerPub = ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub), ed25519.PublicKey(c.bundle.Hops[1].ReceiptPub)
		} else {
			nodePub, peerPub = ed25519.PublicKey(c.bundle.Hops[1].ReceiptPub), ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub)
		}
	case 2:
		if dir == onionmeter.DirectionForward {
			nodePub, peerPub = ed25519.PublicKey(c.bundle.Hops[1].ReceiptPub), ed25519.PublicKey(c.bundle.Hops[2].ReceiptPub)
		} else {
			nodePub, peerPub = ed25519.PublicKey(c.bundle.Hops[2].ReceiptPub), ed25519.PublicKey(c.bundle.Hops[1].ReceiptPub)
		}
	case 3:
		nodePub, peerPub = ed25519.PublicKey(c.bundle.Hops[2].ReceiptPub), c.exitAckPub
	}

	price, maxB, err := c.resolveGrantPriceAndCap(nodePub, entry.Voucher.Denomination, renew)
	if err != nil {
		return nil, err
	}
	now := c.meterCfg.now()
	exp := now.Add(c.meterCfg.grantTTL())
	auth, err := blindvoucher.SignRedeemAuthorization(
		entry.Voucher, redeemPriv, c.bundle.Epoch, dir, nodePub, peerPub, maxB, price, exp,
	)
	if err != nil {
		return nil, err
	}
	orderBin, err := (&blindvoucher.FundedVoucherOrder{Voucher: entry.Voucher, Auth: auth}).MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err := c.authorizeVoucherSpend(VoucherSpendRequest{
		Hop:          hop,
		Direction:    dir,
		IsRenewal:    renew,
		Epoch:        c.bundle.Epoch,
		Nullifier:    entry.Voucher.Nullifier,
		Denomination: entry.Voucher.Denomination,
		PricePerByte: price,
		MaxBytes:     maxB,
		NodePub:      append([]byte(nil), nodePub...),
		PeerPub:      append([]byte(nil), peerPub...),
		Now:          now,
	}); err != nil {
		return nil, err
	}

	// D-5 Write-Ahead Persistence:
	//   1. Atomically journal PENDING redemption BEFORE touching wallet or UDP.
	//   2. Atomically persist wallet Pending=true BEFORE sending CmdVoucherFund.
	// If either persistence step fails, DO NOT transmit CmdVoucherFund.
	// If Journal succeeded but Wallet persistence failed, keep entry.Pending=true
	// in memory (preventing reuse) and rely on restart ReconcilePending() to
	// confirm unspent status at Escrow and unlock cleanly.
	if c.journal != nil {
		if jerr := c.journal.RecordPending(hop, dir, renew, entry.Voucher, auth, redeemPriv); jerr != nil {
			return nil, fmt.Errorf("onioncircuit: persist redemption journal pending: %w", jerr)
		}
	}
	entry.Pending = true
	if werr := c.persistWalletLocked(); werr != nil {
		return nil, fmt.Errorf("onioncircuit: persist wallet pending (aborting send; recover via journal): %w", werr)
	}

	phase, parent := byte(0), ""
	if staged != nil {
		phase, parent = prepareVoucher, staged.parent
	}
	nullifier := entry.Voucher.Nullifier
	request := func(op byte) (*onionmeter.LinkGrant, error) {
		return c.exchangeVoucher(hop, dir, renew, op, parent, orderBin, nodePub, peerPub, nullifier)
	}
	grant, err := request(phase)
	if err != nil {
		return nil, err
	}

	// D-5 Commit Journal CONFIRMED -> Wallet Spent=true/Pending=false.
	// Never swallow marshal, journal, or wallet persistence errors, and NEVER
	// report local redemption success unless local persistence succeeded!
	// If RecordConfirmed fails, Journal remains PENDING on disk (rolled back by
	// RecordConfirmed) and entry stays Pending=true so ReconcilePending() can
	// recover the exact remotely-minted Grant from Escrow.
	// If RecordConfirmed succeeds but final Wallet save fails, keep entry.Spent=true
	// in memory (preventing reuse in this process), return an explicit error, and
	// let ReconcilePending() / SyncWallet() align Wallet from CONFIRMED Journal on restart.
	gRaw, merr := json.Marshal(grant)
	if merr != nil {
		return nil, fmt.Errorf("onioncircuit: marshal confirmed grant (recoverable via journal/escrow): %w", merr)
	}
	if c.journal != nil {
		if jerr := c.journal.RecordConfirmed(entry.Voucher.Nullifier, grant.GrantHash, gRaw); jerr != nil {
			return nil, fmt.Errorf("onioncircuit: persist redemption journal confirmed (grant redeemed remotely; recoverable via journal/escrow): %w", jerr)
		}
	}
	entry.Pending = false
	entry.Spent = true
	if werr := c.persistWalletLocked(); werr != nil {
		return nil, fmt.Errorf("onioncircuit: persist wallet spent after journal confirmed (sync wallet from journal on restart): %w", werr)
	}

	c.grantsMu.Lock()
	c.grants[grant.GrantHash] = grant.Clone()
	c.grantsMu.Unlock()
	fundedEntry := &ClientFundedGrant{
		Hop:        hop,
		Grant:      grant.Clone(),
		RedeemPriv: append([]byte(nil), redeemPriv...),
	}
	c.fundedMu.Lock()
	c.fundedGrants = append(c.fundedGrants, fundedEntry)
	c.fundedMu.Unlock()
	if c.meterCfg != nil && c.meterCfg.OnFundedGrant != nil {
		c.meterCfg.OnFundedGrant(&ClientFundedGrant{
			Hop:        fundedEntry.Hop,
			Grant:      fundedEntry.Grant.Clone(),
			RedeemPriv: append([]byte(nil), fundedEntry.RedeemPriv...),
		})
	}

	if staged != nil {
		staged.grant = grant
		staged.activate = func() (*onionmeter.LinkGrant, error) {
			installed, err := request(activateVoucher)
			if err != nil {
				return nil, err
			}
			if installed.GrantHash != grant.GrantHash {
				return nil, errStandby
			}
			return c.finishFlowControl(hop, dir, installed)
		}
		return grant, nil
	}
	if hop == 0 && renew {
		if dir == onionmeter.DirectionForward && c.fwdSend != nil {
			if _, err := c.fwdSend.RenewGrant(grant, c.meterCfg.EscrowPub); err != nil {
				return nil, err
			}
		} else if dir == onionmeter.DirectionReverse && c.revRecv != nil {
			closingAck, err := c.revRecv.RenewGrant(grant, c.meterCfg.EscrowPub)
			if err != nil {
				return nil, err
			}
			if closingAck != nil {
				c.sendMeterAck(closingAck)
			}
		}
	} else if hop == 3 && renew {
		c.exitFwdMu.Lock()
		var closingAck *onionmeter.LinkReceipt
		var rerr error
		if c.exitFwdRecv != nil {
			_ = c.drainEligibleExitCellsLocked(true)
			closingAck, rerr = c.exitFwdRecv.RenewGrant(grant, c.meterCfg.EscrowPub)
			c.exitFwdPending = nil
		}
		c.exitFwdMu.Unlock()
		if rerr != nil {
			return nil, rerr
		}
		if closingAck != nil {
			c.sendExitFwdAck(closingAck)
		}
	}
	return grant, nil
}

func (c *ClientCircuit) exchangeVoucher(hop int, dir string, renew bool, phase byte, parent string, orderBin []byte, nodePub, peerPub ed25519.PublicKey, nullifier string) (*onionmeter.LinkGrant, error) {
	inbox := c.voucherAckCh
	if phase == activateVoucher {
		var release func()
		inbox, release = c.activationReplies.listen(hop)
		defer release()
	}
	var flags byte
	if renew {
		flags |= voucherFlagRenew
	}
	buildCell := func() ([]byte, error) {
		var encOuter []byte
		var err error
		switch hop {
		case 0:
			plain := make([]byte, 2+len(orderBin))
			plain[0] = voucherSubLink0
			plain[1] = flags
			copy(plain[2:], orderBin)
			encOuter, err = sealControl(&c.Keys[0].FwdKey, 0, dirForward, wrapPhase(phase, parent, plain))
		case 1:
			plain := make([]byte, 2+len(orderBin))
			plain[0] = voucherSubDownLink
			plain[1] = flags
			copy(plain[2:], orderBin)
			encOuter, err = sealControl(&c.Keys[0].FwdKey, 0, dirForward, wrapPhase(phase, parent, plain))
		case 2:
			innerPlain := make([]byte, 2+len(orderBin))
			innerPlain[0] = voucherSubDownLink
			innerPlain[1] = flags
			copy(innerPlain[2:], orderBin)
			innerEnc, serr := sealControl(&c.Keys[1].FwdKey, 1, dirForward, wrapPhase(phase, parent, innerPlain))
			if serr != nil {
				return nil, serr
			}
			outerPlain := make([]byte, 1+len(innerEnc))
			outerPlain[0] = voucherSubForward
			copy(outerPlain[1:], innerEnc)
			encOuter, err = sealControl(&c.Keys[0].FwdKey, 0, dirForward, outerPlain)
		case 3:
			leafPlain := make([]byte, 2+len(orderBin))
			leafPlain[0] = voucherSubExitFwd
			leafPlain[1] = flags
			copy(leafPlain[2:], orderBin)
			enc2, serr := sealControl(&c.Keys[2].FwdKey, 2, dirForward, leafPlain)
			if serr != nil {
				return nil, serr
			}
			midPlain := make([]byte, 1+len(enc2))
			midPlain[0] = voucherSubForward
			copy(midPlain[1:], enc2)
			enc1, serr := sealControl(&c.Keys[1].FwdKey, 1, dirForward, midPlain)
			if serr != nil {
				return nil, serr
			}
			outerPlain := make([]byte, 1+len(enc1))
			outerPlain[0] = voucherSubForward
			copy(outerPlain[1:], enc1)
			encOuter, err = sealControl(&c.Keys[0].FwdKey, 0, dirForward, outerPlain)
		}
		if err != nil {
			return nil, err
		}
		return EncodeControlCell(CmdVoucherFund, c.CircID, encOuter, c.FixedCellSize)
	}

	unwrapAndVerifyAck := func(ackPayload []byte) (*onionmeter.LinkGrant, error) {
		var grantBin []byte
		var oerr error
		switch hop {
		case 0, 1:
			grantBin, oerr = openControl(&c.Keys[0].RevKey, 0, dirReverse, ackPayload)
		case 2:
			mid, e1 := openControl(&c.Keys[0].RevKey, 0, dirReverse, ackPayload)
			if e1 != nil {
				return nil, e1
			}
			grantBin, oerr = openControl(&c.Keys[1].RevKey, 1, dirReverse, mid)
		case 3:
			mid1, e1 := openControl(&c.Keys[0].RevKey, 0, dirReverse, ackPayload)
			if e1 != nil {
				return nil, e1
			}
			mid2, e2 := openControl(&c.Keys[1].RevKey, 1, dirReverse, mid1)
			if e2 != nil {
				return nil, e2
			}
			grantBin, oerr = openControl(&c.Keys[2].RevKey, 2, dirReverse, mid2)
		}
		if oerr != nil {
			return nil, oerr
		}
		if phase != 0 {
			if len(grantBin) < 2 || grantBin[0] != phase {
				return nil, errStandby
			}
			grantBin = grantBin[1:]
		}
		g, uerr := onionmeter.UnmarshalLinkGrantBinary(grantBin)
		if uerr != nil {
			return nil, uerr
		}
		if verr := g.VerifyEscrowBacking(c.meterCfg.EscrowPub); verr != nil {
			return nil, verr
		}
		if !strings.EqualFold(g.VoucherNullifier, nullifier) {
			return nil, errors.New("onioncircuit: CmdVoucherAck nullifier mismatch")
		}
		if g.Direction != dir || !bytes.Equal(g.NodePub, nodePub) || !bytes.Equal(g.PeerPub, peerPub) {
			return nil, errors.New("onioncircuit: returned Escrow grant endpoints mismatch")
		}
		return g, nil
	}

	if phase != prepareVoucher && c.stream != nil && renew && hop == 0 && dir == onionmeter.DirectionReverse {
		// Receive in transport order. Disk I/O remains on the funding worker.
		c.reverseInstall.set(func(payload []byte) {
			if g, err := unwrapAndVerifyAck(payload); err == nil {
				if ack, err := c.revRecv.RenewGrant(g, c.meterCfg.EscrowPub); err == nil && ack != nil {
					c.sendMeterAck(ack)
				}
			}
		})
		defer c.reverseInstall.set(nil)
	}
	// D-1 Reliable Retry Loop: retransmit identical orderBin on timeout until
	// matching CmdVoucherAck arrives; Escrow returns the exact original Grant
	// idempotently without double-locking or false double-spend!
	retryWait := c.meterCfg.controlRetryInterval() * 3
	if retryWait < 120*time.Millisecond {
		retryWait = 120 * time.Millisecond
	}
	maxAttempts := c.meterCfg.controlMaxRetries()
	dl, hasDeadline := c.Conn.(readDeadliner)

	var grant *onionmeter.LinkGrant
	for attempt := 0; attempt < maxAttempts && grant == nil; attempt++ {
		cell, cerr := buildCell()
		if cerr != nil {
			return nil, cerr
		}
		if werr := c.writeFrame(cell); werr != nil {
			return nil, werr
		}
		if c.recvStarted.Load() {
			sendCtx := c.sendOpCtx()
			timer := time.NewTimer(retryWait)
			for grant == nil {
				select {
				case ackPayload := <-inbox:
					if g, uerr := unwrapAndVerifyAck(ackPayload); uerr == nil {
						grant = g
					}
				case <-timer.C:
					goto nextTry
				case <-sendCtx.Done():
					timer.Stop()
					return nil, fmt.Errorf("onioncircuit: circuit closed while awaiting CmdVoucherAck: %w", sendCtx.Err())
				}
			}
			timer.Stop()
		} else {
			deadline := time.Now().Add(retryWait)
			if hasDeadline {
				_ = dl.SetReadDeadline(deadline)
			}
			for grant == nil {
				respRaw, rerr := c.Conn.ReadFrame()
				if rerr != nil {
					if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
						break
					}
					if hasDeadline {
						_ = dl.SetReadDeadline(time.Time{})
					}
					return nil, fmt.Errorf("onioncircuit: read CmdVoucherAck: %w", rerr)
				}
				cmd, gotID, pl, derr := DecodeControlCell(respRaw)
				if derr != nil || gotID != c.CircID {
					continue
				}
				switch cmd {
				case CmdVoucherAck:
					if g, uerr := unwrapAndVerifyAck(pl); uerr == nil {
						grant = g
					}
				case CmdMeterAck:
					c.handleMeterAck(respRaw)
				case CmdMeterAckConfirm:
					c.handleMeterAckConfirm(respRaw)
				}
				if time.Now().After(deadline) {
					break
				}
			}
			if hasDeadline {
				_ = dl.SetReadDeadline(time.Time{})
			}
		}
	nextTry:
	}
	if grant == nil {
		return nil, fmt.Errorf("onioncircuit: timeout waiting for CmdVoucherAck hop %d %s", hop, dir)
	}

	return grant, nil
}
