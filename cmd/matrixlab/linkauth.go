package main

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/matrix"
)

// This file holds the per-link key schedule and the security-critical state
// transitions of the single-layer matrix data plane. Payload stays encrypted
// only to the exit; every hop additionally authenticates the frame it receives
// and re-MACs the frame it forwards with the next link's key.
//
// One directed link is (session, position, direction):
//
//	L0 forward: client -> pos0      L0 reverse: pos0 -> client
//	L1 forward: pos0   -> pos1      L1 reverse: pos1 -> pos0
//	L2 forward: pos1   -> exit      L2 reverse: exit -> pos1
//
// The reverse direction carries replies, signed receipts, and receipt queries
// that return upstream. Receipt queries travel forward (sender -> receiver).

func macContext(session string, epoch int64, position int, dir frame.Direction) frame.Context {
	return frame.Context{Session: session, Epoch: epoch, Position: position, Direction: dir}
}

// clientLinkKeys is the client's two L0 keys.
type clientLinkKeys struct {
	fwd, rev       []byte
	fwdCtx, revCtx frame.Context
}

func deriveClientLinkKeys(c matrix.ClientFile, session string, epoch int64) (clientLinkKeys, error) {
	var k clientLinkKeys
	k.fwdCtx = macContext(session, epoch, 0, frame.Forward)
	k.revCtx = macContext(session, epoch, 0, frame.Reverse)
	var err error
	k.fwd, err = frame.DeriveKey(c.ClientPriv, c.EntryPub, k.fwdCtx)
	if err != nil {
		return k, fmt.Errorf("client L0 forward MAC key: %w", err)
	}
	k.rev, err = frame.DeriveKey(c.ClientPriv, c.EntryPub, k.revCtx)
	if err != nil {
		return k, fmt.Errorf("client L0 reverse MAC key: %w", err)
	}
	return k, nil
}

// relayLinkKeys is one relay's view of the two adjacent links. fwdIn/revOut are
// the receive/send halves of the link with the previous neighbor (position
// r.Position); fwdOut/revIn are the halves of the link with the next neighbor
// (position r.Position+1). The exit has no next link.
//
//	inFwd  = K(own, prev, position,   forward)  data/query from upstream
//	outRev = K(own, prev, position,   reverse)  reply/receipt to upstream
//	outFwd = K(own, next, position+1, forward)  data/query to downstream
//	inRev  = K(own, next, position+1, reverse)  reply/receipt from downstream
type relayLinkKeys struct {
	fwdIn, revOut, fwdOut, revIn []byte
	inFwd, outRev, outFwd, inRev frame.Context
}

func deriveRelayLinkKeys(r matrix.RelayFile, session string, epoch int64) (relayLinkKeys, error) {
	var k relayLinkKeys
	k.inFwd = macContext(session, epoch, r.Position, frame.Forward)
	k.outRev = macContext(session, epoch, r.Position, frame.Reverse)
	var err error
	k.fwdIn, err = frame.DeriveKey(r.LinkPriv, r.PrevPub, k.inFwd)
	if err != nil {
		return k, fmt.Errorf("relay position %d upstream forward MAC key: %w", r.Position, err)
	}
	k.revOut, err = frame.DeriveKey(r.LinkPriv, r.PrevPub, k.outRev)
	if err != nil {
		return k, fmt.Errorf("relay position %d upstream reverse MAC key: %w", r.Position, err)
	}
	if r.IsExit() {
		return k, nil
	}
	k.outFwd = macContext(session, epoch, r.Position+1, frame.Forward)
	k.inRev = macContext(session, epoch, r.Position+1, frame.Reverse)
	k.fwdOut, err = frame.DeriveKey(r.LinkPriv, r.NextPub, k.outFwd)
	if err != nil {
		return k, fmt.Errorf("relay position %d downstream forward MAC key: %w", r.Position, err)
	}
	k.revIn, err = frame.DeriveKey(r.LinkPriv, r.NextPub, k.inRev)
	if err != nil {
		return k, fmt.Errorf("relay position %d downstream reverse MAC key: %w", r.Position, err)
	}
	return k, nil
}

// relaySession owns the state that a spoofed or replayed frame must not be able
// to advance: the L0 client address used for replies, the exit's last client
// X25519 public key used to seal replies, and the per-link receipt cache.
type relaySession struct {
	position int
	keys     relayLinkKeys
	receiver *linkmeter.Receiver
	exitPriv []byte // set only at the exit

	mu            sync.Mutex
	clientAddr    *net.UDPAddr
	lastClientPub []byte
}

// ClientAddr returns the authenticated L0 client address, if any. It is only
// set after a valid MAC on a TypeSingle frame at position 0.
func (s *relaySession) ClientAddr() *net.UDPAddr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clientAddr == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), s.clientAddr.IP...), Port: s.clientAddr.Port, Zone: s.clientAddr.Zone}
}

// LastClientPub returns the client X25519 public key learned from a
// successfully authenticated and decrypted exit frame.
func (s *relaySession) LastClientPub() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.lastClientPub...)
}

// verifyFromPrev authenticates a frame that arrived from the upstream neighbor
// on the forward direction of this relay's receive link. It is used for data
// frames and receipt queries.
func (s *relaySession) verifyFromPrev(af frame.AuthFrame) error {
	return af.Verify(s.keys.fwdIn, s.keys.inFwd)
}

// verifyFromNext authenticates a frame that arrived from the downstream
// neighbor on the reverse direction of the downstream link. It is used for
// replies and receipts.
func (s *relaySession) verifyFromNext(af frame.AuthFrame) error {
	if s.keys.revIn == nil {
		return errors.New("matrixlab: exit has no downstream link to authenticate")
	}
	return af.Verify(s.keys.revIn, s.keys.inRev)
}

// acceptData authenticates one forward data frame and signs its per-link
// receipt. Every state update (clientAddr, receipt cache) happens only after
// the MAC verifies. A replayed seq returns the cached receipt and fresh=false;
// the caller must not forward or meter it again.
func (s *relaySession) acceptData(af frame.AuthFrame, remote *net.UDPAddr) (linkmeter.Receipt, bool, error) {
	if af.Type != frame.TypeSingle && af.Type != frame.TypeForward {
		return linkmeter.Receipt{}, false, fmt.Errorf("matrixlab: type %d is not a data frame", af.Type)
	}
	if err := s.verifyFromPrev(af); err != nil {
		return linkmeter.Receipt{}, false, err
	}
	wireBytes := int64(len(af.Inner))
	if wireBytes <= 0 || wireBytes > linkmeter.MaxReceiptBytes {
		return linkmeter.Receipt{}, false, fmt.Errorf("matrixlab: data seq %d has %d inner bytes outside (0,%d]",
			af.Seq, wireBytes, linkmeter.MaxReceiptBytes)
	}
	fresh := !s.receiver.Has(af.Seq)
	rec, err := s.receiver.Receipt(af.Seq, wireBytes, 1)
	if err != nil {
		return linkmeter.Receipt{}, false, err
	}
	// Only a fresh authenticated seq may move clientAddr. A replay with a
	// valid MAC is answered from the cache but must not redirect replies to the
	// replayer's source address.
	if fresh && s.position == 0 && af.Type == frame.TypeSingle {
		s.mu.Lock()
		s.clientAddr = &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port, Zone: remote.Zone}
		s.mu.Unlock()
	}
	return rec, fresh, nil
}

// acceptExitData authenticates an exit-bound data frame, then decrypts it
// before signing the L2 receipt. lastClientPub is updated only after both the
// MAC and decryption succeed. A replayed seq returns the cached receipt without
// decrypting or re-signing; a bad MAC touches no state.
func (s *relaySession) acceptExitData(af frame.AuthFrame) (rec linkmeter.Receipt, payload, clientPub []byte, fresh bool, err error) {
	if af.Type != frame.TypeSingle && af.Type != frame.TypeForward {
		return linkmeter.Receipt{}, nil, nil, false, fmt.Errorf("matrixlab: type %d is not a data frame", af.Type)
	}
	if err := s.verifyFromPrev(af); err != nil {
		return linkmeter.Receipt{}, nil, nil, false, err
	}
	wireBytes := int64(len(af.Inner))
	if wireBytes <= 0 || wireBytes > linkmeter.MaxReceiptBytes {
		return linkmeter.Receipt{}, nil, nil, false, fmt.Errorf("matrixlab: data seq %d has %d inner bytes outside (0,%d]",
			af.Seq, wireBytes, linkmeter.MaxReceiptBytes)
	}
	if s.receiver.Has(af.Seq) {
		rec, err := s.receiver.Receipt(af.Seq, wireBytes, 1)
		return rec, nil, nil, false, err
	}
	if len(af.Inner) < 32+handshake.Overhead {
		return linkmeter.Receipt{}, nil, nil, true, errors.New("matrixlab: exit payload too short")
	}
	cp := append([]byte(nil), af.Inner[:32]...)
	plain, err := handshake.Open(s.exitPriv, af.Inner[32:])
	if err != nil {
		return linkmeter.Receipt{}, nil, nil, true, err
	}
	rec, err = s.receiver.Receipt(af.Seq, wireBytes, 1)
	if err != nil {
		return linkmeter.Receipt{}, nil, nil, true, err
	}
	s.mu.Lock()
	s.lastClientPub = append([]byte(nil), cp...)
	s.mu.Unlock()
	return rec, plain, cp, true, nil
}
