package main

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/padding"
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
// Both directions are metered independently with batches. A node owns up to
// two link endpoints:
//
//	in  link (position r.Position):     forward receiver + reverse sender
//	out link (position r.Position + 1): forward sender   + reverse receiver
//
// The client owns the out half of L0 (forward sender + reverse receiver); the
// exit owns the in half of L2 (forward receiver + reverse sender). Data-plane
// receipts for forward data return on the reverse key of the same link; batch
// receipts for reverse data return on the forward key.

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
// to advance: the L0 client address used for replies, the exit's session
// context (including the client X25519 public key learned from session-init),
// and the per-direction batch meters.
type relaySession struct {
	position int
	keys     relayLinkKeys
	exitPriv []byte
	prev     string
	next     string

	// session is the exit's session-level AEAD context. Entry/middle relays
	// leave it nil; they only forward opaque session-init/ack frames.
	session *sessionState
	// revSeqMu serializes reverse sequence allocation + sealing so the
	// explicit session nonce and the linkmeter sequence cannot diverge.
	revSeqMu sync.Mutex
	// sessionInitNonce is the first client nonce seen at position 0. It is
	// used to avoid a replayed init redirecting replies to a spoofed source.
	sessionInitNonce []byte

	// inFwdRecv receives forward data on the in link.
	inFwdRecv *linkmeter.Receiver
	// outFwdSend sends forward data on the out link and verifies its batches.
	outFwdSend *linkmeter.Sender
	// outRevRecv receives reverse data on the out link.
	outRevRecv *linkmeter.Receiver
	// inRevSend sends reverse data on the in link and verifies its batches.
	inRevSend *linkmeter.Sender

	mu            sync.Mutex
	clientAddr    *net.UDPAddr
	lastClientPub []byte
	peers         map[*linkmeter.Receiver]*net.UDPAddr

	// pad chooses the target frame size for data frames this node sends. In
	// fixed mode it always returns 1200; in probabilistic mode it samples the
	// per-link policy. Control frames keep the fixed 1200-byte size.
	pad *padding.Policy
	// stats records exact plaintext, ciphertext, padding and full-frame byte
	// counts per direction plus receipt/query control frames.
	stats *nodeStats
}

func newRelaySession() *relaySession {
	return &relaySession{
		peers: make(map[*linkmeter.Receiver]*net.UDPAddr),
		stats: newNodeStats(),
	}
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

// sessionNow returns the exit's session context, if any. The session pointer is
// written once by session-init and read by the data paths, so it is always
// accessed under mu.
func (s *relaySession) sessionNow() *sessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.session
}

func (s *relaySession) setPeer(r *linkmeter.Receiver, addr *net.UDPAddr) {
	if r == nil || addr == nil {
		return
	}
	cp := &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
	s.mu.Lock()
	s.peers[r] = cp
	s.mu.Unlock()
}

func (s *relaySession) peer(r *linkmeter.Receiver) *net.UDPAddr {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.peers[r]
	if a == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), a.IP...), Port: a.Port, Zone: a.Zone}
}

// verifyFromPrev authenticates a frame that arrived from the upstream neighbor
// on the forward direction of this relay's receive link.
func (s *relaySession) verifyFromPrev(af frame.AuthFrame) error {
	return af.Verify(s.keys.fwdIn, s.keys.inFwd)
}

// verifyFromNext authenticates a frame that arrived from the downstream
// neighbor on the reverse direction of the downstream link.
func (s *relaySession) verifyFromNext(af frame.AuthFrame) error {
	if s.keys.revIn == nil {
		return errors.New("matrixlab: exit has no downstream link to authenticate")
	}
	return af.Verify(s.keys.revIn, s.keys.inRev)
}

// acceptData authenticates one forward data frame and adds it to the forward
// batch. Every state update (clientAddr, batch cache) happens only after the
// MAC verifies. A replayed seq returns the cached batch and fresh=false; the
// caller must not forward or meter it again.
func (s *relaySession) acceptData(af frame.AuthFrame, remote *net.UDPAddr) ([]linkmeter.BatchReceipt, bool, error) {
	if af.Type != frame.TypeSingle && af.Type != frame.TypeForward {
		return nil, false, fmt.Errorf("matrixlab: type %d is not a data frame", af.Type)
	}
	if err := s.verifyFromPrev(af); err != nil {
		return nil, false, err
	}
	wireBytes := int64(len(af.Inner))
	batches, fresh, err := s.inFwdRecv.Accept(af.Tag, af.Seq, wireBytes, af.Inner)
	if err != nil {
		return nil, false, err
	}
	if fresh {
		s.setPeer(s.inFwdRecv, remote)
	}
	// Only a fresh authenticated seq may move clientAddr. A replay with a
	// valid MAC is answered from the cache but must not redirect replies to the
	// replayer's source address.
	if fresh && s.position == 0 && af.Type == frame.TypeSingle {
		s.mu.Lock()
		s.clientAddr = &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port, Zone: remote.Zone}
		s.mu.Unlock()
	}
	return batches, fresh, nil
}

// acceptExitData authenticates an exit-bound data frame, then decrypts it with
// the session forward key before adding it to the L2 forward batch.
//
// There is no per-packet X25519 and no client-public-key prefix in the inner
// cell: the client public key was pinned by session-init. The session-level
// replay window is checked on the nonce after AEAD authentication, so a replayed
// inner cell is rejected even if a malicious forwarder re-MACs it with a fresh
// outer sequence number. A replayed outer seq returns the cached batch without
// decrypting or re-metering; a bad MAC touches no state.
func (s *relaySession) acceptExitData(af frame.AuthFrame) (batches []linkmeter.BatchReceipt, payload []byte, fresh bool, err error) {
	if af.Type != frame.TypeSingle && af.Type != frame.TypeForward {
		return nil, nil, false, fmt.Errorf("matrixlab: type %d is not a data frame", af.Type)
	}
	if err := s.verifyFromPrev(af); err != nil {
		return nil, nil, false, err
	}
	if sess := s.sessionNow(); sess == nil || !sess.establishedNow() {
		return nil, nil, false, errSessionNotEstablished
	}
	wireBytes := int64(len(af.Inner))
	if wireBytes <= 0 || wireBytes > linkmeter.MaxReceiptBytes {
		return nil, nil, false, fmt.Errorf("matrixlab: data seq %d has %d inner bytes outside (0,%d]",
			af.Seq, wireBytes, linkmeter.MaxReceiptBytes)
	}
	if s.inFwdRecv.Has(af.Seq) {
		batches, _, err := s.inFwdRecv.Accept(af.Tag, af.Seq, wireBytes, af.Inner)
		return batches, nil, false, err
	}
	sess := s.sessionNow()
	plain, err := sess.openForward(af.Inner, frame.TypeForward)
	if err != nil {
		return nil, nil, true, err
	}
	batches, fresh, err = s.inFwdRecv.Accept(af.Tag, af.Seq, wireBytes, af.Inner)
	if err != nil {
		return nil, nil, true, err
	}
	return batches, plain, fresh, nil
}

// acceptReverseData authenticates reverse data from the downstream neighbor
// and adds it to the reverse batch of the out link. It is the mirror image of
// acceptData: the same wire bytes are metered, but in the REVERSE direction and
// under the reverse link id.
func (s *relaySession) acceptReverseData(af frame.AuthFrame, remote *net.UDPAddr) ([]linkmeter.BatchReceipt, bool, error) {
	if af.Type != frame.TypeReply {
		return nil, false, fmt.Errorf("matrixlab: type %d is not a reverse data frame", af.Type)
	}
	if err := s.verifyFromNext(af); err != nil {
		return nil, false, err
	}
	batches, fresh, err := s.outRevRecv.Accept(af.Tag, af.Seq, int64(len(af.Inner)), af.Inner)
	if err != nil {
		return nil, false, err
	}
	if fresh {
		s.setPeer(s.outRevRecv, remote)
	}
	return batches, fresh, nil
}

// acceptForwardBatch verifies a batch receipt for forward data this node sent
// on its out link. It arrives on the reverse key of that link.
func (s *relaySession) acceptForwardBatch(af frame.AuthFrame) error {
	if s.outFwdSend == nil || s.keys.revIn == nil {
		return errors.New("matrixlab: no forward sender on this node")
	}
	if err := af.Verify(s.keys.revIn, s.keys.inRev); err != nil {
		return err
	}
	b, err := linkmeter.UnmarshalBatchReceipt(af.Inner)
	if err != nil {
		return err
	}
	return s.outFwdSend.AcceptBatch(b)
}

// acceptReverseBatch verifies a batch receipt for reverse data this node sent
// on its in link. It arrives on the forward key of that link.
func (s *relaySession) acceptReverseBatch(af frame.AuthFrame) error {
	if s.inRevSend == nil {
		return errors.New("matrixlab: no reverse sender on this node")
	}
	if err := af.Verify(s.keys.fwdIn, s.keys.inFwd); err != nil {
		return err
	}
	b, err := linkmeter.UnmarshalBatchReceipt(af.Inner)
	if err != nil {
		return err
	}
	return s.inRevSend.AcceptBatch(b)
}
