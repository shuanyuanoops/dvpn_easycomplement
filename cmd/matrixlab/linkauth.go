package main

import (
	"encoding/binary"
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

	// quotaFwd/quotaRev are the relay's local Grant quota guards. They are set
	// by relay() after loading the pre-session Grants; tests may leave them nil.
	quotaFwd *usageQuota
	quotaRev *usageQuota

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

// authorizeNewSession rejects a new session when either configured direction's
// Grant has passed its data-plane Expiry. SettlementGrace is never consulted.
// It must be called before any session/address/nonce state is mutated.
func (s *relaySession) authorizeNewSession() error {
	if s.quotaFwd != nil && s.quotaFwd.ExpiredNow() {
		return errors.New("matrixlab: forward grant expired; refusing new session")
	}
	if s.quotaRev != nil && s.quotaRev.ExpiredNow() {
		return errors.New("matrixlab: reverse grant expired; refusing new session")
	}
	return nil
}

// acceptForwardWithQuota is the non-exit forward data path with the unified
// Reserve/Commit/Release lifecycle. A MAC-invalid frame never touches quota. A
// cached replay of an already accepted seq is routed through the receiver cache
// without a new Reserve/deduction (even if quota is exhausted or expired). A
// fresh frame reserves before acceptData; Accept errors or !fresh release; only
// a fresh accepted frame commits. Downstream forwarding failures happen after
// this hop accepted and signed the receipt, so they do not refund quota.
func (s *relaySession) acceptForwardWithQuota(af frame.AuthFrame, remote *net.UDPAddr, quota *usageQuota) ([]linkmeter.BatchReceipt, bool, error) {
	verified := af.Verify(s.keys.fwdIn, s.keys.inFwd) == nil
	var reservation *usageQuotaReservation
	if quota != nil && verified && !s.inFwdRecv.Has(af.Seq) {
		var ok bool
		reservation, ok = quota.Reserve(int64(len(af.Inner)), 1)
		if !ok {
			return nil, false, fmt.Errorf("matrixlab: forward quota exhausted or expired for seq %d bytes=%d", af.Seq, len(af.Inner))
		}
	}
	batches, fresh, err := s.acceptData(af, remote)
	if err != nil {
		if reservation != nil {
			reservation.Release()
		}
		return nil, false, err
	}
	if !fresh {
		if reservation != nil {
			reservation.Release()
		}
		return batches, false, nil
	}
	if reservation != nil {
		reservation.Commit()
	}
	return batches, true, nil
}

// acceptReverseWithQuota mirrors acceptForwardWithQuota for reverse data.
func (s *relaySession) acceptReverseWithQuota(af frame.AuthFrame, remote *net.UDPAddr, quota *usageQuota) ([]linkmeter.BatchReceipt, bool, error) {
	verified := s.keys.revIn != nil && af.Verify(s.keys.revIn, s.keys.inRev) == nil
	var reservation *usageQuotaReservation
	if quota != nil && verified && !s.outRevRecv.Has(af.Seq) {
		var ok bool
		reservation, ok = quota.Reserve(int64(len(af.Inner)), 1)
		if !ok {
			return nil, false, fmt.Errorf("matrixlab: reverse quota exhausted or expired for seq %d bytes=%d", af.Seq, len(af.Inner))
		}
	}
	batches, fresh, err := s.acceptReverseData(af, remote)
	if err != nil {
		if reservation != nil {
			reservation.Release()
		}
		return nil, false, err
	}
	if !fresh {
		if reservation != nil {
			reservation.Release()
		}
		return batches, false, nil
	}
	if reservation != nil {
		reservation.Commit()
	}
	return batches, true, nil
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
	if fresh && s.position == 0 && af.Type == frame.TypeSingle && remote != nil {
		s.mu.Lock()
		s.clientAddr = &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port, Zone: remote.Zone}
		s.mu.Unlock()
	}
	return batches, fresh, nil
}

// exitPacketWriter is the local delivery surface for one decrypted exit
// forward packet. The production implementation is the native TUN device;
// tests inject a fake writer to exercise write errors and short writes without
// touching /dev/net/tun.
type exitPacketWriter interface {
	Write(p []byte) (int, error)
}

// exitForwardPlan is the validated/decrypted form of an exit forward frame
// before its confirmation point. Preparing a plan deliberately does NOT call
// the linkmeter receiver Accept, sign a receipt, or consume quota.
type exitForwardPlan struct {
	tag       uint64
	seq       uint64
	wireBytes int64
	inner     []byte
	payload   []byte
}

// exitForwardConfig controls the Exit forward confirmation boundary. A nil
// writer selects the non-TUN echo/test path; its echo callback returns nil only
// after the same path's send completed in full. drop marks the intentional
// -drop-forward path, which never commits confirmation or metering.
type exitForwardConfig struct {
	quota       *usageQuota
	writer      exitPacketWriter
	drop        bool
	echo        func([]byte) error
	frameLen    int
	onDelivered func(exitForwardResult)
}

// exitForwardResult reports which exit forward path ran. Batches contains
// cached receipts for an outer sequence replay, or newly closed receipts after
// a successful delivery commit.
type exitForwardResult struct {
	Batches    []linkmeter.BatchReceipt
	Delivered  bool
	Replayed   bool
	Dropped    bool
	WireBytes  int64
	PlainBytes int
	FrameLen   int
}

// validateExitForwardFrame performs the existing exit input checks: frame type,
// per-hop MAC, established session and inner wire range. It does not mutate
// receiver, replay, quota or claim state.
func (s *relaySession) validateExitForwardFrame(af frame.AuthFrame) (int64, error) {
	if af.Type != frame.TypeSingle && af.Type != frame.TypeForward {
		return 0, fmt.Errorf("matrixlab: type %d is not a data frame", af.Type)
	}
	if err := s.verifyFromPrev(af); err != nil {
		return 0, err
	}
	if sess := s.sessionNow(); sess == nil || !sess.establishedNow() {
		return 0, errSessionNotEstablished
	}
	wireBytes := int64(len(af.Inner))
	if wireBytes <= 0 || wireBytes > linkmeter.MaxReceiptBytes {
		return 0, fmt.Errorf("matrixlab: data seq %d has %d inner bytes outside (0,%d]",
			af.Seq, wireBytes, linkmeter.MaxReceiptBytes)
	}
	return wireBytes, nil
}

// prepareExitData performs the existing MAC/session/replay/AEAD/range validation
// for a fresh exit forward frame. It decrypts with the session forward key and
// advances the session replay window, but it does not add the frame to the L2
// linkmeter receiver, issue a receipt, or touch quota/claim counters. The
// receiver Accept and all success accounting happen in commitExitData only
// after local delivery has fully succeeded.
//
// There is no per-packet X25519 and no client-public-key prefix in the inner
// cell: the client public key was pinned by session-init. The session-level
// replay window is checked on the nonce after AEAD authentication, so a replayed
// inner cell is rejected even if a malicious forwarder re-MACs it with a fresh
// outer sequence number.
func (s *relaySession) prepareExitData(af frame.AuthFrame) (exitForwardPlan, error) {
	wireBytes, err := s.validateExitForwardFrame(af)
	if err != nil {
		return exitForwardPlan{}, err
	}
	if s.inFwdRecv.Has(af.Seq) {
		return exitForwardPlan{}, fmt.Errorf("matrixlab: exit data seq %d is already accepted; replay must use the cached-receipt path", af.Seq)
	}
	sess := s.sessionNow()
	plain, err := sess.openForward(af.Inner, frame.TypeForward)
	if err != nil {
		return exitForwardPlan{}, err
	}
	return exitForwardPlan{
		tag:       af.Tag,
		seq:       af.Seq,
		wireBytes: wireBytes,
		inner:     af.Inner,
		payload:   plain,
	}, nil
}

// commitExitData is the only point where an exit forward frame is added to the
// linkmeter receiver. Callers must invoke it only after the local delivery
// success point: a complete TUN write (err == nil and n == len(pkt)) or a
// complete non-TUN echo send. The returned batches are newly closed receipts.
func (s *relaySession) commitExitData(p exitForwardPlan) ([]linkmeter.BatchReceipt, bool, error) {
	return s.inFwdRecv.Accept(p.tag, p.seq, p.wireBytes, p.inner)
}

// replayExitData handles an outer-sequence replay of a frame that was already
// committed after a successful local delivery. Receiver Accept is idempotent
// for an accepted seq: it returns the immutable cached receipt (when the batch
// has closed) without decrypting, metering or accepting a second time, and
// still rejects a conflicting duplicate digest.
func (s *relaySession) replayExitData(af frame.AuthFrame) ([]linkmeter.BatchReceipt, error) {
	wireBytes, err := s.validateExitForwardFrame(af)
	if err != nil {
		return nil, err
	}
	if !s.inFwdRecv.Has(af.Seq) {
		return nil, fmt.Errorf("matrixlab: exit data seq %d is not an accepted replay", af.Seq)
	}
	batches, fresh, err := s.inFwdRecv.Accept(af.Tag, af.Seq, wireBytes, af.Inner)
	if err != nil {
		return nil, err
	}
	if fresh {
		return nil, fmt.Errorf("matrixlab: exit replay seq %d unexpectedly metered a new frame", af.Seq)
	}
	return batches, nil
}

// handleExitForward is the Exit forward confirmation pipeline:
//
//	prepare/validate -> reserve quota -> local delivery -> receiver Accept/receipt
//	-> commit quota and claim counters.
//
// TUN delivery succeeds only when Write returns err == nil AND n == len(pkt); a
// short write is a failure. Write errors, short writes, echo send failures and
// the intentional -drop-forward path release the quota reservation and leave no
// success receipt/ack and no claim or Verified-input meter for that seq. An
// outer replay of an already successful seq only resends cached receipts.
//
// A Receipt/ACK produced here confirms only that the exit wrote the packet to
// its local TUN device (or completed its non-TUN echo send in tests). It does
// not claim that any public destination application received the data.
func (s *relaySession) handleExitForward(af frame.AuthFrame, cfg exitForwardConfig) (exitForwardResult, error) {
	if s.inFwdRecv.Has(af.Seq) {
		batches, err := s.replayExitData(af)
		if err != nil {
			return exitForwardResult{}, err
		}
		return exitForwardResult{Batches: batches, Replayed: true}, nil
	}
	if cfg.quota.ExpiredNow() {
		return exitForwardResult{}, fmt.Errorf("matrixlab: exit forward grant expired for seq %d", af.Seq)
	}
	plan, err := s.prepareExitData(af)
	if err != nil {
		return exitForwardResult{}, err
	}
	reservation, ok := cfg.quota.Reserve(plan.wireBytes, 1)
	if !ok {
		return exitForwardResult{}, fmt.Errorf("matrixlab: exit forward quota exhausted for seq %d bytes=%d", plan.seq, plan.wireBytes)
	}
	if cfg.drop {
		reservation.Release()
		return exitForwardResult{Dropped: true}, nil
	}
	pkt := plan.payload
	if len(pkt) >= 20 && pkt[0]>>4 == 4 {
		n := int(binary.BigEndian.Uint16(pkt[2:4]))
		if n >= 20 && n <= len(pkt) {
			pkt = pkt[:n]
		}
	}
	if cfg.writer != nil {
		n, werr := cfg.writer.Write(pkt)
		if werr != nil || n != len(pkt) {
			reservation.Release()
			if werr != nil {
				return exitForwardResult{}, fmt.Errorf("matrixlab: exit TUN write seq %d: %w", plan.seq, werr)
			}
			return exitForwardResult{}, fmt.Errorf("matrixlab: exit TUN short write seq %d: wrote %d of %d bytes", plan.seq, n, len(pkt))
		}
	} else {
		if cfg.echo == nil {
			reservation.Release()
			return exitForwardResult{}, fmt.Errorf("matrixlab: exit has no delivery writer or echo path for seq %d", plan.seq)
		}
		if eerr := cfg.echo(plan.payload); eerr != nil {
			reservation.Release()
			return exitForwardResult{}, fmt.Errorf("matrixlab: exit non-TUN echo send seq %d: %w", plan.seq, eerr)
		}
	}
	batches, fresh, err := s.commitExitData(plan)
	if err != nil {
		reservation.Release()
		return exitForwardResult{}, fmt.Errorf("matrixlab: exit commit after local delivery seq %d: %w", plan.seq, err)
	}
	if !fresh {
		reservation.Release()
		return exitForwardResult{}, fmt.Errorf("matrixlab: exit commit seq %d was not fresh", plan.seq)
	}
	reservation.Commit()
	res := exitForwardResult{
		Batches:    batches,
		Delivered:  true,
		WireBytes:  plan.wireBytes,
		PlainBytes: len(pkt),
		FrameLen:   cfg.frameLen,
	}
	if cfg.onDelivered != nil {
		cfg.onDelivered(res)
	}
	return res, nil
}

// acceptExitData preserves the validate+accept convenience used by unit tests
// that are not exercising local delivery. Production exit delivery must use
// handleExitForward so receiver acceptance and metering happen only after the
// local write/echo success point.
func (s *relaySession) acceptExitData(af frame.AuthFrame) (batches []linkmeter.BatchReceipt, payload []byte, fresh bool, err error) {
	if s.inFwdRecv.Has(af.Seq) {
		batches, err := s.replayExitData(af)
		if err != nil {
			return nil, nil, false, err
		}
		return batches, nil, false, nil
	}
	plan, err := s.prepareExitData(af)
	if err != nil {
		return nil, nil, false, err
	}
	batches, fresh, err = s.commitExitData(plan)
	if err != nil {
		return nil, nil, true, err
	}
	return batches, plan.payload, fresh, nil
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
