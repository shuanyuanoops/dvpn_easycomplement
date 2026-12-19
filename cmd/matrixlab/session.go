package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sync"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
)

// sessionControlFrameSize is the fixed frame size of session-init/ack. The
// control payload is only 65 bytes, but the existing transport and relay path
// use one fixed frame size so the outer length prefix never leaks the fact that
// a control frame is small.
const sessionControlFrameSize = 1200

// sessionState is the runtime session context shared by the client and the
// exit. It owns the directional AEAD keys, the client/exit nonces, the
// established flag and the two session-level replay windows.
//
// The entry and middle relays never see this state: they forward opaque inner
// cells and authenticate each hop with the existing per-link MAC.
type sessionState struct {
	mu          sync.Mutex
	id          string
	epoch       int64
	established bool
	generation  uint64

	clientPub   []byte
	clientNonce []byte
	exitNonce   []byte
	keys        handshake.SessionKeys

	forwardReplay handshake.ReplayGuard
	reverseReplay handshake.ReplayGuard

	initFrames, initInnerBytes, initWireBytes int64
	ackFrames, ackInnerBytes, ackWireBytes    int64
}

func newSessionState(id string, epoch int64) (*sessionState, error) {
	if id == "" {
		return nil, errors.New("matrixlab: session id is empty")
	}
	if epoch <= 0 {
		return nil, fmt.Errorf("matrixlab: session epoch %d must be positive", epoch)
	}
	return &sessionState{id: id, epoch: epoch}, nil
}

// installAsClient verifies the exit's key-confirmation proof and derives the
// session keys from the client's private key and the exit's published X25519
// public key. It is only called after a session-ack has been MAC-verified.
func (s *sessionState) installAsClient(clientPriv, clientPub, exitPub, clientNonce, exitNonce, ackProof []byte) error {
	shared, err := handshake.SessionSecret(clientPriv, exitPub)
	if err != nil {
		return err
	}
	want, err := handshake.SessionAckProof(shared, s.id, s.epoch, clientNonce, exitNonce)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, ackProof) {
		return errors.New("matrixlab: session ack key-confirmation proof failed")
	}
	keys, err := handshake.DeriveSessionKeys(shared, s.id, s.epoch, clientNonce, exitNonce)
	if err != nil {
		return err
	}
	return s.installKeys(keys, clientPub, clientNonce, exitNonce)
}

// installAsExit derives the session keys from the exit's private key and the
// client public key carried in session-init. acceptSessionInit verifies the
// client's init proof before calling this.
func (s *sessionState) installAsExit(exitPriv, clientPub, clientNonce, exitNonce []byte) error {
	shared, err := handshake.SessionSecret(exitPriv, clientPub)
	if err != nil {
		return err
	}
	keys, err := handshake.DeriveSessionKeys(shared, s.id, s.epoch, clientNonce, exitNonce)
	if err != nil {
		return err
	}
	return s.installKeys(keys, clientPub, clientNonce, exitNonce)
}

func (s *sessionState) installKeys(keys handshake.SessionKeys, clientPub, clientNonce, exitNonce []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.established {
		return errors.New("matrixlab: session is already established")
	}
	s.keys = handshake.SessionKeys{
		Forward: append([]byte(nil), keys.Forward...),
		Reverse: append([]byte(nil), keys.Reverse...),
	}
	s.clientPub = append([]byte(nil), clientPub...)
	s.clientNonce = append([]byte(nil), clientNonce...)
	s.exitNonce = append([]byte(nil), exitNonce...)
	s.established = true
	s.generation++
	return nil
}

// matchInit reports whether clientPub/clientNonce are exactly the values this
// session was established from. It is used to make session-init retries
// idempotent without rebuilding a session.
func (s *sessionState) matchInit(clientPub, clientNonce []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.established &&
		bytes.Equal(s.clientPub, clientPub) &&
		bytes.Equal(s.clientNonce, clientNonce)
}

func (s *sessionState) establishedNow() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.established
}

func (s *sessionState) generationNow() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation
}

func (s *sessionState) exitNonceBytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.exitNonce...)
}

// sealForward encrypts client -> exit data with the forward key.
func (s *sessionState) sealForward(plain []byte, typ byte, seq uint64) ([]byte, error) {
	key, id, epoch, ok := s.keySnapshot(true)
	if !ok {
		return nil, errSessionNotEstablished
	}
	return handshake.SealSession(key, frame.SessionAAD(id, epoch, frame.Forward, typ), plain, seq)
}

// openForward authenticates and decrypts client -> exit data at the exit, then
// applies the forward session replay window.
func (s *sessionState) openForward(sealed []byte, typ byte) ([]byte, error) {
	key, id, epoch, ok := s.keySnapshot(true)
	if !ok {
		return nil, errSessionNotEstablished
	}
	plain, seq, err := handshake.OpenSession(key, frame.SessionAAD(id, epoch, frame.Forward, typ), sealed)
	if err != nil {
		return nil, err
	}
	if !s.forwardReplay.Accept(seq) {
		return nil, fmt.Errorf("matrixlab: session forward nonce replay at seq %d", seq)
	}
	return plain, nil
}

// sealReverse encrypts exit -> client data with the reverse key.
func (s *sessionState) sealReverse(plain []byte, typ byte, seq uint64) ([]byte, error) {
	key, id, epoch, ok := s.keySnapshot(false)
	if !ok {
		return nil, errSessionNotEstablished
	}
	return handshake.SealSession(key, frame.SessionAAD(id, epoch, frame.Reverse, typ), plain, seq)
}

// openReverse authenticates and decrypts exit -> client data at the client,
// then applies the reverse session replay window.
func (s *sessionState) openReverse(sealed []byte, typ byte) ([]byte, error) {
	key, id, epoch, ok := s.keySnapshot(false)
	if !ok {
		return nil, errSessionNotEstablished
	}
	plain, seq, err := handshake.OpenSession(key, frame.SessionAAD(id, epoch, frame.Reverse, typ), sealed)
	if err != nil {
		return nil, err
	}
	if !s.reverseReplay.Accept(seq) {
		return nil, fmt.Errorf("matrixlab: session reverse nonce replay at seq %d", seq)
	}
	return plain, nil
}

func (s *sessionState) keySnapshot(forward bool) (key []byte, id string, epoch int64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.established {
		return nil, "", 0, false
	}
	if forward {
		return append([]byte(nil), s.keys.Forward...), s.id, s.epoch, true
	}
	return append([]byte(nil), s.keys.Reverse...), s.id, s.epoch, true
}

var errSessionNotEstablished = errors.New("matrixlab: session is not established (no unauthenticated fallback)")

func (s *sessionState) recordInit(inner, wire int) {
	s.mu.Lock()
	s.initFrames++
	s.initInnerBytes += int64(inner)
	s.initWireBytes += int64(wire)
	s.mu.Unlock()
}

func (s *sessionState) recordAck(inner, wire int) {
	s.mu.Lock()
	s.ackFrames++
	s.ackInnerBytes += int64(inner)
	s.ackWireBytes += int64(wire)
	s.mu.Unlock()
}

// handshakeSnapshot returns the one-time session-establishment byte counts.
// inner bytes are the control payloads (97 bytes each with the key-confirmation
// proof); wire bytes are the actual fixed-size frames on the client link.
func (s *sessionState) handshakeSnapshot() (initFrames, ackFrames, initInner, ackInner, initWire, ackWire int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.initFrames, s.ackFrames, s.initInnerBytes, s.ackInnerBytes, s.initWireBytes, s.ackWireBytes
}

// acceptSessionInit is the exit side of session establishment. It verifies the
// per-hop MAC, parses the client public key and nonce, derives the directional
// session keys and stores the context. A retry with the exact same client nonce
// is idempotent: the exit resends the same ack so a lost ack does not rebuild
// the session. A different init after establishment is rejected (this version
// does not implement session rebuild).
func (s *relaySession) acceptSessionInit(af frame.AuthFrame) ([]byte, error) {
	if af.Type != frame.TypeSessionInit {
		return nil, fmt.Errorf("matrixlab: type %d is not a session init", af.Type)
	}
	if err := s.verifyFromPrev(af); err != nil {
		return nil, err
	}
	clientPub, clientNonce, initProof, err := handshake.ParseSessionInit(af.Inner)
	if err != nil {
		return nil, err
	}
	sessionID := s.keys.inFwd.Session
	epoch := s.keys.inFwd.Epoch
	// Key confirmation is end-to-end: the X25519 shared secret proves the init
	// came from the holder of the client private key. A relay that re-MACs a
	// modified init cannot produce this tag.
	shared, err := handshake.SessionSecret(s.exitPriv, clientPub)
	if err != nil {
		return nil, err
	}
	wantInitProof, err := handshake.SessionInitProof(shared, sessionID, epoch, clientPub, clientNonce)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(wantInitProof, initProof) {
		return nil, errors.New("matrixlab: session init key-confirmation proof failed")
	}
	s.mu.Lock()
	sess := s.session
	s.mu.Unlock()
	// Expiry is checked before any session/lastClientPub mutation. An already
	// established session's exact same-init retry remains idempotent (re-sends
	// the original ack); any new establishment after the grant expiry is
	// rejected fail-closed.
	if sess == nil || !sess.establishedNow() {
		if err := s.authorizeNewSession(); err != nil {
			return nil, err
		}
	}
	if sess == nil {
		sess, err = newSessionState(sessionID, epoch)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.session == nil {
			s.session = sess
		} else {
			sess = s.session
		}
		s.mu.Unlock()
	}
	if sess.establishedNow() {
		if !sess.matchInit(clientPub, clientNonce) {
			return nil, errors.New("matrixlab: session already established from a different init")
		}
		exitNonce := sess.exitNonceBytes()
		ackProof, err := handshake.SessionAckProof(shared, sessionID, epoch, clientNonce, exitNonce)
		if err != nil {
			return nil, err
		}
		return handshake.MarshalSessionAck(clientNonce, exitNonce, ackProof)
	}
	exitNonce := make([]byte, handshake.SessionNonceSize)
	if _, err := rand.Read(exitNonce); err != nil {
		return nil, err
	}
	ackProof, err := handshake.SessionAckProof(shared, sessionID, epoch, clientNonce, exitNonce)
	if err != nil {
		return nil, err
	}
	if err := sess.installAsExit(s.exitPriv, clientPub, clientNonce, exitNonce); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.lastClientPub = append([]byte(nil), clientPub...)
	s.mu.Unlock()
	return handshake.MarshalSessionAck(clientNonce, exitNonce, ackProof)
}

// forwardSessionInit re-MACs a session-init for the next link. Entry and middle
// relays remain opaque forwarders: they never derive payload keys and never
// parse the session beyond what is needed to bind the client address at
// position 0.
func (s *relaySession) forwardSessionInit(af frame.AuthFrame, remote *net.UDPAddr) ([]byte, error) {
	if af.Type != frame.TypeSessionInit {
		return nil, fmt.Errorf("matrixlab: type %d is not a session init", af.Type)
	}
	if err := s.verifyFromPrev(af); err != nil {
		return nil, err
	}
	// Entry/middle relays keep no established session state; reject a
	// session-init after either configured Grant's expiry before binding the
	// client address or forwarding it downstream.
	if err := s.authorizeNewSession(); err != nil {
		return nil, err
	}
	_, clientNonce, _, err := handshake.ParseSessionInit(af.Inner)
	if err != nil {
		return nil, err
	}
	// Only the first authenticated init nonce may bind the client address.
	// Replaying the same init must not redirect replies to another source.
	if s.position == 0 {
		s.mu.Lock()
		if s.sessionInitNonce == nil {
			s.sessionInitNonce = append([]byte(nil), clientNonce...)
			if remote != nil {
				s.clientAddr = &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port, Zone: remote.Zone}
			}
		}
		s.mu.Unlock()
	}
	if s.keys.fwdOut == nil {
		return nil, errors.New("matrixlab: no downstream link for session init")
	}
	return frame.EncodeAuth(af.Inner, sessionControlFrameSize, frame.TypeSessionInit, af.Tag, af.Seq, s.keys.fwdOut, s.keys.outFwd)
}

// forwardSessionAck re-MACs a session-ack for the upstream link. Only the exit
// parses the ack payload; entry and middle relays authenticate and forward it.
func (s *relaySession) forwardSessionAck(af frame.AuthFrame) ([]byte, error) {
	if af.Type != frame.TypeSessionAck {
		return nil, fmt.Errorf("matrixlab: type %d is not a session ack", af.Type)
	}
	if err := s.verifyFromNext(af); err != nil {
		return nil, err
	}
	return frame.EncodeAuth(af.Inner, sessionControlFrameSize, frame.TypeSessionAck, af.Tag, af.Seq, s.keys.revOut, s.keys.outRev)
}

// sealReverse allocates the next reverse link sequence and encrypts the
// plaintext with the session reverse key. The sequence is used as the explicit
// AEAD nonce, so the linkmeter sequence and the session nonce can never diverge.
func (s *relaySession) sealReverse(plain []byte, typ byte, tag uint64) (inner []byte, seq uint64, err error) {
	sess := s.sessionNow()
	if sess == nil || !sess.establishedNow() {
		return nil, 0, errSessionNotEstablished
	}
	s.revSeqMu.Lock()
	defer s.revSeqMu.Unlock()
	seq = s.inRevSend.Sent() + 1
	inner, err = sess.sealReverse(plain, typ, seq)
	if err != nil {
		return nil, 0, err
	}
	got, err := s.inRevSend.NextSeq(tag, int64(len(inner)), inner)
	if err != nil {
		return nil, 0, err
	}
	if got != seq {
		return nil, 0, fmt.Errorf("matrixlab: reverse sequence moved during seal: have %d, want %d", got, seq)
	}
	return inner, seq, nil
}

// sessionStatsLine reports the one-time session handshake byte counts. It is
// printed on shutdown next to the L1 receipt status; data/padding/control
// counters are printed separately from relaySession.stats.
func (s *relaySession) sessionStatsLine() string {
	var initFrames, ackFrames, initInner, ackInner, initWire, ackWire int64
	sess := s.sessionNow()
	if sess != nil {
		initFrames, ackFrames, initInner, ackInner, initWire, ackWire = sess.handshakeSnapshot()
	}
	return fmt.Sprintf("session_handshake_frames=%d session_handshake_inner_bytes=%d session_handshake_wire_bytes=%d session_init_frames=%d session_ack_frames=%d",
		initFrames+ackFrames, initInner+ackInner, initWire+ackWire, initFrames, ackFrames)
}
