package onioncircuit

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

const (
	pubSize        = 32
	nonceSize      = 12
	keySize        = 32
	confirmTagSize = 32
	circIDSize     = 16

	// HandshakeReplySize is rEphPub(32) || confirmTag(32).
	HandshakeReplySize = pubSize + confirmTagSize

	initSealKDFInfo = "dvpn-sim/p2-init-seal/v1"
	initSealAADDom  = "dvpn-sim/p2-init-aad/v1"
	ntorTranscript  = "dvpn-sim/p2-ntor-pfs/v1"
	ntorKeysInfo    = "dvpn-sim/p2-ntor-keys/v1"
	ntorConfirmInfo = "dvpn-sim/p2-ntor-confirm/v1"
)

// HopKeys holds the symmetric per-hop session keys derived from an ephemeral
// X25519 + static relay X25519 ntor-style handshake. Both client and relay
// erase their ephemeral private keys immediately after deriving HopKeys,
// giving Perfect Forward Secrecy (PFS).
type HopKeys struct {
	FwdKey     [keySize]byte // Client -> Hop AES-256-GCM key
	RevKey     [keySize]byte // Hop -> Client AES-256-GCM key
	FwdMask    uint64        // XOR mask hiding per-hop monotonic sequence numbers on wire
	RevMask    uint64        // XOR mask hiding per-hop reverse sequence numbers on wire
	ConfirmTag [confirmTagSize]byte
}

// handshakeInitPlain is sealed under the target relay's static X25519 public
// key so intermediate hops cannot inspect the HopTicket or cEphPub and cannot
// hijack downstream sessions.
type handshakeInitPlain struct {
	ClientEphPub []byte               `json:"client_eph_pub"`
	Ticket       *privroute.HopTicket `json:"ticket"`
}

// ClientHandshakeState stores the client's ephemeral private key for one hop
// until the relay's HandshakeReply arrives; Complete() verifies confirmTag,
// derives HopKeys, and wipes the ephemeral key.
type ClientHandshakeState struct {
	hop       uint8
	relayPub  []byte
	token     []byte
	epoch     uint64
	cEphPriv  *ecdh.PrivateKey
	cEphPub   []byte
	completed bool
}

// BuildHandshakeInit creates a sealed HandshakeInit payload addressed solely to
// relayPub, carrying a fresh ephemeral X25519 public key and the AS-signed
// HopTicket. Intermediate relays cannot decrypt it.
func BuildHandshakeInit(relayPub []byte, ticket *privroute.HopTicket) ([]byte, *ClientHandshakeState, error) {
	if len(relayPub) != pubSize {
		return nil, nil, fmt.Errorf("onioncircuit: relay pub must be %d bytes", pubSize)
	}
	if ticket == nil {
		return nil, nil, errors.New("onioncircuit: nil hop ticket")
	}
	if !bytes.Equal(ticket.RelayPub, relayPub) {
		return nil, nil, errors.New("onioncircuit: ticket relay_pub does not match target relay")
	}
	curve := ecdh.X25519()
	targetPub, err := curve.NewPublicKey(relayPub)
	if err != nil {
		return nil, nil, fmt.Errorf("onioncircuit: invalid relay pub: %w", err)
	}
	cEphPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cEphPub := cEphPriv.PublicKey().Bytes()

	// Seal {cEphPub, ticket} under target relay's static X25519 public key
	// using a separate sealing ephemeral key so the outer wrapper leaks nothing.
	sealEph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sealShared, err := sealEph.ECDH(targetPub)
	if err != nil {
		return nil, nil, err
	}
	aad := initSealAAD(relayPub)
	sealKey, err := hkdf.Key(sha256.New, sealShared, aad, initSealKDFInfo, keySize)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(sealKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	plain, err := json.Marshal(&handshakeInitPlain{
		ClientEphPub: cEphPub,
		Ticket:       ticket,
	})
	if err != nil {
		return nil, nil, err
	}
	sealed := make([]byte, 0, pubSize+nonceSize+len(plain)+gcm.Overhead())
	sealed = append(sealed, sealEph.PublicKey().Bytes()...)
	sealed = append(sealed, nonce...)
	sealed = gcm.Seal(sealed, nonce, plain, aad)

	st := &ClientHandshakeState{
		hop:      ticket.Hop,
		relayPub: append([]byte(nil), relayPub...),
		token:    append([]byte(nil), ticket.Token...),
		epoch:    ticket.Epoch,
		cEphPriv: cEphPriv,
		cEphPub:  cEphPub,
	}
	return sealed, st, nil
}

// Complete verifies the relay's 64-byte HandshakeReply, derives the PFS
// HopKeys, and drops the ephemeral private key reference.
func (s *ClientHandshakeState) Complete(reply []byte) (*HopKeys, error) {
	if s == nil || s.completed || s.cEphPriv == nil {
		return nil, errors.New("onioncircuit: handshake state invalid or already completed")
	}
	if len(reply) != HandshakeReplySize {
		return nil, fmt.Errorf("onioncircuit: bad handshake reply length %d, want %d", len(reply), HandshakeReplySize)
	}
	rEphPubBytes := reply[:pubSize]
	gotConfirm := reply[pubSize:]

	curve := ecdh.X25519()
	rEphPub, err := curve.NewPublicKey(rEphPubBytes)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: invalid relay ephemeral pub: %w", err)
	}
	relayStaticPub, err := curve.NewPublicKey(s.relayPub)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: invalid relay static pub: %w", err)
	}
	ssEph, err := s.cEphPriv.ECDH(rEphPub)
	if err != nil {
		return nil, err
	}
	ssAuth, err := s.cEphPriv.ECDH(relayStaticPub)
	if err != nil {
		return nil, err
	}
	keys, err := deriveNtorKeys(ssEph, ssAuth, s.relayPub, s.cEphPub, rEphPubBytes, s.token, s.epoch, s.hop)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(keys.ConfirmTag[:], gotConfirm) != 1 {
		return nil, errors.New("onioncircuit: relay handshake confirmation tag mismatch")
	}
	// Erase ephemeral private key for forward secrecy.
	s.cEphPriv = nil
	s.completed = true
	return keys, nil
}

// AcceptHandshakeInit runs on a relay receiving a sealed HandshakeInit. It:
//  1. Decrypts the sealed envelope using the relay's static X25519 private key.
//  2. Verifies the 2-of-3 AS committee signature, relay binding, and freshness
//     of the embedded HopTicket.
//  3. Rejects replayed tickets via replayGuard.
//  4. Generates a fresh ephemeral X25519 keypair, derives PFS HopKeys, erases
//     the ephemeral key, and returns the verified ticket, HopKeys, and 64-byte
//     HandshakeReply.
func AcceptHandshakeInit(
	relayPriv []byte,
	suite *edwards25519.SuiteEd25519,
	pubDKG *threshold.PublicDKG,
	replayGuard *privroute.TicketReplayGuard,
	sealed []byte,
	now time.Time,
) (*privroute.HopTicket, *HopKeys, []byte, error) {
	if len(sealed) < pubSize+nonceSize+16 {
		return nil, nil, nil, errors.New("onioncircuit: sealed handshake init too short")
	}
	curve := ecdh.X25519()
	staticPriv, err := curve.NewPrivateKey(relayPriv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: invalid relay static priv: %w", err)
	}
	myPub := staticPriv.PublicKey().Bytes()

	sealEphPub, err := curve.NewPublicKey(sealed[:pubSize])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: bad init seal ephemeral pub: %w", err)
	}
	sealShared, err := staticPriv.ECDH(sealEphPub)
	if err != nil {
		return nil, nil, nil, err
	}
	aad := initSealAAD(myPub)
	sealKey, err := hkdf.Key(sha256.New, sealShared, aad, initSealKDFInfo, keySize)
	if err != nil {
		return nil, nil, nil, err
	}
	block, err := aes.NewCipher(sealKey)
	if err != nil {
		return nil, nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}
	nonce := sealed[pubSize : pubSize+nonceSize]
	plain, err := gcm.Open(nil, nonce, sealed[pubSize+nonceSize:], aad)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: decrypt handshake init: %w", err)
	}
	var initMsg handshakeInitPlain
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&initMsg); err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: decode handshake init: %w", err)
	}
	if len(initMsg.ClientEphPub) != pubSize {
		return nil, nil, nil, errors.New("onioncircuit: bad client ephemeral pub length")
	}
	if initMsg.Ticket == nil {
		return nil, nil, nil, errors.New("onioncircuit: missing hop ticket in handshake init")
	}
	if err := initMsg.Ticket.Verify(suite, pubDKG, myPub, now); err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: reject hop ticket: %w", err)
	}
	if replayGuard != nil {
		if err := replayGuard.Accept(initMsg.Ticket, now); err != nil {
			return nil, nil, nil, fmt.Errorf("onioncircuit: %w", err)
		}
	}

	cEphPub, err := curve.NewPublicKey(initMsg.ClientEphPub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: invalid client ephemeral pub: %w", err)
	}
	rEphPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	rEphPubBytes := rEphPriv.PublicKey().Bytes()

	ssEph, err := rEphPriv.ECDH(cEphPub)
	if err != nil {
		return nil, nil, nil, err
	}
	ssAuth, err := staticPriv.ECDH(cEphPub)
	if err != nil {
		return nil, nil, nil, err
	}
	keys, err := deriveNtorKeys(ssEph, ssAuth, myPub, initMsg.ClientEphPub, rEphPubBytes, initMsg.Ticket.Token, initMsg.Ticket.Epoch, initMsg.Ticket.Hop)
	if err != nil {
		return nil, nil, nil, err
	}

	reply := make([]byte, HandshakeReplySize)
	copy(reply[:pubSize], rEphPubBytes)
	copy(reply[pubSize:], keys.ConfirmTag[:])
	return initMsg.Ticket, keys, reply, nil
}

func initSealAAD(relayPub []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(initSealAADDom))
	_, _ = h.Write(relayPub)
	return h.Sum(nil)
}

func deriveNtorKeys(ssEph, ssAuth, relayPub, cEphPub, rEphPub, token []byte, epoch uint64, hop uint8) (*HopKeys, error) {
	ikm := make([]byte, 0, len(ssEph)+len(ssAuth))
	ikm = append(ikm, ssEph...)
	ikm = append(ikm, ssAuth...)

	h := sha256.New()
	_, _ = h.Write([]byte(ntorTranscript))
	_, _ = h.Write(relayPub)
	_, _ = h.Write(cEphPub)
	_, _ = h.Write(rEphPub)
	_, _ = h.Write(token)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], epoch)
	_, _ = h.Write(ep[:])
	_, _ = h.Write([]byte{hop})
	salt := h.Sum(nil)

	// Derive 32 (fwdKey) + 32 (revKey) + 8 (fwdMask) + 8 (revMask) = 80 bytes.
	mat, err := hkdf.Key(sha256.New, ikm, salt, ntorKeysInfo, 80)
	if err != nil {
		return nil, err
	}
	confirm, err := hkdf.Key(sha256.New, ikm, salt, ntorConfirmInfo, confirmTagSize)
	if err != nil {
		return nil, err
	}
	var out HopKeys
	copy(out.FwdKey[:], mat[0:32])
	copy(out.RevKey[:], mat[32:64])
	out.FwdMask = binary.BigEndian.Uint64(mat[64:72])
	out.RevMask = binary.BigEndian.Uint64(mat[72:80])
	copy(out.ConfirmTag[:], confirm)
	return &out, nil
}
