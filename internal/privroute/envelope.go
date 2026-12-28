package privroute

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

const (
	// ClientRouteBundleFormat identifies the decrypted per-client 3-hop bundle.
	ClientRouteBundleFormat = "dvpn-sim/client-route-bundle/v1"

	// EncryptedRouteEnvelopeFormat identifies the encrypted envelope delivered
	// via DHT or HTTP. No plaintext ClientPub or relay path appears in it.
	EncryptedRouteEnvelopeFormat = "dvpn-sim/encrypted-route-envelope/v1"

	routeLookupTagDomain = "dvpn-sim/privroute/lookup-tag/v1"
	routeEnvelopeKDFInfo = "dvpn-sim/privroute/envelope-aead/v1"
	routeEnvelopeAADDom  = "dvpn-sim/privroute/envelope-aad/v1"

	envelopePubSize   = 32
	envelopeNonceSize = 12
	envelopeKeySize   = 32
)

// HopEndpoint is the routing contact info for one hop inside ClientRouteBundle.
type HopEndpoint struct {
	Pub        []byte `json:"pub"`
	ReceiptPub []byte `json:"receipt_pub,omitempty"`
	Addr       string `json:"addr"`
	Gateway    string `json:"gateway,omitempty"`
	AS         string `json:"as"`
}

// ClientRouteBundle is the private 3-hop route assignment delivered exclusively
// to the assigned client inside an EncryptedRouteEnvelope. It is never
// published in plaintext to the DHT or to relays.
type ClientRouteBundle struct {
	Format    string         `json:"format"`
	Epoch     uint64         `json:"epoch"`
	DKGHash   string         `json:"dkg_hash"`
	IssuedAt  int64          `json:"issued_at"`
	ExpiresAt int64          `json:"expires_at"`
	Hops      [3]HopEndpoint `json:"hops"`
	Tickets   [3]*HopTicket  `json:"tickets"`
}

// EncryptedRouteEnvelope carries an authenticated ciphertext of
// ClientRouteBundle encrypted to the client's anonymous X25519 public key.
// LookupTag is a blinded tag derived from (dkg_hash, epoch, clientPub) so even
// the DHT key does not expose raw ClientPub.
type EncryptedRouteEnvelope struct {
	Format     string `json:"format"`
	Epoch      uint64 `json:"epoch"`
	DKGHash    string `json:"dkg_hash"`
	LookupTag  string `json:"lookup_tag"`
	Ciphertext []byte `json:"ciphertext"`
}

// DHTRouteKey returns the blinded DHT key for an encrypted client route envelope.
func DHTRouteKey(lookupTag string) string {
	return "route:" + strings.ToLower(strings.TrimSpace(lookupTag))
}

// LookupTag computes the blinded 32-byte hex lookup tag for one client in one
// (dkg_hash, epoch).
func LookupTag(dkgHash string, epoch uint64, clientPub []byte) (string, error) {
	if len(clientPub) != threshold.PublicKeyLen {
		return "", fmt.Errorf("privroute: client pub must be %d bytes", threshold.PublicKeyLen)
	}
	if epoch == 0 {
		return "", errors.New("privroute: epoch must be positive")
	}
	dh := strings.ToLower(strings.TrimSpace(dkgHash))
	if _, err := hex.DecodeString(dh); err != nil || len(dh) != sha256.Size*2 {
		return "", errors.New("privroute: invalid dkg_hash")
	}
	h := sha256.New()
	writeLP(h, []byte(routeLookupTagDomain))
	writeLP(h, []byte(dh))
	writeU64(h, epoch)
	writeLP(h, clientPub)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func envelopeAAD(format string, epoch uint64, dkgHash, lookupTag string) []byte {
	h := sha256.New()
	writeLP(h, []byte(routeEnvelopeAADDom))
	writeLP(h, []byte(format))
	writeU64(h, epoch)
	writeLP(h, []byte(strings.ToLower(strings.TrimSpace(dkgHash))))
	writeLP(h, []byte(strings.ToLower(strings.TrimSpace(lookupTag))))
	return h.Sum(nil)
}

// Validate checks internal consistency of a ClientRouteBundle: 3 distinct
// relays, 3 distinct ASes, properly chained tickets 0 -> 1 -> 2 -> exit, and
// 3 pairwise distinct hop tokens.
func (b *ClientRouteBundle) Validate() error {
	if b == nil {
		return errors.New("privroute: nil client route bundle")
	}
	if b.Format != ClientRouteBundleFormat {
		return fmt.Errorf("privroute: unsupported bundle format %q", b.Format)
	}
	if b.Epoch == 0 {
		return errors.New("privroute: bundle epoch must be positive")
	}
	if b.IssuedAt <= 0 || b.ExpiresAt <= b.IssuedAt {
		return errors.New("privroute: invalid bundle validity window")
	}
	seenPub := make(map[string]bool, 3)
	seenAS := make(map[string]bool, 3)
	seenTok := make(map[string]bool, 3)
	for i := 0; i < 3; i++ {
		hop := b.Hops[i]
		if len(hop.Pub) != threshold.PublicKeyLen {
			return fmt.Errorf("privroute: hop %d pub must be %d bytes", i, threshold.PublicKeyLen)
		}
		if strings.TrimSpace(hop.Addr) == "" || strings.TrimSpace(hop.AS) == "" {
			return fmt.Errorf("privroute: hop %d missing addr or AS", i)
		}
		if seenPub[string(hop.Pub)] {
			return fmt.Errorf("privroute: duplicate relay pub in route at hop %d", i)
		}
		seenPub[string(hop.Pub)] = true
		if seenAS[hop.AS] {
			return fmt.Errorf("privroute: duplicate AS %q in route at hop %d", hop.AS, i)
		}
		seenAS[hop.AS] = true

		tk := b.Tickets[i]
		if tk == nil {
			return fmt.Errorf("privroute: missing ticket for hop %d", i)
		}
		if err := tk.ValidateUnsigned(); err != nil {
			return fmt.Errorf("privroute: hop %d ticket: %w", i, err)
		}
		if tk.Hop != uint8(i) {
			return fmt.Errorf("privroute: ticket[%d] has hop=%d", i, tk.Hop)
		}
		if tk.Epoch != b.Epoch || !strings.EqualFold(tk.DKGHash, b.DKGHash) {
			return fmt.Errorf("privroute: ticket[%d] epoch/dkg_hash mismatch", i)
		}
		if !bytes.Equal(tk.RelayPub, hop.Pub) {
			return fmt.Errorf("privroute: ticket[%d] relay_pub does not match hop %d", i, i)
		}
		if seenTok[string(tk.Token)] {
			return fmt.Errorf("privroute: duplicate hop token across hops at hop %d", i)
		}
		seenTok[string(tk.Token)] = true
	}
	// Verify hop chaining: 0 -> 1, 1 -> 2, 2 -> internet.
	if !bytes.Equal(b.Tickets[0].NextPub, b.Hops[1].Pub) || b.Tickets[0].NextAddr != b.Hops[1].Addr {
		return errors.New("privroute: ticket[0] next hop does not match hop 1")
	}
	if !bytes.Equal(b.Tickets[1].NextPub, b.Hops[2].Pub) || b.Tickets[1].NextAddr != b.Hops[2].Addr {
		return errors.New("privroute: ticket[1] next hop does not match hop 2")
	}
	return nil
}

// SealRoute encrypts bundle exclusively to clientPub using ephemeral X25519
// ECDH + AES-256-GCM with header-bound AAD.
func SealRoute(clientPub []byte, bundle *ClientRouteBundle) (*EncryptedRouteEnvelope, error) {
	return sealRouteAt(clientPub, bundle, 0)
}

func sealRouteAt(clientPub []byte, bundle *ClientRouteBundle, slot int) (*EncryptedRouteEnvelope, error) {
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	tag, err := LookupTagForSlot(bundle.DKGHash, bundle.Epoch, clientPub, slot)
	if err != nil {
		return nil, err
	}
	curve := ecdh.X25519()
	recipient, err := curve.NewPublicKey(clientPub)
	if err != nil {
		return nil, fmt.Errorf("privroute: invalid client X25519 pub: %w", err)
	}
	eph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(recipient)
	if err != nil {
		return nil, err
	}
	dkgHash := strings.ToLower(strings.TrimSpace(bundle.DKGHash))
	aad := envelopeAAD(EncryptedRouteEnvelopeFormat, bundle.Epoch, dkgHash, tag)
	key, err := hkdf.Key(sha256.New, shared, aad, routeEnvelopeKDFInfo, envelopeKeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, envelopeNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	ct := make([]byte, 0, envelopePubSize+envelopeNonceSize+len(plain)+gcm.Overhead())
	ct = append(ct, eph.PublicKey().Bytes()...)
	ct = append(ct, nonce...)
	ct = gcm.Seal(ct, nonce, plain, aad)
	return &EncryptedRouteEnvelope{
		Format:     EncryptedRouteEnvelopeFormat,
		Epoch:      bundle.Epoch,
		DKGHash:    dkgHash,
		LookupTag:  tag,
		Ciphertext: ct,
	}, nil
}

// OpenRoute decrypts env with clientPriv and verifies every cryptographic
// invariant: lookup-tag binding, AEAD authenticity, all three AS committee
// hop-ticket signatures, clock freshness, and (when dir != nil) exact
// membership in the committee-signed RelayDirectory.
func OpenRoute(
	clientPriv []byte,
	env *EncryptedRouteEnvelope,
	suite *edwards25519.SuiteEd25519,
	pubDKG *threshold.PublicDKG,
	dir *RelayDirectory,
	now time.Time,
) (*ClientRouteBundle, error) {
	return openRouteAt(clientPriv, env, suite, pubDKG, dir, now, 0)
}

func openRouteAt(clientPriv []byte, env *EncryptedRouteEnvelope, suite *edwards25519.SuiteEd25519, pubDKG *threshold.PublicDKG, dir *RelayDirectory, now time.Time, slot int) (*ClientRouteBundle, error) {
	if env == nil {
		return nil, errors.New("privroute: nil encrypted route envelope")
	}
	if env.Format != EncryptedRouteEnvelopeFormat {
		return nil, fmt.Errorf("privroute: unsupported envelope format %q", env.Format)
	}
	if len(env.Ciphertext) < envelopePubSize+envelopeNonceSize+16 {
		return nil, errors.New("privroute: ciphertext too short")
	}
	curve := ecdh.X25519()
	privKey, err := curve.NewPrivateKey(clientPriv)
	if err != nil {
		return nil, fmt.Errorf("privroute: invalid client X25519 priv: %w", err)
	}
	clientPub := privKey.PublicKey().Bytes()
	wantTag, err := LookupTagForSlot(env.DKGHash, env.Epoch, clientPub, slot)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(env.LookupTag, wantTag) {
		return nil, errors.New("privroute: envelope lookup_tag does not match this client")
	}
	ephPub, err := curve.NewPublicKey(env.Ciphertext[:envelopePubSize])
	if err != nil {
		return nil, fmt.Errorf("privroute: envelope ephemeral pub: %w", err)
	}
	shared, err := privKey.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	dkgHash := strings.ToLower(strings.TrimSpace(env.DKGHash))
	aad := envelopeAAD(env.Format, env.Epoch, dkgHash, wantTag)
	key, err := hkdf.Key(sha256.New, shared, aad, routeEnvelopeKDFInfo, envelopeKeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := env.Ciphertext[envelopePubSize : envelopePubSize+envelopeNonceSize]
	plain, err := gcm.Open(nil, nonce, env.Ciphertext[envelopePubSize+envelopeNonceSize:], aad)
	if err != nil {
		return nil, fmt.Errorf("privroute: decrypt route envelope: %w", err)
	}
	var bundle ClientRouteBundle
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return nil, fmt.Errorf("privroute: decode route bundle: %w", err)
	}
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	if bundle.Epoch != env.Epoch || !strings.EqualFold(bundle.DKGHash, env.DKGHash) {
		return nil, errors.New("privroute: bundle epoch/dkg_hash does not match envelope")
	}
	if !now.IsZero() {
		ts := now.Unix()
		if ts < bundle.IssuedAt || ts > bundle.ExpiresAt {
			return nil, fmt.Errorf("privroute: route bundle expired or not yet valid at %d", ts)
		}
	}
	if dir != nil {
		if err := dir.Verify(suite, pubDKG, now); err != nil {
			return nil, fmt.Errorf("privroute: directory verify: %w", err)
		}
		if dir.Epoch != bundle.Epoch {
			return nil, fmt.Errorf("privroute: directory epoch %d != bundle epoch %d", dir.Epoch, bundle.Epoch)
		}
	}
	for i := 0; i < 3; i++ {
		if err := bundle.Tickets[i].Verify(suite, pubDKG, bundle.Hops[i].Pub, now); err != nil {
			return nil, fmt.Errorf("privroute: verify ticket[%d]: %w", i, err)
		}
		if dir != nil {
			desc, ok := dir.Lookup(bundle.Hops[i].Pub)
			if !ok {
				return nil, fmt.Errorf("privroute: hop %d relay is not in signed directory", i)
			}
			if desc.Addr != bundle.Hops[i].Addr || desc.AS != bundle.Hops[i].AS || !bytes.Equal(desc.ReceiptPub, bundle.Hops[i].ReceiptPub) {
				return nil, fmt.Errorf("privroute: hop %d metadata does not match signed directory", i)
			}
		}
	}
	return &bundle, nil
}
