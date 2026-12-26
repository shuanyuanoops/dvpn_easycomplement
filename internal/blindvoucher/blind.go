package blindvoucher

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	// RFC9474Variant names the exact RFC 9474 §5.2 RSABSSA variant implemented by
	// this package:
	//   - Hash:      SHA-384 (hLen = 48)
	//   - MGF:       MGF1-SHA384
	//   - SaltLen:   48 bytes (hLen)
	//   - Prepare:   Identity (Prepare(m) = m, i.e. RSABSSA-SHA384-PSS-Deterministic)
	//   - Entropy:   Every voucher TokenInput = salt(16B) || redeemPub(32B) carries
	//                48 bytes of fresh per-voucher cryptographic randomness.
	RFC9474Variant = "RSABSSA-SHA384-PSS-Deterministic"

	// RSAKeyBits is the modulus size for RFC 9474 RSABSSA-SHA384-PSS-Deterministic.
	RSAKeyBits  = 2048
	RSAByteSize = RSAKeyBits / 8 // 256 bytes
	pssSaltLen  = 48             // SHA-384 digest length (RFC 9474 §4.1)

	KeyStatusActive  = "ACTIVE"
	KeyStatusRetired = "RETIRED" // cannot mint new vouchers; existing valid vouchers may still redeem
	KeyStatusRevoked = "REVOKED" // emergency compromise: rejects BOTH minting and redemption

	nullifierDomain  = "dvpn-sim/scheme-a/voucher-nullifier/v1"
	redeemAuthDomain = "dvpn-sim/scheme-a/redeem-auth/v1"
	refundAuthDomain = "dvpn-sim/scheme-a/refund-auth/v1"

	orderBinaryVersion byte = 1
	// Binary layout for FundedVoucherOrder (fixed 498 bytes, fits in 1200B onion cells):
	//   [1B ver][16B keyID][8B denom][8B voucherExp][16B salt][32B redeemPub][256B rsaSig]
	//   [8B epoch][1B dir][8B maxBytes][8B price][8B grantExp][32B nodePub][32B peerPub][64B redeemSig]
	OrderBinarySize = 1 + 16 + 8 + 8 + 16 + 32 + RSAByteSize + 8 + 1 + 8 + 8 + 8 + 32 + 32 + 64
)

var (
	bigOne = big.NewInt(1)

	ErrInvalidKeySet      = errors.New("blindvoucher: invalid issuer keyset")
	ErrKeySetNotActive    = errors.New("blindvoucher: issuer keyset is not active for minting")
	ErrKeySetRevoked      = errors.New("blindvoucher: issuer keyset is revoked")
	ErrVoucherExpired     = errors.New("blindvoucher: blind voucher expired")
	ErrInvalidBlindInput  = errors.New("blindvoucher: invalid blinded message input")
	ErrInvalidSignature   = errors.New("blindvoucher: invalid blind voucher signature")
	ErrInvalidRedeemAuth  = errors.New("blindvoucher: invalid redeem authorization")
	ErrInvalidRefundAuth  = errors.New("blindvoucher: invalid refund authorization")
	ErrFaultyBlindSigning = errors.New("blindvoucher: RSA blind signature verification self-check failed")
)

// PublicKeySet is the publicly verifiable, fixed-denomination Issuer RSA keyset.
// Using one keyset per (KeyID, Denomination, Expiry) guarantees uniform anonymity
// sets and allows public verification of denomination + expiry without revealing
// any link to the buyer's deposit account.
type PublicKeySet struct {
	KeyID        string `json:"key_id"`       // 16-byte lowercase hex
	Denomination uint64 `json:"denomination"` // fixed monetary value per voucher
	NotBefore    int64  `json:"not_before"`   // Unix seconds
	ExpiresAt    int64  `json:"expires_at"`   // Unix seconds
	Status       string `json:"status"`       // ACTIVE, RETIRED, or REVOKED
	PubDER       []byte `json:"pub_der"`      // PKCS#1/PKIX DER-encoded 2048-bit RSA public key
}

// ParseRSAPublicKey parses and validates the 2048-bit RSA public key in ks.
func (ks *PublicKeySet) ParseRSAPublicKey() (*rsa.PublicKey, error) {
	if ks == nil || len(ks.PubDER) == 0 {
		return nil, ErrInvalidKeySet
	}
	pubAny, err := x509.ParsePKIXPublicKey(ks.PubDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeySet, err)
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok || pub.N == nil || pub.N.BitLen() != RSAKeyBits || pub.E < 3 {
		return nil, fmt.Errorf("%w: require %d-bit RSA public key", ErrInvalidKeySet, RSAKeyBits)
	}
	return pub, nil
}

// Validate checks structural fields and public key validity.
func (ks *PublicKeySet) Validate() error {
	if ks == nil {
		return ErrInvalidKeySet
	}
	kid, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(ks.KeyID)))
	if err != nil || len(kid) != 16 {
		return fmt.Errorf("%w: key_id must be 16-byte hex", ErrInvalidKeySet)
	}
	if ks.Denomination == 0 {
		return fmt.Errorf("%w: denomination must be positive", ErrInvalidKeySet)
	}
	if ks.NotBefore <= 0 || ks.ExpiresAt <= ks.NotBefore {
		return fmt.Errorf("%w: invalid validity window", ErrInvalidKeySet)
	}
	switch ks.Status {
	case KeyStatusActive, KeyStatusRetired, KeyStatusRevoked:
	default:
		return fmt.Errorf("%w: unknown status %q", ErrInvalidKeySet, ks.Status)
	}
	_, err = ks.ParseRSAPublicKey()
	return err
}

// Clone returns a deep copy of ks.
func (ks *PublicKeySet) Clone() *PublicKeySet {
	if ks == nil {
		return nil
	}
	cp := *ks
	cp.PubDER = append([]byte(nil), ks.PubDER...)
	return &cp
}

// IssuerKeySet holds both public metadata and the private 2048-bit RSA signing key.
type IssuerKeySet struct {
	Public  PublicKeySet `json:"public"`
	PrivDER []byte       `json:"priv_der,omitempty"` // PKCS#1 DER-encoded RSA private key (omitted when stored in external KeyStore)
}

// GenerateIssuerKeySet creates a fresh 2048-bit RSA keyset for fixed denomination
// blind voucher issuance.
func GenerateIssuerKeySet(denomination uint64, notBefore, expiresAt time.Time) (*IssuerKeySet, error) {
	if denomination == 0 {
		return nil, fmt.Errorf("%w: denomination must be positive", ErrInvalidKeySet)
	}
	if !expiresAt.After(notBefore) {
		return nil, fmt.Errorf("%w: expires_at must be after not_before", ErrInvalidKeySet)
	}
	priv, err := rsa.GenerateKey(rand.Reader, RSAKeyBits)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	var kid [16]byte
	if _, err := rand.Read(kid[:]); err != nil {
		return nil, err
	}
	return &IssuerKeySet{
		Public: PublicKeySet{
			KeyID:        hex.EncodeToString(kid[:]),
			Denomination: denomination,
			NotBefore:    notBefore.UTC().Unix(),
			ExpiresAt:    expiresAt.UTC().Unix(),
			Status:       KeyStatusActive,
			PubDER:       pubDER,
		},
		PrivDER: x509.MarshalPKCS1PrivateKey(priv),
	}, nil
}

// ParseRSAPrivateKey parses and validates the 2048-bit RSA private key.
func (ks *IssuerKeySet) ParseRSAPrivateKey() (*rsa.PrivateKey, error) {
	if ks == nil || len(ks.PrivDER) == 0 {
		return nil, ErrInvalidKeySet
	}
	priv, err := x509.ParsePKCS1PrivateKey(ks.PrivDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeySet, err)
	}
	if priv.N == nil || priv.N.BitLen() != RSAKeyBits {
		return nil, fmt.Errorf("%w: require %d-bit RSA private key", ErrInvalidKeySet, RSAKeyBits)
	}
	priv.Precompute()
	return priv, nil
}

// BlindingState holds client-local secrets between PrepareAndBlind and Finalize.
// NEVER sent to the Issuer or Escrow!
type BlindingState struct {
	KeyID        string
	Denomination uint64
	ExpiresAt    int64
	Salt         [16]byte
	RedeemPriv   ed25519.PrivateKey
	RedeemPub    ed25519.PublicKey
	rInv         *big.Int
}

// TokenInput returns the canonical 48-byte message signed under RSA-PSS:
// salt(16B) || redeemPub(32B). Because redeemPub is committed inside the
// blind-signed token, only the client holding redeemPriv can authorize
// Grant redemption or post-expiry refund (preventing relay bearer theft).
func TokenInput(salt []byte, redeemPub []byte) ([]byte, error) {
	if len(salt) != 16 {
		return nil, errors.New("blindvoucher: salt must be 16 bytes")
	}
	if len(redeemPub) != ed25519.PublicKeySize {
		return nil, errors.New("blindvoucher: redeem_pub must be 32-byte Ed25519 key")
	}
	out := make([]byte, 48)
	copy(out[:16], salt)
	copy(out[16:], redeemPub)
	return out, nil
}

// ComputeNullifier returns the unique deterministic 32-byte hex nullifier for a
// voucher. Because the Issuer never learns salt or redeemPub during blind
// signing, the Issuer cannot precompute Nullifier or link minting to redemption.
func ComputeNullifier(keyID string, salt, redeemPub []byte) (string, error) {
	kidRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(keyID)))
	if err != nil || len(kidRaw) != 16 {
		return "", errors.New("blindvoucher: invalid key_id for nullifier")
	}
	ti, err := TokenInput(salt, redeemPub)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	writeLP(h, []byte(nullifierDomain))
	writeLP(h, kidRaw)
	writeLP(h, ti)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// BlindVoucher is an unblinded, publicly verifiable prepaid value voucher.
type BlindVoucher struct {
	KeyID        string `json:"key_id"`
	Denomination uint64 `json:"denomination"`
	ExpiresAt    int64  `json:"expires_at"`
	Salt         []byte `json:"salt"`       // 16B random salt
	RedeemPub    []byte `json:"redeem_pub"` // 32B ephemeral Ed25519 key committed inside blind signature
	Signature    []byte `json:"signature"`  // 256B RSABSSA-SHA384-PSS signature
	Nullifier    string `json:"nullifier"`  // 32B lowercase hex unique double-spend tag
}

// Verify checks structural validity, Nullifier derivation, expiry, and the
// RFC 9474 RSABSSA-SHA384-PSS signature using Go stdlib rsa.VerifyPSS.
func (v *BlindVoucher) Verify(ks *PublicKeySet, now time.Time) error {
	if v == nil {
		return ErrInvalidSignature
	}
	if err := ks.Validate(); err != nil {
		return err
	}
	if ks.Status == KeyStatusRevoked {
		return ErrKeySetRevoked
	}
	if !strings.EqualFold(strings.TrimSpace(v.KeyID), strings.TrimSpace(ks.KeyID)) {
		return fmt.Errorf("%w: voucher key_id mismatch", ErrInvalidSignature)
	}
	if v.Denomination != ks.Denomination || v.ExpiresAt != ks.ExpiresAt {
		return fmt.Errorf("%w: voucher metadata does not match keyset", ErrInvalidSignature)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Unix() > ks.ExpiresAt {
		return ErrVoucherExpired
	}
	if len(v.Signature) != RSAByteSize {
		return fmt.Errorf("%w: signature length %d != %d", ErrInvalidSignature, len(v.Signature), RSAByteSize)
	}
	wantNull, err := ComputeNullifier(v.KeyID, v.Salt, v.RedeemPub)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(v.Nullifier), wantNull) {
		return fmt.Errorf("%w: nullifier mismatch", ErrInvalidSignature)
	}
	ti, err := TokenInput(v.Salt, v.RedeemPub)
	if err != nil {
		return err
	}
	pub, err := ks.ParseRSAPublicKey()
	if err != nil {
		return err
	}
	digest := sha512.Sum384(ti)
	opts := &rsa.PSSOptions{SaltLength: pssSaltLen, Hash: crypto.SHA384}
	if err := rsa.VerifyPSS(pub, crypto.SHA384, digest[:], v.Signature, opts); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return nil
}

// Clone returns a deep copy of v.
func (v *BlindVoucher) Clone() *BlindVoucher {
	if v == nil {
		return nil
	}
	cp := *v
	cp.Salt = append([]byte(nil), v.Salt...)
	cp.RedeemPub = append([]byte(nil), v.RedeemPub...)
	cp.Signature = append([]byte(nil), v.Signature...)
	return &cp
}

// PrepareAndBlind generates a fresh per-voucher salt + ephemeral Ed25519
// (redeemPub, redeemPriv), encodes TokenInput with RFC 8017 EMSA-PSS-ENCODE
// (SHA-384, 48B salt), and blinds it with uniform random r coprime to N.
// Returns the 256-byte blindedMsg to send to the Issuer and the client-local BlindingState.
func PrepareAndBlind(ks *PublicKeySet) (blindedMsg []byte, state *BlindingState, err error) {
	return prepareSalt(ks, nil)
}

func prepareSalt(ks *PublicKeySet, bind func([]byte) [16]byte) ([]byte, *BlindingState, error) {
	if err := ks.Validate(); err != nil {
		return nil, nil, err
	}
	pub, err := ks.ParseRSAPublicKey()
	if err != nil {
		return nil, nil, err
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, nil, err
	}
	rPub, rPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if bind != nil {
		salt = bind(rPub)
	}
	ti, err := TokenInput(salt[:], rPub)
	if err != nil {
		return nil, nil, err
	}

	modBits := pub.N.BitLen()
	em, err := emsaPSSEncodeSHA384(ti, modBits-1)
	if err != nil {
		return nil, nil, err
	}
	m := new(big.Int).SetBytes(em)
	gcd := new(big.Int)
	if gcd.GCD(nil, nil, m, pub.N).Cmp(bigOne) != 0 {
		return nil, nil, ErrInvalidBlindInput
	}

	// Sample uniform random r in [1, N-1] with gcd(r, N) == 1.
	var r, rInv *big.Int
	for {
		r, err = rand.Int(rand.Reader, pub.N)
		if err != nil {
			return nil, nil, err
		}
		if r.Sign() == 0 {
			continue
		}
		rInv = new(big.Int).ModInverse(r, pub.N)
		if rInv != nil {
			break
		}
	}

	// blinded = (m * r^e) mod N
	eBig := big.NewInt(int64(pub.E))
	rPowE := new(big.Int).Exp(r, eBig, pub.N)
	blinded := new(big.Int).Mul(m, rPowE)
	blinded.Mod(blinded, pub.N)

	blindedBytes := make([]byte, RSAByteSize)
	blinded.FillBytes(blindedBytes)

	return blindedBytes, &BlindingState{
		KeyID:        strings.ToLower(strings.TrimSpace(ks.KeyID)),
		Denomination: ks.Denomination,
		ExpiresAt:    ks.ExpiresAt,
		Salt:         salt,
		RedeemPriv:   rPriv,
		RedeemPub:    rPub,
		rInv:         rInv,
	}, nil
}

// BlindSign performs the Issuer-side RFC 9474 RSA blind signature with input
// validation, RSA scalar blinding against timing leaks, and a fault-injection
// check verifying s'^e mod N == x.
func BlindSign(priv *rsa.PrivateKey, blindedMsg []byte) ([]byte, error) {
	if priv == nil || priv.N == nil || priv.N.BitLen() != RSAKeyBits {
		return nil, ErrInvalidKeySet
	}
	if len(blindedMsg) != RSAByteSize {
		return nil, fmt.Errorf("%w: length %d != %d", ErrInvalidBlindInput, len(blindedMsg), RSAByteSize)
	}
	x := new(big.Int).SetBytes(blindedMsg)
	if x.Sign() <= 0 || x.Cmp(priv.N) >= 0 {
		return nil, ErrInvalidBlindInput
	}
	gcd := new(big.Int)
	if gcd.GCD(nil, nil, x, priv.N).Cmp(bigOne) != 0 {
		return nil, ErrInvalidBlindInput
	}

	// Multiplicative timing blinding: pick random b coprime to N, compute
	// ((x * b^e)^d * b^-1) mod N.
	var b, bInv *big.Int
	var err error
	for {
		b, err = rand.Int(rand.Reader, priv.N)
		if err != nil {
			return nil, err
		}
		if b.Sign() == 0 {
			continue
		}
		bInv = new(big.Int).ModInverse(b, priv.N)
		if bInv != nil {
			break
		}
	}
	eBig := big.NewInt(int64(priv.E))
	bPowE := new(big.Int).Exp(b, eBig, priv.N)
	xb := new(big.Int).Mul(x, bPowE)
	xb.Mod(xb, priv.N)

	// Private exponentiation using CRT when available.
	var sb *big.Int
	if priv.Precomputed.Dp != nil && len(priv.Primes) == 2 {
		p, q := priv.Primes[0], priv.Primes[1]
		m1 := new(big.Int).Exp(new(big.Int).Mod(xb, p), priv.Precomputed.Dp, p)
		m2 := new(big.Int).Exp(new(big.Int).Mod(xb, q), priv.Precomputed.Dq, q)
		h := new(big.Int).Sub(m1, m2)
		if h.Sign() < 0 {
			h.Add(h, p)
		}
		h.Mul(h, priv.Precomputed.Qinv)
		h.Mod(h, p)
		sb = new(big.Int).Mul(h, q)
		sb.Add(sb, m2)
		sb.Mod(sb, priv.N)
	} else {
		sb = new(big.Int).Exp(xb, priv.D, priv.N)
	}

	s := new(big.Int).Mul(sb, bInv)
	s.Mod(s, priv.N)

	// RFC 9474 §4.3.2 self-verification against Bellcore/CRT fault attacks.
	check := new(big.Int).Exp(s, eBig, priv.N)
	if check.Cmp(x) != 0 {
		return nil, ErrFaultyBlindSigning
	}

	out := make([]byte, RSAByteSize)
	s.FillBytes(out)
	return out, nil
}

// Finalize unblinds blindSig using state.rInv, derives the voucher Nullifier,
// and verifies the resulting RSABSSA-SHA384-PSS signature with rsa.VerifyPSS.
func Finalize(ks *PublicKeySet, state *BlindingState, blindSig []byte, now time.Time) (*BlindVoucher, error) {
	if state == nil || state.rInv == nil {
		return nil, errors.New("blindvoucher: nil blinding state")
	}
	if len(blindSig) != RSAByteSize {
		return nil, fmt.Errorf("%w: blind signature length %d != %d", ErrInvalidSignature, len(blindSig), RSAByteSize)
	}
	pub, err := ks.ParseRSAPublicKey()
	if err != nil {
		return nil, err
	}
	z := new(big.Int).SetBytes(blindSig)
	if z.Sign() <= 0 || z.Cmp(pub.N) >= 0 {
		return nil, ErrInvalidSignature
	}
	s := new(big.Int).Mul(z, state.rInv)
	s.Mod(s, pub.N)

	sigBytes := make([]byte, RSAByteSize)
	s.FillBytes(sigBytes)

	nullifier, err := ComputeNullifier(state.KeyID, state.Salt[:], state.RedeemPub)
	if err != nil {
		return nil, err
	}
	v := &BlindVoucher{
		KeyID:        state.KeyID,
		Denomination: state.Denomination,
		ExpiresAt:    state.ExpiresAt,
		Salt:         append([]byte(nil), state.Salt[:]...),
		RedeemPub:    append([]byte(nil), state.RedeemPub...),
		Signature:    sigBytes,
		Nullifier:    nullifier,
	}
	if err := v.Verify(ks, now); err != nil {
		return nil, err
	}
	return v, nil
}

// RedeemAuthorization is signed by the client's per-voucher redeemPriv to lock
// the exact target (Epoch, Direction, NodePub, PeerPub, MaxBytes, PricePerByte)
// when redeeming a BlindVoucher for an Escrow-backed LinkGrant.
// This prevents an intermediate relay from stealing or diverting a bearer voucher.
type RedeemAuthorization struct {
	Nullifier    string `json:"nullifier"`
	Epoch        uint64 `json:"epoch"`
	Direction    string `json:"direction"`
	NodePub      []byte `json:"node_pub"`
	PeerPub      []byte `json:"peer_pub"`
	MaxBytes     uint64 `json:"max_bytes"`
	PricePerByte uint64 `json:"price_per_byte"`
	ExpiresAt    int64  `json:"expires_at"`
	Sig          []byte `json:"sig"`
}

func (ra *RedeemAuthorization) digest() ([]byte, error) {
	if ra == nil {
		return nil, ErrInvalidRedeemAuth
	}
	nullRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(ra.Nullifier)))
	if err != nil || len(nullRaw) != 32 {
		return nil, fmt.Errorf("%w: bad nullifier", ErrInvalidRedeemAuth)
	}
	if ra.Epoch == 0 || (ra.Direction != "FORWARD" && ra.Direction != "REVERSE") {
		return nil, fmt.Errorf("%w: bad epoch or direction", ErrInvalidRedeemAuth)
	}
	if len(ra.NodePub) != ed25519.PublicKeySize || len(ra.PeerPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: bad node/peer keys", ErrInvalidRedeemAuth)
	}
	if bytes.Equal(ra.NodePub, ra.PeerPub) {
		return nil, fmt.Errorf("%w: node_pub and peer_pub must be distinct", ErrInvalidRedeemAuth)
	}
	if ra.MaxBytes == 0 || ra.PricePerByte == 0 || ra.ExpiresAt <= 0 {
		return nil, fmt.Errorf("%w: bad max_bytes, price, or expiry", ErrInvalidRedeemAuth)
	}
	h := sha256.New()
	writeLP(h, []byte(redeemAuthDomain))
	writeLP(h, nullRaw)
	writeU64(h, ra.Epoch)
	writeLP(h, []byte(ra.Direction))
	writeLP(h, ra.NodePub)
	writeLP(h, ra.PeerPub)
	writeU64(h, ra.MaxBytes)
	writeU64(h, ra.PricePerByte)
	writeU64(h, uint64(ra.ExpiresAt))
	return h.Sum(nil), nil
}

// SignRedeemAuthorization creates a client-signed RedeemAuthorization binding
// voucher v to a specific directed link (nodePub -> peerPub).
func SignRedeemAuthorization(
	v *BlindVoucher,
	redeemPriv ed25519.PrivateKey,
	epoch uint64,
	direction string,
	nodePub, peerPub ed25519.PublicKey,
	maxBytes, pricePerByte uint64,
	grantExpiresAt time.Time,
) (*RedeemAuthorization, error) {
	if v == nil || len(redeemPriv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidRedeemAuth
	}
	if !bytes.Equal(v.RedeemPub, redeemPriv.Public().(ed25519.PublicKey)) {
		return nil, fmt.Errorf("%w: redeem_priv does not match voucher redeem_pub", ErrInvalidRedeemAuth)
	}
	ra := &RedeemAuthorization{
		Nullifier:    strings.ToLower(strings.TrimSpace(v.Nullifier)),
		Epoch:        epoch,
		Direction:    direction,
		NodePub:      append([]byte(nil), nodePub...),
		PeerPub:      append([]byte(nil), peerPub...),
		MaxBytes:     maxBytes,
		PricePerByte: pricePerByte,
		ExpiresAt:    grantExpiresAt.UTC().Unix(),
	}
	d, err := ra.digest()
	if err != nil {
		return nil, err
	}
	ra.Sig = ed25519.Sign(redeemPriv, d)
	return ra, nil
}

// Verify checks ra's signature against voucher.RedeemPub and matching Nullifier.
func (ra *RedeemAuthorization) Verify(v *BlindVoucher) error {
	if v == nil || ra == nil {
		return ErrInvalidRedeemAuth
	}
	if !strings.EqualFold(strings.TrimSpace(ra.Nullifier), strings.TrimSpace(v.Nullifier)) {
		return fmt.Errorf("%w: nullifier mismatch", ErrInvalidRedeemAuth)
	}
	d, err := ra.digest()
	if err != nil {
		return err
	}
	if len(ra.Sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(v.RedeemPub), d, ra.Sig) {
		return fmt.Errorf("%w: invalid Ed25519 signature", ErrInvalidRedeemAuth)
	}
	return nil
}

// RefundAuthorization is signed by the voucher's redeemPriv to authorize
// refunding either an unredeemed voucher or the unused balance of an expired Grant.
type RefundAuthorization struct {
	TargetHash  string `json:"target_hash"`  // GrantHash (for grant refund) or Nullifier (for unused voucher refund)
	DestAccount string `json:"dest_account"` // destination account credited in Escrow
	Sig         []byte `json:"sig"`
}

func (rf *RefundAuthorization) digest() ([]byte, error) {
	if rf == nil {
		return nil, ErrInvalidRefundAuth
	}
	target := strings.ToLower(strings.TrimSpace(rf.TargetHash))
	dest := strings.TrimSpace(rf.DestAccount)
	if len(target) != 64 || dest == "" {
		return nil, ErrInvalidRefundAuth
	}
	if _, err := hex.DecodeString(target); err != nil {
		return nil, ErrInvalidRefundAuth
	}
	h := sha256.New()
	writeLP(h, []byte(refundAuthDomain))
	writeLP(h, []byte(target))
	writeLP(h, []byte(dest))
	return h.Sum(nil), nil
}

// SignRefundAuthorization signs a refund request using redeemPriv.
func SignRefundAuthorization(targetHash, destAccount string, redeemPriv ed25519.PrivateKey) (*RefundAuthorization, error) {
	if len(redeemPriv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidRefundAuth
	}
	rf := &RefundAuthorization{
		TargetHash:  strings.ToLower(strings.TrimSpace(targetHash)),
		DestAccount: strings.TrimSpace(destAccount),
	}
	d, err := rf.digest()
	if err != nil {
		return nil, err
	}
	rf.Sig = ed25519.Sign(redeemPriv, d)
	return rf, nil
}

// Verify checks rf's signature against expectedRedeemPub and expectedTargetHash.
func (rf *RefundAuthorization) Verify(expectedTargetHash string, expectedRedeemPub ed25519.PublicKey) error {
	if rf == nil || len(expectedRedeemPub) != ed25519.PublicKeySize {
		return ErrInvalidRefundAuth
	}
	if !strings.EqualFold(strings.TrimSpace(rf.TargetHash), strings.TrimSpace(expectedTargetHash)) {
		return fmt.Errorf("%w: target hash mismatch", ErrInvalidRefundAuth)
	}
	d, err := rf.digest()
	if err != nil {
		return err
	}
	if len(rf.Sig) != ed25519.SignatureSize || !ed25519.Verify(expectedRedeemPub, d, rf.Sig) {
		return fmt.Errorf("%w: invalid refund signature", ErrInvalidRefundAuth)
	}
	return nil
}

// FundedVoucherOrder packages a BlindVoucher + its client-signed RedeemAuthorization
// into a compact 498-byte binary unit that fits cleanly inside an onion-encrypted
// 1200-byte fixed control cell for per-hop anonymous Escrow redemption.
type FundedVoucherOrder struct {
	Voucher *BlindVoucher        `json:"voucher"`
	Auth    *RedeemAuthorization `json:"auth"`
}

// MarshalBinary encodes FundedVoucherOrder into exactly OrderBinarySize (498) bytes.
func (o *FundedVoucherOrder) MarshalBinary() ([]byte, error) {
	if o == nil || o.Voucher == nil || o.Auth == nil {
		return nil, errors.New("blindvoucher: nil voucher order")
	}
	if err := o.Auth.Verify(o.Voucher); err != nil {
		return nil, err
	}
	kidRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(o.Voucher.KeyID)))
	if err != nil || len(kidRaw) != 16 {
		return nil, errors.New("blindvoucher: bad key_id")
	}
	if len(o.Voucher.Salt) != 16 || len(o.Voucher.RedeemPub) != 32 || len(o.Voucher.Signature) != RSAByteSize {
		return nil, errors.New("blindvoucher: malformed voucher fields")
	}
	var dirByte byte
	if o.Auth.Direction == "REVERSE" {
		dirByte = 1
	}
	out := make([]byte, OrderBinarySize)
	off := 0
	out[off] = orderBinaryVersion
	off++
	copy(out[off:off+16], kidRaw)
	off += 16
	binary.BigEndian.PutUint64(out[off:off+8], o.Voucher.Denomination)
	off += 8
	binary.BigEndian.PutUint64(out[off:off+8], uint64(o.Voucher.ExpiresAt))
	off += 8
	copy(out[off:off+16], o.Voucher.Salt)
	off += 16
	copy(out[off:off+32], o.Voucher.RedeemPub)
	off += 32
	copy(out[off:off+RSAByteSize], o.Voucher.Signature)
	off += RSAByteSize
	binary.BigEndian.PutUint64(out[off:off+8], o.Auth.Epoch)
	off += 8
	out[off] = dirByte
	off++
	binary.BigEndian.PutUint64(out[off:off+8], o.Auth.MaxBytes)
	off += 8
	binary.BigEndian.PutUint64(out[off:off+8], o.Auth.PricePerByte)
	off += 8
	binary.BigEndian.PutUint64(out[off:off+8], uint64(o.Auth.ExpiresAt))
	off += 8
	copy(out[off:off+32], o.Auth.NodePub)
	off += 32
	copy(out[off:off+32], o.Auth.PeerPub)
	off += 32
	copy(out[off:off+64], o.Auth.Sig)
	return out, nil
}

// UnmarshalFundedVoucherOrderBinary decodes a 498-byte binary FundedVoucherOrder,
// recomputes Nullifier, and verifies Auth against Voucher.RedeemPub.
func UnmarshalFundedVoucherOrderBinary(raw []byte) (*FundedVoucherOrder, error) {
	if len(raw) != OrderBinarySize {
		return nil, fmt.Errorf("blindvoucher: bad binary order length %d (want %d)", len(raw), OrderBinarySize)
	}
	if raw[0] != orderBinaryVersion {
		return nil, fmt.Errorf("blindvoucher: unsupported binary order version %d", raw[0])
	}
	off := 1
	kidHex := hex.EncodeToString(raw[off : off+16])
	off += 16
	denom := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	vExp := int64(binary.BigEndian.Uint64(raw[off : off+8]))
	off += 8
	salt := append([]byte(nil), raw[off:off+16]...)
	off += 16
	redeemPub := append([]byte(nil), raw[off:off+32]...)
	off += 32
	rsaSig := append([]byte(nil), raw[off:off+RSAByteSize]...)
	off += RSAByteSize
	epoch := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	dir := "FORWARD"
	if raw[off] == 1 {
		dir = "REVERSE"
	} else if raw[off] != 0 {
		return nil, fmt.Errorf("blindvoucher: invalid binary direction %d", raw[off])
	}
	off++
	maxBytes := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	price := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	gExp := int64(binary.BigEndian.Uint64(raw[off : off+8]))
	off += 8
	nodePub := append([]byte(nil), raw[off:off+32]...)
	off += 32
	peerPub := append([]byte(nil), raw[off:off+32]...)
	off += 32
	authSig := append([]byte(nil), raw[off:off+64]...)

	nullifier, err := ComputeNullifier(kidHex, salt, redeemPub)
	if err != nil {
		return nil, err
	}
	v := &BlindVoucher{
		KeyID:        kidHex,
		Denomination: denom,
		ExpiresAt:    vExp,
		Salt:         salt,
		RedeemPub:    redeemPub,
		Signature:    rsaSig,
		Nullifier:    nullifier,
	}
	ra := &RedeemAuthorization{
		Nullifier:    nullifier,
		Epoch:        epoch,
		Direction:    dir,
		NodePub:      nodePub,
		PeerPub:      peerPub,
		MaxBytes:     maxBytes,
		PricePerByte: price,
		ExpiresAt:    gExp,
		Sig:          authSig,
	}
	if err := ra.Verify(v); err != nil {
		return nil, err
	}
	return &FundedVoucherOrder{Voucher: v, Auth: ra}, nil
}

// emsaPSSEncodeSHA384 implements RFC 8017 §9.1.1 EMSA-PSS-ENCODE using SHA-384
// with 48-byte random salt, matching Go stdlib crypto/rsa.VerifyPSS and OpenSSL
// rsa_padding_mode:pss (sha384, mgf1:sha384, saltlen:48) byte-for-byte.
func emsaPSSEncodeSHA384(msg []byte, emBits int) ([]byte, error) {
	salt := make([]byte, pssSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return emsaPSSEncodeSHA384WithSalt(msg, emBits, salt)
}

// emsaPSSEncodeSHA384WithSalt is the deterministic core of RFC 8017 §9.1.1
// EMSA-PSS-ENCODE (used by PrepareAndBlind and RFC 9474 deterministic KATs).
func emsaPSSEncodeSHA384WithSalt(msg []byte, emBits int, salt []byte) ([]byte, error) {
	const hLen = sha512.Size384 // 48
	const sLen = pssSaltLen     // 48
	if len(salt) != sLen {
		return nil, fmt.Errorf("blindvoucher: pss salt length %d != %d", len(salt), sLen)
	}
	emLen := (emBits + 7) / 8
	if emLen < hLen+sLen+2 {
		return nil, errors.New("blindvoucher: emLen too short for PSS")
	}

	mHash := sha512.Sum384(msg)

	// M' = 0x00*8 || mHash || salt
	h := sha512.New384()
	var zeros [8]byte
	h.Write(zeros[:])
	h.Write(mHash[:])
	h.Write(salt)
	H := h.Sum(nil) // 48 bytes

	// DB = PS || 0x01 || salt (length = emLen - hLen - 1)
	dbLen := emLen - hLen - 1
	db := make([]byte, dbLen)
	db[dbLen-sLen-1] = 0x01
	copy(db[dbLen-sLen:], salt)

	// maskedDB = DB XOR MGF1-SHA384(H, dbLen)
	dbMask := mgf1SHA384(H, dbLen)
	for i := 0; i < dbLen; i++ {
		db[i] ^= dbMask[i]
	}

	// Clear leftmost (8*emLen - emBits) bits of maskedDB.
	unusedBits := uint(8*emLen - emBits)
	if unusedBits > 0 {
		db[0] &= 0xff >> unusedBits
	}

	em := make([]byte, emLen)
	copy(em[:dbLen], db)
	copy(em[dbLen:dbLen+hLen], H)
	em[emLen-1] = 0xbc
	return em, nil
}

// blindRawWithParams runs RFC 9474 §4.3.1 Blind(pk, msg) with explicit pssSalt
// and blinding factor r (package-private, used for byte-exact RFC 9474 KATs
// and cross-implementation interoperability tests).
func blindRawWithParams(pub *rsa.PublicKey, msg, pssSalt []byte, r *big.Int) (blindedMsg []byte, rInv *big.Int, err error) {
	if pub == nil || pub.N == nil || pub.N.BitLen() != RSAKeyBits {
		return nil, nil, ErrInvalidKeySet
	}
	if r == nil || r.Sign() <= 0 || r.Cmp(pub.N) >= 0 {
		return nil, nil, ErrInvalidBlindInput
	}
	rInv = new(big.Int).ModInverse(r, pub.N)
	if rInv == nil {
		return nil, nil, ErrInvalidBlindInput
	}
	em, err := emsaPSSEncodeSHA384WithSalt(msg, pub.N.BitLen()-1, pssSalt)
	if err != nil {
		return nil, nil, err
	}
	m := new(big.Int).SetBytes(em)
	gcd := new(big.Int)
	if gcd.GCD(nil, nil, m, pub.N).Cmp(bigOne) != 0 {
		return nil, nil, ErrInvalidBlindInput
	}
	eBig := big.NewInt(int64(pub.E))
	rPowE := new(big.Int).Exp(r, eBig, pub.N)
	blinded := new(big.Int).Mul(m, rPowE)
	blinded.Mod(blinded, pub.N)

	out := make([]byte, RSAByteSize)
	blinded.FillBytes(out)
	return out, rInv, nil
}

func mgf1SHA384(seed []byte, maskLen int) []byte {
	out := make([]byte, 0, maskLen+sha512.Size384)
	var counter [4]byte
	h := sha512.New384()
	for c := uint32(0); len(out) < maskLen; c++ {
		binary.BigEndian.PutUint32(counter[:], c)
		h.Reset()
		h.Write(seed)
		h.Write(counter[:])
		out = h.Sum(out)
	}
	return out[:maskLen]
}

func writeLP(h interface{ Write([]byte) (int, error) }, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	_, _ = h.Write(n[:])
	_, _ = h.Write(b)
}

func writeU64(h interface{ Write([]byte) (int, error) }, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	_, _ = h.Write(b[:])
}
