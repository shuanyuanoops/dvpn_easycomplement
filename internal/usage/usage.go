package usage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Grant schema versions. Version 3 is the pre-authorization schema: the client
// signs a fixed cap before the session starts, and the signature domain covers
// the direction, link, price, expiry and nonce. Version 2 documents did not
// carry those fields, so their signatures are deliberately not accepted.
const (
	GrantSchemaVersion = 3
	ClaimSchemaVersion = 2
)

// Direction values. They are strings (not linkmeter.Direction) so the signed
// document is self-describing and cannot be confused with an integer enum.
// FORWARD is the business direction Client -> Destination. REVERSE is the
// historical protocol wire value for the business direction Destination ->
// Client (conceptually Backward); it never means the local send/receive role of
// the node or link endpoint.
const (
	DirectionForward = "FORWARD"
	DirectionReverse = "REVERSE"
)

// Grant is the client's pre-session authorization: "this node may deliver at
// most MaxBytes/MaxPackets on this link and direction, in this session/epoch,
// at this price, until Expiry". The client signs it before the session starts;
// the node must check it before forwarding data and the ledger must check it
// again before paying.
//
// The signature domain covers every field, including Direction and Link. That
// is the fix for the previous schema where the same grant could be spent on
// both directions because direction was only in the off-chain report.
//
// ReceiptPub is the client's Ed25519 receipt key, binding the payer to the
// first link's sender. ClientPub is the client's signing key; it must equal Pub
// and is stored by the ledger as the bound identity for Client. BudgetSubject
// names the budget account the grant draws from; the ledger binds it to
// Client/ClientPub on first registration.
type Grant struct {
	Version      int    `json:"version"`
	GrantVersion uint64 `json:"grant_version"`

	Session       string `json:"session"`
	Client        string `json:"client"`
	BudgetSubject string `json:"budget_subject"`
	Node          string `json:"node"`
	Link          string `json:"link"`
	Direction     string `json:"direction"`
	Epoch         int64  `json:"epoch"`

	MaxBytes   int64 `json:"max_bytes"`
	MaxPackets int64 `json:"max_packets"`
	Price      int64 `json:"price"`

	// Expiry is Unix seconds. A grant must not authorize service after it.
	Expiry int64 `json:"expiry"`
	// Nonce is a caller-chosen unique value (normally 16 random bytes, hex).
	// It prevents two otherwise-identical grants from sharing a signature.
	Nonce string `json:"nonce"`

	ReceiptPub []byte `json:"receipt_pub"`
	ClientPub  []byte `json:"client_pub"`
	Pub        []byte `json:"pub"`
	Sig        []byte `json:"sig"`
}

// message returns the exact canonical bytes covered by Sig. JSON (with Sig
// cleared) is used instead of a delimiter string so a session/client label
// containing '|' cannot shift a field boundary.
func (g Grant) message() []byte {
	c := g
	c.Sig = nil
	b, _ := json.Marshal(c)
	out := make([]byte, 0, len("dvpn-usage-grant-v3")+1+len(b))
	out = append(out, "dvpn-usage-grant-v3"...)
	out = append(out, '\n')
	out = append(out, b...)
	return out
}

// SignGrant fills ClientPub from Pub and signs the canonical grant message.
// Callers must still set Version/GrantVersion and the semantic fields; the
// helper only normalizes the signing key copy.
func SignGrant(g *Grant, priv ed25519.PrivateKey) {
	g.Pub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	g.ClientPub = append([]byte(nil), g.Pub...)
	g.Sig = ed25519.Sign(priv, g.message())
}

// VerifyGrant checks the static shape and the signature. Expiry is part of the
// signed document but is not compared to the wall clock here; use
// VerifyGrantAt at registration/use/settlement time.
func VerifyGrant(g Grant) bool {
	return validateGrant(g, time.Time{}) == nil
}

// VerifyGrantAt is VerifyGrant plus an expiry check at now. now may be zero to
// skip the clock comparison (shape/signature only). This is the data-plane
// authorization check: expiry is strict and settlement grace does not extend
// the right to serve new data.
func VerifyGrantAt(g Grant, now time.Time) bool {
	return validateGrant(g, now) == nil
}

// DefaultSettlementGrace is the protocol-wide default grace period after a
// grant's expiry for submitting evidence for service that already happened.
// Data-plane authorization never uses this value; only settlement checks do.
const DefaultSettlementGrace = 24 * time.Hour

// GrantSettlementDeadline returns the inclusive last instant at which a
// settlement for a grant with Unix-seconds expiry is accepted: expiry + grace.
// Using a single helper keeps Builder, CLI and chainstore on the same boundary.
func GrantSettlementDeadline(expiry int64, grace time.Duration) time.Time {
	return time.Unix(expiry, 0).UTC().Add(grace)
}

// VerifyGrantForSettlementAt checks the grant's signature/shape and its
// settlement window. It accepts exactly now <= expiry + grace (nanosecond
// precision). A negative grace is invalid and returns false. now may be zero to
// skip the clock comparison (shape/signature only).
//
// This is deliberately separate from VerifyGrantAt: a grant may be past Expiry
// for data-plane purposes while still settleable inside SettlementGrace.
func VerifyGrantForSettlementAt(g Grant, now time.Time, grace time.Duration) bool {
	if grace < 0 {
		return false
	}
	if !VerifyGrant(g) {
		return false
	}
	if now.IsZero() {
		return true
	}
	return !now.UTC().After(GrantSettlementDeadline(g.Expiry, grace))
}

func validateGrant(g Grant, now time.Time) error {
	if g.Version != GrantSchemaVersion {
		return fmt.Errorf("usage: grant version %d, want %d", g.Version, GrantSchemaVersion)
	}
	if g.GrantVersion == 0 {
		return errors.New("usage: grant_version must be positive")
	}
	if g.Session == "" || g.Client == "" || g.BudgetSubject == "" || g.Node == "" {
		return errors.New("usage: grant needs session, client, budget_subject and node")
	}
	if g.Link == "" {
		return errors.New("usage: grant needs link")
	}
	if g.Direction != DirectionForward && g.Direction != DirectionReverse {
		return fmt.Errorf("usage: grant direction %q is not FORWARD/REVERSE", g.Direction)
	}
	if g.Epoch <= 0 {
		return fmt.Errorf("usage: grant epoch %d must be positive", g.Epoch)
	}
	if g.MaxBytes < 0 || g.MaxPackets < 0 || g.Price < 0 {
		return fmt.Errorf("usage: grant max_bytes=%d max_packets=%d price=%d must not be negative",
			g.MaxBytes, g.MaxPackets, g.Price)
	}
	if g.Expiry <= 0 {
		return errors.New("usage: grant expiry must be positive Unix seconds")
	}
	if !now.IsZero() && now.Unix() > g.Expiry {
		return fmt.Errorf("usage: grant expired at %d (now %d)", g.Expiry, now.Unix())
	}
	if g.Nonce == "" {
		return errors.New("usage: grant needs a nonce")
	}
	if len(g.ReceiptPub) != ed25519.PublicKeySize {
		return fmt.Errorf("usage: grant receipt_pub is %d bytes, want %d", len(g.ReceiptPub), ed25519.PublicKeySize)
	}
	if len(g.ClientPub) != ed25519.PublicKeySize || len(g.Pub) != ed25519.PublicKeySize {
		return fmt.Errorf("usage: grant client_pub/pub must be %d bytes", ed25519.PublicKeySize)
	}
	if !bytes.Equal(g.ClientPub, g.Pub) {
		return errors.New("usage: grant client_pub does not match the signing key")
	}
	if len(g.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("usage: grant signature is %d bytes, want %d", len(g.Sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(g.Pub), g.message(), g.Sig) {
		return errors.New("usage: grant signature invalid")
	}
	return nil
}

// GrantHash is the stable identifier of a complete signed grant document. The
// chain stores only this hash; the auditor signs it into the report and the
// permissionless settlement references it. Hashing the canonical JSON includes
// every field (including ClientPub and Sig), so the hash commits to the exact
// signed document.
func GrantHash(g Grant) (string, error) {
	return hashDocument("dvpn-usage-grant-v3", g)
}

// Claim is the node's signed statement of what it delivered on one link and
// direction. Direction and Link are part of the signature domain (formerly
// they were only in the auditor report). GrantHash, when present, binds the
// claim to the exact client grant it spends; relay claims set it, while the
// legacy exit claim may leave it empty because the exit grant is produced by
// the client after the session opens.
type Claim struct {
	Version int `json:"version"`

	Session   string `json:"session"`
	Node      string `json:"node"`
	Link      string `json:"link"`
	Direction string `json:"direction"`
	Epoch     int64  `json:"epoch"`
	Bytes     int64  `json:"bytes"`
	Packets   int64  `json:"packets"`

	GrantHash string `json:"grant_hash,omitempty"`

	ReceiptPub []byte `json:"receipt_pub"`
	Pub        []byte `json:"pub"`
	Sig        []byte `json:"sig"`
}

// message returns the exact canonical bytes covered by Sig.
func (c Claim) message() []byte {
	x := c
	x.Sig = nil
	b, _ := json.Marshal(x)
	out := make([]byte, 0, len("dvpn-usage-claim-v2")+1+len(b))
	out = append(out, "dvpn-usage-claim-v2"...)
	out = append(out, '\n')
	out = append(out, b...)
	return out
}

func SignClaim(c *Claim, priv ed25519.PrivateKey) {
	c.Pub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	c.Sig = ed25519.Sign(priv, c.message())
}

// VerifyClaim checks the static shape and the node signature.
func VerifyClaim(c Claim) bool {
	if c.Version != ClaimSchemaVersion {
		return false
	}
	if c.Session == "" || c.Node == "" || c.Link == "" {
		return false
	}
	if c.Direction != DirectionForward && c.Direction != DirectionReverse {
		return false
	}
	if c.Epoch <= 0 || c.Bytes < 0 || c.Packets < 0 {
		return false
	}
	if c.GrantHash != "" && !isLowerHex64(c.GrantHash) {
		return false
	}
	if len(c.ReceiptPub) != ed25519.PublicKeySize ||
		len(c.Pub) != ed25519.PublicKeySize ||
		len(c.Sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(c.Pub), c.message(), c.Sig)
}

// ClaimHash is the stable identifier of a complete signed claim document.
func ClaimHash(c Claim) (string, error) {
	return hashDocument("dvpn-usage-claim-v2", c)
}

func hashDocument(domain string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("usage: encode %s: %w", domain, err)
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// Settle verifies the client grant and node claim and pays at most the grant.
// The node cannot overcharge by claiming more than the client signed.
//
// The audit boundary is stricter than this primitive: the auditor requires the
// grant hash and claim hash to name the exact documents it inspected, and a
// node report additionally checks the verified volume against the grant cap.
// Settle keeps min() semantics so an under-claim can be inspected, but a
// settlement cannot pass the auditor with a truncated grant or claim.
func Settle(g Grant, c Claim, price int64) (paidBytes, paidPackets, cost int64, err error) {
	if !VerifyGrant(g) {
		return 0, 0, 0, errors.New("bad client grant signature")
	}
	if !VerifyClaim(c) {
		return 0, 0, 0, errors.New("bad node claim signature")
	}
	if g.Session != c.Session || g.Node != c.Node || g.Epoch != c.Epoch {
		return 0, 0, 0, errors.New("grant/claim mismatch")
	}
	if g.Direction != c.Direction || g.Link != c.Link {
		return 0, 0, 0, fmt.Errorf("grant/claim direction/link mismatch: grant %s/%s claim %s/%s",
			g.Direction, g.Link, c.Direction, c.Link)
	}
	if c.GrantHash != "" {
		gh, err := GrantHash(g)
		if err != nil {
			return 0, 0, 0, err
		}
		if c.GrantHash != gh {
			return 0, 0, 0, errors.New("claim does not reference this grant")
		}
	}
	if g.MaxBytes < 0 || g.MaxPackets < 0 || c.Bytes < 0 || c.Packets < 0 {
		return 0, 0, 0, errors.New("negative usage")
	}
	paidBytes = c.Bytes
	if paidBytes > g.MaxBytes {
		paidBytes = g.MaxBytes
	}
	paidPackets = c.Packets
	if paidPackets > g.MaxPackets {
		paidPackets = g.MaxPackets
	}
	if price < 0 {
		return 0, 0, 0, errors.New("negative price")
	}
	if paidBytes != 0 && price > (int64(^uint64(0)>>1))/paidBytes {
		return 0, 0, 0, errors.New("cost overflow")
	}
	cost = paidBytes * price
	return paidBytes, paidPackets, cost, nil
}
