package usage

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Grant is the client's signed authorization: "at most Bytes/Packets for this
// session/node/epoch". A node may claim less, never more.
//
// ReceiptPub is the client's Ed25519 receipt key. It is signed as part of the
// grant, so the auditor can bind the first link's sender (L0.sender_pub) to
// the same client that signed this grant.
type Grant struct {
	Session    string `json:"session"`
	Client     string `json:"client"`
	Node       string `json:"node"`
	Epoch      int64  `json:"epoch"`
	Bytes      int64  `json:"bytes"`
	Packets    int64  `json:"packets"`
	ReceiptPub []byte `json:"receipt_pub"`
	Pub        []byte `json:"pub"`
	Sig        []byte `json:"sig"`
}

func (g Grant) message() []byte {
	return []byte(fmt.Sprintf("usage-grant-v2|%s|%s|%s|%d|%d|%d|%x",
		g.Session, g.Client, g.Node, g.Epoch, g.Bytes, g.Packets, g.ReceiptPub))
}

func SignGrant(g *Grant, priv ed25519.PrivateKey) {
	g.Sig = ed25519.Sign(priv, g.message())
}

func VerifyGrant(g Grant) bool {
	if len(g.Pub) != ed25519.PublicKeySize || len(g.Sig) != ed25519.SignatureSize {
		return false
	}
	if len(g.ReceiptPub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(g.Pub), g.message(), g.Sig)
}

// GrantHash is the stable identifier of a complete signed grant document. The
// chain stores only this hash; the auditor signs it into the report and the
// client signs it into the settlement, so the raw grant never touches the
// chain. Hashing the canonical JSON includes Pub, Sig and ReceiptPub, making
// the hash a commitment to the exact signed document.
func GrantHash(g Grant) (string, error) {
	return hashDocument("dvpn-usage-grant-v1", g)
}

// Claim is the node's signed statement of what it delivered.
//
// ReceiptPub is the exit node's Ed25519 receipt key. It is signed as part of
// the claim, so the auditor can bind the last link's receiver
// (L2.receiver_pub) to the same node that signed this claim.
type Claim struct {
	Session    string `json:"session"`
	Node       string `json:"node"`
	Epoch      int64  `json:"epoch"`
	Bytes      int64  `json:"bytes"`
	Packets    int64  `json:"packets"`
	ReceiptPub []byte `json:"receipt_pub"`
	Pub        []byte `json:"pub"`
	Sig        []byte `json:"sig"`
}

func (c Claim) message() []byte {
	return []byte(fmt.Sprintf("usage-claim-v2|%s|%s|%d|%d|%d|%x",
		c.Session, c.Node, c.Epoch, c.Bytes, c.Packets, c.ReceiptPub))
}

func SignClaim(c *Claim, priv ed25519.PrivateKey) {
	c.Sig = ed25519.Sign(priv, c.message())
}

func VerifyClaim(c Claim) bool {
	if len(c.Pub) != ed25519.PublicKeySize || len(c.Sig) != ed25519.SignatureSize {
		return false
	}
	if len(c.ReceiptPub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(c.Pub), c.message(), c.Sig)
}

// ClaimHash is the stable identifier of a complete signed claim document.
func ClaimHash(c Claim) (string, error) {
	return hashDocument("dvpn-usage-claim-v1", c)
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

// Settle verifies the client grant and node claim and pays at most the grant.
// The node cannot overcharge by claiming more than the client signed.
//
// The audit boundary is stricter than this primitive: cmd/auditor requires the
// grant and claim to report exactly the same bytes/packets and requires that
// value to equal the receipt-ledger totals. Settle itself keeps the historic
// min() semantics so a caller can inspect an under-claim, but a settlement
// cannot pass the auditor with a truncated grant or claim.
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
	if g.Bytes < 0 || g.Packets < 0 || c.Bytes < 0 || c.Packets < 0 {
		return 0, 0, 0, errors.New("negative usage")
	}
	paidBytes = c.Bytes
	if paidBytes > g.Bytes {
		paidBytes = g.Bytes
	}
	paidPackets = c.Packets
	if paidPackets > g.Packets {
		paidPackets = g.Packets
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
