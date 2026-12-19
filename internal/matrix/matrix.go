package matrix

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
)

// ClientFile is everything a client may know at runtime: the first relay's
// address, the exit relay's temporary X25519 public key, the client's own
// temporary payload key for replies, the entry relay's temporary X25519 public
// key for deriving the L0 per-link MAC keys, and the public receipt keys needed
// to verify the first link's ACKs. It has no per-hop payload keys, no
// middle/exit addresses, and no relay identities.
type ClientFile struct {
	Entry      string `json:"entry"`
	ExitPub    []byte `json:"exit_pub"`
	ClientPriv []byte `json:"client_priv"`

	// ExitTier and ExitOperatorID are copied from the exit's public relay
	// metadata at resolve time. They let the client enforce a service tier and
	// a reputation/admission status without learning the full path. They are
	// public metadata, not identity secrets.
	ExitTier       string `json:"exit_tier,omitempty"`
	ExitOperatorID string `json:"exit_operator_id,omitempty"`

	// EntryPub is position 0's temporary X25519 public key. The client combines
	// it with ClientPriv to derive the L0 forward and reverse MAC keys. It is
	// the same public key already published in the matrix row; exposing it in
	// the runtime view adds no new registry or global identifier.
	EntryPub []byte `json:"entry_pub"`

	// ReceiptPub is the client's own Ed25519 receipt public key. It is the
	// sender_pub named in every L0 forward receipt and the receiver key of L0
	// reverse batches. EntryReceiptPub is position 0's public receipt key; L0
	// forward receipts must verify under exactly this key.
	ReceiptPub      []byte `json:"receipt_pub"`
	EntryReceiptPub []byte `json:"entry_receipt_pub"`
	// ExitReceiptPub is the exit position's Ed25519 receipt key (public
	// metadata from the published matrix). It is the canonical chain node id
	// for the exit and binds receipts, grants, claims and node reports to the
	// same identity; X25519 ExitPub remains only the payload encryption key.
	// This runtime-only field is never part of a signed protocol document.
	ExitReceiptPub []byte `json:"exit_receipt_pub,omitempty"`

	// ReceiptPriv is the client's 32-byte Ed25519 receipt seed. The client uses
	// it to countersign forward batch receipts and to sign reverse batch
	// receipts. It is local runtime secret material, never published.
	ReceiptPriv []byte `json:"receipt_priv,omitempty"`

	TUNIP   string `json:"tun_ip,omitempty"`
	TUNName string `json:"tun_name,omitempty"`
	MTU     int    `json:"mtu,omitempty"`
}

// RelayFile is one relay's local view. Position is a routing position in one
// row (0 = first, 1 = second, 2 = third/exit), not a network identity. The
// first and second relays carry no key material that can open the single-layer
// payload; only the third-position relay carries its temporary X25519 private
// key as ExitPriv so it can open the payload the client encrypted to it.
//
// Every relay also carries its own temporary X25519 keypair as LinkPriv/LinkPub
// (the same keypair published in the matrix row) plus the previous/next
// neighbor X25519 public keys. These are used only for per-link MAC key
// agreement: pos0 has no path to the payload even though it holds its own
// X25519 private key, because the client sealed the payload to the exit key.
// ExitPriv remains exit-only and is equal to LinkPriv at position 2.
//
// Every relay carries an Ed25519 receipt key (ReceiptPriv is its 32-byte seed).
// It signs the receipts for the link it receives on (link_id session/position)
// and verifies receipts for the link it sends on. PrevReceiptPub and
// NextReceiptPub are the upstream and downstream receipt public keys from the
// published matrix; they are public metadata, not payload keys.
type RelayFile struct {
	Position int    `json:"position"`
	Listen   string `json:"listen"`
	Next     string `json:"next,omitempty"`
	Prev     string `json:"prev,omitempty"`
	ExitPriv []byte `json:"exit_priv,omitempty"`
	TUNIP    string `json:"tun_ip,omitempty"`
	TUNName  string `json:"tun_name,omitempty"`
	MTU      int    `json:"mtu,omitempty"`

	// LinkPriv/LinkPub are this relay's temporary X25519 keypair for per-link
	// MAC agreement. PrevPub/NextPub are the adjacent participants' published
	// X25519 public keys. NextPub is absent at the exit position.
	LinkPriv []byte `json:"link_priv"`
	LinkPub  []byte `json:"link_pub"`
	PrevPub  []byte `json:"prev_pub"`
	NextPub  []byte `json:"next_pub,omitempty"`

	ReceiptPriv    []byte `json:"receipt_priv,omitempty"`
	ReceiptPub     []byte `json:"receipt_pub,omitempty"`
	PrevReceiptPub []byte `json:"prev_receipt_pub,omitempty"`
	NextReceiptPub []byte `json:"next_receipt_pub,omitempty"`
}

// IsExit reports whether this relay owns the last position (and therefore the
// exit TUN). Position is the only local role information.
func (r RelayFile) IsExit() bool { return r.Position == 2 }

func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func ReadClient(path string) (ClientFile, error) {
	var c ClientFile
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.Entry == "" || len(c.ExitPub) != 32 || len(c.ClientPriv) != 32 {
		return c, errors.New("matrix: bad client file")
	}
	if len(c.EntryPub) != 32 {
		return c, errors.New("matrix: client file lacks the entry link public key")
	}
	if len(c.ReceiptPub) != 32 || len(c.EntryReceiptPub) != 32 {
		return c, errors.New("matrix: client file lacks receipt public keys")
	}
	if len(c.ExitReceiptPub) != 0 && len(c.ExitReceiptPub) != 32 {
		return c, errors.New("matrix: client file exit_receipt_pub must be 32 bytes")
	}
	if len(c.ReceiptPriv) != ed25519.SeedSize {
		return c, errors.New("matrix: client file lacks its Ed25519 receipt seed")
	}
	derived := ed25519.NewKeyFromSeed(c.ReceiptPriv).Public().(ed25519.PublicKey)
	if !bytes.Equal(derived, c.ReceiptPub) {
		return c, errors.New("matrix: client receipt_pub does not match receipt_priv")
	}
	return c, nil
}

func ReadRelay(path string) (RelayFile, error) {
	var r RelayFile
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	if r.Listen == "" || r.Position < 0 || r.Position > 2 {
		return r, errors.New("matrix: bad relay file")
	}
	if r.IsExit() && len(r.ExitPriv) != 32 {
		return r, errors.New("matrix: exit relay lacks private key")
	}
	if !r.IsExit() && len(r.ExitPriv) != 0 {
		return r, errors.New("matrix: non-exit relay carries a payload key")
	}
	// Every relay needs its own X25519 keypair and the adjacent participants'
	// public keys to derive the per-link MAC keys. LinkPub must be the public
	// half of LinkPriv; otherwise the relay would derive one key while its
	// neighbors pin another.
	if len(r.LinkPriv) != 32 || len(r.LinkPub) != 32 {
		return r, errors.New("matrix: relay file lacks its X25519 link key")
	}
	linkKey, err := ecdh.X25519().NewPrivateKey(r.LinkPriv)
	if err != nil {
		return r, errors.New("matrix: relay link_priv is not a valid X25519 key")
	}
	if !bytes.Equal(linkKey.PublicKey().Bytes(), r.LinkPub) {
		return r, errors.New("matrix: relay link_pub does not match link_priv")
	}
	if len(r.PrevPub) != 32 {
		return r, errors.New("matrix: relay file lacks the upstream link public key")
	}
	if r.IsExit() {
		if !bytes.Equal(r.LinkPriv, r.ExitPriv) {
			return r, errors.New("matrix: exit link_priv does not match exit_priv")
		}
		if len(r.NextPub) != 0 {
			return r, errors.New("matrix: exit relay carries a downstream link public key")
		}
	} else if len(r.NextPub) != 32 {
		return r, errors.New("matrix: forwarding relay lacks the downstream link public key")
	}
	if len(r.ReceiptPriv) != ed25519.SeedSize || len(r.ReceiptPub) != ed25519.PublicKeySize {
		return r, errors.New("matrix: relay file lacks its Ed25519 receipt key")
	}
	// The published receipt public key must be the one derived from the local
	// seed. Otherwise the claim (which names ReceiptPub) and the receipts
	// (signed with the seed's key) would disagree and the audit would fail.
	derived := ed25519.NewKeyFromSeed(r.ReceiptPriv).Public().(ed25519.PublicKey)
	if !bytes.Equal(derived, r.ReceiptPub) {
		return r, errors.New("matrix: relay receipt_pub does not match receipt_priv")
	}
	if len(r.PrevReceiptPub) != 32 {
		return r, errors.New("matrix: relay file lacks the upstream receipt public key")
	}
	if !r.IsExit() && len(r.NextReceiptPub) != 32 {
		return r, errors.New("matrix: forwarding relay lacks the downstream receipt public key")
	}
	return r, nil
}
