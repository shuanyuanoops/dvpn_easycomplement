package matrix

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
)

// ClientFile is everything a client may know at runtime: the first relay's
// address, the exit relay's temporary X25519 public key, the client's own
// temporary payload key for replies, and the public receipt keys needed to
// verify the first link's ACKs. It has no per-hop payload keys, no
// middle/exit addresses, and no relay identities.
type ClientFile struct {
	Entry      string `json:"entry"`
	ExitPub    []byte `json:"exit_pub"`
	ClientPriv []byte `json:"client_priv"`

	// ReceiptPub is the client's own Ed25519 receipt public key. It is the
	// sender_pub named in every L0 receipt. EntryReceiptPub is position 0's
	// public receipt key; L0 receipts must verify under exactly this key.
	ReceiptPub      []byte `json:"receipt_pub"`
	EntryReceiptPub []byte `json:"entry_receipt_pub"`

	TUNIP   string `json:"tun_ip,omitempty"`
	TUNName string `json:"tun_name,omitempty"`
	MTU     int    `json:"mtu,omitempty"`
}

// RelayFile is one relay's local view. Position is a routing position in one
// row (0 = first, 1 = second, 2 = third/exit), not a network identity. The
// first and second relays carry no key material for the payload; only the
// third-position relay carries its temporary X25519 private key so it can open
// the payload the client encrypted to it.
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
	if len(c.ReceiptPub) != 32 || len(c.EntryReceiptPub) != 32 {
		return c, errors.New("matrix: client file lacks receipt public keys")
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
