package sampling

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
)

// Commitment is the signed statement that fixes one candidate set for a
// Session/Epoch/Tier. Count and Root describe the Merkle tree built by
// BuildTree; ClientPub is the client key bound by the signature.
//
// Signature covers:
//
//	"dvpn-sampling-commitment-v1" + "\n" + canonical JSON of all fields except Signature
//
// The canonical payload has a fixed field order (see commitmentPayload), so an
// independent implementation can reproduce it byte for byte.
type Commitment struct {
	Version   int    `json:"version"`
	Session   string `json:"session"`
	Epoch     int64  `json:"epoch"`
	Tier      string `json:"tier"`
	Count     int    `json:"count"`
	Root      string `json:"root"`
	CreatedAt int64  `json:"created_at"`
	ClientPub []byte `json:"client_pub"`
	Signature []byte `json:"signature,omitempty"`
}

// commitmentPayload is the signed canonical shape; it deliberately has the same
// field order as Commitment minus Signature.
type commitmentPayload struct {
	Version   int    `json:"version"`
	Session   string `json:"session"`
	Epoch     int64  `json:"epoch"`
	Tier      string `json:"tier"`
	Count     int    `json:"count"`
	Root      string `json:"root"`
	CreatedAt int64  `json:"created_at"`
	ClientPub []byte `json:"client_pub"`
}

// Validate checks the unsigned structure of a commitment. It accepts a missing
// ClientPub/Signature (the pre-sign state) but rejects malformed sizes when they
// are present. Root must be the canonical lower-case hex of 32 bytes, and the
// root/count relation must be coherent: an empty set uses EmptyRoot, a non-empty
// set must not.
func (c Commitment) Validate() error {
	if c.Version != Version {
		return fmt.Errorf("sampling: commitment version %d, want %d", c.Version, Version)
	}
	if c.Session == "" {
		return errors.New("sampling: commitment session is empty")
	}
	if c.Epoch <= 0 {
		return fmt.Errorf("sampling: commitment epoch %d must be positive", c.Epoch)
	}
	if c.Tier == "" {
		return errors.New("sampling: commitment tier is empty")
	}
	if c.Count < 0 {
		return fmt.Errorf("sampling: commitment count %d is negative", c.Count)
	}
	root, err := normalizeRoot(c.Root)
	if err != nil {
		return fmt.Errorf("sampling: commitment: %w", err)
	}
	if root != c.Root {
		return fmt.Errorf("sampling: commitment root %q is not canonical lower-case hex", c.Root)
	}
	if c.Count == 0 && c.Root != EmptyRoot {
		return errors.New("sampling: commitment with zero count must use the empty root")
	}
	if c.Count > 0 && c.Root == EmptyRoot {
		return errors.New("sampling: commitment with non-zero count must not use the empty root")
	}
	if c.CreatedAt < 0 {
		return fmt.Errorf("sampling: commitment created_at %d is negative", c.CreatedAt)
	}
	if len(c.ClientPub) != 0 && len(c.ClientPub) != ed25519.PublicKeySize {
		return fmt.Errorf("sampling: commitment client public key has length %d, want 0 or %d", len(c.ClientPub), ed25519.PublicKeySize)
	}
	if len(c.Signature) != 0 && len(c.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("sampling: commitment signature has length %d, want 0 or %d", len(c.Signature), ed25519.SignatureSize)
	}
	return nil
}

// message returns the domain-separated bytes covered by Signature.
func (c Commitment) message() ([]byte, error) {
	payload, err := canonicalJSON(commitmentPayload{
		Version:   c.Version,
		Session:   c.Session,
		Epoch:     c.Epoch,
		Tier:      c.Tier,
		Count:     c.Count,
		Root:      c.Root,
		CreatedAt: c.CreatedAt,
		ClientPub: c.ClientPub,
	})
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 0, len(CommitmentDomain)+1+len(payload))
	msg = append(msg, CommitmentDomain...)
	msg = append(msg, '\n')
	msg = append(msg, payload...)
	return msg, nil
}

// Sign sets ClientPub from priv, validates the commitment and fills Signature.
// The receiver is only modified on success.
func (c *Commitment) Sign(priv ed25519.PrivateKey) error {
	if c == nil {
		return errors.New("sampling: nil commitment")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("sampling: signing key has length %d, want %d", len(priv), ed25519.PrivateKeySize)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return errors.New("sampling: signing key has no ed25519 public key")
	}
	signed := *c
	signed.ClientPub = append([]byte(nil), pub...)
	signed.Signature = nil
	if err := signed.Validate(); err != nil {
		return err
	}
	msg, err := signed.message()
	if err != nil {
		return err
	}
	signed.Signature = ed25519.Sign(priv, msg)
	*c = signed
	return nil
}

// Verify checks Signature with the supplied public key. It never trusts the
// embedded ClientPub: that key is part of the signed payload, and it must equal
// pub before verification is attempted.
func (c Commitment) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("sampling: verify key has length %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if len(c.ClientPub) != ed25519.PublicKeySize {
		return errors.New("sampling: commitment is not signed")
	}
	if !bytes.Equal(c.ClientPub, pub) {
		return errors.New("sampling: commitment client public key does not match the supplied key")
	}
	if len(c.Signature) != ed25519.SignatureSize {
		return errors.New("sampling: commitment is not signed")
	}
	msg, err := c.message()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, c.Signature) {
		return errors.New("sampling: commitment signature verification failed")
	}
	return nil
}
