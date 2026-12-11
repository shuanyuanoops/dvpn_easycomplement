// Package observer reserves the interface and data shape for a future
// independent observer network. It intentionally implements no network, no
// sampling loop, no election, no staking and no slashing.
//
// An observer report is advisory evidence only. It is NOT a settlement input:
// ObserverReport.SettlementEligible always returns false, the settlement chain
// (internal/chainstore, internal/chainadapter) never imports this package, and
// no amount, price or eligibility field exists here. A missing observer must
// never stop forwarding or settlement.
//
// Known limits that must be resolved before any observer data could be used:
//   - how public Internet packets at the exit can be correlated with a session
//     is unsolved;
//   - sampling yields probabilistic evidence, not a full-traffic proof;
//   - an observer and the exit can collude;
//   - independent deployment and trust boundaries are undefined.
//
// These limits are why this stage only reserves the shape. The report is
// independently verifiable with an observer Ed25519 key, and its raw body must
// stay off-chain.
package observer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Version is the reserved report schema version.
const Version = 1

// AdvisoryOnly states the policy in code as well as documentation.
const AdvisoryOnly = true

// Direction is the observed direction. It is deliberately a local type so this
// package has no dependency on the settlement or link packages.
type Direction string

const (
	Forward Direction = "FORWARD"
	Reverse Direction = "REVERSE"
)

// Report is the reserved observer report. It is not used by the payment path.
type Report struct {
	Version    int    `json:"version"`
	ObserverID string `json:"observer_id"`
	Session    string `json:"session,omitempty"`
	FlowID     string `json:"flow_id,omitempty"`
	Epoch      uint64 `json:"epoch"`
	BatchID    uint64 `json:"batch_id"`

	Direction Direction `json:"direction"`

	ObservedBytes uint64 `json:"observed_bytes"`
	SampleCount   uint64 `json:"sample_count"`

	ReportHash  []byte `json:"report_hash,omitempty"`
	ObserverPub []byte `json:"observer_pub,omitempty"`
	Signature   []byte `json:"signature,omitempty"`
}

// Request is the reserved observation request. No implementation performs it.
type Request struct {
	Session string
	FlowID  string
	Epoch   uint64
	BatchID uint64
}

// Observer is the reserved interface. This repository has no network
// implementation of it.
type Observer interface {
	Observe(req Request) (Report, error)
}

// SettlementEligible is always false. It exists so a caller that tries to feed
// observer data into settlement gets an explicit refusal, not a silent value.
func (r Report) SettlementEligible() bool { return false }

func (r Report) message() ([]byte, error) {
	c := r
	c.Signature = nil
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("observer: encode report: %w", err)
	}
	out := make([]byte, 0, len(b)+32)
	out = append(out, "dvpn-observer-report-v1\n"...)
	out = append(out, b...)
	return out, nil
}

// Sign fills ObserverPub from priv and signs the report.
func (r *Report) Sign(priv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("observer: nil report")
	}
	if r.Version != Version {
		return fmt.Errorf("observer: version %d, want %d", r.Version, Version)
	}
	if r.ObserverID == "" {
		return errors.New("observer: report has no observer_id")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("observer: signing key is %d bytes", len(priv))
	}
	r.ObserverPub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	msg, err := r.message()
	if err != nil {
		return err
	}
	r.Signature = ed25519.Sign(priv, msg)
	return nil
}

// Verify checks the report signature under a caller-supplied key.
func (r Report) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("observer: expected key is %d bytes", len(pub))
	}
	if !bytes.Equal(r.ObserverPub, pub) {
		return errors.New("observer: observer_pub does not match the expected key")
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("observer: signature is %d bytes", len(r.Signature))
	}
	msg, err := r.message()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, r.Signature) {
		return errors.New("observer: signature invalid")
	}
	return nil
}

// Hash returns the report id. It is diagnostic only.
func (r Report) Hash() (string, error) {
	msg, err := r.message()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:]), nil
}
