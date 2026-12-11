// Package observer implements the Stage 2 independent observer deployed at an
// exit. It is intentionally separate from exitmeter: the observer process does
// not read the exit's in-memory ExitMeter and does not share its counters.
//
// The implementation observes two distinct, interface-wide kernel counter
// sources through sysfs (/sys/class/net/<iface>/statistics):
//
//	exit_tun     the exit TUN interface (logical IP packets)
//	exit_public  the exit public/egress interface (host-visible interface traffic)
//
// Each source is reported separately for the two counter directions
// (TX/RX), and is never added to the other source. The direction mapping is
// point-specific because TUN counters are named from the kernel's viewpoint:
// the exit writes forward IP packets into the TUN, which the kernel counts as
// TUN RX, while reverse packets read by the exit are counted as TUN TX. Thus
// TUN RX maps to FORWARD and TUN TX maps to REVERSE. On the public interface
// TX is outbound (FORWARD) and RX is inbound (REVERSE). Public-interface
// counters include unrelated host traffic and post-NAT/encapsulation bytes, so
// they cannot be attributed to a session.
//
// Evidence level: this package uses full kernel interface counters, not packet
// capture. There is no AF_PACKET/libpcap sampler here, no payload is captured,
// and capture-drop counters are therefore unavailable (nil), not reported as
// zero. The report carries an explicit EvidenceLevel and Sampling label so an
// auditor cannot mistake kernel counters for packet capture. If a deployment
// later adds AF_PACKET, it must detect permission/availability failures and
// keep the evidence level honest; it must never fabricate a capture.
//
// The observer report is advisory evidence only. It is NOT a settlement input:
// Report.SettlementEligible always returns false, the settlement chain never
// imports this package, and there is no amount, price or eligibility field
// here. A missing or stopped observer must never stop forwarding or
// settlement. The report contains no payload and no source/destination
// address. It also makes no session-level correlation claim: interface-wide
// counters are reported as interface-wide counters.
package observer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Version is the observer report schema version. Version 1 reserved a shape
// for a future observer; version 2 adds interface counters and windowed
// evidence. The report hash/domain changes with the schema so an old signed
// report is never silently reinterpreted.
const Version = 2

// Domain prefixes the signed report body. Changing it invalidates old
// signatures instead of silently reinterpreting a report.
const Domain = "dvpn-observer-report-v2"

// SampleDomain prefixes the sample hash preimage.
const SampleDomain = "dvpn-observer-sample-v1"

// ReportHashDomain prefixes the report-hash preimage.
const ReportHashDomain = "dvpn-observer-report-hash-v1"

// AdvisoryOnly states the policy in code as well as documentation.
const AdvisoryOnly = true

// Evidence levels. These strings are part of the report and must not be
// changed without a schema change.
const (
	// EvidenceSysfsCounters means the numbers came from kernel interface
	// counters in sysfs. It is full interface accounting, not packet capture.
	EvidenceSysfsCounters = "sysfs_kernel_interface_counters"
	// EvidenceAFPacketCapture is reserved for a future AF_PACKET sampler.
	// This package never emits it.
	EvidenceAFPacketCapture = "af_packet_capture"
)

// Sampling modes. This package only emits SamplingFullInterfaceCounters.
const (
	SamplingFullInterfaceCounters = "full_interface_kernel_counters"
	SamplingSampledPackets        = "sampled_packet_capture"
)

// Scope makes the aggregation boundary explicit.
const ScopeInterfaceWide = "interface_wide"

// Direction is the observed direction. It is deliberately a local type so this
// package has no dependency on the settlement or link packages.
type Direction string

const (
	Forward Direction = "FORWARD"
	Reverse Direction = "REVERSE"
)

// Counter is the kernel counter direction. TX/RX are the interface's own
// counters; the mapping to FORWARD/REVERSE is declared per observation point.
type Counter string

const (
	TX Counter = "TX"
	RX Counter = "RX"
)

// ObservationPoint names one of the two independent observation locations.
type ObservationPoint string

const (
	// PointExitTUN observes the exit TUN interface. The TUN carries logical IP
	// packets; the counters are interface-wide.
	PointExitTUN ObservationPoint = "exit_tun"
	// PointExitPublic observes the exit public/egress interface. The counters
	// are interface-wide and include unrelated host traffic.
	PointExitPublic ObservationPoint = "exit_public"
)

// Status is the report's evidence status.
type Status string

const (
	// StatusObserved means the counters were read at both ends of the window
	// and no drop, reset, or coverage limitation was detected.
	StatusObserved Status = "OBSERVED"
	// StatusIncomplete means evidence exists but is incomplete: counter reset,
	// capture drops, or coverage below 1.
	StatusIncomplete Status = "INCOMPLETE"
	// StatusUnavailable means the window could not be observed.
	StatusUnavailable Status = "UNAVAILABLE"
)

// Report is the signed, advisory observer report for one observation point,
// one direction and one window. It contains no payload and no address.
type Report struct {
	Version    int    `json:"version"`
	ObserverID string `json:"observer_id"`

	// EvidenceLevel and Sampling state exactly how the numbers were obtained.
	EvidenceLevel string `json:"evidence_level"`
	Sampling      string `json:"sampling"`
	Scope         string `json:"scope"`

	ObservationPoint ObservationPoint `json:"observation_point"`
	InterfaceID      string           `json:"interface_id"`
	InterfaceIndex   int              `json:"interface_index,omitempty"`

	WindowStart int64 `json:"window_start_unix_nano"`
	WindowEnd   int64 `json:"window_end_unix_nano"`

	Direction Direction `json:"direction"`
	Counter   Counter   `json:"counter"`

	// PacketsSeen and BytesSeen are the counter deltas for this window.
	PacketsSeen uint64 `json:"packets_seen"`
	BytesSeen   uint64 `json:"bytes_seen"`

	// CaptureDrops is nil when capture-drop accounting is not available. It is
	// only set for an actual packet capture backend. Kernel counters do not
	// provide drop counts, so this implementation leaves it nil rather than
	// claiming zero drops.
	CaptureDrops          *uint64 `json:"capture_drops,omitempty"`
	CaptureDropsAvailable bool    `json:"capture_drops_available"`

	Coverage float64 `json:"coverage"`

	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`

	// Boundary explains what the numbers do and do not cover.
	Boundary string `json:"boundary"`

	// SampleHash hashes the observation fields; ReportHash hashes the whole
	// report except ReportHash and Signature. Both are independently
	// recomputable by a verifier.
	SampleHash string `json:"sample_hash"`
	ReportHash string `json:"report_hash,omitempty"`

	ObserverPub []byte `json:"observer_pub,omitempty"`
	Signature   []byte `json:"signature,omitempty"`
}

// SettlementEligible is always false. It exists so a caller that tries to feed
// observer data into settlement gets an explicit refusal, not a silent value.
func (r Report) SettlementEligible() bool { return false }

// Validate checks structure and field consistency. It does not recompute the
// hashes or verify the signature; Verify does both.
func (r Report) Validate() error {
	if r.Version != Version {
		return fmt.Errorf("observer: version %d, want %d", r.Version, Version)
	}
	if r.ObserverID == "" {
		return errors.New("observer: report has no observer_id")
	}
	switch r.EvidenceLevel {
	case EvidenceSysfsCounters:
		if r.Sampling != SamplingFullInterfaceCounters {
			return fmt.Errorf("observer: sysfs evidence has sampling %q", r.Sampling)
		}
		// Kernel interface counters cannot provide packet-capture drop counts.
		if r.CaptureDropsAvailable {
			return errors.New("observer: sysfs evidence claims capture-drop accounting")
		}
	case EvidenceAFPacketCapture:
		if r.Sampling != SamplingSampledPackets {
			return fmt.Errorf("observer: AF_PACKET evidence has sampling %q", r.Sampling)
		}
	default:
		return fmt.Errorf("observer: unknown evidence_level %q", r.EvidenceLevel)
	}
	if r.Scope != ScopeInterfaceWide {
		return fmt.Errorf("observer: unknown scope %q", r.Scope)
	}
	switch r.ObservationPoint {
	case PointExitTUN, PointExitPublic:
	default:
		return fmt.Errorf("observer: unknown observation_point %q", r.ObservationPoint)
	}
	if !validInterfaceName(r.InterfaceID) {
		return fmt.Errorf("observer: invalid interface_id %q", r.InterfaceID)
	}
	if r.InterfaceIndex < 0 {
		return fmt.Errorf("observer: negative interface_index %d", r.InterfaceIndex)
	}
	if r.WindowStart <= 0 {
		return errors.New("observer: report has no positive window_start")
	}
	if r.WindowEnd < r.WindowStart {
		return fmt.Errorf("observer: window_end %d before window_start %d", r.WindowEnd, r.WindowStart)
	}
	switch r.Direction {
	case Forward, Reverse:
	default:
		return fmt.Errorf("observer: unknown direction %q", r.Direction)
	}
	switch r.Counter {
	case TX, RX:
	default:
		return fmt.Errorf("observer: unknown counter %q", r.Counter)
	}
	switch r.Status {
	case StatusObserved, StatusIncomplete, StatusUnavailable:
	default:
		return fmt.Errorf("observer: unknown status %q", r.Status)
	}
	if math.IsNaN(r.Coverage) || math.IsInf(r.Coverage, 0) || r.Coverage < 0 || r.Coverage > 1 {
		return fmt.Errorf("observer: coverage %v outside [0,1]", r.Coverage)
	}
	if r.CaptureDropsAvailable && r.CaptureDrops == nil {
		return errors.New("observer: capture_drops_available is true but capture_drops is nil")
	}
	if !r.CaptureDropsAvailable && r.CaptureDrops != nil {
		return errors.New("observer: capture_drops is set but capture_drops_available is false")
	}
	if r.Status == StatusObserved {
		if r.Coverage < 1 {
			return fmt.Errorf("observer: OBSERVED report has coverage %v", r.Coverage)
		}
		if r.CaptureDrops != nil && *r.CaptureDrops > 0 {
			return fmt.Errorf("observer: OBSERVED report has %d capture drops", *r.CaptureDrops)
		}
	}
	if r.Boundary == "" {
		return errors.New("observer: report has no boundary text")
	}
	if !isHexDigest(r.SampleHash) {
		return fmt.Errorf("observer: sample_hash is not a 32-byte hex digest")
	}
	if !isHexDigest(r.ReportHash) {
		return fmt.Errorf("observer: report_hash is not a 32-byte hex digest")
	}
	if len(r.ObserverPub) != 0 && len(r.ObserverPub) != ed25519.PublicKeySize {
		return fmt.Errorf("observer: observer_pub is %d bytes", len(r.ObserverPub))
	}
	if len(r.Signature) != 0 && len(r.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("observer: signature is %d bytes", len(r.Signature))
	}
	if len(r.Signature) != 0 && len(r.ObserverPub) != ed25519.PublicKeySize {
		return errors.New("observer: signed report has no observer_pub")
	}
	return nil
}

func isHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	if strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// sampleHashBody is the canonical observation sample. It contains only fields
// that also appear in Report, so a verifier can recompute SampleHash.
type sampleHashBody struct {
	EvidenceLevel         string           `json:"evidence_level"`
	ObservationPoint      ObservationPoint `json:"observation_point"`
	InterfaceID           string           `json:"interface_id"`
	InterfaceIndex        int              `json:"interface_index"`
	WindowStart           int64            `json:"window_start_unix_nano"`
	WindowEnd             int64            `json:"window_end_unix_nano"`
	Direction             Direction        `json:"direction"`
	Counter               Counter          `json:"counter"`
	PacketsSeen           uint64           `json:"packets_seen"`
	BytesSeen             uint64           `json:"bytes_seen"`
	CaptureDrops          *uint64          `json:"capture_drops,omitempty"`
	CaptureDropsAvailable bool             `json:"capture_drops_available"`
	Coverage              float64          `json:"coverage"`
	Sampling              string           `json:"sampling"`
	Status                Status           `json:"status"`
}

func (r Report) sampleBody() sampleHashBody {
	return sampleHashBody{
		EvidenceLevel:         r.EvidenceLevel,
		ObservationPoint:      r.ObservationPoint,
		InterfaceID:           r.InterfaceID,
		InterfaceIndex:        r.InterfaceIndex,
		WindowStart:           r.WindowStart,
		WindowEnd:             r.WindowEnd,
		Direction:             r.Direction,
		Counter:               r.Counter,
		PacketsSeen:           r.PacketsSeen,
		BytesSeen:             r.BytesSeen,
		CaptureDrops:          r.CaptureDrops,
		CaptureDropsAvailable: r.CaptureDropsAvailable,
		Coverage:              r.Coverage,
		Sampling:              r.Sampling,
		Status:                r.Status,
	}
}

// ComputeSampleHash recomputes the hash of the observation fields.
func (r Report) ComputeSampleHash() (string, error) {
	b, err := json.Marshal(r.sampleBody())
	if err != nil {
		return "", fmt.Errorf("observer: encode sample: %w", err)
	}
	sum := sha256.Sum256(append([]byte(SampleDomain+"\n"), b...))
	return hex.EncodeToString(sum[:]), nil
}

// ComputeReportHash recomputes the report hash. The report hash deliberately
// excludes itself and the signature so it is stable before signing.
func (r Report) ComputeReportHash() (string, error) {
	c := r
	c.ReportHash = ""
	c.Signature = nil
	b, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("observer: encode report hash input: %w", err)
	}
	sum := sha256.Sum256(append([]byte(ReportHashDomain+"\n"), b...))
	return hex.EncodeToString(sum[:]), nil
}

func (r Report) message() ([]byte, error) {
	c := r
	c.Signature = nil
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("observer: encode report: %w", err)
	}
	out := make([]byte, 0, len(Domain)+1+len(b))
	out = append(out, Domain...)
	out = append(out, '\n')
	out = append(out, b...)
	return out, nil
}

// Sign fills ObserverPub, recomputes both hashes, validates the report and
// signs the canonical body with the observer's independent Ed25519 key.
func (r *Report) Sign(priv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("observer: nil report")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("observer: signing key is %d bytes", len(priv))
	}
	r.ObserverPub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)

	sampleHash, err := r.ComputeSampleHash()
	if err != nil {
		return err
	}
	r.SampleHash = sampleHash

	reportHash, err := r.ComputeReportHash()
	if err != nil {
		return err
	}
	r.ReportHash = reportHash

	if err := r.Validate(); err != nil {
		return err
	}
	msg, err := r.message()
	if err != nil {
		return err
	}
	r.Signature = ed25519.Sign(priv, msg)
	return nil
}

// Verify checks the report structure, both hashes and the signature under a
// caller-supplied key. The report is never trusted merely because it names its
// own ObserverPub.
func (r Report) Verify(pub ed25519.PublicKey) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("observer: expected key is %d bytes", len(pub))
	}
	if !bytes.Equal(r.ObserverPub, pub) {
		return errors.New("observer: observer_pub does not match the expected key")
	}
	wantSample, err := r.ComputeSampleHash()
	if err != nil {
		return err
	}
	if r.SampleHash != wantSample {
		return errors.New("observer: sample_hash does not match the observation fields")
	}
	wantReport, err := r.ComputeReportHash()
	if err != nil {
		return err
	}
	if r.ReportHash != wantReport {
		return errors.New("observer: report_hash does not match the report body")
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

// Hash returns the report id. It is recomputed from the body, so a tampered
// report does not simply return its stale ReportHash field.
func (r Report) Hash() (string, error) {
	return r.ComputeReportHash()
}

// Marshal encodes a report as indented JSON.
func Marshal(r Report) ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// Unmarshal parses a report. Structure and signature are checked by Validate
// and Verify.
func Unmarshal(b []byte) (Report, error) {
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("observer: decode report: %w", err)
	}
	return r, nil
}
