// Package exitmeter implements the exit-position measurement counters that are
// independent of the L1 WireBytes ledger.
//
// The exit is the only node that decrypts payload and touches the local TUN
// device, so it can count four different things:
//
//	AcceptedIPForward  decrypted IP bytes the exit accepted for forwarding
//	AcceptedIPReverse  IP bytes the exit accepted from its local network side
//	EgressBytes        bytes the local TUN write call accepted for forward data
//	IngressBytes       bytes the local TUN read call returned for reverse data
//
// These numbers are deliberately kept in a separate package, with separate
// counters and a separate signed record. They are never added to, subtracted
// from, compared with, or min()-ed against L1 WireBytes. WireBytes counts
// received ciphertext on an adjacent link (including frame overhead); the exit
// counters count plaintext IP bytes and local TUN API results. Different
// boundaries and different units cannot produce a combined settlement value.
//
// Egress is labelled "exit-local send accepted bytes": a successful TUN write
// means the local kernel accepted the bytes, not that a physical NIC, a remote
// host, or a website received or processed them. Ingress similarly means a
// local TUN read returned bytes; it is not proof that the wider Internet
// delivered them. This package makes no physical-delivery claim.
//
// A meter is scoped to one (session, flow, epoch). A Registry keeps meters
// separate so counters from different flows or sessions can never be merged.
// Closing a meter stops further accumulation; late packets are rejected.
package exitmeter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Version is the exit-meter record schema version.
const Version = 1

// Domain prefixes the signed exit-meter record. Changing it invalidates old
// signatures instead of silently reinterpreting a record.
const Domain = "dvpn-exit-meter-v1"

// Direction names used by the record. The meter covers both directions, and
// every record declares both scopes explicitly.
const (
	DirectionForward = "FORWARD"
	DirectionReverse = "REVERSE"
)

// Unit strings make the measurement boundary explicit in every record. A
// consumer must not interpret these counters as L1 WireBytes.
const (
	UnitCredits  = "credits"
	UnitBytes    = "bytes"
	UnitIPBytes  = "ip_bytes"
	UnitEgress   = "exit_local_send_accepted_bytes"
	UnitIngress  = "exit_local_receive_bytes"
	BoundaryText = "exit-local counters; independent of L1 WireBytes; not proof of physical or website delivery"
)

// Units declares what each counter means. It is part of the signed record so a
// reader cannot silently change the interpretation.
type Units struct {
	// Authorized is "credits" when Granted/ConsumedCredits are used, or
	// "bytes" when AuthorizedBytes is the explicit byte authorization.
	Authorized string `json:"authorized"`
	AcceptedIP string `json:"accepted_ip"`
	Egress     string `json:"egress"`
	Ingress    string `json:"ingress"`
}

// DefaultUnits is the only unit declaration this package emits.
func DefaultUnits() Units {
	return Units{
		Authorized: UnitBytes,
		AcceptedIP: UnitIPBytes,
		Egress:     UnitEgress,
		Ingress:    UnitIngress,
	}
}

// Validate checks that the units are one of the recognized declarations.
func (u Units) Validate() error {
	if u.Authorized != UnitCredits && u.Authorized != UnitBytes {
		return fmt.Errorf("exitmeter: unknown authorized unit %q", u.Authorized)
	}
	if u.AcceptedIP != UnitIPBytes {
		return fmt.Errorf("exitmeter: unknown accepted-ip unit %q", u.AcceptedIP)
	}
	if u.Egress != UnitEgress {
		return fmt.Errorf("exitmeter: unknown egress unit %q", u.Egress)
	}
	if u.Ingress != UnitIngress {
		return fmt.Errorf("exitmeter: unknown ingress unit %q", u.Ingress)
	}
	return nil
}

// Counters is the complete per-(session,flow,epoch) measurement. Granted and
// Consumed credits are authorizations/consumption only; they are not traffic
// counters. AuthorizedBytes is the explicit byte fallback when the deployment
// has no credit unit. AcceptedIPForward/Reverse are plaintext IP bytes; Egress
// and Ingress are local TUN API results with their own boundaries.
type Counters struct {
	GrantedCredits  uint64 `json:"granted_credits"`
	ConsumedCredits uint64 `json:"consumed_credits"`
	AuthorizedBytes uint64 `json:"authorized_bytes"`

	AcceptedIPForward uint64 `json:"accepted_ip_forward"`
	AcceptedIPReverse uint64 `json:"accepted_ip_reverse"`

	EgressBytes  uint64 `json:"egress_bytes"`
	IngressBytes uint64 `json:"ingress_bytes"`
}

// Record is the signed, structured exit meter for one session/flow/epoch. It
// is written as a standalone JSON document per session/flow. It is evidence
// about the exit's own counters, not an L1 receipt and not a settlement input
// by itself.
type Record struct {
	Version int    `json:"version"`
	Session string `json:"session"`
	FlowID  string `json:"flow_id"`
	Epoch   int64  `json:"epoch"`

	// MeterPub is the exit's Ed25519 identity. In matrixlab it is the same
	// receipt key the exit names in its signed usage claim, so the auditor can
	// pin it to ClaimReceiptPub.
	MeterPub []byte `json:"meter_pub"`

	// Directions explicitly declares the scopes covered by this record. Both
	// directions are always present; the counters carry which direction had
	// activity.
	Directions []string `json:"directions"`

	Counters Counters `json:"counters"`
	Units    Units    `json:"units"`

	Boundary  string `json:"boundary"`
	CreatedAt int64  `json:"created_at"`

	Signature []byte `json:"signature,omitempty"`
}

// Validate checks the record structure and unit declarations. It does not
// verify the signature; call Verify for that.
func (r Record) Validate() error {
	if r.Version != Version {
		return fmt.Errorf("exitmeter: record version %d, want %d", r.Version, Version)
	}
	if r.Session == "" {
		return errors.New("exitmeter: record has no session")
	}
	if r.FlowID == "" {
		return errors.New("exitmeter: record has no flow_id")
	}
	if r.Epoch <= 0 {
		return fmt.Errorf("exitmeter: record epoch %d must be positive", r.Epoch)
	}
	if len(r.MeterPub) != ed25519.PublicKeySize {
		return fmt.Errorf("exitmeter: meter_pub is %d bytes, want %d",
			len(r.MeterPub), ed25519.PublicKeySize)
	}
	if err := r.Units.Validate(); err != nil {
		return err
	}
	if r.Boundary == "" {
		return errors.New("exitmeter: record has no measurement boundary")
	}
	if r.CreatedAt <= 0 {
		return errors.New("exitmeter: record has no created_at")
	}
	if len(r.Directions) != 2 {
		return fmt.Errorf("exitmeter: record declares %d directions, want 2", len(r.Directions))
	}
	have := map[string]bool{}
	for _, d := range r.Directions {
		if d != DirectionForward && d != DirectionReverse {
			return fmt.Errorf("exitmeter: unknown direction %q", d)
		}
		have[d] = true
	}
	if !have[DirectionForward] || !have[DirectionReverse] {
		return errors.New("exitmeter: record must declare FORWARD and REVERSE")
	}
	if r.Counters.GrantedCredits > 0 && r.Counters.ConsumedCredits > r.Counters.GrantedCredits {
		return fmt.Errorf("exitmeter: consumed credits %d exceed granted %d",
			r.Counters.ConsumedCredits, r.Counters.GrantedCredits)
	}
	if r.Counters.EgressBytes > r.Counters.AcceptedIPForward {
		return fmt.Errorf("exitmeter: egress bytes %d exceed accepted forward IP bytes %d",
			r.Counters.EgressBytes, r.Counters.AcceptedIPForward)
	}
	if r.Counters.AcceptedIPReverse > r.Counters.IngressBytes {
		return fmt.Errorf("exitmeter: accepted reverse IP bytes %d exceed ingress bytes %d",
			r.Counters.AcceptedIPReverse, r.Counters.IngressBytes)
	}
	return nil
}

func (r Record) message() ([]byte, error) {
	c := r
	c.Signature = nil
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("exitmeter: encode record: %w", err)
	}
	out := make([]byte, 0, len(Domain)+1+len(b))
	out = append(out, Domain...)
	out = append(out, '\n')
	out = append(out, b...)
	return out, nil
}

// Sign fills MeterPub from priv and signs the record. The record must already
// be structurally valid.
func (r *Record) Sign(priv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("exitmeter: nil record")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("exitmeter: signing key is %d bytes, want %d",
			len(priv), ed25519.PrivateKeySize)
	}
	r.MeterPub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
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

// Verify checks the record structure and signature under pub. The caller must
// pass the expected exit key; a record is never trusted because it names its
// own MeterPub.
func (r Record) Verify(pub ed25519.PublicKey) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("exitmeter: expected key is %d bytes, want %d",
			len(pub), ed25519.PublicKeySize)
	}
	if !bytes.Equal(r.MeterPub, pub) {
		return fmt.Errorf("exitmeter: meter_pub %x, want %x", r.MeterPub, pub)
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("exitmeter: signature is %d bytes, want %d",
			len(r.Signature), ed25519.SignatureSize)
	}
	msg, err := r.message()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, r.Signature) {
		return errors.New("exitmeter: record signature invalid")
	}
	return nil
}

// Hash is the stable record id: SHA-256 of the canonical signed message. It is
// safe to put this hash in an audit report; the raw record stays off-chain.
func (r Record) Hash() (string, error) {
	msg, err := r.message()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:]), nil
}

// Marshal encodes a record as JSON.
func Marshal(r Record) ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// Unmarshal parses a record.
func Unmarshal(b []byte) (Record, error) {
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("exitmeter: decode record: %w", err)
	}
	return r, nil
}

// Meter is the mutable counter set for exactly one (session, flow, epoch).
// Every mutation is locked; reads return a copy so a periodic writer cannot
// observe a torn counter set.
type Meter struct {
	mu       sync.Mutex
	session  string
	flowID   string
	epoch    int64
	counters Counters
	closed   bool
	reason   string
}

var (
	// ErrClosed means the meter was closed and no longer accepts updates.
	ErrClosed = errors.New("exitmeter: meter is closed")
)

// NewMeter creates a meter. authorizedBytes is an optional explicit byte
// authorization; pass 0 when the deployment has no authorization bound to this
// exit. Credits can be set later with SetGrantedCredits.
func NewMeter(session, flowID string, epoch int64, authorizedBytes uint64) (*Meter, error) {
	if session == "" {
		return nil, errors.New("exitmeter: session is required")
	}
	if flowID == "" {
		return nil, errors.New("exitmeter: flow id is required")
	}
	if epoch <= 0 {
		return nil, fmt.Errorf("exitmeter: epoch %d must be positive", epoch)
	}
	return &Meter{
		session: session,
		flowID:  flowID,
		epoch:   epoch,
		counters: Counters{
			AuthorizedBytes: authorizedBytes,
		},
	}, nil
}

// Session returns the meter's session.
func (m *Meter) Session() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

// FlowID returns the meter's flow id.
func (m *Meter) FlowID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flowID
}

// Epoch returns the meter's epoch.
func (m *Meter) Epoch() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.epoch
}

// SetGrantedCredits records an authorization in credits. It is not a traffic
// counter and can only be raised before consumption, never below consumption.
func (m *Meter) SetGrantedCredits(n uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	if n < m.counters.ConsumedCredits {
		return fmt.Errorf("exitmeter: granted credits %d below consumed %d",
			n, m.counters.ConsumedCredits)
	}
	m.counters.GrantedCredits = n
	return nil
}

// SetAuthorizedBytes sets the explicit byte authorization. It is not traffic.
func (m *Meter) SetAuthorizedBytes(n uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	m.counters.AuthorizedBytes = n
	return nil
}

// AddConsumedCredits records credit consumption, independent of the byte
// counters. Callers that use credits must still keep traffic in the dedicated
// byte counters.
func (m *Meter) AddConsumedCredits(n uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	m.counters.ConsumedCredits += n
	return nil
}

func add(m *Meter, n int, dst *uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	if n < 0 {
		return fmt.Errorf("exitmeter: negative counter delta %d", n)
	}
	if n == 0 {
		return nil
	}
	if *dst > ^uint64(0)-uint64(n) {
		return errors.New("exitmeter: counter overflow")
	}
	*dst += uint64(n)
	return nil
}

// AddAcceptedIPForward counts decrypted IP bytes the exit accepted.
func (m *Meter) AddAcceptedIPForward(n int) error {
	return add(m, n, &m.counters.AcceptedIPForward)
}

// AddAcceptedIPReverse counts IP bytes accepted from the exit's local network
// side (the reverse TUN read).
func (m *Meter) AddAcceptedIPReverse(n int) error {
	return add(m, n, &m.counters.AcceptedIPReverse)
}

// AddEgress counts local send-accepted bytes. "Accepted" means the local API
// accepted them, not that any physical interface or remote peer received them.
func (m *Meter) AddEgress(n int) error {
	return add(m, n, &m.counters.EgressBytes)
}

// AddIngress counts local receive bytes returned by the exit's TUN read.
func (m *Meter) AddIngress(n int) error {
	return add(m, n, &m.counters.IngressBytes)
}

// RecordEgress counts a TUN write result only when the write succeeded. A
// failed or zero-byte write never increases Egress. This is the exact
// integration used by matrixlab so the "failed write is not delivery" boundary
// is testable without a real TUN device.
func (m *Meter) RecordEgress(n int, err error) error {
	if err != nil || n <= 0 {
		return nil
	}
	return m.AddEgress(n)
}

// RecordIngress counts a TUN read result only when it returned bytes.
func (m *Meter) RecordIngress(n int, err error) error {
	if err != nil || n <= 0 {
		return nil
	}
	return m.AddIngress(n)
}

// Counters returns a copy of the current counters.
func (m *Meter) Counters() Counters {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counters
}

// Close stops the meter. Subsequent counter updates fail with ErrClosed, so a
// late packet can never be filed into a closed session.
func (m *Meter) Close(reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	m.closed = true
	m.reason = reason
	return nil
}

// Closed reports whether the meter is closed.
func (m *Meter) Closed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

// CloseReason returns the reason recorded by Close.
func (m *Meter) CloseReason() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reason
}

// Record snapshots the meter into an unsigned record. Sign it before writing.
func (m *Meter) Record() Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	units := DefaultUnits()
	if m.counters.GrantedCredits > 0 {
		units.Authorized = UnitCredits
	}
	return Record{
		Version:    Version,
		Session:    m.session,
		FlowID:     m.flowID,
		Epoch:      m.epoch,
		Directions: []string{DirectionForward, DirectionReverse},
		Counters:   m.counters,
		Units:      units,
		Boundary:   BoundaryText,
		CreatedAt:  time.Now().Unix(),
	}
}

func key(session, flowID string, epoch int64) string {
	return fmt.Sprintf("%d\x00%s\x00%s", epoch, session, flowID)
}

// Registry owns independent meters keyed by (epoch, session, flow). It never
// aggregates counters across keys.
type Registry struct {
	mu     sync.Mutex
	meters map[string]*Meter
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{meters: map[string]*Meter{}}
}

// Get returns the meter for (session, flow, epoch), creating it if needed.
// authorizedBytes is only applied on creation; later calls do not overwrite an
// existing authorization.
func (r *Registry) Get(session, flowID string, epoch int64, authorizedBytes uint64) (*Meter, error) {
	k := key(session, flowID, epoch)
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.meters[k]; ok {
		return m, nil
	}
	m, err := NewMeter(session, flowID, epoch, authorizedBytes)
	if err != nil {
		return nil, err
	}
	r.meters[k] = m
	return m, nil
}

// Lookup returns the existing meter, if any.
func (r *Registry) Lookup(session, flowID string, epoch int64) (*Meter, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.meters[key(session, flowID, epoch)]
	return m, ok
}

// Close closes one meter. It is idempotent only in the sense that an unknown
// meter reports false; a second Close returns ErrClosed.
func (r *Registry) Close(session, flowID string, epoch int64, reason string) error {
	m, ok := r.Lookup(session, flowID, epoch)
	if !ok {
		return fmt.Errorf("exitmeter: no meter for session=%q flow=%q epoch=%d", session, flowID, epoch)
	}
	return m.Close(reason)
}

// Records snapshots every meter in deterministic (session, flow, epoch) order.
func (r *Registry) Records() []Record {
	r.mu.Lock()
	ms := make([]*Meter, 0, len(r.meters))
	for _, m := range r.meters {
		ms = append(ms, m)
	}
	r.mu.Unlock()
	out := make([]Record, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Record())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Session != out[j].Session {
			return out[i].Session < out[j].Session
		}
		if out[i].FlowID != out[j].FlowID {
			return out[i].FlowID < out[j].FlowID
		}
		return out[i].Epoch < out[j].Epoch
	})
	return out
}
