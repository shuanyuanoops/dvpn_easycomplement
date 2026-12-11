package linkmeter

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// This file adds the minimal logical Flow/Session model required by stage 2.
// It is deliberately a metering/master-data model, not a routing change: the
// current MVP still uses one circuit per process, so two Flows on one process
// share the circuit, but their batches, counters and ledgers are keyed by
// (session, flow) and can never be merged. That limitation is documented in
// the final report.
//
// A Flow is a logical target-scoped conversation. A Session is one epoch-bound
// metering lifecycle inside a flow. Only an ACTIVE session may accept metered
// frames; CLOSED/EXPIRED sessions reject further metering so late frames cannot
// be added to an old lifecycle.

// SessionState is the lifecycle state of a metering session.
type SessionState string

const (
	SessionCreated SessionState = "CREATED"
	SessionActive  SessionState = "ACTIVE"
	SessionClosing SessionState = "CLOSING"
	SessionClosed  SessionState = "CLOSED"
	SessionExpired SessionState = "EXPIRED"
)

// Valid reports whether s is one of the known states.
func (s SessionState) Valid() bool {
	switch s {
	case SessionCreated, SessionActive, SessionClosing, SessionClosed, SessionExpired:
		return true
	default:
		return false
	}
}

// Flow is a logical target-scoped metering conversation. Sessions are created
// inside it; each session keeps its own epoch and per-direction counters.
type Flow struct {
	ID          string
	Destination string
	CreatedAt   time.Time

	mu       sync.Mutex
	sessions map[string]*Session
}

// NewFlow creates an empty flow.
func NewFlow(id, destination string) (*Flow, error) {
	if id == "" {
		return nil, errors.New("linkmeter: flow id is required")
	}
	return &Flow{
		ID:          id,
		Destination: destination,
		CreatedAt:   time.Now().UTC(),
		sessions:    make(map[string]*Session),
	}, nil
}

// NewSession creates a CREATED session in the flow. The caller must Activate it
// before any frame can be metered.
func (f *Flow) NewSession(id string, epoch int64) (*Session, error) {
	if f == nil {
		return nil, errors.New("linkmeter: nil flow")
	}
	if id == "" {
		return nil, errors.New("linkmeter: session id is required")
	}
	if epoch <= 0 {
		return nil, fmt.Errorf("linkmeter: session epoch %d must be positive", epoch)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.sessions[id]; exists {
		return nil, fmt.Errorf("linkmeter: flow %s already has session %s", f.ID, id)
	}
	s := &Session{
		ID:        id,
		FlowID:    f.ID,
		Epoch:     epoch,
		state:     SessionCreated,
		CreatedAt: time.Now().UTC(),
		updatedAt: time.Now().UTC(),
	}
	f.sessions[id] = s
	return s, nil
}

// Session looks up a session by id.
func (f *Flow) Session(id string) (*Session, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	return s, ok
}

// Sessions returns a snapshot of the flow's sessions.
func (f *Flow) Sessions() []*Session {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*Session, 0, len(f.sessions))
	for _, s := range f.sessions {
		out = append(out, s)
	}
	return out
}

// Counters aggregates this flow's sessions. Forward and reverse stay separate;
// there is no combined total.
func (f *Flow) Counters() Counters {
	var c Counters
	for _, s := range f.Sessions() {
		snap := s.Snapshot()
		c.Forward.Frames += snap.Counters.Forward.Frames
		c.Forward.WireBytes += snap.Counters.Forward.WireBytes
		c.Forward.Batches += snap.Counters.Forward.Batches
		c.Reverse.Frames += snap.Counters.Reverse.Frames
		c.Reverse.WireBytes += snap.Counters.Reverse.WireBytes
		c.Reverse.Batches += snap.Counters.Reverse.Batches
	}
	return c
}

// Session is one epoch-bound metering lifecycle.
type Session struct {
	ID        string
	FlowID    string
	Epoch     int64
	CreatedAt time.Time

	mu          sync.Mutex
	state       SessionState
	updatedAt   time.Time
	closeReason string
	openBatches int
	counters    Counters
}

// SessionSnapshot is a race-free view of a session.
type SessionSnapshot struct {
	ID          string       `json:"id"`
	FlowID      string       `json:"flow_id"`
	Epoch       int64        `json:"epoch"`
	State       SessionState `json:"state"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
	CloseReason string       `json:"close_reason,omitempty"`
	OpenBatches int          `json:"open_batches"`
	Counters    Counters     `json:"counters"`
}

// State returns the current state.
func (s *Session) State() SessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Snapshot returns a race-free view of the lifecycle and counters.
func (s *Session) Snapshot() SessionSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SessionSnapshot{
		ID:          s.ID,
		FlowID:      s.FlowID,
		Epoch:       s.Epoch,
		State:       s.state,
		CreatedAt:   s.CreatedAt,
		UpdatedAt:   s.updatedAt,
		CloseReason: s.closeReason,
		OpenBatches: s.openBatches,
		Counters:    s.counters,
	}
}

// Activate moves CREATED -> ACTIVE.
func (s *Session) Activate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != SessionCreated {
		return fmt.Errorf("linkmeter: session %s is %s, cannot activate", s.ID, s.state)
	}
	s.state = SessionActive
	s.updatedAt = time.Now().UTC()
	return nil
}

// BeginClose moves ACTIVE -> CLOSING. A closing session stops accepting new
// frames but retains its counters for the final receipt/audit.
func (s *Session) BeginClose() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != SessionActive {
		return fmt.Errorf("linkmeter: session %s is %s, cannot begin close", s.ID, s.state)
	}
	s.state = SessionClosing
	s.updatedAt = time.Now().UTC()
	return nil
}

// Close finishes a closing session (ACTIVE is also accepted for shutdown
// convenience) and records a reason.
func (s *Session) Close(reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != SessionClosing && s.state != SessionActive {
		return fmt.Errorf("linkmeter: session %s is %s, cannot close", s.ID, s.state)
	}
	s.state = SessionClosed
	s.closeReason = reason
	s.updatedAt = time.Now().UTC()
	return nil
}

// Expire ends a session without a normal close. Expired sessions cannot meter.
func (s *Session) Expire(reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed || s.state == SessionExpired {
		return fmt.Errorf("linkmeter: session %s is already %s", s.ID, s.state)
	}
	s.state = SessionExpired
	s.closeReason = reason
	s.updatedAt = time.Now().UTC()
	return nil
}

// RecordAccepted adds accepted wire bytes for exactly one direction. It fails
// for a non-ACTIVE session so a late frame cannot be counted into a closed or
// expired lifecycle.
func (s *Session) RecordAccepted(d Direction, frames, wireBytes int64) error {
	if frames <= 0 || wireBytes <= 0 {
		return fmt.Errorf("linkmeter: session %s got frames=%d wireBytes=%d", s.ID, frames, wireBytes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != SessionActive {
		return fmt.Errorf("linkmeter: session %s is %s; refusing to meter new frames", s.ID, s.state)
	}
	s.counters.Add(d, frames, wireBytes)
	s.updatedAt = time.Now().UTC()
	return nil
}

// RecordBatch records one closed batch for one direction.
func (s *Session) RecordBatch(d Direction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != SessionActive && s.state != SessionClosing {
		return fmt.Errorf("linkmeter: session %s is %s; refusing to record a batch", s.ID, s.state)
	}
	s.counters.AddBatch(d)
	s.updatedAt = time.Now().UTC()
	return nil
}

// OpenBatch records that a batch was opened (diagnostic state only).
func (s *Session) OpenBatch() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != SessionActive {
		return fmt.Errorf("linkmeter: session %s is %s; refusing to open a batch", s.ID, s.state)
	}
	s.openBatches++
	s.updatedAt = time.Now().UTC()
	return nil
}

// ClosedBatch records that an open batch closed.
func (s *Session) ClosedBatch() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.openBatches > 0 {
		s.openBatches--
	}
	s.updatedAt = time.Now().UTC()
}
