package reputation

import (
	"errors"
	"math"
	"sync"
	"time"

	"dvpn-sim/internal/sampling"
)

type QoSConfig struct {
	Policy               Params
	SLA                  SLATargets
	HalfLife             time.Duration
	CleanRecoveryWindows int
	NowFn                func() time.Time
}

func DefaultQoSConfig(t Tier) (QoSConfig, error) {
	p, err := DefaultParams(t)
	if err != nil {
		return QoSConfig{}, err
	}
	sla, err := DefaultSLA(t)
	return QoSConfig{Policy: p, SLA: sla, HalfLife: 24 * time.Hour, CleanRecoveryWindows: 2}, err
}

type QoSSnapshot struct {
	Score, Weight                      float64
	UpdatedAt                          time.Time
	Status                             Status
	ConsecutiveAnomalies, CleanWindows int
}

// QoSScorer tracks one stable receipt key across sessions. Session scores
// affect ranking only. Only closed audit windows can change admission.
type QoSScorer struct {
	cfg          QoSConfig
	mu           sync.Mutex
	state        QoSSnapshot
	lastID       uint64
	lastVerdict  WindowVerdict
	lastSnapshot QoSSnapshot
}

func NewQoSScorer(cfg QoSConfig) (*QoSScorer, error) {
	p := cfg.Policy
	if p.Validate() != nil || !windowParamsValid(p) || !finite(p.SamplingRate) ||
		!finite(p.Z*p.Z) || p.MaxSlashBps != 0 || !cfg.SLA.valid() || cfg.HalfLife <= 0 || cfg.CleanRecoveryWindows < 1 {
		return nil, errors.New("reputation: invalid QoS policy")
	}
	if cfg.NowFn == nil {
		cfg.NowFn = time.Now
	}
	return &QoSScorer{cfg: cfg, state: QoSSnapshot{Score: 75, Weight: .25, Status: Normal, UpdatedAt: cfg.NowFn()}}, nil
}

func (s *QoSScorer) Snapshot() QoSSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Observe merges a session with confidence in (0,1]. Never age history
// backwards when concurrent samples arrive out of timestamp order.
func (s *QoSScorer) Observe(q SessionQuality, confidence float64) (SLAResult, error) {
	if confidence <= 0 || !fraction(confidence) {
		return SLAResult{}, errors.New("reputation: invalid confidence")
	}
	result, err := s.cfg.SLA.Evaluate(q)
	if err != nil {
		return SLAResult{}, err
	}
	now := s.cfg.NowFn()
	s.mu.Lock()
	defer s.mu.Unlock()
	a := &s.state
	if now.Before(a.UpdatedAt) {
		now = a.UpdatedAt
	}
	weight := a.Weight * math.Exp2(-float64(now.Sub(a.UpdatedAt))/float64(s.cfg.HalfLife))
	a.Weight = weight + confidence
	a.Score = max(0, min(100, a.Score+(result.Score-a.Score)*(confidence/a.Weight)))
	a.UpdatedAt = now
	return result, nil
}

// WindowSample describes one audit opportunity. Multiple failures in a
// single observation count only once. Unknown outcomes are inconclusive.
type WindowSample struct {
	Auditable                                         bool
	Unreachable, TimedOut, SevereLoss, RefusedReceipt bool
}

func (s *QoSScorer) CloseWindow(samples []WindowSample) (WindowVerdict, QoSSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeWindow(samples)
}

// CloseWindowWithID processes a positive, monotonically increasing window
// number for this scorer's relay. Retries return the original snapshot even
// if Observe has since updated the score. Use one numbering scheme per scorer.
func (s *QoSScorer) CloseWindowWithID(id uint64, samples []WindowSample) (WindowVerdict, QoSSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == 0 || id < s.lastID {
		return WindowVerdict{}, QoSSnapshot{}, errors.New("reputation: invalid or stale window ID")
	}
	if id > s.lastID {
		s.lastVerdict, s.lastSnapshot = s.closeWindow(samples)
		s.lastID = id
	}
	return s.lastVerdict, s.lastSnapshot, nil
}

func (s *QoSScorer) closeWindow(samples []WindowSample) (WindowVerdict, QoSSnapshot) {
	stats := sampling.Stats{Total: len(samples)}
	for _, v := range samples {
		if !v.Auditable {
			continue
		}
		stats.Auditable++
		if v.Unreachable || v.TimedOut || v.SevereLoss || v.RefusedReceipt {
			stats.NoResponse++
		}
	}
	p := s.cfg.Policy
	verdict := EvaluateWindow(stats, p)
	a := &s.state
	next := Next(a.Status, a.ConsecutiveAnomalies, verdict, p)
	a.ConsecutiveAnomalies = next.ConsecutiveAnomalies
	if verdict.Reason == reasonNormal && a.Status != Normal {
		a.CleanWindows++
		if a.CleanWindows < s.cfg.CleanRecoveryWindows {
			return verdict, *a
		}
	}
	a.CleanWindows = 0
	a.Status = next.Current
	return verdict, *a
}
