package qosroute

import (
	"errors"
	"time"
)

func validRatio(v float64) bool { return v >= 0 && v <= 1 }

type Policy struct {
	HardFailThreshold    int
	MinImprovementRatio  float64
	ConfirmWindows       int
	CooldownDuration     time.Duration
	SwitchWindow         time.Duration
	MaxSwitchesPerWindow int
}

func DefaultPolicy() Policy {
	return Policy{HardFailThreshold: 3, MinImprovementRatio: .15, ConfirmWindows: 3, CooldownDuration: 30 * time.Second, SwitchWindow: 10 * time.Minute, MaxSwitchesPerWindow: 3}
}

func (p Policy) valid() bool {
	return p.HardFailThreshold > 0 && p.ConfirmWindows > 0 && p.CooldownDuration >= 0 && p.SwitchWindow > 0 && p.MaxSwitchesPerWindow > 0 && validRatio(p.MinImprovementRatio)
}

// Hysteresis is owned by one controller. Observe once per completed
// window, RecordSwitch only after successful activation. Explicit times
// keep simulations independent of wall-clock jitter.
type Hysteresis struct {
	policy    Policy
	candidate string
	streak    int
	lastRound uint64
	last      time.Time
	hasLast   bool
	switches  []time.Time
}

func NewHysteresis(p Policy) (*Hysteresis, error) {
	if p == (Policy{}) {
		p = DefaultPolicy()
	}
	if !p.valid() {
		return nil, errors.New("qosroute: invalid failover policy")
	}
	return &Hysteresis{policy: p}, nil
}

// The watermark survives streak resets, but belongs to one circuit only.
func (h *Hysteresis) acceptRound(id uint64) bool {
	if id == 0 {
		return true
	}
	if id <= h.lastRound {
		return false
	}
	h.lastRound = id
	return true
}

func (h *Hysteresis) reset() { h.candidate = ""; h.streak = 0 }

func (h *Hysteresis) expire(now time.Time) {
	for len(h.switches) > 0 && now.Sub(h.switches[0]) >= h.policy.SwitchWindow {
		h.switches = h.switches[1:]
	}
}

// ObserveSoft requires consecutive improvements by the same route.
// A score of zero is already optimal. Lower scores are better.
func (h *Hysteresis) ObserveSoft(now time.Time, route string, current, backup float64) bool {
	p := h.policy
	h.expire(now)
	if route == "" || !validRatio(current) || !validRatio(backup) || backup >= current ||
		backup > current*(1-p.MinImprovementRatio) || len(h.switches) >= p.MaxSwitchesPerWindow ||
		(h.hasLast && now.Sub(h.last) < p.CooldownDuration) {
		h.reset()
		return false
	}
	if route != h.candidate {
		h.reset()
		h.candidate = route
	}
	if h.streak < p.ConfirmWindows {
		h.streak++
	}
	return h.streak >= p.ConfirmWindows
}

// Hard failures bypass all soft gates, but a completed hard switch also
// starts cooldown. Retain only the most recent cap timestamps.
func (h *Hysteresis) RecordSwitch(now time.Time) {
	h.reset()
	h.expire(now)
	h.lastRound = 0
	h.last, h.hasLast = now, true
	h.switches = append(h.switches, now)
	if len(h.switches) > h.policy.MaxSwitchesPerWindow {
		h.switches = h.switches[1:]
	}
}
