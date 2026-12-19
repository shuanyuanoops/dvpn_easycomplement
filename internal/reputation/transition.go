package reputation

// Transition describes a reputation state move.
type Transition struct {
	Previous             Status
	Current              Status
	ConsecutiveAnomalies int
	Reason               string
}

// Next applies one window verdict to the current reputation state.
//
// Rules:
//   - NORMAL + anomaly -> WATCH with a consecutive count of 1.
//   - WATCH + anomaly -> stay WATCH and count up; at RestrictedWindows the
//     state becomes RESTRICTED.
//   - RESTRICTED + anomaly -> stay RESTRICTED and keep counting (no automatic
//     escalation to SLASHED).
//   - WATCH/RESTRICTED + normal window -> NORMAL and reset the counter.
//     This package deliberately uses the permissive default: one clean window
//     clears the streak. A deployment that wants to be more conservative can
//     persist a longer clean-window requirement outside this function.
//   - SLASHED/SUSPENDED are terminal for this function: the state is returned
//     unchanged and only a governance process may clear or escalate it.
//
// Next never transitions into SLASHED. Slashing is always an external,
// evidence-backed governance decision; MaxSlashBps is reserved for that path.
func Next(prev Status, consecutiveAnomalies int, v WindowVerdict, p Params) Transition {
	if consecutiveAnomalies < 0 {
		consecutiveAnomalies = 0
	}
	switch prev {
	case Slashed, Suspended:
		return Transition{
			Previous:             prev,
			Current:              prev,
			ConsecutiveAnomalies: consecutiveAnomalies,
			Reason:               "terminal state; requires governance review",
		}
	case Normal, Watch, Restricted:
	default:
		return Transition{
			Previous:             prev,
			Current:              prev,
			ConsecutiveAnomalies: consecutiveAnomalies,
			Reason:               "unknown previous status",
		}
	}

	if !v.Anomaly {
		if v.Reason == reasonInsufficient || v.Reason == reasonInvalid {
			return Transition{
				Previous:             prev,
				Current:              prev,
				ConsecutiveAnomalies: consecutiveAnomalies,
				Reason:               "window inconclusive (" + v.Reason + "); status unchanged",
			}
		}
		switch prev {
		case Watch:
			return Transition{
				Previous:             prev,
				Current:              Normal,
				ConsecutiveAnomalies: 0,
				Reason:               "anomaly streak cleared; returned to NORMAL",
			}
		case Restricted:
			return Transition{
				Previous:             prev,
				Current:              Normal,
				ConsecutiveAnomalies: 0,
				Reason:               "no anomaly in this window; returned to NORMAL (conservative deployments may require more clean windows)",
			}
		default:
			return Transition{
				Previous:             prev,
				Current:              Normal,
				ConsecutiveAnomalies: 0,
				Reason:               "normal window",
			}
		}
	}

	switch prev {
	case Normal:
		// A single anomalous window is only a warning. It never escalates
		// directly to RESTRICTED or SLASHED.
		return Transition{
			Previous:             Normal,
			Current:              Watch,
			ConsecutiveAnomalies: 1,
			Reason:               "single anomalous window; escalated to WATCH only",
		}
	case Watch:
		streak := consecutiveAnomalies + 1
		limit := p.RestrictedWindows
		if limit <= 0 {
			limit = 1
		}
		if streak >= limit {
			return Transition{
				Previous:             Watch,
				Current:              Restricted,
				ConsecutiveAnomalies: streak,
				Reason:               "consecutive anomalous windows reached restricted threshold",
			}
		}
		return Transition{
			Previous:             Watch,
			Current:              Watch,
			ConsecutiveAnomalies: streak,
			Reason:               "anomaly continues; still below restricted threshold",
		}
	default: // Restricted
		return Transition{
			Previous:             Restricted,
			Current:              Restricted,
			ConsecutiveAnomalies: consecutiveAnomalies + 1,
			Reason:               "anomaly continues under RESTRICTED; slashing requires governance",
		}
	}
}
