package sampling

// Stats summarizes one candidate set. Auditable is the denominator of
// FailureRate; the non-auditable classes are reported but never counted as
// Exit failures.
type Stats struct {
	Total               int     `json:"total"`
	Auditable           int     `json:"auditable"`
	Success             int     `json:"success"`
	NoResponse          int     `json:"no_response"`
	ConnectionFailed    int     `json:"connection_failed"`
	ClientAborted       int     `json:"client_aborted"`
	ProtocolUnsupported int     `json:"protocol_unsupported"`
	AuditIncomplete     int     `json:"audit_incomplete"`
	FailureRate         float64 `json:"failure_rate"`
}

// Summarize classifies candidates by Result and computes
//
//	FailureRate = (NoResponse + ConnectionFailed) / Auditable
//
// where Auditable is Success + NoResponse + ConnectionFailed. ClientAborted,
// ProtocolUnsupported and AuditIncomplete are excluded from both the numerator
// and the denominator, so client/protocol/evidence failures cannot inflate an
// Exit's failure rate. When Auditable is zero, FailureRate is zero.
//
// Candidates with an unrecognized Result (including the empty string) are
// counted as AuditIncomplete: missing or unparseable classifications are an
// evidence problem, not an Exit failure. Total always counts every input record.
func Summarize(candidates []Candidate) Stats {
	var s Stats
	s.Total = len(candidates)
	for _, c := range candidates {
		switch c.Result {
		case SuccessObserved:
			s.Success++
			s.Auditable++
		case NoResponse:
			s.NoResponse++
			s.Auditable++
		case ConnectionFailed:
			s.ConnectionFailed++
			s.Auditable++
		case ClientAborted:
			s.ClientAborted++
		case ProtocolUnsupported:
			s.ProtocolUnsupported++
		case AuditIncomplete:
			s.AuditIncomplete++
		default:
			s.AuditIncomplete++
		}
	}
	if s.Auditable > 0 {
		s.FailureRate = float64(s.NoResponse+s.ConnectionFailed) / float64(s.Auditable)
	}
	return s
}
