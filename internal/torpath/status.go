package torpath

import (
	"encoding/hex"
	"strings"
)

// Admission status values mirrored from the auditor/reputation layer. They are
// kept as strings so torpath does not depend on the audit package.
const (
	StatusNormal     = "NORMAL"
	StatusWatch      = "WATCH"
	StatusRestricted = "RESTRICTED"
	StatusSuspended  = "SUSPENDED"
	StatusSlashed    = "SLASHED"
)

// AdmitsNewSession reports whether a node in this status may receive new
// sessions. NORMAL and WATCH are admitted; WATCH is expected to be sampled more
// aggressively by the caller. RESTRICTED, SUSPENDED, SLASHED and unknown
// non-empty statuses fail closed.
func AdmitsNewSession(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "", StatusNormal, StatusWatch:
		return true
	default:
		return false
	}
}

// FilterRelaysByStatus removes relays whose status does not admit new sessions.
// status is keyed by lower-case hex(relay pub). The returned excluded slice is
// also lower-case hex and sorted by input order, for operator diagnostics.
func FilterRelaysByStatus(relays []RelayInfo, status map[string]string) ([]RelayInfo, []string) {
	if len(relays) == 0 {
		return nil, nil
	}
	out := make([]RelayInfo, 0, len(relays))
	var excluded []string
	for _, r := range relays {
		key := strings.ToLower(hex.EncodeToString(r.Pub))
		if !AdmitsNewSession(status[key]) {
			excluded = append(excluded, key)
			continue
		}
		out = append(out, r)
	}
	return out, excluded
}
