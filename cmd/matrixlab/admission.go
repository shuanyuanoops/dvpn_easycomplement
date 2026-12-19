package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/torpath"
)

// auditNodeID returns the stable-ish identifier used by the admission status
// file. The operator id is preferred because the X25519 payload key rotates per
// epoch; when no operator id is advertised, the per-epoch key remains the only
// available identifier (documented limitation).
func auditNodeID(c matrix.ClientFile) string {
	if strings.TrimSpace(c.ExitOperatorID) != "" {
		return strings.ToLower(strings.TrimSpace(c.ExitOperatorID))
	}
	return strings.ToLower(hex.EncodeToString(c.ExitPub))
}

// loadAdmissionStatus reads a JSON map of node/operator id -> reputation status.
// Unknown status strings are rejected instead of silently denying every node.
func loadAdmissionStatus(path string) (map[string]string, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read admission status %q: %w", path, err)
	}
	var raw map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("decode admission status %q: %w", path, err)
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		key := strings.ToLower(strings.TrimSpace(k))
		status := strings.ToUpper(strings.TrimSpace(v))
		switch status {
		case "", torpath.StatusNormal, torpath.StatusWatch,
			torpath.StatusRestricted, torpath.StatusSuspended, torpath.StatusSlashed:
		default:
			return nil, fmt.Errorf("admission status for %q is unknown: %q", k, v)
		}
		out[key] = status
	}
	return out, nil
}

// checkExitAdmission enforces the client-side service contract before a session
// starts:
//   - a RESTRICTED/SUSPENDED/SLASHED exit is refused;
//   - an exit advertising a lower tier than the client requested is refused.
//
// It is a client-side admission gate, not a matrix filter: the matrix still
// contains every decrypted relay (the verifier requires exact coverage), but an
// honest client refuses to start a new session through a restricted exit.
func checkExitAdmission(c matrix.ClientFile, requiredTier string, status map[string]string) error {
	node := auditNodeID(c)
	if !torpath.AdmitsNewSession(status[node]) {
		return fmt.Errorf("exit %s has admission status %s and cannot receive a new session",
			node, strings.ToUpper(strings.TrimSpace(status[node])))
	}
	if strings.TrimSpace(requiredTier) != "" {
		need := torpath.TierRank(requiredTier)
		if need < 0 {
			return fmt.Errorf("unknown required tier %q", requiredTier)
		}
		have := torpath.TierRank(c.ExitTier)
		if have < need {
			return fmt.Errorf("exit %s advertises tier %q, below required %q",
				node, c.ExitTier, requiredTier)
		}
	}
	return nil
}
