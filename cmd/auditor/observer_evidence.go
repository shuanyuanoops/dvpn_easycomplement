package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/observer"
)

// parseObserverPins resolves one or more -observer-pub values to Ed25519 public
// keys. A value is either 64 hex characters (optionally 0x-prefixed) or a file
// containing such a key. Public keys are pinned explicitly; a report's own
// observer_pub is never trusted merely because it is embedded in the JSON.
func parseObserverPins(values []string) ([]ed25519.PublicKey, error) {
	pins := make([]ed25519.PublicKey, 0, len(values))
	seen := map[string]bool{}
	add := func(raw []byte) {
		key := ed25519.PublicKey(append([]byte(nil), raw...))
		k := string(key)
		if seen[k] {
			return
		}
		seen[k] = true
		pins = append(pins, key)
	}
	for _, value := range values {
		v := strings.TrimSpace(value)
		if v == "" {
			return nil, errors.New("observer pin is empty")
		}
		if raw, ok := decodeObserverPinHex(v); ok {
			add(raw)
			continue
		}
		b, err := os.ReadFile(v)
		if err != nil {
			return nil, fmt.Errorf("observer pin %q is neither 64 hex characters nor a readable key file: %w", v, err)
		}
		raw, ok := decodeObserverPinHex(string(b))
		if !ok {
			return nil, fmt.Errorf("observer pin file %q does not contain a 32-byte hex Ed25519 public key", v)
		}
		add(raw)
	}
	return pins, nil
}

func decodeObserverPinHex(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if len(s) != ed25519.PublicKeySize*2 {
		return nil, false
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, false
	}
	return raw, true
}

// loadObserverEvidence reads and verifies observer reports against the pinned
// keys. A file that cannot be read is an input error. A file that contains
// malformed JSON becomes an invalid, untrusted evidence entry so the evidence
// audit records a signed CONFLICT finding instead of silently dropping it.
func loadObserverEvidence(paths []string, pins []ed25519.PublicKey) ([]evidence.ObserverReportEvidence, error) {
	if len(paths) > 0 && len(pins) == 0 {
		return nil, errors.New("observer reports require at least one pinned -observer-pub key (no trust-on-first-use)")
	}
	out := make([]evidence.ObserverReportEvidence, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read observer report %q: %w", path, err)
		}
		reports, decodeErr := decodeObserverReports(data)
		for _, report := range reports {
			out = append(out, verifyObserverReport(report, pins))
		}
		if decodeErr != nil {
			out = append(out, evidence.ObserverReportEvidence{
				Status: evidence.ObserverStatusInvalid,
				Valid:  false,
				Reason: fmt.Sprintf("%s: %v", filepath.Base(path), decodeErr),
			})
		}
	}
	return out, nil
}

// verifyObserverReport checks one signed report. Structure, sample hash, report
// hash and signature are all re-derived here; the report is never trusted just
// because it names its own ObserverPub. SettlementEligible is always false, and
// a report that claims otherwise is rejected.
func verifyObserverReport(report observer.Report, pins []ed25519.PublicKey) evidence.ObserverReportEvidence {
	entry := evidence.ObserverReportEvidence{
		ObserverID:       report.ObserverID,
		ObservationPoint: string(report.ObservationPoint),
		Direction:        string(report.Direction),
		EvidenceLevel:    report.EvidenceLevel,
		WindowStart:      report.WindowStart,
		WindowEnd:        report.WindowEnd,
		Status:           string(report.Status),
	}
	if hash, err := report.Hash(); err == nil {
		entry.ReportHash = hash
	}
	err := report.Validate()
	if err == nil && report.SettlementEligible() {
		err = errors.New("observer report claims settlement eligibility; observer evidence is advisory only")
	}
	if err == nil {
		matched := false
		for _, pin := range pins {
			if report.Verify(pin) == nil {
				matched = true
				break
			}
		}
		if !matched {
			err = errors.New("observer signature/hash does not verify under any pinned observer key")
			if len(pins) == 1 && !bytes.Equal(report.ObserverPub, pins[0]) {
				err = fmt.Errorf("observer_pub %x does not match the pinned key %x",
					report.ObserverPub, pins[0])
			}
		}
	}
	if err != nil {
		entry.Valid = false
		entry.Status = evidence.ObserverStatusInvalid
		entry.Reason = err.Error()
		return entry
	}
	entry.Valid = true
	return entry
}

// decodeObserverReports accepts a single JSON object, an array of reports, or
// concatenated/JSONL objects. The observer's JSONL store is therefore readable
// without a new format.
func decodeObserverReports(data []byte) ([]observer.Report, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("file is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var out []observer.Report
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return out, fmt.Errorf("decode observer report JSON: %w", err)
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		if raw[0] == '[' {
			var arr []json.RawMessage
			if err := json.Unmarshal(raw, &arr); err != nil {
				return out, fmt.Errorf("decode observer report array: %w", err)
			}
			for _, item := range arr {
				var report observer.Report
				if err := json.Unmarshal(item, &report); err != nil {
					return out, fmt.Errorf("decode observer report: %w", err)
				}
				out = append(out, report)
			}
			continue
		}
		var report observer.Report
		if err := json.Unmarshal(raw, &report); err != nil {
			return out, fmt.Errorf("decode observer report: %w", err)
		}
		out = append(out, report)
	}
	if len(out) == 0 {
		return nil, errors.New("file contains no observer report")
	}
	return out, nil
}
