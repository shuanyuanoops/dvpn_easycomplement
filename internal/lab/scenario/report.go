package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"dvpn-sim/internal/runtimeview"
)

func saveJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return saveBytes(path, raw)
}

func saveBytes(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".lab-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(raw, '\n')); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func (m *Manager) reportLiterals() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	vals := append(m.auth.AllSecretTokens(), anvilAdminKeyHex, anvilVVAKeyHex, anvilAliceKeyHex, m.escrowAdminToken, m.escrowUserToken, m.dpControlToken)
	return append(vals, m.reportSecrets...)
}

func failedAudit() *RunReport {
	return &RunReport{Schema: "dvpn-lab-report/v1", Checks: []CheckResult{{ID: "T11-AUDIT", Name: "Report audit", Passed: false, Detail: "Report withheld: audit or encoding failed."}}}
}

// Audit exactly what will be saved, including T11. Only decoded, audited bytes
// may reach the report cache, HTTP API or CLI. Never include audit diagnostics
// (even a key path can contain the very value that must be withheld).
func (m *Manager) finishReport(path string, rep *RunReport) (*RunReport, error) {
	rep.Checks = append(rep.Checks, CheckResult{ID: "T11-AUDIT", Name: "Report audit", Category: rep.TestCategory, Passed: true, Detail: "Checked final JSON for forbidden fields and known runtime secrets"})
	rep.FinishedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil || runtimeview.AuditNoSecrets(json.RawMessage(raw), m.reportLiterals()...) != nil {
		raw, err = json.MarshalIndent(failedAudit(), "", "  ")
		if err != nil || runtimeview.AuditNoSecrets(json.RawMessage(raw), m.reportLiterals()...) != nil {
			return nil, errors.New("report withheld")
		}
	}
	out, err := decodeReport(raw)
	if err != nil {
		return nil, err
	}
	if err = saveBytes(path, raw); err != nil {
		return nil, errors.New("report could not be saved")
	}
	m.mu.Lock()
	m.lastReport = out
	m.mu.Unlock()
	return decodeReport(raw)
}

func decodeReport(raw []byte) (*RunReport, error) {
	var rep RunReport
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&rep) != nil || len(rep.Checks) == 0 {
		return nil, errors.New("invalid report")
	}
	last := rep.Checks[len(rep.Checks)-1]
	if last.ID != "T11-AUDIT" || !last.Passed {
		return failedAudit(), nil
	}
	return &rep, nil
}
