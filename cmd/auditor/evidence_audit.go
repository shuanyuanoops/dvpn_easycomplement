package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

// evidenceAuditConfig is the auditor-side view of one evidence audit. It is
// deliberately separate from linkmeter.AuditAnchors: the evidence audit never
// changes the PASS/FAIL linkmeter report or a settlement amount.
type evidenceAuditConfig struct {
	Session string
	Flow    string
	Epoch   int64

	DataDir      string
	ManifestPath string
	OutPath      string

	GrantHash string
	ClaimHash string
	ClientKey ed25519.PublicKey
	ExitKey   ed25519.PublicKey

	ForwardL1Bytes int64
	ReverseL1Bytes int64
	ReverseChecked bool
	RequireFinal   bool

	ObserverReports []evidence.ObserverReportEvidence

	Key linkmeter.Key
}

// runEvidenceAuditCore loads the collector store, selects the authoritative
// manifest, runs the evidence audit, signs it with the auditor key and writes
// it. It returns process code 0 (CONSISTENT), 3 (not CONSISTENT) or 1/2.
func runEvidenceAuditCore(cfg evidenceAuditConfig, stdout, stderr io.Writer) (int, evidence.AuditReport) {
	var zero evidence.AuditReport
	if cfg.Session == "" {
		fmt.Fprintln(stderr, "auditor evidence: -session is required")
		return 2, zero
	}
	if cfg.Epoch <= 0 {
		fmt.Fprintln(stderr, "auditor evidence: -epoch must be positive")
		return 2, zero
	}
	if cfg.DataDir == "" {
		fmt.Fprintln(stderr, "auditor evidence: -evidence-dir is required")
		return 2, zero
	}
	if cfg.OutPath == "" {
		fmt.Fprintln(stderr, "auditor evidence: -evidence-out is required")
		return 2, zero
	}
	store, err := evidence.OpenStore(cfg.DataDir)
	if err != nil {
		fmt.Fprintf(stderr, "auditor evidence: %v\n", err)
		return 1, zero
	}
	defer store.Close()

	records := filterEpoch(store.BySession(cfg.Session), cfg.Epoch)
	var manifest *evidence.Manifest
	source := "store"
	if cfg.ManifestPath != "" {
		b, err := os.ReadFile(cfg.ManifestPath)
		if err != nil {
			fmt.Fprintf(stderr, "auditor evidence: read manifest %q: %v\n", cfg.ManifestPath, err)
			return 1, zero
		}
		var m evidence.Manifest
		if err := json.Unmarshal(b, &m); err != nil {
			fmt.Fprintf(stderr, "auditor evidence: decode manifest %q: %v\n", cfg.ManifestPath, err)
			return 1, zero
		}
		manifest = &m
		source = "file"
	} else if m, src, ok := evidence.SelectManifest(records, cfg.Session, cfg.Epoch); ok {
		manifest = &m
		source = src
	}
	flow := cfg.Flow
	if flow == "" {
		if manifest != nil {
			flow = manifest.FlowID
		}
		if flow == "" {
			flow = cfg.Session
		}
	}
	rep := evidence.RunAudit(evidence.AuditInput{
		Session:        cfg.Session,
		FlowID:         flow,
		Epoch:          cfg.Epoch,
		Manifest:       manifest,
		Records:        records,
		Conflicts:      store.ConflictsForSession(cfg.Session),
		GrantHash:      cfg.GrantHash,
		ClaimHash:      cfg.ClaimHash,
		ClientKey:      cfg.ClientKey,
		ExitKey:        cfg.ExitKey,
		ForwardL1Bytes: cfg.ForwardL1Bytes,
		ReverseL1Bytes: cfg.ReverseL1Bytes,
		ReverseChecked: cfg.ReverseChecked,
		RequireFinal:   cfg.RequireFinal,
		Observer:       evidence.ObserverInput{Reports: cfg.ObserverReports},
		Now:            timeNow,
	})
	if err := rep.Sign(cfg.Key.Priv); err != nil {
		fmt.Fprintf(stderr, "auditor evidence: sign report: %v\n", err)
		return 2, rep
	}
	body, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "auditor evidence: encode report: %v\n", err)
		return 2, rep
	}
	body = append(body, '\n')
	if err := os.WriteFile(cfg.OutPath, body, 0o600); err != nil {
		fmt.Fprintf(stderr, "auditor evidence: write %s: %v\n", cfg.OutPath, err)
		return 2, rep
	}
	fmt.Fprintf(stdout, "evidence_audit: %s source=%s out=%s\n",
		rep.StatusLine(), source, cfg.OutPath)
	for _, o := range rep.ObserverReports {
		valid := "valid"
		if !o.Valid {
			valid = "invalid"
		}
		fmt.Fprintf(stdout, "evidence_audit: observer_report id=%s hash=%s point=%s direction=%s status=%s evidence_level=%s window=%d..%d %s\n",
			o.ObserverID, o.ReportHash, o.ObservationPoint, o.Direction, o.Status,
			o.EvidenceLevel, o.WindowStart, o.WindowEnd, valid)
	}
	for _, line := range rep.FindingLines() {
		fmt.Fprintf(stdout, "evidence_audit: %s\n", line)
	}
	if rep.Status != evidence.StatusConsistent {
		return 3, rep
	}
	return 0, rep
}

func filterEpoch(records []evidence.Record, epoch int64) []evidence.Record {
	out := make([]evidence.Record, 0, len(records))
	for _, r := range records {
		if r.Epoch == epoch {
			out = append(out, r)
		}
	}
	return out
}

// runAuditEvidence is the standalone `auditor audit-evidence` subcommand. It is
// useful when the existing settlement audit already ran separately.
func runAuditEvidence(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auditor audit-evidence", flag.ContinueOnError)
	fs.SetOutput(stderr)
	session := fs.String("session", "", "evidence session id (required)")
	flow := fs.String("flow", "", "logical flow id (default: manifest flow)")
	epoch := fs.Int64("epoch", 0, "evidence epoch (required)")
	dataDir := fs.String("evidence-dir", "", "collector store directory (required)")
	manifestPath := fs.String("manifest", "", "manifest JSON (default: select final/open from the store)")
	out := fs.String("out", "", "signed evidence-audit report output (required)")
	keyPath := fs.String("key", "", "auditor Ed25519 key file (empty = fresh ephemeral key)")
	grantPath := fs.String("grant", "", "optional client usage grant for trust anchors")
	claimPath := fs.String("claim", "", "optional exit usage claim for trust anchors")
	requireFinal := fs.Bool("require-final", false, "require a final manifest")
	forwardBytes := fs.Int64("forward-l1-bytes", 0, "existing L1 forward total for exit-meter plausibility (optional)")
	reverseBytes := fs.Int64("reverse-l1-bytes", 0, "existing L1 reverse total for exit-meter plausibility (optional)")
	reverseChecked := fs.Bool("reverse-checked", false, "existing audit checked reverse ledgers")
	var observerPaths stringList
	fs.Var(&observerPaths, "observer-report", "signed observer report file (repeatable; requires -observer-pub)")
	var observerPubs stringList
	fs.Var(&observerPubs, "observer-pub", "pinned observer Ed25519 public key, 64 hex or a key file (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(observerPaths) > 0 && len(observerPubs) == 0 {
		fmt.Fprintln(stderr, "auditor evidence: -observer-report requires at least one -observer-pub trust anchor (no trust-on-first-use)")
		return 2
	}
	pins, err := parseObserverPins(observerPubs)
	if err != nil {
		fmt.Fprintf(stderr, "auditor evidence: %v\n", err)
		return 2
	}
	key, err := auditorKey(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "auditor evidence: %v\n", err)
		return 2
	}
	cfg := evidenceAuditConfig{
		Session: *session, Flow: *flow, Epoch: *epoch,
		DataDir: *dataDir, ManifestPath: *manifestPath, OutPath: *out,
		RequireFinal: *requireFinal, Key: key,
		ForwardL1Bytes: *forwardBytes, ReverseL1Bytes: *reverseBytes,
		ReverseChecked: *reverseChecked,
	}
	if (*grantPath == "") != (*claimPath == "") {
		fmt.Fprintln(stderr, "auditor evidence: supply both -grant and -claim or neither")
		return 2
	}
	if *grantPath != "" {
		g, c, err := loadGrantClaim(*grantPath, *claimPath)
		if err != nil {
			fmt.Fprintf(stderr, "auditor evidence: %v\n", err)
			return 1
		}
		if cfg.Session == "" {
			cfg.Session = g.Session
		}
		if cfg.Epoch == 0 {
			cfg.Epoch = g.Epoch
		}
		cfg.GrantHash, err = usage.GrantHash(g)
		if err != nil {
			fmt.Fprintf(stderr, "auditor evidence: grant hash: %v\n", err)
			return 2
		}
		cfg.ClaimHash, err = usage.ClaimHash(c)
		if err != nil {
			fmt.Fprintf(stderr, "auditor evidence: claim hash: %v\n", err)
			return 2
		}
		cfg.ClientKey = g.ReceiptPub
		cfg.ExitKey = c.ReceiptPub
	}
	cfg.ObserverReports, err = loadObserverEvidence(observerPaths, pins)
	if err != nil {
		fmt.Fprintf(stderr, "auditor evidence: %v\n", err)
		return 1
	}
	code, _ := runEvidenceAuditCore(cfg, stdout, stderr)
	return code
}
