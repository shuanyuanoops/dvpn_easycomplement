package main

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dvpn-sim/internal/runtimeview"
)

func defaultTestConfig() SimConfig {
	return SimConfig{
		Relays:      30,
		Clients:     100,
		Epochs:      10,
		Seed:        42,
		Strategies:  []string{"random", "low_latency", "low_cost", "load_balanced", "high_stability", "balanced"},
		InjectFault: true,
	}
}

func TestDeterminismByteForByte(t *testing.T) {
	cfg := defaultTestConfig()

	s1, err := RunSimulation(cfg)
	if err != nil {
		t.Fatalf("RunSimulation #1: %v", err)
	}
	s2, err := RunSimulation(cfg)
	if err != nil {
		t.Fatalf("RunSimulation #2: %v", err)
	}

	dir1 := t.TempDir()
	dir2 := t.TempDir()
	if err := WriteArtifacts(dir1, s1); err != nil {
		t.Fatalf("WriteArtifacts #1: %v", err)
	}
	if err := WriteArtifacts(dir2, s2); err != nil {
		t.Fatalf("WriteArtifacts #2: %v", err)
	}

	for _, name := range []string{"summary.json", "strategies.csv", "epochs.csv"} {
		b1, err := os.ReadFile(filepath.Join(dir1, name))
		if err != nil {
			t.Fatalf("read %s #1: %v", name, err)
		}
		b2, err := os.ReadFile(filepath.Join(dir2, name))
		if err != nil {
			t.Fatalf("read %s #2: %v", name, err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("%s differs across identical runs", name)
		}
	}

	if FormatMarkdown(s1) != FormatMarkdown(s2) {
		t.Fatalf("Markdown output differs across identical runs")
	}
}

func TestAllFourExperimentsQuantitativeAssertions(t *testing.T) {
	cfg := defaultTestConfig()
	s, err := RunSimulation(cfg)
	if err != nil {
		t.Fatalf("RunSimulation: %v", err)
	}

	// --- Experiment 1: Multi-Strategy Comparison ---
	byStrat := make(map[string]StrategyResult, len(s.Exp1Strategies.Results))
	for _, r := range s.Exp1Strategies.Results {
		if !r.HardConstraintsPassed {
			t.Fatalf("exp1 strategy %s failed hard constraints", r.Strategy)
		}
		byStrat[r.Strategy] = r
	}
	for _, name := range []string{"random", "low_latency", "low_cost", "load_balanced", "high_stability", "balanced"} {
		if _, ok := byStrat[name]; !ok {
			t.Fatalf("exp1 missing strategy %q", name)
		}
	}

	rnd := byStrat["random"]
	lowLat := byStrat["low_latency"]
	lowCost := byStrat["low_cost"]
	loadBal := byStrat["load_balanced"]
	highStab := byStrat["high_stability"]

	if !(lowLat.AvgLatencyMs < rnd.AvgLatencyMs) {
		t.Fatalf("exp1 expected low_latency RTT (%.2f) < random RTT (%.2f)", lowLat.AvgLatencyMs, rnd.AvgLatencyMs)
	}
	if !(lowCost.AvgBiPricePerByte < rnd.AvgBiPricePerByte) {
		t.Fatalf("exp1 expected low_cost bi-price (%.2f) < random bi-price (%.2f)", lowCost.AvgBiPricePerByte, rnd.AvgBiPricePerByte)
	}
	if !(lowCost.EstimatedAvgFeeCredits < rnd.EstimatedAvgFeeCredits) {
		t.Fatalf("exp1 expected low_cost avg fee (%.2f) < random avg fee (%.2f)", lowCost.EstimatedAvgFeeCredits, rnd.EstimatedAvgFeeCredits)
	}
	if !(loadBal.LoadGini < rnd.LoadGini) {
		t.Fatalf("exp1 expected load_balanced Gini (%.4f) < random Gini (%.4f)", loadBal.LoadGini, rnd.LoadGini)
	}
	if !(loadBal.MaxToMeanRatio <= rnd.MaxToMeanRatio) {
		t.Fatalf("exp1 expected load_balanced MaxToMean (%.4f) <= random MaxToMean (%.4f)", loadBal.MaxToMeanRatio, rnd.MaxToMeanRatio)
	}
	if !(highStab.AvgRisk < rnd.AvgRisk) {
		t.Fatalf("exp1 expected high_stability risk (%.4f) < random risk (%.4f)", highStab.AvgRisk, rnd.AvgRisk)
	}

	// --- Experiment 2: Fixed vs Dynamic Pricing Peak-Shaving ---
	e2 := s.Exp2DynamicPricing
	if len(e2.Epochs) != cfg.Epochs {
		t.Fatalf("exp2 expected %d epochs, got %d", cfg.Epochs, len(e2.Epochs))
	}
	if e2.QuoteUpdatesSigned <= 0 {
		t.Fatalf("exp2 expected signed dynamic quote updates > 0, got %d", e2.QuoteUpdatesSigned)
	}
	if !(e2.DynamicPeakHotspotUtilization < e2.FixedPeakHotspotUtilization) {
		t.Fatalf("exp2 expected dynamic peak hotspot util (%.4f) < fixed (%.4f)",
			e2.DynamicPeakHotspotUtilization, e2.FixedPeakHotspotUtilization)
	}
	if !(e2.DynamicPeakLoadGini < e2.FixedPeakLoadGini) {
		t.Fatalf("exp2 expected dynamic peak Gini (%.4f) < fixed (%.4f)",
			e2.DynamicPeakLoadGini, e2.FixedPeakLoadGini)
	}
	if !(e2.DynamicHotspotPricePeak > e2.DynamicHotspotPriceInitial) {
		t.Fatalf("exp2 expected hotspot avg price to rise during burst: initial=%.2f peak=%.2f",
			e2.DynamicHotspotPriceInitial, e2.DynamicHotspotPricePeak)
	}
	if !(e2.DynamicColdPriceMin < e2.DynamicColdPriceInitial) {
		t.Fatalf("exp2 expected cold avg price to fall: initial=%.2f min=%.2f",
			e2.DynamicColdPriceInitial, e2.DynamicColdPriceMin)
	}

	// --- Experiment 3: Hysteresis vs Naive Failover ---
	e3 := s.Exp3Failover
	if e3.Hysteresis.TransientSwitches != 0 {
		t.Fatalf("exp3 expected hysteresis TransientSwitches == 0, got %d", e3.Hysteresis.TransientSwitches)
	}
	if e3.Hysteresis.WastedVouchers != 0 {
		t.Fatalf("exp3 expected hysteresis WastedVouchers == 0, got %d", e3.Hysteresis.WastedVouchers)
	}
	if e3.Naive.TransientSwitches <= 0 {
		t.Fatalf("exp3 expected naive TransientSwitches > 0, got %d", e3.Naive.TransientSwitches)
	}
	if e3.Naive.WastedVouchers <= 0 {
		t.Fatalf("exp3 expected naive WastedVouchers > 0, got %d", e3.Naive.WastedVouchers)
	}
	if !e3.Hysteresis.HardFaultRecovered {
		t.Fatalf("exp3 expected hysteresis HardFaultRecovered == true")
	}
	if e3.Hysteresis.HardFaultRecoveryMs <= 0 {
		t.Fatalf("exp3 expected realistic HardFaultRecoveryMs > 0, got %d", e3.Hysteresis.HardFaultRecoveryMs)
	}
	if e3.Hysteresis.BackupHitRate != 1.0 {
		t.Fatalf("exp3 expected hysteresis BackupHitRate == 1.0, got %.4f", e3.Hysteresis.BackupHitRate)
	}
	if e3.Hysteresis.RetiredCircuitsPreserved < 1 {
		t.Fatalf("exp3 expected hysteresis RetiredCircuitsPreserved >= 1, got %d", e3.Hysteresis.RetiredCircuitsPreserved)
	}
	if e3.Hysteresis.CooldownSuppressed < 1 {
		t.Fatalf("exp3 expected hysteresis CooldownSuppressed >= 1, got %d", e3.Hysteresis.CooldownSuppressed)
	}
	if e3.Hysteresis.SoftDegradationSwitches < 1 {
		t.Fatalf("exp3 expected hysteresis SoftDegradationSwitches >= 1, got %d", e3.Hysteresis.SoftDegradationSwitches)
	}

	// --- Experiment 4: Reputation Decay & Economic Disincentive ---
	e4 := s.Exp4Reputation
	if e4.DegradedRelayCount != 3 {
		t.Fatalf("exp4 expected 3 degraded relays, got %d", e4.DegradedRelayCount)
	}
	if e4.TotalSlashedCount != 0 {
		t.Fatalf("exp4 expected TotalSlashedCount == 0, got %d", e4.TotalSlashedCount)
	}
	if e4.EvidencePacksVerified != cfg.Relays*cfg.Epochs {
		t.Fatalf("exp4 expected %d verified evidence packs, got %d", cfg.Relays*cfg.Epochs, e4.EvidencePacksVerified)
	}
	if !(e4.DegradedFinalAvgScore < e4.DegradedInitialAvgScore) {
		t.Fatalf("exp4 expected degraded score decline: initial=%.2f final=%.2f",
			e4.DegradedInitialAvgScore, e4.DegradedFinalAvgScore)
	}
	if !(e4.DegradedFinalAvgScore < e4.HealthyFinalAvgScore) {
		t.Fatalf("exp4 expected degraded final score (%.2f) < healthy final score (%.2f)",
			e4.DegradedFinalAvgScore, e4.HealthyFinalAvgScore)
	}

	sawNormalToWatch := false
	sawWatchToRestricted := false
	for _, tr := range e4.Transitions {
		if tr.FromStatus == "NORMAL" && tr.ToStatus == "WATCH" {
			sawNormalToWatch = true
		}
		if tr.FromStatus == "WATCH" && tr.ToStatus == "RESTRICTED" {
			sawWatchToRestricted = true
		}
		if tr.ToStatus == "SLASHED" {
			t.Fatalf("exp4 must never transition to SLASHED: %+v", tr)
		}
	}
	if !sawNormalToWatch || !sawWatchToRestricted {
		t.Fatalf("exp4 expected NORMAL->WATCH and WATCH->RESTRICTED transitions, got %+v", e4.Transitions)
	}

	if e4.FirstWatchEpoch == 0 || e4.FirstAllRestrictedEpoch == 0 || !(e4.FirstWatchEpoch < e4.FirstAllRestrictedEpoch) {
		t.Fatalf("exp4 expected Watch (ep %d) before AllRestricted (ep %d)", e4.FirstWatchEpoch, e4.FirstAllRestrictedEpoch)
	}
	if e4.Epochs[0].DegradedAssignments <= 0 || e4.Epochs[0].DegradedRevenueCredits == 0 {
		t.Fatalf("exp4 expected positive degraded assignments/revenue in baseline epoch 1, got assign=%d rev=%d",
			e4.Epochs[0].DegradedAssignments, e4.Epochs[0].DegradedRevenueCredits)
	}

	restrictedEpochsChecked := 0
	for _, ep := range e4.Epochs {
		if ep.SlashedCount != 0 {
			t.Fatalf("exp4 epoch %d has SlashedCount=%d, want 0", ep.Epoch, ep.SlashedCount)
		}
		if ep.DegradedRestricted == e4.DegradedRelayCount {
			restrictedEpochsChecked++
			if ep.DegradedAssignments != 0 || ep.DegradedRevenueCredits != 0 {
				t.Fatalf("exp4 epoch %d: once all degraded relays are RESTRICTED, expected 0 assignments & 0 revenue, got assign=%d rev=%d",
					ep.Epoch, ep.DegradedAssignments, ep.DegradedRevenueCredits)
			}
		}
	}
	if restrictedEpochsChecked == 0 {
		t.Fatalf("exp4 never reached all degraded relays RESTRICTED")
	}
}

func TestCLIOutDirAndZeroCwdPollution(t *testing.T) {
	// 1. Default stdout-only mode writes 0 files into working directory.
	cleanDir := t.TempDir()
	t.Chdir(cleanDir)

	var stdout, stderr bytes.Buffer
	err := runCLI([]string{"-relays", "12", "-clients", "20", "-epochs", "5", "-seed", "7"}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("runCLI stdout-only failed: %v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Experiment 1: Multi-Strategy Routing Comparison") {
		t.Fatalf("expected Markdown tables on stdout")
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		t.Fatalf("ReadDir cleanDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("stdout-only mode polluted cwd with %d entries", len(entries))
	}

	// 2. Explicit -out-dir writes valid summary.json, strategies.csv, epochs.csv.
	outDir := filepath.Join(t.TempDir(), "artifacts")
	stdout.Reset()
	stderr.Reset()
	err = runCLI([]string{
		"-relays", "12",
		"-clients", "20",
		"-epochs", "5",
		"-seed", "7",
		"-strategies", "random,low_latency,low_cost",
		"-out-dir", outDir,
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("runCLI -out-dir failed: %v (stderr=%s)", err, stderr.String())
	}

	rawJSON, err := os.ReadFile(filepath.Join(outDir, "summary.json"))
	if err != nil {
		t.Fatalf("read summary.json: %v", err)
	}
	var parsed SimSummary
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("unmarshal summary.json: %v", err)
	}
	if parsed.Format != summaryFormat {
		t.Fatalf("unexpected format %q", parsed.Format)
	}
	if len(parsed.Exp1Strategies.Results) != 3 {
		t.Fatalf("expected 3 strategy results, got %d", len(parsed.Exp1Strategies.Results))
	}

	// Verify strategies.csv header & row count.
	stratBytes, err := os.ReadFile(filepath.Join(outDir, "strategies.csv"))
	if err != nil {
		t.Fatalf("read strategies.csv: %v", err)
	}
	stratRows, err := csv.NewReader(bytes.NewReader(stratBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse strategies.csv: %v", err)
	}
	if len(stratRows) != 1+3 {
		t.Fatalf("expected 4 rows in strategies.csv (header+3), got %d", len(stratRows))
	}
	if stratRows[0][0] != "strategy" || stratRows[0][len(stratRows[0])-1] != "hard_constraints_passed" {
		t.Fatalf("unexpected strategies.csv header: %v", stratRows[0])
	}

	// Verify epochs.csv header & row count.
	epBytes, err := os.ReadFile(filepath.Join(outDir, "epochs.csv"))
	if err != nil {
		t.Fatalf("read epochs.csv: %v", err)
	}
	epRows, err := csv.NewReader(bytes.NewReader(epBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse epochs.csv: %v", err)
	}
	if len(epRows) != 1+5 {
		t.Fatalf("expected 6 rows in epochs.csv (header+5), got %d", len(epRows))
	}
	if epRows[0][0] != "epoch" || epRows[0][len(epRows[0])-1] != "evidence_packs_verified" {
		t.Fatalf("unexpected epochs.csv header: %v", epRows[0])
	}
}

func TestZeroSecretsInAllOutputs(t *testing.T) {
	cfg := defaultTestConfig()
	fx := buildFixture(cfg)
	s, err := RunSimulation(cfg)
	if err != nil {
		t.Fatalf("RunSimulation: %v", err)
	}

	// Collect all generated Ed25519 private seeds & full private keys (hex).
	secretLiterals := make([]string, 0, (len(fx.relays)+1)*4)
	addKeySecrets := func(seedBytes, fullBytes []byte) {
		sh := hex.EncodeToString(seedBytes)
		fh := hex.EncodeToString(fullBytes)
		secretLiterals = append(secretLiterals, sh, strings.ToUpper(sh), fh, strings.ToUpper(fh))
	}
	addKeySecrets(fx.auditorPriv.Seed(), fx.auditorPriv)
	for _, r := range fx.relays {
		addKeySecrets(r.nodePriv.Seed(), r.nodePriv)
	}

	// 1. Official runtimeview.AuditNoSecrets on SimSummary and decoded JSON.
	if err := runtimeview.AuditNoSecrets(s, secretLiterals...); err != nil {
		t.Fatalf("AuditNoSecrets failed: %v", err)
	}

	outDir := t.TempDir()
	if err := WriteArtifacts(outDir, s); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}

	rawJSON, err := os.ReadFile(filepath.Join(outDir, "summary.json"))
	if err != nil {
		t.Fatalf("read summary.json: %v", err)
	}
	var generic any
	if err := json.Unmarshal(rawJSON, &generic); err != nil {
		t.Fatalf("unmarshal generic summary.json: %v", err)
	}
	if err := runtimeview.AuditNoSecrets(generic, secretLiterals...); err != nil {
		t.Fatalf("AuditNoSecrets on decoded summary.json failed: %v", err)
	}
	if badKey := findAnyTokenKey(generic, ""); badKey != "" {
		t.Fatalf("JSON key %q contains disallowed secret/token fragment", badKey)
	}

	// 2. Verify none of the private seeds appear in JSON, CSVs, or Markdown.
	stratCSV, err := os.ReadFile(filepath.Join(outDir, "strategies.csv"))
	if err != nil {
		t.Fatalf("read strategies.csv: %v", err)
	}
	epochsCSV, err := os.ReadFile(filepath.Join(outDir, "epochs.csv"))
	if err != nil {
		t.Fatalf("read epochs.csv: %v", err)
	}
	md := FormatMarkdown(s)

	corpus := map[string]string{
		"summary.json":   string(rawJSON),
		"strategies.csv": string(stratCSV),
		"epochs.csv":     string(epochsCSV),
		"markdown":       md,
	}
	for name, body := range corpus {
		for _, lit := range secretLiterals {
			if strings.Contains(body, lit) {
				t.Fatalf("generated Ed25519 secret leaked into %s", name)
			}
		}
	}
}

func findAnyTokenKey(v any, prefix string) string {
	switch tv := v.(type) {
	case map[string]any:
		for k, child := range tv {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			lk := strings.ToLower(k)
			if runtimeview.IsForbiddenKey(k) || strings.Contains(lk, "token") {
				return path
			}
			if bad := findAnyTokenKey(child, path); bad != "" {
				return bad
			}
		}
	case []any:
		for _, child := range tv {
			if bad := findAnyTokenKey(child, prefix+"[]"); bad != "" {
				return bad
			}
		}
	}
	return ""
}

func TestEdgeConfigsAndFlagValidation(t *testing.T) {
	// Minimum bounds: 6 relays, 1 client, 1 epoch, no fault injection.
	s, err := RunSimulation(SimConfig{
		Relays:      6,
		Clients:     1,
		Epochs:      1,
		Seed:        1,
		Strategies:  []string{"random", "balanced"},
		InjectFault: false,
	})
	if err != nil {
		t.Fatalf("min-bound simulation failed: %v", err)
	}
	if s.Exp3Failover.Hysteresis.HardFaultRecovered {
		t.Fatalf("expected no hard fault when InjectFault=false")
	}
	if s.Exp4Reputation.DegradedRelayCount != 0 {
		t.Fatalf("expected 0 degraded relays when InjectFault=false, got %d", s.Exp4Reputation.DegradedRelayCount)
	}

	// Minimum relay count with faults enabled (6 relays -> 3 restricted leaves 3 healthy).
	s6, err := RunSimulation(SimConfig{
		Relays:      6,
		Clients:     10,
		Epochs:      5,
		Seed:        99,
		Strategies:  []string{"balanced"},
		InjectFault: true,
	})
	if err != nil {
		t.Fatalf("6-relay fault simulation failed: %v", err)
	}
	if s6.Exp4Reputation.TotalSlashedCount != 0 {
		t.Fatalf("expected 0 slashed in 6-relay run")
	}

	// Strict CLI validation checks.
	badArgs := [][]string{
		{"-relays", "5"},
		{"-clients", "0"},
		{"-epochs", "0"},
		{"-strategies", ""},
		{"-strategies", "unknown_strat"},
		{"-strategies", "random,random"},
		{"-strategies", "all,random"},
		{"extra-positional"},
	}
	for _, args := range badArgs {
		var out, errBuf bytes.Buffer
		if err := runCLI(args, &out, &errBuf); err == nil {
			t.Fatalf("expected error for invalid args %v, got nil", args)
		}
	}
}
