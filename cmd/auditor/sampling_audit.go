package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"dvpn-sim/internal/reputation"
	"dvpn-sim/internal/sampling"
)

// samplingAuditDomain separates this report from receipt/evidence reports. A
// signed sampling report never changes a settlement amount; it states what the
// auditor verified about one committed candidate set and the resulting
// reputation state.
const samplingAuditDomain = "dvpn-sampling-audit-v1"

// SamplingAuditVersion is the signed report schema version.
const SamplingAuditVersion = 1

// samplingAuditReport is the signed output of `auditor audit-samples`.
//
// It is deliberately not a settlement document: it has no amount, no price and
// no eligibility field. A RESTRICTED/SUSPENDED result is a policy input for
// future admission/selection, not an automatic slash.
type samplingAuditReport struct {
	Version int    `json:"version"`
	Session string `json:"session"`
	Epoch   int64  `json:"epoch"`
	Tier    string `json:"tier"`

	CommitmentRoot  string   `json:"commitment_root"`
	CommitmentCount int      `json:"commitment_count"`
	ClientID        string   `json:"client_id,omitempty"`
	ExitIDs         []string `json:"exit_ids,omitempty"`

	SamplingRate float64 `json:"sampling_rate"`
	SeedHash     string  `json:"seed_hash"`
	Selected     int     `json:"selected"`
	RevealSource string  `json:"reveal_source"`

	Stats   sampling.Stats           `json:"stats"`
	Verdict reputation.WindowVerdict `json:"verdict"`

	PreviousStatus       string   `json:"previous_status"`
	Status               string   `json:"status"`
	ConsecutiveAnomalies int      `json:"consecutive_anomalies"`
	Reason               string   `json:"reason"`
	TrustAnchor          string   `json:"trust_anchor"`
	SettlementEligible   bool     `json:"settlement_eligible"` // always false
	Limits               []string `json:"limits"`

	CreatedAt  string `json:"created_at"`
	AuditorPub []byte `json:"auditor_pub"`
	Signature  []byte `json:"auditor_sig,omitempty"`
}

func (r samplingAuditReport) message() ([]byte, error) {
	c := r
	c.Signature = nil
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("sampling audit: encode report: %w", err)
	}
	out := make([]byte, 0, len(samplingAuditDomain)+1+len(b))
	out = append(out, samplingAuditDomain...)
	out = append(out, '\n')
	out = append(out, b...)
	return out, nil
}

// Sign fills AuditorPub and signs the canonical report body.
func (r *samplingAuditReport) Sign(priv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("sampling audit: nil report")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("sampling audit: signing key is %d bytes", len(priv))
	}
	r.AuditorPub = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	msg, err := r.message()
	if err != nil {
		return err
	}
	r.Signature = ed25519.Sign(priv, msg)
	return nil
}

// Verify checks the report signature under an explicitly pinned key.
func (r samplingAuditReport) Verify(pub ed25519.PublicKey) error {
	if r.Version != SamplingAuditVersion {
		return fmt.Errorf("sampling audit: report version %d, want %d", r.Version, SamplingAuditVersion)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("sampling audit: expected key is %d bytes", len(pub))
	}
	if len(r.AuditorPub) != ed25519.PublicKeySize || len(r.Signature) != ed25519.SignatureSize {
		return errors.New("sampling audit: report is not signed")
	}
	if string(r.AuditorPub) != string(pub) {
		return errors.New("sampling audit: auditor_pub does not match the pinned key")
	}
	msg, err := r.message()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, r.Signature) {
		return errors.New("sampling audit: signature invalid")
	}
	return nil
}

// Hash is the stable report id.
func (r samplingAuditReport) Hash() (string, error) {
	msg, err := r.message()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:]), nil
}

// samplingHistory is the persisted cross-window reputation streak. It is small
// and non-secret; the auditor writes it after every audit so the next epoch sees
// the prior status.
type samplingHistory struct {
	Status               string `json:"status"`
	ConsecutiveAnomalies int    `json:"consecutive_anomalies"`
}

// runSamplingAudit implements `auditor audit-samples`.
//
// Inputs:
//   - a full candidate set (demo/audit verification) and its signed commitment;
//   - a public seed;
//   - optionally a client-provided selective reveal. When omitted, the auditor
//     builds the reveal itself from the candidate file (demo mode), so the
//     command can be exercised without a separate client reveal tool.
//
// The command verifies the commitment signature, recomputes selection,
// verifies every inclusion proof, classifies only the revealed samples, and
// applies the reputation state machine. It never settles or slashes.
func runSamplingAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auditor audit-samples", flag.ContinueOnError)
	fs.SetOutput(stderr)
	candidatesPath := fs.String("candidates", "", "optional JSON array of sampling.Candidate records (required only when -reveal is omitted)")
	commitmentPath := fs.String("commitment", "", "signed sampling.Commitment JSON (required)")
	revealPath := fs.String("reveal", "", "optional client-provided sampling.Reveal JSON; when set, -candidates is not needed")
	seedHex := fs.String("seed", "", "public audit seed, hex (required)")
	tierName := fs.String("tier", "basic", "service tier: basic|standard|high_assurance")
	clientPub := fs.String("client-pub", "", "pinned client Ed25519 public key (hex or key file); empty = self-signed commitment")
	keyPath := fs.String("key", "", "auditor Ed25519 key file; empty = fresh ephemeral key")
	outPath := fs.String("out", "", "signed sampling audit report output (required)")
	historyPath := fs.String("history", "", "optional previous reputation state JSON")
	historyOut := fs.String("history-out", "", "optional updated reputation state JSON")
	statusOut := fs.String("status-out", "", "optional admission status JSON map (exit id -> NORMAL/WATCH/RESTRICTED/...)")
	baseline := fs.Float64("baseline", -1, "override normal failure baseline p0 (negative = tier default)")
	minSamples := fs.Int("min-samples", -1, "override minimum auditable samples (negative = tier default)")
	margin := fs.Float64("margin", -1, "override watch margin (negative = tier default)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "auditor audit-samples: "+format+"\n", a...)
		return 2
	}
	if *candidatesPath == "" && *revealPath == "" {
		return usageErr("-candidates or -reveal is required")
	}
	if *commitmentPath == "" {
		return usageErr("-commitment is required")
	}
	if *outPath == "" {
		return usageErr("-out is required")
	}
	if strings.TrimSpace(*seedHex) == "" {
		return usageErr("-seed is required (public audit seed, hex)")
	}
	seed, err := hex.DecodeString(strings.TrimSpace(*seedHex))
	if err != nil || len(seed) == 0 {
		return usageErr("-seed must be non-empty hex")
	}
	tier, ok := reputation.ParseTier(*tierName)
	if !ok {
		return usageErr("unknown tier %q", *tierName)
	}
	params, err := reputation.DefaultParams(tier)
	if err != nil {
		return usageErr("%v", err)
	}
	if *baseline >= 0 {
		params.BaselineFailure = *baseline
	}
	if *minSamples >= 0 {
		params.MinSamples = *minSamples
	}
	if *margin >= 0 {
		params.WatchMargin = *margin
	}
	if err := params.Validate(); err != nil {
		return usageErr("%v", err)
	}

	commitment, err := loadCommitment(*commitmentPath)
	if err != nil {
		fmt.Fprintf(stderr, "auditor audit-samples: %v\n", err)
		return 1
	}
	if commitment.Tier != string(tier) {
		fmt.Fprintf(stderr, "auditor audit-samples: commitment tier %q does not match -tier %q\n", commitment.Tier, tier)
		return 1
	}

	var candidates []sampling.Candidate
	root := commitment.Root
	count := commitment.Count
	clientID := ""
	exitID := ""
	if *candidatesPath != "" {
		candidates, err = loadCandidates(*candidatesPath)
		if err != nil {
			fmt.Fprintf(stderr, "auditor audit-samples: %v\n", err)
			return 1
		}
		if len(candidates) > 0 {
			session := candidates[0].Session
			epoch := candidates[0].Epoch
			exitID = candidates[0].ExitID
			clientID = candidates[0].ClientID
			for i, c := range candidates {
				if c.Session != session || c.Epoch != epoch || c.ExitID != exitID {
					fmt.Fprintf(stderr, "auditor audit-samples: candidate %d mixes session/epoch/exit with the first record\n", i)
					return 1
				}
			}
			if commitment.Session != session || commitment.Epoch != epoch {
				fmt.Fprintf(stderr, "auditor audit-samples: commitment session/epoch does not match candidates\n")
				return 1
			}
		}
		tree, err := sampling.BuildTree(candidates)
		if err != nil {
			fmt.Fprintf(stderr, "auditor audit-samples: %v\n", err)
			return 1
		}
		if commitment.Count != len(candidates) || commitment.Root != tree.Root {
			fmt.Fprintf(stderr, "auditor audit-samples: commitment root/count does not match candidates (root=%s count=%d, want root=%s count=%d)\n",
				commitment.Root, commitment.Count, tree.Root, len(candidates))
			return 1
		}
	}

	trustAnchor := "self_signed"
	var clientKey ed25519.PublicKey
	if *clientPub != "" {
		clientKey, err = loadPublicKey(*clientPub)
		if err != nil {
			return usageErr("read -client-pub: %v", err)
		}
		trustAnchor = "pinned"
	}
	if clientKey == nil {
		clientKey = ed25519.PublicKey(append([]byte(nil), commitment.ClientPub...))
	}
	if err := commitment.Verify(clientKey); err != nil {
		fmt.Fprintf(stderr, "auditor audit-samples: commitment: %v\n", err)
		return 1
	}

	session := commitment.Session
	epoch := commitment.Epoch

	k := int(math.Ceil(params.SamplingRate * float64(count)))
	if count > 0 && k < 1 {
		k = 1
	}
	if k > count {
		k = count
	}
	indices, err := sampling.Select(root, seed, count, k)
	if err != nil {
		fmt.Fprintf(stderr, "auditor audit-samples: select: %v\n", err)
		return 1
	}

	reveal, revealSource, err := loadOrBuildReveal(*revealPath, candidates, indices)
	if err != nil {
		fmt.Fprintf(stderr, "auditor audit-samples: %v\n", err)
		return 1
	}
	if clientID == "" && len(reveal.Samples) > 0 {
		clientID = reveal.Samples[0].Candidate.ClientID
	}
	if exitID == "" && len(reveal.Samples) > 0 {
		exitID = reveal.Samples[0].Candidate.ExitID
	}
	exp := sampling.Expectation{
		Session:   session,
		Epoch:     epoch,
		ExitID:    exitID,
		ClientID:  clientID,
		Direction: sampling.DirectionForward,
	}
	if err := sampling.VerifyRevealWithExpectation(root, count, *reveal, indices, exp); err != nil {
		fmt.Fprintf(stderr, "auditor audit-samples: reveal: %v\n", err)
		return 1
	}

	revealed := make([]sampling.Candidate, 0, len(reveal.Samples))
	for _, s := range reveal.Samples {
		revealed = append(revealed, s.Candidate)
	}
	stats := sampling.Summarize(revealed)
	verdict := reputation.EvaluateWindow(stats, params)

	prevStatus := reputation.Normal
	prevConsecutive := 0
	if *historyPath != "" {
		h, err := loadHistory(*historyPath)
		if err != nil {
			fmt.Fprintf(stderr, "auditor audit-samples: history: %v\n", err)
			return 1
		}
		if st, ok := reputation.ParseStatus(h.Status); ok {
			prevStatus = st
		}
		prevConsecutive = h.ConsecutiveAnomalies
	}
	tr := reputation.Next(prevStatus, prevConsecutive, verdict, params)

	seedHash := sha256.Sum256(seed)
	exitIDs := []string{}
	if exitID != "" {
		exitIDs = []string{exitID}
	}
	rep := samplingAuditReport{
		Version:              SamplingAuditVersion,
		Session:              session,
		Epoch:                epoch,
		Tier:                 string(tier),
		CommitmentRoot:       root,
		CommitmentCount:      count,
		ClientID:             clientID,
		ExitIDs:              exitIDs,
		SamplingRate:         params.SamplingRate,
		SeedHash:             hex.EncodeToString(seedHash[:]),
		Selected:             len(reveal.Samples),
		RevealSource:         revealSource,
		Stats:                stats,
		Verdict:              verdict,
		PreviousStatus:       string(prevStatus),
		Status:               string(tr.Current),
		ConsecutiveAnomalies: tr.ConsecutiveAnomalies,
		Reason:               tr.Reason,
		TrustAnchor:          trustAnchor,
		SettlementEligible:   false,
		Limits: []string{
			"client-side sampling; the client is assumed to follow the protocol",
			"the commitment fixes the registered set but cannot prove the set is complete",
			"a single failed sample is not proof of Exit fraud",
			"this report does not change a settlement amount and does not slash",
			"the seed/auditor trust assumption is part of the prototype, not a public beacon",
		},
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	key, err := auditorKey(*keyPath)
	if err != nil {
		return usageErr("%v", err)
	}
	if err := rep.Sign(key.Priv); err != nil {
		fmt.Fprintf(stderr, "auditor audit-samples: sign: %v\n", err)
		return 1
	}
	if err := writeJSONFile(*outPath, rep); err != nil {
		fmt.Fprintf(stderr, "auditor audit-samples: write report: %v\n", err)
		return 1
	}
	if *historyOut != "" {
		if err := writeJSONFile(*historyOut, samplingHistory{
			Status:               rep.Status,
			ConsecutiveAnomalies: rep.ConsecutiveAnomalies,
		}); err != nil {
			fmt.Fprintf(stderr, "auditor audit-samples: write history: %v\n", err)
			return 1
		}
	}
	if *statusOut != "" {
		updates := make(map[string]string, len(rep.ExitIDs))
		for _, id := range rep.ExitIDs {
			updates[id] = rep.Status
		}
		if err := writeJSONFile(*statusOut, updates); err != nil {
			fmt.Fprintf(stderr, "auditor audit-samples: write status: %v\n", err)
			return 1
		}
	}
	hash, _ := rep.Hash()
	fmt.Fprintf(stdout,
		"sampling-audit: session=%s epoch=%d tier=%s selected=%d/%d auditable=%d failures=%d rate=%.4f lower=%.4f threshold=%.4f status=%s previous=%s streak=%d trust=%s hash=%s\n",
		rep.Session, rep.Epoch, rep.Tier, rep.Selected, rep.CommitmentCount,
		stats.Auditable, stats.NoResponse+stats.ConnectionFailed, stats.FailureRate,
		verdict.LowerBound, params.BaselineFailure+params.WatchMargin,
		rep.Status, rep.PreviousStatus, rep.ConsecutiveAnomalies, rep.TrustAnchor, hash)
	switch tr.Current {
	case reputation.Restricted, reputation.Suspended, reputation.Slashed:
		return 3
	default:
		return 0
	}
}

func loadCandidates(path string) ([]sampling.Candidate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read candidates %q: %w", path, err)
	}
	var candidates []sampling.Candidate
	if err := json.Unmarshal(b, &candidates); err != nil {
		return nil, fmt.Errorf("decode candidates %q: %w", path, err)
	}
	for i := range candidates {
		if err := candidates[i].Validate(); err != nil {
			return nil, fmt.Errorf("candidate %d: %w", i, err)
		}
	}
	return candidates, nil
}

func loadCommitment(path string) (sampling.Commitment, error) {
	var c sampling.Commitment
	b, err := os.ReadFile(path)
	if err != nil {
		return c, fmt.Errorf("read commitment %q: %w", path, err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("decode commitment %q: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return c, fmt.Errorf("commitment %q: %w", path, err)
	}
	return c, nil
}

func loadOrBuildReveal(path string, candidates []sampling.Candidate, indices []int) (*sampling.Reveal, string, error) {
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("read reveal %q: %w", path, err)
		}
		var r sampling.Reveal
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, "", fmt.Errorf("decode reveal %q: %w", path, err)
		}
		return &r, "client_reveal", nil
	}
	r, err := sampling.BuildReveal(candidates, indices)
	if err != nil {
		return nil, "", fmt.Errorf("build reveal: %w", err)
	}
	return r, "auditor_demo", nil
}

func loadPublicKey(value string) (ed25519.PublicKey, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return nil, errors.New("empty public key")
	}
	if strings.HasPrefix(v, "0x") || strings.HasPrefix(v, "0X") {
		v = v[2:]
	}
	if len(v) == ed25519.PublicKeySize*2 {
		raw, err := hex.DecodeString(v)
		if err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	b, err := os.ReadFile(value)
	if err != nil {
		return nil, fmt.Errorf("neither 64 hex characters nor a readable key file: %w", err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("key file does not contain a 32-byte hex Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

func loadHistory(path string) (samplingHistory, error) {
	var h samplingHistory
	b, err := os.ReadFile(path)
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, err
	}
	if h.Status == "" {
		h.Status = string(reputation.Normal)
	}
	if _, ok := reputation.ParseStatus(h.Status); !ok {
		return h, fmt.Errorf("unknown reputation status %q", h.Status)
	}
	if h.ConsecutiveAnomalies < 0 {
		h.ConsecutiveAnomalies = 0
	}
	return h, nil
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o600)
}
