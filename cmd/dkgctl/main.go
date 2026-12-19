// Command dkgctl drives the networked Pedersen DKG across independent dkgd
// processes. It is only a coordinator: it health-checks ASes, starts a session
// on each, moves Ed25519-signed protocol envelopes between them, triggers the
// phase transitions, and compares the public transcripts. It never receives a
// private share.
//
// Usage:
//
//	dkgctl manifest -nodes "0=http://127.0.0.1:17301,1=http://127.0.0.1:17302,2=http://127.0.0.1:17303" \
//	                -threshold 2 -out /tmp/dvpn-dkg/manifest.json
//	dkgctl run -manifest /tmp/dvpn-dkg/manifest.json -out /tmp/dvpn-dkg/report.json
//	dkgctl status -manifest /tmp/dvpn-dkg/manifest.json -session <hex>
//
// To exercise one offline AS, generate the manifest while all three ASes are
// running, stop one dkgd, then run `dkgctl run` again: the session still
// includes all three nodes, the reachable two form the QUAL set and finalize
// with threshold 2. If fewer than threshold ASes are reachable, the run fails
// before starting any session.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"dvpn-sim/internal/threshold"
)

const dkgctlFormat = "dvpn-sim/dkgctl-report/v1"

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: dkgctl manifest|run|status ...")
	}
	switch os.Args[1] {
	case "manifest":
		manifestCmd(os.Args[2:])
	case "run":
		runCmd(os.Args[2:])
	case "status":
		statusCmd(os.Args[2:])
	default:
		log.Fatalf("dkgctl: unknown subcommand %q (want manifest|run|status)", os.Args[1])
	}
}

type nodeSpec struct {
	index    uint32
	baseURL  string
	identity string
	longterm string
}

func parseNodeSpecs(raw string) ([]nodeSpec, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("-nodes is required (INDEX=URL[,INDEX=URL...], URL may carry @IDENTITY_HEX[:LONGTERM_HEX] for an offline node)")
	}
	seen := make(map[uint32]bool)
	var specs []nodeSpec
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("bad node spec %q, want INDEX=URL[@IDENTITY_HEX[:LONGTERM_HEX]]", part)
		}
		idx64, err := strconv.ParseUint(strings.TrimSpace(kv[0]), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("bad node index in %q: %w", part, err)
		}
		idx := uint32(idx64)
		if seen[idx] {
			return nil, fmt.Errorf("duplicate node index %d", idx)
		}
		seen[idx] = true
		rest := strings.TrimSpace(kv[1])
		identity := ""
		longterm := ""
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			meta := rest[at+1:]
			rest = rest[:at]
			if colon := strings.Index(meta, ":"); colon >= 0 {
				identity = strings.TrimPrefix(meta[:colon], "0x")
				longterm = strings.TrimPrefix(meta[colon+1:], "0x")
			} else {
				identity = strings.TrimPrefix(meta, "0x")
			}
		}
		u, err := url.Parse(rest)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("bad node URL %q, want http(s)://host:port", rest)
		}
		if identity != "" {
			rawID, err := hex.DecodeString(identity)
			if err != nil || len(rawID) != 32 {
				return nil, fmt.Errorf("bad identity for node %d, want 32-byte hex", idx)
			}
		}
		if longterm != "" {
			rawLT, err := hex.DecodeString(longterm)
			if err != nil || len(rawLT) != 32 {
				return nil, fmt.Errorf("bad longterm key for node %d, want 32-byte hex", idx)
			}
		}
		specs = append(specs, nodeSpec{index: idx, baseURL: strings.TrimRight(rest, "/"), identity: identity, longterm: longterm})
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("-nodes lists no nodes")
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].index < specs[j].index })
	return specs, nil
}

func buildManifest(specs []nodeSpec, th uint32, allowOffline bool) (*threshold.NetDKGManifest, error) {
	hc := &http.Client{Timeout: threshold.DefaultNetDKGHTTPTimeout}
	nodes := make([]threshold.NetDKGNode, 0, len(specs))
	for _, spec := range specs {
		identity := spec.identity
		longterm := spec.longterm
		client := threshold.NewNetDKGNodeClient(spec.baseURL, hc)
		h, err := client.Health(context.Background())
		switch {
		case err == nil:
			if h.Index != spec.index {
				return nil, fmt.Errorf("AS at %s reports index %d, spec says %d", spec.baseURL, h.Index, spec.index)
			}
			if identity != "" && !strings.EqualFold(identity, h.Identity) {
				return nil, fmt.Errorf("AS %d at %s reports identity %s, spec says %s", spec.index, spec.baseURL, h.Identity, identity)
			}
			if longterm != "" && !strings.EqualFold(longterm, h.Longterm) {
				return nil, fmt.Errorf("AS %d at %s reports longterm %s, spec says %s", spec.index, spec.baseURL, h.Longterm, longterm)
			}
			identity = h.Identity
			longterm = h.Longterm
		case allowOffline && identity != "" && longterm != "":
			fmt.Printf("dkgctl: AS %d at %s is offline (using manifest identity %s longterm %s)\n", spec.index, spec.baseURL, identity, longterm)
		default:
			return nil, fmt.Errorf("AS %d at %s is unreachable and identity+longterm were not supplied: %w", spec.index, spec.baseURL, err)
		}
		nodes = append(nodes, threshold.NetDKGNode{Index: spec.index, Identity: identity, Longterm: longterm, URL: spec.baseURL})
	}
	m := &threshold.NetDKGManifest{
		Format:    threshold.NetDKGManifestFormat,
		Threshold: th,
		Nodes:     nodes,
	}
	// A placeholder session id makes the template itself valid; `run` always
	// substitutes a fresh (or explicitly requested) session id.
	session := make([]byte, 32)
	if _, err := rand.Read(session); err != nil {
		return nil, err
	}
	m.SessionID = hex.EncodeToString(session)
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

func loadManifest(path string) (*threshold.NetDKGManifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m threshold.NetDKGManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func manifestCmd(args []string) {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	nodes := fs.String("nodes", "", "comma-separated INDEX=URL list")
	th := fs.Uint("threshold", threshold.DefaultThreshold, "decryption threshold")
	out := fs.String("out", "", "manifest output path (default stdout)")
	fs.Parse(args)
	specs, err := parseNodeSpecs(*nodes)
	if err != nil {
		log.Fatalf("dkgctl manifest: %v", err)
	}
	m, err := buildManifest(specs, uint32(*th), false)
	if err != nil {
		log.Fatalf("dkgctl manifest: %v", err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if *out != "" {
		if err := os.WriteFile(*out, raw, 0o644); err != nil {
			log.Fatal(err)
		}
	} else {
		fmt.Println(string(raw))
	}
	for _, n := range m.SortedNodes() {
		fmt.Printf("dkgctl manifest: AS %d url=%s identity=%s longterm=%s\n", n.Index, n.URL, n.Identity, n.Longterm)
	}
	hash, _ := m.ConfigHash()
	fmt.Printf("dkgctl manifest: threshold=%d nodes=%d placeholder_session=%s config_hash=%s\n",
		m.Threshold, len(m.Nodes), m.SessionID, hash)
	if *out != "" {
		fmt.Printf("dkgctl manifest: -> %s\n", *out)
	}
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	manifestPath := fs.String("manifest", "", "manifest written by `dkgctl manifest`")
	nodes := fs.String("nodes", "", "alternative to -manifest: INDEX=URL[@IDENTITY_HEX] list")
	th := fs.Uint("threshold", 0, "override manifest threshold")
	session := fs.String("session", "", "explicit 32-byte hex session id (default fresh random)")
	out := fs.String("out", "", "public report JSON output path")
	timeout := fs.Duration("timeout", 90*time.Second, "overall run timeout")
	fs.Parse(args)

	var m *threshold.NetDKGManifest
	var err error
	switch {
	case *manifestPath != "":
		m, err = loadManifest(*manifestPath)
		if err != nil {
			log.Fatalf("dkgctl run: manifest: %v", err)
		}
	case *nodes != "":
		specs, perr := parseNodeSpecs(*nodes)
		if perr != nil {
			log.Fatalf("dkgctl run: %v", perr)
		}
		thv := uint32(*th)
		if thv == 0 {
			thv = threshold.DefaultThreshold
		}
		m, err = buildManifest(specs, thv, true)
		if err != nil {
			log.Fatalf("dkgctl run: %v", err)
		}
	default:
		log.Fatal("dkgctl run: -manifest or -nodes required")
	}
	if *th > 0 {
		m.Threshold = uint32(*th)
	}
	if *session != "" {
		raw, err := hex.DecodeString(strings.TrimPrefix(*session, "0x"))
		if err != nil || len(raw) != 32 {
			log.Fatalf("dkgctl run: -session must be 32 bytes of hex")
		}
		m.SessionID = hex.EncodeToString(raw)
	} else {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			log.Fatal(err)
		}
		m.SessionID = hex.EncodeToString(raw)
	}
	m.Format = threshold.NetDKGManifestFormat
	if err := m.Validate(); err != nil {
		log.Fatalf("dkgctl run: manifest: %v", err)
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("dkgctl run: session=%s threshold=%d nodes=%d config_hash=%s\n",
		m.SessionID, m.Threshold, len(m.Nodes), configHash)

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	report, err := threshold.RunNetDKG(ctx, m, &threshold.NetDKGOptions{
		Logf: func(format string, args ...any) { fmt.Printf("dkgctl: "+format+"\n", args...) },
	})
	if err != nil {
		log.Fatalf("dkgctl run: %v", err)
	}

	fmt.Printf("dkgctl run: online=%v offline=%v finalized=%v\n", report.Online, report.Offline, report.Finalized)
	fmt.Printf("dkgctl run: transcript_hash=%s\n", report.TranscriptHash)
	fmt.Printf("dkgctl run: threshold=%d public_key=%x\n", report.Transcript.Threshold, report.Transcript.PublicKey)
	for i, c := range report.Transcript.Commits {
		fmt.Printf("dkgctl run: commit[%d]=%x\n", i, c)
	}
	fmt.Printf("dkgctl run: nodes=%v qual=%v\n", transcriptNodeIndices(report.Transcript), report.Transcript.Qual)
	for _, idx := range report.Finalized {
		check := report.ShareChecks[idx]
		fmt.Printf("dkgctl run: AS %d transcript_hash=%s share_matches_commitments=%v qual=%v\n",
			idx, check.TranscriptHash, check.Matches, check.Qual)
	}
	if *out != "" {
		payload := struct {
			Format string                  `json:"format"`
			Report *threshold.NetDKGReport `json:"report"`
		}{Format: dkgctlFormat, Report: report}
		raw, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			log.Fatalf("dkgctl run: report: %v", err)
		}
		if err := os.WriteFile(*out, raw, 0o644); err != nil {
			log.Fatalf("dkgctl run: report: %v", err)
		}
		fmt.Printf("dkgctl run: public report -> %s (no private shares)\n", *out)
	}
}

func transcriptNodeIndices(t *threshold.NetDKGTranscript) []uint32 {
	out := make([]uint32, 0, len(t.Nodes))
	for _, n := range t.Nodes {
		out = append(out, n.Index)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func statusCmd(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	manifestPath := fs.String("manifest", "", "manifest written by `dkgctl manifest`")
	session := fs.String("session", "", "session id to inspect")
	fs.Parse(args)
	if *manifestPath == "" || *session == "" {
		log.Fatal("dkgctl status: -manifest and -session required")
	}
	m, err := loadManifest(*manifestPath)
	if err != nil {
		log.Fatalf("dkgctl status: %v", err)
	}
	hc := &http.Client{Timeout: threshold.DefaultNetDKGHTTPTimeout}
	for _, n := range m.SortedNodes() {
		client := threshold.NewNetDKGNodeClient(n.URL, hc)
		st, err := client.Status(context.Background(), *session)
		if err != nil {
			fmt.Printf("AS %d url=%s error=%v\n", n.Index, n.URL, err)
			continue
		}
		fmt.Printf("AS %d phase=%s responded=%v justified=%v finalized=%v deals=%v responses=%v justifications=%v rejected=%d transcript_hash=%s\n",
			n.Index, st.Phase, st.Responded, st.Justified, st.Finalized,
			st.ReceivedDeals, st.ReceivedResponses, st.ReceivedJustifications, st.Rejected, st.TranscriptHash)
	}
}
