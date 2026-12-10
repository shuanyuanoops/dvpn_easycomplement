package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"
)

// asServerOptions lets a test corrupt one part of a well-formed AS endpoint:
// the public /pub document, one returned share, or the response envelope.
type asServerOptions struct {
	mutateInfo  func(*threshold.ASPublicInfo)
	mutateShare func(sub *threshold.Submission, share *threshold.SubmissionShare)
	mutateResp  func(*threshold.PartialResponse)
	stripDLEQ   bool
}

// testASInfo creates the public /pub document an honest AS would serve.
func testASInfo(t *testing.T, d *threshold.DKGResult, index int) *threshold.ASPublicInfo {
	t.Helper()
	suite := threshold.NewSuite()
	pv := d.PublicView()
	hash, err := pv.HashHex()
	if err != nil {
		t.Fatalf("HashHex: %v", err)
	}
	pubShare, err := threshold.PublicShare(suite, d.Commits, uint32(index))
	if err != nil {
		t.Fatalf("PublicShare %d: %v", index, err)
	}
	pubKey, err := d.PublicKey.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pubShareRaw, err := pubShare.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	commits := make([][]byte, len(d.Commits))
	for i, c := range d.Commits {
		commits[i], err = c.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
	}
	return &threshold.ASPublicInfo{
		Index:       uint32(index),
		Threshold:   d.Threshold,
		DKGHash:     hash,
		PublicKey:   pubKey,
		PublicShare: pubShareRaw,
		Commits:     commits,
	}
}

// testASHandlerWith serves an AS's /pub and /partial endpoints. Tests use the
// options to serve a fake /pub or a partial with a missing/forged DLEQ.
func testASHandlerWith(t *testing.T, d *threshold.DKGResult, index int, opts asServerOptions) http.Handler {
	t.Helper()
	suite := threshold.NewSuite()
	info := testASInfo(t, d, index)
	if opts.mutateInfo != nil {
		opts.mutateInfo(info)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/pub", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(info)
	})
	mux.HandleFunc("/partial", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req, err := threshold.UnmarshalPartialRequest(suite, body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := &threshold.PartialResponse{Index: info.Index, Threshold: d.Threshold}
		for _, sub := range req.Submissions {
			sh, err := threshold.PartialDecryptSubmission(suite, d.Shares[index], sub)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if opts.mutateShare != nil {
				opts.mutateShare(sub, sh)
			}
			resp.Shares = append(resp.Shares, sh)
		}
		if opts.mutateResp != nil {
			opts.mutateResp(resp)
		}
		w.Header().Set("Content-Type", "application/json")
		if opts.stripDLEQ {
			// Simulate an AS that omits the DLEQ field entirely. The share
			// struct is encoded by hand because a well-formed share never
			// marshals without its proof.
			type shareNoProof struct {
				Index uint32    `json:"index"`
				Parts [2][]byte `json:"parts"`
			}
			type respNoProof struct {
				Index     uint32         `json:"index"`
				Threshold uint32         `json:"threshold"`
				Shares    []shareNoProof `json:"shares"`
			}
			out := respNoProof{Index: resp.Index, Threshold: resp.Threshold, Shares: make([]shareNoProof, len(resp.Shares))}
			for i, s := range resp.Shares {
				out.Shares[i].Index = s.Index
				for j := 0; j < 2; j++ {
					raw, err := s.Parts[j].MarshalBinary()
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					out.Shares[i].Parts[j] = raw
				}
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	return mux
}

func testASHandler(t *testing.T, d *threshold.DKGResult, index int) http.Handler {
	t.Helper()
	return testASHandlerWith(t, d, index, asServerOptions{})
}

func testSubmissions(t *testing.T, d *threshold.DKGResult, n int) ([][]byte, []*threshold.Submission) {
	t.Helper()
	suite := threshold.NewSuite()
	keys := make([][]byte, n)
	subs := make([]*threshold.Submission, n)
	for i := 0; i < n; i++ {
		keys[i] = bytes.Repeat([]byte{byte(0x40 + i)}, threshold.PublicKeyLen)
		sub, err := threshold.EncryptSubmission(suite, d.PublicKey, keys[i])
		if err != nil {
			t.Fatalf("EncryptSubmission %d: %v", i, err)
		}
		subs[i] = sub
	}
	return keys, subs
}

func TestPublishFailsWithOneAS(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, subs := testSubmissions(t, d, 2)
	ts := httptest.NewServer(testASHandler(t, d, 0))
	defer ts.Close()

	client := &http.Client{Timeout: 2 * time.Second}
	if _, err := fetchASPartialResponses(context.Background(), client, []string{ts.URL}, subs, d.PublicView()); err == nil {
		t.Fatal("fetchASPartialResponses accepted a single AS URL")
	}
	// A second, dead AS URL must also fail the publish; there is no local
	// share fallback.
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	if _, err := fetchASPartialResponses(context.Background(), client, []string{ts.URL, deadURL}, subs, d.PublicView()); err == nil {
		t.Fatal("fetchASPartialResponses accepted a failed AS response")
	}
}

func TestTwoASPartialDecryptWorks(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	keys, subs := testSubmissions(t, d, 3)
	ts0 := httptest.NewServer(testASHandler(t, d, 0))
	defer ts0.Close()
	ts1 := httptest.NewServer(testASHandler(t, d, 1))
	defer ts1.Close()

	responses, err := fetchASPartialResponses(context.Background(), &http.Client{Timeout: 2 * time.Second},
		[]string{ts0.URL, ts1.URL}, subs, d.PublicView())
	if err != nil {
		t.Fatalf("fetchASPartialResponses: %v", err)
	}
	if len(responses) != 2 {
		t.Fatalf("got %d AS responses, want 2", len(responses))
	}
	if responses[0].Index == responses[1].Index {
		t.Fatalf("both AS responses have index %d", responses[0].Index)
	}
	for i, sub := range subs {
		parts := []*threshold.SubmissionShare{responses[0].Shares[i], responses[1].Shares[i]}
		got, err := threshold.CombineSubmissionShares(threshold.NewSuite(), sub, parts, int(d.Threshold))
		if err != nil {
			t.Fatalf("combine %d: %v", i, err)
		}
		if !bytes.Equal(got, keys[i]) {
			t.Fatalf("combine %d = %x, want %x", i, got, keys[i])
		}
	}
}

func TestSameASIndexTwiceFails(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, subs := testSubmissions(t, d, 1)
	ts := httptest.NewServer(testASHandler(t, d, 0))
	defer ts.Close()
	// Point both URLs at the same AS: two responses but only one distinct
	// share. The /pub index check fails before any partial is used.
	if _, err := fetchASPartialResponses(context.Background(), &http.Client{Timeout: 2 * time.Second},
		[]string{ts.URL, ts.URL}, subs, d.PublicView()); err == nil {
		t.Fatal("fetchASPartialResponses accepted the same AS index twice")
	}
}

func TestPublishFailsClosedOnMissingDLEQ(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, subs := testSubmissions(t, d, 1)
	ts0 := httptest.NewServer(testASHandler(t, d, 0))
	defer ts0.Close()
	ts1 := httptest.NewServer(testASHandlerWith(t, d, 1, asServerOptions{stripDLEQ: true}))
	defer ts1.Close()

	if _, err := fetchASPartialResponses(context.Background(), &http.Client{Timeout: 2 * time.Second},
		[]string{ts0.URL, ts1.URL}, subs, d.PublicView()); err == nil {
		t.Fatal("publish accepted a partial response with no DLEQ proof")
	}
}

func TestPublishFailsClosedOnForgedDLEQ(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, subs := testSubmissions(t, d, 1)
	ts0 := httptest.NewServer(testASHandler(t, d, 0))
	defer ts0.Close()
	ts1 := httptest.NewServer(testASHandlerWith(t, d, 1, asServerOptions{
		mutateShare: func(_ *threshold.Submission, share *threshold.SubmissionShare) {
			// A syntactically complete but cryptographically invalid proof.
			share.DLEQ[0] = &threshold.DLEQProof{
				A: share.DLEQ[0].A,
				B: share.DLEQ[0].B,
				Z: threshold.NewSuite().Scalar().One(),
			}
		},
	}))
	defer ts1.Close()

	if _, err := fetchASPartialResponses(context.Background(), &http.Client{Timeout: 2 * time.Second},
		[]string{ts0.URL, ts1.URL}, subs, d.PublicView()); err == nil {
		t.Fatal("publish accepted a forged DLEQ proof")
	}
}

func TestPublishRejectsFakeASPublicInfo(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, subs := testSubmissions(t, d, 1)
	ts0 := httptest.NewServer(testASHandler(t, d, 0))
	defer ts0.Close()
	suite := threshold.NewSuite()
	base, err := suite.Point().Base().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*threshold.ASPublicInfo)
	}{
		{"fake-index", func(info *threshold.ASPublicInfo) { info.Index = 7 }},
		{"fake-public-share", func(info *threshold.ASPublicInfo) { info.PublicShare = base }},
		{"fake-commits", func(info *threshold.ASPublicInfo) { info.Commits[0] = base }},
		{"fake-dkg-hash", func(info *threshold.ASPublicInfo) { info.DKGHash = strings.Repeat("00", 32) }},
		{"fake-threshold", func(info *threshold.ASPublicInfo) { info.Threshold = 3 }},
		{"fake-public-key", func(info *threshold.ASPublicInfo) { info.PublicKey = base }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts1 := httptest.NewServer(testASHandlerWith(t, d, 1, asServerOptions{mutateInfo: tc.mutate}))
			defer ts1.Close()
			if _, err := fetchASPartialResponses(context.Background(), &http.Client{Timeout: 2 * time.Second},
				[]string{ts0.URL, ts1.URL}, subs, d.PublicView()); err == nil {
				t.Fatalf("publish accepted fake /pub variant %q", tc.name)
			}
		})
	}
}

func TestPublishRejectsCrossDKGAS(t *testing.T) {
	dA, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	dB, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, subs := testSubmissions(t, dA, 1)
	ts0 := httptest.NewServer(testASHandler(t, dA, 0))
	defer ts0.Close()
	// AS 1 serves a perfectly valid share of a *different* DKG. Its dkg_hash,
	// commits and public share do not match the publisher's DKG.
	ts1 := httptest.NewServer(testASHandler(t, dB, 1))
	defer ts1.Close()
	if _, err := fetchASPartialResponses(context.Background(), &http.Client{Timeout: 2 * time.Second},
		[]string{ts0.URL, ts1.URL}, subs, dA.PublicView()); err == nil {
		t.Fatal("publish accepted a partial share from a different DKG")
	}
}

func TestPublishRejectsResponseIndexMismatch(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, subs := testSubmissions(t, d, 1)
	ts0 := httptest.NewServer(testASHandler(t, d, 0))
	defer ts0.Close()
	// /pub claims node 1, but /partial answers with index 2 (a valid node, but
	// not the one the publisher bound the endpoint to).
	ts1 := httptest.NewServer(testASHandlerWith(t, d, 1, asServerOptions{
		mutateResp: func(resp *threshold.PartialResponse) {
			resp.Index = 2
			for _, s := range resp.Shares {
				s.Index = 2
			}
		},
	}))
	defer ts1.Close()
	if _, err := fetchASPartialResponses(context.Background(), &http.Client{Timeout: 2 * time.Second},
		[]string{ts0.URL, ts1.URL}, subs, d.PublicView()); err == nil {
		t.Fatal("publish accepted /partial index that differs from /pub")
	}
}

func TestPublishRejectsNon2of3DKG(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, subs := testSubmissions(t, d, 1)
	ts0 := httptest.NewServer(testASHandler(t, d, 0))
	defer ts0.Close()
	ts1 := httptest.NewServer(testASHandler(t, d, 1))
	defer ts1.Close()
	five, err := threshold.RunDKG(threshold.NewSuite(), 5, 2)
	if err != nil {
		t.Fatal(err)
	}

	good := d.PublicView()
	oneOfOne := *good
	oneOfOne.Threshold = 1
	oneOfOne.Commits = oneOfOne.Commits[:1]
	oneOfOne.PublicKey = oneOfOne.Commits[0]
	oneOfOne.Nodes = oneOfOne.Nodes[:1]
	twoOfTwo := *good
	twoOfTwo.Nodes = twoOfTwo.Nodes[:2]
	emptyNodes := *good
	emptyNodes.Nodes = nil

	for _, tc := range []struct {
		name string
		dkg  *threshold.PublicDKG
	}{
		{"1-of-1", &oneOfOne},
		{"2-of-2", &twoOfTwo},
		{"2-of-5", five.PublicView()},
		{"empty-nodes", &emptyNodes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := fetchASPartialResponses(context.Background(), &http.Client{Timeout: 2 * time.Second},
				[]string{ts0.URL, ts1.URL}, subs, tc.dkg); err == nil {
				t.Fatalf("publish accepted %s DKG", tc.name)
			}
		})
	}
}

func TestBuildCoveringMatrixUsesEveryPub(t *testing.T) {
	pubs := []setup.Public{
		{Pub: bytes.Repeat([]byte{0x81}, threshold.PublicKeyLen), Client: true},
		{Pub: bytes.Repeat([]byte{0x82}, threshold.PublicKeyLen), Client: true},
	}
	for i := 0; i < 4; i++ {
		pubs = append(pubs, setup.Public{Pub: bytes.Repeat([]byte{byte(0x90 + i)}, threshold.PublicKeyLen)})
	}
	m, err := buildCoveringMatrix(pubs, [32]byte{9, 9, 9})
	if err != nil {
		t.Fatalf("buildCoveringMatrix: %v", err)
	}
	if len(m.Rows) != 2 {
		t.Fatalf("rows=%d, want 2", len(m.Rows))
	}
	if !matrixCoversPubs(m, pubs) {
		t.Fatal("matrix does not cover every decrypted pub")
	}
	for _, row := range m.Rows {
		cells := map[string]bool{}
		for _, p := range [][]byte{row.ClientPub, row.EntryPub, row.MiddlePub, row.ExitPub} {
			if cells[string(p)] {
				t.Fatalf("row has duplicate pub: %x", p)
			}
			cells[string(p)] = true
		}
	}
}

// TestPublishSchemeCRejectsNon2of3DKG checks the publish entry point itself:
// a public DKG file that is not exactly 2-of-3 must fail before any DHT or AS
// interaction, not just inside fetchASPartialResponses.
func TestPublishSchemeCRejectsNon2of3DKG(t *testing.T) {
	d, err := threshold.RunDKG(threshold.NewSuite(), threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	five, err := threshold.RunDKG(threshold.NewSuite(), 5, 2)
	if err != nil {
		t.Fatal(err)
	}
	good := d.PublicView()
	oneOfOne := *good
	oneOfOne.Threshold = 1
	oneOfOne.Commits = oneOfOne.Commits[:1]
	oneOfOne.PublicKey = oneOfOne.Commits[0]
	oneOfOne.Nodes = oneOfOne.Nodes[:1]
	twoOfTwo := *good
	twoOfTwo.Nodes = twoOfTwo.Nodes[:2]
	emptyNodes := *good
	emptyNodes.Nodes = nil

	for _, tc := range []struct {
		name string
		dkg  *threshold.PublicDKG
	}{
		{"1-of-1", &oneOfOne},
		{"2-of-2", &twoOfTwo},
		{"2-of-5", five.PublicView()},
		{"empty-nodes", &emptyNodes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dkgPath := dir + "/dkg.json"
			raw, err := json.MarshalIndent(tc.dkg, "", "  ")
			if err != nil {
				t.Fatalf("marshal bad DKG: %v", err)
			}
			if err := os.WriteFile(dkgPath, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			err = publishSchemeC(dir, "", dkgPath, dir+"/matrix.json", dir+"/publication.json",
				[]string{"http://127.0.0.1:1", "http://127.0.0.1:2"}, time.Second)
			if err == nil {
				t.Fatalf("publishSchemeC accepted %s DKG", tc.name)
			}
		})
	}
}
