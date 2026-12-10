package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dvpn-sim/internal/threshold"
)

func newTestAS(t *testing.T, index int) (*server, *threshold.DKGResult) {
	t.Helper()
	suite := threshold.NewSuite()
	d, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatalf("RunDKG: %v", err)
	}
	dir := t.TempDir()
	publicPath := dir + "/dkg.json"
	if err := d.SavePublic(publicPath); err != nil {
		t.Fatalf("SavePublic: %v", err)
	}
	sharePath := dir + "/share.json"
	if err := d.SaveShare(sharePath, index); err != nil {
		t.Fatalf("SaveShare: %v", err)
	}
	// Exercise the same bound-load path used by main(-share, -dkg).
	share, err := loadBoundShare(sharePath, publicPath)
	if err != nil {
		t.Fatalf("loadBoundShare: %v", err)
	}
	return &server{suite: suite, share: share}, d
}

func TestLoadBoundShareRejectsCrossDKGShare(t *testing.T) {
	suite := threshold.NewSuite()
	dA, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	dB, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pubA := dir + "/a.json"
	pubB := dir + "/b.json"
	shareA0 := dir + "/a0-share.json"
	if err := dA.SavePublic(pubA); err != nil {
		t.Fatal(err)
	}
	if err := dB.SavePublic(pubB); err != nil {
		t.Fatal(err)
	}
	if err := dA.SaveShare(shareA0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBoundShare(shareA0, pubA); err != nil {
		t.Fatalf("matching share/DKG rejected: %v", err)
	}
	if _, err := loadBoundShare(shareA0, pubB); err == nil {
		t.Fatal("loadBoundShare accepted an AS share from a different DKG")
	}
}

func TestAsnodePartialBatchAndNoPrivateShare(t *testing.T) {
	s, d := newTestAS(t, 0)
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	suite := threshold.NewSuite()

	keys := [][]byte{
		bytes.Repeat([]byte{0x11}, threshold.PublicKeyLen),
		bytes.Repeat([]byte{0x22}, threshold.PublicKeyLen),
	}
	var subs []*threshold.Submission
	for _, key := range keys {
		sub, err := threshold.EncryptSubmission(suite, d.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		subs = append(subs, sub)
	}
	body, _ := json.Marshal(&threshold.PartialRequest{Submissions: subs})
	resp, err := http.Post(ts.URL+"/partial", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /partial status %s", resp.Status)
	}
	raw, _ := io.ReadAll(resp.Body)
	var out threshold.PartialResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode partial response: %v", err)
	}
	if err := out.Validate(len(subs)); err != nil {
		t.Fatalf("validate partial response: %v", err)
	}
	if out.Index != 0 {
		t.Fatalf("response index %d, want 0", out.Index)
	}
	// The response must not contain the AS scalar or a private-share field.
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	if _, ok := fields["share"]; ok {
		t.Fatalf("partial response has share field: %s", raw)
	}
	scalar, _ := d.Shares[0].Share.V.MarshalBinary()
	if bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(scalar))) {
		t.Fatal("partial response leaked the private scalar")
	}

	// Combine this AS's HTTP response with AS 1's direct share: 2-of-3
	// decryption works and recovers each submitted public key.
	pubShare, err := threshold.PublicShare(suite, d.Commits, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, sub := range subs {
		// The AS response must carry a DLEQ that verifies against the DKG.
		if err := threshold.VerifySubmissionShareDLEQ(suite, sub, 0, pubShare, out.Shares[i]); err != nil {
			t.Fatalf("AS0 DLEQ %d: %v", i, err)
		}
		other, err := threshold.PartialDecryptSubmission(suite, d.Shares[1], sub)
		if err != nil {
			t.Fatalf("AS1 partial %d: %v", i, err)
		}
		got, err := threshold.CombineSubmissionShares(suite, sub, []*threshold.SubmissionShare{out.Shares[i], other}, threshold.DefaultThreshold)
		if err != nil {
			t.Fatalf("combine %d: %v", i, err)
		}
		if !bytes.Equal(got, keys[i]) {
			t.Fatalf("combine %d = %x, want %x", i, got, keys[i])
		}
	}
}

func TestAsnodeSingleSubmissionAndPubInfo(t *testing.T) {
	s, d := newTestAS(t, 2)
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	suite := threshold.NewSuite()

	key := bytes.Repeat([]byte{0x33}, threshold.PublicKeyLen)
	sub, err := threshold.EncryptSubmission(suite, d.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(sub) // bare submission object
	resp, err := http.Post(ts.URL+"/partial", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /partial status %s", resp.Status)
	}
	var out threshold.PartialResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if err := out.Validate(1); err != nil {
		t.Fatal(err)
	}
	if out.Index != 2 {
		t.Fatalf("index %d, want 2", out.Index)
	}

	pr, err := http.Get(ts.URL + "/pub")
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Body.Close()
	pubRaw, _ := io.ReadAll(pr.Body)
	if pr.StatusCode != http.StatusOK {
		t.Fatalf("GET /pub status %s", pr.Status)
	}
	var pubFields map[string]json.RawMessage
	_ = json.Unmarshal(pubRaw, &pubFields)
	if _, ok := pubFields["share"]; ok {
		t.Fatalf("/pub leaked a share field: %s", pubRaw)
	}
	if _, ok := pubFields["public_share"]; !ok {
		t.Fatalf("/pub missing public_share: %s", pubRaw)
	}
	var gotHash string
	if err := json.Unmarshal(pubFields["dkg_hash"], &gotHash); err != nil {
		t.Fatalf("/pub missing/invalid dkg_hash: %s", pubRaw)
	}
	if gotHash != s.share.DKGHash {
		t.Fatalf("/pub dkg_hash=%q, share bound to %q", gotHash, s.share.DKGHash)
	}
	if !strings.Contains(string(pubRaw), `"index":2`) {
		t.Fatalf("/pub index mismatch: %s", pubRaw)
	}

	hr, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer hr.Body.Close()
	var health map[string]any
	if err := json.NewDecoder(hr.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if health["status"] != "ok" {
		t.Fatalf("health = %v", health)
	}

	// Wrong methods are rejected.
	gr, err := http.Get(ts.URL + "/partial")
	if err != nil {
		t.Fatal(err)
	}
	gr.Body.Close()
	if gr.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /partial status %d, want 405", gr.StatusCode)
	}
}
