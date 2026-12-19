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

func TestAsnodeAuthTokenAndShuffleProofBinding(t *testing.T) {
	s, d := newTestAS(t, 0)
	s.authToken = "test-as-bearer-secret"
	s.requireShuffle = true
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	suite := threshold.NewSuite()

	keys := [][]byte{
		bytes.Repeat([]byte{0x41}, threshold.PublicKeyLen),
		bytes.Repeat([]byte{0x42}, threshold.PublicKeyLen),
	}
	var inputs []*threshold.Submission
	for _, key := range keys {
		sub, err := threshold.EncryptSubmission(suite, d.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, sub)
	}
	shuf, err := threshold.ShuffleSubmissions(suite, d.PublicKey, inputs, nil)
	if err != nil {
		t.Fatal(err)
	}

	post := func(token string, req *threshold.PartialRequest) *http.Response {
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		httpReq, err := http.NewRequest(http.MethodPost, ts.URL+"/partial", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if token != "" {
			httpReq.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	validReq := &threshold.PartialRequest{
		Submissions:  shuf.Submissions,
		DKGHash:      s.share.DKGHash,
		Inputs:       inputs,
		ShuffleProof: shuf.Proof,
	}

	// Missing / wrong bearer token -> 401.
	for _, tok := range []string{"", "wrong-token"} {
		resp := post(tok, validReq)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token=%q status=%d, want 401", tok, resp.StatusCode)
		}
	}

	// Wrong dkg_hash -> 409.
	badHash := *validReq
	badHash.DKGHash = "0000000000000000000000000000000000000000000000000000000000000000"
	resp := post(s.authToken, &badHash)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("wrong dkg_hash status=%d, want 409", resp.StatusCode)
	}

	// Unshuffled 2-element batch when requireShuffle=true -> 400.
	unshuffled := &threshold.PartialRequest{
		Submissions: inputs,
		DKGHash:     s.share.DKGHash,
	}
	resp = post(s.authToken, unshuffled)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unshuffled batch status=%d, want 400", resp.StatusCode)
	}

	// Tampered shuffle proof -> 400.
	tampered := *validReq
	tampered.ShuffleProof = append([]byte(nil), shuf.Proof...)
	tampered.ShuffleProof[0] ^= 0xff
	resp = post(s.authToken, &tampered)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered shuffle proof status=%d, want 400", resp.StatusCode)
	}

	// Valid token + valid shuffle proof + matching dkg_hash -> 200.
	resp = post(s.authToken, validReq)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)
		t.Fatalf("valid authenticated shuffled request failed: %s: %s", resp.Status, msg)
	}
	var out threshold.PartialResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if err := out.Validate(len(shuf.Submissions)); err != nil {
		t.Fatal(err)
	}
}

func TestAsnodeSignAndCascadedShuffleEndpoints(t *testing.T) {
	suite := threshold.NewSuite()
	d, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pubPath := dir + "/dkg.json"
	if err := d.SavePublic(pubPath); err != nil {
		t.Fatal(err)
	}
	makeSrv := func(idx int) (*httptest.Server, *threshold.ASShare) {
		shPath := dir + "/as" + string(rune('0'+idx)) + ".json"
		if err := d.SaveShare(shPath, idx); err != nil {
			t.Fatal(err)
		}
		sh, err := loadBoundShare(shPath, pubPath)
		if err != nil {
			t.Fatal(err)
		}
		s := &server{suite: suite, share: sh, authToken: "tok-123", requireShuffle: true}
		ts := httptest.NewServer(s.handler())
		t.Cleanup(ts.Close)
		return ts, sh
	}
	ts0, sh0 := makeSrv(0)
	ts1, _ := makeSrv(1)

	postJSON := func(url, token string, v any) *http.Response {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. POST /sign: unauthorized rejected, unauthorized domain rejected, 2-of-3 succeeds.
	digestHex := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	signReq := &threshold.CommitteeSignRequest{
		DKGHash: sh0.DKGHash,
		Domain:  threshold.CommitteeDomainHopTicket,
		Digest:  digestHex,
	}
	resp := postJSON(ts0.URL+"/sign", "", signReq)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /sign status=%d, want 401", resp.StatusCode)
	}
	badDomain := *signReq
	badDomain.Domain = "evil/domain"
	resp = postJSON(ts0.URL+"/sign", "tok-123", &badDomain)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad domain /sign status=%d, want 400", resp.StatusCode)
	}
	var partials []threshold.CommitteePartialSig
	for _, ts := range []*httptest.Server{ts0, ts1} {
		r := postJSON(ts.URL+"/sign", "tok-123", signReq)
		if r.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(r.Body)
			r.Body.Close()
			t.Fatalf("/sign failed: %s: %s", r.Status, msg)
		}
		var out threshold.CommitteeSignResponse
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			r.Body.Close()
			t.Fatal(err)
		}
		r.Body.Close()
		partials = append(partials, out.Sig)
	}
	digestBytes := bytes.Repeat([]byte{0xaa}, 32)
	cs, err := threshold.AssembleCommitteeSig(suite, d.PublicView(), threshold.CommitteeDomainHopTicket, digestBytes, partials)
	if err != nil {
		t.Fatalf("AssembleCommitteeSig from HTTP /sign: %v", err)
	}
	if err := cs.Verify(suite, d.PublicView(), threshold.CommitteeDomainHopTicket, digestBytes); err != nil {
		t.Fatalf("Verify committee sig: %v", err)
	}

	// 2. Cascaded 2-AS shuffle via POST /shuffle: AS0 shuffles -> AS1 shuffles -> both proofs verify!
	var inputs []*threshold.Submission
	for _, b := range []byte{0x11, 0x22, 0x33} {
		sub, err := threshold.EncryptSubmission(suite, d.PublicKey, bytes.Repeat([]byte{b}, threshold.PublicKeyLen))
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, sub)
	}
	r0 := postJSON(ts0.URL+"/shuffle", "tok-123", &threshold.ShuffleRequest{
		DKGHash:     sh0.DKGHash,
		Submissions: inputs,
	})
	if r0.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(r0.Body)
		r0.Body.Close()
		t.Fatalf("AS0 /shuffle failed: %s: %s", r0.Status, msg)
	}
	var shuf0 threshold.ShuffleResponse
	if err := json.NewDecoder(r0.Body).Decode(&shuf0); err != nil {
		r0.Body.Close()
		t.Fatal(err)
	}
	r0.Body.Close()
	if err := threshold.VerifyShuffle(suite, d.PublicKey, inputs, &threshold.ShuffleResult{
		Submissions: shuf0.Submissions, Proof: shuf0.Proof,
	}); err != nil {
		t.Fatalf("AS0 shuffle proof invalid: %v", err)
	}

	r1 := postJSON(ts1.URL+"/shuffle", "tok-123", &threshold.ShuffleRequest{
		DKGHash:     sh0.DKGHash,
		Submissions: shuf0.Submissions,
	})
	if r1.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(r1.Body)
		r1.Body.Close()
		t.Fatalf("AS1 /shuffle failed: %s: %s", r1.Status, msg)
	}
	var shuf1 threshold.ShuffleResponse
	if err := json.NewDecoder(r1.Body).Decode(&shuf1); err != nil {
		r1.Body.Close()
		t.Fatal(err)
	}
	r1.Body.Close()
	if err := threshold.VerifyShuffle(suite, d.PublicKey, shuf0.Submissions, &threshold.ShuffleResult{
		Submissions: shuf1.Submissions, Proof: shuf1.Proof,
	}); err != nil {
		t.Fatalf("AS1 cascaded shuffle proof invalid: %v", err)
	}
}
