package threshold

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicDKGAndPerASShareFiles(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)
	dir := t.TempDir()
	publicPath := filepath.Join(dir, "dkg.json")
	if err := d.SavePublic(publicPath); err != nil {
		t.Fatalf("SavePublic: %v", err)
	}

	publicRaw, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	var publicFields map[string]json.RawMessage
	if err := json.Unmarshal(publicRaw, &publicFields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"shares", "share", "v", "private_share", "secret"} {
		if _, ok := publicFields[key]; ok {
			t.Fatalf("public DKG file contains private field %q: %s", key, publicRaw)
		}
	}
	public, err := LoadPublicDKG(publicPath, suite)
	if err != nil {
		t.Fatalf("LoadPublicDKG: %v", err)
	}
	if public.Threshold != d.Threshold || len(public.Commits) != len(d.Commits) {
		t.Fatalf("public DKG shape = t%d/%d commits, want t%d/%d", public.Threshold, len(public.Commits), d.Threshold, len(d.Commits))
	}
	if !public.PublicKey.Equal(d.PublicKey) {
		t.Fatal("public DKG public key differs")
	}
	if len(public.Nodes) != len(d.Nodes) {
		t.Fatalf("public DKG nodes=%d, want %d", len(public.Nodes), len(d.Nodes))
	}
	// The public file must still be loadable by the legacy public-key reader
	// used by matrixlab init; it has no shares but is not required to.
	legacy, err := LoadDKG(publicPath, suite)
	if err != nil {
		t.Fatalf("LoadDKG(public): %v", err)
	}
	if len(legacy.Shares) != 0 {
		t.Fatalf("LoadDKG(public) fabricated %d shares", len(legacy.Shares))
	}
	if !legacy.PublicKey.Equal(d.PublicKey) {
		t.Fatal("legacy viewer public key differs")
	}

	for i := range d.Shares {
		sharePath := filepath.Join(dir, fmt.Sprintf("as%d-share.json", i))
		if err := d.SaveShare(sharePath, i); err != nil {
			t.Fatalf("SaveShare %d: %v", i, err)
		}
		raw, err := os.ReadFile(sharePath)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		if _, ok := fields["shares"]; ok {
			t.Fatalf("AS %d share file contains a shares array: %s", i, raw)
		}
		var one struct {
			Index uint32 `json:"index"`
			Share []byte `json:"share"`
		}
		if err := json.Unmarshal(raw, &one); err != nil {
			t.Fatal(err)
		}
		if one.Index != uint32(i) {
			t.Fatalf("AS share index=%d, want %d", one.Index, i)
		}
		want, _ := d.Shares[i].Share.V.MarshalBinary()
		if !bytes.Equal(one.Share, want) {
			t.Fatalf("AS %d file carries a different scalar", i)
		}
		// The file has exactly one scalar share field, so no other AS share
		// can be present. Check that every other AS scalar is absent.
		for j := range d.Shares {
			if j == i {
				continue
			}
			other, _ := d.Shares[j].Share.V.MarshalBinary()
			if bytes.Contains(raw, other) {
				t.Fatalf("AS %d share file contains AS %d's scalar", i, j)
			}
		}
		as, err := LoadASShare(sharePath, suite)
		if err != nil {
			t.Fatalf("LoadASShare %d: %v", i, err)
		}
		if as.Index != uint32(i) || as.Threshold != d.Threshold || as.NumNodes != uint32(len(d.Nodes)) {
			t.Fatalf("AS %d metadata = index%d t%d n%d", i, as.Index, as.Threshold, as.NumNodes)
		}
		wantHash, err := public.HashHex()
		if err != nil {
			t.Fatalf("PublicDKG.HashHex: %v", err)
		}
		if as.DKGHash != wantHash {
			t.Fatalf("AS %d dkg_hash = %q, want %q", i, as.DKGHash, wantHash)
		}
		// The startup path must accept the matching public DKG.
		if _, err := LoadASShareForDKG(sharePath, publicPath, suite); err != nil {
			t.Fatalf("LoadASShareForDKG %d: %v", i, err)
		}
		if err := as.VerifyForDKG(suite, public); err != nil {
			t.Fatalf("VerifyForDKG %d: %v", i, err)
		}
		// A fake index is not a node of this DKG.
		fakeIndex := *as
		fakeIndex.Index = NumNodes + 1
		if err := fakeIndex.VerifyForDKG(suite, public); err == nil {
			t.Fatalf("VerifyForDKG accepted AS share with fake index %d", fakeIndex.Index)
		}
		wantPub, err := PublicShare(suite, d.Commits, uint32(i))
		if err != nil {
			t.Fatalf("PublicShare %d: %v", i, err)
		}
		gotPub, err := as.PublicShare()
		if err != nil {
			t.Fatalf("ASShare.PublicShare %d: %v", i, err)
		}
		if !gotPub.Equal(wantPub) {
			t.Fatalf("AS %d public share does not match commitments", i)
		}
		if got := suite.Point().Mul(as.Share.Share.V, nil); !got.Equal(wantPub) {
			t.Fatalf("AS %d scalar does not match public share", i)
		}
		if err := CheckShare(suite, d.Commits, uint32(i), as.Share.Share.V); err != nil {
			t.Fatalf("CheckShare %d: %v", i, err)
		}

		// Cross-loading must fail: a public file has no scalar and a share
		// file is not a public DKG.
		if _, err := LoadPublicDKG(sharePath, suite); err == nil {
			t.Fatalf("LoadPublicDKG accepted AS share file %d", i)
		}
		if _, err := LoadASShare(publicPath, suite); err == nil {
			t.Fatal("LoadASShare accepted the public DKG file")
		}
	}

	// A share file from this DKG must be rejected when started with another
	// DKG's public file (cross-DKG binding).
	other, err := RunDKG(suite, NumNodes, DefaultThreshold)
	if err != nil {
		t.Fatalf("second RunDKG: %v", err)
	}
	otherPublicPath := filepath.Join(dir, "other-dkg.json")
	if err := other.SavePublic(otherPublicPath); err != nil {
		t.Fatalf("SavePublic(other): %v", err)
	}
	if _, err := LoadASShareForDKG(filepath.Join(dir, "as0-share.json"), otherPublicPath, suite); err == nil {
		t.Fatal("LoadASShareForDKG accepted a share from a different DKG")
	}

	// A forged dkg_hash is structurally valid but must fail the binding check.
	as0Path := filepath.Join(dir, "as0-share.json")
	raw0, err := os.ReadFile(as0Path)
	if err != nil {
		t.Fatal(err)
	}
	var as0Fields map[string]json.RawMessage
	if err := json.Unmarshal(raw0, &as0Fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := as0Fields["dkg_hash"]; !ok {
		t.Fatal("AS share file has no dkg_hash field")
	}
	as0Fields["dkg_hash"] = json.RawMessage(`"` + strings.Repeat("00", 32) + `"`)
	tampered, _ := json.MarshalIndent(as0Fields, "", "  ")
	tamperedPath := filepath.Join(dir, "as0-tampered-dkg-hash.json")
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadASShareForDKG(tamperedPath, publicPath, suite); err == nil {
		t.Fatal("LoadASShareForDKG accepted a forged dkg_hash")
	}

	// The dkg_hash field is mandatory: a legacy share without it is rejected.
	delete(as0Fields, "dkg_hash")
	unbound, _ := json.MarshalIndent(as0Fields, "", "  ")
	unboundPath := filepath.Join(dir, "as0-unbound.json")
	if err := os.WriteFile(unboundPath, unbound, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadASShare(unboundPath, suite); err == nil {
		t.Fatal("LoadASShare accepted a share file with no dkg_hash")
	}

	// The legacy all-shares writer must still be recognized as private and
	// rejected by the public loader.
	allShares := filepath.Join(dir, "legacy-dkg.json")
	if err := d.Save(allShares); err != nil {
		t.Fatalf("legacy Save: %v", err)
	}
	if _, err := LoadPublicDKG(allShares, suite); err == nil {
		t.Fatal("LoadPublicDKG accepted a legacy all-shares DKG file")
	}
	if _, err := LoadASShare(allShares, suite); err == nil {
		t.Fatal("LoadASShare accepted a legacy all-shares DKG file")
	}
}

func TestPublicDKGValidate(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)
	p := d.PublicView()
	if err := p.Validate(); err != nil {
		t.Fatalf("valid public DKG rejected: %v", err)
	}
	bad := *p
	bad.Threshold = p.Threshold + 1
	if err := bad.Validate(); err == nil {
		t.Fatal("Validate accepted a threshold/commit count mismatch")
	}
	bad = *p
	bad.PublicKey = suite.Point().Base()
	if err := bad.Validate(); err == nil {
		t.Fatal("Validate accepted public key != commits[0]")
	}

	// Scheme C is exactly 2-of-3. Every other shape must fail closed.
	oneOfOne := *p
	oneOfOne.Threshold = 1
	oneOfOne.Commits = oneOfOne.Commits[:1]
	oneOfOne.PublicKey = oneOfOne.Commits[0]
	oneOfOne.Nodes = oneOfOne.Nodes[:1]

	twoOfTwo := *p
	twoOfTwo.Nodes = twoOfTwo.Nodes[:2]

	emptyNodes := *p
	emptyNodes.Nodes = nil

	duplicateNode := *p
	dup := append([]PublicNode(nil), p.Nodes...)
	dup[1] = dup[0]
	duplicateNode.Nodes = dup

	five, err := RunDKG(suite, 5, 2)
	if err != nil {
		t.Fatalf("RunDKG(5,2): %v", err)
	}
	twoOfFive := five.PublicView()

	for _, tc := range []struct {
		name string
		dkg  *PublicDKG
	}{
		{"1-of-1", &oneOfOne},
		{"2-of-2", &twoOfTwo},
		{"2-of-5", twoOfFive},
		{"empty-nodes", &emptyNodes},
		{"duplicate-node", &duplicateNode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.dkg.Validate(); err == nil {
				t.Fatalf("Validate accepted %s DKG", tc.name)
			}
		})
	}

	// SavePublic must refuse to emit a non-2-of-3 public artifact.
	if err := five.SavePublic(filepath.Join(t.TempDir(), "five.json")); err == nil {
		t.Fatal("SavePublic accepted a 2-of-5 DKG")
	}
}

func TestSubmissionJSONAndPartialRequestShapes(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)
	sub, err := EncryptSubmission(suite, d.PublicKey, bytes.Repeat([]byte{7}, PublicKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(sub)
	if err != nil {
		t.Fatalf("marshal submission: %v", err)
	}
	var round Submission
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatalf("unmarshal submission: %v", err)
	}
	for j := 0; j < numChunks; j++ {
		if !round.Pairs[j].C1.Equal(sub.Pairs[j].C1) || !round.Pairs[j].C2.Equal(sub.Pairs[j].C2) {
			t.Fatalf("submission round trip changed chunk %d", j)
		}
	}

	envelope, _ := json.Marshal(&PartialRequest{Submissions: []*Submission{sub, sub}})
	array, _ := json.Marshal([]*Submission{sub, sub})
	for name, body := range map[string][]byte{
		"envelope":  envelope,
		"bare":      raw,
		"barearray": array,
	} {
		req, err := UnmarshalPartialRequest(suite, body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := 2
		if name == "bare" {
			want = 1
		}
		if len(req.Submissions) != want {
			t.Fatalf("%s: got %d submissions, want %d", name, len(req.Submissions), want)
		}
	}

	store, err := PartialDecryptSubmission(suite, d.Shares[0], sub)
	if err != nil {
		t.Fatal(err)
	}
	resp := &PartialResponse{Index: 0, Threshold: d.Threshold, Shares: []*SubmissionShare{store}}
	respRaw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(respRaw, &fields)
	if _, ok := fields["share"]; ok {
		t.Fatalf("partial response has a private share field: %s", respRaw)
	}
	var decoded PartialResponse
	if err := json.Unmarshal(respRaw, &decoded); err != nil {
		t.Fatalf("unmarshal partial response: %v", err)
	}
	if err := decoded.Validate(1); err != nil {
		t.Fatal(err)
	}
	if !decoded.Shares[0].Parts[0].Equal(store.Parts[0]) || !decoded.Shares[0].Parts[1].Equal(store.Parts[1]) {
		t.Fatal("partial response round trip changed points")
	}
}
