package sampling

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
)

// --- helpers ---------------------------------------------------------------

func testCandidate(i int) Candidate {
	return Candidate{
		Version:       Version,
		Session:       "sess-1",
		FlowID:        fmt.Sprintf("flow-%04d", i),
		ExitID:        "exit-1",
		ClientID:      "client-1",
		Direction:     DirectionForward,
		Epoch:         7,
		Protocol:      TCP,
		StartUnixNano: 1_700_000_000_000_000_000 + int64(i)*1_000_000,
		EndUnixNano:   1_700_000_000_000_000_000 + int64(i)*1_000_000 + 500_000,
		RequestBytes:  uint64(100 + i),
		ResponseBytes: uint64(200 + i),
		Result:        SuccessObserved,
	}
}

func testCandidates(n int) []Candidate {
	out := make([]Candidate, n)
	for i := range out {
		out[i] = testCandidate(i)
	}
	return out
}

func flipHexChar(s string) string {
	b := []byte(s)
	if len(b) == 0 {
		return s
	}
	if b[len(b)-1] == '0' {
		b[len(b)-1] = '1'
	} else {
		b[len(b)-1] = '0'
	}
	return string(b)
}

func mustTree(t *testing.T, candidates []Candidate) *Tree {
	t.Helper()
	tree, err := BuildTree(candidates)
	if err != nil {
		t.Fatalf("BuildTree: %v", err)
	}
	return tree
}

func cloneReveal(r *Reveal) Reveal {
	out := *r
	out.Samples = make([]Sample, len(r.Samples))
	for i, s := range r.Samples {
		out.Samples[i] = s
		out.Samples[i].Proof = append([]string(nil), s.Proof...)
	}
	return out
}

func proofDepth(n int) int {
	d := 0
	for 1<<d < n {
		d++
	}
	return d
}

// --- Candidate / Result ----------------------------------------------------

func TestCandidateCanonicalAndHash(t *testing.T) {
	c := Candidate{
		Version:       Version,
		Session:       "sess-1",
		FlowID:        "flow-a",
		ExitID:        "exit-9",
		ClientID:      "client-3",
		Direction:     DirectionForward,
		Epoch:         12,
		Protocol:      UDP,
		StartUnixNano: 1700000000000000000,
		EndUnixNano:   1700000000000000500,
		RequestBytes:  123,
		ResponseBytes: 456,
		Result:        NoResponse,
	}
	const wantCanonical = `{"version":1,"session":"sess-1","flow_id":"flow-a","exit_id":"exit-9","client_id":"client-3","direction":"FORWARD","epoch":12,"protocol":"UDP","start_unix_nano":1700000000000000000,"end_unix_nano":1700000000000000500,"request_bytes":123,"response_bytes":456,"result":"NO_RESPONSE"}`

	got, err := c.Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if string(got) != wantCanonical {
		t.Fatalf("canonical JSON mismatch:\n got: %s\nwant: %s", got, wantCanonical)
	}
	again, err := c.Canonical()
	if err != nil {
		t.Fatalf("Canonical (second call): %v", err)
	}
	if !bytes.Equal(got, again) {
		t.Fatal("Canonical is not stable across calls")
	}

	hash, err := c.Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	sum := sha256.Sum256(append([]byte(LeafDomain), wantCanonical...))
	wantHash := hex.EncodeToString(sum[:])
	if hash != wantHash {
		t.Fatalf("hash = %s, want %s", hash, wantHash)
	}
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		t.Fatalf("hash %q is not canonical lower-case hex", hash)
	}

	// A JSON round-trip must not change the canonical bytes or the hash.
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded Candidate
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	roundTrip, err := decoded.Canonical()
	if err != nil {
		t.Fatalf("round-trip Canonical: %v", err)
	}
	if !bytes.Equal(got, roundTrip) {
		t.Fatal("canonical bytes changed after JSON round-trip")
	}
	roundHash, err := decoded.Hash()
	if err != nil {
		t.Fatalf("round-trip Hash: %v", err)
	}
	if roundHash != hash {
		t.Fatal("hash changed after JSON round-trip")
	}

	// Changing any hashed field must change the hash.
	changed := c
	changed.ResponseBytes++
	changedHash, err := changed.Hash()
	if err != nil {
		t.Fatalf("changed Hash: %v", err)
	}
	if changedHash == hash {
		t.Fatal("hash did not change when a committed field changed")
	}

	// Canonical JSON keeps printable characters raw (no HTML escaping), which
	// keeps the committed bytes independent of the JSON encoder used.
	escaped := c
	escaped.Session = "sess<&>"
	escapedCanonical, err := escaped.Canonical()
	if err != nil {
		t.Fatalf("Canonical with special characters: %v", err)
	}
	if !bytes.Contains(escapedCanonical, []byte(`"session":"sess<&>"`)) {
		t.Fatalf("canonical JSON unexpectedly escapes HTML: %s", escapedCanonical)
	}
}

func TestCandidateValidate(t *testing.T) {
	valid := testCandidate(0)

	tests := []struct {
		name    string
		mutate  func(*Candidate)
		wantErr bool
	}{
		{name: "valid", mutate: func(*Candidate) {}},
		{name: "optional client id", mutate: func(c *Candidate) { c.ClientID = "" }},
		{name: "empty session", mutate: func(c *Candidate) { c.Session = "" }, wantErr: true},
		{name: "empty flow id", mutate: func(c *Candidate) { c.FlowID = "" }, wantErr: true},
		{name: "empty exit id", mutate: func(c *Candidate) { c.ExitID = "" }, wantErr: true},
		{name: "wrong direction", mutate: func(c *Candidate) { c.Direction = "REVERSE" }, wantErr: true},
		{name: "unknown protocol", mutate: func(c *Candidate) { c.Protocol = "SCTP" }, wantErr: true},
		{name: "empty result", mutate: func(c *Candidate) { c.Result = "" }, wantErr: true},
		{name: "unknown result", mutate: func(c *Candidate) { c.Result = "BOGUS" }, wantErr: true},
		{name: "wrong version", mutate: func(c *Candidate) { c.Version = Version + 1 }, wantErr: true},
		{name: "zero epoch", mutate: func(c *Candidate) { c.Epoch = 0 }, wantErr: true},
		{name: "negative epoch", mutate: func(c *Candidate) { c.Epoch = -1 }, wantErr: true},
		{name: "zero start", mutate: func(c *Candidate) { c.StartUnixNano = 0 }, wantErr: true},
		{name: "end before start", mutate: func(c *Candidate) { c.EndUnixNano = c.StartUnixNano - 1 }, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := valid
			tc.mutate(&c)
			err := c.Validate()
			if tc.wantErr && err == nil {
				t.Fatal("Validate accepted an invalid candidate")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate rejected a valid candidate: %v", err)
			}
		})
	}

	// Canonical and Hash validate too, so an incomplete record cannot be
	// committed by accident.
	bad := valid
	bad.Session = ""
	if _, err := bad.Canonical(); err == nil {
		t.Fatal("Canonical accepted an empty session")
	}
	if _, err := bad.Hash(); err == nil {
		t.Fatal("Hash accepted an empty session")
	}
}

func TestResultClassification(t *testing.T) {
	valid := []Result{SuccessObserved, NoResponse, ConnectionFailed, ClientAborted, ProtocolUnsupported, AuditIncomplete}
	for _, r := range valid {
		if !r.Valid() {
			t.Errorf("%s: Valid() = false, want true", r)
		}
	}
	if Result("").Valid() || Result("SUCCESS").Valid() {
		t.Fatal("Valid accepted an unknown result")
	}

	auditable := map[Result]bool{
		SuccessObserved:     true,
		NoResponse:          true,
		ConnectionFailed:    true,
		ClientAborted:       false,
		ProtocolUnsupported: false,
		AuditIncomplete:     false,
	}
	for r, want := range auditable {
		if got := r.Auditable(); got != want {
			t.Errorf("%s: Auditable() = %v, want %v", r, got, want)
		}
	}
	if Result("BOGUS").Auditable() {
		t.Fatal("unknown result must not be auditable")
	}
}

// --- Merkle ----------------------------------------------------------------

func TestMerkleProofsAllIndices(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17} {
		n := n
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			candidates := testCandidates(n)
			tree := mustTree(t, candidates)
			if len(tree.Leaves) != n {
				t.Fatalf("leaves = %d, want %d", len(tree.Leaves), n)
			}
			if n == 0 {
				if tree.Root != EmptyRoot {
					t.Fatalf("empty root = %s, want %s", tree.Root, EmptyRoot)
				}
				if _, err := tree.Proof(0); err == nil {
					t.Fatal("Proof on an empty tree should fail")
				}
				return
			}

			rebuilt := mustTree(t, candidates)
			if rebuilt.Root != tree.Root {
				t.Fatal("BuildTree is not deterministic")
			}

			for i := 0; i < n; i++ {
				leaf, err := candidates[i].Hash()
				if err != nil {
					t.Fatalf("candidate %d Hash: %v", i, err)
				}
				if leaf != tree.Leaves[i] {
					t.Fatalf("leaf %d = %s, want %s", i, tree.Leaves[i], leaf)
				}
				proof, err := tree.Proof(i)
				if err != nil {
					t.Fatalf("Proof(%d): %v", i, err)
				}
				if got, want := len(proof), proofDepth(n); got != want {
					t.Fatalf("Proof(%d) depth = %d, want %d", i, got, want)
				}
				if !VerifyProof(tree.Root, leaf, i, proof) {
					t.Fatalf("proof for leaf %d (n=%d) failed", i, n)
				}
			}

			if n > 1 {
				proof0, err := tree.Proof(0)
				if err != nil {
					t.Fatalf("Proof(0): %v", err)
				}
				if VerifyProof(tree.Root, tree.Leaves[0], 1, proof0) {
					t.Fatal("proof verified under the wrong index")
				}
			}
		})
	}
}

func TestMerkleOddLeafDuplication(t *testing.T) {
	candidates := testCandidates(3)
	tree := mustTree(t, candidates)
	proof, err := tree.Proof(2)
	if err != nil {
		t.Fatalf("Proof(2): %v", err)
	}
	if len(proof) != 2 {
		t.Fatalf("proof depth = %d, want 2", len(proof))
	}
	// Odd trailing leaf is duplicated, so its first sibling is itself.
	if proof[0] != tree.Leaves[2] {
		t.Fatalf("sibling of odd trailing leaf = %s, want the leaf itself %s", proof[0], tree.Leaves[2])
	}
	if !VerifyProof(tree.Root, tree.Leaves[2], 2, proof) {
		t.Fatal("odd-tree proof failed")
	}
}

func TestMerkleSingleLeaf(t *testing.T) {
	candidates := testCandidates(1)
	tree := mustTree(t, candidates)
	leaf, err := candidates[0].Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if tree.Root != leaf {
		t.Fatalf("single-leaf root = %s, want leaf hash %s", tree.Root, leaf)
	}
	proof, err := tree.Proof(0)
	if err != nil {
		t.Fatalf("Proof: %v", err)
	}
	if len(proof) != 0 {
		t.Fatalf("single-leaf proof = %v, want empty", proof)
	}
	if !VerifyProof(tree.Root, leaf, 0, nil) {
		t.Fatal("single-leaf proof failed")
	}
	if VerifyProof(tree.Root, leaf, 1, nil) {
		t.Fatal("single leaf accepted index 1")
	}
}

func TestMerkleTampering(t *testing.T) {
	candidates := testCandidates(8)
	tree := mustTree(t, candidates)
	leaf, err := candidates[1].Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	proof, err := tree.Proof(1)
	if err != nil {
		t.Fatalf("Proof: %v", err)
	}
	if !VerifyProof(tree.Root, leaf, 1, proof) {
		t.Fatal("baseline proof failed")
	}

	t.Run("tampered leaf", func(t *testing.T) {
		if VerifyProof(tree.Root, flipHexChar(leaf), 1, proof) {
			t.Fatal("accepted a tampered leaf hash")
		}
	})
	t.Run("tampered root", func(t *testing.T) {
		if VerifyProof(flipHexChar(tree.Root), leaf, 1, proof) {
			t.Fatal("accepted a tampered root")
		}
	})
	t.Run("tampered proof element", func(t *testing.T) {
		bad := append([]string(nil), proof...)
		bad[0] = flipHexChar(bad[0])
		if VerifyProof(tree.Root, leaf, 1, bad) {
			t.Fatal("accepted a tampered proof")
		}
	})
	t.Run("reordered proof", func(t *testing.T) {
		if len(proof) < 2 {
			t.Skip("proof too short")
		}
		bad := append([]string(nil), proof...)
		bad[0], bad[1] = bad[1], bad[0]
		if VerifyProof(tree.Root, leaf, 1, bad) {
			t.Fatal("accepted a reordered proof")
		}
	})
	t.Run("truncated proof", func(t *testing.T) {
		bad := append([]string(nil), proof[:len(proof)-1]...)
		if VerifyProof(tree.Root, leaf, 1, bad) {
			t.Fatal("accepted a truncated proof")
		}
	})
	t.Run("extended proof", func(t *testing.T) {
		bad := append(append([]string(nil), proof...), EmptyRoot)
		if VerifyProof(tree.Root, leaf, 1, bad) {
			t.Fatal("accepted an extended proof")
		}
	})
	t.Run("malformed hex", func(t *testing.T) {
		if VerifyProof(tree.Root, leaf, 1, []string{"zz"}) {
			t.Fatal("accepted a malformed proof element")
		}
		if VerifyProof(tree.Root, "xyz", 1, proof) {
			t.Fatal("accepted a malformed leaf hash")
		}
		if VerifyProof("xyz", leaf, 1, proof) {
			t.Fatal("accepted a malformed root")
		}
	})
	t.Run("negative index", func(t *testing.T) {
		if VerifyProof(tree.Root, leaf, -1, proof) {
			t.Fatal("accepted a negative index")
		}
	})
	t.Run("index outside proof path", func(t *testing.T) {
		if VerifyProof(tree.Root, leaf, 4, proof) {
			t.Fatal("accepted an index that does not fit the proof")
		}
	})
	t.Run("empty tree root", func(t *testing.T) {
		if VerifyProof(EmptyRoot, leaf, 0, nil) {
			t.Fatal("empty root accepted a leaf")
		}
	})
	t.Run("out of range Proof", func(t *testing.T) {
		if _, err := tree.Proof(-1); err == nil {
			t.Fatal("Proof(-1) should fail")
		}
		if _, err := tree.Proof(len(tree.Leaves)); err == nil {
			t.Fatal("Proof(n) should fail")
		}
	})
	t.Run("nil tree", func(t *testing.T) {
		var nilTree *Tree
		if _, err := nilTree.Proof(0); err == nil {
			t.Fatal("nil tree Proof should fail")
		}
	})
	t.Run("corrupted tree root", func(t *testing.T) {
		corrupted := *tree
		corrupted.Root = flipHexChar(tree.Root)
		if _, err := corrupted.Proof(1); err == nil {
			t.Fatal("Proof accepted a tree whose root does not match its leaves")
		}
	})
	t.Run("malformed tree leaf", func(t *testing.T) {
		broken := &Tree{Leaves: []string{"zz"}, Root: EmptyRoot}
		if _, err := broken.Proof(0); err == nil {
			t.Fatal("Proof accepted a malformed leaf hash")
		}
	})
	t.Run("over-deep proof", func(t *testing.T) {
		leaf, err := candidates[0].Hash()
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		if VerifyProof(tree.Root, leaf, 0, make([]string, 63)) {
			t.Fatal("VerifyProof accepted an over-deep proof")
		}
	})
}

// --- Select ----------------------------------------------------------------

func TestSelectDeterministicAndRange(t *testing.T) {
	candidates := testCandidates(64)
	tree := mustTree(t, candidates)
	seed := []byte("public-beacon-epoch-7")

	first, err := Select(tree.Root, seed, 64, 12)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	second, err := Select(tree.Root, seed, 64, 12)
	if err != nil {
		t.Fatalf("Select (second): %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Select is not deterministic: %v vs %v", first, second)
	}
	if len(first) != 12 {
		t.Fatalf("selected %d indices, want 12", len(first))
	}
	seen := make(map[int]bool, len(first))
	prev := -1
	for _, idx := range first {
		if idx < 0 || idx >= 64 {
			t.Fatalf("index %d out of range", idx)
		}
		if seen[idx] {
			t.Fatalf("duplicate index %d", idx)
		}
		if idx <= prev {
			t.Fatalf("indices are not ascending: %v", first)
		}
		seen[idx] = true
		prev = idx
	}

	// Smaller and different k values stay within range and unique.
	for _, n := range []int{1, 2, 3, 5, 16, 33} {
		cs := testCandidates(n)
		tr := mustTree(t, cs)
		for _, k := range []int{1, n / 2, n - 1, n} {
			if k <= 0 {
				continue
			}
			got, err := Select(tr.Root, seed, n, k)
			if err != nil {
				t.Fatalf("Select(n=%d,k=%d): %v", n, k, err)
			}
			if len(got) != k {
				t.Fatalf("Select(n=%d,k=%d) returned %d indices", n, k, len(got))
			}
			last := -1
			for _, idx := range got {
				if idx < 0 || idx >= n || idx <= last {
					t.Fatalf("Select(n=%d,k=%d) returned invalid indices %v", n, k, got)
				}
				last = idx
			}
		}
	}
}

func TestSelectBoundaries(t *testing.T) {
	candidates := testCandidates(5)
	tree := mustTree(t, candidates)
	seed := []byte("seed")

	all, err := Select(tree.Root, seed, 5, 5)
	if err != nil {
		t.Fatalf("Select k=n: %v", err)
	}
	if !reflect.DeepEqual(all, []int{0, 1, 2, 3, 4}) {
		t.Fatalf("k=n = %v, want all indices", all)
	}
	more, err := Select(tree.Root, seed, 5, 9)
	if err != nil {
		t.Fatalf("Select k>n: %v", err)
	}
	if !reflect.DeepEqual(more, []int{0, 1, 2, 3, 4}) {
		t.Fatalf("k>n = %v, want all indices", more)
	}
	for _, k := range []int{0, -1, -100} {
		got, err := Select(tree.Root, seed, 5, k)
		if err != nil {
			t.Fatalf("Select k=%d: %v", k, err)
		}
		if len(got) != 0 {
			t.Fatalf("Select k=%d returned %v, want empty", k, got)
		}
	}
	empty, err := Select(tree.Root, seed, 0, 3)
	if err != nil {
		t.Fatalf("Select n=0: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("Select n=0 returned %v, want empty", empty)
	}
	if _, err := Select(tree.Root, seed, -1, 1); err == nil {
		t.Fatal("Select accepted a negative n")
	}
	if _, err := Select(tree.Root, seed, 1, 1); err != nil {
		t.Fatalf("Select n=1: %v", err)
	}
}

func TestSelectSeedAndRootBinding(t *testing.T) {
	candidates := testCandidates(128)
	tree := mustTree(t, candidates)

	a, err := Select(tree.Root, []byte("seed-a"), 128, 16)
	if err != nil {
		t.Fatalf("Select seed-a: %v", err)
	}
	b, err := Select(tree.Root, []byte("seed-b"), 128, 16)
	if err != nil {
		t.Fatalf("Select seed-b: %v", err)
	}
	if reflect.DeepEqual(a, b) {
		t.Fatal("different seeds produced the same selection")
	}

	other := testCandidates(128)
	for i := range other {
		other[i].Session = "sess-2"
	}
	otherTree := mustTree(t, other)
	if otherTree.Root == tree.Root {
		t.Fatal("different candidate sets produced the same root")
	}
	c, err := Select(otherTree.Root, []byte("seed-a"), 128, 16)
	if err != nil {
		t.Fatalf("Select other root: %v", err)
	}
	if reflect.DeepEqual(a, c) {
		t.Fatal("different roots produced the same selection")
	}

	// Root case must not change the selection.
	upper, err := Select(strings.ToUpper(tree.Root), []byte("seed-a"), 128, 16)
	if err != nil {
		t.Fatalf("Select upper-case root: %v", err)
	}
	if !reflect.DeepEqual(a, upper) {
		t.Fatal("root case changed the selection")
	}

	// The same selection is reproduced from a re-built tree.
	rebuilt := mustTree(t, candidates)
	d, err := Select(rebuilt.Root, []byte("seed-a"), 128, 16)
	if err != nil {
		t.Fatalf("Select rebuilt: %v", err)
	}
	if !reflect.DeepEqual(a, d) {
		t.Fatal("selection is not reproducible from the same candidate set")
	}

	for _, badRoot := range []string{"", "xyz", strings.Repeat("0", 63), strings.Repeat("g", 64)} {
		if _, err := Select(badRoot, []byte("seed"), 10, 3); err == nil {
			t.Fatalf("Select accepted malformed root %q", badRoot)
		}
	}
}

// --- Commitment ------------------------------------------------------------

func testCommitment(t *testing.T, candidates []Candidate) (*Commitment, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	tree := mustTree(t, candidates)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	c := &Commitment{
		Version:   Version,
		Session:   "sess-1",
		Epoch:     7,
		Tier:      "high",
		Count:     len(candidates),
		Root:      tree.Root,
		CreatedAt: 1700000000,
	}
	if err := c.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return c, pub, priv
}

func TestCommitmentSignVerify(t *testing.T) {
	candidates := testCandidates(5)
	c, pub, priv := testCommitment(t, candidates)
	if !bytes.Equal(c.ClientPub, pub) {
		t.Fatal("Sign did not fill ClientPub with the signing key's public key")
	}
	if len(c.Signature) != ed25519.SignatureSize {
		t.Fatalf("signature length = %d", len(c.Signature))
	}
	if err := c.Verify(pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// The signed payload is exactly domain + newline + canonical JSON.
	tree := mustTree(t, candidates)
	wantPayload := fmt.Sprintf(`{"version":1,"session":"sess-1","epoch":7,"tier":"high","count":5,"root":"%s","created_at":1700000000,"client_pub":"%s"}`,
		tree.Root, base64.StdEncoding.EncodeToString(pub))
	msg := append([]byte(CommitmentDomain+"\n"), []byte(wantPayload)...)
	if !ed25519.Verify(pub, msg, c.Signature) {
		t.Fatal("signature does not cover the expected domain-separated canonical payload")
	}

	// ed25519 signatures are deterministic, so re-signing must reproduce it.
	again := *c
	again.ClientPub = nil
	again.Signature = nil
	if err := again.Sign(priv); err != nil {
		t.Fatalf("re-Sign: %v", err)
	}
	if !bytes.Equal(again.Signature, c.Signature) {
		t.Fatal("commitment signing is not deterministic")
	}

	// A JSON round-trip preserves verification.
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded Commitment
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if err := decoded.Verify(pub); err != nil {
		t.Fatalf("Verify after JSON round-trip: %v", err)
	}
}

func TestCommitmentTamperAndWrongKey(t *testing.T) {
	candidates := testCandidates(5)
	c, pub, _ := testCommitment(t, candidates)

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	mutations := []struct {
		name   string
		mutate func(*Commitment)
	}{
		{name: "session", mutate: func(c *Commitment) { c.Session = "sess-2" }},
		{name: "epoch", mutate: func(c *Commitment) { c.Epoch++ }},
		{name: "tier", mutate: func(c *Commitment) { c.Tier = "low" }},
		{name: "count", mutate: func(c *Commitment) { c.Count-- }},
		{name: "root", mutate: func(c *Commitment) { c.Root = flipHexChar(c.Root) }},
		{name: "created_at", mutate: func(c *Commitment) { c.CreatedAt++ }},
		{name: "client pub", mutate: func(c *Commitment) { c.ClientPub = append([]byte(nil), otherPub...) }},
		{name: "version", mutate: func(c *Commitment) { c.Version = Version + 1 }},
		{name: "signature", mutate: func(c *Commitment) {
			c.Signature = append([]byte(nil), c.Signature...)
			c.Signature[0] ^= 0xff
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			tampered := *c
			tampered.Signature = append([]byte(nil), c.Signature...)
			tampered.ClientPub = append([]byte(nil), c.ClientPub...)
			tc.mutate(&tampered)
			if err := tampered.Verify(pub); err == nil {
				t.Fatal("Verify accepted a tampered commitment")
			}
		})
	}

	if err := c.Verify(otherPub); err == nil {
		t.Fatal("Verify accepted the wrong public key")
	}
	if err := c.Verify([]byte{1, 2, 3}); err == nil {
		t.Fatal("Verify accepted a malformed public key")
	}
	unsigned := *c
	unsigned.Signature = nil
	if err := unsigned.Verify(pub); err == nil {
		t.Fatal("Verify accepted an unsigned commitment")
	}
	missingPub := *c
	missingPub.ClientPub = nil
	if err := missingPub.Verify(pub); err == nil {
		t.Fatal("Verify accepted a commitment without a client public key")
	}
}

func TestCommitmentValidate(t *testing.T) {
	candidates := testCandidates(4)
	tree := mustTree(t, candidates)
	valid := Commitment{
		Version:   Version,
		Session:   "sess-1",
		Epoch:     7,
		Tier:      "high",
		Count:     4,
		Root:      tree.Root,
		CreatedAt: 1700000000,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate rejected a valid unsigned commitment: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Commitment)
	}{
		{name: "empty session", mutate: func(c *Commitment) { c.Session = "" }},
		{name: "zero epoch", mutate: func(c *Commitment) { c.Epoch = 0 }},
		{name: "empty tier", mutate: func(c *Commitment) { c.Tier = "" }},
		{name: "negative count", mutate: func(c *Commitment) { c.Count = -1 }},
		{name: "malformed root", mutate: func(c *Commitment) { c.Root = "not-hex" }},
		{name: "short root", mutate: func(c *Commitment) { c.Root = strings.Repeat("0", 62) }},
		{name: "upper-case root", mutate: func(c *Commitment) { c.Root = strings.ToUpper(c.Root) }},
		{name: "negative created_at", mutate: func(c *Commitment) { c.CreatedAt = -1 }},
		{name: "wrong version", mutate: func(c *Commitment) { c.Version = Version + 1 }},
		{name: "bad client pub", mutate: func(c *Commitment) { c.ClientPub = []byte{1, 2, 3} }},
		{name: "bad signature", mutate: func(c *Commitment) { c.Signature = []byte{1, 2, 3} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := valid
			tc.mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("Validate accepted an invalid commitment")
			}
		})
	}

	t.Run("empty set uses empty root", func(t *testing.T) {
		c := valid
		c.Count = 0
		c.Root = EmptyRoot
		if err := c.Validate(); err != nil {
			t.Fatalf("Validate rejected a valid empty-set commitment: %v", err)
		}
		c.Root = tree.Root
		if err := c.Validate(); err == nil {
			t.Fatal("Validate accepted zero count with a non-empty root")
		}
	})
	t.Run("non-empty set must not use empty root", func(t *testing.T) {
		c := valid
		c.Root = EmptyRoot
		if err := c.Validate(); err == nil {
			t.Fatal("Validate accepted a non-zero count with the empty root")
		}
	})
}

func TestCommitmentEmptyTreeAndSignFailures(t *testing.T) {
	_, pub, priv := testCommitment(t, testCandidates(1))

	emptyTree := mustTree(t, nil)
	empty := Commitment{
		Version:   Version,
		Session:   "sess-empty",
		Epoch:     1,
		Tier:      "low",
		Count:     0,
		Root:      emptyTree.Root,
		CreatedAt: 1700000000,
	}
	if err := empty.Sign(priv); err != nil {
		t.Fatalf("Sign empty commitment: %v", err)
	}
	if err := empty.Verify(pub); err != nil {
		t.Fatalf("Verify empty commitment: %v", err)
	}

	bad := Commitment{
		Version:   Version,
		Session:   "sess-1",
		Epoch:     7,
		Tier:      "", // invalid: Sign must refuse
		Count:     1,
		Root:      mustTree(t, testCandidates(1)).Root,
		CreatedAt: 1700000000,
	}
	before := bad
	if err := bad.Sign(priv); err == nil {
		t.Fatal("Sign accepted a commitment that fails Validate")
	}
	if !reflect.DeepEqual(before, bad) {
		t.Fatal("failed Sign modified the receiver")
	}

	if err := (&Commitment{}).Sign([]byte{1, 2, 3}); err == nil {
		t.Fatal("Sign accepted a malformed private key")
	}
	var nilCommitment *Commitment
	if err := nilCommitment.Sign(priv); err == nil {
		t.Fatal("Sign accepted a nil receiver")
	}
}

// --- Reveal ----------------------------------------------------------------

func mustReveal(t *testing.T, candidates []Candidate, indices []int) *Reveal {
	t.Helper()
	reveal, err := BuildReveal(candidates, indices)
	if err != nil {
		t.Fatalf("BuildReveal: %v", err)
	}
	return reveal
}

func TestRevealBuildAndVerify(t *testing.T) {
	candidates := testCandidates(12)
	tree := mustTree(t, candidates)
	indices, err := Select(tree.Root, []byte("audit-seed"), 12, 4)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	reveal := mustReveal(t, candidates, indices)

	if reveal.Version != Version {
		t.Fatalf("reveal version = %d", reveal.Version)
	}
	if reveal.Count != 12 {
		t.Fatalf("reveal count = %d, want 12", reveal.Count)
	}
	if reveal.CommitmentRoot != tree.Root {
		t.Fatalf("reveal root = %s, want %s", reveal.CommitmentRoot, tree.Root)
	}
	if len(reveal.Samples) != len(indices) {
		t.Fatalf("reveal samples = %d, want %d", len(reveal.Samples), len(indices))
	}
	for i, sample := range reveal.Samples {
		if sample.Index != indices[i] {
			t.Fatalf("sample %d index = %d, want %d", i, sample.Index, indices[i])
		}
		if !reflect.DeepEqual(sample.Candidate, candidates[sample.Index]) {
			t.Fatalf("sample %d candidate does not match the registered record", i)
		}
		if len(sample.Proof) == 0 {
			t.Fatalf("sample %d has an empty proof", i)
		}
	}

	if err := VerifyReveal(tree.Root, 12, *reveal, indices); err != nil {
		t.Fatalf("VerifyReveal: %v", err)
	}
	exp := Expectation{
		Session:   "sess-1",
		Epoch:     7,
		ExitID:    "exit-1",
		ClientID:  "client-1",
		Direction: DirectionForward,
		Protocol:  TCP,
	}
	if err := VerifyRevealWithExpectation(tree.Root, 12, *reveal, indices, exp); err != nil {
		t.Fatalf("VerifyRevealWithExpectation: %v", err)
	}

	// BuildReveal sorts arbitrary caller input into a canonical reveal.
	reordered := mustReveal(t, candidates, []int{indices[2], indices[0], indices[3], indices[1]})
	for i, sample := range reordered.Samples {
		if sample.Index != indices[i] {
			t.Fatalf("BuildReveal sample %d index = %d, want %d", i, sample.Index, indices[i])
		}
	}
	if err := VerifyReveal(tree.Root, 12, *reordered, indices); err != nil {
		t.Fatalf("VerifyReveal with reordered build input: %v", err)
	}

	// Root hex case does not matter to verification.
	upperRoot := cloneReveal(reveal)
	upperRoot.CommitmentRoot = strings.ToUpper(upperRoot.CommitmentRoot)
	if err := VerifyReveal(tree.Root, 12, upperRoot, indices); err != nil {
		t.Fatalf("VerifyReveal with upper-case reveal root: %v", err)
	}

	// Sample order and expected-index order carry no meaning.
	shuffled := cloneReveal(reveal)
	for i, j := 0, len(shuffled.Samples)-1; i < j; i, j = i+1, j-1 {
		shuffled.Samples[i], shuffled.Samples[j] = shuffled.Samples[j], shuffled.Samples[i]
	}
	if err := VerifyReveal(tree.Root, 12, shuffled, indices); err != nil {
		t.Fatalf("VerifyReveal with shuffled samples: %v", err)
	}
	unsortedExpected := []int{indices[3], indices[1], indices[2], indices[0]}
	if err := VerifyReveal(tree.Root, 12, *reveal, unsortedExpected); err != nil {
		t.Fatalf("VerifyReveal with unsorted expected indices: %v", err)
	}

	// JSON round-trip.
	raw, err := json.Marshal(reveal)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded Reveal
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if err := VerifyReveal(tree.Root, 12, decoded, indices); err != nil {
		t.Fatalf("VerifyReveal after JSON round-trip: %v", err)
	}

	// Empty selection is valid.
	none := mustReveal(t, candidates, nil)
	if none.Count != 12 || len(none.Samples) != 0 {
		t.Fatalf("empty reveal = count %d, samples %d", none.Count, len(none.Samples))
	}
	if err := VerifyReveal(tree.Root, 12, *none, nil); err != nil {
		t.Fatalf("VerifyReveal with no samples: %v", err)
	}
	if err := VerifyReveal(tree.Root, 12, *none, []int{0}); err == nil {
		t.Fatal("VerifyReveal accepted a missing expected sample")
	}

	// Empty candidate set.
	emptyReveal := mustReveal(t, nil, nil)
	if emptyReveal.Count != 0 || emptyReveal.CommitmentRoot != EmptyRoot || len(emptyReveal.Samples) != 0 {
		t.Fatalf("empty-set reveal = %+v", emptyReveal)
	}
	if err := VerifyReveal(EmptyRoot, 0, *emptyReveal, nil); err != nil {
		t.Fatalf("VerifyReveal for empty set: %v", err)
	}
	if err := VerifyReveal(EmptyRoot, 0, *emptyReveal, []int{0}); err == nil {
		t.Fatal("VerifyReveal accepted an index for an empty set")
	}
}

func TestBuildRevealRejectsBadIndices(t *testing.T) {
	candidates := testCandidates(5)
	if _, err := BuildReveal(candidates, []int{1, 1}); err == nil {
		t.Fatal("BuildReveal accepted duplicate indices")
	}
	if _, err := BuildReveal(candidates, []int{-1}); err == nil {
		t.Fatal("BuildReveal accepted a negative index")
	}
	if _, err := BuildReveal(candidates, []int{5}); err == nil {
		t.Fatal("BuildReveal accepted an out-of-range index")
	}

	invalid := append([]Candidate(nil), candidates...)
	invalid[2].Result = "BOGUS"
	if _, err := BuildReveal(invalid, []int{2}); err == nil {
		t.Fatal("BuildReveal accepted an invalid candidate")
	}
}

func TestVerifyRevealFailures(t *testing.T) {
	candidates := testCandidates(12)
	tree := mustTree(t, candidates)
	indices, err := Select(tree.Root, []byte("audit-seed"), 12, 4)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	reveal := mustReveal(t, candidates, indices)

	t.Run("wrong root", func(t *testing.T) {
		other := testCandidates(12)
		for i := range other {
			other[i].Session = "sess-2"
		}
		otherRoot := mustTree(t, other).Root
		if err := VerifyReveal(otherRoot, 12, *reveal, indices); err == nil {
			t.Fatal("VerifyReveal accepted the wrong root")
		}
	})
	t.Run("wrong count", func(t *testing.T) {
		if err := VerifyReveal(tree.Root, 11, *reveal, indices); err == nil {
			t.Fatal("VerifyReveal accepted the wrong count")
		}
		if err := VerifyReveal(tree.Root, 13, *reveal, indices); err == nil {
			t.Fatal("VerifyReveal accepted the wrong count")
		}
	})
	t.Run("wrong version", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Version = Version + 1
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted the wrong reveal version")
		}
	})
	t.Run("malformed reveal root", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.CommitmentRoot = "zz"
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted a malformed reveal root")
		}
	})
	t.Run("malformed argument root", func(t *testing.T) {
		if err := VerifyReveal("zz", 12, *reveal, indices); err == nil {
			t.Fatal("VerifyReveal accepted a malformed root argument")
		}
	})
	t.Run("negative count", func(t *testing.T) {
		if err := VerifyReveal(tree.Root, -1, *reveal, indices); err == nil {
			t.Fatal("VerifyReveal accepted a negative count")
		}
	})
	t.Run("missing expected index", func(t *testing.T) {
		if err := VerifyReveal(tree.Root, 12, *reveal, indices[1:]); err == nil {
			t.Fatal("VerifyReveal accepted too few expected indices")
		}
	})
	t.Run("extra expected index", func(t *testing.T) {
		extra := append(append([]int(nil), indices...), 11)
		if err := VerifyReveal(tree.Root, 12, *reveal, extra); err == nil {
			t.Fatal("VerifyReveal accepted too many expected indices")
		}
	})
	t.Run("duplicate expected index", func(t *testing.T) {
		bad := []int{indices[0], indices[0], indices[1], indices[2]}
		if err := VerifyReveal(tree.Root, 12, *reveal, bad); err == nil {
			t.Fatal("VerifyReveal accepted duplicate expected indices")
		}
	})
	t.Run("expected index out of range", func(t *testing.T) {
		bad := []int{indices[0], indices[1], indices[2], 12}
		if err := VerifyReveal(tree.Root, 12, *reveal, bad); err == nil {
			t.Fatal("VerifyReveal accepted an out-of-range expected index")
		}
	})
	t.Run("duplicate sample index", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples = []Sample{bad.Samples[0], bad.Samples[0]}
		if err := VerifyReveal(tree.Root, 12, bad, indices[:2]); err == nil {
			t.Fatal("VerifyReveal accepted duplicate sample indices")
		}
	})
	t.Run("sample index not expected", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples = bad.Samples[:1]
		if err := VerifyReveal(tree.Root, 12, bad, []int{indices[1]}); err == nil {
			t.Fatal("VerifyReveal accepted an unexpected sample index")
		}
	})
	t.Run("tampered leaf hash", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples[0].LeafHash = flipHexChar(bad.Samples[0].LeafHash)
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted a tampered leaf hash")
		}
	})
	t.Run("malformed leaf hash", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples[0].LeafHash = "zz"
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted a malformed leaf hash")
		}
	})
	t.Run("sample index out of range", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples[0].Index = 99
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted an out-of-range sample index")
		}
	})
	t.Run("tampered proof", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples[0].Proof[0] = flipHexChar(bad.Samples[0].Proof[0])
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted a tampered proof")
		}
	})
	t.Run("tampered candidate", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples[0].Candidate.Result = NoResponse
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted a tampered candidate")
		}
	})
	t.Run("invalid candidate", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples[0].Candidate.Session = ""
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted an invalid candidate")
		}
	})
	t.Run("missing sample", func(t *testing.T) {
		bad := cloneReveal(reveal)
		bad.Samples = bad.Samples[:len(bad.Samples)-1]
		if err := VerifyReveal(tree.Root, 12, bad, indices); err == nil {
			t.Fatal("VerifyReveal accepted a missing sample")
		}
	})
}

func TestVerifyRevealExpectationBinding(t *testing.T) {
	candidates := testCandidates(8)
	tree := mustTree(t, candidates)
	indices, err := Select(tree.Root, []byte("bound-seed"), 8, 3)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	reveal := mustReveal(t, candidates, indices)
	exact := Expectation{
		Session:   "sess-1",
		Epoch:     7,
		ExitID:    "exit-1",
		ClientID:  "client-1",
		Direction: DirectionForward,
		Protocol:  TCP,
	}
	if err := VerifyRevealWithExpectation(tree.Root, 8, *reveal, indices, exact); err != nil {
		t.Fatalf("exact expectation rejected: %v", err)
	}

	mismatches := []struct {
		name string
		exp  Expectation
	}{
		{name: "session", exp: Expectation{Session: "sess-other"}},
		{name: "epoch", exp: Expectation{Epoch: 8}},
		{name: "exit", exp: Expectation{ExitID: "exit-other"}},
		{name: "client", exp: Expectation{ClientID: "client-other"}},
		{name: "direction", exp: Expectation{Direction: "REVERSE"}},
		{name: "protocol", exp: Expectation{Protocol: UDP}},
	}
	for _, tc := range mismatches {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyRevealWithExpectation(tree.Root, 8, *reveal, indices, tc.exp); err == nil {
				t.Fatalf("VerifyRevealWithExpectation accepted a mismatched %s expectation", tc.name)
			}
		})
	}
}

// --- Stats -----------------------------------------------------------------

func TestSummarize(t *testing.T) {
	results := []Result{
		SuccessObserved,
		SuccessObserved,
		SuccessObserved,
		NoResponse,
		ConnectionFailed,
		ClientAborted,
		ProtocolUnsupported,
		AuditIncomplete,
		AuditIncomplete,
	}
	candidates := testCandidates(len(results))
	for i := range candidates {
		candidates[i].Result = results[i]
	}
	got := Summarize(candidates)
	want := Stats{
		Total:               9,
		Auditable:           5,
		Success:             3,
		NoResponse:          1,
		ConnectionFailed:    1,
		ClientAborted:       1,
		ProtocolUnsupported: 1,
		AuditIncomplete:     2,
		FailureRate:         0.4,
	}
	if got != want {
		t.Fatalf("Summarize = %+v, want %+v", got, want)
	}

	// Non-auditable classes never enter the denominator.
	excluded := []Result{ClientAborted, ProtocolUnsupported, AuditIncomplete}
	excludedCandidates := testCandidates(len(excluded))
	for i := range excludedCandidates {
		excludedCandidates[i].Result = excluded[i]
	}
	got = Summarize(excludedCandidates)
	if got.Auditable != 0 || got.FailureRate != 0 {
		t.Fatalf("non-auditable set = %+v, want zero auditable and zero failure rate", got)
	}
	if got.Total != 3 || got.ClientAborted != 1 || got.ProtocolUnsupported != 1 || got.AuditIncomplete != 1 {
		t.Fatalf("non-auditable counts = %+v", got)
	}

	// Empty input.
	if got := Summarize(nil); got != (Stats{}) {
		t.Fatalf("Summarize(nil) = %+v, want zero value", got)
	}

	// Unknown/empty classifications are an evidence problem, not a failure.
	unknown := testCandidates(2)
	unknown[0].Result = ""
	unknown[1].Result = "SOMETHING_ELSE"
	got = Summarize(unknown)
	if got.Total != 2 || got.Auditable != 0 || got.AuditIncomplete != 2 || got.FailureRate != 0 {
		t.Fatalf("unknown result summary = %+v", got)
	}

	// All auditable successes and all auditable failures.
	allSuccess := testCandidates(4)
	got = Summarize(allSuccess)
	if got.Auditable != 4 || got.Success != 4 || got.FailureRate != 0 {
		t.Fatalf("all-success summary = %+v", got)
	}
	allFail := testCandidates(4)
	allFail[0].Result = NoResponse
	allFail[1].Result = NoResponse
	allFail[2].Result = ConnectionFailed
	allFail[3].Result = ConnectionFailed
	got = Summarize(allFail)
	if got.Auditable != 4 || got.FailureRate != 1 {
		t.Fatalf("all-failure summary = %+v", got)
	}
	if math.Abs(got.FailureRate-1) > 1e-12 {
		t.Fatalf("failure rate = %v", got.FailureRate)
	}
}
