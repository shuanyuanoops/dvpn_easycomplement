package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"

	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

type verifierFixture struct {
	dkg         *threshold.PublicDKG
	matrixBytes []byte
	publication *threshold.Publication
}

func newVerifierFixture(t *testing.T) *verifierFixture {
	t.Helper()
	suite := threshold.NewSuite()
	d, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatalf("RunDKG: %v", err)
	}
	clientKey := bytes.Repeat([]byte{0x51}, threshold.PublicKeyLen)
	clientSub, err := threshold.EncryptSubmission(suite, d.PublicKey, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	relayKeys := [][]byte{
		bytes.Repeat([]byte{0x61}, threshold.PublicKeyLen),
		bytes.Repeat([]byte{0x62}, threshold.PublicKeyLen),
		bytes.Repeat([]byte{0x63}, threshold.PublicKeyLen),
	}
	relaySubs := make([]*threshold.Submission, len(relayKeys))
	for i, key := range relayKeys {
		relaySubs[i], err = threshold.EncryptSubmission(suite, d.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
	}
	shuffled, err := threshold.ShuffleSubmissions(suite, d.PublicKey, relaySubs, nil)
	if err != nil {
		t.Fatalf("ShuffleSubmissions: %v", err)
	}
	if err := threshold.VerifyShuffle(suite, d.PublicKey, relaySubs, shuffled); err != nil {
		t.Fatalf("VerifyShuffle: %v", err)
	}

	batch := func(name string, inputs, outputs []*threshold.Submission, proof []byte, shuffledFlag, clientClass bool) threshold.PublicationBatch {
		partials := make([]threshold.ASPartialSet, 2)
		for as := 0; as < 2; as++ {
			partials[as].Index = uint32(as)
			for _, out := range outputs {
				sh, err := threshold.PartialDecryptSubmission(suite, d.Shares[as], out)
				if err != nil {
					t.Fatalf("partial %s AS %d: %v", name, as, err)
				}
				partials[as].Shares = append(partials[as].Shares, sh)
			}
		}
		var decrypted []threshold.OutputRecord
		for i, out := range outputs {
			shares := []*threshold.SubmissionShare{partials[0].Shares[i], partials[1].Shares[i]}
			pub, err := threshold.CombineSubmissionShares(suite, out, shares, int(d.Threshold))
			if err != nil {
				t.Fatalf("combine %s %d: %v", name, i, err)
			}
			decrypted = append(decrypted, threshold.OutputRecord{Pub: pub, Client: clientClass})
		}
		return threshold.PublicationBatch{
			Name: name, Inputs: inputs, Outputs: outputs, Proof: proof,
			Shuffled: shuffledFlag, Decrypted: decrypted, Partials: partials,
		}
	}

	clientBatch := batch("client", []*threshold.Submission{clientSub}, []*threshold.Submission{clientSub}, nil, false, true)
	relayBatch := batch("relay", relaySubs, shuffled.Submissions, shuffled.Proof, true, false)
	outputs := append(append([]threshold.OutputRecord(nil), clientBatch.Decrypted...), relayBatch.Decrypted...)

	pubs := []setup.Public{
		{Pub: clientKey, ReceiptPub: bytes.Repeat([]byte{0x71}, 32), Client: true},
	}
	for i, key := range relayKeys {
		pubs = append(pubs, setup.Public{Pub: key, ReceiptPub: bytes.Repeat([]byte{byte(0x72 + i)}, 32)})
	}
	m, err := setup.BuildMatrixSeeded(pubs, [32]byte{1, 2, 3})
	if err != nil {
		t.Fatalf("BuildMatrixSeeded: %v", err)
	}
	matrixBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(matrixBytes)
	publication := &threshold.Publication{
		Format:       threshold.PublicationFormat,
		DKG:          *d.PublicView(),
		Batches:      []threshold.PublicationBatch{clientBatch, relayBatch},
		Outputs:      outputs,
		MatrixSHA256: hex.EncodeToString(sum[:]),
	}
	return &verifierFixture{dkg: d.PublicView(), matrixBytes: matrixBytes, publication: publication}
}

func TestVerifierAcceptsGoodPublication(t *testing.T) {
	f := newVerifierFixture(t)
	if err := verifyEvidence(threshold.NewSuite(), f.dkg, f.matrixBytes, f.publication, io.Discard); err != nil {
		t.Fatalf("verifyEvidence: %v", err)
	}
}

func TestVerifierRejectsTamperedProof(t *testing.T) {
	f := newVerifierFixture(t)
	pub := *f.publication
	pub.Batches = append([]threshold.PublicationBatch(nil), f.publication.Batches...)
	pub.Batches[1].Proof = append([]byte(nil), f.publication.Batches[1].Proof...)
	pub.Batches[1].Proof[0] ^= 0x01
	if err := verifyEvidence(threshold.NewSuite(), f.dkg, f.matrixBytes, &pub, io.Discard); err == nil {
		t.Fatal("verifier accepted a tampered Neff proof")
	}
}

func TestVerifierRejectsTamperedMatrix(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*setup.Matrix)
	}{
		{"foreign-pub", func(m *setup.Matrix) {
			m.Rows[0].EntryPub = bytes.Repeat([]byte{0xaa}, threshold.PublicKeyLen)
		}},
		{"duplicate-in-row", func(m *setup.Matrix) {
			m.Rows[0].EntryPub = m.Rows[0].MiddlePub
		}},
		{"client-in-relay-column", func(m *setup.Matrix) {
			m.Rows[0].ExitPub = m.Rows[0].ClientPub
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifierFixture(t)
			var m setup.Matrix
			if err := json.Unmarshal(f.matrixBytes, &m); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&m)
			matrixBytes, err := json.MarshalIndent(&m, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			pub := *f.publication
			sum := sha256.Sum256(matrixBytes)
			pub.MatrixSHA256 = hex.EncodeToString(sum[:])
			if err := verifyEvidence(threshold.NewSuite(), f.dkg, matrixBytes, &pub, io.Discard); err == nil {
				t.Fatal("verifier accepted a tampered matrix")
			}
		})
	}
}

func TestVerifierRejectsTamperedOutputsAndPartials(t *testing.T) {
	f := newVerifierFixture(t)

	pub := *f.publication
	pub.Outputs = append([]threshold.OutputRecord(nil), f.publication.Outputs...)
	pub.Outputs[0].Pub = append([]byte(nil), f.publication.Outputs[0].Pub...)
	pub.Outputs[0].Pub[0] ^= 0x01
	if err := verifyEvidence(threshold.NewSuite(), f.dkg, f.matrixBytes, &pub, io.Discard); err == nil {
		t.Fatal("verifier accepted a tampered output list")
	}

	pub = *f.publication
	pub.Batches = append([]threshold.PublicationBatch(nil), f.publication.Batches...)
	pub.Batches[1].Partials = append([]threshold.ASPartialSet(nil), f.publication.Batches[1].Partials...)
	pub.Batches[1].Partials[0].Shares = append([]*threshold.SubmissionShare(nil), f.publication.Batches[1].Partials[0].Shares...)
	first := *pub.Batches[1].Partials[0].Shares[0]
	first.Parts[0] = threshold.NewSuite().Point().Base()
	pub.Batches[1].Partials[0].Shares[0] = &first
	if err := verifyEvidence(threshold.NewSuite(), f.dkg, f.matrixBytes, &pub, io.Discard); err == nil {
		t.Fatal("verifier accepted a tampered partial decryption")
	}
}

func TestVerifierRejectsBadDKG(t *testing.T) {
	f := newVerifierFixture(t)
	bad := *f.dkg
	bad.PublicKey = threshold.NewSuite().Point().Base()
	if err := verifyEvidence(threshold.NewSuite(), &bad, f.matrixBytes, f.publication, io.Discard); err == nil {
		t.Fatal("verifier accepted a DKG whose public key != commits[0]")
	}
}

func TestRejectPrivatePublicationDKG(t *testing.T) {
	if err := rejectPrivatePublicationDKG([]byte(`{"dkg":{"threshold":2,"commits":[]}}`)); err != nil {
		t.Fatalf("public-only DKG rejected: %v", err)
	}
	for _, body := range []string{
		`{"dkg":{"threshold":2,"shares":[]}}`,
		`{"dkg":{"threshold":2,"share":"AA=="}}`,
		`{"dkg":{"threshold":2,"private_share":"AA=="}}`,
	} {
		if err := rejectPrivatePublicationDKG([]byte(body)); err == nil {
			t.Fatalf("accepted private DKG field: %s", body)
		}
	}
}

// cloneShare deep-copies one SubmissionShare so a mutation cannot leak into
// another subtest through a shared proof pointer.
func cloneShare(s *threshold.SubmissionShare) *threshold.SubmissionShare {
	out := *s
	for j := 0; j < 2; j++ {
		if s.DLEQ[j] != nil {
			p := *s.DLEQ[j]
			out.DLEQ[j] = &p
		}
	}
	return &out
}

// copyBatch returns a batch whose Partial slices can be mutated safely.
func copyBatch(b threshold.PublicationBatch) threshold.PublicationBatch {
	out := b
	out.Partials = append([]threshold.ASPartialSet(nil), b.Partials...)
	for i := range out.Partials {
		out.Partials[i].Shares = append([]*threshold.SubmissionShare(nil), b.Partials[i].Shares...)
	}
	return out
}

func TestVerifierRejectsTamperedAndMissingDLEQ(t *testing.T) {
	suite := threshold.NewSuite()
	for _, tc := range []struct {
		name   string
		mutate func(*threshold.SubmissionShare)
	}{
		{"tampered-z", func(s *threshold.SubmissionShare) {
			s.DLEQ[0].Z = threshold.NewSuite().Scalar().One()
		}},
		{"tampered-a", func(s *threshold.SubmissionShare) {
			s.DLEQ[0].A = threshold.NewSuite().Point().Base()
		}},
		{"missing-proof", func(s *threshold.SubmissionShare) {
			s.DLEQ[0] = nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifierFixture(t)
			pub := *f.publication
			pub.Batches = append([]threshold.PublicationBatch(nil), f.publication.Batches...)
			pub.Batches[1] = copyBatch(pub.Batches[1])
			first := cloneShare(pub.Batches[1].Partials[1].Shares[0])
			tc.mutate(first)
			pub.Batches[1].Partials[1].Shares[0] = first
			if err := verifyEvidence(suite, f.dkg, f.matrixBytes, &pub, io.Discard); err == nil {
				t.Fatalf("verifier accepted a partial with %s", tc.name)
			}
		})
	}
}

// TestVerifierRejectsForgedPartialPoC repeats the reviewer's attack at the
// verifier boundary: P_1 is chosen so that 2*P_0 - P_1 is C2 - M* for an
// attacker-chosen chunk M*, yet the verifier must reject the share because its
// DLEQ does not prove log_G(V_1) = log_C1(P_1).
func TestVerifierRejectsForgedPartialPoC(t *testing.T) {
	suite := threshold.NewSuite()
	f := newVerifierFixture(t)
	pub := *f.publication
	pub.Batches = append([]threshold.PublicationBatch(nil), f.publication.Batches...)
	pub.Batches[1] = copyBatch(pub.Batches[1])

	const chunkLen = threshold.PublicKeyLen / 2
	chosenChunk := bytes.Repeat([]byte{0x42}, chunkLen)
	sub := pub.Batches[1].Outputs[0]
	p0 := pub.Batches[1].Partials[0].Shares[0]
	m := suite.Point().Embed(chosenChunk, suite.RandomStream())
	target := suite.Point().Sub(sub.Pairs[0].C2, m)
	forgedP1 := suite.Point().Sub(suite.Point().Add(p0.Parts[0], p0.Parts[0]), target)
	forged := cloneShare(pub.Batches[1].Partials[1].Shares[0])
	forged.Parts[0] = forgedP1
	pub.Batches[1].Partials[1].Shares[0] = forged

	// The forged points alone do produce the attacker-chosen plaintext.
	got, err := threshold.CombineSubmissionShares(suite, sub,
		[]*threshold.SubmissionShare{p0, forged}, int(f.dkg.Threshold))
	if err != nil {
		t.Fatalf("combine forged partials: %v", err)
	}
	if !bytes.Equal(got[:chunkLen], chosenChunk) {
		t.Fatalf("forged combination = %x, want chosen chunk", got[:chunkLen])
	}
	if err := verifyEvidence(suite, f.dkg, f.matrixBytes, &pub, io.Discard); err == nil {
		t.Fatal("verifier accepted the reviewer's forged partial with an attacker-chosen combined plaintext")
	}
}

func TestVerifierRejectsNonNodePartialIndex(t *testing.T) {
	f := newVerifierFixture(t)
	pub := *f.publication
	pub.Batches = append([]threshold.PublicationBatch(nil), f.publication.Batches...)
	pub.Batches[1] = copyBatch(pub.Batches[1])
	set := pub.Batches[1].Partials[0]
	set.Index = 7
	for _, s := range set.Shares {
		s.Index = 7
	}
	pub.Batches[1].Partials[0] = set
	if err := verifyEvidence(threshold.NewSuite(), f.dkg, f.matrixBytes, &pub, io.Discard); err == nil {
		t.Fatal("verifier accepted a partial index that is not a DKG node")
	}
}

func TestVerifierRejectsWrongPartialCount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(threshold.PublicationBatch) threshold.PublicationBatch
	}{
		{"one-partial", func(b threshold.PublicationBatch) threshold.PublicationBatch {
			b.Partials = b.Partials[:1]
			return b
		}},
		{"three-partials", func(b threshold.PublicationBatch) threshold.PublicationBatch {
			b.Partials = append(b.Partials, b.Partials[1])
			return b
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifierFixture(t)
			pub := *f.publication
			pub.Batches = append([]threshold.PublicationBatch(nil), f.publication.Batches...)
			pub.Batches[0] = tc.mutate(copyBatch(pub.Batches[0]))
			if err := verifyEvidence(threshold.NewSuite(), f.dkg, f.matrixBytes, &pub, io.Discard); err == nil {
				t.Fatalf("verifier accepted %s", tc.name)
			}
		})
	}
}

func TestVerifierRejectsDKGNodeListMismatch(t *testing.T) {
	f := newVerifierFixture(t)
	bad := *f.dkg
	bad.Nodes = append([]threshold.PublicNode(nil), f.dkg.Nodes...)
	// Valid shape (unique indices and public keys, non-identity keys) but a
	// different node set.
	bad.Nodes[0].Public = threshold.NewSuite().Point().Base()
	if err := bad.Validate(); err != nil {
		t.Fatalf("test DKG node list should still be structurally valid: %v", err)
	}
	if err := verifyEvidence(threshold.NewSuite(), &bad, f.matrixBytes, f.publication, io.Discard); err == nil {
		t.Fatal("verifier accepted a DKG with a different node list")
	}
}

func TestVerifierRejectsNon2of3DKG(t *testing.T) {
	f := newVerifierFixture(t)
	oneOfOne := *f.dkg
	oneOfOne.Threshold = 1
	oneOfOne.Commits = oneOfOne.Commits[:1]
	oneOfOne.PublicKey = oneOfOne.Commits[0]
	oneOfOne.Nodes = oneOfOne.Nodes[:1]

	twoOfTwo := *f.dkg
	twoOfTwo.Nodes = twoOfTwo.Nodes[:2]

	emptyNodes := *f.dkg
	emptyNodes.Nodes = nil

	five, err := threshold.RunDKG(threshold.NewSuite(), 5, 2)
	if err != nil {
		t.Fatalf("RunDKG(5,2): %v", err)
	}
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
			if err := verifyEvidence(threshold.NewSuite(), tc.dkg, f.matrixBytes, f.publication, io.Discard); err == nil {
				t.Fatalf("verifier accepted %s DKG", tc.name)
			}
		})
	}
}

// TestVerifyFilesAcceptsGoodEvidence exercises the on-disk path: SavePublic's
// public DKG JSON, the publication JSON with DLEQ proofs, and the matrix file.
func TestVerifyFilesAcceptsGoodEvidence(t *testing.T) {
	f := newVerifierFixture(t)
	dir := t.TempDir()
	dkgPath := dir + "/dkg.json"
	matrixPath := dir + "/matrix.json"
	pubPath := dir + "/publication.json"
	dkgBytes, err := json.MarshalIndent(f.dkg, "", "  ")
	if err != nil {
		t.Fatalf("marshal DKG: %v", err)
	}
	if err := os.WriteFile(dkgPath, dkgBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(matrixPath, f.matrixBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	pubBytes, err := json.MarshalIndent(f.publication, "", "  ")
	if err != nil {
		t.Fatalf("marshal publication: %v", err)
	}
	if err := os.WriteFile(pubPath, pubBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := verifyFiles(dkgPath, matrixPath, pubPath, &out); err != nil {
		t.Fatalf("verifyFiles: %v\n%s", err, out.String())
	}
	// The same evidence with one DLEQ removed must be rejected.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(pubBytes, &raw); err != nil {
		t.Fatal(err)
	}
	var batches []map[string]json.RawMessage
	if err := json.Unmarshal(raw["batches"], &batches); err != nil {
		t.Fatal(err)
	}
	var partials []map[string]json.RawMessage
	if err := json.Unmarshal(batches[1]["partials"], &partials); err != nil {
		t.Fatal(err)
	}
	var shares []map[string]json.RawMessage
	if err := json.Unmarshal(partials[1]["shares"], &shares); err != nil {
		t.Fatal(err)
	}
	delete(shares[0], "dleq")
	partials[1]["shares"], _ = json.Marshal(shares)
	batches[1]["partials"], _ = json.Marshal(partials)
	raw["batches"], _ = json.Marshal(batches)
	stripped, _ := json.Marshal(raw)
	if err := os.WriteFile(pubPath, stripped, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyFiles(dkgPath, matrixPath, pubPath, io.Discard); err == nil {
		t.Fatal("verifyFiles accepted a publication with a missing DLEQ proof")
	}
}

func TestVerifierRejectsDuplicatePartialIndex(t *testing.T) {
	f := newVerifierFixture(t)
	pub := *f.publication
	pub.Batches = append([]threshold.PublicationBatch(nil), f.publication.Batches...)
	pub.Batches[0] = copyBatch(pub.Batches[0])
	// Make both partial sets claim AS 0 (the second set's points/DLEQ still
	// belong to AS 1, but the duplicate index must fail before any combining).
	set := pub.Batches[0].Partials[1]
	set.Index = pub.Batches[0].Partials[0].Index
	for _, s := range set.Shares {
		s.Index = set.Index
	}
	pub.Batches[0].Partials[1] = set
	if err := verifyEvidence(threshold.NewSuite(), f.dkg, f.matrixBytes, &pub, io.Discard); err == nil {
		t.Fatal("verifier accepted duplicate AS partial indices")
	}
}

func TestVerifyMatrixAllowsUnusedDecryptedRelays(t *testing.T) {
	pub := func(b byte) []byte { return bytes.Repeat([]byte{b}, threshold.PublicKeyLen) }
	m := &setup.Matrix{Rows: []torpath.Row{{
		ID: 0, ClientPub: pub(1), EntryPub: pub(2), MiddlePub: pub(3), ExitPub: pub(4),
	}}}
	outputs := []threshold.OutputRecord{
		{Pub: pub(1), Client: true},
		{Pub: pub(2)},
		{Pub: pub(3)},
		{Pub: pub(4)},
		{Pub: pub(5)}, // decrypted but not used by this client row
	}
	if err := verifyMatrix(m, outputs, io.Discard); err != nil {
		t.Fatalf("verifyMatrix rejected an unused decrypted relay: %v", err)
	}
}
