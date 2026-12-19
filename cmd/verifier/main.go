// Command verifier independently checks a Scheme C publication. It reads the
// public DKG, the shuffle input/output sequences and Neff proof, the two AS
// partial-decryption sets (with one Chaum-Pedersen DLEQ proof per chunk), the
// decrypted output list, and the published matrix. It never loads a DKG private
// share and never runs the shuffle prover: the only shuffle operation it
// performs is proof verification.
//
// Every partial decryption is DLEQ-verified against its AS's Feldman public
// share before it is Lagrange-combined. A malicious AS can therefore not choose
// P_i so that the combination is an attacker-chosen plaintext. The DKG must be
// exactly 2-of-3 (threshold 2, three unique nodes), and the partial indices must
// be two distinct nodes of that DKG.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

func main() {
	fs := flag.NewFlagSet("verifier", flag.ExitOnError)
	dkgPath := fs.String("dkg", "", "public DKG file (must contain no private share)")
	matrixPath := fs.String("matrix", "", "published matrix JSON")
	publicationPath := fs.String("publication", "", "publication evidence bundle JSON")
	fs.Parse(os.Args[1:])
	if *dkgPath == "" || *matrixPath == "" || *publicationPath == "" {
		fs.Usage()
		os.Exit(2)
	}
	if err := verifyFiles(*dkgPath, *matrixPath, *publicationPath, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "verifier: FAIL: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("verifier: PASS")
}

func verifyFiles(dkgPath, matrixPath, publicationPath string, out io.Writer) error {
	suite := threshold.NewSuite()
	dkg, err := threshold.LoadPublicDKG(dkgPath, suite)
	if err != nil {
		return err
	}
	matrixBytes, err := os.ReadFile(matrixPath)
	if err != nil {
		return err
	}
	publicationBytes, err := os.ReadFile(publicationPath)
	if err != nil {
		return err
	}
	if err := rejectPrivatePublicationDKG(publicationBytes); err != nil {
		return err
	}
	var publication threshold.Publication
	if err := json.Unmarshal(publicationBytes, &publication); err != nil {
		return fmt.Errorf("publication: %w", err)
	}
	return verifyEvidence(suite, dkg, matrixBytes, &publication, out)
}

// rejectPrivatePublicationDKG makes the verifier's public-only contract
// explicit on the raw bundle too: the embedded DKG must not carry a share.
func rejectPrivatePublicationDKG(b []byte) error {
	var envelope struct {
		DKG json.RawMessage `json:"dkg"`
	}
	if err := json.Unmarshal(b, &envelope); err != nil {
		return fmt.Errorf("publication: %w", err)
	}
	if len(envelope.DKG) == 0 {
		return fmt.Errorf("publication has no DKG")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(envelope.DKG, &fields); err != nil {
		return fmt.Errorf("publication DKG: %w", err)
	}
	for _, key := range []string{"shares", "share", "private_share", "v", "secret"} {
		if _, ok := fields[key]; ok {
			return fmt.Errorf("publication DKG contains private field %q", key)
		}
	}
	return nil
}

// verifyEvidence is the pure verifier used by tests and verifyFiles. It holds
// only public values: DKG commitments, ciphertexts, proofs, public decryption
// points, plaintext public keys and the matrix.
func verifyEvidence(suite *edwards25519.SuiteEd25519, dkg *threshold.PublicDKG, matrixBytes []byte, publication *threshold.Publication, out io.Writer) error {
	if suite == nil || dkg == nil || publication == nil {
		return fmt.Errorf("nil verifier input")
	}
	if err := dkg.Validate(); err != nil {
		return fmt.Errorf("DKG: %w", err)
	}
	pk, err := dkg.PublicKey.MarshalBinary()
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "verifier: DKG PASS threshold=%d nodes=%d commits=%d public_key=%x\n",
		dkg.Threshold, len(dkg.Nodes), len(dkg.Commits), pk)

	if publication.Format != threshold.PublicationFormat {
		return fmt.Errorf("publication format %q, want %q", publication.Format, threshold.PublicationFormat)
	}
	if err := publication.DKG.Validate(); err != nil {
		return fmt.Errorf("publication DKG: %w", err)
	}
	if err := sameDKG(dkg, &publication.DKG); err != nil {
		return err
	}

	sum := sha256.Sum256(matrixBytes)
	gotMatrixHash := hex.EncodeToString(sum[:])
	if !strings.EqualFold(publication.MatrixSHA256, gotMatrixHash) {
		return fmt.Errorf("matrix hash mismatch: publication says %q, file is %q", publication.MatrixSHA256, gotMatrixHash)
	}

	var matrix setup.Matrix
	if err := json.Unmarshal(matrixBytes, &matrix); err != nil {
		return fmt.Errorf("matrix: %w", err)
	}

	if len(publication.Batches) == 0 {
		return fmt.Errorf("publication has no batches")
	}
	var allDecrypted []threshold.OutputRecord
	for i := range publication.Batches {
		decrypted, err := verifyBatch(suite, dkg, &publication.Batches[i], out)
		if err != nil {
			return fmt.Errorf("batch %q: %w", publication.Batches[i].Name, err)
		}
		allDecrypted = append(allDecrypted, decrypted...)
	}
	if len(allDecrypted) != len(publication.Outputs) {
		return fmt.Errorf("publication outputs=%d, batch decrypted=%d", len(publication.Outputs), len(allDecrypted))
	}
	for i := range allDecrypted {
		if !bytes.Equal(allDecrypted[i].Pub, publication.Outputs[i].Pub) || allDecrypted[i].Client != publication.Outputs[i].Client {
			return fmt.Errorf("publication output %d does not match batch decryption", i)
		}
	}
	if err := verifyMatrix(&matrix, publication.Outputs, out); err != nil {
		return err
	}

	return nil
}

func sameDKG(a, b *threshold.PublicDKG) error {
	if a.Threshold != b.Threshold {
		return fmt.Errorf("publication DKG threshold=%d, verifier DKG threshold=%d", b.Threshold, a.Threshold)
	}
	if len(a.Commits) != len(b.Commits) {
		return fmt.Errorf("publication DKG commits=%d, verifier DKG commits=%d", len(b.Commits), len(a.Commits))
	}
	apk, err := a.PublicKey.MarshalBinary()
	if err != nil {
		return err
	}
	bpk, err := b.PublicKey.MarshalBinary()
	if err != nil {
		return err
	}
	if !bytes.Equal(apk, bpk) {
		return fmt.Errorf("publication DKG public key differs from verifier DKG")
	}
	for i := range a.Commits {
		if !a.Commits[i].Equal(b.Commits[i]) {
			return fmt.Errorf("publication DKG commitment %d differs", i)
		}
	}
	// The node list is part of the DKG identity: same threshold/commits with a
	// different AS node set is a different DKG (and a partial index could point
	// at a non-node).
	if len(a.Nodes) != len(b.Nodes) {
		return fmt.Errorf("publication DKG nodes=%d, verifier DKG nodes=%d", len(b.Nodes), len(a.Nodes))
	}
	an := append([]threshold.PublicNode(nil), a.Nodes...)
	bn := append([]threshold.PublicNode(nil), b.Nodes...)
	sort.Slice(an, func(i, j int) bool { return an[i].Index < an[j].Index })
	sort.Slice(bn, func(i, j int) bool { return bn[i].Index < bn[j].Index })
	for i := range an {
		if an[i].Index != bn[i].Index {
			return fmt.Errorf("publication DKG node %d index=%d, verifier DKG index=%d", i, an[i].Index, bn[i].Index)
		}
		if an[i].Public == nil || bn[i].Public == nil || !an[i].Public.Equal(bn[i].Public) {
			return fmt.Errorf("publication DKG node %d public key differs", an[i].Index)
		}
	}
	return nil
}

func verifyBatch(suite *edwards25519.SuiteEd25519, dkg *threshold.PublicDKG, batch *threshold.PublicationBatch, out io.Writer) ([]threshold.OutputRecord, error) {
	if batch == nil {
		return nil, fmt.Errorf("nil batch")
	}
	if dkg == nil {
		return nil, fmt.Errorf("nil DKG")
	}
	// Defense in depth: verifyBatch is also called directly by tests, so it
	// must not rely on verifyEvidence having validated the DKG shape.
	if err := dkg.Validate(); err != nil {
		return nil, fmt.Errorf("DKG: %w", err)
	}
	if len(batch.Inputs) == 0 || len(batch.Inputs) != len(batch.Outputs) {
		return nil, fmt.Errorf("inputs=%d outputs=%d", len(batch.Inputs), len(batch.Outputs))
	}
	if batch.Shuffled {
		if len(batch.Inputs) < 2 {
			return nil, fmt.Errorf("shuffle proof requires at least 2 submissions, got %d", len(batch.Inputs))
		}
		if len(batch.Proof) == 0 {
			return nil, fmt.Errorf("shuffled batch has no Neff proof")
		}
		result := &threshold.ShuffleResult{Submissions: batch.Outputs, Proof: batch.Proof}
		if err := threshold.VerifyShuffle(suite, dkg.PublicKey, batch.Inputs, result); err != nil {
			return nil, err
		}
		fmt.Fprintf(out, "verifier: batch %q shuffle PASS n=%d\n", batch.Name, len(batch.Inputs))
	} else {
		if len(batch.Inputs) >= 2 {
			return nil, fmt.Errorf("batch with %d submissions must be shuffled with a Neff proof", len(batch.Inputs))
		}
		if len(batch.Proof) != 0 {
			return nil, fmt.Errorf("unshuffled batch carries a proof")
		}
		for i := range batch.Inputs {
			in, err := batch.Inputs[i].MarshalBinary()
			if err != nil {
				return nil, err
			}
			o, err := batch.Outputs[i].MarshalBinary()
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(in, o) {
				return nil, fmt.Errorf("unshuffled batch output %d differs from input", i)
			}
		}
		fmt.Fprintf(out, "verifier: batch %q no-shuffle PASS n=%d (no proof required)\n", batch.Name, len(batch.Inputs))
	}

	if len(batch.Decrypted) != len(batch.Outputs) {
		return nil, fmt.Errorf("decrypted=%d outputs=%d", len(batch.Decrypted), len(batch.Outputs))
	}
	// The DKG is exactly 2-of-3, so a valid batch carries exactly threshold=2
	// partial sets; their indices must be distinct actual nodes of the DKG.
	wantPartials := int(dkg.Threshold)
	if wantPartials != threshold.DefaultThreshold {
		return nil, fmt.Errorf("DKG threshold %d is not the Scheme C 2-of-3 threshold", wantPartials)
	}
	if len(batch.Partials) != wantPartials {
		return nil, fmt.Errorf("need exactly %d AS partial sets, got %d", wantPartials, len(batch.Partials))
	}
	seen := make(map[uint32]bool, wantPartials)
	partials := make([]*threshold.ASPartialSet, wantPartials)
	for j := range batch.Partials {
		set := &batch.Partials[j]
		if seen[set.Index] {
			return nil, fmt.Errorf("duplicate AS index %d in partial sets", set.Index)
		}
		seen[set.Index] = true
		if !dkg.HasNode(set.Index) {
			return nil, fmt.Errorf("AS partial index %d is not a node of the DKG", set.Index)
		}
		if len(set.Shares) != len(batch.Outputs) {
			return nil, fmt.Errorf("AS %d has %d shares, want %d", set.Index, len(set.Shares), len(batch.Outputs))
		}
		pubShare, err := threshold.PublicShare(suite, dkg.Commits, set.Index)
		if err != nil {
			return nil, fmt.Errorf("AS %d public share: %w", set.Index, err)
		}
		for i, s := range set.Shares {
			if s == nil || s.Index != set.Index {
				return nil, fmt.Errorf("AS %d share %d has wrong index", set.Index, i)
			}
			// Fail closed: verify the DLEQ for every chunk before this share
			// can contribute to a Lagrange combination. Without this an AS can
			// pick P_i so the combined plaintext is attacker-chosen.
			if err := threshold.VerifySubmissionShareDLEQ(suite, batch.Outputs[i], set.Index, pubShare, s); err != nil {
				return nil, fmt.Errorf("AS %d share %d DLEQ: %w", set.Index, i, err)
			}
		}
		partials[j] = set
	}
	for i := range batch.Outputs {
		shares := make([]*threshold.SubmissionShare, wantPartials)
		for k := range partials {
			shares[k] = partials[k].Shares[i]
		}
		got, err := threshold.CombineSubmissionShares(suite, batch.Outputs[i], shares, wantPartials)
		if err != nil {
			return nil, fmt.Errorf("combine output %d: %w", i, err)
		}
		if !bytes.Equal(got, batch.Decrypted[i].Pub) {
			return nil, fmt.Errorf("decrypted output %d is not the combination of the AS shares", i)
		}
		if len(got) != threshold.PublicKeyLen {
			return nil, fmt.Errorf("decrypted output %d has %d bytes", i, len(got))
		}
	}
	fmt.Fprintf(out, "verifier: batch %q partial DLEQ+combine PASS AS=%d,%d\n",
		batch.Name, partials[0].Index, partials[1].Index)
	return batch.Decrypted, nil
}

func verifyMatrix(m *setup.Matrix, outputs []threshold.OutputRecord, out io.Writer) error {
	if m == nil || len(m.Rows) == 0 {
		return fmt.Errorf("matrix has no rows")
	}
	if len(outputs) == 0 {
		return fmt.Errorf("publication has no decrypted outputs")
	}
	expected := make(map[string]threshold.OutputRecord, len(outputs))
	clients := make(map[string]bool)
	for i, rec := range outputs {
		if len(rec.Pub) != threshold.PublicKeyLen {
			return fmt.Errorf("output %d has %d bytes, want %d", i, len(rec.Pub), threshold.PublicKeyLen)
		}
		k := string(rec.Pub)
		if _, dup := expected[k]; dup {
			return fmt.Errorf("duplicate decrypted output %x", rec.Pub)
		}
		expected[k] = rec
		if rec.Client {
			clients[k] = true
		}
	}
	if len(clients) == 0 {
		return fmt.Errorf("no client output")
	}
	if len(m.Rows) != len(clients) {
		return fmt.Errorf("matrix has %d rows, want one per client (%d)", len(m.Rows), len(clients))
	}

	clientSeen := make(map[string]int, len(clients))
	used := make(map[string]bool, len(expected))
	for ri, row := range m.Rows {
		cells := []struct {
			name string
			pub  []byte
		}{
			{"ClientPub", row.ClientPub},
			{"EntryPub", row.EntryPub},
			{"MiddlePub", row.MiddlePub},
			{"ExitPub", row.ExitPub},
		}
		rowSet := make(map[string]bool, len(cells))
		for _, cell := range cells {
			if len(cell.pub) != threshold.PublicKeyLen {
				return fmt.Errorf("row %d %s has %d bytes", ri, cell.name, len(cell.pub))
			}
			k := string(cell.pub)
			if rowSet[k] {
				return fmt.Errorf("row %d contains duplicate pub %x", ri, cell.pub)
			}
			rowSet[k] = true
			rec, ok := expected[k]
			if !ok {
				return fmt.Errorf("row %d %s contains non-decrypted pub %x", ri, cell.name, cell.pub)
			}
			if cell.name == "ClientPub" {
				if !rec.Client {
					return fmt.Errorf("row %d ClientPub is not a client output", ri)
				}
				clientSeen[k]++
			} else if rec.Client {
				return fmt.Errorf("row %d %s contains a client output", ri, cell.name)
			}
			used[k] = true
		}
	}
	for k := range clients {
		if clientSeen[k] != 1 {
			return fmt.Errorf("client %x appears as ClientPub %d times, want 1", []byte(k), clientSeen[k])
		}
	}
	// A decrypted relay does not have to appear in every matrix. The matrix is
	// a per-client assignment over an eligible pool; a relay may appear 0..N
	// times (N bounded by reuse-cap and the number of row slots). Requiring
	// exact coverage would make the builder/verifier inconsistent whenever the
	// pool is larger than the row slots.
	usedRelays := 0
	for k := range expected {
		if used[k] {
			usedRelays++
		}
	}
	fmt.Fprintf(out, "verifier: matrix PASS rows=%d cells=%d decrypted=%d used=%d (no row duplicates, subset of decrypted pub set)\n",
		len(m.Rows), len(m.Rows)*4, len(outputs), usedRelays)
	return nil
}
