package threshold

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"testing"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/share"
)

func mustRunDKG(t *testing.T) *DKGResult {
	t.Helper()
	res, err := RunDKG(NewSuite(), NumNodes, DefaultThreshold)
	if err != nil {
		t.Fatalf("RunDKG: %v", err)
	}
	return res
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return b
}

func TestDKGCompletes(t *testing.T) {
	suite := NewSuite()
	res, err := RunDKG(suite, NumNodes, DefaultThreshold)
	if err != nil {
		t.Fatalf("RunDKG: %v", err)
	}
	if len(res.Shares) != NumNodes {
		t.Fatalf("got %d shares, want %d", len(res.Shares), NumNodes)
	}
	if len(res.Commits) != int(DefaultThreshold) {
		t.Fatalf("got %d commitments, want %d", len(res.Commits), DefaultThreshold)
	}
	if !res.Commits[0].Equal(res.PublicKey) {
		t.Fatal("public threshold key != Commits[0]")
	}

	poly := share.NewPubPoly(suite, suite.Point().Base(), res.Commits)
	for i, dks := range res.Shares {
		if dks == nil || dks.PriShare() == nil {
			t.Fatalf("AS %d has no private share", i)
		}
		if dks.PriShare().I != uint32(i) {
			t.Fatalf("AS %d has index %d", i, dks.PriShare().I)
		}
		if !dks.Public().Equal(res.PublicKey) {
			t.Fatalf("AS %d public key differs", i)
		}
		// Feldman check: g^{s_i} must equal the committed polynomial at x=i+1.
		want := poly.Eval(dks.PriShare().I).V
		got := suite.Point().Mul(dks.PriShare().V, nil)
		if !got.Equal(want) {
			t.Fatalf("AS %d share does not match commitments", i)
		}
	}

	// The declared threshold really is t-of-n: every 2-subset reconstructs the
	// secret, and a single share does not.
	for i := 0; i < NumNodes; i++ {
		for j := i + 1; j < NumNodes; j++ {
			shares := []*share.PriShare{
				res.Shares[i].PriShare(),
				res.Shares[j].PriShare(),
			}
			secret, err := share.RecoverSecret(suite, shares, DefaultThreshold, NumNodes)
			if err != nil {
				t.Fatalf("recover from {%d,%d}: %v", i, j, err)
			}
			if !suite.Point().Mul(secret, nil).Equal(res.PublicKey) {
				t.Fatalf("recovered secret from {%d,%d} does not match public key", i, j)
			}
		}
	}
	if suite.Point().Mul(res.Shares[0].PriShare().V, nil).Equal(res.PublicKey) {
		t.Fatal("one share must not equal the full secret")
	}
}

func TestHybridThresholdDecrypt(t *testing.T) {
	suite := NewSuite()
	res := mustRunDKG(t)
	participantKey := randomBytes(t, PublicKeyLen)

	ct, err := Encrypt(suite, res.PublicKey, participantKey)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if ct.C1 == nil {
		t.Fatal("ciphertext has no C1")
	}
	if len(ct.Nonce) != gcmNonceLen {
		t.Fatalf("nonce length %d, want %d", len(ct.Nonce), gcmNonceLen)
	}
	if len(ct.Payload) != PublicKeyLen+16 {
		t.Fatalf("payload length %d, want %d", len(ct.Payload), PublicKeyLen+16)
	}

	// Storage round trip: C1 || nonce || ciphertext.
	raw, err := ct.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	parsed, err := UnmarshalCiphertext(suite, raw)
	if err != nil {
		t.Fatalf("UnmarshalCiphertext: %v", err)
	}

	shares := make([]*DecryptShare, NumNodes)
	for i, dks := range res.Shares {
		shares[i], err = PartialDecrypt(suite, dks, parsed)
		if err != nil {
			t.Fatalf("PartialDecrypt AS %d: %v", i, err)
		}
		if shares[i].Index != uint32(i) {
			t.Fatalf("share index %d, want %d", shares[i].Index, i)
		}
	}

	// Every 2-of-3 quorum recovers the 32-byte participant public key.
	for i := 0; i < NumNodes; i++ {
		for j := i + 1; j < NumNodes; j++ {
			got, err := CombineDecrypt(suite, parsed, []*DecryptShare{shares[i], shares[j]}, DefaultThreshold)
			if err != nil {
				t.Fatalf("CombineDecrypt {%d,%d}: %v", i, j, err)
			}
			if !bytes.Equal(got, participantKey) {
				t.Fatalf("CombineDecrypt {%d,%d} = %x, want %x", i, j, got, participantKey)
			}
		}
	}

	// One share is below the threshold...
	if _, err := CombineDecrypt(suite, parsed, shares[:1], DefaultThreshold); !errors.Is(err, ErrNotEnoughShares) {
		t.Fatalf("one share: got %v, want ErrNotEnoughShares", err)
	}
	// ...and even interpolating it alone (threshold=1) yields s_i*C1, not r*Y,
	// so AES-GCM authentication fails.
	single, err := CombinePartialDecryptions(suite, shares[:1], 1)
	if err != nil {
		t.Fatalf("single interpolation: %v", err)
	}
	if _, err := OpenCiphertext(suite, parsed, single); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("one share opened ciphertext: %v", err)
	}

	// Duplicate share indices are rejected.
	if _, err := CombinePartialDecryptions(suite, []*DecryptShare{shares[0], shares[0]}, DefaultThreshold); !errors.Is(err, ErrDuplicateShare) {
		t.Fatalf("duplicate shares: got %v, want ErrDuplicateShare", err)
	}

	// Tampering with the AEAD payload must be detected.
	tampered := *parsed
	tampered.Payload = append([]byte(nil), parsed.Payload...)
	tampered.Payload[0] ^= 0x01
	if _, err := CombineDecrypt(suite, &tampered, shares[:2], DefaultThreshold); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered ciphertext: got %v, want ErrDecrypt", err)
	}
}

func TestElGamalSubmissionThresholdDecrypt(t *testing.T) {
	suite := NewSuite()
	res := mustRunDKG(t)
	participantKey := randomBytes(t, PublicKeyLen)

	sub, err := EncryptSubmission(suite, res.PublicKey, participantKey)
	if err != nil {
		t.Fatalf("EncryptSubmission: %v", err)
	}
	for j := 0; j < numChunks; j++ {
		if sub.Pairs[j].C1 == nil || sub.Pairs[j].C2 == nil {
			t.Fatalf("chunk %d missing ciphertext points", j)
		}
	}

	shares := make([]*SubmissionShare, NumNodes)
	for i, dks := range res.Shares {
		shares[i], err = PartialDecryptSubmission(suite, dks, sub)
		if err != nil {
			t.Fatalf("PartialDecryptSubmission AS %d: %v", i, err)
		}
	}

	for i := 0; i < NumNodes; i++ {
		for j := i + 1; j < NumNodes; j++ {
			got, err := CombineSubmissionShares(suite, sub, []*SubmissionShare{shares[i], shares[j]}, DefaultThreshold)
			if err != nil {
				t.Fatalf("CombineSubmissionShares {%d,%d}: %v", i, j, err)
			}
			if !bytes.Equal(got, participantKey) {
				t.Fatalf("CombineSubmissionShares {%d,%d} = %x, want %x", i, j, got, participantKey)
			}
		}
	}

	if _, err := CombineSubmissionShares(suite, sub, shares[:1], DefaultThreshold); !errors.Is(err, ErrNotEnoughShares) {
		t.Fatalf("one submission share: got %v, want ErrNotEnoughShares", err)
	}
}

func newSubmissions(t *testing.T, suite *edwards25519.SuiteEd25519, thresholdKey kyber.Point, n int) ([][]byte, []*Submission) {
	t.Helper()
	keys := make([][]byte, n)
	subs := make([]*Submission, n)
	for i := 0; i < n; i++ {
		keys[i] = randomBytes(t, PublicKeyLen)
		sub, err := EncryptSubmission(suite, thresholdKey, keys[i])
		if err != nil {
			t.Fatalf("EncryptSubmission %d: %v", i, err)
		}
		subs[i] = sub
	}
	return keys, subs
}

func TestNeffShuffleProof(t *testing.T) {
	suite := NewSuite()
	res := mustRunDKG(t)

	const batch = 5
	keys, subs := newSubmissions(t, suite, res.PublicKey, batch)

	shuffled, err := ShuffleSubmissions(suite, res.PublicKey, subs, nil)
	if err != nil {
		t.Fatalf("ShuffleSubmissions: %v", err)
	}
	if len(shuffled.Submissions) != len(subs) {
		t.Fatalf("shuffled %d submissions, want %d", len(shuffled.Submissions), len(subs))
	}
	if len(shuffled.Proof) == 0 {
		t.Fatal("empty shuffle proof")
	}
	if err := VerifyShuffle(suite, res.PublicKey, subs, shuffled); err != nil {
		t.Fatalf("VerifyShuffle: %v", err)
	}

	// The shuffled ciphertexts must still decrypt (2-of-3) to the same multiset
	// of participant keys, in some order.
	var gotKeys [][]byte
	for i, sub := range shuffled.Submissions {
		parts := make([]*SubmissionShare, 0, DefaultThreshold)
		for s := 0; s < DefaultThreshold; s++ {
			part, err := PartialDecryptSubmission(suite, res.Shares[s], sub)
			if err != nil {
				t.Fatalf("shuffled %d partial %d: %v", i, s, err)
			}
			parts = append(parts, part)
		}
		key, err := CombineSubmissionShares(suite, sub, parts, DefaultThreshold)
		if err != nil {
			t.Fatalf("decrypt shuffled %d: %v", i, err)
		}
		gotKeys = append(gotKeys, key)
	}
	if !sameMultiset(keys, gotKeys) {
		t.Fatal("shuffled ciphertexts do not decrypt to the original key multiset")
	}

	// Tampered output order: the proof must not verify.
	tampered := &ShuffleResult{
		Submissions: append([]*Submission(nil), shuffled.Submissions...),
		Proof:       shuffled.Proof,
	}
	tampered.Submissions[0], tampered.Submissions[1] = tampered.Submissions[1], tampered.Submissions[0]
	if err := VerifyShuffle(suite, res.PublicKey, subs, tampered); err == nil {
		t.Fatal("swapped shuffle output verified")
	}

	// Tampered point: replace one output C1 with another submission's C1.
	tampered2 := &ShuffleResult{
		Submissions: append([]*Submission(nil), shuffled.Submissions...),
		Proof:       shuffled.Proof,
	}
	bad := cloneSubmission(shuffled.Submissions[0])
	bad.Pairs[0].C1 = shuffled.Submissions[1].Pairs[0].C1.Clone()
	tampered2.Submissions[0] = bad
	if err := VerifyShuffle(suite, res.PublicKey, subs, tampered2); err == nil {
		t.Fatal("tampered shuffle point verified")
	}

	// Tampered proof bytes.
	tampered3 := &ShuffleResult{
		Submissions: shuffled.Submissions,
		Proof:       append([]byte(nil), shuffled.Proof...),
	}
	tampered3.Proof[len(tampered3.Proof)/2] ^= 0x80
	if err := VerifyShuffle(suite, res.PublicKey, subs, tampered3); err == nil {
		t.Fatal("tampered proof verified")
	}

	// A proof made for one batch must not verify against a modified input.
	inputs2 := append([]*Submission(nil), subs...)
	inputs2[0] = cloneSubmission(inputs2[0])
	inputs2[0].Pairs[1].C2 = inputs2[1].Pairs[1].C2.Clone()
	if err := VerifyShuffle(suite, res.PublicKey, inputs2, shuffled); err == nil {
		t.Fatal("proof verified against modified input")
	}
}

func cloneSubmission(s *Submission) *Submission {
	out := &Submission{}
	for j := 0; j < numChunks; j++ {
		out.Pairs[j] = Pair{
			C1: s.Pairs[j].C1.Clone(),
			C2: s.Pairs[j].C2.Clone(),
		}
	}
	return out
}

func sameMultiset(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	as := make([]string, len(a))
	bs := make([]string, len(b))
	for i := range a {
		as[i] = hex.EncodeToString(a[i])
		bs[i] = hex.EncodeToString(b[i])
	}
	sort.Strings(as)
	sort.Strings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}
