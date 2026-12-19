package threshold

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"go.dedis.ch/kyber/v4"
)

func TestSubmissionShareDLEQAndJSONRoundTrip(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)
	key := randomBytes(t, PublicKeyLen)
	sub, err := EncryptSubmission(suite, d.PublicKey, key)
	if err != nil {
		t.Fatalf("EncryptSubmission: %v", err)
	}

	for i := range d.Shares {
		index := d.Shares[i].Share.I
		share, err := PartialDecryptSubmission(suite, d.Shares[i], sub)
		if err != nil {
			t.Fatalf("PartialDecryptSubmission AS %d: %v", i, err)
		}
		for j := 0; j < numChunks; j++ {
			if share.DLEQ[j] == nil {
				t.Fatalf("AS %d chunk %d has no DLEQ proof", i, j)
			}
		}
		pubShare, err := PublicShare(suite, d.Commits, index)
		if err != nil {
			t.Fatalf("PublicShare %d: %v", index, err)
		}
		if err := VerifySubmissionShareDLEQ(suite, sub, index, pubShare, share); err != nil {
			t.Fatalf("AS %d DLEQ: %v", index, err)
		}

		raw, err := json.Marshal(share)
		if err != nil {
			t.Fatalf("marshal AS %d share: %v", index, err)
		}
		var decoded SubmissionShare
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal AS %d share: %v", index, err)
		}
		if err := VerifySubmissionShareDLEQ(suite, sub, index, pubShare, &decoded); err != nil {
			t.Fatalf("AS %d DLEQ after JSON round trip: %v", index, err)
		}
	}
}

func TestSubmissionShareDLEQRejectsTamperedOrMissingProof(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)
	key := randomBytes(t, PublicKeyLen)
	sub, err := EncryptSubmission(suite, d.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	share, err := PartialDecryptSubmission(suite, d.Shares[0], sub)
	if err != nil {
		t.Fatal(err)
	}
	pubShare, err := PublicShare(suite, d.Commits, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Tampered z.
	bad := *share
	proof := *share.DLEQ[0]
	proof.Z = suite.Scalar().One()
	bad.DLEQ[0] = &proof
	if err := VerifySubmissionShareDLEQ(suite, sub, 0, pubShare, &bad); err == nil {
		t.Fatal("accepted a DLEQ with a forged response scalar")
	}

	// Tampered commitment point A.
	bad = *share
	proof = *share.DLEQ[0]
	proof.A = suite.Point().Base()
	bad.DLEQ[0] = &proof
	if err := VerifySubmissionShareDLEQ(suite, sub, 0, pubShare, &bad); err == nil {
		t.Fatal("accepted a DLEQ with a forged commitment")
	}

	// Missing proof.
	bad = *share
	bad.DLEQ[1] = nil
	if err := VerifySubmissionShareDLEQ(suite, sub, 0, pubShare, &bad); err == nil {
		t.Fatal("accepted a share with a missing DLEQ proof")
	}

	// Proof from AS 0 must not verify at AS 1's index/public share.
	pubShare1, err := PublicShare(suite, d.Commits, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySubmissionShareDLEQ(suite, sub, 1, pubShare1, share); err == nil {
		t.Fatal("accepted AS 0 proof at AS 1 index")
	}

	// Index/submission binding: the proof must not verify for a different
	// submission or chunk position.
	other, err := EncryptSubmission(suite, d.PublicKey, randomBytes(t, PublicKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySubmissionShareDLEQ(suite, other, 0, pubShare, share); err == nil {
		t.Fatal("accepted a DLEQ replayed on another submission")
	}
}

// TestForgedPartialPoC is the reviewer's attack: without a DLEQ a malicious
// second AS can choose P_1 so that the 2-of-3 Lagrange combination (2*P_0 - P_1
// for indices 0 and 1) is C2 - M* for an attacker-chosen chunk M*. Combining
// such forged points really does recover the attacker's plaintext; the DLEQ
// must reject the share before that combination is accepted.
func TestForgedPartialPoC(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)
	key := randomBytes(t, PublicKeyLen)
	sub, err := EncryptSubmission(suite, d.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	honest0, err := PartialDecryptSubmission(suite, d.Shares[0], sub)
	if err != nil {
		t.Fatal(err)
	}
	honest1, err := PartialDecryptSubmission(suite, d.Shares[1], sub)
	if err != nil {
		t.Fatal(err)
	}

	// Compute P_1 = 2*P_0 - (C2 - M*) so that 2*P_0 - P_1 = C2 - M*.
	chosenChunk := bytes.Repeat([]byte{0x42}, chunkLen)
	m := suite.Point().Embed(chosenChunk, suite.RandomStream())
	targetShared := suite.Point().Sub(sub.Pairs[0].C2, m)
	forgedP1 := suite.Point().Sub(suite.Point().Add(honest0.Parts[0], honest0.Parts[0]), targetShared)

	forged := &SubmissionShare{Index: 1}
	forged.Parts[0] = forgedP1
	forged.Parts[1] = honest1.Parts[1]
	// Attach stale but well-formed proofs: the attack is about the points, and
	// any DLEQ for the forged P_1 cannot exist without s_1.
	forged.DLEQ[0] = honest0.DLEQ[0]
	forged.DLEQ[1] = honest1.DLEQ[1]

	// The attacker-chosen plaintext really is what the unchecked Lagrange
	// combination produces.
	got, err := CombineSubmissionShares(suite, sub, []*SubmissionShare{honest0, forged}, DefaultThreshold)
	if err != nil {
		t.Fatalf("combine forged partials: %v", err)
	}
	if !bytes.Equal(got[:chunkLen], chosenChunk) {
		t.Fatalf("forged combination chunk 0 = %x, want attacker-chosen %x", got[:chunkLen], chosenChunk)
	}
	if !bytes.Equal(got[chunkLen:], key[chunkLen:]) {
		t.Fatalf("forged combination chunk 1 = %x, want %x", got[chunkLen:], key[chunkLen:])
	}

	// With the DLEQ check in place the forged partial must be rejected.
	pubShare1, err := PublicShare(suite, d.Commits, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySubmissionShareDLEQ(suite, sub, 1, pubShare1, forged); err == nil {
		t.Fatal("DLEQ accepted the reviewer's forged partial whose Lagrange combination is an attacker-chosen plaintext")
	}
}

func TestMissingDLEQDecodesButDoesNotValidate(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)
	sub, err := EncryptSubmission(suite, d.PublicKey, randomBytes(t, PublicKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	share, err := PartialDecryptSubmission(suite, d.Shares[0], sub)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(share)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "dleq")
	stripped, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SubmissionShare
	if err := json.Unmarshal(stripped, &decoded); err != nil {
		t.Fatalf("decode share without dleq: %v", err)
	}
	if decoded.DLEQ[0] != nil || decoded.DLEQ[1] != nil {
		t.Fatal("missing dleq field decoded to a non-nil proof")
	}
	resp := &PartialResponse{Index: 0, Threshold: DefaultThreshold, Shares: []*SubmissionShare{&decoded}}
	if err := resp.Validate(1); err == nil {
		t.Fatal("PartialResponse.Validate accepted a share with a missing DLEQ")
	}
	pubShare, err := PublicShare(suite, d.Commits, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySubmissionShareDLEQ(suite, sub, 0, pubShare, &decoded); err == nil {
		t.Fatal("VerifySubmissionShareDLEQ accepted a missing DLEQ")
	}
}

func TestPrimeOrderSubgroupRejectsTorsionAttacks(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)

	// Standard edwards25519 torsion points:
	// order-2 point (0, -1): ecff...7f
	// order-8 point: c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
	mustPoint := func(hexStr string) kyber.Point {
		raw, err := hex.DecodeString(hexStr)
		if err != nil {
			t.Fatal(err)
		}
		p := suite.Point()
		if err := p.UnmarshalBinary(raw); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t2 := mustPoint("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	t8 := mustPoint("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")

	sub, err := EncryptSubmission(suite, d.PublicKey, randomBytes(t, PublicKeyLen))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Small-subgroup attack on PartialDecryptSubmission (s_i mod 8 leak):
	// pure torsion C1 and mixed-order C1 + T_2 must both be rejected.
	for name, badC1 := range map[string]kyber.Point{
		"order-2": t2,
		"order-8": t8,
		"mixed":   suite.Point().Add(sub.Pairs[0].C1, t2),
	} {
		badSub := *sub
		badSub.Pairs[0].C1 = badC1
		if _, err := PartialDecryptSubmission(suite, d.Shares[0], &badSub); err == nil {
			t.Fatalf("PartialDecryptSubmission accepted %s torsion C1", name)
		}
	}

	// 2. Hybrid PartialDecrypt must also reject torsion C1.
	ct, err := Encrypt(suite, d.PublicKey, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	badCT := *ct
	badCT.C1 = t8
	if _, err := PartialDecrypt(suite, d.Shares[0], &badCT); err == nil {
		t.Fatal("PartialDecrypt accepted order-8 torsion C1")
	}

	// 3. Cofactor-8 DLEQ bypass PoC: craft Part' = s_0*C1 + T_2 and grind a
	// nonce `a` until challenge `e` is even (so e*T_2 == O and z*C1 == B + e*Part'
	// holds algebraically). VerifySubmissionShareDLEQ MUST reject Part' because
	// it is outside the prime-order subgroup.
	honest, err := PartialDecryptSubmission(suite, d.Shares[0], sub)
	if err != nil {
		t.Fatal(err)
	}
	pubShare, err := PublicShare(suite, d.Commits, 0)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := submissionDigest(sub)
	if err != nil {
		t.Fatal(err)
	}
	forgedPart := suite.Point().Add(honest.Parts[0], t2)
	s0 := d.Shares[0].Share.V
	var forgedProof *DLEQProof
	for attempt := 0; attempt < 256; attempt++ {
		a := suite.Scalar().Pick(suite.RandomStream())
		A := suite.Point().Mul(a, nil)
		B := suite.Point().Mul(a, sub.Pairs[0].C1)
		e, err := dleqChallenge(suite, 0, 0, digest, sub.Pairs[0].C1, pubShare, forgedPart, A, B)
		if err != nil {
			t.Fatal(err)
		}
		eb, _ := e.MarshalBinary()
		if eb[0]&1 == 0 {
			z := suite.Scalar().Add(a, suite.Scalar().Mul(e, s0))
			forgedProof = &DLEQProof{A: A, B: B, Z: z}
			break
		}
	}
	if forgedProof == nil {
		t.Fatal("failed to grind even challenge for torsion PoC")
	}
	forgedShare := *honest
	forgedShare.Parts[0] = forgedPart
	forgedShare.DLEQ[0] = forgedProof
	if err := VerifySubmissionShareDLEQ(suite, sub, 0, pubShare, &forgedShare); err == nil {
		t.Fatal("VerifySubmissionShareDLEQ accepted order-2 torsion bypass")
	}

	// 4. Torsion-polluted A, B, or pubShare must also be rejected.
	badA := *honest
	pA := *honest.DLEQ[0]
	pA.A = suite.Point().Add(pA.A, t2)
	badA.DLEQ[0] = &pA
	if err := VerifySubmissionShareDLEQ(suite, sub, 0, pubShare, &badA); err == nil {
		t.Fatal("VerifySubmissionShareDLEQ accepted torsion-polluted A")
	}
	if err := VerifySubmissionShareDLEQ(suite, sub, 0, suite.Point().Add(pubShare, t2), honest); err == nil {
		t.Fatal("VerifySubmissionShareDLEQ accepted torsion-polluted pubShare")
	}
}
