package threshold

import (
	"crypto/sha256"
	"testing"
)

func TestCommitteeSigQuorumAndTamperRejection(t *testing.T) {
	suite := NewSuite()
	d := mustRunDKG(t)
	pubDKG := d.PublicView()

	sh0, err := NewASShareFromDKG(d, 0)
	if err != nil {
		t.Fatal(err)
	}
	sh1, err := NewASShareFromDKG(d, 1)
	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256([]byte("test-directory-payload"))

	// Disallowed domain must fail closed.
	if _, err := SignCommitteeDigest(suite, sh0, "arbitrary/domain", digest[:]); err == nil {
		t.Fatal("accepted unauthorized committee signing domain")
	}

	p0, err := SignCommitteeDigest(suite, sh0, CommitteeDomainDirectory, digest[:])
	if err != nil {
		t.Fatalf("SignCommitteeDigest AS 0: %v", err)
	}
	p1, err := SignCommitteeDigest(suite, sh1, CommitteeDomainDirectory, digest[:])
	if err != nil {
		t.Fatalf("SignCommitteeDigest AS 1: %v", err)
	}

	// Single signature fails 2-of-3 quorum.
	if _, err := AssembleCommitteeSig(suite, pubDKG, CommitteeDomainDirectory, digest[:], []CommitteePartialSig{*p0}); err == nil {
		t.Fatal("accepted 1-of-3 signature when threshold is 2")
	}
	// Duplicate signer index fails quorum.
	if _, err := AssembleCommitteeSig(suite, pubDKG, CommitteeDomainDirectory, digest[:], []CommitteePartialSig{*p0, *p0}); err == nil {
		t.Fatal("accepted duplicate signer index")
	}

	// Valid 2-of-3 quorum succeeds.
	cs, err := AssembleCommitteeSig(suite, pubDKG, CommitteeDomainDirectory, digest[:], []CommitteePartialSig{*p1, *p0})
	if err != nil {
		t.Fatalf("AssembleCommitteeSig: %v", err)
	}
	if err := cs.Verify(suite, pubDKG, CommitteeDomainDirectory, digest[:]); err != nil {
		t.Fatalf("Verify valid committee sig: %v", err)
	}

	// Cross-domain replay must fail.
	if err := cs.Verify(suite, pubDKG, CommitteeDomainHopTicket, digest[:]); err == nil {
		t.Fatal("accepted cross-domain committee signature replay")
	}

	// Different digest must fail.
	otherDigest := sha256.Sum256([]byte("tampered-payload"))
	if err := cs.Verify(suite, pubDKG, CommitteeDomainDirectory, otherDigest[:]); err == nil {
		t.Fatal("accepted committee signature for different digest")
	}

	// Cross-DKG replay must fail.
	d2 := mustRunDKG(t)
	if err := cs.Verify(suite, d2.PublicView(), CommitteeDomainDirectory, digest[:]); err == nil {
		t.Fatal("accepted committee signature from another DKG")
	}
}
