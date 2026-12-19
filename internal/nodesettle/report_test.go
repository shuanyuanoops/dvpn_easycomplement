package nodesettle_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
)

var fixedTime = time.Unix(1765000000, 0).UTC()

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func hashOf(c byte) string { return strings.Repeat(string(c), 64) }

// validReport builds a signed, internally consistent report. role determines
// which endpoint the node is.
func validReport(t *testing.T, role string) (nodesettle.Report, ed25519.PrivateKey) {
	t.Helper()
	senderPub, _ := key(t)
	receiverPub, _ := key(t)
	node := hex.EncodeToString(senderPub)
	if role == nodesettle.RoleReceiver {
		node = hex.EncodeToString(receiverPub)
	}
	dir := nodesettle.DirectionForward
	r := nodesettle.Report{
		Version:         nodesettle.Version,
		Session:         "matrix",
		Client:          "client",
		Node:            node,
		Epoch:           1,
		Direction:       dir,
		Role:            role,
		VerifiedBytes:   600,
		VerifiedPackets: 6,
		LinkIDs:         []string{"matrix/0"},
		ReceiptHashes:   []string{hashOf('a'), hashOf('b')},
		Links: []nodesettle.Link{{
			LinkID:         "matrix/0",
			Sender:         hex.EncodeToString(senderPub),
			Receiver:       hex.EncodeToString(receiverPub),
			AcceptedBytes:  600,
			AcceptedFrames: 6,
			ReceiptHashes:  []string{hashOf('a'), hashOf('b')},
		}},
		CoverageBPS: 10000,
		GrantHash:   hashOf('c'),
		ClaimHash:   hashOf('d'),
		CreatedAt:   fixedTime.Format(time.RFC3339Nano),
	}
	_, auditor := key(t)
	if err := r.Sign(auditor); err != nil {
		t.Fatalf("sign valid report: %v", err)
	}
	return r, auditor
}

func TestSignVerifyAndHash(t *testing.T) {
	r, _ := validReport(t, nodesettle.RoleSender)
	if err := r.Verify(r.AuditorPub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	h1, err := r.Hash()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := r.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("hash=%q %q", h1, h2)
	}
	// Tampering with a signed field invalidates the signature even when the
	// structure remains valid.
	tampered := r
	tampered.Client = "other-client"
	if err := tampered.Verify(r.AuditorPub); err == nil {
		t.Fatal("tampered report verified")
	}
}

func TestReceiverRoleIsValid(t *testing.T) {
	r, _ := validReport(t, nodesettle.RoleReceiver)
	if err := r.Verify(r.AuditorPub); err != nil {
		t.Fatalf("receiver report verify: %v", err)
	}
}

func TestSignRejectsInconsistentReport(t *testing.T) {
	r, _ := validReport(t, nodesettle.RoleSender)
	_, auditor := key(t)
	r.Sig = nil
	r.CoverageBPS = 10001
	if err := r.Sign(auditor); err == nil {
		t.Fatal("signed an inconsistent report")
	}
}

func TestVerifyRejectsWrongPin(t *testing.T) {
	r, _ := validReport(t, nodesettle.RoleSender)
	otherPub, _ := key(t)
	if err := r.Verify(otherPub); err == nil {
		t.Fatal("verified under a different pin")
	}
}

func TestCheckConsistencyFailures(t *testing.T) {
	cases := []struct {
		name   string
		change func(*nodesettle.Report)
	}{
		{"version", func(r *nodesettle.Report) { r.Version = 2 }},
		{"session", func(r *nodesettle.Report) { r.Session = "" }},
		{"client", func(r *nodesettle.Report) { r.Client = "" }},
		{"node empty", func(r *nodesettle.Report) { r.Node = "" }},
		{"node not hex", func(r *nodesettle.Report) { r.Node = "not-hex" }},
		{"epoch", func(r *nodesettle.Report) { r.Epoch = 0 }},
		{"direction", func(r *nodesettle.Report) { r.Direction = "SIDEWAYS" }},
		{"role", func(r *nodesettle.Report) { r.Role = "middle" }},
		{"created_at", func(r *nodesettle.Report) { r.CreatedAt = "not-a-time" }},
		{"auditor pub", func(r *nodesettle.Report) { r.AuditorPub = r.AuditorPub[:16] }},
		{"grant hash", func(r *nodesettle.Report) { r.GrantHash = "zz" }},
		{"claim hash", func(r *nodesettle.Report) { r.ClaimHash = "zz" }},
		{"coverage bps", func(r *nodesettle.Report) { r.CoverageBPS = 10001 }},
		{"no links", func(r *nodesettle.Report) { r.Links = nil }},
		{"link id count", func(r *nodesettle.Report) { r.LinkIDs = append(r.LinkIDs, "matrix/1") }},
		{"no receipt hashes", func(r *nodesettle.Report) { r.ReceiptHashes = nil }},
		{"bad link id", func(r *nodesettle.Report) {
			r.Links[0].LinkID = "matrix/9"
			r.LinkIDs[0] = "matrix/9"
		}},
		{"node not sender", func(r *nodesettle.Report) { r.Node = r.Links[0].Receiver }},
		{"zero accepted bytes", func(r *nodesettle.Report) { r.Links[0].AcceptedBytes = 0 }},
		{"verified above accepted", func(r *nodesettle.Report) { r.VerifiedBytes = 601 }},
		{"zero verified", func(r *nodesettle.Report) { r.VerifiedBytes = 0 }},
		{"packets above accepted", func(r *nodesettle.Report) { r.VerifiedPackets = 7 }},
		{"link hashes unsorted", func(r *nodesettle.Report) {
			r.Links[0].ReceiptHashes = []string{hashOf('b'), hashOf('a')}
		}},
		{"top level hashes mismatch", func(r *nodesettle.Report) {
			r.ReceiptHashes = []string{hashOf('a')}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base, _ := validReport(t, nodesettle.RoleSender)
			// Deep-copy the slice fields the mutations touch.
			base.Links = append([]nodesettle.Link(nil), base.Links...)
			base.Links[0].ReceiptHashes = append([]string(nil), base.Links[0].ReceiptHashes...)
			base.LinkIDs = append([]string(nil), base.LinkIDs...)
			base.ReceiptHashes = append([]string(nil), base.ReceiptHashes...)
			tc.change(&base)
			if err := base.CheckConsistency(); err == nil {
				t.Fatalf("CheckConsistency accepted %+v", base)
			}
		})
	}
}

func TestReceiptHashIsDomainSeparatedAndStable(t *testing.T) {
	sender, _ := key(t)
	receiver, _ := key(t)
	batchID, err := linkmeter.MakeBatchID(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := linkmeter.BatchReceipt{
		Version:        linkmeter.BatchVersion,
		Tag:            []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Epoch:          1,
		BatchID:        batchID,
		Direction:      linkmeter.Forward,
		Session:        "matrix",
		FlowID:         "matrix",
		LinkID:         "matrix/0",
		Sender:         sender,
		Receiver:       receiver,
		FirstSeq:       1,
		LastSeq:        1,
		AcceptedFrames: 1,
		AcceptedBytes:  100,
		AcceptedBitmap: []byte{1},
		PayloadHash:    make([]byte, 32),
		CreatedAt:      fixedTime.UnixNano(),
	}
	h1, err := nodesettle.ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := nodesettle.ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("hash=%q %q", h1, h2)
	}
	r.AcceptedBytes = 101
	h3, err := nodesettle.ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	if h3 == h1 {
		t.Fatal("different receipts hash the same")
	}
}
