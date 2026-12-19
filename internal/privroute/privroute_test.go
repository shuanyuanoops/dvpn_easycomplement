package privroute

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

func genX25519(t *testing.T) (pub, priv []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes(), k.Bytes()
}

func testCommittee(t *testing.T) (*threshold.DKGResult, *LocalCommitteeSigner) {
	t.Helper()
	suite := threshold.NewSuite()
	d, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	sh0, err := threshold.NewASShareFromDKG(d, 0)
	if err != nil {
		t.Fatal(err)
	}
	sh1, err := threshold.NewASShareFromDKG(d, 1)
	if err != nil {
		t.Fatal(err)
	}
	return d, &LocalCommitteeSigner{
		Suite:  suite,
		PubDKG: d.PublicView(),
		Shares: []*threshold.ASShare{sh0, sh1},
	}
}

func testRelays(t *testing.T) []RelayDescriptor {
	t.Helper()
	specs := []struct {
		addr, as, op, tier string
		stake              uint64
		status             string
	}{
		{"10.200.0.1:18101", "AS1", "op-1", "standard", 2000, torpath.StatusNormal},
		{"10.200.0.1:18102", "AS2", "op-2", "standard", 2000, torpath.StatusNormal},
		{"10.200.0.1:18103", "AS3", "op-3", "high_assurance", 3000, torpath.StatusNormal},
		{"10.200.0.1:18104", "AS4", "op-4", "standard", 2000, torpath.StatusNormal},
		{"10.200.0.1:18105", "AS5", "op-bad", "standard", 2000, torpath.StatusRestricted},
	}
	out := make([]RelayDescriptor, 0, len(specs))
	for _, sp := range specs {
		pub, _ := genX25519(t)
		rcpt, _ := genX25519(t)
		out = append(out, RelayDescriptor{
			Pub:        pub,
			ReceiptPub: rcpt,
			Addr:       sp.addr,
			AS:         sp.as,
			OperatorID: sp.op,
			Tier:       sp.tier,
			Stake:      sp.stake,
			MaxPaths:   4,
			Status:     sp.status,
		})
	}
	return out
}

func TestSignedDirectoryAndPrivateRouteIsolation(t *testing.T) {
	suite := threshold.NewSuite()
	d, signer := testCommittee(t)
	pubDKG := d.PublicView()
	now := time.Now().UTC().Truncate(time.Second)

	relays := testRelays(t)
	badRelayPub := relays[4].Pub

	// 1. SignRelayDirectory excludes RESTRICTED relay and signs 2-of-3.
	dir, excluded, err := SignRelayDirectory(context.Background(), suite, pubDKG, 1, relays, nil, now, 10*time.Minute, signer)
	if err != nil {
		t.Fatalf("SignRelayDirectory: %v", err)
	}
	if len(excluded) != 1 || len(dir.Relays) != 4 {
		t.Fatalf("excluded=%v admitted=%d, want 1 excluded and 4 admitted", excluded, len(dir.Relays))
	}
	if _, ok := dir.Lookup(badRelayPub); ok {
		t.Fatal("RESTRICTED relay appeared in signed directory")
	}
	if err := dir.Verify(suite, pubDKG, now.Add(time.Minute)); err != nil {
		t.Fatalf("Verify valid directory: %v", err)
	}
	// Expired directory rejected.
	if err := dir.Verify(suite, pubDKG, now.Add(11*time.Minute)); err == nil {
		t.Fatal("Verify accepted expired directory")
	}
	// Tampered directory rejected.
	tamperedDir := *dir
	tamperedDir.Relays = append([]RelayDescriptor(nil), dir.Relays...)
	tamperedDir.Relays[0].Addr = "10.99.99.99:9999"
	if err := tamperedDir.Verify(suite, pubDKG, now); err == nil {
		t.Fatal("Verify accepted tampered directory")
	}

	// 2. Assign private routes to 2 anonymous clients.
	cPub1, cPriv1 := genX25519(t)
	cPub2, cPriv2 := genX25519(t)
	envs, report, err := AssignPrivateRoutes(
		context.Background(), suite, pubDKG, dir,
		[][]byte{cPub1, cPub2}, [32]byte{7, 8, 9},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 5*time.Minute, signer,
	)
	if err != nil {
		t.Fatalf("AssignPrivateRoutes: %v", err)
	}
	if len(envs) != 2 || report.Eligible != 4 {
		t.Fatalf("envs=%d eligible=%d", len(envs), report.Eligible)
	}

	// 3. Public envelope MUST NOT expose ClientPub or any relay pub in plaintext.
	envRaw, err := json.Marshal(envs[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{cPub1, cPub2} {
		if bytes.Contains(envRaw, []byte(hex.EncodeToString(secret))) ||
			bytes.Contains(envRaw, []byte(base64.StdEncoding.EncodeToString(secret))) {
			t.Fatal("encrypted route envelope leaked raw ClientPub")
		}
	}
	for _, r := range dir.Relays {
		if bytes.Contains(envRaw, []byte(hex.EncodeToString(r.Pub))) ||
			bytes.Contains(envRaw, []byte(base64.StdEncoding.EncodeToString(r.Pub))) {
			t.Fatal("encrypted route envelope leaked relay pub in plaintext")
		}
	}

	// Find client 1's envelope by blinded LookupTag.
	tag1, err := LookupTag(dir.DKGHash, dir.Epoch, cPub1)
	if err != nil {
		t.Fatal(err)
	}
	var env1 *EncryptedRouteEnvelope
	for _, e := range envs {
		if e.LookupTag == tag1 {
			env1 = e
			break
		}
	}
	if env1 == nil {
		t.Fatal("could not locate client 1 envelope by blinded lookup_tag")
	}

	// Wrong client cannot open client 1's envelope.
	if _, err := OpenRoute(cPriv2, env1, suite, pubDKG, dir, now); err == nil {
		t.Fatal("wrong client opened client 1's route envelope")
	}
	// AAD tampering rejected.
	badEnv := *env1
	badEnv.Epoch = 99
	if _, err := OpenRoute(cPriv1, &badEnv, suite, pubDKG, dir, now); err == nil {
		t.Fatal("OpenRoute accepted tampered envelope header")
	}

	// Client 1 opens and verifies its route bundle.
	bundle, err := OpenRoute(cPriv1, env1, suite, pubDKG, dir, now)
	if err != nil {
		t.Fatalf("OpenRoute client 1: %v", err)
	}

	// 4. Strict hop-isolation & unlinkability assertions on raw Ticket JSON!
	t0Raw, _ := json.Marshal(bundle.Tickets[0])
	t1Raw, _ := json.Marshal(bundle.Tickets[1])
	t2Raw, _ := json.Marshal(bundle.Tickets[2])
	containsKey := func(raw, key []byte) bool {
		return bytes.Contains(raw, []byte(hex.EncodeToString(key))) ||
			bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(key)))
	}
	// ClientPub must not appear in ANY ticket.
	for i, raw := range [][]byte{t0Raw, t1Raw, t2Raw} {
		if containsKey(raw, cPub1) {
			t.Fatalf("ticket[%d] leaked ClientPub", i)
		}
	}
	// Entry ticket must NOT mention Exit.
	if containsKey(t0Raw, bundle.Hops[2].Pub) {
		t.Fatal("Entry ticket[0] leaked ExitPub")
	}
	// Middle ticket must NOT mention Entry.
	if containsKey(t1Raw, bundle.Hops[0].Pub) {
		t.Fatal("Middle ticket[1] leaked EntryPub")
	}
	// Exit ticket must NOT mention Entry or Middle.
	if containsKey(t2Raw, bundle.Hops[0].Pub) || containsKey(t2Raw, bundle.Hops[1].Pub) {
		t.Fatal("Exit ticket[2] leaked EntryPub or MiddlePub")
	}
	// Hop tokens must be pairwise distinct.
	if bytes.Equal(bundle.Tickets[0].Token, bundle.Tickets[1].Token) ||
		bytes.Equal(bundle.Tickets[0].Token, bundle.Tickets[2].Token) ||
		bytes.Equal(bundle.Tickets[1].Token, bundle.Tickets[2].Token) {
		t.Fatal("hop tokens are not pairwise distinct")
	}

	// 5. Each relay verifies ONLY its own ticket and rejects replays & wrong-relay tickets.
	guards := [3]*TicketReplayGuard{NewTicketReplayGuard(), NewTicketReplayGuard(), NewTicketReplayGuard()}
	for i := 0; i < 3; i++ {
		tk := bundle.Tickets[i]
		if err := tk.Verify(suite, pubDKG, bundle.Hops[i].Pub, now); err != nil {
			t.Fatalf("relay hop %d Verify failed: %v", i, err)
		}
		if err := tk.Verify(suite, pubDKG, bundle.Hops[(i+1)%3].Pub, now); err == nil {
			t.Fatalf("relay accepted ticket addressed to a different relay at hop %d", i)
		}
		if err := guards[i].Accept(tk, now); err != nil {
			t.Fatalf("relay hop %d Accept first use: %v", i, err)
		}
		if err := guards[i].Accept(tk, now); err == nil {
			t.Fatalf("relay hop %d accepted replayed ticket", i)
		}
	}
}

func TestPersistentTicketReplayGuardSurvivesRestart(t *testing.T) {
	suite := threshold.NewSuite()
	d, signer := testCommittee(t)
	pubDKG := d.PublicView()
	now := time.Now().UTC().Truncate(time.Second)

	relays := testRelays(t)
	dir, _, err := SignRelayDirectory(context.Background(), suite, pubDKG, 1, relays, nil, now, 10*time.Minute, signer)
	if err != nil {
		t.Fatal(err)
	}
	cPub, cPriv := genX25519(t)
	envs, _, err := AssignPrivateRoutes(
		context.Background(), suite, pubDKG, dir,
		[][]byte{cPub}, [32]byte{9, 8, 7},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 5*time.Minute, signer,
	)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := OpenRoute(cPriv, envs[0], suite, pubDKG, dir, now)
	if err != nil {
		t.Fatal(err)
	}

	path := t.TempDir() + "/replay-guard.jsonl"
	g1, err := NewPersistentTicketReplayGuard(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := g1.Accept(bundle.Tickets[0], now); err != nil {
		t.Fatalf("first Accept: %v", err)
	}

	// Simulate relay restart by creating a new guard from the same file.
	g2, err := NewPersistentTicketReplayGuard(path, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := g2.Accept(bundle.Tickets[0], now.Add(time.Minute)); err == nil {
		t.Fatal("restarted replay guard accepted previously used unexpired ticket")
	}
}
