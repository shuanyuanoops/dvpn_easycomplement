package onioncircuit

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

// Regression test for Bug #1: restarting a relay process with an existing
// ReceiptWAL MUST hydrate historical dual-signed receipts on startup so
// SIGUSR1 / shutdown never overwrites receipts.json with an empty array.
func TestRelayRestartHydratesReceiptsFromWAL(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "receipts.wal.jsonl")
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	rp, rk, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)

	g, err := onionmeter.NewLinkGrant(1, strings.Repeat("aa", 16), onionmeter.DirectionForward, sp, rp, 9600, 3, now, now.Add(time.Minute), sk)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := onionmeter.NewReceiverMeterForGrant(g, 1200, rk)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := rm.RecordReceived(1200)
	if err != nil || r1 == nil || r1.CountersignSender(sk) != nil {
		t.Fatalf("r1 fixture failed: %v", err)
	}
	r2, err := rm.RecordReceived(1200)
	if err != nil || r2 == nil || r2.CountersignSender(sk) != nil {
		t.Fatalf("r2 fixture failed: %v", err)
	}

	wal, err := onionmeter.OpenReceiptWAL(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := wal.AppendBatch([]*onionmeter.LinkReceipt{r1, r2}); err != nil {
		t.Fatal(err)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a brand-new RelayNode started after a relay process restart.
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dkg, err := threshold.RunDKG(threshold.NewSuite(), 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewRelayNode("relay-restart-test", "127.0.0.1:0", priv.Bytes(), dkg.PublicView(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	node.Meter = &MeterConfig{
		ReceiptPriv:    sk,
		ReceiptWALPath: walPath,
	}
	node.InitReceiptWAL()

	got := node.Receipts()
	if len(got) != 1 || got[0].GrantHash != g.GrantHash || got[0].Seq != r2.Seq || got[0].CumBytes != 2400 {
		t.Fatalf("relay restart failed to hydrate latest WAL receipt: got=%+v", got)
	}

	// Ensure a stale lower-Seq receipt cannot regress the hydrated higher-Seq receipt.
	node.storeArchivedReceiptMemory(r1)
	gotAfter := node.Receipts()
	if len(gotAfter) != 1 || gotAfter[0].Seq != r2.Seq {
		t.Fatalf("stale receipt regressed hydrated WAL receipt: got=%+v", gotAfter)
	}
}

// Regression test for Bug #5 & Bug #4:
//  1. Unbacked / meter-dropped forward packets MUST NOT inflate FwdFrames/FwdBytes.
//  2. Out-of-vouchers AutoRenew failure MUST surface a clear diagnostic via LastRenewError().
func TestForwardStatsIgnoreMeterDropsAndOutOfVouchersReportsDiagnostic(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	svc, err := escrow.OpenService("", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const denom = 7200
	const price = 3
	ks, err := blindvoucher.GenerateIssuerKeySet(denom, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_ = svc.RegisterKeySet(ks)
	_, _ = svc.Deposit("eve", denom*5)
	vouchers := mintWalletEntries(t, svc, "eve", &ks.Public, 5, now) // exactly 5 -> 0 spares!

	d, dir, signer, relays := setupMeteredThreeHopNet(t, 12000, 1200, 2400)
	now = time.Now().UTC().Truncate(time.Second)
	for _, r := range relays {
		r.node.Meter.RequireEscrowBacked = true
		r.node.Meter.EscrowPub = svc.EscrowPub()
		r.node.Meter.EscrowRedeemer = &escrow.LocalRedeemer{Svc: svc}
		r.node.Meter.PricePerByte = price
		r.node.Meter.GrantTTL = 5 * time.Minute
	}

	suite := threshold.NewSuite()
	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{77, 78, 79},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 10*time.Minute, signer,
	)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := privroute.OpenRoute(cPriv, envs[0], suite, d.PublicView(), dir, now)
	if err != nil {
		t.Fatal(err)
	}

	var entryEnv *meteredRelayEnv
	for _, r := range relays {
		if bytes.Equal(r.xPub, bundle.Hops[0].Pub) {
			entryEnv = r
		}
	}

	// Part 1 (Bug #5): Send unbacked packets over a raw circuit -> Entry drops them
	// and MUST NOT count them in FwdFrames/FwdBytes.
	rawCC, err := DialOnionCircuit(dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = rawCC.SendPacket([]byte("unbacked-drop-check"))
	}
	time.Sleep(120 * time.Millisecond)
	_ = rawCC.Close()
	if dropped := entryEnv.node.Stats.GrantExhaustedDropped.Load(); dropped < 3 {
		t.Fatalf("want GrantExhaustedDropped >= 3, got %d", dropped)
	}
	if fwd := entryEnv.node.Stats.FwdFrames.Load(); fwd != 0 {
		t.Fatalf("Bug #5 regression: dropped packets inflated FwdFrames=%d (want 0)", fwd)
	}

	// Part 2 (Bug #4): Dial Scheme A with AutoRenew=true and 0 spare vouchers;
	// hitting Grant exhaustion MUST populate LastRenewError().
	envs2, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{88, 89, 90},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 10*time.Minute, signer,
	)
	if err != nil {
		t.Fatal(err)
	}
	bundle2, err := privroute.OpenRoute(cPriv, envs2[0], suite, d.PublicView(), dir, now)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle2.Hops[0].Addr), bundle2, DefaultCellSize, nil,
		&MeterConfig{
			RequireEscrowBacked: true,
			EscrowPub:           svc.EscrowPub(),
			Vouchers:            vouchers,
			AutoRenew:           true,
			MaxBytes:            2400,
			PricePerByte:        price,
			GrantTTL:            5 * time.Minute,
			WindowBytes:         12000,
			AckIntervalBytes:    1200,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	go func() {
		for {
			if _, rerr := cc.RecvPacket(); rerr != nil {
				return
			}
		}
	}()
	time.Sleep(30 * time.Millisecond)
	for i := 0; i < 2; i++ {
		if err := cc.SendPacket([]byte("grant-1-ok")); err != nil {
			t.Fatalf("frame %d failed: %v", i, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := cc.SendPacket([]byte("grant-exhausted-no-spares")); err == nil {
		t.Fatal("expected ErrGrantExhausted with 0 spare vouchers")
	}
	if diag := cc.LastRenewError(); diag == "" {
		t.Fatal("expected clear LastRenewError diagnostic when spare vouchers are exhausted")
	}
	if rem := cc.SpareVoucherCount(); rem != 0 {
		t.Fatalf("expected 0 spare vouchers, got %d", rem)
	}
}

func TestRelayWireObservationsProveCiphertextOpacity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	d, dir, signer, relays := setupMeteredThreeHopNet(t, 24000, 1200, 2400)
	suite := threshold.NewSuite()
	cPub, cPriv := genX25519Key(t)
	envs, _, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, d.PublicView(), dir,
		[][]byte{cPub}, [32]byte{11, 22, 33},
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4},
		now, 10*time.Minute, signer,
	)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := privroute.OpenRoute(cPriv, envs[0], suite, d.PublicView(), dir, now)
	if err != nil {
		t.Fatal(err)
	}

	var entryNode, middleNode, exitNode *RelayNode
	for _, r := range relays {
		switch {
		case bytes.Equal(r.xPub, bundle.Hops[0].Pub):
			entryNode = r.node
		case bytes.Equal(r.xPub, bundle.Hops[1].Pub):
			middleNode = r.node
		case bytes.Equal(r.xPub, bundle.Hops[2].Pub):
			exitNode = r.node
		}
	}

	gotExit := make(chan []byte, 2)
	exitNode.OnExitPacket = func(cid CircID, payload []byte) {
		gotExit <- append([]byte(nil), payload...)
		_ = exitNode.SendReverse(cid, []byte("REPLY-FROM-BOB-55555"), DefaultCellSize)
	}

	cc, err := DialOnionCircuitWithMeter(
		dialUDPFrame(t, bundle.Hops[0].Addr), bundle, DefaultCellSize, nil,
		&MeterConfig{
			MaxBytes:         24000,
			PricePerByte:     1,
			GrantTTL:         5 * time.Minute,
			WindowBytes:      12000,
			AckIntervalBytes: 1200,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	secretMsg := "SECRET-BOB-PLAINTEXT-987654321"
	if err := cc.SendPacket([]byte(secretMsg)); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-gotExit:
		if string(p) != secretMsg {
			t.Fatalf("exit got %q, want %q", string(p), secretMsg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for exit payload")
	}
	revCh := make(chan []byte, 1)
	go func() {
		if p, rerr := cc.RecvPacket(); rerr == nil {
			revCh <- p
		}
	}()
	select {
	case p := <-revCh:
		if string(p) != "REPLY-FROM-BOB-55555" {
			t.Fatalf("client rev got %q", string(p))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reverse packet")
	}

	for name, n := range map[string]*RelayNode{"entry": entryNode, "middle": middleNode} {
		obs := n.ObservedFrames()
		if len(obs) < 2 {
			t.Fatalf("%s expected >=2 observed frames (fwd+rev), got %d", name, len(obs))
		}
		for _, f := range obs {
			if f.WireBytes != DefaultCellSize {
				t.Fatalf("%s frame wire_bytes=%d want %d", name, f.WireBytes, DefaultCellSize)
			}
			if f.InCipherHex == "" || f.OutCipherHex == "" || f.InCipherHex == f.OutCipherHex {
				t.Fatalf("%s expected distinct in/out ciphertext hex: in=%q out=%q", name, f.InCipherHex, f.OutCipherHex)
			}
			if f.InCircID == "" || f.OutCircID == "" || f.InCircID == f.OutCircID {
				t.Fatalf("%s expected distinct per-hop CircIDs: in=%q out=%q", name, f.InCircID, f.OutCircID)
			}
			if f.EntropyBits < 6.8 {
				t.Fatalf("%s expected high ciphertext entropy >=6.8, got %.2f", name, f.EntropyBits)
			}
			if strings.Contains(f.ASCIIPreview, "SECRET") || strings.Contains(f.ASCIIPreview, "REPLY") {
				t.Fatalf("%s leaked plaintext into ASCIIPreview: %q", name, f.ASCIIPreview)
			}
			if f.ExitPlainPreview != "" {
				t.Fatalf("%s non-exit relay must never populate ExitPlainPreview: %q", name, f.ExitPlainPreview)
			}
		}
	}

	exitObs := exitNode.ObservedFrames()
	if len(exitObs) < 2 {
		t.Fatalf("exit expected >=2 observed frames, got %d", len(exitObs))
	}
	sawExitPlain := false
	for _, f := range exitObs {
		if !f.ExitBoundary {
			t.Fatalf("exit frame must mark ExitBoundary=true: %+v", f)
		}
		if f.EntropyBits < 6.8 {
			t.Fatalf("exit ciphertext frame expected high entropy >=6.8, got %.2f", f.EntropyBits)
		}
		if strings.Contains(f.ASCIIPreview, "SECRET") || strings.Contains(f.ASCIIPreview, "REPLY") {
			t.Fatalf("exit ciphertext ASCIIPreview leaked plaintext: %q", f.ASCIIPreview)
		}
		if strings.Contains(f.ExitPlainPreview, "SECRET") {
			sawExitPlain = true
		}
	}
	if !sawExitPlain {
		t.Fatalf("expected Exit to honestly populate ExitPlainPreview for non-E2EE payload, got %+v", exitObs)
	}
}
