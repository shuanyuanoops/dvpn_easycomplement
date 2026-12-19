package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/torpath"
	"dvpn-sim/internal/vca"
)

func startEchoTLS(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				_, _ = c.Write(buf)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestDialGatewayPinPrecedence verifies -tls-pin authenticates the leaf and
// that a wrong pin fails even when -tls-insecure was requested.
func TestDialGatewayPinPrecedence(t *testing.T) {
	root, err := vca.InitRoot(t.TempDir())
	if err != nil {
		t.Fatalf("vca.InitRoot: %v", err)
	}
	leaf, err := vca.Issue(root, "dvpn.local")
	if err != nil {
		t.Fatalf("vca.Issue: %v", err)
	}
	tlsCert, err := leaf.TLSCertificate()
	if err != nil {
		t.Fatalf("leaf.TLSCertificate: %v", err)
	}
	addr := startEchoTLS(t, tlsCert)

	fp := leaf.Fingerprint()
	good := hex.EncodeToString(fp[:])
	c, err := dialGateway(addr, "dvpn.local", false, good, 64, nil)
	if err != nil {
		t.Fatalf("dialGateway with correct pin: %v", err)
	}
	c.Close()

	bad := fp
	bad[0] ^= 0xff
	// insecure=true is deliberately passed: the pin must still win.
	if _, err := dialGateway(addr, "dvpn.local", true, hex.EncodeToString(bad[:]), 64, nil); err == nil {
		t.Fatal("dialGateway accepted a wrong pin with -tls-insecure")
	}

	if _, err := dialGateway(addr, "dvpn.local", true, "not-a-pin", 64, nil); err == nil {
		t.Fatal("dialGateway accepted a malformed pin")
	}
}

func selectionPublic(pub byte, client bool, as string, stake uint64, maxPaths int) setup.Public {
	return setup.Public{
		Pub:    bytes.Repeat([]byte{pub}, 32),
		Client: client,
		RelayMeta: setup.RelayMeta{
			AS: as, Online: true, Stake: stake, MaxPaths: maxPaths,
		},
	}
}

func TestBuildConstrainedCoveringMatrixUsesEveryRelay(t *testing.T) {
	pubs := []setup.Public{
		selectionPublic(0xc1, true, "", 0, 0),
		selectionPublic(0xc2, true, "", 0, 0),
		selectionPublic(0xd1, false, "AS1", 1000, 4),
		selectionPublic(0xd2, false, "AS2", 1000, 4),
		selectionPublic(0xd3, false, "AS3", 1000, 4),
		selectionPublic(0xd4, false, "AS4", 1000, 4),
	}
	m, report, err := buildConstrainedCoveringMatrix(pubs, [32]byte{1, 2, 3}, torpath.SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 2,
	})
	if err != nil {
		t.Fatalf("buildConstrainedCoveringMatrix: %v", err)
	}
	if !matrixCoversPubs(m, pubs) {
		t.Fatal("matrix does not cover every decrypted pub")
	}
	if len(m.Rows) != 2 {
		t.Fatalf("rows=%d", len(m.Rows))
	}
	if report.Eligible != 4 || report.MinStake != 1000 || report.ReuseCap != 2 {
		t.Fatalf("report=%+v", report)
	}
	asByPub := map[string]string{}
	for _, p := range pubs {
		if !p.Client {
			asByPub[string(p.Pub)] = p.AS
		}
	}
	for ri, row := range m.Rows {
		seenPub := map[string]bool{}
		seenAS := map[string]bool{}
		for _, pub := range [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub} {
			if seenPub[string(pub)] {
				t.Fatalf("row %d repeats relay pub %x", ri, pub)
			}
			seenPub[string(pub)] = true
			as := asByPub[string(pub)]
			if as == "" {
				t.Fatalf("row %d uses an unknown relay %x", ri, pub)
			}
			if seenAS[as] {
				t.Fatalf("row %d repeats AS %s", ri, as)
			}
			seenAS[as] = true
		}
	}
	if len(m.Relays) != 4 || !bytes.Contains(mustJSON(t, m), []byte(`"relay_metadata"`)) {
		t.Fatalf("matrix evidence missing relay metadata")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLookupRelayMetaFromPubFile(t *testing.T) {
	dir := t.TempDir()
	meta := setup.Public{
		Pub: bytes.Repeat([]byte{0xe1}, 32),
		RelayMeta: setup.RelayMeta{
			AS: "AS9", Online: true, Stake: 1234, MaxPaths: 7, MaxBytes: 1 << 20, Price: 3,
		},
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pub-relay-x.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := lookupRelayMeta(meta.Pub, dir, "")
	if err != nil {
		t.Fatalf("lookupRelayMeta: %v", err)
	}
	if got.AS != "AS9" || got.Stake != 1234 || got.MaxPaths != 7 || got.MaxBytes != 1<<20 || got.Price != 3 {
		t.Fatalf("metadata mismatch: %+v", got)
	}
	if _, err := lookupRelayMeta(bytes.Repeat([]byte{0xe2}, 32), dir, ""); err == nil {
		t.Fatal("lookupRelayMeta accepted a missing metadata record")
	}
}

func TestRelayMetaRecordBindsPublicKey(t *testing.T) {
	p, err := setup.New("relay-meta-test", "relay", "127.0.0.1:18199", "")
	if err != nil {
		t.Fatal(err)
	}
	p.Meta = setup.RelayMeta{AS: "AS3", Online: true, Stake: 2000, MaxPaths: 3}
	b, err := relayMetaRecord(p)
	if err != nil {
		t.Fatal(err)
	}
	var got setup.Public
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Pub, p.Pub()) {
		t.Fatalf("metadata record does not bind the relay pub: got %x want %x", got.Pub, p.Pub())
	}
	if got.AS != "AS3" || got.Stake != 2000 || got.MaxPaths != 3 || !got.Online {
		t.Fatalf("metadata record lost fields: %+v", got)
	}
}

func TestBuildConstrainedMatrixAllowsUnusedAndFilteredRelays(t *testing.T) {
	// 1 client (3 relay slots) with 5 relays, including 1 low-stake relay:
	// the matrix is a per-client assignment over the eligible pool, so unused
	// and filtered-out relays must NOT cause publish to fail.
	pubs := []setup.Public{
		selectionPublic(0xc1, true, "", 0, 0),
		selectionPublic(0xd1, false, "AS1", 1000, 4),
		selectionPublic(0xd2, false, "AS2", 1000, 4),
		selectionPublic(0xd3, false, "AS3", 1000, 4),
		selectionPublic(0xd4, false, "AS4", 1000, 4),
		selectionPublic(0xd5, false, "AS5", 100, 4), // below MinStake
	}
	m, report, err := buildConstrainedCoveringMatrix(pubs, [32]byte{4, 5, 6}, torpath.SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 2,
	})
	if err != nil {
		t.Fatalf("buildConstrainedCoveringMatrix failed on subset/filtered pool: %v", err)
	}
	if len(m.Rows) != 1 {
		t.Fatalf("rows=%d, want 1", len(m.Rows))
	}
	if report.Eligible != 4 || report.LowStake != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	lowStakePub := bytes.Repeat([]byte{0xd5}, 32)
	row := m.Rows[0]
	for _, p := range [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub} {
		if bytes.Equal(p, lowStakePub) {
			t.Fatal("low-stake filtered relay appeared in matrix")
		}
	}
}
