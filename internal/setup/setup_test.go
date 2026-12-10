package setup

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"testing"

	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/torpath"
)

type testView struct {
	client *Participant
	relays []*Participant
	m      *Matrix
	cf     matrix.ClientFile
	rf     []matrix.RelayFile
}

func buildTestView(t *testing.T) testView {
	t.Helper()
	client, err := New("c0", "client", "10.99.0.2", "10.99.0.2/24")
	if err != nil {
		t.Fatal(err)
	}
	relays := []*Participant{}
	for i, ip := range []string{"10.200.0.1:18101", "10.200.0.1:18102", "10.200.0.1:18103"} {
		r, err := New("r"+string(rune('a'+i)), "relay", ip, "10.99.0.1/24")
		if err != nil {
			t.Fatal(err)
		}
		relays = append(relays, r)
	}
	parts := append([]*Participant{client}, relays...)
	as, err := torpath.NewASNodes(3, 2)
	if err != nil {
		t.Fatal(err)
	}
	m, err := BuildMatrix(parts, as[:2])
	if err != nil {
		t.Fatal(err)
	}
	tuples, err := BuildTuples(parts, m)
	if err != nil {
		t.Fatal(err)
	}
	cv, err := Resolve(client, m, tuples)
	if err != nil {
		t.Fatal(err)
	}
	cf, ok := cv.(matrix.ClientFile)
	if !ok {
		t.Fatalf("client view type %T", cv)
	}
	var rfs []matrix.RelayFile
	for _, r := range relays {
		rv, err := Resolve(r, m, tuples)
		if err != nil {
			t.Fatal(err)
		}
		rf, ok := rv.(matrix.RelayFile)
		if !ok {
			t.Fatalf("relay view type %T", rv)
		}
		rfs = append(rfs, rf)
	}
	return testView{client: client, relays: relays, m: m, cf: cf, rf: rfs}
}

func TestPositionBasedRolesAndSingleLayerView(t *testing.T) {
	v := buildTestView(t)
	if v.cf.Entry == "" {
		t.Fatal("client has no entry address")
	}
	if len(v.cf.ExitPub) != 32 {
		t.Fatalf("client exit pub len=%d", len(v.cf.ExitPub))
	}
	if len(v.cf.ClientPriv) != 32 {
		t.Fatalf("client private len=%d", len(v.cf.ClientPriv))
	}

	var seen [3]bool
	exits := 0
	for _, rf := range v.rf {
		if rf.Position < 0 || rf.Position > 2 {
			t.Fatalf("bad position %d", rf.Position)
		}
		if seen[rf.Position] {
			t.Fatalf("position %d used twice", rf.Position)
		}
		seen[rf.Position] = true
		if rf.Listen == "" {
			t.Fatalf("position %d has no listen address", rf.Position)
		}
		if rf.IsExit() {
			exits++
			if len(rf.ExitPriv) != 32 {
				t.Fatalf("exit position lacks private key")
			}
			if rf.TUNIP == "" || rf.TUNName == "" {
				t.Fatalf("exit position lacks TUN config: %+v", rf)
			}
			if rf.Prev == "" {
				t.Fatalf("exit position lacks prev address")
			}
		} else {
			if len(rf.ExitPriv) != 0 {
				t.Fatalf("position %d carries exit private key", rf.Position)
			}
			if rf.Next == "" || rf.Prev == "" {
				t.Fatalf("forwarding position %d lacks next/prev: %+v", rf.Position, rf)
			}
		}
	}
	if !seen[0] || !seen[1] || !seen[2] || exits != 1 {
		t.Fatalf("positions=%v exits=%d", seen, exits)
	}

	// Fixed network role strings are no longer accepted as identities.
	if _, err := New("x", "entry", "127.0.0.1:1", ""); err == nil {
		t.Fatal("fixed role string accepted as kind")
	}
}

func TestPublishedMatrixHasNoIDsAndRoundTrips(t *testing.T) {
	v := buildTestView(t)
	b, err := json.Marshal(v.m)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(`"ID"`)) || bytes.Contains(b, []byte(`"id"`)) {
		t.Fatalf("matrix carries an id: %s", b)
	}
	var got Matrix
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Rows) != 1 {
		t.Fatalf("rows=%d", len(got.Rows))
	}
	parts := append([]*Participant{v.client}, v.relays...)
	tuples, err := BuildTuples(parts, &got)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(v.client, &got, tuples); err != nil {
		t.Fatal(err)
	}
}

func TestSingleLayerPayloadToExitOnly(t *testing.T) {
	v := buildTestView(t)
	var exit matrix.RelayFile
	for _, rf := range v.rf {
		if rf.IsExit() {
			exit = rf
		} else if len(rf.ExitPriv) != 0 {
			t.Fatalf("non-exit position %d can open payload", rf.Position)
		}
	}
	if !exit.IsExit() {
		t.Fatal("no exit position")
	}

	payload := []byte("single-layer payload to exit")
	sealed, err := handshake.Seal(v.cf.ExitPub, payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := handshake.Open(exit.ExitPriv, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("exit plaintext mismatch: %q", got)
	}

	// Entry/middle have no payload key, so they cannot peel the same cell.
	for _, rf := range v.rf {
		if rf.IsExit() {
			continue
		}
		if _, err := handshake.Open(rf.ExitPriv, sealed); err == nil {
			t.Fatalf("position %d unexpectedly opened payload", rf.Position)
		}
	}

	// Reply path: exit seals to the client's temporary public key, client
	// opens with the private key it already holds at runtime.
	ck, err := ecdh.X25519().NewPrivateKey(v.cf.ClientPriv)
	if err != nil {
		t.Fatal(err)
	}
	reply := []byte("reply from exit")
	sealedReply, err := handshake.Seal(ck.PublicKey().Bytes(), reply)
	if err != nil {
		t.Fatal(err)
	}
	got, err = handshake.Open(v.cf.ClientPriv, sealedReply)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, reply) {
		t.Fatalf("client reply mismatch: %q", got)
	}
}

func TestReceiptKeysInPublicMetadataAndRuntimeViews(t *testing.T) {
	v := buildTestView(t)

	// Every runtime view carries a receipt public key; the client also pins
	// the entry's key, and each relay pins its prev/next receipt keys.
	row := v.m.Rows[0]
	if len(v.cf.ReceiptPub) != 32 || len(v.cf.EntryReceiptPub) != 32 {
		t.Fatalf("client receipt pins: pub=%d entry=%d",
			len(v.cf.ReceiptPub), len(v.cf.EntryReceiptPub))
	}
	for _, rf := range v.rf {
		key, err := linkmeter.KeyFromSeed(rf.ReceiptPriv)
		if err != nil {
			t.Fatalf("relay position %d receipt seed: %v", rf.Position, err)
		}
		if !bytes.Equal(key.Pub, rf.ReceiptPub) {
			t.Fatalf("position %d receipt seed does not match its public key", rf.Position)
		}
		if len(rf.PrevReceiptPub) != 32 {
			t.Fatalf("position %d lacks prev receipt pub", rf.Position)
		}
		if rf.Position < 2 && len(rf.NextReceiptPub) != 32 {
			t.Fatalf("position %d lacks next receipt pub", rf.Position)
		}
		if rf.Position == 2 && len(rf.NextReceiptPub) != 0 {
			t.Fatalf("exit has a next receipt pub")
		}
	}

	// The published matrix carries the receipt public keys as public
	// metadata, visible without any private key.
	b, err := json.Marshal(v.m)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ReceiptPubs []struct {
			Pub        []byte `json:"pub"`
			ReceiptPub []byte `json:"receipt_pub"`
		} `json:"receipt_pubs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.ReceiptPubs) != 4 {
		t.Fatalf("matrix publishes %d receipt keys, want 4: %s", len(doc.ReceiptPubs), b)
	}
	got := map[string][]byte{}
	for _, e := range doc.ReceiptPubs {
		got[string(e.Pub)] = e.ReceiptPub
		if len(e.ReceiptPub) != 32 {
			t.Fatalf("receipt pub %x is %d bytes", e.Pub, len(e.ReceiptPub))
		}
	}
	if !bytes.Equal(v.cf.EntryReceiptPub, got[string(row.EntryPub)]) {
		t.Fatal("client did not pin the entry receipt key from public metadata")
	}
	for _, rf := range v.rf {
		var prevPub, nextPub []byte
		switch rf.Position {
		case 0:
			prevPub, nextPub = row.ClientPub, row.MiddlePub
		case 1:
			prevPub, nextPub = row.EntryPub, row.ExitPub
		case 2:
			prevPub = row.MiddlePub
		}
		if !bytes.Equal(rf.PrevReceiptPub, got[string(prevPub)]) {
			t.Fatalf("position %d prev receipt key does not come from the matrix", rf.Position)
		}
		if rf.Position < 2 && !bytes.Equal(rf.NextReceiptPub, got[string(nextPub)]) {
			t.Fatalf("position %d next receipt key does not come from the matrix", rf.Position)
		}
	}

	// The receipt key is not the X25519 payload key.
	for _, e := range doc.ReceiptPubs {
		if bytes.Equal(e.Pub, e.ReceiptPub) {
			t.Fatalf("receipt key equals X25519 key for %x", e.Pub)
		}
	}
}
