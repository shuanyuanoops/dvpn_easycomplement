package setup

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"testing"

	"dvpn-sim/internal/frame"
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

// Every runtime view carries only the X25519 public keys needed to derive the
// MAC keys of its own adjacent links: the client pins the entry key and each
// relay pins its prev/next neighbor. No global link-key registry is involved;
// the keys are the ones already published in the matrix row.
func TestRuntimeViewsCarryPerLinkMACPublicKeys(t *testing.T) {
	v := buildTestView(t)
	row := v.m.Rows[0]
	if !bytes.Equal(v.cf.EntryPub, row.EntryPub) {
		t.Fatalf("client entry link pub %x != row entry pub %x", v.cf.EntryPub, row.EntryPub)
	}
	if len(v.cf.ClientPriv) != 32 {
		t.Fatalf("client link private key len=%d", len(v.cf.ClientPriv))
	}
	for _, rf := range v.rf {
		if len(rf.LinkPriv) != 32 || len(rf.LinkPub) != 32 {
			t.Fatalf("position %d link keypair: priv=%d pub=%d", rf.Position, len(rf.LinkPriv), len(rf.LinkPub))
		}
		k, err := ecdh.X25519().NewPrivateKey(rf.LinkPriv)
		if err != nil {
			t.Fatalf("position %d link_priv: %v", rf.Position, err)
		}
		if !bytes.Equal(k.PublicKey().Bytes(), rf.LinkPub) {
			t.Fatalf("position %d link_pub does not match link_priv", rf.Position)
		}
		var prevPub, nextPub []byte
		switch rf.Position {
		case 0:
			prevPub, nextPub = row.ClientPub, row.MiddlePub
		case 1:
			prevPub, nextPub = row.EntryPub, row.ExitPub
		case 2:
			prevPub = row.MiddlePub
		}
		if !bytes.Equal(rf.PrevPub, prevPub) {
			t.Fatalf("position %d prev_pub %x, want %x", rf.Position, rf.PrevPub, prevPub)
		}
		if rf.Position < 2 && !bytes.Equal(rf.NextPub, nextPub) {
			t.Fatalf("position %d next_pub %x, want %x", rf.Position, rf.NextPub, nextPub)
		}
		if rf.Position == 2 && len(rf.NextPub) != 0 {
			t.Fatal("exit view carries a downstream link public key")
		}
	}
}

// The resolved client and relay views must derive the same key on each end of
// every directed link, using only the neighbor X25519 public keys in the view.
// This is the property that lets each hop verify and re-MAC without a shared
// global registry.
func TestRuntimeViewsDeriveMatchingPerLinkKeys(t *testing.T) {
	v := buildTestView(t)
	relays := map[int]matrix.RelayFile{}
	for _, rf := range v.rf {
		relays[rf.Position] = rf
	}
	ctx := func(position int, dir frame.Direction) frame.Context {
		return frame.Context{Session: "matrix", Epoch: 1, Position: position, Direction: dir}
	}
	derive := func(priv, pub []byte, c frame.Context) []byte {
		t.Helper()
		k, err := frame.DeriveKey(priv, pub, c)
		if err != nil {
			t.Fatalf("derive %s: %v", c.LinkID(), err)
		}
		return k
	}
	clientFwd := derive(v.cf.ClientPriv, v.cf.EntryPub, ctx(0, frame.Forward))
	clientRev := derive(v.cf.ClientPriv, v.cf.EntryPub, ctx(0, frame.Reverse))
	pos0 := relays[0]
	pos1 := relays[1]
	exit := relays[2]
	pos0FwdIn := derive(pos0.LinkPriv, pos0.PrevPub, ctx(0, frame.Forward))
	pos0RevOut := derive(pos0.LinkPriv, pos0.PrevPub, ctx(0, frame.Reverse))
	pos0FwdOut := derive(pos0.LinkPriv, pos0.NextPub, ctx(1, frame.Forward))
	pos0RevIn := derive(pos0.LinkPriv, pos0.NextPub, ctx(1, frame.Reverse))
	pos1FwdIn := derive(pos1.LinkPriv, pos1.PrevPub, ctx(1, frame.Forward))
	pos1RevOut := derive(pos1.LinkPriv, pos1.PrevPub, ctx(1, frame.Reverse))
	pos1FwdOut := derive(pos1.LinkPriv, pos1.NextPub, ctx(2, frame.Forward))
	pos1RevIn := derive(pos1.LinkPriv, pos1.NextPub, ctx(2, frame.Reverse))
	exitFwdIn := derive(exit.LinkPriv, exit.PrevPub, ctx(2, frame.Forward))
	exitRevOut := derive(exit.LinkPriv, exit.PrevPub, ctx(2, frame.Reverse))

	pairs := []struct {
		name string
		a, b []byte
	}{
		{"L0 forward", clientFwd, pos0FwdIn},
		{"L0 reverse", clientRev, pos0RevOut},
		{"L1 forward", pos0FwdOut, pos1FwdIn},
		{"L1 reverse", pos0RevIn, pos1RevOut},
		{"L2 forward", pos1FwdOut, exitFwdIn},
		{"L2 reverse", pos1RevIn, exitRevOut},
	}
	for _, p := range pairs {
		if !bytes.Equal(p.a, p.b) {
			t.Fatalf("%s: endpoints derived different keys", p.name)
		}
	}
	// Every directed link must have a distinct key.
	seen := map[string]string{}
	for _, p := range pairs {
		key := string(p.a)
		if prev, ok := seen[key]; ok {
			t.Fatalf("%s and %s derived the same key", prev, p.name)
		}
		seen[key] = p.name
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
	if !bytes.Equal(v.cf.ExitReceiptPub, got[string(row.ExitPub)]) {
		t.Fatal("client did not pin the exit receipt key (canonical exit node id) from public metadata")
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

func relayPublic(pub byte, as string, stake uint64, maxPaths int) Public {
	return Public{
		Pub: bytes.Repeat([]byte{pub}, 32),
		RelayMeta: RelayMeta{
			AS: as, Online: true, Stake: stake, MaxPaths: maxPaths,
		},
	}
}

func clientPublic(pub byte) Public {
	return Public{Pub: bytes.Repeat([]byte{pub}, 32), Client: true}
}

func TestPublicRelayMetadataJSONRoundTrip(t *testing.T) {
	in := relayPublic(0xa1, "AS7", 1234, 5)
	in.MaxBytes = 4096
	in.Price = 9
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	// The metadata must be plaintext at the top level, next to the pub, not
	// nested or encrypted.
	for _, want := range []string{`"as":"AS7"`, `"online":true`, `"stake":1234`, `"max_paths":5`, `"max_bytes":4096`, `"price":9`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Fatalf("public metadata JSON %s lacks %s", b, want)
		}
	}
	var out Public
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.AS != in.AS || out.Online != in.Online || out.Stake != in.Stake ||
		out.MaxPaths != in.MaxPaths || out.MaxBytes != in.MaxBytes || out.Price != in.Price {
		t.Fatalf("metadata round trip: got %+v want %+v", out, in)
	}
	if !out.RelayInfo().Eligible(1000) {
		t.Fatal("round-tripped relay metadata is not eligible")
	}
}

func TestBuildMatrixConstrainedFiltersAndPublishesEvidence(t *testing.T) {
	offline := relayPublic(0xb1, "AS4", 1000, 4)
	offline.Online = false
	lowStake := relayPublic(0xb2, "AS5", 10, 4)
	pubs := []Public{
		clientPublic(0xc1),
		relayPublic(0xd1, "AS1", 1000, 4),
		relayPublic(0xd2, "AS2", 1000, 4),
		relayPublic(0xd3, "AS3", 1000, 4),
		offline,
		lowStake,
	}
	m, report, err := BuildMatrixConstrained(pubs, [32]byte{1, 2, 3}, torpath.SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 1,
	})
	if err != nil {
		t.Fatalf("BuildMatrixConstrained: %v", err)
	}
	if report.Offline != 1 || report.LowStake != 1 || report.Eligible != 3 {
		t.Fatalf("report=%+v", report)
	}
	if len(m.Rows) != 1 {
		t.Fatalf("rows=%d", len(m.Rows))
	}
	row := m.Rows[0]
	allowed := map[string]string{
		string(pubs[1].Pub): "AS1",
		string(pubs[2].Pub): "AS2",
		string(pubs[3].Pub): "AS3",
	}
	seenAS := map[string]bool{}
	for _, pub := range [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub} {
		as, ok := allowed[string(pub)]
		if !ok {
			t.Fatalf("ineligible relay %x selected", pub)
		}
		if seenAS[as] {
			t.Fatalf("AS %s repeated", as)
		}
		seenAS[as] = true
	}
	if len(m.Relays) != 5 {
		t.Fatalf("matrix evidence keeps %d relay records, want all 5 candidates", len(m.Relays))
	}

	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"relay_metadata"`)) || !bytes.Contains(b, []byte(`"relay_selection"`)) {
		t.Fatalf("published matrix lacks selection evidence: %s", b)
	}
	var got Matrix
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Relays) != 5 {
		t.Fatalf("unmarshalled matrix has %d relay records", len(got.Relays))
	}
	if got.Selection == nil || got.Selection.ReuseCap != 1 || got.Selection.Eligible != 3 {
		t.Fatalf("unmarshalled selection evidence: %+v", got.Selection)
	}
	foundOnline := false
	for _, r := range got.Relays {
		if !r.Client && r.AS == "AS4" && !r.Online {
			foundOnline = true
		}
	}
	if !foundOnline {
		t.Fatal("matrix evidence lost the offline relay flag")
	}
}

func TestBuildMatrixConstrainedInsufficientCandidates(t *testing.T) {
	pubs := []Public{
		clientPublic(0xe1),
		relayPublic(0xe2, "AS1", 1000, 4),
		relayPublic(0xe3, "AS2", 1000, 4),
	}
	if _, _, err := BuildMatrixConstrained(pubs, [32]byte{1}, torpath.SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 2,
	}); err == nil {
		t.Fatal("BuildMatrixConstrained accepted only two eligible relays")
	}
}
