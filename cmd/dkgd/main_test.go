package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/threshold"

	pedersen "go.dedis.ch/kyber/v4/share/dkg/pedersen"
	"go.dedis.ch/kyber/v4/sign/schnorr"
)

const testTimeout = 30 * time.Second

// testAS is one real dkgd process served by httptest. Each has its own
// Ed25519 identity, its own data directory and its own server state: no DKG
// state is shared in-process between nodes.
type testAS struct {
	index   uint32
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	dir     string
	server  *dkgServer
	httpSrv *httptest.Server
}

func (a *testAS) client() *threshold.NetDKGNodeClient {
	return threshold.NewNetDKGNodeClient(a.httpSrv.URL, &http.Client{Timeout: 5 * time.Second})
}

func newTestCluster(t *testing.T, n int) []*testAS {
	t.Helper()
	out := make([]*testAS, 0, n)
	for i := 0; i < n; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		srv := newDKGServer(uint32(i), pub, priv, dir)
		ts := httptest.NewServer(srv.handler())
		t.Cleanup(ts.Close)
		out = append(out, &testAS{
			index:   uint32(i),
			pub:     pub,
			priv:    priv,
			dir:     dir,
			server:  srv,
			httpSrv: ts,
		})
	}
	return out
}

func testManifest(t *testing.T, nodes []*testAS, th uint32) *threshold.NetDKGManifest {
	t.Helper()
	session := make([]byte, 32)
	if _, err := rand.Read(session); err != nil {
		t.Fatal(err)
	}
	m := &threshold.NetDKGManifest{
		Format:    threshold.NetDKGManifestFormat,
		SessionID: hex.EncodeToString(session),
		Threshold: th,
	}
	for _, n := range nodes {
		m.Nodes = append(m.Nodes, threshold.NetDKGNode{
			Index:    n.index,
			Identity: hex.EncodeToString(n.pub),
			Longterm: hex.EncodeToString(n.server.longtermPub),
			URL:      n.httpSrv.URL,
		})
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

// assertNoPrivateKeys walks decoded JSON and fails if any key could carry a
// private share. This is the "public output contains no share" assertion.
func assertNoPrivateKeys(t *testing.T, raw []byte, where string) {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: decode JSON: %v", where, err)
	}
	var walk func(node any, path string)
	walk = func(node any, path string) {
		switch x := node.(type) {
		case map[string]any:
			for k, v := range x {
				lower := strings.ToLower(k)
				switch lower {
				case "share", "shares", "private_share", "secret", "v":
					t.Fatalf("%s: public output contains private field %q at %s", where, k, path)
				}
				walk(v, path+"/"+k)
			}
		case []any:
			for i, v := range x {
				walk(v, fmt.Sprintf("%s/%d", path, i))
			}
		}
	}
	walk(v, "")
}

// secondDealEnvelope builds a second, genuinely valid deal bundle for the
// same session and dealer, signed for recipient. It is not a byte replay; it
// exercises the per-dealer duplicate check.
func secondDealEnvelope(t *testing.T, m *threshold.NetDKGManifest, a *testAS, recipient uint32) *threshold.NetDKGEnvelope {
	t.Helper()
	suite := threshold.NewSuite()
	kyberNodes, err := m.KyberNodes(suite)
	if err != nil {
		t.Fatal(err)
	}
	longterm, _, err := threshold.KyberLongtermKeyFromPrivateKey(suite, a.priv)
	if err != nil {
		t.Fatal(err)
	}
	session, err := m.SessionBytes()
	if err != nil {
		t.Fatal(err)
	}
	gen, err := pedersen.NewDistKeyHandler(&pedersen.Config{
		Suite:     suite,
		Longterm:  longterm,
		NewNodes:  kyberNodes,
		Threshold: m.Threshold,
		Nonce:     session,
		Auth:      schnorr.NewScheme(suite),
		FastSync:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	deal, err := gen.Deals()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := threshold.MarshalDealBundle(deal)
	if err != nil {
		t.Fatal(err)
	}
	env, err := threshold.SignNetDKGEnvelope(m, threshold.NetDKGKindDeal, a.index, recipient, a.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestThreeNodeNetworkDKG(t *testing.T) {
	nodes := newTestCluster(t, 3)
	m := testManifest(t, nodes, 2)

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	report, err := threshold.RunNetDKG(ctx, m, nil)
	if err != nil {
		t.Fatalf("RunNetDKG: %v", err)
	}
	if len(report.Finalized) != 3 {
		t.Fatalf("finalized=%v, want all 3 nodes", report.Finalized)
	}
	if len(report.Offline) != 0 {
		t.Fatalf("offline=%v, want none", report.Offline)
	}
	tr := report.Transcript
	if tr == nil {
		t.Fatal("nil transcript")
	}
	if err := tr.Validate(); err != nil {
		t.Fatalf("transcript: %v", err)
	}
	if tr.Threshold != 2 || len(tr.Commits) != 2 {
		t.Fatalf("transcript threshold=%d commits=%d, want 2/2", tr.Threshold, len(tr.Commits))
	}
	if len(tr.Nodes) != 3 || len(tr.Qual) != 3 {
		t.Fatalf("transcript nodes=%d qual=%v, want 3 configured and 3 qualified", len(tr.Nodes), tr.Qual)
	}
	if !strings.EqualFold(report.TranscriptHash, mustHash(t, tr)) {
		t.Fatalf("report transcript hash mismatch")
	}
	// Public transcript and HTTP result must not contain a private share.
	trRaw, err := json.Marshal(tr)
	if err != nil {
		t.Fatal(err)
	}
	assertNoPrivateKeys(t, trRaw, "transcript")
	resultRaw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	assertNoPrivateKeys(t, resultRaw, "report")

	suite := threshold.NewSuite()
	commits, err := tr.CommitsPoints()
	if err != nil {
		t.Fatal(err)
	}
	scalars := make(map[uint32][]byte)
	for _, a := range nodes {
		sessionDir := filepath.Join(a.dir, m.SessionID)
		sharePath := filepath.Join(sessionDir, fmt.Sprintf("as%d-share.json", a.index))
		transcriptPath := filepath.Join(sessionDir, "transcript.json")

		info, err := os.Stat(sharePath)
		if err != nil {
			t.Fatalf("AS %d share file: %v", a.index, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("AS %d share file mode %o, want 0600", a.index, perm)
		}
		transcriptInfo, err := os.Stat(transcriptPath)
		if err != nil {
			t.Fatalf("AS %d transcript: %v", a.index, err)
		}
		if perm := transcriptInfo.Mode().Perm(); perm != 0o644 {
			t.Fatalf("AS %d transcript mode %o, want 0644", a.index, perm)
		}

		share, err := threshold.LoadNetDKGShare(sharePath, suite)
		if err != nil {
			t.Fatalf("AS %d LoadNetDKGShare: %v", a.index, err)
		}
		if share.Index != a.index {
			t.Fatalf("AS %d share index=%d", a.index, share.Index)
		}
		if err := share.VerifyForTranscript(suite, tr); err != nil {
			t.Fatalf("AS %d share does not verify against transcript: %v", a.index, err)
		}
		v := suite.Scalar()
		if err := v.UnmarshalBinary(share.Share); err != nil {
			t.Fatal(err)
		}
		if err := threshold.CheckShare(suite, commits, a.index, v); err != nil {
			t.Fatalf("AS %d share fails Feldman check: %v", a.index, err)
		}
		scalars[a.index] = share.Share

		// The share file holds exactly one scalar and no shares array.
		raw, err := os.ReadFile(sharePath)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		if _, ok := fields["shares"]; ok {
			t.Fatalf("AS %d share file contains a shares array", a.index)
		}
		if _, ok := fields["share"]; !ok {
			t.Fatalf("AS %d share file has no share field", a.index)
		}

		// The public transcript artifact carries no private field.
		rawT, err := os.ReadFile(transcriptPath)
		if err != nil {
			t.Fatal(err)
		}
		assertNoPrivateKeys(t, rawT, fmt.Sprintf("AS %d transcript", a.index))
		loadedT, err := threshold.LoadNetDKGTranscript(transcriptPath)
		if err != nil {
			t.Fatalf("AS %d LoadNetDKGTranscript: %v", a.index, err)
		}
		if !strings.EqualFold(mustHash(t, loadedT), report.TranscriptHash) {
			t.Fatalf("AS %d persisted a different transcript", a.index)
		}
		// /verify and /result must be public as well.
		check, err := a.client().VerifyShare(ctx, m.SessionID)
		if err != nil {
			t.Fatalf("AS %d verify: %v", a.index, err)
		}
		if !check.Matches || !check.Qual {
			t.Fatalf("AS %d checks: %+v", a.index, check)
		}
		res, err := a.client().Result(ctx, m.SessionID)
		if err != nil {
			t.Fatalf("AS %d result: %v", a.index, err)
		}
		rawRes, _ := json.Marshal(res)
		assertNoPrivateKeys(t, rawRes, fmt.Sprintf("AS %d result", a.index))

		// The peer messages really arrived over HTTP: each AS received the
		// other two dealers' deals and responses.
		st, err := a.client().Status(ctx, m.SessionID)
		if err != nil {
			t.Fatalf("AS %d status: %v", a.index, err)
		}
		if len(st.ReceivedDeals) != 2 || len(st.ReceivedResponses) != 2 {
			t.Fatalf("AS %d received deals=%v responses=%v, want 2 and 2", a.index, st.ReceivedDeals, st.ReceivedResponses)
		}
		if !st.Responded || !st.Justified || !st.Finalized || st.Rejected != 0 {
			t.Fatalf("AS %d status = %+v", a.index, st)
		}
	}
	// Every AS holds a distinct share, and any two of them decrypt a message
	// encrypted to the transcript public key.
	for i := range scalars {
		for j := range scalars {
			if i < j && string(scalars[i]) == string(scalars[j]) {
				t.Fatalf("AS %d and AS %d hold the same scalar", i, j)
			}
		}
	}
	assertThresholdDecrypts(t, tr, nodes, []byte("network DKG threshold decryption"))
}

// assertThresholdDecrypts encrypts msg to the transcript public key and
// decrypts it using only two persisted per-AS shares (threshold 2). This proves
// the network-generated shares are functional Shamir shares, not just bytes
// that satisfy a Feldman check.
func assertThresholdDecrypts(t *testing.T, tr *threshold.NetDKGTranscript, nodes []*testAS, msg []byte) {
	t.Helper()
	suite := threshold.NewSuite()
	pub, err := tr.PublicKeyPoint()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := threshold.Encrypt(suite, pub, msg)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(nodes) < 2 {
		t.Fatal("need two nodes")
	}
	partials := make([]*threshold.DecryptShare, 0, 2)
	for _, a := range nodes[:2] {
		sharePath := filepath.Join(a.dir, tr.SessionID, fmt.Sprintf("as%d-share.json", a.index))
		ns, err := threshold.LoadNetDKGShare(sharePath, suite)
		if err != nil {
			t.Fatalf("AS %d share: %v", a.index, err)
		}
		as, err := ns.ToASShare(tr)
		if err != nil {
			t.Fatalf("AS %d ToASShare: %v", a.index, err)
		}
		ds, err := threshold.PartialDecrypt(suite, as.Share, ct)
		if err != nil {
			t.Fatalf("AS %d PartialDecrypt: %v", a.index, err)
		}
		partials = append(partials, ds)
	}
	got, err := threshold.CombineDecrypt(suite, ct, partials, int(tr.Threshold))
	if err != nil {
		t.Fatalf("CombineDecrypt: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("threshold decryption = %q, want %q", got, msg)
	}
}

func mustHash(t *testing.T, tr *threshold.NetDKGTranscript) string {
	t.Helper()
	h, err := tr.HashHex()
	if err != nil {
		t.Fatalf("HashHex: %v", err)
	}
	return h
}

func TestEnvelopeReplayRecipientSessionAndSignature(t *testing.T) {
	nodes := newTestCluster(t, 3)
	m := testManifest(t, nodes, 2)
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	// Start the session on every node so all outboxes are live.
	for _, a := range nodes {
		ack, err := a.client().Start(ctx, m)
		if err != nil {
			t.Fatalf("start AS %d: %v", a.index, err)
		}
		if err := ack.Verify(m); err != nil {
			t.Fatalf("ack AS %d: %v", a.index, err)
		}
	}
	env, ok, err := nodes[0].client().Outbox(ctx, m.SessionID, threshold.NetDKGKindDeal, 1)
	if err != nil || !ok {
		t.Fatalf("outbox 0->1: ok=%v err=%v", ok, err)
	}
	if err := nodes[1].client().Deliver(ctx, m.SessionID, threshold.NetDKGKindDeal, env); err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	// Exact replay of the same signed envelope must be rejected.
	err = nodes[1].client().Deliver(ctx, m.SessionID, threshold.NetDKGKindDeal, env)
	requireHTTPStatus(t, err, 409, "replay")
	if st, err := nodes[1].client().Status(ctx, m.SessionID); err != nil || st.Rejected == 0 {
		t.Fatalf("replay was not recorded: status=%+v err=%v", st, err)
	}

	// A second distinct, cryptographically valid deal from the same dealer is
	// a duplicate dealer, not a replay, and must also be rejected.
	dupA := secondDealEnvelope(t, m, nodes[0], 2)
	if err := nodes[2].client().Deliver(ctx, m.SessionID, threshold.NetDKGKindDeal, dupA); err != nil {
		t.Fatalf("first distinct deal 0->2: %v", err)
	}
	dupB := secondDealEnvelope(t, m, nodes[0], 2)
	err = nodes[2].client().Deliver(ctx, m.SessionID, threshold.NetDKGKindDeal, dupB)
	requireHTTPStatus(t, err, 409, "duplicate dealer")
	if !strings.Contains(err.Error(), "already received") {
		t.Fatalf("duplicate error did not explain the duplicate: %v", err)
	}

	// Envelope signed for AS 2 cannot be delivered to AS 0 (recipient binding).
	envFor2, ok, err := nodes[0].client().Outbox(ctx, m.SessionID, threshold.NetDKGKindDeal, 2)
	if err != nil || !ok {
		t.Fatalf("outbox 0->2: ok=%v err=%v", ok, err)
	}
	err = nodes[0].client().Deliver(ctx, m.SessionID, threshold.NetDKGKindDeal, envFor2)
	requireHTTPStatus(t, err, 409, "wrong recipient")

	// A session-A envelope posted through a session-B endpoint is rejected.
	m2 := testManifest(t, nodes, 2)
	if _, err := nodes[0].client().Start(ctx, m2); err != nil {
		t.Fatalf("start second session: %v", err)
	}
	err = nodes[0].client().Deliver(ctx, m2.SessionID, threshold.NetDKGKindDeal, env)
	requireHTTPStatus(t, err, 409, "wrong session")

	// Tampered signature and tampered payload are rejected before replay
	// bookkeeping. Use an envelope that is addressed to node 0 so recipient
	// binding does not mask the signature failure.
	envFor0, ok, err := nodes[1].client().Outbox(ctx, m.SessionID, threshold.NetDKGKindDeal, 0)
	if err != nil || !ok {
		t.Fatalf("outbox 1->0: ok=%v err=%v", ok, err)
	}
	badSig := *envFor0
	sig, _ := hex.DecodeString(badSig.Signature)
	sig[0] ^= 0x01
	badSig.Signature = hex.EncodeToString(sig)
	err = nodes[0].client().Deliver(ctx, m.SessionID, threshold.NetDKGKindDeal, &badSig)
	requireHTTPStatus(t, err, 401, "tampered signature")

	badPayload := *envFor0
	badPayload.Payload = append([]byte(nil), envFor0.Payload...)
	badPayload.Payload[0] ^= 0x01
	err = nodes[0].client().Deliver(ctx, m.SessionID, threshold.NetDKGKindDeal, &badPayload)
	requireHTTPStatus(t, err, 401, "tampered payload")
}

func requireHTTPStatus(t *testing.T, err error, want int, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected HTTP %d, got nil error", what, want)
	}
	httpErr, ok := err.(*threshold.NetDKGHTTPError)
	if !ok {
		t.Fatalf("%s: expected NetDKGHTTPError, got %T: %v", what, err, err)
	}
	if httpErr.Status != want {
		t.Fatalf("%s: HTTP %d (%s), want %d", what, httpErr.Status, httpErr.Body, want)
	}
}

// TestOneNodeOffline documents the one-offline-AS behavior: 3 configured
// nodes, threshold 2, two reachable nodes finalize with QUAL={0,1}; the
// offline node has no share file. With two nodes offline the coordinator fails
// clearly before starting a session.
func TestOneNodeOffline(t *testing.T) {
	nodes := newTestCluster(t, 3)
	m := testManifest(t, nodes, 2)
	nodes[2].httpSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	report, err := threshold.RunNetDKG(ctx, m, nil)
	if err != nil {
		t.Fatalf("RunNetDKG with AS 2 offline: %v", err)
	}
	if len(report.Offline) != 1 || report.Offline[0] != 2 {
		t.Fatalf("offline=%v, want [2]", report.Offline)
	}
	if len(report.Finalized) != 2 {
		t.Fatalf("finalized=%v, want nodes 0,1", report.Finalized)
	}
	if got := report.Transcript.Qual; len(got) != 2 || got[0] != 0 || got[1] != 1 {
		t.Fatalf("QUAL=%v, want [0 1]", got)
	}
	if len(report.Transcript.Nodes) != 3 {
		t.Fatalf("transcript configured nodes=%d, want 3", len(report.Transcript.Nodes))
	}
	for _, a := range nodes[:2] {
		sharePath := filepath.Join(a.dir, m.SessionID, fmt.Sprintf("as%d-share.json", a.index))
		share, err := threshold.LoadNetDKGShare(sharePath, threshold.NewSuite())
		if err != nil {
			t.Fatalf("AS %d share: %v", a.index, err)
		}
		if err := share.VerifyForTranscript(threshold.NewSuite(), report.Transcript); err != nil {
			t.Fatalf("AS %d offline-run share: %v", a.index, err)
		}
		// The missing dealer's share holder had to be justified by both online
		// dealers, which is why threshold 2 still finalizes with one AS down.
		st, err := a.client().Status(ctx, m.SessionID)
		if err != nil {
			t.Fatalf("AS %d status: %v", a.index, err)
		}
		if !st.HasJustification || len(st.ReceivedJustifications) != 1 {
			t.Fatalf("AS %d offline-run justification state = %+v", a.index, st)
		}
	}
	assertThresholdDecrypts(t, report.Transcript, nodes[:2], []byte("2-of-3 with AS 2 offline"))
	offlineDir := filepath.Join(nodes[2].dir, m.SessionID)
	if entries, err := os.ReadDir(offlineDir); err == nil && len(entries) > 0 {
		t.Fatalf("offline AS wrote %d session files", len(entries))
	}

	// Two nodes offline: fewer than threshold reachable, so the coordinator
	// must fail before the DKG starts.
	nodes2 := newTestCluster(t, 3)
	m2 := testManifest(t, nodes2, 2)
	nodes2[1].httpSrv.Close()
	nodes2[2].httpSrv.Close()
	_, err = threshold.RunNetDKG(ctx, m2, nil)
	if err == nil {
		t.Fatal("RunNetDKG succeeded with only 1 of 3 nodes online")
	}
	if !strings.Contains(err.Error(), "quorum unavailable") {
		t.Fatalf("error does not explain the missing quorum: %v", err)
	}
	// No session should have been created on the only reachable node.
	if st, serr := nodes2[0].client().Status(ctx, m2.SessionID); serr == nil {
		t.Fatalf("node started a session despite no quorum: %+v", st)
	}
}

func TestLongtermKeySecretAndManifestBinding(t *testing.T) {
	nodes := newTestCluster(t, 3)
	suite := threshold.NewSuite()

	// 1. Health advertises the secret-derived Kyber public point, and it must
	// not equal any key derived solely from the public Ed25519 identity.
	for _, a := range nodes {
		h, err := a.client().Health(context.Background())
		if err != nil {
			t.Fatalf("AS %d health: %v", a.index, err)
		}
		if h.Longterm != hex.EncodeToString(a.server.longtermPub) {
			t.Fatalf("AS %d health longterm mismatch", a.index)
		}
		if bytes.Equal(a.server.longtermPub, a.pub) {
			t.Fatalf("AS %d longterm public key equals Ed25519 identity", a.index)
		}
		// Using the public key bytes as a fake seed must not produce the real longterm key.
		_, fakePub, err := threshold.KyberLongtermKeyFromSeed(suite, a.pub)
		if err != nil {
			t.Fatal(err)
		}
		fakeRaw, _ := fakePub.MarshalBinary()
		if bytes.Equal(fakeRaw, a.server.longtermPub) {
			t.Fatalf("AS %d longterm key was derivable from public identity", a.index)
		}
	}

	// 2. A manifest whose longterm key for AS 0 does not match AS 0's secret
	// key must be rejected at /dkg/start.
	m := testManifest(t, nodes, 2)
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongLT, err := threshold.KyberLongtermKeyFromPrivateKey(suite, otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	wrongLTRaw, _ := wrongLT.MarshalBinary()
	m.Nodes[0].Longterm = hex.EncodeToString(wrongLTRaw)
	if _, err := nodes[0].client().Start(context.Background(), m); err == nil {
		t.Fatal("dkgd accepted manifest with mismatched longterm public key")
	}
}
