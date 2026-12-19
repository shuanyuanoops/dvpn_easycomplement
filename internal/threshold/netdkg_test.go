package threshold

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/share"
	pedersen "go.dedis.ch/kyber/v4/share/dkg/pedersen"
)

func testManifestAndKeys(t *testing.T, n int, threshold uint32) (*NetDKGManifest, []ed25519.PrivateKey) {
	t.Helper()
	session := make([]byte, 32)
	if _, err := rand.Read(session); err != nil {
		t.Fatal(err)
	}
	m := &NetDKGManifest{Format: NetDKGManifestFormat, SessionID: hex.EncodeToString(session), Threshold: threshold}
	suite := NewSuite()
	privs := make([]ed25519.PrivateKey, n)
	for i := 0; i < n; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, ltPt, err := KyberLongtermKeyFromPrivateKey(suite, priv)
		if err != nil {
			t.Fatal(err)
		}
		ltRaw, err := ltPt.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		privs[i] = priv
		m.Nodes = append(m.Nodes, NetDKGNode{
			Index:    uint32(i),
			Identity: hex.EncodeToString(pub),
			Longterm: hex.EncodeToString(ltRaw),
			URL:      "http://127.0.0.1:1" + string(rune('0'+i)),
		})
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m, privs
}

func TestNetDKGManifestConfigHash(t *testing.T) {
	m, _ := testManifestAndKeys(t, 3, 2)
	base, err := m.ConfigHash()
	if err != nil {
		t.Fatal(err)
	}
	// Node order and transport URL must not change the cryptographic config.
	shuffled := *m
	shuffled.Nodes = []NetDKGNode{m.Nodes[2], m.Nodes[0], m.Nodes[1]}
	for i := range shuffled.Nodes {
		shuffled.Nodes[i].URL = "http://example.invalid/" + string(rune('a'+i))
	}
	got, err := shuffled.ConfigHash()
	if err != nil {
		t.Fatal(err)
	}
	if got != base {
		t.Fatalf("ConfigHash depends on node order/URL: %s != %s", got, base)
	}
	// A different identity, longterm key, session or threshold must change it.
	changed := *m
	changed.Nodes = append([]NetDKGNode(nil), m.Nodes...)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	changed.Nodes[1].Identity = hex.EncodeToString(pub)
	got, _ = changed.ConfigHash()
	if got == base {
		t.Fatal("ConfigHash did not change with a node identity")
	}
	changedLT := *m
	changedLT.Nodes = append([]NetDKGNode(nil), m.Nodes...)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherLT, err := KyberLongtermKeyFromPrivateKey(NewSuite(), otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	otherLTRaw, _ := otherLT.MarshalBinary()
	changedLT.Nodes[1].Longterm = hex.EncodeToString(otherLTRaw)
	got, _ = changedLT.ConfigHash()
	if got == base {
		t.Fatal("ConfigHash did not change with a node longterm key")
	}
	// Missing or low-order longterm key must be rejected.
	missingLT := *m
	missingLT.Nodes = append([]NetDKGNode(nil), m.Nodes...)
	missingLT.Nodes[0].Longterm = ""
	if err := missingLT.Validate(); err == nil {
		t.Fatal("Validate accepted missing longterm key")
	}
	torsionLT := *m
	torsionLT.Nodes = append([]NetDKGNode(nil), m.Nodes...)
	// Order-2 torsion point on edwards25519: (0, -1) => y = p - 1 = 0xecff...7f.
	torsionLT.Nodes[0].Longterm = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	if err := torsionLT.Validate(); err == nil {
		t.Fatal("Validate accepted low-order torsion longterm key")
	}
	otherSession := *m
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	otherSession.SessionID = hex.EncodeToString(raw)
	got, _ = otherSession.ConfigHash()
	if got == base {
		t.Fatal("ConfigHash did not change with the session id")
	}
	if err := (&NetDKGManifest{Format: NetDKGManifestFormat, SessionID: m.SessionID, Threshold: 2, Nodes: m.Nodes[:2]}).Validate(); err != nil {
		t.Fatalf("2-node threshold-2 manifest rejected: %v", err)
	}
	if err := (&NetDKGManifest{Format: NetDKGManifestFormat, SessionID: "zz", Threshold: 2, Nodes: m.Nodes}).Validate(); err == nil {
		t.Fatal("Validate accepted a malformed session id")
	}
}

func TestNetDKGEnvelopeVerification(t *testing.T) {
	m, privs := testManifestAndKeys(t, 3, 2)
	env, err := SignNetDKGEnvelope(m, NetDKGKindDeal, 0, 1, privs[0], []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Verify(m, NetDKGKindDeal, 1); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	if err := env.Verify(m, NetDKGKindDeal, 0); !errors.Is(err, ErrNetDKGRecipient) {
		t.Fatalf("wrong recipient error = %v", err)
	}
	if err := env.Verify(m, NetDKGKindResponse, 1); !errors.Is(err, ErrNetDKGMalformed) {
		t.Fatalf("wrong kind error = %v", err)
	}
	// A message signed for this session cannot be replayed into another one.
	m2, _ := testManifestAndKeys(t, 3, 2)
	if err := env.Verify(m2, NetDKGKindDeal, 1); !errors.Is(err, ErrNetDKGSession) {
		t.Fatalf("wrong session error = %v", err)
	}
	bad := *env
	bad.Payload = append([]byte(nil), env.Payload...)
	bad.Payload[0] ^= 1
	if err := bad.Verify(m, NetDKGKindDeal, 1); !errors.Is(err, ErrNetDKGSignature) {
		t.Fatalf("tampered payload error = %v", err)
	}
	badSig := *env
	sig, _ := hex.DecodeString(env.Signature)
	sig[0] ^= 1
	badSig.Signature = hex.EncodeToString(sig)
	if err := badSig.Verify(m, NetDKGKindDeal, 1); !errors.Is(err, ErrNetDKGSignature) {
		t.Fatalf("tampered signature error = %v", err)
	}
	// Signing with a key that does not match the claimed sender is refused.
	if _, err := SignNetDKGEnvelope(m, NetDKGKindDeal, 0, 1, privs[1], []byte("x")); !errors.Is(err, ErrNetDKGSignature) {
		t.Fatalf("wrong signing key error = %v", err)
	}
}

func TestNetDKGBundleRoundTrip(t *testing.T) {
	suite := NewSuite()
	session := []byte("0123456789abcdef0123456789abcdef")
	deal := &pedersen.DealBundle{
		DealerIndex: 2,
		Deals:       []pedersen.Deal{{ShareIndex: 0, EncryptedShare: []byte("cipher-a")}, {ShareIndex: 1, EncryptedShare: []byte("cipher-b")}},
		Public:      []kyber.Point{suite.Point().Base(), suite.Point().Mul(suite.Scalar().SetInt64(7), nil)},
		SessionID:   session,
		Signature:   []byte("deal-signature"),
	}
	raw, err := MarshalDealBundle(deal)
	if err != nil {
		t.Fatal(err)
	}
	gotDeal, err := UnmarshalDealBundle(suite, raw)
	if err != nil {
		t.Fatal(err)
	}
	if gotDeal.DealerIndex != deal.DealerIndex || len(gotDeal.Public) != 2 || !gotDeal.Public[1].Equal(deal.Public[1]) || !bytes.Equal(gotDeal.SessionID, session) {
		t.Fatalf("deal bundle round trip mismatch: %+v", gotDeal)
	}
	if len(gotDeal.Deals) != 2 || !bytes.Equal(gotDeal.Deals[1].EncryptedShare, []byte("cipher-b")) {
		t.Fatalf("deal shares changed: %+v", gotDeal.Deals)
	}

	resp := &pedersen.ResponseBundle{ShareIndex: 1, Responses: []pedersen.Response{{DealerIndex: 0, Status: pedersen.Success}, {DealerIndex: 2, Status: pedersen.Complaint}}, SessionID: session, Signature: []byte("resp-sig")}
	raw, err = MarshalResponseBundle(resp)
	if err != nil {
		t.Fatal(err)
	}
	gotResp, err := UnmarshalResponseBundle(suite, raw)
	if err != nil {
		t.Fatal(err)
	}
	if gotResp.ShareIndex != 1 || len(gotResp.Responses) != 2 || gotResp.Responses[1].Status != pedersen.Complaint {
		t.Fatalf("response bundle round trip mismatch: %+v", gotResp)
	}

	scalar := suite.Scalar().SetInt64(42)
	just := &pedersen.JustificationBundle{DealerIndex: 0, Justifications: []pedersen.Justification{{ShareIndex: 2, Share: scalar}}, SessionID: session, Signature: []byte("just-sig")}
	raw, err = MarshalJustificationBundle(just)
	if err != nil {
		t.Fatal(err)
	}
	gotJust, err := UnmarshalJustificationBundle(suite, raw)
	if err != nil {
		t.Fatal(err)
	}
	wantScalar, _ := scalar.MarshalBinary()
	gotScalar, _ := gotJust.Justifications[0].Share.MarshalBinary()
	if !bytes.Equal(wantScalar, gotScalar) {
		t.Fatal("justification scalar changed in round trip")
	}
	if gotJust.DealerIndex != 0 || gotJust.Justifications[0].ShareIndex != 2 {
		t.Fatalf("justification bundle round trip mismatch: %+v", gotJust)
	}
}

func TestNetDKGTranscriptAndSharePersistence(t *testing.T) {
	m, _ := testManifestAndKeys(t, 3, 2)
	suite := NewSuite()
	// Synthetic degree-1 polynomial: the same secret sharing convention as
	// kyber's PriPoly (evaluation at index+1).
	a0 := suite.Scalar().Pick(suite.RandomStream())
	a1 := suite.Scalar().Pick(suite.RandomStream())
	eval := func(index uint32) kyber.Scalar {
		x := suite.Scalar().SetInt64(int64(index) + 1)
		return suite.Scalar().Add(a0, suite.Scalar().Mul(a1, x))
	}
	commits := []kyber.Point{suite.Point().Mul(a0, nil), suite.Point().Mul(a1, nil)}
	res := &pedersen.Result{
		QUAL: []pedersen.Node{{Index: 0}, {Index: 1}, {Index: 2}},
		Key: &pedersen.DistKeyShare{
			Commits: commits,
			Share:   &share.PriShare{I: 1, V: eval(1)},
		},
	}
	tr, err := NewNetDKGTranscript(m, res)
	if err != nil {
		t.Fatalf("NewNetDKGTranscript: %v", err)
	}
	if tr.Threshold != 2 || len(tr.Commits) != 2 || len(tr.Qual) != 3 {
		t.Fatalf("transcript shape: t%d commits=%d qual=%v", tr.Threshold, len(tr.Commits), tr.Qual)
	}
	raw, err := json.Marshal(tr)
	if err != nil {
		t.Fatal(err)
	}
	var pubFields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &pubFields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"share", "shares", "secret"} {
		if _, ok := pubFields[key]; ok {
			t.Fatalf("transcript contains %q", key)
		}
	}
	shareObj, err := NewNetDKGShare(m, tr, res)
	if err != nil {
		t.Fatalf("NewNetDKGShare: %v", err)
	}
	dir := t.TempDir()
	sharePath := filepath.Join(dir, "as1-share.json")
	trPath := filepath.Join(dir, "transcript.json")
	if err := shareObj.Save(sharePath); err != nil {
		t.Fatal(err)
	}
	if err := SaveNetDKGTranscript(trPath, tr); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(sharePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("share file mode %o", info.Mode().Perm())
	}
	loadedShare, err := LoadNetDKGShare(sharePath, suite)
	if err != nil {
		t.Fatalf("LoadNetDKGShare: %v", err)
	}
	if err := loadedShare.VerifyForTranscript(suite, tr); err != nil {
		t.Fatalf("VerifyForTranscript: %v", err)
	}
	loadedTr, err := LoadNetDKGTranscript(trPath)
	if err != nil {
		t.Fatalf("LoadNetDKGTranscript: %v", err)
	}
	if got, _ := loadedTr.HashHex(); got != mustNetHash(t, tr) {
		t.Fatal("transcript hash changed after load")
	}

	// Compatibility bridge: the network transcript/share can be expressed as
	// the existing public DKG and per-AS share types used by asnode/publish.
	publicDKG, err := loadedTr.ToPublicDKG()
	if err != nil {
		t.Fatalf("ToPublicDKG: %v", err)
	}
	asShare, err := loadedShare.ToASShare(loadedTr)
	if err != nil {
		t.Fatalf("ToASShare: %v", err)
	}
	if err := asShare.VerifyForDKG(suite, publicDKG); err != nil {
		t.Fatalf("converted AS share does not verify against converted public DKG: %v", err)
	}
	if asShare.Index != 1 || asShare.NumNodes != 3 || asShare.Threshold != 2 {
		t.Fatalf("converted AS share metadata: %+v", asShare)
	}

	// A forged scalar for the same index must fail the Feldman check.
	forged := *loadedShare
	forgedRaw, _ := eval(2).MarshalBinary()
	forged.Share = forgedRaw
	if err := forged.VerifyForTranscript(suite, tr); err == nil {
		t.Fatal("VerifyForTranscript accepted a forged scalar")
	}

	// A public transcript document with a private field must never load.
	var trFields map[string]any
	_ = json.Unmarshal(raw, &trFields)
	trFields["share"] = "AAAA"
	badRaw, _ := json.Marshal(trFields)
	badPath := filepath.Join(dir, "bad-transcript.json")
	if err := os.WriteFile(badPath, badRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNetDKGTranscript(badPath); err == nil {
		t.Fatal("LoadNetDKGTranscript accepted a private share field")
	}
}

func mustNetHash(t *testing.T, tr *NetDKGTranscript) string {
	t.Helper()
	h, err := tr.HashHex()
	if err != nil {
		t.Fatal(err)
	}
	return h
}
