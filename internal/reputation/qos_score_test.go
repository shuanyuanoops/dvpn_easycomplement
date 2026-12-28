package reputation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/market"
)

func TestQoSSLAAndDecay(t *testing.T) {
	for tier, want := range map[Tier]SLATargets{
		TierBasic: {250, .05, .95, .95}, TierStandard: {120, .02, .98, .98}, TierHighAssurance: {60, .005, .995, .995},
	} {
		s, err := DefaultSLA(tier)
		if err != nil || s != want {
			t.Fatal(tier, s, err)
		}
		r, err := s.Evaluate(SessionQuality{s.MaxRTTMs, s.MaxLossRate, s.MinAvailability, s.MinFulfillment})
		if err != nil || !r.Met() {
			t.Fatal(r, err)
		}
		r, err = s.Evaluate(SessionQuality{s.MaxRTTMs * 2, s.MaxLossRate * 2, .5, .5})
		if err != nil || r.Met() || r.Score != 50 {
			t.Fatal(r, err)
		}
	}
	now := time.Unix(1000, 0)
	c, _ := DefaultQoSConfig(TierBasic)
	c.NowFn = func() time.Time { return now }
	s, err := NewQoSScorer(c)
	if err != nil || s.Snapshot().Score != 75 {
		t.Fatal(err)
	}
	good := SessionQuality{10, 0, 1, 1}
	if r, err := s.Observe(good, 1); err != nil || r.Score != 100 || s.Snapshot().Score != 95 {
		t.Fatal(r, err)
	}
	now = now.Add(24 * time.Hour)
	if _, err := s.Observe(SessionQuality{500, .1, .5, .5}, 1); err != nil {
		t.Fatal(err)
	}
	got := s.Snapshot()
	if got.Weight != 1.625 || math.Abs(got.Score-(95*.625+50)/1.625) > 1e-10 {
		t.Fatal(got)
	}
	for _, v := range []float64{-1, math.NaN(), math.Inf(1)} {
		if _, err := s.Observe(SessionQuality{RTTMs: v}, 1); err == nil {
			t.Fatal("invalid sample")
		}
		if _, err := s.Observe(good, v); err == nil {
			t.Fatal("invalid confidence")
		}
	}
	if s.Snapshot() != got {
		t.Fatal("invalid sample mutated score")
	}
	now = now.Add(2000 * c.HalfLife)
	if _, err := s.Observe(good, 1); err != nil || s.Snapshot().Score != 100 {
		t.Fatal("stale history")
	}
}

func TestQoSWindows(t *testing.T) {
	for _, recovery := range []int{1, 2, 4} {
		cfg, _ := DefaultQoSConfig(TierStandard)
		if cfg.CleanRecoveryWindows != 2 {
			t.Fatal(cfg)
		}
		cfg.CleanRecoveryWindows = recovery
		s, err := NewQoSScorer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		bad := make([]WindowSample, cfg.Policy.MinSamples)
		clean := make([]WindowSample, len(bad))
		for i := range bad {
			clean[i].Auditable = true
			bad[i] = WindowSample{true, i%4 == 0, i%4 == 1, i%4 == 2, i%4 == 3}
		}
		bad[0].TimedOut = true
		insufficient := append(append([]WindowSample{}, bad[1:]...), WindowSample{Unreachable: true})
		check := func(w []WindowSample, want Status) {
			t.Helper()
			v, a := s.CloseWindow(w)
			if a.Status != want || a.Status == Slashed || v.Auditable < cfg.Policy.MinSamples && v.Anomaly {
				t.Fatal(a, v, want)
			}
			if v.Anomaly && (v.Failures != len(bad) || v.LowerBound <= v.Baseline+cfg.Policy.WatchMargin) {
				t.Fatal(v)
			}
		}
		check(insufficient, Normal)
		check(bad, Watch)
		check(bad, Watch)
		for range 10 {
			check(bad, Restricted)
		}
		for range recovery - 1 {
			check(clean, Restricted)
		}
		check(insufficient, Restricted)
		for range recovery - 1 {
			check(clean, Restricted)
		}
		check(bad, Restricted)
		for range recovery - 1 {
			check(clean, Restricted)
		}
		check(clean, Normal)
	}
}

func TestQoSConcurrent(t *testing.T) {
	cfg, _ := DefaultQoSConfig(TierBasic)
	s, err := NewQoSScorer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			_, err := s.Observe(SessionQuality{100, 0, 1, 1}, 1)
			if err != nil {
				t.Error(err)
			}
			s.CloseWindow(nil)
			if s.Snapshot().Status != Normal {
				t.Error("unexpected transition")
			}
		})
	}
	wg.Wait()
}

func examplePack() QualityAuditEvidencePack {
	c, _ := DefaultQoSConfig(TierStandard)
	s, _ := NewQoSScorer(c)
	v, _ := s.CloseWindow([]WindowSample{{Auditable: true}})
	return QualityAuditEvidencePack{
		Format: QualityAuditFormat, GeneratedAt: 1000, Epoch: 3, NodePubHex: strings.Repeat("ab", 32),
		OperatorAddr: "0x" + strings.Repeat("bc", 20), Tier: TierStandard, CurrentStatus: Normal, ReputationScore: 75,
		WindowVerdicts: []WindowVerdict{v}, ActiveQuoteHash: strings.Repeat("cd", 32),
		RecentGrantHashes: []string{strings.Repeat("de", 32)}, MeterStatsSummary: MeterStatsSummary{10, 8, 1, 500},
	}
}

func TestAuditPackPrivacy(t *testing.T) {
	p := examplePack()
	_, key, _ := ed25519.GenerateKey(nil)
	if p.Seal(key) != nil {
		t.Fatal("seal")
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"PLAINTEXT_MARKER", "https://private.invalid/test", "private.invalid", "192.0.2.22", "2001:db8::1", "blinding-factor", "session_token", "csrf_token", "private_key", "payload", hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), hex.EncodeToString(key.Seed())} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("secret in pack")
		}
		p.WindowVerdicts[0].Reason = secret
		if _, err := json.Marshal(p); err == nil || p.Seal(key) == nil {
			t.Fatal("accepted arbitrary reason")
		}
		p.WindowVerdicts[0].Reason = reasonInsufficient
		p.RecentGrantHashes[0] = secret
		if p.Seal(key) == nil {
			t.Fatal("accepted opaque grant text")
		}
		p.RecentGrantHashes[0] = strings.Repeat("de", 32)
	}
}

// Walk all wire leaves, including nested verdicts and meter counters. Fail when
// a new field is added without a mutation rule.
func mutateLeaves(t *testing.T, v reflect.Value, check func(), path string) {
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if !v.Type().Field(i).IsExported() {
				continue
			} // local provenance is never serialized
			mutateLeaves(t, v.Field(i), check, path+"."+v.Type().Field(i).Name)
		}
		return
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			mutateLeaves(t, v.Index(i), check, path)
		}
		return
	}
	old := reflect.New(v.Type()).Elem()
	old.Set(v)
	switch v.Kind() {
	case reflect.Int, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Uint64, reflect.Uint8:
		v.SetUint(v.Uint() + 1)
	case reflect.Float64:
		v.SetFloat(v.Float() + .01)
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.String:
		value := v.String()
		switch path {
		case ".Tier":
			value = string(TierBasic)
		case ".CurrentStatus":
			value = string(Watch)
		default:
			value = value[:len(value)-1] + "0"
			if value == v.String() {
				value = value[:len(value)-1] + "1"
			}
		}
		v.SetString(value)
	default:
		t.Fatal("no mutation rule", path)
	}
	check()
	v.Set(old)
}

func TestAuditPackVerification(t *testing.T) {
	p := examplePack()
	pub, key, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	if p.Seal(nil) != nil || p.Verify(nil) != nil || p.Verify(pub) == nil {
		t.Fatal("unsigned verification")
	}
	hash := p.PackHash
	if p.Seal(key) != nil || p.Verify(pub) != nil || p.Verify(other) == nil || p.Verify(nil) == nil || p.PackHash != hash {
		t.Fatal("signature binding")
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	reordered, _ := json.Marshal(fields)
	var decoded QualityAuditEvidencePack
	if json.Unmarshal(reordered, &decoded) != nil || decoded.Verify(pub) != nil {
		t.Fatal("JSON order affected verification")
	}
	mutateLeaves(t, reflect.ValueOf(&decoded).Elem(), func() {
		if decoded.Verify(pub) == nil {
			t.Fatal("undetected field mutation")
		}
	}, "")
	decoded.AuditorSig = nil
	if decoded.Verify(pub) == nil {
		t.Fatal("signature stripping")
	}
}

type auditAdmin struct {
	market.MarketBackend
	record market.RelayRecord
	hash   [32]byte
	writes int
}

func (a *auditAdmin) GetRelay(context.Context, [32]byte) (market.RelayRecord, error) {
	return a.record, nil
}
func (a *auditAdmin) SetRelayStatus(_ context.Context, node [32]byte, s market.RelayStatus, h [32]byte) error {
	if node != a.record.NodePub {
		return errPack
	}
	a.record.Status = s
	a.writes++
	a.hash = h
	return nil
}

func TestAuditMarketSync(t *testing.T) {
	p := examplePack()
	pub, key, _ := ed25519.GenerateKey(nil)
	a := new(auditAdmin)
	a.record.Status = market.StatusWatch
	a.record.Tier = string(p.Tier)
	hex.Decode(a.record.NodePub[:], []byte(p.NodePubHex))
	hex.Decode(a.record.Operator[:], []byte(p.OperatorAddr[2:]))
	hex.Decode(a.record.QuoteHash[:], []byte(p.ActiveQuoteHash))
	p.CurrentStatus = Restricted
	if p.Seal(nil) != nil || p.SyncMarket(t.Context(), a, nil) == nil {
		t.Fatal("unsigned update")
	}
	if p.Seal(key) != nil || p.SyncMarket(t.Context(), a, pub) != nil || a.record.Status != market.StatusRestricted || hex.EncodeToString(a.hash[:]) != p.PackHash {
		t.Fatal("market sync")
	}
	a.record.QuoteHash[0]++
	if p.SyncMarket(t.Context(), a, pub) == nil {
		t.Fatal("stale anchor")
	}
}

func TestQoSWindowIdempotence(t *testing.T) {
	cfg, _ := DefaultQoSConfig(TierStandard)
	s, err := NewQoSScorer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bad := make([]WindowSample, cfg.Policy.MinSamples)
	for i := range bad {
		bad[i] = WindowSample{Auditable: true, TimedOut: true}
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			v, a, err := s.CloseWindowWithID(8, bad)
			if err != nil || !v.Anomaly || a.Status != Watch || a.ConsecutiveAnomalies != 1 {
				t.Error("duplicate counted", v, a, err)
			}
		})
	}
	wg.Wait()
	first := s.Snapshot()
	if _, err := s.Observe(SessionQuality{10, 0, 1, 1}, 1); err != nil {
		t.Fatal(err)
	}
	v, a, err := s.CloseWindowWithID(8, nil)
	if err != nil || !v.Anomaly || a != first || s.Snapshot().Score == first.Score {
		t.Fatal("did not return cached result")
	}
	for _, id := range []uint64{0, 7} {
		if _, _, err := s.CloseWindowWithID(id, bad); err == nil {
			t.Fatal("old window accepted")
		}
	}
	if _, a, err := s.CloseWindowWithID(9, bad); err != nil || a.ConsecutiveAnomalies != 2 || a.Status != Watch {
		t.Fatal(a, err)
	}
}

func TestAuditPackRejectsSensitiveBytes(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	node, relayKey, _ := ed25519.GenerateKey(nil)
	var r market.RelayRecord
	r.NodePub = [32]byte(node)
	r.X25519Pub[0], r.ASIDHash[0], r.Operator[0] = 1, 2, 3
	r.Tier, r.VirtualStake, r.Status = market.TierStandard, 2000, market.StatusNormal
	r.PricePerByte, r.MaxPaths, r.MaxBytes, r.QuoteNonce, r.QuoteValidUntil = 3, 1, 1000, 1, 2000
	q, err := market.SignServiceQuote(market.ServiceQuote{
		Format: market.ServiceQuoteFormat, Epoch: 3, NodePub: node, OperatorAddr: r.Operator.Hex(), Tier: r.Tier,
		PricePerByte: 3, MaxPaths: 1, MinGrantBytes: 1, MaxBytes: 1000, ValidFrom: 900, ValidUntil: 2000, Nonce: 1,
	}, relayKey)
	if err != nil {
		t.Fatal(err)
	}
	r.QuoteHash, _ = q.Quote.Digest()
	stats := QualityAuditStats{GeneratedAt: time.Unix(1000, 0), WindowSeq: 3, Snapshot: QoSSnapshot{Score: 75, Status: Normal}, Verdicts: examplePack().WindowVerdicts}
	grants := [][32]byte{{1, 2, 3}}
	p, err := NewQualityAuditEvidencePack(r, q, stats, grants)
	if err != nil {
		t.Fatal(err)
	}
	stats.Verdicts[0].Reason = "secret"
	grants[0] = [32]byte(key.Seed())
	if p.Seal(key) != nil {
		t.Fatal("constructor aliased inputs")
	}
	good, err := p.MarshalVerified(pub)
	if err != nil {
		t.Fatal(err)
	}
	var decoded QualityAuditEvidencePack
	if json.Unmarshal(good, &decoded) != nil {
		t.Fatal("decode")
	}
	if _, err := json.Marshal(decoded); err == nil {
		t.Fatal("trusted a key from the wire")
	}
	if data, err := decoded.MarshalVerified(pub); err != nil || !bytes.Equal(data, good) {
		t.Fatal("verified roundtrip")
	}
	for _, wrong := range []ed25519.PublicKey{nil, node} {
		if data, err := p.MarshalVerified(wrong); err == nil || len(data) > 0 {
			t.Fatal("untrusted publication")
		}
	}
	for _, secret := range [][]byte{key, relayKey, bytes.Repeat([]byte{0xa5}, 64)} {
		bad := p
		bad.AuditorSig = secret
		if data, err := bad.MarshalVerified(pub); err == nil || len(data) != 0 {
			t.Fatal("published private bytes")
		}
		if data, err := json.Marshal(bad); err == nil || len(data) != 0 {
			t.Fatal("JSON leaked invalid signature")
		}
		marker := hex.EncodeToString(secret[:32])
		for i := range 3 {
			bad = p
			switch i {
			case 0:
				bad.NodePubHex = marker
			case 1:
				bad.ActiveQuoteHash = marker
			case 2:
				bad.RecentGrantHashes = []string{marker}
			}
			if bad.Seal(key) == nil {
				t.Fatal("re-signed substituted public input")
			}
			if data, err := json.Marshal(bad); err == nil || len(data) != 0 {
				t.Fatal("exported substituted field")
			}
		}
	}
	r.QuoteHash = [32]byte(relayKey.Seed())
	stats.Verdicts = nil
	if _, err := NewQualityAuditEvidencePack(r, q, stats, nil); err == nil {
		t.Fatal("unverified quote accepted")
	}
}

func TestAuditPackOutOfOrderSync(t *testing.T) {
	p := examplePack()
	pub, key, _ := ed25519.GenerateKey(nil)
	a := new(auditAdmin)
	a.record.Status = market.StatusNormal
	a.record.Tier = string(p.Tier)
	hex.Decode(a.record.NodePub[:], []byte(p.NodePubHex))
	hex.Decode(a.record.Operator[:], []byte(p.OperatorAddr[2:]))
	hex.Decode(a.record.QuoteHash[:], []byte(p.ActiveQuoteHash))
	p.WindowSeq, p.CurrentStatus = 5, Restricted
	if p.Seal(key) != nil {
		t.Fatal("seal")
	}
	var syncer GovernanceSyncer
	submit := func(pack QualityAuditEvidencePack) error { return syncer.SyncMarket(t.Context(), a, pub, pack) }
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := submit(p); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, tc := range []struct {
		epoch, seq uint64
		generated  int64
	}{{2, 10, 1100}, {3, 4, 1100}, {3, 6, 999}, {3, 5, 1000}, {3, 5, 1100}, {3, 0, 1100}} {
		old := p
		old.Epoch, old.WindowSeq, old.GeneratedAt, old.CurrentStatus = tc.epoch, tc.seq, tc.generated, Normal
		if old.Seal(key) != nil || submit(old) == nil {
			t.Fatalf("accepted stale evidence %+v", tc)
		}
	}
	if a.writes != 1 || a.record.Status != market.StatusRestricted {
		t.Fatal("replayed or rolled back")
	}
	p.Epoch, p.WindowSeq, p.CurrentStatus = 4, 1, Normal
	if p.Seal(key) != nil || submit(p) != nil || a.writes != 2 || a.record.Status != market.StatusNormal {
		t.Fatal("new epoch rejected")
	}
}
