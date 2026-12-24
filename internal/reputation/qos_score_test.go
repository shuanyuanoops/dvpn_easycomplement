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

// Walk all leaves, including nested verdicts and meter counters. Fail when
// a new field is added without a mutation rule.
func mutateLeaves(t *testing.T, v reflect.Value, check func(), path string) {
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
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
}

func (a *auditAdmin) GetRelay(context.Context, [32]byte) (market.RelayRecord, error) {
	return a.record, nil
}
func (a *auditAdmin) SetRelayStatus(_ context.Context, node [32]byte, s market.RelayStatus, h [32]byte) error {
	if node != a.record.NodePub {
		return errPack
	}
	a.record.Status = s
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
