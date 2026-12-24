package torpath

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"
)

func routingFixture(n, clients int) ([][]byte, []RelayInfo, MultiObjectiveConstraints) {
	c := MultiObjectiveConstraints{
		SelectionConstraints: SelectionConstraints{MinStake: 1000, RequiredTier: "standard", ReuseCap: clients},
		PayExitForward:       true, Metrics: map[string]RelayMetrics{}, Status: map[string]string{},
	}
	var relays []RelayInfo
	for i := range n {
		key := bytes.Repeat([]byte{byte(i + 1)}, 32)
		id := hex.EncodeToString(key)
		c.Status[id] = StatusNormal
		c.Metrics[id] = RelayMetrics{10, 2, .01, 0, 95}
		relays = append(relays, RelayInfo{Pub: key, AS: fmt.Sprint(i), Online: true, Tier: "standard", Stake: 2000, MaxPaths: clients, Price: 2})
	}
	var keys [][]byte
	for i := range clients {
		keys = append(keys, bytes.Repeat([]byte{byte(200 + i)}, 32))
	}
	return keys, relays, c
}

func TestMultiObjectiveInvariants(t *testing.T) {
	clients, r, c := routingFixture(14, 4)
	r[0].Online = false
	r[1].Tier = "basic"
	r[2].MaxPaths = 0
	r[3].Stake = 999
	for i, status := range []string{StatusRestricted, StatusSuspended, StatusSlashed, "unknown"} {
		c.Status[hex.EncodeToString(r[i+4].Pub)] = status
	}
	c.Status[hex.EncodeToString(r[8].Pub)] = StatusWatch
	r[8].AS = r[9].AS
	c.ReuseCap = 2
	c.MaxPathPricePerByte = 12
	c.Weights = ScoreWeights{2, 4, 2, 2}
	seed := [32]byte{42}
	for _, s := range []RoutingStrategy{Random, LowLatency, LowCost, LoadBalanced, HighStability, Balanced, Custom} {
		c.Strategy = s
		a, report, err := BuildMatrixMultiObjective(clients, r, seed, c)
		if err != nil {
			t.Fatal(s, err)
		}
		reverse := slices.Clone(r)
		slices.Reverse(reverse)
		b, again, err := BuildMatrixMultiObjective(clients, reverse, seed, c)
		if err != nil || !reflect.DeepEqual(a, b) || !reflect.DeepEqual(report, again) {
			t.Fatal("nondeterministic", s, err)
		}
		seen := map[byte]int{}
		for _, key := range clients {
			row, ok := a.RowForClient(key)
			if !ok || report.Paths[row.ID].Raw.Cost != 12 {
				t.Fatal("missing client or cost")
			}
			ases := map[string]bool{}
			for _, pub := range [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub} {
				id := pub[0]
				as := r[id-1].AS
				seen[id]++
				if id <= 8 || ases[as] || seen[id] > 2 {
					t.Fatal("hard constraint violated", s, id)
				}
				ases[as] = true
			}
		}
		if len(seen) != 6 || report.Gini != 0 {
			t.Fatal("unexpected usage", s, report.Usage)
		}
	}
}

func TestObjectivePreferenceAndBounds(t *testing.T) {
	clients, r, c := routingFixture(6, 1)
	for _, v := range r[:3] {
		c.Metrics[hex.EncodeToString(v.Pub)] = RelayMetrics{100, 2, .01, 0, 95}
	}
	for i := 3; i < 6; i++ {
		r[i].Price = 6
	}
	for _, s := range []RoutingStrategy{LowLatency, LowCost} {
		c.Strategy = s
		_, rep, err := BuildMatrixMultiObjective(clients, r, [32]byte{}, c)
		if err != nil {
			t.Fatal(err)
		}
		m := rep.Paths[0].Raw
		if s == LowLatency && (m.LatencyMs != 33 || m.Cost != 36) || s == LowCost && (m.LatencyMs != 303 || m.Cost != 12) {
			t.Fatal(s, m)
		}
		if math.Abs(m.Risk-(1-math.Pow(.95*.99, 3))) > 1e-12 {
			t.Fatal(m)
		}
	}
	c.Status[hex.EncodeToString(r[0].Pub)] = StatusWatch
	c.Metrics = nil
	c.PayExitForward = false
	c.MaxPathPricePerByte = 10
	_, rep, err := BuildMatrixMultiObjective(clients, r, [32]byte{}, c)
	if err != nil {
		t.Fatal(err)
	}
	path := rep.Paths[0]
	if path.Score != 0 || path.Raw.Cost != 10 || path.Raw.LatencyMs != 375 || math.Abs(path.Raw.Risk-(1-math.Pow(.75*.98, 3)+.15)) > 1e-12 {
		t.Fatal(path)
	}
	c.MaxPathPricePerByte = 9
	if _, _, err := BuildMatrixMultiObjective(clients, r, [32]byte{}, c); err == nil {
		t.Fatal("over budget")
	}
	c.MaxPathPricePerByte = 0
	c.WithinBudget = func(path [3]RelayInfo) bool { return false }
	if _, _, err := BuildMatrixMultiObjective(clients, r, [32]byte{}, c); err == nil {
		t.Fatal("ignored voucher cap")
	}
	c.WithinBudget = nil
	r[0].Price = math.MaxUint64
	if _, _, err := BuildMatrixMultiObjective(clients, r[:3], [32]byte{}, c); err == nil {
		t.Fatal("overflow")
	}
	for _, w := range []ScoreWeights{{}, {-1, 2, 0, 0}, {math.NaN(), 1, 0, 0}, {0, math.Inf(1), 0, 0}} {
		if _, err := Custom.Weights(w); err == nil {
			t.Fatal("invalid weights")
		}
	}
	c.Metrics = map[string]RelayMetrics{hex.EncodeToString(r[1].Pub): {LoadRatio: math.NaN()}}
	if _, _, err := BuildMatrixMultiObjective(clients, r, [32]byte{}, c); err == nil {
		t.Fatal("invalid metrics")
	}
}

func TestIncrementalBalance(t *testing.T) {
	clients, r, c := routingFixture(12, 40)
	run := func(s RoutingStrategy) *MultiObjectiveReport {
		c.Strategy = s
		_, rep, err := BuildMatrixMultiObjective(clients, r, [32]byte{42}, c)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	random, balanced := run(Random), run(LoadBalanced)
	if balanced.Gini >= random.Gini || balanced.MaxToMean >= random.MaxToMean || balanced.Gini != 0 || balanced.MaxToMean != 1 || balanced.LoadVariance != 0 {
		t.Fatal(random.Gini, balanced.Gini, balanced.MaxToMean)
	}
	t.Logf("Gini %.4f -> %.4f, peak/mean %.2f -> %.2f", random.Gini, balanced.Gini, random.MaxToMean, balanced.MaxToMean)
	if ComputeLoadGini(nil) != 0 || MaxToMeanLoadRatio(nil) != 0 || ComputeLoadGini([]RelayUsage{{Uses: 1}, {}, {}, {}}) != .75 {
		t.Fatal("bad load metric")
	}
}
