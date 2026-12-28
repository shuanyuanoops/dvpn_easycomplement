package privroute

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"dvpn-sim/internal/torpath"
)

func sixPoolRelays(t *testing.T) []RelayDescriptor {
	t.Helper()
	relays := testRelays(t)
	relays[4].Status = torpath.StatusNormal
	sixth := relays[0]
	sixth.Pub, _ = genX25519(t)
	sixth.ReceiptPub, _ = genX25519(t)
	sixth.AS, sixth.Addr = "AS6", "127.0.0.1:18006"
	relays = append(relays, sixth)
	return relays
}

func TestRoutePoolPolicies(t *testing.T) {
	_, signer := testCommittee(t)
	suite, pub := signer.Suite, signer.PubDKG
	now := time.Unix(1800000000, 0)
	client, key := genX25519(t)
	relays := sixPoolRelays(t)
	dirFor := func(n int) *RelayDirectory {
		dir, _, err := SignRelayDirectory(t.Context(), suite, pub, 1, relays[:n], nil, now, time.Minute, signer)
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for _, tc := range []struct {
		n, cap         int
		policy         DisjointPolicy
		count, overlap int
	}{{5, 4, DisjointStrict, 1, 0}, {5, 4, DisjointBestEffort, 2, 1}, {5, 1, DisjointBestEffort, 1, 0}, {6, 1, DisjointStrict, 2, 0}, {6, 4, DisjointBestEffort, 2, 0}} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			dir := dirFor(tc.n)
			c := torpath.MultiObjectiveConstraints{SelectionConstraints: torpath.SelectionConstraints{ReuseCap: tc.cap}}
			pools, _, err := AssignPrivateRoutePool(t.Context(), suite, pub, dir, [][]byte{client}, [32]byte{42}, c, 2, tc.policy, now, 2*time.Minute, signer)
			if err != nil || len(pools) != 1 {
				t.Fatal(err)
			}
			pool := pools[0]
			if len(pool.Envelopes) != tc.count || pool.Shortfall != 2-tc.count || pool.OverlapCount[tc.count-1] != tc.overlap {
				t.Fatal("pool policy", pool.Shortfall, pool.OverlapCount)
			}
			legacy, _ := LookupTag(dir.DKGHash, dir.Epoch, client)
			if pool.Envelopes[0].LookupTag != legacy {
				t.Fatal("slot zero tag changed")
			}
			primary, err := OpenRoute(key, pool.Envelopes[0], suite, pub, dir, now)
			if err != nil || primary.ExpiresAt != dir.ExpiresAt {
				t.Fatal("legacy open", err)
			}
			legacyEnv, err := SealRoute(client, primary)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenRouteForSlot(key, legacyEnv, suite, pub, dir, now, 0); err != nil {
				t.Fatal(err)
			}
			primarySet := map[string]bool{}
			tokens := map[string]bool{}
			for slot, env := range pool.Envelopes {
				raw, _ := json.Marshal(env)
				if bytes.Contains(raw, []byte(hex.EncodeToString(client))) || bytes.Contains(raw, []byte(`"hops":`)) {
					t.Fatal("public envelope leaked route")
				}
				b, err := OpenRouteForSlot(key, env, suite, pub, dir, now, slot)
				if err != nil {
					t.Fatal(err)
				}
				overlap := 0
				for i, tk := range b.Tickets {
					if tk.Format != HopTicketFormat || tokens[string(tk.Token)] || tk.Verify(suite, pub, b.Hops[i].Pub, now) != nil {
						t.Fatal("invalid or reused ticket")
					}
					tokens[string(tk.Token)] = true
					if slot == 0 {
						primarySet[string(tk.RelayPub)] = true
					} else if primarySet[string(tk.RelayPub)] {
						overlap++
					}
				}
				if overlap != pool.OverlapCount[slot] {
					t.Fatal("misreported overlap")
				}
				if slot == 0 {
					continue
				}
				if _, err := OpenRoute(key, env, suite, pub, dir, now); err == nil {
					t.Fatal("backup opened as primary")
				}
				if _, err := OpenRouteForSlot(key, env, suite, pub, dir, now.Add(61*time.Second), slot); err == nil {
					t.Fatal("expired")
				}
				_, wrong := genX25519(t)
				if _, err := OpenRouteForSlot(wrong, env, suite, pub, dir, now, slot); err == nil {
					t.Fatal("wrong recipient")
				}
				forged := *env
				forged.LookupTag, _ = LookupTagForSlot(dir.DKGHash, dir.Epoch, client, 2)
				if _, err := OpenRouteForSlot(key, &forged, suite, pub, dir, now, 2); err == nil {
					t.Fatal("relabel accepted")
				}
				for _, tk := range b.Tickets {
					tk.Token[0] ^= 1
					bad, err := SealRouteForSlot(client, b, slot)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := OpenRouteForSlot(key, bad, suite, pub, dir, now, slot); err == nil {
						t.Fatal("tampered ticket accepted")
					}
					tk.Token[0] ^= 1
				}
			}
		})
	}
	// A cost-only primary must leave three ASes available even with a
	// 2+2+1+1 distribution and cheap singleton ASes.
	relays[3].AS, relays[4].AS = relays[0].AS, relays[1].AS
	relays[2].Price, relays[5].Price = 1, 1
	for _, i := range []int{0, 1, 3, 4} {
		relays[i].Price = 5
	}
	dir := dirFor(6)
	c := torpath.MultiObjectiveConstraints{SelectionConstraints: torpath.SelectionConstraints{ReuseCap: 1}}
	c.Strategy = torpath.LowCost
	skew, _, err := AssignPrivateRoutePool(t.Context(), suite, pub, dir, [][]byte{client}, [32]byte{}, c, 2, DisjointStrict, now, time.Minute, signer)
	if err != nil || skew[0].Shortfall != 0 || skew[0].OverlapCount[1] != 0 {
		t.Fatal("AS partition", err)
	}
	second, _ := genX25519(t)
	pools, _, err := AssignPrivateRoutePool(t.Context(), suite, pub, dir, [][]byte{client, second}, [32]byte{}, c, 2, DisjointStrict, now, time.Minute, signer)
	if err != nil || pools[0].Shortfall != 1 || pools[1].Shortfall != 1 {
		t.Fatal("shared reservations", err)
	}
	signer.Shares = signer.Shares[:1]
	if _, _, err := AssignPrivateRoutePool(t.Context(), suite, pub, dir, [][]byte{client}, [32]byte{}, c, 2, DisjointStrict, now, time.Minute, signer); err == nil {
		t.Fatal("one signer")
	}
}

func TestPoolRejectsOversizedMaxPaths(t *testing.T) {
	_, signer := testCommittee(t)
	now := time.Unix(1800000000, 0)
	client, _ := genX25519(t)
	c := torpath.MultiObjectiveConstraints{SelectionConstraints: torpath.SelectionConstraints{ReuseCap: 1}}
	for _, v := range []int64{0, math.MaxUint32} {
		if int64(int(v)) != v {
			continue
		}
		relays := testRelays(t)[:3]
		for i := range relays {
			relays[i].MaxPaths = int(v)
			relays[i].MaxBytes = 1024
		}
		dir, _, err := SignRelayDirectory(t.Context(), signer.Suite, signer.PubDKG, 1, relays, nil, now, time.Minute, signer)
		if err != nil {
			t.Fatal(err)
		}
		assign := func() error {
			_, _, err := AssignPrivateRoutePool(t.Context(), signer.Suite, signer.PubDKG, dir, [][]byte{client}, [32]byte{}, c, 1, DisjointStrict, now, time.Minute, signer)
			return err
		}
		if err := assign(); err != nil {
			t.Fatal("legal capacity", v, err)
		}
		// Each invalid value has the same v1 representation as its signed boundary.
		invalid := int64(math.MaxUint32) + 1
		if v != 0 {
			invalid = -1
		}
		if int64(int(invalid)) != invalid {
			continue
		}
		dir.Relays[0].MaxPaths = int(invalid)
		if err := dir.Verify(signer.Suite, signer.PubDKG, now); err != nil {
			t.Fatal("expected identical v1 digest", err)
		}
		if err := assign(); err == nil {
			t.Fatal("accepted capacity", invalid)
		}
	}
}

func TestPoolRefreshPreservesReservations(t *testing.T) {
	_, signer := testCommittee(t)
	now := time.Unix(1800000000, 0)
	client, _ := genX25519(t)
	dir, _, err := SignRelayDirectory(t.Context(), signer.Suite, signer.PubDKG, 1, sixPoolRelays(t), nil, now, time.Minute, signer)
	if err != nil {
		t.Fatal(err)
	}
	initial := map[string]int{hex.EncodeToString(make([]byte, 32)): 1}
	c := torpath.MultiObjectiveConstraints{SelectionConstraints: torpath.SelectionConstraints{ReuseCap: 1}, InitialUsage: initial}
	assign := func() ([]RoutePoolBundle, *torpath.MultiObjectiveReport, error) {
		return AssignPrivateRoutePool(t.Context(), signer.Suite, signer.PubDKG, dir, [][]byte{client}, [32]byte{}, c, 2, DisjointStrict, now, time.Minute, signer)
	}
	pools, report, err := assign()
	if err != nil || pools[0].Shortfall != 0 {
		t.Fatal(err)
	}
	total := 0
	for _, u := range report.Usage {
		total += u.Uses
	}
	if total != 3 || len(initial) != 1 || len(pools[0].FinalUsage) != 7 {
		t.Fatal("primary counts or initial usage changed")
	}
	for _, d := range dir.Relays {
		if pools[0].FinalUsage[hex.EncodeToString(d.Pub)] != 1 {
			t.Fatal("missing slot reservation")
		}
	}
	c.InitialUsage = pools[0].FinalUsage
	if _, _, err := assign(); !errors.Is(err, torpath.ErrNoRoute) {
		t.Fatal("refresh oversubscribed pool", err)
	}
}

func TestBestEffortUsesRemainingCapacity(t *testing.T) {
	_, signer := testCommittee(t)
	now := time.Unix(1800000000, 0)
	client, _ := genX25519(t)
	dir, _, err := SignRelayDirectory(t.Context(), signer.Suite, signer.PubDKG, 1, sixPoolRelays(t), nil, now, time.Minute, signer)
	if err != nil {
		t.Fatal(err)
	}
	c := torpath.MultiObjectiveConstraints{SelectionConstraints: torpath.SelectionConstraints{ReuseCap: 2}, InitialUsage: map[string]int{}}
	for full := 1; full <= 2; full++ {
		c.InitialUsage[hex.EncodeToString(dir.Relays[full-1].Pub)] = 2
		for _, policy := range []DisjointPolicy{DisjointStrict, DisjointBestEffort} {
			pools, _, err := AssignPrivateRoutePool(t.Context(), signer.Suite, signer.PubDKG, dir, [][]byte{client}, [32]byte{}, c, 2, policy, now, time.Minute, signer)
			if err != nil {
				t.Fatal(err)
			}
			p := pools[0]
			if policy == DisjointStrict {
				if p.Shortfall != 1 {
					t.Fatal("strict policy relaxed")
				}
			} else if p.Shortfall != 0 || p.OverlapCount[1] != full {
				t.Fatal("unexpected overlap", full, p.OverlapCount)
			}
			for _, uses := range p.FinalUsage {
				if uses > 2 {
					t.Fatal("reuse cap exceeded")
				}
			}
		}
	}
}
