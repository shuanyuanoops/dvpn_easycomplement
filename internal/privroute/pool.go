package privroute

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
	"go.dedis.ch/kyber/v4/group/edwards25519"
)

type DisjointPolicy uint8

const (
	// DisjointStrict requires each backup to be disjoint from its primary.
	// Backups may share relays with each other, but cannot repeat a set.
	DisjointStrict DisjointPolicy = iota
	DisjointBestEffort
)

// RoutePoolBundle and the selection report are committee-local. Publish
// only individual envelopes, never the association between slots.
type RoutePoolBundle struct {
	Envelopes    []*EncryptedRouteEnvelope
	OverlapCount []int // against primary, indexed by slot including slot zero
	Shortfall    int
	// Committee-local epoch totals across all clients and slots, including
	// InitialUsage. Pass one snapshot to the next serialized refresh.
	FinalUsage map[string]int `json:"-"`
}

func LookupTagForSlot(dkgHash string, epoch uint64, clientPub []byte, slot int) (string, error) {
	tag, err := LookupTag(dkgHash, epoch, clientPub)
	if err != nil || slot == 0 {
		return tag, err
	}
	if slot < 0 {
		return "", errors.New("privroute: negative slot")
	}
	// Do not derive backup tags from the public primary tag alone.
	h := sha256.New()
	writeLP(h, []byte("dvpn-sim/privroute/slot/v1"))
	writeLP(h, []byte(tag))
	writeLP(h, clientPub)
	writeU64(h, uint64(slot))
	return hex.EncodeToString(h.Sum(nil)), nil
}

func SealRouteForSlot(clientPub []byte, bundle *ClientRouteBundle, slot int) (*EncryptedRouteEnvelope, error) {
	return sealRouteAt(clientPub, bundle, slot)
}

func OpenRouteForSlot(clientPriv []byte, env *EncryptedRouteEnvelope, suite *edwards25519.SuiteEd25519,
	pub *threshold.PublicDKG, dir *RelayDirectory, now time.Time, slot int) (*ClientRouteBundle, error) {
	if slot != 0 && now.IsZero() {
		return nil, errors.New("privroute: missing backup verification time")
	}
	b, err := openRouteAt(clientPriv, env, suite, pub, dir, now, slot)
	if err != nil || slot == 0 || dir == nil {
		return b, err
	}
	for _, hop := range b.Hops {
		desc, ok := dir.Lookup(hop.Pub)
		if !ok || desc.Gateway != hop.Gateway {
			return nil, errors.New("privroute: backup gateway mismatch")
		}
	}
	return b, nil
}

func rowKeys(row torpath.Row) [3]string {
	return [3]string{hex.EncodeToString(row.EntryPub), hex.EncodeToString(row.MiddlePub), hex.EncodeToString(row.ExitPub)}
}

type routeHistory struct {
	primary [3]string
	sets    map[[3]string]bool
}

func (r *routeHistory) reserve(row torpath.Row, usage map[string]int) int {
	keys := rowKeys(row)
	slices.Sort(keys[:])
	overlap := 0
	for _, k := range keys {
		usage[k]++
		if slices.Contains(r.primary[:], k) {
			overlap++
		}
	}
	if r.sets == nil {
		r.primary = keys
		r.sets = make(map[[3]string]bool)
	}
	r.sets[keys] = true
	return overlap
}

// selectBackup tries overlap counts in ascending order. Even a degraded
// route must replace at least one node and must use a new set of relays.
func (r routeHistory) selectBackup(client []byte, relays []torpath.RelayInfo, seed [32]byte, c torpath.MultiObjectiveConstraints, limit int) (torpath.Row, error) {
	budget := c.WithinBudget
	for overlap := 0; overlap <= limit; overlap++ {
		c.WithinBudget = func(path [3]torpath.RelayInfo) bool {
			var keys [3]string
			count := 0
			for i, relay := range path {
				keys[i] = hex.EncodeToString(relay.Pub)
				if slices.Contains(r.primary[:], keys[i]) {
					count++
				}
			}
			if count != overlap {
				return false
			}
			slices.Sort(keys[:])
			return !r.sets[keys] && (budget == nil || budget(path))
		}
		net, _, err := torpath.BuildMatrixMultiObjective([][]byte{client}, relays, seed, c)
		if err == nil {
			return net.Rows[0], nil
		}
		if !errors.Is(err, torpath.ErrNoRoute) {
			return torpath.Row{}, err
		}
	}
	return torpath.Row{}, torpath.ErrNoRoute
}

// AssignPrivateRoutePool reserves every primary before any backup. The
// report describes the primary matrix. All issued slots share the caps.
// Directory status is authoritative; metrics cannot override it.
func AssignPrivateRoutePool(ctx context.Context, suite *edwards25519.SuiteEd25519, pub *threshold.PublicDKG,
	dir *RelayDirectory, clients [][]byte, seed [32]byte, c torpath.MultiObjectiveConstraints,
	poolSize int, policy DisjointPolicy, now time.Time, ttl time.Duration, signer CommitteeSigner) ([]RoutePoolBundle, *torpath.MultiObjectiveReport, error) {
	if poolSize < 1 || policy > DisjointBestEffort || signer == nil || ttl <= 0 || now.IsZero() || suite == nil {
		return nil, nil, errors.New("privroute: invalid route pool request")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := dir.Verify(suite, pub, now); err != nil {
		return nil, nil, err
	}
	statuses := make(map[string]string)
	for _, d := range dir.Relays {
		// The signed v1 digest encodes only uint32 capacity.
		if d.MaxPaths < 0 || uint64(d.MaxPaths) > math.MaxUint32 {
			return nil, nil, errors.New("privroute: capacity outside directory v1 range")
		}
		key := hex.EncodeToString(d.Pub)
		status := strings.ToUpper(strings.TrimSpace(d.Status))
		// A newer local restriction can narrow the signed directory, never
		// relax it. WATCH in either source keeps its risk premium.
		if local, ok := c.Status[key]; ok && local != torpath.StatusNormal {
			status = local
		}
		statuses[key] = status
	}
	c.Status = statuses
	relays := dir.RelayInfos()
	net, report, err := torpath.BuildMatrixMultiObjective(clients, relays, seed, c)
	if err != nil {
		return nil, nil, err
	}
	// With uneven AS sizes a cheap primary might consume two scarce
	// ASes and leave only two for a backup. Prefer a feasible partition
	// when possible, without rejecting a legal primary on shortfall.
	if poolSize > 1 && len(report.Usage) >= 6 {
		counts := map[string]int{}
		for _, r := range report.Usage {
			counts[r.AS]++
		}
		if len(counts) < 6 {
			partition := c
			partition.WithinBudget = func(path [3]torpath.RelayInfo) bool {
				left := len(counts)
				for _, r := range path {
					if counts[r.AS] == 1 {
						left--
					}
				}
				return left >= 3 && (c.WithinBudget == nil || c.WithinBudget(path))
			}
			if alt, stats, e := torpath.BuildMatrixMultiObjective(clients, relays, seed, partition); e == nil {
				net, report = alt, stats
			} else if !errors.Is(e, torpath.ErrNoRoute) {
				return nil, nil, e
			}
		}
	}
	usage := make(map[string]int)
	maps.Copy(usage, c.InitialUsage)
	c.InitialUsage = usage
	results := make([]RoutePoolBundle, len(clients))
	histories := make([]routeHistory, len(clients))
	for _, row := range net.Rows {
		histories[row.ID].reserve(row, usage)
		results[row.ID].Shortfall = poolSize
	}
	primary, err := issueRows(ctx, suite, pub, dir, net.Rows, now, ttl, signer, 0)
	if err != nil {
		return nil, nil, err
	}
	for i, row := range net.Rows {
		b := &results[row.ID]
		b.Envelopes = []*EncryptedRouteEnvelope{primary[i]}
		b.OverlapCount = []int{0}
		b.Shortfall--
	}
	limit := 0
	// selectBackup tries 0, 1, then 2 only as needed against actual
	// remaining reservations and all of the original admission constraints.
	if policy == DisjointBestEffort {
		limit = 2
	}
	for slot := 1; slot < poolSize; slot++ {
		added := false
		for i, client := range clients {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			b := &results[i]
			if len(b.Envelopes) != slot {
				continue
			}
			row, err := histories[i].selectBackup(client, relays, seed, c, limit)
			if errors.Is(err, torpath.ErrNoRoute) {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			env, err := issueRows(ctx, suite, pub, dir, []torpath.Row{row}, now, ttl, signer, slot)
			if err != nil {
				return nil, nil, err
			}
			b.Envelopes = append(b.Envelopes, env[0])
			b.OverlapCount = append(b.OverlapCount, histories[i].reserve(row, usage))
			b.Shortfall--
			added = true
		}
		if !added {
			break
		}
	}
	for i := range results {
		results[i].FinalUsage = maps.Clone(usage)
	}
	return results, report, nil
}
