package scenario

import (
	"math"
	"sort"
	"sync"
	"time"
)

const perfRingCapacity = 128

// RoutePerfStats reports bounded rolling latency and response-size statistics
// for a single HTTP route without ever storing request payloads or secrets.
type RoutePerfStats struct {
	Count     uint64  `json:"count"`
	SlowCount uint64  `json:"slow_count"` // duration > 100ms
	P50MS     float64 `json:"p50_ms"`
	P95MS     float64 `json:"p95_ms"`
	MaxMS     float64 `json:"max_ms"`
	AvgBytes  int64   `json:"avg_bytes"`
	LastBytes int     `json:"last_bytes"`
}

type routePerfBucket struct {
	count      uint64
	slowCount  uint64
	totalBytes int64
	lastBytes  int
	maxMS      float64
	samples    [perfRingCapacity]float64
	sampleLen  int
	nextIdx    int
}

// apiPerfTracker is a thread-safe bounded latency/size recorder per canonical route.
type apiPerfTracker struct {
	mu      sync.Mutex
	buckets map[string]*routePerfBucket
}

func newAPIPerfTracker() *apiPerfTracker {
	return &apiPerfTracker{
		buckets: make(map[string]*routePerfBucket),
	}
}

// Record logs one completed HTTP request duration and response byte count.
func (t *apiPerfTracker) Record(route string, dur time.Duration, respBytes int) {
	if t == nil || route == "" {
		return
	}
	ms := float64(dur.Microseconds()) / 1000.0
	if ms < 0 {
		ms = 0
	}
	if respBytes < 0 {
		respBytes = 0
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	b := t.buckets[route]
	if b == nil {
		b = &routePerfBucket{}
		t.buckets[route] = b
	}
	b.count++
	if dur > 100*time.Millisecond {
		b.slowCount++
	}
	b.totalBytes += int64(respBytes)
	b.lastBytes = respBytes
	if ms > b.maxMS {
		b.maxMS = ms
	}
	b.samples[b.nextIdx] = ms
	b.nextIdx = (b.nextIdx + 1) % perfRingCapacity
	if b.sampleLen < perfRingCapacity {
		b.sampleLen++
	}
}

// Snapshot returns a point-in-time map of canonical route stats.
func (t *apiPerfTracker) Snapshot() map[string]RoutePerfStats {
	if t == nil {
		return map[string]RoutePerfStats{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	out := make(map[string]RoutePerfStats, len(t.buckets))
	for route, b := range t.buckets {
		var p50, p95 float64
		if b.sampleLen > 0 {
			cp := make([]float64, b.sampleLen)
			copy(cp, b.samples[:b.sampleLen])
			sort.Float64s(cp)
			p50 = percentileSorted(cp, 0.50)
			p95 = percentileSorted(cp, 0.95)
		}
		var avgBytes int64
		if b.count > 0 {
			avgBytes = b.totalBytes / int64(b.count)
		}
		out[route] = RoutePerfStats{
			Count:     b.count,
			SlowCount: b.slowCount,
			P50MS:     round2(p50),
			P95MS:     round2(p95),
			MaxMS:     round2(b.maxMS),
			AvgBytes:  avgBytes,
			LastBytes: b.lastBytes,
		}
	}
	return out
}

func percentileSorted(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
