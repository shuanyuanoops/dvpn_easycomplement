package events

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/runtimeview"
)

const defaultRingCapacity = 512

type subscriber struct {
	filter func(runtimeview.Event) bool
	ch     chan runtimeview.Event
}

// BusStats reports lightweight SSE delivery observability counters.
type BusStats struct {
	PublishedTotal uint64 `json:"published_total"`
	DroppedSlow    uint64 `json:"dropped_slow"`
	Subscribers    int    `json:"subscribers"`
	RingBuffered   int    `json:"ring_buffered"`
}

// Bus is a thread-safe in-memory event log and role-filtered SSE fan-out hub.
// Every event payload is sanitized before retention or delivery.
type Bus struct {
	mu          sync.RWMutex
	nextID      uint64
	ring        []runtimeview.Event
	cap         int
	subs        map[uint64]*subscriber
	nextSub     uint64
	droppedSlow uint64
}

// NewBus returns a ready-to-use event bus with bounded history retention.
func NewBus(capacity int) *Bus {
	if capacity <= 0 {
		capacity = defaultRingCapacity
	}
	return &Bus{
		cap:  capacity,
		ring: make([]runtimeview.Event, 0, capacity),
		subs: make(map[uint64]*subscriber),
	}
}

// Publish records a sanitized event and fans it out to matching subscribers
// without ever blocking callers on slow browsers.
func (b *Bus) Publish(runID, eventType, scope, source string, payload map[string]any) runtimeview.Event {
	cleanPayload := runtimeview.SanitizeMap(payload)
	b.mu.Lock()
	b.nextID++
	ev := runtimeview.Event{
		ID:        b.nextID,
		Timestamp: time.Now().UTC(),
		RunID:     strings.TrimSpace(runID),
		Type:      strings.TrimSpace(eventType),
		Scope:     strings.TrimSpace(scope),
		Source:    strings.TrimSpace(source),
		Payload:   cleanPayload,
	}
	if len(b.ring) >= b.cap {
		copy(b.ring, b.ring[1:])
		b.ring[len(b.ring)-1] = ev
	} else {
		b.ring = append(b.ring, ev)
	}
	for _, sub := range b.subs {
		if sub.filter == nil || sub.filter(ev) {
			select {
			case sub.ch <- ev:
			default:
				// Drop oldest unread item on slow consumer so latest state still flows.
				b.droppedSlow++
				select {
				case <-sub.ch:
				default:
				}
				select {
				case sub.ch <- ev:
				default:
				}
			}
		}
	}
	b.mu.Unlock()
	return ev
}

// Stats returns current SSE event volume and slow-consumer drop metrics.
func (b *Bus) Stats() BusStats {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return BusStats{
		PublishedTotal: b.nextID,
		DroppedSlow:    b.droppedSlow,
		Subscribers:    len(b.subs),
		RingBuffered:   len(b.ring),
	}
}

// Subscribe returns matching historical events with ID > afterID plus a live
// channel and an unsubscribe callback.
func (b *Bus) Subscribe(filter func(runtimeview.Event) bool, afterID uint64) ([]runtimeview.Event, <-chan runtimeview.Event, func()) {
	b.mu.Lock()
	var history []runtimeview.Event
	for _, ev := range b.ring {
		if ev.ID <= afterID {
			continue
		}
		if filter == nil || filter(ev) {
			history = append(history, ev)
		}
	}
	b.nextSub++
	subID := b.nextSub
	sub := &subscriber{
		filter: filter,
		ch:     make(chan runtimeview.Event, 64),
	}
	b.subs[subID] = sub
	b.mu.Unlock()

	unsub := func() {
		b.mu.Lock()
		if s, ok := b.subs[subID]; ok {
			delete(b.subs, subID)
			close(s.ch)
		}
		b.mu.Unlock()
	}
	return history, sub.ch, unsub
}

// ScopeFilterFor returns the strict role-isolation predicate for SSE streams.
func ScopeFilterFor(callerScope string) func(runtimeview.Event) bool {
	cs := strings.TrimSpace(callerScope)
	switch {
	case cs == runtimeview.ScopeLab:
		// Lab Console observes low-frequency lifecycle, settlement, circuit transitions,
		// and runtime errors — intentionally excluding high-frequency per-relay counter
		// ticks (relay.metrics_snapshot) to prevent refresh amplification across 3 relays.
		return func(ev runtimeview.Event) bool {
			return ev.Scope == runtimeview.ScopeLab ||
				ev.Type == runtimeview.EventProcessStateChanged ||
				ev.Type == runtimeview.EventSettlementCompleted ||
				ev.Type == runtimeview.EventRuntimeError ||
				ev.Type == runtimeview.EventClientCircuitStateChanged
		}
	case cs == runtimeview.ScopeClient:
		// Client UI strictly sees ONLY client-scoped events!
		return func(ev runtimeview.Event) bool {
			return ev.Scope == runtimeview.ScopeClient
		}
	case cs == runtimeview.ScopeDest:
		// Destination / Bob Receiver UI strictly sees ONLY dest-scoped delivery events!
		return func(ev runtimeview.Event) bool {
			return ev.Scope == runtimeview.ScopeDest
		}
	case cs == runtimeview.ScopeMarket:
		// Market & Smart Routing UI strictly sees ONLY market-scoped events!
		return func(ev runtimeview.Event) bool {
			return ev.Scope == runtimeview.ScopeMarket
		}
	case strings.HasPrefix(cs, "relay:"):
		// Each Relay UI strictly sees ONLY its own relay:<id> events!
		return func(ev runtimeview.Event) bool {
			return ev.Scope == cs
		}
	default:
		return func(runtimeview.Event) bool { return false }
	}
}

// ServeSSE streams authorized events over text/event-stream with Last-Event-ID
// replay and periodic keepalive comments.
func (b *Bus) ServeSSE(w http.ResponseWriter, r *http.Request, callerScope string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	var afterID uint64
	if rawLast := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawLast != "" {
		if parsed, err := strconv.ParseUint(rawLast, 10, 64); err == nil {
			afterID = parsed
		}
	} else if rawQ := strings.TrimSpace(r.URL.Query().Get("after")); rawQ != "" {
		if parsed, err := strconv.ParseUint(rawQ, 10, 64); err == nil {
			afterID = parsed
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	history, ch, unsub := b.Subscribe(ScopeFilterFor(callerScope), afterID)
	defer unsub()

	writeEv := func(ev runtimeview.Event) bool {
		raw, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, raw); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	for _, ev := range history {
		if !writeEv(ev) {
			return
		}
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			if !writeEv(ev) {
				return
			}
		}
	}
}
