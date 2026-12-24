package scenario

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

// The worker only reads committed journal snapshots and the append-only WAL.
// The treasury remains authoritative across reconnects and worker restarts.
type paymentStats struct {
	Paid         uint64 `json:"paid"`
	Updates      int    `json:"updates"`
	Errors       int    `json:"errors"`
	Expired      int    `json:"expired_unpaid"`
	Unpaid       uint64 `json:"unpaid_bytes"`
	OnlinePaid   uint64 `json:"online_paid"`
	DuringHTTP   uint64 `json:"during_http"`
	HTTPMeasured bool   `json:"http_measured"`
	FirstHTTPUS  int64  `json:"first_http_us,omitempty"`
}
type payout struct {
	at     int64
	amount uint64
}
type backgroundSettlement struct {
	stop, done   chan struct{}
	mu           sync.Mutex
	disconnectAt time.Time
	stats        paymentStats
	times        []payout
	offsets      map[string]int64
	queue        map[string]*payable
	expired      map[string]uint64
}
type payable struct {
	id       string
	r        *onionmeter.LinkReceipt
	first    time.Time
	attempts int
	next     time.Time
}

func (s *backgroundSettlement) snapshot() paymentStats {
	if s == nil {
		return paymentStats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
func (s *backgroundSettlement) measure(tr *DPTrafficResp) paymentStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.stats
	out.HTTPMeasured = tr.StartedUS > 0 && tr.TotalUS > 0
	for _, p := range s.times {
		if p.at >= tr.StartedUS && p.at <= tr.StartedUS+tr.TotalUS {
			if out.DuringHTTP == 0 {
				out.FirstHTTPUS = p.at - tr.StartedUS
			}
			out.DuringHTTP += p.amount
		}
	}
	return out
}
func (m *Manager) startSettler() {
	m.mu.RLock()
	enabled := m.transfer.streaming() || (m.autoSettle && (m.profile == ProfileSchemeALocal || m.profile == ProfileSchemeAEVMLocal))
	m.mu.RUnlock()
	if !enabled {
		return
	}
	s := &backgroundSettlement{stop: make(chan struct{}), done: make(chan struct{}), offsets: map[string]int64{}, queue: map[string]*payable{}}
	m.mu.Lock()
	m.settler = s
	m.mu.Unlock()
	go func() {
		defer close(s.done)
		tick := time.NewTicker(30 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-tick.C:
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				err := m.payPass(ctx, s, false)
				cancel()
				if err != nil {
					s.mu.Lock()
					s.stats.Errors++
					s.mu.Unlock()
				}
			}
		}
	}()
}

func (s *backgroundSettlement) disconnecting() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disconnectAt.IsZero() {
		s.disconnectAt = time.Now()
	}
}

// Caller holds op. Stop after the client and relay WAL flushes, before escrow
// shutdown. A bounded last pass also covers late ACKs and partial RPC failure.
func (m *Manager) finishSettler(parent context.Context) error {
	s := m.settler
	if s == nil {
		return nil
	}
	select {
	case <-s.done:
	default:
		close(s.stop)
		<-s.done
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 6*time.Second)
	defer cancel()
	var err error
	for i := 0; i < 3; i++ {
		if i != 0 {
			time.Sleep(60 * time.Millisecond)
		}
		err = m.payPass(ctx, s, true)
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	return err
}

// Never open a live WAL with the repairing writer. Do not advance past an
// incomplete final line. The next pass will retry the same offset.
func (s *backgroundSettlement) scan(id, path, sender string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Seek(s.offsets[id], io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := br.ReadSlice('\n')
		if err == io.EOF {
			if len(line) > 0 {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		if err != nil {
			return err
		}
		var r onionmeter.LinkReceipt
		if json.Unmarshal(line, &r) != nil || hex.EncodeToString(r.SenderPub) != sender || r.VerifyDualSigned() != nil {
			return errUnverified
		}
		prev := s.queue[r.GrantHash]
		if prev == nil || prev.r.Seq < r.Seq {
			item := &payable{id: id, r: &r, first: time.Now()}
			if prev != nil {
				item.first = prev.first
			}
			s.queue[r.GrantHash] = item
		} else if prev.r.Seq == r.Seq && !reflect.DeepEqual(prev.r, &r) {
			return errUnverified
		}
		s.offsets[id] += int64(len(line))
	}
}

func shouldPay(delta uint64, age, until time.Duration, final bool) bool {
	return delta > 0 && (final || delta >= 7200 || age >= 150*time.Millisecond || until <= 2*time.Second)
}

func (m *Manager) payPass(ctx context.Context, s *backgroundSettlement, final bool) error {
	m.settleMu.Lock()
	defer m.settleMu.Unlock()
	m.mu.RLock()
	rd, ids, url := m.runDir, m.relayIdentities, m.escrowURL
	m.mu.RUnlock()
	var failure error
	for _, id := range DefaultRelayIDs {
		if err := s.scan(id, filepath.Join(rd.RelayDir(id), "receipts.wal.jsonl"), ids[id].ReceiptPubHex); err != nil {
			failure = errUnverified
		}
	}
	if len(s.queue) == 0 {
		return failure
	}
	grants, err := m.allConfirmedGrants(rd)
	if err != nil || len(grants) == 0 {
		return errUnverified
	}
	var order []*onionmeter.LinkGrant
	for _, g := range grants {
		if item := s.queue[g.GrantHash]; item != nil {
			order = append(order, g)
		}
	}
	if len(order) != len(s.queue) && final {
		failure = errUnverified
	}
	sort.Slice(order, func(i, k int) bool { return order[i].ExpiresAt < order[k].ExpiresAt })
	cli := escrow.NewHTTPClient(url) // anonymous, no role token
	for _, g := range order {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		h := g.GrantHash
		item := s.queue[h]
		r, id := item.r, item.id
		pub := ids[id].ReceiptPubHex
		// One stable block per grant. Do not apply a stale batch timestamp
		// after earlier Anvil transactions advanced the chain.
		b, err := m.readBook(ctx, []*onionmeter.LinkGrant{g})
		if err != nil {
			failure = errUnverified
			continue
		}
		v := b.rows[h]
		if r.Seq < v.lastSeq && r.CumBytes <= v.paidBytes {
			delete(s.queue, h)
			continue
		}
		sample, err := b.pendingFor(pub, []*onionmeter.LinkReceipt{r})
		if err != nil {
			failure = err
			continue
		}
		if r.CumBytes == v.paidBytes {
			delete(s.queue, h)
			continue
		}
		if b.now.After(v.deadline) || v.refunded {
			s.mu.Lock()
			if s.expired == nil {
				s.expired = map[string]uint64{}
			}
			if _, seen := s.expired[h]; !seen {
				s.stats.Expired++
			}
			if delta := r.CumBytes - v.paidBytes; delta > s.expired[h] {
				s.stats.Unpaid += delta - s.expired[h]
				s.expired[h] = delta
			}
			s.mu.Unlock()
			delete(s.queue, h)
			continue
		}
		if v.blocked || v.disputed {
			if final {
				failure = errUnverified
			}
			continue
		}
		if !final && (item.attempts >= 3 || time.Now().Before(item.next)) {
			continue
		}
		if !shouldPay(r.CumBytes-v.paidBytes, time.Since(item.first), v.deadline.Sub(b.now), final) {
			continue
		}
		res, err := cli.SettleReceipt(ctx, r)
		at := time.Now()
		if err != nil || res == nil || res.GrantHash != h || res.SenderPub != pub || res.TotalBytes != r.CumBytes ||
			res.PricePerByte != g.PricePerByte || res.DeltaAmount != sample.amount || res.DeltaBytes != r.CumBytes-v.paidBytes || res.TotalAmount != r.CumBytes*g.PricePerByte {
			item.attempts++
			item.next = at.Add(time.Duration(item.attempts) * 100 * time.Millisecond)
			failure = errors.New("后台结算未确认，请核对账本并重试")
			continue
		}
		delete(s.queue, h)
		s.mu.Lock()
		s.stats.Updates++
		s.stats.Paid += res.DeltaAmount
		if !final && (s.disconnectAt.IsZero() || at.Before(s.disconnectAt)) {
			s.stats.OnlinePaid += res.DeltaAmount
			if len(s.times) < 4096 {
				s.times = append(s.times, payout{at.UnixMicro(), res.DeltaAmount})
			}
		}
		s.mu.Unlock()
		if bal, err := cli.RelayBalance(ctx, pub); err == nil {
			m.mu.Lock()
			delete(m.cachedPending, id)
			m.cachedRelayBals[id] = cachedRelayBal{balance: bal, status: "VERIFIED", hasVerified: true, lastVerifiedAt: at, updatedAt: at}
			m.mu.Unlock()
			m.bus.Publish(rd.RunID, runtimeview.EventSettlementCompleted, runtimeview.RelayScope(id), "automatic", map[string]any{"settled_balance": bal})
		}
	}
	return failure
}
