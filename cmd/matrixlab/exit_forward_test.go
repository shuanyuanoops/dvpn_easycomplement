package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/padding"
	"dvpn-sim/internal/usage"
)

type fakeExitWriter struct {
	mu      sync.Mutex
	writes  int
	packets [][]byte
	err     error
	shortBy int
	delay   time.Duration
}

func (w *fakeExitWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes++
	w.packets = append(w.packets, append([]byte(nil), p...))
	err, shortBy, delay := w.err, w.shortBy, w.delay
	w.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if err != nil {
		return 0, err
	}
	if shortBy > 0 {
		n := len(p) - shortBy
		if n < 0 {
			n = 0
		}
		return n, nil
	}
	return len(p), nil
}

func (w *fakeExitWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writes
}

func (w *fakeExitWriter) packet(i int) []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	if i < 0 || i >= len(w.packets) {
		return nil
	}
	return append([]byte(nil), w.packets[i]...)
}

type exitForwardFixture struct {
	t          *testing.T
	rs         *relaySession
	clientSess *sessionState
}

func newExitForwardFixture(t *testing.T) *exitForwardFixture {
	t.Helper()
	client := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)
	tr := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())
	pol, err := padding.New(padding.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tr.rs.pad = pol
	clientSess, exitSess := newTestSessionPair(t, client, exit)
	tr.rs.session = exitSess
	return &exitForwardFixture{t: t, rs: tr.rs, clientSess: clientSess}
}

func (f *exitForwardFixture) sealed(payload []byte, nonce uint64) []byte {
	f.t.Helper()
	inner, err := f.clientSess.sealForward(payload, frame.TypeForward, nonce)
	if err != nil {
		f.t.Fatal(err)
	}
	return inner
}

func (f *exitForwardFixture) rawWithInner(inner []byte, outerSeq uint64) []byte {
	f.t.Helper()
	return sessionDataFrame(f.t, f.rs, inner, outerSeq)
}

func (f *exitForwardFixture) raw(payload []byte, nonce, outerSeq uint64) []byte {
	f.t.Helper()
	return f.rawWithInner(f.sealed(payload, nonce), outerSeq)
}

// A complete TUN write commits exactly one receiver receipt, quota unit and
// claim increment. An outer replay of the successful seq only resends the
// cached receipt and never writes TUN or meters again.
func TestExitForwardSuccessCommitsOnceAndReplaysCachedReceipt(t *testing.T) {
	f := newExitForwardFixture(t)
	q := newUsageQuota(&usage.Grant{MaxBytes: 1 << 20, MaxPackets: 100})
	writer := &fakeExitWriter{}
	raw := f.raw([]byte("payload-one"), 1, 1)
	af := decode(t, raw)
	wire := int64(len(af.Inner))

	delivered := 0
	var claimBytes int64
	claimPackets := 0
	cfg := exitForwardConfig{
		quota:    q,
		writer:   writer,
		frameLen: 1200,
		onDelivered: func(d exitForwardResult) {
			delivered++
			claimBytes += d.WireBytes
			claimPackets++
		},
	}

	res, err := f.rs.handleExitForward(af, cfg)
	if err != nil {
		t.Fatalf("complete TUN write rejected: %v", err)
	}
	if !res.Delivered || res.Replayed || res.Dropped {
		t.Fatalf("unexpected success result: %+v", res)
	}
	if writer.count() != 1 || string(writer.packet(0)) != "payload-one" {
		t.Fatalf("writer count=%d packet=%q", writer.count(), writer.packet(0))
	}
	if delivered != 1 || claimBytes != wire || claimPackets != 1 {
		t.Fatalf("claim callback delivered=%d bytes=%d packets=%d, want 1/%d/1", delivered, claimBytes, claimPackets, wire)
	}
	usedB, usedP := q.Used()
	if usedB != wire || usedP != 1 {
		t.Fatalf("quota used=%d/%d, want %d/1", usedB, usedP, wire)
	}
	if rb, rp := q.Reserved(); rb != 0 || rp != 0 {
		t.Fatalf("quota reservation leaked: %d/%d", rb, rp)
	}
	if !f.rs.inFwdRecv.Has(1) {
		t.Fatal("committed seq not recorded")
	}
	if c := f.rs.inFwdRecv.Counters().Forward; c.Frames != 1 || c.WireBytes != uint64(wire) {
		t.Fatalf("receiver counters after success = %+v", c)
	}

	batches := f.rs.inFwdRecv.FlushAll()
	if len(batches) != 1 {
		t.Fatalf("flushed %d batches after one success, want 1", len(batches))
	}
	receipt := batches[0]
	if receipt.LinkID != "matrix/2" || receipt.Direction != frame.Forward ||
		receipt.AcceptedFrames != 1 || receipt.AcceptedBytes != uint64(wire) {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}

	// Outer seq replay after the batch closed: return the identical cached
	// receipt, no second TUN write, no second receiver accept or claim.
	res2, err := f.rs.handleExitForward(decode(t, raw), cfg)
	if err != nil {
		t.Fatalf("outer replay rejected: %v", err)
	}
	if !res2.Replayed || res2.Delivered || res2.Dropped || len(res2.Batches) != 1 {
		t.Fatalf("unexpected replay result: %+v", res2)
	}
	if res2.Batches[0].BatchID != receipt.BatchID {
		t.Fatalf("replay batch=%d, want cached %d", res2.Batches[0].BatchID, receipt.BatchID)
	}
	if writer.count() != 1 {
		t.Fatalf("outer replay wrote TUN again: writes=%d", writer.count())
	}
	if delivered != 1 || claimBytes != wire || claimPackets != 1 {
		t.Fatalf("outer replay moved claim counters: %d/%d/%d", delivered, claimBytes, claimPackets)
	}
	if b, p := q.Used(); b != wire || p != 1 {
		t.Fatalf("outer replay moved quota: %d/%d", b, p)
	}
	if c := f.rs.inFwdRecv.Counters().Forward; c.Frames != 1 || c.WireBytes != uint64(wire) {
		t.Fatalf("outer replay moved receiver counters: %+v", c)
	}
	if again := f.rs.inFwdRecv.FlushAll(); len(again) != 0 {
		t.Fatalf("outer replay created %d new receipts", len(again))
	}
}

func TestExitForwardWriteFailureDoesNotConfirmOrCharge(t *testing.T) {
	cases := []struct {
		name   string
		writer *fakeExitWriter
	}{
		{name: "error", writer: &fakeExitWriter{err: errors.New("tun write failed")}},
		{name: "short write", writer: &fakeExitWriter{shortBy: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newExitForwardFixture(t)
			raw := f.raw([]byte("payload-fail"), 1, 1)
			af := decode(t, raw)
			wire := int64(len(af.Inner))
			q := newUsageQuota(&usage.Grant{MaxBytes: wire, MaxPackets: 1})
			delivered := 0
			cfg := exitForwardConfig{
				quota:    q,
				writer:   tc.writer,
				frameLen: 1200,
				onDelivered: func(exitForwardResult) {
					delivered++
				},
			}

			res, err := f.rs.handleExitForward(af, cfg)
			if err == nil {
				t.Fatal("failed/short TUN write was accepted")
			}
			if res.Delivered || res.Replayed || res.Dropped || len(res.Batches) != 0 {
				t.Fatalf("failure reported confirmation: %+v", res)
			}
			if tc.writer.count() != 1 {
				t.Fatalf("writer calls=%d, want 1", tc.writer.count())
			}
			if delivered != 0 {
				t.Fatalf("failed write moved claim counter: %d", delivered)
			}
			if b, p := q.Used(); b != 0 || p != 0 {
				t.Fatalf("failed write consumed quota: %d/%d", b, p)
			}
			if b, p := q.Reserved(); b != 0 || p != 0 {
				t.Fatalf("failed write leaked reservation: %d/%d", b, p)
			}
			if f.rs.inFwdRecv.Has(1) || f.rs.inFwdRecv.Counters().Forward.Frames != 0 ||
				len(f.rs.inFwdRecv.FlushAll()) != 0 {
				t.Fatal("failed write generated a receiver accept or receipt")
			}

			// The released reservation must let a later complete write use the
			// exact same cap.
			okWriter := &fakeExitWriter{}
			cfg.writer = okWriter
			raw2 := f.raw([]byte("payload-fail"), 2, 2)
			res2, err := f.rs.handleExitForward(decode(t, raw2), cfg)
			if err != nil {
				t.Fatalf("released reservation did not allow a later frame: %v", err)
			}
			if !res2.Delivered || delivered != 1 {
				t.Fatalf("later complete write result=%+v delivered=%d", res2, delivered)
			}
			if b, p := q.Used(); b != wire || p != 1 {
				t.Fatalf("later write quota used=%d/%d, want %d/1", b, p, wire)
			}
		})
	}
}

func TestExitForwardDropForwardDoesNotConfirmOrCharge(t *testing.T) {
	f := newExitForwardFixture(t)
	q := newUsageQuota(&usage.Grant{MaxBytes: 1 << 20, MaxPackets: 100})
	writer := &fakeExitWriter{}
	raw := f.raw([]byte("payload-drop"), 1, 1)
	af := decode(t, raw)
	delivered := 0
	res, err := f.rs.handleExitForward(af, exitForwardConfig{
		quota:    q,
		writer:   writer,
		drop:     true,
		frameLen: 1200,
		onDelivered: func(exitForwardResult) {
			delivered++
		},
	})
	if err != nil {
		t.Fatalf("drop-forward returned error: %v", err)
	}
	if !res.Dropped || res.Delivered || res.Replayed || len(res.Batches) != 0 {
		t.Fatalf("unexpected drop result: %+v", res)
	}
	if writer.count() != 0 {
		t.Fatalf("drop-forward wrote TUN %d times", writer.count())
	}
	if delivered != 0 {
		t.Fatalf("drop-forward moved claim counter: %d", delivered)
	}
	if b, p := q.Used(); b != 0 || p != 0 {
		t.Fatalf("drop-forward consumed quota: %d/%d", b, p)
	}
	if b, p := q.Reserved(); b != 0 || p != 0 {
		t.Fatalf("drop-forward leaked reservation: %d/%d", b, p)
	}
	if f.rs.inFwdRecv.Has(1) || f.rs.inFwdRecv.Counters().Forward.Frames != 0 ||
		len(f.rs.inFwdRecv.FlushAll()) != 0 {
		t.Fatal("drop-forward generated a receiver accept or receipt")
	}
}

// The non-TUN echo/test path has its own send-success boundary: its failure
// must release quota and leave no receipt, while a complete echo send commits
// exactly once.
func TestExitForwardNonTUNEchoRequiresCompleteSend(t *testing.T) {
	f := newExitForwardFixture(t)
	q := newUsageQuota(&usage.Grant{MaxBytes: 1 << 20, MaxPackets: 10})
	raw := f.raw([]byte("payload-echo"), 1, 1)
	af := decode(t, raw)
	wire := int64(len(af.Inner))
	delivered := 0

	res, err := f.rs.handleExitForward(af, exitForwardConfig{
		quota:    q,
		frameLen: 1200,
		echo: func([]byte) error {
			return errors.New("echo send failed")
		},
		onDelivered: func(exitForwardResult) {
			delivered++
		},
	})
	if err == nil {
		t.Fatal("failed echo send was accepted")
	}
	if res.Delivered || res.Replayed || res.Dropped || len(res.Batches) != 0 {
		t.Fatalf("failed echo reported confirmation: %+v", res)
	}
	if delivered != 0 {
		t.Fatalf("failed echo moved claim counter: %d", delivered)
	}
	if b, p := q.Used(); b != 0 || p != 0 {
		t.Fatalf("failed echo consumed quota: %d/%d", b, p)
	}
	if b, p := q.Reserved(); b != 0 || p != 0 {
		t.Fatalf("failed echo leaked reservation: %d/%d", b, p)
	}
	if f.rs.inFwdRecv.Has(1) || f.rs.inFwdRecv.Counters().Forward.Frames != 0 ||
		len(f.rs.inFwdRecv.FlushAll()) != 0 {
		t.Fatal("failed echo generated a receiver accept or receipt")
	}

	var echoed []byte
	res2, err := f.rs.handleExitForward(decode(t, f.raw([]byte("payload-echo"), 2, 2)), exitForwardConfig{
		quota:    q,
		frameLen: 1200,
		echo: func(p []byte) error {
			echoed = append([]byte(nil), p...)
			return nil
		},
		onDelivered: func(exitForwardResult) {
			delivered++
		},
	})
	if err != nil {
		t.Fatalf("complete echo send rejected: %v", err)
	}
	if !res2.Delivered || delivered != 1 || string(echoed) != "payload-echo" {
		t.Fatalf("echo success result=%+v delivered=%d echoed=%q", res2, delivered, echoed)
	}
	if b, p := q.Used(); b != wire || p != 1 {
		t.Fatalf("echo success quota used=%d/%d, want %d/1", b, p, wire)
	}
	if got := f.rs.inFwdRecv.FlushAll(); len(got) != 1 || got[0].AcceptedFrames != 1 {
		t.Fatalf("echo success receipt = %+v", got)
	}
}

// Replaying the inner session nonce under a new outer seq must still be
// rejected after the first frame was successfully delivered.
func TestExitForwardSessionNonceReplayStillRejected(t *testing.T) {
	f := newExitForwardFixture(t)
	q := newUsageQuota(&usage.Grant{MaxBytes: 1 << 20, MaxPackets: 100})
	writer := &fakeExitWriter{}
	inner := f.sealed([]byte("payload"), 1)
	raw1 := f.rawWithInner(inner, 1)
	delivered := 0
	cfg := exitForwardConfig{
		quota:    q,
		writer:   writer,
		frameLen: 1200,
		onDelivered: func(exitForwardResult) {
			delivered++
		},
	}
	res1, err := f.rs.handleExitForward(decode(t, raw1), cfg)
	if err != nil || !res1.Delivered {
		t.Fatalf("first frame failed: res=%+v err=%v", res1, err)
	}
	usedB, usedP := q.Used()

	raw2 := f.rawWithInner(inner, 2)
	res2, err := f.rs.handleExitForward(decode(t, raw2), cfg)
	if err == nil {
		t.Fatal("inner session nonce replay under a new outer seq was accepted")
	}
	if res2.Delivered || res2.Replayed || len(res2.Batches) != 0 {
		t.Fatalf("nonce replay returned confirmation: %+v", res2)
	}
	if writer.count() != 1 {
		t.Fatalf("nonce replay wrote TUN again: writes=%d", writer.count())
	}
	if delivered != 1 {
		t.Fatalf("nonce replay moved claim counter: %d", delivered)
	}
	if b, p := q.Used(); b != usedB || p != usedP {
		t.Fatalf("nonce replay moved quota: %d/%d -> %d/%d", usedB, usedP, b, p)
	}
	if f.rs.inFwdRecv.Has(2) || f.rs.inFwdRecv.Counters().Forward.Frames != 1 {
		t.Fatalf("nonce replay moved receiver state: has=%v counters=%+v",
			f.rs.inFwdRecv.Has(2), f.rs.inFwdRecv.Counters().Forward)
	}
	if got := f.rs.inFwdRecv.FlushAll(); len(got) != 1 || got[0].AcceptedFrames != 1 {
		t.Fatalf("unexpected receipt set after replay rejection: %+v", got)
	}
}

// Concurrent exit forward frames must not oversubscribe the grant cap while
// reservations are in flight.
func TestExitForwardConcurrentQuotaNeverOversubscribes(t *testing.T) {
	const total = 12
	cases := []struct {
		name       string
		bytesCap   func(wire int64) int64
		packetsCap int64
		want       int64
	}{
		{
			name:       "byte cap",
			bytesCap:   func(wire int64) int64 { return 3 * wire },
			packetsCap: 100,
			want:       3,
		},
		{
			name:       "packet cap",
			bytesCap:   func(int64) int64 { return 1 << 20 },
			packetsCap: 2,
			want:       2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newExitForwardFixture(t)
			raws := make([][]byte, total)
			for i := 0; i < total; i++ {
				raws[i] = f.raw([]byte("payload-concurrent"), uint64(i+1), uint64(i+1))
			}
			wire := int64(len(decode(t, raws[0]).Inner))
			q := newUsageQuota(&usage.Grant{
				MaxBytes:   tc.bytesCap(wire),
				MaxPackets: tc.packetsCap,
			})
			writer := &fakeExitWriter{delay: 2 * time.Millisecond}
			var delivered, claimBytes, claimPackets atomic.Int64
			cfg := exitForwardConfig{
				quota:    q,
				writer:   writer,
				frameLen: 1200,
				onDelivered: func(d exitForwardResult) {
					delivered.Add(1)
					claimBytes.Add(d.WireBytes)
					claimPackets.Add(1)
				},
			}
			var wg sync.WaitGroup
			var successes, failures atomic.Int64
			wg.Add(total)
			for i := 0; i < total; i++ {
				af := decode(t, raws[i])
				go func(af frame.AuthFrame) {
					defer wg.Done()
					res, err := f.rs.handleExitForward(af, cfg)
					if err != nil {
						failures.Add(1)
						return
					}
					if res.Delivered {
						successes.Add(1)
					}
				}(af)
			}
			wg.Wait()

			if got := successes.Load(); got != tc.want {
				t.Fatalf("successes=%d, want %d", got, tc.want)
			}
			if got := failures.Load(); got != int64(total)-tc.want {
				t.Fatalf("failures=%d, want %d", got, int64(total)-tc.want)
			}
			if got := delivered.Load(); got != tc.want {
				t.Fatalf("claim callbacks=%d, want %d", got, tc.want)
			}
			if got := claimBytes.Load(); got != tc.want*wire {
				t.Fatalf("claim bytes=%d, want %d", got, tc.want*wire)
			}
			if got := claimPackets.Load(); got != tc.want {
				t.Fatalf("claim packets=%d, want %d", got, tc.want)
			}
			if got := int64(writer.count()); got != tc.want {
				t.Fatalf("writer calls=%d, want %d", got, tc.want)
			}
			usedB, usedP := q.Used()
			if usedB != tc.want*wire || usedP != tc.want {
				t.Fatalf("quota used=%d/%d, want %d/%d", usedB, usedP, tc.want*wire, tc.want)
			}
			if usedB > tc.bytesCap(wire) || usedP > tc.packetsCap {
				t.Fatalf("quota oversubscribed: used=%d/%d cap=%d/%d", usedB, usedP, tc.bytesCap(wire), tc.packetsCap)
			}
			if rb, rp := q.Reserved(); rb != 0 || rp != 0 {
				t.Fatalf("reservation leaked after concurrency: %d/%d", rb, rp)
			}
			c := f.rs.inFwdRecv.Counters().Forward
			if int64(c.Frames) != tc.want || int64(c.WireBytes) != tc.want*wire {
				t.Fatalf("receiver counters=%+v, want frames=%d bytes=%d", c, tc.want, tc.want*wire)
			}
			batches := f.rs.inFwdRecv.FlushAll()
			if len(batches) != 1 || batches[0].AcceptedFrames != uint64(tc.want) ||
				batches[0].AcceptedBytes != uint64(tc.want*wire) {
				t.Fatalf("receipt after concurrency = %+v", batches)
			}
		})
	}
}

// The production non-TUN Exit echo callback (sendExitEcho) runs sealReverse and
// builds the reply frame before WriteToUDP. A UDP send error or short write must
// fail the echo path: Forward Receipt/Claim/quota must not commit. The reverse
// sender sequence is already allocated by sealReverse, so the test records that
// ledger advancement explicitly instead of pretending it rolls back.
func TestExitForwardProductionEchoSendFailureDoesNotConfirm(t *testing.T) {
	cases := []struct {
		name      string
		writeFunc func(out []byte, addr *net.UDPAddr) (int, error)
		wantErr   string
	}{
		{
			name: "udp error",
			writeFunc: func([]byte, *net.UDPAddr) (int, error) {
				return 0, errors.New("udp echo send failed")
			},
			wantErr: "udp echo send failed",
		},
		{
			name: "udp short write",
			writeFunc: func(out []byte, _ *net.UDPAddr) (int, error) {
				if len(out) == 0 {
					return 0, nil
				}
				return len(out) - 1, nil
			},
			wantErr: "short UDP echo write",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newExitForwardFixture(t)
			q := newUsageQuota(&usage.Grant{MaxBytes: 1 << 20, MaxPackets: 10})
			raw := f.raw([]byte("payload-prod-echo"), 1, 1)
			af := decode(t, raw)
			wire := int64(len(af.Inner))
			delivered := 0
			udpCalls := 0
			var sentAddr *net.UDPAddr
			var sentLen int
			cfg := exitForwardConfig{
				quota:    q,
				frameLen: 1200,
				echo: func(payload []byte) error {
					return sendExitEcho(f.rs, payload, af.Tag, "127.0.0.1:18101",
						func(out []byte, addr *net.UDPAddr) (int, error) {
							udpCalls++
							sentAddr = addr
							sentLen = len(out)
							return tc.writeFunc(out, addr)
						})
				},
				onDelivered: func(exitForwardResult) {
					delivered++
				},
			}

			res, err := f.rs.handleExitForward(af, cfg)
			if err == nil {
				t.Fatal("failed production echo send was accepted")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
			if res.Delivered || res.Replayed || res.Dropped || len(res.Batches) != 0 {
				t.Fatalf("failed echo produced confirmation: %+v", res)
			}
			if udpCalls != 1 || sentAddr == nil || sentAddr.String() != "127.0.0.1:18101" || sentLen == 0 {
				t.Fatalf("unexpected echo UDP write: calls=%d addr=%v len=%d", udpCalls, sentAddr, sentLen)
			}
			if delivered != 0 {
				t.Fatalf("failed echo moved claim callback: %d", delivered)
			}
			if b, p := q.Used(); b != 0 || p != 0 {
				t.Fatalf("failed echo consumed quota: %d/%d", b, p)
			}
			if b, p := q.Reserved(); b != 0 || p != 0 {
				t.Fatalf("failed echo leaked reservation: %d/%d", b, p)
			}
			if f.rs.inFwdRecv.Has(1) || f.rs.inFwdRecv.Counters().Forward.Frames != 0 ||
				len(f.rs.inFwdRecv.FlushAll()) != 0 {
				t.Fatal("failed echo generated a Forward receiver accept or receipt")
			}
			if got := f.rs.stats.direction(true, false).frames; got != 0 {
				t.Fatalf("failed echo recorded %d Forward data frames", got)
			}
			if got := f.rs.stats.direction(false, true).frames; got != 0 {
				t.Fatalf("failed echo recorded %d reverse data frames", got)
			}

			// Existing fail-closed/reverse-path behavior: sealReverse allocated
			// reverse seq 1 before the UDP failure, leaving one pending reverse
			// sender entry. This is an observed residual boundary, not a
			// Forward Receipt/Claim/quota commit.
			rp := f.rs.inRevSend.Status()
			if rp.Sent != 1 || rp.Pending != 1 || rp.Confirmed != 0 || rp.Bytes != 0 || rp.Packets != 0 || rp.Complete {
				t.Fatalf("reverse sender ledger did not advance as expected: %+v", rp)
			}
			if wire <= 0 {
				t.Fatalf("unexpected wire bytes: %d", wire)
			}
		})
	}
}

// The same production echo helper commits exactly once when WriteToUDP reports
// a complete write (err == nil and n == len(out)).
func TestExitForwardProductionEchoSuccessCommitsOnce(t *testing.T) {
	f := newExitForwardFixture(t)
	q := newUsageQuota(&usage.Grant{MaxBytes: 1 << 20, MaxPackets: 10})
	raw := f.raw([]byte("payload-prod-ok"), 1, 1)
	af := decode(t, raw)
	wire := int64(len(af.Inner))
	delivered := 0
	udpCalls := 0
	lastLen := 0
	var writeErr error
	res, err := f.rs.handleExitForward(af, exitForwardConfig{
		quota:    q,
		frameLen: 1200,
		echo: func(payload []byte) error {
			return sendExitEcho(f.rs, payload, af.Tag, "127.0.0.1:18101",
				func(out []byte, addr *net.UDPAddr) (int, error) {
					if addr == nil || addr.String() != "127.0.0.1:18101" {
						writeErr = fmt.Errorf("unexpected echo address %v", addr)
						return 0, writeErr
					}
					udpCalls++
					lastLen = len(out)
					return len(out), nil
				})
		},
		onDelivered: func(exitForwardResult) {
			delivered++
		},
	})
	if err != nil {
		t.Fatalf("complete production echo rejected: %v", err)
	}
	if !res.Delivered || res.Replayed || res.Dropped || res.Batches != nil && len(res.Batches) != 0 {
		t.Fatalf("unexpected production echo success result: %+v", res)
	}
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	if udpCalls != 1 || lastLen != 1200 {
		t.Fatalf("echo UDP write calls=%d frame_len=%d, want 1/1200", udpCalls, lastLen)
	}
	if delivered != 1 {
		t.Fatalf("claim callback delivered=%d, want 1", delivered)
	}
	if b, p := q.Used(); b != wire || p != 1 {
		t.Fatalf("quota used=%d/%d, want %d/1", b, p, wire)
	}
	if b, p := q.Reserved(); b != 0 || p != 0 {
		t.Fatalf("quota reservation leaked: %d/%d", b, p)
	}
	if !f.rs.inFwdRecv.Has(1) || f.rs.inFwdRecv.Counters().Forward.Frames != 1 {
		t.Fatal("production echo success did not commit exactly one Forward receiver accept")
	}
	if got := f.rs.stats.direction(false, true).frames; got != 1 {
		t.Fatalf("successful echo reverse stats frames=%d, want 1", got)
	}
	batches := f.rs.inFwdRecv.FlushAll()
	if len(batches) != 1 || batches[0].AcceptedFrames != 1 || batches[0].AcceptedBytes != uint64(wire) {
		t.Fatalf("production echo receipt = %+v", batches)
	}
	rp := f.rs.inRevSend.Status()
	if rp.Sent != 1 || rp.Pending != 1 || rp.Confirmed != 0 {
		t.Fatalf("reverse sender status after echo send = %+v", rp)
	}
}

// Existing fail-closed semantics: prepareExitData advances the session forward
// replay window before local delivery. A failed TUN write therefore burns that
// inner nonce: retrying the exact same frame or the same inner cell under a new
// outer seq is rejected as session nonce replay and must not write TUN, produce
// a Receipt/Ack, or charge quota/claim. Forward progress requires a new inner
// nonce (a newly encrypted client packet); this test documents that contract
// without changing protocol semantics.
func TestExitForwardFailedDeliveryBurnsInnerNonce(t *testing.T) {
	f := newExitForwardFixture(t)
	q := newUsageQuota(&usage.Grant{MaxBytes: 1 << 20, MaxPackets: 10})
	failedWriter := &fakeExitWriter{err: errors.New("tun write failed")}
	delivered := 0
	cfg := exitForwardConfig{
		quota:    q,
		writer:   failedWriter,
		frameLen: 1200,
		onDelivered: func(exitForwardResult) {
			delivered++
		},
	}

	inner := f.sealed([]byte("payload-nonce"), 1)
	raw1 := f.rawWithInner(inner, 1)
	first, err := f.rs.handleExitForward(decode(t, raw1), cfg)
	if err == nil {
		t.Fatal("failed TUN write was accepted")
	}
	if first.Delivered || first.Replayed || first.Dropped || len(first.Batches) != 0 {
		t.Fatalf("failed delivery returned confirmation: %+v", first)
	}
	if failedWriter.count() != 1 || delivered != 0 {
		t.Fatalf("first failure writer=%d delivered=%d", failedWriter.count(), delivered)
	}
	if b, p := q.Used(); b != 0 || p != 0 {
		t.Fatalf("first failure consumed quota: %d/%d", b, p)
	}
	if b, p := q.Reserved(); b != 0 || p != 0 {
		t.Fatalf("first failure leaked reservation: %d/%d", b, p)
	}
	if f.rs.inFwdRecv.Has(1) || f.rs.inFwdRecv.Counters().Forward.Frames != 0 ||
		len(f.rs.inFwdRecv.FlushAll()) != 0 {
		t.Fatal("first failure generated a Forward receiver accept or receipt")
	}

	// Retry the exact same outer frame: the inner nonce was consumed in
	// prepare, so it is rejected as replay and the writer is not called again.
	retrySame, err := f.rs.handleExitForward(decode(t, raw1), cfg)
	if err == nil || !strings.Contains(err.Error(), "session forward nonce replay") {
		t.Fatalf("same-frame retry error=%v, want session nonce replay rejection", err)
	}
	if retrySame.Delivered || retrySame.Replayed || len(retrySame.Batches) != 0 {
		t.Fatalf("same-frame retry returned confirmation: %+v", retrySame)
	}
	// Retry the same inner cell under a new outer seq: still rejected by the
	// inner session replay window before any receiver Accept.
	raw2 := f.rawWithInner(inner, 2)
	retryNewOuter, err := f.rs.handleExitForward(decode(t, raw2), cfg)
	if err == nil || !strings.Contains(err.Error(), "session forward nonce replay") {
		t.Fatalf("new-outer retry error=%v, want session nonce replay rejection", err)
	}
	if retryNewOuter.Delivered || retryNewOuter.Replayed || len(retryNewOuter.Batches) != 0 {
		t.Fatalf("new-outer retry returned confirmation: %+v", retryNewOuter)
	}
	if failedWriter.count() != 1 {
		t.Fatalf("nonce replay reached TUN writer: writes=%d", failedWriter.count())
	}
	if delivered != 0 {
		t.Fatalf("nonce replay moved claim callback: %d", delivered)
	}
	if b, p := q.Used(); b != 0 || p != 0 {
		t.Fatalf("nonce replay consumed quota: %d/%d", b, p)
	}
	if b, p := q.Reserved(); b != 0 || p != 0 {
		t.Fatalf("nonce replay leaked reservation: %d/%d", b, p)
	}
	if f.rs.inFwdRecv.Has(2) || f.rs.inFwdRecv.Counters().Forward.Frames != 0 {
		t.Fatalf("nonce replay moved Forward receiver state: has2=%v counters=%+v",
			f.rs.inFwdRecv.Has(2), f.rs.inFwdRecv.Counters().Forward)
	}

	// A newly sealed client packet (new inner nonce, new outer seq) can still
	// make progress after the failed attempt released its quota reservation.
	okWriter := &fakeExitWriter{}
	cfg.writer = okWriter
	raw3 := f.raw([]byte("payload-nonce"), 2, 3)
	res3, err := f.rs.handleExitForward(decode(t, raw3), cfg)
	if err != nil {
		t.Fatalf("fresh inner nonce after failure rejected: %v", err)
	}
	if !res3.Delivered || delivered != 1 || okWriter.count() != 1 {
		t.Fatalf("fresh inner nonce result=%+v delivered=%d writer=%d", res3, delivered, okWriter.count())
	}
	if b, p := q.Used(); b != res3.WireBytes || p != 1 {
		t.Fatalf("fresh inner nonce quota used=%d/%d, want %d/1", b, p, res3.WireBytes)
	}
	if !f.rs.inFwdRecv.Has(3) || f.rs.inFwdRecv.Counters().Forward.Frames != 1 {
		t.Fatal("fresh inner nonce did not commit exactly one Forward receiver accept")
	}
}
