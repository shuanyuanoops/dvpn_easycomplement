package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/usage"
)

func stage2Grant(t *testing.T, priv ed25519.PrivateKey, receiptPub []byte, version uint64, maxBytes, maxPackets int64, expiry int64, configure func(*usage.Grant)) usage.Grant {
	t.Helper()
	g := usage.Grant{
		Version:       usage.GrantSchemaVersion,
		GrantVersion:  version,
		Session:       "matrix",
		Client:        "client-1",
		BudgetSubject: "budget-1",
		Node:          "node-1",
		Link:          "matrix/1",
		Direction:     usage.DirectionForward,
		Epoch:         1,
		MaxBytes:      maxBytes,
		MaxPackets:    maxPackets,
		Price:         1,
		Expiry:        expiry,
		Nonce:         fmt.Sprintf("nonce-%d", version),
		ReceiptPub:    append([]byte(nil), receiptPub...),
	}
	if configure != nil {
		configure(&g)
	}
	usage.SignGrant(&g, priv)
	return g
}

func stage2Keys(t *testing.T) (ed25519.PrivateKey, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, rk.Pub
}

func expiryQuota(maxBytes, maxPackets, expiry int64, now *time.Time) *usageQuota {
	return &usageQuota{
		maxBytes: maxBytes, maxPackets: maxPackets, expiry: expiry,
		now: func() time.Time { return *now },
	}
}

func TestUsageQuotaReserveCommitReleaseLifecycle(t *testing.T) {
	g := testGrant(t, "node", "matrix/1", usage.DirectionForward)
	q := newUsageQuota(&g)

	r1, ok := q.Reserve(400, 2)
	if !ok {
		t.Fatal("first reserve failed")
	}
	if usedB, usedP := q.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("reserve moved used: %d/%d", usedB, usedP)
	}
	if resB, resP := q.Reserved(); resB != 400 || resP != 2 {
		t.Fatalf("reserve=%d/%d, want 400/2", resB, resP)
	}
	r1.Commit()
	if usedB, usedP := q.Used(); usedB != 400 || usedP != 2 {
		t.Fatalf("commit used=%d/%d, want 400/2", usedB, usedP)
	}
	if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("commit leaked reservation %d/%d", resB, resP)
	}
	// Duplicate Commit / Release after Commit are idempotent no-ops.
	r1.Commit()
	r1.Release()
	if usedB, usedP := q.Used(); usedB != 400 || usedP != 2 {
		t.Fatalf("duplicate commit/release moved used: %d/%d", usedB, usedP)
	}
	if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("duplicate commit/release leaked reservation %d/%d", resB, resP)
	}

	// Exact remaining cap fits; one more byte/packet does not.
	r2, ok := q.Reserve(600, 8)
	if !ok {
		t.Fatal("exact remaining reserve failed")
	}
	r2.Commit()
	if usedB, usedP := q.Used(); usedB != 1000 || usedP != 10 {
		t.Fatalf("used=%d/%d, want 1000/10", usedB, usedP)
	}
	if _, ok := q.Reserve(1, 0); ok {
		t.Fatal("reserve over byte cap accepted")
	}
	if _, ok := q.Reserve(0, 1); ok {
		t.Fatal("reserve over packet cap accepted")
	}

	// Reserve -> Release restores capacity and duplicate Release is idempotent.
	q2 := newUsageQuota(&g)
	r3, ok := q2.Reserve(600, 6)
	if !ok {
		t.Fatal("q2 reserve failed")
	}
	r3.Release()
	r3.Release()
	r3.Commit()
	if usedB, usedP := q2.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("release moved used: %d/%d", usedB, usedP)
	}
	if resB, resP := q2.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("release leaked reservation: %d/%d", resB, resP)
	}
	r4, ok := q2.Reserve(1000, 10)
	if !ok {
		t.Fatal("released capacity not restored")
	}
	r4.Commit()
}

func TestUsageQuotaSafeArithmeticAndMaxInt64(t *testing.T) {
	// Direct safe boundary checks, including overflow combinations.
	cases := []struct {
		used, reserved, delta, max int64
		want                       bool
	}{
		{0, 0, 0, 0, true},
		{math.MaxInt64, 0, 0, math.MaxInt64, true},
		{math.MaxInt64, 0, 1, math.MaxInt64, false},
		{math.MaxInt64 - 4, 0, 8, math.MaxInt64, false},
		{math.MaxInt64 - 4, 4, 0, math.MaxInt64, true},
		{math.MaxInt64 - 4, 4, 1, math.MaxInt64, false},
		{0, math.MaxInt64, 1, math.MaxInt64, false},
		{-1, 0, 0, 100, false},
		{0, -1, 0, 100, false},
		{0, 0, -1, 100, false},
		{0, 0, 0, -1, false},
		{101, 0, 0, 100, false},
	}
	for i, tc := range cases {
		if got := quotaFits(tc.used, tc.reserved, tc.delta, tc.max); got != tc.want {
			t.Fatalf("case %d quotaFits(%d,%d,%d,%d)=%v want %v",
				i, tc.used, tc.reserved, tc.delta, tc.max, got, tc.want)
		}
	}

	q := newUsageQuota(&usage.Grant{MaxBytes: math.MaxInt64, MaxPackets: math.MaxInt64})
	// Reserve the whole MaxInt64 cap exactly, then reject any additional unit.
	r, ok := q.Reserve(math.MaxInt64, math.MaxInt64)
	if !ok {
		t.Fatal("MaxInt64 reserve failed")
	}
	r.Commit()
	if _, ok := q.Reserve(1, 0); ok {
		t.Fatal("1 byte over MaxInt64 cap accepted")
	}
	if _, ok := q.Reserve(0, 1); ok {
		t.Fatal("1 packet over MaxInt64 cap accepted")
	}

	// Used near MaxInt64 plus an 8-byte request must not wrap negative.
	q2 := newUsageQuota(&usage.Grant{MaxBytes: math.MaxInt64, MaxPackets: 10})
	r2, ok := q2.Reserve(math.MaxInt64-4, 1)
	if !ok {
		t.Fatal("near-MaxInt64 reserve failed")
	}
	r2.Commit()
	if _, ok := q2.Reserve(8, 1); ok {
		t.Fatal("overflowing reserve accepted")
	}
	r3, ok := q2.Reserve(4, 1)
	if !ok {
		t.Fatal("exact MaxInt64 boundary reserve failed")
	}
	r3.Commit()
	if usedB, _ := q2.Used(); usedB != math.MaxInt64 {
		t.Fatalf("used=%d, want MaxInt64", usedB)
	}

	// Negative inputs and malformed caps fail closed.
	neg := newUsageQuota(&usage.Grant{MaxBytes: -1, MaxPackets: 10})
	if neg.Allow(0, 0) || neg.Consume(0, 0) {
		t.Fatal("negative cap allowed usage")
	}
	if _, ok := neg.Reserve(0, 0); ok {
		t.Fatal("negative cap allowed reserve")
	}
	q3 := newUsageQuota(&usage.Grant{MaxBytes: 100, MaxPackets: 10})
	if q3.Allow(-1, 0) || q3.Consume(-1, 0) {
		t.Fatal("negative bytes accepted")
	}
	if _, ok := q3.Reserve(-1, 0); ok {
		t.Fatal("negative bytes reserve accepted")
	}
	if _, ok := q3.Reserve(1, -1); ok {
		t.Fatal("negative packets reserve accepted")
	}
	if usedB, usedP := q3.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("rejected reserves moved used: %d/%d", usedB, usedP)
	}

	// Nil quota keeps the legacy unlimited behavior and nil reservation safety.
	var nilQ *usageQuota
	if !nilQ.Allow(1, 1) {
		t.Fatal("nil quota should allow positive legacy usage")
	}
	if nilQ.Allow(-1, 0) || nilQ.Consume(-1, 0) {
		t.Fatal("nil quota accepted negative usage")
	}
	if _, ok := nilQ.Reserve(-1, 0); ok {
		t.Fatal("nil quota accepted negative reserve")
	}
	nr, ok := nilQ.Reserve(math.MaxInt64, math.MaxInt64)
	if !ok {
		t.Fatal("nil quota reserve failed")
	}
	nr.Commit()
	nr.Release()
	if nilQ.ExpiredNow() {
		t.Fatal("nil quota reported expired")
	}
	if err := nilQ.Close(); err != nil {
		t.Fatalf("nil quota close: %v", err)
	}
}

func TestUsageQuotaConcurrentReserveAndIdempotentCommitRelease(t *testing.T) {
	const goroutines = 100
	q := newUsageQuota(&usage.Grant{MaxBytes: 100, MaxPackets: 100})
	var success atomic.Int64
	var wg sync.WaitGroup
	reservations := make(chan *usageQuotaReservation, goroutines)
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			if r, ok := q.Reserve(10, 1); ok {
				success.Add(1)
				reservations <- r
			}
		}()
	}
	wg.Wait()
	close(reservations)
	if got := success.Load(); got != 10 {
		t.Fatalf("reserve successes=%d, want 10 (cap 100 bytes / 100 packets)", got)
	}
	if resB, resP := q.Reserved(); resB != 100 || resP != 10 {
		t.Fatalf("reserved=%d/%d, want 100/10", resB, resP)
	}

	// Concurrent duplicate Commit on each reservation must count once.
	var cw sync.WaitGroup
	for r := range reservations {
		cw.Add(2)
		go func(r *usageQuotaReservation) { defer cw.Done(); r.Commit() }(r)
		go func(r *usageQuotaReservation) { defer cw.Done(); r.Commit() }(r)
	}
	cw.Wait()
	if usedB, usedP := q.Used(); usedB != 100 || usedP != 10 {
		t.Fatalf("concurrent commit used=%d/%d, want 100/10", usedB, usedP)
	}
	if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("concurrent commit leaked reservation %d/%d", resB, resP)
	}

	// Concurrent duplicate Release never underflows or double-refunds.
	q2 := newUsageQuota(&usage.Grant{MaxBytes: 100, MaxPackets: 10})
	var rw sync.WaitGroup
	rels := make(chan *usageQuotaReservation, 20)
	for i := 0; i < 20; i++ {
		rw.Add(1)
		go func() {
			defer rw.Done()
			if r, ok := q2.Reserve(10, 1); ok {
				rels <- r
			}
		}()
	}
	rw.Wait()
	close(rels)
	var relWG sync.WaitGroup
	for r := range rels {
		relWG.Add(4)
		go func(r *usageQuotaReservation) { defer relWG.Done(); r.Release() }(r)
		go func(r *usageQuotaReservation) { defer relWG.Done(); r.Release() }(r)
		go func(r *usageQuotaReservation) { defer relWG.Done(); r.Commit() }(r)
		go func(r *usageQuotaReservation) { defer relWG.Done(); r.Commit() }(r)
	}
	relWG.Wait()
	if resB, resP := q2.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("release/commit race leaked reservation %d/%d", resB, resP)
	}
	usedB, usedP := q2.Used()
	if usedB < 0 || usedP < 0 || usedB > 100 || usedP > 10 {
		t.Fatalf("release/commit race produced invalid used=%d/%d", usedB, usedP)
	}
	// A second wave of Releases on already finished reservations is a no-op.
	for r := range rels {
		r.Release()
		r.Commit()
	}
	if gotB, gotP := q2.Used(); gotB != usedB || gotP != usedP {
		t.Fatalf("late duplicate ops changed used: %d/%d -> %d/%d", usedB, usedP, gotB, gotP)
	}
}

func TestUsageQuotaExpiryStrictlyNoSettlementGrace(t *testing.T) {
	base := time.Unix(1900000000, 0).UTC()
	now := base
	expiry := base.Unix()
	q := expiryQuota(1<<20, 100, expiry, &now)

	// Exactly at Expiry is accepted, matching usage.VerifyGrantAt.
	if !q.Allow(10, 1) {
		t.Fatal("usage at expiry second rejected")
	}
	r, ok := q.Reserve(10, 1)
	if !ok {
		t.Fatal("reserve at expiry second rejected")
	}
	if q.ExpiredNow() {
		t.Fatal("quota should not be expired at expiry second")
	}
	now = base.Add(time.Second) // now.Unix() == expiry+1
	if !q.ExpiredNow() {
		t.Fatal("quota should be expired after expiry second")
	}
	if q.Allow(1, 1) {
		t.Fatal("allow accepted expired grant")
	}
	if q.Consume(1, 1) {
		t.Fatal("consume accepted expired grant")
	}
	if _, ok := q.Reserve(1, 1); ok {
		t.Fatal("reserve accepted expired grant")
	}
	// A reservation made before expiry may still commit at the confirmation
	// point after expiry (authorization happened before expiry).
	r.Commit()
	if usedB, usedP := q.Used(); usedB != 10 || usedP != 1 {
		t.Fatalf("in-flight commit after expiry used=%d/%d", usedB, usedP)
	}

	// Even far inside the 24h settlement grace the data-plane quota rejects.
	now = base.Add(usage.DefaultSettlementGrace)
	if !q.ExpiredNow() {
		t.Fatal("settlement grace must not make data-plane quota valid")
	}
	if _, ok := q.Reserve(1, 1); ok {
		t.Fatal("reserve accepted grant inside settlement grace")
	}
}

func TestExitForwardExpiredGrantAndReplayBoundary(t *testing.T) {
	f := newExitForwardFixture(t)
	base := time.Unix(1900000000, 0).UTC()
	now := base
	q := expiryQuota(1<<20, 10, base.Add(time.Second).Unix(), &now)
	writer := &fakeExitWriter{}
	cfg := exitForwardConfig{quota: q, writer: writer, frameLen: 1200}

	raw1 := f.raw([]byte("payload-one"), 1, 1)
	af1 := decode(t, raw1)
	wire := int64(len(af1.Inner))
	res, err := f.rs.handleExitForward(af1, cfg)
	if err != nil || !res.Delivered {
		t.Fatalf("valid pre-expiry frame failed: res=%+v err=%v", res, err)
	}
	if usedB, usedP := q.Used(); usedB != wire || usedP != 1 {
		t.Fatalf("used=%d/%d, want %d/1", usedB, usedP, wire)
	}

	// Move past expiry: replay of the accepted seq still returns the cached
	// receipt without writing TUN or charging quota again.
	now = base.Add(2 * time.Second)
	res, err = f.rs.handleExitForward(af1, cfg)
	if err != nil || !res.Replayed || res.Delivered {
		t.Fatalf("cached replay after expiry failed: res=%+v err=%v", res, err)
	}
	if writer.count() != 1 {
		t.Fatalf("replay after expiry wrote TUN %d times", writer.count())
	}
	if usedB, usedP := q.Used(); usedB != wire || usedP != 1 {
		t.Fatalf("replay after expiry changed quota: %d/%d", usedB, usedP)
	}

	// A fresh frame after expiry is rejected before prepareExitData: no TUN
	// write, no receiver accept, no reservation, and the inner nonce was not
	// burned (retrying after moving the clock back to valid succeeds).
	raw2 := f.raw([]byte("payload-two"), 2, 2)
	if _, err := f.rs.handleExitForward(decode(t, raw2), cfg); err == nil {
		t.Fatal("fresh post-expiry frame accepted")
	}
	if writer.count() != 1 {
		t.Fatalf("post-expiry fresh frame wrote TUN: writes=%d", writer.count())
	}
	if f.rs.inFwdRecv.Has(2) {
		t.Fatal("post-expiry fresh frame was accepted by receiver")
	}
	if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("post-expiry frame leaked reservation %d/%d", resB, resP)
	}
	if usedB, usedP := q.Used(); usedB != wire || usedP != 1 {
		t.Fatalf("post-expiry frame changed quota: %d/%d", usedB, usedP)
	}
	now = base // move clock back inside validity
	res, err = f.rs.handleExitForward(decode(t, raw2), cfg)
	if err != nil || !res.Delivered {
		t.Fatalf("fresh frame after unexpired retry failed (nonce burned?): res=%+v err=%v", res, err)
	}
	if writer.count() != 2 {
		t.Fatalf("retried fresh frame writer count=%d, want 2", writer.count())
	}
}

func TestNonExitForwardQuotaReserveReplayExpiry(t *testing.T) {
	client := newTestNode(t)
	relay := newTestNode(t)
	pos1 := newTestNode(t)
	ck, err := deriveClientLinkKeys(matrix.ClientFile{ClientPriv: client.key.Bytes(), EntryPub: relay.pub}, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	tr := newTestRelaySession(t, 0, relay, client.pub, pos1.pub, nil)
	rs := tr.rs
	remote := &net.UDPAddr{IP: net.ParseIP("10.200.0.2"), Port: 41000}
	inner := []byte("ciphertext")
	raw := clientFrame(t, ck, inner, frame.TypeSingle, 1, 1)
	base := time.Unix(1900000000, 0).UTC()
	now := base

	// A tampered MAC must not Reserve or move receiver/clientAddr state.
	q := expiryQuota(int64(len(inner)), 1, base.Add(10*time.Second).Unix(), &now)
	bad := append([]byte(nil), raw...)
	bad[frame.MACOffset] ^= 0xff
	if _, _, err := rs.acceptForwardWithQuota(decode(t, bad), remote, q); err == nil {
		t.Fatal("bad MAC accepted")
	}
	if usedB, usedP := q.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("bad MAC used quota %d/%d", usedB, usedP)
	}
	if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("bad MAC reserved quota %d/%d", resB, resP)
	}
	if rs.ClientAddr() != nil || rs.inFwdRecv.Has(1) {
		t.Fatal("bad MAC mutated receiver/clientAddr state")
	}

	// A valid MAC frame that the receiver rejects after Reserve (seq 0 is
	// reserved by linkmeter) must Release its reservation and leave no debit.
	rawSeq0 := clientFrame(t, ck, inner, frame.TypeSingle, 1, 0)
	if _, _, err := rs.acceptForwardWithQuota(decode(t, rawSeq0), remote, q); err == nil {
		t.Fatal("seq 0 accepted")
	}
	if usedB, usedP := q.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("rejected Accept used quota %d/%d", usedB, usedP)
	}
	if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("rejected Accept leaked reservation %d/%d", resB, resP)
	}
	if rs.inFwdRecv.Has(0) {
		t.Fatal("rejected Accept recorded seq 0")
	}

	// Fresh frame reserves, accepts, commits exactly once.
	if _, fresh, err := rs.acceptForwardWithQuota(decode(t, raw), remote, q); err != nil || !fresh {
		t.Fatalf("fresh accept: fresh=%v err=%v", fresh, err)
	}
	if usedB, usedP := q.Used(); usedB != int64(len(inner)) || usedP != 1 {
		t.Fatalf("fresh used=%d/%d, want %d/1", usedB, usedP, len(inner))
	}
	if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("fresh leaked reservation %d/%d", resB, resP)
	}
	if b := rs.inFwdRecv.FlushAll(); len(b) != 1 {
		t.Fatalf("flush batches=%d, want 1", len(b))
	}
	addrBefore := rs.ClientAddr()

	// Replay after the cap is full returns the cached receipt with no error,
	// no Reserve/deduction and no address change (even from a different source).
	spoof := &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 5555}
	batches, fresh, err := rs.acceptForwardWithQuota(decode(t, raw), spoof, q)
	if err != nil || fresh || len(batches) != 1 {
		t.Fatalf("cached replay after cap full: batches=%d fresh=%v err=%v", len(batches), fresh, err)
	}
	if usedB, usedP := q.Used(); usedB != int64(len(inner)) || usedP != 1 {
		t.Fatalf("replay moved quota: %d/%d", usedB, usedP)
	}
	if addr := rs.ClientAddr(); addr == nil || addr.String() != addrBefore.String() {
		t.Fatalf("replay poisoned clientAddr: %v vs %v", addr, addrBefore)
	}

	// A new seq is rejected when the cap is full.
	raw2 := clientFrame(t, ck, inner, frame.TypeSingle, 1, 2)
	if _, _, err := rs.acceptForwardWithQuota(decode(t, raw2), remote, q); err == nil {
		t.Fatal("new seq accepted over cap")
	}
	if rs.inFwdRecv.Has(2) {
		t.Fatal("over-cap seq mutated receiver")
	}

	// Fresh frame after expiry is rejected before Accept/Reserve; cached replay
	// still returns the cached receipt without charging.
	qExp := expiryQuota(1000, 10, base.Unix(), &now)
	now = base.Add(time.Second)
	raw3 := clientFrame(t, ck, inner, frame.TypeSingle, 1, 3)
	if _, _, err := rs.acceptForwardWithQuota(decode(t, raw3), remote, qExp); err == nil {
		t.Fatal("fresh post-expiry frame accepted")
	}
	if rs.inFwdRecv.Has(3) {
		t.Fatal("post-expiry frame mutated receiver")
	}
	if usedB, usedP := qExp.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("post-expiry frame used quota %d/%d", usedB, usedP)
	}
	if resB, resP := qExp.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("post-expiry frame leaked reservation %d/%d", resB, resP)
	}
	batches, fresh, err = rs.acceptForwardWithQuota(decode(t, raw), remote, qExp)
	if err != nil || fresh || len(batches) != 1 {
		t.Fatalf("cached replay after expiry: batches=%d fresh=%v err=%v", len(batches), fresh, err)
	}
	if usedB, usedP := qExp.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("replay after expiry used quota %d/%d", usedB, usedP)
	}
	// Moving the clock back inside validity: the previously rejected fresh
	// frame was never accepted, so it can now be accepted exactly once.
	now = base
	if _, fresh, err := rs.acceptForwardWithQuota(decode(t, raw3), remote, qExp); err != nil || !fresh {
		t.Fatalf("fresh frame retry after unexpired: fresh=%v err=%v", fresh, err)
	}
}

func TestNonExitReverseQuotaReserveReplayExpiry(t *testing.T) {
	pos0 := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)
	k0 := testKey(t)
	k1 := testKey(t)
	k2 := testKey(t)
	r1 := newTestRelaySessionKeys(t, 1, pos1, pos0.pub, exit.pub, nil, k1, k0, k2)
	rs := r1.rs
	remote := &net.UDPAddr{IP: net.ParseIP("10.200.0.1"), Port: 18101}
	inner := []byte("reply-cell")
	raw, err := frame.EncodeAuth(inner, 1200, frame.TypeReply, 1, 1, rs.keys.revIn, rs.keys.inRev)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1900000000, 0).UTC()
	now := base
	q := expiryQuota(int64(len(inner)), 1, base.Add(10*time.Second).Unix(), &now)

	bad := append([]byte(nil), raw...)
	bad[frame.MACOffset] ^= 0xff
	if _, _, err := rs.acceptReverseWithQuota(decode(t, bad), remote, q); err == nil {
		t.Fatal("bad reverse MAC accepted")
	}
	if usedB, usedP := q.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("bad reverse MAC used quota %d/%d", usedB, usedP)
	}
	if rs.outRevRecv.Has(1) {
		t.Fatal("bad reverse MAC mutated receiver")
	}

	if _, fresh, err := rs.acceptReverseWithQuota(decode(t, raw), remote, q); err != nil || !fresh {
		t.Fatalf("fresh reverse accept: fresh=%v err=%v", fresh, err)
	}
	if usedB, usedP := q.Used(); usedB != int64(len(inner)) || usedP != 1 {
		t.Fatalf("reverse used=%d/%d, want %d/1", usedB, usedP, len(inner))
	}
	if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("reverse leaked reservation %d/%d", resB, resP)
	}
	if b := rs.outRevRecv.FlushAll(); len(b) != 1 {
		t.Fatalf("reverse flush batches=%d, want 1", len(b))
	}
	// Cached replay after cap is full: no extra charge, cached batch returned.
	batches, fresh, err := rs.acceptReverseWithQuota(decode(t, raw), remote, q)
	if err != nil || fresh || len(batches) != 1 {
		t.Fatalf("reverse replay: batches=%d fresh=%v err=%v", len(batches), fresh, err)
	}
	if usedB, usedP := q.Used(); usedB != int64(len(inner)) || usedP != 1 {
		t.Fatalf("reverse replay moved quota %d/%d", usedB, usedP)
	}
	raw2, err := frame.EncodeAuth(inner, 1200, frame.TypeReply, 1, 2, rs.keys.revIn, rs.keys.inRev)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rs.acceptReverseWithQuota(decode(t, raw2), remote, q); err == nil {
		t.Fatal("reverse new seq accepted over cap")
	}

	qExp := expiryQuota(1000, 10, base.Unix(), &now)
	now = base.Add(time.Second)
	raw3, err := frame.EncodeAuth(inner, 1200, frame.TypeReply, 1, 3, rs.keys.revIn, rs.keys.inRev)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rs.acceptReverseWithQuota(decode(t, raw3), remote, qExp); err == nil {
		t.Fatal("reverse fresh post-expiry accepted")
	}
	if rs.outRevRecv.Has(3) {
		t.Fatal("reverse post-expiry frame mutated receiver")
	}
	if usedB, usedP := qExp.Used(); usedB != 0 || usedP != 0 {
		t.Fatalf("reverse post-expiry used quota %d/%d", usedB, usedP)
	}
}

func TestSessionInitExpiryRejectsBeforeStateMutation(t *testing.T) {
	client := newTestNode(t)
	pos1 := newTestNode(t)
	exit := newTestNode(t)
	r2 := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())
	base := time.Unix(1900000000, 0).UTC()
	now := base.Add(time.Second) // past expiry
	qFwd := expiryQuota(1<<20, 100, base.Unix(), &now)
	qRev := expiryQuota(1<<20, 100, base.Unix()+100, &now)
	r2.rs.quotaFwd = qFwd
	r2.rs.quotaRev = qRev

	clientNonce := nonce32(t, 0x61)
	initInner := testInitPayload(t, client, exit, clientNonce)
	raw, err := frame.EncodeAuth(initInner, 1200, frame.TypeSessionInit, 0, 0, r2.rs.keys.fwdIn, r2.rs.keys.inFwd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.rs.acceptSessionInit(decode(t, raw)); err == nil {
		t.Fatal("expired forward grant accepted new exit session-init")
	}
	if r2.rs.session != nil || r2.rs.LastClientPub() != nil {
		t.Fatal("rejected session-init mutated exit session state")
	}

	// At the exact expiry second the grant is still valid and establishes
	// the session; an exact same-init retry after expiry remains idempotent.
	now = base
	ack1, err := r2.rs.acceptSessionInit(decode(t, raw))
	if err != nil {
		t.Fatalf("session-init at expiry second rejected: %v", err)
	}
	if r2.rs.session == nil || !r2.rs.session.establishedNow() {
		t.Fatal("valid session-init did not establish session")
	}
	gen := r2.rs.session.generationNow()
	now = base.Add(time.Second)
	ack2, err := r2.rs.acceptSessionInit(decode(t, raw))
	if err != nil {
		t.Fatalf("established session same-init retry after expiry rejected: %v", err)
	}
	if !bytes.Equal(ack1, ack2) {
		t.Fatal("retry after expiry did not return identical ack")
	}
	if got := r2.rs.session.generationNow(); got != gen {
		t.Fatalf("retry after expiry rebuilt session: generation %d -> %d", gen, got)
	}

	// Reverse grant expired with a valid forward grant must also reject a new
	// exit session before mutating state.
	r2b := newTestRelaySession(t, 2, exit, pos1.pub, nil, exit.key.Bytes())
	now = base.Add(time.Second)
	r2b.rs.quotaFwd = expiryQuota(1<<20, 100, base.Unix()+100, &now)
	r2b.rs.quotaRev = expiryQuota(1<<20, 100, base.Unix(), &now)
	if _, err := r2b.rs.acceptSessionInit(decode(t, raw)); err == nil {
		t.Fatal("expired reverse grant accepted new exit session-init")
	}
	if r2b.rs.session != nil {
		t.Fatal("rejected reverse-expired session-init mutated exit session state")
	}

	// Entry relay forwardSessionInit: expired grant must reject before binding
	// clientAddr/sessionInitNonce or forwarding downstream.
	entryRelay := newTestNode(t)
	entryPos1 := newTestNode(t)
	ck, err := deriveClientLinkKeys(matrix.ClientFile{ClientPriv: client.key.Bytes(), EntryPub: entryRelay.pub}, "matrix", 1)
	if err != nil {
		t.Fatal(err)
	}
	r0 := newTestRelaySession(t, 0, entryRelay, client.pub, entryPos1.pub, nil)
	now = base.Add(time.Second)
	r0.rs.quotaFwd = expiryQuota(1<<20, 100, base.Unix(), &now)
	remote := &net.UDPAddr{IP: net.ParseIP("10.200.0.2"), Port: 41000}
	initPayload := testInitPayload(t, client, exit, nonce32(t, 0x62))
	raw0 := clientFrame(t, ck, initPayload, frame.TypeSessionInit, 0, 0)
	if _, err := r0.rs.forwardSessionInit(decode(t, raw0), remote); err == nil {
		t.Fatal("expired forwardSessionInit accepted")
	}
	if r0.rs.ClientAddr() != nil {
		t.Fatalf("rejected forwardSessionInit bound clientAddr: %+v", r0.rs.ClientAddr())
	}
	r0.rs.mu.Lock()
	nonceSet := r0.rs.sessionInitNonce != nil
	r0.rs.mu.Unlock()
	if nonceSet {
		t.Fatal("rejected forwardSessionInit set sessionInitNonce")
	}
	now = base
	if out, err := r0.rs.forwardSessionInit(decode(t, raw0), remote); err != nil || len(out) == 0 {
		t.Fatalf("forwardSessionInit at expiry second failed: out=%d err=%v", len(out), err)
	}
	if r0.rs.ClientAddr() == nil {
		t.Fatal("valid forwardSessionInit did not bind clientAddr")
	}
}

func TestRelayGrantLoadAndPersistentQuotaRejectExpiredInsideGrace(t *testing.T) {
	priv, receiptPub := stage2Keys(t)
	expiry := time.Now().Add(-30 * time.Minute).Unix()
	g := stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, nil)
	if usage.VerifyGrantAt(g, time.Now()) {
		t.Fatal("expired grant verified at data plane")
	}
	if !usage.VerifyGrantForSettlementAt(g, time.Now(), usage.DefaultSettlementGrace) {
		t.Fatal("test precondition: grant should be inside settlement grace")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "grant.json")
	if err := writeUsageJSON(path, g); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadRelayGrant(path, g.Session, g.Epoch, g.Node, g.Link, g.Direction, time.Now()); err == nil {
		t.Fatal("loadRelayGrant accepted grant expired inside settlement grace")
	}
	q, err := openPersistentUsageQuota(&g, t.TempDir())
	if err == nil {
		defer q.Close()
		if _, ok := q.Reserve(1, 1); ok {
			t.Fatal("persistent quota accepted expired grant inside settlement grace")
		}
	}

	zeroExpiry := g
	zeroExpiry.Expiry = 0
	usage.SignGrant(&zeroExpiry, priv)
	if _, err := openPersistentUsageQuota(&zeroExpiry, t.TempDir()); err == nil {
		t.Fatal("persistent constructor accepted Expiry=0 grant")
	}
	tampered := g
	tampered.Price++
	if _, err := openPersistentUsageQuota(&tampered, t.TempDir()); err == nil {
		t.Fatal("persistent constructor accepted tampered grant")
	}
}

func TestPersistentQuotaRecoveryReleaseAndLease(t *testing.T) {
	priv, receiptPub := stage2Keys(t)
	expiry := time.Unix(2000000000, 0).Unix()
	g := stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, nil)

	// Reserve -> Commit persists across Close/reopen.
	dir := t.TempDir()
	q1, err := openPersistentUsageQuota(&g, dir)
	if err != nil {
		t.Fatal(err)
	}
	r1, ok := q1.Reserve(400, 4)
	if !ok {
		t.Fatal("reserve failed")
	}
	r1.Commit()
	if usedB, usedP := q1.Used(); usedB != 400 || usedP != 4 {
		t.Fatalf("q1 used=%d/%d", usedB, usedP)
	}
	// A second instance for the same lineage/state dir is rejected by the lease.
	if q2, err := openPersistentUsageQuota(&g, dir); err == nil {
		_ = q2.Close()
		t.Fatal("second persistent quota instance acquired the same lease")
	}
	if err := q1.Close(); err != nil {
		t.Fatalf("close q1: %v", err)
	}
	if err := q1.Close(); err != nil {
		t.Fatalf("duplicate close q1: %v", err)
	}
	q2, err := openPersistentUsageQuota(&g, dir)
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	if usedB, usedP := q2.Used(); usedB != 400 || usedP != 4 {
		t.Fatalf("recovered used=%d/%d, want 400/4", usedB, usedP)
	}
	if resB, resP := q2.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("recovered reserved=%d/%d, want 0/0", resB, resP)
	}
	// Remaining cap is 600/6; exactly remaining succeeds, 601 fails.
	if _, ok := q2.Reserve(601, 6); ok {
		t.Fatal("recovered cap allowed over-limit reserve")
	}
	r2, ok := q2.Reserve(600, 6)
	if !ok {
		t.Fatal("exact remaining reserve after recovery failed")
	}
	r2.Commit()
	if usedB, usedP := q2.Used(); usedB != 1000 || usedP != 10 {
		t.Fatalf("used after recovery fill=%d/%d", usedB, usedP)
	}
	_ = q2.Close()

	// Reserve -> Release persists refund; Consume persists debit.
	dir2 := t.TempDir()
	q3, err := openPersistentUsageQuota(&g, dir2)
	if err != nil {
		t.Fatal(err)
	}
	r3, ok := q3.Reserve(500, 5)
	if !ok {
		t.Fatal("q3 reserve failed")
	}
	r3.Release()
	if !q3.Consume(100, 1) {
		t.Fatal("q3 consume failed")
	}
	_ = q3.Close()
	q4, err := openPersistentUsageQuota(&g, dir2)
	if err != nil {
		t.Fatal(err)
	}
	if usedB, usedP := q4.Used(); usedB != 100 || usedP != 1 {
		t.Fatalf("release/consume recovery used=%d/%d, want 100/1", usedB, usedP)
	}
	_ = q4.Close()

	// Crash between Reserve and Commit: Close with active reservation leaves
	// Debited conservative (counted as used) on reopen.
	dir3 := t.TempDir()
	q5, err := openPersistentUsageQuota(&g, dir3)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := q5.Reserve(300, 3); !ok {
		t.Fatal("q5 reserve failed")
	}
	// Simulate process crash: close lease without Commit/Release.
	if err := q5.Close(); err != nil {
		t.Fatal(err)
	}
	q6, err := openPersistentUsageQuota(&g, dir3)
	if err != nil {
		t.Fatal(err)
	}
	if usedB, usedP := q6.Used(); usedB != 300 || usedP != 3 {
		t.Fatalf("crash recovery used=%d/%d, want conservative 300/3", usedB, usedP)
	}
	if resB, resP := q6.Reserved(); resB != 0 || resP != 0 {
		t.Fatalf("crash recovery reserved=%d/%d, want 0/0", resB, resP)
	}
	if _, ok := q6.Reserve(701, 7); ok {
		t.Fatal("crash recovery allowed cap oversubscription")
	}
	_ = q6.Close()

	// Different lineage in the same state dir opens independently.
	other := stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, func(g *usage.Grant) {
		g.Link = "matrix/2"
	})
	dir4 := t.TempDir()
	qa, err := openPersistentUsageQuota(&g, dir4)
	if err != nil {
		t.Fatal(err)
	}
	defer qa.Close()
	qb, err := openPersistentUsageQuota(&other, dir4)
	if err != nil {
		t.Fatalf("different lineage same state dir failed: %v", err)
	}
	defer qb.Close()
	if r, ok := qa.Reserve(10, 1); ok {
		r.Commit()
	}
	if usedB, _ := qb.Used(); usedB != 0 {
		t.Fatalf("different lineage quota contaminated: used=%d", usedB)
	}
}

func TestPersistentQuotaLedgerCorruptionAndReplacement(t *testing.T) {
	priv, receiptPub := stage2Keys(t)
	expiry := time.Unix(2000000000, 0).Unix()
	makeState := func(t *testing.T) (string, usage.Grant) {
		t.Helper()
		g := stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, nil)
		dir := t.TempDir()
		q, err := openPersistentUsageQuota(&g, dir)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := q.Reserve(400, 4)
		if !ok {
			t.Fatal("reserve failed")
		}
		r.Commit()
		if err := q.Close(); err != nil {
			t.Fatal(err)
		}
		return dir, g
	}

	// Corrupt ledger variants all fail closed.
	corruptions := []struct {
		name   string
		mutate func(*quotaLedgerState)
	}{
		{"negative debited", func(st *quotaLedgerState) { st.DebitedBytes = -1 }},
		{"debited over cap", func(st *quotaLedgerState) { st.DebitedBytes = st.MaxBytes + 1 }},
		{"unknown version", func(st *quotaLedgerState) { st.Version = 99 }},
		{"lineage mismatch", func(st *quotaLedgerState) { st.Session = "other-session" }},
		{"hash mismatch", func(st *quotaLedgerState) { st.GrantHash = "deadbeef" }},
	}
	for _, tc := range corruptions {
		t.Run(tc.name, func(t *testing.T) {
			dir, g := makeState(t)
			files, err := filepath.Glob(filepath.Join(dir, "quota-*.json"))
			if err != nil || len(files) != 1 {
				t.Fatalf("ledger files=%v err=%v", files, err)
			}
			st, ok, err := readQuotaLedger(files[0])
			if err != nil || !ok {
				t.Fatalf("read ledger: ok=%v err=%v", ok, err)
			}
			tc.mutate(&st)
			b, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(files[0], b, 0o600); err != nil {
				t.Fatal(err)
			}
			if q, err := openPersistentUsageQuota(&g, dir); err == nil {
				_ = q.Close()
				t.Fatal("corrupt ledger was accepted")
			}
		})
	}
	// Truncated/non-JSON ledger also rejected.
	t.Run("truncated json", func(t *testing.T) {
		dir, g := makeState(t)
		files, _ := filepath.Glob(filepath.Join(dir, "quota-*.json"))
		if err := os.WriteFile(files[0], []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
		if q, err := openPersistentUsageQuota(&g, dir); err == nil {
			_ = q.Close()
			t.Fatal("truncated ledger accepted")
		}
	})
	// Ledger path being a directory and state-dir path being a file fail closed.
	t.Run("ledger path directory", func(t *testing.T) {
		dir, g := makeState(t)
		files, _ := filepath.Glob(filepath.Join(dir, "quota-*.json"))
		if err := os.Remove(files[0]); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(files[0], 0o700); err != nil {
			t.Fatal(err)
		}
		if q, err := openPersistentUsageQuota(&g, dir); err == nil {
			_ = q.Close()
			t.Fatal("directory ledger path accepted")
		}
	})
	t.Run("state dir is file", func(t *testing.T) {
		dir := t.TempDir()
		notDir := filepath.Join(dir, "not-a-dir")
		if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		g := stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, nil)
		if q, err := openPersistentUsageQuota(&g, notDir); err == nil {
			_ = q.Close()
			t.Fatal("file as state dir accepted")
		}
	})

	// Replacement grant policy: setup ledger used at version 2 (used 400/4).
	setupReplacement := func(t *testing.T) (string, usage.Grant) {
		t.Helper()
		dir := t.TempDir()
		g1 := stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, nil)
		q1, err := openPersistentUsageQuota(&g1, dir)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := q1.Reserve(400, 4)
		if !ok {
			t.Fatal("reserve failed")
		}
		r.Commit()
		_ = q1.Close()
		g2 := stage2Grant(t, priv, receiptPub, 2, 2000, 20, expiry+100, func(g *usage.Grant) { g.Nonce = "nonce-v2" })
		q2, err := openPersistentUsageQuota(&g2, dir)
		if err != nil {
			t.Fatalf("upgrade v1->v2: %v", err)
		}
		if usedB, usedP := q2.Used(); usedB != 400 || usedP != 4 {
			t.Fatalf("v2 did not inherit used: %d/%d", usedB, usedP)
		}
		_ = q2.Close()
		return dir, g2
	}

	t.Run("valid higher version inherits usage", func(t *testing.T) {
		dir, g2 := setupReplacement(t)
		g3 := stage2Grant(t, priv, receiptPub, 3, 4000, 40, expiry+200, func(g *usage.Grant) { g.Nonce = "nonce-v3" })
		q, err := openPersistentUsageQuota(&g3, dir)
		if err != nil {
			t.Fatalf("open v3: %v", err)
		}
		defer q.Close()
		if usedB, usedP := q.Used(); usedB != 400 || usedP != 4 {
			t.Fatalf("v3 used=%d/%d, want inherited 400/4", usedB, usedP)
		}
		// Cap grew, remaining is 3600/36.
		if _, ok := q.Reserve(3601, 36); ok {
			t.Fatal("v3 allowed over new cap")
		}
		_ = g2
	})

	rejectCases := []struct {
		name  string
		build func() usage.Grant
	}{
		{"older version", func() usage.Grant {
			return stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, nil)
		}},
		{"same version different hash", func() usage.Grant {
			return stage2Grant(t, priv, receiptPub, 2, 2000, 20, expiry+100, func(g *usage.Grant) { g.Nonce = "other-nonce" })
		}},
		{"shrink cap", func() usage.Grant {
			return stage2Grant(t, priv, receiptPub, 3, 1500, 20, expiry+100, func(g *usage.Grant) { g.Nonce = "v3" })
		}},
		{"change price", func() usage.Grant {
			return stage2Grant(t, priv, receiptPub, 3, 3000, 30, expiry+100, func(g *usage.Grant) { g.Price = 2; g.Nonce = "v3" })
		}},
		{"shorten expiry", func() usage.Grant {
			return stage2Grant(t, priv, receiptPub, 3, 3000, 30, expiry+50, func(g *usage.Grant) { g.Nonce = "v3" })
		}},
		{"change budget subject", func() usage.Grant {
			return stage2Grant(t, priv, receiptPub, 3, 3000, 30, expiry+100, func(g *usage.Grant) {
				g.BudgetSubject = "other-budget"
				g.Nonce = "v3"
			})
		}},
		{"change receipt pub", func() usage.Grant {
			return stage2Grant(t, priv, receiptPub, 3, 3000, 30, expiry+100, func(g *usage.Grant) {
				other := testKey(t)
				g.ReceiptPub = other.Pub
				g.Nonce = "v3"
			})
		}},
		{"change client pub", func() usage.Grant {
			_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return stage2Grant(t, otherPriv, receiptPub, 3, 3000, 30, expiry+100, func(g *usage.Grant) { g.Nonce = "v3" })
		}},
	}
	for _, tc := range rejectCases {
		t.Run("reject "+tc.name, func(t *testing.T) {
			dir, _ := setupReplacement(t)
			g := tc.build()
			if q, err := openPersistentUsageQuota(&g, dir); err == nil {
				_ = q.Close()
				t.Fatalf("replacement with %s was accepted", tc.name)
			}
		})
	}
}

func TestPersistentQuotaWriteFailureFailsClosed(t *testing.T) {
	priv, receiptPub := stage2Keys(t)
	expiry := time.Unix(2000000000, 0).Unix()
	g := stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, nil)

	t.Run("reserve write failure leaves memory unchanged", func(t *testing.T) {
		q, err := openPersistentUsageQuota(&g, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer q.Close()
		r, ok := q.Reserve(10, 1)
		if !ok {
			t.Fatal("initial reserve failed")
		}
		r.Commit()
		path := q.ledger.statePath
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, ok := q.Reserve(20, 2); ok {
			t.Fatal("reserve succeeded despite ledger write failure")
		}
		if usedB, usedP := q.Used(); usedB != 10 || usedP != 1 {
			t.Fatalf("failed persist changed used: %d/%d", usedB, usedP)
		}
		if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
			t.Fatalf("failed persist leaked reservation: %d/%d", resB, resP)
		}
	})

	t.Run("release write failure poisons quota", func(t *testing.T) {
		q, err := openPersistentUsageQuota(&g, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer q.Close()
		r, ok := q.Reserve(10, 1)
		if !ok {
			t.Fatal("reserve failed")
		}
		path := q.ledger.statePath
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		r.Release()
		if usedB, usedP := q.Used(); usedB != 0 || usedP != 0 {
			t.Fatalf("released reservation still used: %d/%d", usedB, usedP)
		}
		if resB, resP := q.Reserved(); resB != 0 || resP != 0 {
			t.Fatalf("released reservation leaked: %d/%d", resB, resP)
		}
		if _, ok := q.Reserve(1, 1); ok {
			t.Fatal("poisoned quota allowed future reserve")
		}
		if q.Allow(1, 1) || q.Consume(1, 1) {
			t.Fatal("poisoned quota allowed allow/consume")
		}
	})
}

func TestExitForwardNilQuotaKeepsLegacyPath(t *testing.T) {
	f := newExitForwardFixture(t)
	writer := &fakeExitWriter{}
	cfg := exitForwardConfig{writer: writer, frameLen: 1200}
	raw := f.raw([]byte("payload-nil-quota"), 1, 1)
	res, err := f.rs.handleExitForward(decode(t, raw), cfg)
	if err != nil || !res.Delivered {
		t.Fatalf("nil quota exit forward failed: res=%+v err=%v", res, err)
	}
	if writer.count() != 1 {
		t.Fatalf("nil quota writer calls=%d, want 1", writer.count())
	}
	res2, err := f.rs.handleExitForward(decode(t, raw), cfg)
	if err != nil || !res2.Replayed {
		t.Fatalf("nil quota replay failed: res=%+v err=%v", res2, err)
	}
	if writer.count() != 1 {
		t.Fatalf("nil quota replay wrote TUN again: calls=%d", writer.count())
	}
}

func TestOpenRelayUsageQuotaDefaultDirUsesGrantDirectory(t *testing.T) {
	priv, receiptPub := stage2Keys(t)
	expiry := time.Unix(2000000000, 0).Unix()
	g := stage2Grant(t, priv, receiptPub, 1, 1000, 10, expiry, nil)
	dir := t.TempDir()
	path := filepath.Join(dir, "grant.json")
	if err := writeUsageJSON(path, g); err != nil {
		t.Fatal(err)
	}
	loaded, _, err := loadRelayGrant(path, g.Session, g.Epoch, g.Node, g.Link, g.Direction, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	q, err := openRelayUsageQuota(loaded, path, "")
	if err != nil {
		t.Fatal(err)
	}
	r, ok := q.Reserve(10, 1)
	if !ok {
		t.Fatal("default dir reserve failed")
	}
	r.Commit()
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "quota-*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("default state dir ledger files=%v err=%v", files, err)
	}
}
