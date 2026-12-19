package receiptstate_test

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/evidence"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/receiptstate"
)

// base is a fixed wall clock so every test is deterministic.
var base = time.Unix(1765000000, 0).UTC()

// testDeadline is base + 30 minutes: the window a receipt must be created in.
var testDeadline = base.Add(30 * time.Minute)

func genKey(t *testing.T) linkmeter.Key {
	t.Helper()
	key, err := linkmeter.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

type fixture struct {
	session string
	flow    string
	epoch   int64

	client linkmeter.Key
	relay  linkmeter.Key
	exit   linkmeter.Key

	expected []evidence.LinkMapping
	nodes    []evidence.NodeRef
	ranges   []evidence.EvidenceRange
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		session: "matrix",
		flow:    "matrix",
		epoch:   1,
		client:  genKey(t),
		relay:   genKey(t),
		exit:    genKey(t),
	}
	clientID := evidence.EncodeKey(f.client.Pub)
	relayID := evidence.EncodeKey(f.relay.Pub)
	exitID := evidence.EncodeKey(f.exit.Pub)
	f.expected = []evidence.LinkMapping{{
		LinkID: "matrix/0", Direction: evidence.DirectionForward,
		SenderNodeID: clientID, ReceiverNodeID: relayID,
	}}
	f.nodes = []evidence.NodeRef{
		{NodeID: clientID, Role: "client", Pub: clientID},
		{NodeID: relayID, Role: "relay", Pub: relayID},
		{NodeID: exitID, Role: "exit", Pub: exitID},
	}
	f.ranges = []evidence.EvidenceRange{{
		LinkID: "matrix/0", Direction: evidence.DirectionForward, FirstSeq: 1, LastSeq: 6,
	}}
	return f
}

// withSecondPair adds an unregistered expectation (relay -> exit) so a test can
// check that a missing actual range is reported as a gap, not inferred.
func (f *fixture) withSecondPair() {
	relayID := evidence.EncodeKey(f.relay.Pub)
	exitID := evidence.EncodeKey(f.exit.Pub)
	f.expected = append(f.expected, evidence.LinkMapping{
		LinkID: "matrix/1", Direction: evidence.DirectionForward,
		SenderNodeID: relayID, ReceiverNodeID: exitID,
	})
}

func (f *fixture) input(now time.Time) receiptstate.Input {
	return receiptstate.Input{
		Session:  f.session,
		FlowID:   f.flow,
		Epoch:    f.epoch,
		Expected: f.expected,
		Nodes:    f.nodes,
		Ranges:   f.ranges,
		Deadline: testDeadline,
		Now:      now,
	}
}

type receiptSpec struct {
	counter  uint64
	first    uint64
	last     uint64
	accepted []uint64
	bytes    uint64
	created  time.Time
	dual     bool

	// Optional overrides; zero values mean the fixture default.
	session   string
	flow      string
	epoch     int64
	link      string
	direction linkmeter.Direction
	sender    *linkmeter.Key
	receiver  *linkmeter.Key
}

func (s receiptSpec) withDefaults(f *fixture) receiptSpec {
	if s.session == "" {
		s.session = f.session
	}
	if s.flow == "" {
		s.flow = f.flow
	}
	if s.epoch == 0 {
		s.epoch = f.epoch
	}
	if s.link == "" {
		s.link = "matrix/0"
	}
	if s.direction == 0 {
		s.direction = linkmeter.Forward
	}
	if s.sender == nil {
		s.sender = &f.client
	}
	if s.receiver == nil {
		s.receiver = &f.relay
	}
	if s.last == 0 {
		s.last = s.first + uint64(len(s.accepted)) - 1
	}
	return s
}

// makeReceipt builds one structurally valid receipt and signs it. When dual is
// false it leaves SenderSignature empty but keeps a valid receiver signature.
func makeReceipt(t *testing.T, f *fixture, spec receiptSpec) linkmeter.BatchReceipt {
	t.Helper()
	s := spec.withDefaults(f)
	if s.last < s.first {
		t.Fatalf("bad receipt span %d..%d", s.first, s.last)
	}
	span := s.last - s.first + 1
	bitmap := make([]byte, (span+7)/8)
	for _, seq := range s.accepted {
		if err := linkmeter.BitmapSet(bitmap, s.first, seq); err != nil {
			t.Fatalf("set bitmap seq %d: %v", seq, err)
		}
	}
	batchID, err := linkmeter.MakeBatchID(s.epoch, s.counter)
	if err != nil {
		t.Fatalf("batch id: %v", err)
	}
	payload := sha256.Sum256([]byte("payload"))
	r := linkmeter.BatchReceipt{
		Version:        linkmeter.BatchVersion,
		Tag:            []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Epoch:          s.epoch,
		BatchID:        batchID,
		Direction:      s.direction,
		Session:        s.session,
		FlowID:         s.flow,
		LinkID:         s.link,
		Sender:         append([]byte(nil), s.sender.Pub...),
		Receiver:       append([]byte(nil), s.receiver.Pub...),
		FirstSeq:       s.first,
		LastSeq:        s.last,
		AcceptedFrames: uint64(len(s.accepted)),
		AcceptedBytes:  s.bytes,
		AcceptedBitmap: bitmap,
		PayloadHash:    append([]byte(nil), payload[:]...),
		CreatedAt:      s.created.UnixNano(),
	}
	if err := linkmeter.SignBatchReceipt(&r, s.receiver.Priv); err != nil {
		t.Fatalf("sign receipt: %v", err)
	}
	if s.dual {
		if err := linkmeter.SignBatchSender(&r, s.sender.Priv); err != nil {
			t.Fatalf("countersign receipt: %v", err)
		}
	}
	return r
}

func (f *fixture) confirmedReceipt(t *testing.T, counter uint64, first, last uint64, bytes uint64) linkmeter.BatchReceipt {
	t.Helper()
	accepted := make([]uint64, 0, last-first+1)
	for seq := first; seq <= last; seq++ {
		accepted = append(accepted, seq)
	}
	return makeReceipt(t, f, receiptSpec{
		counter: counter, first: first, last: last, accepted: accepted,
		bytes: bytes, created: testDeadline.Add(-time.Minute), dual: true,
	})
}

func build(t *testing.T, in receiptstate.Input) receiptstate.Report {
	t.Helper()
	rep, err := receiptstate.Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return rep
}

// rangeFor finds the one RangeState that contains seq.
func rangeFor(t *testing.T, rep receiptstate.Report, seq uint64) receiptstate.RangeState {
	t.Helper()
	for _, rs := range rep.Ranges {
		if rs.FirstSeq <= seq && seq <= rs.LastSeq {
			return rs
		}
	}
	t.Fatalf("no range covers seq %d (ranges=%+v)", seq, rep.Ranges)
	return receiptstate.RangeState{}
}

func wantCounts(t *testing.T, rep receiptstate.Report, want map[receiptstate.State]int) {
	t.Helper()
	for _, s := range receiptstate.States() {
		if got := rep.Count(s); got != want[s] {
			t.Fatalf("count[%s]=%d, want %d (all=%v)", s, got, want[s], rep.Counts)
		}
	}
	total := 0
	for _, n := range rep.Counts {
		total += n
	}
	if total != rep.ExpectedSequences {
		t.Fatalf("sum of counts=%d, expected_sequences=%d", total, rep.ExpectedSequences)
	}
}

// TestAllSixStates is the core table: one distinct input per state.
func TestAllSixStates(t *testing.T) {
	after := testDeadline.Add(time.Hour)
	before := testDeadline.Add(-time.Hour)
	tests := []struct {
		name      string
		now       time.Time
		receipts  func(t *testing.T, f *fixture) []linkmeter.BatchReceipt
		half      func(t *testing.T, f *fixture) []linkmeter.BatchReceipt
		wantState receiptstate.State
		wantCount map[receiptstate.State]int
	}{
		{
			name:      "EXPECTED before the window closes",
			now:       before,
			wantState: receiptstate.StateExpected,
			wantCount: map[receiptstate.State]int{receiptstate.StateExpected: 6},
		},
		{
			name: "CONFIRMED",
			now:  after,
			receipts: func(t *testing.T, f *fixture) []linkmeter.BatchReceipt {
				return []linkmeter.BatchReceipt{f.confirmedReceipt(t, 1, 1, 6, 600)}
			},
			wantState: receiptstate.StateConfirmed,
			wantCount: map[receiptstate.State]int{receiptstate.StateConfirmed: 6},
		},
		{
			name:      "MISSING_RECEIVER after the window closes",
			now:       after,
			wantState: receiptstate.StateMissingReceiver,
			wantCount: map[receiptstate.State]int{receiptstate.StateMissingReceiver: 6},
		},
		{
			name: "UNCOUNTERSIGNED",
			now:  after,
			half: func(t *testing.T, f *fixture) []linkmeter.BatchReceipt {
				var accepted []uint64
				for seq := uint64(1); seq <= 6; seq++ {
					accepted = append(accepted, seq)
				}
				return []linkmeter.BatchReceipt{makeReceipt(t, f, receiptSpec{
					counter: 1, first: 1, last: 6, accepted: accepted,
					bytes: 600, created: testDeadline.Add(-time.Minute), dual: false,
				})}
			},
			wantState: receiptstate.StateUncountersigned,
			wantCount: map[receiptstate.State]int{receiptstate.StateUncountersigned: 6},
		},
		{
			name: "CONFLICT",
			now:  after,
			receipts: func(t *testing.T, f *fixture) []linkmeter.BatchReceipt {
				a := f.confirmedReceipt(t, 1, 1, 6, 600)
				b := makeReceipt(t, f, receiptSpec{
					counter: 1, first: 1, last: 6, accepted: []uint64{1, 2, 3},
					bytes: 300, created: testDeadline.Add(-time.Minute), dual: true,
				})
				return []linkmeter.BatchReceipt{a, b}
			},
			wantState: receiptstate.StateConflict,
			wantCount: map[receiptstate.State]int{receiptstate.StateConflict: 6},
		},
		{
			name: "LATE",
			now:  after,
			receipts: func(t *testing.T, f *fixture) []linkmeter.BatchReceipt {
				r := f.confirmedReceipt(t, 1, 1, 6, 600)
				r.CreatedAt = testDeadline.Add(time.Minute).UnixNano()
				if err := linkmeter.SignBatchReceipt(&r, f.relay.Priv); err != nil {
					t.Fatal(err)
				}
				if err := linkmeter.SignBatchSender(&r, f.client.Priv); err != nil {
					t.Fatal(err)
				}
				return []linkmeter.BatchReceipt{r}
			},
			wantState: receiptstate.StateLate,
			wantCount: map[receiptstate.State]int{receiptstate.StateLate: 6},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			in := f.input(tc.now)
			if tc.receipts != nil {
				in.Receipts = tc.receipts(t, f)
			}
			if tc.half != nil {
				in.HalfReceipts = tc.half(t, f)
			}
			rep := build(t, in)
			rs := rangeFor(t, rep, 1)
			if rs.Status != tc.wantState {
				t.Fatalf("seq1 state=%s, want %s (reason=%q)", rs.Status, tc.wantState, rs.Reason)
			}
			wantCounts(t, rep, tc.wantCount)
		})
	}
}

// TestHalfVersusMissing keeps the two refusal kinds distinct: both produce zero
// verified bytes, but only one is a half signature.
func TestHalfVersusMissing(t *testing.T) {
	f := newFixture(t)
	half := makeReceipt(t, f, receiptSpec{
		counter: 1, first: 1, last: 6, accepted: []uint64{1, 2, 3, 4, 5, 6},
		bytes: 600, created: testDeadline.Add(-time.Minute), dual: false,
	})
	withHalf := build(t, func() receiptstate.Input {
		in := f.input(testDeadline.Add(time.Hour))
		in.HalfReceipts = []linkmeter.BatchReceipt{half}
		return in
	}())
	without := build(t, f.input(testDeadline.Add(time.Hour)))

	if withHalf.Count(receiptstate.StateUncountersigned) != 6 || withHalf.Count(receiptstate.StateMissingReceiver) != 0 {
		t.Fatalf("half counts=%v", withHalf.Counts)
	}
	if without.Count(receiptstate.StateMissingReceiver) != 6 || without.Count(receiptstate.StateUncountersigned) != 0 {
		t.Fatalf("missing counts=%v", without.Counts)
	}
	// A half receipt is a signed claim, so it is visible as HELD volume; a
	// missing receipt has no signed volume at all.
	if withHalf.VerifiedBytes != 0 || withHalf.UnconfirmedBytes != 600 || withHalf.UnconfirmedFrames != 6 {
		t.Fatalf("half verified=%d unconfirmed=%d/%d", withHalf.VerifiedBytes, withHalf.UnconfirmedBytes, withHalf.UnconfirmedFrames)
	}
	if without.VerifiedBytes != 0 || without.UnconfirmedBytes != 0 {
		t.Fatalf("missing verified=%d unconfirmed=%d", without.VerifiedBytes, without.UnconfirmedBytes)
	}
	if !strings.Contains(withHalf.SummaryLine(), "missing_receiver=0") ||
		!strings.Contains(withHalf.SummaryLine(), "uncountersigned=6") {
		t.Fatalf("summary=%q", withHalf.SummaryLine())
	}
}

// TestVerifiedTotalsOnlyFromConfirmed mixes a confirmed batch, a half batch and a
// late batch. Only the confirmed sequences may contribute verified bytes.
func TestVerifiedTotalsOnlyFromConfirmed(t *testing.T) {
	f := newFixture(t)
	f.ranges = []evidence.EvidenceRange{{LinkID: "matrix/0", Direction: evidence.DirectionForward, FirstSeq: 1, LastSeq: 12}}
	confirmed := f.confirmedReceipt(t, 1, 1, 4, 400)
	half := makeReceipt(t, f, receiptSpec{
		counter: 2, first: 5, last: 8, accepted: []uint64{5, 6, 7, 8},
		bytes: 400, created: testDeadline.Add(-time.Minute), dual: false,
	})
	late := f.confirmedReceipt(t, 3, 9, 12, 400)
	late.CreatedAt = testDeadline.Add(time.Minute).UnixNano()
	if err := linkmeter.SignBatchReceipt(&late, f.relay.Priv); err != nil {
		t.Fatal(err)
	}
	if err := linkmeter.SignBatchSender(&late, f.client.Priv); err != nil {
		t.Fatal(err)
	}
	in := f.input(testDeadline.Add(time.Hour))
	in.Receipts = []linkmeter.BatchReceipt{confirmed, late}
	in.HalfReceipts = []linkmeter.BatchReceipt{half}
	rep := build(t, in)

	if rep.VerifiedBytes != 400 || rep.VerifiedFrames != 4 {
		t.Fatalf("verified=%d/%d, want 400/4", rep.VerifiedBytes, rep.VerifiedFrames)
	}
	if rep.UnconfirmedBytes != 800 || rep.UnconfirmedFrames != 8 {
		t.Fatalf("unconfirmed=%d/%d, want 800/8", rep.UnconfirmedBytes, rep.UnconfirmedFrames)
	}
	want := map[receiptstate.State]int{
		receiptstate.StateConfirmed:       4,
		receiptstate.StateUncountersigned: 4,
		receiptstate.StateLate:            4,
	}
	wantCounts(t, rep, want)
	for _, rs := range rep.Ranges {
		if rs.Status != receiptstate.StateConfirmed && (rs.VerifiedBytes != 0 || rs.VerifiedFrames != 0) {
			t.Fatalf("non-confirmed range carries verified volume: %+v", rs)
		}
	}
}

// TestConflictPrecedence checks that an overlap only poisons the shared
// sequences; the non-overlapping parts stay confirmed.
func TestConflictPrecedence(t *testing.T) {
	f := newFixture(t)
	a := f.confirmedReceipt(t, 1, 1, 4, 400)
	b := makeReceipt(t, f, receiptSpec{
		counter: 2, first: 4, last: 6, accepted: []uint64{4, 5, 6},
		bytes: 300, created: testDeadline.Add(-time.Minute), dual: true,
	})
	in := f.input(testDeadline.Add(time.Hour))
	in.Receipts = []linkmeter.BatchReceipt{a, b}
	rep := build(t, in)

	if got := rangeFor(t, rep, 2).Status; got != receiptstate.StateConfirmed {
		t.Fatalf("seq2=%s", got)
	}
	if got := rangeFor(t, rep, 4).Status; got != receiptstate.StateConflict {
		t.Fatalf("seq4=%s, want CONFLICT", got)
	}
	if got := rangeFor(t, rep, 6).Status; got != receiptstate.StateConfirmed {
		t.Fatalf("seq6=%s", got)
	}
	if rep.Status != receiptstate.StatusConflict {
		t.Fatalf("status=%s", rep.Status)
	}
	// Per-sequence allocation is 400/4=100 and 300/3=100, so the non-shared
	// sequences verify 3*100 + 2*100.
	if rep.VerifiedBytes != 500 || rep.VerifiedFrames != 5 {
		t.Fatalf("verified=%d/%d, want 500/5", rep.VerifiedBytes, rep.VerifiedFrames)
	}
	if rep.Count(receiptstate.StateConflict) != 1 {
		t.Fatalf("conflict count=%d", rep.Count(receiptstate.StateConflict))
	}
	if len(rep.Ranges) != 3 {
		t.Fatalf("ranges=%+v, want confirmed/conflict/confirmed", rep.Ranges)
	}
}

// TestConflictWholeWindowForReusedBatchID: the same batch id with a different
// body marks the union of both declared windows, even when only one copy lists a
// sequence.
func TestConflictWholeWindowForReusedBatchID(t *testing.T) {
	f := newFixture(t)
	a := f.confirmedReceipt(t, 1, 1, 3, 300)
	b := makeReceipt(t, f, receiptSpec{
		counter: 1, first: 4, last: 6, accepted: []uint64{4, 5, 6},
		bytes: 300, created: testDeadline.Add(-time.Minute), dual: true,
	})
	in := f.input(testDeadline.Add(time.Hour))
	in.Receipts = []linkmeter.BatchReceipt{a, b}
	rep := build(t, in)
	if rep.Count(receiptstate.StateConflict) != 6 {
		t.Fatalf("conflict count=%d, want 6", rep.Count(receiptstate.StateConflict))
	}
	if rep.VerifiedBytes != 0 {
		t.Fatalf("verified=%d, want 0", rep.VerifiedBytes)
	}
	if got := rangeFor(t, rep, 1).Reason; got != "different signed bodies reuse the same batch_id" {
		t.Fatalf("reason=%q", got)
	}
}

// TestBindingRejection covers the identity bindings: a valid signature under the
// wrong session/link/direction/keys must never confirm.
func TestBindingRejection(t *testing.T) {
	rogue := func(t *testing.T) *linkmeter.Key {
		k := genKey(t)
		return &k
	}
	tests := []struct {
		name         string
		spec         func(t *testing.T, f *fixture) receiptSpec
		wantVerified uint64
		wantInvalid  int
		wantFiltered int
		wantUnattr   int
	}{
		{
			name: "wrong session is filtered, not accused",
			spec: func(t *testing.T, f *fixture) receiptSpec {
				return receiptSpec{counter: 1, session: "other", first: 1, last: 6,
					accepted: seqs(1, 6), bytes: 600, created: testDeadline.Add(-time.Minute), dual: true}
			},
			wantFiltered: 1,
		},
		{
			name: "wrong epoch is filtered",
			spec: func(t *testing.T, f *fixture) receiptSpec {
				return receiptSpec{counter: 1, epoch: 2, first: 1, last: 6,
					accepted: seqs(1, 6), bytes: 600, created: testDeadline.Add(-time.Minute), dual: true}
			},
			wantFiltered: 1,
		},
		{
			name: "wrong link is unattributed",
			spec: func(t *testing.T, f *fixture) receiptSpec {
				return receiptSpec{counter: 1, link: "matrix/9", first: 1, last: 6,
					accepted: seqs(1, 6), bytes: 600, created: testDeadline.Add(-time.Minute), dual: true}
			},
			wantUnattr: 1,
		},
		{
			name: "wrong direction is unattributed",
			spec: func(t *testing.T, f *fixture) receiptSpec {
				return receiptSpec{counter: 1, direction: linkmeter.Reverse, first: 1, last: 6,
					accepted: seqs(1, 6), bytes: 600, created: testDeadline.Add(-time.Minute), dual: true}
			},
			wantUnattr: 1,
		},
		{
			name: "wrong sender key is invalid",
			spec: func(t *testing.T, f *fixture) receiptSpec {
				return receiptSpec{counter: 1, sender: rogue(t), first: 1, last: 6,
					accepted: seqs(1, 6), bytes: 600, created: testDeadline.Add(-time.Minute), dual: true}
			},
			wantInvalid: 1,
		},
		{
			name: "wrong receiver key is invalid",
			spec: func(t *testing.T, f *fixture) receiptSpec {
				return receiptSpec{counter: 1, receiver: rogue(t), first: 1, last: 6,
					accepted: seqs(1, 6), bytes: 600, created: testDeadline.Add(-time.Minute), dual: true}
			},
			wantInvalid: 1,
		},
		{
			name: "wrong flow is invalid",
			spec: func(t *testing.T, f *fixture) receiptSpec {
				return receiptSpec{counter: 1, flow: "other-flow", first: 1, last: 6,
					accepted: seqs(1, 6), bytes: 600, created: testDeadline.Add(-time.Minute), dual: true}
			},
			wantInvalid: 1,
		},
		{
			name: "range outside actual_ranges is invalid",
			spec: func(t *testing.T, f *fixture) receiptSpec {
				return receiptSpec{counter: 1, first: 1, last: 8,
					accepted: seqs(1, 8), bytes: 800, created: testDeadline.Add(-time.Minute), dual: true}
			},
			wantInvalid: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			in := f.input(testDeadline.Add(time.Hour))
			in.Receipts = []linkmeter.BatchReceipt{makeReceipt(t, f, tc.spec(t, f))}
			rep := build(t, in)
			if rep.VerifiedBytes != tc.wantVerified || rep.Count(receiptstate.StateConfirmed) != 0 {
				t.Fatalf("verified=%d confirmed=%d, want 0", rep.VerifiedBytes, rep.Count(receiptstate.StateConfirmed))
			}
			if rep.InvalidReceipts != tc.wantInvalid {
				t.Fatalf("invalid=%d, want %d (notes=%v)", rep.InvalidReceipts, tc.wantInvalid, rep.Notes)
			}
			if rep.FilteredReceipts != tc.wantFiltered {
				t.Fatalf("filtered=%d, want %d", rep.FilteredReceipts, tc.wantFiltered)
			}
			if rep.UnattributedReceipts != tc.wantUnattr {
				t.Fatalf("unattributed=%d, want %d", rep.UnattributedReceipts, tc.wantUnattr)
			}
			// The expected sequences are still unverified.
			if rep.Count(receiptstate.StateMissingReceiver) != 6 {
				t.Fatalf("missing=%d, want 6", rep.Count(receiptstate.StateMissingReceiver))
			}
		})
	}
}

// TestLateAndGrace pins the deadline boundary: at the deadline is on time,
// deadline+1ns is late unless grace covers it.
func TestLateAndGrace(t *testing.T) {
	f := newFixture(t)
	mk := func(created time.Time) linkmeter.BatchReceipt {
		r := f.confirmedReceipt(t, 1, 1, 6, 600)
		r.CreatedAt = created.UnixNano()
		if err := linkmeter.SignBatchReceipt(&r, f.relay.Priv); err != nil {
			t.Fatal(err)
		}
		if err := linkmeter.SignBatchSender(&r, f.client.Priv); err != nil {
			t.Fatal(err)
		}
		return r
	}
	tests := []struct {
		name  string
		grace time.Duration
		at    time.Time
		want  receiptstate.State
	}{
		{name: "exactly at deadline", at: testDeadline, want: receiptstate.StateConfirmed},
		{name: "one second late", at: testDeadline.Add(time.Second), want: receiptstate.StateLate},
		{name: "inside grace", grace: time.Minute, at: testDeadline.Add(30 * time.Second), want: receiptstate.StateConfirmed},
		{name: "past grace", grace: time.Minute, at: testDeadline.Add(2 * time.Minute), want: receiptstate.StateLate},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := f.input(testDeadline.Add(time.Hour))
			in.Grace = tc.grace
			in.Receipts = []linkmeter.BatchReceipt{mk(tc.at)}
			rep := build(t, in)
			if got := rangeFor(t, rep, 1).Status; got != tc.want {
				t.Fatalf("state=%s, want %s", got, tc.want)
			}
		})
	}
}

// TestHalfLateIsLate: a receiver signature that arrives after the window is LATE,
// not UNCOUNTERSIGNED (the sender still never countersigned, and the report says
// late evidence is not verified).
func TestHalfLateIsLate(t *testing.T) {
	f := newFixture(t)
	half := makeReceipt(t, f, receiptSpec{
		counter: 1, first: 1, last: 6, accepted: seqs(1, 6),
		bytes: 600, created: testDeadline.Add(2 * time.Minute), dual: false,
	})
	in := f.input(testDeadline.Add(time.Hour))
	in.HalfReceipts = []linkmeter.BatchReceipt{half}
	rep := build(t, in)
	if got := rangeFor(t, rep, 1).Status; got != receiptstate.StateLate {
		t.Fatalf("state=%s, want LATE", got)
	}
	if rep.VerifiedBytes != 0 || rep.UnconfirmedBytes != 600 {
		t.Fatalf("verified=%d unconfirmed=%d", rep.VerifiedBytes, rep.UnconfirmedBytes)
	}
}

// TestBitmapGapIsMissingNotVerified: an on-time dual receipt whose bitmap does
// not accept every expected sequence verifies only what the receiver signed.
func TestBitmapGapIsMissingNotVerified(t *testing.T) {
	f := newFixture(t)
	r := makeReceipt(t, f, receiptSpec{
		counter: 1, first: 1, last: 6, accepted: []uint64{1, 2, 3},
		bytes: 300, created: testDeadline.Add(-time.Minute), dual: true,
	})
	in := f.input(testDeadline.Add(time.Hour))
	in.Receipts = []linkmeter.BatchReceipt{r}
	rep := build(t, in)
	if rep.VerifiedBytes != 300 || rep.VerifiedFrames != 3 {
		t.Fatalf("verified=%d/%d", rep.VerifiedBytes, rep.VerifiedFrames)
	}
	if got := rangeFor(t, rep, 2).Status; got != receiptstate.StateConfirmed {
		t.Fatalf("seq2=%s", got)
	}
	rs := rangeFor(t, rep, 5)
	if rs.Status != receiptstate.StateMissingReceiver || rs.Reason != "the covering receiver-signed batch does not accept this sequence" {
		t.Fatalf("seq5=%+v", rs)
	}
	if rep.Count(receiptstate.StateMissingReceiver) != 3 {
		t.Fatalf("missing=%d", rep.Count(receiptstate.StateMissingReceiver))
	}
	if rep.Status != receiptstate.StatusHeld {
		t.Fatalf("status=%s", rep.Status)
	}
}

// TestDeterministicGrouping checks contiguous equal states merge and that input
// order does not change the document.
func TestDeterministicGrouping(t *testing.T) {
	f := newFixture(t)
	a := f.confirmedReceipt(t, 1, 1, 3, 300)
	b := f.confirmedReceipt(t, 2, 4, 6, 300)

	first := build(t, func() receiptstate.Input {
		in := f.input(testDeadline.Add(time.Hour))
		in.Receipts = []linkmeter.BatchReceipt{a, b}
		return in
	}())
	second := build(t, func() receiptstate.Input {
		in := f.input(testDeadline.Add(time.Hour))
		in.Receipts = []linkmeter.BatchReceipt{b, a}
		return in
	}())

	if len(first.Ranges) != 1 || first.Ranges[0].FirstSeq != 1 || first.Ranges[0].LastSeq != 6 {
		t.Fatalf("ranges=%+v, want one 1..6 range", first.Ranges)
	}
	if first.VerifiedBytes != 600 || first.VerifiedFrames != 6 {
		t.Fatalf("verified=%d/%d", first.VerifiedBytes, first.VerifiedFrames)
	}
	if first.Status != receiptstate.StatusComplete {
		t.Fatalf("status=%s", first.Status)
	}
	ja, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(ja) != string(jb) {
		t.Fatalf("report depends on ledger order:\n%s\n%s", ja, jb)
	}
}

// TestDuplicateDocumentIsNotConflict: resubmitting the same signed body is a
// duplicate, never a conflict.
func TestDuplicateDocumentIsNotConflict(t *testing.T) {
	f := newFixture(t)
	r := f.confirmedReceipt(t, 1, 1, 6, 600)
	in := f.input(testDeadline.Add(time.Hour))
	in.Receipts = []linkmeter.BatchReceipt{r, r}
	rep := build(t, in)
	if rep.DuplicateReceipts != 1 {
		t.Fatalf("duplicates=%d", rep.DuplicateReceipts)
	}
	if rep.Count(receiptstate.StateConflict) != 0 || rep.Status != receiptstate.StatusComplete {
		t.Fatalf("conflict=%d status=%s", rep.Count(receiptstate.StateConflict), rep.Status)
	}
}

// TestReceiptGapReporting: a missing actual range is a gap, not a zero-valued
// verdict, and it does not stop another registered pair from being assessed.
func TestReceiptGapReporting(t *testing.T) {
	t.Run("no ranges at all", func(t *testing.T) {
		f := newFixture(t)
		in := f.input(testDeadline.Add(time.Hour))
		in.Ranges = nil
		rep := build(t, in)
		if rep.Status != receiptstate.StatusIncomplete {
			t.Fatalf("status=%s", rep.Status)
		}
		if len(rep.Gaps) != 1 || rep.ExpectedSequences != 0 || len(rep.Ranges) != 0 {
			t.Fatalf("gaps=%v expected=%d ranges=%v", rep.Gaps, rep.ExpectedSequences, rep.Ranges)
		}
		wantCounts(t, rep, map[receiptstate.State]int{})
	})
	t.Run("one pair unregistered", func(t *testing.T) {
		f := newFixture(t)
		f.withSecondPair()
		in := f.input(testDeadline.Add(time.Hour))
		in.Receipts = []linkmeter.BatchReceipt{f.confirmedReceipt(t, 1, 1, 6, 600)}
		rep := build(t, in)
		if rep.Status != receiptstate.StatusIncomplete {
			t.Fatalf("status=%s", rep.Status)
		}
		if len(rep.Gaps) != 1 || !strings.Contains(rep.Gaps[0], "matrix/1/FORWARD") {
			t.Fatalf("gaps=%v", rep.Gaps)
		}
		// The registered pair is still assessed; the gap is not silently zeroed
		// into it.
		if rep.Count(receiptstate.StateConfirmed) != 6 || rep.VerifiedBytes != 600 {
			t.Fatalf("confirmed=%d verified=%d", rep.Count(receiptstate.StateConfirmed), rep.VerifiedBytes)
		}
	})
}

// TestBuildRejectsUnusableInput lists the structural errors, which are not
// evidence findings.
func TestBuildRejectsUnusableInput(t *testing.T) {
	f := newFixture(t)
	valid := f.input(testDeadline.Add(time.Hour))
	tests := []struct {
		name string
		mod  func(in *receiptstate.Input)
	}{
		{name: "no session", mod: func(in *receiptstate.Input) { in.Session = "" }},
		{name: "no epoch", mod: func(in *receiptstate.Input) { in.Epoch = 0 }},
		{name: "no deadline", mod: func(in *receiptstate.Input) { in.Deadline = time.Time{} }},
		{name: "negative grace", mod: func(in *receiptstate.Input) { in.Grace = -time.Second }},
		{name: "no expected pairs", mod: func(in *receiptstate.Input) { in.Expected = nil }},
		{name: "invalid direction", mod: func(in *receiptstate.Input) { in.Expected[0].Direction = "SIDEWAYS" }},
		{name: "duplicate pair", mod: func(in *receiptstate.Input) {
			in.Expected = append(in.Expected, in.Expected[0])
		}},
		{name: "invalid range", mod: func(in *receiptstate.Input) {
			in.Ranges = []evidence.EvidenceRange{{LinkID: "matrix/0", Direction: "FORWARD", FirstSeq: 5, LastSeq: 4}}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := valid
			in.Expected = append([]evidence.LinkMapping(nil), valid.Expected...)
			in.Ranges = append([]evidence.EvidenceRange(nil), valid.Ranges...)
			tc.mod(&in)
			if _, err := receiptstate.Build(in); err == nil {
				t.Fatal("Build accepted unusable input")
			}
		})
	}
}

// TestReportLimitsAndNoPaymentClaim guards the honest boundaries of the document.
func TestReportLimitsAndNoPaymentClaim(t *testing.T) {
	f := newFixture(t)
	rep := build(t, f.input(testDeadline.Add(time.Hour)))
	joined := strings.Join(rep.Limits, "\n")
	for _, want := range []string{"not a slashing verdict", "zero verified bytes", "HELD"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("limits missing %q: %v", want, rep.Limits)
		}
	}
	if len(rep.Counts) != 6 {
		t.Fatalf("counts=%v, want every state present", rep.Counts)
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{`"payment"`, `"slash"`, `"amount"`} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("report claims %s: %s", forbidden, body)
		}
	}
}

func seqs(first, last uint64) []uint64 {
	out := make([]uint64, 0, last-first+1)
	for seq := first; seq <= last; seq++ {
		out = append(out, seq)
	}
	return out
}
