package scenario

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/supervisor"
	"dvpn-sim/internal/onioncircuit"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

const (
	demoGrantBytes        = 9600
	measurementGrantBytes = 20000 // one 60,000-credit voucher at 3 credits/B
)

type counters struct{ fwd, rev, fb, rb, auth uint64 }
type flowBaseline struct {
	circ   string
	client counters
	relays map[string]counters
}

func (m *Manager) counters() flowBaseline {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b := flowBaseline{relays: make(map[string]counters)}
	if c := m.clientSnap; c != nil && c.ProcessState == runtimeview.ProcessRunning {
		b.circ = c.CircID
		b.client = counters{c.ForwardFrames, c.ReverseFrames, c.ForwardWireBytes, c.ReverseWireBytes, 0}
	}
	for id, r := range m.relaySnaps {
		if r != nil && r.ProcessState == runtimeview.ProcessRunning {
			b.relays[id] = counters{r.ForwardFrames, r.ReverseFrames, r.ForwardWireBytes, r.ReverseWireBytes, r.DroppedAuth}
		}
	}
	return b
}
func (b flowBaseline) advanced(prev flowBaseline) bool {
	return b.advancedFor(prev, DefaultRelayIDs)
}

func (b flowBaseline) advancedFor(prev flowBaseline, activeIDs []string) bool {
	if b.circ == "" || b.circ != prev.circ {
		return false
	}
	both := func(n, o counters) bool {
		return n.fwd > o.fwd && n.rev > o.rev && n.fb > o.fb && n.rb > o.rb && n.auth == o.auth
	}
	if !both(b.client, prev.client) {
		return false
	}
	activeSet := make(map[string]bool, len(activeIDs))
	for _, id := range activeIDs {
		activeSet[id] = true
		old, ok := prev.relays[id]
		if !ok || !both(b.relays[id], old) {
			return false
		}
	}
	// Verify unselected pool relays saw ZERO traffic and ZERO auth drops (route privacy!).
	for id, old := range prev.relays {
		if activeSet[id] {
			continue
		}
		cur := b.relays[id]
		if cur.fwd != old.fwd || cur.rev != old.rev || cur.auth != old.auth {
			return false
		}
	}
	return true
}

func selectedRelayIDs(hops []runtimeview.HopSummary, idents map[string]DPRelayIdentity) (active, unselected []string) {
	selectedSet := make(map[string]bool, len(hops))
	for _, h := range hops {
		rid := h.RelayID
		if rid == "" {
			for id, ident := range idents {
				if (h.ReceiptPubHex != "" && ident.ReceiptPubHex == h.ReceiptPubHex) || (h.Addr != "" && ident.ListenAddr == h.Addr) {
					rid = id
					break
				}
			}
		}
		if rid != "" && !selectedSet[rid] {
			selectedSet[rid] = true
			active = append(active, rid)
		}
	}
	for _, id := range poolIDs(idents) {
		if !selectedSet[id] {
			unselected = append(unselected, id)
		}
	}
	return active, unselected
}

func (m *Manager) waitCounters(ctx context.Context, prev *flowBaseline, activeIDs []string) (flowBaseline, error) {
	if len(activeIDs) == 0 {
		activeIDs = DefaultRelayIDs
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		b := m.counters()
		if prev == nil && b.circ != "" {
			// A fresh preset run also needs baseline counters on the idle relays.
			ready := true
			for _, group := range [][]string{DefaultRelayIDs, activeIDs} {
				for _, id := range group {
					if _, ok := b.relays[id]; !ok {
						ready = false
					}
				}
			}
			if ready {
				return b, nil
			}
		}
		if prev != nil {
			for id, old := range prev.relays {
				if b.relays[id].auth > old.auth {
					return b, fmt.Errorf("%s reported a new authentication drop", id)
				}
			}
		}
		if prev != nil && b.advancedFor(*prev, activeIDs) {
			return b, nil
		}
		select {
		case <-ctx.Done():
			return b, ctx.Err()
		case <-timer.C:
			return b, errors.New("missing current circuit or bidirectional frame/byte increments on selected hops")
		case <-time.After(40 * time.Millisecond):
		}
	}
}

type relayMeter struct {
	ForwardWaitUS uint64 `json:"forward_wait_us,omitempty"`
	ReverseWaitUS uint64 `json:"reverse_wait_us,omitempty"`
	ForwardWaits  uint64 `json:"forward_waits,omitempty"`
	ReverseWaits  uint64 `json:"reverse_waits,omitempty"`
	Forward       uint64 `json:"forward_wire_bytes"`
	Reverse       uint64 `json:"reverse_wire_bytes"`
	Amount        uint64 `json:"amount"`
	Receipts      int    `json:"receipts"`
	MeterDrops    uint64 `json:"meter_drops"`
	GrantDrops    uint64 `json:"grant_drops"`
}
type probeMetrics struct {
	UnusedRenewals   int                   `json:"unused_renewals"`
	UnusedPrepaid    uint64                `json:"unused_prepaid"`
	Payload          int                   `json:"payload_bytes"`
	Body             int                   `json:"body_bytes"`
	HeadersUS        int64                 `json:"headers_us"`
	TotalUS          int64                 `json:"total_us"`
	GrantCap         uint64                `json:"grant_cap_bytes"`
	Renewals         int                   `json:"renewed_grants"`
	Relays           map[string]relayMeter `json:"relays"`
	FlowControlBytes uint64                `json:"client_forward_flow_control_bytes"`
	PaidBytes        uint64                `json:"paid_wire_bytes"`
	Paid             uint64                `json:"paid_amount"`
}

// Check the actual WAL, without opening it for repair or modifying a live writer.
func verifyWAL(path string, receipts []*onionmeter.LinkReceipt) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	latest := make(map[string]*onionmeter.LinkReceipt)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r onionmeter.LinkReceipt
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.VerifyDualSigned() != nil {
			return errors.New("invalid dual-signed WAL entry")
		}
		latest[r.LinkKey()] = &r
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(receipts) == 0 || len(latest) != len(receipts) {
		return errors.New("WAL coverage mismatch")
	}
	for _, r := range receipts {
		if r == nil || !reflect.DeepEqual(latest[r.LinkKey()], r) {
			return errors.New("receipt and latest WAL entry differ")
		}
		delete(latest, r.LinkKey())
	}
	return nil
}

// Each paid direction must have an actual receipt. A freshly renewed Grant
// can legitimately be unused. Client -> Entry is flow control only.
func (m *Manager) checkEvidence(rd *supervisor.RunDir, conn *DPConnectClientResp, before flowBaseline, b *grantBook, stats *probeMetrics) error {
	// The control receipt and the reverse Grant on the first link must
	// belong to the live client circuit. Other links have hop-local IDs.
	circuits := map[int]string{0: before.circ}
	initial := make(map[[2]int]bool)
	m.mu.RLock()
	ids, snapshots := m.relayIdentities, make(map[string]*runtimeview.RelaySnapshot)
	for id, rs := range m.relaySnaps {
		snapshots[id] = rs
	}
	m.mu.RUnlock()
	dirs := map[[2]int]bool{}
	byHash := map[string][2]int{}
	j, err := blindvoucher.OpenRedemptionJournal(filepath.Join(rd.ClientDir, "journal.json"))
	if err != nil {
		return err
	}
	if len(j.PendingEntries()) != 0 || len(b.rows) != len(j.ConfirmedEntries()) {
		return errors.New("unreconciled redemption journal")
	}
	autoPaid := m.autoSettle || m.transfer.streaming()
	wantDirs := m.transfer.minVouchers()
	for _, e := range j.ConfirmedEntries() {
		row, ok := b.rows[e.GrantHash]
		if !ok || row.refunded || row.blocked || row.disputed ||
			(!autoPaid && (row.paidBytes != 0 || row.locked != row.grant.FundedAmount || b.now.After(row.deadline))) {
			return errUnverified
		}
		g := row.grant
		wantPrice := m.transfer.effectivePrice()
		if g.MaxBytes != stats.GrantCap || g.PricePerByte != wantPrice || g.FundedAmount != m.transfer.Denomination {
			return errors.New("unexpected Grant cap, funding or locked price")
		}
		i, k := e.Hop, 1
		if g.Direction == onionmeter.DirectionForward {
			i--
			k = 0
		}
		if i < 0 || i >= 3 || hex.EncodeToString(g.NodePub) != conn.Hops[i].ReceiptPubHex {
			return errors.New("Grant sender does not match route")
		}
		if e.Hop > 0 && e.Hop < 3 {
			peer := e.Hop
			if k == 1 {
				peer--
			}
			if peer >= 3 || hex.EncodeToString(g.PeerPub) != conn.Hops[peer].ReceiptPubHex {
				return errors.New("Grant peer does not match route")
			}
		}
		if cid, ok := circuits[e.Hop]; ok && g.CircID != cid {
			return errors.New("mismatched hop-local Grant circuit")
		}
		circuits[e.Hop] = g.CircID
		scope := [2]int{e.Hop, k}
		byHash[g.GrantHash] = scope
		if !e.Renew {
			initial[scope] = true
		}
		if e.Renew {
			stats.Renewals++
			if m.transfer.streaming() && row.paidBytes == 0 {
				stats.UnusedRenewals++
				stats.UnusedPrepaid += row.locked
			}
		}
	}
	if len(initial) != wantDirs || len(b.rows) != wantDirs+stats.Renewals || len(b.rows) > m.transfer.Vouchers || (!m.transfer.streaming() && ((stats.GrantCap == demoGrantBytes && stats.Renewals == 0) || (stats.GrantCap == measurementGrantBytes && stats.Renewals != 0))) {
		return errors.New("unexpected initial Grant count, renewal count or voucher usage")
	}
	client, err := onionmeter.LoadReceiptsJSON(filepath.Join(rd.ClientDir, "receipts-client.json"))
	if err != nil {
		return err
	}
	if err = verifyWAL(filepath.Join(rd.ClientDir, "receipts-client.wal.jsonl"), client); err != nil {
		return err
	}
	for _, r := range client {
		if r.CircID != before.circ || r.Direction != onionmeter.DirectionForward || hex.EncodeToString(r.ReceiverPub) != conn.Hops[0].ReceiptPubHex {
			return errors.New("wrong flow-control receipt")
		}
		stats.FlowControlBytes += r.CumBytes
	}
	stats.Relays = make(map[string]relayMeter)
	activeIDs, unselectedIDs := selectedRelayIDs(conn.Hops, ids)
	if len(activeIDs) != 3 {
		return fmt.Errorf("expected 3 selected relays on route, got %d", len(activeIDs))
	}
	for _, id := range unselectedIDs {
		snap, start := snapshots[id], before.relays[id]
		if snap == nil || snap.ProcessState != runtimeview.ProcessRunning || snap.ForwardWireBytes != start.fb || snap.ReverseWireBytes != start.rb || snap.ReceiptCount != 0 {
			return fmt.Errorf("unselected relay %s unexpectedly observed traffic or receipts", id)
		}
	}
	for _, id := range activeIDs {
		rs, err := onionmeter.LoadReceiptsJSON(filepath.Join(rd.RelayDir(id), "receipts.json"))
		if err != nil {
			return err
		}
		if err = verifyWAL(filepath.Join(rd.RelayDir(id), "receipts.wal.jsonl"), rs); err != nil {
			return err
		}
		sample, err := b.pendingFor(ids[id].ReceiptPubHex, rs)
		if err == nil && autoPaid {
			for _, r := range rs {
				if v := b.rows[r.GrantHash]; v.paidBytes != r.CumBytes || v.lastSeq != r.Seq || v.paidPackets != r.CumPackets {
					return errors.New("final signed receipt does not match settled grant")
				}
				sample.amount += r.CumBytes * b.rows[r.GrantHash].grant.PricePerByte
			}
		}
		if err != nil || sample.amount == 0 {
			return fmt.Errorf("%s: missing payable receipt", id)
		}
		snap, start := snapshots[id], before.relays[id]
		if snap == nil || snap.DroppedAuth != start.auth || snap.ProcessState != runtimeview.ProcessRunning {
			return fmt.Errorf("%s: missing final relay sample or authentication drop", id)
		}
		row := relayMeter{ForwardWaitUS: snap.ForwardWaitUS, ReverseWaitUS: snap.ReverseWaitUS,
			ForwardWaits: snap.ForwardQuotaWaits, ReverseWaits: snap.ReverseQuotaWaits, Amount: sample.amount, Receipts: len(rs), MeterDrops: snap.MeterDropped, GrantDrops: snap.GrantDropped}
		for _, r := range rs {
			dirs[byHash[r.GrantHash]] = true
			if r.Direction == onionmeter.DirectionForward {
				row.Forward += r.CumBytes
			} else {
				row.Reverse += r.CumBytes
			}
		}
		if snap.ForwardWireBytes < start.fb+row.Forward || snap.ReverseWireBytes < start.rb+row.Reverse {
			return fmt.Errorf("%s: signed traffic exceeds current run counters", id)
		}
		stats.Relays[id] = row
		stats.PaidBytes += sample.confirmed
		stats.Paid += sample.amount
	}
	if len(dirs) != wantDirs || stats.Paid != stats.PaidBytes*m.transfer.effectivePrice() {
		return errors.New("missing one of paid directions or price mismatch")
	}
	return nil
}

// A successful HTTP GET can mask earlier retransmissions. Account for
// every measured cell, including warmup, on the exact five paid scopes.
func verifyStreamCoverage(stats probeMetrics, renew onioncircuit.StreamStats, pay paymentStats, before, observed counters) error {
	// A sampled telemetry update can precede TCP FIN/retransmissions.
	// Compare against the final counters after both client pumps joined.
	if renew.ForwardBytes < observed.fb || renew.ReverseBytes < observed.rb || observed.fb <= before.fb || observed.rb <= before.rb {
		return errors.New("missing or regressing final client counters")
	}
	fwd, rev := renew.ForwardBytes-before.fb, renew.ReverseBytes-before.rb
	f, r := renew.Forward, renew.Reverse
	if f.Prepared+r.Prepared > 0 {
		if f.Prepared != f.Grants || r.Prepared != r.Grants || f.Activated != 2*f.Rounds || r.Activated != 3*r.Rounds ||
			f.Prepared < f.Activated || r.Prepared < r.Activated || f.Prepared+r.Prepared-f.Activated-r.Activated > stats.UnusedRenewals ||
			f.ReadyHits > f.Rounds || r.ReadyHits > r.Rounds {
			return errors.New("unreconciled standby funding or activation")
		}
	} else if f.Grants != 2*f.Rounds || r.Grants != 3*r.Rounds {
		return errors.New("incomplete renewal group")
	}
	if len(stats.Relays) != 3 || fwd == 0 || rev == 0 || stats.FlowControlBytes != fwd || stats.PaidBytes != 2*fwd+3*rev || stats.Paid != pay.Paid ||
		stats.Renewals != renew.Forward.Grants+renew.Reverse.Grants || renew.MeterDrops != 0 || renew.GrantDrops != 0 {
		return errors.New("client drops or incomplete stream accounting")
	}
	var total uint64
	for _, row := range stats.Relays {
		total += row.Forward + row.Reverse
		if row.MeterDrops != 0 || row.GrantDrops != 0 || row.Reverse != rev || (row.Forward != 0 && row.Forward != fwd) {
			return errors.New("relay drops or incomplete per-link stream coverage")
		}
	}
	if total != stats.PaidBytes {
		return errors.New("per-link byte sum mismatch")
	}
	return nil
}

func checkStreamPayments(first, second *SettlementOpResult, want relayMeter) error {
	for _, s := range []*SettlementOpResult{first, second} {
		if s == nil || s.BalanceStatus != "VERIFIED" || s.SettledBalance != want.Amount || s.ReceiptsSubmitted == 0 ||
			s.ReceiptsSubmitted+s.ReceiptsClosed != want.Receipts || s.ReceiptsSubmitted != s.ReceiptsIdempotent ||
			s.ReceiptsNew != 0 || s.DeltaBytes != 0 || s.DeltaAmount != 0 {
			return errors.New("background payout or manual replay mismatch")
		}
	}
	return nil
}

func checkPayments(s1, s2 *SettlementOpResult, want relayMeter) error {
	if s1 == nil || s1.ReceiptsClosed != 0 || s1.ReceiptsNew <= 0 || s1.ReceiptsNew != s1.ReceiptsSubmitted || s1.ReceiptsIdempotent != 0 || s1.DeltaBytes == 0 || s1.DeltaAmount == 0 || s1.BalanceStatus != "VERIFIED" || s1.SettledBalance != s1.DeltaAmount {
		return errors.New("first settlement does not match fresh balance")
	}
	if want.Receipts != 0 && (s1.ReceiptsNew != want.Receipts || s1.DeltaAmount != want.Amount || s1.DeltaBytes != want.Forward+want.Reverse) {
		return errors.New("payout does not match this run's signed receipts")
	}
	if s2 == nil || s2.ReceiptsClosed != 0 || s2.BalanceStatus != "VERIFIED" || s2.ReceiptsSubmitted != s1.ReceiptsSubmitted || s2.ReceiptsIdempotent != s1.ReceiptsSubmitted || s2.ReceiptsNew != 0 || s2.DeltaBytes != 0 || s2.DeltaAmount != 0 || s2.SettledBalance != s1.SettledBalance {
		return errors.New("settlement replay changed balance, amount or receipt set")
	}
	return nil
}

func verifyTxLogs(rd *supervisor.RunDir) error {
	buyers, err := filepath.Glob(filepath.Join(rd.ClientDir, "evm-buyer", "buyer-tx-journal-*.json"))
	if err != nil || len(buyers) != 1 {
		return errors.New("missing buyer transaction journal")
	}
	for _, path := range append(buyers, filepath.Join(rd.EscrowDir, "data", "evm-tx-journal.json")) {
		if _, err := os.Stat(path); err != nil {
			return err
		}
		j, err := escrow.OpenTxJournal(path)
		if err != nil {
			return err
		}
		rows := j.AllRecords()
		if len(rows) == 0 {
			return errors.New("empty transaction journal")
		}
		for _, r := range rows {
			if r.Status != escrow.TxStatusConfirmed {
				return errors.New("unconfirmed transaction in fresh scenario")
			}
		}
	}
	return nil
}

func (m *Manager) checkRefund(ctx context.Context, rd *supervisor.RunDir, grants []*onionmeter.LinkGrant, stats probeMetrics, seed uint64) (*escrow.ConservationReport, error) {
	b, err := m.readBook(ctx, grants)
	if err != nil {
		return nil, err
	}
	var locked, paid uint64
	var deadline time.Time
	for _, v := range b.rows {
		if v.refunded || v.blocked {
			return nil, errUnverified
		}
		locked += v.locked
		paid += v.paidBytes
		if v.deadline.After(deadline) {
			deadline = v.deadline
		}
	}
	if paid != stats.PaidBytes || locked+stats.Paid != uint64(len(grants))*m.transfer.Denomination {
		return nil, errors.New("post-settlement grant balance mismatch")
	}
	m.mu.RLock()
	evm, escURL, user := m.evmInfo, m.escrowURL, m.escrowUserToken
	m.mu.RUnlock()
	dest, buyer := "alice-refund", "alice"
	if evm != nil {
		dest, buyer = anvilRefundAddr, anvilAliceAddr
		if !b.now.After(deadline) {
			if err = anvilMineAfterWait(ctx, evm.RPCURL, uint64(deadline.Unix()-b.now.Unix()+1)); err != nil {
				return nil, err
			}
		}
		b, err = m.readBook(ctx, grants)
		if err != nil || !b.now.After(deadline) {
			return nil, errors.New("Anvil timestamp has not crossed last grant deadline")
		}
	} else {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Until(deadline.Add(time.Millisecond))):
		}
	}
	c := escrow.NewHTTPClient(escURL)
	c.AuthToken = user
	if before, err := c.AccountBalance(ctx, dest); err != nil || before != 0 {
		return nil, errors.New("refund destination not empty or unverified")
	}
	ref, err := m.clientClaimRefunds(ctx, rd.RunID)
	if err != nil {
		return nil, err
	}
	if ref.GrantsChecked != len(grants) || ref.GrantsRefunded != len(grants) || len(ref.SkippedReasons) != 0 || ref.RefundedAmount != locked || ref.Destination != dest {
		return nil, errors.New("refund count, amount or destination mismatch")
	}
	if balance, err := c.AccountBalance(ctx, dest); err != nil || balance != locked {
		return nil, errors.New("refund not credited to intended destination")
	}
	if balance, err := c.AccountBalance(ctx, buyer); err != nil || balance != seed-m.transfer.cost() {
		return nil, errors.New("buyer balance mismatch")
	}
	b, err = m.readBook(ctx, grants)
	if err != nil {
		return nil, err
	}
	for _, v := range b.rows {
		if !v.refunded || v.dest != dest || v.locked != 0 {
			return nil, errors.New("Grant refund not confirmed")
		}
	}
	st, err := m.fetchAdminEscrowStatus(ctx)
	if err != nil {
		return nil, err
	}
	cons := st.Conservation
	if !cons.Conserved || cons.Overflow || cons.AuditError != "" || cons.TotalDeposited != seed+cons.Staked || cons.SumCheck != seed+cons.Staked || cons.GrantLockedTotal != 0 || cons.RelayBalanceTotal != stats.Paid || cons.IssuerReserve != uint64(m.transfer.Vouchers-len(grants))*m.transfer.Denomination || cons.AccountsTotal != seed-m.transfer.cost()+locked {
		return nil, errors.New("final credit conservation mismatch")
	}
	if m.transfer.streaming() {
		if evm != nil {
			addr, _, err := escrow.ParseCanonicalEVMAddress(evm.ContractAddress)
			if err != nil {
				return nil, err
			}
			cons.PeakGrantLocked, err = escrow.NewEVMClient(evm.RPCURL, 1).LabPeakLocked(ctx, addr, evm.DeployBlock)
			if err != nil {
				return nil, err
			}
		}
		if cons.PeakGrantLocked < locked || cons.PeakGrantLocked > uint64(len(grants))*m.transfer.Denomination {
			return nil, errors.New("unverified peak Grant lock")
		}
	}
	if evm != nil {
		if err := verifyTxLogs(rd); err != nil {
			return nil, err
		}
	} else if cons.FundedGrants != len(grants) || cons.SpentNullifiers != len(grants) || st.TotalPaidBytes != stats.PaidBytes || st.TotalPaidAmount != stats.Paid {
		return nil, errors.New("local funded grants, nullifiers or paid bytes mismatch")
	}
	return &cons, nil
}

func loadStreamStats(rd *supervisor.RunDir) (onioncircuit.StreamStats, error) {
	var stats onioncircuit.StreamStats
	raw, err := os.ReadFile(filepath.Join(rd.ClientDir, "stream-stats.json"))
	if err != nil || json.Unmarshal(raw, &stats) != nil {
		return stats, errors.New("stream metrics missing")
	}
	return stats, nil
}
func (m *Manager) relayDrops() map[string]map[string]uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]map[string]uint64)
	for id, snap := range m.relaySnaps {
		if snap != nil {
			out[id] = map[string]uint64{"meter_drops": snap.MeterDropped, "grant_drops": snap.GrantDropped}
		}
	}
	return out
}
