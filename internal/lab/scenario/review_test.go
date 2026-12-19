package scenario

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/lab/supervisor"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

func reviewRun(t *testing.T, profile string) (*Manager, string) {
	t.Helper()
	m, err := NewManager(ManagerConfig{RepoRoot: ".", RunRoot: shortScenarioTempRoot(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	m.preflightFn = func(string) error { return nil }
	rd, err := m.CreateRun(profile, "fixed")
	if err != nil {
		t.Fatal(err)
	}
	return m, rd.RunID
}

func TestRunIsolationAndOperationGuard(t *testing.T) {
	m, id := reviewRun(t, ProfileComponent)
	start := make(chan struct{})
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			<-start
			if m.StartRun(t.Context(), id, StartOptions{}) == nil {
				successes.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("started more than once")
	}
	if _, err := m.CreateRun(ProfileComponent, "fixed"); err == nil {
		t.Fatal("silently replaced run")
	}
	m.op.Lock()
	err := m.StopRun(id)
	m.op.Unlock()
	if !errors.Is(err, errBusy) {
		t.Fatal("reentrant stop")
	}
	if err := m.StopRun(id); err != nil {
		t.Fatal(err)
	}
	if err := m.StartRun(t.Context(), id, StartOptions{}); err == nil {
		t.Fatal("reused run")
	}
	if _, err := m.CreateRun(ProfileComponent, "fixed"); err != nil {
		t.Fatal(err)
	}
}

func TestProtectDemoAndWalletDuringConnection(t *testing.T) {
	for _, p := range []string{ProfileSchemeALocal, ProfileSchemeAEVMLocal} {
		m, id := reviewRun(t, p)
		m.runState = runtimeview.ProcessRunning
		m.hasConnectedOnce = true
		m.clientReserved = true
		m.clientGrantTTL = 120
		m.clientSnap = &runtimeview.ClientSnapshot{ForwardFrames: 10, ReverseFrames: 10}
		m.cachedWallet = &runtimeview.WalletSummary{AvailableVouchers: 5, SpentVouchers: 5}
		if r, err := m.RunScenario(t.Context(), id, "full"); r != nil || !errors.Is(err, errFresh) {
			t.Fatalf("demo not preserved: %v", err)
		}
		if _, err := os.Stat(m.runDir.ReportPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("wrote report on refused run")
		}
		_, buy := m.ClientBuyVouchers(t.Context(), id, "demo", 2)
		_, rec := m.ClientRecoverWallet(t.Context(), id)
		_, ref := m.ClientClaimRefunds(t.Context(), id)
		_, dial := m.ClientConnect(t.Context(), id, 6, false)
		for _, err := range []error{buy, rec, ref, dial} {
			if !errors.Is(err, errOnline) {
				t.Fatalf("wallet not protected: %v", err)
			}
		}
		if !m.clientReserved || m.clientGrantTTL != 120 || m.runState != "RUNNING" || m.lastReport != nil || m.cachedWallet.AvailableVouchers != 5 {
			t.Fatal("changed interactive state")
		}
	}
}

func TestLocalBuyerFailureAndReplay(t *testing.T) {
	m, id := reviewRun(t, ProfileSchemeALocal)
	state := filepath.Join(m.runDir.EscrowDir, "escrow-state.json")
	svc, err := escrow.OpenService(state, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ks, err := blindvoucher.GenerateIssuerKeySet(defaultVoucherDen, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.RegisterKeySet(ks); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Deposit("alice", defaultVoucherDen); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	entered, proceed := make(chan struct{}), make(chan struct{})
	var handler atomic.Value
	handler.Store(escrow.HTTPHandler(svc))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := handler.Load().(http.Handler)
		var call int32
		if strings.Contains(r.URL.Path, "mint") {
			call = calls.Add(1)
		}
		if call == 1 {
			close(entered)
			select {
			case <-proceed:
			case <-time.After(3 * time.Second):
				t.Error("blocked purchase")
			}
		}
		if call == 2 {
			// Commit the debit, then lose the second response.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != 200 {
				t.Error("failed to simulate durable debit")
			}
			http.Error(w, "response unavailable", 503)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	m.runState = runtimeview.ProcessRunning
	m.escrowURL = server.URL
	buy := func(n uint32) error { _, err := m.ClientBuyVouchers(t.Context(), id, "same", n); return err }
	if !errors.Is(buy(2), escrow.ErrInsufficientBalance) || svc.AccountBalance("alice") != defaultVoucherDen || calls.Load() != 0 {
		t.Fatal("partial charge on insufficient funds")
	}
	if _, err = svc.Deposit("alice", defaultVoucherDen); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- buy(2) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("buyer did not reach issuer")
	}
	concurrent := buy(2)
	close(proceed)
	if <-done == nil || !errors.Is(concurrent, errBusy) {
		t.Fatal("lost reply not reported, or second buyer entered")
	}
	path := filepath.Join(m.runDir.ClientDir, "wallet.json")
	w, err := blindvoucher.LoadWalletJSON(path)
	if err != nil || len(w.Entries) != 1 || svc.AccountBalance("alice") != 0 {
		t.Fatal("first item not saved")
	}
	w.Entries[0].Spent = true
	if err = blindvoucher.SaveWalletJSON(path, w); err != nil {
		t.Fatal(err)
	}
	svc, err = escrow.OpenService(state, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	handler.Store(escrow.HTTPHandler(svc))
	restore := blindvoucher.SetPersistHook(func(p string) error {
		if p == path {
			return errors.New("write failure")
		}
		return nil
	})
	err = buy(2)
	restore()
	if err == nil {
		t.Fatal("ignored wallet write failure")
	}
	if err = buy(2); err != nil {
		t.Fatal(err)
	}
	if err = buy(2); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(buy(1), escrow.ErrIdempotencyConflict) {
		t.Fatal("request count mismatch accepted")
	}
	w, err = blindvoucher.LoadWalletJSON(path)
	if err != nil || len(w.Entries) != 2 || !w.Entries[0].Spent || calls.Load() != 3 || !svc.Status().Conservation.Conserved || svc.Status().Conservation.IssuerReserve != 120000 {
		t.Fatal("incorrect recovery or replay")
	}
	lock, err := blindvoucher.LockWallet(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if buy(2) == nil {
		t.Fatal("second writer entered locked wallet")
	}
}

func TestAuditWithholdsOriginalAndChecksSave(t *testing.T) {
	m, id := reviewRun(t, ProfileComponent)
	const bad = "harmless-report-marker"
	m.reportSecrets = []string{bad}
	for _, data := range []map[string]any{{"item": bad}, {"private_key": bad}, {"item": make(chan bool)}} {
		result, err := m.finishReport(m.runDir.ReportPath, &RunReport{RunID: id, Passed: true, Summary: data})
		if err != nil || result.Passed || result.Summary != nil || len(result.Checks) != 1 {
			t.Fatal("unsafe report returned")
		}
		raw, err := os.ReadFile(m.runDir.ReportPath)
		if err != nil || bytes.Contains(raw, []byte(bad)) || !bytes.Contains(raw, []byte("T11-AUDIT")) {
			t.Fatal("unsafe report persisted")
		}
		for range 2 {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/lab/runs/"+id+"/report", nil)
			token, _ := m.auth.TokenFor(auth.ScopeLab)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			NewServer(m).ServeHTTP(rec, req)
			if rec.Code != 200 || bytes.Contains(rec.Body.Bytes(), []byte(bad)) || !bytes.Contains(rec.Body.Bytes(), []byte("T11-AUDIT")) {
				t.Fatal("unsafe API report")
			}
			r, err := m.GetReport(id)
			if err != nil || r.Passed || r.Summary != nil {
				t.Fatal("unsafe report retrieved")
			}
			m.lastReport = nil
		}
	}
	if rep, err := m.finishReport(m.runDir.Path, &RunReport{Passed: true}); err == nil || rep != nil || m.lastReport != nil {
		t.Fatal("ignored save failure")
	}
	rep, err := m.finishReport(m.runDir.ReportPath, &RunReport{RunID: id, Passed: true})
	if err != nil || !rep.Passed {
		t.Fatal("clean report refused")
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	raw, _ := os.ReadFile(m.runDir.ReportPath)
	if !bytes.Equal(bytes.TrimSpace(raw), b) {
		t.Fatal("returned report differs from audited bytes")
	}
}

func TestHTTPProbeWaitsForExactBody(t *testing.T) {
	for _, mode := range []string{"valid", "short", "extra", "wrong", "redirect", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "redirect" {
					http.Redirect(w, r, "/?bytes=64", 302)
					return
				}
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				time.Sleep(35 * time.Millisecond)
				b := probeBody(64)
				switch mode {
				case "extra":
					b = append(b, 'x')
				case "short":
					b = b[:len(b)-1]
				case "wrong":
					b[50] = 'x'
				}
				_, _ = w.Write(b)
			}))
			defer srv.Close()
			timeout := time.Second
			if mode == "timeout" {
				timeout = 15 * time.Millisecond
			}
			r, err := probeHTTP(srv.URL+"/?bytes=64", timeout)
			if mode == "valid" {
				if err != nil || !r.OK || r.BodyBytes != 98 || r.TotalUS-r.HeadersUS < 20000 || r.LatencyMS < 20 {
					t.Fatalf("invalid timing or size: %v", err)
				}
			} else if err == nil || r.OK {
				t.Fatal("accepted invalid response")
			}
		})
	}
}

func TestPristineRouteAndFailedRunCleanup(t *testing.T) {
	m, id := reviewRun(t, ProfileSchemeALocal)
	m.runState = runtimeview.ProcessRunning
	m.clientSnap = &runtimeview.ClientSnapshot{ProcessState: runtimeview.ProcessStopped, CircuitState: runtimeview.CircuitDisconnected, HopCount: 3}
	if !m.freshLocked() {
		t.Fatal("unused assigned route rejected")
	}
	m.relaySnaps["relay-1"] = &runtimeview.RelaySnapshot{ForwardFrames: 1}
	if _, err := m.RunScenario(t.Context(), id, "full"); !errors.Is(err, errFresh) || m.runState != "RUNNING" || m.used {
		t.Fatal("stale frame baseline accepted or modified")
	}
	delete(m.relaySnaps, "relay-1")
	m.cachedRelayBals["relay-1"] = cachedRelayBal{balance: 1}
	if _, err := m.RunScenario(t.Context(), id, "full"); !errors.Is(err, errFresh) || m.used {
		t.Fatal("stale payout baseline")
	}
	delete(m.cachedRelayBals, "relay-1")
	_, err := m.sup.StartProcess(supervisor.ProcessSpec{Name: "test-child", Binary: "sleep", Args: []string{"30"}, LogPath: filepath.Join(m.runDir.LogsDir, "test-child.log")})
	if err != nil {
		t.Fatal(err)
	}
	m.sup.MarkExternal(supervisor.ProcessInfo{Name: "test-external", State: runtimeview.ProcessRunning})
	// No escrow is running. Failing before purchase must stop the child only
	// after admission, preserve the report, and leave no route reusable.
	rep, err := m.RunScenario(t.Context(), id, "full")
	if err != nil || rep.Passed || m.runState != "STOPPED" || m.sup.IsAlive("test-child") {
		t.Fatal("failed scenario did not stop")
	}
	for _, proc := range m.sup.Snapshot() {
		if proc.State == "RUNNING" {
			t.Fatal("stale process status")
		}
	}
	if _, err := m.CreateRun(ProfileSchemeALocal, "fixed"); err != nil {
		t.Fatal(err)
	}
	previous, err := m.GetReport(id)
	if err != nil || previous.Passed || m.lastReport != nil || !m.freshLocked() {
		t.Fatal("history and active run mixed")
	}
}

func TestCurrentCircuitAndReceiptDeltas(t *testing.T) {
	old := flowBaseline{circ: "current", client: counters{2, 1, 200, 100, 0}, relays: map[string]counters{}}
	cur := flowBaseline{circ: "current", client: counters{3, 2, 300, 200, 0}, relays: map[string]counters{}}
	for _, id := range DefaultRelayIDs {
		old.relays[id] = old.client
		cur.relays[id] = cur.client
	}
	if !cur.advanced(old) || old.advanced(old) {
		t.Fatal("cumulative totals treated as deltas")
	}
	cur.circ = "previous"
	if cur.advanced(old) {
		t.Fatal("accepted different circuit")
	}
	cur.circ = old.circ
	for _, bad := range []counters{{2, 2, 300, 200, 0}, {3, 2, 300, 100, 0}, {3, 2, 300, 200, 1}} {
		cur.relays[DefaultRelayIDs[0]] = bad
		if cur.advanced(old) {
			t.Fatal("missing bidirectional delta or authentication failure ignored")
		}
	}
	first := SettlementOpResult{ReceiptsSubmitted: 1, ReceiptsNew: 1, DeltaBytes: 1200, DeltaAmount: 3600, SettledBalance: 3600, BalanceStatus: "VERIFIED"}
	replay := SettlementOpResult{ReceiptsSubmitted: 1, ReceiptsIdempotent: 1, SettledBalance: 3600, BalanceStatus: "VERIFIED"}
	want := relayMeter{Forward: 1200, Amount: 3600, Receipts: 1}
	if err := checkPayments(&first, &replay, want); err != nil {
		t.Fatal(err)
	}
	first.SettledBalance++
	if checkPayments(&first, &replay, want) == nil {
		t.Fatal("accepted stale balance")
	}
	first.SettledBalance--
	replay.DeltaAmount++
	if checkPayments(&first, &replay, want) == nil {
		t.Fatal("replay increment accepted")
	}
}

func TestGrantBookGraceReplayAndRefund(t *testing.T) {
	sp, sk, _ := ed25519.GenerateKey(nil)
	rp, rk, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC().Truncate(time.Second)
	g, err := onionmeter.NewLinkGrant(1, strings.Repeat("01", 16), onionmeter.DirectionReverse, sp, rp, 9600, 3, now, now.Add(time.Minute), sk)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := onionmeter.NewReceiverMeterForGrant(g, 1200, rk)
	if err != nil {
		t.Fatal(err)
	}
	r, err := rm.RecordReceived(1200)
	if err != nil || r == nil || r.CountersignSender(sk) != nil {
		t.Fatal("receipt fixture")
	}
	sender := hex.EncodeToString(sp)
	deadline := time.Unix(g.ExpiresAt+2, 0)
	v := grantBalance{grant: g, locked: 60000, deadline: deadline}
	b := grantBook{now: deadline, rows: map[string]grantBalance{g.GrantHash: v}}
	rs := []*onionmeter.LinkReceipt{r}
	check := func(pending, locked, refundable, refunded uint64) {
		t.Helper()
		b.rows[g.GrantHash] = v
		var w runtimeview.WalletSummary
		b.wallet(&w)
		got, err := b.pendingFor(sender, rs)
		if err != nil || got.amount != pending || got.confirmed != 1200 || w.CurrentLocked != locked || w.RefundableAmount != refundable || w.RefundedAmount != refunded {
			t.Fatalf("incorrect ledger projection: %v", err)
		}
	}
	check(3600, 60000, 0, 0)
	if _, err = b.pendingFor(sender, append(rs, r)); err == nil {
		t.Fatal("duplicate receipt")
	}
	if _, err = b.pendingFor(hex.EncodeToString(rp), rs); err == nil {
		t.Fatal("wrong sender")
	}
	digest, _ := r.Digest()
	v.paidBytes, v.paidPackets, v.lastSeq, v.locked, v.lastDigest = 1200, 1, r.Seq, 56400, hex.EncodeToString(digest)
	check(0, 56400, 0, 0)
	if open, err := b.openReceipts(sender, rs); err != nil || len(open) != 1 {
		t.Fatal("lost idempotent replay at boundary")
	}
	b.now = deadline.Add(time.Nanosecond)
	check(0, 56400, 56400, 0)
	if _, err = b.openReceipts(sender, rs); err == nil {
		t.Fatal("accepted closed settlement window")
	}
	v.blocked = true
	check(0, 56400, 0, 0)
	v.blocked, v.refunded, v.locked, v.refundedAmount = false, true, 0, 56400
	check(0, 0, 0, 56400)
	v.lastDigest = "invalid"
	b.rows[g.GrantHash] = v
	if _, err = b.pendingFor(sender, rs); err == nil {
		t.Fatal("conflicting replay treated as verified")
	}
}

type reviewTransport func(*http.Request) (*http.Response, error)

func (f reviewTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDisconnectRequiresConfirmationAndCanRetry(t *testing.T) {
	m, id := reviewRun(t, ProfileSchemeALocal)
	m.dpReady, m.clientReserved, m.runState = true, true, "RUNNING"
	var attempt int
	m.dpClient = &http.Client{Transport: reviewTransport(func(r *http.Request) (*http.Response, error) {
		body := "{}"
		if r.URL.Path == "/disconnect-client" {
			attempt++
			switch attempt {
			case 1:
				return nil, os.ErrDeadlineExceeded
			case 2:
				body = ""
			case 3:
				body = `{"ok":true,"connected":true}`
			default:
				body = `{"ok":true,"connected":false}`
			}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	for range 3 {
		if m.ClientDisconnect(t.Context(), id) == nil || !m.clientReserved {
			t.Fatal("unconfirmed stop released wallet")
		}
		if _, err := m.ClientBuyVouchers(t.Context(), id, "retry", 1); !errors.Is(err, errOnline) {
			t.Fatal("wallet unlocked")
		}
	}
	if err := m.ClientDisconnect(t.Context(), id); err != nil || m.clientReserved {
		t.Fatal("retry failed")
	}
}
