package chainadapter_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/chainadapter"
	"dvpn-sim/internal/chainstore"
)

type fakeChain struct {
	mu      sync.Mutex
	regs    int
	stakes  int
	settles map[string]chainstore.Settlement
}

func newFakeChain() *fakeChain {
	return &fakeChain{settles: map[string]chainstore.Settlement{}}
}

func settleKey(req chainstore.SettleRequest) string {
	return req.Session + "|" + req.Node + "|" + req.Direction
}

func (f *fakeChain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	write := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/register":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		f.mu.Lock()
		f.regs++
		f.mu.Unlock()
		write(map[string]any{"ok": true})
	case "/stake":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		f.mu.Lock()
		f.stakes++
		f.mu.Unlock()
		write(map[string]any{"ok": true})
	case "/settle":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req chainstore.SettleRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			write(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		key := settleKey(req)
		if _, exists := f.settles[key]; exists {
			w.WriteHeader(http.StatusConflict)
			write(map[string]any{"ok": false, "error": "duplicate"})
			return
		}
		st := chainstore.Settlement{
			Session: req.Session, Node: req.Node, Epoch: req.Epoch,
			Direction: req.Direction, Bytes: req.Bytes, Amount: req.Amount,
		}
		f.settles[key] = st
		write(map[string]any{"ok": true, "settlement": st})
	case "/settlement":
		session := r.URL.Query().Get("session")
		node := r.URL.Query().Get("node")
		f.mu.Lock()
		st, ok := f.settles[session+"|"+node+"|"+r.URL.Query().Get("direction")]
		f.mu.Unlock()
		if !ok {
			write(map[string]any{"ok": true, "found": false, "status": chainstore.SettlementNotFound})
			return
		}
		write(map[string]any{"ok": true, "found": true, "status": chainstore.SettlementSettled, "settlement": st})
	case "/state":
		f.mu.Lock()
		n := len(f.settles)
		f.mu.Unlock()
		write(chainstore.State{Version: chainstore.StateVersion, Nodes: map[string]chainstore.Node{},
			Settlements: make([]chainstore.Settlement, n)})
	default:
		http.NotFound(w, r)
	}
}

func settleSubmission(direction string) chainadapter.SettlementSubmission {
	return chainadapter.SettlementSubmission{Settlement: chainstore.SettleRequest{
		Session: "s1", Client: "c1", Node: "n1", Epoch: 1, Direction: direction,
		Bytes: 10, Amount: 20,
	}}
}

func TestLocalAdapterSubmitWaitAndStatus(t *testing.T) {
	fake := newFakeChain()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := chainadapter.NewLocalHTTPAdapter(srv.URL)

	tx, err := a.RegisterNode(context.Background(), chainadapter.NodeRegistration{
		Register: chainstore.RegisterRequest{Node: "n1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if tx.Status != chainadapter.TxPending {
		t.Fatalf("register status=%s, want PENDING", tx.Status)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done, err := a.WaitForTransaction(ctx, tx.ID)
	if err != nil || done.Status != chainadapter.TxConfirmed {
		t.Fatalf("register wait tx=%+v err=%v", done, err)
	}

	stakeTx, err := a.UpdateStake(context.Background(), chainadapter.StakeUpdate{
		Stake: chainstore.StakeRequest{Node: "n1", Stake: 500},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.WaitForTransaction(ctx, stakeTx.ID); err != nil {
		t.Fatalf("stake wait: %v", err)
	}

	sub := settleSubmission(chainstore.DirectionForward)
	stx, err := a.SubmitSettlement(context.Background(), sub)
	if err != nil {
		t.Fatal(err)
	}
	if stx.ID == "" || stx.Status != chainadapter.TxPending {
		t.Fatalf("settle tx=%+v", stx)
	}
	if _, err := a.WaitForTransaction(ctx, stx.ID); err != nil {
		t.Fatalf("settle wait: %v", err)
	}
	status, err := a.GetSettlementStatus(ctx, chainadapter.SettlementKey{
		Session: "s1", Node: "n1", Epoch: 1, Direction: chainstore.DirectionForward,
	})
	if err != nil {
		t.Fatal(err)
	}
	if status.Status != chainstore.SettlementSettled || status.Settlement == nil ||
		status.Settlement.Direction != chainstore.DirectionForward {
		t.Fatalf("settlement status=%+v", status)
	}
	// A different direction is not the same key.
	missing, err := a.GetSettlementStatus(ctx, chainadapter.SettlementKey{
		Session: "s1", Node: "n1", Epoch: 1, Direction: chainstore.DirectionReverse,
	})
	if err != nil || missing.Status != chainstore.SettlementNotFound {
		t.Fatalf("reverse status=%+v err=%v", missing, err)
	}

	state, err := a.GetState(ctx)
	if err != nil || state.Version != chainstore.StateVersion {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func TestLocalAdapterDoubleSubmitIsRejected(t *testing.T) {
	fake := newFakeChain()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := chainadapter.NewLocalHTTPAdapter(srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	first, err := a.SubmitSettlement(context.Background(), settleSubmission(chainstore.DirectionForward))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.WaitForTransaction(ctx, first.ID); err != nil {
		t.Fatalf("first settle: %v", err)
	}
	second, err := a.SubmitSettlement(context.Background(), settleSubmission(chainstore.DirectionForward))
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID {
		t.Fatal("two submissions share a transaction id")
	}
	tx, err := a.WaitForTransaction(ctx, second.ID)
	if !errors.Is(err, chainadapter.ErrChainRejected) {
		t.Fatalf("second settle err=%v, want ErrChainRejected", err)
	}
	if tx.Status != chainadapter.TxFailed {
		t.Fatalf("second status=%s, want FAILED", tx.Status)
	}
}

func TestLocalAdapterTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer slow.Close()
	a := chainadapter.NewLocalAdapter(chainadapter.LocalOptions{
		BaseURL: slow.URL, Timeout: 40 * time.Millisecond, PollInterval: 2 * time.Millisecond,
	})
	stx, err := a.SubmitSettlement(context.Background(), settleSubmission(""))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tx, err := a.WaitForTransaction(ctx, stx.ID)
	if !errors.Is(err, chainadapter.ErrChainRejected) {
		t.Fatalf("timeout wait err=%v, want ErrChainRejected", err)
	}
	if tx.Status != chainadapter.TxTimeout {
		t.Fatalf("status=%s, want TIMEOUT", tx.Status)
	}
	if !strings.Contains(tx.Error, "deadline") {
		t.Fatalf("timeout error=%q", tx.Error)
	}
}

func TestLocalAdapterUnknownTransaction(t *testing.T) {
	a := chainadapter.NewLocalHTTPAdapter("http://127.0.0.1:1")
	if _, err := a.GetTransactionStatus(context.Background(), "missing"); !errors.Is(err, chainadapter.ErrUnknownTransaction) {
		t.Fatalf("unknown tx error=%v", err)
	}
}
