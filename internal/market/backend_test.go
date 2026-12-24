package market

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"dvpn-sim/internal/escrow"
)

func localTest(t *testing.T, path string) *LocalMarketBackend {
	t.Helper()
	b, err := OpenLocalMarketBackend(path, account(1), 1000, Options{NowFn: testNow})
	mustOK(t, err)
	return b
}

func TestLocalMarket(t *testing.T) {
	b := localTest(t, filepath.Join(t.TempDir(), "market.json"))
	exerciseMarket(t, b, b.AsAccount(account(2)), account(2))
}

func TestAnvilMarketBackend(t *testing.T) {
	c := startAnvil(t)
	admin, op := fundedKey(t, c), fundedKey(t, c)
	addr := deployMarket(t, c, admin)
	opts := Options{NowFn: testNow}
	_, err := NewEVMMarketBackend(t.Context(), c.url, op.Address(), admin, opts)
	reject(t, err)
	b, err := NewEVMMarketBackend(t.Context(), c.url, addr, admin, opts)
	mustOK(t, err)
	defer b.Close()
	if b.rpc.http.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("proxy enabled")
	}
	exerciseMarket(t, b, b.WithSigner(op), op.Address())
}

func exerciseMarket(t *testing.T, admin, op MarketBackend, owner escrow.EVMAddress) {
	t.Helper()
	ctx := t.Context()
	reg, q, key := fixture(1, owner)
	n := reg.NodePub
	s := signed(t, q, key)
	in := DirectoryInput{7, map[[32]byte]Endpoint{reg.X25519Pub: {Addr: "127.0.0.1:1234", AS: "AS1"}}, map[[32]byte]SignedServiceQuote{n: s}}
	check := func(want int) {
		t.Helper()
		mustOK(t, admin.Refresh(ctx, in))
		if got := len(op.ExportDirectoryDescriptors(testNow())); got != want {
			t.Fatalf("got %d descriptors, want %d", got, want)
		}
	}
	if _, err := op.GetRelay(ctx, n); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown relay: %v", err)
	}
	bad := reg
	bad.MaxPaths = uint64(math.MaxUint32) + 1
	reject(t, op.RegisterRelay(ctx, bad))
	bad.MaxPaths = math.MaxUint32
	mustOK(t, op.RegisterRelay(ctx, bad))
	reject(t, admin.RegisterRelay(ctx, reg))
	bad.NodePub = word(55)
	reject(t, admin.RegisterRelay(ctx, bad))
	reject(t, op.SetPaused(ctx, true))
	reject(t, op.SetMinStake(ctx, 1))
	reject(t, op.SetRelayStatus(ctx, n, StatusWatch, word(2)))
	reject(t, admin.SetRelayOnline(ctx, n, true))
	reject(t, admin.UpdateQuote(ctx, s))
	reject(t, admin.RotateX25519Key(ctx, n, word(3)))
	tampered := s
	tampered.Quote.PricePerByte++
	reject(t, op.UpdateQuote(ctx, tampered))
	mustOK(t, op.UpdateQuote(ctx, s))
	reject(t, op.UpdateQuote(ctx, s))
	check(0) // offline
	mustOK(t, op.SetRelayOnline(ctx, n, true))
	check(1)
	for _, ts := range []int64{q.ValidFrom - 1, q.ValidFrom, q.ValidUntil, q.ValidUntil + 1} {
		got := op.ExportDirectoryDescriptors(time.Unix(ts, 0))
		if (len(got) == 1) != (ts >= q.ValidFrom && ts <= q.ValidUntil) {
			t.Fatalf("stale cached descriptor at %d", ts)
		}
	}
	d := op.ExportDirectoryDescriptors(testNow())[0]
	if !bytes.Equal(d.Pub, reg.X25519Pub[:]) || !bytes.Equal(d.ReceiptPub, n[:]) || d.OperatorID != owner.Hex() ||
		d.Stake != 2000 || d.Tier != TierStandard || d.MaxPaths != q.MaxPaths || d.MaxBytes != q.MaxBytes || d.Price != 3 || d.Status != "NORMAL" {
		t.Fatal("descriptor fields")
	}
	d.Pub[0]++
	d.ReceiptPub[0]++
	if got := admin.ExportDirectoryDescriptors(testNow())[0]; [32]byte(got.Pub) != reg.X25519Pub || [32]byte(got.ReceiptPub) != n {
		t.Fatal("mutable cache")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	reject(t, op.Refresh(canceled, in))
	if len(admin.ExportDirectoryDescriptors(testNow())) != 0 {
		t.Fatal("failed refresh retained old data")
	}
	in.Epoch++
	check(0)
	in.Epoch--
	mustOK(t, admin.SetMinStake(ctx, 2001))
	check(0)
	mustOK(t, admin.SetMinStake(ctx, 1000))
	mustOK(t, admin.SetRelayStatus(ctx, n, StatusWatch, word(2)))
	check(1)
	if d := op.ExportDirectoryDescriptors(testNow())[0]; d.Status != "WATCH" {
		t.Fatal("lost watch status")
	}
	mustOK(t, op.RotateX25519Key(ctx, n, word(9)))
	check(0)
	in.Endpoints[word(9)] = Endpoint{Addr: "local", AS: "AS2"}
	check(0)
	in.Endpoints[word(9)] = Endpoint{Addr: "local", AS: "AS1"}
	check(1)
	q.Nonce++
	q.PricePerByte = 4
	next := signed(t, q, key)
	mustOK(t, op.UpdateQuote(ctx, next))
	check(0) // obsolete, still correctly signed
	in.Quotes[n] = next
	check(1)
	mustOK(t, admin.SetRelayStatus(ctx, n, StatusRestricted, word(3)))
	if len(op.ExportDirectoryDescriptors(testNow())) != 0 {
		t.Fatal("stale cache after restriction")
	}
	check(0) // still online, freshly read RESTRICTED
	reject(t, op.SetRelayOnline(ctx, n, true))
	mustOK(t, op.SetRelayOnline(ctx, n, false))
	mustOK(t, admin.SetRelayStatus(ctx, n, StatusNormal, word(4)))
	mustOK(t, op.SetRelayOnline(ctx, n, true))
	mustOK(t, admin.SetPaused(ctx, true))
	check(0)
	reject(t, op.RotateX25519Key(ctx, n, word(10)))
	mustOK(t, admin.SetRelayStatus(ctx, n, StatusRestricted, word(5)))
	mustOK(t, op.SetRelayOnline(ctx, n, false))
	mustOK(t, op.DeregisterRelay(ctx, n))
	mustOK(t, admin.SetPaused(ctx, false))
	reject(t, op.RegisterRelay(ctx, reg))
	reject(t, admin.SetRelayStatus(ctx, n, StatusNormal, word(6)))
	bad.X25519Pub = word(9)
	mustOK(t, admin.RegisterRelay(ctx, bad))
	records, err := op.ListRelays(ctx, 0, math.MaxUint64)
	mustOK(t, err)
	if len(records) != 2 || records[0].Status != StatusDeregistered || records[0].QuoteNonce != 2 || records[1].NodePub != bad.NodePub {
		t.Fatal("bad registration history")
	}
	page, err := op.ListRelays(ctx, 1, 1)
	mustOK(t, err)
	if len(page) != 1 || page[0] != records[1] {
		t.Fatal("page mismatch")
	}
}

func TestLocalPersistenceAndRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.json")
	b := localTest(t, path)
	ctx := t.Context()
	reg, q, key := fixture(3, account(2))
	op := b.AsAccount(account(2))
	mustOK(t, op.RegisterRelay(ctx, reg))
	s := signed(t, q, key)
	mustOK(t, op.UpdateQuote(ctx, s))
	mustOK(t, b.SetRelayStatus(ctx, reg.NodePub, StatusWatch, word(1)))
	info, err := os.Stat(path)
	mustOK(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	data, err := os.ReadFile(path)
	mustOK(t, err)
	if bytes.Contains(data, key) {
		t.Fatal("private material persisted")
	}
	before, err := op.GetRelay(ctx, reg.NodePub)
	mustOK(t, err)
	loaded := localTest(t, path)
	after, err := loaded.GetRelay(ctx, reg.NodePub)
	mustOK(t, err)
	if before != after {
		t.Fatal("reopen lost record")
	}
	reject(t, loaded.AsAccount(account(2)).UpdateQuote(ctx, s))
	// A directory at the destination forces rename to fail, even as root.
	mustOK(t, os.Remove(path))
	mustOK(t, os.Mkdir(path, 0700))
	reject(t, b.DeregisterRelay(ctx, reg.NodePub))
	got, err := b.GetRelay(ctx, reg.NodePub)
	mustOK(t, err)
	files, err := os.ReadDir(dir)
	mustOK(t, err)
	if got != before || len(files) != 1 {
		t.Fatal("failed write changed state or leaked temp file")
	}
	mustOK(t, os.Remove(path))
	for _, bad := range [][]byte{data[:len(data)-2], bytes.Replace(data, []byte(`"version":1`), []byte(`"version":2`), 1), bytes.Replace(data, []byte(`"max_paths":5`), []byte(`"max_paths":4294967296`), 1)} {
		mustOK(t, os.WriteFile(path, bad, 0600))
		_, err = OpenLocalMarketBackend(path, account(1), 0, Options{})
		reject(t, err)
	}
}

func TestRPCGuards(t *testing.T) {
	_, err := newRPC("http://example.org")
	reject(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID uint64 }
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": "0x1"})
	}))
	defer server.Close()
	_, err = NewEVMMarketBackend(t.Context(), server.URL, account(1), nil, Options{})
	reject(t, err)
	_, err = decodeRelay(make([]byte, 511), word(1))
	reject(t, err)
	raw := make([]byte, 512)
	raw[5*32] = 1
	_, err = decodeRelay(raw, word(1))
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatal("oversized ABI integer")
	}
}

func TestLocalAccountViews(t *testing.T) {
	b := localTest(t, filepath.Join(t.TempDir(), "market.json"))
	var ops [6]MarketBackend
	var owners [6]escrow.EVMAddress
	for i := range ops {
		owners[i] = account(byte(i + 2))
		ops[i] = b.AsAccount(owners[i])
	}
	concurrentViews(t, b, ops, owners)
}

func TestAnvilAccountViews(t *testing.T) {
	c := startAnvil(t)
	admin := fundedKey(t, c)
	addr := deployMarket(t, c, admin)
	b, err := NewEVMMarketBackend(t.Context(), c.url, addr, admin, Options{NowFn: testNow})
	mustOK(t, err)
	defer b.Close()
	var ops [6]MarketBackend
	var owners [6]escrow.EVMAddress
	for i := range ops {
		k := fundedKey(t, c)
		owners[i] = k.Address()
		ops[i] = b.WithSigner(k)
	}
	concurrentViews(t, b, ops, owners)
	var writes sync.WaitGroup
	for i := range 6 {
		view := b.WithSigner(admin)
		writes.Go(func() {
			r, _, _ := fixture(byte(i), owners[i])
			if err := view.SetRelayStatus(t.Context(), r.NodePub, StatusNormal, word(7)); err != nil {
				t.Error(err)
			}
		})
	}
	writes.Wait()
	records, err := b.ListRelays(t.Context(), 0, 6)
	mustOK(t, err)
	if len(records) != 6 {
		t.Fatal("missing registrations")
	}
	for _, r := range records {
		if r.Status != StatusNormal {
			t.Fatal("missed shared-signer write")
		}
	}
}

func concurrentViews(t *testing.T, admin MarketBackend, ops [6]MarketBackend, owners [6]escrow.EVMAddress) {
	ctx := t.Context()
	var wg sync.WaitGroup
	var nodes [6][32]byte
	for i, op := range ops {
		reg, q, key := fixture(byte(i), owners[i])
		nodes[i] = reg.NodePub
		quote := signed(t, q, key)
		wg.Go(func() {
			if err := op.RegisterRelay(ctx, reg); err != nil {
				t.Error(err)
				return
			}
			if err := op.UpdateQuote(ctx, quote); err != nil {
				t.Error(err)
			}
			if err := op.SetRelayOnline(ctx, reg.NodePub, true); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Go(func() {
		if err := admin.SetMinStake(ctx, 1500); err != nil {
			t.Error(err)
		}
	})
	wg.Wait()
	if t.Failed() {
		return
	}
	for i, n := range nodes {
		// Six simultaneous writes through a single governance account.
		wg.Go(func() {
			if err := admin.SetRelayStatus(ctx, n, StatusWatch, word(uint64(i+1))); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			_, err := ops[i].GetRelay(ctx, n)
			if err != nil {
				t.Error(err)
			}
			ops[i].ExportDirectoryDescriptors(testNow())
		})
	}
	wg.Wait()
	for i, n := range nodes {
		r, err := admin.GetRelay(ctx, n)
		mustOK(t, err)
		if r.Operator != owners[i] || r.Status != StatusWatch || r.QuoteNonce != 1 || !r.Online {
			t.Fatal("account isolation or nonce queue")
		}
	}
}

func TestLocalClockReadsDuringConcurrentWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	b := localTest(t, path)
	ctx := t.Context()
	anchor, _, _ := fixture(0, account(1))
	mustOK(t, b.RegisterRelay(ctx, anchor))
	b.opts.NowFn = func() time.Time {
		if _, err := b.GetRelay(ctx, anchor.NodePub); err != nil {
			t.Error(err)
		}
		if _, err := b.ListRelays(ctx, 0, 100); err != nil {
			t.Error(err)
		}
		return testNow()
	}
	var wg sync.WaitGroup
	for i := byte(1); i <= 8; i++ {
		op := b.AsAccount(account(i + 1))
		reg, _, _ := fixture(i, op.actor)
		wg.Go(func() {
			if err := op.RegisterRelay(ctx, reg); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if _, err := op.ListRelays(ctx, 0, 100); err != nil {
				t.Error(err)
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("clock callback blocked by writer")
	}
	for _, store := range []*LocalMarketBackend{b, localTest(t, path)} {
		records, err := store.ListRelays(ctx, 0, 100)
		mustOK(t, err)
		if len(records) != 9 {
			t.Fatalf("lost updates: %d records", len(records))
		}
	}
}

func TestMarketRevertSelectors(t *testing.T) {
	for signature, want := range map[string]error{
		"UnauthorizedOperator()": ErrUnauthorized, "UnauthorizedAdmin()": ErrUnauthorized, "Paused()": ErrPaused,
		"NodeAlreadyRegistered()": ErrAlreadyRegistered, "RelayInactive()": ErrRelayNotActive,
		"InvalidQuote()": ErrInvalidQuote, "StaleNonce()": ErrNonceTooLow, "TransportKeyInUse()": ErrTransportKeyInUse,
		"InvalidCapacity()": ErrInvalidCapacity, "InvalidTier()": ErrInvalidTier, "InvalidIdentity()": ErrInvalidIdentity,
		"InvalidStatus()": ErrInvalidStatus, "InsufficientStake()": ErrInsufficientStake, "InvalidIndex()": ErrInvalidIndex,
	} {
		value := hexData(abiCall(signature))
		for _, data := range []any{value, map[string]any{"originalError": map[string]any{"data": value}}} {
			raw, err := json.Marshal(data)
			mustOK(t, err)
			if !errors.Is(revertError(raw), want) {
				t.Fatalf("unmapped %s", signature)
			}
		}
	}
	for _, bad := range []string{`"0xffffffff"`, `"0xZZZZZZZZ"`, `null`, `{}`} {
		if revertError([]byte(bad)) != nil {
			t.Fatal("misclassified unknown error")
		}
	}
}

func TestMarketReceiptRequiresEvent(t *testing.T) {
	addr, n := account(1), word(7)
	const event = "RelayOnlineUpdated(bytes32,bool)"
	topic := escrow.Keccak256([]byte(event))
	receipt := &escrow.EVMTxReceipt{Status: "0x1", TransactionHash: "0xab"}
	check := func(ok bool) {
		t.Helper()
		err := checkMarketEvent(receipt, addr, event, &n)
		if (ok && err != nil) || (!ok && !errors.Is(err, ErrMissingEvent)) {
			t.Fatal("unexpected event validation", err)
		}
	}
	check(false)
	good := escrow.EVMLog{Address: addr.Hex(), TxHash: "0xab", Topics: []string{hexData(topic[:]), hexData(n[:])}}
	for _, change := range []func(*escrow.EVMLog){
		func(l *escrow.EVMLog) { l.Address = account(2).Hex() },
		func(l *escrow.EVMLog) { l.Removed = true },
		func(l *escrow.EVMLog) { l.TxHash = "0x00" },
		func(l *escrow.EVMLog) { l.Topics = nil },
		func(l *escrow.EVMLog) { l.Topics = []string{good.Topics[0], "0xff"} },
		func(l *escrow.EVMLog) { l.Topics = []string{"0xff", good.Topics[1]} },
	} {
		bad := good
		change(&bad)
		receipt.Logs = []escrow.EVMLog{bad}
		check(false)
	}
	receipt.Logs = append(receipt.Logs, good)
	check(true)
}
