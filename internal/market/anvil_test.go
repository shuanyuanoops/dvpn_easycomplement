package market

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/escrow"
)

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func marketCode(t *testing.T) []byte {
	t.Helper()
	out := os.Getenv("FOUNDRY_OUT")
	if out == "" {
		// Standalone go test must never use stale bytecode from contracts/out.
		root := t.TempDir()
		out = filepath.Join(root, "out")
		cmd := exec.CommandContext(t.Context(), "forge", "build", "--root", "../../contracts", "--skip", "test", "script")
		cmd.Env = append(os.Environ(), "FOUNDRY_OUT="+out, "FOUNDRY_CACHE_PATH="+filepath.Join(root, "cache"))
		if err := cmd.Run(); err != nil {
			t.Fatalf("build market: %v", err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(out, "DVPNRelayMarket.sol", "DVPNRelayMarket.json"))
	mustOK(t, err)
	var art struct{ Bytecode struct{ Object string } }
	mustOK(t, json.Unmarshal(raw, &art))
	code, err := hex.DecodeString(strings.TrimPrefix(art.Bytecode.Object, "0x"))
	mustOK(t, err)
	if len(code) == 0 {
		t.Fatal("empty bytecode")
	}
	return code
}

func startAnvil(t *testing.T) *rpcClient {
	t.Helper()
	path, err := exec.LookPath("anvil")
	if err != nil {
		t.Skip("anvil unavailable")
	}
	// Let the OS allocate the port atomically. No default private keys.
	cmd := exec.Command(path, "--host", "127.0.0.1", "--port", "0", "--chain-id", "31337", "--timestamp", "1700000000", "--accounts", "0")
	cmd.Dir = t.TempDir()
	stdout, err := cmd.StdoutPipe()
	mustOK(t, err)
	mustOK(t, cmd.Start())
	drained := make(chan struct{})
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-drained
		_ = cmd.Wait()
	})
	ready := make(chan string, 1)
	go func() {
		defer close(drained)
		defer close(ready)
		lines := bufio.NewScanner(stdout)
		for lines.Scan() {
			if addr, ok := strings.CutPrefix(lines.Text(), "Listening on 127.0.0.1:"); ok {
				ready <- "http://127.0.0.1:" + strings.TrimSpace(addr)
				// Drain without retaining or printing any output.
				for lines.Scan() {
				}
				return
			}
		}
	}()
	var endpoint string
	select {
	case endpoint = <-ready:
		if endpoint == "" {
			t.Fatal("Anvil exited before listening")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Anvil startup timeout")
	}
	rpc, err := newRPC(endpoint)
	mustOK(t, err)
	t.Cleanup(rpc.http.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := rpc.checkChain(ctx); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("Anvil RPC readiness timeout")
		case <-ticker.C:
		}
	}
	return rpc
}

func fundedKey(t *testing.T, c *rpcClient) *escrow.EVMKey {
	t.Helper()
	var raw [32]byte
	_, err := rand.Read(raw[:])
	mustOK(t, err)
	k, err := escrow.ParseEVMPrivateKeyHex(hex.EncodeToString(raw[:]))
	mustOK(t, err)
	var result json.RawMessage
	mustOK(t, c.call(t.Context(), &result, "anvil_setBalance", k.AddressHex(), "0x56bc75e2d63100000"))
	return k
}

func deployMarket(t *testing.T, c *rpcClient, admin *escrow.EVMKey) escrow.EVMAddress {
	t.Helper()
	code := marketCode(t)
	a := admin.Address()
	var arg [32]byte
	copy(arg[12:], a[:])
	stake := word(1000)
	receipt, err := c.send(t.Context(), admin, nil, append(append(code, arg[:]...), stake[:]...))
	mustOK(t, err)
	contract, _, err := escrow.ParseCanonicalEVMAddress(receipt.ContractAddress)
	mustOK(t, err)
	return contract
}

func TestAnvilMarketContract(t *testing.T) {
	c := startAnvil(t)
	admin, op := fundedKey(t, c), fundedKey(t, c)
	addr := deployMarket(t, c, admin)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	n, x, as := word(1), word(2), word(3)
	_, err := c.send(ctx, op, &addr, abiCall("registerRelay(bytes32,bytes32,bytes32,uint8,uint64,uint64,uint64)", n, x, as, word(1), word(2000), word(1), word(5000)))
	mustOK(t, err)
	data := abiCall("updateQuote(bytes32,uint64,uint64,uint64,uint64,uint64,bytes32)", n, word(3), word(2), word(6000), word(1700010000), word(1), word(9))
	if _, err = c.send(ctx, admin, &addr, data); err == nil {
		t.Fatal("admin replaced operator")
	}
	_, err = c.send(ctx, op, &addr, data)
	mustOK(t, err)
	if _, err = c.send(ctx, op, &addr, data); err == nil {
		t.Fatal("quote replay accepted")
	}
	var res json.RawMessage
	mustOK(t, c.call(ctx, &res, "evm_setNextBlockTimestamp", 1700010000))
	mustOK(t, c.call(ctx, &res, "evm_mine"))
	expired := abiCall("updateQuote(bytes32,uint64,uint64,uint64,uint64,uint64,bytes32)", n, word(3), word(2), word(6000), word(1700010000), word(2), word(10))
	if _, err = c.send(ctx, op, &addr, expired); err == nil {
		t.Fatal("expired anchor accepted")
	}
	result, err := c.read(ctx, addr, "latest", abiCall("getRelay(bytes32)", n), 16)
	mustOK(t, err)
	if escrow.EVMAddress(result[12:32]) != op.Address() || [32]byte(result[11*32:]) != word(9) || [32]byte(result[10*32:]) != word(1) {
		t.Fatal("unexpected owner or quote commitment")
	}
}
