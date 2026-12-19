package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
)

const (
	testAnvilAdminKeyHex = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
	testAnvilVVAKeyHex   = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
	testAnvilAliceAddr   = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
)

func findAnvilForEscrowd(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("anvil"); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	cand := filepath.Join(home, ".foundry", "bin", "anvil")
	if _, err := os.Stat(cand); err == nil {
		return cand
	}
	t.Skip("anvil binary not found; skipping escrowd EVM test")
	return ""
}

func startAnvilForEscrowd(t *testing.T) string {
	t.Helper()
	bin := findAnvilForEscrowd(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cmd := exec.Command(bin, "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", port), "--chain-id", "31337", "--silent")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start anvil: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	rpcURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	cli := escrow.NewEVMClient(rpcURL, 1)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_, err := cli.ChainID(ctx)
		cancel()
		if err == nil {
			return rpcURL
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("anvil did not become ready")
	return ""
}

func deployTreasuryForEscrowd(t *testing.T, rpcURL string) (escrow.EVMAddress, string, uint64) {
	t.Helper()
	out := os.Getenv("FOUNDRY_OUT")
	if out == "" {
		out = filepath.Join("..", "..", "contracts", "out")
	}
	artifact := filepath.Join(out, "DVPNVoucherTreasury.sol", "DVPNVoucherTreasury.json")
	raw, err := os.ReadFile(artifact)
	if err != nil {
		t.Fatalf("read compiled contract artifact %s: %v", artifact, err)
	}
	var parsed struct {
		Bytecode struct {
			Object string `json:"object"`
		} `json:"bytecode"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	adm, _ := escrow.ParseEVMPrivateKeyHex(testAnvilAdminKeyHex)
	vva, _ := escrow.ParseEVMPrivateKeyHex(testAnvilVVAKeyHex)
	cli := escrow.NewEVMClient(rpcURL, 1)
	addr, rcpt, err := escrow.DeployTreasuryOnChain(ctx, cli, adm, parsed.Bytecode.Object, adm.Address(), vva.Address(), 60)
	if err != nil {
		t.Fatal(err)
	}
	code, err := cli.GetCode(ctx, addr)
	if err != nil || len(code) == 0 {
		t.Fatalf("GetCode failed: %v", err)
	}
	blk := uint64(0)
	if strings.HasPrefix(rcpt.BlockNumber, "0x") {
		_, _ = fmt.Sscanf(rcpt.BlockNumber, "0x%x", &blk)
	}
	return addr, escrow.ComputeRuntimeCodeHash(code), blk
}

// TestEscrowdEVM_StartupManifestLockAuthIdempotencyAndPendingResume verifies:
//   - EVM mode requires -key-dir
//   - Deployment manifest loading & cross-check
//   - -evm-init-keyset resumes an existing PENDING KeySet instead of generating a new KeyID
//   - Real OS two-process flock contention (second escrowd process fails while first runs, succeeds after SIGTERM)
//   - Admin/User auth separation & required Idempotency-Key over HTTP
func TestEscrowdEVM_StartupManifestLockAuthIdempotencyAndPendingResume(t *testing.T) {
	rpcURL := startAnvilForEscrowd(t)
	contractAddr, codeHash, deployBlk := deployTreasuryForEscrowd(t, rpcURL)

	admKey, _ := escrow.ParseEVMPrivateKeyHex(testAnvilAdminKeyHex)
	vvaKey, _ := escrow.ParseEVMPrivateKeyHex(testAnvilVVAKeyHex)

	// 1. EVM mode without -key-dir MUST fail!
	if _, err := startEscrowd(escrowdConfig{
		Listen:       "127.0.0.1:0",
		EVMRPC:       rpcURL,
		EVMTreasury:  contractAddr.Hex(),
		EVMChainID:   escrow.LocalAnvilChainID,
		EVMCodeHash:  codeHash,
		EVMVVAKey:    testAnvilVVAKeyHex,
		EVMAdminKey:  testAnvilAdminKeyHex,
		Denomination: 20_000,
		KeyTTL:       time.Hour,
	}); err == nil {
		t.Fatal("expected EVM mode without -key-dir to be rejected")
	}

	tmpDir := t.TempDir()
	keyDir := filepath.Join(tmpDir, "keys")
	dataDir := filepath.Join(tmpDir, "data")
	manifestPath := filepath.Join(tmpDir, "manifest.json")

	// Write a valid deployment manifest.
	m := &escrow.EVMDeploymentManifest{
		ChainID:            escrow.LocalAnvilChainID,
		ContractAddress:    contractAddr.Hex(),
		RuntimeCodeHash:    codeHash,
		Scope:              escrow.ExpectedTreasuryScope,
		Admin:              admKey.AddressHex(),
		VVA:                vvaKey.AddressHex(),
		DeployBlock:        deployBlk,
		Confirmations:      1,
		SettlementGraceSec: 60,
	}
	if err := escrow.SaveEVMDeploymentManifest(manifestPath, m); err != nil {
		t.Fatal(err)
	}

	// 2. Seed a local PENDING KeySet (simulating crash after pre-write before broadcast)
	//    and prove `startEscrowd` with EVMInitKeySet resumes THAT exact KeyID!
	ksStore, err := escrow.NewExternalDirKeyStore(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	pendingKS, err := blindvoucher.GenerateIssuerKeySet(20_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := ksStore.SaveIssuerKey(pendingKS.Public.KeyID, pendingKS.PrivDER); err != nil {
		t.Fatal(err)
	}
	if err := ksStore.SaveKeySetManifestEntry(escrow.KeySetManifestEntry{
		KeyID:        pendingKS.Public.KeyID,
		Operation:    "register",
		Status:       escrow.KeySetManifestStatusPending,
		Denomination: pendingKS.Public.Denomination,
		NotBefore:    pendingKS.Public.NotBefore,
		ExpiresAt:    pendingKS.Public.ExpiresAt,
		RequestID:    "register-keyset:" + pendingKS.Public.KeyID,
	}); err != nil {
		t.Fatal(err)
	}

	run1, err := startEscrowd(escrowdConfig{
		Listen:        "127.0.0.1:0",
		KeyDir:        keyDir,
		EVMDataDir:    dataDir,
		EVMRPC:        rpcURL,
		EVMManifest:   manifestPath,
		EVMVVAKey:     testAnvilVVAKeyHex,
		EVMAdminKey:   testAnvilAdminKeyHex,
		AdminToken:    "adm-tok",
		UserToken:     "usr-tok",
		Denomination:  20_000,
		KeyTTL:        time.Hour,
		EVMInitKeySet: true,
	})
	if err != nil {
		t.Fatalf("startEscrowd(1 resume pending): %v", err)
	}
	if run1.ActiveKeySet == nil || run1.ActiveKeySet.KeyID != pendingKS.Public.KeyID {
		t.Fatalf("expected escrowd to resume pending KeyID %s, got %+v", pendingKS.Public.KeyID, run1.ActiveKeySet)
	}

	// 3. Competing in-process startup on same DataDir MUST fail with ErrWriterLockHeld!
	if _, err := startEscrowd(escrowdConfig{
		Listen:      "127.0.0.1:0",
		KeyDir:      keyDir,
		EVMDataDir:  dataDir,
		EVMRPC:      rpcURL,
		EVMManifest: manifestPath,
		EVMVVAKey:   testAnvilVVAKeyHex,
		AdminToken:  "adm-tok",
		UserToken:   "usr-tok",
	}); !errors.Is(err, escrow.ErrWriterLockHeld) {
		t.Fatalf("expected ErrWriterLockHeld on competing escrowd, got %v", err)
	}

	// 4. Verify HTTP Admin vs User separation & Idempotency-Key over live running escrowd!
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	httpCli := escrow.NewHTTPClient("http://" + run1.Addr)
	httpCli.AuthToken = "usr-tok"
	httpCli.AdminToken = "adm-tok"

	if _, err := httpCli.Deposit(ctx, testAnvilAliceAddr, 20_000); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for user token calling EVM deposit, got %v", err)
	}
	if _, err := httpCli.AdminIssueCreditWithKey(ctx, "", testAnvilAliceAddr, 20_000); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 for missing Idempotency-Key, got %v", err)
	}
	if bal, err := httpCli.AdminIssueCreditWithKey(ctx, "escrowd-dep-1", testAnvilAliceAddr, 20_000); err != nil || bal != 20_000 {
		t.Fatalf("AdminIssueCreditWithKey: bal=%d err=%v", bal, err)
	}
	if bal, err := httpCli.AdminIssueCreditWithKey(ctx, "escrowd-dep-1", testAnvilAliceAddr, 20_000); err != nil || bal != 20_000 {
		t.Fatalf("AdminIssueCreditWithKey replay: bal=%d err=%v", bal, err)
	}
	if _, err := httpCli.AdminIssueCreditWithKey(ctx, "escrowd-dep-1", testAnvilAliceAddr, 99_000); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 conflict on reused Idempotency-Key with different amount, got %v", err)
	}

	// Shutdown run1 to release flock before real multi-process test!
	if err := run1.Close(ctx); err != nil {
		t.Fatal(err)
	}

	// 5. Real TWO-PROCESS OS flock contention test using compiled escrowd binary!
	binPath := filepath.Join(tmpDir, "escrowd-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build escrowd binary: %v\n%s", err, string(out))
	}

	args1 := []string{
		"-listen", "127.0.0.1:0",
		"-key-dir", keyDir,
		"-evm-data-dir", dataDir,
		"-evm-rpc", rpcURL,
		"-evm-manifest", manifestPath,
		"-evm-vva-key", testAnvilVVAKeyHex,
		"-admin-token", "adm-tok",
		"-user-token", "usr-tok",
	}
	proc1 := exec.Command(binPath, args1...)
	stdout1, err := proc1.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	proc1.Stderr = os.Stderr
	if err := proc1.Start(); err != nil {
		t.Fatalf("start escrowd proc1: %v", err)
	}
	t.Cleanup(func() {
		if proc1.Process != nil {
			_ = proc1.Process.Kill()
			_ = proc1.Wait()
		}
	})

	readyCh := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stdout1)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "escrowd evm_ready") {
				readyCh <- true
				return
			}
		}
		readyCh <- false
	}()
	select {
	case ok := <-readyCh:
		if !ok {
			t.Fatal("escrowd proc1 exited before printing evm_ready")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for escrowd proc1 readiness")
	}

	// Launch competing second OS process -> MUST exit non-zero citing single-writer lock!
	proc2 := exec.Command(binPath, args1...)
	out2, err2 := proc2.CombinedOutput()
	if err2 == nil {
		t.Fatalf("expected second OS escrowd process to fail acquiring VVA flock, output:\n%s", string(out2))
	}
	if !strings.Contains(string(out2), "single-writer VVA process lock") {
		t.Fatalf("expected flock error message from proc2, got:\n%s", string(out2))
	}

	// Gracefully SIGTERM proc1 -> wait for exit -> proc3 MUST start cleanly!
	_ = proc1.Process.Signal(syscall.SIGTERM)
	_ = proc1.Wait()

	proc3 := exec.Command(binPath, args1...)
	stdout3, err := proc3.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := proc3.Start(); err != nil {
		t.Fatalf("start escrowd proc3: %v", err)
	}
	ready3 := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stdout3)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "escrowd evm_ready") {
				ready3 <- true
				return
			}
		}
		ready3 <- false
	}()
	select {
	case ok := <-ready3:
		if !ok {
			t.Fatal("escrowd proc3 failed to start after proc1 exited")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for escrowd proc3 readiness")
	}
	_ = proc3.Process.Signal(syscall.SIGTERM)
	_ = proc3.Wait()
}
