package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/supervisor"
)

func (m *Manager) genesis(ctx context.Context, rd *supervisor.RunDir, budget uint64, code string) (string, []byte, error) {
	if budget == 0 {
		budget = 600000
	}
	buyer := anvilAliceAddr
	if file := os.Getenv("DVPN_WALLET_PUBLIC"); file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", nil, err
		}
		var w escrow.WalletAddresses
		if json.Unmarshal(raw, &w) != nil {
			return "", nil, errors.New("invalid public wallet")
		}
		_, b, err := escrow.ParseCanonicalEVMAddress(w.Buyer)
		if err != nil {
			return "", nil, err
		}
		_, r, err := escrow.ParseCanonicalEVMAddress(w.Refund)
		if err != nil || b == r {
			return "", nil, errors.New("expected distinct refund address")
		}
		buyer = b
		m.mu.Lock()
		u := m.demoUsers["alice"]
		u.Account, u.RefundDest, u.buyerKeyHex, u.refundKeyHex, u.Name, u.External = b, r, "", "", "Alice · 自持钱包", true
		m.mu.Unlock()
		pub, _ := json.Marshal(escrow.WalletAddresses{Buyer: b, Refund: r})
		if err = os.WriteFile(filepath.Join(rd.ClientDir, "public.json"), pub, 0600); err != nil {
			return "", nil, err
		}
	}
	g := escrow.LabGenesis{Buyer: buyer, Budget: budget, Denomination: m.transfer.Denomination, KeyDir: filepath.Join(rd.EscrowDir, "keys")}
	for _, role := range []string{"owner-1", "owner-2", "owner-3", "validator-1", "validator-2", "validator-3", "relay-1", "relay-2", "relay-3", "relay-4", "relay-5"} {
		// An explicitly supplied committee provides addresses only. Those
		// members create and keep their signing files outside the manager.
		if len(g.Members) < 6 {
			env := "DVPN_LAB_OWNERS"
			if len(g.Members) >= 3 {
				env = "DVPN_LAB_VALIDATORS"
			}
			if override := os.Getenv(env); override != "" {
				members := strings.Split(override, ",")
				if len(members) != 3 {
					return "", nil, fmt.Errorf("%s requires 3 public addresses", env)
				}
				_, pub, err := escrow.ParseCanonicalEVMAddress(strings.TrimSpace(members[len(g.Members)%3]))
				if err != nil {
					return "", nil, fmt.Errorf("invalid %s member", env)
				}
				g.Members = append(g.Members, pub)
				continue
			}
		}
		path := filepath.Join(rd.KeysDir, role+".key")
		pub, err := exec.CommandContext(ctx, filepath.Join(rd.BinDir, "dvpnctl"), "key", "-key", path).Output()
		if err != nil {
			return "", nil, fmt.Errorf("create %s signer: %w", role, err)
		}
		g.Members = append(g.Members, strings.TrimSpace(string(pub)))
	}
	return g.Prepare(code)
}

func startReviewers(rd *supervisor.RunDir, sup *supervisor.Supervisor, network escrow.LabNetwork) error {
	raw, err := json.Marshal(network)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(rd.Path, "network.json"), raw, 0600); err != nil {
		return err
	}
	if os.Getenv("DVPN_LAB_VALIDATORS") != "" {
		return nil
	}
	for i := 0; i < 3; i++ {
		name := "validator-" + strconv.Itoa(i+1)
		_, err = sup.StartProcess(supervisor.ProcessSpec{Name: name, Role: "service", Binary: filepath.Join(rd.BinDir, "dvpnctl"), Args: []string{"review", "-run", rd.Path, "-key", filepath.Join(rd.KeysDir, name+".key"), "-index", strconv.Itoa(i)}, Dir: rd.Path, Env: cleanProxyEnv(os.Environ()), LogPath: filepath.Join(rd.LogsDir, name+".log")})
		if err != nil {
			return err
		}
		path := filepath.Join(rd.IPCDir, fmt.Sprintf("v%d.sock", i))
		for j := 0; j < 100; j++ {
			if _, err = os.Stat(path); err == nil {
				break
			}
			if !sup.IsAlive(name) {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if err != nil {
			return fmt.Errorf("%s failed to start", name)
		}
		sup.MarkRunning(name)
	}
	return nil
}

// Matches the constructor allocation in LabTreasury.
const presetBond = 2000

func setupBonds(ctx context.Context, rd *supervisor.RunDir, ids map[string]DPRelayIdentity) error {
	l, err := escrow.OpenLab(ctx, filepath.Join(rd.Path, "network.json"))
	if err != nil {
		return err
	}
	for _, rid := range DefaultRelayIDs {
		id := ids[rid]
		k, err := escrow.LoadLabKey(filepath.Join(rd.KeysDir, rid+".key"))
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(rd.WorkDir, "desc-"+rid+".json"))
		if err != nil {
			return err
		}
		if _, err = l.Operate(ctx, k, "register", id.ReceiptPubHex, escrow.Keccak256(raw), 0); err != nil {
			return err
		}
		if _, err = l.Operate(ctx, k, "stake", id.ReceiptPubHex, [32]byte{}, presetBond); err != nil {
			return err
		}
	}
	return nil
}
