package escrow

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dvpn-sim/internal/blindvoucher"
)

type WalletAddresses struct{ Buyer, Refund string }

func InitWallet(dir string) error {
	if dir == "" {
		return errors.New("provide a new -dir for the wallet")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	var pub WalletAddresses
	var err error
	pub.Buyer, err = CreateLabKey(filepath.Join(dir, "buyer.key"))
	if err != nil {
		return err
	}
	pub.Refund, err = CreateLabKey(filepath.Join(dir, "refund.key"))
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(pub)
	if err = writeFileAtomic0600(filepath.Join(dir, "public.json"), raw); err != nil {
		return err
	}
	fmt.Println(string(raw))
	return nil
}

func (l *LabChain) Buy(ctx context.Context, run, dir, source, id string, count uint32) error {
	if dir == "" || (source != "buyer" && source != "refund") {
		return errors.New("provide wallet and valid source")
	}
	payer, err := LoadLabKey(filepath.Join(dir, source+".key"))
	if err != nil {
		return err
	}
	refund, err := LoadLabKey(filepath.Join(dir, "refund.key"))
	if err != nil {
		return err
	}
	pub, err := os.ReadFile(filepath.Join(run, "client", "public.json"))
	if err != nil {
		return err
	}
	var user WalletAddresses
	if json.Unmarshal(pub, &user) != nil || user.Refund != refund.AddressHex() || (source == "buyer" && user.Buyer != payer.AddressHex()) {
		return errors.New("wallet does not match this run")
	}
	if !isLocalRPCURL(l.Issuer) || !strings.HasPrefix(l.Issuer, "http://127.0.0.1:") {
		return errors.New("local issuer required")
	}
	token, err := os.ReadFile(filepath.Join(run, "client", "issuer.token"))
	if err != nil {
		return err
	}
	// The private wallet retains a pinned network and mint journals, sufficient
	// for RPC recovery even if the client dies before writing its grant log.
	network := filepath.Join(dir, "network.json")
	if _, err = os.Stat(network); err == nil {
		prev, err := OpenLab(ctx, network)
		if err != nil || prev.Domain != l.Domain {
			return errors.New("use a separate wallet for each deployment")
		}
	} else if os.IsNotExist(err) {
		raw, _ := json.Marshal(l.LabNetwork)
		if err = writeFileAtomic0600(network, raw); err != nil {
			return err
		}
	} else {
		return err
	}
	if err = l.Gas(ctx, payer.Address()); err != nil {
		return err
	}
	if err = l.Gas(ctx, refund.Address()); err != nil {
		return err
	}
	result, err := BuyVoucherBatchEVM(ctx, BuyerBatchConfig{RPCURL: l.RPC, Manifest: l.Manifest, EscrowURL: l.Issuer, UserToken: string(token),
		BuyerKeyHex: fmt.Sprintf("%064x", payer.d), RefundKey: refund, Count: count, RequestID: id, BuyerDir: filepath.Join(dir, source), WalletPath: filepath.Join(run, "client", "wallet.json")})
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func ClaimWallet(ctx context.Context, dir string) error {
	if dir == "" {
		return errors.New("provide -dir")
	}
	l, err := OpenLab(ctx, filepath.Join(dir, "network.json"))
	if err != nil {
		return err
	}
	k, err := LoadLabKey(filepath.Join(dir, "refund.key"))
	if err != nil {
		return err
	}
	reader := &EVMTreasuryBackend{client: l.Client, contractAddr: l.Contract}
	files, err := filepath.Glob(filepath.Join(dir, "*", "batches", "*.json"))
	if err != nil || len(files) == 0 {
		return errors.New("no private purchase journals")
	}
	var amount, claimed, waiting, done uint64
	var hashes []string
	for _, file := range files {
		j, err := blindvoucher.LoadMintBatchJournal(file)
		if err != nil {
			return err
		}
		for _, item := range j.Items {
			if item == nil || item.Voucher == nil {
				continue
			}
			v := item.Voucher
			status, id, g, err := reader.GetGrantByNullifierOnChain(ctx, v.Nullifier)
			if err != nil {
				return err
			}
			if status != "GRANT" {
				continue
			}
			if g.Refunded {
				done++
				continue
			}
			ts, err := l.Client.BlockTimestamp(ctx)
			if err != nil {
				return err
			}
			if max(ts, uint64(time.Now().Unix())) <= g.ExpiresAt+g.SettlementGrace {
				waiting++
				continue
			}
			hash := hex.EncodeToString(id[:])
			tx, err := l.Refund(ctx, k, hash)
			if err != nil {
				return err
			}
			actual, err := l.Client.ReadGrant(ctx, l.Contract, hash)
			if err != nil || !actual.Refunded || actual.RefundedTo != k.Address() || actual.RefundedAmount != g.LockedBalance {
				return errors.New("unverified refund")
			}
			hashes = append(hashes, tx.TransactionHash)
			claimed++
			amount += actual.RefundedAmount
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"refunded": claimed, "amount": amount, "waiting": waiting, "already": done, "transactions": hashes})
}
