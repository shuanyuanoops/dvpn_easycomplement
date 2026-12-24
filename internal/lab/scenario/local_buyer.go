package scenario

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
)

// The request journal precedes any debit. If an HTTP reply or a write is lost,
// retry the same blinded item. A completed item may still need a wallet merge.
func buyLocal(ctx context.Context, url, token, buyerAccount, walletPath, reqID string, count uint32) (*blindvoucher.Wallet, *blindvoucher.PublicKeySet, error) {
	if buyerAccount == "" {
		buyerAccount = "alice"
	}
	lock, err := blindvoucher.LockWallet(walletPath)
	if err != nil {
		return nil, nil, err
	}
	defer lock.Close()
	cli := escrow.NewHTTPClient(url)
	cli.AuthToken = token
	off, err := cli.Offerings(ctx)
	if err != nil {
		return nil, nil, err
	}
	w, err := blindvoucher.LoadWalletJSON(walletPath)
	if errors.Is(err, os.ErrNotExist) {
		w = &blindvoucher.Wallet{}
	} else if err != nil {
		return nil, nil, err
	}
	if len(w.EscrowPub) > 0 && !bytes.Equal(w.EscrowPub, off.EscrowPub) {
		return nil, nil, errors.New("wallet escrow mismatch")
	}
	w.EscrowPub = off.EscrowPub
	path := filepath.Join(filepath.Dir(walletPath), "local-buyer", fmt.Sprintf("%x.json", sha256.Sum256([]byte(reqID))))
	j, err := blindvoucher.LoadMintBatchJournal(path)
	fresh := errors.Is(err, os.ErrNotExist)
	if !fresh {
		if err != nil {
			return nil, nil, err
		}
		if j.Buyer != buyerAccount || j.Count != count || len(j.Items) != int(count) {
			return nil, nil, escrow.ErrIdempotencyConflict
		}
	}
	var ks *blindvoucher.PublicKeySet
	for _, k := range off.KeySets {
		if k != nil && ((fresh && k.Status == blindvoucher.KeyStatusActive) || (!fresh && k.KeyID == j.KeyID)) {
			ks = k
			break
		}
	}
	if ks == nil || ks.Denomination == 0 {
		return nil, nil, errors.New("missing issuer keyset")
	}
	if fresh {
		bal, err := cli.AccountBalance(ctx, buyerAccount)
		if err != nil {
			return nil, nil, err
		}
		if bal/ks.Denomination < uint64(count) {
			return nil, nil, fmt.Errorf("%w: %d vouchers requested, none purchased", escrow.ErrInsufficientBalance, count)
		}
		j, err = blindvoucher.PrepareLocalMint(ks, buyerAccount, count)
		if err != nil {
			return nil, nil, err
		}
		if err = blindvoucher.SaveMintBatchJournal(path, j); err != nil {
			return nil, nil, err
		}
	}
	seen := make(map[string]bool)
	for _, e := range w.Entries {
		if e == nil || e.Voucher == nil {
			return nil, nil, errors.New("invalid wallet entry")
		}
		seen[e.Voucher.Nullifier] = true
	}
	for i, it := range j.Items {
		if it == nil || it.Index != uint32(i) {
			return nil, nil, errors.New("invalid purchase journal")
		}
		if !it.Completed {
			sig, err := cli.MintBlindVoucher(ctx, buyerAccount, ks.KeyID, it.BlindedMsg)
			if err != nil {
				return nil, nil, fmt.Errorf("购券中断，已保存 %d/%d 张，请沿用原请求重试: %w", i, count, err)
			}
			if _, err = j.FinalizeItem(ks, uint32(i), sig, time.Now().UTC()); err != nil {
				return nil, nil, err
			}
			if err = blindvoucher.SaveMintBatchJournal(path, j); err != nil {
				return nil, nil, err
			}
		}
		if it.Voucher == nil {
			return nil, nil, errors.New("missing journal voucher")
		}
		if seen[it.Voucher.Nullifier] {
			continue
		}
		w.Entries = append(w.Entries, &blindvoucher.WalletEntry{Voucher: it.Voucher, RedeemPriv: it.RedeemPriv})
		if err := blindvoucher.SaveWalletJSON(walletPath, w); err != nil {
			return nil, nil, err
		}
		seen[it.Voucher.Nullifier] = true
	}
	return w, ks, nil
}
