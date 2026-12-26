package escrow

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/blindvoucher"
)

// AcquireBuyerProcessLock acquires a non-blocking exclusive OS advisory flock
// under dir (mode 0700) scoped to (chainID, buyerAddr) so concurrent client
// processes sharing the same buyer account never collide on EVM nonces.
func AcquireBuyerProcessLock(dir string, chainID uint64, buyerAddr EVMAddress) (*ProcessLock, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("escrow/evm: buyer lock directory is required")
	}
	if buyerAddr.IsZero() {
		return nil, errors.New("escrow/evm: buyer address is required for buyer lock")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("escrow/evm: create buyer lock dir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("escrow/evm: chmod buyer lock dir %s: %w", dir, err)
	}
	addrClean := strings.TrimPrefix(strings.ToLower(buyerAddr.Hex()), "0x")
	lockPath := filepath.Join(dir, fmt.Sprintf("buyer-writer-%d-%s.lock", chainID, addrClean))
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm: open buyer lock %s: %w", lockPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("escrow/evm: chmod buyer lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w (%s)", ErrWriterLockHeld, lockPath)
		}
		return nil, fmt.Errorf("escrow/evm: acquire buyer flock %s: %w", lockPath, err)
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "pid=%d chain_id=%d buyer=%s acquired_at=%s\n",
		os.Getpid(), chainID, buyerAddr.Hex(), time.Now().UTC().Format(time.RFC3339))
	_ = f.Sync()
	return &ProcessLock{path: lockPath, file: f}, nil
}

// BuyerBatchConfig configures a crash-safe, client-side EVM blind-voucher batch
// purchase. BuyerKeyHex MUST remain strictly on the client side and is NEVER
// sent to escrowd or returned to browsers.
type BuyerBatchConfig struct {
	RPCURL           string
	ManifestPath     string
	Manifest         *EVMDeploymentManifest
	EscrowURL        string
	UserToken        string
	CACertPath       string
	BuyerKeyHex      string
	RefundKey        *EVMKey
	KeyID            string // optional; defaults to first ACTIVE keyset
	Count            uint32
	RequestID        string // optional stable idempotency key for safe retries
	BuyerDir         string // 0700 directory for buyer flock, tx journal, and batch journals
	BatchJournalPath string // optional explicit path for MintBatchJournal (0600)
	WalletPath       string // 0600 wallet.json path to merge finalized blind vouchers
	Confirmations    uint64
}

// BuyerBatchResult is a strictly secret-free summary of a completed or resumed
// EVM blind-voucher batch purchase.
type BuyerBatchResult struct {
	BatchID          string `json:"batch_id"`
	RequestID        string `json:"request_id"`
	BuyerAddress     string `json:"buyer_address"`
	ChainID          uint64 `json:"chain_id"`
	ContractAddress  string `json:"contract_address"`
	KeyID            string `json:"key_id"`
	Count            uint32 `json:"count"`
	Denomination     uint64 `json:"denomination"`
	TotalCost        uint64 `json:"total_cost"`
	TxHash           string `json:"tx_hash,omitempty"`
	TxStatus         string `json:"tx_status"`
	BlockNumber      uint64 `json:"block_number,omitempty"`
	BlockHash        string `json:"block_hash,omitempty"`
	Resumed          bool   `json:"resumed"`
	AlreadyOnChain   bool   `json:"already_on_chain"`
	MintedNow        int    `json:"minted_now"`
	TotalCompleted   int    `json:"total_completed"`
	WalletAvailable  int    `json:"wallet_available"`
	WalletTotal      int    `json:"wallet_total"`
	BatchJournalPath string `json:"batch_journal_path,omitempty"`
	WalletPath       string `json:"wallet_path,omitempty"`
}

// BuyVoucherBatchEVM executes the formal, crash-safe client-side EVM voucher
// batch purchase:
//  1. Acquires a Buyer-scoped OS flock under BuyerDir (0700).
//  2. Verifies deployment manifest against live RPC (ChainID, CodeHash, SCOPE, Admin, VVA).
//  3. Reconciles any prior Buyer TxJournal entries before allocating a nonce.
//  4. Persists MintBatchJournal (0600) BEFORE broadcasting buyVoucherBatch.
//  5. Submits buyVoucherBatch via SendManagedTx (4-state TxJournal + PayloadHash check),
//     or resumes cleanly if the batch already exists on-chain.
//  6. Requests deterministic RFC 9474 blind signatures via POST /v1/vouchers/mint-batch-item,
//     unblinds/verifies each voucher, updates MintBatchJournal atomically, and merges
//     into WalletPath (0600) deduplicated by nullifier.
func BuyVoucherBatchEVM(ctx context.Context, cfg BuyerBatchConfig) (*BuyerBatchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(cfg.RPCURL) == "" {
		return nil, errors.New("escrow/evm-buyer: rpc_url is required")
	}
	if strings.TrimSpace(cfg.EscrowURL) == "" {
		return nil, errors.New("escrow/evm-buyer: escrow_url is required")
	}
	if strings.TrimSpace(cfg.BuyerDir) == "" {
		return nil, errors.New("escrow/evm-buyer: buyer_dir is required")
	}
	if strings.TrimSpace(cfg.WalletPath) == "" {
		return nil, errors.New("escrow/evm-buyer: wallet_path is required")
	}
	buyerKey, err := ParseEVMPrivateKeyHex(cfg.BuyerKeyHex)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm-buyer: parse buyer key: %w", err)
	}
	buyerAddr := buyerKey.Address()

	manifest := cfg.Manifest
	if manifest == nil {
		if strings.TrimSpace(cfg.ManifestPath) == "" {
			return nil, errors.New("escrow/evm-buyer: manifest or manifest_path is required")
		}
		manifest, err = LoadEVMDeploymentManifest(cfg.ManifestPath)
		if err != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: load manifest: %w", err)
		}
	}
	if err := manifest.ValidateStatic(); err != nil {
		return nil, err
	}
	contractAddr, _, err := ParseCanonicalEVMAddress(manifest.ContractAddress)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(cfg.BuyerDir, 0o700); err != nil {
		return nil, fmt.Errorf("escrow/evm-buyer: mkdir buyer_dir: %w", err)
	}
	_ = os.Chmod(cfg.BuyerDir, 0o700)

	lock, err := AcquireBuyerProcessLock(cfg.BuyerDir, manifest.ChainID, buyerAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Release() }()

	walletLock, err := blindvoucher.LockWallet(cfg.WalletPath)
	if err != nil {
		return nil, err
	}
	defer walletLock.Close()

	confs := cfg.Confirmations
	if confs == 0 {
		confs = manifest.Confirmations
	}
	if confs == 0 {
		confs = 1
	}
	evmClient := NewEVMClient(cfg.RPCURL, confs)
	evmClient.SetExpectedChainID(manifest.ChainID)

	addrClean := strings.TrimPrefix(strings.ToLower(buyerAddr.Hex()), "0x")
	txJournalPath := filepath.Join(cfg.BuyerDir, fmt.Sprintf("buyer-tx-journal-%d-%s.json", manifest.ChainID, addrClean))
	txj, err := OpenTxJournal(txJournalPath)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm-buyer: open buyer tx journal: %w", err)
	}
	evmClient.SetJournal(txj)

	if err := VerifyDeploymentManifest(ctx, evmClient, manifest); err != nil {
		return nil, fmt.Errorf("escrow/evm-buyer: verify deployment manifest: %w", err)
	}
	if err := evmClient.ReconcileSignerJournal(ctx, buyerAddr, true); err != nil {
		return nil, fmt.Errorf("escrow/evm-buyer: reconcile buyer tx journal: %w", err)
	}

	escrowCLI := NewHTTPClient(cfg.EscrowURL)
	escrowCLI.AuthToken = strings.TrimSpace(cfg.UserToken)
	if strings.TrimSpace(cfg.CACertPath) != "" {
		pemBytes, rerr := os.ReadFile(cfg.CACertPath)
		if rerr != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: read ca cert: %w", rerr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("escrow/evm-buyer: no valid PEM cert in %s", cfg.CACertPath)
		}
		escrowCLI.SetTLSConfig(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
	}

	off, err := escrowCLI.Offerings(ctx)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm-buyer: fetch offerings: %w", err)
	}

	journalPath := strings.TrimSpace(cfg.BatchJournalPath)
	if journalPath == "" {
		batchesDir := filepath.Join(cfg.BuyerDir, "batches")
		if err := os.MkdirAll(batchesDir, 0o700); err != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: mkdir batches: %w", err)
		}
		if strings.TrimSpace(cfg.RequestID) != "" {
			h := sha256.Sum256([]byte(strings.TrimSpace(cfg.RequestID)))
			journalPath = filepath.Join(batchesDir, fmt.Sprintf("req-%s.json", hex.EncodeToString(h[:8])))
		} else {
			journalPath = filepath.Join(batchesDir, fmt.Sprintf("batch-%d.json", time.Now().UTC().UnixNano()))
		}
	}

	var (
		journal *blindvoucher.MintBatchJournal
		ks      *blindvoucher.PublicKeySet
		resumed bool
	)

	if _, statErr := os.Stat(journalPath); statErr == nil {
		loaded, lerr := blindvoucher.LoadMintBatchJournal(journalPath)
		if lerr != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: load batch journal %s: %w", journalPath, lerr)
		}
		// Enforce strict parameter binding on resume / idempotent retry.
		if !strings.EqualFold(strings.TrimSpace(loaded.Buyer), buyerAddr.Hex()) {
			return nil, fmt.Errorf("%w: existing batch journal buyer %s != %s", ErrIdempotencyConflict, loaded.Buyer, buyerAddr.Hex())
		}
		if cfg.Count > 0 && loaded.Count != cfg.Count {
			return nil, fmt.Errorf("%w: existing batch journal count %d != requested %d", ErrIdempotencyConflict, loaded.Count, cfg.Count)
		}
		if strings.TrimSpace(cfg.KeyID) != "" && !strings.EqualFold(strings.TrimSpace(cfg.KeyID), loaded.KeyID) {
			return nil, fmt.Errorf("%w: existing batch journal key_id %s != requested %s", ErrIdempotencyConflict, loaded.KeyID, cfg.KeyID)
		}
		if manifest.Scope == LabScope {
			for _, item := range loaded.Items {
				if cfg.RefundKey == nil || item == nil || len(item.Salt) != 16 || [16]byte(item.Salt) != refundSalt(cfg.RefundKey, item.RedeemPub) {
					return nil, errors.New("inconsistent refund wallet")
				}
			}
		}
		journal = loaded
		resumed = true
		for _, cand := range off.KeySets {
			if strings.EqualFold(cand.KeyID, journal.KeyID) {
				ks = cand
				break
			}
		}
		if ks == nil {
			return nil, fmt.Errorf("%w: key_id %s from batch journal not found in escrow offerings", ErrKeySetNotFound, journal.KeyID)
		}
		if ks.Status == blindvoucher.KeyStatusRevoked {
			return nil, blindvoucher.ErrKeySetRevoked
		}
	} else if errors.Is(statErr, os.ErrNotExist) {
		if cfg.Count == 0 {
			return nil, errors.New("escrow/evm-buyer: count must be positive for a new batch")
		}
		for _, cand := range off.KeySets {
			if cand.Status != blindvoucher.KeyStatusActive {
				continue
			}
			if strings.TrimSpace(cfg.KeyID) == "" || strings.EqualFold(cand.KeyID, strings.TrimSpace(cfg.KeyID)) {
				ks = cand
				break
			}
		}
		if ks == nil {
			return nil, fmt.Errorf("%w: no matching ACTIVE issuer keyset", ErrKeySetNotFound)
		}
		// Pre-check account balance BEFORE persisting a new batch journal so
		// deterministic insufficient-balance failures leave zero orphan journals.
		if ks.Denomination > 0 {
			bal, berr := escrowCLI.AccountBalance(ctx, buyerAddr.Hex())
			if berr != nil {
				return nil, fmt.Errorf("escrow/evm-buyer: check account balance: %w", berr)
			}
			if bal/ks.Denomination < uint64(cfg.Count) {
				return nil, fmt.Errorf("%w: account %s has %d, need %d for %d vouchers (none purchased)",
					ErrInsufficientBalance, buyerAddr.Hex(), bal, uint64(cfg.Count)*ks.Denomination, cfg.Count)
			}
		}
		var bind func([]byte) [16]byte
		if manifest.Scope == LabScope {
			if cfg.RefundKey == nil {
				return nil, errors.New("refund signer required")
			}
			bind = func(pub []byte) [16]byte { return refundSalt(cfg.RefundKey, pub) }
		}
		j, perr := blindvoucher.PrepareBoundBatch(ks, buyerAddr.Hex(), cfg.Count, bind)
		if perr != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: prepare batch: %w", perr)
		}
		// Write-ahead persistence of blinding secrets BEFORE submitting on-chain tx!
		if serr := blindvoucher.SaveMintBatchJournal(journalPath, j); serr != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: persist batch journal: %w", serr)
		}
		journal = j
	} else {
		return nil, fmt.Errorf("escrow/evm-buyer: stat batch journal %s: %w", journalPath, statErr)
	}

	reqID := strings.TrimSpace(cfg.RequestID)
	if reqID == "" {
		reqID = fmt.Sprintf("buyer-batch:%d:%s:%s", manifest.ChainID, strings.ToLower(buyerAddr.Hex()), journal.BatchID)
	}
	payloadHash := ComputeTxPayloadHash(
		"BuyVoucherBatch",
		manifest.ChainID,
		contractAddr,
		buyerAddr,
		journal.KeyID,
		strconv.FormatUint(uint64(journal.Count), 10),
		journal.BatchID,
		journal.Commitment,
	)

	kidBytes, err := parseHexBytes16(journal.KeyID)
	if err != nil {
		return nil, err
	}
	bidBytes, err := parseHexBytes32(journal.BatchID)
	if err != nil {
		return nil, err
	}
	commBytes, err := parseHexBytes32(journal.Commitment)
	if err != nil {
		return nil, err
	}

	var (
		txHash         string
		txStatus       = TxStatusConfirmed
		blockNum       uint64
		blockHash      string
		alreadyOnChain bool
	)

	// Check whether this exact batch is already recorded on-chain (e.g. crash recovery).
	onChain, ocErr := queryMintBatchOnChain(ctx, evmClient, contractAddr, bidBytes)
	if ocErr != nil {
		return nil, fmt.Errorf("escrow/evm-buyer: query getMintBatch: %w", ocErr)
	}
	if !onChain.Buyer.IsZero() && onChain.Count > 0 {
		if onChain.Buyer != buyerAddr || onChain.KeyID != kidBytes || onChain.Count != journal.Count || onChain.Commitment != commBytes {
			return nil, fmt.Errorf("%w: on-chain mint batch %s parameters conflict with local journal", ErrIdempotencyConflict, journal.BatchID)
		}
		alreadyOnChain = true
		if rec, ok := txj.Get(reqID); ok && rec != nil {
			txHash = rec.TransactionHash
			blockNum = rec.BlockNumber
			blockHash = rec.BlockHash
			if rec.Status != "" {
				txStatus = rec.Status
			}
		}
	} else {
		data := abiEncodeCall(
			"buyVoucherBatch(bytes16,uint32,bytes32,bytes32)",
			abiWordBytes16(kidBytes),
			abiWordUint32(journal.Count),
			abiWordBytes32(bidBytes),
			abiWordBytes32(commBytes),
		)
		rcpt, jrec, txErr := evmClient.SendManagedTx(ctx, ManagedTxRequest{
			RequestID:     reqID,
			OperationType: "BuyVoucherBatch",
			PayloadHash:   payloadHash,
			Signer:        buyerKey,
			To:            &contractAddr,
			Data:          data,
		})
		if txErr != nil {
			return nil, txErr
		}
		if jrec != nil {
			txHash = jrec.TransactionHash
			txStatus = jrec.Status
			blockNum = jrec.BlockNumber
			blockHash = jrec.BlockHash
		} else if rcpt != nil {
			txHash = rcpt.TransactionHash
			blockNum, _ = parseHexUint64(rcpt.BlockNumber)
			blockHash = rcpt.BlockHash
		}
	}

	leafHashes, err := journal.LeafHashesBytes()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	mintedNow := 0
	for i := uint32(0); i < journal.Count; i++ {
		item := journal.Items[i]
		if item.Completed && item.Voucher != nil {
			continue
		}
		bsig, merr := escrowCLI.MintBatchItem(ctx, buyerAddr.Hex(), journal.BatchID, leafHashes, i, item.BlindedMsg)
		if merr != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: mint-batch-item %d: %w", i, merr)
		}
		if _, ferr := journal.FinalizeItem(ks, i, bsig, now); ferr != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: finalize item %d: %w", i, ferr)
		}
		if serr := blindvoucher.SaveMintBatchJournal(journalPath, journal); serr != nil {
			return nil, fmt.Errorf("escrow/evm-buyer: save journal after item %d: %w", i, serr)
		}
		mintedNow++
	}

	// Merge finalized vouchers into client wallet.json (0600, atomic, deduplicated by nullifier).
	wallet, werr := blindvoucher.LoadWalletJSON(cfg.WalletPath)
	if werr != nil {
		if errors.Is(werr, os.ErrNotExist) {
			wallet = &blindvoucher.Wallet{}
		} else {
			return nil, fmt.Errorf("escrow/evm-buyer: load wallet %s: %w", cfg.WalletPath, werr)
		}
	}
	if len(off.EscrowPub) > 0 {
		wallet.EscrowPub = append([]byte(nil), off.EscrowPub...)
	}
	existingNullifiers := make(map[string]bool, len(wallet.Entries))
	for _, e := range wallet.Entries {
		if e != nil && e.Voucher != nil {
			existingNullifiers[strings.ToLower(strings.TrimSpace(e.Voucher.Nullifier))] = true
		}
	}
	completedTotal := 0
	for _, it := range journal.Items {
		if it == nil || !it.Completed || it.Voucher == nil {
			continue
		}
		completedTotal++
		nf := strings.ToLower(strings.TrimSpace(it.Voucher.Nullifier))
		if existingNullifiers[nf] {
			continue
		}
		existingNullifiers[nf] = true
		wallet.Entries = append(wallet.Entries, &blindvoucher.WalletEntry{
			Voucher:    it.Voucher.Clone(),
			RedeemPriv: append([]byte(nil), it.RedeemPriv...),
		})
	}
	if err := blindvoucher.SaveWalletJSON(cfg.WalletPath, wallet); err != nil {
		return nil, fmt.Errorf("escrow/evm-buyer: save wallet %s: %w", cfg.WalletPath, err)
	}

	avail := 0
	for _, e := range wallet.Entries {
		if e != nil && e.Voucher != nil && !e.Spent && !e.Pending {
			avail++
		}
	}

	return &BuyerBatchResult{
		BatchID:          journal.BatchID,
		RequestID:        reqID,
		BuyerAddress:     buyerAddr.Hex(),
		ChainID:          manifest.ChainID,
		ContractAddress:  contractAddr.Hex(),
		KeyID:            journal.KeyID,
		Count:            journal.Count,
		Denomination:     journal.Denom,
		TotalCost:        uint64(journal.Count) * journal.Denom,
		TxHash:           txHash,
		TxStatus:         txStatus,
		BlockNumber:      blockNum,
		BlockHash:        blockHash,
		Resumed:          resumed,
		AlreadyOnChain:   alreadyOnChain,
		MintedNow:        mintedNow,
		TotalCompleted:   completedTotal,
		WalletAvailable:  avail,
		WalletTotal:      len(wallet.Entries),
		BatchJournalPath: journalPath,
		WalletPath:       cfg.WalletPath,
	}, nil
}

func queryMintBatchOnChain(ctx context.Context, client *EVMClient, contractAddr EVMAddress, bid32 [32]byte) (*OnChainMintBatch, error) {
	raw, err := client.Call(ctx, nil, contractAddr, abiEncodeCall("getMintBatch(bytes32)", abiWordBytes32(bid32)))
	if err != nil {
		return nil, err
	}
	if len(raw) < 5*32 {
		return nil, fmt.Errorf("escrow/evm: short getMintBatch response (%d bytes)", len(raw))
	}
	buyer, err := decodeWordAddress(raw, 0)
	if err != nil {
		return nil, err
	}
	kid, err := decodeWordBytes16(raw, 1)
	if err != nil {
		return nil, err
	}
	cnt, err := decodeWordUint32(raw, 2)
	if err != nil {
		return nil, err
	}
	cost, err := decodeWordUint64(raw, 3)
	if err != nil {
		return nil, err
	}
	comm, err := decodeWordBytes32(raw, 4)
	if err != nil {
		return nil, err
	}
	return &OnChainMintBatch{
		Buyer:      buyer,
		KeyID:      kid,
		Count:      cnt,
		TotalCost:  cost,
		Commitment: comm,
	}, nil
}
