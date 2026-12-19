package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onioncircuit"
	"dvpn-sim/internal/onionmeter"
)

func buildEscrowClient(escrowURL, userToken, adminToken, caCertPath string) (*escrow.HTTPClient, error) {
	cli := escrow.NewHTTPClient(escrowURL)
	if strings.TrimSpace(userToken) == "" {
		userToken = os.Getenv("DVPN_VVA_USER_TOKEN")
	}
	if strings.TrimSpace(adminToken) == "" {
		adminToken = os.Getenv("DVPN_VVA_ADMIN_TOKEN")
	}
	cli.AuthToken = strings.TrimSpace(userToken)
	cli.AdminToken = strings.TrimSpace(adminToken)
	if strings.TrimSpace(caCertPath) != "" {
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read -ca-cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificate in %s", caCertPath)
		}
		cli.SetTLSConfig(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
	}
	return cli, nil
}

// buyVouchersCmd deposits funds into Escrow (if -deposit > 0) and performs real
// RFC 9474 RSABSSA-SHA384-PSS client-side blinding, blind signing, and unblinding
// to mint -count unlinkable prepaid blind vouchers into a client wallet JSON.
func buyVouchersCmd(args []string) {
	fs := flag.NewFlagSet("buy-vouchers", flag.ExitOnError)
	escrowURL := fs.String("escrow", "", "Scheme A escrowd base URL (required)")
	account := fs.String("account", "client-wallet", "buyer deposit account ID in Escrow")
	deposit := fs.Uint64("deposit", 0, "optional deposit amount to credit account before minting")
	count := fs.Int("count", 5, "number of fixed-denomination blind vouchers to mint")
	keyID := fs.String("key-id", "", "optional specific active Issuer KeyID (defaults to first ACTIVE keyset)")
	userToken := fs.String("user-token", "", "optional Bearer token for VVA user endpoints (or DVPN_VVA_USER_TOKEN)")
	caCert := fs.String("ca-cert", "", "optional TLS CA certificate PEM path for HTTPS VVA")
	outPath := fs.String("out", "", "output path for client blind-voucher wallet JSON (required)")
	fs.Parse(args)

	if strings.TrimSpace(*escrowURL) == "" || strings.TrimSpace(*outPath) == "" {
		log.Fatal("buy-vouchers: -escrow and -out are required")
	}
	if *count <= 0 {
		log.Fatal("buy-vouchers: -count must be positive")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cli, err := buildEscrowClient(*escrowURL, *userToken, "", *caCert)
	if err != nil {
		log.Fatalf("buy-vouchers: %v", err)
	}

	off, err := cli.Offerings(ctx)
	if err != nil {
		log.Fatalf("buy-vouchers: escrow offerings: %v", err)
	}
	var ks *blindvoucher.PublicKeySet
	for _, cand := range off.KeySets {
		if cand.Status != blindvoucher.KeyStatusActive {
			continue
		}
		if *keyID == "" || strings.EqualFold(cand.KeyID, strings.TrimSpace(*keyID)) {
			ks = cand
			break
		}
	}
	if ks == nil {
		log.Fatal("buy-vouchers: no matching ACTIVE issuer keyset in Escrow")
	}
	if *deposit > 0 {
		if _, err := cli.Deposit(ctx, *account, *deposit); err != nil {
			log.Fatalf("buy-vouchers: deposit: %v", err)
		}
	}

	now := time.Now().UTC()
	entries := make([]*blindvoucher.WalletEntry, 0, *count)
	for i := 0; i < *count; i++ {
		blinded, bst, err := blindvoucher.PrepareAndBlind(ks)
		if err != nil {
			log.Fatalf("buy-vouchers: blind %d: %v", i, err)
		}
		bsig, err := cli.MintBlindVoucher(ctx, *account, ks.KeyID, blinded)
		if err != nil {
			log.Fatalf("buy-vouchers: mint %d: %v", i, err)
		}
		v, err := blindvoucher.Finalize(ks, bst, bsig, now)
		if err != nil {
			log.Fatalf("buy-vouchers: finalize %d: %v", i, err)
		}
		entries = append(entries, &blindvoucher.WalletEntry{
			Voucher:    v,
			RedeemPriv: append([]byte(nil), bst.RedeemPriv...),
		})
	}

	wallet := &blindvoucher.Wallet{
		EscrowPub: append([]byte(nil), off.EscrowPub...),
		Entries:   entries,
	}
	if err := blindvoucher.SaveWalletJSON(*outPath, wallet); err != nil {
		log.Fatalf("buy-vouchers: save wallet: %v", err)
	}
	fmt.Printf("buy-vouchers: account=%s count=%d key_id=%s denom=%d total_cost=%d out=%s\n",
		*account, len(entries), ks.KeyID, ks.Denomination, uint64(len(entries))*ks.Denomination, *outPath)
}

// buyVouchersEVMCmd executes the formal, crash-safe client-side EVM voucher batch
// purchase (buyVoucherBatch on-chain + RFC 9474 MintBatchItem blind signing +
// atomic 0600 MintBatchJournal / TxJournal / Wallet persistence).
// The buyer's EVM private key is read strictly from DVPN_EVM_BUYER_KEY or a 0600
// key file and is NEVER sent to escrowd or logged.
func buyVouchersEVMCmd(args []string) {
	fs := flag.NewFlagSet("buy-vouchers-evm", flag.ExitOnError)
	rpcURL := fs.String("rpc", "", "EVM JSON-RPC URL (required)")
	manifestPath := fs.String("manifest", "", "EVM deployment manifest JSON path (required)")
	escrowURL := fs.String("escrow", "", "Scheme A EVM escrowd base URL (required)")
	buyerDir := fs.String("buyer-dir", "", "restricted 0700 client directory for buyer lock, tx journal, and batch journals (required)")
	walletPath := fs.String("wallet", "", "output client blind-voucher wallet JSON path (required)")
	batchJournal := fs.String("batch-journal", "", "optional explicit MintBatchJournal JSON path for crash recovery / resume")
	requestID := fs.String("request-id", "", "optional stable idempotency request ID")
	count := fs.Uint("count", 5, "number of fixed-denomination blind vouchers to purchase")
	keyID := fs.String("key-id", "", "optional specific ACTIVE issuer KeyID")
	userToken := fs.String("user-token", "", "optional Bearer token for VVA user endpoints (or DVPN_VVA_USER_TOKEN)")
	buyerKeyFile := fs.String("buyer-key-file", "", "optional 0600 file containing buyer EVM hex private key (default: DVPN_EVM_BUYER_KEY env)")
	caCert := fs.String("ca-cert", "", "optional TLS CA certificate PEM path for HTTPS VVA")
	confirmations := fs.Uint64("confirmations", 1, "EVM block confirmations to wait")
	outJSON := fs.String("out-json", "", "optional path to write secret-free BuyerBatchResult JSON")
	fs.Parse(args)

	if strings.TrimSpace(*rpcURL) == "" || strings.TrimSpace(*manifestPath) == "" ||
		strings.TrimSpace(*escrowURL) == "" || strings.TrimSpace(*buyerDir) == "" ||
		strings.TrimSpace(*walletPath) == "" {
		log.Fatal("buy-vouchers-evm: -rpc, -manifest, -escrow, -buyer-dir, and -wallet are required")
	}
	buyerKeyHex := strings.TrimSpace(os.Getenv("DVPN_EVM_BUYER_KEY"))
	if strings.TrimSpace(*buyerKeyFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(*buyerKeyFile))
		if err != nil {
			log.Fatalf("buy-vouchers-evm: read -buyer-key-file: %v", err)
		}
		buyerKeyHex = strings.TrimSpace(string(raw))
	}
	if buyerKeyHex == "" {
		log.Fatal("buy-vouchers-evm: buyer private key required via DVPN_EVM_BUYER_KEY env or -buyer-key-file")
	}
	tok := strings.TrimSpace(*userToken)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("DVPN_VVA_USER_TOKEN"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := escrow.BuyVoucherBatchEVM(ctx, escrow.BuyerBatchConfig{
		RPCURL:           strings.TrimSpace(*rpcURL),
		ManifestPath:     strings.TrimSpace(*manifestPath),
		EscrowURL:        strings.TrimSpace(*escrowURL),
		UserToken:        tok,
		CACertPath:       strings.TrimSpace(*caCert),
		BuyerKeyHex:      buyerKeyHex,
		KeyID:            strings.TrimSpace(*keyID),
		Count:            uint32(*count),
		RequestID:        strings.TrimSpace(*requestID),
		BuyerDir:         strings.TrimSpace(*buyerDir),
		BatchJournalPath: strings.TrimSpace(*batchJournal),
		WalletPath:       strings.TrimSpace(*walletPath),
		Confirmations:    *confirmations,
	})
	if err != nil {
		log.Fatalf("buy-vouchers-evm: %v", err)
	}
	if strings.TrimSpace(*outJSON) != "" {
		raw, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(*outJSON, append(raw, '\n'), 0o600); err != nil {
			log.Fatalf("buy-vouchers-evm: write out-json: %v", err)
		}
	}
	fmt.Printf("buy-vouchers-evm: buyer=%s batch_id=%s key_id=%s count=%d denom=%d total_cost=%d tx=%s status=%s resumed=%v minted_now=%d wallet_available=%d\n",
		res.BuyerAddress, res.BatchID, res.KeyID, res.Count, res.Denomination, res.TotalCost,
		res.TxHash, res.TxStatus, res.Resumed, res.MintedNow, res.WalletAvailable)
}

// settleEscrowCmd submits dual-signed LinkReceipts directly to Escrow /settle,
// transferring funds from GrantLocked -> RelayBalances at Grant-locked prices,
// and verifies the Escrow conservation invariant.
func settleEscrowCmd(args []string) {
	fs := flag.NewFlagSet("settle-escrow", flag.ExitOnError)
	escrowURL := fs.String("escrow", "", "Scheme A escrowd base URL (required)")
	filesCSV := fs.String("receipts", "", "comma-separated paths or globs of LinkReceipt JSON files (required)")
	adminToken := fs.String("admin-token", "", "optional Bearer token for full admin status output (or DVPN_VVA_ADMIN_TOKEN)")
	caCert := fs.String("ca-cert", "", "optional TLS CA certificate PEM path for HTTPS VVA")
	outPath := fs.String("out", "", "optional output path for Escrow StatusResponse JSON")
	fs.Parse(args)

	if strings.TrimSpace(*escrowURL) == "" || strings.TrimSpace(*filesCSV) == "" {
		log.Fatal("settle-escrow: -escrow and -receipts are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cli, err := buildEscrowClient(*escrowURL, "", *adminToken, *caCert)
	if err != nil {
		log.Fatalf("settle-escrow: %v", err)
	}

	paths := expandCSVGlobs(*filesCSV)
	settledNew := 0
	settledIdem := 0
	var deltaBytes, deltaAmount uint64
	for _, p := range paths {
		rcpts, err := onionmeter.LoadReceiptsJSON(p)
		if err != nil {
			log.Fatalf("settle-escrow: load %s: %v", p, err)
		}
		for _, r := range rcpts {
			res, err := cli.SettleReceipt(ctx, r)
			if err != nil {
				log.Fatalf("settle-escrow: settle %s (%s): %v", p, r.LinkKey(), err)
			}
			if res.Idempotent {
				settledIdem++
			} else {
				settledNew++
				deltaBytes += res.DeltaBytes
				deltaAmount += res.DeltaAmount
			}
		}
	}

	st, err := cli.Status(ctx)
	if err != nil {
		log.Fatalf("settle-escrow: status: %v", err)
	}
	if !st.Conservation.Conserved {
		log.Fatalf("settle-escrow: CONSERVATION INVARIANT VIOLATED: %+v", st.Conservation)
	}
	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			log.Fatalf("settle-escrow: mkdir: %v", err)
		}
		raw, _ := json.MarshalIndent(st, "", "  ")
		if err := os.WriteFile(*outPath, append(raw, '\n'), 0o644); err != nil {
			log.Fatalf("settle-escrow: write out: %v", err)
		}
	}
	fmt.Printf("settle-escrow: receipts_new=%d receipts_idempotent=%d delta_bytes=%d delta_amount=%d relays_paid=%d total_paid_bytes=%d total_paid_amount=%d conserved=%v scope=%q\n",
		settledNew, settledIdem, deltaBytes, deltaAmount, len(st.RelayBalances),
		st.TotalPaidBytes, st.TotalPaidAmount, st.Conservation.Conserved, st.Scope)
}

// refundEscrowCmd claims post-expiry unused Grant balances from Escrow using
// the client-local redeemPriv keys recorded in -funded-grants.
func refundEscrowCmd(args []string) {
	fs := flag.NewFlagSet("refund-escrow", flag.ExitOnError)
	escrowURL := fs.String("escrow", "", "Scheme A escrowd base URL (required)")
	fundedPath := fs.String("funded-grants", "", "ClientFundedGrant JSON file saved by onion-client (required)")
	dest := fs.String("dest", "client-refund", "destination account to receive unused Grant refunds")
	adminToken := fs.String("admin-token", "", "optional Bearer token for full admin status output (or DVPN_VVA_ADMIN_TOKEN)")
	caCert := fs.String("ca-cert", "", "optional TLS CA certificate PEM path for HTTPS VVA")
	outPath := fs.String("out", "", "optional output path for final Escrow StatusResponse JSON")
	fs.Parse(args)

	if strings.TrimSpace(*escrowURL) == "" || strings.TrimSpace(*fundedPath) == "" {
		log.Fatal("refund-escrow: -escrow and -funded-grants are required")
	}
	raw, err := os.ReadFile(*fundedPath)
	if err != nil {
		log.Fatalf("refund-escrow: read funded grants: %v", err)
	}
	var funded []*onioncircuit.ClientFundedGrant
	if err := json.Unmarshal(raw, &funded); err != nil {
		log.Fatalf("refund-escrow: decode funded grants: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cli, err := buildEscrowClient(*escrowURL, "", *adminToken, *caCert)
	if err != nil {
		log.Fatalf("refund-escrow: %v", err)
	}

	var totalRefunded uint64
	for _, fg := range funded {
		if fg == nil || fg.Grant == nil || len(fg.RedeemPriv) != ed25519.PrivateKeySize {
			continue
		}
		auth, err := blindvoucher.SignRefundAuthorization(fg.Grant.GrantHash, *dest, ed25519.PrivateKey(fg.RedeemPriv))
		if err != nil {
			log.Fatalf("refund-escrow: sign refund %s: %v", fg.Grant.GrantHash, err)
		}
		res, err := cli.ClaimGrantRefund(ctx, fg.Grant.GrantHash, auth)
		if err != nil {
			log.Fatalf("refund-escrow: claim refund %s: %v", fg.Grant.GrantHash, err)
		}
		totalRefunded += res.Amount
	}

	st, err := cli.Status(ctx)
	if err != nil {
		log.Fatalf("refund-escrow: status: %v", err)
	}
	if !st.Conservation.Conserved {
		log.Fatalf("refund-escrow: CONSERVATION INVARIANT VIOLATED: %+v", st.Conservation)
	}
	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			log.Fatalf("refund-escrow: mkdir: %v", err)
		}
		outRaw, _ := json.MarshalIndent(st, "", "  ")
		if err := os.WriteFile(*outPath, append(outRaw, '\n'), 0o644); err != nil {
			log.Fatalf("refund-escrow: write out: %v", err)
		}
	}
	fmt.Printf("refund-escrow: grants_refunded=%d dest=%s refunded_amount=%d grant_locked_remaining=%d conserved=%v\n",
		len(funded), *dest, totalRefunded, st.Conservation.GrantLockedTotal, st.Conservation.Conserved)
}

// recoverWalletCmd reconciles PENDING redemption journal entries against VVA/Escrow
// after a client crash before CmdVoucherAck, recovering both Escrow-locked Grants
// (plus local redeemPriv into -funded-grants-out) and unspent vouchers.
func recoverWalletCmd(args []string) {
	fs := flag.NewFlagSet("recover-wallet", flag.ExitOnError)
	escrowURL := fs.String("escrow", "", "Scheme A escrowd base URL (required)")
	journalPath := fs.String("journal", "", "client write-ahead redemption journal JSON path (required)")
	walletPath := fs.String("wallet", "", "optional client blind-voucher wallet JSON path to update atomically")
	fundedOut := fs.String("funded-grants-out", "", "optional output path to write recovered ClientFundedGrants JSON (0600)")
	caCert := fs.String("ca-cert", "", "optional TLS CA certificate PEM path for HTTPS VVA")
	fs.Parse(args)

	if strings.TrimSpace(*escrowURL) == "" || strings.TrimSpace(*journalPath) == "" {
		log.Fatal("recover-wallet: -escrow and -journal are required")
	}
	journal, err := blindvoucher.OpenRedemptionJournal(*journalPath)
	if err != nil {
		log.Fatalf("recover-wallet: open journal: %v", err)
	}
	var wallet *blindvoucher.Wallet
	if strings.TrimSpace(*walletPath) != "" {
		wallet, err = blindvoucher.LoadWalletJSON(*walletPath)
		if err != nil {
			log.Fatalf("recover-wallet: load wallet: %v", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cli, err := buildEscrowClient(*escrowURL, "", "", *caCert)
	if err != nil {
		log.Fatalf("recover-wallet: %v", err)
	}

	sum, err := journal.ReconcilePending(ctx, cli, wallet, *walletPath)
	if err != nil {
		log.Fatalf("recover-wallet: reconcile pending: %v", err)
	}

	confirmed := journal.ConfirmedEntries()
	if strings.TrimSpace(*fundedOut) != "" {
		seen := make(map[string]bool)
		var out []*onioncircuit.ClientFundedGrant
		if existingRaw, rerr := os.ReadFile(*fundedOut); rerr == nil {
			var existing []*onioncircuit.ClientFundedGrant
			if json.Unmarshal(existingRaw, &existing) == nil {
				for _, fg := range existing {
					if fg != nil && fg.Grant != nil && !seen[fg.Grant.GrantHash] {
						seen[fg.Grant.GrantHash] = true
						out = append(out, fg)
					}
				}
			}
		}
		for _, e := range confirmed {
			if e == nil || len(e.GrantJSON) == 0 || seen[e.GrantHash] {
				continue
			}
			var g onionmeter.LinkGrant
			if err := json.Unmarshal(e.GrantJSON, &g); err != nil {
				log.Fatalf("recover-wallet: decode recovered grant %s: %v", e.GrantHash, err)
			}
			seen[g.GrantHash] = true
			out = append(out, &onioncircuit.ClientFundedGrant{
				Hop:        e.Hop,
				Grant:      &g,
				RedeemPriv: append([]byte(nil), e.RedeemPriv...),
			})
		}
		if err := saveClientFundedGrantsJSON(*fundedOut, out); err != nil {
			log.Fatalf("recover-wallet: save funded grants: %v", err)
		}
	}
	fmt.Printf("recover-wallet: checked=%d recovered_grants=%d unlocked_unspent=%d synced_confirmed=%d confirmed_total=%d\n",
		sum.Checked, sum.RecoveredGrants, sum.UnlockedUnspent, sum.SyncedConfirmed, len(confirmed))
}

func saveClientFundedGrantsJSON(path string, grants []*onioncircuit.ClientFundedGrant) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(grants, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}
