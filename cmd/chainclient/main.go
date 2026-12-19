package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"dvpn-sim/internal/chainadapter"
	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSpace(b)
	raw, err := hex.DecodeString(string(b))
	if err != nil {
		return nil, err
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	}
	return nil, fmt.Errorf("bad key length %d", len(raw))
}

// loadAuditorPin reads the mandatory auditor trust anchor: the hex-encoded
// Ed25519 public key (the "<out>.pub" sidecar written by keygen).
func loadAuditorPin(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read auditor public key %q: %w", path, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("auditor public key %q is not hex: %w", path, err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("auditor public key %q is %d bytes, want %d",
			path, len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// parseSettlementDirection accepts the CLI spellings and returns the canonical
// FORWARD/REVERSE value understood by chaind and the audit report.
func parseSettlementDirection(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "forward":
		return chainstore.DirectionForward, nil
	case "reverse":
		return chainstore.DirectionReverse, nil
	default:
		return "", fmt.Errorf("unknown direction %q (want forward or reverse)", s)
	}
}

// validateSettlementCaps enforces the Grant-claim-report cap relation on the
// settle-node submission path. Over-cap reports/claims are rejected whole; they
// are never clamped to the Grant cap.
func validateSettlementCaps(g usage.Grant, c usage.Claim, bytes, packets int64) error {
	if g.MaxBytes < bytes || g.MaxPackets < packets {
		return errors.New("client grant is below the verified service volume")
	}
	if c.Bytes < bytes || c.Packets < packets {
		return errors.New("relay claim is below the verified service volume")
	}
	if c.Bytes > g.MaxBytes || c.Packets > g.MaxPackets {
		return errors.New("relay claim exceeds client grant cap")
	}
	return nil
}

// validateNodeReportAlignment enforces the Stage-3 identity/link/Held
// consistency between the signed Grant, Claim and NodeReport. The chainstore
// independently repeats the cap/scope checks, but the submission client must
// fail closed before sending a mismatched report.
func validateNodeReportAlignment(g usage.Grant, c usage.Claim, report nodesettle.Report, verifiedBytes, verifiedPackets int64) error {
	if !bytes.Equal(c.Pub, c.ReceiptPub) || hex.EncodeToString(c.ReceiptPub) != report.Node {
		return errors.New("claim signer/receipt_pub does not match node report node")
	}
	if len(report.Links) != 1 || len(report.LinkIDs) != 1 ||
		report.LinkIDs[0] != g.Link || report.Links[0].LinkID != g.Link {
		return fmt.Errorf("node report must cover exactly grant link %q (links=%v)", g.Link, report.LinkIDs)
	}
	if c.Bytes < verifiedBytes || c.Packets < verifiedPackets {
		return errors.New("relay claim is below the verified service volume")
	}
	if report.HeldBytes != uint64(c.Bytes-verifiedBytes) || report.HeldPackets != uint64(c.Packets-verifiedPackets) {
		return fmt.Errorf("node report held=%d/%d does not equal claim-verified=%d/%d",
			report.HeldBytes, report.HeldPackets, c.Bytes-verifiedBytes, c.Packets-verifiedPackets)
	}
	if report.HeldBytes > 0 || report.HeldPackets > 0 {
		if report.HeldReason != "UNCONFIRMED_RECEIPTS" {
			return fmt.Errorf("node report unexpected held_reason %q", report.HeldReason)
		}
	}
	return nil
}

// validateSettlementGrant applies the shared settlement-window rule used by
// nodesettle.Build and chainstore. Data-plane registration checks stay strict
// (VerifyGrantAt); only settlement submission may use grace.
func validateSettlementGrant(g usage.Grant, now time.Time, grace time.Duration) error {
	if !usage.VerifyGrant(g) {
		return errors.New("grant signature/shape invalid")
	}
	if !usage.VerifyGrantForSettlementAt(g, now, grace) {
		return fmt.Errorf("grant expired at %d (now %s, grace %s)",
			g.Expiry, now.UTC().Format(time.RFC3339Nano), grace)
	}
	return nil
}

// resolveAuditSummaryHash resolves the optional client-signed key-audit summary
// reference for a settlement. -audit-summary carries a precomputed lowercase
// 64-hex hash; -audit-summary-file reduces a summary evidence file to
// SHA256(file bytes), so raw evidence is never submitted to chaind. The two
// inputs are mutually exclusive, and an empty result means "no summary
// binding" (optional for backward compatibility).
func resolveAuditSummaryHash(summary, summaryFile string) (string, error) {
	if summary != "" && summaryFile != "" {
		return "", errors.New("-audit-summary and -audit-summary-file are mutually exclusive")
	}
	if summary != "" {
		if !linkmeter.IsAuditHash(summary) {
			return "", fmt.Errorf("-audit-summary must be 64 lowercase hex characters")
		}
		return summary, nil
	}
	if summaryFile != "" {
		b, err := os.ReadFile(summaryFile)
		if err != nil {
			return "", fmt.Errorf("read audit summary file %q: %w", summaryFile, err)
		}
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:]), nil
	}
	return "", nil
}

// verifyAuditForSettlementDirection checks a report against the mandatory
// trust anchor and against the exact client-signed grant / exit-signed claim
// pair. It returns the report hash that is signed into the settlement and the
// eligible bytes/packets for the requested direction.
//
// Forward uses the report's paid/total WireBytes (already anchored to the usage
// grant and claim). Reverse uses the independently verified ReverseTotals and
// additionally requires a client-signed ReverseGrant. Exit evidence, if the
// auditor attached any, is validated by CheckConsistency but never changes the
// paid amount.
func verifyAuditForSettlementDirection(report linkmeter.AuditReport, g usage.Grant, c usage.Claim, pin ed25519.PublicKey, direction string, reverse *chainstore.ReverseGrant) (string, int64, int64, error) {
	if len(pin) == 0 {
		return "", 0, 0, errors.New("auditor public key pin is required; refusing to trust the report's embedded key")
	}
	if err := report.Verify(pin); err != nil {
		return "", 0, 0, err
	}
	if err := report.CheckConsistency(); err != nil {
		return "", 0, 0, err
	}
	if !usage.VerifyGrant(g) {
		return "", 0, 0, errors.New("grant signature/shape invalid")
	}
	if !usage.VerifyClaim(c) {
		return "", 0, 0, errors.New("claim signature/shape invalid")
	}
	if report.Session != g.Session || report.Client != g.Client ||
		report.Node != g.Node || report.Epoch != g.Epoch {
		return "", 0, 0, fmt.Errorf("report session=%q client=%q node=%q epoch=%d, usage session=%q client=%q node=%q epoch=%d",
			report.Session, report.Client, report.Node, report.Epoch,
			g.Session, g.Client, g.Node, g.Epoch)
	}
	grantHash, err := usage.GrantHash(g)
	if err != nil {
		return "", 0, 0, err
	}
	claimHash, err := usage.ClaimHash(c)
	if err != nil {
		return "", 0, 0, err
	}
	if report.GrantHash != grantHash || report.ClaimHash != claimHash {
		return "", 0, 0, fmt.Errorf("report grant_hash=%q claim_hash=%q, usage grant_hash=%q claim_hash=%q",
			report.GrantHash, report.ClaimHash, grantHash, claimHash)
	}
	if c.GrantHash == "" || c.GrantHash != grantHash {
		return "", 0, 0, fmt.Errorf("claim grant_hash=%q does not bind grant %q", c.GrantHash, grantHash)
	}
	// Exit identity alignment: the claim signer, claim receipt key and chain
	// grant node id must all be the same receipt-pub identity.
	if !bytes.Equal(c.Pub, c.ReceiptPub) {
		return "", 0, 0, fmt.Errorf("claim signer pub=%x != claim receipt_pub=%x", c.Pub, c.ReceiptPub)
	}
	if hex.EncodeToString(c.ReceiptPub) != g.Node {
		return "", 0, 0, fmt.Errorf("grant node=%q != claim receipt_pub=%x", g.Node, c.ReceiptPub)
	}
	if g.Session != c.Session || g.Node != c.Node || g.Epoch != c.Epoch ||
		g.Direction != c.Direction || g.Link != c.Link {
		return "", 0, 0, fmt.Errorf("grant/claim scope mismatch: grant %s/%s/%s/%d/%s claim %s/%s/%s/%d/%s",
			g.Session, g.Node, g.Direction, g.Epoch, g.Link,
			c.Session, c.Node, c.Direction, c.Epoch, c.Link)
	}
	// Defense in depth: the report's endpoint keys must be the same receipt
	// keys named in the signed grant/claim, not merely internally continuous.
	if !bytes.Equal(report.Links[0].SenderPub, g.ReceiptPub) {
		return "", 0, 0, fmt.Errorf("report L0 sender_pub=%x, grant receipt_pub=%x",
			report.Links[0].SenderPub, g.ReceiptPub)
	}
	if !bytes.Equal(report.Links[2].ReceiverPub, c.ReceiptPub) {
		return "", 0, 0, fmt.Errorf("report L2 receiver_pub=%x, claim receipt_pub=%x",
			report.Links[2].ReceiverPub, c.ReceiptPub)
	}
	// Claim over the signed Grant cap rejects the whole legacy settlement; it
	// is never clamped to the cap. Claim <= cap still lets the legacy report
	// verify the exact paid volume against the ledgers.
	if c.Bytes > g.MaxBytes || c.Packets > g.MaxPackets {
		return "", 0, 0, fmt.Errorf("claim bytes=%d packets=%d exceeds grant cap bytes=%d packets=%d",
			c.Bytes, c.Packets, g.MaxBytes, g.MaxPackets)
	}
	hash, err := report.Hash()
	if err != nil {
		return "", 0, 0, err
	}

	switch direction {
	case chainstore.DirectionForward:
		paidBytes, paidPackets, _, err := usage.Settle(g, c, 1)
		if err != nil {
			return "", 0, 0, err
		}
		if paidBytes != c.Bytes || paidPackets != c.Packets {
			return "", 0, 0, fmt.Errorf("usage paid bytes=%d packets=%d != claim bytes=%d packets=%d",
				paidBytes, paidPackets, c.Bytes, c.Packets)
		}
		if report.PaidBytes != paidBytes || report.PaidPackets != paidPackets ||
			report.Totals.Bytes != paidBytes || report.Totals.Packets != paidPackets {
			return "", 0, 0, fmt.Errorf("report paid bytes=%d packets=%d totals bytes=%d packets=%d, usage paid bytes=%d packets=%d",
				report.PaidBytes, report.PaidPackets, report.Totals.Bytes, report.Totals.Packets,
				paidBytes, paidPackets)
		}
		return hash, paidBytes, paidPackets, nil
	case chainstore.DirectionReverse:
		if reverse == nil {
			return "", 0, 0, fmt.Errorf("%w: reverse settlement requires -reverse-grant", chainstore.ErrReverseAuthRequired)
		}
		if err := chainstore.VerifyReverseGrant(*reverse); err != nil {
			return "", 0, 0, err
		}
		if reverse.Session != g.Session || reverse.Client != g.Client ||
			reverse.Node != g.Node || reverse.Epoch != g.Epoch {
			return "", 0, 0, fmt.Errorf("%w: reverse grant session=%q client=%q node=%q epoch=%d",
				chainstore.ErrReverseAuthMismatch,
				reverse.Session, reverse.Client, reverse.Node, reverse.Epoch)
		}
		if report.ReverseTotals == nil || !report.ReverseTotals.Match {
			return "", 0, 0, errors.New("report has no verified reverse totals; run the auditor with reverse ledgers")
		}
		if report.ReverseTotals.Bytes <= 0 || report.ReverseTotals.Packets <= 0 {
			return "", 0, 0, fmt.Errorf("report reverse totals bytes=%d packets=%d",
				report.ReverseTotals.Bytes, report.ReverseTotals.Packets)
		}
		// Verified<=Claim<=cap and reverse authorization cap, whole rejection.
		if report.ReverseTotals.Bytes > c.Bytes || report.ReverseTotals.Packets > c.Packets {
			return "", 0, 0, fmt.Errorf("audited reverse bytes=%d packets=%d exceed claim bytes=%d packets=%d",
				report.ReverseTotals.Bytes, report.ReverseTotals.Packets, c.Bytes, c.Packets)
		}
		if report.ReverseTotals.Bytes > reverse.Bytes || report.ReverseTotals.Packets > reverse.Packets {
			return "", 0, 0, fmt.Errorf("%w: audited reverse bytes=%d packets=%d exceed authorization bytes=%d packets=%d",
				chainstore.ErrReverseAuthMismatch,
				report.ReverseTotals.Bytes, report.ReverseTotals.Packets,
				reverse.Bytes, reverse.Packets)
		}
		return hash, report.ReverseTotals.Bytes, report.ReverseTotals.Packets, nil
	default:
		return "", 0, 0, fmt.Errorf("unknown settlement direction %q", direction)
	}
}

// verifyAuditForSettlement is the forward-only compatibility wrapper.
func verifyAuditForSettlement(report linkmeter.AuditReport, g usage.Grant, c usage.Claim, pin ed25519.PublicKey) (string, error) {
	hash, _, _, err := verifyAuditForSettlementDirection(report, g, c, pin, chainstore.DirectionForward, nil)
	return hash, err
}

// loadSettlementAuditForDirection reads the report and enforces the checks
// required before a settlement is submitted.
func loadSettlementAuditForDirection(path, auditorPubPath string, g usage.Grant, c usage.Claim, direction string, reverse *chainstore.ReverseGrant) (linkmeter.AuditReport, string, int64, int64, error) {
	if auditorPubPath == "" {
		return linkmeter.AuditReport{}, "", 0, 0, errors.New("-auditor-pub is required for settlement")
	}
	pin, err := loadAuditorPin(auditorPubPath)
	if err != nil {
		return linkmeter.AuditReport{}, "", 0, 0, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return linkmeter.AuditReport{}, "", 0, 0, fmt.Errorf("read audit report %q: %w", path, err)
	}
	var report linkmeter.AuditReport
	if err := json.Unmarshal(b, &report); err != nil {
		return linkmeter.AuditReport{}, "", 0, 0, fmt.Errorf("decode audit report %q: %w", path, err)
	}
	hash, paidBytes, paidPackets, err := verifyAuditForSettlementDirection(report, g, c, pin, direction, reverse)
	if err != nil {
		return linkmeter.AuditReport{}, "", 0, 0, err
	}
	return report, hash, paidBytes, paidPackets, nil
}

// loadSettlementAudit is the forward-only compatibility wrapper.
func loadSettlementAudit(path, auditorPubPath string, g usage.Grant, c usage.Claim) (linkmeter.AuditReport, string, error) {
	report, hash, _, _, err := loadSettlementAuditForDirection(path, auditorPubPath, g, c, chainstore.DirectionForward, nil)
	return report, hash, err
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func main() {
	cmd := flag.String("cmd", "", "keygen|register|stake|grant|grant-register|settle|settle-node|state|reverse-grant")
	url := flag.String("url", "http://127.0.0.1:18080", "chaind base URL")
	key := flag.String("key", "", "Ed25519 key file (hex seed or private key)")
	out := flag.String("out", "", "keygen/grant/reverse-grant output")
	node := flag.String("node", "", "node id")
	endpoint := flag.String("endpoint", "", "node endpoint")
	region := flag.String("region", "r1", "node region")
	price := flag.Int64("price", 1, "node/client price per byte")
	stake := flag.Int64("stake", 500, "node stake")
	session := flag.String("session", "", "usage session id")
	client := flag.String("client", "client", "client id")
	epoch := flag.Int64("epoch", 1, "usage epoch")
	bytesFlag := flag.Int64("bytes", 0, "authorized bytes / pre-session max bytes")
	packetsFlag := flag.Int64("packets", 0, "authorized packets / pre-session max packets")
	link := flag.String("link", "", "grant link id (grant)")
	budgetSubject := flag.String("budget-subject", "client-budget", "budget subject bound into the grant (grant)")
	grantVersion := flag.Uint64("grant-version", 1, "monotonic grant version for a (session,node,epoch,link,direction) lineage")
	grantExpiry := flag.Int64("expiry", 0, "grant expiry Unix seconds (0 = now + 1h)")
	grantNonce := flag.String("nonce", "", "grant nonce (empty = 16 random bytes hex)")
	permissionless := flag.Bool("permissionless", false, "settle-node without a second client signature (uses the registered pre-session grant)")
	grantPath := flag.String("grant", "", "usage grant JSON")
	claimPath := flag.String("claim", "", "usage claim JSON")
	auditPath := flag.String("audit", "", "signed auditor PASS report JSON (required for settle)")
	auditorPubPath := flag.String("auditor-pub", "", "pinned auditor Ed25519 public key file (hex; required for settle)")
	auditSummary := flag.String("audit-summary", "", "optional key-audit summary SHA-256 (64 lowercase hex) bound into the signed settlement")
	auditSummaryFile := flag.String("audit-summary-file", "", "optional audit summary file; SHA-256 of its bytes is bound into the signed settlement")
	direction := flag.String("direction", "forward", "settlement direction: forward|reverse")
	reverseGrantPath := flag.String("reverse-grant", "", "client-signed reverse authorization JSON (required for reverse settlement)")
	nodeReportPath := flag.String("node-report", "", "signed node settlement report JSON (settle-node)")
	settlementGrace := flag.Duration("settlement-grace", usage.DefaultSettlementGrace, "settlement window after the grant's expiry; must match chaind and auditor node-settle-report")
	grantReceiptPub := flag.String("receipt-pub", "", "client receipt public key hex (grant)")
	flag.Parse()

	var adapter chainadapter.ChainAdapter = chainadapter.NewLocalHTTPAdapter(*url)
	wait := func(tx chainadapter.Transaction) (chainadapter.Transaction, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return adapter.WaitForTransaction(ctx, tx.ID)
	}

	switch *cmd {
	case "keygen":
		if *out == "" {
			panic("-out required")
		}
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			panic(err)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		if err := os.WriteFile(*out, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
			panic(err)
		}
		// Publish the public half next to the seed so it can serve as an
		// auditor/chain pin without ever copying the private key into chaind.
		pubPath := *out + ".pub"
		pub := priv.Public().(ed25519.PublicKey)
		if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("keygen: %s (pub %s)\n", *out, pubPath)
	case "register":
		priv, err := loadKey(*key)
		if err != nil {
			panic(err)
		}
		req := chainstore.RegisterRequest{Node: *node, Endpoint: *endpoint, Region: *region, Price: *price, Stake: *stake}
		chainstore.SignRegister(&req, priv)
		tx, err := adapter.RegisterNode(context.Background(), chainadapter.NodeRegistration{Register: req})
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: register: %v\n", err)
			os.Exit(1)
		}
		done, err := wait(tx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: register tx=%s status=%s: %v\n", done.ID, done.Status, err)
			os.Exit(1)
		}
		fmt.Printf("register: node=%s endpoint=%s stake=%d price=%d tx=%s status=%s\n",
			*node, *endpoint, *stake, *price, done.ID, done.Status)
	case "stake":
		priv, err := loadKey(*key)
		if err != nil {
			panic(err)
		}
		req := chainstore.StakeRequest{Node: *node, Stake: *stake}
		chainstore.SignStake(&req, priv)
		tx, err := adapter.UpdateStake(context.Background(), chainadapter.StakeUpdate{Stake: req})
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: stake: %v\n", err)
			os.Exit(1)
		}
		done, err := wait(tx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: stake tx=%s status=%s: %v\n", done.ID, done.Status, err)
			os.Exit(1)
		}
		fmt.Printf("stake: node=%s stake=%d tx=%s status=%s\n", *node, *stake, done.ID, done.Status)
	case "reverse-grant":
		if *out == "" {
			fmt.Fprintln(os.Stderr, "chainclient: reverse-grant requires -out")
			os.Exit(2)
		}
		if *session == "" || *node == "" {
			fmt.Fprintln(os.Stderr, "chainclient: reverse-grant requires -session and -node")
			os.Exit(2)
		}
		priv, err := loadKey(*key)
		if err != nil {
			panic(err)
		}
		rg := chainstore.ReverseGrant{
			Session: *session, Client: *client, Node: *node, Epoch: *epoch,
			Bytes: *bytesFlag, Packets: *packetsFlag,
		}
		chainstore.SignReverseGrant(&rg, priv)
		if err := writeJSON(*out, rg); err != nil {
			panic(err)
		}
		hash, err := chainstore.ReverseGrantHash(rg)
		if err != nil {
			panic(err)
		}
		fmt.Printf("reverse-grant: session=%s client=%s node=%s epoch=%d bytes=%d packets=%d hash=%s out=%s\n",
			rg.Session, rg.Client, rg.Node, rg.Epoch, rg.Bytes, rg.Packets, hash, *out)
	case "settle":
		if *auditPath == "" {
			fmt.Fprintln(os.Stderr, "chainclient: settle requires -audit <signed auditor report.json>")
			os.Exit(2)
		}
		if *grantPath == "" || *claimPath == "" {
			fmt.Fprintln(os.Stderr, "chainclient: settle requires -grant <grant.json> and -claim <claim.json>")
			os.Exit(2)
		}
		if *auditorPubPath == "" {
			fmt.Fprintln(os.Stderr, "chainclient: settle requires -auditor-pub <pinned auditor pubkey>")
			os.Exit(2)
		}
		dir, err := parseSettlementDirection(*direction)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(2)
		}
		auditSummaryHash, err := resolveAuditSummaryHash(*auditSummary, *auditSummaryFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(2)
		}
		priv, err := loadKey(*key)
		if err != nil {
			panic(err)
		}
		var g usage.Grant
		var c usage.Claim
		gb, err := os.ReadFile(*grantPath)
		if err != nil {
			panic(err)
		}
		cb, err := os.ReadFile(*claimPath)
		if err != nil {
			panic(err)
		}
		if err := json.Unmarshal(gb, &g); err != nil {
			panic(err)
		}
		if err := json.Unmarshal(cb, &c); err != nil {
			panic(err)
		}
		if c.Bytes > g.MaxBytes || c.Packets > g.MaxPackets {
			fmt.Fprintf(os.Stderr, "chainclient: claim bytes=%d packets=%d exceeds grant cap bytes=%d packets=%d\n",
				c.Bytes, c.Packets, g.MaxBytes, g.MaxPackets)
			os.Exit(1)
		}

		var reverse *chainstore.ReverseGrant
		if dir == chainstore.DirectionReverse {
			if *reverseGrantPath == "" {
				// This is the honest interface-only path: reverse service can
				// be audited, but without a client-signed reverse authorization
				// it must not be settled.
				fmt.Printf("settle: direction=REVERSE NOT SETTLED: reverse authorization is missing (provide -reverse-grant signed by the client)\n")
				os.Exit(3)
			}
			rb, err := os.ReadFile(*reverseGrantPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "chainclient: read reverse grant: %v\n", err)
				os.Exit(1)
			}
			var rg chainstore.ReverseGrant
			if err := json.Unmarshal(rb, &rg); err != nil {
				fmt.Fprintf(os.Stderr, "chainclient: decode reverse grant: %v\n", err)
				os.Exit(1)
			}
			if err := chainstore.VerifyReverseGrant(rg); err != nil {
				fmt.Fprintf(os.Stderr, "chainclient: reverse grant rejected: %v\n", err)
				os.Exit(1)
			}
			reverse = &rg
		}

		if err := validateSettlementGrant(g, time.Now(), *settlementGrace); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(1)
		}
		report, auditHash, paid, pkts, err := loadSettlementAuditForDirection(
			*auditPath, *auditorPubPath, g, c, dir, reverse)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: audit rejected: %v\n", err)
			os.Exit(1)
		}
		if *price < 0 {
			fmt.Fprintln(os.Stderr, "chainclient: negative price")
			os.Exit(2)
		}
		// The signed grant locks the price. A mismatching -price flag must not
		// make the submitted amount disagree with the authorization; warn and
		// use the grant's signed price, matching settle-node.
		if *price != g.Price {
			fmt.Fprintf(os.Stderr, "chainclient: using grant price %d (flag -price %d)\n", g.Price, *price)
		}
		if paid != 0 && g.Price > (int64(^uint64(0)>>1))/paid {
			fmt.Fprintln(os.Stderr, "chainclient: amount overflow")
			os.Exit(2)
		}
		grantHash, err := usage.GrantHash(g)
		if err != nil {
			panic(err)
		}
		claimHash, err := usage.ClaimHash(c)
		if err != nil {
			panic(err)
		}
		req := chainstore.SettleRequest{
			Session: g.Session, Client: g.Client, Node: g.Node, Epoch: g.Epoch,
			Direction: dir,
			Bytes:     paid, Packets: pkts, Amount: paid * g.Price,
			GrantHash: grantHash, ClaimHash: claimHash,
			Audit: &report, AuditHash: auditHash,
			AuditSummaryHash: auditSummaryHash,
		}
		if reverse != nil {
			hash, err := chainstore.ReverseGrantHash(*reverse)
			if err != nil {
				panic(err)
			}
			req.ReverseGrant = reverse
			req.ReverseGrantHash = hash
		}
		chainstore.SignSettle(&req, priv)
		tx, err := adapter.SubmitSettlement(context.Background(), chainadapter.SettlementSubmission{Settlement: req})
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: settle submit: %v\n", err)
			os.Exit(1)
		}
		done, err := wait(tx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: settle tx=%s status=%s: %v\n", done.ID, done.Status, err)
			os.Exit(1)
		}
		fmt.Printf("settle: direction=%s node=%s epoch=%d paid_bytes=%d packets=%d amount=%d grant_hash=%s claim_hash=%s audit_hash=%s audit_summary_hash=%s tx=%s status=%s\n",
			dir, g.Node, g.Epoch, paid, pkts, req.Amount, grantHash, claimHash, auditHash, auditSummaryHash, done.ID, done.Status)
	case "grant":
		if *key == "" || *out == "" || *node == "" || *session == "" || *link == "" || *grantReceiptPub == "" {
			fmt.Fprintln(os.Stderr, "chainclient: grant requires -key, -out, -node, -session, -link and -receipt-pub")
			os.Exit(2)
		}
		if *bytesFlag < 0 || *packetsFlag < 0 || *price < 0 {
			fmt.Fprintln(os.Stderr, "chainclient: grant bytes/packets/price must not be negative")
			os.Exit(2)
		}
		if *grantVersion == 0 {
			fmt.Fprintln(os.Stderr, "chainclient: -grant-version must be positive")
			os.Exit(2)
		}
		if strings.TrimSpace(*budgetSubject) == "" {
			fmt.Fprintln(os.Stderr, "chainclient: -budget-subject must not be empty")
			os.Exit(2)
		}
		dir, err := parseSettlementDirection(*direction)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(2)
		}
		priv, err := loadKey(*key)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(1)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(*grantReceiptPub))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			fmt.Fprintf(os.Stderr, "chainclient: -receipt-pub must be a %d-byte hex key\n", ed25519.PublicKeySize)
			os.Exit(2)
		}
		expiry := *grantExpiry
		if expiry == 0 {
			expiry = time.Now().Add(time.Hour).Unix()
		}
		if expiry <= time.Now().Unix() {
			fmt.Fprintln(os.Stderr, "chainclient: -expiry must be in the future")
			os.Exit(2)
		}
		nonce := strings.TrimSpace(*grantNonce)
		if nonce == "" {
			nb := make([]byte, 16)
			if _, err := rand.Read(nb); err != nil {
				fmt.Fprintf(os.Stderr, "chainclient: nonce: %v\n", err)
				os.Exit(1)
			}
			nonce = hex.EncodeToString(nb)
		}
		g := usage.Grant{
			Version:       usage.GrantSchemaVersion,
			GrantVersion:  *grantVersion,
			Session:       *session,
			Client:        *client,
			BudgetSubject: *budgetSubject,
			Node:          *node,
			Link:          *link,
			Direction:     dir,
			Epoch:         *epoch,
			MaxBytes:      *bytesFlag,
			MaxPackets:    *packetsFlag,
			Price:         *price,
			Expiry:        expiry,
			Nonce:         nonce,
			ReceiptPub:    raw,
			Pub:           append([]byte(nil), priv.Public().(ed25519.PublicKey)...),
		}
		usage.SignGrant(&g, priv)
		if !usage.VerifyGrantAt(g, time.Now()) {
			fmt.Fprintln(os.Stderr, "chainclient: generated grant failed validation")
			os.Exit(1)
		}
		if err := writeJSON(*out, g); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: write grant: %v\n", err)
			os.Exit(1)
		}
		hash, err := usage.GrantHash(g)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: grant hash: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("grant: session=%s client=%s budget=%s node=%s link=%s direction=%s epoch=%d max_bytes=%d max_packets=%d price=%d expiry=%d version=%d hash=%s out=%s\n",
			g.Session, g.Client, g.BudgetSubject, g.Node, g.Link, g.Direction, g.Epoch,
			g.MaxBytes, g.MaxPackets, g.Price, g.Expiry, g.GrantVersion, hash, *out)
	case "grant-register":
		if *grantPath == "" {
			fmt.Fprintln(os.Stderr, "chainclient: grant-register requires -grant")
			os.Exit(2)
		}
		var g usage.Grant
		gb, err := os.ReadFile(*grantPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: read grant: %v\n", err)
			os.Exit(1)
		}
		if err := json.Unmarshal(gb, &g); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: decode grant: %v\n", err)
			os.Exit(1)
		}
		if !usage.VerifyGrantAt(g, time.Now()) {
			fmt.Fprintln(os.Stderr, "chainclient: grant signature/expiry invalid")
			os.Exit(1)
		}
		tx, err := adapter.RegisterGrant(context.Background(), chainadapter.GrantRegistration{
			Grant: chainstore.GrantRequest{Grant: g},
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: grant-register submit: %v\n", err)
			os.Exit(1)
		}
		done, err := wait(tx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: grant-register tx=%s status=%s: %v\n", done.ID, done.Status, err)
			os.Exit(1)
		}
		hash, err := usage.GrantHash(g)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: grant hash: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("grant-register: session=%s node=%s link=%s direction=%s epoch=%d max_bytes=%d max_packets=%d hash=%s tx=%s status=%s\n",
			g.Session, g.Node, g.Link, g.Direction, g.Epoch, g.MaxBytes, g.MaxPackets, hash, done.ID, done.Status)
	case "settle-node":
		if *grantPath == "" || *claimPath == "" || *nodeReportPath == "" || *auditorPubPath == "" {
			fmt.Fprintln(os.Stderr, "chainclient: settle-node requires -grant, -claim, -node-report and -auditor-pub")
			os.Exit(2)
		}
		if *reverseGrantPath != "" {
			fmt.Fprintln(os.Stderr, "chainclient: settle-node does not accept -reverse-grant")
			os.Exit(2)
		}
		permissionlessMode := *permissionless || *key == ""
		dir, err := parseSettlementDirection(*direction)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(2)
		}
		var priv ed25519.PrivateKey
		if !permissionlessMode {
			priv, err = loadKey(*key)
			if err != nil {
				fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
				os.Exit(1)
			}
		}
		pin, err := loadAuditorPin(*auditorPubPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(1)
		}
		nb, err := os.ReadFile(*nodeReportPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: read node report: %v\n", err)
			os.Exit(1)
		}
		var report nodesettle.Report
		if err := json.Unmarshal(nb, &report); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: decode node report: %v\n", err)
			os.Exit(1)
		}
		if err := report.Verify(pin); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: node report rejected: %v\n", err)
			os.Exit(1)
		}
		var g usage.Grant
		var c usage.Claim
		gb, err := os.ReadFile(*grantPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: read grant: %v\n", err)
			os.Exit(1)
		}
		cb, err := os.ReadFile(*claimPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: read claim: %v\n", err)
			os.Exit(1)
		}
		if err := json.Unmarshal(gb, &g); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: decode grant: %v\n", err)
			os.Exit(1)
		}
		if err := json.Unmarshal(cb, &c); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: decode claim: %v\n", err)
			os.Exit(1)
		}
		if err := validateSettlementGrant(g, time.Now(), *settlementGrace); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(1)
		}
		if !usage.VerifyClaim(c) {
			fmt.Fprintln(os.Stderr, "chainclient: claim signature invalid")
			os.Exit(1)
		}
		if g.Session != report.Session || g.Client != report.Client || g.Node != report.Node || g.Epoch != report.Epoch {
			fmt.Fprintf(os.Stderr, "chainclient: grant session/client/node/epoch does not match the node report\n")
			os.Exit(1)
		}
		if c.Session != report.Session || c.Node != report.Node || c.Epoch != report.Epoch {
			fmt.Fprintf(os.Stderr, "chainclient: claim session/node/epoch does not match the node report\n")
			os.Exit(1)
		}
		if g.Direction != dir || c.Direction != dir {
			fmt.Fprintf(os.Stderr, "chainclient: grant/claim direction %s/%s != settlement direction %s\n",
				g.Direction, c.Direction, dir)
			os.Exit(1)
		}
		if g.Link == "" || g.Link != c.Link {
			fmt.Fprintf(os.Stderr, "chainclient: grant link %q != claim link %q\n", g.Link, c.Link)
			os.Exit(1)
		}
		// The registered grant locks the price. -price is only a legacy
		// convenience flag; a mismatching value must not make the client
		// submit an amount the chain will reject.
		if *price != g.Price {
			fmt.Fprintf(os.Stderr, "chainclient: using grant price %d (flag -price %d)\n", g.Price, *price)
		}
		if report.Direction != dir {
			fmt.Fprintf(os.Stderr, "chainclient: node report direction %s != requested %s\n", report.Direction, dir)
			os.Exit(1)
		}
		if *node != "" && *node != report.Node {
			fmt.Fprintf(os.Stderr, "chainclient: -node %s does not match report node %s\n", *node, report.Node)
			os.Exit(1)
		}
		if *session != "" && *session != report.Session {
			fmt.Fprintf(os.Stderr, "chainclient: -session %s does not match report session %s\n", *session, report.Session)
			os.Exit(1)
		}
		grantHash, err := usage.GrantHash(g)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: grant hash: %v\n", err)
			os.Exit(1)
		}
		claimHash, err := usage.ClaimHash(c)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: claim hash: %v\n", err)
			os.Exit(1)
		}
		if report.GrantHash != grantHash || report.ClaimHash != claimHash {
			fmt.Fprintf(os.Stderr, "chainclient: node report grant/claim hash does not match the supplied documents\n")
			os.Exit(1)
		}
		if report.VerifiedBytes > uint64(^uint64(0)>>1) || report.VerifiedPackets > uint64(^uint64(0)>>1) {
			fmt.Fprintln(os.Stderr, "chainclient: node report verified bytes/packets exceed int64")
			os.Exit(1)
		}
		bytes := int64(report.VerifiedBytes)
		packets := int64(report.VerifiedPackets)
		if err := validateSettlementCaps(g, c, bytes, packets); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(1)
		}
		if err := validateNodeReportAlignment(g, c, report, bytes, packets); err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(1)
		}
		auditSummaryHash, err := resolveAuditSummaryHash(*auditSummary, *auditSummaryFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: %v\n", err)
			os.Exit(2)
		}
		if *price < 0 {
			fmt.Fprintln(os.Stderr, "chainclient: negative price")
			os.Exit(2)
		}
		if bytes != 0 && g.Price > (int64(^uint64(0)>>1))/bytes {
			fmt.Fprintln(os.Stderr, "chainclient: amount overflow")
			os.Exit(2)
		}
		reportHash, err := report.Hash()
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: node report hash: %v\n", err)
			os.Exit(1)
		}
		req := chainstore.SettleRequest{
			Session: report.Session, Client: report.Client, Node: report.Node,
			Epoch: report.Epoch, Direction: dir,
			Bytes: bytes, Packets: packets, Amount: bytes * g.Price,
			GrantHash: grantHash, ClaimHash: claimHash,
			AuditSummaryHash: auditSummaryHash,
			NodeReport:       &report, AuditHash: reportHash,
			Permissionless: permissionlessMode,
		}
		if !permissionlessMode {
			chainstore.SignSettle(&req, priv)
		}
		tx, err := adapter.SubmitSettlement(context.Background(), chainadapter.SettlementSubmission{Settlement: req})
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: settle-node submit: %v\n", err)
			os.Exit(1)
		}
		done, err := wait(tx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: settle-node tx=%s status=%s: %v\n", done.ID, done.Status, err)
			os.Exit(1)
		}
		fmt.Printf("settle-node: direction=%s node=%s epoch=%d bytes=%d packets=%d amount=%d held_bytes=%d held_packets=%d held_reason=%q grant_hash=%s claim_hash=%s report_hash=%s permissionless=%v tx=%s status=%s\n",
			dir, req.Node, req.Epoch, bytes, packets, req.Amount, report.HeldBytes, report.HeldPackets,
			report.HeldReason, grantHash, claimHash, reportHash, permissionlessMode, done.ID, done.Status)
	case "state":
		state, err := adapter.GetState(context.Background())
		if err != nil {
			panic(err)
		}
		b, err := json.MarshalIndent(state, "", "  ")
		if err != nil {
			panic(err)
		}
		fmt.Println(string(b))
	default:
		panic("usage: -cmd keygen|register|stake|grant|grant-register|settle|settle-node|state|reverse-grant")
	}
}
