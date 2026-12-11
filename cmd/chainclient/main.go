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
	// The audit boundary requires the grant and claim to describe exactly the
	// same run; a truncated prefix of either is a mismatch, not a discount.
	if g.Bytes != c.Bytes || g.Packets != c.Packets {
		return "", 0, 0, fmt.Errorf("grant bytes=%d packets=%d != claim bytes=%d packets=%d",
			g.Bytes, g.Packets, c.Bytes, c.Packets)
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
	cmd := flag.String("cmd", "", "keygen|register|stake|settle|state|reverse-grant")
	url := flag.String("url", "http://127.0.0.1:18080", "chaind base URL")
	key := flag.String("key", "", "Ed25519 key file (hex seed or private key)")
	out := flag.String("out", "", "keygen/reverse-grant output")
	node := flag.String("node", "", "node id")
	endpoint := flag.String("endpoint", "", "node endpoint")
	region := flag.String("region", "r1", "node region")
	price := flag.Int64("price", 1, "node/client price per byte")
	stake := flag.Int64("stake", 500, "node stake")
	session := flag.String("session", "", "usage session id (reverse-grant)")
	client := flag.String("client", "client", "client id (reverse-grant)")
	epoch := flag.Int64("epoch", 1, "usage epoch (reverse-grant)")
	bytesFlag := flag.Int64("bytes", 0, "authorized bytes (reverse-grant)")
	packetsFlag := flag.Int64("packets", 0, "authorized packets (reverse-grant)")
	grantPath := flag.String("grant", "", "usage grant JSON")
	claimPath := flag.String("claim", "", "usage claim JSON")
	auditPath := flag.String("audit", "", "signed auditor PASS report JSON (required for settle)")
	auditorPubPath := flag.String("auditor-pub", "", "pinned auditor Ed25519 public key file (hex; required for settle)")
	auditSummary := flag.String("audit-summary", "", "optional key-audit summary SHA-256 (64 lowercase hex) bound into the signed settlement")
	auditSummaryFile := flag.String("audit-summary-file", "", "optional audit summary file; SHA-256 of its bytes is bound into the signed settlement")
	direction := flag.String("direction", "forward", "settlement direction: forward|reverse")
	reverseGrantPath := flag.String("reverse-grant", "", "client-signed reverse authorization JSON (required for reverse settlement)")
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
		if g.Bytes != c.Bytes || g.Packets != c.Packets {
			fmt.Fprintf(os.Stderr, "chainclient: grant/claim totals differ: grant bytes=%d packets=%d, claim bytes=%d packets=%d\n",
				g.Bytes, g.Packets, c.Bytes, c.Packets)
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
		if paid != 0 && *price > (int64(^uint64(0)>>1))/paid {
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
			Bytes:     paid, Packets: pkts, Amount: paid * *price,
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
		panic("usage: -cmd keygen|register|stake|settle|state|reverse-grant")
	}
}
