package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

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

func post(url string, v any, out any) error {
	b, _ := json.Marshal(v)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("chaind: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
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

// verifyAuditForSettlement checks a report against the mandatory trust anchor
// and against the exact client-signed grant / exit-signed claim pair. It
// returns the report hash that is signed into the settlement and stored by
// chaind. A nil pin is an error: the client must never fall back to trusting
// the key embedded in the report.
func verifyAuditForSettlement(report linkmeter.AuditReport, g usage.Grant, c usage.Claim, pin ed25519.PublicKey) (string, error) {
	if len(pin) == 0 {
		return "", errors.New("auditor public key pin is required; refusing to trust the report's embedded key")
	}
	if err := report.Verify(pin); err != nil {
		return "", err
	}
	if err := report.CheckConsistency(); err != nil {
		return "", err
	}
	if report.Session != g.Session || report.Client != g.Client ||
		report.Node != g.Node || report.Epoch != g.Epoch {
		return "", fmt.Errorf("report session=%q client=%q node=%q epoch=%d, usage session=%q client=%q node=%q epoch=%d",
			report.Session, report.Client, report.Node, report.Epoch,
			g.Session, g.Client, g.Node, g.Epoch)
	}
	grantHash, err := usage.GrantHash(g)
	if err != nil {
		return "", err
	}
	claimHash, err := usage.ClaimHash(c)
	if err != nil {
		return "", err
	}
	if report.GrantHash != grantHash || report.ClaimHash != claimHash {
		return "", fmt.Errorf("report grant_hash=%q claim_hash=%q, usage grant_hash=%q claim_hash=%q",
			report.GrantHash, report.ClaimHash, grantHash, claimHash)
	}
	// Defense in depth: the report's endpoint keys must be the same receipt
	// keys named in the signed grant/claim, not merely internally continuous.
	if !bytes.Equal(report.Links[0].SenderPub, g.ReceiptPub) {
		return "", fmt.Errorf("report L0 sender_pub=%x, grant receipt_pub=%x",
			report.Links[0].SenderPub, g.ReceiptPub)
	}
	if !bytes.Equal(report.Links[2].ReceiverPub, c.ReceiptPub) {
		return "", fmt.Errorf("report L2 receiver_pub=%x, claim receipt_pub=%x",
			report.Links[2].ReceiverPub, c.ReceiptPub)
	}
	// The audit boundary requires the grant and claim to describe exactly the
	// same run; a truncated prefix of either is a mismatch, not a discount.
	if g.Bytes != c.Bytes || g.Packets != c.Packets {
		return "", fmt.Errorf("grant bytes=%d packets=%d != claim bytes=%d packets=%d",
			g.Bytes, g.Packets, c.Bytes, c.Packets)
	}
	paidBytes, paidPackets, _, err := usage.Settle(g, c, 1)
	if err != nil {
		return "", err
	}
	if report.PaidBytes != paidBytes || report.PaidPackets != paidPackets ||
		report.Totals.Bytes != paidBytes || report.Totals.Packets != paidPackets {
		return "", fmt.Errorf("report paid bytes=%d packets=%d totals bytes=%d packets=%d, usage paid bytes=%d packets=%d",
			report.PaidBytes, report.PaidPackets, report.Totals.Bytes, report.Totals.Packets,
			paidBytes, paidPackets)
	}
	hash, err := report.Hash()
	if err != nil {
		return "", err
	}
	return hash, nil
}

// loadSettlementAudit reads the report and enforces the checks required before
// a settlement is submitted. auditorPubPath is mandatory.
func loadSettlementAudit(path, auditorPubPath string, g usage.Grant, c usage.Claim) (linkmeter.AuditReport, string, error) {
	if auditorPubPath == "" {
		return linkmeter.AuditReport{}, "", errors.New("-auditor-pub is required for settlement")
	}
	pin, err := loadAuditorPin(auditorPubPath)
	if err != nil {
		return linkmeter.AuditReport{}, "", err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return linkmeter.AuditReport{}, "", fmt.Errorf("read audit report %q: %w", path, err)
	}
	var report linkmeter.AuditReport
	if err := json.Unmarshal(b, &report); err != nil {
		return linkmeter.AuditReport{}, "", fmt.Errorf("decode audit report %q: %w", path, err)
	}
	hash, err := verifyAuditForSettlement(report, g, c, pin)
	if err != nil {
		return linkmeter.AuditReport{}, "", err
	}
	return report, hash, nil
}

func main() {
	cmd := flag.String("cmd", "", "keygen|register|settle|state")
	url := flag.String("url", "http://127.0.0.1:18080", "chaind base URL")
	key := flag.String("key", "", "Ed25519 key file (hex seed or private key)")
	out := flag.String("out", "", "keygen output")
	node := flag.String("node", "", "node id")
	endpoint := flag.String("endpoint", "", "node endpoint")
	region := flag.String("region", "r1", "node region")
	price := flag.Int64("price", 1, "node/client price per byte")
	stake := flag.Int64("stake", 500, "node stake")
	grantPath := flag.String("grant", "", "usage grant JSON")
	claimPath := flag.String("claim", "", "usage claim JSON")
	auditPath := flag.String("audit", "", "signed auditor PASS report JSON (required for settle)")
	auditorPubPath := flag.String("auditor-pub", "", "pinned auditor Ed25519 public key file (hex; required for settle)")
	flag.Parse()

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
		var resp map[string]any
		if err := post(*url+"/register", req, &resp); err != nil {
			panic(err)
		}
		fmt.Printf("register: node=%s endpoint=%s stake=%d price=%d\n", *node, *endpoint, *stake, *price)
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
		paid, pkts, cost, err := usage.Settle(g, c, *price)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: usage rejected: %v\n", err)
			os.Exit(1)
		}
		if g.Bytes != c.Bytes || g.Packets != c.Packets {
			fmt.Fprintf(os.Stderr, "chainclient: grant/claim totals differ: grant bytes=%d packets=%d, claim bytes=%d packets=%d\n",
				g.Bytes, g.Packets, c.Bytes, c.Packets)
			os.Exit(1)
		}
		// Independent check before submitting: the auditor report must be
		// signed by the pinned key, describe exactly this grant/claim pair,
		// and its paid/total bytes and packets must equal the settlement.
		report, auditHash, err := loadSettlementAudit(*auditPath, *auditorPubPath, g, c)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: audit rejected: %v\n", err)
			os.Exit(1)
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
			Bytes: paid, Packets: pkts, Amount: cost,
			GrantHash: grantHash, ClaimHash: claimHash,
			Audit: &report, AuditHash: auditHash,
		}
		chainstore.SignSettle(&req, priv)
		var resp map[string]any
		if err := post(*url+"/settle", req, &resp); err != nil {
			panic(err)
		}
		fmt.Printf("settle: node=%s epoch=%d paid_bytes=%d packets=%d amount=%d grant_hash=%s claim_hash=%s audit_hash=%s\n",
			g.Node, g.Epoch, paid, pkts, cost, grantHash, claimHash, auditHash)
	case "state":
		resp, err := http.Get(*url + "/state")
		if err != nil {
			panic(err)
		}
		defer resp.Body.Close()
		io.Copy(os.Stdout, resp.Body)
		fmt.Println()
	default:
		panic("usage: -cmd keygen|register|settle|state")
	}
}
