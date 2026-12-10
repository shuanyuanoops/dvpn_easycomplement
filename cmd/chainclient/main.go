package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// loadAuditorPin reads the optional auditor trust anchor: the hex-encoded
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

// verifyAuditForSettlement checks a report against a trust anchor, the
// grant/claim session and the exact paid totals. It returns the report hash
// that is signed into the settlement and stored by chaind. A nil pin means
// "trust the key embedded in the report", which proves internal consistency
// but not who the auditor is; production callers should pass a pinned key.
func verifyAuditForSettlement(report linkmeter.AuditReport, session string, paidBytes, paidPackets int64, pin ed25519.PublicKey) (string, error) {
	if len(pin) == 0 {
		if len(report.AuditorPub) != ed25519.PublicKeySize {
			return "", fmt.Errorf("report auditor_pub is %d bytes, want %d",
				len(report.AuditorPub), ed25519.PublicKeySize)
		}
		pin = ed25519.PublicKey(append([]byte(nil), report.AuditorPub...))
	}
	if err := report.Verify(pin); err != nil {
		return "", err
	}
	if err := report.CheckConsistency(); err != nil {
		return "", err
	}
	if report.Session != session {
		return "", fmt.Errorf("report session %q, usage session %q", report.Session, session)
	}
	if report.Totals.Bytes != paidBytes || report.Totals.Packets != paidPackets {
		return "", fmt.Errorf("report totals bytes=%d packets=%d, settlement bytes=%d packets=%d",
			report.Totals.Bytes, report.Totals.Packets, paidBytes, paidPackets)
	}
	hash, err := report.Hash()
	if err != nil {
		return "", err
	}
	return hash, nil
}

// loadSettlementAudit reads the report and enforces the checks required before
// a settlement is submitted. When auditorPubPath is set, the report must also
// be signed by that pinned key; otherwise its embedded key is used.
func loadSettlementAudit(path, auditorPubPath, session string, paidBytes, paidPackets int64) (linkmeter.AuditReport, string, error) {
	var pin ed25519.PublicKey
	if auditorPubPath != "" {
		p, err := loadAuditorPin(auditorPubPath)
		if err != nil {
			return linkmeter.AuditReport{}, "", err
		}
		pin = p
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return linkmeter.AuditReport{}, "", fmt.Errorf("read audit report %q: %w", path, err)
	}
	var report linkmeter.AuditReport
	if err := json.Unmarshal(b, &report); err != nil {
		return linkmeter.AuditReport{}, "", fmt.Errorf("decode audit report %q: %w", path, err)
	}
	hash, err := verifyAuditForSettlement(report, session, paidBytes, paidPackets, pin)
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
	auditorPubPath := flag.String("auditor-pub", "", "optional pinned auditor Ed25519 public key file (hex); default trusts the key embedded in the report")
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
		fmt.Printf("register: node=%s endpoint=%s stake=%d\n", *node, *endpoint, *stake)
	case "settle":
		if *auditPath == "" {
			fmt.Fprintln(os.Stderr, "chainclient: settle requires -audit <signed auditor report.json>")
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
			panic(err)
		}
		// Independent check before submitting: the auditor report must be
		// signed by the trusted key, describe exactly L0/L1/L2 for this
		// session, and its totals must equal what this settlement will claim.
		report, auditHash, err := loadSettlementAudit(
			*auditPath, *auditorPubPath, g.Session, paid, pkts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chainclient: audit rejected: %v\n", err)
			os.Exit(1)
		}
		gh := sha256.Sum256(gb)
		ch := sha256.Sum256(cb)
		req := chainstore.SettleRequest{
			Session: g.Session, Client: g.Client, Node: g.Node, Epoch: g.Epoch,
			Bytes: paid, Packets: pkts, Amount: cost,
			GrantHash: hex.EncodeToString(gh[:]), ClaimHash: hex.EncodeToString(ch[:]),
			Audit: &report, AuditHash: auditHash,
		}
		chainstore.SignSettle(&req, priv)
		var resp map[string]any
		if err := post(*url+"/settle", req, &resp); err != nil {
			panic(err)
		}
		fmt.Printf("settle: node=%s epoch=%d paid_bytes=%d packets=%d amount=%d audit_hash=%s\n",
			g.Node, g.Epoch, paid, pkts, cost, auditHash)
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
