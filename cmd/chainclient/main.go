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
		if err := os.WriteFile(*out, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
			panic(err)
		}
		fmt.Printf("keygen: %s\n", *out)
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
		gh := sha256.Sum256(gb)
		ch := sha256.Sum256(cb)
		req := chainstore.SettleRequest{
			Session: g.Session, Client: g.Client, Node: g.Node, Epoch: g.Epoch,
			Bytes: paid, Packets: pkts, Amount: cost,
			GrantHash: hex.EncodeToString(gh[:]), ClaimHash: hex.EncodeToString(ch[:]),
		}
		chainstore.SignSettle(&req, priv)
		var resp map[string]any
		if err := post(*url+"/settle", req, &resp); err != nil {
			panic(err)
		}
		fmt.Printf("settle: node=%s epoch=%d paid_bytes=%d packets=%d amount=%d\n", g.Node, g.Epoch, paid, pkts, cost)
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
