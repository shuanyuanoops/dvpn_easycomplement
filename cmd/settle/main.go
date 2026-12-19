package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"dvpn-sim/internal/usage"
)

func key() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return pub, priv
}

func main() {
	grantPath := flag.String("grant", "", "client-signed grant JSON")
	claimPath := flag.String("claim", "", "node-signed claim JSON")
	price := flag.Int64("price", 1, "price per byte")
	flag.Parse()

	if *grantPath == "" || *claimPath == "" {
		demo()
		return
	}
	var g usage.Grant
	var claims []usage.Claim
	gb, err := os.ReadFile(*grantPath)
	if err != nil {
		log.Fatal(err)
	}
	cb, err := os.ReadFile(*claimPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := json.Unmarshal(gb, &g); err != nil {
		log.Fatal(err)
	}
	if err := json.Unmarshal(cb, &claims); err != nil || len(claims) == 0 {
		var one usage.Claim
		if err := json.Unmarshal(cb, &one); err != nil {
			log.Fatal(err)
		}
		claims = []usage.Claim{one}
	}
	var c *usage.Claim
	for i := range claims {
		if claims[i].Session == g.Session && claims[i].Node == g.Node && claims[i].Epoch == g.Epoch &&
			claims[i].Link == g.Link && claims[i].Direction == g.Direction {
			c = &claims[i]
			break
		}
	}
	if c == nil {
		log.Fatal("no claim matches the grant")
	}
	paid, pkts, cost, err := usage.Settle(g, *c, *price)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("grant_max_bytes=%d claim_bytes=%d paid_bytes=%d paid_packets=%d cost=%d\n",
		g.MaxBytes, c.Bytes, paid, pkts, cost)
}

func demo() {
	_, cpriv := key()
	npub, npriv := key()
	crpub, _ := key()
	nrpub, _ := key()
	g := usage.Grant{
		Version: usage.GrantSchemaVersion, GrantVersion: 1,
		Session: "demo-session", Client: "client", BudgetSubject: "budget-demo",
		Node: "exit-0", Link: "demo-session/2", Direction: usage.DirectionForward,
		Epoch: 1, MaxBytes: 1000, MaxPackets: 10, Price: 1,
		Expiry: time.Now().Add(time.Hour).Unix(),
		Nonce:  "00112233445566778899aabbccddeeff", ReceiptPub: crpub,
	}
	usage.SignGrant(&g, cpriv)
	gh, _ := usage.GrantHash(g)
	c := usage.Claim{
		Version: usage.ClaimSchemaVersion,
		Session: g.Session, Node: g.Node, Link: g.Link, Direction: g.Direction,
		Epoch: 1, Bytes: 1500, Packets: 15, GrantHash: gh,
		ReceiptPub: nrpub, Pub: npub,
	}
	usage.SignClaim(&c, npriv)
	paid, pkts, cost, err := usage.Settle(g, c, 1)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("client grant: max_bytes=%d max_packets=%d\n", g.MaxBytes, g.MaxPackets)
	fmt.Printf("node claim:   bytes=%d packets=%d\n", c.Bytes, c.Packets)
	fmt.Printf("settled:      bytes=%d packets=%d cost=%d (capped at grant)\n", paid, pkts, cost)
}
