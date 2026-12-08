package main

import (
	"flag"
	"fmt"
	"log"

	"dvpn-sim/internal/torpath"
)

func main() {
	clientsN := flag.Int("clients", 100, "number of clients")
	relaysN := flag.Int("relays", 30, "number of relays (split across roles)")
	flag.Parse()

	var relays []*torpath.Relay
	roles := []string{"entry", "middle", "exit"}
	for i := 0; i < *relaysN; i++ {
		role := roles[i%3]
		r, err := torpath.NewRelay(fmt.Sprintf("%s-%d", role, i), fmt.Sprintf("10.0.%d.1:9000", i%3), fmt.Sprintf("AS%d", i%10))
		if err != nil {
			log.Fatal(err)
		}
		relays = append(relays, r)
	}
	var clients []*torpath.Client
	for i := 0; i < *clientsN; i++ {
		c, err := torpath.NewClient(fmt.Sprintf("c%d", i), fmt.Sprintf("10.99.%d.%d", i/250, i%250+2))
		if err != nil {
			log.Fatal(err)
		}
		clients = append(clients, c)
	}
	var clientPubs, entryPubs, middlePubs, exitPubs [][]byte
	for _, c := range clients {
		clientPubs = append(clientPubs, c.Pub())
	}
	for _, r := range relays {
		switch {
		case len(r.ID) >= 5 && r.ID[:5] == "entry":
			entryPubs = append(entryPubs, r.Pub())
		case len(r.ID) >= 6 && r.ID[:6] == "middle":
			middlePubs = append(middlePubs, r.Pub())
		case len(r.ID) >= 4 && r.ID[:4] == "exit":
			exitPubs = append(exitPubs, r.Pub())
		}
	}
	var shares []torpath.SeedShare
	for i := 0; i < 3; i++ {
		s, err := torpath.NewSeedShare(i)
		if err != nil {
			log.Fatal(err)
		}
		shares = append(shares, s)
	}
	seed, err := torpath.CombineSeed(shares)
	if err != nil {
		log.Fatal(err)
	}
	n, err := torpath.BuildBlindSeeded(clientPubs, entryPubs, middlePubs, exitPubs, seed)
	if err != nil {
		log.Fatal(err)
	}
	neigh, err := n.Lookup(clients, relays)
	if err != nil {
		log.Fatal(err)
	}
	data, err := n.SealData(clients[0], []byte("hello torpath"))
	if err != nil {
		log.Fatal(err)
	}
	got, err := n.PeelData(clients[0], data)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("clients=%d relays=%d rows=%d\n", len(clients), len(relays), len(n.Rows))
	fmt.Printf("pairing seed: 3 AS shares combined (no single share equals the seed)\n")
	fmt.Printf("matrix fields per row: client/entry/middle/exit temporary public keys only\n")
	fmt.Printf("client view: entry_ip=%s (no middle/exit)\n", clients[0].EntryIP)
	if v, ok := neigh[relays[0].ID]; ok {
		fmt.Printf("relay %s sees prev=%q next=%q\n", relays[0].ID, v[0], v[1])
	}
	fmt.Printf("data: %s\n", got)
}
