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
	n, err := torpath.Build(clients, relays)
	if err != nil {
		log.Fatal(err)
	}
	neigh, err := n.Lookup()
	if err != nil {
		log.Fatal(err)
	}
	data, err := n.SealData(clients[0], []byte("hello torpath"))
	if err != nil {
		log.Fatal(err)
	}
	got, err := n.PeelData(clients[0].Row, data)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("clients=%d relays=%d rows=%d\n", len(clients), len(relays), len(n.Rows))
	fmt.Printf("matrix fields per row: client/entry/middle/exit temporary public keys only\n")
	fmt.Printf("client view: entry_ip=%s (no middle/exit)\n", clients[0].EntryIP)
	if v, ok := neigh[relays[0].ID]; ok {
		fmt.Printf("relay %s sees prev=%q next=%q\n", relays[0].ID, v[0], v[1])
	}
	fmt.Printf("data: %s\n", got)
}
