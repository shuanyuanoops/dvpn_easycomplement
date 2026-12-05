package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"log"

	"dvpn-sim/internal/assign"
	"dvpn-sim/internal/model"
	"dvpn-sim/internal/registry"
)

func main() {
	routeBlob := flag.Bool("routeblob", false, "use route blob instead of telescope")
	threshold := flag.Int("threshold", 0, "route blob threshold (2 = 2-of-3)")
	flag.Parse()

	relays := []registry.Relay{
		{ID: "entry-0", Role: "entry", Addr: "127.0.0.1:17101", AS: "AS1"},
		{ID: "middle-0", Role: "middle", Addr: "127.0.0.1:17102", AS: "AS2"},
		{ID: "exit-0", Role: "exit", Addr: "127.0.0.1:17103", AS: "AS3"},
	}
	dir, err := assign.NewDirectory(relays)
	if err != nil {
		log.Fatal(err)
	}
	es, err := assign.NewServer(model.RoleEntry, dir.ByRole(model.RoleEntry), 1)
	if err != nil {
		log.Fatal(err)
	}
	ms, err := assign.NewServer(model.RoleMiddle, dir.ByRole(model.RoleMiddle), 2)
	if err != nil {
		log.Fatal(err)
	}
	xs, err := assign.NewServer(model.RoleExit, dir.ByRole(model.RoleExit), 3)
	if err != nil {
		log.Fatal(err)
	}
	board, err := assign.NewBoard(es, ms, xs, 16)
	if err != nil {
		log.Fatal(err)
	}
	ticket, err := board.Assign()
	if err != nil {
		log.Fatal(err)
	}
	if *routeBlob {
		keys := map[string][]byte{}
		for _, id := range []string{ticket.Entry.ID, ticket.Middle.ID, ticket.Exit.ID} {
			k := make([]byte, 32)
			if _, err := rand.Read(k); err != nil {
				log.Fatal(err)
			}
			keys[id] = k
		}
		blob, err := assign.PackRoute(ticket, keys)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("client view: entry=%s token=%s\n", ticket.Entry.ID, ticket.ClientView().Token)
		fmt.Printf("route blob: %d bytes (client cannot read middle/exit)\n", len(blob))
		seg, err := assign.OpenRoute(blob, keys[ticket.Entry.ID])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("entry segment -> next=%s\n", seg.Next)
		seg, err = assign.OpenRoute(seg.Inner, keys[ticket.Middle.ID])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("middle segment -> next=%s\n", seg.Next)
		seg, err = assign.OpenRoute(seg.Inner, keys[ticket.Exit.ID])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("exit segment -> next=%s\n", seg.Next)
		if *threshold > 0 {
			sealed, shares, err := assign.SealThreshold(blob, *threshold, 3)
			if err != nil {
				log.Fatal(err)
			}
			got, err := assign.OpenThreshold(sealed, shares[:*threshold])
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("threshold: %d-of-3 shares reopen blob=%v\n", *threshold, string(got) == string(blob))
		}
		return
	}

	tel := assign.NewTelescope(ticket)
	n, err := tel.Client.Build(tel.Entry)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("client view: entry=%s token=%s\n", tel.Client.Entry.ID, tel.Client.Token)
	fmt.Printf("telescope: learned %d hop keys (no middle/exit identities)\n", n)

	payload := []byte("hello from telescope")
	cell, err := tel.Client.Seal(payload)
	if err != nil {
		log.Fatal(err)
	}
	got, err := tel.Entry.Peel(cell)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("data: %s\n", got)
}
