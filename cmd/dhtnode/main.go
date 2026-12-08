package main

import (
	"flag"
	"fmt"
	"log"
	"strings"
	"time"

	"dvpn-sim/internal/dhtnet"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:19001", "listen address")
	peers := flag.String("peers", "", "comma-separated peer addresses")
	put := flag.String("put", "", "key=value to put, then exit")
	get := flag.String("get", "", "key to get, then exit")
	join := flag.String("join", "", "bootstrap node to join")
	k := flag.Int("k", 3, "replication/lookup K")
	flag.Parse()

	var list []string
	if *peers != "" {
		list = strings.Split(*peers, ",")
	}
	n, err := dhtnet.New(*addr, list)
	if err != nil {
		log.Fatal(err)
	}
	defer n.Close()
	if *join != "" {
		if err := n.Join(*join); err != nil {
			log.Fatal(err)
		}
	}
	if *put != "" {
		kv := strings.SplitN(*put, "=", 2)
		if len(kv) != 2 {
			log.Fatal("-put must be key=value")
		}
		n.Put(kv[0], []byte(kv[1]), *k)
		time.Sleep(300 * time.Millisecond)
		fmt.Printf("put %s -> %s\n", kv[0], kv[1])
		return
	}
	if *get != "" {
		v, err := n.Get(*get, *k)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("get %s -> %s\n", *get, v)
		return
	}
	fmt.Printf("dht node %s peers=%v k=%d\n", *addr, list, *k)
	select {}
}
