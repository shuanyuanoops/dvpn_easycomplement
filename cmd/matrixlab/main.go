package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"dvpn-sim/internal/dhtnet"
	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/model"
	"dvpn-sim/internal/onion"
	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/torpath"
	"dvpn-sim/internal/tun"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: matrixlab gen|relay|client ...")
	}
	switch os.Args[1] {
	case "gen":
		gen(os.Args[2:])
	case "relay":
		relay(os.Args[2:])
	case "client":
		client(os.Args[2:])
	case "init":
		initParticipant(os.Args[2:])
	case "publish":
		publish(os.Args[2:])
	case "as-share":
		asShare(os.Args[2:])
	case "tuple":
		makeTuple(os.Args[2:])
	case "resolve":
		resolve(os.Args[2:])
	default:
		log.Fatalf("unknown mode %q", os.Args[1])
	}
}

func gen(args []string) {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	entry := fs.String("entry", "127.0.0.1:18101", "entry listen")
	middle := fs.String("middle", "127.0.0.1:18102", "middle listen")
	exit := fs.String("exit", "127.0.0.1:18103", "exit listen")
	out := fs.String("out", "/tmp/dvpn-matrix", "output directory")
	clientTUN := fs.String("client-tun", "10.99.0.2/24", "client TUN CIDR")
	exitTUN := fs.String("exit-tun", "10.99.0.1/24", "exit TUN CIDR")
	fs.Parse(args)
	c, rs, err := matrix.Generate(*entry, *middle, *exit, *clientTUN, *exitTUN)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	if err := matrix.WriteJSON(filepath.Join(*out, "client.json"), c); err != nil {
		log.Fatal(err)
	}
	for _, r := range rs {
		if err := matrix.WriteJSON(filepath.Join(*out, r.ID+".json"), r); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("wrote %s (client + 3 relays)\n", *out)
}

func relay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	file := fs.String("file", "", "relay json")
	tunMode := fs.Bool("tun", false, "exit TUN data plane")
	fs.Parse(args)
	r, err := matrix.ReadRelay(*file)
	if err != nil {
		log.Fatal(err)
	}
	addr, err := net.ResolveUDPAddr("udp", r.Listen)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Printf("relay %s %s listening on %s next=%q prev=%q\n", r.ID, r.Role, r.Listen, r.Next, r.Prev)
	var tunDev *tun.Native
	if *tunMode && r.Exit {
		var err error
		tunDev, err = tun.Open(r.TUNName)
		if err != nil {
			log.Fatal(err)
		}
		defer tunDev.Close()
		if err := tun.Configure(tunDev.Name(), r.TUNIP, r.MTU); err != nil {
			log.Fatal(err)
		}
		go func() {
			buf := make([]byte, r.MTU)
			for {
				n, err := tunDev.Read(buf)
				if err != nil {
					return
				}
				enc, err := handshake.SealPayload(r.Key, buf[:n])
				if err != nil {
					continue
				}
				out, err := frame.Encode(enc, 1200, frame.TypeReply, 1, 0)
				if err != nil {
					continue
				}
				send(conn, out, r.Prev)
			}
		}()
	}
	buf := make([]byte, 4096)
	var clientAddr *net.UDPAddr
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		inner, typ, tag, seq, err := frame.Decode(buf[:n])
		if err != nil {
			continue
		}
		switch typ {
		case frame.TypeForward:
			if r.Role == "entry" {
				clientAddr = remote
			}
			next, payload, err := onion.Peel(inner, r.Key)
			if err != nil {
				log.Printf("peel: %v", err)
				continue
			}
			if r.Exit {
				if tunDev != nil {
					pkt := payload
					if len(pkt) >= 20 && pkt[0]>>4 == 4 {
						n := int(binary.BigEndian.Uint16(pkt[2:4]))
						if n >= 20 && n <= len(pkt) {
							pkt = pkt[:n]
						}
					}
					tunDev.Write(pkt)
					_ = next
					continue
				}
				enc, err := handshake.SealPayload(r.Key, payload)
				if err != nil {
					continue
				}
				out, err := frame.Encode(enc, 1200, frame.TypeReply, tag, 0)
				if err != nil {
					continue
				}
				if r.Prev != "" {
					send(conn, out, r.Prev)
				}
				_ = next
				continue
			}
			out, err := frame.Encode(payload, 1200, frame.TypeForward, tag, seq)
			if err != nil {
				continue
			}
			send(conn, out, r.Next)
		case frame.TypeReply:
			if r.Role == "entry" {
				if clientAddr != nil {
					conn.WriteToUDP(buf[:n], clientAddr)
				}
			} else if r.Prev != "" {
				send(conn, buf[:n], r.Prev)
			}
		}
	}
}

func send(conn *net.UDPConn, b []byte, addr string) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return
	}
	conn.WriteToUDP(b, a)
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	file := fs.String("file", "", "client json")
	n := fs.Int("n", 100, "packets")
	tunMode := fs.Bool("tun", false, "TUN data plane")
	fs.Parse(args)
	c, err := matrix.ReadClient(*file)
	if err != nil {
		log.Fatal(err)
	}
	addr, err := net.ResolveUDPAddr("udp", c.Entry)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	keys := map[model.NodeID][]byte{
		"h0": c.Keys[0],
		"h1": c.Keys[1],
		"h2": c.Keys[2],
	}
	path := []model.NodeID{"h0", "h1", "h2"}
	var replies atomic.Int64
	var tunDev *tun.Native
	if *tunMode {
		var err error
		tunDev, err = tun.Open(c.TUNName)
		if err != nil {
			log.Fatal(err)
		}
		defer tunDev.Close()
		if err := tun.Configure(tunDev.Name(), c.TUNIP, c.MTU); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("matrix client TUN %s ip=%s\n", tunDev.Name(), c.TUNIP)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			nn, err := conn.Read(buf)
			if err != nil {
				return
			}
			inner, typ, _, _, err := frame.Decode(buf[:nn])
			if err != nil || typ != frame.TypeReply {
				continue
			}
			plain, err := handshake.OpenPayload(c.Keys[2], inner)
			if err != nil {
				continue
			}
			if tunDev != nil {
				tunDev.Write(plain)
			} else {
				replies.Add(1)
			}
		}
	}()

	tag := uint64(1)
	if *tunMode {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		go func() { <-sig; tunDev.Close() }()
		buf := make([]byte, c.MTU)
		var seq uint64
		for {
			nn, err := tunDev.Read(buf)
			if err != nil {
				break
			}
			if nn == 0 {
				continue
			}
			cell, err := onion.Build(path, buf[:nn], keys, 1004)
			if err != nil {
				continue
			}
			seq++
			out, err := frame.Encode(cell, 1200, frame.TypeForward, tag, seq)
			if err != nil {
				continue
			}
			if _, err := conn.Write(out); err != nil {
				break
			}
		}
		fmt.Printf("matrix client TUN done\n")
		return
	}
	for i := 0; i < *n; i++ {
		payload := make([]byte, 64)
		binary.BigEndian.PutUint64(payload[:8], uint64(time.Now().UnixNano()))
		cell, err := onion.Build(path, payload, keys, 1004)
		if err != nil {
			log.Fatal(err)
		}
		out, err := frame.Encode(cell, 1200, frame.TypeForward, tag, uint64(i+1))
		if err != nil {
			log.Fatal(err)
		}
		conn.Write(out)
	}
	time.Sleep(300 * time.Millisecond)
	fmt.Printf("matrix client: sent=%d replies=%d entry=%s (no middle/exit IDs)\n", *n, replies.Load(), c.Entry)
}

func initParticipant(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	id := fs.String("id", "", "participant id")
	role := fs.String("role", "", "client|entry|middle|exit")
	ip := fs.String("ip", "", "relay address or client inner IP")
	tunIP := fs.String("tun-ip", "", "client/exit TUN CIDR")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap; publish only the public key there")
	out := fs.String("out", "/tmp/dvpn-matrix-dist", "output directory")
	fs.Parse(args)
	p, err := setup.New(*id, *role, *ip, *tunIP)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	if err := p.Save(filepath.Join(*out, "priv-"+*id+".json")); err != nil {
		log.Fatal(err)
	}
	pub := p.Public()
	b, _ := json.MarshalIndent(pub, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "pub-"+*id+".json"), b, 0o644); err != nil {
		log.Fatal(err)
	}
	if *dhtBootstrap != "" {
		if err := dhtPut("pub:"+*id, b, *dhtBootstrap); err != nil {
			log.Fatalf("dht pub: %v", err)
		}
		fmt.Printf("init %s: pub also in DHT\n", *id)
	}
	fmt.Printf("init %s role=%s pub=%x\n", *id, *role, p.Pub())
}

func asShare(args []string) {
	fs := flag.NewFlagSet("as-share", flag.ExitOnError)
	id := fs.Int("id", 0, "AS id 0..2")
	out := fs.String("out", "", "share json output")
	fs.Parse(args)
	sh, err := torpath.NewXORShare(*id)
	if err != nil {
		log.Fatal(err)
	}
	b, _ := json.MarshalIndent(sh, "", "  ")
	if err := os.WriteFile(*out, b, 0o600); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("as-share %d -> %s\n", *id, *out)
}

func publish(args []string) {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	dir := fs.String("dir", "/tmp/dvpn-matrix-dist", "directory with pub-*.json")
	ids := fs.String("ids", "", "comma-separated participant ids; fetch pub:<id> from DHT")
	sharesArg := fs.String("shares", "", "comma-separated AS XOR share files")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap address; publish matrix there")
	out := fs.String("out", "/tmp/dvpn-matrix-dist/matrix.json", "matrix output")
	fs.Parse(args)
	var pubs []setup.Public
	if *ids != "" && *dhtBootstrap != "" {
		for _, id := range strings.Split(*ids, ",") {
			b, err := dhtGet("pub:"+id, *dhtBootstrap)
			if err != nil {
				log.Fatalf("dht pub %s: %v", id, err)
			}
			var p setup.Public
			if err := json.Unmarshal(b, &p); err != nil {
				log.Fatal(err)
			}
			pubs = append(pubs, p)
		}
	} else {
		files, _ := filepath.Glob(filepath.Join(*dir, "pub-*.json"))
		sort.Strings(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				log.Fatal(err)
			}
			var p setup.Public
			if err := json.Unmarshal(b, &p); err != nil {
				log.Fatal(err)
			}
			pubs = append(pubs, p)
		}
	}
	var m *setup.Matrix
	if *sharesArg != "" {
		var shares []torpath.XORShare
		for _, f := range strings.Split(*sharesArg, ",") {
			b, err := os.ReadFile(f)
			if err != nil {
				log.Fatal(err)
			}
			var sh torpath.XORShare
			if err := json.Unmarshal(b, &sh); err != nil {
				log.Fatal(err)
			}
			shares = append(shares, sh)
		}
		seed, err := torpath.CombineXOR(shares)
		if err != nil {
			log.Fatal(err)
		}
		m, err = setup.BuildMatrixSeeded(pubs, seed)
		if err != nil {
			log.Fatal(err)
		}
	} else {
		as, err := torpath.NewASNodes(3, 2)
		if err != nil {
			log.Fatal(err)
		}
		m, err = setup.BuildMatrixPublic(pubs, as[:2])
		if err != nil {
			log.Fatal(err)
		}
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		log.Fatal(err)
	}
	if *dhtBootstrap != "" {
		if err := dhtPut("matrix", b, *dhtBootstrap); err != nil {
			log.Fatalf("dht publish: %v", err)
		}
		fmt.Printf("publish: matrix also in DHT via %s\n", *dhtBootstrap)
	}
	fmt.Printf("publish: %d pubs -> %d rows\n", len(pubs), len(m.Rows))
}

func makeTuple(args []string) {
	fs := flag.NewFlagSet("tuple", flag.ExitOnError)
	priv := fs.String("priv", "", "private participant json")
	matrixPath := fs.String("matrix", "", "matrix json")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap address for matrix")
	out := fs.String("out", "", "tuple json output")
	fs.Parse(args)
	p, err := setup.Load(*priv)
	if err != nil {
		log.Fatal(err)
	}
	mb, err := loadMatrix(*matrixPath, *dhtBootstrap)
	if err != nil {
		log.Fatal(err)
	}
	var m setup.Matrix
	if err := json.Unmarshal(mb, &m); err != nil {
		log.Fatal(err)
	}
	tuples, err := p.BuildTuples(&m)
	if err != nil {
		log.Fatal(err)
	}
	o, _ := json.MarshalIndent(tuples, "", "  ")
	if err := os.WriteFile(*out, o, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("tuple %s: %d\n", p.ID, len(tuples))
}

func resolve(args []string) {
	fs := flag.NewFlagSet("resolve", flag.ExitOnError)
	priv := fs.String("priv", "", "private participant json")
	matrixPath := fs.String("matrix", "", "matrix json")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap address for matrix")
	tupleDir := fs.String("tuples", "", "directory with tuple-*.json")
	out := fs.String("out", "", "runtime json")
	fs.Parse(args)
	p, err := setup.Load(*priv)
	if err != nil {
		log.Fatal(err)
	}
	mb, err := loadMatrix(*matrixPath, *dhtBootstrap)
	if err != nil {
		log.Fatal(err)
	}
	var m setup.Matrix
	if err := json.Unmarshal(mb, &m); err != nil {
		log.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(*tupleDir, "tuple-*.json"))
	var tuples []setup.Tuple
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var t []setup.Tuple
		if json.Unmarshal(b, &t) == nil {
			tuples = append(tuples, t...)
		}
	}
	v, err := setup.Resolve(p, &m, tuples)
	if err != nil {
		log.Fatal(err)
	}
	outBytes, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(*out, outBytes, 0o600); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("resolve %s -> %s\n", p.ID, *out)
}

func dhtPut(key string, val []byte, bootstrap string) error {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		n, err := dhtnet.New("127.0.0.1:0", nil)
		if err != nil {
			return err
		}
		err = n.Join(bootstrap)
		if err == nil {
			err = n.PutReliable(key, val, 3)
			time.Sleep(300 * time.Millisecond)
		}
		n.Close()
		if err != nil {
			last = err
			continue
		}
		if got, err := dhtGet(key, bootstrap); err == nil && string(got) == string(val) {
			return nil
		} else if err != nil {
			last = err
		}
	}
	if last == nil {
		last = fmt.Errorf("dhtnet: put verify failed")
	}
	return last
}

func dhtGet(key, bootstrap string) ([]byte, error) {
	n, err := dhtnet.New("127.0.0.1:0", nil)
	if err != nil {
		return nil, err
	}
	defer n.Close()
	if err := n.Join(bootstrap); err != nil {
		return nil, err
	}
	return n.Get(key, 3)
}

func loadMatrix(path, bootstrap string) ([]byte, error) {
	if bootstrap != "" {
		return dhtGet("matrix", bootstrap)
	}
	return os.ReadFile(path)
}
