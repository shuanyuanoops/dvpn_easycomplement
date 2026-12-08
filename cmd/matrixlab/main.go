package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/model"
	"dvpn-sim/internal/onion"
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
	fs.Parse(args)
	c, rs, err := matrix.Generate(*entry, *middle, *exit)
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
			if _, err := handshake.OpenPayload(c.Keys[2], inner); err == nil {
				replies.Add(1)
			}
		}
	}()

	tag := uint64(1)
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
