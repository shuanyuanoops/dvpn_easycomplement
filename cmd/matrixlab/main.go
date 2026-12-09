package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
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
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dvpn-sim/internal/dhtnet"
	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
	"dvpn-sim/internal/transport"
	"dvpn-sim/internal/tun"
	"dvpn-sim/internal/usage"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: matrixlab init|publish|tuple|resolve|as-share|relay|client ...")
	}
	switch os.Args[1] {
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
	case "dkg":
		dkgCmd(os.Args[2:])
	case "tuple":
		makeTuple(os.Args[2:])
	case "resolve":
		resolve(os.Args[2:])
	default:
		log.Fatalf("unknown mode %q", os.Args[1])
	}
}

// relay is a generic forwarding node. It learns its position (0/1/2) from its
// runtime file. Position 0/1 forwards the opaque inner cell; only position 2
// (exit) opens the single-layer payload with its temporary private key.
func relay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	file := fs.String("file", "", "relay json")
	tunMode := fs.Bool("tun", false, "exit TUN data plane")
	claimOut := fs.String("claim-out", "", "node-signed usage claim JSON output (exit position only)")
	usageSession := fs.String("usage-session", "matrix", "usage session id")
	usageEpoch := fs.Int64("usage-epoch", 1, "usage epoch")
	usageInterval := fs.Duration("usage-interval", 200*time.Millisecond, "claim refresh interval")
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
	fmt.Printf("relay pos=%d listening on %s next=%q prev=%q\n", r.Position, r.Listen, r.Next, r.Prev)

	// Only the exit position decrypts payload and can claim usage. Its claim
	// key is fresh Ed25519; the Node field is the X25519 public key derived
	// from ExitPriv, i.e. exactly the hex(ExitPub) the client signs against.
	var exitBytes, exitPackets atomic.Int64
	var claimWriter *usageWriter
	if r.IsExit() && *claimOut != "" {
		claimPub, claimPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		exitKey, err := ecdh.X25519().NewPrivateKey(r.ExitPriv)
		if err != nil {
			log.Fatal(err)
		}
		node := hex.EncodeToString(exitKey.PublicKey().Bytes())
		writeClaim := func() error {
			claim := usage.Claim{
				Session: *usageSession,
				Node:    node,
				Epoch:   *usageEpoch,
				Bytes:   exitBytes.Load(),
				Packets: exitPackets.Load(),
				Pub:     claimPub,
			}
			usage.SignClaim(&claim, claimPriv)
			return writeUsageJSON(*claimOut, claim)
		}
		if err := writeClaim(); err != nil {
			log.Fatalf("usage claim: %v", err)
		}
		claimWriter = startUsageWriter(*usageInterval, writeClaim)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sig
			claimWriter.stop()
			if err := writeClaim(); err != nil {
				log.Printf("usage final claim: %v", err)
			}
			fmt.Printf("relay pos=%d usage final claim bytes=%d packets=%d node=%s\n",
				r.Position, exitBytes.Load(), exitPackets.Load(), node)
			os.Exit(0)
		}()
	}

	var lastClientPub atomic.Pointer[[]byte]
	var tunDev *tun.Native
	if *tunMode && r.IsExit() {
		tunDev, err = tun.Open(r.TUNName)
		if err != nil {
			log.Fatal(err)
		}
		defer tunDev.Close()
		if err := tun.Configure(tunDev.Name(), r.TUNIP, r.MTU); err != nil {
			log.Fatal(err)
		}
		go func() {
			mtu := r.MTU
			if mtu <= 0 {
				mtu = 1500
			}
			buf := make([]byte, mtu)
			for {
				n, err := tunDev.Read(buf)
				if err != nil {
					return
				}
				if n == 0 {
					continue
				}
				cp := lastClientPub.Load()
				if cp == nil {
					continue
				}
				enc, err := handshake.Seal(*cp, buf[:n])
				if err != nil {
					continue
				}
				out, err := frame.Encode(enc, 1200, frame.TypeReply, 0, 0)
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
		case frame.TypeSingle, frame.TypeForward:
			if r.Position == 0 {
				clientAddr = remote
			}
			if r.IsExit() {
				if len(inner) < 32+handshake.Overhead {
					continue
				}
				cp := append([]byte(nil), inner[:32]...)
				payload, err := handshake.Open(r.ExitPriv, inner[32:])
				if err != nil {
					log.Printf("open: %v", err)
					continue
				}
				// Claim the decrypted plaintext, i.e. the bytes the client
				// put into the exit-bound payload (same count as the grant).
				exitBytes.Add(int64(len(payload)))
				exitPackets.Add(1)
				lastClientPub.Store(&cp)
				if tunDev != nil {
					pkt := payload
					if len(pkt) >= 20 && pkt[0]>>4 == 4 {
						n := int(binary.BigEndian.Uint16(pkt[2:4]))
						if n >= 20 && n <= len(pkt) {
							pkt = pkt[:n]
						}
					}
					tunDev.Write(pkt)
					continue
				}
				// No exit TUN: echo the plaintext so the non-TUN client mode
				// can still exercise the same single-layer path.
				enc, err := handshake.Seal(cp, payload)
				if err != nil {
					continue
				}
				out, err := frame.Encode(enc, 1200, frame.TypeReply, tag, seq)
				if err != nil {
					continue
				}
				send(conn, out, r.Prev)
				continue
			}
			if r.Next == "" {
				continue
			}
			out, err := frame.Encode(inner, 1200, frame.TypeForward, tag, seq)
			if err != nil {
				continue
			}
			send(conn, out, r.Next)
		case frame.TypeReply:
			if r.IsExit() {
				continue
			}
			if r.Position == 0 {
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

// writeUsageJSON replaces path atomically (temp file + rename) so a reader can
// never observe a half-written signed grant/claim while a periodic writer runs.
func writeUsageJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// usageWriter refreshes a signed usage record every interval until stop. A
// SIGKILL therefore leaves the most recently written record on disk.
type usageWriter struct {
	interval time.Duration
	write    func() error
	done     chan struct{}
	stopped  chan struct{}
	once     sync.Once
}

func startUsageWriter(interval time.Duration, write func() error) *usageWriter {
	if interval <= 0 {
		interval = 200 * time.Millisecond
	}
	w := &usageWriter{
		interval: interval,
		write:    write,
		done:     make(chan struct{}),
		stopped:  make(chan struct{}),
	}
	go func() {
		defer close(w.stopped)
		t := time.NewTicker(w.interval)
		defer t.Stop()
		for {
			select {
			case <-w.done:
				return
			case <-t.C:
				if err := w.write(); err != nil {
					log.Printf("usage periodic write: %v", err)
				}
			}
		}
	}()
	return w
}

// stop halts the periodic writer and waits for it, so the caller can write one
// final record without racing the ticker.
func (w *usageWriter) stop() {
	w.once.Do(func() { close(w.done) })
	<-w.stopped
}

// usageEd25519 derives the client's usage signing key. An explicit key is
// optional; otherwise a fresh key is generated at startup.
func usageEd25519(hexKey string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	hexKey = strings.TrimSpace(hexKey)
	if hexKey == "" {
		return ed25519.GenerateKey(rand.Reader)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(hexKey, "0x"))
	if err != nil {
		return nil, nil, fmt.Errorf("usage key: %w", err)
	}
	var priv ed25519.PrivateKey
	switch len(raw) {
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(raw)
	case ed25519.PrivateKeySize:
		priv = ed25519.PrivateKey(raw)
	default:
		return nil, nil, fmt.Errorf("usage key: want %d-byte seed or %d-byte private key, got %d bytes",
			ed25519.SeedSize, ed25519.PrivateKeySize, len(raw))
	}
	return priv.Public().(ed25519.PublicKey), priv, nil
}

// dialGateway connects to the TLS gateway. When pinHex is non-empty the leaf
// SHA-256 pin is authoritative: insecure is ignored, an invalid pin string is
// an error, and a pin mismatch fails the dial.
func dialGateway(addr, serverName string, insecure bool, pinHex string, frameSize int, echConfig []byte) (transport.FrameConn, error) {
	if pinHex == "" {
		return transport.DialTLSECH(addr, serverName, insecure, frameSize, echConfig)
	}
	pin, err := transport.ParsePin(pinHex)
	if err != nil {
		return nil, err
	}
	return transport.DialTLSECHOpts(addr, transport.TLSOptions{
		ServerName: serverName,
		FrameSize:  frameSize,
		ECHConfig:  echConfig,
		PinSHA256:  pin[:],
	})
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	file := fs.String("file", "", "client json")
	n := fs.Int("n", 100, "packets")
	tunMode := fs.Bool("tun", false, "TUN data plane")
	tlsMode := fs.Bool("tls", false, "connect to the entry through a TLS 1.3 gateway")
	tlsGate := fs.String("tls-gate", "127.0.0.1:17443", "TLS gateway address")
	tlsName := fs.String("tls-name", "dvpn.local", "TLS server name")
	tlsInsecure := fs.Bool("tls-insecure", true, "skip TLS certificate verification (demo)")
	tlsPin := fs.String("tls-pin", "", "verify gateway leaf SHA-256 pin (hex); takes precedence over -tls-insecure")
	echConfigPath := fs.String("ech-config", "", "ECHConfigList file for TLS ECH")
	usageOut := fs.String("usage-out", "", "client-signed usage grant JSON output (TUN mode)")
	usageSession := fs.String("usage-session", "matrix", "usage session id")
	usageEpoch := fs.Int64("usage-epoch", 1, "usage epoch")
	usageClient := fs.String("usage-client", "client", "client label in grants")
	usageInterval := fs.Duration("usage-interval", 200*time.Millisecond, "grant refresh interval")
	usageKeyHex := fs.String("usage-key", "", "optional Ed25519 usage private key (hex seed or private key)")
	fs.Parse(args)
	c, err := matrix.ReadClient(*file)
	if err != nil {
		log.Fatal(err)
	}

	// One fixed frame size on both transports. UDP keeps datagram
	// boundaries; TLS uses io.ReadFull over the stream.
	const frameSize = 1200
	var conn transport.FrameConn
	if *tlsMode {
		var echConfig []byte
		if *echConfigPath != "" {
			echConfig, err = os.ReadFile(*echConfigPath)
			if err != nil {
				log.Fatalf("ech config: %v", err)
			}
		}
		conn, err = dialGateway(*tlsGate, *tlsName, *tlsInsecure, *tlsPin, frameSize, echConfig)
	} else {
		if *tlsPin != "" {
			log.Printf("matrixlab: -tls-pin ignored without -tls")
		}
		conn, err = transport.DialUDP(c.Entry, frameSize)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	clientKey, err := ecdh.X25519().NewPrivateKey(c.ClientPriv)
	if err != nil {
		log.Fatal(err)
	}
	clientPub := clientKey.PublicKey().Bytes()
	// One sealing layer to the exit temporary public key. The client's
	// temporary public key travels with it so the exit can seal replies.
	seal := func(payload []byte) ([]byte, error) {
		sealed, err := handshake.Seal(c.ExitPub, payload)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 0, len(clientPub)+len(sealed))
		out = append(out, clientPub...)
		out = append(out, sealed...)
		return out, nil
	}

	var replies atomic.Int64
	var tunDev *tun.Native
	var usageBytes, usagePackets atomic.Int64
	var finalGrant func()
	if *tunMode {
		tunDev, err = tun.Open(c.TUNName)
		if err != nil {
			log.Fatal(err)
		}
		defer tunDev.Close()
		if err := tun.Configure(tunDev.Name(), c.TUNIP, c.MTU); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("matrix client TUN %s ip=%s (single layer to exit)\n", tunDev.Name(), c.TUNIP)
		if *usageOut != "" {
			grantPub, grantPriv, err := usageEd25519(*usageKeyHex)
			if err != nil {
				log.Fatal(err)
			}
			// The grant names the exit by the same hex string the exit
			// derives from its X25519 private key.
			node := hex.EncodeToString(c.ExitPub)
			writeGrant := func() error {
				grant := usage.Grant{
					Session: *usageSession,
					Client:  *usageClient,
					Node:    node,
					Epoch:   *usageEpoch,
					Bytes:   usageBytes.Load(),
					Packets: usagePackets.Load(),
					Pub:     grantPub,
				}
				usage.SignGrant(&grant, grantPriv)
				return writeUsageJSON(*usageOut, grant)
			}
			// Write immediately: even an early SIGKILL leaves a grant file.
			if err := writeGrant(); err != nil {
				log.Fatalf("usage grant: %v", err)
			}
			w := startUsageWriter(*usageInterval, writeGrant)
			var once sync.Once
			finalGrant = func() {
				once.Do(func() {
					w.stop()
					if err := writeGrant(); err != nil {
						log.Printf("usage final grant: %v", err)
					}
					fmt.Printf("matrix client usage final grant bytes=%d packets=%d node=%s\n",
						usageBytes.Load(), usagePackets.Load(), node)
				})
			}
			// Normal TUN-loop exit (transport error or signal) flushes it.
			defer finalGrant()
		}
	}
	go func() {
		for {
			frameBytes, err := conn.ReadFrame()
			if err != nil {
				return
			}
			inner, typ, _, _, err := frame.Decode(frameBytes)
			if err != nil || typ != frame.TypeReply {
				continue
			}
			plain, err := handshake.Open(c.ClientPriv, inner)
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
		go func() {
			<-sig
			// A raw syscall.Read blocked on the TUN fd is not guaranteed to
			// return just because another goroutine closes the fd, so flush
			// the final grant here and exit.
			tunDev.Close()
			if finalGrant != nil {
				finalGrant()
			}
			os.Exit(0)
		}()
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
			inner, err := seal(buf[:nn])
			if err != nil {
				continue
			}
			seq++
			out, err := frame.Encode(inner, frameSize, frame.TypeSingle, tag, seq)
			if err != nil {
				continue
			}
			if err := conn.WriteFrame(out); err != nil {
				break
			}
			// Count payload read from the client TUN only after the frame
			// carrying it was fully handed to the transport.
			usageBytes.Add(int64(nn))
			usagePackets.Add(1)
		}
		fmt.Printf("matrix client TUN done\n")
		return
	}
	for i := 0; i < *n; i++ {
		payload := make([]byte, 64)
		binary.BigEndian.PutUint64(payload[:8], uint64(time.Now().UnixNano()))
		inner, err := seal(payload)
		if err != nil {
			log.Fatal(err)
		}
		out, err := frame.Encode(inner, frameSize, frame.TypeSingle, tag, uint64(i+1))
		if err != nil {
			log.Fatal(err)
		}
		conn.WriteFrame(out)
	}
	time.Sleep(300 * time.Millisecond)
	transportName := "udp"
	if *tlsMode {
		transportName = "tls"
		if *tlsPin != "" {
			transportName = "tls+pin"
		}
	}
	fmt.Printf("matrix client: sent=%d replies=%d entry=%s transport=%s (single layer to exit; no hop IDs)\n", *n, replies.Load(), c.Entry, transportName)
}

func initParticipant(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	label := fs.String("label", "", "local label used only in local filenames")
	kind := fs.String("kind", "", "client|relay")
	ip := fs.String("ip", "", "relay address or client inner IP")
	tunIP := fs.String("tun-ip", "", "client/exit TUN CIDR")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap; submit under a random token")
	dkgFile := fs.String("dkg", "", "Scheme C DKG file; encrypt the submitted public key")
	out := fs.String("out", "/tmp/dvpn-matrix-dist", "output directory")
	fs.Parse(args)
	if *label == "" {
		log.Fatal("init: -label required (local only)")
	}
	p, err := setup.New(*label, *kind, *ip, *tunIP)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	if err := p.Save(filepath.Join(*out, "priv-"+*label+".json")); err != nil {
		log.Fatal(err)
	}
	pub := p.Public()
	b, _ := json.MarshalIndent(pub, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "pub-"+*label+".json"), b, 0o644); err != nil {
		log.Fatal(err)
	}
	if *dhtBootstrap != "" {
		token := make([]byte, 32)
		if _, err := rand.Read(token); err != nil {
			log.Fatal(err)
		}
		tok := hex.EncodeToString(token)
		prefix := "sub:"
		class := "p"
		if *dkgFile != "" {
			d, err := threshold.LoadDKG(*dkgFile, threshold.NewSuite())
			if err != nil {
				log.Fatal(err)
			}
			sub, err := threshold.EncryptSubmission(threshold.NewSuite(), d.PublicKey, p.Pub())
			if err != nil {
				log.Fatal(err)
			}
			raw, err := sub.MarshalBinary()
			if err != nil {
				log.Fatal(err)
			}
			b = raw
			if *kind == "client" {
				prefix, class = "subc:", "c"
			} else {
				prefix, class = "subr:", "r"
			}
		}
		tokenFile := filepath.Join(*out, "token-"+class+"-"+tok[:16]+".hex")
		if err := os.WriteFile(tokenFile, []byte(tok), 0o644); err != nil {
			log.Fatal(err)
		}
		if err := dhtPut(prefix+tok, b, *dhtBootstrap); err != nil {
			log.Fatalf("dht sub: %v", err)
		}
		fmt.Printf("init label=%s kind=%s: submission in DHT under random token\n", *label, *kind)
	}
	fmt.Printf("init label=%s kind=%s pub=%x\n", *label, *kind, p.Pub())
}

func dkgCmd(args []string) {
	fs := flag.NewFlagSet("dkg", flag.ExitOnError)
	out := fs.String("out", "/tmp/dvpn-matrix-dist/dkg.json", "DKG output")
	fs.Parse(args)
	d, err := threshold.RunDKG(threshold.NewSuite(), 3, 2)
	if err != nil {
		log.Fatal(err)
	}
	if err := d.Save(*out); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("dkg: 3 AS, threshold 2 -> %s\n", *out)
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
	dir := fs.String("dir", "/tmp/dvpn-matrix-dist", "directory with pub-*.json or token-*.hex")
	tokensArg := fs.String("tokens", "", "comma-separated anonymous submission tokens; empty = auto-discover token-*.hex in -dir")
	sharesArg := fs.String("shares", "", "comma-separated AS XOR share files")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap address; publish matrix there")
	dkgFile := fs.String("dkg", "", "Scheme C DKG file")
	out := fs.String("out", "/tmp/dvpn-matrix-dist/matrix.json", "matrix output")
	fs.Parse(args)
	if *dkgFile != "" {
		if err := publishSchemeC(*dir, *dhtBootstrap, *dkgFile, *out); err != nil {
			log.Fatal(err)
		}
		return
	}

	tokens := splitCSV(*tokensArg)
	if len(tokens) == 0 && *dhtBootstrap != "" {
		files, _ := filepath.Glob(filepath.Join(*dir, "token-*.hex"))
		sort.Strings(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			if tok := strings.TrimSpace(string(b)); tok != "" {
				tokens = append(tokens, tok)
			}
		}
	}

	var pubs []setup.Public
	if len(tokens) > 0 {
		if *dhtBootstrap == "" {
			log.Fatal("publish: -tokens requires -dht")
		}
		for _, tok := range tokens {
			b, err := dhtGet("sub:"+tok, *dhtBootstrap)
			if err != nil {
				log.Fatalf("dht sub: %v", err)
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
	fmt.Printf("publish: %d submissions -> %d rows\n", len(pubs), len(m.Rows))
}

func splitCSV(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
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
	fmt.Printf("tuple %s: %d\n", p.Label, len(tuples))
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
	fmt.Printf("resolve %s -> %s\n", p.Label, *out)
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

func publishSchemeC(dir, dht, dkgFile, out string) error {
	suite := threshold.NewSuite()
	d, err := threshold.LoadDKG(dkgFile, suite)
	if err != nil {
		return err
	}
	readBatch := func(prefix, tag string) ([]*threshold.Submission, []byte, error) {
		files, _ := filepath.Glob(filepath.Join(dir, "token-"+tag+"-*.hex"))
		sort.Strings(files)
		var subs []*threshold.Submission
		for _, f := range files {
			tb, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			tok := strings.TrimSpace(string(tb))
			raw, err := dhtGet(prefix+tok, dht)
			if err != nil {
				return nil, nil, err
			}
			sub, err := threshold.UnmarshalSubmission(suite, raw)
			if err != nil {
				return nil, nil, err
			}
			subs = append(subs, sub)
		}
		if len(subs) == 0 {
			return nil, nil, fmt.Errorf("scheme C: no %s submissions", tag)
		}
		var proof []byte
		if len(subs) >= 2 {
			res, err := threshold.ShuffleSubmissions(suite, d.PublicKey, subs, nil)
			if err != nil {
				return nil, nil, err
			}
			if err := threshold.VerifyShuffle(suite, d.PublicKey, subs, res); err != nil {
				return nil, nil, fmt.Errorf("scheme C: shuffle verify: %w", err)
			}
			subs, proof = res.Submissions, res.Proof
		}
		return subs, proof, nil
	}
	clientSubs, cproof, err := readBatch("subc:", "c")
	if err != nil {
		return err
	}
	relaySubs, rproof, err := readBatch("subr:", "r")
	if err != nil {
		return err
	}
	decrypt := func(subs []*threshold.Submission, client bool) ([]setup.Public, error) {
		var out []setup.Public
		for _, sub := range subs {
			var shares []*threshold.SubmissionShare
			for i := 0; i < 2; i++ {
				sh, err := threshold.PartialDecryptSubmission(suite, d.Shares[i], sub)
				if err != nil {
					return nil, err
				}
				shares = append(shares, sh)
			}
			pub, err := threshold.CombineSubmissionShares(suite, sub, shares, 2)
			if err != nil {
				return nil, err
			}
			out = append(out, setup.Public{Pub: pub, Client: client})
		}
		return out, nil
	}
	clients, err := decrypt(clientSubs, true)
	if err != nil {
		return err
	}
	relays, err := decrypt(relaySubs, false)
	if err != nil {
		return err
	}
	pubs := append(clients, relays...)
	var seed [32]byte
	h := sha256.New()
	kb, _ := d.PublicKey.MarshalBinary()
	h.Write(kb)
	h.Write(cproof)
	h.Write(rproof)
	copy(seed[:], h.Sum(nil))
	m, err := setup.BuildMatrixSeeded(pubs, seed)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return err
	}
	if dht != "" {
		if err := dhtPut("matrix", b, dht); err != nil {
			return err
		}
	}
	proofDoc := map[string]string{
		"client": base64.StdEncoding.EncodeToString(cproof),
		"relay":  base64.StdEncoding.EncodeToString(rproof),
	}
	pb, _ := json.MarshalIndent(proofDoc, "", "  ")
	_ = os.WriteFile(filepath.Join(filepath.Dir(out), "shuffle-proofs.json"), pb, 0o644)
	fmt.Printf("scheme C publish: %d clients + %d relays -> %d rows; shuffle proofs verified\n", len(clients), len(relays), len(m.Rows))
	return nil
}
