package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dvpn-sim/internal/dhtnet"
	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/linkmeter"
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
		log.Fatal("usage: matrixlab init|dkg|publish|tuple|resolve|as-share|relay|client ...")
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

// marshalReceiptFrame puts one signed receipt into a fixed-size authenticated
// frame. The receipt is JSON (~500 bytes for Ed25519 keys), comfortably inside
// the 1200-byte frame; if it ever did not fit, EncodeAuth returns an error
// instead of silently dropping the ACK. key/ctx is the reverse key of the link
// the receipt is sent on.
func marshalReceiptFrame(rec linkmeter.Receipt, size int, key []byte, ctx frame.Context) ([]byte, error) {
	b, err := linkmeter.MarshalReceipt(rec)
	if err != nil {
		return nil, err
	}
	return frame.EncodeAuth(b, size, frame.TypeReceipt, 0, 0, key, ctx)
}

// marshalQueryFrame asks the downstream receiver to retransmit receipts after
// the sender's last contiguous seq. It is a separate authenticated control
// frame, not a modification of the data frame, so the 1200-byte data path is
// unchanged. key/ctx is the forward key of the downstream link.
func marshalQueryFrame(q linkmeter.Query, size int, key []byte, ctx frame.Context) ([]byte, error) {
	b, err := linkmeter.MarshalQuery(q)
	if err != nil {
		return nil, err
	}
	return frame.EncodeAuth(b, size, frame.TypeReceiptQuery, 0, 0, key, ctx)
}

// relay is a generic forwarding node. It learns its position (0/1/2) from its
// runtime file. Position 0/1 forwards the opaque inner cell; only position 2
// (exit) opens the single-layer payload with its temporary private key.
//
// Metering is per link:
//
//	position 0 receives L0 (session/0) and signs L0 receipts for the client;
//	position 1 receives L1 (session/1) and signs L1 receipts for position 0;
//	position 2 receives L2 (session/2) and signs L2 receipts for position 1.
//
// A relay also sends on its downstream link (position p sends session/"p+1")
// and verifies each receipt against NextReceiptPub before recording it.
func relay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	file := fs.String("file", "", "relay json")
	tunMode := fs.Bool("tun", false, "exit TUN data plane")
	claimOut := fs.String("claim-out", "", "node-signed usage claim JSON output (exit position only)")
	usageSession := fs.String("usage-session", "matrix", "usage session id")
	usageEpoch := fs.Int64("usage-epoch", 1, "usage epoch")
	usageInterval := fs.Duration("usage-interval", 200*time.Millisecond, "claim refresh interval")
	session := fs.String("session", "matrix", "metering session shared by all links")
	receiptOut := fs.String("receipt-out", "", "verified per-link receipt ledger (JSONL)")
	fs.Parse(args)
	r, err := matrix.ReadRelay(*file)
	if err != nil {
		log.Fatal(err)
	}
	recvKey, err := linkmeter.KeyFromSeed(r.ReceiptPriv)
	if err != nil {
		log.Fatal(err)
	}
	receiver, err := linkmeter.NewReceiver(*session, *usageEpoch, r.Position, recvKey, r.PrevReceiptPub)
	if err != nil {
		log.Fatal(err)
	}
	var sender *linkmeter.Sender
	if !r.IsExit() {
		sender, err = linkmeter.NewSender(linkmeter.Expected{
			Session:     *session,
			Epoch:       *usageEpoch,
			LinkID:      linkmeter.LinkID(*session, r.Position+1),
			SenderPub:   r.ReceiptPub,
			ReceiverPub: r.NextReceiptPub,
		}, *receiptOut)
		if err != nil {
			log.Fatal(err)
		}
	}
	// Per-link MAC keys are derived from X25519 ECDH with the adjacent
	// participants. A relay only ever sees its own keypair and the two neighbor
	// public keys that Resolve copied out of the published matrix row.
	keys, err := deriveRelayLinkKeys(r, *session, *usageEpoch)
	if err != nil {
		log.Fatal(err)
	}
	rs := &relaySession{
		position: r.Position,
		keys:     keys,
		receiver: receiver,
		exitPriv: append([]byte(nil), r.ExitPriv...),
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
	fmt.Printf("relay pos=%d listening on %s next=%q prev=%q receipt_recv_link=%s\n",
		r.Position, r.Listen, r.Next, r.Prev, receiver.LinkID())
	sendDesc := keys.outRev.LinkID() + "/" + keys.outRev.Direction.String()
	if !r.IsExit() {
		sendDesc = keys.outFwd.LinkID() + "/" + keys.outFwd.Direction.String()
	}
	fmt.Printf("relay pos=%d frame MAC: recv=%s/%s send=%s\n",
		r.Position, keys.inFwd.LinkID(), keys.inFwd.Direction, sendDesc)
	if sender != nil {
		fmt.Printf("relay pos=%d receipt_send_link=%s receipt_out=%q\n", r.Position, sender.LinkID(), *receiptOut)
	} else {
		fmt.Printf("relay pos=%d is the exit: it signs %s receipts and has no downstream link\n",
			r.Position, receiver.LinkID())
	}

	// Only the exit position decrypts payload and can claim usage. Its claim
	// key is fresh Ed25519; the Node field is the X25519 public key derived
	// from ExitPriv, i.e. exactly the hex(ExitPub) the client signs against.
	var exitBytes, exitPackets atomic.Int64
	var claimWriter *usageWriter
	var writeClaim func() error
	var claimNode string
	if r.IsExit() && *claimOut != "" {
		claimPub, claimPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		exitKey, err := ecdh.X25519().NewPrivateKey(r.ExitPriv)
		if err != nil {
			log.Fatal(err)
		}
		claimNode = hex.EncodeToString(exitKey.PublicKey().Bytes())
		writeClaim = func() error {
			claim := usage.Claim{
				Session:    *usageSession,
				Node:       claimNode,
				Epoch:      *usageEpoch,
				Bytes:      exitBytes.Load(),
				Packets:    exitPackets.Load(),
				ReceiptPub: r.ReceiptPub,
				Pub:        claimPub,
			}
			usage.SignClaim(&claim, claimPriv)
			return writeUsageJSON(*claimOut, claim)
		}
		if err := writeClaim(); err != nil {
			log.Fatalf("usage claim: %v", err)
		}
		claimWriter = startUsageWriter(*usageInterval, writeClaim)
	}

	// Periodically ask the downstream receiver for missing receipts. This is
	// what lets a sender require a gap-free sequence even though receipts ride
	// on UDP/TLS: the receiver caches signed receipts and answers queries.
	stopQueries := make(chan struct{})
	var stopQueryOnce sync.Once
	stopQueryLoop := func() { stopQueryOnce.Do(func() { close(stopQueries) }) }
	if sender != nil {
		go func() {
			t := time.NewTicker(100 * time.Millisecond)
			defer t.Stop()
			lastLog := time.Now()
			for {
				select {
				case <-stopQueries:
					return
				case now := <-t.C:
					st := sender.Status()
					if now.Sub(lastLog) >= 500*time.Millisecond {
						fmt.Printf("relay pos=%d receipts link=%s sent=%d confirmed=%d bytes=%d packets=%d pending=%d complete=%v\n",
							r.Position, st.LinkID, st.Sent, st.Confirmed, st.Bytes, st.Packets, st.Pending, st.Complete)
						lastLog = now
					}
					if st.Complete {
						continue
					}
					out, err := marshalQueryFrame(linkmeter.Query{
						Session:  *session,
						LinkID:   sender.LinkID(),
						AfterSeq: sender.QueryAfter(),
					}, 1200, keys.fwdOut, keys.outFwd)
					if err != nil {
						log.Printf("relay pos=%d query encode: %v", r.Position, err)
						continue
					}
					send(conn, out, r.Next)
				}
			}
		}()
	}

	// One signal handler for every relay: flush the exit claim if any, log the
	// final per-link receipt state, and exit. The script SIGTERMs relays so the
	// final status is deterministic.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		stopQueryLoop()
		if claimWriter != nil {
			claimWriter.stop()
		}
		if writeClaim != nil {
			if err := writeClaim(); err != nil {
				log.Printf("usage final claim: %v", err)
			} else {
				fmt.Printf("relay pos=%d usage final claim bytes=%d packets=%d node=%s\n",
					r.Position, exitBytes.Load(), exitPackets.Load(), claimNode)
			}
		}
		if sender != nil {
			st := sender.Status()
			fmt.Printf("relay pos=%d receipts link=%s sent=%d confirmed=%d bytes=%d packets=%d pending=%d complete=%v\n",
				r.Position, st.LinkID, st.Sent, st.Confirmed, st.Bytes, st.Packets, st.Pending, st.Complete)
			if err := sender.Close(); err != nil {
				log.Printf("relay pos=%d receipt close: %v", r.Position, err)
			}
		}
		os.Exit(0)
	}()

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
				// Only an authenticated, decrypted exit frame can set this.
				cp := rs.LastClientPub()
				if cp == nil {
					continue
				}
				enc, err := handshake.Seal(cp, buf[:n])
				if err != nil {
					continue
				}
				out, err := frame.EncodeAuth(enc, 1200, frame.TypeReply, 0, 0, keys.revOut, keys.outRev)
				if err != nil {
					continue
				}
				send(conn, out, r.Prev)
			}
		}()
	}

	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		af, err := frame.DecodeAuth(buf[:n])
		if err != nil {
			continue
		}
		switch af.Type {
		case frame.TypeSingle, frame.TypeForward:
			// The MAC is verified before any relay state changes: clientAddr at
			// position 0, the receipt cache, lastClientPub and the exit usage
			// counters all move only after af.Verify succeeds.
			if r.IsExit() {
				rec, payload, cp, fresh, err := rs.acceptExitData(af)
				if err != nil {
					log.Printf("relay pos=%d drop exit data seq=%d: %v", r.Position, af.Seq, err)
					continue
				}
				if out, err := marshalReceiptFrame(rec, 1200, keys.revOut, keys.outRev); err != nil {
					log.Printf("relay pos=%d receipt encode: %v", r.Position, err)
				} else if _, err := conn.WriteToUDP(out, remote); err != nil {
					log.Printf("relay pos=%d receipt send: %v", r.Position, err)
				}
				if !fresh {
					continue
				}
				wireBytes := int64(len(af.Inner))
				// Claim and grant use the same wire-byte metric as all
				// receipts: one settled byte is one ciphertext byte that
				// traversed a link.
				exitBytes.Add(wireBytes)
				exitPackets.Add(1)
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
				out, err := frame.EncodeAuth(enc, 1200, frame.TypeReply, af.Tag, af.Seq, keys.revOut, keys.outRev)
				if err != nil {
					continue
				}
				send(conn, out, r.Prev)
				continue
			}

			rec, fresh, err := rs.acceptData(af, remote)
			if err != nil {
				log.Printf("relay pos=%d drop data seq=%d: %v", r.Position, af.Seq, err)
				continue
			}
			// The signed receipt travels back on the reverse key of the link
			// this relay just received on.
			if out, err := marshalReceiptFrame(rec, 1200, keys.revOut, keys.outRev); err != nil {
				log.Printf("relay pos=%d receipt encode: %v", r.Position, err)
			} else if _, err := conn.WriteToUDP(out, remote); err != nil {
				log.Printf("relay pos=%d receipt send: %v", r.Position, err)
			}
			if !fresh {
				// A replayed seq is answered from the immutable receipt cache
				// and is never counted, re-signed with new seq, or forwarded
				// twice.
				continue
			}
			if sender == nil || r.Next == "" {
				continue
			}
			wireBytes := int64(len(af.Inner))
			lseq, err := sender.NextSeq(wireBytes)
			if err != nil {
				log.Printf("relay pos=%d next seq: %v", r.Position, err)
				continue
			}
			// Re-MAC the opaque inner cell with the *next* link's forward key;
			// the incoming MAC is not reused across hops.
			out, err := frame.EncodeAuth(af.Inner, 1200, frame.TypeForward, af.Tag, lseq, keys.fwdOut, keys.outFwd)
			if err != nil {
				log.Printf("relay pos=%d forward encode: %v", r.Position, err)
				continue
			}
			send(conn, out, r.Next)
		case frame.TypeReply:
			if r.IsExit() {
				continue
			}
			// A reply arrives from the downstream neighbor on the reverse
			// direction of the downstream link. Re-MAC it with the reverse key
			// of the upstream link before forwarding.
			if err := rs.verifyFromNext(af); err != nil {
				continue
			}
			out, err := frame.EncodeAuth(af.Inner, 1200, af.Type, af.Tag, af.Seq, keys.revOut, keys.outRev)
			if err != nil {
				continue
			}
			if r.Position == 0 {
				if addr := rs.ClientAddr(); addr != nil {
					conn.WriteToUDP(out, addr)
				}
			} else if r.Prev != "" {
				send(conn, out, r.Prev)
			}
		case frame.TypeReceipt:
			if sender == nil {
				continue
			}
			if err := rs.verifyFromNext(af); err != nil {
				continue
			}
			rec, err := linkmeter.UnmarshalReceipt(af.Inner)
			if err != nil {
				log.Printf("relay pos=%d bad receipt: %v", r.Position, err)
				continue
			}
			if err := sender.Accept(rec); err != nil {
				log.Printf("relay pos=%d receipt rejected: %v", r.Position, err)
				continue
			}
		case frame.TypeReceiptQuery:
			// A query travels forward from the upstream sender; the response
			// is a set of receipts sent back on the reverse key.
			if err := rs.verifyFromPrev(af); err != nil {
				continue
			}
			q, err := linkmeter.UnmarshalQuery(af.Inner)
			if err != nil {
				log.Printf("relay pos=%d bad receipt query: %v", r.Position, err)
				continue
			}
			if q.Session != *session || q.LinkID != receiver.LinkID() {
				log.Printf("relay pos=%d receipt query for %q/%q, want %q/%q",
					r.Position, q.Session, q.LinkID, *session, receiver.LinkID())
				continue
			}
			for _, rec := range receiver.CachedAfter(q.AfterSeq, 256) {
				out, err := marshalReceiptFrame(rec, 1200, keys.revOut, keys.outRev)
				if err != nil {
					log.Printf("relay pos=%d retransmit encode: %v", r.Position, err)
					continue
				}
				if _, err := conn.WriteToUDP(out, remote); err != nil {
					log.Printf("relay pos=%d retransmit: %v", r.Position, err)
					break
				}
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
	session := fs.String("session", "matrix", "metering session shared by all links")
	receiptOut := fs.String("receipt-out", "", "verified L0 receipt ledger (JSONL)")
	fs.Parse(args)
	c, err := matrix.ReadClient(*file)
	if err != nil {
		log.Fatal(err)
	}
	// The client derives the two L0 keys from ECDH with position 0's published
	// X25519 public key. It never learns any other hop's key or address.
	ck, err := deriveClientLinkKeys(c, *session, *usageEpoch)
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

	// The client is the sender of L0 (session/0). It pins position 0's
	// Ed25519 receipt key from its runtime view and will not count a byte
	// until a receipt verifies under exactly that key.
	sender, err := linkmeter.NewSender(linkmeter.Expected{
		Session:     *session,
		Epoch:       *usageEpoch,
		LinkID:      linkmeter.LinkID(*session, 0),
		SenderPub:   c.ReceiptPub,
		ReceiverPub: c.EntryReceiptPub,
	}, *receiptOut)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("matrix client receipt_send_link=%s receipt_out=%q\n", sender.LinkID(), *receiptOut)
	fmt.Printf("matrix client frame MAC: send=%s/%s recv=%s/%s\n",
		ck.fwdCtx.LinkID(), ck.fwdCtx.Direction, ck.revCtx.LinkID(), ck.revCtx.Direction)

	// TLS allows one reader and one writer at a time. Queries and data frames
	// are both writes, so serialize them here rather than interleaving bytes
	// in the TLS stream.
	var writeMu sync.Mutex
	writeFrame := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteFrame(b)
	}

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
					Session:    *usageSession,
					Client:     *usageClient,
					Node:       node,
					Epoch:      *usageEpoch,
					Bytes:      usageBytes.Load(),
					Packets:    usagePackets.Load(),
					ReceiptPub: c.ReceiptPub,
					Pub:        grantPub,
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
			af, err := frame.DecodeAuth(frameBytes)
			if err != nil {
				continue
			}
			switch af.Type {
			case frame.TypeReceipt:
				// A receipt is authenticated on L0 reverse before it is parsed
				// or allowed near the sender's ledger.
				if err := af.Verify(ck.rev, ck.revCtx); err != nil {
					continue
				}
				rec, err := linkmeter.UnmarshalReceipt(af.Inner)
				if err != nil {
					log.Printf("matrix client bad receipt: %v", err)
					continue
				}
				if err := sender.Accept(rec); err != nil {
					log.Printf("matrix client receipt rejected: %v", err)
					continue
				}
			case frame.TypeReply:
				// Replies are authenticated on L0 reverse before decryption.
				if err := af.Verify(ck.rev, ck.revCtx); err != nil {
					continue
				}
				plain, err := handshake.Open(c.ClientPriv, af.Inner)
				if err != nil {
					continue
				}
				if tunDev != nil {
					tunDev.Write(plain)
				} else {
					replies.Add(1)
				}
			}
		}
	}()

	// Ask position 0 to retransmit any receipts still missing. The receiver
	// caches signed receipts, so a lost ACK is repaired without renumbering
	// and without accepting a gap as complete.
	stopQueries := make(chan struct{})
	var stopQueryOnce sync.Once
	stopQueryLoop := func() { stopQueryOnce.Do(func() { close(stopQueries) }) }
	sendQuery := func() {
		if sender.Complete() {
			return
		}
		out, err := marshalQueryFrame(linkmeter.Query{
			Session:  *session,
			LinkID:   sender.LinkID(),
			AfterSeq: sender.QueryAfter(),
		}, frameSize, ck.fwd, ck.fwdCtx)
		if err != nil {
			log.Printf("matrix client query encode: %v", err)
			return
		}
		if err := writeFrame(out); err != nil {
			log.Printf("matrix client query send: %v", err)
		}
	}
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stopQueries:
				return
			case <-t.C:
				sendQuery()
			}
		}
	}()

	var shutdownOnce sync.Once
	shutdown := func() {
		stopQueryLoop()
		if tunDev != nil {
			tunDev.Close()
		}
		// Drain receipts for every seq already allocated on L0. The timeout
		// is bounded: a genuine data-plane loss is reported, never hidden.
		deadline := time.Now().Add(2 * time.Second)
		for !sender.Complete() && time.Now().Before(deadline) {
			sendQuery()
			time.Sleep(50 * time.Millisecond)
		}
		st := sender.Status()
		fmt.Printf("matrix client receipts link=%s sent=%d confirmed=%d bytes=%d packets=%d pending=%d complete=%v\n",
			st.LinkID, st.Sent, st.Confirmed, st.Bytes, st.Packets, st.Pending, st.Complete)
		if err := sender.Close(); err != nil {
			log.Printf("matrix client receipt close: %v", err)
		}
		if finalGrant != nil {
			finalGrant()
		}
	}
	runShutdown := func() { shutdownOnce.Do(shutdown) }

	tag := uint64(1)
	if *tunMode {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		var signaled atomic.Bool
		watchDone := make(chan struct{})
		go func() {
			<-sig
			// A raw syscall.Read blocked on the TUN fd is not guaranteed to
			// return just because another goroutine closes the fd, so the
			// signal path does the receipt drain and exits itself.
			signaled.Store(true)
			runShutdown()
			close(watchDone)
			os.Exit(0)
		}()
		buf := make([]byte, c.MTU)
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
			// All three links meter the same wire ciphertext length. The
			// client allocates that exact value on L0 and counts the same
			// value in its grant; it never declares a separate metered field.
			wireBytes := int64(len(inner))
			seq, err := sender.NextSeq(wireBytes)
			if err != nil {
				log.Printf("matrix client next seq: %v", err)
				continue
			}
			out, err := frame.EncodeAuth(inner, frameSize, frame.TypeSingle, tag, seq, ck.fwd, ck.fwdCtx)
			if err != nil {
				continue
			}
			if err := writeFrame(out); err != nil {
				break
			}
			// Count the wire ciphertext only after the frame carrying it was
			// fully handed to the transport.
			usageBytes.Add(wireBytes)
			usagePackets.Add(1)
		}
		fmt.Printf("matrix client TUN done\n")
		if signaled.Load() {
			<-watchDone
			return
		}
		runShutdown()
		return
	}
	for i := 0; i < *n; i++ {
		payload := make([]byte, 64)
		binary.BigEndian.PutUint64(payload[:8], uint64(time.Now().UnixNano()))
		inner, err := seal(payload)
		if err != nil {
			log.Fatal(err)
		}
		seq, err := sender.NextSeq(int64(len(inner)))
		if err != nil {
			log.Fatal(err)
		}
		out, err := frame.EncodeAuth(inner, frameSize, frame.TypeSingle, tag, seq, ck.fwd, ck.fwdCtx)
		if err != nil {
			log.Fatal(err)
		}
		writeFrame(out)
	}
	runShutdown()
	transportName := "udp"
	if *tlsMode {
		transportName = "tls"
		if *tlsPin != "" {
			transportName = "tls+pin"
		}
	}
	fmt.Printf("matrix client: sent=%d replies=%d entry=%s transport=%s (single layer to exit; per-link receipts)\n", *n, replies.Load(), c.Entry, transportName)
}

// relayMetaRecord is the plaintext DHT record stored under "meta:<hex pub>".
// It must carry the public key itself: publish binds the metadata to the
// decrypted key by comparing Pub, so serializing only RelayMeta would leave the
// record unbound (and unusable).
func relayMetaRecord(p *setup.Participant) ([]byte, error) {
	return json.Marshal(p.Public())
}

func initParticipant(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	label := fs.String("label", "", "local label used only in local filenames")
	kind := fs.String("kind", "", "client|relay")
	ip := fs.String("ip", "", "relay address or client inner IP")
	tunIP := fs.String("tun-ip", "", "client/exit TUN CIDR")
	asName := fs.String("as", "AS0", "public relay AS label (relays only; selections require distinct AS within a path)")
	online := fs.Bool("online", true, "public relay online flag (relays only)")
	stake := fs.Uint64("stake", 1000, "public relay stake (relays only)")
	maxPaths := fs.Int("max-paths", 8, "public max concurrent paths per epoch (0 = no path capacity)")
	maxBytes := fs.Uint64("max-bytes", 0, "public max admitted wire bytes per epoch (0 = no byte capacity)")
	price := fs.Uint64("price", 0, "public opaque relay price unit (0 = free)")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap; submit under a random token")
	dkgFile := fs.String("dkg", "", "Scheme C DKG file; encrypt the submitted public key")
	out := fs.String("out", "/tmp/dvpn-matrix-dist", "output directory")
	fs.Parse(args)
	if *label == "" {
		log.Fatal("init: -label required (local only)")
	}
	if *maxPaths < 0 {
		log.Fatal("init: -max-paths must be >= 0")
	}
	p, err := setup.New(*label, *kind, *ip, *tunIP)
	if err != nil {
		log.Fatal(err)
	}
	// Relay metadata is public and plaintext. The DKG submission stays the
	// fixed 32-byte X25519 key; this metadata is published separately (local
	// pub-*.json and DHT meta:<pub>) so publish can filter without changing the
	// threshold ciphertext format.
	p.Meta = setup.RelayMeta{
		AS: *asName, Online: *online, Stake: *stake,
		MaxPaths: *maxPaths, MaxBytes: *maxBytes, Price: *price,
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
		// The receipt public key is deliberately public metadata, keyed by the
		// X25519 public key. It is NOT inside the Scheme C submission: that
		// submission is the fixed 32-byte X25519 key and must keep working.
		// This leaks the link "X25519 pub <-> Ed25519 receipt pub".
		if err := dhtPut("rcpt:"+hex.EncodeToString(p.Pub()), p.ReceiptPub(), *dhtBootstrap); err != nil {
			log.Fatalf("dht receipt pub: %v", err)
		}
		// Relay selection metadata is plaintext public metadata for the same
		// key. It necessarily links the temporary key to an AS/stake/capacity
		// fingerprint; see setup.RelayMeta.
		metaJSON, err := relayMetaRecord(p)
		if err != nil {
			log.Fatal(err)
		}
		if err := dhtPut("meta:"+hex.EncodeToString(p.Pub()), metaJSON, *dhtBootstrap); err != nil {
			log.Fatalf("dht relay meta: %v", err)
		}
		fmt.Printf("init label=%s kind=%s: submission in DHT under random token; receipt pub and relay metadata are public\n", *label, *kind)
	}
	fmt.Printf("init label=%s kind=%s pub=%x receipt_pub=%x as=%q online=%v stake=%d max_paths=%d max_bytes=%d price=%d\n",
		*label, *kind, p.Pub(), p.ReceiptPub(), p.Meta.AS, p.Meta.Online, p.Meta.Stake, p.Meta.MaxPaths, p.Meta.MaxBytes, p.Meta.Price)
}

func dkgCmd(args []string) {
	fs := flag.NewFlagSet("dkg", flag.ExitOnError)
	out := fs.String("out", "/tmp/dvpn-matrix-dist/dkg.json", "public DKG output (threshold, commitments, public key; no private shares)")
	sharesDir := fs.String("shares-dir", "", "directory for per-AS share files (default: <dir of -out>/as-shares)")
	n := fs.Int("n", threshold.NumNodes, "number of AS nodes")
	t := fs.Uint("threshold", threshold.DefaultThreshold, "decryption threshold")
	fs.Parse(args)
	if *n < 2 || *t < 2 || *t > uint(*n) {
		log.Fatalf("dkg: invalid n=%d threshold=%d", *n, *t)
	}
	d, err := threshold.RunDKG(threshold.NewSuite(), *n, uint32(*t))
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := d.SavePublic(*out); err != nil {
		log.Fatal(err)
	}
	dir := *sharesDir
	if dir == "" {
		dir = filepath.Join(filepath.Dir(*out), "as-shares")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("dkg: %d AS, threshold %d\n", *n, *t)
	fmt.Printf("dkg: public DKG -> %s (threshold/commits/public key; NO private shares)\n", *out)
	// LIMITATION: RunDKG is still an in-process DKG, so this setup command
	// briefly holds every share before splitting them into per-AS files. The
	// publish path never loads these files or any share.
	fmt.Printf("dkg: NOTE: this setup process briefly sees all shares (in-process DKG); publish does not.\n")
	for i := range d.Shares {
		sharePath := filepath.Join(dir, fmt.Sprintf("as%d-share.json", i))
		if err := d.SaveShare(sharePath, i); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("dkg: AS %d share -> %s (mode 0600; contains only this share)\n", i, sharePath)
	}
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
	dir := fs.String("dir", "/tmp/dvpn-matrix-dist", "directory with token-*.hex and pub-*.json")
	tokensArg := fs.String("tokens", "", "retired for Scheme C; submissions are discovered from token-*.hex in -dir")
	sharesArg := fs.String("shares", "", "RETIRED: the publisher never reads share files; use -dkg with -as0/-as1")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap address; publish matrix there")
	dkgFile := fs.String("dkg", "", "Scheme C public DKG file (never a share file)")
	as0 := fs.String("as0", "http://127.0.0.1:17180", "Scheme C first AS partial-decryption URL")
	as1 := fs.String("as1", "http://127.0.0.1:17181", "Scheme C second AS partial-decryption URL")
	asTimeout := fs.Duration("as-timeout", 10*time.Second, "timeout per AS HTTP request")
	publication := fs.String("publication", "", "public evidence bundle output (default: <matrix dir>/publication.json)")
	minStake := fs.Uint64("min-stake", torpath.DefaultMinStake, "minimum public relay stake for selection")
	reuseCap := fs.Int("reuse-cap", torpath.DefaultReuseCap, "max rows a relay may appear in this epoch")
	out := fs.String("out", "/tmp/dvpn-matrix-dist/matrix.json", "matrix output")
	fs.Parse(args)
	if *reuseCap <= 0 {
		log.Fatalf("publish: -reuse-cap must be positive, got %d", *reuseCap)
	}
	// The former central path read XOR share files and generated AS nodes in
	// process. Both are gone: a publisher is only a shuffle prover/combiner and
	// must take its partial decryptions from real AS HTTP endpoints.
	if *sharesArg != "" {
		log.Fatal("publish: -shares is retired; publish has no API that reads share files (use -dkg with -as0/-as1)")
	}
	if *dkgFile == "" {
		log.Fatal("publish: -dkg <public DKG> is required; central publish no longer generates AS nodes itself")
	}
	if *tokensArg != "" {
		log.Printf("publish: -tokens is retired for Scheme C; using token-*.hex in -dir")
	}
	if err := publishSchemeC(*dir, *dhtBootstrap, *dkgFile, *out, *publication, []string{*as0, *as1}, *asTimeout,
		publishOptions{MinStake: *minStake, ReuseCap: *reuseCap}); err != nil {
		log.Fatal(err)
	}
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

// lookupReceiptPub finds the public Ed25519 receipt key for a decrypted
// X25519 key. Scheme C deliberately still encrypts only the fixed 32-byte
// X25519 key; the receipt key is public metadata. It is fetched from the DHT
// key "rcpt:<hex(x25519 pub)>" or from the local pub-*.json files written by
// init. Either way it is not part of the encrypted submission.
func lookupReceiptPub(pub []byte, dir, dht string) ([]byte, error) {
	if len(pub) != 32 {
		return nil, fmt.Errorf("scheme C: decrypted key is %d bytes, want 32", len(pub))
	}
	if dht != "" {
		if b, err := dhtGet("rcpt:"+hex.EncodeToString(pub), dht); err == nil && len(b) == 32 {
			fmt.Printf("receipt pub for x25519=%x from DHT public metadata\n", pub)
			return append([]byte(nil), b...), nil
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "pub-*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var p setup.Public
		if err := json.Unmarshal(b, &p); err != nil {
			continue
		}
		if len(p.ReceiptPub) == 32 && bytes.Equal(p.Pub, pub) {
			fmt.Printf("receipt pub for x25519=%x from local public metadata %s\n", pub, filepath.Base(f))
			return append([]byte(nil), p.ReceiptPub...), nil
		}
	}
	return nil, fmt.Errorf("scheme C: no public receipt key for X25519 key %x", pub)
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
