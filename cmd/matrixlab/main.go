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
	"dvpn-sim/internal/exitmeter"
	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/padding"
	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
	"dvpn-sim/internal/transport"
	"dvpn-sim/internal/tun"
	"dvpn-sim/internal/usage"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: matrixlab init|dkg|publish|tuple|resolve|as-share|evidence-manifest|relay|client ...")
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
	case "evidence-manifest":
		evidenceManifest(os.Args[2:])
	default:
		log.Fatalf("unknown mode %q", os.Args[1])
	}
}

// marshalBatchReceiptFrame puts one dual-signed BatchReceipt into a fixed-size
// authenticated frame. key/ctx is the opposite-direction key of the link the
// receipt is sent on.
func marshalBatchReceiptFrame(b linkmeter.BatchReceipt, size int, key []byte, ctx frame.Context) ([]byte, error) {
	raw, err := linkmeter.MarshalBatchReceipt(b)
	if err != nil {
		return nil, err
	}
	return frame.EncodeAuth(raw, size, frame.TypeReceipt, 0, 0, key, ctx)
}

// marshalBatchQueryFrame asks the downstream receiver to retransmit closed
// batches after AfterBatchID. It is a separate authenticated control frame.
func marshalBatchQueryFrame(q linkmeter.BatchQuery, size int, key []byte, ctx frame.Context) ([]byte, error) {
	raw, err := linkmeter.MarshalBatchQuery(q)
	if err != nil {
		return nil, err
	}
	return frame.EncodeAuth(raw, size, frame.TypeReceiptQuery, 0, 0, key, ctx)
}

// newMeterSession creates and activates the one logical flow/session used by
// this process. The MVP uses one flow per session (the data plane still has one
// circuit per process); the metering layer keeps flow and session in every
// batch, so a future multi-flow process cannot mix them accidentally.
func newMeterSession(session, flow string, epoch int64) (*linkmeter.Session, string, error) {
	if flow == "" {
		flow = session
	}
	f, err := linkmeter.NewFlow(flow, "")
	if err != nil {
		return nil, "", err
	}
	s, err := f.NewSession(session, epoch)
	if err != nil {
		return nil, "", err
	}
	if err := s.Activate(); err != nil {
		return nil, "", err
	}
	return s, flow, nil
}

// batchConfig builds the close thresholds from CLI flags.
func batchConfig(frames int, interval time.Duration) linkmeter.BatchConfig {
	return linkmeter.BatchConfig{MaxBatchFrames: frames, MaxBatchInterval: interval}
}

func formatSenderStatus(prefix string, st linkmeter.Status) string {
	return fmt.Sprintf("%s receipts link=%s sent=%d confirmed=%d bytes=%d packets=%d pending=%d complete=%v batches=%d",
		prefix, st.LinkID, st.Sent, st.Confirmed, st.Bytes, st.Packets, st.Pending, st.Complete, st.Batches)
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
	exitMeterOut := fs.String("exit-meter-out", "", "signed per-session/flow exit meter JSON (exit position only)")
	authorizedBytes := fs.Uint64("authorized-bytes", 0, "explicit forward byte authorization reported by the exit (0 = not available at the exit)")
	session := fs.String("session", "matrix", "metering session shared by all links")
	flow := fs.String("flow", "", "logical flow id (default: same as session)")
	receiptOut := fs.String("receipt-out", "", "verified forward batch ledger for the out link (JSONL)")
	receiptOutRev := fs.String("receipt-out-rev", "", "verified reverse batch ledger for the in link (JSONL)")
	batchFrames := fs.Int("batch-frames", linkmeter.MaxBatchFrames, "close a batch after this many accepted frames")
	batchInterval := fs.Duration("batch-interval", linkmeter.DefaultMaxBatchInterval, "close a low-traffic batch after this interval")
	padFlags := addPaddingFlags(fs)
	fs.Parse(args)
	padPolicy, err := padFlags.buildPolicy()
	if err != nil {
		log.Fatalf("relay padding: %v", err)
	}
	r, err := matrix.ReadRelay(*file)
	if err != nil {
		log.Fatal(err)
	}
	recvKey, err := linkmeter.KeyFromSeed(r.ReceiptPriv)
	if err != nil {
		log.Fatal(err)
	}
	sessObj, flowID, err := newMeterSession(*session, *flow, *usageEpoch)
	if err != nil {
		log.Fatal(err)
	}
	cfg := batchConfig(*batchFrames, *batchInterval)

	// in link: forward receiver + reverse sender.
	inFwdRecv, err := linkmeter.NewReceiver(linkmeter.LinkSpec{
		Session: *session, FlowID: flowID, Epoch: *usageEpoch,
		Position: r.Position, Direction: linkmeter.Forward,
	}, recvKey, r.PrevReceiptPub, sessObj, cfg)
	if err != nil {
		log.Fatal(err)
	}
	inRevSend, err := linkmeter.NewSender(linkmeter.Expected{
		Link: linkmeter.LinkSpec{
			Session: *session, FlowID: flowID, Epoch: *usageEpoch,
			Position: r.Position, Direction: linkmeter.Reverse,
		},
		SenderPub: r.ReceiptPub, ReceiverPub: r.PrevReceiptPub,
	}, recvKey, sessObj, *receiptOutRev, cfg)
	if err != nil {
		log.Fatal(err)
	}
	// out link: forward sender + reverse receiver (absent at the exit).
	var outFwdSend *linkmeter.Sender
	var outRevRecv *linkmeter.Receiver
	if !r.IsExit() {
		outFwdSend, err = linkmeter.NewSender(linkmeter.Expected{
			Link: linkmeter.LinkSpec{
				Session: *session, FlowID: flowID, Epoch: *usageEpoch,
				Position: r.Position + 1, Direction: linkmeter.Forward,
			},
			SenderPub: r.ReceiptPub, ReceiverPub: r.NextReceiptPub,
		}, recvKey, sessObj, *receiptOut, cfg)
		if err != nil {
			log.Fatal(err)
		}
		outRevRecv, err = linkmeter.NewReceiver(linkmeter.LinkSpec{
			Session: *session, FlowID: flowID, Epoch: *usageEpoch,
			Position: r.Position + 1, Direction: linkmeter.Reverse,
		}, recvKey, r.NextReceiptPub, sessObj, cfg)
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
	rs := newRelaySession()
	rs.position = r.Position
	rs.pad = padPolicy
	rs.keys = keys
	rs.exitPriv = append([]byte(nil), r.ExitPriv...)
	rs.prev = r.Prev
	rs.next = r.Next
	rs.inFwdRecv = inFwdRecv
	rs.inRevSend = inRevSend
	rs.outFwdSend = outFwdSend
	rs.outRevRecv = outRevRecv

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
	fmt.Printf("relay pos=%d meters: recv_forward=%s send_reverse=%s\n",
		r.Position, inFwdRecv.LinkID(), inRevSend.LinkID())
	if outFwdSend != nil {
		fmt.Printf("relay pos=%d meters: send_forward=%s recv_reverse=%s\n",
			r.Position, outFwdSend.LinkID(), outRevRecv.LinkID())
	} else {
		fmt.Printf("relay pos=%d is the exit: no downstream link; reverse batch ledger=%q\n",
			r.Position, *receiptOutRev)
	}
	fmt.Printf("relay pos=%d batch config: max_frames=%d max_interval=%s flow=%s\n",
		r.Position, cfg.Normalized().MaxBatchFrames, cfg.Normalized().MaxBatchInterval, flowID)

	sendBatches := func(remote *net.UDPAddr, batches []linkmeter.BatchReceipt, key []byte, ctx frame.Context) {
		if remote == nil {
			return
		}
		for _, b := range batches {
			out, err := marshalBatchReceiptFrame(b, sessionControlFrameSize, key, ctx)
			if err != nil {
				log.Printf("relay pos=%d batch receipt encode: %v", r.Position, err)
				continue
			}
			if _, err := conn.WriteToUDP(out, remote); err != nil {
				log.Printf("relay pos=%d batch receipt send: %v", r.Position, err)
			} else {
				rs.stats.recordControl(true, len(out))
			}
		}
	}
	flushReceiver := func(recv *linkmeter.Receiver, key []byte, ctx frame.Context) {
		if recv == nil {
			return
		}
		peer := rs.peer(recv)
		if peer == nil {
			return
		}
		sendBatches(peer, recv.Flush(time.Now()), key, ctx)
	}
	flushAll := func() {
		flushReceiver(inFwdRecv, keys.revOut, keys.outRev)
		if outRevRecv != nil {
			flushReceiver(outRevRecv, keys.fwdOut, keys.outFwd)
		}
	}
	sendQueries := func() {
		if outFwdSend != nil && !outFwdSend.Complete() {
			q := linkmeter.BatchQuery{
				Session: *session, FlowID: flowID, Epoch: *usageEpoch,
				LinkID: outFwdSend.LinkID(), Direction: linkmeter.Forward,
				AfterBatchID: outFwdSend.QueryAfter(),
			}
			out, err := marshalBatchQueryFrame(q, sessionControlFrameSize, keys.fwdOut, keys.outFwd)
			if err != nil {
				log.Printf("relay pos=%d forward query encode: %v", r.Position, err)
			} else {
				send(conn, out, r.Next)
				rs.stats.recordControl(true, len(out))
			}
		}
		if inRevSend != nil && !inRevSend.Complete() {
			q := linkmeter.BatchQuery{
				Session: *session, FlowID: flowID, Epoch: *usageEpoch,
				LinkID: inRevSend.LinkID(), Direction: linkmeter.Reverse,
				AfterBatchID: inRevSend.QueryAfter(),
			}
			out, err := marshalBatchQueryFrame(q, sessionControlFrameSize, keys.revOut, keys.outRev)
			if err != nil {
				log.Printf("relay pos=%d reverse query encode: %v", r.Position, err)
			} else if r.Position == 0 {
				if a := rs.ClientAddr(); a != nil {
					if _, err := conn.WriteToUDP(out, a); err != nil {
						log.Printf("relay pos=%d reverse query send: %v", r.Position, err)
					} else {
						rs.stats.recordControl(true, len(out))
					}
				}
			} else {
				send(conn, out, r.Prev)
				rs.stats.recordControl(true, len(out))
			}
		}
	}
	logSenders := func() {
		if outFwdSend != nil {
			fmt.Println(formatSenderStatus(fmt.Sprintf("relay pos=%d", r.Position), outFwdSend.Status()))
		}
		fmt.Println(formatSenderStatus(fmt.Sprintf("relay pos=%d", r.Position), inRevSend.Status()))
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

	// The exit owns a second, independent measurement body: per session/flow
	// plaintext IP counters and local TUN send/receive results. It is never
	// added to L1 WireBytes and never used as a settlement amount here.
	var exitMeter *exitmeter.Meter
	var exitMeterWriter *usageWriter
	var writeExitMeter func() error
	if r.IsExit() {
		exitMeter, err = exitmeter.NewMeter(*session, flowID, *usageEpoch, *authorizedBytes)
		if err != nil {
			log.Fatal(err)
		}
		if *exitMeterOut != "" {
			writeExitMeter = func() error {
				rec := exitMeter.Record()
				if err := rec.Sign(recvKey.Priv); err != nil {
					return err
				}
				return writeUsageJSON(*exitMeterOut, rec)
			}
			if err := writeExitMeter(); err != nil {
				log.Fatalf("exit meter: %v", err)
			}
			exitMeterWriter = startUsageWriter(*usageInterval, writeExitMeter)
			fmt.Printf("relay pos=%d exit meter out=%q (independent of L1 WireBytes)\n",
				r.Position, *exitMeterOut)
		}
	}

	// The flush ticker closes low-traffic batches; the query ticker repairs
	// lost batch receipts. Both directions are handled independently.
	stopTickers := make(chan struct{})
	var stopTickersOnce sync.Once
	stopTickerLoop := func() { stopTickersOnce.Do(func() { close(stopTickers) }) }
	go func() {
		flushT := time.NewTicker(25 * time.Millisecond)
		queryT := time.NewTicker(100 * time.Millisecond)
		defer flushT.Stop()
		defer queryT.Stop()
		lastLog := time.Now()
		for {
			select {
			case <-stopTickers:
				return
			case <-flushT.C:
				flushAll()
			case now := <-queryT.C:
				sendQueries()
				if now.Sub(lastLog) >= 500*time.Millisecond {
					logSenders()
					lastLog = now
				}
			}
		}
	}()

	// One signal handler for every relay: flush both directions, close the
	// ledgers, write the exit claim if any, and exit. The script SIGTERMs relays
	// so the final state is deterministic.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		stopTickerLoop()
		flushAll()
		if claimWriter != nil {
			claimWriter.stop()
		}
		if exitMeterWriter != nil {
			exitMeterWriter.stop()
		}
		if writeClaim != nil {
			if err := writeClaim(); err != nil {
				log.Printf("usage final claim: %v", err)
			} else {
				fmt.Printf("relay pos=%d usage final claim bytes=%d packets=%d node=%s\n",
					r.Position, exitBytes.Load(), exitPackets.Load(), claimNode)
			}
		}
		if exitMeter != nil {
			_ = exitMeter.Close("relay shutdown")
			if writeExitMeter != nil {
				if err := writeExitMeter(); err != nil {
					log.Printf("exit meter final write: %v", err)
				}
			}
			c := exitMeter.Counters()
			fmt.Printf("relay pos=%d exit meter accepted_ip_forward=%d accepted_ip_reverse=%d egress=%d ingress=%d units=%s\n",
				r.Position, c.AcceptedIPForward, c.AcceptedIPReverse, c.EgressBytes, c.IngressBytes,
				exitmeter.UnitIPBytes+"/"+exitmeter.UnitEgress+"/"+exitmeter.UnitIngress)
		}
		logSenders()
		for _, line := range rs.stats.lines(fmt.Sprintf("relay pos=%d", r.Position)) {
			fmt.Println(line)
		}
		fmt.Println(paddingPolicyLine(fmt.Sprintf("relay pos=%d", r.Position), rs.pad))
		if r.IsExit() {
			fmt.Printf("relay pos=%d session stats: %s\n", r.Position, rs.sessionStatsLine())
		}
		if outFwdSend != nil {
			if err := outFwdSend.Close(); err != nil {
				log.Printf("relay pos=%d forward receipt close: %v", r.Position, err)
			}
		}
		if err := inRevSend.Close(); err != nil {
			log.Printf("relay pos=%d reverse receipt close: %v", r.Position, err)
		}
		_ = sessObj.BeginClose()
		_ = sessObj.Close("signal")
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
			const revTag = uint64(1)
			for {
				n, err := tunDev.Read(buf)
				if err != nil {
					return
				}
				if n == 0 {
					continue
				}
				// Reverse ingress is the local TUN read result. It is a
				// different boundary from L1 reverse WireBytes and is never
				// min()-ed with it.
				if exitMeter != nil {
					if err := exitMeter.RecordIngress(n, nil); err != nil {
						log.Printf("relay pos=%d exit meter ingress: %v", r.Position, err)
					}
					if err := exitMeter.AddAcceptedIPReverse(n); err != nil {
						log.Printf("relay pos=%d exit meter accepted reverse: %v", r.Position, err)
					}
				}
				// The session reverse key is established by session-init/ack
				// before any forward data can arrive. Without a session there is
				// no reverse key and the packet is dropped, never sealed with an
				// unauthenticated fallback.
				enc, seq, err := rs.sealReverse(buf[:n], frame.TypeReply, revTag)
				if err != nil {
					continue
				}
				out, err := encodePaddedFrame(rs.pad, enc, frame.TypeReply, revTag, seq, keys.revOut, keys.outRev)
				if err != nil {
					continue
				}
				rs.stats.recordData(false, true, n, len(enc), len(out))
				send(conn, out, r.Prev)
			}
		}()
	}

	buf := make([]byte, 65535)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		frameLen := n
		af, err := frame.DecodeAuth(buf[:n])
		if err != nil {
			continue
		}
		switch af.Type {
		case frame.TypeSingle, frame.TypeForward:
			// The MAC is verified before any relay state changes: clientAddr at
			// position 0, the batch cache, the session replay window and the
			// exit usage counters all move only after the frame authenticates.
			if r.IsExit() {
				batches, payload, fresh, err := rs.acceptExitData(af)
				if err != nil {
					log.Printf("relay pos=%d drop exit data seq=%d: %v", r.Position, af.Seq, err)
					continue
				}
				sendBatches(remote, batches, keys.revOut, keys.outRev)
				if !fresh {
					continue
				}
				wireBytes := int64(len(af.Inner))
				// Claim and forward batches use the same wire-byte metric:
				// one settled byte is one ciphertext byte accepted on L2.
				exitBytes.Add(wireBytes)
				exitPackets.Add(1)
				// AcceptedIPForward counts decrypted plaintext IP bytes, not
				// wire bytes. Egress is only the local TUN write result and is
				// counted after the write, never as proof of delivery.
				pkt := payload
				if len(pkt) >= 20 && pkt[0]>>4 == 4 {
					n := int(binary.BigEndian.Uint16(pkt[2:4]))
					if n >= 20 && n <= len(pkt) {
						pkt = pkt[:n]
					}
				}
				// Record the plaintext IP bytes and the exact AEAD expansion
				// before any TUN write. len(af.Inner)-len(payload) is the real
				// per-frame session overhead, not a formula.
				rs.stats.recordData(true, false, len(pkt), len(af.Inner), frameLen)
				if exitMeter != nil {
					if err := exitMeter.AddAcceptedIPForward(len(pkt)); err != nil {
						log.Printf("relay pos=%d exit meter accepted forward: %v", r.Position, err)
					}
				}
				if tunDev != nil {
					n, werr := tunDev.Write(pkt)
					if exitMeter != nil {
						if err := exitMeter.RecordEgress(n, werr); err != nil {
							log.Printf("relay pos=%d exit meter egress: %v", r.Position, err)
						}
					}
					continue
				}
				// No exit TUN: echo the plaintext so the non-TUN client mode
				// can still exercise the same single-layer path. The echo is
				// reverse session data and gets its own reverse sequence.
				enc, seq, err := rs.sealReverse(payload, frame.TypeReply, af.Tag)
				if err != nil {
					continue
				}
				out, err := encodePaddedFrame(rs.pad, enc, frame.TypeReply, af.Tag, seq, keys.revOut, keys.outRev)
				if err != nil {
					continue
				}
				rs.stats.recordData(false, true, len(payload), len(enc), len(out))
				send(conn, out, r.Prev)
				continue
			}

			batches, fresh, err := rs.acceptData(af, remote)
			if err != nil {
				log.Printf("relay pos=%d drop data seq=%d: %v", r.Position, af.Seq, err)
				continue
			}
			// The receiver-signed batch travels back on the reverse key of the
			// link this relay just received on.
			sendBatches(remote, batches, keys.revOut, keys.outRev)
			if !fresh {
				// A replayed seq is answered from the immutable batch cache
				// and is never counted, re-signed or forwarded twice.
				continue
			}
			rs.stats.recordData(true, false, -1, len(af.Inner), frameLen)
			if outFwdSend == nil || r.Next == "" {
				continue
			}
			wireBytes := int64(len(af.Inner))
			lseq, err := outFwdSend.NextSeq(af.Tag, wireBytes, af.Inner)
			if err != nil {
				log.Printf("relay pos=%d next seq: %v", r.Position, err)
				continue
			}
			// Re-MAC the opaque inner cell with the *next* link's forward key.
			out, err := encodePaddedFrame(rs.pad, af.Inner, frame.TypeForward, af.Tag, lseq, keys.fwdOut, keys.outFwd)
			if err != nil {
				log.Printf("relay pos=%d forward encode: %v", r.Position, err)
				continue
			}
			rs.stats.recordData(true, true, -1, len(af.Inner), len(out))
			send(conn, out, r.Next)
		case frame.TypeReply:
			if r.IsExit() {
				continue
			}
			// Reverse data arrives from the downstream neighbor on the reverse
			// direction of the downstream link. It is metered here before being
			// re-MACed with the reverse key of the upstream link.
			batches, fresh, err := rs.acceptReverseData(af, remote)
			if err != nil {
				log.Printf("relay pos=%d drop reverse data seq=%d: %v", r.Position, af.Seq, err)
				continue
			}
			sendBatches(remote, batches, keys.fwdOut, keys.outFwd)
			if !fresh {
				continue
			}
			rs.stats.recordData(false, false, -1, len(af.Inner), frameLen)
			lseq, err := rs.inRevSend.NextSeq(af.Tag, int64(len(af.Inner)), af.Inner)
			if err != nil {
				log.Printf("relay pos=%d reverse seq: %v", r.Position, err)
				continue
			}
			out, err := encodePaddedFrame(rs.pad, af.Inner, af.Type, af.Tag, lseq, keys.revOut, keys.outRev)
			if err != nil {
				continue
			}
			rs.stats.recordData(false, true, -1, len(af.Inner), len(out))
			if r.Position == 0 {
				if addr := rs.ClientAddr(); addr != nil {
					conn.WriteToUDP(out, addr)
				}
			} else if r.Prev != "" {
				send(conn, out, r.Prev)
			}
		case frame.TypeSessionInit:
			// Session-init is control plane, not metered data. The exit derives
			// the session keys and answers with a session-ack; entry/middle
			// relays only authenticate and re-MAC the opaque payload.
			if r.IsExit() {
				ack, err := rs.acceptSessionInit(af)
				if err != nil {
					log.Printf("relay pos=%d session init rejected: %v", r.Position, err)
					continue
				}
				if sess := rs.sessionNow(); sess != nil {
					sess.recordInit(len(af.Inner), n)
					sess.recordAck(len(ack), sessionControlFrameSize)
				}
				out, err := frame.EncodeAuth(ack, sessionControlFrameSize, frame.TypeSessionAck, af.Tag, af.Seq, keys.revOut, keys.outRev)
				if err != nil {
					log.Printf("relay pos=%d session ack encode: %v", r.Position, err)
					continue
				}
				send(conn, out, r.Prev)
				continue
			}
			out, err := rs.forwardSessionInit(af, remote)
			if err != nil {
				log.Printf("relay pos=%d session init forward rejected: %v", r.Position, err)
				continue
			}
			send(conn, out, r.Next)
		case frame.TypeSessionAck:
			if r.IsExit() {
				continue
			}
			out, err := rs.forwardSessionAck(af)
			if err != nil {
				log.Printf("relay pos=%d session ack forward rejected: %v", r.Position, err)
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
			// Forward batch receipts arrive from downstream on the reverse key;
			// reverse batch receipts arrive from upstream on the forward key.
			if rs.outFwdSend != nil && keys.revIn != nil && af.Verify(keys.revIn, keys.inRev) == nil {
				rs.stats.recordControl(false, frameLen)
				if err := rs.acceptForwardBatch(af); err != nil {
					log.Printf("relay pos=%d forward batch rejected: %v", r.Position, err)
				}
				continue
			}
			if err := rs.acceptReverseBatch(af); err != nil {
				log.Printf("relay pos=%d reverse batch rejected: %v", r.Position, err)
			} else {
				rs.stats.recordControl(false, frameLen)
			}
		case frame.TypeReceiptQuery:
			// Forward query from upstream asks this node for its forward
			// receive batches. Reverse query from downstream asks for the
			// reverse receive batches. Directions are never mixed.
			if af.Verify(keys.fwdIn, keys.inFwd) == nil {
				rs.stats.recordControl(false, frameLen)
				q, err := linkmeter.UnmarshalBatchQuery(af.Inner)
				if err != nil {
					log.Printf("relay pos=%d bad forward query: %v", r.Position, err)
					continue
				}
				if err := rs.inFwdRecv.Matches(q); err != nil {
					log.Printf("relay pos=%d forward query rejected: %v", r.Position, err)
					continue
				}
				sendBatches(remote, rs.inFwdRecv.FlushAndCachedAfter(q.AfterBatchID), keys.revOut, keys.outRev)
				continue
			}
			if outRevRecv != nil && keys.revIn != nil && af.Verify(keys.revIn, keys.inRev) == nil {
				rs.stats.recordControl(false, frameLen)
				q, err := linkmeter.UnmarshalBatchQuery(af.Inner)
				if err != nil {
					log.Printf("relay pos=%d bad reverse query: %v", r.Position, err)
					continue
				}
				if err := outRevRecv.Matches(q); err != nil {
					log.Printf("relay pos=%d reverse query rejected: %v", r.Position, err)
					continue
				}
				sendBatches(remote, outRevRecv.FlushAndCachedAfter(q.AfterBatchID), keys.fwdOut, keys.outFwd)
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
	flow := fs.String("flow", "", "logical flow id (default: same as session)")
	receiptOut := fs.String("receipt-out", "", "verified L0 forward batch ledger (JSONL)")
	batchFrames := fs.Int("batch-frames", linkmeter.MaxBatchFrames, "close a batch after this many accepted frames")
	batchInterval := fs.Duration("batch-interval", linkmeter.DefaultMaxBatchInterval, "close a low-traffic batch after this interval")
	sessionWait := fs.Duration("session-wait", 750*time.Millisecond, "wait for one session-ack before retrying session-init")
	sessionAttempts := fs.Int("session-attempts", 8, "session-init attempts before failing (no unauthenticated fallback)")
	tlsFramingFlag := fs.String("tls-framing", "auto", "TLS stream framing: auto|fixed|length (auto = length for probabilistic padding)")
	padFlags := addPaddingFlags(fs)
	fs.Parse(args)
	padPolicy, err := padFlags.buildPolicy()
	if err != nil {
		log.Fatalf("client padding: %v", err)
	}
	tlsFraming, err := parseFraming(*tlsFramingFlag, padPolicy.Mode())
	if err != nil {
		log.Fatal(err)
	}
	if *tlsMode && tlsFraming == framingFixed && padPolicy.Mode() == padding.Probabilistic {
		log.Fatal("client: -tls-framing fixed requires -padding-mode fixed; use length framing for variable frames")
	}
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
	sessObj, flowID, err := newMeterSession(*session, *flow, *usageEpoch)
	if err != nil {
		log.Fatal(err)
	}
	cfg := batchConfig(*batchFrames, *batchInterval)
	clientKey, err := linkmeter.KeyFromSeed(c.ReceiptPriv)
	if err != nil {
		log.Fatal(err)
	}

	// UDP keeps datagram boundaries naturally, so a variable datagram length
	// is the frame length. TLS is a stream and therefore uses either the legacy
	// fixed 1200-byte reads or the explicit 2-byte length framing, selected by
	// -tls-framing (auto follows the padding mode).
	maxFrame := maxEncodedFrame(padPolicy)
	var conn transport.FrameConn
	if *tlsMode {
		var echConfig []byte
		if *echConfigPath != "" {
			echConfig, err = os.ReadFile(*echConfigPath)
			if err != nil {
				log.Fatalf("ech config: %v", err)
			}
		}
		if tlsFraming == framingLength {
			conn, err = dialTLSLengthFramed(*tlsGate, *tlsName, *tlsInsecure, *tlsPin, maxFrame, echConfig)
		} else {
			conn, err = dialGateway(*tlsGate, *tlsName, *tlsInsecure, *tlsPin, maxFrame, echConfig)
		}
	} else {
		if *tlsPin != "" {
			log.Printf("matrixlab: -tls-pin ignored without -tls")
		}
		conn, err = transport.DialUDP(c.Entry, 65535)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Printf("matrix client padding: mode=%s sizes=%v fixed=%d tls_framing=%s max_frame=%d\n",
		padPolicy.Mode(), padPolicy.Candidates(), padPolicy.FixedSize(), tlsFraming, maxFrame)

	// The client is the sender of L0 forward (session/0) and the receiver of
	// L0 reverse (session/0/reverse). It pins position 0's Ed25519 receipt key
	// from its runtime view and will not count a byte until a dual-signed batch
	// verifies under exactly that key.
	sender, err := linkmeter.NewSender(linkmeter.Expected{
		Link: linkmeter.LinkSpec{
			Session: *session, FlowID: flowID, Epoch: *usageEpoch,
			Position: 0, Direction: linkmeter.Forward,
		},
		SenderPub: c.ReceiptPub, ReceiverPub: c.EntryReceiptPub,
	}, clientKey, sessObj, *receiptOut, cfg)
	if err != nil {
		log.Fatal(err)
	}
	revRecv, err := linkmeter.NewReceiver(linkmeter.LinkSpec{
		Session: *session, FlowID: flowID, Epoch: *usageEpoch,
		Position: 0, Direction: linkmeter.Reverse,
	}, clientKey, c.EntryReceiptPub, sessObj, cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("matrix client forward receipt_send_link=%s receipt_out=%q\n", sender.LinkID(), *receiptOut)
	fmt.Printf("matrix client reverse receive_link=%s\n", revRecv.LinkID())
	fmt.Printf("matrix client frame MAC: send=%s/%s recv=%s/%s\n",
		ck.fwdCtx.LinkID(), ck.fwdCtx.Direction, ck.revCtx.LinkID(), ck.revCtx.Direction)
	fmt.Printf("matrix client batch config: max_frames=%d max_interval=%s flow=%s\n",
		cfg.Normalized().MaxBatchFrames, cfg.Normalized().MaxBatchInterval, flowID)

	clientStats := newNodeStats()
	// TLS allows one reader and one writer at a time. Queries, batch receipts
	// and data frames are all writes, so serialize them here.
	var writeMu sync.Mutex
	writeFrame := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteFrame(b)
	}
	sendBatchReceipts := func(batches []linkmeter.BatchReceipt) {
		for _, b := range batches {
			out, err := marshalBatchReceiptFrame(b, sessionControlFrameSize, ck.fwd, ck.fwdCtx)
			if err != nil {
				log.Printf("matrix client batch receipt encode: %v", err)
				continue
			}
			if err := writeFrame(out); err != nil {
				log.Printf("matrix client batch receipt send: %v", err)
			} else {
				clientStats.recordControl(true, len(out))
			}
		}
	}

	clientECDH, err := ecdh.X25519().NewPrivateKey(c.ClientPriv)
	if err != nil {
		log.Fatal(err)
	}
	clientPub := clientECDH.PublicKey().Bytes()

	// One session context for this process. The X25519 agreement is performed
	// exactly once, after the client nonce and the exit nonce have been
	// exchanged by session-init/session-ack. Data is never sent before the
	// context is established and there is no unauthenticated fallback.
	clientSess, err := newSessionState(*session, *usageEpoch)
	if err != nil {
		log.Fatal(err)
	}
	clientNonce := make([]byte, handshake.SessionNonceSize)
	if _, err := rand.Read(clientNonce); err != nil {
		log.Fatal(err)
	}
	clientShared, err := handshake.SessionSecret(c.ClientPriv, c.ExitPub)
	if err != nil {
		log.Fatal(err)
	}
	initProof, err := handshake.SessionInitProof(clientShared, *session, *usageEpoch, clientPub, clientNonce)
	if err != nil {
		log.Fatal(err)
	}
	initInner, err := handshake.MarshalSessionInit(clientPub, clientNonce, initProof)
	if err != nil {
		log.Fatal(err)
	}
	initFrame, err := frame.EncodeAuth(initInner, sessionControlFrameSize, frame.TypeSessionInit, 0, 0, ck.fwd, ck.fwdCtx)
	if err != nil {
		log.Fatal(err)
	}
	type sessionAckMsg struct {
		exitNonce []byte
		proof     []byte
	}
	sessionAckCh := make(chan sessionAckMsg, 4)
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
			case frame.TypeSessionAck:
				// The ack must authenticate on L0 reverse and echo exactly the
				// client nonce generated for this one handshake. Anything else
				// is ignored; the client retries, it never installs a session
				// from an unauthenticated reply.
				if err := af.Verify(ck.rev, ck.revCtx); err != nil {
					continue
				}
				cn, exitNonce, ackProof, err := handshake.ParseSessionAck(af.Inner)
				if err != nil {
					log.Printf("matrix client bad session ack: %v", err)
					continue
				}
				if !bytes.Equal(cn, clientNonce) {
					log.Printf("matrix client session ack did not echo the client nonce")
					continue
				}
				clientSess.recordAck(len(af.Inner), len(frameBytes))
				if clientSess.establishedNow() {
					continue
				}
				select {
				case sessionAckCh <- sessionAckMsg{exitNonce: exitNonce, proof: ackProof}:
				default:
				}
			case frame.TypeReceipt:
				// A forward batch receipt is authenticated on L0 reverse
				// before it is parsed or allowed near the sender's ledger.
				if err := af.Verify(ck.rev, ck.revCtx); err != nil {
					continue
				}
				clientStats.recordControl(false, len(frameBytes))
				b, err := linkmeter.UnmarshalBatchReceipt(af.Inner)
				if err != nil {
					log.Printf("matrix client bad batch receipt: %v", err)
					continue
				}
				if err := sender.AcceptBatch(b); err != nil {
					log.Printf("matrix client batch rejected: %v", err)
					continue
				}
			case frame.TypeReceiptQuery:
				// Position 0 asks for the reverse batches the client received.
				if err := af.Verify(ck.rev, ck.revCtx); err != nil {
					continue
				}
				clientStats.recordControl(false, len(frameBytes))
				q, err := linkmeter.UnmarshalBatchQuery(af.Inner)
				if err != nil {
					log.Printf("matrix client bad reverse batch query: %v", err)
					continue
				}
				if err := revRecv.Matches(q); err != nil {
					log.Printf("matrix client reverse query rejected: %v", err)
					continue
				}
				sendBatchReceipts(revRecv.FlushAndCachedAfter(q.AfterBatchID))
			case frame.TypeReply:
				// Replies are authenticated on L0 reverse before decryption and
				// before the reverse batch is updated. A frame that fails MAC or
				// AEAD never moves a meter.
				if err := af.Verify(ck.rev, ck.revCtx); err != nil {
					continue
				}
				already := revRecv.Has(af.Seq)
				var plain []byte
				if !already {
					plain, err = clientSess.openReverse(af.Inner, frame.TypeReply)
					if err != nil {
						log.Printf("matrix client session reply rejected: %v", err)
						continue
					}
				}
				batches, fresh, err := revRecv.Accept(af.Tag, af.Seq, int64(len(af.Inner)), af.Inner)
				if err != nil {
					log.Printf("matrix client reverse meter: %v", err)
					continue
				}
				sendBatchReceipts(batches)
				if already || !fresh {
					continue
				}
				clientStats.recordData(false, false, len(plain), len(af.Inner), len(frameBytes))
				if tunDev != nil {
					tunDev.Write(plain)
				} else {
					replies.Add(1)
				}
			}
		}
	}()

	// Establish the session before any data frame or TUN packet is sent. A
	// retry retransmits the same init (same client nonce), so the exit can
	// answer a lost ack idempotently instead of rebuilding the session.
	fmt.Printf("matrix client session handshake: session=%s epoch=%d client_pub=%x\n",
		*session, *usageEpoch, clientPub)
	var ackMsg sessionAckMsg
	var haveAck bool
	for attempt := 1; attempt <= *sessionAttempts; attempt++ {
		if err := writeFrame(initFrame); err != nil {
			log.Fatalf("matrix client session init send: %v", err)
		}
		clientSess.recordInit(len(initInner), len(initFrame))
		select {
		case ackMsg = <-sessionAckCh:
			haveAck = true
		case <-time.After(*sessionWait):
		}
		if haveAck {
			break
		}
		log.Printf("matrix client session init attempt %d/%d got no authenticated ack", attempt, *sessionAttempts)
	}
	if !haveAck {
		log.Fatalf("matrix client session establishment failed after %d attempts: no authenticated session-ack (refusing unauthenticated fallback)", *sessionAttempts)
	}
	if err := clientSess.installAsClient(c.ClientPriv, clientPub, c.ExitPub, clientNonce, ackMsg.exitNonce, ackMsg.proof); err != nil {
		log.Fatalf("matrix client session key agreement: %v", err)
	}
	fmt.Printf("matrix client session established: client_pub=%x exit_nonce=%x\n", clientPub, ackMsg.exitNonce)

	// Two independent timers: close low-traffic reverse batches, and ask
	// position 0 to retransmit any forward batch still missing. Both directions
	// remain separate throughout.
	stopTickers := make(chan struct{})
	var stopTickersOnce sync.Once
	stopTickerLoop := func() { stopTickersOnce.Do(func() { close(stopTickers) }) }
	sendForwardQuery := func() {
		if sender.Complete() {
			return
		}
		q := linkmeter.BatchQuery{
			Session: *session, FlowID: flowID, Epoch: *usageEpoch,
			LinkID: sender.LinkID(), Direction: linkmeter.Forward,
			AfterBatchID: sender.QueryAfter(),
		}
		out, err := marshalBatchQueryFrame(q, sessionControlFrameSize, ck.fwd, ck.fwdCtx)
		if err != nil {
			log.Printf("matrix client query encode: %v", err)
			return
		}
		if err := writeFrame(out); err != nil {
			log.Printf("matrix client query send: %v", err)
		} else {
			clientStats.recordControl(true, len(out))
		}
	}
	go func() {
		flushT := time.NewTicker(25 * time.Millisecond)
		queryT := time.NewTicker(100 * time.Millisecond)
		defer flushT.Stop()
		defer queryT.Stop()
		for {
			select {
			case <-stopTickers:
				return
			case <-flushT.C:
				sendBatchReceipts(revRecv.Flush(time.Now()))
			case <-queryT.C:
				sendForwardQuery()
			}
		}
	}()

	var shutdownOnce sync.Once
	shutdown := func() {
		stopTickerLoop()
		if tunDev != nil {
			tunDev.Close()
		}
		// Drain verified batches for every seq already allocated on L0 forward.
		// The timeout is bounded: a genuine data-plane loss is reported, never
		// hidden as a complete link.
		deadline := time.Now().Add(2 * time.Second)
		for !sender.Complete() && time.Now().Before(deadline) {
			sendForwardQuery()
			time.Sleep(50 * time.Millisecond)
		}
		// Flush the reverse receiver and send its batch receipts before the
		// process exits. Position 0 is the sender of L0 reverse and records
		// these receipts in its reverse ledger. A short grace period keeps the
		// read loop alive for any final retransmission query.
		sendBatchReceipts(revRecv.FlushAll())
		time.Sleep(200 * time.Millisecond)
		st := sender.Status()
		fmt.Println(formatSenderStatus("matrix client", st))
		rc := revRecv.Counters()
		fmt.Printf("matrix client reverse meter link=%s frames=%d bytes=%d batches=%d\n",
			revRecv.LinkID(), rc.Reverse.Frames, rc.Reverse.WireBytes, rc.Reverse.Batches)
		initFrames, ackFrames, initInner, ackInner, initWire, ackWire := clientSess.handshakeSnapshot()
		fwd := clientStats.direction(true, true)
		fmt.Printf("matrix client stats: ip_bytes=%d data_frames=%d crypto_overhead=%d per_frame_overhead=%d session_handshake_frames=%d session_handshake_inner_bytes=%d session_handshake_wire_bytes=%d session_init_frames=%d session_ack_frames=%d\n",
			fwd.plainBytes, fwd.frames, fwd.cryptoOverhead, fwd.perFrameOverhead(),
			initFrames+ackFrames, initInner+ackInner, initWire+ackWire,
			initFrames, ackFrames)
		for _, line := range clientStats.lines("matrix client") {
			fmt.Println(line)
		}
		fmt.Println(paddingPolicyLine("matrix client", padPolicy))
		if err := sender.Close(); err != nil {
			log.Printf("matrix client receipt close: %v", err)
		}
		_ = sessObj.BeginClose()
		_ = sessObj.Close("client shutdown")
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
			// The session nonce is the same L0 sequence number the linkmeter
			// sender allocates, so one key never sees a reused nonce. No
			// per-packet X25519 and no client public key prefix are added.
			seq := sender.Sent() + 1
			inner, err := clientSess.sealForward(buf[:nn], frame.TypeForward, seq)
			if err != nil {
				log.Printf("matrix client session seal: %v", err)
				continue
			}
			// All three forward links meter the same wire ciphertext length.
			// The client allocates that exact value on L0 and counts the same
			// value in its grant; it never declares a separate metered field.
			wireBytes := int64(len(inner))
			got, err := sender.NextSeq(tag, wireBytes, inner)
			if err != nil {
				log.Printf("matrix client next seq: %v", err)
				continue
			}
			if got != seq {
				log.Fatalf("matrix client session nonce/seq diverged: nonce=%d linkmeter=%d", seq, got)
			}
			out, err := encodePaddedFrame(padPolicy, inner, frame.TypeSingle, tag, seq, ck.fwd, ck.fwdCtx)
			if err != nil {
				log.Printf("matrix client frame encode: %v", err)
				continue
			}
			if err := writeFrame(out); err != nil {
				break
			}
			// Record exact bytes only after the frame carrying them was fully
			// handed to the transport.
			clientStats.recordData(true, true, nn, len(inner), len(out))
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
		seq := sender.Sent() + 1
		inner, err := clientSess.sealForward(payload, frame.TypeForward, seq)
		if err != nil {
			log.Fatal(err)
		}
		got, err := sender.NextSeq(tag, int64(len(inner)), inner)
		if err != nil {
			log.Fatal(err)
		}
		if got != seq {
			log.Fatalf("matrix client session nonce/seq diverged: nonce=%d linkmeter=%d", seq, got)
		}
		out, err := encodePaddedFrame(padPolicy, inner, frame.TypeSingle, tag, seq, ck.fwd, ck.fwdCtx)
		if err != nil {
			log.Fatal(err)
		}
		if err := writeFrame(out); err != nil {
			log.Printf("matrix client data send: %v", err)
			break
		}
		clientStats.recordData(true, true, len(payload), len(inner), len(out))
	}
	runShutdown()
	transportName := "udp"
	if *tlsMode {
		transportName = "tls"
		if *tlsPin != "" {
			transportName = "tls+pin"
		}
	}
	fmt.Printf("matrix client: sent=%d replies=%d entry=%s transport=%s (single layer to exit; per-direction batch receipts)\n", *n, replies.Load(), c.Entry, transportName)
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
