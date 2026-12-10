// Command metercheck independently verifies the three per-link receipt ledgers
// written by a matrix run.
//
// It does not use one global cell hash and it does not sum receipts across
// links before checking them. Each ledger is checked on its own:
//
//	link session/0  client  -> position 0   (written by the client)
//	link session/1  position 0 -> position 1 (written by position 0)
//	link session/2  position 1 -> position 2 (written by position 1)
//
// For every ledger it verifies each Ed25519 signature, the session and link_id,
// strict seq 1..N (duplicates and gaps fail), and the per-frame packet count.
// It then checks the sender/receiver chain across the three ledgers and that all
// three links moved a positive number of bytes.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"dvpn-sim/internal/linkmeter"
)

func main() {
	session := flag.String("session", "matrix", "run session used in link_id = session/position")
	l0 := flag.String("l0", "", "L0 ledger: client -> position 0")
	l1 := flag.String("l1", "", "L1 ledger: position 0 -> position 1")
	l2 := flag.String("l2", "", "L2 ledger: position 1 -> position 2")
	flag.Parse()

	if *session == "" {
		fail("metercheck: -session is required")
	}
	paths := []string{*l0, *l1, *l2}
	for i, p := range paths {
		if p == "" {
			fail("metercheck: -l%d is required", i)
		}
	}

	var stats [3]linkmeter.LinkStats
	ok := true
	for i := 0; i < 3; i++ {
		var wantSender []byte
		if i > 0 {
			// The receiver of link i-1 is the sender of link i. Pinning that
			// key here means the three ledgers must describe one continuous
			// three-link path, not three unrelated receipts.
			wantSender = stats[i-1].ReceiverPub
		}
		st, err := linkmeter.VerifyReceiptFile(paths[i], linkmeter.FileExpect{
			Session:   *session,
			Position:  i,
			SenderPub: wantSender,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "link=%s FAIL: %v\n", linkmeter.LinkID(*session, i), err)
			ok = false
			continue
		}
		stats[i] = st
		fmt.Printf("link=%s packets=%d bytes=%d seq=%d..%d sender_pub=%x receiver_pub=%x OK\n",
			st.LinkID, st.Packets, st.Bytes, st.FirstSeq, st.LastSeq,
			st.SenderPub, st.ReceiverPub)
	}
	if !ok {
		fmt.Println("metercheck: FAIL")
		os.Exit(1)
	}

	for i := 1; i < 3; i++ {
		if !bytes.Equal(stats[i].SenderPub, stats[i-1].ReceiverPub) {
			fmt.Fprintf(os.Stderr,
				"chain FAIL: link %s sender_pub=%x, link %s receiver_pub=%x\n",
				stats[i].LinkID, stats[i].SenderPub,
				stats[i-1].LinkID, stats[i-1].ReceiverPub)
			ok = false
		}
	}
	// In this closed loop the same data frames traverse all three links, so
	// each link must confirm the same packet and byte totals. This is a
	// per-link cross-check, not a single global hash: a missing tail receipt on
	// one link is visible as a total mismatch.
	for i := 1; i < 3; i++ {
		if stats[i].Packets != stats[0].Packets || stats[i].Bytes != stats[0].Bytes {
			fmt.Fprintf(os.Stderr,
				"totals FAIL: %s packets=%d bytes=%d, %s packets=%d bytes=%d\n",
				stats[0].LinkID, stats[0].Packets, stats[0].Bytes,
				stats[i].LinkID, stats[i].Packets, stats[i].Bytes)
			ok = false
		}
	}
	for i := 0; i < 3; i++ {
		if stats[i].Bytes <= 0 || stats[i].Packets <= 0 {
			fmt.Fprintf(os.Stderr, "link=%s FAIL: no confirmed bytes/packets\n", stats[i].LinkID)
			ok = false
		}
	}
	if !ok {
		fmt.Println("metercheck: FAIL")
		os.Exit(1)
	}

	fmt.Printf("metercheck: 3 links OK; per-link bytes L0=%d L1=%d L2=%d; packets L0=%d L1=%d L2=%d (independent seq per link, no global hash)\n",
		stats[0].Bytes, stats[1].Bytes, stats[2].Bytes,
		stats[0].Packets, stats[1].Packets, stats[2].Packets)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
