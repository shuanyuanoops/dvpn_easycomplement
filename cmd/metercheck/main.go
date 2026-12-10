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
// strict seq 1..N (duplicates and gaps fail), the per-frame packet count and
// the per-receipt byte cap. It then checks the sender/receiver chain across the
// three ledgers and that all three links moved the same positive number of
// bytes.
//
// When -grant and -claim are supplied (the main path), it also verifies both
// signatures, requires L0.sender_pub == grant.receipt_pub and
// L2.receiver_pub == claim.receipt_pub, and requires every ledger total to
// equal the paid grant/claim totals. Without those anchors metercheck is only
// a ledger-consistency diagnostic, not a settlement check.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/usage"
)

func main() {
	session := flag.String("session", "matrix", "run session used in link_id = session/position")
	epoch := flag.Int64("epoch", 1, "settlement epoch signed into every receipt")
	l0 := flag.String("l0", "", "L0 ledger: client -> position 0")
	l1 := flag.String("l1", "", "L1 ledger: position 0 -> position 1")
	l2 := flag.String("l2", "", "L2 ledger: position 1 -> position 2")
	grantPath := flag.String("grant", "", "optional client-signed usage grant JSON; pins L0 sender and totals")
	claimPath := flag.String("claim", "", "optional exit-signed usage claim JSON; pins L2 receiver and totals")
	flag.Parse()

	if *session == "" {
		fail("metercheck: -session is required")
	}
	if *epoch <= 0 {
		fail("metercheck: -epoch must be positive")
	}
	paths := []string{*l0, *l1, *l2}
	for i, p := range paths {
		if p == "" {
			fail("metercheck: -l%d is required", i)
		}
	}
	if (*grantPath == "") != (*claimPath == "") {
		fail("metercheck: -grant and -claim must be supplied together")
	}

	var grant usage.Grant
	var claim usage.Claim
	anchored := *grantPath != ""
	var paidBytes, paidPackets int64
	if anchored {
		var err error
		grant, claim, err = loadGrantClaim(*grantPath, *claimPath)
		if err != nil {
			fail("metercheck: %v", err)
		}
		if grant.Session != *session {
			fail("metercheck: grant session %q, want %q", grant.Session, *session)
		}
		if grant.Epoch != *epoch {
			fail("metercheck: grant epoch %d, want %d", grant.Epoch, *epoch)
		}
		paidBytes, paidPackets, _, err = usage.Settle(grant, claim, 1)
		if err != nil {
			fail("metercheck: usage settlement rejected: %v", err)
		}
		if grant.Bytes != claim.Bytes || grant.Packets != claim.Packets {
			fail("metercheck: grant bytes=%d packets=%d != claim bytes=%d packets=%d",
				grant.Bytes, grant.Packets, claim.Bytes, claim.Packets)
		}
	}

	var stats [3]linkmeter.LinkStats
	ok := true
	for i := 0; i < 3; i++ {
		fe := linkmeter.FileExpect{Session: *session, Epoch: *epoch, Position: i}
		if i > 0 {
			// The receiver of link i-1 is the sender of link i. Pinning that
			// key here means the three ledgers must describe one continuous
			// three-link path, not three unrelated receipts.
			fe.SenderPub = stats[i-1].ReceiverPub
		}
		if anchored && i == 0 {
			fe.SenderPub = grant.ReceiptPub
		}
		if anchored && i == 2 {
			fe.ReceiverPub = claim.ReceiptPub
		}
		st, err := linkmeter.VerifyReceiptFile(paths[i], fe)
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
	if anchored {
		if !bytes.Equal(stats[0].SenderPub, grant.ReceiptPub) {
			fmt.Fprintf(os.Stderr, "anchor FAIL: L0 sender_pub=%x, grant receipt_pub=%x\n",
				stats[0].SenderPub, grant.ReceiptPub)
			ok = false
		}
		if !bytes.Equal(stats[2].ReceiverPub, claim.ReceiptPub) {
			fmt.Fprintf(os.Stderr, "anchor FAIL: L2 receiver_pub=%x, claim receipt_pub=%x\n",
				stats[2].ReceiverPub, claim.ReceiptPub)
			ok = false
		}
		if stats[0].Bytes != paidBytes || stats[0].Packets != paidPackets {
			fmt.Fprintf(os.Stderr,
				"paid FAIL: ledger bytes=%d packets=%d, grant/claim paid bytes=%d packets=%d\n",
				stats[0].Bytes, stats[0].Packets, paidBytes, paidPackets)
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
	if anchored {
		fmt.Printf("metercheck: anchored to grant/claim: paid_bytes=%d paid_packets=%d (L0 sender == grant.receipt_pub; L2 receiver == claim.receipt_pub)\n",
			paidBytes, paidPackets)
	}
}

func loadGrantClaim(grantPath, claimPath string) (usage.Grant, usage.Claim, error) {
	var g usage.Grant
	var c usage.Claim
	gb, err := os.ReadFile(grantPath)
	if err != nil {
		return g, c, fmt.Errorf("read grant %q: %w", grantPath, err)
	}
	if err := json.Unmarshal(gb, &g); err != nil {
		return g, c, fmt.Errorf("decode grant %q: %w", grantPath, err)
	}
	if !usage.VerifyGrant(g) {
		return g, c, fmt.Errorf("grant %q has an invalid signature or missing receipt_pub", grantPath)
	}
	cb, err := os.ReadFile(claimPath)
	if err != nil {
		return g, c, fmt.Errorf("read claim %q: %w", claimPath, err)
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		return g, c, fmt.Errorf("decode claim %q: %w", claimPath, err)
	}
	if !usage.VerifyClaim(c) {
		return g, c, fmt.Errorf("claim %q has an invalid signature or missing receipt_pub", claimPath)
	}
	return g, c, nil
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
