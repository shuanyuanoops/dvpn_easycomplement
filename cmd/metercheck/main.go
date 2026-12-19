// Command metercheck independently verifies the L1 batch ledgers written by a
// matrix run.
//
// It does not use one global cell hash and it does not sum receipts across
// links before checking them. Each directed ledger is checked on its own:
//
//	forward:  L0 client -> pos0, L1 pos0 -> pos1, L2 pos1 -> exit
//	reverse:  L0 pos0 -> client, L1 pos1 -> pos0, L2 exit -> pos1
//
// For every ledger it verifies both Ed25519 signatures (the receiver's accepted
// result and the sender's countersignature), the session/flow/epoch/link id,
// direction, tag grouping and the bitmap/byte arithmetic. Duplicate batches and
// duplicate sequence numbers across batches fail. Missing sequence numbers are
// visible as zero bits and are never assumed accepted.
//
// When -grant and -claim are supplied, it also verifies both signatures,
// requires L0 forward sender == grant.receipt_pub, L2 forward receiver ==
// claim.receipt_pub, and requires every forward ledger total to equal the paid
// grant/claim totals. Reverse ledgers are anchored to the same two receipt keys
// at the opposite ends, but reverse totals are not compared with the paid
// forward totals.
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
	flow := flag.String("flow", "", "logical flow id (default: same as session)")
	epoch := flag.Int64("epoch", 1, "settlement epoch signed into every batch")
	l0 := flag.String("l0", "", "forward L0 ledger: client -> position 0")
	l1 := flag.String("l1", "", "forward L1 ledger: position 0 -> position 1")
	l2 := flag.String("l2", "", "forward L2 ledger: position 1 -> position 2")
	r0 := flag.String("r0", "", "reverse L0 ledger: position 0 -> client")
	r1 := flag.String("r1", "", "reverse L1 ledger: position 1 -> position 0")
	r2 := flag.String("r2", "", "reverse L2 ledger: position 2 -> position 1")
	grantPath := flag.String("grant", "", "optional client-signed usage grant JSON; pins L0 forward sender and totals")
	claimPath := flag.String("claim", "", "optional exit-signed usage claim JSON; pins L2 forward receiver and totals")
	flag.Parse()

	if *session == "" {
		fail("metercheck: -session is required")
	}
	if *epoch <= 0 {
		fail("metercheck: -epoch must be positive")
	}
	flowID := *flow
	if flowID == "" {
		flowID = *session
	}
	fwdPaths := []string{*l0, *l1, *l2}
	for i, p := range fwdPaths {
		if p == "" {
			fail("metercheck: -l%d is required", i)
		}
	}
	revPaths := []string{*r0, *r1, *r2}
	revSet := 0
	for _, p := range revPaths {
		if p != "" {
			revSet++
		}
	}
	if revSet != 0 && revSet != 3 {
		fail("metercheck: supply all three of -r0/-r1/-r2 or none")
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
		if claim.Bytes > grant.MaxBytes || claim.Packets > grant.MaxPackets {
			fail("metercheck: claim bytes=%d packets=%d exceeds grant cap bytes=%d packets=%d",
				claim.Bytes, claim.Packets, grant.MaxBytes, grant.MaxPackets)
		}
		if grant.Direction != claim.Direction || grant.Link != claim.Link {
			fail("metercheck: grant direction/link %s/%s != claim %s/%s",
				grant.Direction, grant.Link, claim.Direction, claim.Link)
		}
	}

	ok := true
	var stats [3]linkmeter.LinkStats
	for i := 0; i < 3; i++ {
		fe := linkmeter.FileExpect{
			Session: *session, FlowID: flowID, Epoch: *epoch,
			Position: i, Direction: linkmeter.Forward,
		}
		if i > 0 {
			// The receiver of link i-1 is the sender of link i. Pinning that
			// key here means the three ledgers must describe one continuous
			// three-link forward path, not three unrelated ledger files.
			fe.SenderPub = stats[i-1].ReceiverPub
		}
		if anchored && i == 0 {
			fe.SenderPub = grant.ReceiptPub
		}
		if anchored && i == 2 {
			fe.ReceiverPub = claim.ReceiptPub
		}
		st, err := linkmeter.VerifyBatchFile(fwdPaths[i], fe)
		if err != nil {
			fmt.Fprintf(os.Stderr, "link=%s FAIL: %v\n", forwardLinkID(*session, i), err)
			ok = false
			continue
		}
		stats[i] = st
		fmt.Printf("link=%s direction=FORWARD batches=%d packets=%d bytes=%d seq=%d..%d sender_pub=%x receiver_pub=%x OK\n",
			st.LinkID, st.Batches, st.Packets, st.Bytes, st.FirstSeq, st.LastSeq,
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
	// In this closed loop the same forward data frames traverse all three
	// links, so each link must confirm the same packet and byte totals.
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
			fmt.Fprintf(os.Stderr, "anchor FAIL: L0 forward sender_pub=%x, grant receipt_pub=%x\n",
				stats[0].SenderPub, grant.ReceiptPub)
			ok = false
		}
		if !bytes.Equal(stats[2].ReceiverPub, claim.ReceiptPub) {
			fmt.Fprintf(os.Stderr, "anchor FAIL: L2 forward receiver_pub=%x, claim receipt_pub=%x\n",
				stats[2].ReceiverPub, claim.ReceiptPub)
			ok = false
		}
		if stats[0].Bytes != paidBytes || stats[0].Packets != paidPackets {
			fmt.Fprintf(os.Stderr,
				"paid FAIL: forward ledger bytes=%d packets=%d, grant/claim paid bytes=%d packets=%d\n",
				stats[0].Bytes, stats[0].Packets, paidBytes, paidPackets)
			ok = false
		}
	}

	// ---- reverse direction (independent) ----
	var rev [3]linkmeter.LinkStats
	if revSet == 3 {
		for i := 2; i >= 0; i-- {
			fe := linkmeter.FileExpect{
				Session: *session, FlowID: flowID, Epoch: *epoch,
				Position: i, Direction: linkmeter.Reverse,
			}
			if i == 2 {
				if anchored {
					fe.SenderPub = claim.ReceiptPub
				}
			} else {
				fe.SenderPub = rev[i+1].ReceiverPub
			}
			if i == 0 && anchored {
				fe.ReceiverPub = grant.ReceiptPub
			}
			st, err := linkmeter.VerifyBatchFile(revPaths[i], fe)
			if err != nil {
				fmt.Fprintf(os.Stderr, "reverse link=%s FAIL: %v\n", reverseLinkID(*session, i), err)
				ok = false
				continue
			}
			rev[i] = st
			fmt.Printf("reverse link=%s direction=REVERSE batches=%d packets=%d bytes=%d seq=%d..%d sender_pub=%x receiver_pub=%x OK\n",
				st.LinkID, st.Batches, st.Packets, st.Bytes, st.FirstSeq, st.LastSeq,
				st.SenderPub, st.ReceiverPub)
		}
		for i := 0; i < 3; i++ {
			if rev[i].LinkID == "" {
				ok = false
			}
		}
		if ok {
			for i := 1; i < 3; i++ {
				if !bytes.Equal(rev[i-1].SenderPub, rev[i].ReceiverPub) {
					fmt.Fprintf(os.Stderr,
						"reverse chain FAIL: link %s sender_pub=%x, link %s receiver_pub=%x\n",
						rev[i-1].LinkID, rev[i-1].SenderPub,
						rev[i].LinkID, rev[i].ReceiverPub)
					ok = false
				}
			}
			for i := 1; i < 3; i++ {
				if rev[i].Packets != rev[0].Packets || rev[i].Bytes != rev[0].Bytes {
					fmt.Fprintf(os.Stderr,
						"reverse totals FAIL: %s packets=%d bytes=%d, %s packets=%d bytes=%d\n",
						rev[0].LinkID, rev[0].Packets, rev[0].Bytes,
						rev[i].LinkID, rev[i].Packets, rev[i].Bytes)
					ok = false
				}
			}
			if rev[0].Bytes <= 0 || rev[0].Packets <= 0 {
				fmt.Fprintf(os.Stderr, "reverse link=%s FAIL: no confirmed bytes/packets\n", rev[0].LinkID)
				ok = false
			}
			if anchored {
				if !bytes.Equal(rev[2].SenderPub, claim.ReceiptPub) {
					fmt.Fprintf(os.Stderr, "reverse anchor FAIL: L2 sender_pub=%x, claim receipt_pub=%x\n",
						rev[2].SenderPub, claim.ReceiptPub)
					ok = false
				}
				if !bytes.Equal(rev[0].ReceiverPub, grant.ReceiptPub) {
					fmt.Fprintf(os.Stderr, "reverse anchor FAIL: L0 receiver_pub=%x, grant receipt_pub=%x\n",
						rev[0].ReceiverPub, grant.ReceiptPub)
					ok = false
				}
			}
		}
	}
	if !ok {
		fmt.Println("metercheck: FAIL")
		os.Exit(1)
	}

	fmt.Printf("metercheck: 3 links OK; forward batches=%d/%d/%d bytes L0=%d L1=%d L2=%d; packets L0=%d L1=%d L2=%d (independent seq per directed link, no global hash)\n",
		stats[0].Batches, stats[1].Batches, stats[2].Batches,
		stats[0].Bytes, stats[1].Bytes, stats[2].Bytes,
		stats[0].Packets, stats[1].Packets, stats[2].Packets)
	if revSet == 3 {
		fmt.Printf("metercheck: reverse 3 links OK; reverse batches=%d/%d/%d bytes L0=%d L1=%d L2=%d; packets L0=%d L1=%d L2=%d\n",
			rev[0].Batches, rev[1].Batches, rev[2].Batches,
			rev[0].Bytes, rev[1].Bytes, rev[2].Bytes,
			rev[0].Packets, rev[1].Packets, rev[2].Packets)
	}
	if anchored {
		fmt.Printf("metercheck: forward anchored to grant/claim: paid_bytes=%d paid_packets=%d (L0 sender == grant.receipt_pub; L2 receiver == claim.receipt_pub; L0 reverse receiver == grant.receipt_pub; L2 reverse sender == claim.receipt_pub)\n",
			paidBytes, paidPackets)
	}
}

func forwardLinkID(session string, position int) string { return linkmeter.LinkID(session, position) }

func reverseLinkID(session string, position int) string {
	return linkmeter.ReverseLinkID(session, position)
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
