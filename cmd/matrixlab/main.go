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
	"dvpn-sim/internal/padding"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
	"dvpn-sim/internal/transport"
	"dvpn-sim/internal/tun"
	"dvpn-sim/internal/usage"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: matrixlab init|dkg|publish|tuple|resolve|as-share|evidence-manifest|relay|client|admit|sign-directory|assign-private|fetch-route|verify-ticket|onion-relay|onion-client|settle-onion ...")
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
	case "admit":
		admitCmd(os.Args[2:])
	case "sign-directory":
		signDirectoryCmd(os.Args[2:])
	case "assign-private":
		assignPrivateCmd(os.Args[2:])
	case "fetch-route":
		fetchRouteCmd(os.Args[2:])
	case "verify-ticket":
		verifyTicketCmd(os.Args[2:])
	case "onion-relay":
		onionRelayCmd(os.Args[2:])
	case "onion-client":
		onionClientCmd(os.Args[2:])
	case "settle-onion":
		settleOnionCmd(os.Args[2:])
	case "buy-vouchers":
		buyVouchersCmd(os.Args[2:])
	case "buy-vouchers-evm":
		buyVouchersEVMCmd(os.Args[2:])
	case "settle-escrow":
		settleEscrowCmd(os.Args[2:])
	case "refund-escrow":
		refundEscrowCmd(os.Args[2:])
	case "recover-wallet":
		recoverWalletCmd(os.Args[2:])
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

// relayGrantLink is the one directed link on which this relay settles the
// service for dir. dir is the business flow direction (Forward Client ->
// Destination; Reverse = historical wire name for Destination -> Client), not
// a local send/receive role; this function only chooses the service endpoint
// link by the node's role: a forward relay is paid on its downstream link (the
// link it sends on), the exit is the terminal receiver on its incoming link,
// and reverse service is settled on the link the relay sends reverse data on
// (the reverse link of its position).
func relayGrantLink(session string, position int, isExit bool, dir linkmeter.Direction) string {
	if dir == linkmeter.Forward {
		if isExit {
			return linkmeter.LinkID(session, position)
		}
		return linkmeter.LinkID(session, position+1)
	}
	return linkmeter.ReverseLinkID(session, position)
}

// relayChainNodeID is the canonical chain-registered node id for every
// position, including the exit: the hex Ed25519 receipt public key. The X25519
// exit key remains only the payload encryption key, never a settlement NodeID.
func relayChainNodeID(r matrix.RelayFile) (string, error) {
	if len(r.ReceiptPub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("relay receipt_pub is %d bytes", len(r.ReceiptPub))
	}
	return hex.EncodeToString(r.ReceiptPub), nil
}

// loadRelayGrant reads and validates a pre-session client grant for this exact
// session/epoch/node/link/direction. The relay refuses to start with a grant
// that names a different target: forwarding against the wrong budget is worse
// than not forwarding at all.
func loadRelayGrant(path, session string, epoch int64, node, link, direction string, now time.Time) (*usage.Grant, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read grant %q: %w", path, err)
	}
	var g usage.Grant
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, "", fmt.Errorf("decode grant %q: %w", path, err)
	}
	if !usage.VerifyGrantAt(g, now) {
		return nil, "", fmt.Errorf("grant %q failed signature/expiry validation", path)
	}
	if g.Session != session || g.Epoch != epoch || g.Node != node {
		return nil, "", fmt.Errorf("grant %q names session=%q epoch=%d node=%q, want session=%q epoch=%d node=%q",
			path, g.Session, g.Epoch, g.Node, session, epoch, node)
	}
	if g.Link != link || g.Direction != direction {
		return nil, "", fmt.Errorf("grant %q names %s/%s, want %s/%s",
			path, g.Direction, g.Link, direction, link)
	}
	hash, err := usage.GrantHash(g)
	if err != nil {
		return nil, "", err
	}
	return &g, hash, nil
}

// usageQuota is the relay's local view of one grant cap. Reserve holds an
// allowance for an in-flight delivery, Commit converts it to used after the
// confirmation point, and Release returns it on any failure. All three are
// mutex-protected and Commit/Release are idempotent per reservation.
//
// The in-memory constructor is used by unit tests and legacy callers. Production
// relay paths for a real Grant use openPersistentUsageQuota: it validates the
// signed Grant (including Expiry > 0), holds an exclusive local lease, and
// persists debited bytes/packets so a restart cannot reset the cap. The
// expiry <= 0 "no clock check" compatibility exception is deliberately limited
// to direct in-memory test fixtures and is never reachable through
// loadRelayGrant or the persistent constructor.
type usageQuota struct {
	maxBytes   int64
	maxPackets int64
	expiry     int64
	now        func() time.Time

	mu            sync.Mutex
	usedBytes     int64
	usedPkts      int64
	reservedBytes int64
	reservedPkts  int64
	ledger        *quotaLedger
	closed        bool
	fatalErr      error
}

// usageQuotaReservation is one in-flight allowance. Commit moves it to used;
// Release returns it to the cap. Both operations are idempotent and protected
// by the owning quota's mutex.
type usageQuotaReservation struct {
	q       *usageQuota
	bytes   int64
	packets int64
	active  bool
}

func newUsageQuota(g *usage.Grant) *usageQuota {
	if g == nil {
		return nil
	}
	return &usageQuota{
		maxBytes:   g.MaxBytes,
		maxPackets: g.MaxPackets,
		expiry:     g.Expiry,
		now:        time.Now,
	}
}

// quotaFits reports whether delta fits under max given used and reserved
// without any int64 addition overflow. Negative values and malformed caps are
// rejected fail-closed.
func quotaFits(used, reserved, delta, max int64) bool {
	if used < 0 || reserved < 0 || delta < 0 || max < 0 {
		return false
	}
	if used > max {
		return false
	}
	rem := max - used
	if reserved > rem {
		return false
	}
	rem -= reserved
	return delta <= rem
}

func (q *usageQuota) nowLocked() time.Time {
	if q.now != nil {
		return q.now()
	}
	return time.Now()
}

// expiredAt uses the same whole-second boundary as usage.VerifyGrantAt:
// service in the Expiry second is accepted, now.Unix() > Expiry is expired.
// SettlementGrace is intentionally never consulted here.
func (q *usageQuota) expiredAt(now time.Time) bool {
	if q == nil || q.expiry <= 0 {
		return false
	}
	return now.Unix() > q.expiry
}

// ExpiredNow reports whether the configured grant expiry has passed at the
// quota's clock. A nil quota (no grant configured) is not expired.
func (q *usageQuota) ExpiredNow() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.expiredAt(q.nowLocked())
}

func (q *usageQuota) canUseLocked() bool {
	return !q.closed && q.fatalErr == nil
}

func (q *usageQuota) totalDebitedLocked() (int64, int64, bool) {
	// Invariant: 0 <= used, reserved and used+reserved <= max. Compute without
	// ever adding two unconstrained values.
	if q.usedBytes < 0 || q.reservedBytes < 0 || q.usedPkts < 0 || q.reservedPkts < 0 {
		return 0, 0, false
	}
	if q.usedBytes > q.maxBytes || q.usedPkts > q.maxPackets {
		return 0, 0, false
	}
	if q.reservedBytes > q.maxBytes-q.usedBytes || q.reservedPkts > q.maxPackets-q.usedPkts {
		return 0, 0, false
	}
	return q.usedBytes + q.reservedBytes, q.usedPkts + q.reservedPkts, true
}

// persistDebitedLocked writes the current debited total (used + reserved)
// before an allowance is handed out. Commit needs no disk write because the
// reservation was already persisted when it was granted.
func (q *usageQuota) persistDebitedLocked() bool {
	if q.ledger == nil {
		return true
	}
	totalB, totalP, ok := q.totalDebitedLocked()
	if !ok {
		q.fatalErr = fmt.Errorf("matrixlab: quota state invariant violated")
		return false
	}
	if err := q.ledger.setDebited(totalB, totalP); err != nil {
		q.fatalErr = err
		return false
	}
	return true
}

// Allow reports whether bytes/packets fit without consuming. It is retained for
// compatibility/tests; relay data paths use Reserve/Commit/Release.
func (q *usageQuota) Allow(bytes, packets int64) bool {
	if bytes < 0 || packets < 0 {
		return false
	}
	if q == nil {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.canUseLocked() || q.expiredAt(q.nowLocked()) {
		return false
	}
	return quotaFits(q.usedBytes, q.reservedBytes, bytes, q.maxBytes) &&
		quotaFits(q.usedPkts, q.reservedPkts, packets, q.maxPackets)
}

// Consume commits an already-allowed amount. It is retained for compatibility;
// it still enforces the same safe boundary and persists the debit when this
// quota is persistent.
func (q *usageQuota) Consume(bytes, packets int64) bool {
	if bytes < 0 || packets < 0 {
		return false
	}
	if q == nil {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.canUseLocked() || q.expiredAt(q.nowLocked()) {
		return false
	}
	if !quotaFits(q.usedBytes, q.reservedBytes, bytes, q.maxBytes) ||
		!quotaFits(q.usedPkts, q.reservedPkts, packets, q.maxPackets) {
		return false
	}
	q.usedBytes += bytes
	q.usedPkts += packets
	if !q.persistDebitedLocked() {
		q.usedBytes -= bytes
		q.usedPkts -= packets
		return false
	}
	return true
}

// Reserve atomically checks the cap/expiry and holds bytes/packets for an
// in-flight delivery. The caller must Commit after the confirmation point
// succeeds or Release on any failure. A nil quota allows everything and
// returns a nil reservation.
func (q *usageQuota) Reserve(bytes, packets int64) (*usageQuotaReservation, bool) {
	if bytes < 0 || packets < 0 {
		return nil, false
	}
	if q == nil {
		return nil, true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.canUseLocked() || q.expiredAt(q.nowLocked()) {
		return nil, false
	}
	if !quotaFits(q.usedBytes, q.reservedBytes, bytes, q.maxBytes) ||
		!quotaFits(q.usedPkts, q.reservedPkts, packets, q.maxPackets) {
		return nil, false
	}
	q.reservedBytes += bytes
	q.reservedPkts += packets
	if !q.persistDebitedLocked() {
		q.reservedBytes -= bytes
		q.reservedPkts -= packets
		return nil, false
	}
	return &usageQuotaReservation{q: q, bytes: bytes, packets: packets, active: true}, true
}

// Commit converts a reserved allowance into consumed usage. It never needs a
// ledger write because Reserve already persisted the debited total.
func (r *usageQuotaReservation) Commit() {
	if r == nil || r.q == nil {
		return
	}
	r.q.mu.Lock()
	defer r.q.mu.Unlock()
	if !r.active {
		return
	}
	r.active = false
	if r.q.reservedBytes < r.bytes || r.q.reservedPkts < r.packets {
		r.q.fatalErr = fmt.Errorf("matrixlab: quota reservation underflow")
		return
	}
	r.q.reservedBytes -= r.bytes
	r.q.reservedPkts -= r.packets
	r.q.usedBytes += r.bytes
	r.q.usedPkts += r.packets
}

// Release returns a reserved allowance without consuming it. If the persistent
// ledger cannot record the refund the quota is poisoned and rejects all future
// reservations (fail closed); the on-disk debit remains conservative.
func (r *usageQuotaReservation) Release() {
	if r == nil || r.q == nil {
		return
	}
	r.q.mu.Lock()
	defer r.q.mu.Unlock()
	if !r.active {
		return
	}
	r.active = false
	if r.q.reservedBytes < r.bytes || r.q.reservedPkts < r.packets {
		r.q.fatalErr = fmt.Errorf("matrixlab: quota reservation underflow")
		return
	}
	r.q.reservedBytes -= r.bytes
	r.q.reservedPkts -= r.packets
	if !r.q.persistDebitedLocked() {
		// persistDebitedLocked already set fatalErr; fail closed.
	}
}

// Close releases the local ledger lease. It is idempotent and safe on a nil or
// memory-only quota. Any in-flight reservation at Close remains counted in the
// persisted debited total (conservative recovery).
func (q *usageQuota) Close() error {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return nil
	}
	q.closed = true
	if q.ledger != nil {
		err := q.ledger.Close()
		q.ledger = nil
		return err
	}
	return nil
}

func (q *usageQuota) Used() (bytes, packets int64) {
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.usedBytes, q.usedPkts
}

func (q *usageQuota) Reserved() (bytes, packets int64) {
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.reservedBytes, q.reservedPkts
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
	dropForward := fs.Bool("drop-forward", false, "simulate a malicious exit that drops forward data without TUN injection or success confirmation (accountability demo)")
	claimOut := fs.String("claim-out", "", "node-signed usage claim JSON output (exit position only)")
	nodeClaimOut := fs.String("node-claim-out", "", "node-signed forward usage claim JSON output (relay positions; node id = receipt pub)")
	nodeClaimOutRev := fs.String("node-claim-out-rev", "", "node-signed reverse usage claim JSON output (relay positions; node id = receipt pub)")
	grantFwdPath := fs.String("grant-fwd", "", "client-signed pre-session grant for this relay's forward service (quota enforcement + claim binding)")
	grantRevPath := fs.String("grant-rev", "", "client-signed pre-session grant for this relay's reverse service")
	quotaStateDir := fs.String("quota-state-dir", "", "directory for persistent quota ledgers and leases (default: grant file directory)")
	usageSession := fs.String("usage-session", "matrix", "usage session id")
	usageEpoch := fs.Int64("usage-epoch", 1, "usage epoch")
	usageInterval := fs.Duration("usage-interval", 200*time.Millisecond, "claim refresh interval")
	session := fs.String("session", "matrix", "metering session shared by all links")
	flow := fs.String("flow", "", "logical flow id (default: same as session)")
	receiptOut := fs.String("receipt-out", "", "verified forward batch ledger for the out link (JSONL)")
	receiptOutRev := fs.String("receipt-out-rev", "", "verified reverse batch ledger for the in link (JSONL)")
	halfOut := fs.String("half-out", "", "receiver-signed half receipts for the forward in link (JSONL)")
	halfOutRev := fs.String("half-out-rev", "", "receiver-signed half receipts for the reverse out link (JSONL)")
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

	// Pre-session grants: the client signed a hard cap before this relay
	// started. The relay checks the cap before accepting a frame, so it never
	// does the forwarding work and then discovers it cannot be paid.
	chainNodeID, err := relayChainNodeID(r)
	if err != nil {
		log.Fatalf("relay pos=%d chain node id: %v", r.Position, err)
	}
	forwardLink := relayGrantLink(*usageSession, r.Position, r.IsExit(), linkmeter.Forward)
	reverseLink := relayGrantLink(*usageSession, r.Position, r.IsExit(), linkmeter.Reverse)
	var grantFwd, grantRev *usage.Grant
	var grantFwdHash, grantRevHash string
	if *grantFwdPath != "" {
		grantFwd, grantFwdHash, err = loadRelayGrant(*grantFwdPath, *usageSession, *usageEpoch,
			chainNodeID, forwardLink, usage.DirectionForward, time.Now())
		if err != nil {
			log.Fatalf("relay pos=%d forward grant: %v", r.Position, err)
		}
	}
	if *grantRevPath != "" {
		grantRev, grantRevHash, err = loadRelayGrant(*grantRevPath, *usageSession, *usageEpoch,
			chainNodeID, reverseLink, usage.DirectionReverse, time.Now())
		if err != nil {
			log.Fatalf("relay pos=%d reverse grant: %v", r.Position, err)
		}
	}
	quotaFwd, err := openRelayUsageQuota(grantFwd, *grantFwdPath, *quotaStateDir)
	if err != nil {
		log.Fatalf("relay pos=%d forward quota: %v", r.Position, err)
	}
	quotaRev, err := openRelayUsageQuota(grantRev, *grantRevPath, *quotaStateDir)
	if err != nil {
		if quotaFwd != nil {
			_ = quotaFwd.Close()
		}
		log.Fatalf("relay pos=%d reverse quota: %v", r.Position, err)
	}
	defer func() {
		if quotaFwd != nil {
			_ = quotaFwd.Close()
		}
		if quotaRev != nil {
			_ = quotaRev.Close()
		}
	}()
	if grantFwd != nil {
		fmt.Printf("relay pos=%d forward grant: node=%s link=%s max_bytes=%d max_packets=%d expiry=%d hash=%s\n",
			r.Position, chainNodeID, forwardLink, grantFwd.MaxBytes, grantFwd.MaxPackets, grantFwd.Expiry, grantFwdHash)
	}
	if grantRev != nil {
		fmt.Printf("relay pos=%d reverse grant: node=%s link=%s max_bytes=%d max_packets=%d expiry=%d hash=%s\n",
			r.Position, chainNodeID, reverseLink, grantRev.MaxBytes, grantRev.MaxPackets, grantRev.Expiry, grantRevHash)
	}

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
	if *halfOut != "" {
		if err := inFwdRecv.OpenHalfLedger(*halfOut); err != nil {
			log.Fatalf("relay pos=%d half ledger: %v", r.Position, err)
		}
		defer inFwdRecv.Close()
	}
	if *halfOutRev != "" && outRevRecv != nil {
		if err := outRevRecv.OpenHalfLedger(*halfOutRev); err != nil {
			log.Fatalf("relay pos=%d reverse half ledger: %v", r.Position, err)
		}
		defer outRevRecv.Close()
	}

	// Relay node claims: the relay signs its own downstream-confirmed service
	// volume with its receipt key. The node id is hex(receipt_pub), the same
	// self-certifying id the client uses in the per-node grant. The exit's old
	// -claim-out path above is intentionally untouched.
	nodeClaimStats := func(dir linkmeter.Direction) (int64, int64) {
		if dir == linkmeter.Forward {
			if outFwdSend != nil {
				st := outFwdSend.Status()
				return st.Bytes, st.Packets
			}
			// Exit position: its forward service is the L2 forward data it
			// committed on the in link after a successful local delivery (TUN
			// write, or non-TUN echo send in tests).
			c := inFwdRecv.Counters().Forward
			return int64(c.WireBytes), int64(c.Frames)
		}
		st := inRevSend.Status()
		return st.Bytes, st.Packets
	}
	writeNodeClaim := func(path string, dir linkmeter.Direction) error {
		bytes, packets := nodeClaimStats(dir)
		link, direction, grantHash := forwardLink, usage.DirectionForward, grantFwdHash
		if dir == linkmeter.Reverse {
			link, direction, grantHash = reverseLink, usage.DirectionReverse, grantRevHash
		}
		claim := signNodeClaim(*usageSession, *usageEpoch, r.ReceiptPub, recvKey, link, direction, grantHash, bytes, packets)
		return writeUsageJSON(path, claim)
	}
	var nodeClaimFwd, nodeClaimRev *usageWriter
	if *nodeClaimOut != "" {
		if err := writeNodeClaim(*nodeClaimOut, linkmeter.Forward); err != nil {
			log.Fatalf("relay pos=%d node forward claim: %v", r.Position, err)
		}
		nodeClaimFwd = startUsageWriter(*usageInterval, func() error {
			return writeNodeClaim(*nodeClaimOut, linkmeter.Forward)
		})
	}
	if *nodeClaimOutRev != "" {
		if err := writeNodeClaim(*nodeClaimOutRev, linkmeter.Reverse); err != nil {
			log.Fatalf("relay pos=%d node reverse claim: %v", r.Position, err)
		}
		nodeClaimRev = startUsageWriter(*usageInterval, func() error {
			return writeNodeClaim(*nodeClaimOutRev, linkmeter.Reverse)
		})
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
	rs.quotaFwd = quotaFwd
	rs.quotaRev = quotaRev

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

	// Only the exit position decrypts payload and can claim usage. The legacy
	// forward claim advances only after the exit forward confirmation point (a
	// complete local TUN write, or a complete non-TUN echo send in tests); it
	// never claims that a public destination received the packet. It is signed
	// by and identifies the exit's Ed25519 receipt key, matching the canonical
	// chain NodeID, the pre-session grant Node and the node report Node.
	var exitBytes, exitPackets atomic.Int64
	var claimWriter *usageWriter
	var writeClaim func() error
	var claimNode string
	if r.IsExit() && *claimOut != "" {
		claimNode = hex.EncodeToString(r.ReceiptPub)
		writeClaim = func() error {
			claim := usage.Claim{
				Version:    usage.ClaimSchemaVersion,
				Session:    *usageSession,
				Node:       claimNode,
				Link:       linkmeter.LinkID(*usageSession, r.Position),
				Direction:  usage.DirectionForward,
				Epoch:      *usageEpoch,
				Bytes:      exitBytes.Load(),
				Packets:    exitPackets.Load(),
				GrantHash:  grantFwdHash,
				ReceiptPub: r.ReceiptPub,
				Pub:        recvKey.Pub,
			}
			usage.SignClaim(&claim, recvKey.Priv)
			return writeUsageJSON(*claimOut, claim)
		}
		if err := writeClaim(); err != nil {
			log.Fatalf("usage claim: %v", err)
		}
		claimWriter = startUsageWriter(*usageInterval, writeClaim)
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
		if err := inFwdRecv.Close(); err != nil {
			log.Printf("relay pos=%d half ledger close: %v", r.Position, err)
		}
		if outRevRecv != nil {
			if err := outRevRecv.Close(); err != nil {
				log.Printf("relay pos=%d reverse half ledger close: %v", r.Position, err)
			}
		}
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
		if nodeClaimFwd != nil {
			nodeClaimFwd.stop()
		}
		if nodeClaimRev != nil {
			nodeClaimRev.stop()
		}
		if *nodeClaimOut != "" {
			if err := writeNodeClaim(*nodeClaimOut, linkmeter.Forward); err != nil {
				log.Printf("relay pos=%d node forward claim: %v", r.Position, err)
			} else {
				b, p := nodeClaimStats(linkmeter.Forward)
				fmt.Printf("relay pos=%d node forward claim bytes=%d packets=%d node=%s\n",
					r.Position, b, p, hex.EncodeToString(r.ReceiptPub))
			}
		}
		if *nodeClaimOutRev != "" {
			if err := writeNodeClaim(*nodeClaimOutRev, linkmeter.Reverse); err != nil {
				log.Printf("relay pos=%d node reverse claim: %v", r.Position, err)
			} else {
				b, p := nodeClaimStats(linkmeter.Reverse)
				fmt.Printf("relay pos=%d node reverse claim bytes=%d packets=%d node=%s\n",
					r.Position, b, p, hex.EncodeToString(r.ReceiptPub))
			}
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
		if quotaFwd != nil {
			if err := quotaFwd.Close(); err != nil {
				log.Printf("relay pos=%d forward quota close: %v", r.Position, err)
			}
		}
		if quotaRev != nil {
			if err := quotaRev.Close(); err != nil {
				log.Printf("relay pos=%d reverse quota close: %v", r.Position, err)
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
			const revTag = uint64(1)
			for {
				n, err := tunDev.Read(buf)
				if err != nil {
					return
				}
				if n == 0 {
					continue
				}
				// The session reverse key is established by session-init/ack
				// before any forward data can arrive. Without a session there is
				// no reverse key and the packet is dropped, never sealed with an
				// unauthenticated fallback.
				enc, seq, err := rs.sealReverse(buf[:n], frame.TypeReply, revTag)
				if err != nil {
					continue
				}
				reservation, ok := quotaRev.Reserve(int64(len(enc)), 1)
				if !ok {
					log.Printf("relay pos=%d reverse quota exhausted or expired: drop reply bytes=%d", r.Position, len(enc))
					continue
				}
				out, err := encodePaddedFrame(rs.pad, enc, frame.TypeReply, revTag, seq, keys.revOut, keys.outRev)
				if err != nil {
					reservation.Release()
					continue
				}
				rs.stats.recordData(false, true, n, len(enc), len(out))
				// Existing best-effort boundary: the reverse frame has been sealed
				// (advancing the reverse sender seq) and handed to send; this path
				// has no confirmed UDP write receipt, so Commit after send preserves
				// the prior accounting boundary.
				send(conn, out, r.Prev)
				reservation.Commit()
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
				var exitWriter exitPacketWriter
				if tunDev != nil {
					exitWriter = tunDev
				}
				// No exit TUN: echo the plaintext so the non-TUN client mode
				// can still exercise the same single-layer path. This callback
				// succeeds only after the complete echo frame is handed to the
				// UDP socket; it confirms this test echo path, not a public
				// destination and not a TUN write.
				echo := func(payload []byte) error {
					return sendExitEcho(rs, payload, af.Tag, r.Prev, conn.WriteToUDP)
				}
				res, err := rs.handleExitForward(af, exitForwardConfig{
					quota:    quotaFwd,
					writer:   exitWriter,
					drop:     *dropForward,
					echo:     echo,
					frameLen: frameLen,
					onDelivered: func(d exitForwardResult) {
						// Exit forward confirmation point: only after the full
						// TUN write (or non-TUN echo send) succeeded do the L2
						// receiver Accept/receipt, exit usage claim counters and
						// quota commit advance. The receipt/ack confirms only a
						// local TUN write, never public-destination delivery.
						exitBytes.Add(d.WireBytes)
						exitPackets.Add(1)
						rs.stats.recordData(true, false, d.PlainBytes, int(d.WireBytes), frameLen)
					},
				})
				if err != nil {
					log.Printf("relay pos=%d drop exit data seq=%d: %v", r.Position, af.Seq, err)
					continue
				}
				if res.Delivered {
					rs.setPeer(rs.inFwdRecv, remote)
				}
				sendBatches(remote, res.Batches, keys.revOut, keys.outRev)
				if res.Dropped {
					log.Printf("relay pos=%d drop-forward seq=%d: not written to TUN and not confirmed", r.Position, af.Seq)
				}
				continue
			}

			batches, fresh, err := rs.acceptForwardWithQuota(af, remote, quotaFwd)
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
			batches, fresh, err := rs.acceptReverseWithQuota(af, remote, quotaRev)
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

// sendExitEcho performs the production non-TUN Exit echo send for one forward
// payload. It returns nil only after the complete echo frame was built and
// writeToUDP reported a complete write (err == nil and n == len(out)).
//
// sealReverse allocates/records the reverse sender sequence before the UDP
// write, so a failed echo send can leave a pending reverse sender ledger entry;
// this function preserves that existing protocol behavior rather than rolling
// the reverse sequence back.
func sendExitEcho(rs *relaySession, payload []byte, tag uint64, prev string, writeToUDP func([]byte, *net.UDPAddr) (int, error)) error {
	enc, seq, err := rs.sealReverse(payload, frame.TypeReply, tag)
	if err != nil {
		return err
	}
	out, err := encodePaddedFrame(rs.pad, enc, frame.TypeReply, tag, seq, rs.keys.revOut, rs.keys.outRev)
	if err != nil {
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", prev)
	if err != nil {
		return err
	}
	wn, err := writeToUDP(out, addr)
	if err != nil {
		return err
	}
	if wn != len(out) {
		return fmt.Errorf("short UDP echo write: wrote %d of %d bytes", wn, len(out))
	}
	rs.stats.recordData(false, true, len(payload), len(enc), len(out))
	return nil
}

// writeUsageJSON replaces path atomically (temp file + rename) so a reader can
// never observe a half-written signed grant/claim while a periodic writer runs.
// signNodeClaim builds the relay's own usage claim. The relay signs with the
// receipt key it already owns; Node and ReceiptPub are its self-certifying
// receipt public key, so the claim cannot be confused with the client key.
func signNodeClaim(session string, epoch int64, receiptPub []byte, key linkmeter.Key, link, direction, grantHash string, bytes, packets int64) usage.Claim {
	claim := usage.Claim{
		Version:    usage.ClaimSchemaVersion,
		Session:    session,
		Node:       hex.EncodeToString(receiptPub),
		Link:       link,
		Direction:  direction,
		Epoch:      epoch,
		Bytes:      bytes,
		Packets:    packets,
		GrantHash:  grantHash,
		ReceiptPub: append([]byte(nil), receiptPub...),
		Pub:        append([]byte(nil), key.Pub...),
	}
	usage.SignClaim(&claim, key.Priv)
	return claim
}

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
	usageBudget := fs.String("usage-budget", "client-budget", "budget subject bound into grants")
	grantPrice := fs.Int64("grant-price", 1, "per-byte price in the legacy exit grant")
	grantTTL := fs.Duration("grant-ttl", time.Hour, "legacy exit grant expiry from now")
	usageInterval := fs.Duration("usage-interval", 200*time.Millisecond, "grant refresh interval")
	usageKeyHex := fs.String("usage-key", "", "optional Ed25519 usage private key (hex seed or private key)")
	auditCandidatesOut := fs.String("audit-candidates-out", "", "client-side randomized-audit candidate JSON output (TUN mode)")
	auditCommitmentOut := fs.String("audit-commitment-out", "", "signed sampling commitment JSON output (TUN mode)")
	auditTier := fs.String("audit-tier", "basic", "audit service tier: basic|standard|high_assurance")
	auditIdle := fs.Duration("audit-idle", 2*time.Second, "TCP idle window before classifying NO_RESPONSE")
	requiredTier := fs.String("required-tier", "", "require the exit to advertise at least this service tier")
	admissionStatusFile := fs.String("admission-status-file", "", "JSON map of node/operator id -> NORMAL|WATCH|RESTRICTED|SUSPENDED|SLASHED")
	session := fs.String("session", "matrix", "metering session shared by all links")
	flow := fs.String("flow", "", "logical flow id (default: same as session)")
	receiptOut := fs.String("receipt-out", "", "verified L0 forward batch ledger (JSONL)")
	halfOut := fs.String("half-out", "", "receiver-signed half receipts for L0 reverse (JSONL)")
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
	admissionStatus, err := loadAdmissionStatus(*admissionStatusFile)
	if err != nil {
		log.Fatalf("client admission: %v", err)
	}
	if err := checkExitAdmission(c, *requiredTier, admissionStatus); err != nil {
		log.Fatalf("client admission: %v", err)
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
	if *halfOut != "" {
		if err := revRecv.OpenHalfLedger(*halfOut); err != nil {
			log.Fatalf("matrix client half ledger: %v", err)
		}
		defer revRecv.Close()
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
	var auditTracker *flowTracker
	var finalAudit func()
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
		// Client-side randomized audit is opt-in. It observes the same TUN
		// packets the data plane already forwards; it never delays forwarding
		// and never sends anything to the Exit.
		if *auditCandidatesOut != "" || *auditCommitmentOut != "" {
			if *auditCandidatesOut == "" || *auditCommitmentOut == "" {
				log.Fatal("client audit: set both -audit-candidates-out and -audit-commitment-out")
			}
			if *usageKeyHex == "" {
				log.Fatal("client audit: -usage-key is required to sign the sampling commitment")
			}
			_, auditPriv, err := usageEd25519(*usageKeyHex)
			if err != nil {
				log.Fatalf("client audit key: %v", err)
			}
			auditTracker = newFlowTracker(*session, *usageClient, auditNodeID(c), *usageEpoch)
			finalAudit = func() {
				if err := auditTracker.WriteOutputs(*auditCandidatesOut, *auditCommitmentOut, *auditTier, auditPriv, time.Now(), *auditIdle); err != nil {
					log.Printf("matrix client audit: %v", err)
				}
			}
		}
		if *usageOut != "" {
			grantPub, grantPriv, err := usageEd25519(*usageKeyHex)
			if err != nil {
				log.Fatal(err)
			}
			// The legacy dynamic grant names the exit by the same canonical
			// Ed25519 receipt-pub node id used by grants, claims and reports.
			if len(c.ExitReceiptPub) != ed25519.PublicKeySize {
				log.Fatal("matrix client usage grant: runtime file lacks exit_receipt_pub; re-run resolve")
			}
			node := hex.EncodeToString(c.ExitReceiptPub)
			exitLink := linkmeter.LinkID(*usageSession, 2)
			nonceBytes := make([]byte, 16)
			if _, err := rand.Read(nonceBytes); err != nil {
				log.Fatalf("usage grant nonce: %v", err)
			}
			grantNonce := hex.EncodeToString(nonceBytes)
			grantExpiry := time.Now().Add(*grantTTL).Unix()
			writeGrant := func() error {
				grant := usage.Grant{
					Version:       usage.GrantSchemaVersion,
					GrantVersion:  1,
					Session:       *usageSession,
					Client:        *usageClient,
					BudgetSubject: *usageBudget,
					Node:          node,
					Link:          exitLink,
					Direction:     usage.DirectionForward,
					Epoch:         *usageEpoch,
					MaxBytes:      usageBytes.Load(),
					MaxPackets:    usagePackets.Load(),
					Price:         *grantPrice,
					Expiry:        grantExpiry,
					Nonce:         grantNonce,
					ReceiptPub:    c.ReceiptPub,
					Pub:           grantPub,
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
					if auditTracker != nil && len(plain) > 0 {
						auditTracker.ObserveReverse(plain, time.Now())
					}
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
		if err := revRecv.Close(); err != nil {
			log.Printf("matrix client half ledger close: %v", err)
		}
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
		if finalAudit != nil {
			finalAudit()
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
		mtu := c.MTU
		if mtu <= 0 {
			mtu = 1500
		}
		buf := make([]byte, mtu)
		for {
			nn, err := tunDev.Read(buf)
			if err != nil {
				break
			}
			if nn == 0 {
				continue
			}
			if auditTracker != nil {
				auditTracker.ObserveForward(buf[:nn], time.Now())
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
	tier := fs.String("tier", "basic", "public advertised service tier: basic|standard|high_assurance (relays only)")
	operatorID := fs.String("operator-id", "", "public stable-ish operator id for audit/admission (relays only; empty = per-epoch key only)")
	maxPaths := fs.Int("max-paths", 8, "public max concurrent paths per epoch (0 = no path capacity)")
	maxBytes := fs.Uint64("max-bytes", 0, "public max admitted wire bytes per epoch (0 = no byte capacity)")
	price := fs.Uint64("price", 0, "public opaque relay price unit (0 = free)")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap; submit under a random token")
	dkgFile := fs.String("dkg", "", "Scheme C DKG file; encrypt the submitted public key")
	privateMode := fs.Bool("private", false, "Stage P1 private-routing mode: clients upload only encrypted subc: (no plaintext rcpt:); relays emit RelayDescriptor instead of unsigned DHT meta:/rcpt:")
	gateway := fs.String("gateway", "", "optional TLS+ECH gateway listen address advertised in RelayDescriptor (-private relay mode)")
	out := fs.String("out", "/tmp/dvpn-matrix-dist", "output directory")
	fs.Parse(args)
	if *label == "" {
		log.Fatal("init: -label required (local only)")
	}
	if *maxPaths < 0 {
		log.Fatal("init: -max-paths must be >= 0")
	}
	if torpath.TierRank(*tier) < 0 {
		log.Fatalf("init: unknown -tier %q", *tier)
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
		AS: *asName, Online: *online, Stake: *stake, Tier: *tier,
		OperatorID: *operatorID,
		MaxPaths:   *maxPaths, MaxBytes: *maxBytes, Price: *price,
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
	if *privateMode {
		if *kind == "relay" {
			desc := privroute.RelayDescriptor{
				Pub:        p.Pub(),
				ReceiptPub: p.ReceiptPub(),
				Addr:       *ip,
				Gateway:    *gateway,
				AS:         p.Meta.AS,
				OperatorID: p.Meta.OperatorID,
				Tier:       p.Meta.Tier,
				Stake:      p.Meta.Stake,
				MaxPaths:   p.Meta.MaxPaths,
				MaxBytes:   p.Meta.MaxBytes,
				Price:      p.Meta.Price,
				Status:     torpath.StatusNormal,
			}
			db, err := json.MarshalIndent(desc, "", "  ")
			if err != nil {
				log.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(*out, "desc-"+*label+".json"), db, 0o644); err != nil {
				log.Fatal(err)
			}
			fmt.Printf("init -private label=%s kind=relay: wrote descriptor desc-%s.json (no unsigned DHT meta:/rcpt: published)\n", *label, *label)
		} else if *dhtBootstrap != "" {
			if *dkgFile == "" {
				log.Fatal("init -private -kind client: -dkg is required to encrypt client submission")
			}
			d, err := threshold.LoadPublicDKG(*dkgFile, threshold.NewSuite())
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
			token := make([]byte, 32)
			if _, err := rand.Read(token); err != nil {
				log.Fatal(err)
			}
			tok := hex.EncodeToString(token)
			tokenFile := filepath.Join(*out, "token-c-"+tok[:16]+".hex")
			if err := os.WriteFile(tokenFile, []byte(tok), 0o644); err != nil {
				log.Fatal(err)
			}
			if err := dhtPutTTL("subc:"+tok, raw, *dhtBootstrap, 24*time.Hour); err != nil {
				log.Fatalf("dht subc: %v", err)
			}
			fmt.Printf("init -private label=%s kind=client: encrypted submission in DHT under random token (no plaintext rcpt: published)\n", *label)
		}
		fmt.Printf("init label=%s kind=%s pub=%x receipt_pub=%x as=%q online=%v stake=%d max_paths=%d max_bytes=%d price=%d\n",
			*label, *kind, p.Pub(), p.ReceiptPub(), p.Meta.AS, p.Meta.Online, p.Meta.Stake, p.Meta.MaxPaths, p.Meta.MaxBytes, p.Meta.Price)
		return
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
		// key (relays only). It necessarily links the temporary key to an
		// AS/stake/capacity fingerprint; see setup.RelayMeta.
		if *kind == "relay" {
			metaJSON, err := relayMetaRecord(p)
			if err != nil {
				log.Fatal(err)
			}
			if err := dhtPut("meta:"+hex.EncodeToString(p.Pub()), metaJSON, *dhtBootstrap); err != nil {
				log.Fatalf("dht relay meta: %v", err)
			}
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
	asToken := fs.String("as-token", "", "optional shared bearer token for AS POST /partial")
	asTokenFile := fs.String("as-token-file", "", "optional file containing bearer token for AS POST /partial")
	asTimeout := fs.Duration("as-timeout", 10*time.Second, "timeout per AS HTTP request")
	publication := fs.String("publication", "", "public evidence bundle output (default: <matrix dir>/publication.json)")
	minStake := fs.Uint64("min-stake", torpath.DefaultMinStake, "minimum public relay stake for selection")
	reuseCap := fs.Int("reuse-cap", torpath.DefaultReuseCap, "max rows a relay may appear in this epoch")
	requiredTier := fs.String("required-tier", "", "minimum advertised service tier for every relay in the matrix")
	statusFile := fs.String("status-file", "", "optional JSON map of relay pub -> NORMAL/WATCH/RESTRICTED/...; restricted relays are excluded before selection")
	out := fs.String("out", "/tmp/dvpn-matrix-dist/matrix.json", "matrix output")
	fs.Parse(args)
	if *reuseCap <= 0 {
		log.Fatalf("publish: -reuse-cap must be positive, got %d", *reuseCap)
	}
	if *requiredTier != "" && torpath.TierRank(*requiredTier) < 0 {
		log.Fatalf("publish: unknown -required-tier %q", *requiredTier)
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
	token := strings.TrimSpace(*asToken)
	if *asTokenFile != "" {
		b, err := os.ReadFile(*asTokenFile)
		if err != nil {
			log.Fatalf("publish: read -as-token-file: %v", err)
		}
		token = strings.TrimSpace(string(b))
	}
	if err := publishSchemeC(*dir, *dhtBootstrap, *dkgFile, *out, *publication, []string{*as0, *as1}, *asTimeout,
		publishOptions{MinStake: *minStake, ReuseCap: *reuseCap,
			RequiredTier: *requiredTier, StatusFile: *statusFile, ASToken: token}); err != nil {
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
		err = n.Discover(bootstrap)
		if err == nil {
			err = n.PutReliable(key, val, 3)
			time.Sleep(100 * time.Millisecond)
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
	if err := n.Discover(bootstrap); err != nil {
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
