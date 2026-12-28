package onioncircuit

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/padding"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

// FrameConn is the abstract packet/frame transport between Client and Entry
// (either a direct UDP socket or a matrixgate TLS 1.3 + ECH framed stream).
type FrameConn interface {
	ReadFrame() ([]byte, error)
	WriteFrame(b []byte) error
	Close() error
}

// UDPFrameConn adapts a connected net.UDPConn to FrameConn.
type UDPFrameConn struct {
	Conn *net.UDPConn
}

func (u *UDPFrameConn) ReadFrame() ([]byte, error) {
	buf := make([]byte, 65535)
	n, err := u.Conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (u *UDPFrameConn) WriteFrame(b []byte) error {
	_, err := u.Conn.Write(b)
	return err
}

func (u *UDPFrameConn) Close() error { return u.Conn.Close() }

func (u *UDPFrameConn) SetReadDeadline(t time.Time) error { return u.Conn.SetReadDeadline(t) }

// WireObserver is an optional diagnostic hook invoked whenever a RelayNode
// sends a packet to the next hop (used by tests to verify zero wire-level
// correlation across Link 0, Link 1, and Link 2).
type WireObserver func(relayLabel string, hop uint8, dir string, wire []byte)

const (
	// DefaultCircuitIdleTimeout reaps circuits that see no control or data
	// traffic (e.g. client crashed without sending CmdDestroy).
	DefaultCircuitIdleTimeout = 5 * time.Minute

	// DefaultCircuitGCInterval is how often a RelayNode sweeps expired and
	// idle circuits from byUp/byDown.
	DefaultCircuitGCInterval = 15 * time.Second

	// DefaultMaxCircuits bounds concurrent circuits on one RelayNode to prevent
	// memory exhaustion.
	DefaultMaxCircuits = 4096
)

// circuitHop holds one relay's per-circuit state. A single RelayNode can hold
// many concurrent circuitHops across different roles (hop 0, 1, or 2).
type circuitHop struct {
	directory                           *privroute.RelayDirectory
	standby                             [3]standbySlot // up reverse, down forward, down reverse
	streaming                           bool
	streamFwd, streamRev, streamInstall sync.Mutex
	reverseInstall                      installHook
	upCircID                            CircID
	upAddr                              *net.UDPAddr
	downCircID                          CircID
	downAddr                            *net.UDPAddr
	downReady                           bool

	hop        uint8
	epoch      uint64
	expiresAt  int64
	createdAt  time.Time
	nextPub    []byte
	lastActive atomic.Int64 // unix nanoseconds
	ctrlPadLen int          // non-zero when upstream uses fixed-size control frames (e.g. 1200B matrixgate)
	keys       *HopKeys
	fwdReplay  *ReplayWindow
	revSeq     atomic.Uint64

	// Stage P4 optional per-link bilateral metering state (guarded by meterMu).
	ctx            context.Context
	cancel         context.CancelFunc
	meterMu        sync.RWMutex
	upReceiptPub   ed25519.PublicKey
	downReceiptPub ed25519.PublicKey
	upFwdRecv      *onionmeter.ReceiverMeter
	upRevSend      *onionmeter.SenderMeter
	upRevQ         chan []byte
	downFwdSend    *onionmeter.SenderMeter
	downFwdQ       chan []byte
	downRevRecv    *onionmeter.ReceiverMeter
	exitFwdCircID  CircID                  // independent hop-local CircID for optional 6th Exit FORWARD Grant
	exitFwdSend    *onionmeter.SenderMeter // response-coupled Exit FORWARD meter (only active when client funds voucherSubExitFwd)
	pendingDownFwd *onionmeter.LinkGrant   // Scheme A: paired Escrow-backed grants before CmdLinkHello v3
	pendingDownRev *onionmeter.LinkGrant
	downInstallMu  sync.Mutex
	installAckCh   chan []byte
	lastBPSent     atomic.Int64 // unix nanos for rate-limiting CmdBackpressure
}

// RelayStats tracks per-relay circuit and data-plane counters.
type RelayStats struct {
	ForwardQuotaWaits, ReverseQuotaWaits atomic.Uint64
	ForwardWaitUS, ReverseWaitUS         atomic.Uint64
	CircuitsCreated                      atomic.Uint64
	CircuitsReaped                       atomic.Uint64
	TicketsRejected                      atomic.Uint64
	FwdFrames                            atomic.Uint64
	FwdBytes                             atomic.Uint64
	RevFrames                            atomic.Uint64
	RevBytes                             atomic.Uint64
	DroppedAuth                          atomic.Uint64
	MeterDropped                         atomic.Uint64
	GrantExhaustedDropped                atomic.Uint64
	EarlyDropped                         atomic.Uint64
	QueueOverflowDropped                 atomic.Uint64
	BackpressureSent                     atomic.Uint64
	BackpressureRecv                     atomic.Uint64
	ReceiptsSigned                       atomic.Uint64
	GrantsRecorded                       atomic.Uint64
}

// RelayNode is a multi-circuit Stage P2/P3 onion relay. It needs ONLY its own
// static X25519 private key and the public DKG file (dkg.json); its role per
// circuit (Entry=0, Middle=1, Exit=2) and next hop come strictly from the
// verified 2-of-3 AS-committee-signed HopTicket.
type RelayNode struct {
	LoadDirectory   func() (*privroute.RelayDirectory, error)
	Label           string
	Suite           *edwards25519.SuiteEd25519
	PubDKG          *threshold.PublicDKG
	RelayPriv       []byte
	RelayPub        []byte
	OnExitPacket    func(circID CircID, payload []byte)
	OnCircuitClosed func(circID CircID)
	Observer        WireObserver
	WireDropHook    func(label string, cmd byte, raw []byte) bool // test-only fault injection: return true to simulate UDP drop
	Meter           *MeterConfig
	IdleTimeout     time.Duration
	MaxCircuits     int
	Stats           RelayStats

	conn        *net.UDPConn
	replayGuard *privroute.TicketReplayGuard

	mu         sync.RWMutex
	byUp       map[CircID]*circuitHop
	byDown     map[CircID]*circuitHop
	receiptsMu sync.Mutex
	receipts   map[string]*onionmeter.LinkReceipt
	grantsMu   sync.Mutex
	grants     map[string]*onionmeter.LinkGrant
	batcherMu  sync.Mutex
	batcher    *receiptBatcher

	done             chan struct{}
	startOnce        sync.Once
	closeOnce        sync.Once
	observedRoleMask atomic.Uint32

	obsMu       sync.Mutex
	obsRing     [wireObsRingSize]rawWireCapture
	obsCount    uint64
	obsLastNano int64
	obsLastDir  string
}

// NewRelayNode starts a multi-circuit onion relay listening on listenAddr.
func NewRelayNode(label, listenAddr string, relayPriv []byte, pubDKG *threshold.PublicDKG, onExit func(CircID, []byte)) (*RelayNode, error) {
	return NewRelayNodeWithGuard(label, listenAddr, relayPriv, pubDKG, onExit, nil)
}

// NewRelayNodeWithGuard starts a multi-circuit onion relay with an optional
// persistent TicketReplayGuard.
func NewRelayNodeWithGuard(label, listenAddr string, relayPriv []byte, pubDKG *threshold.PublicDKG, onExit func(CircID, []byte), guard *privroute.TicketReplayGuard) (*RelayNode, error) {
	r, err := BindRelayNodeWithGuard(label, listenAddr, relayPriv, pubDKG, onExit, guard)
	if err == nil {
		r.Start()
	}
	return r, err
}

// BindRelayNodeWithGuard leaves packet processing stopped so the CLI can
// install the meter, signed directory source and callbacks before any probes.
func BindRelayNodeWithGuard(label, listenAddr string, relayPriv []byte, pubDKG *threshold.PublicDKG, onExit func(CircID, []byte), guard *privroute.TicketReplayGuard) (*RelayNode, error) {
	if pubDKG == nil {
		return nil, errors.New("onioncircuit: nil public DKG")
	}
	if err := pubDKG.Validate(); err != nil {
		return nil, fmt.Errorf("onioncircuit: public DKG: %w", err)
	}
	privKey, err := ecdh.X25519().NewPrivateKey(relayPriv)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: invalid relay X25519 priv: %w", err)
	}
	uaddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		return nil, err
	}
	if guard == nil {
		guard = privroute.NewTicketReplayGuard()
	}
	r := &RelayNode{
		Label:        label,
		Suite:        threshold.NewSuite(),
		PubDKG:       pubDKG,
		RelayPriv:    append([]byte(nil), relayPriv...),
		RelayPub:     privKey.PublicKey().Bytes(),
		OnExitPacket: onExit,
		IdleTimeout:  DefaultCircuitIdleTimeout,
		MaxCircuits:  DefaultMaxCircuits,
		conn:         conn,
		replayGuard:  guard,
		byUp:         make(map[CircID]*circuitHop),
		byDown:       make(map[CircID]*circuitHop),
		receipts:     make(map[string]*onionmeter.LinkReceipt),
		grants:       make(map[string]*onionmeter.LinkGrant),
		done:         make(chan struct{}),
	}
	return r, nil
}

func (r *RelayNode) Start() {
	r.startOnce.Do(func() {
		go r.serve()
		go r.gcLoop()
	})
}

// Receipts returns a deterministic sorted snapshot of all dual-signed
// LinkReceipts archived by this relay across active and closed circuits.
func (r *RelayNode) getReceiptBatcher() *receiptBatcher {
	if r.Meter == nil || !r.Meter.batchArchivingEnabled() {
		return nil
	}
	r.batcherMu.Lock()
	defer r.batcherMu.Unlock()
	if r.batcher != nil {
		return r.batcher
	}
	b, err := newReceiptBatcher(
		"relay "+r.Label,
		r.Meter.ReceiptWALPath,
		r.Meter.ReceiptBatchSize,
		r.Meter.ReceiptFlushInterval,
		r.Meter.ArchiveReceipt,
	)
	if err != nil {
		log.Printf("onion relay %s: open receipt WAL %q failed: %v", r.Label, r.Meter.ReceiptWALPath, err)
		return nil
	}
	if b.WAL() != nil {
		if existing, aerr := b.WAL().AllReceipts(); aerr == nil && len(existing) > 0 {
			r.receiptsMu.Lock()
			for _, rcpt := range existing {
				if rcpt == nil {
					continue
				}
				key := rcpt.LinkKey()
				if cur, ok := r.receipts[key]; !ok || rcpt.Seq >= cur.Seq {
					r.receipts[key] = rcpt.Clone()
				}
			}
			r.receiptsMu.Unlock()
		}
	}
	r.batcher = b
	return b
}

// InitReceiptWAL eagerly opens the configured ReceiptWAL (if any) and hydrates
// previously durable dual-signed LinkReceipts into memory so a relay restart
// never overwrites receipts.json with an empty array on SIGUSR1 or shutdown.
func (r *RelayNode) InitReceiptWAL() {
	_ = r.getReceiptBatcher()
}

// LoadArchivedGrants hydrates previously persisted LinkGrants into memory
// (used on relay restart so grants.json and UI summaries remain intact).
func (r *RelayNode) LoadArchivedGrants(grants []*onionmeter.LinkGrant) {
	if len(grants) == 0 {
		return
	}
	r.grantsMu.Lock()
	defer r.grantsMu.Unlock()
	for _, g := range grants {
		if g == nil || g.GrantHash == "" {
			continue
		}
		if _, ok := r.grants[g.GrantHash]; !ok {
			r.grants[g.GrantHash] = g.Clone()
		}
	}
}

func (r *RelayNode) flushReceiptBatch() {
	r.batcherMu.Lock()
	b := r.batcher
	r.batcherMu.Unlock()
	if b != nil {
		_ = b.Flush()
	}
}

func (r *RelayNode) newSenderMeter(grant *onionmeter.LinkGrant, peerStatus string) (*onionmeter.SenderMeter, error) {
	wcfg := r.Meter.creditWindowFor(peerStatus)
	if r.Meter.StreamPolicy != "" {
		wcfg.WaitForRenewal = true
		reverse := grant.Direction == onionmeter.DirectionReverse
		wcfg.OnRenewalWait = func(d time.Duration) {
			if reverse {
				r.Stats.ReverseQuotaWaits.Add(1)
				r.Stats.ReverseWaitUS.Add(uint64(d.Microseconds()))
			} else {
				r.Stats.ForwardQuotaWaits.Add(1)
				r.Stats.ForwardWaitUS.Add(uint64(d.Microseconds()))
			}
		}
	}
	if b := r.getReceiptBatcher(); b != nil {
		wcfg.ArchiveLookup = b.LookupByGrant
	}
	return onionmeter.NewSenderMeterForGrant(grant, wcfg, r.Meter.ReceiptPriv)
}

func (r *RelayNode) Receipts() []*onionmeter.LinkReceipt {
	r.flushReceiptBatch()
	r.receiptsMu.Lock()
	defer r.receiptsMu.Unlock()
	keys := make([]string, 0, len(r.receipts))
	for k := range r.receipts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*onionmeter.LinkReceipt, 0, len(keys))
	for _, k := range keys {
		out = append(out, r.receipts[k].Clone())
	}
	return out
}

// Grants returns a deterministic sorted snapshot of all verified LinkGrants
// archived by this relay across active and closed circuits.
func (r *RelayNode) Grants() []*onionmeter.LinkGrant {
	r.grantsMu.Lock()
	defer r.grantsMu.Unlock()
	keys := make([]string, 0, len(r.grants))
	for k := range r.grants {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*onionmeter.LinkGrant, 0, len(keys))
	for _, k := range keys {
		out = append(out, r.grants[k].Clone())
	}
	return out
}

func (r *RelayNode) archiveGrant(g *onionmeter.LinkGrant) {
	if g == nil {
		return
	}
	cp := g.Clone()
	r.grantsMu.Lock()
	_, existed := r.grants[cp.GrantHash]
	r.grants[cp.GrantHash] = cp
	r.grantsMu.Unlock()
	if !existed {
		r.Stats.GrantsRecorded.Add(1)
		if r.Meter != nil && r.Meter.OnGrant != nil {
			r.Meter.OnGrant(cp.Clone())
		}
	}
}

func (r *RelayNode) storeArchivedReceiptMemory(rcpt *onionmeter.LinkReceipt) {
	if rcpt == nil {
		return
	}
	cp := rcpt.Clone()
	key := cp.LinkKey()
	r.receiptsMu.Lock()
	if cur, ok := r.receipts[key]; !ok || cp.Seq >= cur.Seq {
		r.receipts[key] = cp
	}
	r.receiptsMu.Unlock()
	r.Stats.ReceiptsSigned.Add(1)
	if r.Meter != nil && r.Meter.OnReceipt != nil {
		r.Meter.OnReceipt(cp.Clone())
	}
}

// archiveReceipt persists rcpt into the relay's receipt archive (invoking the
// optional fallible ArchiveReceipt hook first). Only if archiving returns nil
// may the sender mark the receipt archived and send CmdMeterAckConfirm (D-4B).
func (r *RelayNode) archiveReceipt(rcpt *onionmeter.LinkReceipt) error {
	if rcpt == nil {
		return nil
	}
	cp := rcpt.Clone()
	if r.Meter != nil && r.Meter.ArchiveReceipt != nil {
		if err := r.Meter.ArchiveReceipt(cp.Clone()); err != nil {
			return err
		}
	}
	r.storeArchivedReceiptMemory(cp)
	return nil
}

func (r *RelayNode) writeUDP(raw []byte, addr *net.UDPAddr) error {
	if addr == nil || len(raw) == 0 {
		return nil
	}
	if r.WireDropHook != nil && r.WireDropHook(r.Label, raw[0], raw) {
		return nil // simulated silent UDP loss (test fault injection only)
	}
	_, err := r.conn.WriteToUDP(raw, addr)
	return err
}

func (r *RelayNode) sendMeterAck(addr *net.UDPAddr, cid CircID, ack *onionmeter.LinkReceipt, padLen int) {
	if ack == nil || addr == nil || (r.Meter != nil && r.Meter.DisableAcks) {
		return
	}
	raw, err := json.Marshal(ack)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdMeterAck, cid, raw, padLen)
	if err != nil {
		return
	}
	_ = r.writeUDP(cell, addr)
}

func (r *RelayNode) sendMeterFlushProbe(addr *net.UDPAddr, cid CircID, grantHash string, padLen int) {
	if addr == nil {
		return
	}
	var payload []byte
	if grantHash != "" {
		payload = []byte(grantHash)
	}
	cell, err := EncodeControlCell(CmdMeterFlush, cid, payload, padLen)
	if err != nil {
		return
	}
	_ = r.writeUDP(cell, addr)
}

func (r *RelayNode) sendMeterAckConfirm(addr *net.UDPAddr, cid CircID, dual *onionmeter.LinkReceipt, padLen int) {
	if r.Meter == nil || len(r.Meter.ReceiptPriv) != ed25519.PrivateKeySize || addr == nil || dual == nil {
		return
	}
	digest, err := dual.Digest()
	if err != nil {
		return
	}
	pl, err := encodeMeterAckConfirm(r.Meter.ReceiptPriv, cid, dual.Direction, dual.GrantHash, dual.Seq, digest)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdMeterAckConfirm, cid, pl, padLen)
	if err != nil {
		return
	}
	_ = r.writeUDP(cell, addr)
}

func (r *RelayNode) sendGrantInstallAck(addr *net.UDPAddr, cid CircID, kind byte, hashA, hashB string, padLen int) {
	if r.Meter == nil || len(r.Meter.ReceiptPriv) != ed25519.PrivateKeySize || addr == nil {
		return
	}
	pl, err := encodeGrantInstallAck(r.Meter.ReceiptPriv, cid, kind, installAckStatusOK, hashA, hashB)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdGrantInstallAck, cid, pl, padLen)
	if err != nil {
		return
	}
	_ = r.writeUDP(cell, addr)
}

// UpdatePeerTrust dynamically adjusts the runtime Layer-2 TrustFactor on all
// active metered links talking to peerReceiptPub (both forward and reverse
// directions) when a relay's reputation status changes (e.g. NORMAL -> WATCH).
// Returns the number of active link meters updated.
func (r *RelayNode) UpdatePeerTrust(peerReceiptPub ed25519.PublicKey, status string) int {
	if len(peerReceiptPub) != ed25519.PublicKeySize {
		return 0
	}
	factor := onionmeter.TrustFactorForStatus(status)
	r.mu.RLock()
	hops := make([]*circuitHop, 0, len(r.byUp))
	for _, st := range r.byUp {
		hops = append(hops, st)
	}
	r.mu.RUnlock()

	updated := 0
	for _, st := range hops {
		st.meterMu.RLock()
		downSend := st.downFwdSend
		downPub := st.downReceiptPub
		upSend := st.upRevSend
		upPub := st.upReceiptPub
		st.meterMu.RUnlock()
		if downSend != nil && bytes.Equal(downPub, peerReceiptPub) {
			downSend.SetTrustFactor(factor)
			updated++
		}
		if upSend != nil && bytes.Equal(upPub, peerReceiptPub) {
			upSend.SetTrustFactor(factor)
			updated++
		}
	}
	return updated
}

// enqueueWithThreshold applies watermark-based threshold drop (RED) and
// explicit CmdBackpressure signaling without blocking the UDP serve() loop.
func (r *RelayNode) enqueueWithThreshold(st *circuitHop, q chan []byte, pkt []byte, dir byte, notifyAddr *net.UDPAddr, notifyCID CircID, notifyPadLen int) {
	qCap := cap(q)
	if qCap <= 0 {
		r.Stats.QueueOverflowDropped.Add(1)
		r.Stats.MeterDropped.Add(1)
		return
	}
	qLen := len(q)
	fillPct := (qLen * 100) / qCap

	softPct := r.Meter.softWatermarkPct()
	dropPct := r.Meter.dropWatermarkPct()

	// Crossed soft watermark: emit rate-limited explicit backpressure hint upstream.
	if fillPct >= softPct && notifyAddr != nil {
		nowNs := time.Now().UnixNano()
		prevNs := st.lastBPSent.Load()
		if nowNs-prevNs >= int64(20*time.Millisecond) && st.lastBPSent.CompareAndSwap(prevNs, nowNs) {
			bp := []byte{dir, byte(min(fillPct, 100))}
			if cell, err := EncodeControlCell(CmdBackpressure, notifyCID, bp, notifyPadLen); err == nil {
				_, _ = r.conn.WriteToUDP(cell, notifyAddr)
				r.Stats.BackpressureSent.Add(1)
			}
		}
	}

	// Crossed drop watermark: RED-style probabilistic early drop ramping linearly
	// from 0 at dropPct to 1.0 at 100% fill so bursts degrade gracefully instead
	// of silent tail drops.
	if fillPct >= dropPct {
		span := 100 - dropPct
		if span <= 0 || fillPct >= 100 {
			r.Stats.EarlyDropped.Add(1)
			r.Stats.MeterDropped.Add(1)
			return
		}
		prob := float64(fillPct-dropPct) / float64(span)
		if mrand.Float64() < prob {
			r.Stats.EarlyDropped.Add(1)
			r.Stats.MeterDropped.Add(1)
			return
		}
	}

	select {
	case q <- pkt:
	default:
		r.Stats.QueueOverflowDropped.Add(1)
		r.Stats.MeterDropped.Add(1)
	}
}

// ActiveCircuits returns the current number of live circuit entries on this relay.
func (r *RelayNode) ActiveCircuits() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byUp)
}

// ObservedRoles returns the dynamic per-circuit roles (ENTRY, MIDDLE, EXIT)
// actually served by this generic relay since startup, based on verified
// AS-signed HopTickets (never statically hardcoded).
func (r *RelayNode) ObservedRoles() []string {
	mask := r.observedRoleMask.Load()
	var roles []string
	if mask&(1<<uint32(privroute.HopEntry)) != 0 {
		roles = append(roles, "ENTRY")
	}
	if mask&(1<<uint32(privroute.HopMiddle)) != 0 {
		roles = append(roles, "MIDDLE")
	}
	if mask&(1<<uint32(privroute.HopExit)) != 0 {
		roles = append(roles, "EXIT")
	}
	return roles
}

// FlushReceiptWAL flushes any buffered dual-signed receipts to the durable WAL.
func (r *RelayNode) FlushReceiptWAL() {
	r.flushReceiptBatch()
}

// ReapExpired removes all circuits whose ticket has expired or that have been
// idle longer than IdleTimeout, releasing both byUp and byDown state and
// notifying OnCircuitClosed for any cleaned-up circuits.
func (r *RelayNode) ReapExpired(now time.Time) int {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.Unix()
	idle := r.IdleTimeout
	var closed []CircID

	r.mu.Lock()
	for cid, st := range r.byUp {
		expired := nowUnix > st.expiresAt
		idleOut := idle > 0 && now.Sub(time.Unix(0, st.lastActive.Load())) > idle
		if !expired && !idleOut {
			continue
		}
		if st.cancel != nil {
			st.cancel()
		}
		delete(r.byUp, cid)
		if st.downCircID != (CircID{}) {
			delete(r.byDown, st.downCircID)
		}
		closed = append(closed, cid)
	}
	r.mu.Unlock()

	if len(closed) > 0 {
		r.Stats.CircuitsReaped.Add(uint64(len(closed)))
		if r.OnCircuitClosed != nil {
			for _, cid := range closed {
				r.OnCircuitClosed(cid)
			}
		}
	}
	return len(closed)
}

func (r *RelayNode) gcLoop() {
	ticker := time.NewTicker(DefaultCircuitGCInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case now := <-ticker.C:
			r.ReapExpired(now.UTC())
		}
	}
}

// Addr returns the bound UDP listening address of the relay.
func (r *RelayNode) Addr() string { return r.conn.LocalAddr().String() }

// Close shuts down the relay socket, flushes/closes any batch receipt WAL, and cancels all active circuit workers.
func (r *RelayNode) Close() error {
	r.closeOnce.Do(func() {
		close(r.done)
		r.mu.Lock()
		for _, st := range r.byUp {
			if st.cancel != nil {
				st.cancel()
			}
		}
		r.mu.Unlock()
		r.batcherMu.Lock()
		b := r.batcher
		r.batcher = nil
		r.batcherMu.Unlock()
		if b != nil {
			_ = b.Close()
		}
	})
	return r.conn.Close()
}

// runMeteredSendWorker drains a bounded per-link send queue asynchronously so
// the main UDP serve() loop NEVER blocks while waiting for Layer-2 credit ACKs.
// Every packet follows the explicit Grant Reservation lifecycle:
// WaitReserve -> WriteToUDP -> MarkSent (on success) or Release (on write error).
// When the LinkGrant is exhausted or expired, new paid CmdData packets are
// rejected cleanly while CmdMeterAck / CmdMeterFlush / CmdDestroy remain unblocked.
func (r *RelayNode) runMeteredSendWorker(st *circuitHop, q <-chan []byte, sender *onionmeter.SenderMeter, dstAddr *net.UDPAddr, probeCID CircID, dir string) {
	probePad := 0
	if dir == "reverse" {
		probePad = st.ctrlPadLen
	}
	probeFn := func() {
		if g := sender.Grant(); g != nil {
			r.sendMeterFlushProbe(dstAddr, probeCID, g.GrantHash, probePad)
		}
	}
	for {
		select {
		case <-st.ctx.Done():
			return
		case pkt := <-q:
			res, release, err := st.reserveData(sender, uint64(len(pkt)), dir, probeFn)
			if err != nil {
				if errors.Is(err, onionmeter.ErrGrantExhausted) || errors.Is(err, onionmeter.ErrGrantExpired) {
					r.Stats.GrantExhaustedDropped.Add(1)
				}
				r.Stats.MeterDropped.Add(1)
				continue
			}
			if r.Observer != nil {
				r.Observer(r.Label, st.hop, dir, pkt)
			}
			err = sender.WriteReserved(res, func() error { return r.writeUDP(pkt, dstAddr) })
			release()
			if err != nil {
				if errors.Is(err, onionmeter.ErrGrantExpired) {
					r.Stats.GrantExhaustedDropped.Add(1)
				}
				r.Stats.MeterDropped.Add(1)
				continue
			}
			if dir == "reverse" {
				r.Stats.RevFrames.Add(1)
				r.Stats.RevBytes.Add(uint64(len(pkt)))
			}
		}
	}
}

// SendReverse encrypts a reverse IP payload at Exit (hop 2) into a constant or
// padded cellSize CmdData packet and transmits it upstream to Middle.
func (r *RelayNode) SendReverse(upCircID CircID, ipPayload []byte, cellSize int) error {
	r.mu.RLock()
	st, ok := r.byUp[upCircID]
	r.mu.RUnlock()
	if !ok {
		return errors.New("onioncircuit: unknown exit circuit")
	}
	if st.hop != privroute.HopExit {
		return fmt.Errorf("onioncircuit: SendReverse called on hop %d (want exit hop 2)", st.hop)
	}
	if time.Now().Unix() > st.expiresAt {
		r.ReapExpired(time.Now().UTC())
		return errors.New("onioncircuit: exit circuit ticket expired")
	}
	st.lastActive.Store(time.Now().UnixNano())
	seq := st.revSeq.Add(1)
	wire, err := BuildReverseExitCell(st.upCircID, st.keys, seq, ipPayload, cellSize)
	if err != nil {
		return err
	}
	st.meterMu.RLock()
	revSender := st.upRevSend
	st.meterMu.RUnlock()
	if r.Meter != nil && r.Meter.RequireEscrowBacked && revSender == nil {
		r.Stats.GrantExhaustedDropped.Add(1)
		r.Stats.MeterDropped.Add(1)
		return onionmeter.ErrGrantNotEscrowBacked
	}
	var res *onionmeter.Reservation
	if revSender != nil {
		probeFn := func() {
			if g := revSender.Grant(); g != nil {
				r.sendMeterFlushProbe(st.upAddr, st.upCircID, g.GrantHash, st.ctrlPadLen)
			}
		}
		var release func()
		res, release, err = st.reserveData(revSender, uint64(len(wire)), "reverse", probeFn)
		if err == nil {
			defer release()
		}
		if err != nil {
			if errors.Is(err, onionmeter.ErrGrantExhausted) || errors.Is(err, onionmeter.ErrGrantExpired) {
				r.Stats.GrantExhaustedDropped.Add(1)
			}
			r.Stats.MeterDropped.Add(1)
			return err
		}
	}
	if r.Observer != nil {
		r.Observer(r.Label, st.hop, "reverse", wire)
	}
	r.recordWireObservation("REVERSE", st.hop, nil, &st.upCircID, nil, wire, ipPayload)
	write := func() error { return r.writeUDP(wire, st.upAddr) }
	if revSender != nil {
		err = revSender.WriteReserved(res, write)
		if err != nil {
			if errors.Is(err, onionmeter.ErrGrantExpired) {
				r.Stats.GrantExhaustedDropped.Add(1)
			}
			r.Stats.MeterDropped.Add(1)
		}
	} else {
		err = write()
	}
	if err != nil {
		return err
	}
	r.Stats.RevFrames.Add(1)
	r.Stats.RevBytes.Add(uint64(len(wire)))
	return nil
}

func (r *RelayNode) serve() {
	buf := make([]byte, 65535)
	for {
		n, remote, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-r.done:
				return
			default:
				continue
			}
		}
		if n < WireHeaderSize {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		if !r.probe(pkt, remote) {
			r.handlePacket(pkt, remote)
		}
	}
}

func (r *RelayNode) handlePacket(raw []byte, remote *net.UDPAddr) {
	cmd := raw[0]
	var cid CircID
	copy(cid[:], raw[1:WireHeaderSize])

	switch cmd {
	case CmdCreate:
		r.handleCreate(raw, remote)
	case CmdExtend:
		r.handleExtend(raw, remote)
	case CmdCreated:
		r.handleDownstreamCreated(raw)
	case CmdExtended:
		r.handleDownstreamExtended(raw)
	case CmdData:
		r.handleData(cid, raw)
	case CmdDestroy:
		r.handleDestroy(cid)
	case CmdLinkHello:
		r.handleLinkHello(raw)
	case CmdMeterAck:
		r.handleMeterAck(raw)
	case CmdMeterFlush:
		r.handleMeterFlush(raw)
	case CmdBackpressure:
		r.handleBackpressure(raw)
	case CmdVoucherFund:
		go r.handleVoucherFund(raw)
	case CmdGrantRenew:
		if r.Meter != nil && r.Meter.DoubleBuffer {
			// The reverse sender may be waiting for its own final ACK.
			go r.handleGrantRenew(raw)
		} else {
			r.handleGrantRenew(raw)
		}
	case CmdVoucherAck:
		r.handleDownstreamVoucherAck(raw)
	case CmdGrantInstallAck:
		r.handleGrantInstallAck(raw)
	case CmdMeterAckConfirm:
		r.handleMeterAckConfirm(raw)
	case CmdExitFwdAck:
		r.handleExitFwdAck(raw)
	}
}

func (r *RelayNode) handleCreate(raw []byte, remote *net.UDPAddr) {
	_, upCircID, sealedInit, err := DecodeControlCell(raw)
	if err != nil {
		r.Stats.TicketsRejected.Add(1)
		return
	}
	now := r.meterNow()
	// Check circuit capacity BEFORE verifying/consuming the ticket so a full
	// relay neither wastes crypto CPU nor burns a valid client ticket.
	if r.MaxCircuits > 0 && r.ActiveCircuits() >= r.MaxCircuits {
		r.ReapExpired(now)
		if r.ActiveCircuits() >= r.MaxCircuits {
			r.Stats.TicketsRejected.Add(1)
			log.Printf("onion relay %s: reject CREATE: max circuits %d reached", r.Label, r.MaxCircuits)
			return
		}
	}
	ticket, keys, reply, err := AcceptHandshakeInit(r.RelayPriv, r.Suite, r.PubDKG, r.replayGuard, sealedInit, now)
	if err != nil {
		r.Stats.TicketsRejected.Add(1)
		log.Printf("onion relay %s: reject CREATE: %v", r.Label, err)
		return
	}
	var directory *privroute.RelayDirectory
	if r.Meter != nil {
		directory = r.Meter.Directory
	}
	if r.LoadDirectory != nil {
		directory, err = r.LoadDirectory()
		if err != nil || directory == nil || directory.Epoch != ticket.Epoch {
			r.Stats.TicketsRejected.Add(1)
			return
		}
		if _, ok := directory.Lookup(r.RelayPub); !ok {
			r.Stats.TicketsRejected.Add(1)
			return
		}
	}
	var downAddr *net.UDPAddr
	if ticket.Hop < privroute.HopExit {
		downAddr, err = net.ResolveUDPAddr("udp", ticket.NextAddr)
		if err != nil {
			r.Stats.TicketsRejected.Add(1)
			log.Printf("onion relay %s: bad next_addr %q: %v", r.Label, ticket.NextAddr, err)
			return
		}
	}
	ctrlPadLen := 0
	if len(raw) > WireHeaderSize+2+len(sealedInit) {
		ctrlPadLen = len(raw)
	}
	var exitFwdCID CircID
	if ticket.Hop == privroute.HopExit {
		if cid, cerr := NewCircID(); cerr == nil {
			exitFwdCID = cid
		}
	}
	stCtx, stCancel := context.WithCancel(context.Background())
	st := &circuitHop{directory: directory,
		streaming:     r.Meter != nil && r.Meter.StreamPolicy != "",
		upCircID:      upCircID,
		upAddr:        copyUDPAddr(remote),
		downAddr:      downAddr,
		hop:           ticket.Hop,
		epoch:         ticket.Epoch,
		expiresAt:     ticket.ExpiresAt,
		createdAt:     now,
		nextPub:       append([]byte(nil), ticket.NextPub...),
		ctrlPadLen:    ctrlPadLen,
		keys:          keys,
		fwdReplay:     &ReplayWindow{},
		exitFwdCircID: exitFwdCID,
		ctx:           stCtx,
		cancel:        stCancel,
		installAckCh:  make(chan []byte, 16),
	}
	st.lastActive.Store(now.UnixNano())
	r.mu.Lock()
	if r.MaxCircuits > 0 && len(r.byUp) >= r.MaxCircuits {
		r.mu.Unlock()
		stCancel()
		r.Stats.TicketsRejected.Add(1)
		log.Printf("onion relay %s: reject CREATE: max circuits %d reached", r.Label, r.MaxCircuits)
		return
	}
	if _, exists := r.byUp[upCircID]; exists {
		r.mu.Unlock()
		stCancel()
		r.Stats.TicketsRejected.Add(1)
		return
	}
	r.byUp[upCircID] = st
	r.mu.Unlock()
	if ticket.Hop <= privroute.HopExit {
		r.observedRoleMask.Or(1 << uint32(ticket.Hop))
	}
	r.Stats.CircuitsCreated.Add(1)

	respCell, err := EncodeControlCell(CmdCreated, upCircID, reply, ctrlPadLen)
	if err != nil {
		return
	}
	_, _ = r.conn.WriteToUDP(respCell, remote)
}

func (r *RelayNode) handleExtend(raw []byte, remote *net.UDPAddr) {
	_, upCircID, encBody, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	r.mu.RLock()
	st, ok := r.byUp[upCircID]
	r.mu.RUnlock()
	if !ok || st.hop >= privroute.HopExit || st.downAddr == nil {
		return
	}
	plain, err := openControl(&st.keys.FwdKey, st.hop, dirForward, encBody)
	if err != nil || len(plain) < 2 {
		r.Stats.DroppedAuth.Add(1)
		return
	}
	st.lastActive.Store(time.Now().UnixNano())
	subCmd := plain[0]
	inner := plain[1:]

	switch subCmd {
	case extendHere:
		// Open a fresh independent hop-local CircID to the AS-authorized next hop.
		downCircID, err := NewCircID()
		if err != nil {
			return
		}
		r.mu.Lock()
		st.downCircID = downCircID
		st.downReady = false
		r.byDown[downCircID] = st
		r.mu.Unlock()

		cell, err := EncodeControlCell(CmdCreate, downCircID, inner, 0)
		if err != nil {
			return
		}
		_, _ = r.conn.WriteToUDP(cell, st.downAddr)

	case extendForward:
		r.mu.RLock()
		downCircID := st.downCircID
		ready := st.downReady
		r.mu.RUnlock()
		if !ready {
			return
		}
		cell, err := EncodeControlCell(CmdExtend, downCircID, inner, 0)
		if err != nil {
			return
		}
		_, _ = r.conn.WriteToUDP(cell, st.downAddr)
	}
}

func (r *RelayNode) handleDownstreamCreated(raw []byte) {
	_, downCircID, reply, err := DecodeControlCell(raw)
	if err != nil || len(reply) != HandshakeReplySize {
		return
	}
	r.mu.Lock()
	st, ok := r.byDown[downCircID]
	if ok {
		st.downReady = true
	}
	r.mu.Unlock()
	if !ok {
		return
	}
	// If Stage P4 metering is enabled in local (non-Escrow) mode, issue paired
	// FORWARD & REVERSE local LinkGrants and confirm downstream installation
	// with retry/idempotency before starting the send worker. In Scheme A Escrow
	// mode (RequireEscrowBacked == true), relays NEVER issue unbacked local Grants;
	// instead they wait for Client's onion-delivered CmdVoucherFund orders,
	// redeem them anonymously at Escrow, and then confirm CmdLinkHello v3.
	if r.Meter != nil && !r.Meter.RequireEscrowBacked && len(r.Meter.ReceiptPriv) == ed25519.PrivateKeySize && st.directory != nil {
		if desc, found := st.directory.Lookup(st.nextPub); found && len(desc.ReceiptPub) == ed25519.PublicKeySize {
			now := time.Now().UTC()
			fwdGrant, revGrant, gerr := r.Meter.issueLinkGrants(st.epoch, downCircID, r.Meter.ReceiptPriv, desc.ReceiptPub, now)
			if gerr == nil {
				hello, herr := encodeLinkHelloWithGrants(r.Meter.ReceiptPriv, downCircID, fwdGrant, revGrant)
				hcell, cerr := EncodeControlCell(CmdLinkHello, downCircID, hello, 0)
				fwdSend, err1 := r.newSenderMeter(fwdGrant, desc.Status)
				revRecv, err2 := r.Meter.newReceiverMeter(revGrant, r.Meter.ReceiptPriv)
				if herr == nil && cerr == nil && err1 == nil && err2 == nil {
					r.archiveGrant(fwdGrant)
					r.archiveGrant(revGrant)
					q := make(chan []byte, r.Meter.queueDepth())
					st.meterMu.Lock()
					st.downReceiptPub = append([]byte(nil), desc.ReceiptPub...)
					st.downFwdSend = fwdSend
					st.downFwdQ = q
					st.downRevRecv = revRecv
					st.meterMu.Unlock()
					peerPub := append([]byte(nil), desc.ReceiptPub...)
					go func() {
						_ = r.sendAndWaitInstallAck(st, st.downAddr, downCircID, hcell, peerPub, installAckKindHello, fwdGrant.GrantHash, revGrant.GrantHash)
						r.runMeteredSendWorker(st, q, fwdSend, st.downAddr, downCircID, "forward")
					}()
				}
			}
		}
	}
	wrapped, err := sealControl(&st.keys.RevKey, st.hop, dirReverse, reply)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdExtended, st.upCircID, wrapped, st.ctrlPadLen)
	if err != nil {
		return
	}
	_, _ = r.conn.WriteToUDP(cell, st.upAddr)
}

func (r *RelayNode) handleDownstreamExtended(raw []byte) {
	_, downCircID, innerWrapped, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	r.mu.RLock()
	st, ok := r.byDown[downCircID]
	r.mu.RUnlock()
	if !ok {
		return
	}
	wrapped, err := sealControl(&st.keys.RevKey, st.hop, dirReverse, innerWrapped)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdExtended, st.upCircID, wrapped, st.ctrlPadLen)
	if err != nil {
		return
	}
	_, _ = r.conn.WriteToUDP(cell, st.upAddr)
}

func (r *RelayNode) handleData(cid CircID, raw []byte) {
	r.mu.RLock()
	stFwd, isFwd := r.byUp[cid]
	stRev, isRev := r.byDown[cid]
	r.mu.RUnlock()

	if isFwd {
		now := time.Now()
		if now.Unix() > stFwd.expiresAt {
			r.Stats.DroppedAuth.Add(1)
			r.ReapExpired(now.UTC())
			return
		}
		if stFwd.hop < privroute.HopExit && !stFwd.downReady {
			return
		}
		nextWire, exitPayload, err := PeelForwardHop(stFwd.hop, stFwd.keys, stFwd.fwdReplay, stFwd.downCircID, raw)
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		stFwd.lastActive.Store(now.UnixNano())

		stFwd.meterMu.RLock()
		upRecv := stFwd.upFwdRecv
		downQ := stFwd.downFwdQ
		stFwd.meterMu.RUnlock()

		// Enforce Scheme A Escrow backing: refuse to forward any data packet
		// before Escrow-verified Grants have initialized link meters.
		if r.Meter != nil && r.Meter.RequireEscrowBacked {
			if upRecv == nil || (stFwd.hop < privroute.HopExit && downQ == nil) {
				r.Stats.GrantExhaustedDropped.Add(1)
				r.Stats.MeterDropped.Add(1)
				return
			}
		}

		if upRecv != nil {
			ack, merr := upRecv.RecordReceived(uint64(len(raw)))
			if merr != nil {
				if errors.Is(merr, onionmeter.ErrQuotaExceeded) || errors.Is(merr, onionmeter.ErrGrantExpired) {
					r.Stats.GrantExhaustedDropped.Add(1)
				}
				r.Stats.MeterDropped.Add(1)
				return
			}
			if ack != nil {
				r.sendMeterAck(stFwd.upAddr, stFwd.upCircID, ack, stFwd.ctrlPadLen)
			}
		}
		r.Stats.FwdFrames.Add(1)
		r.Stats.FwdBytes.Add(uint64(len(raw)))
		if stFwd.hop == privroute.HopExit {
			stFwd.meterMu.RLock()
			exitSender := stFwd.exitFwdSend
			stFwd.meterMu.RUnlock()
			if exitSender != nil {
				if res, rerr := exitSender.TryReserve(uint64(len(raw))); rerr == nil {
					_ = exitSender.MarkSent(res)
				}
			}
			r.recordWireObservation("FORWARD", stFwd.hop, &stFwd.upCircID, nil, raw, nil, exitPayload)
			if r.OnExitPacket != nil {
				r.OnExitPacket(stFwd.upCircID, exitPayload)
			}
			return
		}
		r.recordWireObservation("FORWARD", stFwd.hop, &stFwd.upCircID, &stFwd.downCircID, raw, nextWire, nil)
		if downQ != nil {
			// Watermark-aware enqueue into per-link async backpressure worker
			// (emits CmdBackpressure upstream at soft watermark and RED early
			// drops above drop watermark without stalling serve()).
			r.enqueueWithThreshold(stFwd, downQ, nextWire, dirForward, stFwd.upAddr, stFwd.upCircID, stFwd.ctrlPadLen)
			return
		}
		if r.Observer != nil {
			r.Observer(r.Label, stFwd.hop, "forward", nextWire)
		}
		_, _ = r.conn.WriteToUDP(nextWire, stFwd.downAddr)
		return
	}

	if isRev {
		now := time.Now()
		if now.Unix() > stRev.expiresAt || stRev.hop >= privroute.HopExit {
			r.Stats.DroppedAuth.Add(1)
			if now.Unix() > stRev.expiresAt {
				r.ReapExpired(now.UTC())
			}
			return
		}
		stRev.meterMu.RLock()
		downRecv := stRev.downRevRecv
		upQ := stRev.upRevQ
		stRev.meterMu.RUnlock()

		if r.Meter != nil && r.Meter.RequireEscrowBacked && (downRecv == nil || upQ == nil) {
			r.Stats.GrantExhaustedDropped.Add(1)
			r.Stats.MeterDropped.Add(1)
			return
		}

		if downRecv != nil {
			ack, merr := downRecv.RecordReceived(uint64(len(raw)))
			if merr != nil {
				if errors.Is(merr, onionmeter.ErrQuotaExceeded) || errors.Is(merr, onionmeter.ErrGrantExpired) {
					r.Stats.GrantExhaustedDropped.Add(1)
				}
				r.Stats.MeterDropped.Add(1)
				return
			}
			if ack != nil {
				r.sendMeterAck(stRev.downAddr, stRev.downCircID, ack, 0)
			}
		}
		seq := stRev.revSeq.Add(1)
		wrapped, err := WrapReverseHop(stRev.hop, stRev.keys, seq, stRev.upCircID, raw)
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		stRev.lastActive.Store(now.UnixNano())
		r.recordWireObservation("REVERSE", stRev.hop, &stRev.downCircID, &stRev.upCircID, raw, wrapped, nil)
		if upQ != nil {
			r.enqueueWithThreshold(stRev, upQ, wrapped, dirReverse, stRev.downAddr, stRev.downCircID, 0)
			return
		}
		if r.Observer != nil {
			r.Observer(r.Label, stRev.hop, "reverse", wrapped)
		}
		_, _ = r.conn.WriteToUDP(wrapped, stRev.upAddr)
		r.Stats.RevFrames.Add(1)
		r.Stats.RevBytes.Add(uint64(len(wrapped)))
	}
}

func (r *RelayNode) handleLinkHello(raw []byte) {
	if r.Meter == nil || len(r.Meter.ReceiptPriv) != ed25519.PrivateKeySize {
		return
	}
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	r.mu.RLock()
	st, ok := r.byUp[cid]
	r.mu.RUnlock()
	if !ok {
		return
	}
	localPub := r.Meter.ReceiptPriv.Public().(ed25519.PublicKey)
	requireRevEscrow := r.Meter.RequireEscrowBacked || len(r.Meter.EscrowPub) > 0
	// On Link 0 (Client -> Entry FORWARD), Client is sending its own packets
	// (no relay is paid on Link 0 FORWARD; Entry is paid on Link 1 FORWARD and
	// Link 0 REVERSE), so only Link 0 REVERSE and all inter-relay links require
	// Escrow-backed vouchers.
	requireFwdEscrow := requireRevEscrow && st.hop > privroute.HopEntry
	peerPub, fwdGrant, revGrant, err := decodeAndVerifyLinkHelloWithGrants(
		st.epoch, cid, localPub, r.Meter.GrantIssuerPub,
		requireFwdEscrow, requireRevEscrow, r.Meter.EscrowPub, payload, r.meterNow(),
	)
	if err != nil {
		r.Stats.DroppedAuth.Add(1)
		return
	}
	// On inter-relay links (hop 1 or hop 2), pin upstream peer against the
	// committee-signed RelayDirectory and apply its reputation status to the
	// reverse credit window. On hop 0, clients use fresh ephemeral keys.
	peerStatus := ""
	if st.hop > privroute.HopEntry {
		desc, ok := directoryLookupReceiptPub(st.directory, peerPub)
		if !ok {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		peerStatus = desc.Status
	}
	st.meterMu.RLock()
	var existingRevHash string
	if st.upRevSend != nil && st.upRevSend.Grant() != nil {
		existingRevHash = st.upRevSend.Grant().GrantHash
	}
	st.meterMu.RUnlock()
	if err := r.checkInstalledGrantFloor(st, revGrant, false, existingRevHash); err != nil {
		r.Stats.DroppedAuth.Add(1)
		return
	}
	fwdRecv, err1 := r.Meter.newReceiverMeter(fwdGrant, r.Meter.ReceiptPriv)
	revSend, err2 := r.newSenderMeter(revGrant, peerStatus)
	if err1 != nil || err2 != nil {
		return
	}
	var upQ chan []byte
	if st.hop < privroute.HopExit {
		upQ = make(chan []byte, r.Meter.queueDepth())
	}

	var startWorker bool
	st.meterMu.Lock()
	// D-2 idempotency & conflict guard:
	//   - If already installed with the EXACT same GrantHash(es), return the
	//     exact same CmdGrantInstallAck without re-creating meters or workers.
	//   - If already installed with a CONFLICTING GrantHash, reject!
	if st.upFwdRecv != nil && st.upFwdRecv.Grant().GrantHash != fwdGrant.GrantHash {
		st.meterMu.Unlock()
		r.Stats.DroppedAuth.Add(1)
		return
	}
	if st.upRevSend != nil && st.upRevSend.Grant().GrantHash != revGrant.GrantHash {
		st.meterMu.Unlock()
		r.Stats.DroppedAuth.Add(1)
		return
	}
	if st.upFwdRecv == nil {
		st.upReceiptPub = append([]byte(nil), peerPub...)
		st.upFwdRecv = fwdRecv
	}
	if st.upRevSend == nil {
		st.upReceiptPub = append([]byte(nil), peerPub...)
		st.upRevSend = revSend
		st.upRevQ = upQ
		startWorker = upQ != nil
	}
	st.meterMu.Unlock()

	r.archiveGrant(fwdGrant)
	r.archiveGrant(revGrant)
	if startWorker {
		go r.runMeteredSendWorker(st, upQ, revSend, st.upAddr, st.upCircID, "reverse")
	}
	// D-2: Always emit signed downstream installation confirmation!
	r.sendGrantInstallAck(st.upAddr, st.upCircID, installAckKindHello, fwdGrant.GrantHash, revGrant.GrantHash, st.ctrlPadLen)
}

func (r *RelayNode) handleBackpressure(raw []byte) {
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil || len(payload) < 2 {
		return
	}
	dir := payload[0]
	fillPct := payload[1]
	switch dir {
	case dirForward:
		r.mu.RLock()
		st, ok := r.byDown[cid]
		r.mu.RUnlock()
		if !ok {
			return
		}
		st.meterMu.RLock()
		sender := st.downFwdSend
		st.meterMu.RUnlock()
		if sender != nil {
			sender.ApplyBackpressure(fillPct)
			r.Stats.BackpressureRecv.Add(1)
		}
	case dirReverse:
		r.mu.RLock()
		st, ok := r.byUp[cid]
		r.mu.RUnlock()
		if !ok {
			return
		}
		st.meterMu.RLock()
		sender := st.upRevSend
		st.meterMu.RUnlock()
		if sender != nil {
			sender.ApplyBackpressure(fillPct)
			r.Stats.BackpressureRecv.Add(1)
		}
	}
}

func (r *RelayNode) handleMeterAck(raw []byte) {
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	var ack onionmeter.LinkReceipt
	if err := json.Unmarshal(payload, &ack); err != nil {
		return
	}
	switch ack.Direction {
	case onionmeter.DirectionForward:
		r.mu.RLock()
		st, ok := r.byDown[cid]
		r.mu.RUnlock()
		if !ok {
			return
		}
		st.meterMu.RLock()
		sender := st.downFwdSend
		st.meterMu.RUnlock()
		if sender == nil {
			return
		}
		dual, err := sender.AcceptReceiverAck(&ack)
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		dstAddr, dstCID := st.downAddr, st.downCircID
		if b := r.getReceiptBatcher(); b != nil {
			b.Enqueue(pendingReceiptItem{
				receipt: dual.Clone(),
				onCommitted: func(committed *onionmeter.LinkReceipt) {
					r.storeArchivedReceiptMemory(committed)
					sender.MarkReceiptArchived(committed)
					r.sendMeterAckConfirm(dstAddr, dstCID, committed, 0)
				},
			})
			return
		}
		if err := r.archiveReceipt(dual); err != nil {
			log.Printf("onion relay %s: archive forward receipt failed (holding confirm): %v", r.Label, err)
			return
		}
		sender.MarkReceiptArchived(dual)
		r.sendMeterAckConfirm(dstAddr, dstCID, dual, 0)

	case onionmeter.DirectionReverse:
		r.mu.RLock()
		st, ok := r.byUp[cid]
		r.mu.RUnlock()
		if !ok {
			return
		}
		st.meterMu.RLock()
		sender := st.upRevSend
		st.meterMu.RUnlock()
		if sender == nil {
			return
		}
		dual, err := sender.AcceptReceiverAck(&ack)
		if err != nil {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		dstAddr, dstCID, padLen := st.upAddr, st.upCircID, st.ctrlPadLen
		if b := r.getReceiptBatcher(); b != nil {
			b.Enqueue(pendingReceiptItem{
				receipt: dual.Clone(),
				onCommitted: func(committed *onionmeter.LinkReceipt) {
					r.storeArchivedReceiptMemory(committed)
					sender.MarkReceiptArchived(committed)
					r.sendMeterAckConfirm(dstAddr, dstCID, committed, padLen)
				},
			})
			return
		}
		if err := r.archiveReceipt(dual); err != nil {
			log.Printf("onion relay %s: archive reverse receipt failed (holding confirm): %v", r.Label, err)
			return
		}
		sender.MarkReceiptArchived(dual)
		r.sendMeterAckConfirm(dstAddr, dstCID, dual, padLen)
	}
}

func (r *RelayNode) handleMeterAckConfirm(raw []byte) {
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil || len(payload) < 2 {
		return
	}
	switch payload[1] {
	case 0: // FORWARD: upstream sender confirms receipt archive to our upFwdRecv
		r.mu.RLock()
		st, ok := r.byUp[cid]
		r.mu.RUnlock()
		if !ok {
			return
		}
		st.meterMu.RLock()
		senderPub := append([]byte(nil), st.upReceiptPub...)
		recv := st.upFwdRecv
		st.meterMu.RUnlock()
		if recv == nil || len(senderPub) != ed25519.PublicKeySize {
			return
		}
		dir, gh, seq, digest, verr := decodeAndVerifyMeterAckConfirm(cid, senderPub, payload)
		if verr != nil || dir != onionmeter.DirectionForward {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		_, _ = recv.ConfirmRetiredAck(gh, seq, digest)

	case 1: // REVERSE: downstream sender confirms receipt archive to our downRevRecv
		r.mu.RLock()
		st, ok := r.byDown[cid]
		r.mu.RUnlock()
		if !ok {
			return
		}
		st.meterMu.RLock()
		senderPub := append([]byte(nil), st.downReceiptPub...)
		recv := st.downRevRecv
		st.meterMu.RUnlock()
		if recv == nil || len(senderPub) != ed25519.PublicKeySize {
			return
		}
		dir, gh, seq, digest, verr := decodeAndVerifyMeterAckConfirm(cid, senderPub, payload)
		if verr != nil || dir != onionmeter.DirectionReverse {
			r.Stats.DroppedAuth.Add(1)
			return
		}
		_, _ = recv.ConfirmRetiredAck(gh, seq, digest)
	}
}

func (r *RelayNode) handleMeterFlush(raw []byte) {
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil {
		return
	}
	targetGrantHash := string(payload)
	r.mu.RLock()
	stUp, okUp := r.byUp[cid]
	stDown, okDown := r.byDown[cid]
	r.mu.RUnlock()

	// Targeted per-hop ACK resend probe (D-4): resend cached/latest ACK for targetGrantHash.
	if targetGrantHash != "" {
		if okUp {
			stUp.meterMu.RLock()
			upRecv := stUp.upFwdRecv
			stUp.meterMu.RUnlock()
			if upRecv != nil {
				if ack, aerr := upRecv.AckForGrant(targetGrantHash); aerr == nil && ack != nil {
					r.sendMeterAck(stUp.upAddr, stUp.upCircID, ack, stUp.ctrlPadLen)
				}
			}
		}
		if okDown {
			stDown.meterMu.RLock()
			downRecv := stDown.downRevRecv
			stDown.meterMu.RUnlock()
			if downRecv != nil {
				if ack, aerr := downRecv.AckForGrant(targetGrantHash); aerr == nil && ack != nil {
					r.sendMeterAck(stDown.downAddr, stDown.downCircID, ack, 0)
				}
			}
		}
		return
	}

	// Full-chain flush (empty payload): resend ALL cached ACKs (active + retired Grants)
	// on this hop and cascade downstream.
	if !okUp {
		return
	}
	stUp.meterMu.RLock()
	upRecv := stUp.upFwdRecv
	downRecv := stUp.downRevRecv
	stUp.meterMu.RUnlock()
	if upRecv != nil {
		if acks, aerr := upRecv.FlushAllAcks(); aerr == nil {
			for _, ack := range acks {
				r.sendMeterAck(stUp.upAddr, stUp.upCircID, ack, stUp.ctrlPadLen)
			}
		}
	}
	if downRecv != nil {
		if acks, aerr := downRecv.FlushAllAcks(); aerr == nil {
			for _, ack := range acks {
				r.sendMeterAck(stUp.downAddr, stUp.downCircID, ack, 0)
			}
		}
	}
	if stUp.downReady && stUp.downAddr != nil {
		if cell, err := EncodeControlCell(CmdMeterFlush, stUp.downCircID, nil, 0); err == nil {
			_ = r.writeUDP(cell, stUp.downAddr)
		}
	}
}

func (r *RelayNode) handleDestroy(cid CircID) {
	r.mu.Lock()
	st, ok := r.byUp[cid]
	if ok {
		if st.cancel != nil {
			st.cancel()
		}
		delete(r.byUp, cid)
		if st.downCircID != (CircID{}) {
			delete(r.byDown, st.downCircID)
		}
	}
	r.mu.Unlock()
	if ok {
		r.flushReceiptBatch()
		if r.OnCircuitClosed != nil {
			r.OnCircuitClosed(cid)
		}
		if st.downReady && st.downAddr != nil {
			if cell, err := EncodeControlCell(CmdDestroy, st.downCircID, nil, 0); err == nil {
				_, _ = r.conn.WriteToUDP(cell, st.downAddr)
			}
		}
	}
}

func copyUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	cp := *a
	cp.IP = append([]byte(nil), a.IP...)
	return &cp
}

// ---------------------------------------------------------------------------
// ClientCircuit: telescoping 3-hop setup + layered onion send/receive
// ---------------------------------------------------------------------------

// ClientCircuit represents an established 3-hop PFS onion circuit on the client.
type ClientCircuit struct {
	stream                *streamController
	reverseInstall        installHook
	Conn                  FrameConn
	CircID                CircID
	Keys                  [NumHops]*HopKeys
	Policy                *padding.Policy
	FixedCellSize         int // non-zero in fixed framing mode (e.g. 1200)
	Observer              WireObserver
	WireDropHook          func(label string, cmd byte, raw []byte) bool // test-only fault injection
	revReplays            [NumHops]*ReplayWindow
	fwdSeq                atomic.Uint64
	writeMu               sync.Mutex
	FwdFrames             atomic.Uint64
	FwdBytes              atomic.Uint64
	RevFrames             atomic.Uint64
	RevBytes              atomic.Uint64
	MeterDropped          atomic.Uint64
	GrantExhaustedDropped atomic.Uint64

	// Stage P4 optional Link-0 bilateral metering (ephemeral per-circuit Ed25519 key).
	ctx               context.Context
	cancel            context.CancelFunc
	sendCtx           context.Context
	sendCancel        context.CancelFunc
	syncRoundCap      uint64
	bundle            *privroute.ClientRouteBundle
	meterCfg          *MeterConfig
	receiptPriv       ed25519.PrivateKey
	receiptPub        ed25519.PublicKey
	exitAckPriv       ed25519.PrivateKey // independent ephemeral key for Exit FORWARD response-coupled receipts (unlinkable to Entry's receiptPub)
	exitAckPub        ed25519.PublicKey
	fwdSend           *onionmeter.SenderMeter
	revRecv           *onionmeter.ReceiverMeter
	exitFwdMu         sync.Mutex
	exitFwdRecv       *onionmeter.ReceiverMeter
	exitFwdPending    []pendingExitCell
	exitFwdLastRevAt  time.Time
	exitFwdTrailing   int
	BackpressureRecv  atomic.Uint64
	receiptsMu        sync.Mutex
	receipts          map[string]*onionmeter.LinkReceipt
	grantsMu          sync.Mutex
	grants            map[string]*onionmeter.LinkGrant
	fundedMu          sync.Mutex
	fundedGrants      []*ClientFundedGrant
	fundMu            sync.Mutex
	spareMu           sync.Mutex
	spareVouchers     []*blindvoucher.WalletEntry
	revRenewing       atomic.Bool
	lastRevRenewHash  string
	lastRenewErr      string
	journal           *blindvoucher.RedemptionJournal
	receiptBatcher    *receiptBatcher
	voucherAckCh      chan []byte
	activationReplies activationInbox
	installAckCh      chan []byte
	recvStarted       atomic.Bool
}

// UpdateTrust dynamically updates the client's Link-0 Layer-2 credit window
// multiplier when the entry relay's reputation status changes at runtime.
func (c *ClientCircuit) UpdateTrust(status string) uint64 {
	if c.fwdSend == nil {
		return 0
	}
	return c.fwdSend.SetTrustFactor(onionmeter.TrustFactorForStatus(status))
}

// DialOnionCircuit establishes a full 3-hop PFS onion circuit without metering.
func DialOnionCircuit(conn FrameConn, bundle *privroute.ClientRouteBundle, fixedCellSize int, policy *padding.Policy) (*ClientCircuit, error) {
	return DialOnionCircuitWithMeter(conn, bundle, fixedCellSize, policy, nil)
}

// DialOnionCircuitWithMeter establishes a full 3-hop PFS onion circuit using
// the client's verified ClientRouteBundle (Tickets 0, 1, 2) over conn (UDP or
// matrixgate TLS 1.3 + ECH), optionally enabling Stage P4 bilateral link
// metering on Link 0 with a fresh ephemeral per-circuit Ed25519 key.
func DialOnionCircuitWithMeter(conn FrameConn, bundle *privroute.ClientRouteBundle, fixedCellSize int, policy *padding.Policy, meter *MeterConfig) (*ClientCircuit, error) {
	if conn == nil {
		return nil, errors.New("onioncircuit: nil FrameConn")
	}
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	if err := validateClientMeterConfig(meter); err != nil {
		return nil, err
	}
	if policy == nil {
		sz := fixedCellSize
		if sz <= 0 {
			sz = DefaultCellSize
		}
		var err error
		policy, err = padding.New(padding.Config{Mode: padding.Fixed, FixedSize: sz})
		if err != nil {
			return nil, err
		}
	}
	circID, err := NewCircID()
	if err != nil {
		return nil, err
	}

	// Step 1: Client -> Entry (Hop 0) via CmdCreate / CmdCreated.
	init0, st0, err := BuildHandshakeInit(bundle.Hops[0].Pub, bundle.Tickets[0])
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: hop 0 init: %w", err)
	}
	c0, err := EncodeControlCell(CmdCreate, circID, init0, fixedCellSize)
	if err != nil {
		return nil, err
	}
	if err := conn.WriteFrame(c0); err != nil {
		return nil, fmt.Errorf("onioncircuit: send CREATE hop 0: %w", err)
	}
	resp0Raw, err := conn.ReadFrame()
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: read CREATED hop 0: %w", err)
	}
	cmd0, gotID0, reply0, err := DecodeControlCell(resp0Raw)
	if err != nil || cmd0 != CmdCreated || gotID0 != circID {
		return nil, fmt.Errorf("onioncircuit: unexpected hop 0 reply (cmd=0x%02x err=%v)", cmd0, err)
	}
	keys0, err := st0.Complete(reply0)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: complete hop 0 handshake: %w", err)
	}

	// Step 2: Client -> Entry -> Middle (Hop 1) via CmdExtend(extendHere) / CmdExtended.
	init1, st1, err := BuildHandshakeInit(bundle.Hops[1].Pub, bundle.Tickets[1])
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: hop 1 init: %w", err)
	}
	ext1Plain := append([]byte{extendHere}, init1...)
	ext1Enc, err := sealControl(&keys0.FwdKey, 0, dirForward, ext1Plain)
	if err != nil {
		return nil, err
	}
	c1, err := EncodeControlCell(CmdExtend, circID, ext1Enc, fixedCellSize)
	if err != nil {
		return nil, err
	}
	if err := conn.WriteFrame(c1); err != nil {
		return nil, fmt.Errorf("onioncircuit: send EXTEND hop 1: %w", err)
	}
	resp1Raw, err := conn.ReadFrame()
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: read EXTENDED hop 1: %w", err)
	}
	cmd1, gotID1, wrappedReply1, err := DecodeControlCell(resp1Raw)
	if err != nil || cmd1 != CmdExtended || gotID1 != circID {
		return nil, fmt.Errorf("onioncircuit: unexpected hop 1 reply (cmd=0x%02x err=%v)", cmd1, err)
	}
	reply1, err := openControl(&keys0.RevKey, 0, dirReverse, wrappedReply1)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: unwrap hop 1 reply: %w", err)
	}
	keys1, err := st1.Complete(reply1)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: complete hop 1 handshake: %w", err)
	}

	// Step 3: Client -> Entry -> Middle -> Exit (Hop 2) via nested CmdExtend / CmdExtended.
	init2, st2, err := BuildHandshakeInit(bundle.Hops[2].Pub, bundle.Tickets[2])
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: hop 2 init: %w", err)
	}
	// Innermost: Middle sees extendHere || HandshakeInit_2 (encrypted to ExitPub).
	ext2MidPlain := append([]byte{extendHere}, init2...)
	ext2MidEnc, err := sealControl(&keys1.FwdKey, 1, dirForward, ext2MidPlain)
	if err != nil {
		return nil, err
	}
	// Outer: Entry sees extendForward || ext2MidEnc.
	ext2EntPlain := append([]byte{extendForward}, ext2MidEnc...)
	ext2EntEnc, err := sealControl(&keys0.FwdKey, 0, dirForward, ext2EntPlain)
	if err != nil {
		return nil, err
	}
	c2, err := EncodeControlCell(CmdExtend, circID, ext2EntEnc, fixedCellSize)
	if err != nil {
		return nil, err
	}
	if err := conn.WriteFrame(c2); err != nil {
		return nil, fmt.Errorf("onioncircuit: send EXTEND hop 2: %w", err)
	}
	resp2Raw, err := conn.ReadFrame()
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: read EXTENDED hop 2: %w", err)
	}
	cmd2, gotID2, wrappedReply2Outer, err := DecodeControlCell(resp2Raw)
	if err != nil || cmd2 != CmdExtended || gotID2 != circID {
		return nil, fmt.Errorf("onioncircuit: unexpected hop 2 reply (cmd=0x%02x err=%v)", cmd2, err)
	}
	wrappedReply2Mid, err := openControl(&keys0.RevKey, 0, dirReverse, wrappedReply2Outer)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: unwrap hop 2 outer reply: %w", err)
	}
	reply2, err := openControl(&keys1.RevKey, 1, dirReverse, wrappedReply2Mid)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: unwrap hop 2 inner reply: %w", err)
	}
	keys2, err := st2.Complete(reply2)
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: complete hop 2 handshake: %w", err)
	}

	ccCtx, ccCancel := context.WithCancel(context.Background())
	sendCtx, sendCancel := context.WithCancel(ccCtx)
	cc := &ClientCircuit{
		Conn:          conn,
		CircID:        circID,
		Keys:          [NumHops]*HopKeys{keys0, keys1, keys2},
		Policy:        policy,
		FixedCellSize: fixedCellSize,
		revReplays:    [NumHops]*ReplayWindow{{}, {}, {}},
		ctx:           ccCtx,
		cancel:        ccCancel,
		sendCtx:       sendCtx,
		sendCancel:    sendCancel,
		bundle:        bundle,
		meterCfg:      meter,
		receipts:      make(map[string]*onionmeter.LinkReceipt),
		grants:        make(map[string]*onionmeter.LinkGrant),
		voucherAckCh:  make(chan []byte, 16),
		installAckCh:  make(chan []byte, 16),
	}

	// Optional Stage P4 / Scheme A bilateral metering setup with an ephemeral
	// per-circuit Ed25519 receipt key (zero cross-circuit linkability).
	if meter != nil && len(bundle.Hops[0].ReceiptPub) == ed25519.PublicKeySize {
		if meter.JournalPath != "" {
			j, jerr := blindvoucher.OpenRedemptionJournal(meter.JournalPath)
			if jerr != nil {
				ccCancel()
				return nil, fmt.Errorf("onioncircuit: open redemption journal: %w", jerr)
			}
			cc.journal = j
			// D-5 Startup consistency guard: sync any CONFIRMED/PENDING journal
			// records onto the loaded wallet/voucher slice so a prior failed
			// wallet write can never cause a redeemed voucher to be reused.
			if meter.WalletRef != nil {
				if _, serr := j.SyncWallet(meter.WalletRef, meter.WalletPath); serr != nil {
					ccCancel()
					return nil, fmt.Errorf("onioncircuit: sync wallet from journal: %w", serr)
				}
			}
			j.SyncEntries(meter.Vouchers)
		}
		if meter.batchArchivingEnabled() {
			b, berr := newReceiptBatcher(
				"client",
				meter.ReceiptWALPath,
				meter.ReceiptBatchSize,
				meter.ReceiptFlushInterval,
				meter.ArchiveReceipt,
			)
			if berr != nil {
				ccCancel()
				return nil, fmt.Errorf("onioncircuit: open client receipt WAL: %w", berr)
			}
			cc.receiptBatcher = b
		}
		priv := meter.ReceiptPriv
		if len(priv) != ed25519.PrivateKeySize {
			_, priv, err = ed25519.GenerateKey(rand.Reader)
			if err != nil {
				ccCancel()
				return nil, err
			}
		}
		cc.receiptPriv = priv
		cc.receiptPub = priv.Public().(ed25519.PublicKey)
		if exitPub, exitPriv, eerr := ed25519.GenerateKey(rand.Reader); eerr == nil {
			cc.exitAckPriv = exitPriv
			cc.exitAckPub = exitPub
		} else {
			if cc.receiptBatcher != nil {
				_ = cc.receiptBatcher.Close()
			}
			ccCancel()
			return nil, eerr
		}

		if meter.escrowEnabled() {
			// Scheme A: fund all 5 paid relay links via onion-encrypted blind
			// vouchers redeemed anonymously at Escrow into Escrow-backed LinkGrants!
			if err := cc.fundAllLinksEscrow(meter.Vouchers); err != nil {
				if cc.receiptBatcher != nil {
					_ = cc.receiptBatcher.Close()
				}
				ccCancel()
				return nil, err
			}
		} else {
			fwdGrant, revGrant, err := meter.issueLinkGrants(bundle.Epoch, circID, priv, bundle.Hops[0].ReceiptPub, meter.now())
			if err != nil {
				if cc.receiptBatcher != nil {
					_ = cc.receiptBatcher.Close()
				}
				ccCancel()
				return nil, err
			}
			hello, err := encodeLinkHelloWithGrants(priv, circID, fwdGrant, revGrant)
			if err != nil {
				if cc.receiptBatcher != nil {
					_ = cc.receiptBatcher.Close()
				}
				ccCancel()
				return nil, err
			}
			hcell, err := EncodeControlCell(CmdLinkHello, circID, hello, fixedCellSize)
			if err != nil {
				if cc.receiptBatcher != nil {
					_ = cc.receiptBatcher.Close()
				}
				ccCancel()
				return nil, err
			}
			if err := cc.sendAndWaitInstallAck(hcell, ed25519.PublicKey(bundle.Hops[0].ReceiptPub), installAckKindHello, fwdGrant.GrantHash, revGrant.GrantHash); err != nil {
				if cc.receiptBatcher != nil {
					_ = cc.receiptBatcher.Close()
				}
				ccCancel()
				return nil, fmt.Errorf("onioncircuit: install LinkHello hop 0: %w", err)
			}
			cc.fwdSend, err = cc.newSenderMeter(fwdGrant)
			if err != nil {
				if cc.receiptBatcher != nil {
					_ = cc.receiptBatcher.Close()
				}
				ccCancel()
				return nil, err
			}
			cc.revRecv, err = meter.newReceiverMeter(revGrant, priv)
			if err != nil {
				ccCancel()
				return nil, err
			}
			cc.grants[fwdGrant.GrantHash] = fwdGrant.Clone()
			cc.grants[revGrant.GrantHash] = revGrant.Clone()
		}
	}

	if meter != nil && meter.escrowEnabled() && meter.AutoRenew && meter.StreamPolicy != "" {
		cc.stream = startStream(cc, meter.StreamPolicy == "adaptive")
	}
	return cc, nil
}

func (c *ClientCircuit) newSenderMeter(grant *onionmeter.LinkGrant) (*onionmeter.SenderMeter, error) {
	wcfg := c.meterCfg.creditWindowFor("")
	if c.receiptBatcher != nil {
		wcfg.ArchiveLookup = c.receiptBatcher.LookupByGrant
	}
	return onionmeter.NewSenderMeterForGrant(grant, wcfg, c.receiptPriv)
}

// Receipts returns all dual-signed Link-0 FORWARD receipts collected by this client.
func (c *ClientCircuit) Receipts() []*onionmeter.LinkReceipt {
	if c.receiptBatcher != nil {
		_ = c.receiptBatcher.Flush()
	}
	c.receiptsMu.Lock()
	defer c.receiptsMu.Unlock()
	keys := make([]string, 0, len(c.receipts))
	for k := range c.receipts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*onionmeter.LinkReceipt, 0, len(keys))
	for _, k := range keys {
		out = append(out, c.receipts[k].Clone())
	}
	return out
}

// Grants returns all Link-0 LinkGrants issued for this client circuit.
func (c *ClientCircuit) Grants() []*onionmeter.LinkGrant {
	c.grantsMu.Lock()
	defer c.grantsMu.Unlock()
	keys := make([]string, 0, len(c.grants))
	for k := range c.grants {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*onionmeter.LinkGrant, 0, len(keys))
	for _, k := range keys {
		out = append(out, c.grants[k].Clone())
	}
	return out
}

func (c *ClientCircuit) writeFrame(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	if c.WireDropHook != nil && c.WireDropHook("client", raw[0], raw) {
		return nil // simulated silent packet loss (test fault injection only)
	}
	c.writeMu.Lock()
	err := c.Conn.WriteFrame(raw)
	c.writeMu.Unlock()
	return err
}

func (c *ClientCircuit) sendMeterAck(ack *onionmeter.LinkReceipt) {
	if ack == nil || (c.meterCfg != nil && c.meterCfg.DisableAcks) {
		return
	}
	raw, err := json.Marshal(ack)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdMeterAck, c.CircID, raw, c.FixedCellSize)
	if err != nil {
		return
	}
	_ = c.writeFrame(cell)
}

func (c *ClientCircuit) sendMeterFlushProbe(grantHash string) {
	var payload []byte
	if grantHash != "" {
		payload = []byte(grantHash)
	}
	cell, err := EncodeControlCell(CmdMeterFlush, c.CircID, payload, c.FixedCellSize)
	if err != nil {
		return
	}
	_ = c.writeFrame(cell)
}

func (c *ClientCircuit) sendOpCtx() context.Context {
	if c != nil && c.sendCtx != nil {
		return c.sendCtx
	}
	if c != nil && c.ctx != nil {
		return c.ctx
	}
	return context.Background()
}

// CancelSendOperations cancels blocked and future data sends and voucher
// renewals on this circuit WITHOUT canceling c.ctx or tearing down RecvPacket,
// allowing graceful drain to keep receiving final CmdMeterAck frames.
func (c *ClientCircuit) CancelSendOperations() {
	if c != nil && c.sendCancel != nil {
		c.sendCancel()
	}
}

// SendPacket wraps an IP payload in 3 independent AEAD onion layers padded
// according to c.Policy (fixed or probabilistic) and sends it to Entry.
func (c *ClientCircuit) SendPacket(ipPayload []byte) error {
	sendCtx := c.sendOpCtx()
	if err := sendCtx.Err(); err != nil {
		return err
	}
	minCell := MinDataCellSize + len(ipPayload)
	cellSize := c.FixedCellSize
	if cellSize <= 0 {
		// padding.Policy.Choose(innerLen) guarantees target >= frame.AuthHeaderSize + innerLen.
		innerReq := minCell - frame.AuthHeaderSize
		if innerReq < 0 {
			innerReq = 0
		}
		var err error
		cellSize, err = c.Policy.Choose(innerReq)
		if err != nil {
			return fmt.Errorf("onioncircuit: padding policy choose for payload %d: %w", len(ipPayload), err)
		}
		if cellSize < minCell {
			return fmt.Errorf("onioncircuit: payload %d does not fit padding policy (minCell=%d selected=%d)", len(ipPayload), minCell, cellSize)
		}
	}
	var res *onionmeter.Reservation
	if c.fwdSend != nil {
		// Proactive Scheme A auto-renewal when active Grant approaches exhaustion.
		if c.stream != nil {
			if err := c.stream.enterForward(uint64(cellSize)); err != nil {
				c.MeterDropped.Add(1)
				if errors.Is(err, onionmeter.ErrGrantExhausted) || errors.Is(err, onionmeter.ErrGrantExpired) {
					c.GrantExhaustedDropped.Add(1)
				}
				return err
			}
			defer c.stream.data.Unlock()
		} else {
			c.maybeAutoRenewForward(uint64(cellSize))
		}
		probeFn := func() {
			if g := c.fwdSend.Grant(); g != nil {
				c.sendMeterFlushProbe(g.GrantHash)
			}
		}
		var rerr error
		res, rerr = c.fwdSend.WaitReserveWithProbe(sendCtx, uint64(cellSize), probeFn)
		if c.stream == nil && errors.Is(rerr, onionmeter.ErrGrantExhausted) && c.maybeAutoRenewForward(uint64(cellSize)) {
			res, rerr = c.fwdSend.WaitReserveWithProbe(sendCtx, uint64(cellSize), probeFn)
		}
		if rerr != nil {
			if errors.Is(rerr, onionmeter.ErrGrantExhausted) || errors.Is(rerr, onionmeter.ErrGrantExpired) {
				c.GrantExhaustedDropped.Add(1)
			}
			c.MeterDropped.Add(1)
			return rerr
		}
	}
	seq := c.fwdSeq.Add(1)
	wire, err := WrapForwardOnion(c.CircID, c.Keys, [NumHops]uint64{seq, seq, seq}, ipPayload, cellSize)
	if err != nil {
		if c.fwdSend != nil && res != nil {
			_ = c.fwdSend.Release(res)
		}
		return err
	}
	if c.Observer != nil {
		c.Observer("client", 0, "forward", wire)
	}
	write := func() error {
		if err := sendCtx.Err(); err != nil {
			return err
		}
		if c.stream != nil && !c.stream.forwardValid() {
			return onionmeter.ErrGrantExpired
		}
		return c.Conn.WriteFrame(wire)
	}
	c.writeMu.Lock()
	if c.fwdSend != nil {
		err = c.fwdSend.WriteReserved(res, write)
	} else {
		err = write()
	}
	c.writeMu.Unlock()
	if err != nil {
		if errors.Is(err, onionmeter.ErrGrantExpired) {
			c.GrantExhaustedDropped.Add(1)
			c.MeterDropped.Add(1)
		}
		return err
	}
	c.FwdFrames.Add(1)
	c.FwdBytes.Add(uint64(len(wire)))
	c.recordExitFwdSent(uint64(len(wire)))
	if c.stream != nil {
		c.stream.observe(false, uint64(len(wire)))
	}
	return nil
}

// RecvPacket reads the next reverse CmdData cell from Entry, peels all 3
// independent AEAD layers (Entry -> Middle -> Exit), and returns the decrypted
// IP payload. Incoming CmdMeterAck frames on Link 0 are processed transparently.
func (c *ClientCircuit) RecvPacket() ([]byte, error) {
	c.recvStarted.Store(true)
	for {
		raw, err := c.Conn.ReadFrame()
		if err != nil {
			return nil, err
		}
		if len(raw) < WireHeaderSize {
			continue
		}
		if raw[0] == CmdMeterAck {
			c.handleMeterAck(raw)
			continue
		}
		if raw[0] == CmdMeterAckConfirm {
			c.handleMeterAckConfirm(raw)
			continue
		}
		if raw[0] == CmdVoucherAck {
			if _, cid, payload, derr := DecodeControlCell(raw); derr == nil && cid == c.CircID {
				c.reverseInstall.apply(payload)
				if c.activationReplies.deliver(payload) {
					continue
				}
				select {
				case c.voucherAckCh <- payload:
				default:
				}
			}
			continue
		}
		if raw[0] == CmdGrantInstallAck {
			if _, cid, payload, derr := DecodeControlCell(raw); derr == nil && cid == c.CircID {
				select {
				case c.installAckCh <- payload:
				default:
				}
			}
			continue
		}
		if raw[0] == CmdMeterFlush {
			if _, cid, payload, derr := DecodeControlCell(raw); derr == nil && cid == c.CircID && c.revRecv != nil {
				gh := string(payload)
				if gh != "" {
					if ack, aerr := c.revRecv.AckForGrant(gh); aerr == nil && ack != nil {
						c.sendMeterAck(ack)
					}
				} else if acks, aerr := c.revRecv.FlushAllAcks(); aerr == nil {
					for _, ack := range acks {
						c.sendMeterAck(ack)
					}
				}
			}
			continue
		}
		if raw[0] == CmdBackpressure {
			if _, cid, payload, derr := DecodeControlCell(raw); derr == nil && cid == c.CircID && len(payload) >= 2 && c.fwdSend != nil {
				c.fwdSend.ApplyBackpressure(payload[1])
				c.BackpressureRecv.Add(1)
			}
			continue
		}
		if len(raw) < MinDataCellSize || raw[0] != CmdData {
			continue
		}
		var gotID CircID
		copy(gotID[:], raw[1:WireHeaderSize])
		if gotID != c.CircID {
			continue
		}
		plain, err := UnwrapReverseOnion(c.Keys, c.revReplays, raw)
		if err != nil {
			return nil, err
		}
		if c.revRecv != nil {
			ack, aerr := c.revRecv.RecordReceived(uint64(len(raw)))
			if aerr != nil {
				if errors.Is(aerr, onionmeter.ErrQuotaExceeded) || errors.Is(aerr, onionmeter.ErrGrantExpired) {
					c.GrantExhaustedDropped.Add(1)
				}
				c.MeterDropped.Add(1)
				continue
			}
			if ack != nil {
				c.sendMeterAck(ack)
			}
			if c.stream != nil {
				c.stream.observe(true, uint64(len(raw)))
			} else {
				c.maybeAutoRenewReverse()
			}
		}
		c.RevFrames.Add(1)
		c.RevBytes.Add(uint64(len(raw)))
		c.onExitResponseObserved()
		return plain, nil
	}
}

func (c *ClientCircuit) handleMeterAck(raw []byte) {
	if c.fwdSend == nil {
		return
	}
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil || cid != c.CircID {
		return
	}
	var ack onionmeter.LinkReceipt
	if err := json.Unmarshal(payload, &ack); err != nil {
		return
	}
	dual, err := c.fwdSend.AcceptReceiverAck(&ack)
	if err != nil {
		return
	}
	commitFn := func(committed *onionmeter.LinkReceipt) {
		cp := committed.Clone()
		c.receiptsMu.Lock()
		c.receipts[cp.LinkKey()] = cp
		c.receiptsMu.Unlock()
		if c.meterCfg != nil && c.meterCfg.OnReceipt != nil {
			c.meterCfg.OnReceipt(cp.Clone())
		}
		c.fwdSend.MarkReceiptArchived(committed)
		c.sendMeterAckConfirm(committed)
	}
	if c.receiptBatcher != nil {
		c.receiptBatcher.Enqueue(pendingReceiptItem{
			receipt:     dual.Clone(),
			onCommitted: commitFn,
		})
		return
	}
	if c.meterCfg != nil && c.meterCfg.ArchiveReceipt != nil {
		if aerr := c.meterCfg.ArchiveReceipt(dual.Clone()); aerr != nil {
			return // archiving failed: do NOT mark archived or send CmdMeterAckConfirm
		}
	}
	commitFn(dual)
}

func (c *ClientCircuit) sendMeterAckConfirm(dual *onionmeter.LinkReceipt) {
	if dual == nil || len(c.receiptPriv) != ed25519.PrivateKeySize {
		return
	}
	digest, err := dual.Digest()
	if err != nil {
		return
	}
	pl, err := encodeMeterAckConfirm(c.receiptPriv, c.CircID, dual.Direction, dual.GrantHash, dual.Seq, digest)
	if err != nil {
		return
	}
	cell, err := EncodeControlCell(CmdMeterAckConfirm, c.CircID, pl, c.FixedCellSize)
	if err != nil {
		return
	}
	_ = c.writeFrame(cell)
}

func (c *ClientCircuit) handleMeterAckConfirm(raw []byte) {
	if c.revRecv == nil || c.bundle == nil || len(c.bundle.Hops[0].ReceiptPub) != ed25519.PublicKeySize {
		return
	}
	_, cid, payload, err := DecodeControlCell(raw)
	if err != nil || cid != c.CircID {
		return
	}
	dir, gh, seq, digest, verr := decodeAndVerifyMeterAckConfirm(cid, ed25519.PublicKey(c.bundle.Hops[0].ReceiptPub), payload)
	if verr != nil || dir != onionmeter.DirectionReverse {
		return
	}
	_, _ = c.revRecv.ConfirmRetiredAck(gh, seq, digest)
}

// FlushReceipts emits all cached/pending Link-0 reverse acks (active + retired
// Grants) and requests final cumulative acks down the entire 3-hop chain so
// all relays and the client recover from any lost UDP MeterAcks.
func (c *ClientCircuit) FlushReceipts() {
	if c.receiptBatcher != nil {
		_ = c.receiptBatcher.Flush()
	}
	if c.revRecv != nil {
		if acks, err := c.revRecv.FlushAllAcks(); err == nil {
			for _, ack := range acks {
				c.sendMeterAck(ack)
			}
		}
	}
	c.flushExitFwdAcks()
	if cell, err := EncodeControlCell(CmdMeterFlush, c.CircID, nil, c.FixedCellSize); err == nil {
		_ = c.writeFrame(cell)
	}
}

// Close flushes metering receipts twice (D-4 lost-ACK resilience), sends CmdDestroy,
// cancels backpressured writers, and closes the underlying connection.
func (c *ClientCircuit) Close() error {
	if c.stream != nil {
		c.stream.drain()
	}
	if c.sendCancel != nil {
		c.sendCancel()
	}
	if c.cancel != nil {
		c.cancel()
	}
	if c.stream != nil {
		<-c.stream.done
	}
	if c.meterCfg != nil {
		c.FlushReceipts()
		time.Sleep(60 * time.Millisecond)
		c.FlushReceipts()
		time.Sleep(90 * time.Millisecond)
	}
	if c.receiptBatcher != nil {
		_ = c.receiptBatcher.Close()
	}
	if cell, err := EncodeControlCell(CmdDestroy, c.CircID, nil, c.FixedCellSize); err == nil {
		_ = c.writeFrame(cell)
	}
	return c.Conn.Close()
}
