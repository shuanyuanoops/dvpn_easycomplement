package main

// Client-side flow sampling for the randomized-audit path.
//
// The tracker observes the same IP packets the client already forwards through
// its TUN. It keeps only coarse TCP metadata: a pseudonymous flow id, byte
// counters and the observed outcome class. It never stores payload, URLs or
// destination addresses in the candidate record.
//
// The candidate set is written when the client shuts down, then committed with
// the client's existing Ed25519 usage key. The auditor selects samples from the
// commitment and verifies inclusion proofs; the Exit never participates in
// building or signing the candidate set.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"dvpn-sim/internal/sampling"
)

// flowTracker keeps per-TCP-flow state for one client session. It is safe for
// concurrent ObserveForward/ObserveReverse calls (the TUN read loop and the
// transport reply loop run in different goroutines).
type flowTracker struct {
	mu       sync.Mutex
	session  string
	clientID string
	exitID   string
	epoch    int64
	flows    map[string]*trackedFlow
}

type trackedFlow struct {
	flowID string
	start  time.Time
	last   time.Time

	requestBytes  uint64
	responseBytes uint64

	syn       bool
	synAck    bool
	fin       bool
	clientRST bool
	serverRST bool
}

// newFlowTracker returns a tracker for one session/epoch. exitID is the same
// hex(X25519 exit public key) the client signs into its usage grant, so the
// auditor can bind a sample to the Exit it is auditing without learning an IP.
func newFlowTracker(session, clientID, exitID string, epoch int64) *flowTracker {
	return &flowTracker{
		session:  session,
		clientID: clientID,
		exitID:   exitID,
		epoch:    epoch,
		flows:    map[string]*trackedFlow{},
	}
}

// parseIPv4TCP extracts the fields this tracker needs from one IPv4/TCP packet.
// It returns ok=false for IPv6, non-TCP, truncated or malformed packets; those
// are simply not auditable in this version.
func parseIPv4TCP(pkt []byte) (src, dst netip.Addr, sport, dport uint16, flags byte, payload uint64, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return netip.Addr{}, netip.Addr{}, 0, 0, 0, 0, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return netip.Addr{}, netip.Addr{}, 0, 0, 0, 0, false
	}
	if pkt[9] != 6 { // TCP
		return netip.Addr{}, netip.Addr{}, 0, 0, 0, 0, false
	}
	// A fragmented IP packet cannot be classified as a complete TCP flow from
	// this header alone. Skip fragments instead of guessing.
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return netip.Addr{}, netip.Addr{}, 0, 0, 0, 0, false
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total < ihl+20 {
		return netip.Addr{}, netip.Addr{}, 0, 0, 0, 0, false
	}
	if total > len(pkt) {
		total = len(pkt)
	}
	src = netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]})
	dst = netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
	sport = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dport = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	dataOff := int(pkt[ihl+12]>>4) * 4
	if dataOff < 20 || ihl+dataOff > total {
		dataOff = 20
	}
	flags = pkt[ihl+13]
	if total > ihl+dataOff {
		payload = uint64(total - ihl - dataOff)
	}
	return src, dst, sport, dport, flags, payload, true
}

func tcpKey(src netip.Addr, sport uint16, dst netip.Addr, dport uint16) string {
	return src.String() + ":" + fmt.Sprintf("%d", sport) + "-" + dst.String() + ":" + fmt.Sprintf("%d", dport)
}

// newFlowID derives a per-session pseudonym. The destination is part of the
// hash preimage but never appears in the candidate record.
func newFlowID(session, exitID, key string, start time.Time) string {
	h := sha256.New()
	h.Write([]byte("dvpn-flow-id-v1\n"))
	h.Write([]byte(session))
	h.Write([]byte{0})
	h.Write([]byte(exitID))
	h.Write([]byte{0})
	h.Write([]byte(key))
	h.Write([]byte{0})
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(start.UnixNano()))
	h.Write(ts[:])
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// ObserveForward records one client-originated IP packet from the TUN.
func (t *flowTracker) ObserveForward(pkt []byte, now time.Time) {
	if t == nil {
		return
	}
	src, dst, sport, dport, flags, payload, ok := parseIPv4TCP(pkt)
	if !ok {
		return
	}
	key := tcpKey(src, sport, dst, dport)
	t.mu.Lock()
	defer t.mu.Unlock()
	f, exists := t.flows[key]
	if !exists {
		f = &trackedFlow{flowID: newFlowID(t.session, t.exitID, key, now), start: now, last: now}
		t.flows[key] = f
	}
	f.last = now
	if flags&0x02 != 0 && flags&0x10 == 0 { // SYN without ACK
		f.syn = true
	}
	if payload > 0 {
		f.requestBytes += payload
	}
	if flags&0x04 != 0 { // RST from client
		f.clientRST = true
	}
	if flags&0x01 != 0 { // FIN
		f.fin = true
	}
}

// ObserveReverse records one Exit-originated IP packet before it is written to
// the client TUN. The lookup key is reversed relative to the forward flow.
func (t *flowTracker) ObserveReverse(pkt []byte, now time.Time) {
	if t == nil {
		return
	}
	src, dst, sport, dport, flags, payload, ok := parseIPv4TCP(pkt)
	if !ok {
		return
	}
	// src/dst are server/client here; the forward key was client->server.
	key := tcpKey(dst, dport, src, sport)
	t.mu.Lock()
	defer t.mu.Unlock()
	f, exists := t.flows[key]
	if !exists {
		return
	}
	f.last = now
	if flags&0x02 != 0 && flags&0x10 != 0 { // SYN+ACK
		f.synAck = true
	}
	if payload > 0 {
		f.responseBytes += payload
	}
	if flags&0x04 != 0 { // RST from peer/network
		f.serverRST = true
	}
	if flags&0x01 != 0 {
		f.fin = true
	}
}

// Candidates converts the tracked flows into audit records. Only TCP flows with
// a connection attempt or observed bytes are included. The classification is
// deliberately conservative:
//
//	response bytes > 0              -> SUCCESS_OBSERVED
//	reverse/peer RST (no response)  -> CONNECTION_FAILED
//	client-side RST (no response)   -> CLIENT_ABORTED
//	SYN without SYN+ACK, idle       -> NO_RESPONSE
//	otherwise                       -> AUDIT_INCOMPLETE
//
// Client-side aborts and unsupported protocols are not guessed; a flow with no
// usable evidence is AUDIT_INCOMPLETE, which never enters the failure rate.
func (t *flowTracker) Candidates(now time.Time, idle time.Duration) []sampling.Candidate {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if idle <= 0 {
		idle = 2 * time.Second
	}
	out := make([]sampling.Candidate, 0, len(t.flows))
	for _, f := range t.flows {
		if !f.syn && f.requestBytes == 0 && f.responseBytes == 0 {
			continue
		}
		result := sampling.AuditIncomplete
		switch {
		case f.responseBytes > 0:
			result = sampling.SuccessObserved
		case f.serverRST:
			result = sampling.ConnectionFailed
		case f.clientRST:
			result = sampling.ClientAborted
		case f.syn && !f.synAck && now.Sub(f.start) >= idle:
			result = sampling.NoResponse
		}
		end := f.last
		if end.Before(f.start) {
			end = f.start
		}
		if end.Equal(f.start) {
			end = f.start.Add(time.Nanosecond)
		}
		out = append(out, sampling.Candidate{
			Version:       sampling.Version,
			Session:       t.session,
			FlowID:        f.flowID,
			ExitID:        t.exitID,
			ClientID:      t.clientID,
			Direction:     sampling.DirectionForward,
			Epoch:         t.epoch,
			Protocol:      sampling.TCP,
			StartUnixNano: f.start.UnixNano(),
			EndUnixNano:   end.UnixNano(),
			RequestBytes:  f.requestBytes,
			ResponseBytes: f.responseBytes,
			Result:        result,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FlowID < out[j].FlowID })
	return out
}

// WriteOutputs writes the full candidate set and its signed commitment. The
// caller must keep the candidate file private; only the commitment is meant to
// be published before the audit seed.
func (t *flowTracker) WriteOutputs(candidatesPath, commitmentPath, tier string, priv ed25519.PrivateKey, now time.Time, idle time.Duration) error {
	if t == nil {
		return nil
	}
	candidates := t.Candidates(now, idle)
	if err := writeIndentedJSON(candidatesPath, candidates); err != nil {
		return fmt.Errorf("write candidates: %w", err)
	}
	tree, err := sampling.BuildTree(candidates)
	if err != nil {
		return fmt.Errorf("build candidate tree: %w", err)
	}
	commitment := sampling.Commitment{
		Version:   sampling.Version,
		Session:   t.session,
		Epoch:     t.epoch,
		Tier:      tier,
		Count:     len(candidates),
		Root:      tree.Root,
		CreatedAt: now.Unix(),
	}
	if err := commitment.Sign(priv); err != nil {
		return fmt.Errorf("sign commitment: %w", err)
	}
	if err := writeIndentedJSON(commitmentPath, commitment); err != nil {
		return fmt.Errorf("write commitment: %w", err)
	}
	counts := sampling.Summarize(candidates)
	fmt.Printf("matrix client audit candidates: total=%d success=%d no_response=%d failed=%d incomplete=%d root=%s\n",
		counts.Total, counts.Success, counts.NoResponse, counts.ConnectionFailed, counts.AuditIncomplete, tree.Root)
	return nil
}

func writeIndentedJSON(path string, v any) error {
	if path == "" {
		return fmt.Errorf("empty output path")
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	if path != "" {
		log.Printf("wrote %s (%d bytes)", path, len(b))
	}
	return nil
}
