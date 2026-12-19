package main

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/padding"
)

// This file implements the Stage-3 byte accounting. The layers are kept
// explicit so the same bytes are never added twice:
//
//	plain IP bytes              dirStats.plainBytes (endpoints only)
//	inner ciphertext bytes      dirStats.innerBytes
//	crypto overhead             dirStats.cryptoOverhead = inner - plain
//	authenticated header        AuthHeaderSize per frame (implicit)
//	trailing zero padding       dirStats.paddingBytes
//	total application frame     dirStats.frameBytes
//
// Control frames (batch receipts and batch queries) are counted separately;
// the session handshake has its own one-time counters in sessionState. Padding
// stats are only recorded for data frames.

// dirStats is one direction of one node. plainKnown is false at forwarding
// relays, which never learn the plaintext IP length.
type dirStats struct {
	frames         int64
	plainKnown     bool
	plainBytes     int64
	innerBytes     int64
	cryptoOverhead int64
	paddingBytes   int64
	paddedFrames   int64
	frameBytes     int64
	frameHist      map[int]int64
	paddingHist    map[int]int64
}

func newDirStats() dirStats {
	return dirStats{
		frameHist:   make(map[int]int64),
		paddingHist: make(map[int]int64),
	}
}

// record adds one frame. plainLen < 0 means the plaintext length is not
// observable at this node. innerLen is the exact authenticated ciphertext
// length (never a declared field), frameLen is the actual application frame
// length including header and padding.
func (d *dirStats) record(plainLen, innerLen, frameLen int) {
	if innerLen < 0 || frameLen < frame.AuthHeaderSize || frameLen < frame.AuthHeaderSize+innerLen {
		return
	}
	pad := frame.PaddingSize(innerLen, frameLen)
	d.frames++
	d.innerBytes += int64(innerLen)
	d.frameBytes += int64(frameLen)
	d.paddingBytes += int64(pad)
	if pad > 0 {
		d.paddedFrames++
	}
	if plainLen >= 0 {
		d.plainKnown = true
		d.plainBytes += int64(plainLen)
		d.cryptoOverhead += int64(innerLen - plainLen)
	}
	d.frameHist[frameLen]++
	d.paddingHist[pad]++
}

func (d *dirStats) perFrameOverhead() int64 {
	if d.frames == 0 {
		return 0
	}
	return d.cryptoOverhead / d.frames
}

func formatHistogram(m map[int]int64) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d:%d", k, m[k])
	}
	return b.String()
}

// nodeStats aggregates the four data directions plus the receipt/query control
// plane. A node only populates the directions it participates in.
type nodeStats struct {
	mu sync.Mutex

	forwardSent dirStats
	forwardRecv dirStats
	reverseSent dirStats
	reverseRecv dirStats

	controlSentFrames int64
	controlSentBytes  int64
	controlRecvFrames int64
	controlRecvBytes  int64
}

func newNodeStats() *nodeStats {
	return &nodeStats{
		forwardSent: newDirStats(),
		forwardRecv: newDirStats(),
		reverseSent: newDirStats(),
		reverseRecv: newDirStats(),
	}
}

// recordData records one sent or received data frame. plainLen < 0 means the
// plaintext length is unknown at this node (relay forwarders).
func (s *nodeStats) recordData(forward, sent bool, plainLen, innerLen, frameLen int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var d *dirStats
	switch {
	case forward && sent:
		d = &s.forwardSent
	case forward && !sent:
		d = &s.forwardRecv
	case !forward && sent:
		d = &s.reverseSent
	default:
		d = &s.reverseRecv
	}
	d.record(plainLen, innerLen, frameLen)
}

// recordControl counts one batch-receipt/batch-query frame. Session
// init/ack frames stay in the one-time handshake counters and are deliberately
// not counted here, so control bytes are not double counted.
func (s *nodeStats) recordControl(sent bool, n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sent {
		s.controlSentFrames++
		s.controlSentBytes += int64(n)
	} else {
		s.controlRecvFrames++
		s.controlRecvBytes += int64(n)
	}
}

// direction returns a copy of one direction's counters for compact summaries.
func (s *nodeStats) direction(forward, sent bool) dirStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	var d dirStats
	switch {
	case forward && sent:
		d = s.forwardSent
	case forward && !sent:
		d = s.forwardRecv
	case !forward && sent:
		d = s.reverseSent
	default:
		d = s.reverseRecv
	}
	out := d
	out.frameHist = make(map[int]int64, len(d.frameHist))
	for k, v := range d.frameHist {
		out.frameHist[k] = v
	}
	out.paddingHist = make(map[int]int64, len(d.paddingHist))
	for k, v := range d.paddingHist {
		out.paddingHist[k] = v
	}
	return out
}

func (s *nodeStats) lines(prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	type named struct {
		name string
		d    *dirStats
	}
	var out []string
	for _, n := range []named{
		{"forward_sent", &s.forwardSent},
		{"forward_recv", &s.forwardRecv},
		{"reverse_sent", &s.reverseSent},
		{"reverse_recv", &s.reverseRecv},
	} {
		if n.d.frames == 0 {
			continue
		}
		plain := "unknown"
		if n.d.plainKnown {
			plain = fmt.Sprintf("%d", n.d.plainBytes)
		}
		out = append(out, fmt.Sprintf(
			"%s frame stats: dir=%s frames=%d plain_bytes=%s inner_bytes=%d crypto_overhead=%d per_frame_overhead=%d padding_bytes=%d padded_frames=%d frame_bytes=%d frame_hist=%s padding_hist=%s",
			prefix, n.name, n.d.frames, plain, n.d.innerBytes, n.d.cryptoOverhead,
			n.d.perFrameOverhead(), n.d.paddingBytes, n.d.paddedFrames, n.d.frameBytes,
			formatHistogram(n.d.frameHist), formatHistogram(n.d.paddingHist)))
	}
	if s.controlSentFrames > 0 || s.controlRecvFrames > 0 {
		out = append(out, fmt.Sprintf(
			"%s control stats: sent_frames=%d sent_bytes=%d recv_frames=%d recv_bytes=%d (excludes session handshake)",
			prefix, s.controlSentFrames, s.controlSentBytes, s.controlRecvFrames, s.controlRecvBytes))
	}
	return out
}

// paddingPolicyLine reports the adaptive policy state so a run can prove which
// probabilities were used and how much the window moved.
func paddingPolicyLine(prefix string, pol *padding.Policy) string {
	snap := pol.Snapshot()
	weights := make([]string, len(snap.Weights))
	counts := make([]string, len(snap.Counts))
	for i := range snap.Weights {
		weights[i] = fmt.Sprintf("%d:%.4f", snap.Candidates[i], snap.Weights[i])
		counts[i] = fmt.Sprintf("%d:%d", snap.Candidates[i], snap.Counts[i])
	}
	return fmt.Sprintf("%s padding policy: mode=%s candidates=%v window_samples=%d samples=%d updates=%d weights=[%s] window_hist=[%s]",
		prefix, snap.Mode, snap.Candidates, snap.WindowSamples, snap.Samples, snap.Updates,
		strings.Join(weights, ","), strings.Join(counts, ","))
}
