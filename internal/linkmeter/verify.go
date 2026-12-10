package linkmeter

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// FileExpect pins one receipt ledger to a run session, settlement epoch and
// receiving position. SenderPub/ReceiverPub are optional anchors; when they
// are nil the first receipt supplies them. cmd/metercheck walks the three
// ledgers in order and uses the receiver of link N as the required sender of
// link N+1.
type FileExpect struct {
	Session     string
	Epoch       int64
	Position    int
	SenderPub   []byte
	ReceiverPub []byte
}

// LinkStats is the per-link result of checking one ledger. All values are
// local to this link; no global cell hash or cross-link sum is used.
type LinkStats struct {
	Session     string
	LinkID      string
	Count       int
	Bytes       int64
	Packets     int64
	FirstSeq    uint64
	LastSeq     uint64
	SenderPub   []byte
	ReceiverPub []byte
	Path        string
}

// VerifyReceiptFile reads one append-only receipt ledger and checks every
// receipt in it:
//   - the signature must verify under the pinned receiver key;
//   - session, epoch, link_id, sender_pub and receiver_pub must match;
//   - seq must be exactly 1..N with no duplicate and no gap;
//   - each receipt must cover exactly one packet (this implementation is
//     per-frame, not batched);
//   - each receipt's byte count must be positive and at most MaxReceiptBytes.
//
// It returns the first error and stops. An empty or missing ledger is an error.
func VerifyReceiptFile(path string, fe FileExpect) (LinkStats, error) {
	stats := LinkStats{
		Session:     fe.Session,
		LinkID:      LinkID(fe.Session, fe.Position),
		SenderPub:   append([]byte(nil), fe.SenderPub...),
		ReceiverPub: append([]byte(nil), fe.ReceiverPub...),
		Path:        path,
	}
	if fe.Session == "" {
		return stats, fmt.Errorf("linkmeter: %s: empty session", path)
	}
	if fe.Epoch <= 0 {
		return stats, fmt.Errorf("linkmeter: %s: epoch %d must be positive", path, fe.Epoch)
	}
	if fe.Position < 0 || fe.Position > 2 {
		return stats, fmt.Errorf("linkmeter: %s: position %d out of range", path, fe.Position)
	}
	if len(fe.SenderPub) != 0 && len(fe.SenderPub) != ed25519.PublicKeySize {
		return stats, fmt.Errorf("linkmeter: %s: pinned sender_pub is %d bytes", path, len(fe.SenderPub))
	}
	if len(fe.ReceiverPub) != 0 && len(fe.ReceiverPub) != ed25519.PublicKeySize {
		return stats, fmt.Errorf("linkmeter: %s: pinned receiver_pub is %d bytes", path, len(fe.ReceiverPub))
	}
	f, err := os.Open(path)
	if err != nil {
		return stats, fmt.Errorf("linkmeter: open %q: %w", path, err)
	}
	defer f.Close()

	exp := Expected{
		Session:     fe.Session,
		Epoch:       fe.Epoch,
		LinkID:      stats.LinkID,
		SenderPub:   stats.SenderPub,
		ReceiverPub: stats.ReceiverPub,
	}
	seen := make(map[uint64]bool)
	lineNo := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec Receipt
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return stats, fmt.Errorf("linkmeter: %s line %d: decode receipt: %w", path, lineNo, err)
		}
		if stats.Count == 0 {
			// First line establishes any anchor the caller did not pin.
			if len(exp.SenderPub) == 0 {
				exp.SenderPub = append([]byte(nil), rec.SenderPub...)
			}
			if len(exp.ReceiverPub) == 0 {
				exp.ReceiverPub = append([]byte(nil), rec.ReceiverPub...)
			}
		}
		if err := exp.Check(rec); err != nil {
			return stats, fmt.Errorf("linkmeter: %s line %d: %w", path, lineNo, err)
		}
		if rec.Packets != 1 {
			return stats, fmt.Errorf("linkmeter: %s line %d: packets=%d, want per-frame receipt with 1",
				path, lineNo, rec.Packets)
		}
		if rec.Bytes <= 0 || rec.Bytes > MaxReceiptBytes {
			return stats, fmt.Errorf("linkmeter: %s line %d: bytes=%d outside (0,%d]",
				path, lineNo, rec.Bytes, MaxReceiptBytes)
		}
		if seen[rec.Seq] {
			return stats, fmt.Errorf("linkmeter: %s line %d: duplicate seq %d", path, lineNo, rec.Seq)
		}
		want := uint64(stats.Count + 1)
		if rec.Seq != want {
			return stats, fmt.Errorf("linkmeter: %s line %d: sequence mismatch: got seq %d want %d",
				path, lineNo, rec.Seq, want)
		}
		seen[rec.Seq] = true
		stats.Count++
		stats.Bytes += rec.Bytes
		stats.Packets += rec.Packets
		if stats.FirstSeq == 0 {
			stats.FirstSeq = rec.Seq
		}
		stats.LastSeq = rec.Seq
	}
	if err := sc.Err(); err != nil {
		return stats, fmt.Errorf("linkmeter: scan %q: %w", path, err)
	}
	if stats.Count == 0 {
		return stats, fmt.Errorf("linkmeter: %s: no receipts", path)
	}
	stats.SenderPub = exp.SenderPub
	stats.ReceiverPub = exp.ReceiverPub
	return stats, nil
}
