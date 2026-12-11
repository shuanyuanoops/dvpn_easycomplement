package linkmeter

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// FileExpect pins one batch ledger to a run session/flow, epoch and receiving
// position plus one direction. SenderPub/ReceiverPub are optional anchors; when
// they are nil the first batch in the file supplies them. The auditor chains
// adjacent links by using the previous link's receiver as the next sender.
type FileExpect struct {
	Session     string
	FlowID      string // empty = take it from the first batch
	Epoch       int64
	Position    int
	Direction   Direction
	SenderPub   []byte
	ReceiverPub []byte
}

// LinkStats is the per-link result of checking one batch ledger. All values are
// local to this directed link; no global cell hash or cross-link sum is used.
// Count and Packets both count accepted frames (not batches), so existing audit
// and chain documents keep the same frame-total semantics. Batches counts the
// number of dual-signed BatchReceipts.
type LinkStats struct {
	Session     string
	FlowID      string
	LinkID      string
	Direction   Direction
	Count       int
	Batches     int
	Frames      int64
	Bytes       int64
	Packets     int64
	FirstSeq    uint64
	LastSeq     uint64
	SenderPub   []byte
	ReceiverPub []byte
	Path        string
}

// VerifyBatchFile reads one append-only batch ledger and verifies every line:
//   - both signatures (receiver statement + sender countersignature);
//   - session, flow, epoch, direction, link_id, sender and receiver pins;
//   - epoch-bound batch ids that are unique within the file;
//   - bitmap/popcount/range consistency and no seq counted by two batches;
//   - accepted frame/byte totals.
//
// It returns the first error and stops. An empty or missing ledger is an error.
func VerifyBatchFile(path string, fe FileExpect) (LinkStats, error) {
	if fe.Direction == 0 {
		fe.Direction = Forward
	}
	stats := LinkStats{
		Session:     fe.Session,
		FlowID:      fe.FlowID,
		LinkID:      LinkSpec{Session: fe.Session, FlowID: fe.FlowID, Epoch: fe.Epoch, Position: fe.Position, Direction: fe.Direction}.LinkID(),
		Direction:   fe.Direction,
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
	if !fe.Direction.Valid() {
		return stats, fmt.Errorf("linkmeter: %s: invalid direction %d", path, fe.Direction)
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

	seenBatch := make(map[uint64]bool)
	seenSeq := make(map[uint64]uint64)
	lineNo := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var b BatchReceipt
		if err := json.Unmarshal([]byte(line), &b); err != nil {
			return stats, fmt.Errorf("linkmeter: %s line %d: decode batch: %w", path, lineNo, err)
		}
		if stats.Batches == 0 {
			// First line establishes any anchor the caller did not pin.
			if stats.FlowID == "" {
				stats.FlowID = b.FlowID
				stats.LinkID = LinkSpec{Session: fe.Session, FlowID: b.FlowID, Epoch: fe.Epoch, Position: fe.Position, Direction: fe.Direction}.LinkID()
			}
			if len(stats.SenderPub) == 0 {
				stats.SenderPub = append([]byte(nil), b.Sender...)
			}
			if len(stats.ReceiverPub) == 0 {
				stats.ReceiverPub = append([]byte(nil), b.Receiver...)
			}
		}
		exp := Expected{
			Link: LinkSpec{
				Session:   fe.Session,
				FlowID:    stats.FlowID,
				Epoch:     fe.Epoch,
				Position:  fe.Position,
				Direction: fe.Direction,
			},
			SenderPub:   stats.SenderPub,
			ReceiverPub: stats.ReceiverPub,
		}
		if err := exp.Check(b); err != nil {
			return stats, fmt.Errorf("linkmeter: %s line %d: %w", path, lineNo, err)
		}
		if err := b.Validate(); err != nil {
			return stats, fmt.Errorf("linkmeter: %s line %d: %w", path, lineNo, err)
		}
		if err := VerifyBatchBoth(b); err != nil {
			return stats, fmt.Errorf("linkmeter: %s line %d: %w", path, lineNo, err)
		}
		if seenBatch[b.BatchID] {
			return stats, fmt.Errorf("linkmeter: %s line %d: duplicate batch_id %d", path, lineNo, b.BatchID)
		}
		seenBatch[b.BatchID] = true
		if err := BitmapForeach(b.AcceptedBitmap, b.FirstSeq, func(seq uint64) error {
			if other, ok := seenSeq[seq]; ok {
				return fmt.Errorf("seq %d already counted by batch %d", seq, other)
			}
			seenSeq[seq] = b.BatchID
			return nil
		}); err != nil {
			return stats, fmt.Errorf("linkmeter: %s line %d: %w", path, lineNo, err)
		}
		stats.Batches++
		stats.Frames += int64(b.AcceptedFrames)
		stats.Count += int(b.AcceptedFrames)
		stats.Packets += int64(b.AcceptedFrames)
		stats.Bytes += int64(b.AcceptedBytes)
		if stats.FirstSeq == 0 || b.FirstSeq < stats.FirstSeq {
			stats.FirstSeq = b.FirstSeq
		}
		if b.LastSeq > stats.LastSeq {
			stats.LastSeq = b.LastSeq
		}
	}
	if err := sc.Err(); err != nil {
		return stats, fmt.Errorf("linkmeter: scan %q: %w", path, err)
	}
	if stats.Batches == 0 {
		return stats, fmt.Errorf("linkmeter: %s: no batch receipts", path)
	}
	return stats, nil
}
