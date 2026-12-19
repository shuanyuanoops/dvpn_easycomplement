package onioncircuit

import (
	"log"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/onionmeter"
)

const (
	defaultReceiptBatchSize     = onionmeter.DefaultReceiptBatchSize // 16 receipts
	defaultReceiptFlushInterval = 100 * time.Millisecond
)

type pendingReceiptItem struct {
	receipt     *onionmeter.LinkReceipt
	onCommitted func(*onionmeter.LinkReceipt)
}

// receiptBatcher implements D-9.1 batch receipt archiving and confirmation:
//   - Collects newly dual-signed LinkReceipts into an in-memory batch queue.
//   - Flushes on: batch threshold (default 16), timer (default 100ms), Grant
//     renewal, or circuit/node Close().
//   - Persists the ENTIRE batch to the JSONL ReceiptWAL with a single Sync()
//     (and optional ArchiveReceipt hook).
//   - ONLY AFTER the entire batch persists cleanly does it run onCommitted for
//     each item (marking SenderMeter archived + sending CmdMeterAckConfirm).
//   - If persistence fails mid-batch, ZERO confirmations are emitted for the
//     entire batch so receivers retain their ACKs and resend on Flush.
type receiptBatcher struct {
	label         string
	wal           *onionmeter.ReceiptWAL
	extHook       func(*onionmeter.LinkReceipt) error
	batchSize     int
	flushInterval time.Duration

	mu      sync.Mutex
	pending []pendingReceiptItem
	closed  bool

	flushMu sync.Mutex
	trigger chan struct{}
	stopCh  chan struct{}
	doneCh  chan struct{}
}

func newReceiptBatcher(label, walPath string, batchSize int, flushInterval time.Duration, extHook func(*onionmeter.LinkReceipt) error) (*receiptBatcher, error) {
	var wal *onionmeter.ReceiptWAL
	if strings.TrimSpace(walPath) != "" {
		var err error
		wal, err = onionmeter.OpenReceiptWAL(walPath)
		if err != nil {
			return nil, err
		}
	}
	if batchSize <= 0 {
		batchSize = defaultReceiptBatchSize
	}
	if flushInterval <= 0 {
		flushInterval = defaultReceiptFlushInterval
	}
	b := &receiptBatcher{
		label:         label,
		wal:           wal,
		extHook:       extHook,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		trigger:       make(chan struct{}, 1),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	go b.loop()
	return b, nil
}

func (b *receiptBatcher) loop() {
	defer close(b.doneCh)
	ticker := time.NewTicker(b.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-b.stopCh:
			_ = b.Flush()
			return
		case <-b.trigger:
			if err := b.Flush(); err != nil {
				log.Printf("onion %s: receipt batch flush failed (holding confirms): %v", b.label, err)
			}
		case <-ticker.C:
			if err := b.Flush(); err != nil {
				log.Printf("onion %s: receipt batch periodic flush failed (holding confirms): %v", b.label, err)
			}
		}
	}
}

// Enqueue adds a dual-signed receipt to the pending batch. If the batch reaches
// batchSize, an immediate asynchronous flush is triggered.
func (b *receiptBatcher) Enqueue(item pendingReceiptItem) {
	if b == nil || item.receipt == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.pending = append(b.pending, item)
	shouldTrigger := len(b.pending) >= b.batchSize
	b.mu.Unlock()
	if shouldTrigger {
		select {
		case b.trigger <- struct{}{}:
		default:
		}
	}
}

// Flush synchronously persists all currently queued receipts as a single WAL
// batch (one write + one Sync()) and emits confirmations ONLY if the entire
// batch persisted without error.
func (b *receiptBatcher) Flush() error {
	if b == nil {
		return nil
	}
	b.flushMu.Lock()
	defer b.flushMu.Unlock()

	b.mu.Lock()
	if len(b.pending) == 0 {
		b.mu.Unlock()
		return nil
	}
	batch := b.pending
	b.pending = nil
	b.mu.Unlock()

	receipts := make([]*onionmeter.LinkReceipt, 0, len(batch))
	for _, it := range batch {
		receipts = append(receipts, it.receipt)
	}

	// Step 1: Persist ENTIRE batch before confirming ANY single receipt!
	if b.wal != nil {
		if err := b.wal.AppendBatch(receipts); err != nil {
			return err
		}
	}
	if b.extHook != nil {
		for _, r := range receipts {
			if err := b.extHook(r.Clone()); err != nil {
				return err
			}
		}
	}

	// Step 2: Entire batch durably persisted -> commit memory state & send confirms!
	for _, it := range batch {
		if it.onCommitted != nil {
			it.onCommitted(it.receipt)
		}
	}
	return nil
}

// LookupByGrant provides authoritative WAL lookup on SenderMeter hot-cache miss.
func (b *receiptBatcher) LookupByGrant(grantHash string) (*onionmeter.LinkReceipt, bool) {
	if b == nil || b.wal == nil {
		return nil, false
	}
	return b.wal.LookupByGrant(grantHash)
}

// WAL returns the underlying ReceiptWAL (if configured).
func (b *receiptBatcher) WAL() *onionmeter.ReceiptWAL {
	if b == nil {
		return nil
	}
	return b.wal
}

// Close flushes any remaining queued receipts, stops the background ticker,
// and closes the underlying WAL file.
func (b *receiptBatcher) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.mu.Unlock()

	close(b.stopCh)
	<-b.doneCh
	if b.wal != nil {
		return b.wal.Close()
	}
	return nil
}
