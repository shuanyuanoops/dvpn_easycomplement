package linkmeter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// ReceiptHashDomain is the domain separator for the canonical receipt hash.
// It is shared by Coverage provenance and NodeReport ReceiptHashes; do not
// change it without a schema/version migration.
const ReceiptHashDomain = "dvpn-node-receipt-v1"

// ReceiptHash returns the canonical audit-trail hash of one dual-signed
// BatchReceipt: SHA-256 over ReceiptHashDomain + NUL + json.Marshal(typed
// receipt). The typed struct marshal is intentional: callers must not hash the
// raw JSONL line (field order, whitespace and unknown fields are not part of
// the signed receipt). The hash covers every BatchReceipt field, including
// Signature and SenderSignature, so replacing/countersigning a receipt changes
// its hash.
func ReceiptHash(r BatchReceipt) (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("linkmeter: encode receipt for hash: %w", err)
	}
	h := sha256.New()
	h.Write([]byte(ReceiptHashDomain))
	h.Write([]byte{0})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}
