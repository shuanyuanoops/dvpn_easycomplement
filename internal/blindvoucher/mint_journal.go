package blindvoucher

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/sha3"
)

// MintBatchItemJournal stores client-local secrets for one voucher slot inside
// a batch purchase BEFORE the on-chain buyVoucherBatch transaction is sent,
// ensuring interrupted batch mints never lose unblinding secrets (rInv, salt,
// redeemPriv) and can be resumed idempotently by (BatchID, Index).
type MintBatchItemJournal struct {
	Index      uint32        `json:"index"`
	Salt       []byte        `json:"salt"`        // 16B random salt (client-only secret)
	RedeemPriv []byte        `json:"redeem_priv"` // 64B Ed25519 private key (client-only secret)
	RedeemPub  []byte        `json:"redeem_pub"`  // 32B Ed25519 public key
	RInvHex    string        `json:"r_inv_hex"`   // unblinding inverse r^-1 mod N (client-only secret)
	BlindedMsg []byte        `json:"blinded_msg"` // 256B blinded message sent to VVA
	LeafHash   string        `json:"leaf_hash"`   // 32B lowercase hex SHA-256(blinded_msg)
	Completed  bool          `json:"completed,omitempty"`
	Voucher    *BlindVoucher `json:"voucher,omitempty"`
}

// MintBatchJournal is a 0600-permissioned client write-ahead journal for
// EVM Scheme A batch voucher purchases.
type MintBatchJournal struct {
	BatchID    string                  `json:"batch_id"` // 32B lowercase hex (0x-free)
	Buyer      string                  `json:"buyer"`    // canonical lowercase 0x EVM address
	KeyID      string                  `json:"key_id"`   // 16B lowercase hex
	Denom      uint64                  `json:"denomination"`
	ExpiresAt  int64                   `json:"expires_at"`
	Count      uint32                  `json:"count"`
	Commitment string                  `json:"commitment"` // 32B lowercase hex keccak256(leaf_0 || ... || leaf_{N-1})
	CreatedAt  int64                   `json:"created_at"`
	Items      []*MintBatchItemJournal `json:"items"`
}

// ComputeBatchCommitment computes keccak256(leaf_0 || leaf_1 || ... || leaf_{N-1})
// where each leaf_i is the 32-byte SHA-256 digest of blindedMsg_i.
func ComputeBatchCommitment(leafHashes [][]byte) ([32]byte, error) {
	if len(leafHashes) == 0 {
		return [32]byte{}, errors.New("blindvoucher: empty batch leaf hashes")
	}
	h := sha3.NewLegacyKeccak256()
	for i, lh := range leafHashes {
		if len(lh) != 32 {
			return [32]byte{}, fmt.Errorf("blindvoucher: leaf hash %d must be 32 bytes", i)
		}
		_, _ = h.Write(lh)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// ComputeBatchID derives a unique 32-byte batch ID binding buyer, keyID, count,
// commitment, and fresh random clientSalt.
func ComputeBatchID(buyerAddr20 []byte, keyID string, count uint32, commitment [32]byte, clientSalt [16]byte) ([32]byte, error) {
	if len(buyerAddr20) != 20 {
		return [32]byte{}, errors.New("blindvoucher: buyer address must be 20 bytes")
	}
	kidRaw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(keyID)))
	if err != nil || len(kidRaw) != 16 {
		return [32]byte{}, errors.New("blindvoucher: invalid key_id for batch_id")
	}
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write([]byte("dvpn-sim/scheme-a/mint-batch-id/v1"))
	_, _ = h.Write(buyerAddr20)
	_, _ = h.Write(kidRaw)
	var cbuf [4]byte
	binary.BigEndian.PutUint32(cbuf[:], count)
	_, _ = h.Write(cbuf[:])
	_, _ = h.Write(commitment[:])
	_, _ = h.Write(clientSalt[:])
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// PrepareVoucherBatch generates `count` independent blinded voucher requests,
// computes their ordered keccak256 commitment and unique batchId, and returns a
// ready-to-persist MintBatchJournal BEFORE the buyer submits buyVoucherBatch on-chain.
func PrepareVoucherBatch(ks *PublicKeySet, buyerHex string, count uint32) (*MintBatchJournal, error) {
	return PrepareBoundBatch(ks, buyerHex, count, nil)
}

func PrepareBoundBatch(ks *PublicKeySet, buyerHex string, count uint32, bind func([]byte) [16]byte) (*MintBatchJournal, error) {
	if err := ks.Validate(); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, errors.New("blindvoucher: batch count must be positive")
	}
	buyerClean := strings.ToLower(strings.TrimSpace(buyerHex))
	if len(buyerClean) != 42 || !strings.HasPrefix(buyerClean, "0x") {
		return nil, fmt.Errorf("blindvoucher: invalid buyer ethereum address %q", buyerHex)
	}
	buyerBytes, err := hex.DecodeString(buyerClean[2:])
	if err != nil || len(buyerBytes) != 20 {
		return nil, fmt.Errorf("blindvoucher: invalid buyer ethereum address hex %q", buyerHex)
	}

	items, leafHashes, err := prepareMintItems(ks, count, bind)
	if err != nil {
		return nil, err
	}
	commitment, err := ComputeBatchCommitment(leafHashes)
	if err != nil {
		return nil, err
	}
	var clientSalt [16]byte
	if _, err := rand.Read(clientSalt[:]); err != nil {
		return nil, err
	}
	batchID, err := ComputeBatchID(buyerBytes, ks.KeyID, count, commitment, clientSalt)
	if err != nil {
		return nil, err
	}

	return &MintBatchJournal{
		BatchID:    hex.EncodeToString(batchID[:]),
		Buyer:      buyerClean,
		KeyID:      strings.ToLower(strings.TrimSpace(ks.KeyID)),
		Denom:      ks.Denomination,
		ExpiresAt:  ks.ExpiresAt,
		Count:      count,
		Commitment: hex.EncodeToString(commitment[:]),
		CreatedAt:  time.Now().UTC().Unix(),
		Items:      items,
	}, nil
}

// LeafHashesBytes returns the ordered 32-byte leaf hashes for VVA verification.
func (j *MintBatchJournal) LeafHashesBytes() ([][]byte, error) {
	if j == nil || len(j.Items) == 0 {
		return nil, errors.New("blindvoucher: empty mint batch journal")
	}
	out := make([][]byte, len(j.Items))
	for i, it := range j.Items {
		b, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(it.LeafHash)))
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("blindvoucher: invalid leaf_hash at index %d", i)
		}
		out[i] = b
	}
	return out, nil
}

// BlindingStateFor reconstructs the client-local BlindingState for item index
// from the persisted journal so interrupted mints can be finalized after restart.
func (j *MintBatchJournal) BlindingStateFor(index uint32) (*BlindingState, error) {
	if j == nil || int(index) >= len(j.Items) {
		return nil, fmt.Errorf("blindvoucher: batch index %d out of range", index)
	}
	it := j.Items[index]
	if it == nil || len(it.Salt) != 16 || len(it.RedeemPriv) != ed25519.PrivateKeySize || len(it.RedeemPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("blindvoucher: corrupt journal item %d", index)
	}
	rInv, ok := new(big.Int).SetString(strings.TrimSpace(it.RInvHex), 16)
	if !ok || rInv.Sign() <= 0 {
		return nil, fmt.Errorf("blindvoucher: corrupt r_inv at item %d", index)
	}
	var salt [16]byte
	copy(salt[:], it.Salt)
	return &BlindingState{
		KeyID:        j.KeyID,
		Denomination: j.Denom,
		ExpiresAt:    j.ExpiresAt,
		Salt:         salt,
		RedeemPriv:   ed25519.PrivateKey(append([]byte(nil), it.RedeemPriv...)),
		RedeemPub:    ed25519.PublicKey(append([]byte(nil), it.RedeemPub...)),
		rInv:         rInv,
	}, nil
}

// FinalizeItem unblinds blindSig for item index, verifies the resulting
// BlindVoucher against ks, and marks the item completed in memory.
func (j *MintBatchJournal) FinalizeItem(ks *PublicKeySet, index uint32, blindSig []byte, now time.Time) (*WalletEntry, error) {
	st, err := j.BlindingStateFor(index)
	if err != nil {
		return nil, err
	}
	v, err := Finalize(ks, st, blindSig, now)
	if err != nil {
		return nil, err
	}
	it := j.Items[index]
	it.Completed = true
	it.Voucher = v.Clone()
	return &WalletEntry{
		Voucher:    v,
		RedeemPriv: append([]byte(nil), st.RedeemPriv...),
	}, nil
}

// SaveMintBatchJournal persists j atomically with 0600 permissions.
func SaveMintBatchJournal(path string, j *MintBatchJournal) error {
	return writeFileAtomic0600(path, j)
}

// LoadMintBatchJournal reads a previously saved MintBatchJournal from disk.
func LoadMintBatchJournal(path string) (*MintBatchJournal, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var j MintBatchJournal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

// PrepareLocalMint reuses the per-item recovery format without creating an EVM batch.
func PrepareLocalMint(ks *PublicKeySet, account string, count uint32) (*MintBatchJournal, error) {
	if err := ks.Validate(); err != nil {
		return nil, err
	}
	if account == "" || count == 0 {
		return nil, errors.New("missing account or count")
	}
	items, _, err := prepareMintItems(ks, count, nil)
	if err != nil {
		return nil, err
	}
	return &MintBatchJournal{Buyer: account, KeyID: ks.KeyID, Denom: ks.Denomination, ExpiresAt: ks.ExpiresAt, Count: count, CreatedAt: time.Now().Unix(), Items: items}, nil
}

func prepareMintItems(ks *PublicKeySet, count uint32, bind func([]byte) [16]byte) ([]*MintBatchItemJournal, [][]byte, error) {
	items := make([]*MintBatchItemJournal, 0, count)
	leafHashes := make([][]byte, 0, count)
	for i := uint32(0); i < count; i++ {
		blinded, st, err := prepareSalt(ks, bind)
		if err != nil {
			return nil, nil, fmt.Errorf("blindvoucher: prepare batch item %d: %w", i, err)
		}
		leaf := sha256.Sum256(blinded)
		leafHashes = append(leafHashes, leaf[:])
		items = append(items, &MintBatchItemJournal{
			Index:      i,
			Salt:       append([]byte(nil), st.Salt[:]...),
			RedeemPriv: append([]byte(nil), st.RedeemPriv...),
			RedeemPub:  append([]byte(nil), st.RedeemPub...),
			RInvHex:    st.rInv.Text(16),
			BlindedMsg: append([]byte(nil), blinded...),
			LeafHash:   hex.EncodeToString(leaf[:]),
		})
	}

	return items, leafHashes, nil
}
