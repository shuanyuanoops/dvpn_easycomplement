package escrow

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"

	"dvpn-sim/internal/blindvoucher"
)

const (
	LocalAnvilChainID     = uint64(31337)
	BaseSepoliaChainID    = uint64(84532)
	ExpectedTreasuryScope = "dvpn-sim/scheme-a/virtual-test-credits/v1 (non-monetary test ledger; hybrid VVA trust model)"
)

// EVMAddress is a canonical 20-byte Ethereum address.
type EVMAddress [20]byte

// IsZero reports whether a is the 0x0000...0000 zero address.
func (a EVMAddress) IsZero() bool {
	return a == (EVMAddress{})
}

// Hex returns the lowercase 0x-prefixed 42-character hex representation.
func (a EVMAddress) Hex() string {
	return "0x" + hex.EncodeToString(a[:])
}

// ParseCanonicalEVMAddress validates and parses a strict 0x-prefixed 20-byte
// Ethereum address, rejecting zero addresses and arbitrary non-address strings.
func ParseCanonicalEVMAddress(raw string) (EVMAddress, string, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 42 || (!strings.HasPrefix(s, "0x") && !strings.HasPrefix(s, "0X")) {
		return EVMAddress{}, "", fmt.Errorf("escrow/evm: invalid ethereum address %q (want 0x + 40 hex chars)", raw)
	}
	b, err := hex.DecodeString(s[2:])
	if err != nil || len(b) != 20 {
		return EVMAddress{}, "", fmt.Errorf("escrow/evm: invalid ethereum address hex %q", raw)
	}
	var addr EVMAddress
	copy(addr[:], b)
	if addr.IsZero() {
		return EVMAddress{}, "", errors.New("escrow/evm: zero ethereum address is disallowed")
	}
	return addr, addr.Hex(), nil
}

// Keccak256 computes Ethereum legacy Keccak-256 over the concatenation of chunks.
func Keccak256(chunks ...[]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	for _, c := range chunks {
		_, _ = h.Write(c)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// -----------------------------------------------------------------------------
// Pure-Go secp256k1 ECDSA & EIP-155 Transaction Signing (zero CGO / zero deps)
// -----------------------------------------------------------------------------

var (
	secpP, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	secpN, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	secpHalfN = new(big.Int).Rsh(new(big.Int).Set(secpN), 1)
	secpGx, _ = new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
	secpGy, _ = new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
	secpThree = big.NewInt(3)
	secpTwo   = big.NewInt(2)
)

type secpPoint struct {
	x, y *big.Int
}

func secpAdd(p1, p2 secpPoint) secpPoint {
	if p1.x == nil {
		return p2
	}
	if p2.x == nil {
		return p1
	}
	if p1.x.Cmp(p2.x) == 0 {
		if p1.y.Cmp(p2.y) != 0 || p1.y.Sign() == 0 {
			return secpPoint{}
		}
		return secpDouble(p1)
	}
	num := new(big.Int).Sub(p2.y, p1.y)
	num.Mod(num, secpP)
	den := new(big.Int).Sub(p2.x, p1.x)
	den.Mod(den, secpP)
	denInv := new(big.Int).ModInverse(den, secpP)
	lambda := new(big.Int).Mul(num, denInv)
	lambda.Mod(lambda, secpP)

	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, p1.x)
	x3.Sub(x3, p2.x)
	x3.Mod(x3, secpP)

	y3 := new(big.Int).Sub(p1.x, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, p1.y)
	y3.Mod(y3, secpP)
	return secpPoint{x: x3, y: y3}
}

func secpDouble(p secpPoint) secpPoint {
	if p.x == nil || p.y.Sign() == 0 {
		return secpPoint{}
	}
	num := new(big.Int).Mul(p.x, p.x)
	num.Mul(num, secpThree)
	num.Mod(num, secpP)
	den := new(big.Int).Mul(secpTwo, p.y)
	den.Mod(den, secpP)
	denInv := new(big.Int).ModInverse(den, secpP)
	lambda := new(big.Int).Mul(num, denInv)
	lambda.Mod(lambda, secpP)

	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, new(big.Int).Mul(secpTwo, p.x))
	x3.Mod(x3, secpP)

	y3 := new(big.Int).Sub(p.x, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, p.y)
	y3.Mod(y3, secpP)
	return secpPoint{x: x3, y: y3}
}

func secpScalarBaseMult(k *big.Int) secpPoint {
	kMod := new(big.Int).Mod(k, secpN)
	var res secpPoint
	cur := secpPoint{x: new(big.Int).Set(secpGx), y: new(big.Int).Set(secpGy)}
	for i := 0; i < kMod.BitLen(); i++ {
		if kMod.Bit(i) == 1 {
			res = secpAdd(res, cur)
		}
		cur = secpDouble(cur)
	}
	return res
}

// EVMKey is a secp256k1 private key capable of signing Ethereum EIP-155
// transactions and deriving its 20-byte Ethereum address.
type EVMKey struct {
	d    *big.Int
	addr EVMAddress
}

// ParseEVMPrivateKeyHex decodes a 32-byte hex private key (with or without 0x).
func ParseEVMPrivateKeyHex(hexKey string) (*EVMKey, error) {
	s := strings.TrimSpace(hexKey)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("escrow/evm: private key must be 32-byte hex")
	}
	d := new(big.Int).SetBytes(raw)
	if d.Sign() <= 0 || d.Cmp(secpN) >= 0 {
		return nil, errors.New("escrow/evm: private key out of secp256k1 range")
	}
	pub := secpScalarBaseMult(d)
	var uncompressed [64]byte
	pub.x.FillBytes(uncompressed[:32])
	pub.y.FillBytes(uncompressed[32:])
	h := Keccak256(uncompressed[:])
	var addr EVMAddress
	copy(addr[:], h[12:])
	return &EVMKey{d: d, addr: addr}, nil
}

func (k *EVMKey) Address() EVMAddress {
	if k == nil {
		return EVMAddress{}
	}
	return k.addr
}

func (k *EVMKey) AddressHex() string {
	return k.Address().Hex()
}

// SignHash produces a low-S secp256k1 ECDSA signature (r, s, recID) over hash.
func (k *EVMKey) SignHash(hash [32]byte) (*big.Int, *big.Int, byte, error) {
	if k == nil || k.d == nil {
		return nil, nil, 0, errors.New("escrow/evm: nil signing key")
	}
	z := new(big.Int).SetBytes(hash[:])
	nMinus1 := new(big.Int).Sub(secpN, big.NewInt(1))

	for attempt := 0; attempt < 64; attempt++ {
		rnd, err := rand.Int(rand.Reader, nMinus1)
		if err != nil {
			return nil, nil, 0, err
		}
		nonceK := new(big.Int).Add(rnd, big.NewInt(1))
		pt := secpScalarBaseMult(nonceK)
		if pt.x == nil {
			continue
		}
		r := new(big.Int).Mod(pt.x, secpN)
		if r.Sign() == 0 {
			continue
		}
		recID := byte(pt.y.Bit(0))
		if pt.x.Cmp(secpN) >= 0 {
			recID |= 2
		}
		kInv := new(big.Int).ModInverse(nonceK, secpN)
		if kInv == nil {
			continue
		}
		s := new(big.Int).Mul(r, k.d)
		s.Add(s, z)
		s.Mul(s, kInv)
		s.Mod(s, secpN)
		if s.Sign() == 0 {
			continue
		}
		// Enforce EIP-2 low-S canonical signature.
		if s.Cmp(secpHalfN) > 0 {
			s.Sub(secpN, s)
			recID ^= 1
		}
		return r, s, recID, nil
	}
	return nil, nil, 0, errors.New("escrow/evm: failed to sign hash")
}

// SignLegacyTx builds and signs an EIP-155 Ethereum transaction.
// Pass to == nil for contract deployment.
func (k *EVMKey) SignLegacyTx(
	chainID *big.Int,
	nonce uint64,
	gasPrice *big.Int,
	gasLimit uint64,
	to *EVMAddress,
	value *big.Int,
	data []byte,
) ([]byte, error) {
	var toBytes []byte
	if to != nil {
		toBytes = to[:]
	}
	if value == nil {
		value = big.NewInt(0)
	}
	unsigned := rlpEncodeList(
		rlpEncodeUint64(nonce),
		rlpEncodeBigInt(gasPrice),
		rlpEncodeUint64(gasLimit),
		rlpEncodeBytes(toBytes),
		rlpEncodeBigInt(value),
		rlpEncodeBytes(data),
		rlpEncodeBigInt(chainID),
		rlpEncodeBytes(nil),
		rlpEncodeBytes(nil),
	)
	sigHash := Keccak256(unsigned)
	r, s, recID, err := k.SignHash(sigHash)
	if err != nil {
		return nil, err
	}
	// EIP-155 v = chainID * 2 + 35 + recID
	v := new(big.Int).Mul(chainID, secpTwo)
	v.Add(v, big.NewInt(35+int64(recID)))

	signed := rlpEncodeList(
		rlpEncodeUint64(nonce),
		rlpEncodeBigInt(gasPrice),
		rlpEncodeUint64(gasLimit),
		rlpEncodeBytes(toBytes),
		rlpEncodeBigInt(value),
		rlpEncodeBytes(data),
		rlpEncodeBigInt(v),
		rlpEncodeBigInt(r),
		rlpEncodeBigInt(s),
	)
	return signed, nil
}

// -----------------------------------------------------------------------------
// Minimal RLP Encoding
// -----------------------------------------------------------------------------

func rlpEncodeUint64(v uint64) []byte {
	if v == 0 {
		return []byte{0x80}
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	i := 0
	for i < 8 && buf[i] == 0 {
		i++
	}
	return rlpEncodeBytes(buf[i:])
}

func rlpEncodeBigInt(v *big.Int) []byte {
	if v == nil || v.Sign() == 0 {
		return []byte{0x80}
	}
	return rlpEncodeBytes(v.Bytes())
}

func rlpEncodeBytes(b []byte) []byte {
	n := len(b)
	if n == 1 && b[0] < 0x80 {
		return []byte{b[0]}
	}
	if n <= 55 {
		out := make([]byte, 1+n)
		out[0] = byte(0x80 + n)
		copy(out[1:], b)
		return out
	}
	lenBytes := encodeLenBigEndian(uint64(n))
	out := make([]byte, 1+len(lenBytes)+n)
	out[0] = byte(0xb7 + len(lenBytes))
	copy(out[1:], lenBytes)
	copy(out[1+len(lenBytes):], b)
	return out
}

func rlpEncodeList(items ...[]byte) []byte {
	total := 0
	for _, it := range items {
		total += len(it)
	}
	payload := make([]byte, 0, total)
	for _, it := range items {
		payload = append(payload, it...)
	}
	if total <= 55 {
		out := make([]byte, 1+total)
		out[0] = byte(0xc0 + total)
		copy(out[1:], payload)
		return out
	}
	lenBytes := encodeLenBigEndian(uint64(total))
	out := make([]byte, 1+len(lenBytes)+total)
	out[0] = byte(0xf7 + len(lenBytes))
	copy(out[1:], lenBytes)
	copy(out[1+len(lenBytes):], payload)
	return out
}

func encodeLenBigEndian(n uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], n)
	i := 0
	for i < 7 && buf[i] == 0 {
		i++
	}
	return buf[i:]
}

// -----------------------------------------------------------------------------
// Static ABI Encoding / Decoding Helpers (all DVPNVoucherTreasury signatures)
// -----------------------------------------------------------------------------

func abiSelector(sig string) [4]byte {
	h := Keccak256([]byte(sig))
	var sel [4]byte
	copy(sel[:], h[:4])
	return sel
}

func abiWordUint64(v uint64) [32]byte {
	var w [32]byte
	binary.BigEndian.PutUint64(w[24:], v)
	return w
}

func abiWordUint32(v uint32) [32]byte {
	return abiWordUint64(uint64(v))
}

func abiWordBool(v bool) [32]byte {
	var w [32]byte
	if v {
		w[31] = 1
	}
	return w
}

func abiWordUint256(v *big.Int) [32]byte {
	var w [32]byte
	if v != nil && v.Sign() > 0 {
		v.FillBytes(w[:])
	}
	return w
}

func abiWordAddress(a EVMAddress) [32]byte {
	var w [32]byte
	copy(w[12:], a[:])
	return w
}

// abiWordBytes16 left-aligns bytes16 per Solidity ABI specification.
func abiWordBytes16(b [16]byte) [32]byte {
	var w [32]byte
	copy(w[:16], b[:])
	return w
}

func abiWordBytes32(b [32]byte) [32]byte {
	return b
}

func abiEncodeCall(sig string, words ...[32]byte) []byte {
	sel := abiSelector(sig)
	out := make([]byte, 4+32*len(words))
	copy(out[:4], sel[:])
	for i, w := range words {
		copy(out[4+i*32:4+(i+1)*32], w[:])
	}
	return out
}

func decodeWordAt(data []byte, idx int) ([]byte, error) {
	off := idx * 32
	if off+32 > len(data) {
		return nil, fmt.Errorf("escrow/evm: ABI response too short (%d bytes, need word %d)", len(data), idx)
	}
	return data[off : off+32], nil
}

func decodeWordUint64(data []byte, idx int) (uint64, error) {
	w, err := decodeWordAt(data, idx)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 24; i++ {
		if w[i] != 0 {
			return 0, fmt.Errorf("escrow/evm: uint64 overflow in ABI word %d", idx)
		}
	}
	return binary.BigEndian.Uint64(w[24:]), nil
}

func decodeWordUint32(data []byte, idx int) (uint32, error) {
	v, err := decodeWordUint64(data, idx)
	if err != nil {
		return 0, err
	}
	if v > uint64(^uint32(0)) {
		return 0, fmt.Errorf("escrow/evm: uint32 overflow in ABI word %d", idx)
	}
	return uint32(v), nil
}

func decodeWordUint256(data []byte, idx int) (*big.Int, error) {
	w, err := decodeWordAt(data, idx)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(w), nil
}

func decodeWordBool(data []byte, idx int) (bool, error) {
	v, err := decodeWordUint64(data, idx)
	if err != nil {
		return false, err
	}
	return v != 0, nil
}

func decodeWordAddress(data []byte, idx int) (EVMAddress, error) {
	w, err := decodeWordAt(data, idx)
	if err != nil {
		return EVMAddress{}, err
	}
	var a EVMAddress
	copy(a[:], w[12:])
	return a, nil
}

func decodeWordBytes16(data []byte, idx int) ([16]byte, error) {
	w, err := decodeWordAt(data, idx)
	if err != nil {
		return [16]byte{}, err
	}
	var out [16]byte
	copy(out[:], w[:16])
	return out, nil
}

func decodeWordBytes32(data []byte, idx int) ([32]byte, error) {
	w, err := decodeWordAt(data, idx)
	if err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], w[:32])
	return out, nil
}

// decodeABIString decodes a single ABI-encoded dynamic string return value.
func decodeABIString(data []byte) (string, error) {
	offset, err := decodeWordUint64(data, 0)
	if err != nil {
		return "", err
	}
	if offset%32 != 0 || offset+32 > uint64(len(data)) {
		return "", fmt.Errorf("escrow/evm: invalid ABI string offset %d (len %d)", offset, len(data))
	}
	length, err := decodeWordUint64(data, int(offset/32))
	if err != nil {
		return "", err
	}
	start := offset + 32
	if length > uint64(len(data)) || start+length > uint64(len(data)) {
		return "", fmt.Errorf("escrow/evm: invalid ABI string length %d at offset %d (len %d)", length, offset, len(data))
	}
	return string(data[start : start+length]), nil
}

func parseHexBytes16(s string) ([16]byte, error) {
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x"), "0X")
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 16 {
		return [16]byte{}, fmt.Errorf("escrow/evm: expected 16-byte hex, got %q", s)
	}
	var out [16]byte
	copy(out[:], raw)
	return out, nil
}

func parseHexBytes32(s string) ([32]byte, error) {
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x"), "0X")
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, fmt.Errorf("escrow/evm: expected 32-byte hex, got %q", s)
	}
	var out [32]byte
	copy(out[:], raw)
	return out, nil
}

func bytesToFixed32(b []byte) ([32]byte, error) {
	if len(b) != 32 {
		return [32]byte{}, fmt.Errorf("escrow/evm: expected 32 bytes, got %d", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out, nil
}

// -----------------------------------------------------------------------------
// Custom Solidity Error Decoder -> Go Sentinel Errors
// -----------------------------------------------------------------------------

var solidityCustomErrorMap = func() map[string]error {
	defs := []struct {
		sig string
		err error
	}{
		{"UnauthorizedAdmin()", errors.New("escrow/evm: unauthorized admin")},
		{"UnauthorizedVva()", errors.New("escrow/evm: unauthorized vva")},
		{"Paused()", ErrPaused},
		{"ZeroAddress()", errors.New("escrow/evm: zero address")},
		{"ZeroAmount()", errors.New("escrow/evm: zero amount")},
		{"InvalidKeyId()", blindvoucher.ErrInvalidKeySet},
		{"InvalidKeySet()", blindvoucher.ErrInvalidKeySet},
		{"KeySetAlreadyExists()", errors.New("escrow/evm: keyset already exists")},
		{"KeySetNotFound()", ErrKeySetNotFound},
		{"KeySetNotActive()", blindvoucher.ErrKeySetNotActive},
		{"KeySetRevoked()", blindvoucher.ErrKeySetRevoked},
		{"KeySetNotYetValid()", blindvoucher.ErrVoucherExpired},
		{"KeySetExpired()", blindvoucher.ErrVoucherExpired},
		{"InvalidBatch()", errors.New("escrow/evm: invalid voucher batch")},
		{"BatchAlreadyExists()", errors.New("escrow/evm: voucher batch already exists")},
		{"InsufficientBalance()", ErrInsufficientBalance},
		{"InsufficientReserve()", ErrInsufficientReserve},
		{"InvalidNullifier()", errors.New("escrow/evm: invalid nullifier")},
		{"NullifierAlreadyUsed()", ErrNullifierAlreadyUsed},
		{"InvalidGrantParams()", errors.New("escrow/evm: invalid grant parameters")},
		{"GrantAlreadyExists()", errors.New("escrow/evm: grant_hash already exists")},
		{"GrantNotFound()", ErrGrantNotFound},
		{"GrantAlreadyExpired()", errors.New("escrow/evm: requested grant expires_at is already in the past")},
		{"GrantExpiryExceedsKeySet()", errors.New("escrow/evm: requested grant expires_at exceeds funding keyset expiry")},
		{"MaxCostExceedsDenomination()", errors.New("escrow/evm: grant max_cost exceeds voucher denomination")},
		{"InvalidReceipt()", errors.New("escrow/evm: invalid receipt")},
		{"SettlementWindowClosed()", errors.New("escrow/evm: settlement window closed")},
		{"GrantAlreadyRefunded()", ErrAlreadyRefunded},
		{"ExceedsMaxBytes()", errors.New("escrow/evm: receipt cum_bytes exceeds grant max_bytes")},
		{"ConflictingReceipt()", errors.New("escrow/evm: conflicting receipt at seq")},
		{"StaleReceipt()", errors.New("escrow/evm: stale receipt seq")},
		{"ReceiptRegression()", errors.New("escrow/evm: receipt regresses below settled totals")},
		{"ZeroIncrementalBytes()", errors.New("escrow/evm: receipt has zero incremental bytes to settle")},
		{"InsufficientGrantLocked()", errors.New("escrow/evm: delta_amount exceeds grant locked_balance")},
		{"RefundTooEarly()", ErrRefundTooEarly},
		{"InvalidSettlementGrace()", errors.New("escrow/evm: invalid settlement grace")},
		{"ConservationViolated()", ErrConservationMismatch},
	}
	m := make(map[string]error, len(defs))
	for _, d := range defs {
		sel := abiSelector(d.sig)
		m[hex.EncodeToString(sel[:])] = d.err
	}
	return m
}()

// SolidityRevertError wraps a deterministic EVM revert (either a mapped custom
// error selector or an execution revert message). Deterministic reverts MUST NOT
// be blindly retried as transient network failures.
type SolidityRevertError struct {
	Selector string
	Message  string
	Wrapped  error
}

func (e *SolidityRevertError) Error() string {
	if e.Wrapped != nil && e.Selector != "" {
		return fmt.Sprintf("%s (evm revert 0x%s)", e.Wrapped.Error(), e.Selector)
	}
	if e.Wrapped != nil {
		return e.Wrapped.Error()
	}
	return fmt.Sprintf("escrow/evm: execution reverted: %s", e.Message)
}

func (e *SolidityRevertError) Unwrap() error { return e.Wrapped }

func decodeSolidityError(rpcErr *jsonRPCError) (error, bool) {
	if rpcErr == nil {
		return nil, false
	}
	candidates := []string{rpcErr.Message}
	if len(rpcErr.Data) > 0 {
		var s string
		if json.Unmarshal(rpcErr.Data, &s) == nil && s != "" {
			candidates = append([]string{s}, candidates...)
		} else {
			candidates = append(candidates, string(rpcErr.Data))
		}
	}
	for _, cand := range candidates {
		lower := strings.ToLower(cand)
		idx := strings.Index(lower, "0x")
		for idx >= 0 && idx+10 <= len(lower) {
			sel := lower[idx+2 : idx+10]
			if mapped, ok := solidityCustomErrorMap[sel]; ok {
				return &SolidityRevertError{
					Selector: sel,
					Message:  rpcErr.Message,
					Wrapped:  mapped,
				}, false
			}
			next := strings.Index(lower[idx+2:], "0x")
			if next < 0 {
				break
			}
			idx = idx + 2 + next
		}
	}
	lowerMsg := strings.ToLower(rpcErr.Message)
	if rpcErr.Code == 3 || strings.Contains(lowerMsg, "execution reverted") || strings.Contains(lowerMsg, "revert") {
		return &SolidityRevertError{Message: rpcErr.Message}, false
	}
	// Classify transient public-RPC rate-limit / overload JSON-RPC responses as retryable for read calls.
	retryable := rpcErr.Code == -32005 || rpcErr.Code == -32016 ||
		strings.Contains(lowerMsg, "too many requests") ||
		strings.Contains(lowerMsg, "rate limit") ||
		strings.Contains(lowerMsg, "limit exceeded") ||
		strings.Contains(lowerMsg, "header not found") ||
		strings.Contains(lowerMsg, "temporarily unavailable") ||
		strings.Contains(lowerMsg, "timeout")
	return fmt.Errorf("escrow/evm: rpc error %d: %s", rpcErr.Code, rpcErr.Message), retryable
}

// -----------------------------------------------------------------------------
// Lightweight Ethereum JSON-RPC Client (Proxy: nil for localhost Anvil safety)
// -----------------------------------------------------------------------------

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}

type jsonRPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

// TxTimeoutError is returned when a broadcast transaction is not confirmed
// before context expiry, preserving TxHash so callers never treat an unknown
// pending transaction as definitively failed.
type TxTimeoutError struct {
	TxHash string
	Err    error
}

func (e *TxTimeoutError) Error() string {
	return fmt.Sprintf("escrow/evm: tx %s pending/unknown after timeout: %v", e.TxHash, e.Err)
}

func (e *TxTimeoutError) Unwrap() error { return e.Err }

// EVMTxReceipt is the minimal transaction receipt returned by eth_getTransactionReceipt.
type EVMTxReceipt struct {
	TransactionHash string   `json:"transactionHash"`
	BlockNumber     string   `json:"blockNumber"`
	BlockHash       string   `json:"blockHash"`
	ContractAddress string   `json:"contractAddress"`
	Status          string   `json:"status"`
	GasUsed         string   `json:"gasUsed"`
	Logs            []EVMLog `json:"logs"`
}

// EVMLog is an Ethereum log entry returned by eth_getLogs or tx receipts.
type EVMLog struct {
	Address     string   `json:"address"`
	Topics      []string `json:"topics"`
	Data        string   `json:"data"`
	BlockNumber string   `json:"blockNumber"`
	TxHash      string   `json:"transactionHash"`
	Removed     bool     `json:"removed"`
}

// EVMTxSummary is the minimal transaction object returned by eth_getTransactionByHash.
type EVMTxSummary struct {
	Hash        string `json:"hash"`
	Nonce       string `json:"nonce"`
	BlockNumber string `json:"blockNumber"`
	BlockHash   string `json:"blockHash"`
	From        string `json:"from"`
	To          string `json:"to"`
}

// ManagedTxRequest describes one idempotent, journal-managed write transaction.
type ManagedTxRequest struct {
	RequestID     string
	OperationType string
	PayloadHash   string
	Signer        *EVMKey
	To            *EVMAddress
	Data          []byte
}

// EVMClient provides raw Ethereum JSON-RPC calls, EIP-155 transaction signing,
// 4-state Journal-managed write recovery, and reorg-safe receipt confirmation.
type EVMClient struct {
	labAnvilGasCap   bool
	rpcURL           string
	http             *http.Client
	confirmations    uint64
	expectedChainID  uint64
	initialPollDelay time.Duration
	maxPollDelay     time.Duration
	rpcMaxAttempts   int
	rpcBaseBackoff   time.Duration

	journal *TxJournal

	idMu   sync.Mutex
	nextID uint64

	txMu         sync.Mutex
	signerMuLock sync.Mutex
	signerMus    map[EVMAddress]*sync.Mutex

	// Optional deterministic fault-injection hooks (tests only).
	beforeBroadcastHook func(*TxJournalRecord) error
	afterBroadcastHook  func(*TxJournalRecord) error
}

func isLocalRPCURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// NewEVMClient creates a lightweight Ethereum JSON-RPC client.
// Localhost/Anvil endpoints bypass ambient HTTP proxies (Proxy: nil), while
// remote/public RPC endpoints (e.g. Base Sepolia) honor ProxyFromEnvironment.
func NewEVMClient(rpcURL string, confirmations uint64) *EVMClient {
	if confirmations == 0 {
		confirmations = 1
	}
	trimmed := strings.TrimSpace(rpcURL)
	local := isLocalRPCURL(trimmed)
	tr := &http.Transport{
		IdleConnTimeout: 10 * time.Second,
		Proxy:           http.ProxyFromEnvironment,
	}
	initPoll := 500 * time.Millisecond
	maxPoll := 8 * time.Second
	if local {
		tr.Proxy = nil
		initPoll = 50 * time.Millisecond
		maxPoll = 4 * time.Second
	}
	j, _ := OpenTxJournal("")
	return &EVMClient{
		rpcURL:           trimmed,
		confirmations:    confirmations,
		initialPollDelay: initPoll,
		maxPollDelay:     maxPoll,
		rpcMaxAttempts:   4,
		rpcBaseBackoff:   150 * time.Millisecond,
		journal:          j,
		signerMus:        make(map[EVMAddress]*sync.Mutex),
		http: &http.Client{
			Timeout:   25 * time.Second,
			Transport: tr,
		},
	}
}

// SetJournal attaches a persistent TxJournal to c.
func (c *EVMClient) SetJournal(j *TxJournal) {
	if j == nil {
		return
	}
	c.txMu.Lock()
	c.journal = j
	c.txMu.Unlock()
}

// Journal returns the attached TxJournal.
func (c *EVMClient) Journal() *TxJournal {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.journal
}

// SetPollBackoff overrides receipt polling delays (useful for fast fault tests or public RPC tuning).
func (c *EVMClient) SetPollBackoff(initial, max time.Duration) {
	c.txMu.Lock()
	if initial > 0 {
		c.initialPollDelay = initial
	}
	if max > 0 {
		c.maxPollDelay = max
	}
	c.txMu.Unlock()
}

func (c *EVMClient) signerMutex(addr EVMAddress) *sync.Mutex {
	c.signerMuLock.Lock()
	defer c.signerMuLock.Unlock()
	m, ok := c.signerMus[addr]
	if !ok {
		m = &sync.Mutex{}
		c.signerMus[addr] = m
	}
	return m
}

func (c *EVMClient) getExpectedChainID() uint64 {
	c.txMu.Lock()
	v := c.expectedChainID
	c.txMu.Unlock()
	return v
}

func (c *EVMClient) getPollBackoff() (time.Duration, time.Duration) {
	c.txMu.Lock()
	initD, maxD := c.initialPollDelay, c.maxPollDelay
	c.txMu.Unlock()
	if initD <= 0 {
		initD = 50 * time.Millisecond
	}
	if maxD <= 0 {
		maxD = 8 * time.Second
	}
	return initD, maxD
}

// SetExpectedChainID pins the required EVM chain ID checked before every
// signed transaction broadcast.
func (c *EVMClient) SetExpectedChainID(chainID uint64) {
	c.txMu.Lock()
	c.expectedChainID = chainID
	c.txMu.Unlock()
}

// VerifyChainID checks eth_chainId against expectedChainID (when non-zero).
func (c *EVMClient) VerifyChainID(ctx context.Context, expected uint64) (*big.Int, error) {
	got, err := c.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	if expected > 0 && (!got.IsUint64() || got.Uint64() != expected) {
		return nil, fmt.Errorf("escrow/evm: chain_id mismatch: rpc returned %s, expected %d", got.String(), expected)
	}
	return got, nil
}

func (c *EVMClient) rpcCall(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	if params == nil {
		params = []any{}
	}
	// Never blindly retry eth_sendRawTransaction on ambiguous transport errors;
	// SendManagedTx manages broadcast recovery explicitly via the 4-state Journal.
	maxAttempts := c.rpcMaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 4
	}
	if method == "eth_sendRawTransaction" {
		maxAttempts = 1
	}
	backoff := c.rpcBaseBackoff
	if backoff <= 0 {
		backoff = 150 * time.Millisecond
	}
	const maxBackoff = 4 * time.Second
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				if lastErr != nil {
					return nil, fmt.Errorf("escrow/evm: rpc %s failed (%w) before context done (%w)", method, lastErr, ctx.Err())
				}
				return nil, fmt.Errorf("escrow/evm: rpc %s: %w", method, ctx.Err())
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
		res, retryable, err := c.rpcCallOnce(ctx, method, params...)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}
	return nil, lastErr
}

func (c *EVMClient) rpcCallOnce(ctx context.Context, method string, params ...any) (json.RawMessage, bool, error) {
	c.idMu.Lock()
	c.nextID++
	id := c.nextID
	c.idMu.Unlock()

	body, err := json.Marshal(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.rpcURL, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("escrow/evm: rpc %s: %w", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, true, err
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, true, fmt.Errorf("escrow/evm: rpc %s transient http %d: %s", method, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("escrow/evm: rpc %s http %d: %s", method, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out jsonRPCResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false, fmt.Errorf("escrow/evm: decode rpc %s response: %w", method, err)
	}
	if out.Error != nil {
		err, retryable := decodeSolidityError(out.Error)
		return nil, retryable, err
	}
	return out.Result, false, nil
}

func parseHexUint64(s string) (uint64, error) {
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	if clean == "" {
		return 0, nil
	}
	var v big.Int
	if _, ok := v.SetString(clean, 16); !ok {
		return 0, fmt.Errorf("escrow/evm: invalid hex uint64 %q", s)
	}
	if !v.IsUint64() {
		return 0, fmt.Errorf("escrow/evm: hex value %q overflows uint64", s)
	}
	return v.Uint64(), nil
}

func parseHexBigInt(s string) (*big.Int, error) {
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	if clean == "" {
		return big.NewInt(0), nil
	}
	v, ok := new(big.Int).SetString(clean, 16)
	if !ok {
		return nil, fmt.Errorf("escrow/evm: invalid hex big.Int %q", s)
	}
	return v, nil
}

func (c *EVMClient) ChainID(ctx context.Context) (*big.Int, error) {
	raw, err := c.rpcCall(ctx, "eth_chainId")
	if err != nil {
		return nil, err
	}
	var hexStr string
	if err := json.Unmarshal(raw, &hexStr); err != nil {
		return nil, err
	}
	return parseHexBigInt(hexStr)
}

func (c *EVMClient) BlockNumber(ctx context.Context) (uint64, error) {
	raw, err := c.rpcCall(ctx, "eth_blockNumber")
	if err != nil {
		return 0, err
	}
	var hexStr string
	if err := json.Unmarshal(raw, &hexStr); err != nil {
		return 0, err
	}
	return parseHexUint64(hexStr)
}

func (c *EVMClient) BlockTimestamp(ctx context.Context) (uint64, error) {
	raw, err := c.rpcCall(ctx, "eth_getBlockByNumber", "latest", false)
	if err != nil {
		return 0, err
	}
	var blk struct {
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(raw, &blk); err != nil {
		return 0, err
	}
	return parseHexUint64(blk.Timestamp)
}

func (c *EVMClient) BlockHashByNumber(ctx context.Context, blockNum uint64) (string, error) {
	raw, err := c.rpcCall(ctx, "eth_getBlockByNumber", fmt.Sprintf("0x%x", blockNum), false)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return "", fmt.Errorf("escrow/evm: block %d not found", blockNum)
	}
	var blk struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(raw, &blk); err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(blk.Hash)), nil
}

func (c *EVMClient) GetCode(ctx context.Context, addr EVMAddress) ([]byte, error) {
	raw, err := c.rpcCall(ctx, "eth_getCode", addr.Hex(), "latest")
	if err != nil {
		return nil, err
	}
	var hexStr string
	if err := json.Unmarshal(raw, &hexStr); err != nil {
		return nil, err
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(hexStr), "0x"), "0X")
	if clean == "" {
		return nil, nil
	}
	return hex.DecodeString(clean)
}

func (c *EVMClient) Call(ctx context.Context, from *EVMAddress, to EVMAddress, data []byte) ([]byte, error) {
	return c.callAt(ctx, from, to, data, "latest")
}

func (c *EVMClient) callAt(ctx context.Context, from *EVMAddress, to EVMAddress, data []byte, block string) ([]byte, error) {
	obj := map[string]any{
		"to":   to.Hex(),
		"data": "0x" + hex.EncodeToString(data),
	}
	if from != nil && !from.IsZero() {
		obj["from"] = from.Hex()
	}
	raw, err := c.rpcCall(ctx, "eth_call", obj, block)
	if err != nil {
		return nil, err
	}
	var hexStr string
	if err := json.Unmarshal(raw, &hexStr); err != nil {
		return nil, err
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(hexStr), "0x"), "0X")
	return hex.DecodeString(clean)
}

func (c *EVMClient) PendingNonce(ctx context.Context, addr EVMAddress) (uint64, error) {
	raw, err := c.rpcCall(ctx, "eth_getTransactionCount", addr.Hex(), "pending")
	if err != nil {
		return 0, err
	}
	var hexStr string
	if err := json.Unmarshal(raw, &hexStr); err != nil {
		return 0, err
	}
	return parseHexUint64(hexStr)
}

func (c *EVMClient) LatestNonce(ctx context.Context, addr EVMAddress) (uint64, error) {
	raw, err := c.rpcCall(ctx, "eth_getTransactionCount", addr.Hex(), "latest")
	if err != nil {
		return 0, err
	}
	var hexStr string
	if err := json.Unmarshal(raw, &hexStr); err != nil {
		return 0, err
	}
	return parseHexUint64(hexStr)
}

func (c *EVMClient) GetReceipt(ctx context.Context, txHash string) (*EVMTxReceipt, bool, error) {
	raw, err := c.rpcCall(ctx, "eth_getTransactionReceipt", strings.ToLower(strings.TrimSpace(txHash)))
	if err != nil {
		return nil, false, err
	}
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil, false, nil
	}
	var rcpt EVMTxReceipt
	if err := json.Unmarshal(raw, &rcpt); err != nil {
		return nil, false, err
	}
	return &rcpt, true, nil
}

func (c *EVMClient) TxByHash(ctx context.Context, txHash string) (*EVMTxSummary, bool, error) {
	raw, err := c.rpcCall(ctx, "eth_getTransactionByHash", strings.ToLower(strings.TrimSpace(txHash)))
	if err != nil {
		return nil, false, err
	}
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil, false, nil
	}
	var tx EVMTxSummary
	if err := json.Unmarshal(raw, &tx); err != nil {
		return nil, false, err
	}
	return &tx, true, nil
}

func isAlreadyKnownTxErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "already known") ||
		strings.Contains(lower, "known transaction") ||
		strings.Contains(lower, "already imported")
}

func isNonceTooLowErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "nonce too low") ||
		strings.Contains(lower, "nonce has already been used")
}

func isDeterministicBroadcastReject(err error) bool {
	if err == nil {
		return false
	}
	var revErr *SolidityRevertError
	if errors.As(err, &revErr) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "insufficient funds") ||
		strings.Contains(lower, "intrinsic gas too low") ||
		strings.Contains(lower, "invalid sender") ||
		strings.Contains(lower, "invalid signature") ||
		strings.Contains(lower, "oversized data") ||
		strings.Contains(lower, "transaction type not supported") ||
		strings.Contains(lower, "invalid chain id")
}

// checkJournalWritable fails closed before any RPC call, gas estimation, nonce
// lookup, or broadcast whenever the shared TxJournal is in durability-degraded
// state (CommitDurabilityUnknown). Standalone clients whose in-memory journal
// has never degraded pass immediately.
func (c *EVMClient) checkJournalWritable(reqID string) error {
	j := c.Journal()
	if j == nil {
		return nil
	}
	if degraded, dErr := j.DurabilityDegraded(); degraded {
		var txHash string
		if reqID != "" {
			if existing, ok := j.Get(reqID); ok {
				txHash = existing.TransactionHash
			}
		}
		return &JournalPersistError{
			FailureKind:  PersistFailureDurabilityUnknown,
			RequestID:    reqID,
			TxHash:       txHash,
			OnChainState: TxStatusUnknown,
			Stage:        "journal_durability_degraded",
			Err:          dErr,
		}
	}
	return nil
}

func newRPCVerificationError(rec *TxJournalRecord, operation string, err error) error {
	if err == nil {
		return nil
	}
	var existing *TxRPCVerificationError
	if errors.As(err, &existing) {
		return err
	}
	out := &TxRPCVerificationError{
		Operation: operation,
		Err:       err,
	}
	if rec != nil {
		out.RequestID = rec.RequestID
		out.TxHash = rec.TransactionHash
		out.JournalStatus = rec.Status
	}
	return out
}

func verifyReceiptOp(err error) string {
	if err == nil {
		return "verify_receipt_canonical"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "eth_blockNumber"):
		return "eth_blockNumber"
	case strings.Contains(msg, "eth_getBlockByNumber"):
		return "eth_getBlockByNumber"
	default:
		return "verify_receipt_canonical"
	}
}

func (c *EVMClient) verifyReceiptCanonical(ctx context.Context, rcpt *EVMTxReceipt) (confirmed bool, status uint64, blkNum uint64, blkHash string, err error) {
	if rcpt == nil {
		return false, 0, 0, "", nil
	}
	status, err = parseHexUint64(rcpt.Status)
	if err != nil {
		return false, 0, 0, "", err
	}
	blkNum, err = parseHexUint64(rcpt.BlockNumber)
	if err != nil {
		return false, 0, 0, "", err
	}
	blkHash = strings.ToLower(strings.TrimSpace(rcpt.BlockHash))
	if blkHash == "" {
		return false, status, blkNum, "", nil
	}
	curBlk, err := c.BlockNumber(ctx)
	if err != nil {
		return false, status, blkNum, blkHash, fmt.Errorf("eth_blockNumber: %w", err)
	}
	confs := c.confirmations
	if confs == 0 {
		confs = 1
	}
	if curBlk+1 < blkNum+confs {
		return false, status, blkNum, blkHash, nil
	}
	// Unified BlockHash verification for BOTH 1-confirmation and N-confirmation paths!
	canonHash, err := c.BlockHashByNumber(ctx, blkNum)
	if err != nil {
		return false, status, blkNum, blkHash, fmt.Errorf("eth_getBlockByNumber(%d): %w", blkNum, err)
	}
	if canonHash == "" || canonHash != blkHash {
		return false, status, blkNum, blkHash, nil
	}
	return true, status, blkNum, blkHash, nil
}

// ReconcileSignerJournal checks open UNKNOWN/BROADCAST records for signerAddr
// in ascending Nonce order so already-mined transactions transition cleanly to
// CONFIRMED/REVERTED and pre-broadcast/dropped transactions are rebroadcast
// with their exact original RawSignedTransaction (never allocating a new nonce).
func (c *EVMClient) ReconcileSignerJournal(ctx context.Context, signerAddr EVMAddress, rebroadcast bool) error {
	mu := c.signerMutex(signerAddr)
	mu.Lock()
	defer mu.Unlock()
	return c.reconcileSignerLocked(ctx, signerAddr, rebroadcast)
}

func (c *EVMClient) reconcileSignerLocked(ctx context.Context, signerAddr EVMAddress, rebroadcast bool) error {
	j := c.Journal()
	if j == nil {
		return nil
	}
	open := j.OpenRecordsForSigner(signerAddr)
	for _, rec := range open {
		rcpt, found, err := c.GetReceipt(ctx, rec.TransactionHash)
		if err != nil {
			return newRPCVerificationError(rec, "eth_getTransactionReceipt", err)
		}
		if found {
			ok, st, blkNum, blkHash, vErr := c.verifyReceiptCanonical(ctx, rcpt)
			if vErr != nil {
				return newRPCVerificationError(rec, verifyReceiptOp(vErr), vErr)
			}
			if ok {
				updated := rec.Clone()
				updated.BlockNumber = blkNum
				updated.BlockHash = blkHash
				updated.ReceiptStatus = &st
				if st == 1 {
					updated.Status = TxStatusConfirmed
					updated.LastError = ""
				} else {
					updated.Status = TxStatusReverted
					updated.LastError = (&TxRevertedError{TxHash: rec.TransactionHash, BlockNumber: blkNum, BlockHash: blkHash}).Error()
				}
				if perr := j.Put(updated); perr != nil {
					stage := "reconcile_persist_confirmed"
					if updated.Status == TxStatusReverted {
						stage = "reconcile_persist_reverted"
					}
					return wrapJournalPersistErr(rec, updated.Status, stage, perr)
				}
				continue
			}
			// Mined but awaiting confirmations or reorg re-check: ensure BROADCAST.
			if rec.Status == TxStatusUnknown {
				updated := rec.Clone()
				updated.Status = TxStatusBroadcast
				if perr := j.Put(updated); perr != nil {
					return wrapJournalPersistErr(rec, TxStatusBroadcast, "reconcile_persist_broadcast", perr)
				}
			}
			continue
		}
		// No receipt yet: check mempool via eth_getTransactionByHash.
		_, inPool, tErr := c.TxByHash(ctx, rec.TransactionHash)
		if tErr != nil {
			return newRPCVerificationError(rec, "eth_getTransactionByHash", tErr)
		}
		if inPool {
			if rec.Status == TxStatusUnknown {
				updated := rec.Clone()
				updated.Status = TxStatusBroadcast
				if perr := j.Put(updated); perr != nil {
					return wrapJournalPersistErr(rec, TxStatusBroadcast, "reconcile_persist_broadcast", perr)
				}
			}
			continue
		}
		if !rebroadcast || strings.TrimSpace(rec.RawSignedTransaction) == "" {
			continue
		}
		// Only re-broadcast exact original RawSignedTransaction if on-chain latest nonce <= rec.Nonce.
		latestNonce, nErr := c.LatestNonce(ctx, signerAddr)
		if nErr != nil {
			return newRPCVerificationError(rec, "eth_getTransactionCount", nErr)
		}
		if latestNonce > rec.Nonce {
			// Re-check receipt once in case tx mined right before LatestNonce.
			rcpt2, found2, rErr := c.GetReceipt(ctx, rec.TransactionHash)
			if rErr != nil {
				return newRPCVerificationError(rec, "eth_getTransactionReceipt_recheck", rErr)
			}
			if found2 {
				ok, st, blkNum, blkHash, vErr := c.verifyReceiptCanonical(ctx, rcpt2)
				if vErr != nil {
					return newRPCVerificationError(rec, verifyReceiptOp(vErr), vErr)
				}
				if ok {
					updated := rec.Clone()
					updated.BlockNumber = blkNum
					updated.BlockHash = blkHash
					updated.ReceiptStatus = &st
					if st == 1 {
						updated.Status = TxStatusConfirmed
						updated.LastError = ""
					} else {
						updated.Status = TxStatusReverted
						updated.LastError = (&TxRevertedError{TxHash: rec.TransactionHash, BlockNumber: blkNum, BlockHash: blkHash}).Error()
					}
					if perr := j.Put(updated); perr != nil {
						stage := "reconcile_persist_confirmed"
						if updated.Status == TxStatusReverted {
							stage = "reconcile_persist_reverted"
						}
						return wrapJournalPersistErr(rec, updated.Status, stage, perr)
					}
					continue
				}
				// Mined cleanly, awaiting confirmations or reorg settle: ensure BROADCAST.
				if rec.Status == TxStatusUnknown {
					updated := rec.Clone()
					updated.Status = TxStatusBroadcast
					if perr := j.Put(updated); perr != nil {
						return wrapJournalPersistErr(rec, TxStatusBroadcast, "reconcile_persist_broadcast", perr)
					}
				}
				continue
			}
			continue
		}
		_, bErr := c.rpcCall(ctx, "eth_sendRawTransaction", rec.RawSignedTransaction)
		if bErr == nil || isAlreadyKnownTxErr(bErr) {
			updated := rec.Clone()
			updated.Status = TxStatusBroadcast
			updated.LastError = ""
			if perr := j.Put(updated); perr != nil {
				return wrapJournalPersistErr(rec, TxStatusBroadcast, "reconcile_persist_broadcast", perr)
			}
			continue
		}
		// Ambiguous rebroadcast error during reconcile: verify receipt and mempool
		// explicitly; NEVER silently ignore and allow a new conflicting tx to proceed!
		rcpt2, found2, rErr := c.GetReceipt(ctx, rec.TransactionHash)
		if rErr != nil {
			return newRPCVerificationError(rec, "eth_getTransactionReceipt_post_rebroadcast", errors.Join(bErr, rErr))
		}
		if found2 {
			ok, st, blkNum, blkHash, vErr := c.verifyReceiptCanonical(ctx, rcpt2)
			if vErr != nil {
				return newRPCVerificationError(rec, verifyReceiptOp(vErr), vErr)
			}
			if ok {
				updated := rec.Clone()
				updated.BlockNumber = blkNum
				updated.BlockHash = blkHash
				updated.ReceiptStatus = &st
				if st == 1 {
					updated.Status = TxStatusConfirmed
					updated.LastError = ""
				} else {
					updated.Status = TxStatusReverted
					updated.LastError = (&TxRevertedError{TxHash: rec.TransactionHash, BlockNumber: blkNum, BlockHash: blkHash}).Error()
				}
				if perr := j.Put(updated); perr != nil {
					stage := "reconcile_persist_confirmed"
					if updated.Status == TxStatusReverted {
						stage = "reconcile_persist_reverted"
					}
					return wrapJournalPersistErr(rec, updated.Status, stage, perr)
				}
				continue
			}
			if rec.Status == TxStatusUnknown {
				updated := rec.Clone()
				updated.Status = TxStatusBroadcast
				if perr := j.Put(updated); perr != nil {
					return wrapJournalPersistErr(rec, TxStatusBroadcast, "reconcile_persist_broadcast", perr)
				}
			}
			continue
		}
		if isNonceTooLowErr(bErr) {
			return fmt.Errorf("escrow/evm: reconcile rebroadcast of tx %s (nonce %d) rejected with nonce too low and receipt not found on-chain (refusing new tx): %w",
				rec.TransactionHash, rec.Nonce, bErr)
		}
		_, inPool2, tErr2 := c.TxByHash(ctx, rec.TransactionHash)
		if tErr2 != nil {
			return newRPCVerificationError(rec, "eth_getTransactionByHash_post_rebroadcast", errors.Join(bErr, tErr2))
		}
		if inPool2 {
			if rec.Status == TxStatusUnknown {
				updated := rec.Clone()
				updated.Status = TxStatusBroadcast
				updated.LastError = ""
				if perr := j.Put(updated); perr != nil {
					return wrapJournalPersistErr(rec, TxStatusBroadcast, "reconcile_persist_broadcast", perr)
				}
			}
			continue
		}
		var outErr error
		if isDeterministicBroadcastReject(bErr) {
			outErr = fmt.Errorf("escrow/evm: reconcile rebroadcast of tx %s rejected before execution (preserved as %s; refusing new tx): %w", rec.TransactionHash, rec.Status, bErr)
		} else {
			outErr = &TxTimeoutError{TxHash: rec.TransactionHash, Err: bErr}
		}
		updated := rec.Clone()
		updated.LastError = outErr.Error()
		if perr := j.Put(updated); perr != nil {
			return errors.Join(outErr, wrapJournalPersistErr(rec, rec.Status, "reconcile_persist_error", perr))
		}
		return outErr
	}
	return nil
}

func (c *EVMClient) limitLabBid(chainID uint64, gasPrice *big.Int) (*big.Int, error) {
	// Anvil may suggest the previous bid as its next price. Repeated
	// 20% increases can exhaust a dev account in under 100 transactions.
	// Bound only new, explicitly opted-in local bids. Never rewrite a
	// journaled transaction or alter the gas limit or treasury credits.
	if c.labAnvilGasCap {
		if chainID != LocalAnvilChainID || !isLocalRPCURL(c.rpcURL) {
			return nil, errors.New("escrow/evm: invalid Lab gas cap target")
		}
		if cap := big.NewInt(3_000_000_000); gasPrice.Cmp(cap) > 0 {
			gasPrice = cap
		}
	}
	return gasPrice, nil
}

// SendManagedTx executes a write transaction through the 4-state Transaction
// Journal with per-signer nonce serialization, RequestID + PayloadHash
// idempotency, pre-broadcast atomic persistence, and exact-RawTx recovery.
func (c *EVMClient) SendManagedTx(ctx context.Context, req ManagedTxRequest) (*EVMTxReceipt, *TxJournalRecord, error) {
	if req.Signer == nil {
		return nil, nil, errors.New("escrow/evm: nil tx signer")
	}
	reqID := strings.TrimSpace(req.RequestID)
	if reqID == "" {
		return nil, nil, errors.New("escrow/evm: managed tx request_id is required")
	}
	if strings.TrimSpace(req.PayloadHash) == "" {
		return nil, nil, errors.New("escrow/evm: managed tx payload_hash is required")
	}
	j := c.Journal()
	if j == nil {
		return nil, nil, errors.New("escrow/evm: nil tx journal")
	}

	signerAddr := req.Signer.Address()
	mu := c.signerMutex(signerAddr)
	mu.Lock()
	defer mu.Unlock()

	if err := c.checkJournalWritable(reqID); err != nil {
		return nil, nil, err
	}

	expectedChainID := c.getExpectedChainID()

	// 1. Check Journal for existing RequestID.
	if existing, ok := j.Get(reqID); ok {
		if !strings.EqualFold(existing.PayloadHash, req.PayloadHash) {
			return nil, existing, fmt.Errorf("%w: request_id=%s", ErrIdempotencyConflict, reqID)
		}
		if expectedChainID > 0 && existing.ChainID != expectedChainID {
			return nil, existing, fmt.Errorf("escrow/evm: journal record chain_id %d != expected %d", existing.ChainID, expectedChainID)
		}
		switch existing.Status {
		case TxStatusConfirmed:
			return c.reverifyConfirmedTxLocked(ctx, j, existing)
		case TxStatusReverted:
			return nil, existing, &TxRevertedError{
				TxHash:      existing.TransactionHash,
				BlockNumber: existing.BlockNumber,
				BlockHash:   existing.BlockHash,
			}
		case TxStatusUnknown, TxStatusBroadcast:
			return c.recoverManagedTxLocked(ctx, j, existing)
		}
	}

	// 2. Reconcile any prior open UNKNOWN/BROADCAST records for this signer so we
	// never collide with or silently replace an unresolved earlier nonce.
	if err := c.reconcileSignerLocked(ctx, signerAddr, true); err != nil {
		return nil, nil, fmt.Errorf("escrow/evm: reconcile prior pending txs: %w", err)
	}

	chainID, err := c.VerifyChainID(ctx, expectedChainID)
	if err != nil {
		return nil, nil, err
	}
	if !chainID.IsUint64() {
		return nil, nil, fmt.Errorf("escrow/evm: chain_id %s overflows uint64", chainID.String())
	}
	if expectedChainID == 0 && chainID.Uint64() != LocalAnvilChainID {
		return nil, nil, fmt.Errorf("escrow/evm: refusing to sign tx on non-local chain_id %d without explicit ExpectedChainID", chainID.Uint64())
	}

	callObj := map[string]any{
		"from": signerAddr.Hex(),
		"data": "0x" + hex.EncodeToString(req.Data),
	}
	contractHex := ""
	if req.To != nil {
		contractHex = req.To.Hex()
		callObj["to"] = contractHex
	}

	// Pre-flight gas estimation surfaces deterministic Solidity custom reverts
	// BEFORE allocating a nonce or persisting a journal entry.
	gasRaw, err := c.rpcCall(ctx, "eth_estimateGas", callObj)
	if err != nil {
		return nil, nil, err
	}
	var gasHex string
	if err := json.Unmarshal(gasRaw, &gasHex); err != nil {
		return nil, nil, err
	}
	estGas, err := parseHexUint64(gasHex)
	if err != nil {
		return nil, nil, err
	}
	gasLimit := estGas + estGas/4 + 25_000

	gpRaw, err := c.rpcCall(ctx, "eth_gasPrice")
	if err != nil {
		return nil, nil, err
	}
	var gpHex string
	if err := json.Unmarshal(gpRaw, &gpHex); err != nil {
		return nil, nil, err
	}
	gasPrice, err := parseHexBigInt(gpHex)
	if err != nil {
		return nil, nil, err
	}
	if gasPrice.Sign() == 0 {
		gasPrice = big.NewInt(1_000_000_000) // 1 gwei fallback
	} else {
		bump := new(big.Int).Div(gasPrice, big.NewInt(5))
		gasPrice.Add(gasPrice, bump)
	}

	gasPrice, err = c.limitLabBid(chainID.Uint64(), gasPrice)
	if err != nil {
		return nil, nil, err
	}
	pendingNonce, err := c.PendingNonce(ctx, signerAddr)
	if err != nil {
		return nil, nil, err
	}
	nonce := pendingNonce
	for _, openRec := range j.OpenRecordsForSigner(signerAddr) {
		if openRec.Nonce >= nonce {
			nonce = openRec.Nonce + 1
		}
	}

	rawTx, err := req.Signer.SignLegacyTx(chainID, nonce, gasPrice, gasLimit, req.To, big.NewInt(0), req.Data)
	if err != nil {
		return nil, nil, err
	}
	localHashBytes := Keccak256(rawTx)
	localTxHash := "0x" + hex.EncodeToString(localHashBytes[:])
	rawTxHex := "0x" + hex.EncodeToString(rawTx)

	// 3. Persist UNKNOWN + full RawSignedTransaction + local TransactionHash BEFORE broadcast.
	// If persisting UNKNOWN fails, broadcasting is strictly forbidden.
	rec := &TxJournalRecord{
		RequestID:            reqID,
		OperationType:        req.OperationType,
		PayloadHash:          req.PayloadHash,
		ChainID:              chainID.Uint64(),
		ContractAddress:      contractHex,
		SignerAddress:        signerAddr.Hex(),
		Nonce:                nonce,
		RawSignedTransaction: rawTxHex,
		TransactionHash:      localTxHash,
		Status:               TxStatusUnknown,
	}
	if err := j.Put(rec); err != nil {
		return nil, nil, wrapJournalPersistErr(rec, "PRE_BROADCAST", "persist_unknown", err)
	}

	if c.beforeBroadcastHook != nil {
		if err := c.beforeBroadcastHook(rec.Clone()); err != nil {
			updated := rec.Clone()
			updated.LastError = err.Error()
			if perr := j.Put(updated); perr != nil {
				persisted, _ := j.Get(reqID)
				return nil, persisted, errors.Join(err, wrapJournalPersistErr(rec, TxStatusUnknown, "persist_before_broadcast_error", perr))
			}
			return nil, updated, err
		}
	}

	// 4. Broadcast raw signed transaction.
	txHashRaw, err := c.rpcCall(ctx, "eth_sendRawTransaction", rawTxHex)
	if err != nil {
		if isAlreadyKnownTxErr(err) {
			updated := rec.Clone()
			updated.Status = TxStatusBroadcast
			updated.LastError = ""
			if perr := j.Put(updated); perr != nil {
				persisted, _ := j.Get(reqID)
				return nil, persisted, wrapJournalPersistErr(rec, TxStatusBroadcast, "persist_broadcast", perr)
			}
			rec = updated
		} else {
			// Ambiguous broadcast failure/error: check Receipt and mempool explicitly.
			// Any RPC failure during required verification returns TxRPCVerificationError
			// (NEVER disguised as a wait timeout).
			rcpt, found, rErr := c.GetReceipt(ctx, localTxHash)
			if rErr != nil {
				rpcVerErr := newRPCVerificationError(rec, "eth_getTransactionReceipt_post_broadcast", errors.Join(err, rErr))
				return nil, rec, rpcVerErr
			}
			if found {
				return c.finalizeFromReceiptLocked(ctx, j, rec, rcpt)
			}
			_, inPool, tErr := c.TxByHash(ctx, localTxHash)
			if tErr != nil {
				rpcVerErr := newRPCVerificationError(rec, "eth_getTransactionByHash_post_broadcast", errors.Join(err, tErr))
				return nil, rec, rpcVerErr
			}
			if inPool {
				updated := rec.Clone()
				updated.Status = TxStatusBroadcast
				updated.LastError = ""
				if perr := j.Put(updated); perr != nil {
					persisted, _ := j.Get(reqID)
					return nil, persisted, wrapJournalPersistErr(rec, TxStatusBroadcast, "persist_broadcast", perr)
				}
				rec = updated
			} else {
				// Both Receipt and mempool queries succeeded returning null: preserve
				// original UNKNOWN record + RawSignedTransaction (never allocate new nonce).
				var outErr error
				if isDeterministicBroadcastReject(err) {
					outErr = fmt.Errorf("escrow/evm: broadcast of tx %s rejected before execution (preserved as UNKNOWN; refusing new nonce): %w", localTxHash, err)
				} else {
					outErr = &TxTimeoutError{TxHash: localTxHash, Err: err}
				}
				updated := rec.Clone()
				updated.LastError = outErr.Error()
				if perr := j.Put(updated); perr != nil {
					persisted, _ := j.Get(reqID)
					return nil, persisted, errors.Join(outErr, wrapJournalPersistErr(rec, TxStatusUnknown, "persist_unknown_error", perr))
				}
				return nil, updated, outErr
			}
		}
	} else {
		var returnedHash string
		if uerr := json.Unmarshal(txHashRaw, &returnedHash); uerr == nil && strings.TrimSpace(returnedHash) != "" {
			if !strings.EqualFold(strings.TrimSpace(returnedHash), localTxHash) {
				return nil, rec, fmt.Errorf("escrow/evm: rpc returned tx hash %s != locally computed %s", returnedHash, localTxHash)
			}
		}
		updated := rec.Clone()
		updated.Status = TxStatusBroadcast
		updated.LastError = ""
		if perr := j.Put(updated); perr != nil {
			persisted, _ := j.Get(reqID)
			return nil, persisted, wrapJournalPersistErr(rec, TxStatusBroadcast, "persist_broadcast", perr)
		}
		rec = updated
	}

	if c.afterBroadcastHook != nil {
		if err := c.afterBroadcastHook(rec.Clone()); err != nil {
			updated := rec.Clone()
			updated.LastError = err.Error()
			if perr := j.Put(updated); perr != nil {
				persisted, _ := j.Get(reqID)
				return nil, persisted, errors.Join(err, wrapJournalPersistErr(rec, rec.Status, "persist_after_broadcast_error", perr))
			}
			return nil, updated, err
		}
	}

	return c.waitAndRecordLocked(ctx, j, rec)
}

// reverifyConfirmedTxLocked re-verifies an existing CONFIRMED Journal record
// against the live canonical chain (Receipt Status, confirmations, and canonical
// BlockHash). It NEVER returns nil error on RPC failure or missing/stale receipt,
// and NEVER allocates a new nonce if recovery is needed.
func (c *EVMClient) reverifyConfirmedTxLocked(ctx context.Context, j *TxJournal, existing *TxJournalRecord) (*EVMTxReceipt, *TxJournalRecord, error) {
	rcpt, found, err := c.GetReceipt(ctx, existing.TransactionHash)
	if err != nil {
		return nil, existing, newRPCVerificationError(existing, "eth_getTransactionReceipt", err)
	}
	if !found {
		// Receipt disappeared (e.g., chain reorg evicted tx): demote to UNKNOWN
		// and recover exact original RawSignedTransaction without allocating a new nonce.
		demoted := existing.Clone()
		demoted.Status = TxStatusUnknown
		demoted.BlockNumber = 0
		demoted.BlockHash = ""
		demoted.ReceiptStatus = nil
		demoted.LastError = "confirmed receipt missing on-chain; re-entering recovery"
		if perr := j.Put(demoted); perr != nil {
			persisted, _ := j.Get(existing.RequestID)
			return nil, persisted, wrapJournalPersistErr(existing, TxStatusUnknown, "demote_missing_confirmed_receipt", perr)
		}
		return c.recoverManagedTxLocked(ctx, j, demoted)
	}

	ok, st, blkNum, blkHash, vErr := c.verifyReceiptCanonical(ctx, rcpt)
	if vErr != nil {
		return nil, existing, newRPCVerificationError(existing, verifyReceiptOp(vErr), vErr)
	}
	if ok {
		if st == 1 {
			if existing.BlockNumber != blkNum || !strings.EqualFold(existing.BlockHash, blkHash) || existing.ReceiptStatus == nil || *existing.ReceiptStatus != 1 {
				updated := existing.Clone()
				updated.Status = TxStatusConfirmed
				updated.BlockNumber = blkNum
				updated.BlockHash = blkHash
				updated.ReceiptStatus = &st
				updated.LastError = ""
				if perr := j.Put(updated); perr != nil {
					persisted, _ := j.Get(existing.RequestID)
					return rcpt, persisted, wrapJournalPersistErr(existing, TxStatusConfirmed, "persist_confirmed", perr)
				}
				return rcpt, updated, nil
			}
			return rcpt, existing, nil
		}
		revErr := &TxRevertedError{TxHash: existing.TransactionHash, BlockNumber: blkNum, BlockHash: blkHash}
		updated := existing.Clone()
		updated.Status = TxStatusReverted
		updated.BlockNumber = blkNum
		updated.BlockHash = blkHash
		updated.ReceiptStatus = &st
		updated.LastError = revErr.Error()
		if perr := j.Put(updated); perr != nil {
			persisted, _ := j.Get(existing.RequestID)
			return rcpt, persisted, errors.Join(revErr, wrapJournalPersistErr(existing, TxStatusReverted, "persist_reverted", perr))
		}
		return rcpt, updated, revErr
	}

	// Receipt is present but lacks required confirmations or fails canonical BlockHash check:
	// demote to BROADCAST and wait on the exact same TransactionHash (never new nonce).
	demoted := existing.Clone()
	demoted.Status = TxStatusBroadcast
	demoted.BlockNumber = 0
	demoted.BlockHash = ""
	demoted.ReceiptStatus = nil
	demoted.LastError = "confirmed receipt failed canonical confirmation/blockhash check; awaiting re-confirmation"
	if perr := j.Put(demoted); perr != nil {
		persisted, _ := j.Get(existing.RequestID)
		return nil, persisted, wrapJournalPersistErr(existing, TxStatusBroadcast, "demote_unconfirmed_receipt", perr)
	}
	return c.waitAndRecordLocked(ctx, j, demoted)
}

func (c *EVMClient) recoverManagedTxLocked(ctx context.Context, j *TxJournal, rec *TxJournalRecord) (*EVMTxReceipt, *TxJournalRecord, error) {
	// 1. Always inspect original TransactionHash first — NEVER allocate a new nonce!
	rcpt, found, err := c.GetReceipt(ctx, rec.TransactionHash)
	if err != nil {
		return nil, rec, newRPCVerificationError(rec, "eth_getTransactionReceipt", err)
	}
	if found {
		return c.finalizeFromReceiptLocked(ctx, j, rec, rcpt)
	}

	// 2. Check if original tx is already sitting in mempool.
	_, inPool, err := c.TxByHash(ctx, rec.TransactionHash)
	if err != nil {
		return nil, rec, newRPCVerificationError(rec, "eth_getTransactionByHash", err)
	}
	if inPool {
		if rec.Status != TxStatusBroadcast {
			updated := rec.Clone()
			updated.Status = TxStatusBroadcast
			updated.LastError = ""
			if perr := j.Put(updated); perr != nil {
				persisted, _ := j.Get(rec.RequestID)
				return nil, persisted, wrapJournalPersistErr(rec, TxStatusBroadcast, "persist_broadcast", perr)
			}
			rec = updated
		}
		return c.waitAndRecordLocked(ctx, j, rec)
	}

	// 3. Not mined and not in mempool: verify nonce status before re-broadcasting exact RawSignedTransaction.
	signerAddr, _, pErr := ParseCanonicalEVMAddress(rec.SignerAddress)
	if pErr != nil {
		return nil, rec, pErr
	}
	latestNonce, err := c.LatestNonce(ctx, signerAddr)
	if err != nil {
		return nil, rec, newRPCVerificationError(rec, "eth_getTransactionCount", err)
	}
	if latestNonce > rec.Nonce {
		// Re-check receipt once in case tx mined between calls.
		rcpt2, found2, rErr := c.GetReceipt(ctx, rec.TransactionHash)
		if rErr != nil {
			return nil, rec, newRPCVerificationError(rec, "eth_getTransactionReceipt_recheck", rErr)
		}
		if found2 {
			return c.finalizeFromReceiptLocked(ctx, j, rec, rcpt2)
		}
		return nil, rec, fmt.Errorf("escrow/evm: journal tx %s (nonce %d) not found and signer latest nonce is already %d (superseded on-chain)", rec.TransactionHash, rec.Nonce, latestNonce)
	}

	if strings.TrimSpace(rec.RawSignedTransaction) == "" {
		return nil, rec, fmt.Errorf("escrow/evm: journal tx %s missing raw_signed_transaction for recovery", rec.TransactionHash)
	}
	_, bErr := c.rpcCall(ctx, "eth_sendRawTransaction", rec.RawSignedTransaction)
	if bErr != nil {
		if isAlreadyKnownTxErr(bErr) {
			updated := rec.Clone()
			updated.Status = TxStatusBroadcast
			updated.LastError = ""
			if perr := j.Put(updated); perr != nil {
				persisted, _ := j.Get(rec.RequestID)
				return nil, persisted, wrapJournalPersistErr(rec, TxStatusBroadcast, "persist_broadcast", perr)
			}
			return c.waitAndRecordLocked(ctx, j, updated)
		}
		if isNonceTooLowErr(bErr) {
			rcpt2, found2, rErr := c.GetReceipt(ctx, rec.TransactionHash)
			if rErr != nil {
				return nil, rec, newRPCVerificationError(rec, "eth_getTransactionReceipt_nonce_too_low", rErr)
			}
			if found2 {
				return c.finalizeFromReceiptLocked(ctx, j, rec, rcpt2)
			}
			return nil, rec, fmt.Errorf("escrow/evm: rebroadcast of tx %s (nonce %d) rejected with nonce too low and receipt not found on-chain (nonce consumed/superseded; refusing to allocate new nonce): %w",
				rec.TransactionHash, rec.Nonce, bErr)
		}
		// Ambiguous rebroadcast error: explicitly verify receipt and mempool before returning!
		rcpt2, found2, rErr := c.GetReceipt(ctx, rec.TransactionHash)
		if rErr != nil {
			return nil, rec, newRPCVerificationError(rec, "eth_getTransactionReceipt_post_rebroadcast", errors.Join(bErr, rErr))
		}
		if found2 {
			return c.finalizeFromReceiptLocked(ctx, j, rec, rcpt2)
		}
		_, inPool2, tErr2 := c.TxByHash(ctx, rec.TransactionHash)
		if tErr2 != nil {
			return nil, rec, newRPCVerificationError(rec, "eth_getTransactionByHash_post_rebroadcast", errors.Join(bErr, tErr2))
		}
		if inPool2 {
			updated := rec.Clone()
			updated.Status = TxStatusBroadcast
			updated.LastError = ""
			if perr := j.Put(updated); perr != nil {
				persisted, _ := j.Get(rec.RequestID)
				return nil, persisted, wrapJournalPersistErr(rec, TxStatusBroadcast, "persist_broadcast", perr)
			}
			return c.waitAndRecordLocked(ctx, j, updated)
		}
		var outErr error
		if isDeterministicBroadcastReject(bErr) {
			outErr = fmt.Errorf("escrow/evm: rebroadcast of tx %s rejected before execution (preserved as %s; refusing new nonce): %w", rec.TransactionHash, rec.Status, bErr)
		} else {
			outErr = &TxTimeoutError{TxHash: rec.TransactionHash, Err: bErr}
		}
		updated := rec.Clone()
		updated.LastError = outErr.Error()
		if perr := j.Put(updated); perr != nil {
			persisted, _ := j.Get(rec.RequestID)
			return nil, persisted, errors.Join(outErr, wrapJournalPersistErr(rec, rec.Status, "persist_unknown_error", perr))
		}
		return nil, updated, outErr
	}
	updated := rec.Clone()
	updated.Status = TxStatusBroadcast
	updated.LastError = ""
	if perr := j.Put(updated); perr != nil {
		persisted, _ := j.Get(rec.RequestID)
		return nil, persisted, wrapJournalPersistErr(rec, TxStatusBroadcast, "persist_broadcast", perr)
	}
	return c.waitAndRecordLocked(ctx, j, updated)
}

func (c *EVMClient) finalizeFromReceiptLocked(ctx context.Context, j *TxJournal, rec *TxJournalRecord, rcpt *EVMTxReceipt) (*EVMTxReceipt, *TxJournalRecord, error) {
	ok, st, blkNum, blkHash, vErr := c.verifyReceiptCanonical(ctx, rcpt)
	if vErr != nil {
		// Receipt exists, but canonical verification failed via RPC.
		// NEVER swallow vErr, NEVER mutate Journal status, and NEVER fall through to wait/timeout!
		return nil, rec, newRPCVerificationError(rec, verifyReceiptOp(vErr), vErr)
	}
	if ok {
		updated := rec.Clone()
		updated.BlockNumber = blkNum
		updated.BlockHash = blkHash
		updated.ReceiptStatus = &st
		if st == 1 {
			updated.Status = TxStatusConfirmed
			updated.LastError = ""
			if perr := j.Put(updated); perr != nil {
				persisted, _ := j.Get(rec.RequestID)
				return rcpt, persisted, wrapJournalPersistErr(rec, TxStatusConfirmed, "persist_confirmed", perr)
			}
			return rcpt, updated, nil
		}
		revErr := &TxRevertedError{TxHash: rec.TransactionHash, BlockNumber: blkNum, BlockHash: blkHash}
		updated.Status = TxStatusReverted
		updated.LastError = revErr.Error()
		if perr := j.Put(updated); perr != nil {
			persisted, _ := j.Get(rec.RequestID)
			return rcpt, persisted, errors.Join(revErr, wrapJournalPersistErr(rec, TxStatusReverted, "persist_reverted", perr))
		}
		return rcpt, updated, revErr
	}
	// Receipt fetched and RPC healthy, just awaiting confirmations or reorg settle -> enter waitReceipt polling.
	if rec.Status == TxStatusUnknown {
		updated := rec.Clone()
		updated.Status = TxStatusBroadcast
		if perr := j.Put(updated); perr != nil {
			persisted, _ := j.Get(rec.RequestID)
			return nil, persisted, wrapJournalPersistErr(rec, TxStatusBroadcast, "persist_broadcast", perr)
		}
		rec = updated
	}
	return c.waitAndRecordLocked(ctx, j, rec)
}

func (c *EVMClient) waitAndRecordLocked(ctx context.Context, j *TxJournal, rec *TxJournalRecord) (*EVMTxReceipt, *TxJournalRecord, error) {
	rcpt, wErr := c.waitReceipt(ctx, rec.TransactionHash)
	if wErr == nil {
		blkNum, _ := parseHexUint64(rcpt.BlockNumber)
		st := uint64(1)
		updated := rec.Clone()
		updated.Status = TxStatusConfirmed
		updated.BlockNumber = blkNum
		updated.BlockHash = strings.ToLower(strings.TrimSpace(rcpt.BlockHash))
		updated.ReceiptStatus = &st
		updated.LastError = ""
		if perr := j.Put(updated); perr != nil {
			persisted, _ := j.Get(rec.RequestID)
			return rcpt, persisted, wrapJournalPersistErr(rec, TxStatusConfirmed, "persist_confirmed", perr)
		}
		return rcpt, updated, nil
	}
	var rpcVerErr *TxRPCVerificationError
	if errors.As(wErr, &rpcVerErr) {
		// Enrich with RequestID & last persisted JournalStatus, preserving local Journal facts intact.
		return nil, rec, &TxRPCVerificationError{
			RequestID:     rec.RequestID,
			TxHash:        rec.TransactionHash,
			JournalStatus: rec.Status,
			Operation:     rpcVerErr.Operation,
			Err:           rpcVerErr.Err,
		}
	}
	var revErr *TxRevertedError
	if errors.As(wErr, &revErr) {
		st := uint64(0)
		updated := rec.Clone()
		updated.Status = TxStatusReverted
		updated.BlockNumber = revErr.BlockNumber
		updated.BlockHash = revErr.BlockHash
		updated.ReceiptStatus = &st
		updated.LastError = revErr.Error()
		if perr := j.Put(updated); perr != nil {
			persisted, _ := j.Get(rec.RequestID)
			return rcpt, persisted, errors.Join(wErr, wrapJournalPersistErr(rec, TxStatusReverted, "persist_reverted", perr))
		}
		return rcpt, updated, wErr
	}
	updated := rec.Clone()
	updated.LastError = wErr.Error()
	if perr := j.Put(updated); perr != nil {
		persisted, _ := j.Get(rec.RequestID)
		return nil, persisted, errors.Join(wErr, wrapJournalPersistErr(rec, rec.Status, "persist_timeout_error", perr))
	}
	return nil, updated, wErr
}

// SendTx submits a direct one-off transaction (used for user-direct buyVoucherBatch
// and contract deployment) with ChainID pinning, shared Journal durability guard,
// and reorg-safe confirmation.
func (c *EVMClient) SendTx(ctx context.Context, signer *EVMKey, to *EVMAddress, data []byte) (*EVMTxReceipt, error) {
	if signer == nil {
		return nil, errors.New("escrow/evm: nil tx signer")
	}
	if err := c.checkJournalWritable(""); err != nil {
		return nil, err
	}
	mu := c.signerMutex(signer.Address())
	mu.Lock()
	if err := c.checkJournalWritable(""); err != nil {
		mu.Unlock()
		return nil, err
	}
	chainID, err := c.VerifyChainID(ctx, c.getExpectedChainID())
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	callObj := map[string]any{
		"from": signer.AddressHex(),
		"data": "0x" + hex.EncodeToString(data),
	}
	if to != nil {
		callObj["to"] = to.Hex()
	}
	// Estimate gas first so Solidity custom reverts surface with exact error selectors.
	gasRaw, err := c.rpcCall(ctx, "eth_estimateGas", callObj)
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	var gasHex string
	if err := json.Unmarshal(gasRaw, &gasHex); err != nil {
		mu.Unlock()
		return nil, err
	}
	estGas, err := parseHexUint64(gasHex)
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	gasLimit := estGas + estGas/4 + 25_000

	gpRaw, err := c.rpcCall(ctx, "eth_gasPrice")
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	var gpHex string
	if err := json.Unmarshal(gpRaw, &gpHex); err != nil {
		mu.Unlock()
		return nil, err
	}
	gasPrice, err := parseHexBigInt(gpHex)
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	if gasPrice.Sign() == 0 {
		gasPrice = big.NewInt(1_000_000_000) // 1 gwei fallback
	} else {
		// +20% headroom for fluctuating testnet base fees
		bump := new(big.Int).Div(gasPrice, big.NewInt(5))
		gasPrice.Add(gasPrice, bump)
	}

	nonce, err := c.PendingNonce(ctx, signer.Address())
	if err != nil {
		mu.Unlock()
		return nil, err
	}

	rawTx, err := signer.SignLegacyTx(chainID, nonce, gasPrice, gasLimit, to, big.NewInt(0), data)
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	localHashBytes := Keccak256(rawTx)
	localTxHash := "0x" + hex.EncodeToString(localHashBytes[:])

	txHashRaw, err := c.rpcCall(ctx, "eth_sendRawTransaction", "0x"+hex.EncodeToString(rawTx))
	mu.Unlock()
	if err != nil {
		return nil, &TxTimeoutError{TxHash: localTxHash, Err: err}
	}
	var txHash string
	if err := json.Unmarshal(txHashRaw, &txHash); err != nil {
		return nil, err
	}

	return c.waitReceipt(ctx, txHash)
}

func (c *EVMClient) waitReceipt(ctx context.Context, txHash string) (*EVMTxReceipt, error) {
	pollDelay, maxPollDelay := c.getPollBackoff()

	for {
		rcpt, found, err := c.GetReceipt(ctx, txHash)
		if err != nil {
			// Pure context timeout/cancel during normal unmined polling stays TxTimeoutError;
			// upstream RPC faults that prevented checking receipt MUST surface as TxRPCVerificationError.
			if ctx.Err() != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) &&
				!strings.Contains(err.Error(), "transient http") && !strings.Contains(err.Error(), "failed (") {
				return nil, &TxTimeoutError{TxHash: txHash, Err: ctx.Err()}
			}
			return nil, &TxRPCVerificationError{
				TxHash:    txHash,
				Operation: "eth_getTransactionReceipt",
				Err:       err,
			}
		}
		if found {
			ok, status, blkNum, blkHash, vErr := c.verifyReceiptCanonical(ctx, rcpt)
			if vErr != nil {
				// Receipt exists on-chain, but canonical verification failed via RPC.
				// NEVER disguise this as "receipt not mined yet" or TxTimeoutError!
				return nil, &TxRPCVerificationError{
					TxHash:    txHash,
					Operation: verifyReceiptOp(vErr),
					Err:       vErr,
				}
			}
			if ok {
				if status != 1 {
					return rcpt, &TxRevertedError{
						TxHash:      txHash,
						BlockNumber: blkNum,
						BlockHash:   blkHash,
					}
				}
				return rcpt, nil
			}
		}

		select {
		case <-ctx.Done():
			return nil, &TxTimeoutError{TxHash: txHash, Err: ctx.Err()}
		case <-time.After(pollDelay):
		}
		if pollDelay < maxPollDelay {
			pollDelay *= 2
			if pollDelay > maxPollDelay {
				pollDelay = maxPollDelay
			}
		}
	}
}

func (c *EVMClient) GetLogs(ctx context.Context, fromBlock, toBlock uint64, contractAddr EVMAddress, topics []any) ([]EVMLog, error) {
	filter := map[string]any{
		"fromBlock": fmt.Sprintf("0x%x", fromBlock),
		"toBlock":   fmt.Sprintf("0x%x", toBlock),
		"address":   contractAddr.Hex(),
		"topics":    topics,
	}
	raw, err := c.rpcCall(ctx, "eth_getLogs", filter)
	if err != nil {
		return nil, err
	}
	var logs []EVMLog
	if err := json.Unmarshal(raw, &logs); err != nil {
		return nil, err
	}
	return logs, nil
}

// LabPeakLocked reads the block-end high-water mark after the run, outside
// the timed transfer. The private automining Anvil mines one tx per block.
func (c *EVMClient) LabPeakLocked(ctx context.Context, addr EVMAddress, first uint64) (uint64, error) {
	if !isLocalRPCURL(c.rpcURL) {
		return 0, errors.New("peak measurement requires local Anvil")
	}
	if _, err := c.VerifyChainID(ctx, LocalAnvilChainID); err != nil {
		return 0, err
	}
	last, err := c.BlockNumber(ctx)
	if err != nil || last < first || last-first > 4096 {
		return 0, errors.New("unavailable Lab block range")
	}
	var peak uint64
	data := abiEncodeCall("totalGrantLocked()")
	for n := first; ; n++ {
		raw, e := c.callAt(ctx, nil, addr, data, fmt.Sprintf("0x%x", n))
		if e != nil {
			return 0, e
		}
		v, e := decodeWordUint64(raw, 0)
		if e != nil {
			return 0, e
		}
		peak = max(peak, v)
		if n == last {
			return peak, nil
		}
	}
}
