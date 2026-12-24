package onioncircuit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// Wire packet commands for Stage P2/P3 onion circuits.
const (
	CmdCreate          byte = 0x01 // [1B cmd][16B circID][2B len][sealed HandshakeInit][optional pad]
	CmdCreated         byte = 0x02 // [1B cmd][16B circID][2B len][64B HandshakeReply][optional pad]
	CmdExtend          byte = 0x03 // [1B cmd][16B circID][2B len][Enc(innerExtend)][optional pad]
	CmdExtended        byte = 0x04 // [1B cmd][16B circID][2B len][Enc(innerExtended)][optional pad]
	CmdData            byte = 0x05 // [1B cmd][16B circID][constant-size 3-layer AEAD onion body]
	CmdDestroy         byte = 0x06 // [1B cmd][16B circID]
	CmdLinkHello       byte = 0x07 // [1B cmd][16B circID][2B len][32B receiptPub || grants || 64B Ed25519 sig]
	CmdMeterAck        byte = 0x08 // [1B cmd][16B circID][2B len][JSON receiver-signed onionmeter.LinkReceipt]
	CmdMeterFlush      byte = 0x09 // [1B cmd][16B circID][2B len=0] request final cumulative ack before close
	CmdBackpressure    byte = 0x0a // [1B cmd][16B circID][2B len=2][1B direction][1B queueFillPercent] explicit backpressure hint
	CmdVoucherFund     byte = 0x0b // [1B cmd][16B circID][2B len][Enc(subCmd || flags || FundedVoucherOrder)] Scheme A funding
	CmdGrantRenew      byte = 0x0c // [1B cmd][16B circID][2B len][1B ver || LinkGrantBin || 64B sig] hop-local Grant renewal
	CmdVoucherAck      byte = 0x0d // [1B cmd][16B circID][2B len][Enc(LinkGrantBin)] Escrow-backed Grant confirmation to client
	CmdGrantInstallAck byte = 0x0e // [1B cmd][16B circID][2B len=131][ver||kind||status||hashA||hashB||sig] downstream install ACK
	CmdMeterAckConfirm byte = 0x0f // [1B cmd][16B circID][2B len=138][ver||dir||grantHash||seq||ackDigest||sig] sender receipt archive ACK
	CmdExitFwdAck      byte = 0x12 // [1B cmd][16B circID][2B len][Enc(subCmd || ...)] 3-layer onion response-coupled Exit forward ACK

	// Inner sub-commands encrypted inside CmdExtend / CmdExtended so Entry
	// cannot distinguish extending to Middle vs Middle extending to Exit except
	// by its own hop position.
	extendHere    byte = 0x10 // target relay is the next hop: unwrap & send CmdCreate downstream
	extendForward byte = 0x11 // forward encrypted inner payload downstream as CmdExtend

	// Inner sub-commands encrypted inside CmdExitFwdAck:
	exitFwdAckHere    byte = 0x20 // terminal at Exit: verify Client's response-coupled LinkReceipt & countersign
	exitFwdAckForward byte = 0x21 // peel 1 layer and forward CmdExitFwdAck downstream to downCircID

	// WireHeaderSize is Cmd(1) + CircID(16).
	WireHeaderSize = 1 + circIDSize

	// LayerOverhead is 12B Nonce (8B masked seq + 4B hop/dir tag) + 16B AES-GCM tag.
	LayerOverhead = nonceSize + 16 // 28 bytes per onion layer

	// NumHops is the fixed 3-hop path length (Entry=0, Middle=1, Exit=2).
	NumHops = 3

	// MinDataCellSize is the minimum valid total wire size for a 3-hop CmdData cell:
	// 17B wire header + 3*28B onion layers + 2B encrypted payload length = 103 bytes.
	MinDataCellSize = WireHeaderSize + NumHops*LayerOverhead + 2

	// DefaultCellSize matches the existing 1200-byte fixed-frame gateway contract.
	DefaultCellSize = 1200

	dirForward byte = 0x01
	dirReverse byte = 0x02
)

// CircID is a hop-local 16-byte random circuit identifier. Every link
// (Client<->Entry, Entry<->Middle, Middle<->Exit) uses an independent CircID.
type CircID [circIDSize]byte

// NewCircID returns a fresh cryptographically random 16-byte CircID.
func NewCircID() (CircID, error) {
	var id CircID
	if _, err := rand.Read(id[:]); err != nil {
		return id, err
	}
	return id, nil
}

// MaxPayloadForCell returns the maximum plaintext IP payload length that fits
// inside a 3-hop CmdData cell of total wire size cellSize.
func MaxPayloadForCell(cellSize int) int {
	if cellSize < MinDataCellSize {
		return 0
	}
	return cellSize - MinDataCellSize
}

// ReplayWindow is a 64-packet sliding anti-replay window for monotonic per-hop
// sequence numbers. Sequence numbers start at 1 (0 is reserved/invalid).
type ReplayWindow struct {
	mu     sync.Mutex
	maxSeq uint64
	bitmap uint64
}

// CheckAndAccept verifies seq is fresh (not replayed and not older than the
// 64-packet window) and marks it seen.
func (w *ReplayWindow) CheckAndAccept(seq uint64) error {
	if seq == 0 {
		return errors.New("onioncircuit: invalid zero sequence number")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.maxSeq = seq
		return nil
	}
	delta := w.maxSeq - seq
	if delta >= 64 {
		return fmt.Errorf("onioncircuit: sequence %d too old (max=%d)", seq, w.maxSeq)
	}
	bit := uint64(1) << delta
	if w.bitmap&bit != 0 {
		return fmt.Errorf("onioncircuit: replayed sequence %d", seq)
	}
	w.bitmap |= bit
	return nil
}

func makeLayerNonce(seq, mask uint64, hop, dir byte) [nonceSize]byte {
	var nonce [nonceSize]byte
	binary.BigEndian.PutUint64(nonce[0:8], seq^mask)
	nonce[8] = hop
	nonce[9] = dir
	// Bytes 10..11 derived deterministically from masked low bits for domain uniqueness.
	nonce[10] = byte(mask >> 8)
	nonce[11] = byte(mask)
	return nonce
}

func extractSeqFromNonce(nonce []byte, mask uint64, hop, dir byte) (uint64, error) {
	if len(nonce) != nonceSize {
		return 0, errors.New("onioncircuit: bad nonce length")
	}
	if nonce[8] != hop || nonce[9] != dir {
		return 0, errors.New("onioncircuit: nonce hop/direction mismatch")
	}
	return binary.BigEndian.Uint64(nonce[0:8]) ^ mask, nil
}

func layerAAD(hop, dir byte, cellSize int) []byte {
	var aad [8]byte
	aad[0] = 'O'
	aad[1] = 'N'
	aad[2] = 'I'
	aad[3] = hop
	aad[4] = dir
	binary.BigEndian.PutUint16(aad[5:7], uint16(cellSize))
	aad[7] = 1
	return aad[:]
}

func sealLayer(key *[keySize]byte, seq, mask uint64, hop, dir byte, cellSize int, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := makeLayerNonce(seq, mask, hop, dir)
	out := make([]byte, 0, nonceSize+len(plain)+gcm.Overhead())
	out = append(out, nonce[:]...)
	out = gcm.Seal(out, nonce[:], plain, layerAAD(hop, dir, cellSize))
	return out, nil
}

func openLayer(key *[keySize]byte, mask uint64, hop, dir byte, cellSize int, sealed []byte, replay *ReplayWindow) ([]byte, error) {
	if len(sealed) < LayerOverhead {
		return nil, errors.New("onioncircuit: sealed layer too short")
	}
	nonce := sealed[:nonceSize]
	seq, err := extractSeqFromNonce(nonce, mask, hop, dir)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, sealed[nonceSize:], layerAAD(hop, dir, cellSize))
	if err != nil {
		return nil, fmt.Errorf("onioncircuit: hop %d AEAD open failed: %w", hop, err)
	}
	// Check replay only AFTER AEAD authentication succeeds so unauthenticated
	// garbage packets cannot pollute the replay window.
	if replay != nil {
		if err := replay.CheckAndAccept(seq); err != nil {
			return nil, err
		}
	}
	return plain, nil
}

// WrapForwardOnion constructs a complete constant/padded-size CmdData wire
// packet with 3 nested AES-256-GCM layers (Exit -> Middle -> Entry).
//
// Security properties:
//   - Plaintext IP length (2B) is encrypted inside the innermost Exit layer;
//     neither Entry, Middle, nor a passive wire observer can see payload length.
//   - Each layer uses an independent PFS key and XOR-masked counter nonce.
//   - Total wire size is exact cellSize on Link 0, Link 1, and Link 2.
func WrapForwardOnion(circID CircID, keys [NumHops]*HopKeys, seqs [NumHops]uint64, payload []byte, cellSize int) ([]byte, error) {
	maxPay := MaxPayloadForCell(cellSize)
	if maxPay <= 0 {
		return nil, fmt.Errorf("onioncircuit: cell size %d below minimum %d", cellSize, MinDataCellSize)
	}
	if len(payload) > maxPay {
		return nil, fmt.Errorf("onioncircuit: payload %d exceeds cell capacity %d", len(payload), maxPay)
	}
	// Build innermost Exit plaintext: [2B payloadLen][payload][random padding].
	innerPlain := make([]byte, 2+maxPay)
	binary.BigEndian.PutUint16(innerPlain[0:2], uint16(len(payload)))
	copy(innerPlain[2:2+len(payload)], payload)
	if rem := len(innerPlain) - (2 + len(payload)); rem > 0 {
		_, _ = rand.Read(innerPlain[2+len(payload):])
	}

	cur := innerPlain
	for hop := NumHops - 1; hop >= 0; hop-- {
		if keys[hop] == nil {
			return nil, fmt.Errorf("onioncircuit: missing forward key for hop %d", hop)
		}
		var err error
		cur, err = sealLayer(&keys[hop].FwdKey, seqs[hop], keys[hop].FwdMask, byte(hop), dirForward, cellSize, cur)
		if err != nil {
			return nil, err
		}
	}
	wire := make([]byte, WireHeaderSize+len(cur))
	wire[0] = CmdData
	copy(wire[1:WireHeaderSize], circID[:])
	copy(wire[WireHeaderSize:], cur)
	if len(wire) != cellSize {
		return nil, fmt.Errorf("onioncircuit: internal cell size mismatch %d != %d", len(wire), cellSize)
	}
	return wire, nil
}

// PeelForwardHop runs on hop 0 (Entry), hop 1 (Middle), or hop 2 (Exit) when a
// CmdData packet arrives.
//
//   - For hop 0 and hop 1: authenticates and peels this hop's AEAD layer,
//     appends random tail padding to keep the EXACT same wire size cellSize,
//     rewrites CircID to nextCircID, and returns (nextWirePacket, nil, nil).
//   - For hop 2 (Exit): authenticates and peels the innermost AEAD layer,
//     decrypts the hidden 2B payload length, and returns (nil, ipPayload, nil).
func PeelForwardHop(hop uint8, key *HopKeys, replay *ReplayWindow, nextCircID CircID, wire []byte) (nextWire []byte, exitPayload []byte, err error) {
	if hop >= NumHops {
		return nil, nil, fmt.Errorf("onioncircuit: invalid hop %d", hop)
	}
	if key == nil {
		return nil, nil, errors.New("onioncircuit: nil hop key")
	}
	if len(wire) < MinDataCellSize || wire[0] != CmdData {
		return nil, nil, errors.New("onioncircuit: invalid CmdData packet")
	}
	cellSize := len(wire)
	bodyLen := cellSize - WireHeaderSize
	// Hop `hop` knows the active ciphertext occupies the first `bodyLen - hop*LayerOverhead`
	// bytes; the trailing `hop*LayerOverhead` bytes are random constant-size tail padding.
	activeLen := bodyLen - int(hop)*LayerOverhead
	if activeLen < LayerOverhead {
		return nil, nil, errors.New("onioncircuit: truncated onion body")
	}
	plain, err := openLayer(&key.FwdKey, key.FwdMask, hop, dirForward, cellSize, wire[WireHeaderSize:WireHeaderSize+activeLen], replay)
	if err != nil {
		return nil, nil, err
	}
	if hop == NumHops-1 {
		if len(plain) < 2 {
			return nil, nil, errors.New("onioncircuit: short exit plaintext")
		}
		n := int(binary.BigEndian.Uint16(plain[0:2]))
		if n > len(plain)-2 {
			return nil, nil, fmt.Errorf("onioncircuit: invalid decrypted payload len %d > %d", n, len(plain)-2)
		}
		out := make([]byte, n)
		copy(out, plain[2:2+n])
		return nil, out, nil
	}
	// Forward to next hop with exact same cellSize and rewritten nextCircID.
	out := make([]byte, cellSize)
	out[0] = CmdData
	copy(out[1:WireHeaderSize], nextCircID[:])
	copy(out[WireHeaderSize:WireHeaderSize+len(plain)], plain)
	if padStart := WireHeaderSize + len(plain); padStart < cellSize {
		_, _ = rand.Read(out[padStart:])
	}
	return out, nil, nil
}

// BuildReverseExitCell creates the initial reverse CmdData cell at Exit (hop 2)
// padded to exact cellSize.
func BuildReverseExitCell(upCircID CircID, key *HopKeys, seq uint64, payload []byte, cellSize int) ([]byte, error) {
	if key == nil {
		return nil, errors.New("onioncircuit: nil exit hop key")
	}
	maxPay := MaxPayloadForCell(cellSize)
	if maxPay <= 0 {
		return nil, fmt.Errorf("onioncircuit: cell size %d below minimum %d", cellSize, MinDataCellSize)
	}
	if len(payload) > maxPay {
		return nil, fmt.Errorf("onioncircuit: reverse payload %d exceeds capacity %d", len(payload), maxPay)
	}
	innerPlain := make([]byte, 2+maxPay)
	binary.BigEndian.PutUint16(innerPlain[0:2], uint16(len(payload)))
	copy(innerPlain[2:2+len(payload)], payload)
	if rem := len(innerPlain) - (2 + len(payload)); rem > 0 {
		_, _ = rand.Read(innerPlain[2+len(payload):])
	}
	sealed, err := sealLayer(&key.RevKey, seq, key.RevMask, NumHops-1, dirReverse, cellSize, innerPlain)
	if err != nil {
		return nil, err
	}
	out := make([]byte, cellSize)
	out[0] = CmdData
	copy(out[1:WireHeaderSize], upCircID[:])
	copy(out[WireHeaderSize:WireHeaderSize+len(sealed)], sealed)
	if padStart := WireHeaderSize + len(sealed); padStart < cellSize {
		_, _ = rand.Read(out[padStart:])
	}
	return out, nil
}

// WrapReverseHop runs on Middle (hop 1) and Entry (hop 0) when a reverse
// CmdData cell arrives from downstream: strips the downstream tail padding,
// adds this hop's AEAD encryption layer, refills tail padding to exact
// cellSize, and rewrites CircID to upCircID.
func WrapReverseHop(hop uint8, key *HopKeys, seq uint64, upCircID CircID, wire []byte) ([]byte, error) {
	if hop >= NumHops-1 {
		return nil, fmt.Errorf("onioncircuit: WrapReverseHop called for invalid hop %d", hop)
	}
	if key == nil {
		return nil, errors.New("onioncircuit: nil hop key")
	}
	if len(wire) < MinDataCellSize || wire[0] != CmdData {
		return nil, errors.New("onioncircuit: invalid reverse CmdData packet")
	}
	cellSize := len(wire)
	bodyLen := cellSize - WireHeaderSize
	// Downstream hop (hop+1) produced an active ciphertext of length bodyLen - (hop+1)*LayerOverhead.
	inActiveLen := bodyLen - int(hop+1)*LayerOverhead
	if inActiveLen < LayerOverhead {
		return nil, errors.New("onioncircuit: truncated reverse onion body")
	}
	sealed, err := sealLayer(&key.RevKey, seq, key.RevMask, hop, dirReverse, cellSize, wire[WireHeaderSize:WireHeaderSize+inActiveLen])
	if err != nil {
		return nil, err
	}
	out := make([]byte, cellSize)
	out[0] = CmdData
	copy(out[1:WireHeaderSize], upCircID[:])
	copy(out[WireHeaderSize:WireHeaderSize+len(sealed)], sealed)
	if padStart := WireHeaderSize + len(sealed); padStart < cellSize {
		_, _ = rand.Read(out[padStart:])
	}
	return out, nil
}

// UnwrapReverseOnion runs on the Client when a reverse CmdData cell arrives
// from Entry: peels Entry -> Middle -> Exit AEAD layers in order, verifying
// each hop's GCM tag and replay window, and recovers the decrypted IP payload.
func UnwrapReverseOnion(keys [NumHops]*HopKeys, replays [NumHops]*ReplayWindow, wire []byte) ([]byte, error) {
	if len(wire) < MinDataCellSize || wire[0] != CmdData {
		return nil, errors.New("onioncircuit: invalid reverse CmdData packet")
	}
	cellSize := len(wire)
	cur := wire[WireHeaderSize:]
	for hop := 0; hop < NumHops; hop++ {
		if keys[hop] == nil {
			return nil, fmt.Errorf("onioncircuit: missing reverse key for hop %d", hop)
		}
		var err error
		cur, err = openLayer(&keys[hop].RevKey, keys[hop].RevMask, byte(hop), dirReverse, cellSize, cur, replays[hop])
		if err != nil {
			return nil, err
		}
	}
	if len(cur) < 2 {
		return nil, errors.New("onioncircuit: short reverse plaintext")
	}
	n := int(binary.BigEndian.Uint16(cur[0:2]))
	if n > len(cur)-2 {
		return nil, fmt.Errorf("onioncircuit: invalid reverse payload len %d > %d", n, len(cur)-2)
	}
	out := make([]byte, n)
	copy(out, cur[2:2+n])
	return out, nil
}

// ---------------------------------------------------------------------------
// Control cell encoding (padded to fixedCellSize when > 0, e.g. 1200B for
// fixed matrixgate framing, or unpadded exact length when fixedCellSize == 0).
// ---------------------------------------------------------------------------

// EncodeControlCell builds [1B cmd][16B circID][2B payloadLen][payload][random pad].
func EncodeControlCell(cmd byte, circID CircID, payload []byte, fixedCellSize int) ([]byte, error) {
	minLen := WireHeaderSize + 2 + len(payload)
	if len(payload) > 0xffff {
		return nil, errors.New("onioncircuit: control payload too large")
	}
	total := minLen
	if fixedCellSize > 0 {
		if minLen > fixedCellSize {
			return nil, fmt.Errorf("onioncircuit: control cell %d exceeds fixed size %d", minLen, fixedCellSize)
		}
		total = fixedCellSize
	}
	out := make([]byte, total)
	out[0] = cmd
	copy(out[1:WireHeaderSize], circID[:])
	binary.BigEndian.PutUint16(out[WireHeaderSize:WireHeaderSize+2], uint16(len(payload)))
	copy(out[WireHeaderSize+2:minLen], payload)
	if total > minLen {
		_, _ = rand.Read(out[minLen:])
	}
	return out, nil
}

// DecodeControlCell parses a control cell created by EncodeControlCell.
func DecodeControlCell(raw []byte) (cmd byte, circID CircID, payload []byte, err error) {
	if len(raw) < WireHeaderSize+2 {
		return 0, circID, nil, errors.New("onioncircuit: control cell too short")
	}
	cmd = raw[0]
	copy(circID[:], raw[1:WireHeaderSize])
	n := int(binary.BigEndian.Uint16(raw[WireHeaderSize : WireHeaderSize+2]))
	if WireHeaderSize+2+n > len(raw) {
		return 0, circID, nil, fmt.Errorf("onioncircuit: control cell truncated (%d > %d)", n, len(raw)-WireHeaderSize-2)
	}
	payload = make([]byte, n)
	copy(payload, raw[WireHeaderSize+2:WireHeaderSize+2+n])
	return cmd, circID, payload, nil
}

// sealControl encrypts a control payload under a hop's forward or reverse key
// using an independent random 12-byte nonce (distinct from data-plane AAD).
func sealControl(key *[keySize]byte, hop, dir byte, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := []byte{'C', 'T', 'R', 'L', hop, dir}
	out := make([]byte, 0, nonceSize+len(plain)+gcm.Overhead())
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plain, aad)
	return out, nil
}

func openControl(key *[keySize]byte, hop, dir byte, sealed []byte) ([]byte, error) {
	if len(sealed) < LayerOverhead {
		return nil, errors.New("onioncircuit: control ciphertext too short")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := []byte{'C', 'T', 'R', 'L', hop, dir}
	return gcm.Open(nil, sealed[:nonceSize], sealed[nonceSize:], aad)
}
