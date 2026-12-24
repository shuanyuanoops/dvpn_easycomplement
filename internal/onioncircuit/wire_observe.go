package onioncircuit

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"dvpn-sim/internal/privroute"
)

const (
	wireObsRingSize     = 6
	wireObsSampleBytes  = 24
	wireObsPreviewBytes = 48
	wireObsEntropyCap   = 1200
)

// ObservedWireFrame is a wire-level sample of one real onion CmdData cell
// observed by a single RelayNode.
//   - For Entry (hop 0) and Middle (hop 1): ONLY encrypted wire ciphertext
//     bytes exist (both before and after peeling this hop's layer).
//   - For Exit (hop 2): InCipherHex shows the arriving 1-layer ciphertext, while
//     ExitPlainPreview honestly shows the peeled non-E2EE IP/HTTP summary handed
//     to the local exit TUN (proving why Exit sees plain HTTP unless app-level
//     HTTPS/E2EE is added, yet still never sees buyer identity or hop 0).
type ObservedWireFrame struct {
	Seq              uint64    `json:"seq"`
	Timestamp        time.Time `json:"timestamp"`
	Direction        string    `json:"direction"` // "FORWARD" | "REVERSE"
	HopRole          string    `json:"hop_role"`  // "ENTRY" | "MIDDLE" | "EXIT"
	WireBytes        int       `json:"wire_bytes"`
	InCircID         string    `json:"in_circ_id,omitempty"`
	OutCircID        string    `json:"out_circ_id,omitempty"`
	InCipherHex      string    `json:"in_cipher_hex,omitempty"`
	OutCipherHex     string    `json:"out_cipher_hex,omitempty"`
	ASCIIPreview     string    `json:"ascii_preview"`
	EntropyBits      float64   `json:"entropy_bits"`
	ExitBoundary     bool      `json:"exit_boundary,omitempty"`
	ExitEncrypted    bool      `json:"exit_encrypted,omitempty"`
	ExitPlainPreview string    `json:"exit_plain_preview,omitempty"`
}

type rawWireCapture struct {
	seq              uint64
	ts               time.Time
	direction        string
	hop              uint8
	wireBytes        int
	inCID            CircID
	hasInCID         bool
	outCID           CircID
	hasOutCID        bool
	inSample         [wireObsSampleBytes]byte
	inSampleLen      int
	outSample        [wireObsSampleBytes]byte
	outSampleLen     int
	inspectBuf       [wireObsEntropyCap]byte
	inspectLen       int
	exitEncrypted    bool
	exitPlainPreview string
}

// wireCipherBody skips the 1B Cmd + 16B CircID + 12B masked AEAD nonce so the
// sampled 24 bytes come strictly from the encrypted AES-256-GCM ciphertext body.
func wireCipherBody(wire []byte) []byte {
	const cipherOff = WireHeaderSize + nonceSize
	if len(wire) > cipherOff {
		return wire[cipherOff:]
	}
	if len(wire) > WireHeaderSize {
		return wire[WireHeaderSize:]
	}
	return wire
}

func hopRoleName(hop uint8) string {
	switch hop {
	case privroute.HopEntry:
		return "ENTRY"
	case privroute.HopMiddle:
		return "MIDDLE"
	case privroute.HopExit:
		return "EXIT"
	default:
		return "RELAY"
	}
}

// summarizeExitPayload inspects an already-decrypted Exit IPv4 packet (or raw
// test payload) strictly at HopExit so the Exit UI honestly distinguishes:
//   - Plain HTTP (non-E2EE): Exit sees plaintext HTTP headers/URL after peeling layer 3.
//   - End-to-End HTTPS (TLS 1.3): Exit sees ONLY TLS 1.3 handshake/ciphertext records
//     and CANNOT decrypt Alice <-> Bob message bodies.
func summarizeExitPayload(payload []byte) (preview string, isAppData bool, isTLS bool) {
	if len(payload) == 0 {
		return "", false, false
	}
	// IPv4 packet check: version == 4 and header length >= 20.
	if len(payload) >= 20 && payload[0]>>4 == 4 {
		ihl := int(payload[0]&0x0f) * 4
		if ihl >= 20 && ihl <= len(payload) {
			proto := payload[9]
			src := fmt.Sprintf("%d.%d.%d.%d", payload[12], payload[13], payload[14], payload[15])
			dst := fmt.Sprintf("%d.%d.%d.%d", payload[16], payload[17], payload[18], payload[19])
			if proto == 1 {
				return fmt.Sprintf("IPv4/ICMP 探测包 (%s → %s)", src, dst), false, false
			}
			if proto == 6 && ihl+20 <= len(payload) {
				srcPort := binary.BigEndian.Uint16(payload[ihl : ihl+2])
				dstPort := binary.BigEndian.Uint16(payload[ihl+2 : ihl+4])
				tcpOff := int(payload[ihl+12]>>4) * 4
				if tcpOff >= 20 && ihl+tcpOff <= len(payload) {
					app := payload[ihl+tcpOff:]
					if len(app) > 0 {
						if tlsDesc, isImportant := classifyTLSRecord(app, srcPort, dstPort); tlsDesc != "" {
							return tlsDesc, isImportant, true
						}
						if line := extractHTTPFirstLine(app); line != "" {
							return "明文 HTTP: " + line, true, false
						}
						return fmt.Sprintf("明文 TCP 载荷 (%d B): %s", len(app), safePrintableUTF8(app, 96)), true, false
					}
					if srcPort == 18982 || dstPort == 18982 {
						return fmt.Sprintf("IPv4/TCP 连接控制 (HTTPS :18982 · %s → %s)", src, dst), false, true
					}
					return fmt.Sprintf("IPv4/TCP 握手/确认包 (%s → %s)", src, dst), false, false
				}
			}
			return fmt.Sprintf("IPv4 数据包 proto=%d (%s → %s, %d B)", proto, src, dst, len(payload)), false, false
		}
	}
	// Raw unit-test payload (non-IPv4).
	if tlsDesc, isImportant := classifyTLSRecord(payload, 0, 0); tlsDesc != "" {
		return tlsDesc, isImportant, true
	}
	return safePrintableUTF8(payload, 96), true, false
}

// classifyTLSRecord recognizes real TLS 1.3 handshake/application-data records
// (as well as encrypted TLS continuations on the lab HTTPS port 18982) so the
// Exit wire inspector accurately shows that Exit cannot decrypt E2EE HTTPS traffic.
func classifyTLSRecord(app []byte, srcPort, dstPort uint16) (desc string, important bool) {
	if len(app) >= 5 && app[1] == 0x03 && app[2] <= 0x04 {
		switch app[0] {
		case 0x17: // TLS Application Data (TLS 1.3 encrypted body)
			sample := app
			if len(sample) > 16 {
				sample = sample[:16]
			}
			return fmt.Sprintf("🔒 TLS 1.3 端到端密文 (%d B · 出口不可解密): %s", len(app), spacedHex(sample)), true
		case 0x16: // TLS Handshake (ClientHello / ServerHello)
			stage := "密钥协商"
			if len(app) >= 6 {
				switch app[5] {
				case 0x01:
					stage = "ClientHello 密钥协商"
				case 0x02:
					stage = "ServerHello 密钥协商"
				}
			}
			return fmt.Sprintf("🔒 TLS 1.3 端到端握手 (%s · %d B)", stage, len(app)), true
		case 0x14: // TLS ChangeCipherSpec compatibility record
			return fmt.Sprintf("🔒 TLS 1.3 加密切换记录 (%d B)", len(app)), false
		case 0x15: // TLS Alert
			return fmt.Sprintf("🔒 TLS 1.3 加密告警/关闭记录 (%d B)", len(app)), false
		}
	}
	// Fragmented TLS 1.3 continuation segment over HTTPS port 18982 (or standard 443).
	if (srcPort == 18982 || dstPort == 18982 || srcPort == 443 || dstPort == 443) && extractHTTPFirstLine(app) == "" {
		sample := app
		if len(sample) > 16 {
			sample = sample[:16]
		}
		return fmt.Sprintf("🔒 TLS 1.3 端到端密文续片 (%d B · 出口不可解密): %s", len(app), spacedHex(sample)), true
	}
	return "", false
}

func extractHTTPFirstLine(app []byte) string {
	for _, prefix := range [][]byte{[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("HEAD "), []byte("HTTP/1.")} {
		if bytes.HasPrefix(app, prefix) {
			end := bytes.IndexAny(app, "\r\n")
			if end < 0 {
				end = len(app)
			}
			line := string(app[:end])
			if unesc, err := url.QueryUnescape(line); err == nil {
				line = unesc
			}
			r := []rune(line)
			if len(r) > 120 {
				line = string(r[:120]) + "…"
			}
			return line
		}
	}
	return ""
}

func safePrintableUTF8(b []byte, maxRunes int) string {
	s := string(b)
	var sb strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			sb.WriteString("…")
			break
		}
		if r == '\r' || r == '\n' || r == '\t' {
			sb.WriteByte(' ')
			count++
		} else if r >= 0x20 && r != 0x7f {
			sb.WriteRune(r)
			count++
		}
	}
	return strings.TrimSpace(sb.String())
}

func (r *RelayNode) recordWireObservation(direction string, hop uint8, inCID *CircID, outCID *CircID, inWire, outWire, exitPlain []byte) {
	now := time.Now().UTC()
	nowNano := now.UnixNano()

	var exitPreview string
	var forceCapture bool
	var exitEnc bool
	if hop == privroute.HopExit && len(exitPlain) > 0 {
		exitPreview, forceCapture, exitEnc = summarizeExitPayload(exitPlain)
	}

	r.obsMu.Lock()
	// Always capture initial frames, direction flips, or Exit HTTP/TLS app
	// records immediately; throttle bulk high-rate streams to keep forwarding fast.
	if !forceCapture && r.obsCount >= wireObsRingSize && r.obsLastDir == direction && nowNano-r.obsLastNano < 50_000_000 {
		r.obsMu.Unlock()
		return
	}
	r.obsCount++
	r.obsLastNano = nowNano
	r.obsLastDir = direction
	slot := &r.obsRing[(r.obsCount-1)%wireObsRingSize]

	slot.seq = r.obsCount
	slot.ts = now
	slot.direction = direction
	slot.hop = hop
	slot.exitEncrypted = exitEnc
	slot.exitPlainPreview = exitPreview
	if len(inWire) > 0 {
		slot.wireBytes = len(inWire)
	} else {
		slot.wireBytes = len(outWire)
	}
	if inCID != nil {
		slot.inCID = *inCID
		slot.hasInCID = true
	} else {
		slot.inCID = CircID{}
		slot.hasInCID = false
	}
	if outCID != nil {
		slot.outCID = *outCID
		slot.hasOutCID = true
	} else {
		slot.outCID = CircID{}
		slot.hasOutCID = false
	}

	inBody := wireCipherBody(inWire)
	slot.inSampleLen = copy(slot.inSample[:], inBody)

	outBody := wireCipherBody(outWire)
	slot.outSampleLen = copy(slot.outSample[:], outBody)

	var inspect []byte
	if hop == privroute.HopExit {
		if direction == "FORWARD" {
			inspect = inBody
		} else {
			inspect = outBody
		}
	} else {
		if direction == "FORWARD" && len(outBody) > 0 {
			inspect = outBody
		} else if len(inBody) > 0 {
			inspect = inBody
		} else {
			inspect = outBody
		}
	}
	slot.inspectLen = copy(slot.inspectBuf[:], inspect)
	r.obsMu.Unlock()
}

// ObservedWireCount returns the monotonic count of captured wire samples.
func (r *RelayNode) ObservedWireCount() uint64 {
	r.obsMu.Lock()
	defer r.obsMu.Unlock()
	return r.obsCount
}

// ObservedFrames returns the most recent wire-level observations captured by
// this relay (newest first, capped at wireObsRingSize).
func (r *RelayNode) ObservedFrames() []ObservedWireFrame {
	r.obsMu.Lock()
	count := r.obsCount
	if count == 0 {
		r.obsMu.Unlock()
		return nil
	}
	n := int(count)
	if n > wireObsRingSize {
		n = wireObsRingSize
	}
	snaps := make([]rawWireCapture, n)
	for i := 0; i < n; i++ {
		idx := (count - 1 - uint64(i)) % wireObsRingSize
		snaps[i] = r.obsRing[idx]
	}
	r.obsMu.Unlock()

	out := make([]ObservedWireFrame, 0, n)
	for i := range snaps {
		s := &snaps[i]
		frame := ObservedWireFrame{
			Seq:              s.seq,
			Timestamp:        s.ts,
			Direction:        s.direction,
			HopRole:          hopRoleName(s.hop),
			WireBytes:        s.wireBytes,
			ASCIIPreview:     safeCipherASCII(s.inspectBuf[:s.inspectLen], wireObsPreviewBytes),
			EntropyBits:      shannonEntropyBits(s.inspectBuf[:s.inspectLen]),
			ExitBoundary:     s.hop == privroute.HopExit,
			ExitEncrypted:    s.exitEncrypted,
			ExitPlainPreview: s.exitPlainPreview,
		}
		if s.hasInCID {
			frame.InCircID = hex.EncodeToString(s.inCID[:4])
		}
		if s.hasOutCID {
			frame.OutCircID = hex.EncodeToString(s.outCID[:4])
		}
		if s.inSampleLen > 0 {
			frame.InCipherHex = spacedHex(s.inSample[:s.inSampleLen])
		}
		if s.outSampleLen > 0 {
			frame.OutCipherHex = spacedHex(s.outSample[:s.outSampleLen])
		}
		out = append(out, frame)
	}
	return out
}

func spacedHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	raw := hex.EncodeToString(b)
	var sb strings.Builder
	sb.Grow(len(raw) + len(b) - 1)
	for i := 0; i < len(raw); i += 2 {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(raw[i : i+2])
	}
	return sb.String()
}

func safeCipherASCII(b []byte, limit int) string {
	if len(b) > limit {
		b = b[:limit]
	}
	var sb strings.Builder
	sb.Grow(len(b) * 2)
	for _, c := range b {
		if c >= 0x21 && c <= 0x7e {
			sb.WriteByte(c)
		} else {
			sb.WriteString("·")
		}
	}
	return sb.String()
}

func shannonEntropyBits(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	total := float64(len(b))
	var ent float64
	for _, cnt := range counts {
		if cnt == 0 {
			continue
		}
		p := float64(cnt) / total
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*100) / 100
}
