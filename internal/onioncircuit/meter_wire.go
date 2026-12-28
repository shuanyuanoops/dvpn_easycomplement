package onioncircuit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/privroute"
)

const (
	linkHelloDomain        = "dvpn-sim/p4-link-hello/v2"
	grantRenewDomain       = "dvpn-sim/p4-grant-renew/v1"
	grantInstallAckDomain  = "dvpn-sim/p4-grant-install-ack/v1"
	meterAckConfirmDomain  = "dvpn-sim/p4-meter-ack-confirm/v1"
	linkHelloVersion       = byte(2)
	grantRenewVersion      = byte(1)
	grantInstallAckVersion = byte(1)
	meterAckConfirmVersion = byte(1)
	installAckKindHello    = byte(1)
	installAckKindRenew    = byte(2)
	installAckStatusOK     = byte(0)
	grantInstallAckSize    = 1 + 1 + 1 + 32 + 32 + 64 // 131 bytes
	meterAckConfirmSize    = 1 + 1 + 32 + 8 + 32 + 64 // 138 bytes
	defaultQueueDepth      = 128

	defaultControlRetryInterval = 60 * time.Millisecond
	defaultControlMaxRetries    = 10

	// Default queue watermarks (percentage of queue capacity):
	//   - >= SoftWatermarkPct (50%): emit explicit CmdBackpressure upstream so
	//     sender paces down before overflow.
	//   - >= DropWatermarkPct (75%): probabilistic early drop (RED-style
	//     threshold drop) ramping linearly to 100% at full queue.
	defaultSoftWatermarkPct = 50
	defaultDropWatermarkPct = 75

	// Onion-wrapped CmdVoucherFund subcommands (0x04/0x05 reserved by prepareVoucher/activateVoucher in standby.go):
	voucherSubForward  byte = 0x01 // peel 1 layer and forward CmdVoucherFund to downCircID
	voucherSubLink0    byte = 0x02 // terminal at Entry: redeem voucher for Link 0 (Client <-> Entry)
	voucherSubDownLink byte = 0x03 // terminal at Entry/Middle: redeem voucher for downCircID link
	voucherSubExitFwd  byte = 0x06 // terminal at Exit: redeem 6th voucher for response-coupled Exit FORWARD link

	voucherFlagRenew byte = 0x01 // bit 0: seamless in-flight Grant renewal
)

// ClientFundedGrant records an Escrow-backed LinkGrant funded by a client
// blind voucher along with the client-local redeemPriv needed for post-expiry
// unused-balance refunds.
type ClientFundedGrant struct {
	Hop        int                   `json:"hop"`
	Grant      *onionmeter.LinkGrant `json:"grant"`
	RedeemPriv []byte                `json:"redeem_priv"`
}

// MeterConfig enables Stage P4 + Stage A–D Grant-bound 3-layer metering on a
// RelayNode or ClientCircuit:
//   - Layer 1 (LinkGrant): authoritative per-link economic cap (MaxBytes),
//     locked settlement price (PricePerByte), and expiry; completely separate
//     from HopTicket routing admission. When RequireEscrowBacked is enabled
//     (Scheme A), relays refuse unbacked local Grants and ONLY activate
//     forwarding meters after verifying real Escrow-signed Grants redeemed from
//     client blind vouchers.
//   - Layer 2 (Dynamic Credit Window): BDP-derived in-flight window with
//     bounded async backpressure queue, watermark threshold drop (RED),
//     explicit CmdBackpressure signaling, and stop-loss cutoff.
//   - Layer 3 (Async Cumulative Receipt): Grant-bound dual-signed LinkReceipts
//     backed by an explicit per-packet Reservation lifecycle (Reserve -> MarkSent
//     -> Confirm, or Release only prior to transport handoff), plus seamless
//     in-flight Grant renewal.
type MeterConfig struct {
	DoubleBuffer         bool
	ReverseHalf          bool
	StreamPolicy         string // empty for demo, "adaptive" or "static" for Scheme A
	ReceiptPriv          ed25519.PrivateKey
	Directory            *privroute.RelayDirectory           // optional signed directory to pin adjacent relay ReceiptPubs & trust tier
	MaxBytes             uint64                              // Layer 1: authoritative Grant economic cap (0 => DefaultMaxBytes or voucher denom/price)
	PricePerByte         uint64                              // Layer 1: locked Grant settlement price per byte (0 => DefaultPricePerByte)
	GrantTTL             time.Duration                       // Layer 1: Grant validity window (0 => DefaultGrantTTL)
	GrantIssuerPriv      ed25519.PrivateKey                  // optional Grant issuer key (local Stage A-C mode)
	GrantIssuerPub       ed25519.PublicKey                   // optional pinned Grant issuer pubkey to verify incoming Grants
	WindowBytes          uint64                              // optional fixed-window override (if set and CreditWindow.MaxWindowBytes == 0)
	CreditWindow         onionmeter.CreditWindowConfig       // Layer 2: dynamic BDP credit window & backpressure timeout
	AckIntervalBytes     uint64                              // Layer 3: receiver cumulative ack batch interval
	QueueDepth           int                                 // bounded async send queue capacity per metered link (default 128)
	SoftWatermarkPct     int                                 // queue fill % to signal CmdBackpressure upstream (default 50)
	DropWatermarkPct     int                                 // queue fill % where probabilistic threshold drop begins (default 75)
	DisableAcks          bool                                // test hook only: simulates a malicious receiver refusing to sign acks
	OnReceipt            func(*onionmeter.LinkReceipt)       // optional non-fallible notification after successful archiving
	ArchiveReceipt       func(*onionmeter.LinkReceipt) error // D-4B/D-9.1: fallible external receipt archiver; CmdMeterAckConfirm is ONLY sent if this returns nil
	ReceiptWALPath       string                              // D-9.1: optional JSONL batch receipt WAL path (enables batch write + Sync + batch confirm)
	ReceiptBatchSize     int                                 // D-9.1: receipts per WAL flush batch (0 => 16 when WAL/batching enabled)
	ReceiptFlushInterval time.Duration                       // D-9.1: max batch wait before WAL Sync (0 => 100ms when WAL/batching enabled)
	HotDedupCacheSize    int                                 // D-9.1: small memory hot dedup cache size on SenderMeter (0 => 64; WAL handles misses)
	OnGrant              func(*onionmeter.LinkGrant)
	MaxRetiringGrants    int // D-4B: safety cap on unconfirmed retired Grants (0 => DefaultMaxRetiringGrants = 128)

	// Scheme A Escrow & Blind Voucher fields:
	RequireEscrowBacked  bool                        // when true, relays/clients reject unbacked local Grants and enforce EscrowSig
	EscrowPub            ed25519.PublicKey           // pinned Escrow Ed25519 public key for Grant attestation verification
	EscrowRedeemer       escrow.GrantRedeemer        // relay-side Escrow client (HTTPClient or LocalRedeemer) for anonymous voucher redemption
	Vouchers             []*blindvoucher.WalletEntry // client-side pre-minted blind vouchers (5 for initial 3-hop funding, or 6 with PayExitForward + optional spares for AutoRenew)
	AutoRenew            bool                        // seamlessly auto-renew exhausted/low Grants mid-circuit using spare Vouchers
	PayExitForward       bool                        // when true, fund a 6th blind-voucher Grant for Exit FORWARD traffic confirmed only upon observed return traffic (anti-blackhole)
	JournalPath          string                      // D-5: optional write-ahead redemption journal JSON path (0600)
	WalletPath           string                      // D-5: optional wallet JSON path updated atomically on pending/confirmed
	WalletRef            *blindvoucher.Wallet        // D-5: optional wallet object saved to WalletPath
	ControlRetryInterval time.Duration               // D-2: retransmit interval for LinkHello/GrantRenew/VoucherFund (default 60ms)
	ControlMaxRetries    int                         // D-2: max retransmit attempts for reliable UDP control handshakes (default 10)

	// Market pricing & per-hop floor hooks (zero-value safe):
	PriceForNode          func(nodePub []byte) uint64                  // optional per-payee price resolver; 0 falls back to PricePerByte
	QuoteBoundsForNode    func(nodePub []byte) (NodeQuoteBounds, bool) // optional per-payee price + min/max byte bounds resolver
	MinAcceptedPrice      func() uint64                                // optional relay-side self-payee minimum price floor
	ValidateVoucherOrder  func(VoucherOrderValidationContext) error    // optional relay-side full-context order validator (all 6 paid links)
	SyncRoundCap          bool                                         // synchronize aligned round byte cap across heterogeneous-priced hops
	AuthorizeVoucherSpend func(VoucherSpendRequest) error              // optional client-side budget gate invoked before journal/UDP spend
	OnFundedGrant         func(*ClientFundedGrant)                     // optional client-side deep-cloned callback after each grant is funded
	NowFn                 func() time.Time                             // optional injectable clock (defaults to time.Now().UTC())
}

func (mc *MeterConfig) controlRetryInterval() time.Duration {
	if mc != nil && mc.ControlRetryInterval > 0 {
		return mc.ControlRetryInterval
	}
	return defaultControlRetryInterval
}

func (mc *MeterConfig) controlMaxRetries() int {
	if mc != nil && mc.ControlMaxRetries > 0 {
		return mc.ControlMaxRetries
	}
	return defaultControlMaxRetries
}

func (mc *MeterConfig) grantMaxBytes() uint64 {
	if mc != nil && mc.MaxBytes > 0 {
		return mc.MaxBytes
	}
	return onionmeter.DefaultMaxBytes
}

func (mc *MeterConfig) grantPricePerByte() uint64 {
	if mc != nil && mc.PricePerByte > 0 {
		return mc.PricePerByte
	}
	return onionmeter.DefaultPricePerByte
}

func (mc *MeterConfig) grantTTL() time.Duration {
	if mc != nil && mc.GrantTTL > 0 {
		return mc.GrantTTL
	}
	return onionmeter.DefaultGrantTTL
}

func (mc *MeterConfig) grantIssuerPriv(fallback ed25519.PrivateKey) ed25519.PrivateKey {
	if mc != nil && len(mc.GrantIssuerPriv) == ed25519.PrivateKeySize {
		return mc.GrantIssuerPriv
	}
	return fallback
}

func (mc *MeterConfig) escrowEnabled() bool {
	return mc != nil && (mc.RequireEscrowBacked || len(mc.EscrowPub) == ed25519.PublicKeySize || mc.EscrowRedeemer != nil || len(mc.Vouchers) > 0)
}

func (mc *MeterConfig) batchArchivingEnabled() bool {
	return mc != nil && (strings.TrimSpace(mc.ReceiptWALPath) != "" || mc.ReceiptBatchSize > 0 || mc.ReceiptFlushInterval > 0)
}

func (mc *MeterConfig) maxRetiringGrants() int {
	if mc != nil && mc.MaxRetiringGrants > 0 {
		return mc.MaxRetiringGrants
	}
	if mc != nil && mc.CreditWindow.MaxRetiringGrants > 0 {
		return mc.CreditWindow.MaxRetiringGrants
	}
	return onionmeter.DefaultMaxRetiringGrants
}

func (mc *MeterConfig) newReceiverMeter(grant *onionmeter.LinkGrant, priv ed25519.PrivateKey) (*onionmeter.ReceiverMeter, error) {
	rm, err := onionmeter.NewReceiverMeterForGrant(grant, mc.ackIntervalBytes(), priv)
	if err != nil {
		return nil, err
	}
	rm.SetMaxRetiringGrants(mc.maxRetiringGrants())
	return rm, nil
}

func (mc *MeterConfig) creditWindowFor(peerStatus string) onionmeter.CreditWindowConfig {
	var cfg onionmeter.CreditWindowConfig
	if mc != nil {
		cfg = mc.CreditWindow
		if mc.WindowBytes > 0 && cfg.MaxWindowBytes == 0 {
			cfg.MinWindowBytes = mc.WindowBytes
			cfg.MaxWindowBytes = mc.WindowBytes
		}
	}
	if cfg.TrustFactor <= 0 && peerStatus != "" {
		cfg.TrustFactor = onionmeter.TrustFactorForStatus(peerStatus)
	}
	if cfg.MaxRetiringGrants <= 0 {
		cfg.MaxRetiringGrants = mc.maxRetiringGrants()
	}
	if cfg.HotDedupCacheSize <= 0 && mc != nil && mc.HotDedupCacheSize > 0 {
		cfg.HotDedupCacheSize = mc.HotDedupCacheSize
	}
	return cfg
}

func (mc *MeterConfig) queueDepth() int {
	if mc != nil && mc.QueueDepth > 0 {
		return mc.QueueDepth
	}
	return defaultQueueDepth
}

func (mc *MeterConfig) softWatermarkPct() int {
	if mc != nil && mc.SoftWatermarkPct > 0 && mc.SoftWatermarkPct < 100 {
		return mc.SoftWatermarkPct
	}
	return defaultSoftWatermarkPct
}

func (mc *MeterConfig) dropWatermarkPct() int {
	if mc != nil && mc.DropWatermarkPct > 0 && mc.DropWatermarkPct <= 100 {
		return mc.DropWatermarkPct
	}
	return defaultDropWatermarkPct
}

func directoryLookupReceiptPub(dir *privroute.RelayDirectory, receiptPub []byte) (privroute.RelayDescriptor, bool) {
	if dir == nil {
		return privroute.RelayDescriptor{}, true
	}
	for _, r := range dir.Relays {
		if bytes.Equal(r.ReceiptPub, receiptPub) {
			return r, true
		}
	}
	return privroute.RelayDescriptor{}, false
}

func (mc *MeterConfig) ackIntervalBytes() uint64 {
	if mc != nil && mc.AckIntervalBytes > 0 {
		return mc.AckIntervalBytes
	}
	return onionmeter.DefaultAckIntervalBytes
}

// issueLinkGrants constructs and signs the paired FORWARD (local -> remote)
// and REVERSE (remote -> local) local LinkGrants for Stage A-C non-Escrow mode.
func (mc *MeterConfig) issueLinkGrants(
	epoch uint64,
	cid CircID,
	localPriv ed25519.PrivateKey,
	remotePub ed25519.PublicKey,
	now time.Time,
) (fwdGrant, revGrant *onionmeter.LinkGrant, err error) {
	if len(localPriv) != ed25519.PrivateKeySize || len(remotePub) != ed25519.PublicKeySize {
		return nil, nil, errors.New("onioncircuit: invalid Ed25519 keys for link grant issuance")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	localPub := localPriv.Public().(ed25519.PublicKey)
	issuerPriv := mc.grantIssuerPriv(localPriv)
	cidHex := hex.EncodeToString(cid[:])
	maxB := mc.grantMaxBytes()
	price := mc.grantPricePerByte()
	exp := now.Add(mc.grantTTL())

	fwdGrant, err = onionmeter.NewLinkGrant(epoch, cidHex, onionmeter.DirectionForward, localPub, remotePub, maxB, price, now, exp, issuerPriv)
	if err != nil {
		return nil, nil, err
	}
	revGrant, err = onionmeter.NewLinkGrant(epoch, cidHex, onionmeter.DirectionReverse, remotePub, localPub, maxB, price, now, exp, issuerPriv)
	if err != nil {
		return nil, nil, err
	}
	return fwdGrant, revGrant, nil
}

func linkHelloDigest(cid CircID, fwdHash, revHash string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(linkHelloDomain))
	_, _ = h.Write(cid[:])
	_, _ = h.Write([]byte(fwdHash))
	_, _ = h.Write([]byte(revHash))
	return h.Sum(nil)
}

// encodeLinkHelloWithGrants builds the compact CmdLinkHello v2/v3 payload:
//
//	[1B version=2][32B peerPub][fwdGrantBin (234B or 370B)][revGrantBin (234B or 370B)][64B helloSig]
//
// Total size is 565 bytes (local v2) or 837 bytes (Escrow-backed v3), both
// fitting comfortably inside a single 1200-byte fixed control cell.
func encodeLinkHelloWithGrants(priv ed25519.PrivateKey, cid CircID, fwdGrant, revGrant *onionmeter.LinkGrant) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("onioncircuit: invalid Ed25519 receipt private key")
	}
	if fwdGrant == nil || revGrant == nil {
		return nil, errors.New("onioncircuit: forward and reverse grants are required for LinkHello")
	}
	fwdBin, err := fwdGrant.MarshalBinary()
	if err != nil {
		return nil, err
	}
	revBin, err := revGrant.MarshalBinary()
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, linkHelloDigest(cid, fwdGrant.GrantHash, revGrant.GrantHash))

	out := make([]byte, 1+ed25519.PublicKeySize+len(fwdBin)+len(revBin)+ed25519.SignatureSize)
	off := 0
	out[off] = linkHelloVersion
	off++
	copy(out[off:off+ed25519.PublicKeySize], pub)
	off += ed25519.PublicKeySize
	copy(out[off:off+len(fwdBin)], fwdBin)
	off += len(fwdBin)
	copy(out[off:off+len(revBin)], revBin)
	off += len(revBin)
	copy(out[off:], sig)
	return out, nil
}

// decodeAndVerifyLinkHelloWithGrants parses and authenticates a CmdLinkHello
// payload (supporting both v2 local and v3 Escrow-backed binary Grants).
// requireFwdEscrow and requireRevEscrow independently enforce Escrow backing:
//   - On inter-relay links (Hop 1, Hop 2) in Scheme A: BOTH directions MUST be Escrow-backed.
//   - On Link 0 (Client <-> Entry) in Scheme A: REVERSE (Entry -> Client, Entry is payee)
//     MUST be Escrow-backed, while FORWARD (Client -> Entry, flow-control only) is signed by Client.
func decodeAndVerifyLinkHelloWithGrants(
	epoch uint64,
	cid CircID,
	localPub ed25519.PublicKey,
	expectedIssuer ed25519.PublicKey,
	requireFwdEscrow bool,
	requireRevEscrow bool,
	expectedEscrowPub ed25519.PublicKey,
	payload []byte,
	now time.Time,
) (peerPub ed25519.PublicKey, fwdGrant, revGrant *onionmeter.LinkGrant, err error) {
	minLen := 1 + ed25519.PublicKeySize + 2*onionmeter.GrantBinarySizeV2 + ed25519.SignatureSize
	if len(payload) < minLen {
		return nil, nil, nil, fmt.Errorf("onioncircuit: short link hello length %d", len(payload))
	}
	if payload[0] != linkHelloVersion {
		return nil, nil, nil, fmt.Errorf("onioncircuit: unsupported link hello version %d", payload[0])
	}
	off := 1
	peerPub = ed25519.PublicKey(append([]byte(nil), payload[off:off+ed25519.PublicKeySize]...))
	off += ed25519.PublicKeySize

	fwdGrant, n1, err := onionmeter.UnmarshalLinkGrantBinaryPrefix(payload[off:])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: decode forward grant: %w", err)
	}
	off += n1
	revGrant, n2, err := onionmeter.UnmarshalLinkGrantBinaryPrefix(payload[off:])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: decode reverse grant: %w", err)
	}
	off += n2
	if len(payload)-off != ed25519.SignatureSize {
		return nil, nil, nil, fmt.Errorf("onioncircuit: bad link hello trailing length %d", len(payload)-off)
	}
	sig := payload[off:]

	if !ed25519.Verify(peerPub, linkHelloDigest(cid, fwdGrant.GrantHash, revGrant.GrantHash), sig) {
		return nil, nil, nil, errors.New("onioncircuit: invalid link hello signature")
	}
	if err := fwdGrant.Verify(now); err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: forward grant invalid: %w", err)
	}
	if err := revGrant.Verify(now); err != nil {
		return nil, nil, nil, fmt.Errorf("onioncircuit: reverse grant invalid: %w", err)
	}
	issuerPin := expectedIssuer
	if len(issuerPin) == 0 {
		issuerPin = peerPub
	}
	if requireFwdEscrow {
		if err := fwdGrant.VerifyEscrowBacking(expectedEscrowPub); err != nil {
			return nil, nil, nil, fmt.Errorf("onioncircuit: forward grant not escrow-backed: %w", err)
		}
	} else if !bytes.Equal(fwdGrant.IssuerPub, issuerPin) {
		return nil, nil, nil, errors.New("onioncircuit: forward grant issuer_pub mismatch")
	}
	if requireRevEscrow {
		if err := revGrant.VerifyEscrowBacking(expectedEscrowPub); err != nil {
			return nil, nil, nil, fmt.Errorf("onioncircuit: reverse grant not escrow-backed: %w", err)
		}
	} else if !bytes.Equal(revGrant.IssuerPub, issuerPin) {
		return nil, nil, nil, errors.New("onioncircuit: reverse grant issuer_pub mismatch")
	}
	cidHex := hex.EncodeToString(cid[:])
	if fwdGrant.Epoch != epoch || fwdGrant.CircID != cidHex || fwdGrant.Direction != onionmeter.DirectionForward ||
		!bytes.Equal(fwdGrant.NodePub, peerPub) || !bytes.Equal(fwdGrant.PeerPub, localPub) {
		return nil, nil, nil, errors.New("onioncircuit: forward grant scope/endpoints mismatch")
	}
	if revGrant.Epoch != epoch || revGrant.CircID != cidHex || revGrant.Direction != onionmeter.DirectionReverse ||
		!bytes.Equal(revGrant.NodePub, localPub) || !bytes.Equal(revGrant.PeerPub, peerPub) {
		return nil, nil, nil, errors.New("onioncircuit: reverse grant scope/endpoints mismatch")
	}
	return peerPub, fwdGrant, revGrant, nil
}

func grantRenewDigest(cid CircID, grantHash string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(grantRenewDomain))
	_, _ = h.Write(cid[:])
	_, _ = h.Write([]byte(grantHash))
	return h.Sum(nil)
}

// encodeGrantRenew builds the compact CmdGrantRenew payload:
// [1B version=1][grantBin (234B or 370B)][64B sigBySender].
func encodeGrantRenew(priv ed25519.PrivateKey, cid CircID, grant *onionmeter.LinkGrant) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize || grant == nil {
		return nil, errors.New("onioncircuit: invalid grant renew inputs")
	}
	gBin, err := grant.MarshalBinary()
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, grantRenewDigest(cid, grant.GrantHash))
	out := make([]byte, 1+len(gBin)+ed25519.SignatureSize)
	out[0] = grantRenewVersion
	copy(out[1:1+len(gBin)], gBin)
	copy(out[1+len(gBin):], sig)
	return out, nil
}

func decodeAndVerifyGrantRenew(
	cid CircID,
	peerPub ed25519.PublicKey,
	requireEscrow bool,
	expectedEscrowPub ed25519.PublicKey,
	payload []byte,
	now time.Time,
) (*onionmeter.LinkGrant, error) {
	if len(payload) < 1+onionmeter.GrantBinarySizeV2+ed25519.SignatureSize {
		return nil, errors.New("onioncircuit: short grant renew payload")
	}
	if payload[0] != grantRenewVersion {
		return nil, fmt.Errorf("onioncircuit: unsupported grant renew version %d", payload[0])
	}
	grant, n, err := onionmeter.UnmarshalLinkGrantBinaryPrefix(payload[1:])
	if err != nil {
		return nil, err
	}
	sigOff := 1 + n
	if len(payload)-sigOff != ed25519.SignatureSize {
		return nil, errors.New("onioncircuit: trailing bytes in grant renew")
	}
	if !ed25519.Verify(peerPub, grantRenewDigest(cid, grant.GrantHash), payload[sigOff:]) {
		return nil, errors.New("onioncircuit: invalid grant renew signature")
	}
	if err := grant.Verify(now); err != nil {
		return nil, err
	}
	if requireEscrow {
		if err := grant.VerifyEscrowBacking(expectedEscrowPub); err != nil {
			return nil, err
		}
	}
	return grant, nil
}

func grantInstallAckDigest(cid CircID, kind, status byte, hashA, hashB []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(grantInstallAckDomain))
	_, _ = h.Write(cid[:])
	_, _ = h.Write([]byte{kind, status})
	_, _ = h.Write(hashA)
	_, _ = h.Write(hashB)
	return h.Sum(nil)
}

// encodeGrantInstallAck builds the 131-byte signed CmdGrantInstallAck payload:
// [1B ver=1][1B kind][1B status][32B hashA][32B hashB][64B sigByResponder].
func encodeGrantInstallAck(priv ed25519.PrivateKey, cid CircID, kind, status byte, grantHashA, grantHashB string) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("onioncircuit: invalid responder key for install ack")
	}
	var rawA, rawB [32]byte
	if grantHashA != "" {
		b, err := hex.DecodeString(grantHashA)
		if err != nil || len(b) != 32 {
			return nil, errors.New("onioncircuit: invalid grantHashA in install ack")
		}
		copy(rawA[:], b)
	}
	if grantHashB != "" {
		b, err := hex.DecodeString(grantHashB)
		if err != nil || len(b) != 32 {
			return nil, errors.New("onioncircuit: invalid grantHashB in install ack")
		}
		copy(rawB[:], b)
	}
	sig := ed25519.Sign(priv, grantInstallAckDigest(cid, kind, status, rawA[:], rawB[:]))
	out := make([]byte, grantInstallAckSize)
	out[0] = grantInstallAckVersion
	out[1] = kind
	out[2] = status
	copy(out[3:35], rawA[:])
	copy(out[35:67], rawB[:])
	copy(out[67:], sig)
	return out, nil
}

func decodeAndVerifyGrantInstallAck(cid CircID, responderPub ed25519.PublicKey, payload []byte) (kind, status byte, hashA, hashB string, err error) {
	if len(payload) != grantInstallAckSize {
		return 0, 0, "", "", fmt.Errorf("onioncircuit: bad install ack length %d", len(payload))
	}
	if payload[0] != grantInstallAckVersion {
		return 0, 0, "", "", fmt.Errorf("onioncircuit: unsupported install ack version %d", payload[0])
	}
	if len(responderPub) != ed25519.PublicKeySize {
		return 0, 0, "", "", errors.New("onioncircuit: invalid responder pub for install ack")
	}
	kind = payload[1]
	status = payload[2]
	rawA := payload[3:35]
	rawB := payload[35:67]
	sig := payload[67:]
	if !ed25519.Verify(responderPub, grantInstallAckDigest(cid, kind, status, rawA, rawB), sig) {
		return 0, 0, "", "", errors.New("onioncircuit: invalid install ack signature")
	}
	var zeros [32]byte
	if !bytes.Equal(rawA, zeros[:]) {
		hashA = hex.EncodeToString(rawA)
	}
	if !bytes.Equal(rawB, zeros[:]) {
		hashB = hex.EncodeToString(rawB)
	}
	return kind, status, hashA, hashB, nil
}

func meterAckConfirmDigest(cid CircID, dirByte byte, grantHashRaw []byte, seq uint64, ackDigest []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(meterAckConfirmDomain))
	_, _ = h.Write(cid[:])
	_, _ = h.Write([]byte{dirByte})
	_, _ = h.Write(grantHashRaw)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	_, _ = h.Write(sb[:])
	_, _ = h.Write(ackDigest)
	return h.Sum(nil)
}

// encodeMeterAckConfirm builds the 138-byte sender-signed CmdMeterAckConfirm
// payload confirming that the dual-signed receipt for (grantHash, seq, ackDigest)
// has been safely archived by the sender (D-4B).
// Layout: [1B ver=1][1B dir][32B grantHash][8B seq][32B ackDigest][64B sigBySender].
func encodeMeterAckConfirm(senderPriv ed25519.PrivateKey, cid CircID, direction, grantHash string, seq uint64, ackDigest []byte) ([]byte, error) {
	if len(senderPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("onioncircuit: invalid sender key for meter ack confirm")
	}
	var dirByte byte
	switch direction {
	case onionmeter.DirectionForward:
		dirByte = 0
	case onionmeter.DirectionReverse:
		dirByte = 1
	default:
		return nil, fmt.Errorf("onioncircuit: invalid meter ack confirm direction %q", direction)
	}
	ghRaw, err := hex.DecodeString(grantHash)
	if err != nil || len(ghRaw) != 32 {
		return nil, errors.New("onioncircuit: invalid grant_hash in meter ack confirm")
	}
	if len(ackDigest) != 32 {
		return nil, errors.New("onioncircuit: invalid ack_digest length in meter ack confirm")
	}
	sig := ed25519.Sign(senderPriv, meterAckConfirmDigest(cid, dirByte, ghRaw, seq, ackDigest))
	out := make([]byte, meterAckConfirmSize)
	out[0] = meterAckConfirmVersion
	out[1] = dirByte
	copy(out[2:34], ghRaw)
	binary.BigEndian.PutUint64(out[34:42], seq)
	copy(out[42:74], ackDigest)
	copy(out[74:], sig)
	return out, nil
}

func decodeAndVerifyMeterAckConfirm(cid CircID, senderPub ed25519.PublicKey, payload []byte) (direction, grantHash string, seq uint64, ackDigest []byte, err error) {
	if len(payload) != meterAckConfirmSize {
		return "", "", 0, nil, fmt.Errorf("onioncircuit: bad meter ack confirm length %d", len(payload))
	}
	if payload[0] != meterAckConfirmVersion {
		return "", "", 0, nil, fmt.Errorf("onioncircuit: unsupported meter ack confirm version %d", payload[0])
	}
	if len(senderPub) != ed25519.PublicKeySize {
		return "", "", 0, nil, errors.New("onioncircuit: invalid sender pub for meter ack confirm")
	}
	dirByte := payload[1]
	switch dirByte {
	case 0:
		direction = onionmeter.DirectionForward
	case 1:
		direction = onionmeter.DirectionReverse
	default:
		return "", "", 0, nil, fmt.Errorf("onioncircuit: invalid meter ack confirm direction byte %d", dirByte)
	}
	ghRaw := payload[2:34]
	seq = binary.BigEndian.Uint64(payload[34:42])
	ackDigest = append([]byte(nil), payload[42:74]...)
	sig := payload[74:]
	if !ed25519.Verify(senderPub, meterAckConfirmDigest(cid, dirByte, ghRaw, seq, ackDigest), sig) {
		return "", "", 0, nil, errors.New("onioncircuit: invalid meter ack confirm signature")
	}
	return direction, hex.EncodeToString(ghRaw), seq, ackDigest, nil
}
