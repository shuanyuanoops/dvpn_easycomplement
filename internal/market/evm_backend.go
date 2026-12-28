package market

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"

	"dvpn-sim/internal/escrow"
)

type evmStore struct {
	directoryCache
	rpc      *rpcClient
	contract escrow.EVMAddress
	opts     Options
}

type EVMMarketBackend struct {
	*evmStore
	signer *escrow.EVMKey
}

var _ MarketBackend = (*EVMMarketBackend)(nil)

// NewEVMMarketBackend accepts a nil signer for read-only use.
func NewEVMMarketBackend(ctx context.Context, endpoint string, addr escrow.EVMAddress, signer *escrow.EVMKey, opts Options) (*EVMMarketBackend, error) {
	if addr.IsZero() {
		return nil, errors.New("market: missing contract address")
	}
	c, err := newRPC(endpoint)
	if err != nil {
		return nil, err
	}
	b := &EVMMarketBackend{&evmStore{rpc: c, contract: addr, opts: opts}, signer}
	if err = b.check(ctx); err != nil {
		c.http.CloseIdleConnections()
		return nil, err
	}
	return b, nil
}

func (b *EVMMarketBackend) check(ctx context.Context) error {
	if err := b.rpc.checkChain(ctx); err != nil {
		return err
	}
	var code string
	if err := b.rpc.call(ctx, &code, "eth_getCode", b.contract.Hex(), "latest"); err != nil {
		return err
	}
	if !strings.HasPrefix(code, "0x") || len(code) <= 2 {
		return errors.New("market: no runtime code")
	}
	if _, err := hex.DecodeString(code[2:]); err != nil {
		return err
	}
	_, err := b.quantity(ctx, "latest", "relayCount()")
	return err
}

// WithSigner shares the connection pool, nonce queues and directory cache.
func (b *EVMMarketBackend) WithSigner(k *escrow.EVMKey) *EVMMarketBackend {
	return &EVMMarketBackend{b.evmStore, k}
}

func (b *EVMMarketBackend) Close() error { b.rpc.http.CloseIdleConnections(); return nil }

// Relay events index nodePub first. Policy events have no indexed fields.
func checkMarketEvent(receipt *escrow.EVMTxReceipt, contract escrow.EVMAddress, event string, node *[32]byte) error {
	topic := escrow.Keccak256([]byte(event))
	for _, log := range receipt.Logs {
		if log.Removed || !strings.EqualFold(log.Address, contract.Hex()) ||
			!strings.EqualFold(log.TxHash, receipt.TransactionHash) || len(log.Topics) == 0 ||
			!strings.EqualFold(log.Topics[0], hexData(topic[:])) {
			continue
		}
		if node != nil && (len(log.Topics) < 2 || !strings.EqualFold(log.Topics[1], hexData(node[:]))) {
			continue
		}
		return nil
	}
	return fmt.Errorf("%w: %s in tx %s", ErrMissingEvent, event, receipt.TransactionHash)
}

func (b *EVMMarketBackend) send(ctx context.Context, signature, event string, args ...[32]byte) error {
	// Also invalidate on ambiguous broadcast errors. A refresh overlapping a
	// transaction cannot publish pre-write data after the write returns.
	defer b.invalidate()
	receipt, err := b.rpc.send(ctx, b.signer, &b.contract, abiCall(signature, args...))
	if err != nil {
		return err
	}
	var node *[32]byte
	if strings.HasPrefix(event, "Relay") {
		node = &args[0]
	}
	return checkMarketEvent(receipt, b.contract, event, node)
}

func (b *EVMMarketBackend) RegisterRelay(ctx context.Context, r RelayRegistration) error {
	if err := r.validate(); err != nil {
		return err
	}
	return b.send(ctx, "registerRelay(bytes32,bytes32,bytes32,uint8,uint64,uint64,uint64)", "RelayRegistered(bytes32,address,bytes32)",
		r.NodePub, r.X25519Pub, r.ASIDHash, word(uint64(tierIndex(r.Tier))),
		word(r.VirtualStake), word(r.MaxPaths), word(r.MaxBytes))
}

func (b *EVMMarketBackend) UpdateQuote(ctx context.Context, s SignedServiceQuote) error {
	if len(s.Quote.NodePub) != 32 {
		return errors.New("market: invalid quote key")
	}
	r, err := b.GetRelay(ctx, [32]byte(s.Quote.NodePub))
	if err != nil {
		return err
	}
	if b.signer == nil || b.signer.Address() != r.Operator {
		return ErrUnauthorized
	}
	if r.Status == StatusDeregistered {
		return ErrRelayNotActive
	}
	now := clock(b.opts.NowFn)()
	if now.Unix() >= s.Quote.ValidUntil {
		return ErrQuoteExpired
	}
	if s.Quote.Nonce <= r.QuoteNonce {
		return ErrNonceTooLow
	}
	next, err := s.next(r, b.signer.Address(), now, b.opts.Bands)
	if err != nil {
		return err
	}
	err = b.send(ctx, "updateQuote(bytes32,uint64,uint64,uint64,uint64,uint64,bytes32)", "RelayQuoteUpdated(bytes32,uint64,bytes32,uint64,uint64)",
		r.NodePub, word(next.PricePerByte), word(next.MaxPaths), word(next.MaxBytes),
		word(next.QuoteValidUntil), word(next.QuoteNonce), next.QuoteHash)
	// The contract also uses InvalidQuote for zero price or hash. Both
	// were checked above, so here only expiry at block time remains.
	if errors.Is(err, ErrInvalidQuote) {
		return fmt.Errorf("%w: %w", ErrQuoteExpired, err)
	}
	return err
}

func boolWord(v bool) [32]byte {
	if v {
		return word(1)
	}
	return word(0)
}

func (b *EVMMarketBackend) SetRelayOnline(ctx context.Context, n [32]byte, v bool) error {
	return b.send(ctx, "setRelayOnline(bytes32,bool)", "RelayOnlineUpdated(bytes32,bool)", n, boolWord(v))
}

func (b *EVMMarketBackend) RotateX25519Key(ctx context.Context, n, k [32]byte) error {
	return b.send(ctx, "rotateX25519Key(bytes32,bytes32)", "RelayX25519Rotated(bytes32,bytes32,bytes32)", n, k)
}

func (b *EVMMarketBackend) SetRelayStatus(ctx context.Context, n [32]byte, s RelayStatus, h [32]byte) error {
	return b.send(ctx, "setRelayStatus(bytes32,uint8,bytes32)", "RelayStatusUpdated(bytes32,uint8,uint8,bytes32)", n, word(uint64(s)), h)
}

func (b *EVMMarketBackend) DeregisterRelay(ctx context.Context, n [32]byte) error {
	return b.send(ctx, "deregisterRelay(bytes32)", "RelayDeregistered(bytes32,address)", n)
}

func (b *EVMMarketBackend) SetPaused(ctx context.Context, v bool) error {
	return b.send(ctx, "setPaused(bool)", "PausedUpdated(bool)", boolWord(v))
}

func (b *EVMMarketBackend) SetMinStake(ctx context.Context, v uint64) error {
	return b.send(ctx, "setMinStake(uint64)", "MinStakeUpdated(uint64,uint64)", word(v))
}

func (b *EVMMarketBackend) quantity(ctx context.Context, block, signature string) (uint64, error) {
	raw, err := b.rpc.read(ctx, b.contract, block, abiCall(signature), 1)
	if err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint64(raw[24:])
	if [32]byte(raw) != word(v) {
		return 0, errors.New("market: oversized ABI integer")
	}
	return v, nil
}

func decodeRelay(raw []byte, n [32]byte) (RelayRecord, error) {
	if len(raw) != 16*32 {
		return RelayRecord{}, errors.New("market: malformed record")
	}
	var w [16][32]byte
	var u [16]uint64
	for i := range w {
		w[i] = [32]byte(raw[32*i:])
		switch i {
		case 0, 1, 2, 3, 11:
			continue
		}
		u[i] = binary.BigEndian.Uint64(w[i][24:])
		if w[i] != word(u[i]) {
			return RelayRecord{}, errors.New("market: oversized record integer")
		}
	}
	if u[12] == 0 {
		return RelayRecord{}, ErrNotFound
	}
	if [12]byte(w[0][:]) != [12]byte{} || w[1] != n || u[4] > 2 || u[12] > uint64(StatusDeregistered) || u[13] > 1 {
		return RelayRecord{}, errors.New("market: invalid ABI identity, tier or status")
	}
	r := RelayRecord{
		RelayRegistration: RelayRegistration{
			NodePub: n, X25519Pub: w[2], ASIDHash: w[3], Tier: tierNames[u[4]], VirtualStake: u[5], MaxPaths: u[6], MaxBytes: u[7],
		},
		Operator: escrow.EVMAddress(w[0][12:]), PricePerByte: u[8], QuoteValidUntil: u[9], QuoteNonce: u[10], QuoteHash: w[11],
		Status: RelayStatus(u[12]), Online: u[13] == 1, RegisteredAt: u[14], UpdatedAt: u[15],
	}
	if err := r.validate(); err != nil {
		return RelayRecord{}, err
	}
	return r, nil
}

func (b *EVMMarketBackend) GetRelay(ctx context.Context, n [32]byte) (RelayRecord, error) {
	return b.get(ctx, "latest", n)
}

func (b *EVMMarketBackend) get(ctx context.Context, block string, n [32]byte) (RelayRecord, error) {
	raw, err := b.rpc.read(ctx, b.contract, block, abiCall("getRelay(bytes32)", n), 16)
	if err != nil {
		return RelayRecord{}, err
	}
	return decodeRelay(raw, n)
}

func (b *EVMMarketBackend) ListRelays(ctx context.Context, start, limit uint64) ([]RelayRecord, error) {
	height, err := b.rpc.number(ctx, "eth_blockNumber")
	if err != nil {
		return nil, err
	}
	return b.list(ctx, fmt.Sprintf("0x%x", height), start, limit)
}

func (b *EVMMarketBackend) list(ctx context.Context, block string, start, limit uint64) ([]RelayRecord, error) {
	count, err := b.quantity(ctx, block, "relayCount()")
	if err != nil || start >= count {
		return nil, err
	}
	var records []RelayRecord
	for i := start; i < start+min(count-start, limit); i++ {
		key, err := b.rpc.read(ctx, b.contract, block, abiCall("relayKeyAt(uint256)", word(i)), 1)
		if err != nil {
			return nil, err
		}
		r, err := b.get(ctx, block, [32]byte(key))
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, nil
}

// Refresh pins all reads to one block. External writers cannot invalidate
// this process's cache, so call Refresh before each directory issuance.
func (b *EVMMarketBackend) Refresh(ctx context.Context, in DirectoryInput) error {
	return b.refresh(ctx, in, b.opts, func() (bool, uint64, []RelayRecord, error) {
		if err := b.rpc.checkChain(ctx); err != nil {
			return false, 0, nil, err
		}
		height, err := b.rpc.number(ctx, "eth_blockNumber")
		if err != nil {
			return false, 0, nil, err
		}
		block := fmt.Sprintf("0x%x", height)
		paused, err := b.quantity(ctx, block, "paused()")
		if err != nil {
			return false, 0, nil, err
		}
		if paused > 1 {
			return false, 0, nil, errors.New("market: invalid paused flag")
		}
		if paused == 1 {
			return true, 0, nil, nil
		}
		floor, err := b.quantity(ctx, block, "minStake()")
		if err != nil {
			return false, 0, nil, err
		}
		records, err := b.list(ctx, block, 0, math.MaxUint64)
		return false, floor, records, err
	})
}
