package market

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dvpn-sim/internal/escrow"
)

var (
	ErrUnauthorized      = errors.New("market: unauthorized account")
	ErrPaused            = errors.New("market: paused")
	ErrAlreadyRegistered = errors.New("market: node already registered")
	ErrRelayNotActive    = errors.New("market: inactive relay")
	ErrNonceTooLow       = errors.New("market: stale quote nonce")
	ErrInvalidQuote      = errors.New("market: invalid quote")
	ErrQuoteExpired      = fmt.Errorf("%w: expired", ErrInvalidQuote)
	ErrInvalidIdentity   = errors.New("market: invalid identity")
	ErrTransportKeyInUse = errors.New("market: transport key in use")
	ErrInvalidCapacity   = errors.New("market: invalid capacity")
	ErrInvalidTier       = errors.New("market: invalid tier")
	ErrInsufficientStake = errors.New("market: insufficient stake")
	ErrInvalidStatus     = errors.New("market: invalid status")
	ErrInvalidIndex      = errors.New("market: invalid index")
	ErrTxReverted        = errors.New("market: transaction reverted")
	ErrMissingEvent      = errors.New("market: missing expected contract event")
)

func selector(signature string) [4]byte {
	h := escrow.Keccak256([]byte(signature))
	return [4]byte(h[:4])
}

var marketErrors = map[[4]byte]error{
	selector("UnauthorizedAdmin()"):     ErrUnauthorized,
	selector("UnauthorizedOperator()"):  ErrUnauthorized,
	selector("Paused()"):                ErrPaused,
	selector("NodeAlreadyRegistered()"): ErrAlreadyRegistered,
	selector("RelayInactive()"):         ErrRelayNotActive,
	selector("StaleNonce()"):            ErrNonceTooLow,
	selector("InvalidQuote()"):          ErrInvalidQuote,
	selector("InvalidIdentity()"):       ErrInvalidIdentity,
	selector("TransportKeyInUse()"):     ErrTransportKeyInUse,
	selector("InvalidCapacity()"):       ErrInvalidCapacity,
	selector("InvalidTier()"):           ErrInvalidTier,
	selector("InsufficientStake()"):     ErrInsufficientStake,
	selector("InvalidStatus()"):         ErrInvalidStatus,
	selector("InvalidIndex()"):          ErrInvalidIndex,
}

// Providers may wrap revert bytes in error.data.originalError.data.
// Only inspect known fields, never echo arbitrary RPC data in errors.
func revertError(raw json.RawMessage) error {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil
	}
	var find func(any, int) error
	find = func(v any, depth int) error {
		if depth > 6 {
			return nil
		}
		switch x := v.(type) {
		case string:
			if len(x) == 10 && strings.HasPrefix(x, "0x") {
				if b, err := hex.DecodeString(x[2:]); err == nil {
					return marketErrors[[4]byte(b)]
				}
			}
		case map[string]any:
			for _, key := range []string{"data", "originalError", "error", "return", "result", "revertData"} {
				if child, ok := x[key]; ok {
					if err := find(child, depth+1); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	return find(value, 0)
}

// rpcClient is deliberately limited to local Anvil. All views share a FIFO
// admission channel per sender. Different senders can broadcast independently.
type rpcClient struct {
	url    string
	http   *http.Client
	seq    atomic.Uint64
	queues sync.Map // EVMAddress -> chan struct{}
}

func newRPC(endpoint string) (*rpcClient, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" && u.Hostname() != "localhost") {
		return nil, errors.New("market: expected loopback Anvil HTTP endpoint")
	}
	return &rpcClient{url: endpoint, http: &http.Client{
		Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *rpcClient) call(ctx context.Context, dst any, method string, params ...any) error {
	id := c.seq.Add(1)
	if params == nil {
		params = []any{}
	}
	raw, err := json.Marshal(map[string]any{"id": id, "jsonrpc": "2.0", "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("market: %s HTTP %d", method, res.StatusCode)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return err
	}
	var reply struct {
		ID      uint64
		JSONRPC string
		Result  json.RawMessage
		Error   *struct {
			Code int
			Data json.RawMessage
		}
	}
	if len(body) > limit || json.Unmarshal(body, &reply) != nil || reply.ID != id || reply.JSONRPC != "2.0" {
		return fmt.Errorf("market: malformed %s response", method)
	}
	if reply.Error != nil {
		if err := revertError(reply.Error.Data); err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		return fmt.Errorf("market: %s RPC error %d", method, reply.Error.Code)
	}
	if _, raw := dst.(*json.RawMessage); !raw && string(reply.Result) == "null" && method != "eth_getTransactionReceipt" {
		return fmt.Errorf("market: missing %s result", method)
	}
	return json.Unmarshal(reply.Result, dst)
}

func (c *rpcClient) number(ctx context.Context, method string, params ...any) (uint64, error) {
	var s string
	if err := c.call(ctx, &s, method, params...); err != nil {
		return 0, err
	}
	if !strings.HasPrefix(s, "0x") {
		return 0, errors.New("market: invalid RPC quantity")
	}
	return strconv.ParseUint(s[2:], 16, 64)
}

func (c *rpcClient) checkChain(ctx context.Context) error {
	id, err := c.number(ctx, "eth_chainId")
	if err != nil {
		return err
	}
	if id != escrow.LocalAnvilChainID {
		return fmt.Errorf("market: unexpected chain %d", id)
	}
	return nil
}

func hexData(b []byte) string { return "0x" + hex.EncodeToString(b) }

func word(v uint64) (w [32]byte) { binary.BigEndian.PutUint64(w[24:], v); return }

func abiCall(signature string, args ...[32]byte) []byte {
	h := escrow.Keccak256([]byte(signature))
	data := make([]byte, 4, 4+32*len(args))
	copy(data, h[:4])
	for _, a := range args {
		data = append(data, a[:]...)
	}
	return data
}

func (c *rpcClient) read(ctx context.Context, addr escrow.EVMAddress, block string, data []byte, words int) ([]byte, error) {
	var result string
	if err := c.call(ctx, &result, "eth_call", map[string]string{"to": addr.Hex(), "data": hexData(data)}, block); err != nil {
		return nil, err
	}
	if len(result) != 2+64*words || !strings.HasPrefix(result, "0x") {
		return nil, errors.New("market: unexpected ABI result length")
	}
	return hex.DecodeString(result[2:])
}

// No retry after a possibly successful broadcast. Return its local hash so
// callers can reconcile without blindly spending the next account nonce.
func (c *rpcClient) send(ctx context.Context, k *escrow.EVMKey, to *escrow.EVMAddress, data []byte) (*escrow.EVMTxReceipt, error) {
	if k == nil || k.Address().IsZero() {
		return nil, errors.New("market: missing signer")
	}
	v, _ := c.queues.LoadOrStore(k.Address(), make(chan struct{}, 1))
	q := v.(chan struct{})
	select {
	case q <- struct{}{}:
		defer func() { <-q }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := c.checkChain(ctx); err != nil {
		return nil, err
	}
	obj := map[string]string{"from": k.AddressHex(), "data": hexData(data)}
	if to != nil {
		obj["to"] = to.Hex()
	}
	gas, err := c.number(ctx, "eth_estimateGas", obj)
	if err != nil {
		return nil, err
	}
	if gas == 0 || gas > 15_000_000 {
		return nil, errors.New("market: invalid gas estimate")
	}
	price, err := c.number(ctx, "eth_gasPrice")
	if err != nil {
		return nil, err
	}
	nonce, err := c.number(ctx, "eth_getTransactionCount", k.AddressHex(), "pending")
	if err != nil {
		return nil, err
	}
	tx, err := k.SignLegacyTx(new(big.Int).SetUint64(escrow.LocalAnvilChainID), nonce,
		new(big.Int).SetUint64(max(price, 1)), gas+gas/4+25000, to, nil, data)
	if err != nil {
		return nil, err
	}
	digest := escrow.Keccak256(tx)
	hash := hexData(digest[:])
	var got string
	if err = c.call(ctx, &got, "eth_sendRawTransaction", hexData(tx)); err != nil {
		return nil, fmt.Errorf("market: broadcast %s: %w", hash, err)
	}
	if got != hash {
		return nil, fmt.Errorf("market: broadcast hash mismatch for %s", hash)
	}
	receipt, err := c.wait(ctx, hash)
	if err != nil {
		return nil, fmt.Errorf("market: tx %s: %w", hash, err)
	}
	return receipt, nil
}

func (c *rpcClient) wait(ctx context.Context, hash string) (*escrow.EVMTxReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		var receipt *escrow.EVMTxReceipt
		if err := c.call(ctx, &receipt, "eth_getTransactionReceipt", hash); err != nil {
			return nil, err
		}
		if receipt != nil {
			if receipt.TransactionHash == hash && receipt.Status == "0x0" {
				return nil, ErrTxReverted
			}
			if receipt.TransactionHash != hash || receipt.Status != "0x1" || len(receipt.BlockHash) != 66 {
				return nil, errors.New("invalid receipt")
			}
			var block struct{ Hash string }
			if err := c.call(ctx, &block, "eth_getBlockByNumber", receipt.BlockNumber, false); err != nil {
				return nil, err
			}
			if block.Hash != receipt.BlockHash {
				return nil, errors.New("receipt outside canonical chain")
			}
			return receipt, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
