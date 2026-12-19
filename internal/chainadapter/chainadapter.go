// Package chainadapter is the business layer's only door to the chain.
//
// Business code (chainclient, settlement tooling) submits typed requests to a
// ChainAdapter and never builds HTTP/RPC calls itself. The local adapter in this
// package is backed by cmd/chaind's simulated ledger; a future Base or
// Arbitrum adapter can implement the same interface without touching the
// business layer.
//
// Submission and confirmation are separate: every submit returns a transaction
// id immediately with status PENDING, a background worker performs the HTTP
// call, and the caller polls GetTransactionStatus or uses WaitForTransaction.
// Failed, timed-out and rejected submissions are retained as terminal
// transaction records. The chain adapter never blocks the data plane.
//
// This package does not implement or contact a real Base RPC. It is a local
// HTTP adapter over the single-process simulated ledger.
package chainadapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"dvpn-sim/internal/chainstore"
)

// TxStatus is the lifecycle state of one adapter transaction. The local chain
// confirms synchronously, but the adapter still exposes PENDING so business
// code is written against submit/confirm separation rather than a blocking
// call.
type TxStatus string

const (
	TxPending   TxStatus = "PENDING"
	TxConfirmed TxStatus = "CONFIRMED"
	TxFailed    TxStatus = "FAILED"
	TxTimeout   TxStatus = "TIMEOUT"
)

// Transaction is the adapter's record of a submitted operation. Error is empty
// for a confirmed transaction.
type Transaction struct {
	ID          string   `json:"tx_id"`
	Kind        string   `json:"kind"`
	Status      TxStatus `json:"status"`
	Error       string   `json:"error,omitempty"`
	SubmittedAt int64    `json:"submitted_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

// Terminal reports whether the transaction can no longer change.
func (t Transaction) Terminal() bool {
	return t.Status == TxConfirmed || t.Status == TxFailed || t.Status == TxTimeout
}

// NodeRegistration wraps the signed chain registration request.
type NodeRegistration struct {
	Register chainstore.RegisterRequest `json:"register"`
}

// StakeUpdate wraps the signed stake update request.
type StakeUpdate struct {
	Stake chainstore.StakeRequest `json:"stake"`
}

// GrantRegistration wraps the client-signed pre-session grant.
type GrantRegistration struct {
	Grant chainstore.GrantRequest `json:"grant"`
}

// SettlementSubmission wraps the signed settlement request.
type SettlementSubmission struct {
	Settlement chainstore.SettleRequest `json:"settlement"`
}

// SettlementKey identifies one settlement in the idempotency namespace
// (client, session, node, epoch, direction, link). Client and Link are optional
// only for backward-compatible lookups when the remaining key matches at most
// one record; ambiguous lookups fail closed.
type SettlementKey struct {
	Client    string `json:"client,omitempty"`
	Session   string `json:"session"`
	Node      string `json:"node"`
	Epoch     int64  `json:"epoch"`
	Direction string `json:"direction"`
	Link      string `json:"link,omitempty"`
}

// SettlementStatus is the result of a chain lookup. NOT_FOUND is not an error:
// the transaction may still be pending.
type SettlementStatus struct {
	Key        SettlementKey          `json:"key"`
	Status     string                 `json:"status"`
	Settlement *chainstore.Settlement `json:"settlement,omitempty"`
}

// ChainAdapter is the chain boundary. Business code depends only on this
// interface. The five required operations are registration, stake update,
// settlement submission, settlement lookup and transaction status; GetState is
// an optional read extension used by the CLI.
type ChainAdapter interface {
	RegisterNode(ctx context.Context, req NodeRegistration) (Transaction, error)
	UpdateStake(ctx context.Context, req StakeUpdate) (Transaction, error)
	RegisterGrant(ctx context.Context, req GrantRegistration) (Transaction, error)
	SubmitSettlement(ctx context.Context, req SettlementSubmission) (Transaction, error)
	GetSettlementStatus(ctx context.Context, key SettlementKey) (SettlementStatus, error)
	GetTransactionStatus(ctx context.Context, txID string) (Transaction, error)
	WaitForTransaction(ctx context.Context, txID string) (Transaction, error)
	GetState(ctx context.Context) (chainstore.State, error)
}

var (
	// ErrUnknownTransaction means the adapter has no record of the tx id.
	ErrUnknownTransaction = errors.New("chainadapter: unknown transaction")
	// ErrChainRejected wraps a chain-side rejection or a transport failure.
	ErrChainRejected = errors.New("chainadapter: chain rejected transaction")
)

// LocalOptions configures LocalHTTPAdapter.
type LocalOptions struct {
	BaseURL string
	// Timeout bounds one HTTP request (default 5s).
	Timeout time.Duration
	// PollInterval is WaitForTransaction's poll period (default 10ms).
	PollInterval time.Duration
	// HTTPClient overrides the default client. When set, Timeout is still used
	// as the per-request context deadline.
	HTTPClient *http.Client
}

// LocalHTTPAdapter is the local HTTP ChainAdapter backed by chaind.
type LocalHTTPAdapter struct {
	baseURL      string
	client       *http.Client
	timeout      time.Duration
	pollInterval time.Duration

	mu  sync.Mutex
	txs map[string]Transaction
}

// Compile-time proof that the local adapter satisfies the business boundary.
var _ ChainAdapter = (*LocalHTTPAdapter)(nil)

// NewLocalHTTPAdapter returns an adapter with default timing.
func NewLocalHTTPAdapter(baseURL string) *LocalHTTPAdapter {
	return NewLocalAdapter(LocalOptions{BaseURL: baseURL})
}

// NewLocalAdapter returns an adapter with explicit options.
func NewLocalAdapter(opts LocalOptions) *LocalHTTPAdapter {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 10 * time.Millisecond
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	return &LocalHTTPAdapter{
		baseURL:      opts.BaseURL,
		client:       client,
		timeout:      timeout,
		pollInterval: poll,
		txs:          map[string]Transaction{},
	}
}

func (a *LocalHTTPAdapter) newTx(kind string, payload any) Transaction {
	now := time.Now().UnixNano()
	sum := sha256.Sum256([]byte(fmt.Sprintf("dvpn-chainadapter-v1|%s|%d|%v", kind, now, payload)))
	id := hex.EncodeToString(sum[:])
	tx := Transaction{
		ID:          id,
		Kind:        kind,
		Status:      TxPending,
		SubmittedAt: now,
		UpdatedAt:   now,
	}
	a.mu.Lock()
	a.txs[id] = tx
	a.mu.Unlock()
	return tx
}

func (a *LocalHTTPAdapter) finish(txID string, status TxStatus, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	tx, ok := a.txs[txID]
	if !ok {
		return
	}
	tx.Status = status
	tx.UpdatedAt = time.Now().UnixNano()
	if err != nil {
		tx.Error = err.Error()
	}
	a.txs[txID] = tx
}

// RegisterNode submits a registration and returns immediately.
func (a *LocalHTTPAdapter) RegisterNode(ctx context.Context, req NodeRegistration) (Transaction, error) {
	if req.Register.Node == "" {
		return Transaction{}, fmt.Errorf("%w: registration has no node", ErrChainRejected)
	}
	tx := a.newTx("REGISTER", req)
	go func() {
		err := a.post(context.Background(), "/register", req.Register, nil)
		a.finish(tx.ID, classify(err), err)
	}()
	return tx, nil
}

// UpdateStake submits a stake update and returns immediately.
func (a *LocalHTTPAdapter) UpdateStake(ctx context.Context, req StakeUpdate) (Transaction, error) {
	if req.Stake.Node == "" {
		return Transaction{}, fmt.Errorf("%w: stake update has no node", ErrChainRejected)
	}
	tx := a.newTx("STAKE", req)
	go func() {
		err := a.post(context.Background(), "/stake", req.Stake, nil)
		a.finish(tx.ID, classify(err), err)
	}()
	return tx, nil
}

// RegisterGrant submits a client-signed pre-session grant. It is a chain write
// so a later permissionless node settlement can reference a registered cap.
func (a *LocalHTTPAdapter) RegisterGrant(ctx context.Context, req GrantRegistration) (Transaction, error) {
	if req.Grant.Grant.Session == "" || req.Grant.Grant.Node == "" {
		return Transaction{}, fmt.Errorf("%w: grant has no session/node", ErrChainRejected)
	}
	tx := a.newTx("GRANT", req)
	go func() {
		err := a.post(context.Background(), "/grant", req.Grant, nil)
		a.finish(tx.ID, classify(err), err)
	}()
	return tx, nil
}

// SubmitSettlement submits a settlement and returns immediately with a PENDING
// tx id. A duplicate submission is not hidden: chaind rejects it as a duplicate
// (session, node, epoch, direction) or a reused audit report.
func (a *LocalHTTPAdapter) SubmitSettlement(ctx context.Context, req SettlementSubmission) (Transaction, error) {
	if req.Settlement.Session == "" || req.Settlement.Node == "" {
		return Transaction{}, fmt.Errorf("%w: settlement has no session/node", ErrChainRejected)
	}
	tx := a.newTx("SETTLE", req)
	go func() {
		err := a.post(context.Background(), "/settle", req.Settlement, nil)
		a.finish(tx.ID, classify(err), err)
	}()
	return tx, nil
}

func classify(err error) TxStatus {
	if err == nil {
		return TxConfirmed
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return TxTimeout
	}
	return TxFailed
}

// GetTransactionStatus returns the current local record.
func (a *LocalHTTPAdapter) GetTransactionStatus(ctx context.Context, txID string) (Transaction, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	tx, ok := a.txs[txID]
	if !ok {
		return Transaction{}, fmt.Errorf("%w: %s", ErrUnknownTransaction, txID)
	}
	return tx, nil
}

// WaitForTransaction polls until the transaction reaches a terminal state or
// ctx expires. A rejected/timeout transaction returns a terminal Transaction
// plus ErrChainRejected; a context expiry returns the pending Transaction plus
// a timeout error.
func (a *LocalHTTPAdapter) WaitForTransaction(ctx context.Context, txID string) (Transaction, error) {
	t := time.NewTicker(a.pollInterval)
	defer t.Stop()
	for {
		tx, err := a.GetTransactionStatus(ctx, txID)
		if err != nil {
			return tx, err
		}
		if tx.Terminal() {
			if tx.Status == TxConfirmed {
				return tx, nil
			}
			return tx, fmt.Errorf("%w: status=%s: %s", ErrChainRejected, tx.Status, tx.Error)
		}
		select {
		case <-ctx.Done():
			return tx, ctx.Err()
		case <-t.C:
		}
	}
}

// GetSettlementStatus asks chaind whether the settlement exists. A missing
// record is reported as NOT_FOUND, not as a transport error.
func (a *LocalHTTPAdapter) GetSettlementStatus(ctx context.Context, key SettlementKey) (SettlementStatus, error) {
	q := url.Values{}
	if key.Client != "" {
		q.Set("client", key.Client)
	}
	if key.Link != "" {
		q.Set("link", key.Link)
	}
	q.Set("session", key.Session)
	q.Set("node", key.Node)
	q.Set("epoch", strconv.FormatInt(key.Epoch, 10))
	q.Set("direction", key.Direction)
	var resp struct {
		Found      bool                   `json:"found"`
		Status     string                 `json:"status"`
		Settlement *chainstore.Settlement `json:"settlement"`
	}
	if err := a.get(ctx, "/settlement?"+q.Encode(), &resp); err != nil {
		return SettlementStatus{Key: key}, err
	}
	return SettlementStatus{Key: key, Status: resp.Status, Settlement: resp.Settlement}, nil
}

// GetState fetches the public ledger snapshot. It is an optional extension used
// by chainclient's state command so business code has no direct HTTP path.
func (a *LocalHTTPAdapter) GetState(ctx context.Context) (chainstore.State, error) {
	var state chainstore.State
	if err := a.get(ctx, "/state", &state); err != nil {
		return state, err
	}
	return state, nil
}

func (a *LocalHTTPAdapter) post(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("chainadapter: encode %s: %w", path, err)
	}
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return a.do(req, out)
}

func (a *LocalHTTPAdapter) get(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.baseURL+path, nil)
	if err != nil {
		return err
	}
	return a.do(req, out)
}

func (a *LocalHTTPAdapter) do(req *http.Request, out any) error {
	resp, err := a.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("%w: %s: %v", context.DeadlineExceeded, req.URL.Path, err)
		}
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%w: %s: %s", ErrChainRejected, resp.Status, bytes.TrimSpace(b))
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("chainadapter: decode %s: %w", req.URL.Path, err)
		}
	}
	return nil
}
