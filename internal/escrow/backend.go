package escrow

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

var (
	// ErrDisputeUnsupportedOnEVM is explicitly returned by EVMTreasuryBackend
	// because v1 DVPNVoucherTreasury.sol intentionally omits on-chain disputes.
	ErrDisputeUnsupportedOnEVM = errors.New("escrow/evm: on-chain disputes are unsupported in v1 treasury (receipt-only settlement; expired locked funds refund to client after grace)")

	// ErrSingleMintUnsupportedOnEVM is returned if legacy single-voucher VVA-debited
	// MintBlindVoucher is called against EVMTreasuryBackend, where buyers purchase
	// voucher batches directly from their own EVM address (buyVoucherBatch) and
	// claim blind signatures via MintBatchItem.
	ErrSingleMintUnsupportedOnEVM = errors.New("escrow/evm: single-voucher VVA debit is unsupported; buyer must call buyVoucherBatch on-chain and request MintBatchItem")
)

// TreasuryBackend abstracts the custody ledger backing a Scheme A VVA / Escrow
// service so the same HTTP/VVA boundary can run against either:
//   - LocalTreasuryBackend (the existing Go JSON-persisted ledger, default)
//   - EVMTreasuryBackend   (DVPNVoucherTreasury.sol over Anvil / Base Sepolia JSON-RPC)
type TreasuryBackend interface {
	IsEVMBackend() bool
	EscrowPub() ed25519.PublicKey
	SetPaused(paused bool) error
	RegisterKeySet(ks *blindvoucher.IssuerKeySet) error
	RotateKeySet(oldKeyID string, newKS *blindvoucher.IssuerKeySet) error
	RevokeKeySet(keyID string) error
	PublicKeySets() []*blindvoucher.PublicKeySet

	Deposit(account string, amount uint64) (uint64, error)
	DepositWithRequestID(ctx context.Context, requestID, account string, amount uint64) (uint64, error)
	// AccountBalance is retained for legacy local callers; on error-sensitive
	// paths (especially EVM), ALWAYS use AccountBalanceChecked.
	AccountBalance(account string) uint64
	AccountBalanceChecked(ctx context.Context, account string) (uint64, error)
	// RelayBalance is retained for legacy local callers; on error-sensitive
	// paths (especially EVM), ALWAYS use RelayBalanceChecked.
	RelayBalance(relayPub ed25519.PublicKey) uint64
	RelayBalanceChecked(ctx context.Context, relayPub ed25519.PublicKey) (uint64, error)

	// Local single-voucher debit+sign (supported on LocalTreasuryBackend).
	MintBlindVoucher(account, keyID string, blindedMsg []byte, now time.Time) ([]byte, error)

	// Batch-commitment verified blind signing (supported on EVMTreasuryBackend).
	MintBatchItem(ctx context.Context, buyerAccount, batchID string, leafHashes [][]byte, index uint32, blindedMsg []byte) ([]byte, error)

	RedeemVoucherForGrant(voucher *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization, circID string, now time.Time) (*onionmeter.LinkGrant, error)
	RecoverGrantByVoucher(voucher *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization) (*onionmeter.LinkGrant, bool, error)
	SettleReceipt(r *onionmeter.LinkReceipt, now time.Time) (*onionmeter.SettlementResult, error)

	RecordDispute(grantHash, status, reason string, halfReceipt *onionmeter.LinkReceipt, claimedUnconfirmedBytes uint64, now time.Time) (*onionmeter.DisputeRecord, error)
	ResolveDispute(grantHash string, payRelayAmount uint64) error

	ClaimGrantRefund(grantHash string, refundAuth *blindvoucher.RefundAuthorization, now time.Time) (*RefundResult, error)
	RefundUnusedVoucher(voucher *blindvoucher.BlindVoucher, refundAuth *blindvoucher.RefundAuthorization, now time.Time) (*RefundResult, error)

	AuditConservation() ConservationReport
	PublicOfferings() PublicOfferingsResponse
	Status() StatusResponse
}

type localDepositRecord struct {
	account string
	amount  uint64
	balance uint64
}

// LocalTreasuryBackend adapts the existing *Service (local JSON persistence)
// to TreasuryBackend with zero behavioral change to existing Scheme A flows.
type LocalTreasuryBackend struct {
	Svc     *Service
	idempMu sync.Mutex
	idemp   map[string]localDepositRecord
}

// NewLocalTreasuryBackend wraps svc as a TreasuryBackend.
func NewLocalTreasuryBackend(svc *Service) *LocalTreasuryBackend {
	return &LocalTreasuryBackend{
		Svc:   svc,
		idemp: make(map[string]localDepositRecord),
	}
}

func (l *LocalTreasuryBackend) IsEVMBackend() bool           { return false }
func (l *LocalTreasuryBackend) EscrowPub() ed25519.PublicKey { return l.Svc.EscrowPub() }
func (l *LocalTreasuryBackend) SetPaused(paused bool) error  { return l.Svc.SetPaused(paused) }
func (l *LocalTreasuryBackend) RegisterKeySet(ks *blindvoucher.IssuerKeySet) error {
	return l.Svc.RegisterKeySet(ks)
}
func (l *LocalTreasuryBackend) RotateKeySet(oldKeyID string, newKS *blindvoucher.IssuerKeySet) error {
	return l.Svc.RotateKeySet(oldKeyID, newKS)
}
func (l *LocalTreasuryBackend) RevokeKeySet(keyID string) error { return l.Svc.RevokeKeySet(keyID) }
func (l *LocalTreasuryBackend) PublicKeySets() []*blindvoucher.PublicKeySet {
	return l.Svc.PublicKeySets()
}
func (l *LocalTreasuryBackend) Deposit(account string, amount uint64) (uint64, error) {
	return l.Svc.Deposit(account, amount)
}
func (l *LocalTreasuryBackend) DepositWithRequestID(_ context.Context, requestID, account string, amount uint64) (uint64, error) {
	reqID := strings.TrimSpace(requestID)
	if reqID == "" {
		return l.Svc.Deposit(account, amount)
	}
	acct := strings.TrimSpace(account)
	l.idempMu.Lock()
	defer l.idempMu.Unlock()
	if l.idemp == nil {
		l.idemp = make(map[string]localDepositRecord)
	}
	if prev, ok := l.idemp[reqID]; ok {
		if prev.account != acct || prev.amount != amount {
			return 0, fmt.Errorf("%w: request_id=%s", ErrIdempotencyConflict, reqID)
		}
		return prev.balance, nil
	}
	bal, err := l.Svc.Deposit(acct, amount)
	if err != nil {
		return 0, err
	}
	l.idemp[reqID] = localDepositRecord{account: acct, amount: amount, balance: bal}
	return bal, nil
}
func (l *LocalTreasuryBackend) AccountBalance(account string) uint64 {
	return l.Svc.AccountBalance(account)
}
func (l *LocalTreasuryBackend) AccountBalanceChecked(_ context.Context, account string) (uint64, error) {
	return l.Svc.AccountBalance(account), nil
}
func (l *LocalTreasuryBackend) RelayBalance(relayPub ed25519.PublicKey) uint64 {
	return l.Svc.RelayBalance(relayPub)
}
func (l *LocalTreasuryBackend) RelayBalanceChecked(_ context.Context, relayPub ed25519.PublicKey) (uint64, error) {
	return l.Svc.RelayBalance(relayPub), nil
}
func (l *LocalTreasuryBackend) MintBlindVoucher(account, keyID string, blindedMsg []byte, now time.Time) ([]byte, error) {
	return l.Svc.MintBlindVoucher(account, keyID, blindedMsg, now)
}
func (l *LocalTreasuryBackend) MintBatchItem(_ context.Context, _, _ string, _ [][]byte, _ uint32, _ []byte) ([]byte, error) {
	return nil, errors.New("escrow/local: batch commitment minting is only available on EVM backend; use MintBlindVoucher")
}
func (l *LocalTreasuryBackend) RedeemVoucherForGrant(v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization, circID string, now time.Time) (*onionmeter.LinkGrant, error) {
	return l.Svc.RedeemVoucherForGrant(v, auth, circID, now)
}
func (l *LocalTreasuryBackend) RecoverGrantByVoucher(v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization) (*onionmeter.LinkGrant, bool, error) {
	return l.Svc.RecoverGrantByVoucher(v, auth)
}
func (l *LocalTreasuryBackend) SettleReceipt(r *onionmeter.LinkReceipt, now time.Time) (*onionmeter.SettlementResult, error) {
	return l.Svc.SettleReceipt(r, now)
}
func (l *LocalTreasuryBackend) RecordDispute(grantHash, status, reason string, halfReceipt *onionmeter.LinkReceipt, claimedUnconfirmedBytes uint64, now time.Time) (*onionmeter.DisputeRecord, error) {
	return l.Svc.RecordDispute(grantHash, status, reason, halfReceipt, claimedUnconfirmedBytes, now)
}
func (l *LocalTreasuryBackend) ResolveDispute(grantHash string, payRelayAmount uint64) error {
	return l.Svc.ResolveDispute(grantHash, payRelayAmount)
}
func (l *LocalTreasuryBackend) ClaimGrantRefund(grantHash string, refundAuth *blindvoucher.RefundAuthorization, now time.Time) (*RefundResult, error) {
	return l.Svc.ClaimGrantRefund(grantHash, refundAuth, now)
}
func (l *LocalTreasuryBackend) RefundUnusedVoucher(v *blindvoucher.BlindVoucher, refundAuth *blindvoucher.RefundAuthorization, now time.Time) (*RefundResult, error) {
	return l.Svc.RefundUnusedVoucher(v, refundAuth, now)
}
func (l *LocalTreasuryBackend) AuditConservation() ConservationReport {
	return l.Svc.AuditConservation()
}
func (l *LocalTreasuryBackend) PublicOfferings() PublicOfferingsResponse {
	return l.Svc.PublicOfferings()
}
func (l *LocalTreasuryBackend) Status() StatusResponse {
	return l.Svc.Status()
}
