package escrow

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

const (
	// StateVersion identifies the persistent Escrow JSON state schema.
	StateVersion = 1

	// CustodyScope explicitly documents the trust and deployment boundary of
	// this Scheme A Escrow prototype (local persisted service, not yet an
	// on-chain decentralized smart contract).
	CustodyScope = "local-escrow-prototype (contract-ready custody & conservation invariants; not yet on-chain consensus or mainnet funds)"
)

var (
	ErrPaused               = errors.New("escrow: service is paused")
	ErrInsufficientBalance  = errors.New("escrow: insufficient account balance")
	ErrInsufficientReserve  = errors.New("escrow: insufficient issuer reserve")
	ErrNullifierAlreadyUsed = errors.New("escrow: blind voucher nullifier already spent")
	ErrKeySetNotFound       = errors.New("escrow: issuer keyset not found")
	ErrGrantNotFound        = errors.New("escrow: funded grant not found")
	ErrRefundTooEarly       = errors.New("escrow: grant refund cannot be claimed before expiry + settlement grace")
	ErrAlreadyRefunded      = errors.New("escrow: grant already refunded")
	ErrActiveDispute        = errors.New("escrow: grant has an unresolved dispute holding funds")
	ErrNoActiveDispute      = errors.New("escrow: grant has no active dispute")
	ErrOverflow             = errors.New("escrow: uint64 arithmetic overflow")
	ErrConservationMismatch = errors.New("escrow: conservation invariant violated")
)

// KeySetRecord tracks an Issuer RSA keyset plus its Escrow-backed reserve.
type KeySetRecord struct {
	KeySet         *blindvoucher.IssuerKeySet `json:"key_set"`
	IssuedCount    uint64                     `json:"issued_count"`
	RedeemedCount  uint64                     `json:"redeemed_count"`
	RefundedCount  uint64                     `json:"refunded_count"`
	ReserveBalance uint64                     `json:"reserve_balance"`
}

// SpentNullifierRecord prevents double-spending a blind voucher across Grants
// and unused-voucher refunds.
type SpentNullifierRecord struct {
	Nullifier  string `json:"nullifier"`
	KeyID      string `json:"key_id"`
	Usage      string `json:"usage"` // "GRANT" or "REFUND"
	TargetHash string `json:"target_hash"`
	SpentAt    int64  `json:"spent_at"`
}

// FundedGrantRecord holds Escrow custody state for one Escrow-backed LinkGrant.
type FundedGrantRecord struct {
	Grant            *onionmeter.LinkGrant     `json:"grant"`
	KeyID            string                    `json:"key_id"`
	VoucherNullifier string                    `json:"voucher_nullifier"`
	RedeemPub        []byte                    `json:"redeem_pub"`
	RedeemAuthDigest string                    `json:"redeem_auth_digest,omitempty"`
	FundedAmount     uint64                    `json:"funded_amount"`
	LockedBalance    uint64                    `json:"locked_balance"`
	PaidBytes        uint64                    `json:"paid_bytes"`
	PaidPackets      uint64                    `json:"paid_packets"`
	PaidAmount       uint64                    `json:"paid_amount"`
	LastSeq          uint64                    `json:"last_seq"`
	LastDigest       string                    `json:"last_digest,omitempty"`
	Dispute          *onionmeter.DisputeRecord `json:"dispute,omitempty"`
	Refunded         bool                      `json:"refunded,omitempty"`
	RefundedAmount   uint64                    `json:"refunded_amount,omitempty"`
	RefundedTo       string                    `json:"refunded_to,omitempty"`
}

// ConservationReport summarizes the Escrow balance-sheet audit.
type ConservationReport struct {
	Staked            uint64 `json:"staked,omitempty"`
	Scope             string `json:"scope"`
	Paused            bool   `json:"paused"`
	TotalDeposited    uint64 `json:"total_deposited"`
	AccountsTotal     uint64 `json:"accounts_total"`
	IssuerReserve     uint64 `json:"issuer_reserve"`
	PeakGrantLocked   uint64 `json:"peak_grant_locked,omitempty"`
	GrantLockedTotal  uint64 `json:"grant_locked_total"`
	RelayBalanceTotal uint64 `json:"relay_balance_total"`
	SumCheck          uint64 `json:"sum_check"`
	Conserved         bool   `json:"conserved"`
	Overflow          bool   `json:"overflow,omitempty"`
	AuditError        string `json:"audit_error,omitempty"`
	SpentNullifiers   int    `json:"spent_nullifiers"`
	FundedGrants      int    `json:"funded_grants"`
	ActiveDisputes    int    `json:"active_disputes"`
}

// PublicOfferingsResponse is the safe unauthenticated view exposed on
// GET /v1/offerings and unauthenticated GET /status (never leaks account or
// relay balance tables).
type PublicOfferingsResponse struct {
	Scope           string                       `json:"scope"`
	Paused          bool                         `json:"paused"`
	EscrowPub       []byte                       `json:"escrow_pub"`
	SettlementGrace int64                        `json:"settlement_grace_sec"`
	KeySets         []*blindvoucher.PublicKeySet `json:"key_sets"`
	Conservation    ConservationReport           `json:"conservation"`
	TotalPaidBytes  uint64                       `json:"total_paid_bytes"`
	TotalPaidAmount uint64                       `json:"total_paid_amount"`
}

// StatusResponse is the public non-secret status view exposed over HTTP.
type StatusResponse struct {
	Scope           string                       `json:"scope"`
	Paused          bool                         `json:"paused"`
	EscrowPub       []byte                       `json:"escrow_pub"`
	SettlementGrace int64                        `json:"settlement_grace_sec"`
	KeySets         []*blindvoucher.PublicKeySet `json:"key_sets"`
	Conservation    ConservationReport           `json:"conservation"`
	RelayBalances   map[string]uint64            `json:"relay_balances,omitempty"`
	AccountBalances map[string]uint64            `json:"account_balances,omitempty"`
	TotalPaidBytes  uint64                       `json:"total_paid_bytes"`
	TotalPaidAmount uint64                       `json:"total_paid_amount"`
}

// RefundResult reports a completed Grant or unused-voucher refund.
type RefundResult struct {
	TargetHash  string `json:"target_hash"`
	DestAccount string `json:"dest_account"`
	Amount      uint64 `json:"amount"`
	Kind        string `json:"kind"` // "GRANT_UNUSED" or "UNUSED_VOUCHER"
}

type persistedState struct {
	// Local purchase retries reuse exactly the same blinded message. Persist
	// only a fingerprint with the debit, never a voucher or redemption ID.
	Minted             map[string]bool                  `json:"minted_fingerprints,omitempty"`
	Version            int                              `json:"version"`
	Paused             bool                             `json:"paused"`
	EscrowPriv         []byte                           `json:"escrow_priv,omitempty"`
	EscrowPub          []byte                           `json:"escrow_pub"`
	SettlementGraceSec int64                            `json:"settlement_grace_sec"`
	TotalDeposited     uint64                           `json:"total_deposited"`
	Accounts           map[string]uint64                `json:"accounts"`
	KeySets            map[string]*KeySetRecord         `json:"key_sets"`
	SpentNullifiers    map[string]*SpentNullifierRecord `json:"spent_nullifiers"`
	Grants             map[string]*FundedGrantRecord    `json:"grants"`
	RelayBalances      map[string]uint64                `json:"relay_balances"`
}

// ServiceOptions configures Service persistence and private-key custody.
type ServiceOptions struct {
	StatePath       string
	SettlementGrace time.Duration
	KeyStore        KeyStore // external KeyStore keeps private keys OUT of state JSON (required in prod)
}

// Service implements Scheme A Escrow custody + Blind Voucher Issuance +
// Anonymous Voucher-to-Grant Redemption + Grant-Backed Delta Settlement +
// Dispute Hold/Resolution + Post-Expiry Refunds with atomic disk persistence.
type Service struct {
	peakGrantLocked uint64 // process-local observation, never an input to balances
	mu              sync.Mutex
	statePath       string
	keyStore        KeyStore
	escrowPriv      ed25519.PrivateKey // held in memory; omitted from state JSON when keyStore != nil
	st              persistedState
	rsaCache        map[string]*rsa.PrivateKey // KeyID -> precomputed RSA private key
}

// OpenService loads an existing persisted Escrow state from statePath (dev
// inline-key convenience wrapper around OpenServiceWithOptions).
func OpenService(statePath string, settlementGrace time.Duration) (*Service, error) {
	return OpenServiceWithOptions(ServiceOptions{
		StatePath:       statePath,
		SettlementGrace: settlementGrace,
	})
}

// OpenServiceWithOptions initializes a VVA/Escrow Service with optional
// external KeyStore separation so production deployments never store private
// keys inside the plaintext state JSON file.
func OpenServiceWithOptions(opts ServiceOptions) (*Service, error) {
	settlementGrace := opts.SettlementGrace
	if settlementGrace <= 0 {
		settlementGrace = onionmeter.DefaultSettlementGrace
	}
	svc := &Service{
		statePath: opts.StatePath,
		keyStore:  opts.KeyStore,
		rsaCache:  make(map[string]*rsa.PrivateKey),
	}
	if opts.StatePath != "" {
		raw, err := os.ReadFile(opts.StatePath)
		if err == nil {
			var st persistedState
			if err := json.Unmarshal(raw, &st); err != nil {
				return nil, fmt.Errorf("escrow: decode state %s: %w", opts.StatePath, err)
			}
			if st.Version != StateVersion {
				return nil, fmt.Errorf("escrow: unsupported state version %d", st.Version)
			}
			if st.Accounts == nil {
				st.Accounts = make(map[string]uint64)
			}
			if st.KeySets == nil {
				st.KeySets = make(map[string]*KeySetRecord)
			}
			if st.SpentNullifiers == nil {
				st.SpentNullifiers = make(map[string]*SpentNullifierRecord)
			}
			if st.Grants == nil {
				st.Grants = make(map[string]*FundedGrantRecord)
			}
			if st.RelayBalances == nil {
				st.RelayBalances = make(map[string]uint64)
			}
			if opts.KeyStore != nil {
				pub, priv, kerr := opts.KeyStore.LoadOrCreateEscrowKey()
				if kerr != nil {
					return nil, kerr
				}
				if len(st.EscrowPub) == ed25519.PublicKeySize && !bytes.Equal(st.EscrowPub, pub) {
					return nil, errors.New("escrow: external key store escrow pubkey does not match persisted state")
				}
				st.EscrowPub = append([]byte(nil), pub...)
				st.EscrowPriv = nil
				svc.escrowPriv = priv
			} else {
				if len(st.EscrowPriv) != ed25519.PrivateKeySize || len(st.EscrowPub) != ed25519.PublicKeySize {
					return nil, errors.New("escrow: corrupt persisted escrow signing key")
				}
				svc.escrowPriv = ed25519.PrivateKey(append([]byte(nil), st.EscrowPriv...))
			}
			for kid, rec := range st.KeySets {
				if rec.KeySet == nil {
					return nil, fmt.Errorf("escrow: nil keyset %s", kid)
				}
				privDER := rec.KeySet.PrivDER
				if opts.KeyStore != nil {
					if loaded, lerr := opts.KeyStore.LoadIssuerKey(kid); lerr == nil && len(loaded) > 0 {
						privDER = loaded
					} else if len(privDER) > 0 {
						if serr := opts.KeyStore.SaveIssuerKey(kid, privDER); serr != nil {
							return nil, serr
						}
					}
					rec.KeySet.PrivDER = nil
				}
				tmpKS := &blindvoucher.IssuerKeySet{Public: rec.KeySet.Public, PrivDER: privDER}
				priv, err := tmpKS.ParseRSAPrivateKey()
				if err != nil {
					return nil, err
				}
				svc.rsaCache[kid] = priv
			}
			svc.st = st
			rep := svc.AuditConservation()
			if !rep.Conserved {
				return nil, fmt.Errorf("%w: total_deposited=%d sum=%d overflow=%v err=%s",
					ErrConservationMismatch, rep.TotalDeposited, rep.SumCheck, rep.Overflow, rep.AuditError)
			}
			return svc, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey
	var err error
	if opts.KeyStore != nil {
		pub, priv, err = opts.KeyStore.LoadOrCreateEscrowKey()
	} else {
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	svc.escrowPriv = priv
	var inlinePriv []byte
	if opts.KeyStore == nil {
		inlinePriv = append([]byte(nil), priv...)
	}
	svc.st = persistedState{
		Version:            StateVersion,
		EscrowPriv:         inlinePriv,
		EscrowPub:          append([]byte(nil), pub...),
		SettlementGraceSec: int64(settlementGrace.Seconds()),
		Accounts:           make(map[string]uint64),
		KeySets:            make(map[string]*KeySetRecord),
		SpentNullifiers:    make(map[string]*SpentNullifierRecord),
		Grants:             make(map[string]*FundedGrantRecord),
		RelayBalances:      make(map[string]uint64),
	}
	if err := svc.persistLocked(); err != nil {
		return nil, err
	}
	return svc, nil
}

// EscrowPub returns a copy of the Escrow's Ed25519 public key.
func (s *Service) EscrowPub() ed25519.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ed25519.PublicKey(append([]byte(nil), s.st.EscrowPub...))
}

// SetPaused enables or disables emergency pause (halts mint/redeem/settle/refund).
func (s *Service) SetPaused(paused bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.st.Paused
	s.st.Paused = paused
	if err := s.persistLocked(); err != nil {
		s.st.Paused = prev
		return err
	}
	return nil
}

// RegisterKeySet registers a new active fixed-denomination blind voucher keyset.
func (s *Service) RegisterKeySet(ks *blindvoucher.IssuerKeySet) error {
	if ks == nil {
		return blindvoucher.ErrInvalidKeySet
	}
	if err := ks.Public.Validate(); err != nil {
		return err
	}
	priv, err := ks.ParseRSAPrivateKey()
	if err != nil {
		return err
	}
	kid := strings.ToLower(strings.TrimSpace(ks.Public.KeyID))

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.st.KeySets[kid]; exists {
		return fmt.Errorf("escrow: keyset %s already registered", kid)
	}
	var inlinePriv []byte
	if s.keyStore != nil {
		if err := s.keyStore.SaveIssuerKey(kid, ks.PrivDER); err != nil {
			return err
		}
	} else {
		inlinePriv = append([]byte(nil), ks.PrivDER...)
	}
	s.st.KeySets[kid] = &KeySetRecord{
		KeySet: &blindvoucher.IssuerKeySet{
			Public:  *ks.Public.Clone(),
			PrivDER: inlinePriv,
		},
	}
	s.rsaCache[kid] = priv
	if err := s.persistLocked(); err != nil {
		delete(s.st.KeySets, kid)
		delete(s.rsaCache, kid)
		return err
	}
	return nil
}

// RotateKeySet retires oldKeyID from new minting (existing valid vouchers remain
// redeemable until expiry) and registers newKS as ACTIVE.
func (s *Service) RotateKeySet(oldKeyID string, newKS *blindvoucher.IssuerKeySet) error {
	if newKS == nil {
		return blindvoucher.ErrInvalidKeySet
	}
	if err := newKS.Public.Validate(); err != nil {
		return err
	}
	priv, err := newKS.ParseRSAPrivateKey()
	if err != nil {
		return err
	}
	oldID := strings.ToLower(strings.TrimSpace(oldKeyID))
	newID := strings.ToLower(strings.TrimSpace(newKS.Public.KeyID))

	s.mu.Lock()
	defer s.mu.Unlock()
	oldRec, ok := s.st.KeySets[oldID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrKeySetNotFound, oldID)
	}
	if _, exists := s.st.KeySets[newID]; exists {
		return fmt.Errorf("escrow: keyset %s already registered", newID)
	}
	var inlinePriv []byte
	if s.keyStore != nil {
		if err := s.keyStore.SaveIssuerKey(newID, newKS.PrivDER); err != nil {
			return err
		}
	} else {
		inlinePriv = append([]byte(nil), newKS.PrivDER...)
	}
	prevStatus := oldRec.KeySet.Public.Status
	oldRec.KeySet.Public.Status = blindvoucher.KeyStatusRetired
	s.st.KeySets[newID] = &KeySetRecord{
		KeySet: &blindvoucher.IssuerKeySet{
			Public:  *newKS.Public.Clone(),
			PrivDER: inlinePriv,
		},
	}
	s.rsaCache[newID] = priv
	if err := s.persistLocked(); err != nil {
		oldRec.KeySet.Public.Status = prevStatus
		delete(s.st.KeySets, newID)
		delete(s.rsaCache, newID)
		return err
	}
	return nil
}

// RevokeKeySet marks keyID REVOKED (emergency compromise halt: rejects both
// new minting and redemption).
func (s *Service) RevokeKeySet(keyID string) error {
	kid := strings.ToLower(strings.TrimSpace(keyID))
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.st.KeySets[kid]
	if !ok {
		return fmt.Errorf("%w: %s", ErrKeySetNotFound, kid)
	}
	prev := rec.KeySet.Public.Status
	rec.KeySet.Public.Status = blindvoucher.KeyStatusRevoked
	if err := s.persistLocked(); err != nil {
		rec.KeySet.Public.Status = prev
		return err
	}
	return nil
}

// PublicKeySets returns a sorted slice of all registered public IssuerKeySets.
func (s *Service) PublicKeySets() []*blindvoucher.PublicKeySet {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.publicKeySetsLocked()
}

func (s *Service) publicKeySetsLocked() []*blindvoucher.PublicKeySet {
	ids := make([]string, 0, len(s.st.KeySets))
	for k := range s.st.KeySets {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	out := make([]*blindvoucher.PublicKeySet, 0, len(ids))
	for _, k := range ids {
		out = append(out, s.st.KeySets[k].KeySet.Public.Clone())
	}
	return out
}

// Deposit credits account with amount in Escrow custody.
func (s *Service) Deposit(account string, amount uint64) (uint64, error) {
	acct := strings.TrimSpace(account)
	if acct == "" || amount == 0 {
		return 0, errors.New("escrow: account and positive amount are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	newDep, err := safeAddU64(s.st.TotalDeposited, amount)
	if err != nil {
		return 0, err
	}
	newBal, err := safeAddU64(s.st.Accounts[acct], amount)
	if err != nil {
		return 0, err
	}
	prevDep := s.st.TotalDeposited
	prevBal := s.st.Accounts[acct]
	s.st.TotalDeposited = newDep
	s.st.Accounts[acct] = newBal
	if err := s.persistLocked(); err != nil {
		s.st.TotalDeposited = prevDep
		s.st.Accounts[acct] = prevBal
		return 0, err
	}
	return newBal, nil
}

// AccountBalance returns account's current unspent/refunded balance in Escrow.
func (s *Service) AccountBalance(account string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Accounts[strings.TrimSpace(account)]
}

// RelayBalance returns relayPubHex's settled payout balance in Escrow.
func (s *Service) RelayBalance(relayPub ed25519.PublicKey) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.RelayBalances[hex.EncodeToString(relayPub)]
}

// MintBlindVoucher atomically debits account by keyset.Denomination, locks it
// in keyset.ReserveBalance (strictly preventing over-issuance beyond Escrow
// funds), and returns the RFC 9474 blind signature over blindedMsg.
func (s *Service) MintBlindVoucher(account, keyID string, blindedMsg []byte, now time.Time) ([]byte, error) {
	acct := strings.TrimSpace(account)
	kid := strings.ToLower(strings.TrimSpace(keyID))
	if acct == "" || kid == "" {
		return nil, errors.New("escrow: account and key_id are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Paused {
		return nil, ErrPaused
	}
	ksRec, ok := s.st.KeySets[kid]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrKeySetNotFound, kid)
	}
	pub := &ksRec.KeySet.Public
	if pub.Status == blindvoucher.KeyStatusRevoked {
		return nil, blindvoucher.ErrKeySetRevoked
	}
	if pub.Status != blindvoucher.KeyStatusActive {
		return nil, blindvoucher.ErrKeySetNotActive
	}
	if now.Unix() < pub.NotBefore || now.Unix() > pub.ExpiresAt {
		return nil, blindvoucher.ErrVoucherExpired
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(acct+"\x00"+kid+"\x00"+string(blindedMsg))))
	if s.st.Minted[fingerprint] {
		// The issuer operation is deterministic. Keep all key validity checks above.
		return blindvoucher.BlindSign(s.rsaCache[kid], blindedMsg)
	}
	denom := pub.Denomination
	if s.st.Accounts[acct] < denom {
		return nil, fmt.Errorf("%w: balance=%d need=%d", ErrInsufficientBalance, s.st.Accounts[acct], denom)
	}
	newRes, err := safeAddU64(ksRec.ReserveBalance, denom)
	if err != nil {
		return nil, err
	}
	priv := s.rsaCache[kid]
	// Perform cryptographic blind signing BEFORE mutating balances so malformed
	// blinded inputs never deduct funds!
	blindSig, err := blindvoucher.BlindSign(priv, blindedMsg)
	if err != nil {
		return nil, err
	}

	prevAcct := s.st.Accounts[acct]
	prevRes := ksRec.ReserveBalance
	prevIssued := ksRec.IssuedCount
	s.st.Accounts[acct] = prevAcct - denom
	ksRec.ReserveBalance = newRes
	ksRec.IssuedCount++
	if s.st.Minted == nil {
		s.st.Minted = make(map[string]bool)
	}
	s.st.Minted[fingerprint] = true

	if err := s.persistLocked(); err != nil {
		delete(s.st.Minted, fingerprint)
		s.st.Accounts[acct] = prevAcct
		ksRec.ReserveBalance = prevRes
		ksRec.IssuedCount = prevIssued
		return nil, err
	}
	return blindSig, nil
}

// RedeemVoucherForGrant is the ANONYMOUS redemption endpoint: it takes NO user
// account identity — only a publicly verifiable BlindVoucher, its client-signed
// RedeemAuthorization (locking NodePub, PeerPub, Epoch, Direction, MaxBytes,
// PricePerByte against bearer theft), and the hop-local CircID.
//
// Atomically:
//  1. Verifies voucher RSA-PSS signature against non-revoked KeySet & expiry.
//  2. Verifies RedeemAuthorization signature by voucher.RedeemPub.
//  3. Checks & burns voucher.Nullifier (prevents double spending).
//  4. Verifies MaxBytes * PricePerByte <= voucher.Denomination <= ks.ReserveBalance.
//  5. Moves voucher.Denomination from ks.ReserveBalance -> GrantLocked[GrantHash].
//  6. Issues and signs an Escrow-backed onionmeter.LinkGrant!
func (s *Service) RedeemVoucherForGrant(
	voucher *blindvoucher.BlindVoucher,
	auth *blindvoucher.RedeemAuthorization,
	circID string,
	now time.Time,
) (*onionmeter.LinkGrant, error) {
	if voucher == nil || auth == nil {
		return nil, errors.New("escrow: voucher and redeem_auth are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	kid := strings.ToLower(strings.TrimSpace(voucher.KeyID))
	nullKey := strings.ToLower(strings.TrimSpace(voucher.Nullifier))
	cidNorm := strings.ToLower(strings.TrimSpace(circID))

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Paused {
		return nil, ErrPaused
	}
	ksRec, ok := s.st.KeySets[kid]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrKeySetNotFound, kid)
	}
	if err := voucher.Verify(&ksRec.KeySet.Public, now); err != nil {
		return nil, err
	}
	if err := auth.Verify(voucher); err != nil {
		return nil, err
	}
	authDigest := computeRedeemAuthDigest(voucher, auth)
	if spent, used := s.st.SpentNullifiers[nullKey]; used {
		// D-1 Idempotent Recovery: if the exact same (Voucher, RedeemAuth, CircID)
		// is retried (e.g. after UDP CmdVoucherAck loss), return the original
		// Escrow-backed Grant without deducting reserve or false double-spend!
		if spent.Usage == "GRANT" {
			if rec, exists := s.st.Grants[spent.TargetHash]; exists &&
				matchesRedeemRecord(rec, kid, voucher, auth, authDigest) &&
				strings.EqualFold(rec.Grant.CircID, cidNorm) {
				return rec.Grant.Clone(), nil
			}
		}
		return nil, fmt.Errorf("%w: %s", ErrNullifierAlreadyUsed, nullKey[:12])
	}
	if auth.ExpiresAt <= now.Unix() {
		return nil, errors.New("escrow: requested grant expires_at is already in the past")
	}
	if auth.ExpiresAt > ksRec.KeySet.Public.ExpiresAt {
		return nil, fmt.Errorf("escrow: requested grant expires_at %d exceeds funding keyset expiry %d",
			auth.ExpiresAt, ksRec.KeySet.Public.ExpiresAt)
	}
	maxCost, err := safeMulU64(auth.MaxBytes, auth.PricePerByte)
	if err != nil {
		return nil, err
	}
	if maxCost > voucher.Denomination {
		return nil, fmt.Errorf("escrow: grant max_cost %d (%d * %d) exceeds voucher denomination %d",
			maxCost, auth.MaxBytes, auth.PricePerByte, voucher.Denomination)
	}
	if ksRec.ReserveBalance < voucher.Denomination {
		return nil, fmt.Errorf("%w: reserve=%d need=%d", ErrInsufficientReserve, ksRec.ReserveBalance, voucher.Denomination)
	}

	escrowPriv := s.escrowPriv
	grant, err := onionmeter.NewLinkGrant(
		auth.Epoch,
		cidNorm,
		auth.Direction,
		ed25519.PublicKey(auth.NodePub),
		ed25519.PublicKey(auth.PeerPub),
		auth.MaxBytes,
		auth.PricePerByte,
		now,
		time.Unix(auth.ExpiresAt, 0).UTC(),
		escrowPriv,
	)
	if err != nil {
		return nil, err
	}
	if err := grant.AttachEscrowBacking(nullKey, voucher.Denomination, escrowPriv); err != nil {
		return nil, err
	}

	gh := strings.ToLower(strings.TrimSpace(grant.GrantHash))
	if _, exists := s.st.Grants[gh]; exists {
		return nil, errors.New("escrow: grant_hash collision")
	}

	prevRes := ksRec.ReserveBalance
	prevRed := ksRec.RedeemedCount
	ksRec.ReserveBalance -= voucher.Denomination
	ksRec.RedeemedCount++
	s.st.SpentNullifiers[nullKey] = &SpentNullifierRecord{
		Nullifier:  nullKey,
		KeyID:      kid,
		Usage:      "GRANT",
		TargetHash: gh,
		SpentAt:    now.UTC().Unix(),
	}
	s.st.Grants[gh] = &FundedGrantRecord{
		Grant:            grant.Clone(),
		KeyID:            kid,
		VoucherNullifier: nullKey,
		RedeemPub:        append([]byte(nil), voucher.RedeemPub...),
		RedeemAuthDigest: authDigest,
		FundedAmount:     voucher.Denomination,
		LockedBalance:    voucher.Denomination,
	}

	if err := s.persistLocked(); err != nil {
		ksRec.ReserveBalance = prevRes
		ksRec.RedeemedCount = prevRed
		delete(s.st.SpentNullifiers, nullKey)
		delete(s.st.Grants, gh)
		return nil, err
	}
	// Under mu, only successful funding can raise aggregate locked credit.
	// The Lab uses a fresh service per independent sample.
	s.peakGrantLocked = max(s.peakGrantLocked, s.auditConservationLocked().GrantLockedTotal)
	return grant.Clone(), nil
}

// RecoverGrantByVoucher allows a client that crashed before receiving
// CmdVoucherAck (and therefore never learned the relay's random downCircID or
// minted GrantHash) to anonymously look up whether (voucher, auth) was already
// redeemed into a Grant on Escrow.
//   - Returns (grant, true, nil) if redeemed with the exact same authorization.
//   - Returns (nil, false, nil) if the nullifier has never been consumed (voucher safe to reuse).
//   - Returns ErrNullifierAlreadyUsed if the nullifier was consumed for a different purpose/auth.
func (s *Service) RecoverGrantByVoucher(
	voucher *blindvoucher.BlindVoucher,
	auth *blindvoucher.RedeemAuthorization,
) (*onionmeter.LinkGrant, bool, error) {
	if voucher == nil || auth == nil {
		return nil, false, errors.New("escrow: voucher and redeem_auth are required")
	}
	kid := strings.ToLower(strings.TrimSpace(voucher.KeyID))
	nullKey := strings.ToLower(strings.TrimSpace(voucher.Nullifier))

	s.mu.Lock()
	defer s.mu.Unlock()
	ksRec, ok := s.st.KeySets[kid]
	if !ok {
		return nil, false, fmt.Errorf("%w: %s", ErrKeySetNotFound, kid)
	}
	if ksRec.KeySet.Public.Status == blindvoucher.KeyStatusRevoked {
		return nil, false, blindvoucher.ErrKeySetRevoked
	}
	if err := verifyVoucherIgnoringExpiry(voucher, &ksRec.KeySet.Public); err != nil {
		return nil, false, err
	}
	if err := auth.Verify(voucher); err != nil {
		return nil, false, err
	}
	spent, used := s.st.SpentNullifiers[nullKey]
	if !used {
		return nil, false, nil
	}
	if spent.Usage != "GRANT" {
		return nil, false, fmt.Errorf("%w: nullifier consumed for %s", ErrNullifierAlreadyUsed, spent.Usage)
	}
	rec, exists := s.st.Grants[spent.TargetHash]
	if !exists {
		return nil, false, fmt.Errorf("%w: %s", ErrGrantNotFound, spent.TargetHash)
	}
	authDigest := computeRedeemAuthDigest(voucher, auth)
	if !matchesRedeemRecord(rec, kid, voucher, auth, authDigest) {
		return nil, false, fmt.Errorf("%w: conflicting authorization for %s", ErrNullifierAlreadyUsed, nullKey[:12])
	}
	return rec.Grant.Clone(), true, nil
}

// SettleReceipt verifies a dual-signed LinkReceipt against its Escrow-funded
// LinkGrant and atomically transfers incremental deltaAmount from
// GrantLocked[GrantHash] -> RelayBalances[SenderPub].
// Exact replays of the latest settled receipt are idempotent (Delta=0).
func (s *Service) SettleReceipt(r *onionmeter.LinkReceipt, now time.Time) (*onionmeter.SettlementResult, error) {
	if r == nil {
		return nil, errors.New("escrow: nil receipt")
	}
	if err := r.VerifyDualSigned(); err != nil {
		return nil, err
	}
	digestBytes, err := r.Digest()
	if err != nil {
		return nil, err
	}
	digestHex := hex.EncodeToString(digestBytes)
	gh := strings.ToLower(strings.TrimSpace(r.GrantHash))
	senderHex := hex.EncodeToString(r.SenderPub)
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Paused {
		return nil, ErrPaused
	}
	rec, ok := s.st.Grants[gh]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrGrantNotFound, gh)
	}
	grace := time.Duration(s.st.SettlementGraceSec) * time.Second
	if err := rec.Grant.VerifyEscrowBacking(ed25519.PublicKey(s.st.EscrowPub)); err != nil {
		return nil, err
	}
	if err := r.VerifyAgainstGrant(rec.Grant, now, grace); err != nil {
		return nil, err
	}

	// Idempotent exact replay of latest settled receipt.
	if rec.LastSeq > 0 &&
		r.Seq == rec.LastSeq &&
		r.CumBytes == rec.PaidBytes &&
		r.CumPackets == rec.PaidPackets &&
		digestHex == rec.LastDigest {
		return &onionmeter.SettlementResult{
			GrantHash:    gh,
			LinkKey:      r.LinkKey(),
			SenderPub:    senderHex,
			PricePerByte: rec.Grant.PricePerByte,
			DeltaBytes:   0,
			DeltaPackets: 0,
			DeltaAmount:  0,
			TotalBytes:   rec.PaidBytes,
			TotalAmount:  rec.PaidAmount,
			Idempotent:   true,
			Scope:        CustodyScope,
		}, nil
	}
	if rec.Refunded {
		return nil, ErrAlreadyRefunded
	}
	if rec.LastSeq > 0 {
		if r.Seq == rec.LastSeq {
			return nil, fmt.Errorf("escrow: conflicting receipt at seq %d", r.Seq)
		}
		if r.Seq < rec.LastSeq {
			return nil, fmt.Errorf("escrow: stale receipt seq %d < settled %d", r.Seq, rec.LastSeq)
		}
		if r.CumBytes < rec.PaidBytes || r.CumPackets < rec.PaidPackets {
			return nil, errors.New("escrow: receipt regresses below settled totals")
		}
		if r.CumBytes == rec.PaidBytes {
			return nil, errors.New("escrow: receipt has zero incremental bytes to settle")
		}
	}

	deltaBytes := r.CumBytes - rec.PaidBytes
	deltaPackets := r.CumPackets - rec.PaidPackets
	targetPaidAmount, err := safeMulU64(r.CumBytes, rec.Grant.PricePerByte)
	if err != nil {
		return nil, err
	}
	if targetPaidAmount <= rec.PaidAmount {
		return nil, errors.New("escrow: receipt bytes already covered by prior settlement or dispute resolution")
	}
	deltaAmount := targetPaidAmount - rec.PaidAmount
	if deltaAmount > rec.LockedBalance {
		return nil, fmt.Errorf("escrow: delta_amount %d exceeds grant locked_balance %d", deltaAmount, rec.LockedBalance)
	}
	newPaidAmount, err := safeAddU64(rec.PaidAmount, deltaAmount)
	if err != nil {
		return nil, err
	}
	newRelayBal, err := safeAddU64(s.st.RelayBalances[senderHex], deltaAmount)
	if err != nil {
		return nil, err
	}

	// Snapshot prior state for clean disk-error rollback.
	prevRec := *rec
	if rec.Dispute != nil {
		dcp := *rec.Dispute
		prevRec.Dispute = &dcp
	}
	prevRelayBal := s.st.RelayBalances[senderHex]

	rec.LockedBalance -= deltaAmount
	rec.PaidBytes = r.CumBytes
	rec.PaidPackets = r.CumPackets
	rec.PaidAmount = newPaidAmount
	rec.LastSeq = r.Seq
	rec.LastDigest = digestHex
	// If a dual-signed receipt now settles bytes that were previously disputed,
	// shrink or clear the dispute hold cleanly.
	if rec.Dispute != nil {
		if rec.Dispute.HeldAmount <= deltaAmount {
			rec.Dispute = nil
		} else {
			rec.Dispute.HeldAmount -= deltaAmount
			if rec.Dispute.UnconfirmedBytes > deltaBytes {
				rec.Dispute.UnconfirmedBytes -= deltaBytes
			} else {
				rec.Dispute.UnconfirmedBytes = 0
			}
			rec.Dispute.SettledBytes = rec.PaidBytes
		}
	}
	s.st.RelayBalances[senderHex] = newRelayBal

	if err := s.persistLocked(); err != nil {
		*rec = prevRec
		if prevRelayBal == 0 {
			delete(s.st.RelayBalances, senderHex)
		} else {
			s.st.RelayBalances[senderHex] = prevRelayBal
		}
		return nil, err
	}

	return &onionmeter.SettlementResult{
		GrantHash:    gh,
		LinkKey:      r.LinkKey(),
		SenderPub:    senderHex,
		PricePerByte: rec.Grant.PricePerByte,
		DeltaBytes:   deltaBytes,
		DeltaPackets: deltaPackets,
		DeltaAmount:  deltaAmount,
		TotalBytes:   rec.PaidBytes,
		TotalAmount:  rec.PaidAmount,
		Idempotent:   false,
		Scope:        CustodyScope,
	}, nil
}

// RecordDispute freezes HeldAmount inside GrantLocked[grantHash] without paying
// out or allowing refund until resolved via ResolveDispute or a higher dual-signed receipt.
func (s *Service) RecordDispute(
	grantHash, status, reason string,
	halfReceipt *onionmeter.LinkReceipt,
	claimedUnconfirmedBytes uint64,
	now time.Time,
) (*onionmeter.DisputeRecord, error) {
	gh := strings.ToLower(strings.TrimSpace(grantHash))
	if gh == "" {
		return nil, errors.New("escrow: grant_hash required")
	}
	if status == "" {
		status = onionmeter.DisputeUnconfirmedSent
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.st.Grants[gh]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrGrantNotFound, gh)
	}
	if rec.Refunded {
		return nil, ErrAlreadyRefunded
	}
	grace := time.Duration(s.st.SettlementGraceSec) * time.Second
	if now.After(time.Unix(rec.Grant.ExpiresAt, 0).Add(grace)) {
		return nil, errors.New("escrow: cannot open new dispute after settlement grace window has closed")
	}
	var halfSeq, halfCum uint64
	if halfReceipt != nil {
		if err := halfReceipt.VerifyReceiverSig(); err != nil {
			return nil, fmt.Errorf("escrow: invalid half-receipt sig: %w", err)
		}
		if err := halfReceipt.VerifyAgainstGrant(rec.Grant, now, grace); err != nil {
			return nil, err
		}
		halfSeq = halfReceipt.Seq
		halfCum = halfReceipt.CumBytes
		if halfCum > rec.PaidBytes && claimedUnconfirmedBytes < halfCum-rec.PaidBytes {
			claimedUnconfirmedBytes = halfCum - rec.PaidBytes
		}
	}
	maxRemainingBytes := uint64(0)
	if rec.Grant.MaxBytes > rec.PaidBytes {
		maxRemainingBytes = rec.Grant.MaxBytes - rec.PaidBytes
	}
	if claimedUnconfirmedBytes > maxRemainingBytes {
		claimedUnconfirmedBytes = maxRemainingBytes
	}
	heldAmount, err := safeMulU64(claimedUnconfirmedBytes, rec.Grant.PricePerByte)
	if err != nil {
		return nil, err
	}
	if heldAmount > rec.LockedBalance {
		heldAmount = rec.LockedBalance
	}
	if claimedUnconfirmedBytes == 0 || heldAmount == 0 {
		return nil, errors.New("escrow: dispute must hold > 0 unsettled bytes/amount")
	}

	prev := rec.Dispute
	rec.Dispute = &onionmeter.DisputeRecord{
		GrantHash:           gh,
		LinkID:              rec.Grant.LinkID,
		Status:              status,
		Reason:              strings.TrimSpace(reason),
		SettledBytes:        rec.PaidBytes,
		HalfReceiptSeq:      halfSeq,
		HalfReceiptCumBytes: halfCum,
		UnconfirmedBytes:    claimedUnconfirmedBytes,
		HeldAmount:          heldAmount,
		RecordedAt:          now.UTC().Unix(),
	}
	if err := s.persistLocked(); err != nil {
		rec.Dispute = prev
		return nil, err
	}
	cp := *rec.Dispute
	return &cp, nil
}

// ResolveDispute settles an active dispute by optionally releasing up to
// HeldAmount to the relay and clearing the dispute hold on the remaining balance.
func (s *Service) ResolveDispute(grantHash string, payRelayAmount uint64) error {
	gh := strings.ToLower(strings.TrimSpace(grantHash))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Paused {
		return ErrPaused
	}
	rec, ok := s.st.Grants[gh]
	if !ok {
		return fmt.Errorf("%w: %s", ErrGrantNotFound, gh)
	}
	if rec.Dispute == nil {
		return ErrNoActiveDispute
	}
	if payRelayAmount > rec.Dispute.HeldAmount || payRelayAmount > rec.LockedBalance {
		return fmt.Errorf("escrow: pay_relay_amount %d exceeds dispute held %d", payRelayAmount, rec.Dispute.HeldAmount)
	}
	senderHex := hex.EncodeToString(rec.Grant.NodePub)
	newRelayBal, err := safeAddU64(s.st.RelayBalances[senderHex], payRelayAmount)
	if err != nil {
		return err
	}
	newPaidAmt, err := safeAddU64(rec.PaidAmount, payRelayAmount)
	if err != nil {
		return err
	}

	prevRec := *rec
	prevRelayBal := s.st.RelayBalances[senderHex]
	rec.LockedBalance -= payRelayAmount
	rec.PaidAmount = newPaidAmt
	rec.Dispute = nil
	if payRelayAmount > 0 {
		s.st.RelayBalances[senderHex] = newRelayBal
	}
	if err := s.persistLocked(); err != nil {
		*rec = prevRec
		if prevRelayBal == 0 {
			delete(s.st.RelayBalances, senderHex)
		} else {
			s.st.RelayBalances[senderHex] = prevRelayBal
		}
		return err
	}
	return nil
}

// ClaimGrantRefund refunds the remaining unused LockedBalance of an expired
// Grant strictly AFTER (Grant.ExpiresAt + SettlementGrace) when no dispute is
// active, verified by a RefundAuthorization signed by the original voucher's
// client-local redeemPriv (preventing relays from stealing unused funds).
func (s *Service) ClaimGrantRefund(
	grantHash string,
	refundAuth *blindvoucher.RefundAuthorization,
	now time.Time,
) (*RefundResult, error) {
	gh := strings.ToLower(strings.TrimSpace(grantHash))
	if gh == "" || refundAuth == nil {
		return nil, errors.New("escrow: grant_hash and refund_auth are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Paused {
		return nil, ErrPaused
	}
	rec, ok := s.st.Grants[gh]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrGrantNotFound, gh)
	}
	if rec.Refunded {
		return nil, ErrAlreadyRefunded
	}
	if rec.Dispute != nil {
		return nil, ErrActiveDispute
	}
	grace := time.Duration(s.st.SettlementGraceSec) * time.Second
	refundAfter := time.Unix(rec.Grant.ExpiresAt, 0).Add(grace)
	if !now.After(refundAfter) {
		return nil, fmt.Errorf("%w: available after %s", ErrRefundTooEarly, refundAfter.UTC().Format(time.RFC3339))
	}
	if err := refundAuth.Verify(gh, ed25519.PublicKey(rec.RedeemPub)); err != nil {
		return nil, err
	}

	dest := strings.TrimSpace(refundAuth.DestAccount)
	amt := rec.LockedBalance
	newAcctBal, err := safeAddU64(s.st.Accounts[dest], amt)
	if err != nil {
		return nil, err
	}

	prevRec := *rec
	prevBal := s.st.Accounts[dest]
	rec.LockedBalance = 0
	rec.Refunded = true
	rec.RefundedAmount = amt
	rec.RefundedTo = dest
	s.st.Accounts[dest] = newAcctBal

	if err := s.persistLocked(); err != nil {
		*rec = prevRec
		s.st.Accounts[dest] = prevBal
		return nil, err
	}
	return &RefundResult{
		TargetHash:  gh,
		DestAccount: dest,
		Amount:      amt,
		Kind:        "GRANT_UNUSED",
	}, nil
}

// RefundUnusedVoucher allows the holder of redeemPriv to refund an unredeemed
// BlindVoucher (even if its keyset has expired or retired, as long as not REVOKED),
// burning its Nullifier atomically and returning Denomination from IssuerReserve.
func (s *Service) RefundUnusedVoucher(
	voucher *blindvoucher.BlindVoucher,
	refundAuth *blindvoucher.RefundAuthorization,
	now time.Time,
) (*RefundResult, error) {
	if voucher == nil || refundAuth == nil {
		return nil, errors.New("escrow: voucher and refund_auth are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	kid := strings.ToLower(strings.TrimSpace(voucher.KeyID))
	nullKey := strings.ToLower(strings.TrimSpace(voucher.Nullifier))

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Paused {
		return nil, ErrPaused
	}
	ksRec, ok := s.st.KeySets[kid]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrKeySetNotFound, kid)
	}
	if ksRec.KeySet.Public.Status == blindvoucher.KeyStatusRevoked {
		return nil, blindvoucher.ErrKeySetRevoked
	}
	// Verify RSA signature & nullifier even if voucher has passed ExpiresAt so
	// unspent expired vouchers can still be safely reclaimed!
	if err := verifyVoucherIgnoringExpiry(voucher, &ksRec.KeySet.Public); err != nil {
		return nil, err
	}
	if _, used := s.st.SpentNullifiers[nullKey]; used {
		return nil, fmt.Errorf("%w: %s", ErrNullifierAlreadyUsed, nullKey[:12])
	}
	if err := refundAuth.Verify(nullKey, ed25519.PublicKey(voucher.RedeemPub)); err != nil {
		return nil, err
	}
	if ksRec.ReserveBalance < voucher.Denomination {
		return nil, ErrInsufficientReserve
	}
	dest := strings.TrimSpace(refundAuth.DestAccount)
	newAcctBal, err := safeAddU64(s.st.Accounts[dest], voucher.Denomination)
	if err != nil {
		return nil, err
	}

	prevRes := ksRec.ReserveBalance
	prevRef := ksRec.RefundedCount
	prevBal := s.st.Accounts[dest]
	ksRec.ReserveBalance -= voucher.Denomination
	ksRec.RefundedCount++
	s.st.SpentNullifiers[nullKey] = &SpentNullifierRecord{
		Nullifier:  nullKey,
		KeyID:      kid,
		Usage:      "REFUND",
		TargetHash: dest,
		SpentAt:    now.UTC().Unix(),
	}
	s.st.Accounts[dest] = newAcctBal

	if err := s.persistLocked(); err != nil {
		ksRec.ReserveBalance = prevRes
		ksRec.RefundedCount = prevRef
		delete(s.st.SpentNullifiers, nullKey)
		s.st.Accounts[dest] = prevBal
		return nil, err
	}
	return &RefundResult{
		TargetHash:  nullKey,
		DestAccount: dest,
		Amount:      voucher.Denomination,
		Kind:        "UNUSED_VOUCHER",
	}, nil
}

// AuditConservation checks the exact Escrow conservation law:
//
//	Sum(Accounts) + Sum(IssuerReserves) + Sum(GrantLocked) + Sum(RelayBalances) == TotalDeposited
func (s *Service) AuditConservation() ConservationReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auditConservationLocked()
}

func (s *Service) auditConservationLocked() ConservationReport {
	rep := ConservationReport{
		Scope:           CustodyScope,
		Paused:          s.st.Paused,
		TotalDeposited:  s.st.TotalDeposited,
		SpentNullifiers: len(s.st.SpentNullifiers),
		FundedGrants:    len(s.st.Grants),
	}
	var acctSum, resSum, grantSum, relaySum uint64
	var err error
	for _, v := range s.st.Accounts {
		acctSum, err = safeAddU64(acctSum, v)
		if err != nil {
			rep.Overflow = true
			rep.Conserved = false
			rep.AuditError = fmt.Sprintf("accounts sum overflow: %v", err)
			return rep
		}
	}
	for _, ks := range s.st.KeySets {
		resSum, err = safeAddU64(resSum, ks.ReserveBalance)
		if err != nil {
			rep.Overflow = true
			rep.Conserved = false
			rep.AuditError = fmt.Sprintf("issuer reserve sum overflow: %v", err)
			return rep
		}
	}
	activeDisputes := 0
	for _, g := range s.st.Grants {
		grantSum, err = safeAddU64(grantSum, g.LockedBalance)
		if err != nil {
			rep.Overflow = true
			rep.Conserved = false
			rep.AuditError = fmt.Sprintf("grant locked sum overflow: %v", err)
			return rep
		}
		if g.Dispute != nil {
			activeDisputes++
		}
	}
	for _, v := range s.st.RelayBalances {
		relaySum, err = safeAddU64(relaySum, v)
		if err != nil {
			rep.Overflow = true
			rep.Conserved = false
			rep.AuditError = fmt.Sprintf("relay balances sum overflow: %v", err)
			return rep
		}
	}
	rep.AccountsTotal = acctSum
	rep.IssuerReserve = resSum
	rep.GrantLockedTotal = grantSum
	rep.RelayBalanceTotal = relaySum
	rep.ActiveDisputes = activeDisputes

	sumCheck, err := safeAddU64(acctSum, resSum)
	if err == nil {
		sumCheck, err = safeAddU64(sumCheck, grantSum)
	}
	if err == nil {
		sumCheck, err = safeAddU64(sumCheck, relaySum)
	}
	if err != nil {
		rep.Overflow = true
		rep.Conserved = false
		rep.AuditError = fmt.Sprintf("total sum overflow: %v", err)
		return rep
	}
	rep.SumCheck = sumCheck
	rep.Conserved = sumCheck == s.st.TotalDeposited
	if !rep.Conserved {
		rep.AuditError = fmt.Sprintf("sum_check %d != total_deposited %d", sumCheck, s.st.TotalDeposited)
	}
	return rep
}

// PublicOfferings returns the safe public view without exposing account or
// relay balance tables.
func (s *Service) PublicOfferings() PublicOfferingsResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	var paidBytes, paidAmt uint64
	for _, g := range s.st.Grants {
		if nb, err := safeAddU64(paidBytes, g.PaidBytes); err == nil {
			paidBytes = nb
		}
		if na, err := safeAddU64(paidAmt, g.PaidAmount); err == nil {
			paidAmt = na
		}
	}
	return PublicOfferingsResponse{
		Scope:           CustodyScope,
		Paused:          s.st.Paused,
		EscrowPub:       append([]byte(nil), s.st.EscrowPub...),
		SettlementGrace: s.st.SettlementGraceSec,
		KeySets:         s.publicKeySetsLocked(),
		Conservation:    s.auditConservationLocked(),
		TotalPaidBytes:  paidBytes,
		TotalPaidAmount: paidAmt,
	}
}

// Status returns the full admin status including account and relay balance maps.
func (s *Service) Status() StatusResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	relays := make(map[string]uint64, len(s.st.RelayBalances))
	for k, v := range s.st.RelayBalances {
		relays[k] = v
	}
	accts := make(map[string]uint64, len(s.st.Accounts))
	for k, v := range s.st.Accounts {
		accts[k] = v
	}
	var paidBytes, paidAmt uint64
	for _, g := range s.st.Grants {
		if nb, err := safeAddU64(paidBytes, g.PaidBytes); err == nil {
			paidBytes = nb
		}
		if na, err := safeAddU64(paidAmt, g.PaidAmount); err == nil {
			paidAmt = na
		}
	}
	cons := s.auditConservationLocked()
	cons.PeakGrantLocked = s.peakGrantLocked
	return StatusResponse{
		Scope:           CustodyScope,
		Paused:          s.st.Paused,
		EscrowPub:       append([]byte(nil), s.st.EscrowPub...),
		SettlementGrace: s.st.SettlementGraceSec,
		KeySets:         s.publicKeySetsLocked(),
		Conservation:    cons,
		RelayBalances:   relays,
		AccountBalances: accts,
		TotalPaidBytes:  paidBytes,
		TotalPaidAmount: paidAmt,
	}
}

func (s *Service) persistLocked() error {
	if s.statePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.statePath), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(&s.st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.statePath), ".escrow-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, s.statePath)
}

func verifyVoucherIgnoringExpiry(v *blindvoucher.BlindVoucher, ks *blindvoucher.PublicKeySet) error {
	if err := ks.Validate(); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(v.KeyID), strings.TrimSpace(ks.KeyID)) ||
		v.Denomination != ks.Denomination || v.ExpiresAt != ks.ExpiresAt {
		return blindvoucher.ErrInvalidSignature
	}
	wantNull, err := blindvoucher.ComputeNullifier(v.KeyID, v.Salt, v.RedeemPub)
	if err != nil || !strings.EqualFold(strings.TrimSpace(v.Nullifier), wantNull) {
		return blindvoucher.ErrInvalidSignature
	}
	ti, err := blindvoucher.TokenInput(v.Salt, v.RedeemPub)
	if err != nil {
		return err
	}
	pub, err := ks.ParseRSAPublicKey()
	if err != nil {
		return err
	}
	digest := sha512.Sum384(ti)
	opts := &rsa.PSSOptions{SaltLength: 48, Hash: crypto.SHA384}
	if err := rsa.VerifyPSS(pub, crypto.SHA384, digest[:], v.Signature, opts); err != nil {
		return fmt.Errorf("%w: %v", blindvoucher.ErrInvalidSignature, err)
	}
	return nil
}

func safeMulU64(a, b uint64) (uint64, error) {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return 0, fmt.Errorf("%w: %d * %d", ErrOverflow, a, b)
	}
	return lo, nil
}

func safeAddU64(a, b uint64) (uint64, error) {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return 0, fmt.Errorf("%w: %d + %d", ErrOverflow, a, b)
	}
	return sum, nil
}

func computeRedeemAuthDigest(v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization) string {
	h := sha256.New()
	writeLP := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		_, _ = h.Write(n[:])
		_, _ = h.Write(b)
	}
	writeU64 := func(x uint64) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], x)
		_, _ = h.Write(b[:])
	}
	writeLP([]byte("dvpn-sim/escrow/redeem-idempotency/v1"))
	writeLP([]byte(strings.ToLower(strings.TrimSpace(v.KeyID))))
	writeLP([]byte(strings.ToLower(strings.TrimSpace(v.Nullifier))))
	writeU64(v.Denomination)
	writeU64(uint64(v.ExpiresAt))
	writeLP(v.RedeemPub)
	writeU64(auth.Epoch)
	writeLP([]byte(auth.Direction))
	writeLP(auth.NodePub)
	writeLP(auth.PeerPub)
	writeU64(auth.MaxBytes)
	writeU64(auth.PricePerByte)
	writeU64(uint64(auth.ExpiresAt))
	writeLP(auth.Sig)
	return hex.EncodeToString(h.Sum(nil))
}

func matchesRedeemRecord(rec *FundedGrantRecord, keyID string, v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization, authDigest string) bool {
	if rec == nil || rec.Grant == nil {
		return false
	}
	if rec.RedeemAuthDigest != "" && !strings.EqualFold(rec.RedeemAuthDigest, authDigest) {
		return false
	}
	return strings.EqualFold(rec.KeyID, keyID) &&
		rec.FundedAmount == v.Denomination &&
		bytes.Equal(rec.RedeemPub, v.RedeemPub) &&
		rec.Grant.Epoch == auth.Epoch &&
		rec.Grant.Direction == auth.Direction &&
		bytes.Equal(rec.Grant.NodePub, auth.NodePub) &&
		bytes.Equal(rec.Grant.PeerPub, auth.PeerPub) &&
		rec.Grant.MaxBytes == auth.MaxBytes &&
		rec.Grant.PricePerByte == auth.PricePerByte &&
		rec.Grant.ExpiresAt == auth.ExpiresAt
}
