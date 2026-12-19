package escrow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

// GrantRedeemer is the minimal interface relays and clients use to anonymously
// redeem a client-signed FundedVoucherOrder into an Escrow-backed LinkGrant.
type GrantRedeemer interface {
	RedeemVoucherForGrant(ctx context.Context, order *blindvoucher.FundedVoucherOrder, circID string) (*onionmeter.LinkGrant, error)
}

// LocalRedeemer wraps an in-process *Service as both GrantRedeemer and
// blindvoucher.GrantRecoverer (ideal for in-process and fault-injection tests).
type LocalRedeemer struct {
	Svc *Service
}

func (l *LocalRedeemer) RedeemVoucherForGrant(_ context.Context, order *blindvoucher.FundedVoucherOrder, circID string) (*onionmeter.LinkGrant, error) {
	if l == nil || l.Svc == nil || order == nil {
		return nil, errors.New("escrow: nil local redeemer or order")
	}
	return l.Svc.RedeemVoucherForGrant(order.Voucher, order.Auth, circID, time.Now().UTC())
}

func (l *LocalRedeemer) RecoverGrantRaw(_ context.Context, v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization) (string, []byte, bool, error) {
	if l == nil || l.Svc == nil {
		return "", nil, false, errors.New("escrow: nil local redeemer")
	}
	g, found, err := l.Svc.RecoverGrantByVoucher(v, auth)
	if err != nil || !found {
		return "", nil, found, err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return "", nil, false, err
	}
	return g.GrantHash, raw, true, nil
}

// BackendRedeemer wraps any TreasuryBackend (Local or EVM) as both
// GrantRedeemer and blindvoucher.GrantRecoverer.
type BackendRedeemer struct {
	Backend TreasuryBackend
}

func (b *BackendRedeemer) RedeemVoucherForGrant(_ context.Context, order *blindvoucher.FundedVoucherOrder, circID string) (*onionmeter.LinkGrant, error) {
	if b == nil || b.Backend == nil || order == nil {
		return nil, errors.New("escrow: nil backend redeemer or order")
	}
	return b.Backend.RedeemVoucherForGrant(order.Voucher, order.Auth, circID, time.Now().UTC())
}

func (b *BackendRedeemer) RecoverGrantRaw(_ context.Context, v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization) (string, []byte, bool, error) {
	if b == nil || b.Backend == nil {
		return "", nil, false, errors.New("escrow: nil backend redeemer")
	}
	g, found, err := b.Backend.RecoverGrantByVoucher(v, auth)
	if err != nil || !found {
		return "", nil, found, err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return "", nil, false, err
	}
	return g.GrantHash, raw, true, nil
}

// HTTPConfig defines authentication & access-control boundaries for the VVA HTTP API.
//
// Access boundary model (GPT.md D-7):
//   - Public offerings (/v1/offerings, unauthenticated /status): NEVER expose
//     per-account or per-relay balance maps.
//   - User endpoints (/deposit, /mint-voucher, /v1/account/balance): require
//     UserAuthToken or a matching per-account token in AccountTokens (or AdminAuthToken)
//     whenever RequireUserAuth or any token is configured.
//   - Anonymous protocol endpoints (/redeem-grant, /recover-grant, /settle, /dispute,
//     /refund-grant, /refund-voucher): intentionally carry NO buyer account identity
//     and authenticate cryptographically via RSA blind signatures + Ed25519 signatures.
//   - Admin endpoints (/v1/admin/*): strictly require AdminAuthToken.
type HTTPConfig struct {
	AdminAuthToken  string            // Bearer token for /v1/admin/* and full /status balances
	UserAuthToken   string            // Shared Bearer token for user deposit/mint/balance (dev/simple setups)
	AccountTokens   map[string]string // Optional per-account Bearer tokens (account -> token)
	RequireUserAuth bool              // When true (prod mode), reject unauthenticated user endpoints even if tokens empty
}

func (cfg HTTPConfig) userAuthRequired() bool {
	return cfg.RequireUserAuth || strings.TrimSpace(cfg.UserAuthToken) != "" || len(cfg.AccountTokens) > 0
}

func bearerToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) >= 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func constEq(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (cfg HTTPConfig) isAdmin(r *http.Request) bool {
	tok := bearerToken(r)
	return cfg.AdminAuthToken != "" && constEq(tok, cfg.AdminAuthToken)
}

func (cfg HTTPConfig) authorizeAccount(r *http.Request, account string) (int, string) {
	if !cfg.userAuthRequired() {
		return 0, ""
	}
	tok := bearerToken(r)
	if tok == "" {
		return http.StatusUnauthorized, "missing Bearer authentication token"
	}
	if cfg.AdminAuthToken != "" && constEq(tok, cfg.AdminAuthToken) {
		return 0, ""
	}
	if len(cfg.AccountTokens) > 0 {
		expected, ok := cfg.AccountTokens[strings.TrimSpace(account)]
		if ok && constEq(tok, expected) {
			return 0, ""
		}
		if cfg.UserAuthToken == "" {
			return http.StatusForbidden, "token not authorized for requested account"
		}
	}
	if cfg.UserAuthToken != "" && constEq(tok, cfg.UserAuthToken) {
		return 0, ""
	}
	return http.StatusForbidden, "invalid authentication token"
}

// HTTPHandler returns an http.Handler with safe default boundaries (public
// /status never exposes account/relay balances unless AdminAuthToken is supplied).
func HTTPHandler(svc *Service) http.Handler {
	return HTTPHandlerWithConfig(svc, HTTPConfig{})
}

// HTTPHandlerWithConfig returns the full VVA/Escrow HTTP handler backed by
// LocalTreasuryBackend, preserving full backward compatibility.
func HTTPHandlerWithConfig(svc *Service, cfg HTTPConfig) http.Handler {
	return HTTPHandlerWithBackend(NewLocalTreasuryBackend(svc), cfg)
}

// HTTPHandlerWithBackend returns the full VVA/Escrow HTTP handler enforcing
// public, user, anonymous-protocol, and admin access boundaries over any
// TreasuryBackend (Local or EVM).
func HTTPHandlerWithBackend(svc TreasuryBackend, cfg HTTPConfig) http.Handler {
	mux := http.NewServeMux()

	handleOfferings := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		writeJSON(w, http.StatusOK, svc.PublicOfferings())
	}
	handleStatus := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		// Never expose per-account or per-relay balance tables to unauthenticated callers!
		if cfg.isAdmin(r) {
			writeJSON(w, http.StatusOK, svc.Status())
			return
		}
		writeJSON(w, http.StatusOK, svc.PublicOfferings())
	}
	handleAccountBalance := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		acct := strings.TrimSpace(r.URL.Query().Get("account"))
		if acct == "" {
			writeErr(w, http.StatusBadRequest, "account query parameter is required")
			return
		}
		if code, msg := cfg.authorizeAccount(r, acct); code != 0 {
			writeErr(w, code, msg)
			return
		}
		bal, err := svc.AccountBalanceChecked(r.Context(), acct)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"account": acct,
			"balance": bal,
		})
	}
	handleRelayBalance := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		pubHex := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("relay_pub"))), "0x")
		pubRaw, err := hex.DecodeString(pubHex)
		if err != nil || len(pubRaw) != ed25519.PublicKeySize {
			writeErr(w, http.StatusBadRequest, "relay_pub query parameter must be 32-byte Ed25519 hex")
			return
		}
		bal, err := svc.RelayBalanceChecked(r.Context(), ed25519.PublicKey(pubRaw))
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"relay_pub": pubHex,
			"balance":   bal,
		})
	}
	resolveDepositRequestID := func(r *http.Request, bodyReqID string) (string, error) {
		hdrKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		bodyKey := strings.TrimSpace(bodyReqID)
		if hdrKey != "" && bodyKey != "" && hdrKey != bodyKey {
			return "", errors.New("Idempotency-Key header does not match body request_id")
		}
		if hdrKey != "" {
			return hdrKey, nil
		}
		return bodyKey, nil
	}
	writeStructuredErr := func(w http.ResponseWriter, err error) {
		var jpErr *JournalPersistError
		if errors.As(err, &jpErr) {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":                 false,
				"failure_kind":       jpErr.FailureKind,
				"durability_unknown": jpErr.DurabilityUnknown(),
				"request_id":         jpErr.RequestID,
				"tx_hash":            jpErr.TxHash,
				"on_chain_state":     jpErr.OnChainState,
				"stage":              jpErr.Stage,
				"error":              jpErr.Error(),
			})
			return
		}
		var rpcVerErr *TxRPCVerificationError
		if errors.As(err, &rpcVerErr) {
			resp := map[string]any{
				"ok":             false,
				"status":         "UNVERIFIED",
				"request_id":     rpcVerErr.RequestID,
				"tx_hash":        rpcVerErr.TxHash,
				"journal_status": rpcVerErr.JournalStatus,
				"error":          rpcVerErr.Error(),
			}
			if rpcVerErr.Operation != "" {
				resp["operation"] = rpcVerErr.Operation
			}
			writeJSON(w, http.StatusBadGateway, resp)
			return
		}
		var dblErr *DepositBalanceLookupError
		if errors.As(err, &dblErr) {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"ok":        false,
				"confirmed": true,
				"tx_hash":   dblErr.TxHash,
				"error":     dblErr.Error(),
			})
			return
		}
		var toErr *TxTimeoutError
		if errors.As(err, &toErr) {
			writeJSON(w, http.StatusGatewayTimeout, map[string]any{
				"ok":      false,
				"status":  TxStatusUnknown,
				"tx_hash": toErr.TxHash,
				"error":   toErr.Error(),
			})
			return
		}
		writeErr(w, statusForErr(err), err.Error())
	}
	handleDeposit := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Account   string `json:"account"`
			Amount    uint64 `json:"amount"`
			RequestID string `json:"request_id,omitempty"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		reqID, err := resolveDepositRequestID(r, req.RequestID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// Security boundary (F7): on EVM backend, issuing virtual credits calls
		// Solidity depositCredit() using Admin key -> strictly require Admin auth
		// and a durable Idempotency-Key / request_id so retries never double-credit.
		if svc.IsEVMBackend() {
			if cfg.AdminAuthToken == "" {
				writeErr(w, http.StatusForbidden, "admin credit issuance disabled (no admin token configured)")
				return
			}
			if !cfg.isAdmin(r) {
				tok := bearerToken(r)
				if tok == "" {
					writeErr(w, http.StatusUnauthorized, "missing admin Bearer token")
				} else {
					writeErr(w, http.StatusForbidden, "admin Bearer token required to issue EVM test credits")
				}
				return
			}
			if reqID == "" {
				writeErr(w, http.StatusBadRequest, ErrMissingIdempotencyKey.Error())
				return
			}
		} else if code, msg := cfg.authorizeAccount(r, req.Account); code != 0 {
			writeErr(w, code, msg)
			return
		}
		bal, err := svc.DepositWithRequestID(r.Context(), reqID, req.Account, req.Amount)
		if err != nil {
			writeStructuredErr(w, err)
			return
		}
		resp := map[string]any{"account": req.Account, "balance": bal}
		if reqID != "" {
			resp["request_id"] = reqID
		}
		writeJSON(w, http.StatusOK, resp)
	}
	handleMint := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Account    string `json:"account"`
			KeyID      string `json:"key_id"`
			BlindedMsg []byte `json:"blinded_msg"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if code, msg := cfg.authorizeAccount(r, req.Account); code != 0 {
			writeErr(w, code, msg)
			return
		}
		sig, err := svc.MintBlindVoucher(req.Account, req.KeyID, req.BlindedMsg, time.Now().UTC())
		if err != nil {
			writeErr(w, statusForErr(err), err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"blind_sig": sig})
	}
	handleMintBatchItem := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Account    string   `json:"account"`
			BatchID    string   `json:"batch_id"`
			LeafHashes [][]byte `json:"leaf_hashes"`
			Index      uint32   `json:"index"`
			BlindedMsg []byte   `json:"blinded_msg"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if code, msg := cfg.authorizeAccount(r, req.Account); code != 0 {
			writeErr(w, code, msg)
			return
		}
		sig, err := svc.MintBatchItem(r.Context(), req.Account, req.BatchID, req.LeafHashes, req.Index, req.BlindedMsg)
		if err != nil {
			writeErr(w, statusForErr(err), err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"blind_sig": sig})
	}
	// Anonymous redemption endpoint: takes NO account identity; idempotent on exact retries.
	handleRedeem := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Voucher *blindvoucher.BlindVoucher        `json:"voucher"`
			Auth    *blindvoucher.RedeemAuthorization `json:"auth"`
			CircID  string                            `json:"circ_id"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		g, err := svc.RedeemVoucherForGrant(req.Voucher, req.Auth, req.CircID, time.Now().UTC())
		if err != nil {
			writeStructuredErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, g)
	}
	// Anonymous crash-recovery endpoint: lets a restarted client check whether
	// a PENDING journal voucher was already redeemed into a Grant on Escrow.
	handleRecover := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Voucher *blindvoucher.BlindVoucher        `json:"voucher"`
			Auth    *blindvoucher.RedeemAuthorization `json:"auth"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		g, found, err := svc.RecoverGrantByVoucher(req.Voucher, req.Auth)
		if err != nil {
			writeErr(w, statusForErr(err), err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"found": found,
			"grant": g,
		})
	}
	handleSettle := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var rcpt onionmeter.LinkReceipt
		if err := decodeJSON(r, &rcpt); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := svc.SettleReceipt(&rcpt, time.Now().UTC())
		if err != nil {
			writeStructuredErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
	handleDispute := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			GrantHash        string                  `json:"grant_hash"`
			Status           string                  `json:"status"`
			Reason           string                  `json:"reason"`
			HalfReceipt      *onionmeter.LinkReceipt `json:"half_receipt,omitempty"`
			UnconfirmedBytes uint64                  `json:"unconfirmed_bytes,omitempty"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// Prevent unauthenticated refund-freeze DoS: anonymous callers MUST
		// present a valid receiver-signed half_receipt; manual claims require admin auth.
		if req.HalfReceipt == nil && !cfg.isAdmin(r) {
			writeErr(w, http.StatusForbidden, "dispute without receiver-signed half_receipt requires admin authentication")
			return
		}
		rec, err := svc.RecordDispute(req.GrantHash, req.Status, req.Reason, req.HalfReceipt, req.UnconfirmedBytes, time.Now().UTC())
		if err != nil {
			writeErr(w, statusForErr(err), err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rec)
	}
	handleRefundGrant := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			GrantHash string                            `json:"grant_hash"`
			Auth      *blindvoucher.RefundAuthorization `json:"auth"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := svc.ClaimGrantRefund(req.GrantHash, req.Auth, time.Now().UTC())
		if err != nil {
			writeStructuredErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
	handleRefundVoucher := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Voucher *blindvoucher.BlindVoucher        `json:"voucher"`
			Auth    *blindvoucher.RefundAuthorization `json:"auth"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := svc.RefundUnusedVoucher(req.Voucher, req.Auth, time.Now().UTC())
		if err != nil {
			writeStructuredErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}

	requireAdmin := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if cfg.AdminAuthToken == "" {
				writeErr(w, http.StatusForbidden, "admin endpoints disabled (no admin token configured)")
				return
			}
			tok := bearerToken(r)
			if tok == "" {
				writeErr(w, http.StatusUnauthorized, "missing admin Bearer token")
				return
			}
			if !constEq(tok, cfg.AdminAuthToken) {
				writeErr(w, http.StatusForbidden, "invalid admin Bearer token")
				return
			}
			next(w, r)
		}
	}

	// Public & v1 routes (plus backward-compatible paths)
	mux.HandleFunc("/status", handleStatus)
	mux.HandleFunc("/v1/offerings", handleOfferings)
	mux.HandleFunc("/v1/account/balance", handleAccountBalance)
	mux.HandleFunc("/v1/relay/balance", handleRelayBalance)
	mux.HandleFunc("/deposit", handleDeposit)
	mux.HandleFunc("/v1/credits/deposit", handleDeposit)
	mux.HandleFunc("/mint-voucher", handleMint)
	mux.HandleFunc("/v1/vouchers/mint-blind", handleMint)
	mux.HandleFunc("/v1/vouchers/mint-batch-item", handleMintBatchItem)
	mux.HandleFunc("/redeem-grant", handleRedeem)
	mux.HandleFunc("/v1/grants/redeem", handleRedeem)
	mux.HandleFunc("/recover-grant", handleRecover)
	mux.HandleFunc("/v1/grants/recover", handleRecover)
	mux.HandleFunc("/settle", handleSettle)
	mux.HandleFunc("/v1/receipts/settle", handleSettle)
	mux.HandleFunc("/dispute", handleDispute)
	mux.HandleFunc("/v1/disputes", handleDispute)
	mux.HandleFunc("/refund-grant", handleRefundGrant)
	mux.HandleFunc("/v1/refunds/grant", handleRefundGrant)
	mux.HandleFunc("/refund-voucher", handleRefundVoucher)
	mux.HandleFunc("/v1/refunds/voucher", handleRefundVoucher)

	// Strictly Admin-authenticated management endpoints
	mux.HandleFunc("/v1/admin/credits/issue", requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Account   string `json:"account"`
			Amount    uint64 `json:"amount"`
			RequestID string `json:"request_id,omitempty"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		reqID, err := resolveDepositRequestID(r, req.RequestID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if svc.IsEVMBackend() && reqID == "" {
			writeErr(w, http.StatusBadRequest, ErrMissingIdempotencyKey.Error())
			return
		}
		bal, err := svc.DepositWithRequestID(r.Context(), reqID, req.Account, req.Amount)
		if err != nil {
			writeStructuredErr(w, err)
			return
		}
		resp := map[string]any{"account": req.Account, "balance": bal}
		if reqID != "" {
			resp["request_id"] = reqID
		}
		writeJSON(w, http.StatusOK, resp)
	}))
	mux.HandleFunc("/v1/admin/status", requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		writeJSON(w, http.StatusOK, svc.Status())
	}))
	mux.HandleFunc("/v1/admin/pause", requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			Paused bool `json:"paused"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := svc.SetPaused(req.Paused); err != nil {
			writeStructuredErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"paused": req.Paused})
	}))
	mux.HandleFunc("/v1/admin/revoke-key", requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			KeyID string `json:"key_id"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := svc.RevokeKeySet(req.KeyID); err != nil {
			writeStructuredErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"revoked": req.KeyID})
	}))
	mux.HandleFunc("/v1/admin/resolve-dispute", requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			GrantHash      string `json:"grant_hash"`
			PayRelayAmount uint64 `json:"pay_relay_amount"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := svc.ResolveDispute(req.GrantHash, req.PayRelayAmount); err != nil {
			writeErr(w, statusForErr(err), err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"resolved": req.GrantHash, "paid_relay": req.PayRelayAmount})
	}))

	return mux
}

// HTTPClient is a direct (proxy-bypassing) HTTP/HTTPS client for escrowd/VVA.
type HTTPClient struct {
	BaseURL    string
	AuthToken  string // optional Bearer token for user endpoints
	AdminToken string // optional Bearer token for /v1/admin/* endpoints
	HTTP       *http.Client
}

// NewHTTPClient creates an Escrow HTTPClient that ignores ambient HTTP_PROXY
// env vars for reliable local/netns communication.
func NewHTTPClient(baseURL string) *HTTPClient {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &HTTPClient{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		HTTP: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Second,
		},
	}
}

// SetTLSConfig configures TLS (e.g. custom CA root pool) on the client transport.
func (c *HTTPClient) SetTLSConfig(tlsCfg *tls.Config) {
	if tr, ok := c.HTTP.Transport.(*http.Transport); ok {
		tr.TLSClientConfig = tlsCfg
	}
}

func (c *HTTPClient) Status(ctx context.Context) (*StatusResponse, error) {
	var out StatusResponse
	tok := c.AdminToken
	if err := c.doJSONWithToken(ctx, http.MethodGet, "/status", tok, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPClient) Offerings(ctx context.Context) (*PublicOfferingsResponse, error) {
	var out PublicOfferingsResponse
	if err := c.doJSONWithToken(ctx, http.MethodGet, "/v1/offerings", "", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPClient) AdminStatus(ctx context.Context) (*StatusResponse, error) {
	var out StatusResponse
	if err := c.doJSONWithToken(ctx, http.MethodGet, "/v1/admin/status", c.AdminToken, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPClient) AccountBalance(ctx context.Context, account string) (uint64, error) {
	var out struct {
		Balance uint64 `json:"balance"`
	}
	q := "/v1/account/balance?account=" + url.QueryEscape(strings.TrimSpace(account))
	err := c.doJSONWithToken(ctx, http.MethodGet, q, c.AuthToken, nil, &out)
	return out.Balance, err
}

func (c *HTTPClient) RelayBalance(ctx context.Context, relayPubHex string) (uint64, error) {
	var out struct {
		Balance uint64 `json:"balance"`
	}
	q := "/v1/relay/balance?relay_pub=" + url.QueryEscape(strings.TrimSpace(relayPubHex))
	err := c.doJSONWithToken(ctx, http.MethodGet, q, "", nil, &out)
	return out.Balance, err
}

func (c *HTTPClient) AdminSetPaused(ctx context.Context, paused bool) error {
	var out map[string]any
	return c.doJSONWithToken(ctx, http.MethodPost, "/v1/admin/pause", c.AdminToken, map[string]any{
		"paused": paused,
	}, &out)
}

// AdminIssueCredit calls POST /v1/admin/credits/issue using AdminToken with a
// freshly generated random Idempotency-Key. For caller-controlled retryable
// idempotency across timeouts/restarts, use AdminIssueCreditWithKey.
func (c *HTTPClient) AdminIssueCredit(ctx context.Context, account string, amount uint64) (uint64, error) {
	return c.AdminIssueCreditWithKey(ctx, "adm-issue:"+randomHex16(), account, amount)
}

// AdminIssueCreditWithKey calls POST /v1/admin/credits/issue using AdminToken
// and an explicit Idempotency-Key header.
func (c *HTTPClient) AdminIssueCreditWithKey(ctx context.Context, requestID, account string, amount uint64) (uint64, error) {
	var out struct {
		Balance uint64 `json:"balance"`
	}
	headers := map[string]string{}
	if strings.TrimSpace(requestID) != "" {
		headers["Idempotency-Key"] = strings.TrimSpace(requestID)
	}
	err := c.doJSONWithHeaders(ctx, http.MethodPost, "/v1/admin/credits/issue", c.AdminToken, headers, map[string]any{
		"account": account, "amount": amount,
	}, &out)
	return out.Balance, err
}

func (c *HTTPClient) Deposit(ctx context.Context, account string, amount uint64) (uint64, error) {
	var out struct {
		Balance uint64 `json:"balance"`
	}
	err := c.doJSONWithToken(ctx, http.MethodPost, "/v1/credits/deposit", c.AuthToken, map[string]any{
		"account": account, "amount": amount,
	}, &out)
	return out.Balance, err
}

func (c *HTTPClient) MintBlindVoucher(ctx context.Context, account, keyID string, blindedMsg []byte) ([]byte, error) {
	var out struct {
		BlindSig []byte `json:"blind_sig"`
	}
	err := c.doJSONWithToken(ctx, http.MethodPost, "/v1/vouchers/mint-blind", c.AuthToken, map[string]any{
		"account": account, "key_id": keyID, "blinded_msg": blindedMsg,
	}, &out)
	return out.BlindSig, err
}

func (c *HTTPClient) MintBatchItem(ctx context.Context, account, batchID string, leafHashes [][]byte, index uint32, blindedMsg []byte) ([]byte, error) {
	var out struct {
		BlindSig []byte `json:"blind_sig"`
	}
	err := c.doJSONWithToken(ctx, http.MethodPost, "/v1/vouchers/mint-batch-item", c.AuthToken, map[string]any{
		"account": account, "batch_id": batchID, "leaf_hashes": leafHashes, "index": index, "blinded_msg": blindedMsg,
	}, &out)
	return out.BlindSig, err
}

func (c *HTTPClient) RedeemVoucherForGrant(ctx context.Context, order *blindvoucher.FundedVoucherOrder, circID string) (*onionmeter.LinkGrant, error) {
	if order == nil {
		return nil, errors.New("escrow: nil voucher order")
	}
	var out onionmeter.LinkGrant
	// Intentionally sends NO AuthToken (anonymous redemption boundary!).
	err := c.doJSONWithToken(ctx, http.MethodPost, "/v1/grants/redeem", "", map[string]any{
		"voucher": order.Voucher, "auth": order.Auth, "circ_id": circID,
	}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPClient) RecoverGrantByVoucher(ctx context.Context, v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization) (*onionmeter.LinkGrant, bool, error) {
	var out struct {
		Found bool                  `json:"found"`
		Grant *onionmeter.LinkGrant `json:"grant"`
	}
	err := c.doJSONWithToken(ctx, http.MethodPost, "/v1/grants/recover", "", map[string]any{
		"voucher": v, "auth": auth,
	}, &out)
	if err != nil {
		return nil, false, err
	}
	return out.Grant, out.Found, nil
}

// RecoverGrantRaw satisfies blindvoucher.GrantRecoverer.
func (c *HTTPClient) RecoverGrantRaw(ctx context.Context, v *blindvoucher.BlindVoucher, auth *blindvoucher.RedeemAuthorization) (string, []byte, bool, error) {
	g, found, err := c.RecoverGrantByVoucher(ctx, v, auth)
	if err != nil || !found || g == nil {
		return "", nil, found, err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return "", nil, false, err
	}
	return g.GrantHash, raw, true, nil
}

func (c *HTTPClient) SettleReceipt(ctx context.Context, rcpt *onionmeter.LinkReceipt) (*onionmeter.SettlementResult, error) {
	var out onionmeter.SettlementResult
	if err := c.doJSONWithToken(ctx, http.MethodPost, "/v1/receipts/settle", "", rcpt, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPClient) ClaimGrantRefund(ctx context.Context, grantHash string, auth *blindvoucher.RefundAuthorization) (*RefundResult, error) {
	var out RefundResult
	err := c.doJSONWithToken(ctx, http.MethodPost, "/v1/refunds/grant", "", map[string]any{
		"grant_hash": grantHash, "auth": auth,
	}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPClient) RefundUnusedVoucher(ctx context.Context, v *blindvoucher.BlindVoucher, auth *blindvoucher.RefundAuthorization) (*RefundResult, error) {
	var out RefundResult
	err := c.doJSONWithToken(ctx, http.MethodPost, "/v1/refunds/voucher", "", map[string]any{
		"voucher": v, "auth": auth,
	}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPClient) doJSONWithToken(ctx context.Context, method, path, token string, reqBody, respBody any) error {
	return c.doJSONWithHeaders(ctx, method, path, token, nil, reqBody, respBody)
}

func (c *HTTPClient) doJSONWithHeaders(ctx context.Context, method, path, token string, headers map[string]string, reqBody, respBody any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if strings.TrimSpace(token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	}
	for k, v := range headers {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			req.Header.Set(k, strings.TrimSpace(v))
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return fmt.Errorf("escrow http %d: %s", resp.StatusCode, e.Error)
		}
		return fmt.Errorf("escrow http %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if respBody != nil && len(raw) > 0 {
		return json.Unmarshal(raw, respBody)
	}
	return nil
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func statusForErr(err error) int {
	var jpErr *JournalPersistError
	if errors.As(err, &jpErr) {
		return http.StatusInternalServerError
	}
	var rpcVerErr *TxRPCVerificationError
	if errors.As(err, &rpcVerErr) {
		return http.StatusBadGateway
	}
	var toErr *TxTimeoutError
	if errors.As(err, &toErr) {
		return http.StatusGatewayTimeout
	}
	var dblErr *DepositBalanceLookupError
	if errors.As(err, &dblErr) {
		return http.StatusBadGateway
	}
	var revErr *TxRevertedError
	if errors.As(err, &revErr) {
		return http.StatusUnprocessableEntity
	}
	switch {
	case errors.Is(err, ErrDisputeUnsupportedOnEVM), errors.Is(err, ErrSingleMintUnsupportedOnEVM):
		return http.StatusNotImplemented
	case errors.Is(err, ErrPaused):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrIdempotencyConflict), errors.Is(err, ErrNullifierAlreadyUsed), errors.Is(err, ErrAlreadyRefunded), errors.Is(err, ErrActiveDispute):
		return http.StatusConflict
	case errors.Is(err, ErrKeySetNotFound), errors.Is(err, ErrGrantNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrMissingIdempotencyKey):
		return http.StatusBadRequest
	default:
		return http.StatusBadRequest
	}
}
