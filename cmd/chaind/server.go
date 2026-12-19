package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"dvpn-sim/internal/chainstore"
)

const maxBodyBytes = 1 << 20 // 1 MiB is far more than any request needs.

// newMux wires the chaind HTTP API onto a store. It contains no consensus or
// networking logic: the store is a single-process simulated ledger.
//
// Success responses are 200 with {"ok":true,...}. Errors are
// {"ok":false,"error":"..."} with 400 (invalid/low stake/inactive/negative/
// missing or mismatched audit), 401 (bad settlement or auditor signature),
// 404 (unknown node), 409 (duplicate node/epoch) or 405 (wrong method).
func newMux(store *chainstore.Store) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		var req chainstore.RegisterRequest
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		node, err := store.Register(req)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": node})
	})
	mux.HandleFunc("/grant", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		var req chainstore.GrantRequest
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		record, err := store.RegisterGrant(req)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "grant": record})
	})
	mux.HandleFunc("/settle", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		var req chainstore.SettleRequest
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		settlement, err := store.Settle(req)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settlement": settlement})
	})
	mux.HandleFunc("/stake", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		var req chainstore.StakeRequest
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		node, err := store.UpdateStake(req)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": node})
	})
	mux.HandleFunc("/settlement", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		q := r.URL.Query()
		session, node := q.Get("session"), q.Get("node")
		if session == "" || node == "" {
			writeError(w, http.StatusBadRequest, fmt.Errorf("session and node are required"))
			return
		}
		epoch, err := strconv.ParseInt(q.Get("epoch"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid epoch %q", q.Get("epoch")))
			return
		}
		status, err := store.SettlementStatusForScope(q.Get("client"), session, node, epoch, q.Get("direction"), q.Get("link"))
		if err != nil {
			writeStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"found":      status.Found,
			"status":     status.Status,
			"settlement": status.Settlement,
		})
	})
	mux.HandleFunc("/state", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		writeJSON(w, http.StatusOK, store.Snapshot())
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"status":         "ok",
			"service":        "chaind",
			"mode":           "simulated-ledger",
			"version":        chainstore.StateVersion,
			"audit_required": store.AuditRequired(),
		})
	})
	return mux
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, fmt.Errorf("method %s not allowed", r.Method))
	return false
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	body := http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("request body must contain exactly one JSON object")
	}
	return nil
}

func writeStoreError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, chainstore.ErrDuplicateNode), errors.Is(err, chainstore.ErrDuplicateEpoch),
		errors.Is(err, chainstore.ErrAuditReused), errors.Is(err, chainstore.ErrClientBinding),
		errors.Is(err, chainstore.ErrPubBound), errors.Is(err, chainstore.ErrGrantSuperseded),
		errors.Is(err, chainstore.ErrGrantVersion), errors.Is(err, chainstore.ErrGrantShrink),
		errors.Is(err, chainstore.ErrSessionOwned), errors.Is(err, chainstore.ErrSessionAmbiguous):
		status = http.StatusConflict
	case errors.Is(err, chainstore.ErrUnknownNode):
		status = http.StatusNotFound
	case errors.Is(err, chainstore.ErrBadSignature), errors.Is(err, chainstore.ErrBadAudit):
		status = http.StatusUnauthorized
	case errors.Is(err, chainstore.ErrInvalidRequest),
		errors.Is(err, chainstore.ErrLowStake),
		errors.Is(err, chainstore.ErrInactiveNode),
		errors.Is(err, chainstore.ErrNegativeValue),
		errors.Is(err, chainstore.ErrAuditRequired),
		errors.Is(err, chainstore.ErrAuditMismatch),
		errors.Is(err, chainstore.ErrInvalidEpoch),
		errors.Is(err, chainstore.ErrInvalidDirection),
		errors.Is(err, chainstore.ErrReverseAuthRequired),
		errors.Is(err, chainstore.ErrReverseAuthMismatch),
		errors.Is(err, chainstore.ErrAmountMismatch),
		errors.Is(err, chainstore.ErrGrantRequired),
		errors.Is(err, chainstore.ErrGrantMismatch),
		errors.Is(err, chainstore.ErrGrantCap),
		errors.Is(err, chainstore.ErrGrantExpired),
		errors.Is(err, chainstore.ErrOverflow):
		status = http.StatusBadRequest
	}
	writeError(w, status, err)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
