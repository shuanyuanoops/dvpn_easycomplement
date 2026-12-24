package scenario

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/auth"
)

func chainPage(w http.ResponseWriter, r *http.Request, rpc, contract, expected string) {
	if r.Method != "GET" {
		writeAPIError(w, 405, "GET required")
		return
	}
	q := r.URL.Query()
	end, err := strconv.ParseUint(q.Get("end"), 10, 64)
	if q.Has("end") && err != nil {
		writeAPIError(w, 400, "块号无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	page, err := escrow.Inspect(ctx, rpc, contract, q.Get("q"), end)
	if err != nil {
		writeAPIError(w, 502, "查链失败，请检查本地 RPC、交易哈希或块号。"+err.Error())
		return
	}
	if expected != "" && !strings.EqualFold(page.CodeHash, expected) {
		writeAPIError(w, 502, "合约代码与本次部署不一致")
		return
	}
	writeAPIJSON(w, 200, page)
}

func (s *Server) handleChain(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	s.mgr.mu.RLock()
	evm := s.mgr.evmInfo
	s.mgr.mu.RUnlock()
	if evm == nil {
		writeAPIError(w, 409, "请先启动本地链。Go 本地账本没有 EVM 交易。")
		return
	}
	chainPage(w, r, evm.RPCURL, evm.ContractAddress, evm.RuntimeCodeHash)
}

// Standalone explorer has no Manager, wallet or scriptable RPC proxy.
func ServeExplorer(addr, rpc, contract string) error {
	ln, err := ListenLoopback(addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println("http://" + ln.Addr().String())
	srv := http.Server{ReadHeaderTimeout: 4 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Method != "GET" {
			http.Error(w, "GET required", 405)
			return
		}
		switch r.URL.Path {
		case "/":
			serveEmbedFile(w, "auditor/chain.html", "text/html; charset=utf-8")
		case "/static/styles.css":
			serveEmbedFile(w, "shared/styles.css", "text/css")
		case "/static/app.js":
			serveEmbedFile(w, "shared/app.js", "application/javascript")
		case "/auditor/chain.js":
			serveEmbedFile(w, "auditor/chain.js", "application/javascript")
		case "/api/auditor/chain":
			chainPage(w, r, rpc, contract, "")
		default:
			http.NotFound(w, r)
		}
	})}
	return srv.Serve(ln)
}
