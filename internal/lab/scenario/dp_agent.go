package scenario

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"dvpn-sim/internal/lab/supervisor"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/runtimeview"
)

const (
	DPControlTokenHeader = "X-DVPN-DP-Token"
	DPControlTokenEnv    = "DVPN_DP_CONTROL_TOKEN"
)

// DPStartInfraReq initializes VCA, veth/client netns, DHT, DKG, AS, private
// route directory, matrixgate, and the local HTTP test target inside unshare -Urnm.
type DPStartInfraReq struct {
	Transfer          TransferConfig    `json:"transfer"`
	RunID             string            `json:"run_id"`
	PaddingMode       string            `json:"padding_mode"`
	RequireEscrow     bool              `json:"require_escrow"`
	EscrowPort        int               `json:"escrow_port,omitempty"`
	EscrowBridgeSock  string            `json:"escrow_bridge_sock,omitempty"`
	EscrowPubHex      string            `json:"escrow_pub_hex,omitempty"`
	TelemetryEndpoint string            `json:"telemetry_endpoint,omitempty"`
	TelemetryTokens   map[string]string `json:"telemetry_tokens,omitempty"` // senderID -> token
}

// DPRelayIdentity holds public metadata for one relay inside the data-plane netns.
type DPRelayIdentity struct {
	RelayID       string `json:"relay_id"`
	ListenAddr    string `json:"listen_addr"`
	X25519PubHex  string `json:"x25519_pub_hex"`
	ReceiptPubHex string `json:"receipt_pub_hex"`
	AS            string `json:"as"`
	Tier          string `json:"tier"`
}

// DPStartInfraResp returns verified public topology metadata to the host Supervisor.
type DPStartInfraResp struct {
	EntryAddr  string                     `json:"entry_addr"`
	GatePort   int                        `json:"gate_port"`
	HTTPPort   int                        `json:"http_port"`
	LeafSHA256 string                     `json:"leaf_sha256"`
	Hops       []runtimeview.HopSummary   `json:"hops"`
	Relays     map[string]DPRelayIdentity `json:"relays"`
	Processes  []supervisor.ProcessInfo   `json:"processes"`
}

// DPConnectClientReq dials the 3-hop onion circuit from inside the client netns.
type DPConnectClientReq struct {
	RefreshRoute bool   `json:"refresh_route,omitempty"`
	VouchersPath string `json:"vouchers_path,omitempty"`
	JournalPath  string `json:"journal_path,omitempty"`
	FundedOut    string `json:"funded_out,omitempty"`
	GrantTTLSec  int    `json:"grant_ttl_sec,omitempty"`
	MaxBytes     uint64 `json:"max_bytes,omitempty"`
	PricePerByte uint64 `json:"price_per_byte,omitempty"`
}

// DPConnectClientResp reports verified circuit establishment.
type DPConnectClientResp struct {
	Connected bool                     `json:"connected"`
	EntryAddr string                   `json:"entry_addr"`
	Hops      []runtimeview.HopSummary `json:"hops"`
	LogTail   string                   `json:"log_tail,omitempty"`
}

// DPTrafficReq triggers a real HTTP request through the client TUN -> 3-hop onion tunnel.
type DPTrafficReq struct {
	PayloadBytes int `json:"payload_bytes"`
}

// DPTrafficResp captures real observed HTTP tunnel metrics.
type DPTrafficResp struct {
	StartedUS    int64  `json:"started_us"`
	OK           bool   `json:"ok"`
	HTTPStatus   int    `json:"http_status"`
	BodyBytes    int    `json:"body_bytes"`
	BodyPrefix   string `json:"body_prefix"`
	PayloadBytes int    `json:"payload_bytes"`
	HeadersUS    int64  `json:"headers_us"`
	TotalUS      int64  `json:"total_us"`
	LatencyMS    int64  `json:"latency_ms"`
	TargetURL    string `json:"target_url"`
	Error        string `json:"error,omitempty"`
}

// DPRelayActionReq starts, stops, or restarts one specific relay process.
type DPRelayActionReq struct {
	RelayID string `json:"relay_id"`
	Action  string `json:"action"` // start | stop | restart
}

// dpManagedProc tracks one subprocess spawned inside the isolated data-plane netns.
type dpManagedProc struct {
	info supervisor.ProcessInfo
	cmd  *exec.Cmd
	logF *os.File
	done chan struct{}
}

type dpAgent struct {
	runDir       string
	binDir       string
	selfBin      string
	controlSock  string
	controlToken string

	operation    sync.Mutex
	closing      bool
	mu           sync.Mutex
	procs        map[string]*dpManagedProc
	procOrder    []string
	clientNSPID  int
	httpSrv      *http.Server
	escrowBridge io.Closer
	infraReq     DPStartInfraReq
	asToken      string
	leafSHA      string
	echPath      string
	entryAddr    string
	gatePort     int
	httpPort     int
	hops         []runtimeview.HopSummary
	relayIDs     map[string]DPRelayIdentity
	infraReady   bool
	shutdownOnce sync.Once
	shutdownDone chan struct{}
}

// RunDPAgent runs the in-netns data-plane controller (executed under unshare -Urnm).
func RunDPAgent(controlSock, runDir, selfBin string) error {
	tok := strings.TrimSpace(os.Getenv(DPControlTokenEnv))
	if tok == "" {
		return errors.New("dp-agent: DVPN_DP_CONTROL_TOKEN env var is required")
	}
	if controlSock == "" || runDir == "" {
		return errors.New("dp-agent: -control-sock and -run-dir are required")
	}
	if selfBin == "" {
		if exe, err := os.Executable(); err == nil {
			selfBin = exe
		}
	}

	ag := &dpAgent{
		runDir:       runDir,
		binDir:       filepath.Join(runDir, "bin"),
		selfBin:      selfBin,
		controlSock:  controlSock,
		controlToken: tok,
		procs:        make(map[string]*dpManagedProc),
		relayIDs:     make(map[string]DPRelayIdentity),
		gatePort:     17643,
		httpPort:     18981,
		shutdownDone: make(chan struct{}),
	}

	if err := supervisor.ValidateUnixSocketPath(controlSock); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(controlSock), 0o700); err != nil {
		return err
	}
	_ = os.Remove(controlSock)
	ln, err := net.Listen("unix", controlSock)
	if err != nil {
		return fmt.Errorf("dp-agent: listen unix %s: %w", controlSock, err)
	}
	if err := os.Chmod(controlSock, 0o600); err != nil {
		_ = ln.Close()
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", ag.authWrap(ag.handleHealth))
	mux.HandleFunc("/start-infra", ag.authWrap(ag.handleStartInfra))
	mux.HandleFunc("/start-relays", ag.authWrap(ag.handleStartRelays))
	mux.HandleFunc("/relay-action", ag.authWrap(ag.handleRelayAction))
	mux.HandleFunc("/connect-client", ag.authWrap(ag.handleConnectClient))
	mux.HandleFunc("/disconnect-client", ag.authWrap(ag.handleDisconnectClient))
	mux.HandleFunc("/flush-receipts", ag.authWrap(ag.handleFlushReceipts))
	mux.HandleFunc("/send-traffic", ag.authWrap(ag.handleSendTraffic))
	mux.HandleFunc("/status", ag.authWrap(ag.handleStatus))
	mux.HandleFunc("/shutdown", ag.authWrap(ag.handleShutdown))

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			ag.operation.Lock()
			ag.shutdownAll()
			ag.operation.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		case <-ag.shutdownDone:
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}
	}()

	err = srv.Serve(ln)
	_ = os.Remove(controlSock)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// RunHTTPProbe performs a direct (no-proxy) HTTP GET and prints a JSON DPTrafficResp.
// Invoked inside client netns via nsenter so traffic traverses real TUN -> 3-hop onion!
func RunHTTPProbe(targetURL string, timeout time.Duration) error {
	out, err := probeHTTP(targetURL, timeout)
	if err != nil {
		out.Error = err.Error()
	}
	if encErr := json.NewEncoder(os.Stdout).Encode(out); encErr != nil {
		return encErr
	}
	return err
}

func probeBody(n int) []byte {
	const pattern = "0123456789abcdef"
	return []byte("SCHEME-A-BLIND-VOUCHER-ESCROW-OK:" + strings.Repeat(pattern, (n+15)/16)[:n] + "\n")
}

func probeHTTP(targetURL string, timeout time.Duration) (DPTrafficResp, error) {
	out := DPTrafficResp{TargetURL: targetURL}
	u, err := url.Parse(targetURL)
	if err != nil {
		return out, err
	}
	n, err := strconv.Atoi(u.Query().Get("bytes"))
	if err != nil || n < 64 || n > 256*1024 {
		return out, errors.New("probe requires bytes=64..262144")
	}
	out.PayloadBytes = n
	expected := probeBody(n)
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	out.StartedUS = start.UnixMicro()
	resp, err := cli.Get(targetURL)
	if err != nil {
		out.TotalUS = time.Since(start).Microseconds()
		return out, err
	}
	out.HeadersUS = time.Since(start).Microseconds()
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(expected)+1)))
	out.TotalUS = time.Since(start).Microseconds()
	out.LatencyMS = out.TotalUS / 1000
	out.HTTPStatus = resp.StatusCode
	out.BodyBytes = len(body)
	if err != nil {
		return out, err
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(expected, body) {
		return out, fmt.Errorf("unexpected HTTP %d or incorrect test body (%d B)", resp.StatusCode, len(body))
	}
	out.BodyPrefix = string(body[:min(48, len(body))])
	out.OK = true
	return out, nil
}

func (a *dpAgent) authWrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimSpace(r.Header.Get(DPControlTokenHeader))
		if len(tok) == 0 || subtle.ConstantTimeCompare([]byte(tok), []byte(a.controlToken)) != 1 {
			http.Error(w, "unauthorized dp-agent control request", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/health" && r.URL.Path != "/status" {
			a.operation.Lock()
			defer a.operation.Unlock()
			if a.closing || r.Context().Err() != nil {
				http.Error(w, "operation canceled", http.StatusConflict)
				return
			}
		}
		next(w, r)
	}
}

func writeDPJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *dpAgent) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeDPJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *dpAgent) handleStatus(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	ready := a.infraReady
	a.mu.Unlock()
	writeDPJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"ready":     ready,
		"processes": a.snapshotProcs(),
	})
}

func (a *dpAgent) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	a.shutdownAll()
	writeDPJSON(w, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(50 * time.Millisecond)
		a.shutdownOnce.Do(func() { close(a.shutdownDone) })
	}()
}

func (a *dpAgent) startProc(name, role, bin string, args []string, extraEnv []string, listenAddr, logPath string) error {
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = a.runDir
	env := cleanProxyEnv(os.Environ())
	env = append(env, extraEnv...)
	cmd.Env = env
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return fmt.Errorf("start %s: %w", name, err)
	}
	mp := &dpManagedProc{
		info: supervisor.ProcessInfo{
			Name:       name,
			Role:       role,
			State:      runtimeview.ProcessRunning,
			PID:        cmd.Process.Pid,
			ListenAddr: listenAddr,
			LogFile:    filepath.Base(logPath),
			StartedAt:  time.Now().UTC(),
		},
		cmd:  cmd,
		logF: lf,
		done: make(chan struct{}),
	}
	a.mu.Lock()
	if _, exists := a.procs[name]; !exists {
		a.procOrder = append(a.procOrder, name)
	}
	a.procs[name] = mp
	a.mu.Unlock()

	go func() {
		werr := cmd.Wait()
		_ = lf.Close()
		a.mu.Lock()
		mp.info.StoppedAt = time.Now().UTC()
		code := 0
		if werr != nil {
			var ee *exec.ExitError
			if errors.As(werr, &ee) {
				code = ee.ExitCode()
			} else {
				code = -1
			}
			if mp.info.State != runtimeview.ProcessStopping {
				mp.info.State = runtimeview.ProcessFailed
				mp.info.LastError = runtimeview.SanitizeString(werr.Error())
			} else {
				mp.info.State = runtimeview.ProcessStopped
			}
		} else {
			mp.info.State = runtimeview.ProcessStopped
		}
		mp.info.ExitCode = &code
		a.mu.Unlock()
		close(mp.done)
	}()
	return nil
}

func (a *dpAgent) stopProc(name string, grace time.Duration) {
	if grace <= 0 {
		grace = 4 * time.Second
	}
	a.mu.Lock()
	mp, ok := a.procs[name]
	if !ok || mp.cmd == nil || mp.cmd.Process == nil {
		a.mu.Unlock()
		return
	}
	select {
	case <-mp.done:
		a.mu.Unlock()
		return
	default:
	}
	mp.info.State = runtimeview.ProcessStopping
	pid := mp.cmd.Process.Pid
	doneCh := mp.done
	a.mu.Unlock()

	_ = syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-doneCh:
	case <-time.After(grace):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
		}
	}
}

func (a *dpAgent) signalProc(name string, sig syscall.Signal) bool {
	a.mu.Lock()
	mp, ok := a.procs[name]
	a.mu.Unlock()
	if !ok || mp.cmd == nil || mp.cmd.Process == nil {
		return false
	}
	select {
	case <-mp.done:
		return false
	default:
	}
	// Signal direct process (or nsenter's child via process group -pid).
	return syscall.Kill(-mp.cmd.Process.Pid, sig) == nil
}

func (a *dpAgent) isProcAlive(name string) bool {
	a.mu.Lock()
	mp, ok := a.procs[name]
	a.mu.Unlock()
	if !ok || mp.cmd == nil {
		return false
	}
	select {
	case <-mp.done:
		return false
	default:
		return true
	}
}

func (a *dpAgent) snapshotProcs() []supervisor.ProcessInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]supervisor.ProcessInfo, 0, len(a.procOrder))
	for _, n := range a.procOrder {
		if mp, ok := a.procs[n]; ok {
			out = append(out, mp.info)
		}
	}
	return out
}

func (a *dpAgent) runCmd(bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	cmd.Dir = a.runDir
	cmd.Env = cleanProxyEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s failed: %w", filepath.Base(bin), err)
	}
	return string(out), nil
}

func (a *dpAgent) handleStartInfra(w http.ResponseWriter, r *http.Request) {
	var req DPStartInfraReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeDPJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if req.PaddingMode == "" {
		req.PaddingMode = "fixed"
	}
	a.mu.Lock()
	a.infraReq = req
	a.mu.Unlock()

	workDir := filepath.Join(a.runDir, "work")
	logsDir := filepath.Join(a.runDir, "logs")
	_ = os.MkdirAll(workDir, 0o700)
	_ = os.MkdirAll(logsDir, 0o700)

	// 1. Setup netns loopback + child client netns + veth pair.
	if _, err := a.runCmd("ip", "link", "set", "lo", "up"); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err := a.startProc("client-netns", "infra", "unshare", []string{"-n", "sleep", "86400"}, nil, "", filepath.Join(logsDir, "client-netns.log")); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	time.Sleep(250 * time.Millisecond)
	a.mu.Lock()
	cnsPID := a.procs["client-netns"].info.PID
	a.clientNSPID = cnsPID
	a.mu.Unlock()
	cnsStr := strconv.Itoa(cnsPID)

	_, _ = a.runCmd("ip", "link", "del", "veth-lab-host")
	for _, cmdArgs := range [][]string{
		{"link", "add", "veth-lab-host", "type", "veth", "peer", "name", "veth-lab-cli"},
		{"link", "set", "veth-lab-cli", "netns", cnsStr},
		{"addr", "add", "10.202.0.1/24", "dev", "veth-lab-host"},
		{"link", "set", "veth-lab-host", "up"},
	} {
		if _, err := a.runCmd("ip", cmdArgs...); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	for _, cmdArgs := range [][]string{
		{"-t", cnsStr, "-n", "ip", "link", "set", "lo", "up"},
		{"-t", cnsStr, "-n", "ip", "addr", "add", "10.202.0.2/24", "dev", "veth-lab-cli"},
		{"-t", cnsStr, "-n", "ip", "link", "set", "veth-lab-cli", "up"},
	} {
		if _, err := a.runCmd("nsenter", cmdArgs...); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}

	// 2. If Escrow bridge is configured, start netns TCP 127.0.0.1:<escrowPort> -> UDS bridge.
	if req.EscrowBridgeSock != "" && req.EscrowPort > 0 {
		br, err := supervisor.StartTCPToUDSBridge(fmt.Sprintf("127.0.0.1:%d", req.EscrowPort), req.EscrowBridgeSock)
		if err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "escrow bridge: " + err.Error()})
			return
		}
		a.mu.Lock()
		a.escrowBridge = br
		a.mu.Unlock()
	}

	// 3. Virtual CA + leaf pin.
	vcaDir := filepath.Join(workDir, "vca")
	if _, err := a.runCmd(filepath.Join(a.binDir, "vca"), "init", "-out", vcaDir); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	issueOut, err := a.runCmd(filepath.Join(a.binDir, "vca"), "issue", "-ca", vcaDir, "-name", "dvpn.local", "-out", vcaDir)
	if err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	var leafSHA string
	for _, line := range strings.Split(issueOut, "\n") {
		if idx := strings.Index(line, "leaf sha256: "); idx >= 0 {
			leafSHA = strings.TrimSpace(line[idx+len("leaf sha256: "):])
			break
		}
	}
	if leafSHA == "" {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "missing leaf sha256 from vca"})
		return
	}
	a.leafSHA = leafSHA

	// 4. Start 3-node DHT + 3-node 2-of-3 DKG + 3 authenticated AS nodes.
	if err := a.startProc("dht-1", "infra", filepath.Join(a.binDir, "dhtnode"), []string{"-addr", "127.0.0.1:19601"}, nil, "127.0.0.1:19601", filepath.Join(logsDir, "dht-1.log")); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	time.Sleep(150 * time.Millisecond)
	if err := a.startProc("dht-2", "infra", filepath.Join(a.binDir, "dhtnode"), []string{"-addr", "127.0.0.1:19602", "-join", "127.0.0.1:19601"}, nil, "127.0.0.1:19602", filepath.Join(logsDir, "dht-2.log")); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	time.Sleep(120 * time.Millisecond)
	if err := a.startProc("dht-3", "infra", filepath.Join(a.binDir, "dhtnode"), []string{"-addr", "127.0.0.1:19603", "-join", "127.0.0.1:19601"}, nil, "127.0.0.1:19603", filepath.Join(logsDir, "dht-3.log")); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	time.Sleep(250 * time.Millisecond)

	dkgData := filepath.Join(workDir, "dkgd")
	for i := 0; i < 3; i++ {
		addr := fmt.Sprintf("127.0.0.1:1765%d", i)
		if err := a.startProc(fmt.Sprintf("dkgd-%d", i), "infra", filepath.Join(a.binDir, "dkgd"),
			[]string{"-index", strconv.Itoa(i), "-listen", addr, "-data", filepath.Join(dkgData, fmt.Sprintf("as%d", i))},
			nil, addr, filepath.Join(logsDir, fmt.Sprintf("dkgd-%d.log", i))); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	time.Sleep(400 * time.Millisecond)
	manifestPath := filepath.Join(workDir, "dkg-manifest.json")
	reportPath := filepath.Join(workDir, "dkg-report.json")
	if _, err := a.runCmd(filepath.Join(a.binDir, "dkgctl"), "manifest",
		"-nodes", "0=http://127.0.0.1:17650,1=http://127.0.0.1:17651,2=http://127.0.0.1:17652",
		"-threshold", "2", "-out", manifestPath); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	dkgOut, err := a.runCmd(filepath.Join(a.binDir, "dkgctl"), "run", "-manifest", manifestPath, "-out", reportPath)
	if err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	var dkgSession string
	for _, field := range strings.Fields(dkgOut) {
		if strings.HasPrefix(field, "session=") {
			dkgSession = strings.TrimPrefix(field, "session=")
			break
		}
	}
	if dkgSession == "" {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "could not parse DKG session from: " + dkgOut})
		return
	}
	if _, err := a.runCmd(filepath.Join(a.binDir, "dkgexport"), "-data", dkgData, "-session", dkgSession, "-out", workDir); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	var asTokBytes [32]byte
	_, _ = rand.Read(asTokBytes[:])
	a.asToken = hex.EncodeToString(asTokBytes[:])
	dkgFile := filepath.Join(workDir, "dkg.json")
	for i := 0; i < 3; i++ {
		addr := fmt.Sprintf("127.0.0.1:1768%d", i)
		if err := a.startProc(fmt.Sprintf("as-%d", i), "infra", filepath.Join(a.binDir, "asnode"),
			[]string{
				"-share", filepath.Join(workDir, "as-shares", fmt.Sprintf("as%d-share.json", i)),
				"-dkg", dkgFile, "-listen", addr, "-auth-token", a.asToken, "-require-shuffle",
			}, nil, addr, filepath.Join(logsDir, fmt.Sprintf("as-%d.log", i))); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	time.Sleep(350 * time.Millisecond)

	// 5. Private init for 3 relays + 2 clients, committee-signed directory, private route assignment.
	mlBin := filepath.Join(a.binDir, "matrixlab")
	relaySpecs := []struct {
		label, addr, asName, opID, tier, stake string
	}{
		{"relay-1", "10.202.0.1:18401", "AS1", "op-1", "standard", "2000"},
		{"relay-2", "10.202.0.1:18402", "AS2", "op-2", "standard", "2000"},
		{"relay-3", "10.202.0.1:18403", "AS3", "op-3", "high_assurance", "3000"},
	}
	for _, rs := range relaySpecs {
		if _, err := a.runCmd(mlBin, "init", "-private", "-label", rs.label, "-kind", "relay",
			"-ip", rs.addr, "-tun-ip", "10.97.0.1/24", "-as", rs.asName,
			"-operator-id", rs.opID, "-tier", rs.tier, "-stake", rs.stake, "-out", workDir); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		xPub, rcptPub, perr := readRelayPublicKeys(filepath.Join(workDir, "priv-"+rs.label+".json"))
		if perr != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": perr.Error()})
			return
		}
		// Copy each relay's private file into its isolated 0700 relay directory (0600).
		rPrivSrc := filepath.Join(workDir, "priv-"+rs.label+".json")
		rPrivDst := filepath.Join(a.runDir, "relays", rs.label, "priv-"+rs.label+".json")
		raw, rerr := os.ReadFile(rPrivSrc)
		if rerr != nil || os.WriteFile(rPrivDst, raw, 0600) != nil {
			writeDPJSON(w, 500, map[string]any{"error": "relay initialization failed"})
			return
		}
		a.relayIDs[rs.label] = DPRelayIdentity{
			RelayID:       rs.label,
			ListenAddr:    rs.addr,
			X25519PubHex:  xPub,
			ReceiptPubHex: rcptPub,
			AS:            rs.asName,
			Tier:          rs.tier,
		}
	}
	for idx, c := range []struct{ label, ip string }{{"client-1", "10.97.0.2"}, {"client-2", "10.97.0.3"}} {
		_ = idx
		if _, err := a.runCmd(mlBin, "init", "-private", "-label", c.label, "-kind", "client",
			"-ip", c.ip, "-tun-ip", c.ip+"/24", "-dht", "127.0.0.1:19601", "-dkg", dkgFile, "-out", workDir); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}

	dirPath := filepath.Join(workDir, "directory.json")
	if _, err := a.runCmd(mlBin, "sign-directory", "-dir", workDir, "-dkg", dkgFile,
		"-as0", "http://127.0.0.1:17680", "-as1", "http://127.0.0.1:17681", "-as-token", a.asToken,
		"-epoch", "1", "-ttl", "30m", "-dht", "127.0.0.1:19601", "-out", dirPath); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	if err := a.assignAndFetchRoute(); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	// 6. Start TLS 1.3 + ECH matrixgate in front of Entry.
	if err := a.startMatrixGate(); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	// 7. Start pure-Go local HTTP test target inside the data-plane netns.
	if err := a.startHTTPTarget(); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	a.mu.Lock()
	a.infraReady = true
	a.mu.Unlock()
	writeDPJSON(w, http.StatusOK, DPStartInfraResp{
		EntryAddr:  a.entryAddr,
		GatePort:   a.gatePort,
		HTTPPort:   a.httpPort,
		LeafSHA256: a.leafSHA,
		Hops:       a.hops,
		Relays:     a.relayIDs,
		Processes:  a.snapshotProcs(),
	})
}

func (a *dpAgent) assignAndFetchRoute() error {
	workDir := filepath.Join(a.runDir, "work")
	mlBin := filepath.Join(a.binDir, "matrixlab")
	dkgFile := filepath.Join(workDir, "dkg.json")
	dirPath := filepath.Join(workDir, "directory.json")
	routePath := filepath.Join(workDir, "route-client-1.json")

	if _, err := a.runCmd(mlBin, "assign-private", "-dir", workDir, "-dkg", dkgFile, "-directory", dirPath,
		"-dht", "127.0.0.1:19601", "-as0", "http://127.0.0.1:17680", "-as1", "http://127.0.0.1:17681", "-as-token", a.asToken); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(workDir, "matrix.json")); err == nil {
		return errors.New("privacy violation: plaintext matrix.json must not exist")
	}
	if _, err := a.runCmd(mlBin, "fetch-route", "-priv", filepath.Join(workDir, "priv-client-1.json"),
		"-dkg", dkgFile, "-dht", "127.0.0.1:19601", "-out", routePath); err != nil {
		return err
	}
	raw, err := os.ReadFile(routePath)
	if err != nil {
		return err
	}
	var bundle privroute.ClientRouteBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return err
	}
	a.entryAddr = bundle.Hops[0].Addr
	a.hops = runtimeview.SummarizeRouteHops(&bundle)
	return nil
}

func (a *dpAgent) startMatrixGate() error {
	a.stopProc("matrixgate", 2*time.Second)
	workDir := filepath.Join(a.runDir, "work")
	logsDir := filepath.Join(a.runDir, "logs")
	vcaDir := filepath.Join(workDir, "vca")
	echPath := filepath.Join(workDir, "ech.bin")
	_ = os.Remove(echPath)
	a.echPath = echPath

	framing := "fixed"
	if a.infraReq.PaddingMode == "probabilistic" {
		framing = "length"
	}
	logPath := filepath.Join(logsDir, "matrixgate.log")
	listenAddr := fmt.Sprintf("10.202.0.1:%d", a.gatePort)
	if err := a.startProc("matrixgate", "infra", filepath.Join(a.binDir, "matrixgate"),
		[]string{
			"-listen", listenAddr,
			"-entry", a.entryAddr,
			"-frame", "1200", "-framing", framing, "-max-frame", "1200",
			"-cert", filepath.Join(vcaDir, "leaf.pem"),
			"-key", filepath.Join(vcaDir, "leaf-key.pem"),
			"-tls-name", "dvpn.local", "-ech", "-ech-out", echPath,
		}, nil, listenAddr, logPath); err != nil {
		return err
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		raw, _ := os.ReadFile(logPath)
		st, serr := os.Stat(echPath)
		if a.isProcAlive("matrixgate") && bytes.Contains(raw, []byte("matrixgate listening on")) && serr == nil && st.Size() > 0 {
			return nil
		}
		time.Sleep(80 * time.Millisecond)
	}
	return errors.New("matrixgate did not become ready")
}

func (a *dpAgent) startHTTPTarget() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", a.httpPort))
	if err != nil {
		return fmt.Errorf("listen http target: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n := 6400
		if q := strings.TrimSpace(r.URL.Query().Get("bytes")); q != "" {
			if parsed, perr := strconv.Atoi(q); perr == nil && parsed >= 64 && parsed <= 256*1024 {
				n = parsed
			}
		}
		body := probeBody(n)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if delay := a.infraReq.Transfer.PaceMS; delay > 0 {
			for len(body) > 4096 {
				if _, err := w.Write(body[:4096]); err != nil {
					return
				}
				body = body[4096:]
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(time.Duration(delay) * time.Millisecond):
				}
			}
		}
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	a.mu.Lock()
	a.httpSrv = srv
	a.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (a *dpAgent) startOneRelay(relayID string) error {
	if _, ok := a.relayIDs[relayID]; !ok {
		return fmt.Errorf("unknown relay %q", relayID)
	}
	if a.isProcAlive(relayID) {
		return nil
	}
	workDir := filepath.Join(a.runDir, "work")
	logsDir := filepath.Join(a.runDir, "logs")
	relayDir := filepath.Join(a.runDir, "relays", relayID)
	_ = os.MkdirAll(relayDir, 0o700)

	args := []string{
		"onion-relay",
		"-priv", filepath.Join(relayDir, "priv-"+relayID+".json"),
		"-dkg", filepath.Join(workDir, "dkg.json"),
		"-tun", "-lab-exit-tun", "-tun-name", "dvpn-sa", "-tun-ip", "10.97.0.1/24", "-mtu", "800",
		"-padding-mode", a.infraReq.PaddingMode, "-frame", "1200",
		"-replay-log", filepath.Join(relayDir, "replay.jsonl"),
		"-meter", "-directory", filepath.Join(workDir, "directory.json"),
		"-meter-price", "3", "-meter-ack-interval", "2400",
		"-grants-out", filepath.Join(relayDir, "grants.json"),
		"-receipts-out", filepath.Join(relayDir, "receipts.json"),
		"-receipt-wal", filepath.Join(relayDir, "receipts.wal.jsonl"),
	}
	args = a.infraReq.Transfer.meterArgs(args)
	if a.infraReq.RequireEscrow {
		args = append(args,
			"-require-escrow",
			"-escrow-url", fmt.Sprintf("http://127.0.0.1:%d", a.infraReq.EscrowPort),
			"-escrow-pub", a.infraReq.EscrowPubHex,
		)
	}
	var extraEnv []string
	if a.infraReq.TelemetryEndpoint != "" {
		if tok := a.infraReq.TelemetryTokens[relayID]; tok != "" {
			args = append(args,
				"-telemetry-endpoint", a.infraReq.TelemetryEndpoint,
				"-telemetry-run-id", a.infraReq.RunID,
				"-telemetry-id", relayID,
				"-telemetry-interval", "1000ms",
			)
			extraEnv = append(extraEnv, runtimeview.TelemetryTokenEnv+"="+tok)
		}
	}
	logPath := filepath.Join(logsDir, relayID+".log")
	if err := a.startProc(relayID, "relay", filepath.Join(a.binDir, "matrixlab"), args, extraEnv, a.relayIDs[relayID].ListenAddr, logPath); err != nil {
		return err
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		raw, _ := os.ReadFile(logPath)
		if a.isProcAlive(relayID) && bytes.Contains(raw, []byte("listening on")) {
			return nil
		}
		if !a.isProcAlive(relayID) {
			return fmt.Errorf("%s exited early, check its local log", relayID)
		}
		time.Sleep(80 * time.Millisecond)
	}
	a.stopProc(relayID, 2*time.Second)
	return fmt.Errorf("%s did not become ready", relayID)
}

func (a *dpAgent) handleStartRelays(w http.ResponseWriter, _ *http.Request) {
	for _, rid := range []string{"relay-1", "relay-2", "relay-3"} {
		if err := a.startOneRelay(rid); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	writeDPJSON(w, http.StatusOK, map[string]any{"ok": true, "processes": a.snapshotProcs()})
}

func (a *dpAgent) handleRelayAction(w http.ResponseWriter, r *http.Request) {
	var req DPRelayActionReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeDPJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if !isKnownRelay(req.RelayID) {
		writeDPJSON(w, 400, map[string]any{"error": "unknown relay"})
		return
	}
	switch req.Action {
	case "start":
		if err := a.startOneRelay(req.RelayID); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	case "stop":
		a.stopProc(req.RelayID, 4*time.Second)
	case "restart":
		a.stopProc(req.RelayID, 4*time.Second)
		if err := a.startOneRelay(req.RelayID); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	default:
		writeDPJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unsupported relay action"})
		return
	}
	writeDPJSON(w, http.StatusOK, map[string]any{"ok": true, "processes": a.snapshotProcs()})
}

func (a *dpAgent) handleConnectClient(w http.ResponseWriter, r *http.Request) {
	var req DPConnectClientReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 128<<10)).Decode(&req); err != nil {
		writeDPJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if a.isProcAlive("onion-client") {
		writeDPJSON(w, http.StatusConflict, map[string]any{"error": "client already running, disconnect first"})
		return
	}
	// Release even when the previous client died without /disconnect-client.
	if err := a.releaseExit(); err != nil {
		writeDPJSON(w, 409, map[string]any{"error": err.Error()})
		return
	}
	if req.RefreshRoute {
		if err := a.assignAndFetchRoute(); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "refresh route: " + err.Error()})
			return
		}
		if err := a.startMatrixGate(); err != nil {
			writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "restart matrixgate: " + err.Error()})
			return
		}
	}

	workDir := filepath.Join(a.runDir, "work")
	logsDir := filepath.Join(a.runDir, "logs")
	clientDir := filepath.Join(a.runDir, "client")
	_ = os.MkdirAll(clientDir, 0o700)

	grantTTL := req.GrantTTLSec
	if grantTTL <= 0 {
		grantTTL = 120
	}
	maxBytes := req.MaxBytes
	if maxBytes == 0 {
		maxBytes = 9600
	}
	price := req.PricePerByte
	if price == 0 {
		price = 3
	}

	args := []string{
		"-t", strconv.Itoa(a.clientNSPID), "-n",
		filepath.Join(a.binDir, "matrixlab"), "onion-client",
		"-route", filepath.Join(workDir, "route-client-1.json"),
		"-tun", "dvpn0", "-tun-ip", "10.97.0.2/24", "-mtu", "800",
		"-tls", "-gateway", fmt.Sprintf("10.202.0.1:%d", a.gatePort),
		"-tls-name", "dvpn.local", "-pin", a.leafSHA, "-ech-config", a.echPath,
		"-padding-mode", a.infraReq.PaddingMode, "-frame", "1200",
		"-meter",
		"-meter-max-bytes", strconv.FormatUint(maxBytes, 10),
		"-meter-price", strconv.FormatUint(price, 10),
		"-meter-grant-ttl", fmt.Sprintf("%ds", grantTTL),
		"-meter-ack-interval", "2400",
		"-grants-out", filepath.Join(clientDir, "grants-client.json"),
		"-receipts-out", filepath.Join(clientDir, "receipts-client.json"),
		"-receipt-wal", filepath.Join(clientDir, "receipts-client.wal.jsonl"),
	}
	args = a.infraReq.Transfer.meterArgs(args)
	if a.infraReq.RequireEscrow {
		args = append(args, "-require-escrow", "-auto-renew")
		if a.infraReq.Transfer.streaming() {
			args = append(args, "-stream-stats", filepath.Join(clientDir, "stream-stats.json"))
		}
		if req.VouchersPath != "" {
			args = append(args, "-vouchers", req.VouchersPath)
		}
		if req.JournalPath != "" {
			args = append(args, "-journal", req.JournalPath)
		}
		if req.FundedOut != "" {
			args = append(args, "-funded-grants-out", req.FundedOut)
		}
	}
	var extraEnv []string
	if a.infraReq.TelemetryEndpoint != "" {
		if tok := a.infraReq.TelemetryTokens["client-alice"]; tok != "" {
			args = append(args,
				"-telemetry-endpoint", a.infraReq.TelemetryEndpoint,
				"-telemetry-run-id", a.infraReq.RunID,
				"-telemetry-id", "client-alice",
				"-telemetry-interval", "1000ms",
			)
			extraEnv = append(extraEnv, runtimeview.TelemetryTokenEnv+"="+tok)
		}
	}

	logPath := filepath.Join(logsDir, "client.log")
	if err := a.startProc("onion-client", "client", "nsenter", args, extraEnv, "10.97.0.2/24", logPath); err != nil {
		writeDPJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	ready := false
	defer func() {
		if !ready {
			a.stopProc("onion-client", 3*time.Second)
		}
	}()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && r.Context().Err() == nil {
		raw, _ := os.ReadFile(logPath)
		if a.isProcAlive("onion-client") && bytes.Contains(raw, []byte("TUN dvpn0 ready")) && bytes.Contains(raw, []byte("3-hop PFS circuit established")) {
			ready = true
			writeDPJSON(w, http.StatusOK, DPConnectClientResp{
				Connected: true,
				EntryAddr: a.entryAddr,
				Hops:      a.hops,
			})
			return
		}
		if !a.isProcAlive("onion-client") {
			writeDPJSON(w, http.StatusBadGateway, map[string]any{
				"ok":    false,
				"error": "onion-client exited during handshake, check local client log",
			})
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	writeDPJSON(w, http.StatusGatewayTimeout, map[string]any{
		"ok":    false,
		"error": "timeout waiting for 3-hop circuit establishment",
	})
}

func exitTUNPresent() (bool, error) {
	devices, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	for _, dev := range devices {
		if dev.Name == "dvpn-sa" {
			return true, nil
		}
	}
	return false, nil
}

// One single-queue TUN, opened lazily by whichever relay was the last exit.
// The next route is not known yet. Do not restart relays or discard their WAL.
func (a *dpAgent) releaseExit() error {
	if present, err := exitTUNPresent(); err != nil || !present {
		return err
	}
	if len(a.hops) != 3 {
		return errors.New("unknown previous exit")
	}
	for id, relay := range a.relayIDs {
		if relay.ListenAddr == a.hops[2].Addr {
			a.signalProc(id, syscall.SIGUSR2)
			break
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if present, err := exitTUNPresent(); err != nil || !present {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("previous exit still owns dvpn-sa, retry disconnect")
}

func (a *dpAgent) handleDisconnectClient(w http.ResponseWriter, _ *http.Request) {
	a.stopProc("onion-client", 5*time.Second)
	if a.isProcAlive("onion-client") {
		writeDPJSON(w, 409, map[string]any{"error": "client has not exited"})
		return
	}
	if err := a.releaseExit(); err != nil {
		writeDPJSON(w, 409, map[string]any{"error": err.Error()})
		return
	}
	// Also flush relays so their saved receipts reflect the closed circuit.
	time.Sleep(250 * time.Millisecond)
	for _, rid := range []string{"relay-1", "relay-2", "relay-3"} {
		a.signalProc(rid, syscall.SIGUSR1)
	}
	time.Sleep(150 * time.Millisecond)
	a.mu.Lock()
	var exitCode *int
	if p := a.procs["onion-client"]; p != nil {
		exitCode = p.info.ExitCode
	}
	a.mu.Unlock()
	writeDPJSON(w, http.StatusOK, map[string]any{"ok": true, "connected": false, "client_exit_code": exitCode})
}

func (a *dpAgent) handleFlushReceipts(w http.ResponseWriter, _ *http.Request) {
	a.signalProc("onion-client", syscall.SIGUSR1)
	time.Sleep(260 * time.Millisecond)
	for _, rid := range []string{"relay-1", "relay-2", "relay-3"} {
		a.signalProc(rid, syscall.SIGUSR1)
	}
	time.Sleep(180 * time.Millisecond)
	writeDPJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *dpAgent) handleSendTraffic(w http.ResponseWriter, r *http.Request) {
	var req DPTrafficReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || req.PayloadBytes < 64 || req.PayloadBytes > 256*1024 {
		writeDPJSON(w, 400, DPTrafficResp{Error: "invalid payload size"})
		return
	}
	if !a.isProcAlive("onion-client") {
		writeDPJSON(w, http.StatusConflict, DPTrafficResp{OK: false, Error: "client is not connected"})
		return
	}

	// Wake lazy Exit TUN with 1 ICMP echo (best effort, same as run_scheme_a_e2e.sh).
	_, _ = a.runCmd("nsenter", "-t", strconv.Itoa(a.clientNSPID), "-n", "ping", "-c", "1", "-W", "1", "10.97.0.1")
	time.Sleep(150 * time.Millisecond)

	targetURL := fmt.Sprintf("http://10.97.0.1:%d/?bytes=%d", a.httpPort, req.PayloadBytes)
	cmd := exec.CommandContext(r.Context(), "nsenter", "-t", strconv.Itoa(a.clientNSPID), "-n", a.selfBin, "http-probe", "-url", targetURL)
	cmd.Env = cleanProxyEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	var resp DPTrafficResp
	if jerr := json.Unmarshal(bytes.TrimSpace(out), &resp); jerr != nil {
		writeDPJSON(w, http.StatusBadGateway, DPTrafficResp{Error: "HTTP 探测进程未返回有效结果"})
		return
	}
	// Flush receipts down the 3-hop chain so UI immediately sees updated dual-signed receipts!
	a.signalProc("onion-client", syscall.SIGUSR1)
	time.Sleep(240 * time.Millisecond)
	for _, rid := range []string{"relay-1", "relay-2", "relay-3"} {
		a.signalProc(rid, syscall.SIGUSR1)
	}
	time.Sleep(160 * time.Millisecond)
	if err != nil || !resp.OK || resp.PayloadBytes != req.PayloadBytes || resp.BodyBytes != len(probeBody(req.PayloadBytes)) {
		writeDPJSON(w, http.StatusBadGateway, resp)
		return
	}
	writeDPJSON(w, http.StatusOK, resp)
}

func (a *dpAgent) shutdownAll() {
	if a.closing {
		return
	}
	a.closing = true
	// Strict reverse-tier shutdown: client -> relays -> gate/http -> infra -> bridge.
	a.stopProc("onion-client", 5*time.Second)
	for _, rid := range []string{"relay-1", "relay-2", "relay-3"} {
		a.stopProc(rid, 4*time.Second)
	}
	a.mu.Lock()
	hs := a.httpSrv
	br := a.escrowBridge
	a.httpSrv = nil
	a.escrowBridge = nil
	names := append([]string(nil), a.procOrder...)
	a.mu.Unlock()
	if hs != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = hs.Shutdown(ctx)
		cancel()
	}
	for i := len(names) - 1; i >= 0; i-- {
		n := names[i]
		if n == "onion-client" || strings.HasPrefix(n, "relay-") {
			continue
		}
		a.stopProc(n, 3*time.Second)
	}
	if br != nil {
		_ = br.Close()
	}
	_, _ = a.runCmd("ip", "link", "del", "veth-lab-host")
}

func cleanProxyEnv(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToLower(k) {
		case "http_proxy", "https_proxy", "all_proxy":
			continue
		default:
			out = append(out, kv)
		}
	}
	return append(out, "NO_PROXY=*")
}

func readRelayPublicKeys(privPath string) (x25519Hex, receiptPubHex string, err error) {
	raw, err := os.ReadFile(privPath)
	if err != nil {
		return "", "", err
	}
	var doc struct {
		Pub         []byte `json:"pub"`
		ReceiptPriv []byte `json:"receipt_priv"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", "", err
	}
	x25519Hex = hex.EncodeToString(doc.Pub)
	if len(doc.ReceiptPriv) == ed25519.SeedSize {
		priv := ed25519.NewKeyFromSeed(doc.ReceiptPriv)
		receiptPubHex = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	}
	return x25519Hex, receiptPubHex, nil
}
