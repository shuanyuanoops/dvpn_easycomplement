package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/runtimeview"
)

// ProcessInfo is the sanitized public status view of one managed subprocess.
type ProcessInfo struct {
	Name       string    `json:"name"`
	Role       string    `json:"role"`
	State      string    `json:"state"`
	PID        int       `json:"pid,omitempty"`
	ListenAddr string    `json:"listen_addr,omitempty"`
	LogFile    string    `json:"log_file,omitempty"`
	StartedAt  time.Time `json:"started_at,omitempty"`
	StoppedAt  time.Time `json:"stopped_at,omitempty"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
}

// ProcessSpec describes a subprocess managed by Supervisor.
type ProcessSpec struct {
	Name       string
	Role       string
	Binary     string
	Args       []string
	Dir        string
	Env        []string
	ListenAddr string
	LogPath    string
}

type managedProc struct {
	info    ProcessInfo
	cmd     *exec.Cmd
	logFile *os.File
	done    chan struct{}
}

// Supervisor tracks managed subprocesses, allocated ports, isolated binaries,
// and UDS bridges for one Lab run. It ONLY terminates PIDs/PGIDs it started.
type Supervisor struct {
	mu      sync.Mutex
	runID   string
	bus     *events.Bus
	procs   map[string]*managedProc
	order   []string
	bridges []io.Closer
}

// New creates a Supervisor bound to runID and an optional event bus.
func New(runID string, bus *events.Bus) *Supervisor {
	return &Supervisor{
		runID: runID,
		bus:   bus,
		procs: make(map[string]*managedProc),
	}
}

// AllocFreeTCPPort probes and returns an unused loopback TCP port.
func AllocFreeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

// BuildBinaries compiles the requested Go command packages strictly into binDir
// (never touching repository bin/).
func BuildBinaries(ctx context.Context, repoRoot, binDir string, targets map[string]string) error {
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}
	names := make([]string, 0, len(targets))
	for name := range targets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		pkg := targets[name]
		outPath := filepath.Join(binDir, name)
		cmd := exec.CommandContext(ctx, "go", "build", "-o", outPath, pkg)
		cmd.Dir = repoRoot
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("build %s (%s): %w: %s", name, pkg, err, strings.TrimSpace(string(out)))
		}
		_ = os.Chmod(outPath, 0o755)
	}
	return nil
}

// StartProcess launches a subprocess in its own process group, captures output
// to spec.LogPath, and publishes lifecycle state transitions to the event bus.
func (s *Supervisor) StartProcess(spec ProcessSpec) (ProcessInfo, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return ProcessInfo{}, errors.New("supervisor: process name required")
	}
	if err := os.MkdirAll(filepath.Dir(spec.LogPath), 0o700); err != nil {
		return ProcessInfo{}, err
	}
	lf, err := os.OpenFile(spec.LogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return ProcessInfo{}, err
	}

	cmd := exec.Command(spec.Binary, spec.Args...)
	cmd.Dir = spec.Dir
	cmd.Env = spec.Env
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}

	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return ProcessInfo{}, fmt.Errorf("supervisor: start %s: %w", name, err)
	}

	mp := &managedProc{
		info: ProcessInfo{
			Name:       name,
			Role:       spec.Role,
			State:      runtimeview.ProcessStarting,
			PID:        cmd.Process.Pid,
			ListenAddr: spec.ListenAddr,
			LogFile:    filepath.Base(spec.LogPath),
			StartedAt:  time.Now().UTC(),
		},
		cmd:     cmd,
		logFile: lf,
		done:    make(chan struct{}),
	}

	s.mu.Lock()
	if _, exists := s.procs[name]; !exists {
		s.order = append(s.order, name)
	}
	s.procs[name] = mp
	info := mp.info
	s.mu.Unlock()

	s.publishState(info)

	go func() {
		waitErr := cmd.Wait()
		_ = lf.Close()
		s.mu.Lock()
		mp.info.StoppedAt = time.Now().UTC()
		code := 0
		if waitErr != nil {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				code = ee.ExitCode()
			} else {
				code = -1
			}
			if mp.info.State != runtimeview.ProcessStopping {
				mp.info.State = runtimeview.ProcessFailed
				mp.info.LastError = runtimeview.SanitizeString(waitErr.Error())
			} else {
				mp.info.State = runtimeview.ProcessStopped
			}
		} else {
			mp.info.State = runtimeview.ProcessStopped
		}
		mp.info.ExitCode = &code
		finalInfo := mp.info
		s.mu.Unlock()
		close(mp.done)
		s.publishState(finalInfo)
	}()

	return info, nil
}

// MarkRunning transitions a managed process from STARTING to RUNNING after its
// readiness probe succeeds.
func (s *Supervisor) MarkRunning(name string) {
	s.mu.Lock()
	mp, ok := s.procs[name]
	if !ok {
		s.mu.Unlock()
		return
	}
	if mp.info.State == runtimeview.ProcessStarting {
		mp.info.State = runtimeview.ProcessRunning
		info := mp.info
		s.mu.Unlock()
		s.publishState(info)
		return
	}
	s.mu.Unlock()
}

// MarkExternal sets or updates a status entry for a process managed inside the
// isolated data-plane netns (dp-agent) so Lab Console displays full topology state.
// It only publishes process.state_changed when the process is newly registered or
// its observable state (State, PID, ListenAddr, LastError) actually changed.
func (s *Supervisor) MarkExternal(info ProcessInfo) {
	info.LastError = runtimeview.SanitizeString(info.LastError)
	s.mu.Lock()
	mp, ok := s.procs[info.Name]
	changed := !ok
	if !ok {
		s.order = append(s.order, info.Name)
		mp = &managedProc{done: make(chan struct{})}
		close(mp.done)
		s.procs[info.Name] = mp
	} else if mp.info.State != info.State || mp.info.PID != info.PID || mp.info.ListenAddr != info.ListenAddr || mp.info.LastError != info.LastError {
		changed = true
	}
	mp.info = info
	s.mu.Unlock()
	if changed {
		s.publishState(info)
	}
}

// IsAlive reports whether a directly managed subprocess has not yet exited.
func (s *Supervisor) IsAlive(name string) bool {
	s.mu.Lock()
	mp, ok := s.procs[name]
	s.mu.Unlock()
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

// StopProcess sends SIGTERM to the recorded process group and escalates to
// SIGKILL only for that exact PGID after grace elapses.
func (s *Supervisor) StopProcess(name string, grace time.Duration) error {
	if grace <= 0 {
		grace = 4 * time.Second
	}
	s.mu.Lock()
	mp, ok := s.procs[name]
	if !ok || mp.cmd == nil || mp.cmd.Process == nil {
		s.mu.Unlock()
		return nil
	}
	select {
	case <-mp.done:
		s.mu.Unlock()
		return nil
	default:
	}
	mp.info.State = runtimeview.ProcessStopping
	pid := mp.cmd.Process.Pid
	doneCh := mp.done
	info := mp.info
	s.mu.Unlock()

	s.publishState(info)
	_ = syscall.Kill(-pid, syscall.SIGTERM)

	select {
	case <-doneCh:
		return nil
	case <-time.After(grace):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		select {
		case <-doneCh:
			return nil
		case <-time.After(2 * time.Second):
			return fmt.Errorf("supervisor: process %s (pid=%d) did not exit after SIGKILL", name, pid)
		}
	}
}

// StopAll stops all bridges and directly managed subprocesses in reverse
// startup order (e.g., dp-agent -> escrowd -> anvil).
func (s *Supervisor) StopAll() {
	s.mu.Lock()
	names := append([]string(nil), s.order...)
	bridges := append([]io.Closer(nil), s.bridges...)
	s.bridges = nil
	s.mu.Unlock()

	for i := len(names) - 1; i >= 0; i-- {
		_ = s.StopProcess(names[i], 6*time.Second)
	}
	// External rows describe children owned by the stopped dp-agent.
	// They are display-only and must never be signalled by host PID.
	s.mu.Lock()
	for _, mp := range s.procs {
		if mp.cmd == nil && mp.info.State != runtimeview.ProcessFailed {
			mp.info.State = runtimeview.ProcessStopped
			mp.info.StoppedAt = time.Now().UTC()
		}
	}
	s.mu.Unlock()
	for _, br := range bridges {
		_ = br.Close()
	}
}

// Snapshot returns the sanitized ordered list of managed process states.
func (s *Supervisor) Snapshot() []ProcessInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ProcessInfo, 0, len(s.order))
	for _, name := range s.order {
		if mp, ok := s.procs[name]; ok {
			out = append(out, mp.info)
		}
	}
	return out
}

// PIDMap returns name -> pid for directly managed processes.
func (s *Supervisor) PIDMap() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]int, len(s.procs))
	for name, mp := range s.procs {
		if mp.info.PID > 0 {
			m[name] = mp.info.PID
		}
	}
	return m
}

func (s *Supervisor) publishState(info ProcessInfo) {
	if s.bus == nil {
		return
	}
	scope := runtimeview.ScopeLab
	switch {
	case info.Role == "client":
		scope = runtimeview.ScopeClient
	case strings.HasPrefix(info.Name, "relay-"):
		scope = runtimeview.RelayScope(info.Name)
	}
	m, err := runtimeview.StructToSanitizedMap(info)
	if err != nil {
		return
	}
	s.bus.Publish(s.runID, runtimeview.EventProcessStateChanged, scope, "supervisor", m)
}

// StartUDSToTCPBridge listens on a 0600 Unix Domain Socket on the host and
// forwards connections to tcpTarget (e.g., host escrowd 127.0.0.1:<port>), so
// isolated unshare -Urnm netns processes can reach host escrowd without exposing
// escrowd outside localhost.
func (s *Supervisor) StartUDSToTCPBridge(sockPath, tcpTarget string) error {
	if err := ValidateUnixSocketPath(sockPath); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("supervisor: listen uds bridge %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	cl := &bridgeCloser{ln: ln, sockPath: sockPath}
	s.mu.Lock()
	s.bridges = append(s.bridges, cl)
	s.mu.Unlock()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go pipeConn(c, "tcp", tcpTarget)
		}
	}()
	return nil
}

// StartTCPToUDSBridge listens on tcpListen (inside a child netns) and forwards
// every connection over UDS sockPath to the host bridge.
func StartTCPToUDSBridge(tcpListen, sockPath string) (io.Closer, error) {
	ln, err := net.Listen("tcp", tcpListen)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go pipeConn(c, "unix", sockPath)
		}
	}()
	return ln, nil
}

type bridgeCloser struct {
	ln       net.Listener
	sockPath string
}

func (b *bridgeCloser) Close() error {
	err := b.ln.Close()
	if b.sockPath != "" {
		_ = os.Remove(b.sockPath)
	}
	return err
}

func pipeConn(src net.Conn, dstNet, dstAddr string) {
	defer src.Close()
	dst, err := net.DialTimeout(dstNet, dstAddr, 3*time.Second)
	if err != nil {
		return
	}
	defer dst.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(src, dst)
		if cw, ok := src.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}
