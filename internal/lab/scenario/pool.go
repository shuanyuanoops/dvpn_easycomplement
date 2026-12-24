package scenario

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/supervisor"
	"dvpn-sim/internal/onioncircuit"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/torpath"
)

type PoolRow struct {
	ID       string `json:"id"`
	Node     string `json:"node"`
	State    string `json:"state"`
	Eligible bool   `json:"eligible"`
	External bool   `json:"external"`
	escrow.Bond
}
type Pool struct {
	Paused    bool      `json:"paused"`
	Reviewers int       `json:"reviewers"`
	Rows      []PoolRow `json:"rows"`
	Epoch     uint64    `json:"epoch"`
	Observed  time.Time `json:"observed"`
	Nonce     uint64    `json:"nonce"`
	Error     string    `json:"error,omitempty"`
}
type selection struct {
	Descriptors map[string]privroute.RelayDescriptor
	Telemetry   map[string]string
	Publish     bool
}
type selectionResult struct {
	Online map[string]bool
	Epoch  uint64
}

func poolIDs(ids map[string]DPRelayIdentity) []string {
	names := make([]string, 0, len(ids))
	for id := range ids {
		names = append(names, id)
	}
	if len(names) == 0 {
		return DefaultRelayIDs
	}
	sort.Strings(names)
	return names
}
func (m *Manager) knownRelay(id string) bool {
	if isKnownRelay(id) {
		return true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.relayIdentities[id]
	return ok
}
func externalNumber(id string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "relay-"))
	if err != nil || n < 6 || n > 65535-18400 || id != "relay-"+strconv.Itoa(n) {
		return 0
	}
	return n
}
func descriptor(rd *supervisor.RunDir, id string) (privroute.RelayDescriptor, [32]byte, error) {
	var d privroute.RelayDescriptor
	file := filepath.Join(rd.WorkDir, "desc-"+id+".json")
	if !isKnownRelay(id) {
		file = filepath.Join(rd.Path, "joins", id+".json")
	}
	st, err := os.Lstat(file)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
		return d, [32]byte{}, errors.New("bad descriptor file")
	}
	raw, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(raw, &d) != nil || d.Validate() != nil || len(d.ReceiptPub) != 32 {
		return d, [32]byte{}, errors.New("invalid relay descriptor")
	}
	if n := externalNumber(id); n > 0 {
		if d.Addr != fmt.Sprintf("10.202.0.1:%d", 18400+n) || d.AS != fmt.Sprintf("AS%d", n) || d.Tier != "standard" || d.Status != torpath.StatusNormal || d.Gateway != "" {
			return d, [32]byte{}, errors.New("invalid local endpoint")
		}
		if _, _, err = escrow.ParseCanonicalEVMAddress(d.OperatorID); err != nil {
			return d, [32]byte{}, err
		}
	}
	return d, escrow.Keccak256(raw), nil
}

// Serialized independently of web reads. A fresh chain lookup AND a positive
// UDP challenge are mandatory before every private assignment.
func (m *Manager) refreshPool(ctx context.Context, connect bool) (err error) {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()
	m.mu.RLock()
	rd, profile, dp, ready, token, tele := m.runDir, m.profile, m.dpClient, m.dpReady, m.dpControlToken, m.telemetrySrv
	current := m.relayIdentities
	m.mu.RUnlock()
	if rd == nil || (profile != ProfileEVMLocal && (profile != ProfileSchemeAEVMLocal || !ready || dp == nil)) {
		return nil
	}
	var snapshot Pool
	var checked bool
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.runDir != rd {
			return
		}
		if err != nil && !checked {
			m.pool.Error = "目录核验失败，禁止新建连接"
			return
		}
		snapshot.Observed = time.Now().UTC()
		m.pool = snapshot
	}()
	l, err := escrow.OpenLab(ctx, filepath.Join(rd.Path, "network.json"))
	if err != nil {
		return err
	}
	snapshot.Paused, err = l.Client.TreasuryPaused(ctx, l.Contract)
	if err != nil {
		return err
	}
	snapshot.Nonce, err = l.Nonce(ctx)
	if err != nil {
		return err
	}
	for i := 0; i < 3; i++ {
		c, e := net.DialTimeout("unix", filepath.Join(rd.IPCDir, fmt.Sprintf("v%d.sock", i)), 100*time.Millisecond)
		if e == nil {
			snapshot.Reviewers++
			c.Close()
		}
	}
	if profile == ProfileEVMLocal {
		return nil
	}
	ids := append([]string(nil), DefaultRelayIDs...)
	joins, _ := os.ReadDir(filepath.Join(rd.Path, "joins"))
	for _, entry := range joins {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if ok && externalNumber(id) > 0 {
			ids = append(ids, id)
		}
	}
	identities := make(map[string]DPRelayIdentity)
	for name, v := range current {
		identities[name] = v
	}
	req := selection{Descriptors: map[string]privroute.RelayDescriptor{}, Telemetry: map[string]string{}, Publish: connect && !snapshot.Paused}
	for _, id := range ids {
		desc, commit, e := descriptor(rd, id)
		external := !isKnownRelay(id)
		if e != nil {
			if external {
				continue
			}
			return e
		}
		pub := hex.EncodeToString(desc.ReceiptPub)
		bond, e := l.Bond(ctx, pub)
		if e != nil {
			return e
		}
		row := PoolRow{ID: id, Node: pub, External: external, Bond: bond}
		known, exists := current[id]
		switch {
		case bond.Descriptor != commit || external && bond.Owner != desc.OperatorID || exists && pub != known.ReceiptPubHex:
			row.State = "登记不匹配"
		case bond.Exiting != 0:
			row.State = "退出冷却"
			if bond.Stake == 0 {
				row.State = "已退出"
			}
		case bond.Stake < torpath.DefaultMinStake:
			row.State = "质押不足"
		default:
			desc.Stake = bond.Stake
			req.Descriptors[id] = desc
			row.State = "离线"
			if !exists {
				if err = m.auth.AddRelay(id); err != nil {
					return err
				}
				if err = os.MkdirAll(rd.RelayDir(id), 0700); err != nil {
					return err
				}
				t := randomHexOrPanic(24)
				tele.RegisterSender(id, "relay", t)
				req.Telemetry[id] = t
				identities[id] = identity(id, desc)
			}
		}
		snapshot.Rows = append(snapshot.Rows, row)
	}
	var res selectionResult
	if err = doDPCall(ctx, dp, token, "/pool", req, &res); err != nil {
		return err
	}
	var eligible int
	for i := range snapshot.Rows {
		row := &snapshot.Rows[i]
		if res.Online[row.ID] {
			row.State = "可选"
			row.Eligible = true
			eligible++
		}
	}
	checked = true
	snapshot.Epoch = res.Epoch
	m.mu.Lock()
	if m.runDir == rd {
		m.relayIdentities = identities
	}
	m.mu.Unlock()
	if connect && snapshot.Paused {
		return errors.New("账本暂停中，暂不能授权新连接")
	}
	if connect && eligible < 3 {
		return errors.New("在线且足额质押的节点不足三台")
	}
	return nil
}

func identity(id string, d privroute.RelayDescriptor) DPRelayIdentity {
	return DPRelayIdentity{RelayID: id, ListenAddr: d.Addr, ReceiptPubHex: hex.EncodeToString(d.ReceiptPub), X25519PubHex: hex.EncodeToString(d.Pub), AS: d.AS, Tier: d.Tier}
}

func (a *dpAgent) handlePool(w http.ResponseWriter, r *http.Request) {
	var req selection
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil {
		http.Error(w, "invalid pool", 400)
		return
	}
	res := selectionResult{Online: map[string]bool{}, Epoch: a.directoryEpoch}
	for id, t := range req.Telemetry {
		if externalNumber(id) == 0 {
			http.Error(w, "invalid relay", 400)
			return
		}
		a.infraReq.TelemetryTokens[id] = t
		cfg := a.infraReq
		cfg.TelemetryTokens = map[string]string{id: t}
		cfg.EscrowBridgeSock = ""
		raw, _ := json.Marshal(relayLaunch{PID: os.Getpid(), Config: cfg})
		file := filepath.Join(a.runDir, "relays", id, "launch.json")
		if os.WriteFile(file+".new", raw, 0600) != nil || os.Rename(file+".new", file) != nil {
			http.Error(w, "relay config unavailable", 500)
			return
		}
	}
	ready := make(chan string, len(req.Descriptors))
	for id, d := range req.Descriptors {
		a.relayIDs[id] = identity(id, d)
		go func() {
			if onioncircuit.ProbeRelay(d) {
				ready <- id
			} else {
				ready <- ""
			}
		}()
	}
	for range req.Descriptors {
		if id := <-ready; id != "" {
			res.Online[id] = true
		}
	}
	if req.Publish && len(res.Online) >= 3 {
		if err := a.publishPool(req.Descriptors, res.Online); err != nil {
			writeDPJSON(w, 503, map[string]string{"error": err.Error()})
			return
		}
		res.Epoch = a.directoryEpoch
	}
	writeDPJSON(w, 200, res)
}

func (a *dpAgent) publishPool(all map[string]privroute.RelayDescriptor, online map[string]bool) error {
	work := filepath.Join(a.runDir, "work")
	stage, err := os.MkdirTemp(work, "candidates-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	for id := range online {
		raw, err := json.Marshal(all[id])
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(stage, "desc-"+id+".json"), raw, 0600); err != nil {
			return err
		}
	}
	epoch := a.directoryEpoch + 1
	output := filepath.Join(stage, "directory.json")
	_, err = a.runCmd(filepath.Join(a.binDir, "matrixlab"), "sign-directory", "-dir", stage, "-dkg", filepath.Join(work, "dkg.json"), "-as0", "http://127.0.0.1:17680", "-as1", "http://127.0.0.1:17681", "-as-token", a.asToken, "-epoch", strconv.FormatUint(epoch, 10), "-ttl", "24h", "-dht", "127.0.0.1:19601", "-out", output)
	if err != nil {
		return err
	}
	if err = os.Rename(output, filepath.Join(work, "directory.json")); err != nil {
		return err
	}
	a.directoryEpoch = epoch
	return nil
}

func signalOperator(root, id string, release bool) bool {
	if externalNumber(id) == 0 {
		return false
	}
	conn, err := net.DialTimeout("unix", filepath.Join(root, "ipc", id+".sock"), 250*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	cmd := byte(1)
	if release {
		cmd = 2
	}
	_, err = conn.Write([]byte{cmd})
	return err == nil
}
