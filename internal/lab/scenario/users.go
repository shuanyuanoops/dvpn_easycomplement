package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/lab/supervisor"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

// Additional well-known Anvil local-dev-only test accounts (#3..#9, ChainID 31337 ONLY;
// NEVER mainnet/Base Sepolia). Used strictly for local non-monetary virtual test credits,
// spending refunded credits anonymously, and multi-user local demo switching.
const (
	anvilRefundKeyHex = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"

	anvilUser2Addr   = "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65"
	anvilUser2KeyHex = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"
	anvilRef2Addr    = "0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc"
	anvilRef2KeyHex  = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba"

	anvilUser3Addr   = "0x976ea74026e726554db657fa54763abd0c3a0aa9"
	anvilUser3KeyHex = "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e"
	anvilRef3Addr    = "0x14dc79964da2c08b23698b3d3cc7ca32193d9955"
	anvilRef3KeyHex  = "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356"

	anvilUser4Addr   = "0x23618e81e3f5cdf7f54c3d65f7fbc0abf5b21e8f"
	anvilUser4KeyHex = "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97"
	anvilRef4Addr    = "0xa0ee7a142d267c1f36714e4a8f75612f20a79720"
	anvilRef4KeyHex  = "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6"
)

type anvilUserSlot struct {
	buyerAddr  string
	buyerKey   string
	refundAddr string
	refundKey  string
}

var anvilDemoSlots = []anvilUserSlot{
	{anvilAliceAddr, anvilAliceKeyHex, anvilRefundAddr, anvilRefundKeyHex},
	{anvilUser2Addr, anvilUser2KeyHex, anvilRef2Addr, anvilRef2KeyHex},
	{anvilUser3Addr, anvilUser3KeyHex, anvilRef3Addr, anvilRef3KeyHex},
	{anvilUser4Addr, anvilUser4KeyHex, anvilRef4Addr, anvilRef4KeyHex},
}

// allAnvilDevSecretKeys returns every local Anvil private key held by Manager
// so report audits and secret-leakage tests verify zero exposure.
func allAnvilDevSecretKeys() []string {
	return []string{
		anvilAdminKeyHex,
		anvilVVAKeyHex,
		anvilAliceKeyHex,
		anvilRefundKeyHex,
		anvilUser2KeyHex,
		anvilRef2KeyHex,
		anvilUser3KeyHex,
		anvilRef3KeyHex,
		anvilUser4KeyHex,
		anvilRef4KeyHex,
	}
}

// DemoUser is the strictly secret-free public profile of one local demo client user.
type DemoUser struct {
	External   bool   `json:"external,omitempty"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	Account    string `json:"account"`
	RefundDest string `json:"refund_dest,omitempty"`
	IsDefault  bool   `json:"is_default,omitempty"`
}

// LabAccountRef is the strictly minimal public account info shown to Lab Admin
// for issuing virtual test credits (NEVER includes refund_dest or wallet state!).
type LabAccountRef struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Account string `json:"account"`
}

type demoUserRecord struct {
	DemoUser
	buyerKeyHex  string
	refundKeyHex string
	dir          string
}

func (m *Manager) initDefaultUserLocked(rd *supervisor.RunDir, profile string) {
	u := &demoUserRecord{
		DemoUser: DemoUser{
			ID:         "alice",
			Name:       "Alice (默认用户)",
			Account:    "alice",
			RefundDest: "alice-refund",
			IsDefault:  true,
		},
		dir: "",
	}
	if rd != nil {
		u.dir = rd.ClientDir
	}
	if profileUsesEVM(profile) {
		u.Account = anvilAliceAddr
		u.RefundDest = anvilRefundAddr
		u.buyerKeyHex = anvilAliceKeyHex
		u.refundKeyHex = anvilRefundKeyHex
	}
	m.demoUsers = map[string]*demoUserRecord{"alice": u}
	m.demoUserOrder = []string{"alice"}
	m.activeUserID = "alice"
}

func (m *Manager) activeUserLocked() demoUserRecord {
	if u, ok := m.demoUsers[m.activeUserID]; ok && u != nil {
		return *u
	}
	if u, ok := m.demoUsers["alice"]; ok && u != nil {
		return *u
	}
	fallback := demoUserRecord{
		DemoUser: DemoUser{
			ID:         "alice",
			Name:       "Alice (默认用户)",
			Account:    "alice",
			RefundDest: "alice-refund",
			IsDefault:  true,
		},
	}
	if m.runDir != nil {
		fallback.dir = m.runDir.ClientDir
	}
	if profileUsesEVM(m.profile) {
		fallback.Account = anvilAliceAddr
		fallback.RefundDest = anvilRefundAddr
		fallback.buyerKeyHex = anvilAliceKeyHex
		fallback.refundKeyHex = anvilRefundKeyHex
	}
	return fallback
}

func (m *Manager) listDemoUsersLocked() []DemoUser {
	if len(m.demoUserOrder) == 0 {
		u := m.activeUserLocked()
		return []DemoUser{u.DemoUser}
	}
	out := make([]DemoUser, 0, len(m.demoUserOrder))
	for _, id := range m.demoUserOrder {
		if u := m.demoUsers[id]; u != nil {
			out = append(out, u.DemoUser)
		}
	}
	return out
}

func (m *Manager) listLabAccountsLocked() []LabAccountRef {
	users := m.listDemoUsersLocked()
	out := make([]LabAccountRef, 0, len(users))
	for _, u := range users {
		out = append(out, LabAccountRef{
			ID:      u.ID,
			Name:    u.Name,
			Account: u.Account,
		})
	}
	return out
}

func (m *Manager) allUserDirsLocked(rd *supervisor.RunDir) []string {
	if rd == nil {
		return nil
	}
	seen := make(map[string]bool)
	var dirs []string
	add := func(d string) {
		if d != "" && !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	add(rd.ClientDir)
	for _, id := range m.demoUserOrder {
		if u := m.demoUsers[id]; u != nil {
			add(u.dir)
		}
	}
	return dirs
}

func (m *Manager) allConfirmedGrants(rd *supervisor.RunDir) ([]*onionmeter.LinkGrant, error) {
	m.mu.RLock()
	dirs := m.allUserDirsLocked(rd)
	m.mu.RUnlock()
	seen := make(map[string]bool)
	var all []*onionmeter.LinkGrant
	for _, dir := range dirs {
		jPath := filepath.Join(dir, "journal.json")
		if _, err := os.Stat(jPath); errors.Is(err, os.ErrNotExist) {
			continue
		}
		j, err := blindvoucher.OpenRedemptionJournal(jPath)
		if err != nil {
			return nil, err
		}
		gs, err := journalGrants(j)
		if err != nil {
			return nil, err
		}
		for _, g := range gs {
			if !seen[g.GrantHash] {
				seen[g.GrantHash] = true
				all = append(all, g)
			}
		}
	}
	return all, nil
}

func normalizeUserSlug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if unicode.IsSpace(r) {
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-_")
	if len(slug) > 24 {
		slug = slug[:24]
	}
	return slug
}

func (m *Manager) resetActiveWalletCacheLocked() {
	m.cachedWallet = nil
	m.cachedWalletDisk = nil
	m.cachedWalletFileSig = ""
	m.cachedGrants = nil
	m.cachedWalletRPC = walletRPCState{}
	m.walletLastStatus = ""
	m.walletLastBatchID = ""
	m.walletLastTxHash = ""
	m.walletLastError = ""
	m.lastRefund = nil
	if m.clientSnap != nil && !m.clientReserved {
		cp := *m.clientSnap
		cp.LastError = ""
		m.clientSnap = &cp
	}
}

// ClientCreateUser creates a new local demo user with an isolated wallet and
// independent refund destination, and switches Client UI to that user.
func (m *Manager) ClientCreateUser(ctx context.Context, runID, displayName string) (*DemoUser, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(displayName)
	if len(name) == 0 || len([]rune(name)) > 24 {
		return nil, errors.New("用户名长度须为 1 到 24 个字符")
	}

	m.mu.Lock()
	if m.clientReserved {
		m.mu.Unlock()
		return nil, errOnline
	}
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.Unlock()
		return nil, errors.New("no active run")
	}
	rd := m.runDir
	isEVM := profileUsesEVM(m.profile)
	if len(m.demoUsers) == 0 {
		m.initDefaultUserLocked(rd, m.profile)
	}
	if isEVM && len(m.demoUserOrder) >= len(anvilDemoSlots) {
		m.mu.Unlock()
		return nil, fmt.Errorf("本地链账本模式最多支持 %d 个独立演示用户（Anvil 预设测试账户已用完）；切换为「本地轻量账本」模式可创建更多自定义用户", len(anvilDemoSlots))
	}
	if !isEVM && len(m.demoUserOrder) >= 20 {
		m.mu.Unlock()
		return nil, errors.New("本地演示用户数量已达上限 (20)")
	}
	slug := normalizeUserSlug(name)
	if slug == "" {
		slug = fmt.Sprintf("user-%d", len(m.demoUserOrder)+1)
	}
	if _, exists := m.demoUsers[slug]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("演示用户 %q 已存在，请换一个名称", name)
	}
	for _, existing := range m.demoUsers {
		if strings.EqualFold(existing.Name, name) {
			m.mu.Unlock()
			return nil, fmt.Errorf("演示用户 %q 已存在，请换一个名称", name)
		}
	}
	userDir := filepath.Join(rd.ClientDir, "users", slug)
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	rec := &demoUserRecord{
		DemoUser: DemoUser{
			ID:         slug,
			Name:       name,
			Account:    slug,
			RefundDest: slug + "-refund",
			IsDefault:  false,
		},
		dir: userDir,
	}
	if isEVM {
		slot := anvilDemoSlots[len(m.demoUserOrder)]
		rec.Account = slot.buyerAddr
		rec.RefundDest = slot.refundAddr
		rec.buyerKeyHex = slot.buyerKey
		rec.refundKeyHex = slot.refundKey
	}
	m.demoUsers[slug] = rec
	m.demoUserOrder = append(m.demoUserOrder, slug)
	m.activeUserID = slug
	m.resetActiveWalletCacheLocked()
	out := rec.DemoUser
	m.mu.Unlock()

	m.refreshSlowState(ctx)
	m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", map[string]any{
		"action":      "user_created",
		"active_user": out.ID,
	})
	m.bus.Publish(rd.RunID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{
		"action": "accounts_updated",
	})
	return &out, nil
}

// ClientSelectUser switches the active Client UI demo user while disconnected.
func (m *Manager) ClientSelectUser(ctx context.Context, runID, userID string) (*DemoUser, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	id := strings.TrimSpace(strings.ToLower(userID))
	m.mu.Lock()
	if m.clientReserved {
		m.mu.Unlock()
		return nil, errOnline
	}
	if m.runDir == nil || (runID != "" && m.runDir.RunID != runID) {
		m.mu.Unlock()
		return nil, errors.New("no active run")
	}
	rd := m.runDir
	if len(m.demoUsers) == 0 {
		m.initDefaultUserLocked(rd, m.profile)
	}
	rec, ok := m.demoUsers[id]
	if !ok || rec == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("未找到演示用户 %q", userID)
	}
	m.activeUserID = id
	m.resetActiveWalletCacheLocked()
	out := rec.DemoUser
	m.mu.Unlock()

	m.refreshSlowState(ctx)
	m.bus.Publish(rd.RunID, runtimeview.EventClientWalletSummaryChanged, runtimeview.ScopeClient, "client-agent", map[string]any{
		"action":      "user_switched",
		"active_user": out.ID,
	})
	return &out, nil
}
