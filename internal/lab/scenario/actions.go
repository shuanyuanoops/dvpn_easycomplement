package scenario

import (
	"context"
	"errors"
	"fmt"

	"dvpn-sim/internal/runtimeview"
)

var (
	errBusy   = errors.New("本次运行有操作正在进行，请稍后再试")
	errFresh  = errors.New("完整验收需要全新运行，当前演示已保留")
	errOnline = errors.New("连接或断开状态尚未确认，钱包由 onion-client 独占，请先断开连接")
)

// freshLocked is shared by the UI and the authoritative operation guard.
// A surviving snapshot is enough to reject reuse even without a live client.
func (m *Manager) freshLocked() bool {
	if u := m.demoUsers["alice"]; u != nil && u.External {
		return false
	}
	if m.used || m.clientReserved || m.hasConnectedOnce || m.lastReport != nil || m.lastTraffic != nil || m.lastRefund != nil || len(m.lastSettleByRelay) > 0 {
		return false
	}
	// Startup publishes the assigned route before the client process exists.
	if c := m.clientSnap; c != nil && (c.ProcessState == runtimeview.ProcessRunning || c.CircID != "" || c.ForwardFrames != 0 || c.ReverseFrames != 0 || c.GrantCount != 0 || c.ReceiptCount != 0) {
		return false
	}
	if w := m.cachedWallet; w != nil && (w.TotalVouchers != 0 || w.AvailableVouchers != 0 || w.SpentVouchers != 0 || w.FundedGrantsTotal != 0 || w.PendingJournalCount != 0) {
		return false
	}
	for _, r := range m.relaySnaps {
		if r != nil && (r.ForwardFrames != 0 || r.ReverseFrames != 0 || r.MeterDropped != 0 || r.GrantDropped != 0 || r.ReceiptCount != 0 || r.GrantCount != 0 || r.DroppedAuth != 0) {
			return false
		}
	}
	for _, v := range m.cachedRelayBals {
		if v.balance != 0 {
			return false
		}
	}
	return true
}

// Called with op held. Even a failed write may already have moved credits or
// consumed a ticket. Only a new run can serve as a clean acceptance baseline.
func (m *Manager) beginAction(runID string, scenario bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runDir == nil || m.runDir.RunID != runID || m.runState != runtimeview.ProcessRunning {
		return errors.New("运行尚未就绪、已停止或运行编号不匹配")
	}
	if scenario && !m.freshLocked() {
		return fmt.Errorf("%w。请另开终端执行 bash scripts/run_lab_e2e.sh --profile %s --run-once，或手动停止后新建运行", errFresh, m.profile)
	}
	if !m.used {
		m.used = true
		m.bus.Publish(runID, runtimeview.EventProcessStateChanged, runtimeview.ScopeLab, "lab-manager", map[string]any{"scenario_ready": false})
	}
	return nil
}

func (m *Manager) AdminIssueCredits(ctx context.Context, runID, reqID, account string, amount uint64) (map[string]any, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	return m.adminIssueCredits(ctx, runID, reqID, account, amount)
}

func (m *Manager) AdminSetPaused(ctx context.Context, runID string, paused bool) (map[string]any, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	return m.adminSetPaused(ctx, runID, paused)
}

func (m *Manager) ClientBuyVouchers(ctx context.Context, runID, reqID string, count uint32) (map[string]any, error) {
	return m.ClientBuyVouchersFrom(ctx, runID, reqID, count, "buyer")
}

func (m *Manager) ClientBuyVouchersFrom(ctx context.Context, runID, reqID string, count uint32, source string) (map[string]any, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	return m.clientBuyVouchers(ctx, runID, reqID, count, source)
}

func (m *Manager) ClientRecoverWallet(ctx context.Context, runID string) (map[string]any, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	return m.clientRecoverWallet(ctx, runID)
}

func (m *Manager) ClientClaimRefunds(ctx context.Context, runID string) (*RefundOpResult, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	return m.clientClaimRefunds(ctx, runID)
}

func (m *Manager) ClientConnect(ctx context.Context, runID string, grantTTLSec int, forceRefresh bool) (*DPConnectClientResp, error) {
	return m.ClientConnectWithCap(ctx, runID, grantTTLSec, forceRefresh, 0)
}

func (m *Manager) ClientConnectWithCap(ctx context.Context, runID string, grantTTLSec int, forceRefresh bool, capBytes uint64) (*DPConnectClientResp, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	return m.clientConnect(ctx, runID, grantTTLSec, forceRefresh, capBytes)
}

func (m *Manager) ClientDisconnect(ctx context.Context, runID string) error {
	if !m.op.TryLock() {
		return errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return err
	}
	return m.clientDisconnect(ctx, runID)
}

func (m *Manager) ClientSendTraffic(ctx context.Context, runID string, payloadBytes int) (*DPTrafficResp, error) {
	return m.ClientSendTargetTraffic(ctx, runID, DPTrafficReq{PayloadBytes: payloadBytes, Target: "probe"})
}

func (m *Manager) ClientSendTargetTraffic(ctx context.Context, runID string, req DPTrafficReq) (*DPTrafficResp, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	return m.clientSendTrafficReq(ctx, runID, req)
}

func (m *Manager) RelaySettle(ctx context.Context, runID, relayID string) (*SettlementOpResult, error) {
	if !m.op.TryLock() {
		return nil, errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return nil, err
	}
	return m.relaySettle(ctx, runID, relayID)
}

func (m *Manager) RelayControl(ctx context.Context, runID, relayID, action string) error {
	if !m.op.TryLock() {
		return errBusy
	}
	defer m.op.Unlock()
	if err := m.beginAction(runID, false); err != nil {
		return err
	}
	return m.relayControl(ctx, runID, relayID, action)
}
