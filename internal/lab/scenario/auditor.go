package scenario

import (
	"context"
	"fmt"
	"strings"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/runtimeview"
)

// AdminAuditEntry records one privileged Lab Console operation in an
// append-only audit log visible to the independent read-only Auditor role.
type AdminAuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	Severity  string    `json:"severity"` // "warn" | "info" | "ok"
	Amount    uint64    `json:"amount,omitempty"`
	Detail    string    `json:"detail"`
}

// AuditorRelayRow reconciles one relay node's locally confirmed dual-signed
// receipts against its authoritative settled ledger balance without exposing
// client buyer identities or plaintext traffic.
type AuditorRelayRow struct {
	RelayID         string   `json:"relay_id"`
	AS              string   `json:"as"`
	NodePubShort    string   `json:"node_pub_short"`
	Roles           []string `json:"roles"`
	ConfirmedBytes  uint64   `json:"confirmed_bytes"`
	ConfirmedAmount uint64   `json:"confirmed_amount"`
	SettledBalance  uint64   `json:"settled_balance"`
	BalanceStatus   string   `json:"balance_status"`
	Delta           int64    `json:"delta"` // settled - confirmed (>0 => overpaid alert)
	Status          string   `json:"status"`
}

// AuditorAlert flags any governance, conservation, fairness, or settlement
// anomaly detected by the independent Auditor.
type AuditorAlert struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // "err" | "warn" | "info"
	Message  string `json:"message"`
}

func (m *Manager) appendAdminAudit(action, severity string, amount uint64, detail string) {
	m.mu.Lock()
	m.adminAuditLog = append(m.adminAuditLog, AdminAuditEntry{
		Timestamp: time.Now().UTC(),
		Action:    action,
		Severity:  severity,
		Amount:    amount,
		Detail:    detail,
	})
	if len(m.adminAuditLog) > 100 {
		m.adminAuditLog = m.adminAuditLog[len(m.adminAuditLog)-100:]
	}
	runID := ""
	if m.runDir != nil {
		runID = m.runDir.RunID
	}
	m.mu.Unlock()
	if runID != "" {
		m.bus.Publish(runID, runtimeview.EventProcessStateChanged, runtimeview.ScopeAuditor, "auditor", map[string]any{
			"action": action,
		})
	}
}

// refreshAuditorOnChain queries the EVM Treasury contract directly via pure
// read-only eth_call and eth_getLogs (zero admin tokens, zero private keys).
func (m *Manager) refreshAuditorOnChain(ctx context.Context) {
	m.mu.RLock()
	evm := m.evmInfo
	m.mu.RUnlock()
	if evm == nil || !evm.Enabled || evm.RPCURL == "" || evm.ContractAddress == "" {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	snap, err := escrow.ReadTreasuryAuditSnapshot(qctx, evm.RPCURL, evm.ContractAddress, evm.DeployBlock)
	cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.evmInfo != evm {
		return
	}
	if err != nil || snap == nil {
		if prev := m.cachedAuditorChain; prev != nil {
			old := *prev
			old.Source = "evm-stale"
			m.cachedAuditorChain = &old
		}
		return
	}
	m.cachedAuditorChain = snap
}

// AuditorStateView builds the strictly read-only, zero-privilege public audit
// view. It independently checks on-chain conservation, admin governance actions
// (credit minting / pausing), and relay receipt vs payout reconciliation,
// while NEVER exposing private keys, wallet balances, refund addresses, or
// plaintext messages.
func (m *Manager) AuditorStateView(_ context.Context) map[string]any {
	m.mu.RLock()
	runID := ""
	if m.runDir != nil {
		runID = m.runDir.RunID
	}
	profile := m.profile
	runState := m.runState
	evmInfo := m.evmInfo
	escrowReach := m.cachedEscrowReach
	escrowStatus := m.cachedEscrowStatus
	chainSnap := m.cachedAuditorChain
	observed := time.Now().UTC()
	stale := false
	if chainSnap != nil {
		observed = chainSnap.ObservedAt
		stale = runState != runtimeview.ProcessRunning || chainSnap.Source == "evm-stale" || time.Since(observed) > 12*time.Second
	}
	payExitFwd := m.transfer.PayExitForward
	initialSeed := m.initialSeedAmount
	auditLog := make([]AdminAuditEntry, len(m.adminAuditLog))
	copy(auditLog, m.adminAuditLog)

	// Snapshot relay telemetry & ledger balances without holding lock during formatting.
	relayRows := make([]AuditorRelayRow, 0, len(DefaultRelayIDs))
	var sumConfirmedAmt uint64
	var sumSettledAmt uint64
	activeConfirmed := make([]uint64, 0, 3)
	unselectedCount := 0
	unselectedNonZero := 0
	overpaidCount := 0
	unsettledCount := 0

	for _, rid := range poolIDs(m.relayIdentities) {
		ident := m.relayIdentities[rid]
		rs := m.relaySnaps[rid]
		bal := m.cachedRelayBals[rid]
		tot := m.cachedRelayTotals[rid]

		var roles []string
		if rs != nil {
			roles = append([]string(nil), rs.ObservedRoles...)
		}
		confBytes := tot.confirmedWireBytes
		confAmt := tot.confirmedAmount
		settled := bal.balance
		balStatus := bal.status
		// A later withdrawal changes the claimable balance, not cumulative payouts.
		if chainSnap != nil && chainSnap.Paid != nil && ident.ReceiptPubHex != "" {
			settled = chainSnap.Paid[ident.ReceiptPubHex]
			balStatus = "VERIFIED"
			if stale {
				balStatus = "STALE"
			}
		}
		if profile == ProfileOnionLocal {
			settled = m.onionSettledBal[rid]
			balStatus = "LOCAL"
		}
		if balStatus == "" {
			balStatus = "UNVERIFIED"
		}

		pubShort := ident.ReceiptPubHex
		if len(pubShort) > 12 {
			pubShort = pubShort[:6] + "…" + pubShort[len(pubShort)-4:]
		}
		delta := int64(settled) - int64(confAmt)
		rowStatus := "IDLE"
		if len(roles) == 0 {
			unselectedCount++
			if confBytes > 0 || settled > 0 {
				unselectedNonZero++
				rowStatus = "ISOLATION_BREACH"
			} else {
				rowStatus = "ISOLATED"
			}
		} else {
			if confAmt > 0 {
				activeConfirmed = append(activeConfirmed, confAmt)
			}
			switch {
			case balStatus == "VERIFIED" && settled > confAmt:
				overpaidCount++
				rowStatus = "OVERPAID"
			case balStatus == "VERIFIED" && settled == confAmt:
				rowStatus = "MATCHED"
			case confAmt > settled:
				unsettledCount++
				rowStatus = "PENDING_SETTLE"
			default:
				rowStatus = "ACTIVE"
			}
		}

		sumConfirmedAmt += confAmt
		if balStatus == "VERIFIED" || balStatus == "STALE" || balStatus == "LOCAL" {
			sumSettledAmt += settled
		}
		relayRows = append(relayRows, AuditorRelayRow{
			RelayID:         rid,
			AS:              ident.AS,
			NodePubShort:    pubShort,
			Roles:           roles,
			ConfirmedBytes:  confBytes,
			ConfirmedAmount: confAmt,
			SettledBalance:  settled,
			BalanceStatus:   balStatus,
			Delta:           delta,
			Status:          rowStatus,
		})
	}
	m.mu.RUnlock()

	// Prefer direct on-chain read-only verification snapshot whenever EVM is active.
	var cons escrow.ConservationReport
	var paused bool
	var verifySource string
	var latestBlock uint64
	var contractAddr, adminAddr, vvaAddr string
	var chainEvents []escrow.OnChainAuditEvent
	var eventCounts map[string]int

	if chainSnap != nil {
		cons = chainSnap.Conservation
		paused = chainSnap.Paused
		verifySource = chainSnap.Source
		if stale {
			verifySource = "evm-stale"
		}
		latestBlock = chainSnap.LatestBlock
		contractAddr = chainSnap.ContractAddress
		adminAddr = chainSnap.AdminAddress
		vvaAddr = chainSnap.VvaAddress
		chainEvents = chainSnap.Events
		eventCounts = chainSnap.Counts
	} else if escrowStatus != nil {
		cons = escrowStatus.Conservation
		paused = escrowStatus.Paused
		verifySource = "local-escrow-readonly"
		if profileUsesEVM(profile) {
			verifySource = "escrow-cache"
		}
		eventCounts = map[string]int{"admin_actions": len(auditLog)}
	} else {
		verifySource = "waiting"
		eventCounts = map[string]int{}
	}

	consSum := cons.AccountsTotal + cons.IssuerReserve + cons.GrantLockedTotal + cons.RelayBalanceTotal + cons.Staked
	consDiff := int64(consSum) - int64(cons.TotalDeposited)
	hasLedger := chainSnap != nil || escrowStatus != nil

	// Check 3-hop payout fairness when all 3 active hops have confirmed traffic.
	fairnessStatus := "PENDING"
	if len(activeConfirmed) >= 2 {
		allEq := true
		for _, v := range activeConfirmed[1:] {
			if v != activeConfirmed[0] {
				allEq = false
				break
			}
		}
		if allEq && len(activeConfirmed) == 3 {
			fairnessStatus = "EQUAL_3_HOP"
		} else if !allEq && !payExitFwd {
			fairnessStatus = "LEGACY_5_VOUCHER"
		} else if allEq {
			fairnessStatus = "EQUAL"
		} else {
			fairnessStatus = "UNEQUAL"
		}
	}

	// Build independent oversight alerts watching Lab Admin & accounting integrity.
	alerts := make([]AuditorAlert, 0, 6)
	if hasLedger && (!cons.Conserved || consDiff != 0) {
		alerts = append(alerts, AuditorAlert{
			Code:     "CONSERVATION_BROKEN",
			Severity: "err",
			Message:  fmt.Sprintf("资金守恒异常：差值 %d μCR", consDiff),
		})
	}
	if stale || verifySource == "escrow-cache" {
		alerts = append(alerts, AuditorAlert{Code: "RPC_UNAVAILABLE", Severity: "warn", Message: "本次未能从 RPC 核验，以下为最近的缓存。"})
	}
	if hasLedger && paused {
		message := "本地账本已暂停"
		if profileUsesEVM(profile) {
			message = "已暂停购券、授权与结算。链上到期退款、退出和解锁仍可用"
		}
		alerts = append(alerts, AuditorAlert{
			Code:     "LEDGER_PAUSED",
			Severity: "warn",
			Message:  message,
		})
	}
	if hasLedger && initialSeed > 0 && cons.TotalDeposited > initialSeed {
		extra := cons.TotalDeposited - initialSeed
		alerts = append(alerts, AuditorAlert{
			Code:     "EXTRA_SUPPLY_MINTED",
			Severity: "warn",
			Message:  fmt.Sprintf("检测到额外增发虚拟积分 +%d μCR（初始 %d → 当前 %d）", extra, initialSeed, cons.TotalDeposited),
		})
	}
	if overpaidCount > 0 {
		alerts = append(alerts, AuditorAlert{
			Code:     "RELAY_OVERPAID",
			Severity: "err",
			Message:  fmt.Sprintf("发现 %d 个节点账本到账超过双签收据确认额", overpaidCount),
		})
	}
	if unselectedNonZero > 0 {
		alerts = append(alerts, AuditorAlert{
			Code:     "ISOLATION_BREACH",
			Severity: "err",
			Message:  fmt.Sprintf("发现 %d 个未入选节点存在异常流量或到账", unselectedNonZero),
		})
	}

	overallStatus := "WAITING"
	if runState == runtimeview.ProcessRunning {
		overallStatus = "OK"
		for _, a := range alerts {
			if a.Severity == "err" {
				overallStatus = "ALERT_ERR"
				break
			}
			if a.Severity == "warn" {
				overallStatus = "ALERT_WARN"
			}
		}
	} else if runState != "" {
		overallStatus = strings.ToUpper(runState)
	}

	extraMinted := uint64(0)
	if cons.TotalDeposited > initialSeed && initialSeed > 0 {
		extraMinted = cons.TotalDeposited - initialSeed
	}

	chainBadge := "本地模拟"
	if evmInfo != nil && evmInfo.Enabled {
		chainBadge = evmInfo.NetworkLabel
	}

	return map[string]any{
		"run_id":               runID,
		"profile":              profile,
		"run_state":            runState,
		"chain_badge":          chainBadge,
		"verify_source":        verifySource,
		"escrow_reachable":     escrowReach,
		"overall_status":       overallStatus,
		"latest_block":         latestBlock,
		"contract_address":     contractAddr,
		"admin_address":        adminAddr,
		"vva_address":          vvaAddr,
		"paused":               paused,
		"initial_supply":       initialSeed,
		"extra_minted":         extraMinted,
		"conservation":         cons,
		"conservation_diff":    consDiff,
		"has_ledger":           hasLedger,
		"fairness_status":      fairnessStatus,
		"unselected_isolated":  unselectedNonZero == 0,
		"unselected_count":     unselectedCount,
		"sum_confirmed_amount": sumConfirmedAmt,
		"sum_settled_amount":   sumSettledAmt,
		"unsettled_relays":     unsettledCount,
		"relays":               relayRows,
		"alerts":               alerts,
		"event_counts":         eventCounts,
		"chain_events":         chainEvents,
		"admin_audit_log":      auditLog,
		"updated_at":           observed,
		"read_only":            true,
	}
}
