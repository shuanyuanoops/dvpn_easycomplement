package escrow

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

var (
	topicAdminUpdated          = Keccak256([]byte("AdminUpdated(address,address)"))
	topicVvaUpdated            = Keccak256([]byte("VvaUpdated(address,address)"))
	topicPausedUpdated         = Keccak256([]byte("PausedUpdated(bool)"))
	topicGraceUpdated          = Keccak256([]byte("DefaultSettlementGraceUpdated(uint64,uint64)"))
	topicKeySetStatusUpdated   = Keccak256([]byte("KeySetStatusUpdated(bytes16,uint8,uint8)"))
	topicVoucherBatchPurchased = Keccak256([]byte("VoucherBatchPurchased(bytes32,address,bytes16,uint32,uint64,uint256,bytes32)"))
)

// OnChainAuditEvent is one public, secret-free event decoded directly from
// DVPNVoucherTreasury logs by a zero-privilege read-only auditor.
type OnChainAuditEvent struct {
	Block    uint64 `json:"block"`
	TxHash   string `json:"tx_hash,omitempty"`
	Event    string `json:"event"`
	Category string `json:"category"` // "admin" | "ledger"
	Severity string `json:"severity"` // "warn" | "info" | "ok"
	Amount   uint64 `json:"amount,omitempty"`
	Summary  string `json:"summary"`
}

// TreasuryAuditSnapshot is an independent read-only verification snapshot read
// directly from the on-chain DVPNVoucherTreasury contract without admin tokens
// or private keys.
type TreasuryAuditSnapshot struct {
	Paid            map[string]uint64   `json:"-"`
	Source          string              `json:"source"`
	LatestBlock     uint64              `json:"latest_block"`
	ContractAddress string              `json:"contract_address"`
	AdminAddress    string              `json:"admin_address"`
	VvaAddress      string              `json:"vva_address"`
	Paused          bool                `json:"paused"`
	Conservation    ConservationReport  `json:"conservation"`
	Counts          map[string]int      `json:"counts"`
	Events          []OnChainAuditEvent `json:"events"`
	ObservedAt      time.Time           `json:"observed_at"`
}

func shortAddrHex(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 14 {
		return s
	}
	return s[:6] + "…" + s[len(s)-4:]
}

func topicAddrShort(topic string) string {
	s := strings.TrimPrefix(strings.TrimSpace(topic), "0x")
	if len(s) < 40 {
		return s
	}
	return shortAddrHex("0x" + s[len(s)-40:])
}

func decodeHexData(raw string) []byte {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "0x")
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// ReadTreasuryAuditSnapshot independently queries DVPNVoucherTreasury via pure
// read-only JSON-RPC calls (eth_call + eth_getLogs) using zero credentials.
func ReadTreasuryAuditSnapshot(ctx context.Context, rpcURL, contractAddrHex string, fromBlock uint64) (*TreasuryAuditSnapshot, error) {
	contract, canonAddr, err := ParseCanonicalEVMAddress(contractAddrHex)
	if err != nil {
		return nil, fmt.Errorf("auditor: invalid contract address: %w", err)
	}
	cli := NewEVMClient(rpcURL, 0)
	defer cli.http.CloseIdleConnections()

	latestBlk, err := cli.BlockNumber(ctx)
	if err != nil {
		return nil, fmt.Errorf("auditor: eth_blockNumber: %w", err)
	}

	read := func(method string) ([]byte, error) {
		return cli.callAt(ctx, nil, contract, abiEncodeCall(method), fmt.Sprintf("0x%x", latestBlk))
	}
	rawCons, err := read("conservationStatus()")
	if err != nil {
		return nil, fmt.Errorf("auditor: conservationStatus(): %w", err)
	}
	if len(rawCons) < 6*32 {
		return nil, fmt.Errorf("auditor: short conservationStatus response (%d bytes)", len(rawCons))
	}
	conserved, err := decodeWordBool(rawCons, 0)
	if err != nil {
		return nil, err
	}
	issued, err := decodeWordUint64(rawCons, 1)
	if err != nil {
		return nil, err
	}
	accts, err := decodeWordUint64(rawCons, 2)
	if err != nil {
		return nil, err
	}
	reserve, err := decodeWordUint64(rawCons, 3)
	if err != nil {
		return nil, err
	}
	locked, err := decodeWordUint64(rawCons, 4)
	if err != nil {
		return nil, err
	}
	relays, err := decodeWordUint64(rawCons, 5)
	if err != nil {
		return nil, err
	}

	rawAdmin, err := read("admin()")
	if err != nil {
		return nil, fmt.Errorf("auditor: admin(): %w", err)
	}
	adminAddr, err := decodeWordAddress(rawAdmin, 0)
	if err != nil {
		return nil, err
	}

	rawVva, err := read("vva()")
	if err != nil {
		return nil, fmt.Errorf("auditor: vva(): %w", err)
	}
	vvaAddr, err := decodeWordAddress(rawVva, 0)
	if err != nil {
		return nil, err
	}

	st, err := read("totalStaked()")
	if err != nil {
		return nil, err
	}
	staked, err := decodeWordUint64(st, 0)
	if err != nil {
		return nil, err
	}
	pa, err := read("paused()")
	if err != nil {
		return nil, err
	}
	paused, err := decodeWordBool(pa, 0)
	if err != nil {
		return nil, fmt.Errorf("auditor: paused(): %w", err)
	}

	if fromBlock > latestBlk {
		fromBlock = 0
	}
	logs, err := cli.GetLogs(ctx, fromBlock, latestBlk, contract, nil)
	if err != nil {
		return nil, fmt.Errorf("auditor: eth_getLogs: %w", err)
	}

	hexTopic := func(h [32]byte) string { return "0x" + hex.EncodeToString(h[:]) }
	tAdmin := hexTopic(topicAdminUpdated)
	tVva := hexTopic(topicVvaUpdated)
	tPaused := hexTopic(topicPausedUpdated)
	tGrace := hexTopic(topicGraceUpdated)
	tDep := hexTopic(topicCreditDeposited)
	tKSReg := hexTopic(topicKeySetRegistered)
	tKSStat := hexTopic(topicKeySetStatusUpdated)
	tBuy := hexTopic(topicVoucherBatchPurchased)
	tFund := hexTopic(topicGrantFunded)
	tSettle := hexTopic(topicReceiptSettled)
	tRefund := hexTopic(topicGrantRefunded)
	tUnused := hexTopic(topicUnusedVoucherRefund)

	counts := map[string]int{
		"admin_actions":           0,
		"credit_deposited":        0,
		"paused_updated":          0,
		"keyset_registered":       0,
		"keyset_status_updated":   0,
		"voucher_batch_purchased": 0,
		"grant_funded":            0,
		"receipt_settled":         0,
		"grant_refunded":          0,
	}

	paid := make(map[string]uint64)
	events := make([]OnChainAuditEvent, 0, len(logs))
	for _, lg := range logs {
		if lg.Removed || len(lg.Topics) == 0 {
			continue
		}
		t0 := strings.ToLower(strings.TrimSpace(lg.Topics[0]))
		blk, _ := parseHexUint64(lg.BlockNumber)
		data := decodeHexData(lg.Data)
		ev := OnChainAuditEvent{
			Block:  blk,
			TxHash: lg.TxHash,
		}
		switch t0 {
		case tDep:
			counts["credit_deposited"]++
			if blk > fromBlock {
				counts["admin_actions"]++
			}
			amt, _ := decodeWordUint64(data, 0)
			acct := ""
			if len(lg.Topics) >= 2 {
				acct = topicAddrShort(lg.Topics[1])
			}
			ev.Event = "CreditDeposited"
			ev.Category = "admin"
			ev.Severity = "warn"
			ev.Amount = amt
			ev.Summary = fmt.Sprintf("积分入账 +%d μCR → %s", amt, acct)
		case tPaused:
			counts["paused_updated"]++
			counts["admin_actions"]++
			p, _ := decodeWordBool(data, 0)
			ev.Event = "PausedUpdated"
			ev.Category = "admin"
			if p {
				ev.Severity = "warn"
				ev.Summary = "多签暂停购券、授权及结算"
			} else {
				ev.Severity = "ok"
				ev.Summary = "多签恢复账本"
			}
		case tAdmin:
			if blk > fromBlock {
				counts["admin_actions"]++
			}
			ev.Event = "AdminUpdated"
			ev.Category = "admin"
			ev.Severity = "warn"
			if len(lg.Topics) >= 3 {
				ev.Summary = fmt.Sprintf("部署账户更新 %s → %s", topicAddrShort(lg.Topics[1]), topicAddrShort(lg.Topics[2]))
			} else {
				ev.Summary = "部署账户更新"
			}
		case tVva:
			if blk > fromBlock {
				counts["admin_actions"]++
			}
			ev.Event = "VvaUpdated"
			ev.Category = "admin"
			ev.Severity = "warn"
			if len(lg.Topics) >= 3 {
				ev.Summary = fmt.Sprintf("提交账户更新 %s → %s", topicAddrShort(lg.Topics[1]), topicAddrShort(lg.Topics[2]))
			} else {
				ev.Summary = "提交账户更新"
			}
		case tGrace:
			if blk > fromBlock {
				counts["admin_actions"]++
			}
			newG, _ := decodeWordUint64(data, 1)
			ev.Event = "DefaultSettlementGraceUpdated"
			ev.Category = "admin"
			ev.Severity = "info"
			ev.Summary = fmt.Sprintf("默认结算宽限期设为 %d 秒", newG)
		case tKSReg:
			counts["keyset_registered"]++
			denom, _ := decodeWordUint64(data, 0)
			ev.Event = "KeySetRegistered"
			ev.Category = "admin"
			ev.Severity = "info"
			ev.Amount = denom
			ev.Summary = fmt.Sprintf("注册盲签密钥集 · 面额 %d μCR", denom)
		case tKSStat:
			counts["keyset_status_updated"]++
			counts["admin_actions"]++
			newSt, _ := decodeWordUint64(data, 1)
			ev.Event = "KeySetStatusUpdated"
			ev.Category = "admin"
			ev.Severity = "warn"
			ev.Summary = fmt.Sprintf("密钥集状态变更 → %s", decodeKeyStatus(newSt))
		case tBuy:
			counts["voucher_batch_purchased"]++
			cnt, _ := decodeWordUint32(data, 0)
			cost, _ := decodeWordUint64(data, 2)
			ev.Event = "VoucherBatchPurchased"
			ev.Category = "ledger"
			ev.Severity = "info"
			ev.Amount = cost
			ev.Summary = fmt.Sprintf("用户购买盲券 %d 张（-%d μCR → 储备池）", cnt, cost)
		case tFund:
			counts["grant_funded"]++
			funded, _ := decodeWordUint64(data, 4)
			ev.Event = "GrantFunded"
			ev.Category = "ledger"
			ev.Severity = "info"
			ev.Amount = funded
			ev.Summary = fmt.Sprintf("盲券兑换锁仓（%d μCR）", funded)
		case tSettle:
			counts["receipt_settled"]++
			deltaBytes, _ := decodeWordUint64(data, 2)
			deltaAmt, _ := decodeWordUint64(data, 3)
			if len(lg.Topics) >= 3 {
				paid[strings.TrimPrefix(strings.ToLower(lg.Topics[2]), "0x")] += deltaAmt
			}
			ev.Event = "ReceiptSettled"
			ev.Category = "ledger"
			ev.Severity = "ok"
			ev.Amount = deltaAmt
			ev.Summary = fmt.Sprintf("中继双签收据结算 +%d μCR（%d B）", deltaAmt, deltaBytes)
		case tRefund:
			counts["grant_refunded"]++
			amt, _ := decodeWordUint64(data, 0)
			ev.Event = "GrantRefunded"
			ev.Category = "ledger"
			ev.Severity = "ok"
			ev.Amount = amt
			ev.Summary = fmt.Sprintf("过期锁仓退回 +%d μCR（退回地址已隐藏）", amt)
		case tUnused:
			counts["grant_refunded"]++
			amt, _ := decodeWordUint64(data, 0)
			ev.Event = "UnusedVoucherRefunded"
			ev.Category = "ledger"
			ev.Severity = "ok"
			ev.Amount = amt
			ev.Summary = fmt.Sprintf("未用盲券退回 +%d μCR", amt)
		default:
			hash, err := parseHexBytes32(t0)
			if err != nil {
				continue
			}
			ev.Event = eventsByTopic[hash]
			ev.Category = "ledger"
			ev.Severity = "info"
			ev.Summary = map[string]string{"Registered": "节点登记", "Staked": "锁定质押", "ExitRequested": "退出，等待解锁", "Released": "质押已解锁", "Collected": "收益转入节点账户", "Vote": "多签管理投票", "Committee": "固定管理与服务验证成员", "Verified": "两名验证者已签署"}[ev.Event]
			if ev.Summary == "" {
				continue
			}
		}
		events = append(events, ev)
	}
	if len(events) > 60 {
		events = events[len(events)-60:]
	}

	sum := accts + reserve + locked + relays + staked
	diff := int64(sum) - int64(issued)

	return &TreasuryAuditSnapshot{
		Paid: paid, Source: "evm-direct-rpc",
		LatestBlock:     latestBlk,
		ContractAddress: canonAddr,
		AdminAddress:    adminAddr.Hex(),
		VvaAddress:      vvaAddr.Hex(),
		Paused:          paused,
		Conservation: ConservationReport{
			Staked: staked, SumCheck: sum, TotalDeposited: issued,
			AccountsTotal:     accts,
			IssuerReserve:     reserve,
			GrantLockedTotal:  locked,
			RelayBalanceTotal: relays,
			Conserved:         conserved && diff == 0,
		},
		Counts:     counts,
		Events:     events,
		ObservedAt: time.Now().UTC(),
	}, nil
}
