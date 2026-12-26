package scenario

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/supervisor"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/runtimeview"
)

// Only the manager sees these rows. Project aggregates for the wallet and
// each relay separately, without passing identities between the two views.
type grantBalance struct {
	grant                                                   *onionmeter.LinkGrant
	locked, paidBytes, paidPackets, lastSeq, refundedAmount uint64
	lastDigest                                              string
	disputed                                                bool
	refunded                                                bool
	dest                                                    string
	deadline                                                time.Time
	blocked                                                 bool
}
type grantBook struct {
	rows map[string]grantBalance
	now  time.Time
}
type pendingSample struct {
	confirmed uint64
	amount    uint64
}

var errUnverified = errors.New("Grant 账本或时钟未核实")

func journalGrants(j *blindvoucher.RedemptionJournal) ([]*onionmeter.LinkGrant, error) {
	if j == nil {
		return nil, errUnverified
	}
	var grants []*onionmeter.LinkGrant
	for _, e := range j.ConfirmedEntries() {
		var g onionmeter.LinkGrant
		if json.Unmarshal(e.GrantJSON, &g) != nil || g.GrantHash != e.GrantHash || g.VoucherNullifier != e.Nullifier || e.Direction != g.Direction || g.VerifySignature() != nil {
			return nil, errUnverified
		}
		grants = append(grants, &g)
	}
	return grants, nil
}

// Both backends hold the entire denomination. Refund opens strictly after
// expiry + grace. EVM grace is captured per grant, not the current default.
func (m *Manager) readBook(ctx context.Context, grants []*onionmeter.LinkGrant) (*grantBook, error) {
	m.mu.RLock()
	rd, evm, pub, profile := m.runDir, m.evmInfo, m.escrowPubHex, m.profile
	m.mu.RUnlock()
	pin, err := hex.DecodeString(pub)
	if err != nil || len(pin) != ed25519.PublicKeySize || rd == nil {
		return nil, errUnverified
	}
	b := &grantBook{rows: make(map[string]grantBalance)}
	for _, g := range grants {
		if g == nil || g.VerifySignature() != nil || g.VerifyEscrowBacking(pin) != nil || b.rows[g.GrantHash].grant != nil {
			return nil, errUnverified
		}
		b.rows[g.GrantHash] = grantBalance{grant: g}
	}
	switch profile {
	case ProfileSchemeALocal:
		var state struct {
			Paused bool                                 `json:"paused"`
			Grace  int64                                `json:"settlement_grace_sec"`
			Grants map[string]*escrow.FundedGrantRecord `json:"grants"`
		}
		raw, err := os.ReadFile(filepath.Join(rd.EscrowDir, "escrow-state.json"))
		if err != nil || json.Unmarshal(raw, &state) != nil || state.Grace < 0 || state.Grants == nil {
			return nil, errUnverified
		}
		b.now = time.Now().UTC()
		for h, v := range b.rows {
			r := state.Grants[h]
			if r == nil || !v.grant.EqualImmutable(r.Grant) || r.FundedAmount != v.grant.FundedAmount || r.PaidAmount != r.PaidBytes*v.grant.PricePerByte {
				return nil, errUnverified
			}
			v.locked, v.paidBytes, v.lastSeq = r.LockedBalance, r.PaidBytes, r.LastSeq
			v.refunded, v.refundedAmount, v.dest = r.Refunded, r.RefundedAmount, r.RefundedTo
			v.deadline = time.Unix(v.grant.ExpiresAt+state.Grace, 0)
			v.paidPackets, v.lastDigest = r.PaidPackets, r.LastDigest
			v.blocked, v.disputed = state.Paused, r.Dispute != nil
			b.rows[h] = v
		}
	case ProfileSchemeAEVMLocal:
		if evm == nil || !evm.Verified || evm.ChainID != escrow.LocalAnvilChainID {
			return nil, errUnverified
		}
		cli := escrow.NewEVMClient(evm.RPCURL, 1)
		addr, _, err := escrow.ParseCanonicalEVMAddress(evm.ContractAddress)
		if err != nil {
			return nil, errUnverified
		}
		if _, err := cli.VerifyChainID(ctx, escrow.LocalAnvilChainID); err != nil {
			return nil, errUnverified
		}
		// Retry up to 3 times if Anvil mines a block mid-snapshot (end != start)
		// so transient concurrent writes do not falsely wipe verified balances.
		const maxAttempts = 3
		snapshotOK := false
		for attempt := 0; attempt < maxAttempts; attempt++ {
			start, err := cli.BlockNumber(ctx)
			if err != nil {
				return nil, errUnverified
			}
			paused, err := cli.TreasuryPaused(ctx, addr)
			if err != nil {
				return nil, errUnverified
			}
			ts, err := cli.BlockTimestamp(ctx)
			if err != nil {
				return nil, errUnverified
			}
			// On idle local Anvil, block.timestamp freezes at the last mined tx
			// while the next mined tx will evaluate at max(lastBlockTs+1, wallNow).
			// Taking max(blockTs, wallNow) preserves evm_increaseTime (blockTs > wallNow)
			// while keeping real-time expiry/refund eligibility accurate when idle.
			nowUnix := time.Now().UTC().Unix()
			if int64(ts) > nowUnix {
				nowUnix = int64(ts)
			}
			b.now = time.Unix(nowUnix, 0)
			rowsOK := true
			for h, v := range b.rows {
				r, err := cli.ReadGrant(ctx, addr, h)
				g := v.grant
				if err != nil || !r.Exists || !bytes.Equal(r.NodePub[:], g.NodePub) || r.PricePerByte != g.PricePerByte || r.MaxBytes != g.MaxBytes || r.FundedAmount != g.FundedAmount || r.ExpiresAt != uint64(g.ExpiresAt) || hex.EncodeToString(r.Nullifier[:]) != g.VoucherNullifier {
					rowsOK = false
					break
				}
				v.blocked = paused && !b.now.After(time.Unix(int64(r.ExpiresAt+r.SettlementGrace), 0))
				v.paidPackets, v.lastDigest = r.PaidPackets, hex.EncodeToString(r.LastDigest[:])
				v.locked, v.paidBytes, v.lastSeq = r.LockedBalance, r.PaidBytes, r.LastSeq
				v.refunded, v.refundedAmount, v.dest = r.Refunded, r.RefundedAmount, r.RefundedTo.Hex()
				v.deadline = time.Unix(int64(r.ExpiresAt+r.SettlementGrace), 0)
				b.rows[h] = v
			}
			end, err := cli.BlockNumber(ctx)
			if err == nil && end == start && rowsOK {
				snapshotOK = true
				break
			}
			if err != nil || (!rowsOK && end == start) {
				return nil, errUnverified
			}
		}
		if !snapshotOK {
			return nil, errUnverified
		}
	default:
		return nil, errUnverified
	}
	for _, v := range b.rows {
		g := v.grant
		if v.paidBytes > g.MaxBytes || v.locked > g.FundedAmount || v.refundedAmount > g.FundedAmount-v.locked || g.FundedAmount-v.locked-v.refundedAmount != v.paidBytes*g.PricePerByte || (v.refunded && v.locked != 0) || (!v.refunded && v.refundedAmount != 0) {
			return nil, errUnverified
		}
	}
	return b, nil
}

func (b *grantBook) wallet(sum *runtimeview.WalletSummary) {
	sum.GrantBalanceStatus = "VERIFIED"
	for _, r := range b.rows {
		sum.CurrentLocked += r.locked
		if r.refunded {
			sum.RefundedGrantsCount++
			sum.RefundedAmount += r.refundedAmount
		} else if !r.blocked && !r.disputed && r.locked > 0 && b.now.After(r.deadline) {
			sum.RefundableGrantsCount++
			sum.RefundableAmount += r.locked
		}
	}
}

// Use all flushed receipts, never a truncated UI table. Changing telemetry
// invalidates the sample until the next successful read.
func (b *grantBook) pending(rd *supervisor.RunDir, ids map[string]DPRelayIdentity) map[string]pendingSample {
	out := make(map[string]pendingSample)
	for id, ident := range ids {
		rs, err := onionmeter.LoadReceiptsJSON(filepath.Join(rd.RelayDir(id), "receipts.json"))
		if err != nil {
			continue
		}
		if sample, err := b.pendingFor(ident.ReceiptPubHex, rs); err == nil {
			out[id] = sample
		}
	}
	return out
}

func (b *grantBook) pendingFor(sender string, rs []*onionmeter.LinkReceipt) (pendingSample, error) {
	var out pendingSample
	seen := make(map[string]bool)
	for _, r := range rs {
		if r == nil || seen[r.GrantHash] || hex.EncodeToString(r.SenderPub) != sender || r.VerifyDualSigned() != nil {
			return out, errUnverified
		}
		seen[r.GrantHash] = true
		v, ok := b.rows[r.GrantHash]
		if !ok || r.VerifyAgainstGrant(v.grant, time.Unix(v.grant.IssuedAt, 0), 0) != nil || r.CumBytes < v.paidBytes || r.CumPackets < v.paidPackets || r.Seq < v.lastSeq {
			return out, errUnverified
		}
		if r.Seq == v.lastSeq {
			digest, err := r.Digest()
			if err != nil || r.CumBytes != v.paidBytes || r.CumPackets != v.paidPackets || hex.EncodeToString(digest) != v.lastDigest {
				return out, errUnverified
			}
		} else if r.CumBytes == v.paidBytes {
			return out, errUnverified
		}
		out.confirmed += r.CumBytes
		if !v.blocked && !v.refunded && !b.now.After(v.deadline) {
			delta := (r.CumBytes - v.paidBytes) * v.grant.PricePerByte
			if delta > v.locked {
				return out, errUnverified
			}
			out.amount += delta
		}
	}
	return out, nil
}

// A relay keeps its signed WAL across reconnects. Check all rows first,
// including old ones, then submit only those still within their own windows.
// A paid but open receipt is deliberately submitted again to verify replay.
func (b *grantBook) openReceipts(sender string, rs []*onionmeter.LinkReceipt) ([]*onionmeter.LinkReceipt, error) {
	if _, err := b.pendingFor(sender, rs); err != nil {
		return nil, err
	}
	var open []*onionmeter.LinkReceipt
	for _, r := range rs {
		v := b.rows[r.GrantHash]
		if !v.refunded && !b.now.After(v.deadline) {
			open = append(open, r)
		}
	}
	if len(open) == 0 {
		return nil, errors.New("本节点凭据均已超过结算窗口或已退款")
	}
	return open, nil
}
