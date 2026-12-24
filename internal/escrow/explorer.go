package escrow

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Only public RPC data crosses this boundary. In particular, no wallet,
// receipt WAL, DHT, participant labels, raw input or route joins.
type ChainPage struct {
	RPC          string    `json:"rpc"`
	Contract     string    `json:"contract"`
	CodeHash     string    `json:"code_hash"`
	Height       uint64    `json:"height"`
	Earlier      uint64    `json:"earlier"`
	Observed     time.Time `json:"observed"`
	Balances     [6]uint64 `json:"balances"`
	Transactions []ChainTx `json:"transactions"`
}
type ChainTx struct {
	Block     uint64    `json:"block"`
	BlockHash string    `json:"block_hash"`
	Hash      string    `json:"hash"`
	Contract  string    `json:"contract"`
	Method    string    `json:"method"`
	Selector  string    `json:"selector"`
	Action    string    `json:"action,omitempty"`
	Status    uint64    `json:"status"`
	Gas       uint64    `json:"gas"`
	Events    []string  `json:"events"`
	Before    [6]uint64 `json:"before"`
	After     [6]uint64 `json:"after"`
}

var eventsByTopic = map[[32]byte]string{
	topicAdminUpdated: "AdminUpdated", topicVvaUpdated: "VvaUpdated", topicPausedUpdated: "PausedUpdated",
	topicGraceUpdated: "DefaultSettlementGraceUpdated", topicKeySetRegistered: "KeySetRegistered", topicKeySetStatusUpdated: "KeySetStatusUpdated",
	topicCreditDeposited: "CreditDeposited", topicVoucherBatchPurchased: "VoucherBatchPurchased", topicGrantFunded: "GrantFunded", topicReceiptSettled: "ReceiptSettled",
	topicGrantRefunded: "GrantRefunded", topicUnusedVoucherRefund: "UnusedVoucherRefunded",
	Keccak256([]byte("Committee(address[3],address[3])")):    "Committee",
	Keccak256([]byte("Vote(bytes32,address,uint64,bytes)")):  "Vote",
	Keccak256([]byte("Verified(bytes32,address,address)")):   "Verified",
	Keccak256([]byte("Registered(bytes32,address,bytes32)")): "Registered",
	Keccak256([]byte("Staked(bytes32,uint64)")):              "Staked",
	Keccak256([]byte("ExitRequested(bytes32,uint64)")):       "ExitRequested",
	Keccak256([]byte("Released(bytes32,uint64)")):            "Released",
	Keccak256([]byte("Collected(bytes32,uint256)")):          "Collected",
}

func methodName(input []byte) string {
	if len(input) < 4 {
		return "unknown"
	}
	for _, sig := range []string{attestMethod, "vote(uint64,bytes)", "depositCredit(address,uint256)", "setPaused(bool)", "setDefaultSettlementGrace(uint64)",
		"registerKeySet(bytes16,uint64,uint64,uint64,bytes32)", "retireKeySet(bytes16)", "revokeKeySet(bytes16)", "rotateKeySet(bytes16,bytes16,uint64,uint64,uint64,bytes32)",
		"buyVoucherBatch(bytes16,uint32,bytes32,bytes32)", "register(bytes32,bytes32)", "stake(bytes32,uint64)", "exit(bytes32)", "unlock(bytes32)", "collect(bytes32)",
		"redeemGrant((bytes32,bytes32,bytes16,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64,bytes16,bytes16,bytes32))",
		"settleReceipt(bytes32,uint64,bytes32,uint64,uint64)", "refundExpired(bytes32,bytes32)", "refundUnusedVoucher(bytes32,bytes16,address)"} {
		if abiSelector(sig) == [4]byte(input[:4]) {
			return strings.SplitN(sig, "(", 2)[0]
		}
	}
	return "unknown"
}

func (c *EVMClient) balancesAt(ctx context.Context, addr EVMAddress, block uint64) ([6]uint64, error) {
	var out [6]uint64
	tag := fmt.Sprintf("0x%x", block)
	raw, err := c.callAt(ctx, nil, addr, abiEncodeCall("conservationStatus()"), tag)
	if err != nil {
		return out, err
	}
	ok, err := decodeWordBool(raw, 0)
	if err != nil || !ok {
		return out, errors.New("conservation unavailable")
	}
	for i := 0; i < 5; i++ {
		if out[i], err = decodeWordUint64(raw, i+1); err != nil {
			return out, err
		}
	}
	stake, err := c.callAt(ctx, nil, addr, abiEncodeCall("totalStaked()"), tag)
	if err != nil {
		return out, err
	}
	if out[5], err = decodeWordUint64(stake, 0); err != nil {
		return out, err
	}
	if out[0] != out[1]+out[2]+out[3]+out[4]+out[5] {
		return out, errors.New("unbalanced Treasury")
	}
	return out, nil
}
func (c *EVMClient) inspectTx(ctx context.Context, addr EVMAddress, hash string) (ChainTx, error) {
	var t ChainTx
	if _, err := parseHexBytes32(hash); err != nil {
		return t, errors.New("invalid transaction hash")
	}
	tx, err := c.rpcCall(ctx, "eth_getTransactionByHash", hash)
	if err != nil {
		return t, err
	}
	var detail struct{ Input, To, Hash, BlockHash, BlockNumber string }
	if json.Unmarshal(tx, &detail) != nil || !strings.EqualFold(hash, detail.Hash) {
		return t, errors.New("transaction not found")
	}
	rc, ok, err := c.GetReceipt(ctx, hash)
	if err != nil || !ok || rc == nil || rc.TransactionHash != detail.Hash || rc.BlockHash != detail.BlockHash || rc.BlockNumber != detail.BlockNumber {
		return t, errors.New("inconsistent transaction and receipt")
	}
	creation := detail.To == "" && strings.EqualFold(rc.ContractAddress, addr.Hex())
	if !creation && !strings.EqualFold(detail.To, addr.Hex()) {
		return t, errors.New("wrong contract")
	}
	if t.Block, err = parseHexUint64(rc.BlockNumber); err != nil || t.Block == 0 {
		return t, errors.New("unexpected block")
	}
	block, err := c.rpcCall(ctx, "eth_getBlockByNumber", rc.BlockNumber, false)
	if err != nil {
		return t, err
	}
	var canonical struct {
		Hash         string
		Transactions []string
	}
	if json.Unmarshal(block, &canonical) != nil || canonical.Hash != rc.BlockHash || len(canonical.Transactions) != 1 || canonical.Transactions[0] != detail.Hash {
		return t, errors.New("requires canonical single-transaction Anvil block")
	}
	t.Contract, t.Hash, t.BlockHash = addr.Hex(), detail.Hash, rc.BlockHash
	if t.Status, err = parseHexUint64(rc.Status); err != nil {
		return t, err
	}
	if t.Gas, err = parseHexUint64(rc.GasUsed); err != nil {
		return t, err
	}
	input := decodeHexData(detail.Input)
	t.Method = methodName(input)
	if creation {
		t.Method = "constructor"
	} else {
		if len(input) >= 4 {
			t.Selector = "0x" + hex.EncodeToString(input[:4])
		}
		if t.Method == "attest" || t.Method == "vote" {
			arg := 0
			if t.Method == "vote" {
				arg = 1
			}
			off, e := decodeWordUint64(input[4:], arg)
			if e == nil && off < uint64(len(input)) && len(input)-int(off) >= 40 {
				t.Action = methodName(input[36+off:])
			}
		}
		t.Before, err = c.balancesAt(ctx, addr, t.Block-1)
		if err != nil {
			return t, err
		}
	}
	t.After, err = c.balancesAt(ctx, addr, t.Block)
	if err != nil {
		return t, err
	}
	for _, log := range rc.Logs {
		if log.Removed || log.TxHash != t.Hash || log.BlockNumber != rc.BlockNumber || !strings.EqualFold(log.Address, t.Contract) || len(log.Topics) == 0 {
			return t, errors.New("inconsistent event")
		}
		topic, err := parseHexBytes32(log.Topics[0])
		if err != nil {
			return t, err
		}
		name := eventsByTopic[topic]
		if name == "" {
			name = log.Topics[0]
		}
		t.Events = append(t.Events, name)
	}
	return t, nil
}

// Inspect uses a fixed method set. Only loopback Anvil and this local contract
// are accepted. A transaction hash can also locate a reverted call without logs.
func Inspect(ctx context.Context, rpc, contract, query string, end uint64) (*ChainPage, error) {
	addr, _, err := ParseCanonicalEVMAddress(contract)
	if err != nil {
		return nil, err
	}
	c, err := Anvil(ctx, rpc)
	if err != nil {
		return nil, err
	}
	defer c.http.CloseIdleConnections()
	raw, err := c.Call(ctx, nil, addr, abiEncodeCall("SCOPE()"))
	if err != nil {
		return nil, err
	}
	scope, err := decodeABIString(raw)
	if err != nil || scope != LabScope {
		return nil, errors.New("not a local v2 Treasury")
	}
	p := &ChainPage{RPC: rpc, Contract: addr.Hex()}
	if p.Height, err = c.BlockNumber(ctx); err != nil {
		return nil, err
	}
	code, err := c.GetCode(ctx, addr)
	if err != nil || len(code) == 0 {
		return nil, errors.New("no runtime code")
	}
	p.CodeHash = ComputeRuntimeCodeHash(code)
	if p.Balances, err = c.balancesAt(ctx, addr, p.Height); err != nil {
		return nil, err
	}
	tip, err := c.BlockHashByNumber(ctx, p.Height)
	if err != nil {
		return nil, err
	}
	if end == 0 || end > p.Height {
		end = p.Height
	}
	begin := uint64(1)
	if end > 19 {
		begin = end - 19
		p.Earlier = begin - 1
	}
	var hashes []string
	query = strings.TrimSpace(query)
	if query != "" {
		p.Earlier = 0
		if strings.HasPrefix(query, "0x") {
			hashes = []string{query}
		} else {
			end, err = strconv.ParseUint(strings.TrimPrefix(query, "#"), 10, 64)
			if err != nil || end == 0 || end > p.Height {
				return nil, errors.New("invalid block")
			}
			begin = end
		}
	}
	if len(hashes) == 0 {
		// Read actual blocks as reverted transactions have no logs.
		for i := end; i >= begin; i-- {
			raw, err := c.rpcCall(ctx, "eth_getBlockByNumber", fmt.Sprintf("0x%x", i), true)
			if err != nil {
				return nil, err
			}
			var block struct{ Transactions []struct{ To, Hash string } }
			if json.Unmarshal(raw, &block) != nil {
				return nil, errors.New("bad block")
			}
			for _, t := range block.Transactions {
				if t.To == "" {
					rc, ok, err := c.GetReceipt(ctx, t.Hash)
					if err != nil || !ok || rc == nil {
						return nil, errors.New("missing deployment receipt")
					}
					t.To = rc.ContractAddress
				}
				if strings.EqualFold(t.To, p.Contract) {
					hashes = append(hashes, t.Hash)
				}
			}
		}
	}
	for _, hash := range hashes {
		row, err := c.inspectTx(ctx, addr, hash)
		if err != nil {
			return nil, err
		}
		p.Transactions = append(p.Transactions, row)
	}
	if again, e := c.BlockHashByNumber(ctx, p.Height); e != nil || again != tip {
		return nil, errors.New("chain changed during inspection")
	}
	p.Observed = time.Now().UTC()
	return p, nil
}
