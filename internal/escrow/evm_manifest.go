package escrow

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// EVMDeploymentManifest captures the trusted, verifiable identity of a deployed
// DVPNVoucherTreasury contract (especially for Base Sepolia / Chain ID 84532).
type EVMDeploymentManifest struct {
	ChainID            uint64 `json:"chain_id"`
	ContractAddress    string `json:"contract_address"`
	RuntimeCodeHash    string `json:"runtime_code_hash"`
	Scope              string `json:"scope"`
	SolcVersion        string `json:"solc_version,omitempty"`
	Optimizer          bool   `json:"optimizer,omitempty"`
	OptimizerRuns      uint64 `json:"optimizer_runs,omitempty"`
	Admin              string `json:"admin"`
	VVA                string `json:"vva"`
	Deployer           string `json:"deployer,omitempty"`
	DeployTxHash       string `json:"deploy_tx_hash,omitempty"`
	DeployBlock        uint64 `json:"deploy_block"`
	DeployBlockHash    string `json:"deploy_block_hash,omitempty"`
	Confirmations      uint64 `json:"confirmations,omitempty"`
	SettlementGraceSec uint64 `json:"settlement_grace_sec,omitempty"`
	DeployedAt         string `json:"deployed_at,omitempty"`
}

// ValidateStatic checks that required deployment manifest fields are well-formed
// and enforces Admin/VVA role separation on non-local chains.
func (m *EVMDeploymentManifest) ValidateStatic() error {
	if m == nil {
		return errors.New("escrow/evm: nil deployment manifest")
	}
	if m.ChainID == 0 {
		return errors.New("escrow/evm: deployment manifest chain_id must be non-zero")
	}
	if _, _, err := ParseCanonicalEVMAddress(m.ContractAddress); err != nil {
		return fmt.Errorf("escrow/evm: manifest contract_address: %w", err)
	}
	if _, err := parseHexBytes32(m.RuntimeCodeHash); err != nil {
		return fmt.Errorf("escrow/evm: manifest runtime_code_hash: %w", err)
	}
	if strings.TrimSpace(m.Scope) == "" {
		return errors.New("escrow/evm: manifest scope is required")
	}
	adm, _, err := ParseCanonicalEVMAddress(m.Admin)
	if err != nil {
		return fmt.Errorf("escrow/evm: manifest admin: %w", err)
	}
	vva, _, err := ParseCanonicalEVMAddress(m.VVA)
	if err != nil {
		return fmt.Errorf("escrow/evm: manifest vva: %w", err)
	}
	if m.ChainID != LocalAnvilChainID && adm == vva {
		return errors.New("escrow/evm: manifest admin and vva must be distinct on non-local chains")
	}
	return nil
}

// LoadEVMDeploymentManifest reads and statically validates a deployment manifest JSON file.
func LoadEVMDeploymentManifest(path string) (*EVMDeploymentManifest, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, err
	}
	var m EVMDeploymentManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("escrow/evm: parse deployment manifest %s: %w", path, err)
	}
	if err := m.ValidateStatic(); err != nil {
		return nil, err
	}
	return &m, nil
}

// SaveEVMDeploymentManifest validates and atomically writes a deployment manifest.
func SaveEVMDeploymentManifest(path string, m *EVMDeploymentManifest) error {
	if err := m.ValidateStatic(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic0600(path, raw)
}

// VerifyDeploymentManifest verifies a deployment manifest against live RPC state:
// ChainID, Runtime CodeHash, SCOPE(), admin(), vva(), and optional DeployBlockHash.
func VerifyDeploymentManifest(ctx context.Context, client *EVMClient, m *EVMDeploymentManifest) error {
	if client == nil {
		return errors.New("escrow/evm: nil EVMClient")
	}
	if err := m.ValidateStatic(); err != nil {
		return err
	}
	if _, err := client.VerifyChainID(ctx, m.ChainID); err != nil {
		return err
	}
	contractAddr, _, err := ParseCanonicalEVMAddress(m.ContractAddress)
	if err != nil {
		return err
	}
	code, err := client.GetCode(ctx, contractAddr)
	if err != nil {
		return fmt.Errorf("escrow/evm: eth_getCode failed: %w", err)
	}
	if len(code) == 0 {
		return fmt.Errorf("escrow/evm: no contract bytecode deployed at %s", contractAddr.Hex())
	}
	wantCodeHash, err := parseHexBytes32(m.RuntimeCodeHash)
	if err != nil {
		return err
	}
	gotCodeHash := Keccak256(code)
	if gotCodeHash != wantCodeHash {
		return fmt.Errorf("escrow/evm: manifest code hash mismatch (on-chain 0x%x != manifest 0x%x)", gotCodeHash, wantCodeHash)
	}

	scopeRaw, err := client.Call(ctx, nil, contractAddr, abiEncodeCall("SCOPE()"))
	if err != nil {
		return fmt.Errorf("escrow/evm: read SCOPE(): %w", err)
	}
	gotScope, err := decodeABIString(scopeRaw)
	if err != nil {
		return fmt.Errorf("escrow/evm: decode SCOPE(): %w", err)
	}
	if gotScope != m.Scope {
		return fmt.Errorf("escrow/evm: contract SCOPE() %q != manifest %q", gotScope, m.Scope)
	}

	wantAdmin, _, _ := ParseCanonicalEVMAddress(m.Admin)
	admRaw, err := client.Call(ctx, nil, contractAddr, abiEncodeCall("admin()"))
	if err != nil {
		return fmt.Errorf("escrow/evm: read admin(): %w", err)
	}
	gotAdmin, err := decodeWordAddress(admRaw, 0)
	if err != nil {
		return fmt.Errorf("escrow/evm: decode admin(): %w", err)
	}
	if gotAdmin != wantAdmin {
		return fmt.Errorf("escrow/evm: on-chain admin %s != manifest %s", gotAdmin.Hex(), wantAdmin.Hex())
	}

	wantVVA, _, _ := ParseCanonicalEVMAddress(m.VVA)
	vvaRaw, err := client.Call(ctx, nil, contractAddr, abiEncodeCall("vva()"))
	if err != nil {
		return fmt.Errorf("escrow/evm: read vva(): %w", err)
	}
	gotVVA, err := decodeWordAddress(vvaRaw, 0)
	if err != nil {
		return fmt.Errorf("escrow/evm: decode vva(): %w", err)
	}
	if gotVVA != wantVVA {
		return fmt.Errorf("escrow/evm: on-chain vva %s != manifest %s", gotVVA.Hex(), wantVVA.Hex())
	}

	if strings.TrimSpace(m.DeployBlockHash) != "" {
		gotBlkHash, err := client.BlockHashByNumber(ctx, m.DeployBlock)
		if err != nil {
			return fmt.Errorf("escrow/evm: verify deploy block %d hash: %w", m.DeployBlock, err)
		}
		if !strings.EqualFold(gotBlkHash, strings.TrimSpace(m.DeployBlockHash)) {
			return fmt.Errorf("escrow/evm: deploy block %d hash %s != manifest %s", m.DeployBlock, gotBlkHash, m.DeployBlockHash)
		}
	}
	return nil
}

// ComputeRuntimeCodeHash returns "0x..." Keccak256 of deployed runtime bytecode.
func ComputeRuntimeCodeHash(code []byte) string {
	h := Keccak256(code)
	return "0x" + hex.EncodeToString(h[:])
}

// BuildVerifiedDeploymentManifest reads on-chain bytecode, SCOPE(), admin(), and
// vva() from a freshly deployed DVPNVoucherTreasury, builds a complete
// EVMDeploymentManifest, and verifies it against live RPC state.
func BuildVerifiedDeploymentManifest(
	ctx context.Context,
	client *EVMClient,
	chainID uint64,
	contractAddr EVMAddress,
	deployRcpt *EVMTxReceipt,
	adminAddr, vvaAddr EVMAddress,
	graceSec uint64,
) (*EVMDeploymentManifest, error) {
	if client == nil || deployRcpt == nil {
		return nil, errors.New("escrow/evm: client and deploy receipt are required")
	}
	code, err := client.GetCode(ctx, contractAddr)
	if err != nil || len(code) == 0 {
		return nil, fmt.Errorf("escrow/evm: read deployed runtime bytecode: %w", err)
	}
	scopeRaw, err := client.Call(ctx, nil, contractAddr, abiEncodeCall("SCOPE()"))
	if err != nil {
		return nil, fmt.Errorf("escrow/evm: read SCOPE(): %w", err)
	}
	scopeStr, err := decodeABIString(scopeRaw)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm: decode SCOPE(): %w", err)
	}
	deployBlock, err := parseHexUint64(deployRcpt.BlockNumber)
	if err != nil {
		return nil, fmt.Errorf("escrow/evm: parse deploy block: %w", err)
	}
	m := &EVMDeploymentManifest{
		ChainID:            chainID,
		ContractAddress:    contractAddr.Hex(),
		RuntimeCodeHash:    ComputeRuntimeCodeHash(code),
		Scope:              scopeStr,
		SolcVersion:        "0.8.24",
		Optimizer:          true,
		OptimizerRuns:      200,
		Admin:              adminAddr.Hex(),
		VVA:                vvaAddr.Hex(),
		Deployer:           adminAddr.Hex(),
		DeployTxHash:       deployRcpt.TransactionHash,
		DeployBlock:        deployBlock,
		DeployBlockHash:    deployRcpt.BlockHash,
		Confirmations:      1,
		SettlementGraceSec: graceSec,
		DeployedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	if err := VerifyDeploymentManifest(ctx, client, m); err != nil {
		return nil, err
	}
	return m, nil
}
