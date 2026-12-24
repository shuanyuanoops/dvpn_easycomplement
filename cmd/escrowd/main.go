package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/onionmeter"
)

type escrowdConfig struct {
	Listen                string
	StatePath             string
	KeyDir                string
	Denomination          uint64
	KeyTTL                time.Duration
	Grace                 time.Duration
	PubOut                string
	ProdMode              bool
	TLSCert               string
	TLSKey                string
	AdminToken            string
	UserToken             string
	AccountTokensCSV      string
	LabAnvilGasCap        bool
	EVMRPC                string
	EVMManifest           string
	EVMTreasury           string
	EVMChainID            uint64
	EVMCodeHash           string
	EVMAdminAddr          string
	EVMDataDir            string
	EVMDeployBlock        uint64
	EVMLogChunkSize       uint64
	EVMVVAKey             string
	EVMAdminKey           string
	EVMConfirmations      uint64
	EVMInitKeySet         bool
	EVMAllowMissingRetire bool
}

type runningEscrowd struct {
	Addr         string
	BackendMode  string
	Backend      escrow.TreasuryBackend
	EVMBackend   *escrow.EVMTreasuryBackend
	ActiveKeySet *blindvoucher.PublicKeySet
	Server       *http.Server
	Listener     net.Listener
	UseTLS       bool
	ExternalKeys bool
	PubHex       string
}

func (r *runningEscrowd) Close(ctx context.Context) error {
	var firstErr error
	if r.Server != nil {
		if err := r.Server.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.EVMBackend != nil {
		if err := r.EVMBackend.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func resolveEVMDeploymentConfig(cfg *escrowdConfig) error {
	if strings.TrimSpace(cfg.EVMManifest) == "" {
		return nil
	}
	m, err := escrow.LoadEVMDeploymentManifest(cfg.EVMManifest)
	if err != nil {
		return fmt.Errorf("load -evm-manifest: %w", err)
	}
	if strings.TrimSpace(cfg.EVMTreasury) == "" {
		cfg.EVMTreasury = m.ContractAddress
	} else if !strings.EqualFold(strings.TrimSpace(cfg.EVMTreasury), strings.TrimSpace(m.ContractAddress)) {
		return fmt.Errorf("-evm-treasury %s conflicts with manifest contract_address %s", cfg.EVMTreasury, m.ContractAddress)
	}
	if cfg.EVMChainID == 0 {
		cfg.EVMChainID = m.ChainID
	} else if cfg.EVMChainID != m.ChainID {
		return fmt.Errorf("-evm-chain-id %d conflicts with manifest chain_id %d", cfg.EVMChainID, m.ChainID)
	}
	if strings.TrimSpace(cfg.EVMCodeHash) == "" {
		cfg.EVMCodeHash = m.RuntimeCodeHash
	} else if !strings.EqualFold(strings.TrimSpace(cfg.EVMCodeHash), strings.TrimSpace(m.RuntimeCodeHash)) {
		return fmt.Errorf("-evm-code-hash conflicts with manifest runtime_code_hash")
	}
	if strings.TrimSpace(cfg.EVMAdminAddr) == "" {
		cfg.EVMAdminAddr = m.Admin
	} else if !strings.EqualFold(strings.TrimSpace(cfg.EVMAdminAddr), strings.TrimSpace(m.Admin)) {
		return fmt.Errorf("-evm-admin-addr %s conflicts with manifest admin %s", cfg.EVMAdminAddr, m.Admin)
	}
	if cfg.EVMDeployBlock == 0 && m.DeployBlock > 0 {
		cfg.EVMDeployBlock = m.DeployBlock
	}
	if cfg.EVMConfirmations == 0 && m.Confirmations > 0 {
		cfg.EVMConfirmations = m.Confirmations
	}
	return nil
}

func startEscrowd(cfg escrowdConfig) (*runningEscrowd, error) {
	admTok := strings.TrimSpace(cfg.AdminToken)
	if admTok == "" {
		admTok = strings.TrimSpace(os.Getenv("DVPN_VVA_ADMIN_TOKEN"))
	}
	usrTok := strings.TrimSpace(cfg.UserToken)
	if usrTok == "" {
		usrTok = strings.TrimSpace(os.Getenv("DVPN_VVA_USER_TOKEN"))
	}
	acctTokens := make(map[string]string)
	if strings.TrimSpace(cfg.AccountTokensCSV) != "" {
		for _, pair := range strings.Split(cfg.AccountTokensCSV, ",") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			k, v, ok := strings.Cut(pair, "=")
			if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				return nil, errors.New("malformed -account-tokens entry (want account=token)")
			}
			acctTokens[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	if cfg.ProdMode {
		if strings.TrimSpace(cfg.TLSCert) == "" || strings.TrimSpace(cfg.TLSKey) == "" {
			return nil, errors.New("-prod requires -tls-cert and -tls-key")
		}
		if strings.TrimSpace(cfg.KeyDir) == "" {
			return nil, errors.New("-prod requires external -key-dir (plaintext private keys in state JSON are disallowed in production)")
		}
		if admTok == "" {
			return nil, errors.New("-prod requires -admin-token or DVPN_VVA_ADMIN_TOKEN")
		}
		if usrTok == "" && len(acctTokens) == 0 {
			return nil, errors.New("-prod requires -user-token, DVPN_VVA_USER_TOKEN, or -account-tokens")
		}
	}

	useTLS := strings.TrimSpace(cfg.TLSCert) != "" || strings.TrimSpace(cfg.TLSKey) != ""
	if useTLS && (strings.TrimSpace(cfg.TLSCert) == "" || strings.TrimSpace(cfg.TLSKey) == "") {
		return nil, errors.New("both -tls-cert and -tls-key must be provided to enable TLS")
	}

	var backend escrow.TreasuryBackend
	var evmBe *escrow.EVMTreasuryBackend
	var ksStore escrow.KeyStore
	if strings.TrimSpace(cfg.KeyDir) != "" {
		ks, err := escrow.NewExternalDirKeyStore(cfg.KeyDir)
		if err != nil {
			return nil, fmt.Errorf("open key store %s: %w", cfg.KeyDir, err)
		}
		ksStore = ks
	}

	backendMode := "local"
	if strings.TrimSpace(cfg.EVMRPC) != "" {
		backendMode = "evm"
		if err := resolveEVMDeploymentConfig(&cfg); err != nil {
			return nil, err
		}
		if ksStore == nil {
			return nil, errors.New("EVM mode requires -key-dir for persistent RSA KeySet recovery and pre-write safety")
		}
		dataDir := strings.TrimSpace(cfg.EVMDataDir)
		if dataDir == "" {
			dataDir = strings.TrimSpace(cfg.KeyDir)
		}
		vvaKeyHex := strings.TrimSpace(cfg.EVMVVAKey)
		if vvaKeyHex == "" {
			vvaKeyHex = strings.TrimSpace(os.Getenv("DVPN_EVM_VVA_KEY"))
		}
		admKeyHex := strings.TrimSpace(cfg.EVMAdminKey)
		if admKeyHex == "" {
			admKeyHex = strings.TrimSpace(os.Getenv("DVPN_EVM_ADMIN_KEY"))
		}
		confirmations := cfg.EVMConfirmations
		if confirmations == 0 {
			confirmations = 1
		}
		var err error
		evmBe, err = escrow.NewEVMTreasuryBackend(escrow.EVMBackendConfig{
			ReviewDir:               os.Getenv("DVPN_REVIEW_DIR"),
			RPCURL:                  cfg.EVMRPC,
			LabAnvilGasCap:          cfg.LabAnvilGasCap,
			ContractAddr:            cfg.EVMTreasury,
			ExpectedChainID:         cfg.EVMChainID,
			ExpectedCodeHash:        cfg.EVMCodeHash,
			ExpectedAdminAddr:       cfg.EVMAdminAddr,
			VVAKeyHex:               vvaKeyHex,
			AdminKeyHex:             admKeyHex,
			Confirmations:           confirmations,
			DeployBlock:             cfg.EVMDeployBlock,
			LogChunkSize:            cfg.EVMLogChunkSize,
			DataDir:                 dataDir,
			RequireStrictDeployment: cfg.ProdMode,
			AllowMissingRetiredKeys: cfg.EVMAllowMissingRetire,
			KeyStore:                ksStore,
		})
		if err != nil {
			return nil, fmt.Errorf("open EVM treasury backend: %w", err)
		}
		backend = evmBe
	} else {
		opts := escrow.ServiceOptions{
			StatePath:       cfg.StatePath,
			SettlementGrace: cfg.Grace,
			KeyStore:        ksStore,
		}
		svc, err := escrow.OpenServiceWithOptions(opts)
		if err != nil {
			return nil, fmt.Errorf("open service: %w", err)
		}
		backend = escrow.NewLocalTreasuryBackend(svc)
	}

	cleanupBackend := func() {
		if evmBe != nil {
			_ = evmBe.Close()
		}
	}

	var activeKS *blindvoucher.PublicKeySet
	for _, ks := range backend.PublicKeySets() {
		if ks.Status == blindvoucher.KeyStatusActive {
			activeKS = ks
			break
		}
	}
	if activeKS == nil {
		if backendMode == "local" {
			now := time.Now().UTC().Truncate(time.Second)
			ks, err := blindvoucher.GenerateIssuerKeySet(cfg.Denomination, now.Add(-time.Minute), now.Add(cfg.KeyTTL))
			if err != nil {
				cleanupBackend()
				return nil, fmt.Errorf("generate issuer keyset: %w", err)
			}
			if err := backend.RegisterKeySet(ks); err != nil {
				cleanupBackend()
				return nil, fmt.Errorf("register issuer keyset: %w", err)
			}
			activeKS = &ks.Public
		} else if cfg.EVMInitKeySet {
			// F2 crash safety: if a local PENDING keyset already exists, resume
			// THAT exact keyset instead of generating a second orphan KeyID!
			var pendingReg *escrow.KeySetManifestEntry
			for _, pe := range evmBe.PendingKeySets() {
				if pe.Operation == "" || pe.Operation == "register" {
					cp := pe
					pendingReg = &cp
					break
				}
			}
			if pendingReg != nil {
				if err := evmBe.ResumePendingKeySet(pendingReg.KeyID); err != nil {
					cleanupBackend()
					return nil, fmt.Errorf("resume pending issuer keyset %s: %w", pendingReg.KeyID, err)
				}
				for _, ks := range backend.PublicKeySets() {
					if ks.KeyID == pendingReg.KeyID && ks.Status == blindvoucher.KeyStatusActive {
						activeKS = ks
						break
					}
				}
			} else {
				now := time.Now().UTC().Truncate(time.Second)
				ks, err := blindvoucher.GenerateIssuerKeySet(cfg.Denomination, now.Add(-time.Minute), now.Add(cfg.KeyTTL))
				if err != nil {
					cleanupBackend()
					return nil, fmt.Errorf("generate issuer keyset: %w", err)
				}
				if err := backend.RegisterKeySet(ks); err != nil {
					cleanupBackend()
					return nil, fmt.Errorf("register issuer keyset: %w", err)
				}
				activeKS = &ks.Public
			}
		} else {
			cleanupBackend()
			return nil, errors.New("no ACTIVE RSA KeySet recovered in EVM mode (refusing to auto-register a new keyset on restart; pass -evm-init-keyset explicitly for initial bootstrap or verify -key-dir)")
		}
	}

	pubHex := hex.EncodeToString(backend.EscrowPub())
	if cfg.PubOut != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.PubOut), 0o755); err != nil {
			cleanupBackend()
			return nil, fmt.Errorf("mkdir pub-out: %w", err)
		}
		if err := os.WriteFile(cfg.PubOut, []byte(pubHex+"\n"), 0o644); err != nil {
			cleanupBackend()
			return nil, fmt.Errorf("write pub-out: %w", err)
		}
	}

	httpCfg := escrow.HTTPConfig{
		AdminAuthToken:  admTok,
		UserAuthToken:   usrTok,
		AccountTokens:   acctTokens,
		RequireUserAuth: cfg.ProdMode,
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		cleanupBackend()
		return nil, fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	srv := &http.Server{
		Handler:           escrow.HTTPHandlerWithBackend(backend, httpCfg),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		var serveErr error
		if useTLS {
			serveErr = srv.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			log.Printf("escrowd: serve error: %v", serveErr)
		}
	}()

	return &runningEscrowd{
		Addr:         ln.Addr().String(),
		BackendMode:  backendMode,
		Backend:      backend,
		EVMBackend:   evmBe,
		ActiveKeySet: activeKS,
		Server:       srv,
		Listener:     ln,
		UseTLS:       useTLS,
		ExternalKeys: ksStore != nil,
		PubHex:       pubHex,
	}, nil
}

func main() {
	var cfg escrowdConfig
	flag.StringVar(&cfg.Listen, "listen", "127.0.0.1:17600", "HTTP/HTTPS listen address for Scheme A VVA / Escrow")
	flag.StringVar(&cfg.StatePath, "state", "", "persistent Escrow state JSON file path")
	flag.StringVar(&cfg.KeyDir, "key-dir", "", "external 0700 directory for private keys (keeps state JSON free of private keys; required in EVM mode)")
	flag.Uint64Var(&cfg.Denomination, "denomination", 100_000, "initial fixed blind-voucher denomination if no active keyset exists")
	flag.DurationVar(&cfg.KeyTTL, "key-ttl", 24*time.Hour, "initial blind-voucher keyset validity duration")
	flag.DurationVar(&cfg.Grace, "grace", onionmeter.DefaultSettlementGrace, "settlement grace period after Grant expiry before refunds unlock")
	flag.StringVar(&cfg.PubOut, "pub-out", "", "optional file path to write Escrow Ed25519 public key hex")
	flag.BoolVar(&cfg.ProdMode, "prod", false, "production mode: require TLS, external -key-dir, admin token, and user auth")
	flag.StringVar(&cfg.TLSCert, "tls-cert", "", "TLS server certificate PEM path (required with -prod)")
	flag.StringVar(&cfg.TLSKey, "tls-key", "", "TLS server private key PEM path (required with -prod)")
	flag.StringVar(&cfg.AdminToken, "admin-token", "", "Bearer token for /v1/admin/* and full balance /status (or DVPN_VVA_ADMIN_TOKEN)")
	flag.StringVar(&cfg.UserToken, "user-token", "", "Bearer token for user deposit/mint/balance endpoints (or DVPN_VVA_USER_TOKEN)")
	flag.StringVar(&cfg.AccountTokensCSV, "account-tokens", "", "optional comma-separated per-account tokens: acct1=tok1,acct2=tok2")
	flag.BoolVar(&cfg.LabAnvilGasCap, "lab-anvil-gas-cap", false, "bound Lab gas bids to 3 gwei (loopback Anvil 31337 only)")
	flag.StringVar(&cfg.EVMRPC, "evm-rpc", "", "optional EVM JSON-RPC URL to run escrowd against DVPNVoucherTreasury.sol instead of local JSON ledger")
	flag.StringVar(&cfg.EVMManifest, "evm-manifest", "", "optional EVM deployment manifest JSON path (pins contract, chain_id, code_hash, admin, deploy_block)")
	flag.StringVar(&cfg.EVMTreasury, "evm-treasury", "", "DVPNVoucherTreasury contract address (required when -evm-rpc is set unless -evm-manifest provided)")
	flag.Uint64Var(&cfg.EVMChainID, "evm-chain-id", 0, "expected EVM chain ID (e.g. 31337 for Anvil, 84532 for Base Sepolia; required on non-local chains)")
	flag.StringVar(&cfg.EVMCodeHash, "evm-code-hash", "", "expected Keccak-256 hex hash of DVPNVoucherTreasury runtime bytecode (required on non-local chains)")
	flag.StringVar(&cfg.EVMAdminAddr, "evm-admin-addr", "", "optional expected on-chain admin() address verified at startup")
	flag.StringVar(&cfg.EVMDataDir, "evm-data-dir", "", "restricted 0700 directory for VVA writer flock, 4-state tx journal, and scan checkpoint (defaults to -key-dir)")
	flag.Uint64Var(&cfg.EVMDeployBlock, "evm-deploy-block", 0, "contract deployment block number for segmented KeySetRegistered log scanning")
	flag.Uint64Var(&cfg.EVMLogChunkSize, "evm-log-chunk-size", 2000, "maximum block span per eth_getLogs chunk")
	flag.StringVar(&cfg.EVMVVAKey, "evm-vva-key", "", "VVA ECDSA private key hex for onlyVva contract calls (or DVPN_EVM_VVA_KEY)")
	flag.StringVar(&cfg.EVMAdminKey, "evm-admin-key", "", "optional Admin ECDSA private key hex for onlyAdmin contract calls (or DVPN_EVM_ADMIN_KEY)")
	flag.Uint64Var(&cfg.EVMConfirmations, "evm-confirmations", 1, "block confirmations to wait for EVM transaction finality")
	flag.BoolVar(&cfg.EVMInitKeySet, "evm-init-keyset", false, "explicit one-shot flag: generate & register (or resume PENDING) initial RSA KeySet in EVM mode")
	flag.BoolVar(&cfg.EVMAllowMissingRetire, "evm-allow-missing-retired", false, "explicit operator override: allow startup when an on-chain RETIRED KeySet is missing locally")
	flag.Parse()

	running, err := startEscrowd(cfg)
	if err != nil {
		log.Fatalf("escrowd: %v", err)
	}

	keyIDLog := "none"
	denomLog := uint64(0)
	if running.ActiveKeySet != nil {
		keyIDLog = running.ActiveKeySet.KeyID
		denomLog = running.ActiveKeySet.Denomination
	}
	fmt.Printf("escrowd listening on %s backend=%s tls=%v prod=%v external_keys=%v pub=%s key_id=%s denom=%d grace=%s\n",
		running.Addr, running.BackendMode, running.UseTLS, cfg.ProdMode, running.ExternalKeys, running.PubHex, keyIDLog, denomLog, cfg.Grace)

	if running.EVMBackend != nil {
		rep := running.EVMBackend.KeySetRecoveryReport()
		fmt.Printf("escrowd evm_ready chain_id=%d recovered_active=%d recovered_retired=%d recovered_revoked=%d promoted_pending=%d pending_local=%d missing_revoked_audit=%d scanned_blocks=%d..%d scan_attempts=%d checkpoint_persisted=%v checkpoint_degraded=%v\n",
			running.EVMBackend.ChainID(),
			len(rep.RecoveredActive),
			len(rep.RecoveredRetired),
			len(rep.RecoveredRevoked),
			len(rep.PromotedFromPending),
			len(rep.PendingOrOrphanLocal),
			len(rep.MissingRevoked),
			rep.ScannedFromBlock,
			rep.ScannedToBlock,
			rep.ScanAttempts,
			rep.CheckpointPersisted,
			rep.CheckpointDegraded,
		)
		if rep.CheckpointDegraded {
			log.Printf("escrowd: WARNING: keyset scan checkpoint degraded: %s", rep.CheckpointError)
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = running.Close(ctx)
}
