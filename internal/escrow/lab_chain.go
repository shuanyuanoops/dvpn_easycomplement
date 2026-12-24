package escrow

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"dvpn-sim/internal/blindvoucher"
)

const LabScope = "dvpn-sim/local/committee/v2"

// LabNetwork contains public information only. Copy it with the wallet before
// shutdown. Identical Anvil addresses across resets do not identify a deployment.
type LabNetwork struct {
	RPC       string                 `json:"rpc"`
	Manifest  *EVMDeploymentManifest `json:"manifest"`
	Issuer    string                 `json:"issuer"`
	EscrowPub []byte                 `json:"grant_issuer"`
}
type LabChain struct {
	LabNetwork
	Client   *EVMClient
	Contract EVMAddress
	Domain   [32]byte
}

func Anvil(ctx context.Context, rpc string) (*EVMClient, error) {
	const prefix = "http://127.0.0.1:"
	port, err := strconv.ParseUint(strings.TrimPrefix(rpc, prefix), 10, 16)
	if err != nil || port == 0 || rpc != prefix+strconv.FormatUint(port, 10) {
		return nil, errors.New("expected loopback Anvil URL")
	}
	c := NewEVMClient(rpc, 1)
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.SetExpectedChainID(LocalAnvilChainID)
	if _, e := c.VerifyChainID(ctx, LocalAnvilChainID); e != nil {
		return nil, e
	}
	version, e := c.rpcCall(ctx, "web3_clientVersion")
	if e != nil || !strings.Contains(strings.ToLower(string(version)), "anvil") {
		return nil, errors.New("expected Anvil 31337")
	}
	return c, nil
}

func OpenLab(ctx context.Context, file string) (*LabChain, error) {
	var l LabChain
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(data, &l.LabNetwork) != nil || l.Manifest == nil || l.Manifest.ChainID != LocalAnvilChainID || l.Manifest.Scope != LabScope {
		return nil, errors.New("invalid local network")
	}
	if l.Client, err = Anvil(ctx, l.RPC); err != nil {
		return nil, err
	}
	if err = VerifyDeploymentManifest(ctx, l.Client, l.Manifest); err != nil {
		return nil, err
	}
	l.Contract, _, _ = ParseCanonicalEVMAddress(l.Manifest.ContractAddress)
	raw, err := l.View(ctx, "domain()")
	if err != nil {
		return nil, err
	}
	l.Domain, err = decodeWordBytes32(raw, 0)
	return &l, err
}

func (l *LabChain) View(ctx context.Context, method string, args ...[32]byte) ([]byte, error) {
	return l.Client.Call(ctx, nil, l.Contract, abiEncodeCall(method, args...))
}

// Give a newly generated test account local gas only. Never mint Treasury credits.
func (l *LabChain) Gas(ctx context.Context, who EVMAddress) error {
	raw, err := l.Client.rpcCall(ctx, "eth_getBalance", who.Hex(), "latest")
	if err != nil {
		return err
	}
	if string(raw) != `"0x0"` {
		return nil
	}
	_, err = l.Client.rpcCall(ctx, "anvil_setBalance", who.Hex(), "0x56bc75e2d63100000")
	return err
}
func (l *LabChain) Send(ctx context.Context, k *EVMKey, data []byte) (*EVMTxReceipt, error) {
	if err := l.Gas(ctx, k.Address()); err != nil {
		return nil, err
	}
	return l.Client.SendTx(ctx, k, &l.Contract, data)
}

func CreateLabKey(file string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	h := hex.EncodeToString(raw)
	k, err := ParseEVMPrivateKeyHex(h)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err = f.WriteString(h); err != nil {
		return "", err
	}
	return k.AddressHex(), f.Sync()
}
func LoadLabKey(file string) (*EVMKey, error) {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("expected private 0600 key file")
	}
	h, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return ParseEVMPrivateKeyHex(string(h))
}

type LabGenesis struct {
	Members              []string // 3 owners, 3 service validators, 5 initial relay operators
	Buyer                string
	Budget, Denomination uint64
	KeyDir               string
}

func (g LabGenesis) Prepare(code string) (string, []byte, error) {
	if len(g.Members) != 11 {
		return "", nil, errors.New("invalid genesis")
	}
	for _, s := range append(g.Members, g.Buyer) {
		a, _, err := ParseCanonicalEVMAddress(s)
		if err != nil {
			return "", nil, err
		}
		w := abiWordAddress(a)
		code += hex.EncodeToString(w[:])
	}
	ks, err := blindvoucher.GenerateIssuerKeySet(g.Denomination, time.Now().Add(-time.Minute), time.Now().Add(72*time.Hour))
	if err != nil {
		return "", nil, err
	}
	store, err := NewExternalDirKeyStore(g.KeyDir)
	if err != nil {
		return "", nil, err
	}
	if err = store.SaveIssuerKey(ks.Public.KeyID, ks.PrivDER); err != nil {
		return "", nil, err
	}
	pub, _, err := store.LoadOrCreateEscrowKey()
	if err != nil {
		return "", nil, err
	}
	id, err := parseHexBytes16(ks.Public.KeyID)
	if err != nil {
		return "", nil, err
	}
	var session [32]byte
	if _, err = rand.Read(session[:]); err != nil {
		return "", nil, err
	}
	for _, w := range [][32]byte{abiWordUint64(g.Budget), abiWordBytes16(id), abiWordUint64(g.Denomination), abiWordUint64(uint64(ks.Public.NotBefore)), abiWordUint64(uint64(ks.Public.ExpiresAt)), sha256.Sum256(ks.Public.PubDER), session} {
		code += hex.EncodeToString(w[:])
	}
	return code, pub, nil
}

func (l *LabChain) Nonce(ctx context.Context) (uint64, error) {
	b, err := l.View(ctx, "nonce()")
	if err != nil {
		return 0, err
	}
	return decodeWordUint64(b, 0)
}
func (l *LabChain) Vote(ctx context.Context, key *EVMKey, n uint64, action, target string, amount uint64) (*EVMTxReceipt, error) {
	var call []byte
	switch action {
	case "pause", "resume":
		call = abiEncodeCall("setPaused(bool)", abiWordBool(action == "pause"))
	case "credit":
		a, _, err := ParseCanonicalEVMAddress(target)
		if err != nil || amount == 0 {
			return nil, errors.New("missing credit recipient or amount")
		}
		call = abiEncodeCall("depositCredit(address,uint256)", abiWordAddress(a), abiWordUint64(amount))
	case "grace":
		call = abiEncodeCall("setDefaultSettlementGrace(uint64)", abiWordUint64(amount))
	default:
		return nil, errors.New("unknown vote")
	}
	data := abiEncodeCall("vote(uint64,bytes)", abiWordUint64(n), abiWordUint64(64), abiWordUint64(uint64(len(call))))
	return l.Send(ctx, key, append(append(data, call...), make([]byte, 28)...))
}

type Bond struct {
	Owner      string   `json:"owner"`
	Descriptor [32]byte `json:"-"`
	Stake      uint64   `json:"stake"`
	Exiting    uint64   `json:"exiting"`
	Release    uint64   `json:"release"`
	Balance    uint64   `json:"balance"`
}

func (l *LabChain) Bond(ctx context.Context, node string) (Bond, error) {
	var b Bond
	id, err := parseHexBytes32(node)
	if err != nil {
		return b, err
	}
	raw, err := l.View(ctx, "relays(bytes32)", id)
	if err != nil {
		return b, err
	}
	a, err := decodeWordAddress(raw, 0)
	if err != nil {
		return b, err
	}
	b.Owner = a.Hex()
	if b.Descriptor, err = decodeWordBytes32(raw, 1); err != nil {
		return b, err
	}
	for i, p := range []*uint64{&b.Stake, &b.Exiting, &b.Release} {
		if *p, err = decodeWordUint64(raw, i+2); err != nil {
			return b, err
		}
	}
	raw, err = l.View(ctx, "relayBalances(bytes32)", id)
	if err != nil {
		return b, err
	}
	b.Balance, err = decodeWordUint64(raw, 0)
	return b, err
}
func (l *LabChain) Operate(ctx context.Context, k *EVMKey, op, node string, desc [32]byte, amount uint64) (*EVMTxReceipt, error) {
	id, err := parseHexBytes32(node)
	if err != nil {
		return nil, err
	}
	var data []byte
	switch op {
	case "register":
		data = abiEncodeCall("register(bytes32,bytes32)", id, desc)
	case "stake":
		data = abiEncodeCall("stake(bytes32,uint64)", id, abiWordUint64(amount))
	case "exit", "collect", "unlock":
		data = abiEncodeCall(op+"(bytes32)", id)
	default:
		return nil, fmt.Errorf("unknown relay operation %q", op)
	}
	return l.Send(ctx, k, data)
}

// A pseudorandom salt remains inside the original blind signature. The opening
// never travels in the onion order or to an issuer before expiry.
func refundOpening(key *EVMKey, pub []byte) [32]byte {
	h := hmac.New(sha256.New, key.d.FillBytes(make([]byte, 32)))
	h.Write([]byte("dvpn/refund/opening/v2"))
	h.Write(pub)
	return [32]byte(h.Sum(nil))
}
func refundSalt(key *EVMKey, pub []byte) [16]byte {
	opening := refundOpening(key, pub)
	hash := Keccak256([]byte("dvpn/refund/v2"), key.addr[:], opening[:])
	return [16]byte(hash[:16])
}
func (l *LabChain) Refund(ctx context.Context, k *EVMKey, hash string) (*EVMTxReceipt, error) {
	id, err := parseHexBytes32(hash)
	if err != nil {
		return nil, err
	}
	g, err := l.Client.ReadGrant(ctx, l.Contract, hash)
	if err != nil {
		return nil, err
	}
	if !g.Exists || g.Refunded {
		return nil, errors.New("missing or refunded grant")
	}
	return l.Send(ctx, k, abiEncodeCall("refundExpired(bytes32,bytes32)", id, refundOpening(k, g.RedeemPub[:])))
}
