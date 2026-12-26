package escrow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/onionmeter"
)

const attestMethod = "attest(bytes,bytes16,(uint8,bytes32,bytes32)[2])"

// There is intentionally no "sign this digest" endpoint. Every member derives
// the actual calldata from evidence and its own RPC reads.
type serviceEvidence struct {
	Voucher *blindvoucher.BlindVoucher
	Key     *blindvoucher.PublicKeySet
	Auth    *blindvoucher.RedeemAuthorization
	Grant   *onionmeter.LinkGrant
	Receipt *onionmeter.LinkReceipt
	Refund  *blindvoucher.RefundAuthorization
}

var invalidEvidence = errors.New("rejected service evidence")

func (l *LabChain) review(ctx context.Context, e serviceEvidence) ([]byte, error) {
	reader := &EVMTreasuryBackend{client: l.Client, contractAddr: l.Contract}
	if e.Receipt != nil {
		r := e.Receipt
		if r.VerifyDualSigned() != nil || e.Voucher != nil {
			return nil, invalidEvidence
		}
		hash, err := parseHexBytes32(r.GrantHash)
		if err != nil {
			return nil, err
		}
		g, err := reader.GetGrantOnChain(ctx, r.GrantHash)
		if err != nil || !g.Exists || g.Refunded || g.MaxBytes != r.MaxBytes || !bytes.Equal(r.SenderPub, g.NodePub[:]) ||
			r.Seq <= g.LastSeq || r.CumBytes <= g.PaidBytes || r.CumPackets < g.PaidPackets || r.CumBytes > g.MaxBytes {
			return nil, invalidEvidence
		}
		ts, err := l.Client.BlockTimestamp(ctx)
		if err != nil || ts > g.ExpiresAt+g.SettlementGrace {
			return nil, invalidEvidence
		}
		ev, err := reader.findGrantFundedEvent(ctx, g.Nullifier, hash, g.CreatedBlock)
		if err != nil || !bytes.Equal(ev.IssuerPub[:], l.EscrowPub) || !strings.EqualFold(r.CircID, hex.EncodeToString(ev.CircID[:])) {
			return nil, invalidEvidence
		}
		// Rebuild the original grant hash, including the private peer, epoch,
		// direction and canonical link. A different valid cosigner cannot substitute.
		original := onionmeter.LinkGrant{Format: onionmeter.LinkGrantFormat, GrantID: hex.EncodeToString(ev.GrantID[:]), Epoch: r.Epoch, CircID: r.CircID, LinkID: r.LinkID, Direction: r.Direction, NodePub: r.SenderPub, PeerPub: r.ReceiverPub, ByteUnit: r.ByteUnit, MaxBytes: g.MaxBytes, PricePerByte: g.PricePerByte, IssuedAt: int64(ev.IssuedAt), ExpiresAt: int64(g.ExpiresAt), IssuerPub: ev.IssuerPub[:]}
		d, err := original.Digest()
		if err != nil || !bytes.Equal(d, hash[:]) {
			return nil, invalidEvidence
		}
		d, err = r.Digest()
		if err != nil {
			return nil, err
		}
		return abiEncodeCall("settleReceipt(bytes32,uint64,bytes32,uint64,uint64)", hash, abiWordUint64(r.Seq), [32]byte(d), abiWordUint64(r.CumBytes), abiWordUint64(r.CumPackets)), nil
	}
	v, ks := e.Voucher, e.Key
	if v == nil || ks == nil || ks.Validate() != nil {
		return nil, invalidEvidence
	}
	on, err := reader.GetKeySetOnChain(ctx, v.KeyID)
	if err != nil || on.PubKeyHash != sha256.Sum256(ks.PubDER) || on.Denomination != ks.Denomination ||
		on.NotBefore != uint64(ks.NotBefore) || on.ExpiresAt != uint64(ks.ExpiresAt) || on.Status != ks.Status || on.Status == blindvoucher.KeyStatusRevoked || on.ReserveBalance < ks.Denomination {
		return nil, invalidEvidence
	}
	status, _, _, err := reader.GetGrantByNullifierOnChain(ctx, v.Nullifier)
	if err != nil || status != "UNUSED" {
		return nil, invalidEvidence
	}
	null, err := parseHexBytes32(v.Nullifier)
	if err != nil {
		return nil, err
	}
	kid, err := parseHexBytes16(v.KeyID)
	if err != nil {
		return nil, err
	}
	if e.Refund != nil {
		addr, _, err := ParseCanonicalEVMAddress(e.Refund.DestAccount)
		if err != nil || verifyVoucherIgnoringExpiry(v, ks) != nil || e.Refund.Verify(v.Nullifier, v.RedeemPub) != nil {
			return nil, invalidEvidence
		}
		return abiEncodeCall("refundUnusedVoucher(bytes32,bytes16,address)", null, abiWordBytes16(kid), abiWordAddress(addr)), nil
	}
	g, a := e.Grant, e.Auth
	now := time.Now().UTC()
	if a == nil || g == nil || v.Verify(ks, now) != nil || a.Verify(v) != nil || g.Verify(now) != nil ||
		g.VerifyEscrowBacking(l.EscrowPub) != nil || !bytes.Equal(g.IssuerPub, l.EscrowPub) || g.VoucherNullifier != v.Nullifier ||
		g.FundedAmount != v.Denomination || g.Epoch != a.Epoch || g.Direction != a.Direction || !bytes.Equal(g.NodePub, a.NodePub) ||
		!bytes.Equal(g.PeerPub, a.PeerPub) || g.PricePerByte != a.PricePerByte || g.MaxBytes != a.MaxBytes ||
		g.ExpiresAt != a.ExpiresAt || g.ExpiresAt > ks.ExpiresAt || g.MaxBytes > ks.Denomination/g.PricePerByte {
		return nil, invalidEvidence
	}
	bond, err := l.Bond(ctx, hex.EncodeToString(g.NodePub))
	if err != nil || bond.Stake < 1000 || bond.Exiting != 0 {
		return nil, invalidEvidence
	}
	hash, err := parseHexBytes32(g.GrantHash)
	if err != nil {
		return nil, err
	}
	gid, err := parseHexBytes16(g.GrantID)
	if err != nil {
		return nil, err
	}
	cid, err := parseHexBytes16(g.CircID)
	if err != nil {
		return nil, err
	}
	auth, err := parseHexBytes32(computeRedeemAuthDigest(v, a))
	if err != nil {
		return nil, err
	}
	return abiEncodeCall("redeemGrant((bytes32,bytes32,bytes16,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64,bytes16,bytes16,bytes32))",
		null, hash, abiWordBytes16(kid), [32]byte(g.NodePub), [32]byte(v.RedeemPub), [32]byte(g.IssuerPub),
		abiWordUint64(g.MaxBytes), abiWordUint64(g.PricePerByte), abiWordUint64(uint64(g.IssuedAt)), abiWordUint64(uint64(g.ExpiresAt)),
		abiWordBytes16(gid), abiWordBytes16(cid), auth), nil
}
func (e serviceEvidence) commitment() (c [32]byte) {
	if e.Grant != nil && e.Voucher != nil && e.Receipt == nil && e.Refund == nil {
		copy(c[:16], e.Voucher.Salt)
	}
	return
}
func (l *LabChain) ServeReview(key *EVMKey, socket string, index int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	raw, err := l.View(ctx, "validators(uint256)", abiWordUint64(uint64(index)))
	if err != nil {
		return err
	}
	member, err := decodeWordAddress(raw, 0)
	if err != nil || member != key.Address() {
		return errors.New("wrong service key")
	}
	// SIGTERM or a crash can leave the old socket behind. Do not unlink
	// a live member or a regular file on a duplicate start.
	if st, e := os.Lstat(socket); e == nil && st.Mode()&os.ModeSocket != 0 {
		c, e := net.DialTimeout("unix", socket, 250*time.Millisecond)
		if e == nil {
			c.Close()
			return errors.New("member already running")
		}
		if errors.Is(e, syscall.ECONNREFUSED) {
			if err := os.Remove(socket); err != nil {
				return err
			}
		}
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	server := http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/review" {
			http.NotFound(w, r)
			return
		}
		var e serviceEvidence
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&e) != nil {
			w.WriteHeader(400)
			return
		}
		action, err := l.review(r.Context(), e)
		if err != nil {
			http.Error(w, "evidence rejected", 422)
			return
		}
		hash, c := Keccak256(action), e.commitment()
		digest := Keccak256(l.Domain[:], hash[:], c[:])
		x, y, v, err := key.SignHash(digest)
		if err != nil || v > 1 {
			w.WriteHeader(500)
			return
		}
		words := [3][32]byte{abiWordUint64(27 + uint64(v)), abiWordUint256(x), abiWordUint256(y)}
		for _, word := range words {
			w.Write(word[:])
		}
	})}
	return server.Serve(ln)
}
func reviewAt(ctx context.Context, sock string, body []byte) []byte {
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}
	cli := http.Client{Timeout: 3 * time.Second, Transport: tr}
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://member/review", bytes.NewReader(body))
	resp, err := cli.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 97))
	if err != nil || resp.StatusCode != 200 || len(b) != 96 {
		return nil
	}
	return b
}
func (b *EVMTreasuryBackend) attest(ctx context.Context, data []byte, e serviceEvidence) ([]byte, error) {
	if b.reviewDir == "" {
		return data, nil
	} // legacy v1 deployments only
	payload, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	ch := make(chan []byte, 3)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for i := 0; i < 3; i++ {
		go func() { ch <- reviewAt(ctx, filepath.Join(b.reviewDir, fmt.Sprintf("v%d.sock", i)), payload) }()
	}
	head := abiEncodeCall(attestMethod, abiWordUint64(256), e.commitment())
	count := 0
	for i := 0; i < 3; i++ {
		if s := <-ch; s != nil {
			count++
			head = append(head, s...)
		}
		if count == 2 {
			size := abiWordUint64(uint64(len(data)))
			head = append(head, size[:]...)
			return append(append(head, data...), make([]byte, 28)...), nil
		}
	}
	return nil, fmt.Errorf("service quorum %d/3: need two independent approvals", count)
}
