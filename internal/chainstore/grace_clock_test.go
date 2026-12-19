package chainstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/nodesettle"
	"dvpn-sim/internal/usage"
)

func TestSettlementGraceBoundaryWithClock(t *testing.T) {
	fixedNow := time.Unix(1900000000, 0).UTC()
	expiry := fixedNow.Add(time.Hour).Unix()
	grace := 2 * time.Hour
	deadline := time.Unix(expiry, 0).UTC().Add(grace)

	setup := func(t *testing.T, configuredGrace time.Duration) (*Store, SettleRequest, int64) {
		t.Helper()
		auditorPub, auditorPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		store, err := OpenWithOptions(t.TempDir()+"/state.json", Options{
			AuditorPub: auditorPub, SettlementGrace: configuredGrace,
		})
		if err != nil {
			t.Fatal(err)
		}
		store.now = func() time.Time { return fixedNow }

		nodeKey, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		node := hex.EncodeToString(nodeKey.Pub)
		reg := RegisterRequest{Node: node, Endpoint: "127.0.0.1:1", Region: "r", Price: 2, Stake: 500}
		SignRegister(&reg, nodeKey.Priv)
		if _, err := store.Register(reg); err != nil {
			t.Fatalf("register node: %v", err)
		}

		clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		receiptKey, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		linkID := linkmeter.LinkID("session-grace", 0)
		g := usage.Grant{
			Version: usage.GrantSchemaVersion, GrantVersion: 1,
			Session: "session-grace", Client: "client-1", BudgetSubject: "budget",
			Node: node, Link: linkID, Direction: usage.DirectionForward, Epoch: 1,
			MaxBytes: 100, MaxPackets: 10, Price: 2,
			Expiry: expiry, Nonce: "nonce",
			ReceiptPub: receiptKey.Pub, Pub: clientPub,
		}
		usage.SignGrant(&g, clientPriv)
		if _, err := store.RegisterGrant(GrantRequest{Grant: g}); err != nil {
			t.Fatalf("register grant: %v", err)
		}
		grantHash, err := usage.GrantHash(g)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		report := &nodesettle.Report{
			Version: nodesettle.Version,
			Session: "session-grace", Client: "client-1", Node: node, Epoch: 1,
			Direction: nodesettle.DirectionForward, Role: nodesettle.RoleSender,
			VerifiedBytes: 100, VerifiedPackets: 10,
			LinkIDs:       []string{linkID},
			ReceiptHashes: []string{strings.Repeat("e", 64)},
			Links: []nodesettle.Link{{
				LinkID: linkID, Sender: node, Receiver: hex.EncodeToString(peer.Pub),
				AcceptedBytes: 100, AcceptedFrames: 10,
				ReceiptHashes: []string{strings.Repeat("e", 64)},
			}},
			CoverageBPS: 10000,
			GrantHash:   grantHash,
			ClaimHash:   strings.Repeat("b", 64),
			CreatedAt:   fixedNow.Format(time.RFC3339Nano),
		}
		if err := report.Sign(auditorPriv); err != nil {
			t.Fatalf("sign report: %v", err)
		}
		reportHash, err := report.Hash()
		if err != nil {
			t.Fatal(err)
		}
		req := SettleRequest{
			Session: "session-grace", Client: "client-1", Node: node, Epoch: 1,
			Direction: DirectionForward,
			Bytes:     100, Packets: 10, Amount: 200,
			GrantHash: grantHash, ClaimHash: strings.Repeat("b", 64),
			NodeReport: report, AuditHash: reportHash, Permissionless: true,
		}
		return store, req, expiry
	}

	t.Run("expiry accepted", func(t *testing.T) {
		store, req, exp := setup(t, grace)
		store.now = func() time.Time { return time.Unix(exp, 0).UTC() }
		if _, err := store.Settle(req); err != nil {
			t.Fatalf("settle at expiry: %v", err)
		}
	})
	t.Run("expiry plus grace accepted", func(t *testing.T) {
		store, req, _ := setup(t, grace)
		store.now = func() time.Time { return deadline }
		if _, err := store.Settle(req); err != nil {
			t.Fatalf("settle at expiry+grace: %v", err)
		}
	})
	t.Run("expiry plus grace plus 1ns rejected", func(t *testing.T) {
		store, req, _ := setup(t, grace)
		store.now = func() time.Time { return deadline.Add(time.Nanosecond) }
		if _, err := store.Settle(req); !errors.Is(err, ErrGrantExpired) {
			t.Fatalf("err=%v, want ErrGrantExpired", err)
		}
	})
	t.Run("zero grace rejects after expiry", func(t *testing.T) {
		store, req, exp := setup(t, 0)
		store.now = func() time.Time { return time.Unix(exp, 0).UTC().Add(time.Nanosecond) }
		if _, err := store.Settle(req); !errors.Is(err, ErrGrantExpired) {
			t.Fatalf("err=%v, want ErrGrantExpired", err)
		}
	})

	// Grace is settlement-only: registering a grant that is already past its
	// data-plane Expiry is rejected even when a long settlement grace is set.
	t.Run("grace does not extend registration", func(t *testing.T) {
		auditorPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		store, err := OpenWithOptions(t.TempDir()+"/state.json", Options{
			AuditorPub: auditorPub, SettlementGrace: grace,
		})
		if err != nil {
			t.Fatal(err)
		}
		store.now = func() time.Time { return fixedNow }
		nodeKey, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		node := hex.EncodeToString(nodeKey.Pub)
		reg := RegisterRequest{Node: node, Endpoint: "127.0.0.1:1", Region: "r", Price: 2, Stake: 500}
		SignRegister(&reg, nodeKey.Priv)
		if _, err := store.Register(reg); err != nil {
			t.Fatal(err)
		}
		clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		receiptKey, err := linkmeter.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		expired := usage.Grant{
			Version: usage.GrantSchemaVersion, GrantVersion: 1,
			Session: "session-expired-register", Client: "client-1", BudgetSubject: "budget",
			Node: node, Link: linkmeter.LinkID("session-expired-register", 0),
			Direction: usage.DirectionForward, Epoch: 1,
			MaxBytes: 100, MaxPackets: 10, Price: 2,
			Expiry: fixedNow.Add(-time.Second).Unix(), Nonce: "nonce",
			ReceiptPub: receiptKey.Pub, Pub: clientPub,
		}
		usage.SignGrant(&expired, clientPriv)
		if _, err := store.RegisterGrant(GrantRequest{Grant: expired}); !errors.Is(err, ErrGrantExpired) {
			t.Fatalf("register expired grant in grace err=%v, want ErrGrantExpired", err)
		}
	})
}
