package blindvoucher

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

type stubRecoverer struct {
	found map[string]struct {
		grantHash string
		grantJSON []byte
	}
}

func (s *stubRecoverer) RecoverGrantRaw(_ context.Context, v *BlindVoucher, _ *RedeemAuthorization) (string, []byte, bool, error) {
	if s == nil || v == nil {
		return "", nil, false, nil
	}
	rec, ok := s.found[v.Nullifier]
	if !ok {
		return "", nil, false, nil
	}
	return rec.grantHash, rec.grantJSON, true, nil
}

func TestWalletJournalPersistRollbackAndConfirmedSync(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ks, err := GenerateIssuerKeySet(10_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ks.ParseRSAPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	blinded, bst, err := PrepareAndBlind(&ks.Public)
	if err != nil {
		t.Fatal(err)
	}
	bsig, err := BlindSign(priv, blinded)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Finalize(&ks.Public, bst, bsig, now)
	if err != nil {
		t.Fatal(err)
	}
	nPub, _, _ := ed25519.GenerateKey(rand.Reader)
	pPub, _, _ := ed25519.GenerateKey(rand.Reader)
	auth, err := SignRedeemAuthorization(v, bst.RedeemPriv, 1, "FORWARD", nPub, pPub, 1000, 1, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	jPath := filepath.Join(dir, "journal.json")
	wPath := filepath.Join(dir, "wallet.json")
	wallet := &Wallet{
		Entries: []*WalletEntry{{
			Voucher:    v,
			RedeemPriv: append([]byte(nil), bst.RedeemPriv...),
		}},
	}
	if err := SaveWalletJSON(wPath, wallet); err != nil {
		t.Fatal(err)
	}

	j, err := OpenRedemptionJournal(jPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Failing RecordPending rolls back in-memory journal cleanly.
	diskErr := errors.New("simulated disk full")
	restore := SetPersistHook(func(path string) error {
		if path == jPath {
			return diskErr
		}
		return nil
	})
	if err := j.RecordPending(1, "FORWARD", false, v, auth, bst.RedeemPriv); !errors.Is(err, diskErr) {
		restore()
		t.Fatalf("RecordPending expected diskErr, got %v", err)
	}
	restore()
	if len(j.PendingEntries()) != 0 {
		t.Fatalf("failed RecordPending left in-memory entry behind")
	}

	// 2. Successful RecordPending -> failing RecordConfirmed rolls back to PENDING!
	if err := j.RecordPending(1, "FORWARD", false, v, auth, bst.RedeemPriv); err != nil {
		t.Fatal(err)
	}
	restore = SetPersistHook(func(path string) error {
		if path == jPath {
			return diskErr
		}
		return nil
	})
	if err := j.RecordConfirmed(v.Nullifier, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", []byte(`{"ok":true}`)); !errors.Is(err, diskErr) {
		restore()
		t.Fatalf("RecordConfirmed expected diskErr, got %v", err)
	}
	restore()
	if len(j.PendingEntries()) != 1 || len(j.ConfirmedEntries()) != 0 {
		t.Fatalf("failed RecordConfirmed did not roll back to PENDING: pending=%d confirmed=%d",
			len(j.PendingEntries()), len(j.ConfirmedEntries()))
	}

	// 3. RecordConfirmed succeeds on disk, while wallet.json on disk stays stale
	//    (Pending=false, Spent=false) -> ReconcilePending MUST sync CONFIRMED -> Wallet!
	const gh = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := j.RecordConfirmed(v.Nullifier, gh, []byte(`{"grant_hash":"`+gh+`"}`)); err != nil {
		t.Fatal(err)
	}
	reopenedJ, err := OpenRedemptionJournal(jPath)
	if err != nil {
		t.Fatal(err)
	}
	staleWallet, err := LoadWalletJSON(wPath)
	if err != nil {
		t.Fatal(err)
	}
	if staleWallet.Entries[0].Spent || staleWallet.Entries[0].Pending {
		t.Fatalf("expected stale wallet before sync, got %+v", staleWallet.Entries[0])
	}
	sum, err := reopenedJ.ReconcilePending(context.Background(), &stubRecoverer{}, staleWallet, wPath)
	if err != nil {
		t.Fatalf("ReconcilePending sync failed: %v", err)
	}
	if sum.SyncedConfirmed != 1 {
		t.Fatalf("expected SyncedConfirmed=1, got %+v", sum)
	}
	reloadedW, err := LoadWalletJSON(wPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloadedW.Entries[0].Spent || reloadedW.Entries[0].Pending {
		t.Fatalf("CONFIRMED -> Wallet sync failed: spent=%v pending=%v",
			reloadedW.Entries[0].Spent, reloadedW.Entries[0].Pending)
	}
}
