package blindvoucher

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRSABlindVoucherRoundTripUnlinkabilityAndTamperChecks(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ks, err := GenerateIssuerKeySet(100_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("GenerateIssuerKeySet: %v", err)
	}
	priv, err := ks.ParseRSAPrivateKey()
	if err != nil {
		t.Fatalf("ParseRSAPrivateKey: %v", err)
	}

	// Mint two vouchers and verify:
	//  1. BlindSign + Finalize passes Go stdlib rsa.VerifyPSS.
	//  2. Blinded messages are distinct from unblinded tokens/signatures/nullifiers.
	//  3. Nullifiers are unique across vouchers.
	b1, st1, err := PrepareAndBlind(&ks.Public)
	if err != nil {
		t.Fatalf("PrepareAndBlind 1: %v", err)
	}
	bsig1, err := BlindSign(priv, b1)
	if err != nil {
		t.Fatalf("BlindSign 1: %v", err)
	}
	v1, err := Finalize(&ks.Public, st1, bsig1, now)
	if err != nil {
		t.Fatalf("Finalize 1: %v", err)
	}

	b2, st2, err := PrepareAndBlind(&ks.Public)
	if err != nil {
		t.Fatalf("PrepareAndBlind 2: %v", err)
	}
	bsig2, err := BlindSign(priv, b2)
	if err != nil {
		t.Fatalf("BlindSign 2: %v", err)
	}
	v2, err := Finalize(&ks.Public, st2, bsig2, now)
	if err != nil {
		t.Fatalf("Finalize 2: %v", err)
	}

	if v1.Nullifier == v2.Nullifier {
		t.Fatal("distinct blind vouchers produced colliding nullifiers")
	}
	if bytes.Equal(b1, v1.Signature) || bytes.Equal(bsig1, v1.Signature) {
		t.Fatal("unblinded signature unexpectedly equals blinded transcript")
	}
	if bytes.Contains(b1, v1.Salt) || bytes.Contains(b1, v1.RedeemPub) {
		t.Fatal("blinded message leaked plaintext salt or redeem_pub")
	}

	// Tampering with salt, signature, denomination, or key status MUST fail Verify.
	badSalt := v1.Clone()
	badSalt.Salt[0] ^= 0x01
	if err := badSalt.Verify(&ks.Public, now); err == nil {
		t.Fatal("accepted voucher with tampered salt")
	}
	badSig := v1.Clone()
	badSig.Signature[10] ^= 0xff
	if err := badSig.Verify(&ks.Public, now); err == nil {
		t.Fatal("accepted voucher with tampered RSA signature")
	}
	revokedKS := ks.Public.Clone()
	revokedKS.Status = KeyStatusRevoked
	if err := v1.Verify(revokedKS, now); !errors.Is(err, ErrKeySetRevoked) {
		t.Fatalf("expected ErrKeySetRevoked, got %v", err)
	}
	if err := v1.Verify(&ks.Public, now.Add(2*time.Hour)); !errors.Is(err, ErrVoucherExpired) {
		t.Fatalf("expected ErrVoucherExpired, got %v", err)
	}

	// Malformed blinded inputs (zero / >= N) MUST be rejected by BlindSign.
	if _, err := BlindSign(priv, make([]byte, RSAByteSize)); !errors.Is(err, ErrInvalidBlindInput) {
		t.Fatalf("BlindSign accepted zero input: %v", err)
	}
	allFF := bytes.Repeat([]byte{0xff}, RSAByteSize)
	if _, err := BlindSign(priv, allFF); !errors.Is(err, ErrInvalidBlindInput) {
		t.Fatalf("BlindSign accepted >= N input: %v", err)
	}
}

func TestRedeemAuthBearerTheftPreventionAndBinaryOrderRoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ks, err := GenerateIssuerKeySet(50_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ks.ParseRSAPrivateKey()
	b, st, err := PrepareAndBlind(&ks.Public)
	if err != nil {
		t.Fatal(err)
	}
	bsig, err := BlindSign(priv, b)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Finalize(&ks.Public, st, bsig, now)
	if err != nil {
		t.Fatal(err)
	}

	nodePub, _, _ := ed25519.GenerateKey(rand.Reader)
	peerPub, _, _ := ed25519.GenerateKey(rand.Reader)
	evilPub, _, _ := ed25519.GenerateKey(rand.Reader)

	auth, err := SignRedeemAuthorization(v, st.RedeemPriv, 1, "FORWARD", nodePub, peerPub, 10000, 5, now.Add(15*time.Minute))
	if err != nil {
		t.Fatalf("SignRedeemAuthorization: %v", err)
	}
	if err := auth.Verify(v); err != nil {
		t.Fatalf("Verify valid auth: %v", err)
	}

	// Malicious relay attempting to redirect PeerPub to EvilColluder MUST fail!
	stolen := *auth
	stolen.PeerPub = evilPub
	if err := stolen.Verify(v); err == nil {
		t.Fatal("accepted RedeemAuthorization with diverted PeerPub (bearer theft!)")
	}

	// Binary FundedVoucherOrder round-trip (498 bytes, fits in 1200B onion cells).
	order := &FundedVoucherOrder{Voucher: v, Auth: auth}
	raw, err := order.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if len(raw) != OrderBinarySize {
		t.Fatalf("order binary size = %d, want %d", len(raw), OrderBinarySize)
	}
	dec, err := UnmarshalFundedVoucherOrderBinary(raw)
	if err != nil {
		t.Fatalf("UnmarshalFundedVoucherOrderBinary: %v", err)
	}
	if err := dec.Voucher.Verify(&ks.Public, now); err != nil {
		t.Fatalf("decoded voucher failed Verify: %v", err)
	}
	if !bytes.Equal(dec.Auth.NodePub, nodePub) || !bytes.Equal(dec.Auth.PeerPub, peerPub) || dec.Auth.MaxBytes != 10000 || dec.Auth.PricePerByte != 5 {
		t.Fatalf("decoded auth mismatch: %+v", dec.Auth)
	}

	// RefundAuthorization check.
	rf, err := SignRefundAuthorization(v.Nullifier, "alice-refund", st.RedeemPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := rf.Verify(v.Nullifier, st.RedeemPub); err != nil {
		t.Fatalf("Verify refund auth: %v", err)
	}
	wrongPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := rf.Verify(v.Nullifier, wrongPub); err == nil {
		t.Fatal("accepted refund auth with wrong redeemPub")
	}

	// Wallet atomic save/load round-trip.
	wPath := filepath.Join(t.TempDir(), "wallet.json")
	w := &Wallet{Entries: []*WalletEntry{{Voucher: v, RedeemPriv: st.RedeemPriv}}}
	if err := SaveWalletJSON(wPath, w); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadWalletJSON(wPath)
	if err != nil || len(loaded.Entries) != 1 || loaded.Entries[0].Voucher.Nullifier != v.Nullifier {
		t.Fatalf("LoadWalletJSON mismatch: %+v err=%v", loaded, err)
	}
}

func TestParallelBlindSigningConcurrency(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ks, err := GenerateIssuerKeySet(10_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ks.ParseRSAPrivateKey()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, st, err := PrepareAndBlind(&ks.Public)
			if err != nil {
				t.Errorf("PrepareAndBlind: %v", err)
				return
			}
			bsig, err := BlindSign(priv, b)
			if err != nil {
				t.Errorf("BlindSign: %v", err)
				return
			}
			if _, err := Finalize(&ks.Public, st, bsig, now); err != nil {
				t.Errorf("Finalize: %v", err)
			}
		}()
	}
	wg.Wait()
}
