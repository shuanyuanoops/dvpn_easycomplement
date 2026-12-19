package blindvoucher

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRFC9474VariantOpenSSLAndIndependentPythonInterop proves that this package's
// blind signature scheme matches RFC 9474 §5.2 (RSABSSA-SHA384-PSS-Deterministic:
// Hash=SHA-384, MGF1-SHA384, sLen=48, Prepare(m)=m) via:
//  1. Independent OpenSSL CLI verification of Go blind-signed vouchers AND
//     Go verification of OpenSSL-signed RSA-PSS-SHA384 (sLen=48) signatures,
//     plus rejection of sLen=0 and SHA-256 signatures.
//  2. Independent Python 3 RFC 9474 §5.2 implementation cross-testing BOTH
//     directions (Python blinds -> Go BlindSign -> Python finalizes; and
//     Go blinds -> Python signs -> Go finalizes) + byte-exact deterministic KAT.
//  3. Negative RFC 9474 input checks (x=0, x>=N, gcd(x,N)!=1, bad lengths).
func TestRFC9474VariantOpenSSLAndIndependentPythonInterop(t *testing.T) {
	if RFC9474Variant != "RSABSSA-SHA384-PSS-Deterministic" {
		t.Fatalf("unexpected RFC9474Variant=%q", RFC9474Variant)
	}
	now := time.Now().UTC().Truncate(time.Second)
	ks, err := GenerateIssuerKeySet(50_000, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("GenerateIssuerKeySet: %v", err)
	}
	priv, err := ks.ParseRSAPrivateKey()
	if err != nil {
		t.Fatalf("ParseRSAPrivateKey: %v", err)
	}
	pub := &priv.PublicKey

	// --- 1. Negative RFC 9474 §4.3.2 BlindSign input validation ---
	t.Run("NegativeInputs", func(t *testing.T) {
		zero := make([]byte, RSAByteSize)
		if _, err := BlindSign(priv, zero); !errors.Is(err, ErrInvalidBlindInput) {
			t.Fatalf("BlindSign(0) = %v, want ErrInvalidBlindInput", err)
		}
		nBytes := make([]byte, RSAByteSize)
		pub.N.FillBytes(nBytes)
		if _, err := BlindSign(priv, nBytes); !errors.Is(err, ErrInvalidBlindInput) {
			t.Fatalf("BlindSign(N) = %v, want ErrInvalidBlindInput", err)
		}
		nPlus1 := new(big.Int).Add(pub.N, bigOne)
		if nPlus1.BitLen() <= RSAKeyBits {
			np1Bytes := make([]byte, RSAByteSize)
			nPlus1.FillBytes(np1Bytes)
			if _, err := BlindSign(priv, np1Bytes); !errors.Is(err, ErrInvalidBlindInput) {
				t.Fatalf("BlindSign(N+1) = %v, want ErrInvalidBlindInput", err)
			}
		}
		// Non-coprime input: x = p (prime factor of N, so gcd(x, N) == p != 1).
		pBytes := make([]byte, RSAByteSize)
		priv.Primes[0].FillBytes(pBytes)
		if _, err := BlindSign(priv, pBytes); !errors.Is(err, ErrInvalidBlindInput) {
			t.Fatalf("BlindSign(prime factor p) = %v, want ErrInvalidBlindInput", err)
		}
		if _, err := BlindSign(priv, zero[:RSAByteSize-1]); !errors.Is(err, ErrInvalidBlindInput) {
			t.Fatalf("BlindSign(short) = %v, want ErrInvalidBlindInput", err)
		}
	})

	// --- 2. Independent OpenSSL CLI interoperability ---
	t.Run("OpenSSLInterop", func(t *testing.T) {
		opensslBin, err := exec.LookPath("openssl")
		if err != nil {
			t.Skip("openssl CLI not available")
		}
		dir := t.TempDir()
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ks.Public.PubDER})
		privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: ks.PrivDER})
		pubPath := filepath.Join(dir, "issuer_pub.pem")
		privPath := filepath.Join(dir, "issuer_priv.pem")
		if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
			t.Fatal(err)
		}

		// 2a. Go PrepareAndBlind -> Go BlindSign -> Go Finalize -> OpenSSL Verify!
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
		msg, err := TokenInput(v.Salt, v.RedeemPub)
		if err != nil {
			t.Fatal(err)
		}
		msgPath := filepath.Join(dir, "msg.bin")
		sigPath := filepath.Join(dir, "go_blind.sig")
		if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sigPath, v.Signature, 0o600); err != nil {
			t.Fatal(err)
		}

		out, err := exec.Command(opensslBin, "dgst", "-sha384",
			"-sigopt", "rsa_padding_mode:pss",
			"-sigopt", "rsa_pss_saltlen:48",
			"-sigopt", "rsa_mgf1_md:sha384",
			"-verify", pubPath,
			"-signature", sigPath,
			msgPath).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Verified OK") {
			t.Fatalf("OpenSSL failed to verify Go RFC 9474 blind signature: err=%v out=%s", err, string(out))
		}

		// Negative: OpenSSL with sLen=0 MUST reject a 48-byte-salt signature.
		if err := exec.Command(opensslBin, "dgst", "-sha384",
			"-sigopt", "rsa_padding_mode:pss",
			"-sigopt", "rsa_pss_saltlen:0",
			"-sigopt", "rsa_mgf1_md:sha384",
			"-verify", pubPath,
			"-signature", sigPath,
			msgPath).Run(); err == nil {
			t.Fatal("OpenSSL unexpectedly accepted sLen=48 signature with sLen=0 check")
		}

		// Negative: 1-bit flipped signature MUST fail OpenSSL verification.
		badSig := append([]byte(nil), v.Signature...)
		badSig[len(badSig)-1] ^= 0x01
		badSigPath := filepath.Join(dir, "bad.sig")
		_ = os.WriteFile(badSigPath, badSig, 0o600)
		if err := exec.Command(opensslBin, "dgst", "-sha384",
			"-sigopt", "rsa_padding_mode:pss",
			"-sigopt", "rsa_pss_saltlen:48",
			"-sigopt", "rsa_mgf1_md:sha384",
			"-verify", pubPath,
			"-signature", badSigPath,
			msgPath).Run(); err == nil {
			t.Fatal("OpenSSL accepted 1-bit tampered blind signature")
		}

		// 2b. Reverse direction: OpenSSL signs with SHA-384 + PSS + sLen=48 -> Go BlindVoucher.Verify()!
		osslSigPath := filepath.Join(dir, "ossl_s48.sig")
		if out, err := exec.Command(opensslBin, "dgst", "-sha384",
			"-sigopt", "rsa_padding_mode:pss",
			"-sigopt", "rsa_pss_saltlen:48",
			"-sigopt", "rsa_mgf1_md:sha384",
			"-sign", privPath,
			"-out", osslSigPath,
			msgPath).CombinedOutput(); err != nil {
			t.Fatalf("OpenSSL sign sLen=48 failed: %v (%s)", err, string(out))
		}
		osslSig, err := os.ReadFile(osslSigPath)
		if err != nil {
			t.Fatal(err)
		}
		vFromOSSL := v.Clone()
		vFromOSSL.Signature = osslSig
		if err := vFromOSSL.Verify(&ks.Public, now); err != nil {
			t.Fatalf("Go BlindVoucher.Verify rejected OpenSSL RFC 9474 PSS(sha384,sLen=48) signature: %v", err)
		}

		// 2c. OpenSSL signs with sLen=0 -> Go MUST REJECT (strictly enforces sLen=48 per RFC 9474 §5.2!).
		osslS0Path := filepath.Join(dir, "ossl_s0.sig")
		if out, err := exec.Command(opensslBin, "dgst", "-sha384",
			"-sigopt", "rsa_padding_mode:pss",
			"-sigopt", "rsa_pss_saltlen:0",
			"-sigopt", "rsa_mgf1_md:sha384",
			"-sign", privPath,
			"-out", osslS0Path,
			msgPath).CombinedOutput(); err != nil {
			t.Fatalf("OpenSSL sign sLen=0 failed: %v (%s)", err, string(out))
		}
		osslS0, err := os.ReadFile(osslS0Path)
		if err != nil {
			t.Fatal(err)
		}
		vWrongSalt := v.Clone()
		vWrongSalt.Signature = osslS0
		if err := vWrongSalt.Verify(&ks.Public, now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Go BlindVoucher.Verify accepted sLen=0 signature: got %v, want ErrInvalidSignature", err)
		}
	})

	// --- 3. Independent Python 3 RFC 9474 §5.2 Cross-Implementation & Byte-Exact KAT ---
	t.Run("IndependentPythonRFC9474CrossInteropAndKAT", func(t *testing.T) {
		pyBin, err := exec.LookPath("python3")
		if err != nil {
			t.Skip("python3 not available")
		}
		// Generate fixed deterministic parameters for byte-exact KAT:
		// 48-byte message, 48-byte PSS salt, and random r coprime to N.
		msg := make([]byte, 48)
		pssSalt := make([]byte, pssSaltLen)
		for i := range msg {
			msg[i] = byte(0x30 + i)
		}
		for i := range pssSalt {
			pssSalt[i] = byte(0xa0 + i)
		}
		var r *big.Int
		for {
			r, err = rand.Int(rand.Reader, pub.N)
			if err != nil {
				t.Fatal(err)
			}
			if r.Sign() > 0 && new(big.Int).ModInverse(r, pub.N) != nil {
				break
			}
		}

		// Run Go deterministic blind + BlindSign + unblind.
		goBlinded, rInv, err := blindRawWithParams(pub, msg, pssSalt, r)
		if err != nil {
			t.Fatalf("blindRawWithParams: %v", err)
		}
		goBlindSig, err := BlindSign(priv, goBlinded)
		if err != nil {
			t.Fatalf("BlindSign: %v", err)
		}
		z := new(big.Int).SetBytes(goBlindSig)
		goFinal := new(big.Int).Mod(new(big.Int).Mul(z, rInv), pub.N)
		goFinalBytes := make([]byte, RSAByteSize)
		goFinal.FillBytes(goFinalBytes)

		// Run independent Python 3 RFC 9474 §5.2 implementation on the exact same inputs!
		pyScript := `
import hashlib, json, math, sys

data = json.load(sys.stdin)
n = int(data["n_hex"], 16)
e = int(data["e"])
d = int(data["d_hex"], 16)
msg = bytes.fromhex(data["msg_hex"])
salt = bytes.fromhex(data["pss_salt_hex"])
r = int(data["r_hex"], 16)

k = (n.bit_length() + 7) // 8
em_bits = n.bit_length() - 1
em_len = (em_bits + 7) // 8
h_len = 48
s_len = 48

def mgf1_sha384(seed: bytes, mask_len: int) -> bytes:
    out = bytearray()
    c = 0
    while len(out) < mask_len:
        out.extend(hashlib.sha384(seed + c.to_bytes(4, "big")).digest())
        c += 1
    return bytes(out[:mask_len])

def emsa_pss_encode(m: bytes, s: bytes) -> bytes:
    m_hash = hashlib.sha384(m).digest()
    H = hashlib.sha384(b"\x00" * 8 + m_hash + s).digest()
    db_len = em_len - h_len - 1
    ps = b"\x00" * (db_len - s_len - 1)
    db = ps + b"\x01" + s
    db_mask = mgf1_sha384(H, db_len)
    masked_db = bytearray(a ^ b for a, b in zip(db, db_mask))
    unused = 8 * em_len - em_bits
    if unused > 0:
        masked_db[0] &= (0xFF >> unused)
    return bytes(masked_db) + H + b"\xbc"

em = emsa_pss_encode(msg, salt)
m_int = int.from_bytes(em, "big")
assert math.gcd(m_int, n) == 1
blinded_int = (m_int * pow(r, e, n)) % n
blinded_bytes = blinded_int.to_bytes(k, "big")
blind_sig_int = pow(blinded_int, d, n)
blind_sig_bytes = blind_sig_int.to_bytes(k, "big")
r_inv = pow(r, -1, n)
final_int = (blind_sig_int * r_inv) % n
final_bytes = final_int.to_bytes(k, "big")

# Also generate a second independent blinded msg with fresh Python salt/r to test Python->Go BlindSign->Python Finalize!
salt2 = hashlib.sha384(b"py-independent-salt").digest()
r2 = (r * 3 + 7) % n
while math.gcd(r2, n) != 1:
    r2 = (r2 + 1) % n
em2 = emsa_pss_encode(msg, salt2)
m2_int = int.from_bytes(em2, "big")
blinded2 = ((m2_int * pow(r2, e, n)) % n).to_bytes(k, "big")

json.dump({
    "blinded_hex": blinded_bytes.hex(),
    "blind_sig_hex": blind_sig_bytes.hex(),
    "final_hex": final_bytes.hex(),
    "blinded2_hex": blinded2.hex(),
    "r2_inv_hex": format(pow(r2, -1, n), "x"),
}, sys.stdout)
`
		inJSON, err := json.Marshal(map[string]any{
			"n_hex":        pub.N.Text(16),
			"e":            pub.E,
			"d_hex":        priv.D.Text(16),
			"msg_hex":      hex.EncodeToString(msg),
			"pss_salt_hex": hex.EncodeToString(pssSalt),
			"r_hex":        r.Text(16),
		})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(pyBin, "-c", pyScript)
		cmd.Stdin = bytes.NewReader(inJSON)
		outBytes, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python3 RFC 9474 reference failed: %v\n%s", err, string(outBytes))
		}
		var pyOut struct {
			BlindedHex  string `json:"blinded_hex"`
			BlindSigHex string `json:"blind_sig_hex"`
			FinalHex    string `json:"final_hex"`
			Blinded2Hex string `json:"blinded2_hex"`
			R2InvHex    string `json:"r2_inv_hex"`
		}
		if err := json.Unmarshal(outBytes, &pyOut); err != nil {
			t.Fatalf("decode python output: %v (%s)", err, string(outBytes))
		}

		// Byte-exact KAT comparisons across Go and independent Python RFC 9474 §5.2 implementation!
		if got, want := hex.EncodeToString(goBlinded), pyOut.BlindedHex; got != want {
			t.Fatalf("KAT mismatch on Blind():\n  Go:     %s\n  Python: %s", got, want)
		}
		if got, want := hex.EncodeToString(goBlindSig), pyOut.BlindSigHex; got != want {
			t.Fatalf("KAT mismatch on BlindSign():\n  Go:     %s\n  Python: %s", got, want)
		}
		if got, want := hex.EncodeToString(goFinalBytes), pyOut.FinalHex; got != want {
			t.Fatalf("KAT mismatch on Finalize():\n  Go:     %s\n  Python: %s", got, want)
		}

		// Cross-direction: Python blinds (blinded2) -> Go BlindSign -> unblind with r2_inv -> verify with Go AND OpenSSL!
		pyBlinded2, err := hex.DecodeString(pyOut.Blinded2Hex)
		if err != nil {
			t.Fatal(err)
		}
		goSigForPy, err := BlindSign(priv, pyBlinded2)
		if err != nil {
			t.Fatalf("Go BlindSign on Python blinded message failed: %v", err)
		}
		r2Inv, ok := new(big.Int).SetString(pyOut.R2InvHex, 16)
		if !ok {
			t.Fatal("bad r2_inv_hex")
		}
		final2 := new(big.Int).Mod(new(big.Int).Mul(new(big.Int).SetBytes(goSigForPy), r2Inv), pub.N)
		final2Bytes := make([]byte, RSAByteSize)
		final2.FillBytes(final2Bytes)

		// Verify using Go's BlindVoucher.Verify (constructing voucher from msg = salt(16)||redeemPub(32)).
		null2, err := ComputeNullifier(ks.Public.KeyID, msg[:16], msg[16:])
		if err != nil {
			t.Fatal(err)
		}
		vCross := &BlindVoucher{
			KeyID:        ks.Public.KeyID,
			Denomination: ks.Public.Denomination,
			ExpiresAt:    ks.Public.ExpiresAt,
			Salt:         msg[:16],
			RedeemPub:    msg[16:],
			Signature:    final2Bytes,
			Nullifier:    null2,
		}
		if err := vCross.Verify(&ks.Public, now); err != nil {
			t.Fatalf("Go Verify failed on Python-blinded + Go-signed voucher: %v", err)
		}

		// Also verify final2Bytes with OpenSSL if installed!
		if opensslBin, oerr := exec.LookPath("openssl"); oerr == nil {
			dir := t.TempDir()
			pubDER, _ := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: pub.N, E: pub.E})
			pubPath := filepath.Join(dir, "pub.pem")
			msgPath := filepath.Join(dir, "msg.bin")
			sigPath := filepath.Join(dir, "cross.sig")
			_ = os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600)
			_ = os.WriteFile(msgPath, msg, 0o600)
			_ = os.WriteFile(sigPath, final2Bytes, 0o600)
			out, err := exec.Command(opensslBin, "dgst", "-sha384",
				"-sigopt", "rsa_padding_mode:pss",
				"-sigopt", "rsa_pss_saltlen:48",
				"-sigopt", "rsa_mgf1_md:sha384",
				"-verify", pubPath,
				"-signature", sigPath,
				msgPath).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "Verified OK") {
				t.Fatalf("OpenSSL rejected Python-blinded + Go-signed RFC 9474 signature: %v (%s)", err, string(out))
			}
		}
	})
}
