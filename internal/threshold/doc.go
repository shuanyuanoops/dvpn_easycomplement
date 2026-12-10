// Package threshold implements the cryptographic core of Scheme C:
// a real Pedersen distributed key generation, 2-of-3 threshold decryption,
// hybrid ElGamal/AES-GCM encryption of a 32-byte participant public key, and
// Neff verifiable re-encryption shuffles for encrypted submissions.
//
// # DKG
//
// RunDKG runs go.dedis.ch/kyber/v4/share/dkg/pedersen over the
// edwards25519 suite with authenticated deals (Schnorr signatures), threshold
// t, and n participants. Every participant ends up with a *dkg.DistKeyShare
// and the same public threshold key Y = commits[0]. No dealer ever holds the
// whole secret; any t secret shares reconstruct it (Lagrange over the Feldman
// commitment polynomial), any t-1 do not.
//
// # Hybrid threshold ElGamal (KEM/DEM)
//
// Encrypt is hashed ElGamal followed by AES-256-GCM:
//
//	r     <- Z_q
//	C1     = r*G
//	shared = r*Y
//	key    = HKDF-SHA256(shared, "dvpn-sim/threshold/hybrid-elgamal/v1")
//	ct     = AES-256-GCM(key, nonce, participantPub, aad = C1)
//
// Only C1, the nonce and the AEAD ciphertext are stored. The shared point r*Y
// is never published: a single AS holding s_i can compute s_i*C1, but only a
// quorum of t ASes can Lagrange-combine the partial points into r*Y and derive
// the AES key. The 32-byte participant public key is the plaintext.
//
// # Shuffleable ElGamal submissions
//
// Neff's PairShuffle works on ElGamal pairs (C1, C2) with C2 = M + r*Y. The
// AES-GCM ciphertext above is not an element of that algebra: its key depends
// on r*Y, so any re-randomization of C1/C2 changes the key, and the AEAD
// payload cannot be re-encrypted inside a Neff proof. For the encrypted
// submissions we therefore use the representation from docs/SCHEME_C.md:
// a 32-byte participant key is split into two 16-byte chunks, each chunk is
// embedded in a curve point M_j, and one submission is a sequence of two
// ElGamal pairs:
//
//	C1_j = r_j*G
//	C2_j = M_j + r_j*Y
//
// ShuffleSubmissions runs kyber's SequencesShuffle over the two rows and
// VerifyShuffle checks the resulting Neff proof. SequencesShuffle uses one
// permutation for all rows, so the two chunk pairs of a submission cannot be
// split. After threshold decryption M_j = C2_j - s*C1_j and M_j.Data()
// recovers the chunk.
//
// # What the Neff proof proves (and what it does not)
//
// The proof proves that the output sequences are the input sequences, in the
// same secret order, re-randomized with fresh ElGamal blinding factors: the
// verifier learns neither the permutation nor which input ciphertext maps to
// which output, and the multiset of encrypted chunk points is preserved. It
// does not prove anything about out-of-band data attached to a submission
// (such as an AES-GCM blob): that data is not covered by the algebraic proof.
// The hybrid KEM/DEM path and the shuffleable pair path are therefore kept as
// two explicit representations; do not claim that the payload of Encrypt has
// been shuffled. Binding an AEAD payload to a shuffled ElGamal pair requires
// either keying the AEAD to the recovered ElGamal message point M (a different
// KEM) or a zero-knowledge proof of correct AES re-encryption, neither of which
// is provided by kyber's shuffle package.
// # Split setup artifacts
//
// RunDKG is still an in-process DKG: the setup process briefly holds every AS
// share. It immediately splits the result into a public-only DKG document
// (SavePublic: threshold, Feldman commitments, public key, public node keys) and
// one file per AS (SaveShare: that AS's index, scalar and the canonical
// dkg_hash of the public DKG). LoadPublicDKG rejects any document containing a
// private field; matrixlab publish uses only that loader; cmd/asnode loads the
// public DKG from -dkg plus exactly one share file and refuses to start unless
// the share's dkg_hash, index, commitments and scalar match that DKG. A
// production deployment would replace RunDKG with a network DKG so no process
// ever assembles all shares.
//
// # AS partial decryptions and DLEQ
//
// cmd/asnode attaches one Chaum-Pedersen DLEQ proof per chunk to every
// SubmissionShare. For AS index i, chunk ciphertext C1 and partial P_i = s_i*C1,
// the proof shows log_G(V_i) = log_{C1}(P_i), where V_i is the AS's Feldman
// public share PublicShare(commits, i). The challenge is domain-separated and
// bound to the AS index, chunk number and the whole submission. Both
// matrixlab publish and cmd/verifier verify every proof before combining; a
// forged partial is rejected even if its points would make the Lagrange
// combination equal an attacker-chosen plaintext. The DKG must be exactly
// 2-of-3 (threshold 2, three unique nodes), and a batch must contain exactly two
// distinct partial indices that are DKG nodes.
package threshold
