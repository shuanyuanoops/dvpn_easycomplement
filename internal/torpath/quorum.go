package torpath

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	mrand "math/rand/v2"
)

// SeedShare is one assignment server's Shamir share of the pairing seed.
// T-of-N shares reconstruct it; fewer reveal nothing about the seed.
type SeedShare struct {
	ID     int
	T      int
	X      byte
	Y      [32]byte
	Commit [32]byte
}

func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func gfPow(a byte, n int) byte {
	out := byte(1)
	for n > 0 {
		if n&1 != 0 {
			out = gfMul(out, a)
		}
		a = gfMul(a, a)
		n >>= 1
	}
	return out
}

func gfInv(a byte) byte {
	if a == 0 {
		return 0
	}
	return gfPow(a, 254)
}

// NewSeedShares creates n Shamir shares with threshold t.
func NewSeedShares(n, t int) ([]SeedShare, error) {
	if n < t || t < 1 || n > 255 {
		return nil, errors.New("torpath: bad share parameters")
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	shares := make([]SeedShare, n)
	for i := range shares {
		shares[i] = SeedShare{ID: i, T: t, X: byte(i + 1)}
	}
	for j := 0; j < len(seed); j++ {
		coeff := make([]byte, t)
		coeff[0] = seed[j]
		// The first coefficient is the secret; the rest are random.
		if _, err := rand.Read(coeff[1:]); err != nil {
			return nil, err
		}
		for i := range shares {
			x := shares[i].X
			y := byte(0)
			for k := len(coeff) - 1; k >= 0; k-- {
				y = gfMul(y, x) ^ coeff[k]
			}
			shares[i].Y[j] = y
		}
	}
	for i := range shares {
		shares[i].Commit = sha256.Sum256(shares[i].Y[:])
	}
	return shares, nil
}

// CombineSeed reconstructs the pairing seed from at least T shares.
func CombineSeed(shares []SeedShare) ([32]byte, error) {
	if len(shares) == 0 {
		return [32]byte{}, errors.New("torpath: no seed shares")
	}
	t := shares[0].T
	if t < 1 || len(shares) < t {
		return [32]byte{}, errors.New("torpath: not enough shares")
	}
	for i := range shares {
		if shares[i].T != t {
			return [32]byte{}, errors.New("torpath: threshold mismatch")
		}
		if shares[i].Commit != sha256.Sum256(shares[i].Y[:]) {
			return [32]byte{}, errors.New("torpath: share commit mismatch")
		}
		for j := i + 1; j < len(shares); j++ {
			if shares[i].X == shares[j].X {
				return [32]byte{}, errors.New("torpath: duplicate x")
			}
		}
	}
	var out [32]byte
	for j := 0; j < 32; j++ {
		var acc byte
		for i, si := range shares {
			num, den := byte(1), byte(1)
			for k, sk := range shares {
				if i == k {
					continue
				}
				num = gfMul(num, sk.X)
				den = gfMul(den, sk.X^si.X)
			}
			acc ^= gfMul(si.Y[j], gfMul(num, gfInv(den)))
		}
		out[j] = acc
	}
	return out, nil
}

// Submission is one anonymous temporary public key submission. It contains no
// relay ID, address, AS, or client identity.
type Submission struct {
	Role int // 0 entry, 1 middle, 2 exit, 3 client
	Pub  []byte
}

// PublishSubmissions groups anonymous submissions by role and publishes a
// blind matrix. The AS quorum never sees who submitted a key.
func PublishSubmissions(nodes []ASNode, subs []Submission) (*BlindNetwork, error) {
	var clients, entries, middles, exits [][]byte
	for _, s := range subs {
		if len(s.Pub) != 32 {
			return nil, errors.New("torpath: submission pub must be 32 bytes")
		}
		switch s.Role {
		case 0:
			entries = append(entries, s.Pub)
		case 1:
			middles = append(middles, s.Pub)
		case 2:
			exits = append(exits, s.Pub)
		case 3:
			clients = append(clients, s.Pub)
		default:
			return nil, errors.New("torpath: bad submission role")
		}
	}
	return PublishMatrix(nodes, clients, entries, middles, exits)
}

// BuildBlindSeeded pairs temporary public keys using a deterministic seed. The
// seed is produced by CombineSeed; no single AS knows it.
func BuildBlindSeeded(clientPubs, entryPubs, middlePubs, exitPubs [][]byte, seed [32]byte) (*BlindNetwork, error) {
	if len(clientPubs) == 0 || len(entryPubs) == 0 || len(middlePubs) == 0 || len(exitPubs) == 0 {
		return nil, errors.New("torpath: empty blind submission pool")
	}
	rng := mrand.New(mrand.NewPCG(
		uint64(seed[0])<<56|uint64(seed[1])<<48|uint64(seed[2])<<40|uint64(seed[3])<<32|
			uint64(seed[4])<<24|uint64(seed[5])<<16|uint64(seed[6])<<8|uint64(seed[7]),
		uint64(seed[8])<<56|uint64(seed[9])<<48|uint64(seed[10])<<40|uint64(seed[11])<<32|
			uint64(seed[12])<<24|uint64(seed[13])<<16|uint64(seed[14])<<8|uint64(seed[15]),
	))
	n := &BlindNetwork{rowsByClient: map[string]int{}}
	for i, cp := range clientPubs {
		if len(cp) != 32 {
			return nil, errors.New("torpath: client pub must be 32 bytes")
		}
		var e, m, x []byte
		for attempt := 0; attempt < 100; attempt++ {
			e = entryPubs[rng.IntN(len(entryPubs))]
			m = middlePubs[rng.IntN(len(middlePubs))]
			x = exitPubs[rng.IntN(len(exitPubs))]
			if len(e) != 32 || len(m) != 32 || len(x) != 32 {
				return nil, errors.New("torpath: relay pub must be 32 bytes")
			}
			if string(e) == string(m) || string(e) == string(x) || string(m) == string(x) {
				continue
			}
			break
		}
		row := Row{ID: i, ClientPub: cp, EntryPub: e, MiddlePub: m, ExitPub: x}
		n.Rows = append(n.Rows, row)
		n.rowsByClient[string(cp)] = i
	}
	for pass := 0; pass < 3; pass++ {
		rng.Shuffle(len(n.Rows), func(i, j int) { n.Rows[i], n.Rows[j] = n.Rows[j], n.Rows[i] })
	}
	return n, nil
}

// ASNode is one assignment server. It holds one seed share; it never holds the
// full seed or the identity behind a temporary public key.
type ASNode struct {
	ID    int
	Share SeedShare
}

func NewASNodes(n, t int) ([]ASNode, error) {
	shares, err := NewSeedShares(n, t)
	if err != nil {
		return nil, err
	}
	nodes := make([]ASNode, n)
	for i := range nodes {
		nodes[i] = ASNode{ID: i, Share: shares[i]}
	}
	return nodes, nil
}

// PublishMatrix is executed by the AS quorum, not by a central board. It
// combines T shares to derive the seed, then pairs temporary public keys and
// publishes only the resulting rows.
func PublishMatrix(nodes []ASNode, clientPubs, entryPubs, middlePubs, exitPubs [][]byte) (*BlindNetwork, error) {
	if len(nodes) == 0 {
		return nil, errors.New("torpath: no AS nodes")
	}
	t := nodes[0].Share.T
	if len(nodes) < t {
		return nil, errors.New("torpath: not enough AS nodes")
	}
	shares := make([]SeedShare, 0, t)
	for _, n := range nodes[:t] {
		shares = append(shares, n.Share)
	}
	seed, err := CombineSeed(shares)
	if err != nil {
		return nil, err
	}
	return BuildBlindSeeded(clientPubs, entryPubs, middlePubs, exitPubs, seed)
}
