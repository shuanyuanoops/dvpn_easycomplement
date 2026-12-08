package torpath

import (
	"bytes"
	crand "crypto/rand"
	"crypto/sha256"
	"errors"
	mrand "math/rand/v2"
)

// SeedShare is one assignment server's contribution to the pairing seed. A
// single share is useless; the board can only derive the seed by combining all
// three shares. This models "no single AS knows the final pairing".
type SeedShare struct {
	ID     int
	Share  [32]byte
	Commit [32]byte
}

func NewSeedShare(id int) (SeedShare, error) {
	var s SeedShare
	s.ID = id
	if _, err := crand.Read(s.Share[:]); err != nil {
		return s, err
	}
	s.Commit = sha256.Sum256(s.Share[:])
	return s, nil
}

// CombineSeed XORs the three shares. All three are required; any one or two
// shares cannot reconstruct the seed.
func CombineSeed(shares []SeedShare) ([32]byte, error) {
	if len(shares) != 3 {
		return [32]byte{}, errors.New("torpath: need exactly three seed shares")
	}
	ids := map[int]bool{}
	var out [32]byte
	for _, s := range shares {
		if ids[s.ID] {
			return [32]byte{}, errors.New("torpath: duplicate seed share")
		}
		ids[s.ID] = true
		for i := range out {
			out[i] ^= s.Share[i]
		}
	}
	return out, nil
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
			if bytes.Equal(e, m) || bytes.Equal(e, x) || bytes.Equal(m, x) {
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
