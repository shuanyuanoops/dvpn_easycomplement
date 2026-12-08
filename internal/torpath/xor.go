package torpath

import (
	"crypto/rand"
	"errors"
)

// XORShare is a 3-of-3 seed share. Every share is required; a single share or
// any two shares reveal nothing about the final seed.
type XORShare struct {
	ID    int      `json:"id"`
	Value [32]byte `json:"value"`
}

func NewXORShare(id int) (XORShare, error) {
	var s XORShare
	s.ID = id
	_, err := rand.Read(s.Value[:])
	return s, err
}

func CombineXOR(shares []XORShare) ([32]byte, error) {
	if len(shares) != 3 {
		return [32]byte{}, errors.New("torpath: need exactly three XOR shares")
	}
	ids := map[int]bool{}
	var out [32]byte
	for _, s := range shares {
		if ids[s.ID] {
			return [32]byte{}, errors.New("torpath: duplicate XOR share")
		}
		ids[s.ID] = true
		for i := range out {
			out[i] ^= s.Value[i]
		}
	}
	return out, nil
}
