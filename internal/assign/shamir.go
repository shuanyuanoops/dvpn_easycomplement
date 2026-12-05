package assign

import (
	"crypto/rand"
	"errors"
	"fmt"
)

// Share is one Shamir share over GF(256).
type Share struct {
	X byte
	Y []byte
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

// Split splits secret into n shares with threshold t (t <= n).
func Split(secret []byte, t, n int) ([]Share, error) {
	if len(secret) == 0 || t < 1 || n < t || n > 255 {
		return nil, errors.New("assign: bad shamir parameters")
	}
	shares := make([]Share, n)
	for i := range shares {
		shares[i].X = byte(i + 1)
		shares[i].Y = make([]byte, len(secret))
	}
	for j, s := range secret {
		coeff := make([]byte, t)
		coeff[0] = s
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
	return shares, nil
}

// Combine reconstructs the secret from at least t distinct shares.
func Combine(shares []Share) ([]byte, error) {
	if len(shares) < 1 {
		return nil, errors.New("assign: no shares")
	}
	n := len(shares[0].Y)
	for _, s := range shares {
		if len(s.Y) != n {
			return nil, fmt.Errorf("assign: share length mismatch")
		}
	}
	for i := range shares {
		for j := i + 1; j < len(shares); j++ {
			if shares[i].X == shares[j].X {
				return nil, errors.New("assign: duplicate share x")
			}
		}
	}
	out := make([]byte, n)
	for j := 0; j < n; j++ {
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
