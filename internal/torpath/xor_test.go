package torpath

import (
	"bytes"
	"testing"
)

func TestXORShares(t *testing.T) {
	var shares []XORShare
	for i := 0; i < 3; i++ {
		s, err := NewXORShare(i)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, s)
	}
	seed, err := CombineXOR(shares)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shares {
		if bytes.Equal(s.Value[:], seed[:]) {
			t.Fatal("single share equals seed")
		}
	}
	if _, err := CombineXOR(shares[:2]); err == nil {
		t.Fatal("two shares must not combine")
	}
}
