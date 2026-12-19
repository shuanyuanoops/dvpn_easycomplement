package escrow

import (
	"math/big"
	"testing"
)

func TestLabAnvilBidFeedback(t *testing.T) {
	c := NewEVMClient("http://127.0.0.1:8545", 1)
	high := big.NewInt(7000000000)
	if price, err := c.limitLabBid(LocalAnvilChainID, high); err != nil || price != high {
		t.Fatal("default bid changed")
	}
	c.labAnvilGasCap = true
	price := big.NewInt(1000000000)
	for i := 0; i < 150; i++ {
		next := new(big.Int).Add(price, new(big.Int).Div(price, big.NewInt(5)))
		var err error
		price, err = c.limitLabBid(LocalAnvilChainID, next)
		if err != nil || !price.IsInt64() || price.Int64() > 3000000000 || price.Int64() != min(next.Int64(), int64(3000000000)) {
			t.Fatal("unbounded Lab bid")
		}
	}
	if _, err := c.limitLabBid(0, high); err == nil {
		t.Fatal("unverified chain")
	}
	c.rpcURL = ""
	if _, err := c.limitLabBid(LocalAnvilChainID, high); err == nil {
		t.Fatal("missing loopback")
	}
}
