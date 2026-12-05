package assign

import (
	"crypto/rand"
	"encoding/json"
	"errors"

	"dvpn-sim/internal/handshake"
)

// RouteSegment is one hop's encrypted forwarding instruction. Next is the
// address/id of the next hop; Inner is the next hop's sealed segment.
type RouteSegment struct {
	Next  string `json:"next"`
	Inner []byte `json:"inner,omitempty"`
}

// PackRoute builds an opaque route blob: entry decrypts its segment to get
// middle + the next segment, middle gets exit, exit gets dest. The client only
// carries the outermost blob and never sees middle/exit in plaintext.
func PackRoute(t Ticket, keys map[string][]byte) ([]byte, error) {
	get := func(id string) ([]byte, error) {
		k := keys[id]
		if len(k) != 32 {
			return nil, errors.New("assign: route key must be 32 bytes")
		}
		return k, nil
	}
	exitKey, err := get(t.Exit.ID)
	if err != nil {
		return nil, err
	}
	seg, _ := json.Marshal(RouteSegment{Next: "dest"})
	cur, err := handshake.SealPayload(exitKey, seg)
	if err != nil {
		return nil, err
	}
	// middle -> exit
	midKey, err := get(t.Middle.ID)
	if err != nil {
		return nil, err
	}
	seg, _ = json.Marshal(RouteSegment{Next: t.Exit.Addr, Inner: cur})
	cur, err = handshake.SealPayload(midKey, seg)
	if err != nil {
		return nil, err
	}
	// entry -> middle
	entKey, err := get(t.Entry.ID)
	if err != nil {
		return nil, err
	}
	seg, _ = json.Marshal(RouteSegment{Next: t.Middle.Addr, Inner: cur})
	return handshake.SealPayload(entKey, seg)
}

// OpenRoute decrypts one hop's segment.
func OpenRoute(blob, key []byte) (RouteSegment, error) {
	plain, err := handshake.OpenPayload(key, blob)
	if err != nil {
		return RouteSegment{}, err
	}
	var seg RouteSegment
	if err := json.Unmarshal(plain, &seg); err != nil {
		return RouteSegment{}, err
	}
	return seg, nil
}

// SealThreshold encrypts a route blob under a fresh package key and splits the
// key into n Shamir shares; any t shares can reopen it. The board only needs to
// store the sealed blob, not the key.
func SealThreshold(blob []byte, t, n int) (sealed []byte, shares []Share, err error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	sealed, err = handshake.SealPayload(key, blob)
	if err != nil {
		return nil, nil, err
	}
	shares, err = Split(key, t, n)
	if err != nil {
		return nil, nil, err
	}
	return sealed, shares, nil
}

// OpenThreshold reconstructs the package key from t shares and opens the blob.
func OpenThreshold(sealed []byte, shares []Share) ([]byte, error) {
	key, err := Combine(shares)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("assign: bad reconstructed key")
	}
	return handshake.OpenPayload(key, sealed)
}
