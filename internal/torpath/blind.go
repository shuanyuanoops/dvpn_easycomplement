package torpath

import (
	"errors"
	"math/rand/v2"
)

// BlindNetwork is what a public board may hold: rows of temporary public keys
// only. It has no relay IDs, addresses, AS values, or client identities.
type BlindNetwork struct {
	Rows         []Row
	rowsByClient map[string]int // client temp pub (hex) -> row
}

// BuildBlind takes only temporary public keys. The caller already separated
// identity from these keys; the board never sees who owns them.
//
// entryPubs/middlePubs/exitPubs are independent submission pools. Pairing is
// random, duplicate relay pubs inside one row are rejected, and rows are
// shuffled. No identity is accepted or stored.
func BuildBlind(clientPubs, entryPubs, middlePubs, exitPubs [][]byte) (*BlindNetwork, error) {
	if len(clientPubs) == 0 || len(entryPubs) == 0 || len(middlePubs) == 0 || len(exitPubs) == 0 {
		return nil, errors.New("torpath: empty blind submission pool")
	}
	n := &BlindNetwork{rowsByClient: map[string]int{}}
	for i, cp := range clientPubs {
		if len(cp) != 32 {
			return nil, errors.New("torpath: client pub must be 32 bytes")
		}
		var e, m, x []byte
		for attempt := 0; attempt < 100; attempt++ {
			e = entryPubs[rand.IntN(len(entryPubs))]
			m = middlePubs[rand.IntN(len(middlePubs))]
			x = exitPubs[rand.IntN(len(exitPubs))]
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
		rand.Shuffle(len(n.Rows), func(i, j int) { n.Rows[i], n.Rows[j] = n.Rows[j], n.Rows[i] })
	}
	return n, nil
}

// RowForClient looks up a client's row by its temporary public key.
func (n *BlindNetwork) RowForClient(pub []byte) (Row, bool) {
	i, ok := n.rowsByClient[string(pub)]
	if !ok {
		return Row{}, false
	}
	for _, r := range n.Rows {
		if r.ID == i {
			return r, true
		}
	}
	return Row{}, false
}
