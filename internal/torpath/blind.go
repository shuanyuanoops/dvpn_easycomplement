package torpath

import (
	"crypto/ecdh"
	"errors"
	"math/rand/v2"

	"dvpn-sim/internal/handshake"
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

// Lookup performs path lookup on a blind matrix. The board only has Rows
// (temporary public keys); the caller supplies the participants so the
// simulation can decrypt their own tuples. The board itself never sees IDs or
// addresses.
func (n *BlindNetwork) Lookup(clients []*Client, relays []*Relay) (map[string][2]string, error) {
	byPub := map[string]*Relay{}
	for _, r := range relays {
		byPub[string(r.Pub())] = r
	}
	byClient := map[string]*Client{}
	for _, c := range clients {
		byClient[string(c.Pub())] = c
	}
	var tuples []tuple
	for _, row := range n.Rows {
		c := byClient[string(row.ClientPub)]
		e := byPub[string(row.EntryPub)]
		m := byPub[string(row.MiddlePub)]
		x := byPub[string(row.ExitPub)]
		if c == nil || e == nil || m == nil || x == nil {
			return nil, errors.New("torpath: blind row participant missing")
		}
		seal := func(pub []byte, ip string) ([]byte, error) { return sealTo(pub, []byte(ip)) }
		// client -> entry
		s, err := seal(row.EntryPub, c.IP)
		if err != nil {
			return nil, err
		}
		tuples = append(tuples, tuple{Row: row.ID, Owner: row.ClientPub, To: row.EntryPub, Sealed: s})
		// entry -> client, middle
		for _, to := range [][]byte{row.ClientPub, row.MiddlePub} {
			s, err := seal(to, e.Addr)
			if err != nil {
				return nil, err
			}
			tuples = append(tuples, tuple{Row: row.ID, Owner: row.EntryPub, To: to, Sealed: s})
		}
		// middle -> entry, exit
		for _, to := range [][]byte{row.EntryPub, row.ExitPub} {
			s, err := seal(to, m.Addr)
			if err != nil {
				return nil, err
			}
			tuples = append(tuples, tuple{Row: row.ID, Owner: row.MiddlePub, To: to, Sealed: s})
		}
		// exit -> middle
		s, err = seal(row.MiddlePub, x.Addr)
		if err != nil {
			return nil, err
		}
		tuples = append(tuples, tuple{Row: row.ID, Owner: row.ExitPub, To: row.MiddlePub, Sealed: s})
	}
	rand.Shuffle(len(tuples), func(i, j int) { tuples[i], tuples[j] = tuples[j], tuples[i] })

	for _, c := range clients {
		row, ok := n.RowForClient(c.Pub())
		if !ok {
			return nil, errors.New("torpath: client row missing")
		}
		for _, t := range tuples {
			if t.Row != row.ID || !eq(t.Owner, row.EntryPub) || !eq(t.To, c.Pub()) {
				continue
			}
			ip, err := openWith(c.priv, t.Sealed)
			if err != nil {
				return nil, err
			}
			c.Row = row.ID
			c.EntryIP = string(ip)
			break
		}
		if c.EntryIP == "" {
			return nil, errors.New("torpath: no entry IP")
		}
	}

	out := map[string][2]string{}
	for _, r := range relays {
		var prev, next string
		for _, row := range n.Rows {
			pos := -1
			for i, pub := range [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub} {
				if eq(pub, r.Pub()) {
					pos = i
				}
			}
			if pos < 0 {
				continue
			}
			for _, t := range tuples {
				if t.Row != row.ID || !eq(t.To, r.Pub()) {
					continue
				}
				ip, err := openWith(r.priv, t.Sealed)
				if err != nil {
					continue
				}
				switch {
				case pos == 0 && eq(t.Owner, row.ClientPub):
					prev = string(ip)
				case pos == 0 && eq(t.Owner, row.MiddlePub):
					next = string(ip)
				case pos == 1 && eq(t.Owner, row.EntryPub):
					prev = string(ip)
				case pos == 1 && eq(t.Owner, row.ExitPub):
					next = string(ip)
				case pos == 2 && eq(t.Owner, row.MiddlePub):
					prev = string(ip)
				}
			}
		}
		out[r.ID] = [2]string{prev, next}
	}
	return out, nil
}

func (n *BlindNetwork) keys(c *Client) ([3][]byte, error) {
	row, ok := n.RowForClient(c.Pub())
	if !ok {
		return [3][]byte{}, errors.New("torpath: client row missing")
	}
	pubs := [3][]byte{row.EntryPub, row.MiddlePub, row.ExitPub}
	var keys [3][]byte
	for i, pub := range pubs {
		peer, err := ecdh.X25519().NewPublicKey(pub)
		if err != nil {
			return keys, err
		}
		shared, err := c.priv.ECDH(peer)
		if err != nil {
			return keys, err
		}
		keys[i], err = derive(shared, i)
		if err != nil {
			return keys, err
		}
	}
	return keys, nil
}

func (n *BlindNetwork) SealData(c *Client, payload []byte) ([]byte, error) {
	keys, err := n.keys(c)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), payload...)
	for i := 2; i >= 0; i-- {
		out, err = handshake.SealPayload(keys[i], out)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (n *BlindNetwork) PeelData(c *Client, cell []byte) ([]byte, error) {
	keys, err := n.keys(c)
	if err != nil {
		return nil, err
	}
	out := cell
	for i := 0; i < 3; i++ {
		out, err = handshake.OpenPayload(keys[i], out)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
