package torpath

import (
	"crypto/ecdh"
	"crypto/hkdf"
	crand "crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	mrand "math/rand/v2"

	"dvpn-sim/internal/handshake"
)

// Relay is one candidate hop. Its temporary keypair is per simulation, not a
// long-term identity; the published matrix contains only the public key.
type Relay struct {
	ID   string
	Addr string
	AS   string

	priv *ecdh.PrivateKey
	pub  []byte
}

func NewRelay(id, addr, as string) (*Relay, error) {
	priv, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		return nil, err
	}
	return &Relay{ID: id, Addr: addr, AS: as, priv: priv, pub: priv.PublicKey().Bytes()}, nil
}

func (r *Relay) Pub() []byte            { return r.pub }
func (r *Relay) Priv() *ecdh.PrivateKey { return r.priv }

// Client is one simulated client. Its temporary keypair participates in the
// matrix; only its public key is published.
type Client struct {
	ID   string
	IP   string
	priv *ecdh.PrivateKey
	pub  []byte

	Row     int
	EntryIP string
}

func NewClient(id, ip string) (*Client, error) {
	priv, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		return nil, err
	}
	return &Client{ID: id, IP: ip, priv: priv, pub: priv.PublicKey().Bytes()}, nil
}

func (c *Client) Pub() []byte            { return c.pub }
func (c *Client) Priv() *ecdh.PrivateKey { return c.priv }

// Row is one row of the published matrix. It has temporary public keys only:
// no relay IDs, addresses, AS values, or client identity.
type Row struct {
	ID        int
	ClientPub []byte
	EntryPub  []byte
	MiddlePub []byte
	ExitPub   []byte
}

type tuple struct {
	Row    int
	Owner  []byte
	To     []byte
	Sealed []byte // IP sealed to To
}

// Network is the result of a simulated assignment + shuffle + path lookup.
type Network struct {
	Rows    []Row
	Clients []*Client
	Relays  []*Relay
	byRow   [][3]*Relay
}

// Build assigns each client a distinct entry/middle/exit (AS-distinct when
// possible), publishes only temporary public keys, then applies three
// simulated shuffle passes. This is a prototype: the shuffle is not a Neff
// proof and there is no threshold decryption yet.
func Build(clients []*Client, relays []*Relay) (*Network, error) {
	if len(clients) == 0 || len(relays) == 0 {
		return nil, errors.New("torpath: need clients and relays")
	}
	byRole := [3][]*Relay{}
	for _, r := range relays {
		switch {
		case len(r.ID) >= 5 && r.ID[:5] == "entry":
			byRole[0] = append(byRole[0], r)
		case len(r.ID) >= 6 && r.ID[:6] == "middle":
			byRole[1] = append(byRole[1], r)
		case len(r.ID) >= 4 && r.ID[:4] == "exit":
			byRole[2] = append(byRole[2], r)
		}
	}
	for i := range byRole {
		if len(byRole[i]) == 0 {
			return nil, fmt.Errorf("torpath: missing role %d", i)
		}
	}
	n := &Network{Clients: clients, Relays: relays}
	n.byRow = make([][3]*Relay, len(clients))
	for i, c := range clients {
		var pick [3]*Relay
		for attempt := 0; attempt < 100; attempt++ {
			for role := 0; role < 3; role++ {
				pick[role] = byRole[role][mrand.IntN(len(byRole[role]))]
			}
			if pick[0].ID == pick[1].ID || pick[0].ID == pick[2].ID || pick[1].ID == pick[2].ID {
				continue
			}
			if pick[0].AS == pick[1].AS || pick[0].AS == pick[2].AS || pick[1].AS == pick[2].AS {
				continue
			}
			break
		}
		n.byRow[i] = pick
		n.Rows = append(n.Rows, Row{ID: i, ClientPub: c.pub, EntryPub: pick[0].pub, MiddlePub: pick[1].pub, ExitPub: pick[2].pub})
		c.Row = i
	}
	// Three simulated server shuffle passes; each is a random permutation of
	// rows. This models "servers shuffle" without a Neff proof.
	for pass := 0; pass < 3; pass++ {
		mrand.Shuffle(len(n.Rows), func(i, j int) {
			n.Rows[i], n.Rows[j] = n.Rows[j], n.Rows[i]
		})
	}
	return n, nil
}

func sealTo(pub []byte, msg []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	_ = p
	return handshake.Seal(pub, msg)
}

func openWith(priv *ecdh.PrivateKey, sealed []byte) ([]byte, error) {
	return handshake.Open(priv.Bytes(), sealed)
}

// Lookup performs the path-lookup tuples: each participant publishes its own
// IP encrypted to each neighbor's temporary public key; the tuples are shuffled;
// each participant decrypts only the tuples addressed to it.
//
// The result is stored on clients (EntryIP) and relays (neighbor IPs are
// returned as a map keyed by relay ID for the test/demo).
func (n *Network) Lookup() (map[string][2]string, error) {
	var tuples []tuple
	for rowIdx, r := range n.Rows {
		hops := n.byRow[rowIdx]
		client := n.clientByRow(r.ID)
		if client == nil {
			return nil, fmt.Errorf("torpath: row %d has no client", r.ID)
		}
		// client -> entry (client IP)
		sealed, err := sealTo(r.EntryPub, []byte(client.IP))
		if err != nil {
			return nil, err
		}
		tuples = append(tuples, tuple{Row: r.ID, Owner: r.ClientPub, To: r.EntryPub, Sealed: sealed})
		// entry -> client / middle
		for _, to := range [][]byte{r.ClientPub, r.MiddlePub} {
			sealed, err := sealTo(to, []byte(hops[0].Addr))
			if err != nil {
				return nil, err
			}
			tuples = append(tuples, tuple{Row: r.ID, Owner: r.EntryPub, To: to, Sealed: sealed})
		}
		// middle -> entry / exit
		for _, to := range [][]byte{r.EntryPub, r.ExitPub} {
			sealed, err := sealTo(to, []byte(hops[1].Addr))
			if err != nil {
				return nil, err
			}
			tuples = append(tuples, tuple{Row: r.ID, Owner: r.MiddlePub, To: to, Sealed: sealed})
		}
		// exit -> middle
		sealed, err = sealTo(r.MiddlePub, []byte(hops[2].Addr))
		if err != nil {
			return nil, err
		}
		tuples = append(tuples, tuple{Row: r.ID, Owner: r.ExitPub, To: r.MiddlePub, Sealed: sealed})
	}
	// Simulated bulletin-board shuffle of tuples, so tuple order does not reveal
	// who is next to whom.
	mrand.Shuffle(len(tuples), func(i, j int) { tuples[i], tuples[j] = tuples[j], tuples[i] })

	// Each client finds its entry tuple and decrypts entry IP.
	for _, c := range n.Clients {
		row := n.rowByID(c.Row)
		for _, t := range tuples {
			if t.Row != c.Row || !eq(t.Owner, row.EntryPub) || !eq(t.To, c.pub) {
				continue
			}
			ip, err := openWith(c.priv, t.Sealed)
			if err != nil {
				return nil, err
			}
			c.EntryIP = string(ip)
			break
		}
		if c.EntryIP == "" {
			return nil, fmt.Errorf("torpath: client %s found no entry IP", c.ID)
		}
	}

	// Each relay decrypts the tuples addressed to it, per row.
	out := map[string][2]string{}
	for _, relay := range n.Relays {
		var prev, next string
		for rowIdx, r := range n.Rows {
			hops := n.byRow[rowIdx]
			pos := -1
			for i, h := range hops {
				if h.ID == relay.ID {
					pos = i
				}
			}
			if pos < 0 {
				continue
			}
			for _, t := range tuples {
				if t.Row != r.ID || !eq(t.To, relay.pub) {
					continue
				}
				ip, err := openWith(relay.priv, t.Sealed)
				if err != nil {
					continue
				}
				switch {
				case pos == 0 && eq(t.Owner, r.ClientPub):
					prev = string(ip) // client IP
				case pos == 0 && eq(t.Owner, r.MiddlePub):
					next = string(ip)
				case pos == 1 && eq(t.Owner, r.EntryPub):
					prev = string(ip)
				case pos == 1 && eq(t.Owner, r.ExitPub):
					next = string(ip)
				case pos == 2 && eq(t.Owner, r.MiddlePub):
					prev = string(ip)
				}
			}
		}
		out[relay.ID] = [2]string{prev, next}
	}
	return out, nil
}

func (n *Network) rowByID(id int) Row {
	for _, r := range n.Rows {
		if r.ID == id {
			return r
		}
	}
	return Row{}
}

func (n *Network) clientByRow(id int) *Client {
	for _, c := range n.Clients {
		if c.Row == id {
			return c
		}
	}
	return nil
}

func eq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func derive(shared []byte, idx int) ([]byte, error) {
	return hkdf.Key(sha256.New, shared, nil, fmt.Sprintf("torpath-%d", idx), 32)
}

// Keys derives the client's per-hop session keys from its private key and the
// row's temporary public keys. The client never needs relay IDs/addresses.
func (n *Network) Keys(c *Client) ([3][]byte, error) {
	row := n.rowByID(c.Row)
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

// SealData builds a three-layer onion with the client's derived keys.
func (n *Network) SealData(c *Client, payload []byte) ([]byte, error) {
	keys, err := n.Keys(c)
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

// PeelData walks the row's relays and returns the exit plaintext.
func (n *Network) PeelData(row int, cell []byte) ([]byte, error) {
	hops := n.byRow[row]
	c := n.clientByRow(row)
	if c == nil {
		return nil, errors.New("torpath: no client")
	}
	keys, err := n.Keys(c)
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
	_ = hops
	return out, nil
}
