package setup

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/torpath"
)

// Participant owns a temporary private key. Only its public key is published.
type Participant struct {
	ID    string
	Role  string // client|entry|middle|exit
	IP    string // relay address or client inner IP
	TUNIP string
	TUN   string
	MTU   int

	priv *ecdh.PrivateKey
	pub  []byte
}

func New(id, role, ip, tunIP string) (*Participant, error) {
	switch role {
	case "client", "entry", "middle", "exit":
	default:
		return nil, fmt.Errorf("setup: bad role %q", role)
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Participant{ID: id, Role: role, IP: ip, TUNIP: tunIP, TUN: "dvpn0", MTU: 800, priv: priv, pub: priv.PublicKey().Bytes()}, nil
}

func (p *Participant) Pub() []byte { return p.pub }

// Public is the only part of a participant that leaves its process.
type Public struct {
	Role string `json:"role"`
	Pub  []byte `json:"pub"`
}

func (p *Participant) Public() Public { return Public{Role: p.Role, Pub: p.pub} }

type privateJSON struct {
	ID    string `json:"id"`
	Role  string `json:"role"`
	IP    string `json:"ip"`
	TUNIP string `json:"tun_ip,omitempty"`
	TUN   string `json:"tun,omitempty"`
	MTU   int    `json:"mtu,omitempty"`
	Priv  []byte `json:"priv"`
}

func (p *Participant) Save(path string) error {
	b, err := json.MarshalIndent(privateJSON{ID: p.ID, Role: p.Role, IP: p.IP, TUNIP: p.TUNIP, TUN: p.TUN, MTU: p.MTU, Priv: p.priv.Bytes()}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func Load(path string) (*Participant, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f privateJSON
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(f.Priv)
	if err != nil {
		return nil, err
	}
	return &Participant{ID: f.ID, Role: f.Role, IP: f.IP, TUNIP: f.TUNIP, TUN: f.TUN, MTU: f.MTU, priv: priv, pub: priv.PublicKey().Bytes()}, nil
}

// Matrix is the public matrix (temporary public keys only).
type Matrix struct {
	Rows []torpath.Row
}

func BuildMatrix(parts []*Participant, as []torpath.ASNode) (*Matrix, error) {
	var pubs []Public
	for _, p := range parts {
		pubs = append(pubs, p.Public())
	}
	return BuildMatrixPublic(pubs, as)
}

func BuildMatrixSeeded(pubs []Public, seed [32]byte) (*Matrix, error) {
	var clients, entries, middles, exits [][]byte
	for _, p := range pubs {
		switch p.Role {
		case "client":
			clients = append(clients, p.Pub)
		case "entry":
			entries = append(entries, p.Pub)
		case "middle":
			middles = append(middles, p.Pub)
		case "exit":
			exits = append(exits, p.Pub)
		}
	}
	n, err := torpath.BuildBlindSeeded(clients, entries, middles, exits, seed)
	if err != nil {
		return nil, err
	}
	return &Matrix{Rows: n.Rows}, nil
}

func BuildMatrixPublic(pubs []Public, as []torpath.ASNode) (*Matrix, error) {
	var clients, entries, middles, exits [][]byte
	for _, p := range pubs {
		switch p.Role {
		case "client":
			clients = append(clients, p.Pub)
		case "entry":
			entries = append(entries, p.Pub)
		case "middle":
			middles = append(middles, p.Pub)
		case "exit":
			exits = append(exits, p.Pub)
		}
	}
	n, err := torpath.PublishMatrix(as, clients, entries, middles, exits)
	if err != nil {
		return nil, err
	}
	return &Matrix{Rows: n.Rows}, nil
}

// Tuple encrypts one participant's IP to one neighbor's temporary public key.
type Tuple struct {
	Owner  []byte
	To     []byte
	Sealed []byte
}

func (p *Participant) BuildTuples(m *Matrix) ([]Tuple, error) {
	var out []Tuple
	row, ok := rowFor(m, p.pub)
	if !ok {
		return nil, fmt.Errorf("setup: no row for %s", p.ID)
	}
	neighbors, err := neighborPubs(row, p.Role)
	if err != nil {
		return nil, err
	}
	for _, to := range neighbors {
		sealed, err := handshake.Seal(to, []byte(p.IP))
		if err != nil {
			return nil, err
		}
		out = append(out, Tuple{Owner: p.pub, To: to, Sealed: sealed})
	}
	return out, nil
}

func BuildTuples(parts []*Participant, m *Matrix) ([]Tuple, error) {
	var out []Tuple
	for _, p := range parts {
		row, ok := rowFor(m, p.pub)
		if !ok {
			return nil, fmt.Errorf("setup: no row for %s", p.ID)
		}
		neighbors, err := neighborPubs(row, p.Role)
		if err != nil {
			return nil, err
		}
		for _, to := range neighbors {
			sealed, err := handshake.Seal(to, []byte(p.IP))
			if err != nil {
				return nil, err
			}
			out = append(out, Tuple{Owner: p.pub, To: to, Sealed: sealed})
		}
	}
	return out, nil
}

// Resolve gives one participant only its own view: client entry IP + keys, or
// relay key + adjacent IPs. It never returns the whole path.
func Resolve(p *Participant, m *Matrix, tuples []Tuple) (any, error) {
	row, ok := rowFor(m, p.pub)
	if !ok {
		return nil, fmt.Errorf("setup: no row for %s", p.ID)
	}
	neighbors, err := neighborPubs(row, p.Role)
	if err != nil {
		return nil, err
	}
	ips := map[string]string{}
	for _, t := range tuples {
		if !eq(t.To, p.pub) {
			continue
		}
		for _, n := range neighbors {
			if eq(t.Owner, n) {
				ip, err := handshake.Open(p.priv.Bytes(), t.Sealed)
				if err != nil {
					continue
				}
				ips[string(n)] = string(ip)
			}
		}
	}
	switch p.Role {
	case "client":
		var keys [3][]byte
		for i, pub := range [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub} {
			peer, err := ecdh.X25519().NewPublicKey(pub)
			if err != nil {
				return nil, err
			}
			shared, err := p.priv.ECDH(peer)
			if err != nil {
				return nil, err
			}
			keys[i], err = hkdf.Key(sha256.New, shared, nil, fmt.Sprintf("setup-%d", i), 32)
			if err != nil {
				return nil, err
			}
		}
		return matrix.ClientFile{Entry: ips[string(row.EntryPub)], Keys: keys, TUNIP: p.TUNIP, TUNName: p.TUN, MTU: p.MTU}, nil
	case "entry":
		key, err := relayKey(p, row.ClientPub, 0)
		if err != nil {
			return nil, err
		}
		return matrix.RelayFile{ID: p.ID, Role: "entry", Listen: p.IP, Next: ips[string(row.MiddlePub)], Prev: ips[string(row.ClientPub)], Key: key}, nil
	case "middle":
		key, err := relayKey(p, row.ClientPub, 1)
		if err != nil {
			return nil, err
		}
		return matrix.RelayFile{ID: p.ID, Role: "middle", Listen: p.IP, Next: ips[string(row.ExitPub)], Prev: ips[string(row.EntryPub)], Key: key}, nil
	case "exit":
		key, err := relayKey(p, row.ClientPub, 2)
		if err != nil {
			return nil, err
		}
		return matrix.RelayFile{ID: p.ID, Role: "exit", Listen: p.IP, Prev: ips[string(row.MiddlePub)], Key: key, Exit: true, TUNIP: p.TUNIP, TUNName: "dvpn1", MTU: p.MTU}, nil
	}
	return nil, errors.New("setup: bad role")
}

func relayKey(p *Participant, clientPub []byte, idx int) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(clientPub)
	if err != nil {
		return nil, err
	}
	shared, err := p.priv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, shared, nil, fmt.Sprintf("setup-%d", idx), 32)
}

func rowFor(m *Matrix, pub []byte) (torpath.Row, bool) {
	for _, r := range m.Rows {
		if eq(r.ClientPub, pub) || eq(r.EntryPub, pub) || eq(r.MiddlePub, pub) || eq(r.ExitPub, pub) {
			return r, true
		}
	}
	return torpath.Row{}, false
}

func neighborPubs(r torpath.Row, role string) ([][]byte, error) {
	switch role {
	case "client":
		return [][]byte{r.EntryPub}, nil
	case "entry":
		return [][]byte{r.ClientPub, r.MiddlePub}, nil
	case "middle":
		return [][]byte{r.EntryPub, r.ExitPub}, nil
	case "exit":
		return [][]byte{r.MiddlePub}, nil
	}
	return nil, errors.New("setup: bad role")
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
