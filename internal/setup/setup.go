package setup

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/torpath"
)

// Participant owns a temporary keypair. Label and Kind are local setup
// metadata, never published. A participant is either a client or a generic
// relay; its network position comes from the matrix row, not from its Kind.
type Participant struct {
	Label string
	Kind  string // client|relay
	IP    string // relay address or client inner IP
	TUNIP string
	TUN   string
	MTU   int

	priv *ecdh.PrivateKey
	pub  []byte
}

func New(label, kind, ip, tunIP string) (*Participant, error) {
	switch kind {
	case "client", "relay":
	default:
		return nil, fmt.Errorf("setup: bad kind %q (want client|relay)", kind)
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tun := "dvpn0"
	if kind == "relay" {
		tun = "dvpn1"
	}
	return &Participant{Label: label, Kind: kind, IP: ip, TUNIP: tunIP, TUN: tun, MTU: 800, priv: priv, pub: priv.PublicKey().Bytes()}, nil
}

func (p *Participant) Pub() []byte { return p.pub }

// Public is the only part of a participant that leaves its process. It has no
// ID, label, address, or fixed position: just the temporary public key and the
// functional client/relay class needed to build rows.
type Public struct {
	Pub    []byte `json:"pub"`
	Client bool   `json:"client,omitempty"`
}

func (p *Participant) Public() Public { return Public{Pub: p.pub, Client: p.Kind == "client"} }

type privateJSON struct {
	Label string `json:"label,omitempty"`
	Kind  string `json:"kind"`
	IP    string `json:"ip"`
	TUNIP string `json:"tun_ip,omitempty"`
	TUN   string `json:"tun,omitempty"`
	MTU   int    `json:"mtu,omitempty"`
	Priv  []byte `json:"priv"`
}

func (p *Participant) Save(path string) error {
	b, err := json.MarshalIndent(privateJSON{Label: p.Label, Kind: p.Kind, IP: p.IP, TUNIP: p.TUNIP, TUN: p.TUN, MTU: p.MTU, Priv: p.priv.Bytes()}, "", "  ")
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
	switch f.Kind {
	case "client", "relay":
	default:
		return nil, fmt.Errorf("setup: bad kind %q", f.Kind)
	}
	priv, err := ecdh.X25519().NewPrivateKey(f.Priv)
	if err != nil {
		return nil, err
	}
	return &Participant{Label: f.Label, Kind: f.Kind, IP: f.IP, TUNIP: f.TUNIP, TUN: f.TUN, MTU: f.MTU, priv: priv, pub: priv.PublicKey().Bytes()}, nil
}

// Matrix is the public matrix (temporary public keys only).
type Matrix struct {
	Rows []torpath.Row
}

// MarshalJSON publishes only the four temporary public keys of each row. The
// internal row index is not written: the matrix carries no participant ID.
func (m Matrix) MarshalJSON() ([]byte, error) {
	type publicRow struct {
		ClientPub []byte `json:"ClientPub"`
		EntryPub  []byte `json:"EntryPub"`
		MiddlePub []byte `json:"MiddlePub"`
		ExitPub   []byte `json:"ExitPub"`
	}
	out := struct {
		Rows []publicRow `json:"Rows"`
	}{Rows: make([]publicRow, 0, len(m.Rows))}
	for _, r := range m.Rows {
		out.Rows = append(out.Rows, publicRow{ClientPub: r.ClientPub, EntryPub: r.EntryPub, MiddlePub: r.MiddlePub, ExitPub: r.ExitPub})
	}
	return json.Marshal(out)
}

func BuildMatrix(parts []*Participant, as []torpath.ASNode) (*Matrix, error) {
	var pubs []Public
	for _, p := range parts {
		pubs = append(pubs, p.Public())
	}
	return BuildMatrixPublic(pubs, as)
}

func BuildMatrixSeeded(pubs []Public, seed [32]byte) (*Matrix, error) {
	clients, relays := splitPubs(pubs)
	n, err := torpath.BuildBlindSeeded(clients, relays, relays, relays, seed)
	if err != nil {
		return nil, err
	}
	return &Matrix{Rows: n.Rows}, nil
}

func BuildMatrixPublic(pubs []Public, as []torpath.ASNode) (*Matrix, error) {
	clients, relays := splitPubs(pubs)
	n, err := torpath.PublishMatrix(as, clients, relays, relays, relays)
	if err != nil {
		return nil, err
	}
	return &Matrix{Rows: n.Rows}, nil
}

func splitPubs(pubs []Public) (clients, relays [][]byte) {
	for _, p := range pubs {
		if p.Client {
			clients = append(clients, p.Pub)
		} else {
			relays = append(relays, p.Pub)
		}
	}
	return clients, relays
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
		return nil, fmt.Errorf("setup: no row for %s", p.Label)
	}
	neighbors, err := neighborPubsFor(row, p.pub)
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
			return nil, fmt.Errorf("setup: no row for %s", p.Label)
		}
		neighbors, err := neighborPubsFor(row, p.pub)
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

// Resolve gives one participant only its own view. A client gets the first
// relay's address, the exit temporary public key, and its own temporary
// private key for replies. A relay gets its positional next/prev addresses and
// no payload key, except at position 2 (exit), which gets its private key and
// the exit TUN config. It never returns the whole path.
func Resolve(p *Participant, m *Matrix, tuples []Tuple) (any, error) {
	row, ok := rowFor(m, p.pub)
	if !ok {
		return nil, fmt.Errorf("setup: no row for %s", p.Label)
	}
	neighbors, err := neighborPubsFor(row, p.pub)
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
	if p.Kind == "client" {
		entry, ok := ips[string(row.EntryPub)]
		if !ok {
			return nil, errors.New("setup: client has no entry address")
		}
		return matrix.ClientFile{
			Entry:      entry,
			ExitPub:    append([]byte(nil), row.ExitPub...),
			ClientPriv: append([]byte(nil), p.priv.Bytes()...),
			TUNIP:      p.TUNIP,
			TUNName:    p.TUN,
			MTU:        p.MTU,
		}, nil
	}
	pos := positionOf(row, p.pub)
	if pos < 0 {
		return nil, errors.New("setup: relay not in row")
	}
	rf := matrix.RelayFile{Position: pos, Listen: p.IP}
	switch pos {
	case 0:
		rf.Prev = ips[string(row.ClientPub)]
		rf.Next = ips[string(row.MiddlePub)]
	case 1:
		rf.Prev = ips[string(row.EntryPub)]
		rf.Next = ips[string(row.ExitPub)]
	case 2:
		rf.Prev = ips[string(row.MiddlePub)]
		rf.ExitPriv = append([]byte(nil), p.priv.Bytes()...)
		rf.TUNIP = p.TUNIP
		rf.TUNName = p.TUN
		rf.MTU = p.MTU
	}
	return rf, nil
}

func rowFor(m *Matrix, pub []byte) (torpath.Row, bool) {
	for _, r := range m.Rows {
		if eq(r.ClientPub, pub) || eq(r.EntryPub, pub) || eq(r.MiddlePub, pub) || eq(r.ExitPub, pub) {
			return r, true
		}
	}
	return torpath.Row{}, false
}

func positionOf(r torpath.Row, pub []byte) int {
	switch {
	case eq(r.EntryPub, pub):
		return 0
	case eq(r.MiddlePub, pub):
		return 1
	case eq(r.ExitPub, pub):
		return 2
	}
	return -1
}

func neighborPubsFor(r torpath.Row, pub []byte) ([][]byte, error) {
	if eq(r.ClientPub, pub) {
		return [][]byte{r.EntryPub}, nil
	}
	switch positionOf(r, pub) {
	case 0:
		return [][]byte{r.ClientPub, r.MiddlePub}, nil
	case 1:
		return [][]byte{r.EntryPub, r.ExitPub}, nil
	case 2:
		return [][]byte{r.MiddlePub}, nil
	}
	return nil, errors.New("setup: participant not in row")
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
