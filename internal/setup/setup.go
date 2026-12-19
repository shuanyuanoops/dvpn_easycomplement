package setup

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"dvpn-sim/internal/handshake"
	"dvpn-sim/internal/linkmeter"
	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/torpath"
)

// Participant owns a temporary X25519 payload keypair and a separate Ed25519
// receipt keypair. Label and Kind are local setup metadata, never published. A
// participant is either a client or a generic relay; its network position comes
// from the matrix row, not from its Kind.
type Participant struct {
	Label string
	Kind  string // client|relay
	IP    string // relay address or client inner IP
	TUNIP string
	TUN   string
	MTU   int

	// Meta is the relay selection metadata published next to the temporary
	// public key. It is public, not a secret, and is ignored for clients.
	Meta RelayMeta

	priv *ecdh.PrivateKey
	pub  []byte

	receiptPriv ed25519.PrivateKey
	receiptPub  ed25519.PublicKey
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
	rk, err := linkmeter.GenerateKey()
	if err != nil {
		return nil, err
	}
	tun := "dvpn0"
	if kind == "relay" {
		tun = "dvpn1"
	}
	return &Participant{
		Label: label, Kind: kind, IP: ip, TUNIP: tunIP, TUN: tun, MTU: 800,
		priv: priv, pub: priv.PublicKey().Bytes(),
		receiptPriv: rk.Priv, receiptPub: rk.Pub,
	}, nil
}

func (p *Participant) Pub() []byte { return p.pub }

// ReceiptPub is the Ed25519 receipt public key. It is public metadata: it goes
// into the published matrix so a sender can pin its downstream receiver.
func (p *Participant) ReceiptPub() []byte {
	return append([]byte(nil), p.receiptPub...)
}

// RelayMeta is the plaintext public selection metadata of a relay. It is not
// part of the Scheme C encrypted submission (that ciphertext stays the fixed
// 32-byte X25519 key); it travels as public metadata next to the key.
//
// LINKABILITY: the metadata is published next to the temporary payload key, so
// anyone can link a hop to an AS, a stake, a capacity and (optionally) a price.
// A stable operator can also be re-identified across epochs by its metadata
// fingerprint. This is accepted for the prototype; production must authenticate
// the fields through a chain registry and should aggregate/price them in a way
// that does not re-identify small operators.
type RelayMeta struct {
	AS         string `json:"as,omitempty"`
	Online     bool   `json:"online"`
	Stake      uint64 `json:"stake,omitempty"`
	Tier       string `json:"tier,omitempty"`        // advertised service tier
	OperatorID string `json:"operator_id,omitempty"` // stable-ish audit/admission id (prototype: self-declared)
	MaxPaths   int    `json:"max_paths,omitempty"`   // max concurrent paths this epoch
	MaxBytes   uint64 `json:"max_bytes,omitempty"`   // max wire bytes this epoch
	Price      uint64 `json:"price,omitempty"`       // opaque deployment price unit
}

// Public is the only part of a participant that leaves its process. It has no
// ID, label, address, or fixed position: the temporary X25519 public key, the
// Ed25519 receipt public key, the functional client/relay class needed to build
// rows, and the plaintext relay selection metadata.
//
// LEAK: the receipt public key is public metadata, not an anonymity-preserving
// key. Publishing it next to the X25519 key links "this temporary payload key"
// to "this receipt key". That is intentional so a sender can verify its
// downstream neighbor, and it is documented as a limitation of this loop.
type Public struct {
	Pub        []byte `json:"pub"`
	ReceiptPub []byte `json:"receipt_pub,omitempty"`
	Client     bool   `json:"client,omitempty"`
	RelayMeta
}

func (p *Participant) Public() Public {
	return Public{Pub: p.pub, ReceiptPub: p.ReceiptPub(), Client: p.Kind == "client", RelayMeta: p.Meta}
}

// RelayInfo converts the public metadata into the torpath selection type.
func (p Public) RelayInfo() torpath.RelayInfo {
	return torpath.RelayInfo{
		Pub:        p.Pub,
		AS:         p.AS,
		Online:     p.Online,
		Stake:      p.Stake,
		Tier:       p.Tier,
		OperatorID: p.OperatorID,
		MaxPaths:   p.MaxPaths,
		MaxBytes:   p.MaxBytes,
		Price:      p.Price,
	}
}

// FilterByStatus removes participants whose node status does not admit new
// sessions. status is keyed by lower-case hex(X25519 pub). It is used before
// matrix selection so a RESTRICTED/SUSPENDED/SLASHED node cannot receive a new
// path. The returned excluded slice is lower-case hex for diagnostics.
func FilterByStatus(pubs []Public, status map[string]string) ([]Public, []string) {
	if len(pubs) == 0 {
		return nil, nil
	}
	out := make([]Public, 0, len(pubs))
	var excluded []string
	for _, p := range pubs {
		if p.Client {
			out = append(out, p)
			continue
		}
		key := strings.ToLower(hex.EncodeToString(p.Pub))
		opID := strings.ToLower(strings.TrimSpace(p.OperatorID))
		if !torpath.AdmitsNewSession(status[key]) || (opID != "" && !torpath.AdmitsNewSession(status[opID])) {
			excluded = append(excluded, key)
			continue
		}
		out = append(out, p)
	}
	return out, excluded
}

type privateJSON struct {
	Label       string    `json:"label,omitempty"`
	Kind        string    `json:"kind"`
	IP          string    `json:"ip"`
	TUNIP       string    `json:"tun_ip,omitempty"`
	TUN         string    `json:"tun,omitempty"`
	MTU         int       `json:"mtu,omitempty"`
	Priv        []byte    `json:"priv"`
	ReceiptPriv []byte    `json:"receipt_priv,omitempty"` // 32-byte Ed25519 seed
	Meta        RelayMeta `json:"meta,omitempty"`         // public relay metadata, kept for re-publication
}

func (p *Participant) Save(path string) error {
	b, err := json.MarshalIndent(privateJSON{
		Label: p.Label, Kind: p.Kind, IP: p.IP, TUNIP: p.TUNIP, TUN: p.TUN, MTU: p.MTU,
		Priv: p.priv.Bytes(), ReceiptPriv: p.receiptPriv.Seed(), Meta: p.Meta,
	}, "", "  ")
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
	if len(f.ReceiptPriv) == 0 {
		return nil, fmt.Errorf("setup: %s has no Ed25519 receipt key; re-run init", path)
	}
	priv, err := ecdh.X25519().NewPrivateKey(f.Priv)
	if err != nil {
		return nil, err
	}
	rk, err := linkmeter.KeyFromSeed(f.ReceiptPriv)
	if err != nil {
		return nil, err
	}
	return &Participant{
		Label: f.Label, Kind: f.Kind, IP: f.IP, TUNIP: f.TUNIP, TUN: f.TUN, MTU: f.MTU,
		Meta: f.Meta,
		priv: priv, pub: priv.PublicKey().Bytes(),
		receiptPriv: rk.Priv, receiptPub: rk.Pub,
	}, nil
}

// Matrix is the public matrix (temporary X25519 public keys plus the public
// Ed25519 receipt keys). The receipt key map is public metadata: it lets each
// sender pin the receipt key of its downstream neighbor. It also means the
// published matrix links a temporary payload key to a receipt key; see Public.
type Matrix struct {
	Rows []torpath.Row

	// Relays is the public selection metadata of the relay submissions used to
	// build this matrix. It is evidence for the filter applied by
	// BuildMatrixConstrained and carries no secret. It is empty for matrices
	// built by the legacy seed-only path.
	Relays []Public

	// Selection is the public selection report: seed, constraints, filter
	// counts and per-relay use counts. It is evidence that the reuse cap,
	// AS-distinctness and eligibility rules were applied. Nil for legacy
	// matrices.
	Selection *torpath.SelectionReport

	// receipts maps string(X25519 public key) -> Ed25519 receipt public key.
	// It is kept out of the row type (torpath.Row cannot be changed here) and
	// is serialized as receipt_pubs.
	receipts map[string][]byte
}

type publicRow struct {
	ClientPub []byte `json:"ClientPub"`
	EntryPub  []byte `json:"EntryPub"`
	MiddlePub []byte `json:"MiddlePub"`
	ExitPub   []byte `json:"ExitPub"`
}

// publicReceipt is one receipt-public-key entry in the published matrix.
type publicReceipt struct {
	Pub        []byte `json:"pub"`
	ReceiptPub []byte `json:"receipt_pub"`
}

// MarshalJSON publishes the four temporary X25519 public keys of each row and
// the public Ed25519 receipt keys. The internal row index is not written: the
// matrix carries no participant ID. Receipt keys are intentionally public
// (documented linkability leak), not hidden.
func (m Matrix) MarshalJSON() ([]byte, error) {
	out := struct {
		Rows           []publicRow              `json:"Rows"`
		ReceiptPubs    []publicReceipt          `json:"receipt_pubs,omitempty"`
		RelayMetadata  []Public                 `json:"relay_metadata,omitempty"`
		RelaySelection *torpath.SelectionReport `json:"relay_selection,omitempty"`
	}{Rows: make([]publicRow, 0, len(m.Rows))}
	for _, r := range m.Rows {
		out.Rows = append(out.Rows, publicRow{ClientPub: r.ClientPub, EntryPub: r.EntryPub, MiddlePub: r.MiddlePub, ExitPub: r.ExitPub})
	}
	for pub, receiptPub := range m.receipts {
		out.ReceiptPubs = append(out.ReceiptPubs, publicReceipt{
			Pub: []byte(pub), ReceiptPub: append([]byte(nil), receiptPub...),
		})
	}
	// The receipt map is a map internally; sort the published entries so the
	// matrix bytes are deterministic for a fixed set of participants.
	sort.Slice(out.ReceiptPubs, func(i, j int) bool {
		return bytes.Compare(out.ReceiptPubs[i].Pub, out.ReceiptPubs[j].Pub) < 0
	})
	if len(m.Relays) > 0 {
		out.RelayMetadata = append([]Public(nil), m.Relays...)
		sort.Slice(out.RelayMetadata, func(i, j int) bool {
			return bytes.Compare(out.RelayMetadata[i].Pub, out.RelayMetadata[j].Pub) < 0
		})
	}
	out.RelaySelection = m.Selection
	return json.Marshal(out)
}

// UnmarshalJSON restores the rows, the public receipt-key map and the public
// relay selection metadata.
func (m *Matrix) UnmarshalJSON(b []byte) error {
	var in struct {
		Rows           []publicRow              `json:"Rows"`
		ReceiptPubs    []publicReceipt          `json:"receipt_pubs"`
		RelayMetadata  []Public                 `json:"relay_metadata"`
		RelaySelection *torpath.SelectionReport `json:"relay_selection"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	m.Rows = make([]torpath.Row, 0, len(in.Rows))
	for _, r := range in.Rows {
		m.Rows = append(m.Rows, torpath.Row{
			ClientPub: r.ClientPub, EntryPub: r.EntryPub,
			MiddlePub: r.MiddlePub, ExitPub: r.ExitPub,
		})
	}
	m.Relays = append([]Public(nil), in.RelayMetadata...)
	m.Selection = in.RelaySelection
	m.receipts = make(map[string][]byte, len(in.ReceiptPubs))
	for _, e := range in.ReceiptPubs {
		if len(e.Pub) == 0 || len(e.ReceiptPub) == 0 {
			continue
		}
		m.receipts[string(e.Pub)] = append([]byte(nil), e.ReceiptPub...)
	}
	return nil
}

// attachReceipts copies the published receipt keys into the in-memory matrix.
// A missing receipt key is tolerated here so old matrices can still be loaded;
// Resolve fails loudly if a needed key is absent.
func attachReceipts(m *Matrix, pubs []Public) {
	m.receipts = make(map[string][]byte, len(pubs))
	for _, p := range pubs {
		if len(p.Pub) == 0 || len(p.ReceiptPub) == 0 {
			continue
		}
		m.receipts[string(p.Pub)] = append([]byte(nil), p.ReceiptPub...)
	}
}

// receiptPubFor returns the pinned Ed25519 receipt key for an X25519 key.
func (m *Matrix) receiptPubFor(pub []byte) ([]byte, error) {
	if m.receipts != nil {
		if r, ok := m.receipts[string(pub)]; ok && len(r) == ed25519.PublicKeySize {
			return append([]byte(nil), r...), nil
		}
	}
	return nil, fmt.Errorf("setup: matrix has no receipt key for X25519 key %x", pub)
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
	m := &Matrix{Rows: n.Rows}
	attachReceipts(m, pubs)
	return m, nil
}

func BuildMatrixPublic(pubs []Public, as []torpath.ASNode) (*Matrix, error) {
	clients, relays := splitPubs(pubs)
	n, err := torpath.PublishMatrix(as, clients, relays, relays, relays)
	if err != nil {
		return nil, err
	}
	m := &Matrix{Rows: n.Rows}
	attachReceipts(m, pubs)
	return m, nil
}

// BuildMatrixConstrained builds the matrix with the per-epoch selection rules
// from torpath: online, minimum stake, positive capacity, three distinct AS
// values per row, no duplicate relay public key in a row, and a per-relay reuse
// cap across all rows. The seed is the deterministic input; the AS quorum
// supplies it in the Scheme C publish path. The returned report is public
// evidence of the filter and of each eligible relay's use count.
//
// The legacy BuildMatrix/BuildMatrixSeeded/BuildMatrixPublic functions are kept
// unchanged for old tests and old artifacts. They do not apply these rules.
func BuildMatrixConstrained(pubs []Public, seed [32]byte, constraints torpath.SelectionConstraints) (*Matrix, *torpath.SelectionReport, error) {
	clients, _ := splitPubs(pubs)
	var relayPubs []Public
	infos := make([]torpath.RelayInfo, 0, len(pubs))
	for _, p := range pubs {
		if p.Client {
			continue
		}
		relayPubs = append(relayPubs, p)
		infos = append(infos, p.RelayInfo())
	}
	n, report, err := torpath.BuildMatrixConstrained(clients, infos, seed, constraints)
	if err != nil {
		return nil, nil, err
	}
	m := &Matrix{Rows: n.Rows, Relays: append([]Public(nil), relayPubs...), Selection: report}
	attachReceipts(m, pubs)
	return m, report, nil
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
		entryReceipt, err := m.receiptPubFor(row.EntryPub)
		if err != nil {
			return nil, err
		}
		exitReceipt, err := m.receiptPubFor(row.ExitPub)
		if err != nil {
			return nil, err
		}
		exitTier, exitOperator := "", ""
		for _, r := range m.Relays {
			if eq(r.Pub, row.ExitPub) {
				exitTier, exitOperator = r.Tier, r.OperatorID
				break
			}
		}
		return matrix.ClientFile{
			Entry:           entry,
			ExitPub:         append([]byte(nil), row.ExitPub...),
			ExitTier:        exitTier,
			ExitOperatorID:  exitOperator,
			ClientPriv:      append([]byte(nil), p.priv.Bytes()...),
			EntryPub:        append([]byte(nil), row.EntryPub...),
			ReceiptPub:      p.ReceiptPub(),
			EntryReceiptPub: entryReceipt,
			ExitReceiptPub:  exitReceipt,
			ReceiptPriv:     append([]byte(nil), p.receiptPriv.Seed()...),
			TUNIP:           p.TUNIP,
			TUNName:         p.TUN,
			MTU:             p.MTU,
		}, nil
	}
	pos := positionOf(row, p.pub)
	if pos < 0 {
		return nil, errors.New("setup: relay not in row")
	}
	rf := matrix.RelayFile{
		Position: pos,
		Listen:   p.IP,
		// LinkPriv/LinkPub are this relay's temporary X25519 keypair. They are
		// used to derive per-link MAC keys with the adjacent participants; the
		// relay still cannot open the client payload unless it is the exit.
		LinkPriv:   append([]byte(nil), p.priv.Bytes()...),
		LinkPub:    append([]byte(nil), p.pub...),
		ReceiptPub: p.ReceiptPub(),
		// Every relay receives the data link of its own position and signs
		// receipts with this key. The seed is a local runtime secret.
		ReceiptPriv: p.receiptPriv.Seed(),
	}
	var prevPub, nextPub []byte
	switch pos {
	case 0:
		rf.Prev = ips[string(row.ClientPub)]
		rf.Next = ips[string(row.MiddlePub)]
		prevPub, nextPub = row.ClientPub, row.MiddlePub
	case 1:
		rf.Prev = ips[string(row.EntryPub)]
		rf.Next = ips[string(row.ExitPub)]
		prevPub, nextPub = row.EntryPub, row.ExitPub
	case 2:
		rf.Prev = ips[string(row.MiddlePub)]
		prevPub = row.MiddlePub
		rf.ExitPriv = append([]byte(nil), p.priv.Bytes()...)
		rf.TUNIP = p.TUNIP
		rf.TUNName = p.TUN
		rf.MTU = p.MTU
	}
	prevReceipt, err := m.receiptPubFor(prevPub)
	if err != nil {
		return nil, err
	}
	rf.PrevReceiptPub = prevReceipt
	rf.PrevPub = append([]byte(nil), prevPub...)
	if nextPub != nil {
		nextReceipt, err := m.receiptPubFor(nextPub)
		if err != nil {
			return nil, err
		}
		rf.NextReceiptPub = nextReceipt
		rf.NextPub = append([]byte(nil), nextPub...)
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
