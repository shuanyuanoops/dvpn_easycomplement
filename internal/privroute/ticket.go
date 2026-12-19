package privroute

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

const (
	// HopTicketFormat identifies one per-hop AS committee authorization ticket.
	HopTicketFormat = "dvpn-sim/hop-ticket/v1"

	// HopTokenSize is the byte length of each independent per-hop random token.
	HopTokenSize = 32

	HopEntry  uint8 = 0
	HopMiddle uint8 = 1
	HopExit   uint8 = 2

	hopTicketDigestDomain = "dvpn-sim/privroute/hop-ticket-digest/v1"
)

// HopTicket authorizes exactly ONE relay hop on a 3-hop circuit without
// revealing the client identity or non-adjacent hops:
//
//   - Hop 0 (Entry):  RelayPub=Entry,  NextPub=Middle, NextAddr=Middle.Addr, Token=token_0 (no Exit, no Client)
//   - Hop 1 (Middle): RelayPub=Middle, NextPub=Exit,   NextAddr=Exit.Addr,   Token=token_1 (no Entry, no Client)
//   - Hop 2 (Exit):   RelayPub=Exit,   NextPub=nil,    NextAddr="",          Token=token_2 (no Entry, no Middle, no Client)
//
// Token values across hops 0, 1, and 2 are independent CSPRNG values so Entry
// and Exit cannot link tickets even if they compare them.
type HopTicket struct {
	Format    string                  `json:"format"`
	Epoch     uint64                  `json:"epoch"`
	DKGHash   string                  `json:"dkg_hash"`
	Hop       uint8                   `json:"hop"`
	RelayPub  []byte                  `json:"relay_pub"`
	NextPub   []byte                  `json:"next_pub,omitempty"`
	NextAddr  string                  `json:"next_addr,omitempty"`
	Token     []byte                  `json:"token"`
	MaxBytes  uint64                  `json:"max_bytes,omitempty"` // optional per-hop quota bound into committee sig
	IssuedAt  int64                   `json:"issued_at"`
	ExpiresAt int64                   `json:"expires_at"`
	Signature *threshold.CommitteeSig `json:"signature,omitempty"`
}

// NewHopToken generates a fresh cryptographically random 32-byte hop token.
func NewHopToken() ([]byte, error) {
	tok := make([]byte, HopTokenSize)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	return tok, nil
}

// ValidateUnsigned checks hop ticket structure and strict hop-isolation rules.
func (t *HopTicket) ValidateUnsigned() error {
	if t == nil {
		return errors.New("privroute: nil hop ticket")
	}
	if t.Format != HopTicketFormat {
		return fmt.Errorf("privroute: unsupported hop ticket format %q", t.Format)
	}
	if t.Epoch == 0 {
		return errors.New("privroute: hop ticket epoch must be positive")
	}
	if _, err := hex.DecodeString(strings.TrimSpace(t.DKGHash)); err != nil || len(strings.TrimSpace(t.DKGHash)) != sha256.Size*2 {
		return errors.New("privroute: hop ticket dkg_hash must be 32-byte hex")
	}
	if len(t.RelayPub) != threshold.PublicKeyLen {
		return fmt.Errorf("privroute: hop ticket relay_pub must be %d bytes", threshold.PublicKeyLen)
	}
	if len(t.Token) != HopTokenSize {
		return fmt.Errorf("privroute: hop ticket token must be %d bytes", HopTokenSize)
	}
	if t.IssuedAt <= 0 || t.ExpiresAt <= t.IssuedAt {
		return fmt.Errorf("privroute: invalid hop ticket window [%d, %d]", t.IssuedAt, t.ExpiresAt)
	}
	switch t.Hop {
	case HopEntry, HopMiddle:
		if len(t.NextPub) != threshold.PublicKeyLen {
			return fmt.Errorf("privroute: hop %d ticket requires 32-byte next_pub", t.Hop)
		}
		if bytes.Equal(t.RelayPub, t.NextPub) {
			return fmt.Errorf("privroute: hop %d ticket next_pub equals relay_pub", t.Hop)
		}
		if strings.TrimSpace(t.NextAddr) == "" {
			return fmt.Errorf("privroute: hop %d ticket requires next_addr", t.Hop)
		}
	case HopExit:
		if len(t.NextPub) != 0 || strings.TrimSpace(t.NextAddr) != "" {
			return errors.New("privroute: exit hop ticket must not carry next_pub or next_addr")
		}
	default:
		return fmt.Errorf("privroute: invalid hop index %d", t.Hop)
	}
	return nil
}

// Digest returns the canonical 32-byte SHA-256 digest signed by the AS committee.
func (t *HopTicket) Digest() ([]byte, error) {
	if err := t.ValidateUnsigned(); err != nil {
		return nil, err
	}
	h := sha256.New()
	writeLP(h, []byte(hopTicketDigestDomain))
	writeLP(h, []byte(t.Format))
	writeU64(h, t.Epoch)
	writeLP(h, []byte(strings.ToLower(strings.TrimSpace(t.DKGHash))))
	_, _ = h.Write([]byte{t.Hop})
	writeLP(h, t.RelayPub)
	writeLP(h, t.NextPub)
	writeLP(h, []byte(t.NextAddr))
	writeLP(h, t.Token)
	if t.MaxBytes > 0 {
		writeU64(h, t.MaxBytes)
	}
	writeI64(h, t.IssuedAt)
	writeI64(h, t.ExpiresAt)
	return h.Sum(nil), nil
}

// Verify checks ticket structure, recipient relay binding (when myPub is
// non-empty), DKG binding, clock freshness (when !now.IsZero()), and the
// 2-of-3 AS committee signature.
func (t *HopTicket) Verify(suite *edwards25519.SuiteEd25519, pubDKG *threshold.PublicDKG, myPub []byte, now time.Time) error {
	if pubDKG == nil {
		return errors.New("privroute: nil public DKG")
	}
	digest, err := t.Digest()
	if err != nil {
		return err
	}
	wantHash, err := pubDKG.HashHex()
	if err != nil {
		return err
	}
	if !strings.EqualFold(t.DKGHash, wantHash) {
		return fmt.Errorf("privroute: hop ticket dkg_hash %q does not match DKG %q", t.DKGHash, wantHash)
	}
	if len(myPub) > 0 && !bytes.Equal(t.RelayPub, myPub) {
		return errors.New("privroute: hop ticket is addressed to a different relay")
	}
	if !now.IsZero() {
		ts := now.Unix()
		if ts < t.IssuedAt || ts > t.ExpiresAt {
			return fmt.Errorf("privroute: hop ticket expired or not yet valid at %d (window [%d,%d])",
				ts, t.IssuedAt, t.ExpiresAt)
		}
	}
	if err := t.Signature.Verify(suite, pubDKG, threshold.CommitteeDomainHopTicket, digest); err != nil {
		return fmt.Errorf("privroute: hop ticket signature: %w", err)
	}
	return nil
}

// TicketReplayGuard enforces single-use acceptance of HopTickets per relay
// while pruning expired tokens to bound memory. When backed by a file path via
// NewPersistentTicketReplayGuard, unexpired accepted tokens are persisted to
// disk so relay restarts do not allow replaying unexpired tickets.
type TicketReplayGuard struct {
	mu   sync.Mutex
	seen map[string]int64 // key -> expiresAt unix seconds
	path string
}

type replayDiskEntry struct {
	Key       string `json:"key"`
	ExpiresAt int64  `json:"expires_at"`
}

// NewTicketReplayGuard returns an empty in-memory replay guard.
func NewTicketReplayGuard() *TicketReplayGuard {
	return &TicketReplayGuard{seen: make(map[string]int64)}
}

// NewPersistentTicketReplayGuard loads unexpired seen tickets from path (if it
// exists) and appends every newly accepted ticket to path (mode 0600).
func NewPersistentTicketReplayGuard(path string, now time.Time) (*TicketReplayGuard, error) {
	if strings.TrimSpace(path) == "" {
		return NewTicketReplayGuard(), nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := now.Unix()
	g := &TicketReplayGuard{
		seen: make(map[string]int64),
		path: path,
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return nil, err
			}
			return g, nil
		}
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e replayDiskEntry
		if json.Unmarshal([]byte(line), &e) != nil || e.Key == "" {
			continue
		}
		if ts <= e.ExpiresAt {
			g.seen[e.Key] = e.ExpiresAt
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return g, nil
}

// Accept records ticket's (epoch, token) if not previously seen and not expired.
// Call this only after HopTicket.Verify succeeds.
func (g *TicketReplayGuard) Accept(t *HopTicket, now time.Time) error {
	if g == nil || t == nil {
		return errors.New("privroute: nil replay guard or ticket")
	}
	if now.IsZero() {
		now = time.Now()
	}
	ts := now.Unix()
	if ts > t.ExpiresAt {
		return errors.New("privroute: ticket already expired")
	}
	key := fmt.Sprintf("%d:%x", t.Epoch, t.Token)
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, exp := range g.seen {
		if ts > exp {
			delete(g.seen, k)
		}
	}
	if _, dup := g.seen[key]; dup {
		return errors.New("privroute: replayed hop ticket token")
	}
	if g.path != "" {
		if err := g.appendLocked(replayDiskEntry{Key: key, ExpiresAt: t.ExpiresAt}); err != nil {
			return fmt.Errorf("privroute: persist replay entry: %w", err)
		}
	}
	g.seen[key] = t.ExpiresAt
	return nil
}

func (g *TicketReplayGuard) appendLocked(e replayDiskEntry) error {
	f, err := os.OpenFile(g.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}
