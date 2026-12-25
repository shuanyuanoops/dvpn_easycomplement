package market

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"dvpn-sim/internal/escrow"
)

type localState struct {
	Version  int                 `json:"version"`
	Admin    escrow.EVMAddress   `json:"admin"`
	MinStake uint64              `json:"min_stake"`
	Paused   bool                `json:"paused"`
	Records  []RelayRecord       `json:"records"`
	Evidence map[string][32]byte `json:"status_evidence"`
}

type localStore struct {
	directoryCache
	opts    Options
	path    string
	writeMu sync.Mutex // Serializes snapshot, persistence and publication across account views.
	mu      sync.RWMutex
	state   localState
}

// LocalMarketBackend simulates trusted accounts. Use a single store per file
// and AsAccount for all writers, including the admin.
type LocalMarketBackend struct {
	*localStore
	actor escrow.EVMAddress
}

var _ MarketBackend = (*LocalMarketBackend)(nil)

// OpenLocalMarketBackend initializes an empty file if absent. Persisted policy
// wins over initialMinStake on reopen. An empty path selects in-memory storage.
func OpenLocalMarketBackend(path string, admin escrow.EVMAddress, initialMinStake uint64, opts Options) (*LocalMarketBackend, error) {
	if admin.IsZero() {
		return nil, errors.New("market: zero admin")
	}
	s := localState{Version: 1, Admin: admin, MinStake: initialMinStake, Evidence: make(map[string][32]byte)}
	if path != "" {
		info, err := os.Lstat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if _, err = saveState(path, s); err != nil {
				return nil, err
			}
		case err != nil:
			return nil, err
		case !info.Mode().IsRegular() || info.Mode().Perm() != 0600:
			return nil, errors.New("market: expected private 0600 state file")
		default:
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			var loaded localState
			if json.Unmarshal(data, &loaded) != nil || loaded.Version != 1 || loaded.Admin != admin || loaded.Evidence == nil {
				return nil, errors.New("market: invalid state or admin mismatch")
			}
			// Reject duplicate/unknown fields and short or oversized fixed arrays
			// that encoding/json would otherwise silently pad or truncate.
			canonical, err := json.Marshal(loaded)
			if err != nil || !bytes.Equal(data, canonical) {
				return nil, errors.New("market: noncanonical state")
			}
			seen, keys := map[[32]byte]bool{}, map[[32]byte]bool{}
			for _, r := range loaded.Records {
				if r.validate() != nil || seen[r.NodePub] || r.Status != StatusDeregistered && keys[r.X25519Pub] {
					return nil, errors.New("market: invalid persisted relay or duplicate key")
				}
				seen[r.NodePub] = true
				if r.Status != StatusDeregistered {
					keys[r.X25519Pub] = true
				}
			}
			s = loaded
		}
	}
	return &LocalMarketBackend{&localStore{path: path, state: s, opts: opts}, admin}, nil
}

// committed reports whether rename succeeded even if the final directory
// sync fails. In that case memory must follow the visible file.
func saveState(path string, s localState) (committed bool, err error) {
	if path == "" {
		return true, nil
	}
	data, err := json.Marshal(s)
	if err != nil {
		return false, err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return false, err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".market-*")
	if err != nil {
		return false, err
	}
	defer func() {
		if !committed {
			_ = os.Remove(f.Name())
		}
	}()
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return false, err
	}
	return true, dir.Sync()
}

func (b *LocalMarketBackend) AsAccount(actor escrow.EVMAddress) *LocalMarketBackend {
	return &LocalMarketBackend{b.localStore, actor}
}

func (b *LocalMarketBackend) Close() error { return nil }

var ErrNotFound = errors.New("market: unknown relay")

func (s localState) lookup(n [32]byte) (*RelayRecord, error) {
	for i := range s.Records {
		if s.Records[i].NodePub == n {
			return &s.Records[i], nil
		}
	}
	return nil, ErrNotFound
}

func (s localState) keyFree(key [32]byte) bool {
	if key == ([32]byte{}) {
		return false
	}
	for _, r := range s.Records {
		if r.Status != StatusDeregistered && r.X25519Pub == key {
			return false
		}
	}
	return true
}

func (b *LocalMarketBackend) GetRelay(ctx context.Context, n [32]byte) (RelayRecord, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return RelayRecord{}, err
	}
	r, err := b.state.lookup(n)
	if err != nil {
		return RelayRecord{}, err
	}
	return *r, nil
}

func (b *LocalMarketBackend) ListRelays(ctx context.Context, start, limit uint64) ([]RelayRecord, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	records := b.state.Records
	if start >= uint64(len(records)) {
		return nil, nil
	}
	return slices.Clone(records[start : start+min(limit, uint64(len(records))-start)]), nil
}

func (b *LocalMarketBackend) Refresh(ctx context.Context, in DirectoryInput) error {
	return b.refresh(ctx, in, b.opts, func() (bool, uint64, []RelayRecord, error) {
		b.mu.RLock()
		defer b.mu.RUnlock()
		return b.state.Paused, b.state.MinStake, slices.Clone(b.state.Records), ctx.Err()
	})
}

func (b *LocalMarketBackend) write(ctx context.Context, change func(*localState, time.Time) error) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.actor.IsZero() {
		return ErrUnauthorized
	}
	b.mu.RLock()
	next := b.state
	next.Records = slices.Clone(next.Records)
	next.Evidence = maps.Clone(next.Evidence)
	b.mu.RUnlock()
	now := clock(b.opts.NowFn)()
	if now.Unix() < 0 {
		return errors.New("market: invalid clock")
	}
	if err := change(&next, now); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	committed, err := saveState(b.path, next)
	if committed {
		b.mu.Lock()
		b.invalidate()
		b.state = next
		b.mu.Unlock()
	}
	return err
}

func (b *LocalMarketBackend) RegisterRelay(ctx context.Context, reg RelayRegistration) error {
	if err := reg.validate(); err != nil {
		return err
	}
	return b.write(ctx, func(s *localState, now time.Time) error {
		if _, err := s.lookup(reg.NodePub); err == nil || !s.keyFree(reg.X25519Pub) || s.Paused || reg.VirtualStake < s.MinStake {
			return errors.New("market: registration rejected")
		}
		ts := uint64(now.Unix())
		s.Records = append(s.Records, RelayRecord{RelayRegistration: reg, Operator: b.actor, Status: StatusNormal, RegisteredAt: ts, UpdatedAt: ts})
		return nil
	})
}

func (b *LocalMarketBackend) edit(ctx context.Context, n [32]byte, change func(*localState, *RelayRecord, time.Time) error) error {
	return b.write(ctx, func(s *localState, now time.Time) error {
		r, err := s.lookup(n)
		if err != nil {
			return err
		}
		if r.Status == StatusDeregistered || uint64(now.Unix()) < r.UpdatedAt {
			return errors.New("market: inactive relay or clock regression")
		}
		if err := change(s, r, now); err != nil {
			return err
		}
		r.UpdatedAt = uint64(now.Unix())
		return r.validate()
	})
}

func (b *LocalMarketBackend) UpdateQuote(ctx context.Context, q SignedServiceQuote) error {
	if len(q.Quote.NodePub) != 32 {
		return errors.New("market: invalid quote key")
	}
	return b.edit(ctx, [32]byte(q.Quote.NodePub), func(s *localState, r *RelayRecord, now time.Time) error {
		if s.Paused {
			return ErrPaused
		}
		next, err := q.next(*r, b.actor, now, b.opts.Bands)
		*r = next
		return err
	})
}

func (b *LocalMarketBackend) RotateX25519Key(ctx context.Context, n, key [32]byte) error {
	return b.edit(ctx, n, func(s *localState, r *RelayRecord, _ time.Time) error {
		if r.Operator != b.actor || s.Paused {
			return ErrUnauthorized
		}
		if !s.keyFree(key) {
			return errors.New("market: unavailable transport key")
		}
		r.X25519Pub = key
		return nil
	})
}

func (b *LocalMarketBackend) SetRelayOnline(ctx context.Context, n [32]byte, online bool) error {
	return b.edit(ctx, n, func(s *localState, r *RelayRecord, _ time.Time) error {
		if r.Operator != b.actor || online && (s.Paused || r.Status == StatusRestricted) {
			return ErrUnauthorized
		}
		r.Online = online
		return nil
	})
}

func (b *LocalMarketBackend) SetRelayStatus(ctx context.Context, n [32]byte, status RelayStatus, evidence [32]byte) error {
	return b.edit(ctx, n, func(s *localState, r *RelayRecord, _ time.Time) error {
		if b.actor != s.Admin {
			return ErrUnauthorized
		}
		if status < StatusNormal || status > StatusRestricted {
			return errors.New("market: invalid governance status")
		}
		r.Status = status
		s.Evidence[hexData(n[:])] = evidence
		return nil
	})
}

func (b *LocalMarketBackend) DeregisterRelay(ctx context.Context, n [32]byte) error {
	return b.edit(ctx, n, func(s *localState, r *RelayRecord, _ time.Time) error {
		if b.actor != s.Admin && b.actor != r.Operator {
			return ErrUnauthorized
		}
		r.Status, r.Online = StatusDeregistered, false
		return nil
	})
}

func (b *LocalMarketBackend) SetPaused(ctx context.Context, p bool) error {
	return b.write(ctx, func(s *localState, _ time.Time) error {
		if b.actor != s.Admin {
			return ErrUnauthorized
		}
		s.Paused = p
		return nil
	})
}

func (b *LocalMarketBackend) SetMinStake(ctx context.Context, v uint64) error {
	return b.write(ctx, func(s *localState, _ time.Time) error {
		if b.actor != s.Admin {
			return ErrUnauthorized
		}
		s.MinStake = v
		return nil
	})
}
