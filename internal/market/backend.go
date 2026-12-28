package market

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/torpath"
)

type MarketBackend interface {
	RegisterRelay(context.Context, RelayRegistration) error
	GetRelay(context.Context, [32]byte) (RelayRecord, error)
	ListRelays(ctx context.Context, offset, limit uint64) ([]RelayRecord, error)
	UpdateQuote(context.Context, SignedServiceQuote) error
	SetRelayOnline(context.Context, [32]byte, bool) error
	RotateX25519Key(context.Context, [32]byte, [32]byte) error
	SetRelayStatus(context.Context, [32]byte, RelayStatus, [32]byte) error
	DeregisterRelay(context.Context, [32]byte) error
	SetPaused(context.Context, bool) error
	SetMinStake(context.Context, uint64) error
	Refresh(context.Context, DirectoryInput) error
	ExportDirectoryDescriptors(time.Time) []privroute.RelayDescriptor
	Close() error
}

type Options struct {
	Bands TierBands
	NowFn func() time.Time
}

// Endpoints are trusted off-chain configuration, keyed by the current
// X25519 public key. Quotes are keyed by the Ed25519 receipt key.
type DirectoryInput struct {
	Epoch     uint64
	Endpoints map[[32]byte]Endpoint
	Quotes    map[[32]byte]SignedServiceQuote
}
type Endpoint struct{ Addr, Gateway, AS string }

func ASIDHash(as string) [32]byte { return sha256.Sum256([]byte(strings.TrimSpace(as))) }

// VerifiedOffer is a value snapshot of a checked commitment. Refresh it after
// a market change and before issuing a new directory or choosing a path.
type VerifiedOffer struct {
	record   RelayRecord
	epoch    uint64
	from     int64
	minGrant uint64
	band     TierBand
}

func (o VerifiedOffer) Record() RelayRecord   { return o.record }
func (o VerifiedOffer) Epoch() uint64         { return o.epoch }
func (o VerifiedOffer) ValidFrom() int64      { return o.from }
func (o VerifiedOffer) MinGrantBytes() uint64 { return o.minGrant }
func (o VerifiedOffer) Band() TierBand        { return o.band }
func (o VerifiedOffer) ValidAt(now time.Time) bool {
	return !now.IsZero() && o.validAt(now)
}

func (o VerifiedOffer) validAt(now time.Time) bool {
	r := o.record
	unix := now.Unix()
	return o.epoch > 0 && r.Online && (r.Status == StatusNormal || r.Status == StatusWatch) &&
		unix >= 0 && unix >= o.from && uint64(unix) <= r.QuoteValidUntil
}

// VerifyOffer additionally enforces the current governance and tier floors.
// The caller supplies a record and the policy from the same unpaused snapshot.
func VerifyOffer(s SignedServiceQuote, v VerifyOptions, minStake uint64) (VerifiedOffer, error) {
	if v.Record == nil {
		return VerifiedOffer{}, errors.New("market: missing relay anchor")
	}
	now := clock(v.NowFn)()
	v.NowFn = func() time.Time { return now }
	if err := s.Verify(v); err != nil {
		return VerifiedOffer{}, err
	}
	band, _ := v.Bands.band(s.Quote.Tier)
	o := VerifiedOffer{*v.Record, v.Epoch, s.Quote.ValidFrom, s.Quote.MinGrantBytes, band}
	if !o.validAt(now) || o.record.VirtualStake < max(minStake, band.MinStake) {
		return VerifiedOffer{}, errors.New("market: relay not eligible")
	}
	return o, nil
}

type entry struct {
	offer VerifiedOffer
	relay privroute.RelayDescriptor
}

// Views share invalidation. A failed or superseded refresh cannot republish a
// stale snapshot. Neither signature checks nor RPCs hold the snapshot lock.
type directoryCache struct {
	mu         sync.RWMutex
	generation uint64
	entries    []entry
}

func (c *directoryCache) invalidate() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	c.entries = nil
	return c.generation
}

func (c *directoryCache) refresh(ctx context.Context, in DirectoryInput, opts Options, load func() (bool, uint64, []RelayRecord, error)) error {
	gen := c.invalidate()
	if in.Epoch == 0 {
		return errors.New("market: missing directory epoch")
	}
	paused, minStake, records, err := load()
	if err != nil {
		return err
	}
	if paused {
		return nil
	}
	now := clock(opts.NowFn)()
	var entries []entry
	for _, r := range records {
		ep, ok := in.Endpoints[r.X25519Pub]
		if !ok || ASIDHash(ep.AS) != r.ASIDHash {
			continue
		}
		quote, ok := in.Quotes[r.NodePub]
		if !ok {
			continue
		}
		offer, err := VerifyOffer(quote, VerifyOptions{in.Epoch, func() time.Time { return now }, opts.Bands, &r}, minStake)
		if err != nil {
			continue
		}
		status := torpath.StatusNormal
		if r.Status == StatusWatch {
			status = torpath.StatusWatch
		}
		d := privroute.RelayDescriptor{
			Pub: r.X25519Pub[:], ReceiptPub: r.NodePub[:], Addr: ep.Addr, Gateway: ep.Gateway, AS: strings.TrimSpace(ep.AS),
			OperatorID: r.Operator.Hex(), Tier: r.Tier, Stake: r.VirtualStake, MaxPaths: int(r.MaxPaths),
			MaxBytes: r.MaxBytes, Price: r.PricePerByte, Status: status,
		}
		if d.Validate() == nil {
			entries = append(entries, entry{offer, d})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return bytes.Compare(a.relay.Pub, b.relay.Pub) })
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if gen != c.generation {
		return errors.New("market: snapshot changed during refresh")
	}
	c.entries = entries
	return nil
}

func (c *directoryCache) ExportDirectoryDescriptors(now time.Time) []privroute.RelayDescriptor {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []privroute.RelayDescriptor
	for _, e := range c.entries {
		if !e.offer.validAt(now) {
			continue
		}
		d := e.relay
		d.Pub, d.ReceiptPub = bytes.Clone(d.Pub), bytes.Clone(d.ReceiptPub)
		out = append(out, d)
	}
	return out
}

// LookupVerifiedOffer returns the verified offer for nodePub from the latest
// directory snapshot if present and still valid at now.
func (c *directoryCache) LookupVerifiedOffer(nodePub [32]byte, now time.Time) (VerifiedOffer, bool) {
	if now.IsZero() {
		return VerifiedOffer{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, e := range c.entries {
		if e.offer.record.NodePub == nodePub {
			if !e.offer.validAt(now) {
				return VerifiedOffer{}, false
			}
			return e.offer, true
		}
	}
	return VerifiedOffer{}, false
}

// ExportVerifiedOffers returns value snapshots of all verified offers from the
// latest directory snapshot that remain valid at now.
func (c *directoryCache) ExportVerifiedOffers(now time.Time) []VerifiedOffer {
	if now.IsZero() {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []VerifiedOffer
	for _, e := range c.entries {
		if !e.offer.validAt(now) {
			continue
		}
		out = append(out, e.offer)
	}
	return out
}
