package onioncircuit

import (
	"context"
	"sync"
	"time"
)

// The same single worker owns both directions' voucher pool, pending orders,
// and standby slots. Preparing never holds the data gate. A full, durable
// group is required before starting *any* installation in this direction.
func (s *streamController) rotateBuffered(rev bool, hops []int, dir string) {
	c, f := s.c, s.direction(rev)
	start := time.Now()
	missing, expired := 0, 0
	for _, hop := range hops {
		p := f.next[hop]
		if p != nil && !start.Before(time.Unix(p.grant.ExpiresAt, 0)) {
			f.next[hop] = nil
			expired++
		}
		if f.next[hop] == nil {
			missing++
		}
	}
	if missing > 0 {
		entries := c.popSpareVouchers(missing)
		n := 0
		var err error
		if len(entries) > 0 {
			for _, hop := range hops {
				if f.next[hop] != nil {
					continue
				}
				if err = c.ctx.Err(); err != nil {
					break
				}
				p := &preparedGrant{parent: f.active[hop]}
				_, err = c.fundOrPrepare(hop, dir, entries[n], true, p)
				if err != nil {
					break
				}
				n++
				f.next[hop] = p
			}
			c.returnSpareVouchers(entries[n:])
		}

		s.mu.Lock()
		defer s.mu.Unlock()
		f.ready = false
		close(f.pending)
		f.pending = nil
		f.stats.ExpiredStandby += expired
		f.stats.Grants += n
		f.stats.Prepared += n
		d := time.Since(start)
		f.stats.PrepareUS += d.Microseconds()
		f.stats.RenewUS += d.Microseconds()
		if len(entries) == 0 {
			f.stats.NoVouchers++
			f.empty = true
			return
		}
		if err != nil {
			f.stats.Failures++
			f.failed = true
			return
		}
		f.feedback(d)
		f.ready = true
		left := uint64(0)
		if rev {
			used, limit, _ := c.revRecv.Progress()
			left = limit - used
		} else {
			left = c.fwdSend.QuotaSnapshot().AvailableBytes
		}
		if left < f.stats.Remaining {
			f.stats.OverlapBytes += f.stats.Remaining - left
		}
		f.early = left >= 1200 && time.Now().Unix()+1 < f.expiry
		// Quota may have reached zero while redemption was in flight.
		s.schedule(rev, time.Now(), 0)
		return
	}

	// Freeze only the local forward data producer. The receive loop can
	// still verify meter ACKs, installation replies and closing receipts.
	if !rev {
		s.data.Lock()
		s.mu.Lock()
		f.switching = true
		s.mu.Unlock()
		s.data.Unlock()
	}
	count, expiry, err := s.activateGroup(f, hops, rev)
	s.mu.Lock()
	defer s.mu.Unlock()
	close(f.pending)
	f.pending = nil
	f.switching = false
	f.ready = false
	f.stats.Activated += count
	d := time.Since(start)
	f.stats.RenewUS += d.Microseconds()
	f.stats.ActivateUS += d.Microseconds()
	f.stats.MaxUS = max(f.stats.MaxUS, d.Microseconds())
	if err != nil {
		f.failed = true
		f.stats.Failures++
		return
	}
	if f.early {
		f.stats.ReadyHits++
	}
	f.expiry = expiry
	f.stats.Rounds++
	if rev {
		if used, _, _ := c.revRecv.Progress(); used > 0 {
			s.schedule(true, time.Now(), 0)
		}
	}
}

func (s *streamController) activateGroup(f *forecast, hops []int, rev bool) (int, int64, error) {
	c := s.c
	var expiry int64
	for _, hop := range hops {
		p := f.next[hop]
		if p == nil || p.activate == nil || p.parent != f.active[hop] || p.grant.Verify(time.Now()) != nil ||
			p.grant.VerifyEscrowBacking(c.meterCfg.EscrowPub) != nil {
			return 0, 0, errStandby
		}
		if expiry == 0 || p.grant.ExpiresAt < expiry {
			expiry = p.grant.ExpiresAt
		}
	}
	parallel := false
	if !rev {
		if err := c.fwdSend.CanAcceptRenewal(""); err != nil {
			return 0, 0, err
		}
		ctx, cancel := context.WithTimeout(c.ctx, 300*time.Millisecond)
		err := c.fwdSend.WaitDelivered(ctx, c.sendMeterFlushProbe)
		cancel()
		if err != nil {
			return 0, 0, err
		}
	} else {
		used, limit, _ := c.revRecv.Progress()
		parallel = used == limit
		if err := armFullReceiver(c.revRecv, f.next[0].grant, c.meterCfg.EscrowPub, c.sendMeterAck); err != nil {
			return 0, 0, err
		}
	}
	// Once the client received the entire old reverse grant, all three
	// equal-sized upstream grants have delivered their last cell. The
	// three installs are independent. No goroutine here touches a wallet.
	// An early rollover or forward transition retains the strict ordering.
	install := func(hop int) error {
		if c.ctx.Err() != nil || !time.Now().Before(time.Unix(expiry, 0)) {
			return errStandby
		}
		installed, err := f.next[hop].activate()
		if err != nil {
			return err
		}
		if hop == 0 {
			_, _, hash := c.revRecv.Progress()
			if hash != installed.GrantHash {
				return errStandby
			}
		}
		f.active[hop] = installed.GrantHash
		f.next[hop] = nil
		return nil
	}
	if parallel {
		var wg sync.WaitGroup
		var errs [3]error
		for _, hop := range hops {
			wg.Go(func() { errs[hop] = install(hop) })
		}
		wg.Wait()
		var first error
		count := 0
		for _, err := range errs {
			if err == nil {
				count++
			} else if first == nil {
				first = err
			}
		}
		return count, expiry, first
	}
	for i, hop := range hops {
		if err := install(hop); err != nil {
			return i, 0, err
		}
	}
	return len(hops), expiry, nil
}
