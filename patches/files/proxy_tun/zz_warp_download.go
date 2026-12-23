package tun

import (
	"sync"
	"sync/atomic"
	"time"
)

// Allow a 64 KiB response plus framing before a delivery sample is available.
// The receive buffer, send congestion window and ACK policy stay independent.
const warpInitialDownload = 68 << 10

// Only the four most recent bulk flows on this stack participate. Keep no
// connection pointers or addresses. A short response need not take the lock.
type warpStreams struct {
	total atomic.Uint64
	mu    sync.Mutex
	next  uint64
	flows [4]warpActivity
}

type warpActivity struct {
	id uint64
	at time.Time
}

// c.mu protects all fields. limit == 0 leaves upstream window handling intact.
type warpDownload struct {
	id, previous  uint64
	since, peakAt time.Time
	peak          int64
	sample, limit int32
}

// Called only on completion of an active open. The unscaled SYN did not ACK
// the peer's random initial sequence or advertise a scaled buffer yet.
func (c *tcpConn) startDownload() {
	if warpRemoteBuildProfile == "high-throughput" && c.stack.stamps && c.rcvShift != 0 {
		c.download.limit = warpInitialDownload
		c.rcvAcked, c.rcvAdvertised = c.rcvNxt, 0
	}
}

func (c *tcpConn) resetDownload() {
	if c.download.limit == 0 {
		return
	}
	// Retain the advertised right edge. Invalidate samples from the old path.
	c.download = warpDownload{limit: warpInitialDownload}
	s := &c.stack.streams
	s.mu.Lock()
	clear(s.flows[:])
	s.mu.Unlock()
}

// Only ever lock in the order connection -> tracker. Nothing here references
// another connection or the stack's connection table.
func (s *warpStreams) active(d *warpDownload, now time.Time, age time.Duration) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.id == 0 {
		s.next++
		d.id = s.next
	}
	slot, oldest, count := -1, 0, int64(1)
	for i, a := range s.flows {
		if a.id == d.id {
			slot = i
		} else if a.id != 0 && now.Sub(a.at) < age {
			count++
		}
		if a.at.Before(s.flows[oldest].at) {
			oldest = i
		}
	}
	if slot < 0 {
		slot = oldest
	}
	s.flows[slot] = warpActivity{d.id, now}
	return min(count, int64(len(s.flows)))
}

// Measure accepted bytes, never duplicate packets or a backlog released by
// a repaired gap. lastRxAt is the existing receive timestamp, under c.mu.
func (c *tcpConn) sampleDownload(size int, contiguous bool) {
	d := &c.download
	if d.limit == 0 || size == 0 {
		return
	}
	now := c.lastRxAt
	base := c.minRTT
	if base <= 0 {
		base = 200 * time.Millisecond // no clean RTT after a retry or roam
	}
	base = min(max(base, 20*time.Millisecond), time.Second)
	s := &c.stack.streams
	total := s.total.Add(uint64(size))
	span := now.Sub(d.since)
	if !contiguous || d.since.IsZero() || span > max(base, 120*time.Millisecond) {
		d.since, d.previous, d.sample = now, total, 0
		return
	}
	d.sample += int32(size)
	if d.sample < 24<<10 {
		return
	}
	// Include interleaved traffic before sharing the bandwidth-delay product.
	// Bound the contribution of other flows and discount compressed arrivals.
	delivered := min(total-d.previous, uint64(len(s.flows))*uint64(d.sample))
	bdp := int64(delivered) * int64(base) / int64(max(span, time.Millisecond))
	if bdp > d.peak || now.Sub(d.peakAt) > 2*base {
		d.peak, d.peakAt = bdp, now
	}
	// Leave headroom for ACK spacing and for recently active flows that have
	// already finished. Expire those flows without timers or goroutines.
	flows := s.active(d, now, max(3*base/2, 280*time.Millisecond))
	goal := d.peak * 9 / 8
	if flows == 2 {
		goal = d.peak * 19 / 16 / flows
	} else if flows > 2 {
		goal = d.peak * 23 / 16 / flows
	}
	// One compressed receive batch cannot open the full remote window.
	d.limit = max(warpInitialDownload, int32(min(goal, int64(c.window), 2*int64(d.limit))))
	d.since, d.previous, d.sample = now, total, 0
}

func (c *tcpConn) downloadTarget() int32 {
	if c.download.limit == 0 {
		return c.window
	}
	return c.download.limit
}

func (c *tcpConn) downloadWindow(room int32) int32 {
	if c.download.limit == 0 {
		return room
	}
	// Do not retract space already offered to the sender when the estimate
	// decreases. Round the remaining promise up, available buffer space down.
	step := int32(1) << c.rcvShift
	remaining := c.rcvAdvertised - int32(c.rcvNxt-c.rcvAcked)
	window := max(c.download.limit, (remaining+step-1)&-step)
	return min(room, window, 65535*step) & -step
}
