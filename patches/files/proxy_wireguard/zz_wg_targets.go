package wireguard

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Only ordinary-sized scratch maps are recycled. Never retain an answer
// or share a live index between concurrent dials.
var wgTargetIndexes sync.Pool

// targets belongs to one dial. ips can be shared by concurrent DNS readers.
func wgMergeTargets(targets, ips []netip.Addr, attempts int, v4, v6 bool) []netip.Addr {
	before := len(targets)
	var seen map[netip.Addr]struct{}
	for _, ip := range ips {
		if !(ip.Is4() && v4 || ip.Is6() && v6) {
			continue
		}
		// Keep small answers allocation-light. Index long lists once, even
		// when a late DNS response repeats the entire first answer.
		if seen == nil && len(targets)+len(ips) >= 32 && len(ips) >= 8 {
			// Bound speculative capacity for duplicate-heavy or filtered input.
			size := min(max(len(targets)+len(ips), 32), 512)
			if len(targets) <= 512 {
				seen, _ = wgTargetIndexes.Get().(map[netip.Addr]struct{})
			}
			if seen == nil {
				seen = make(map[netip.Addr]struct{}, size)
			}
			for _, addr := range targets {
				seen[addr] = struct{}{}
			}
		}
		if seen != nil {
			if _, ok := seen[ip]; ok {
				continue
			}
			seen[ip] = struct{}{}
		} else if slices.Contains(targets, ip) {
			continue
		}
		if len(targets) == 0 {
			targets = slices.Grow(targets, min(len(ips), 512))
		}
		targets = append(targets, ip)
	}
	if seen != nil && len(seen) <= 512 {
		clear(seen)
		wgTargetIndexes.Put(seen)
	}
	// Rotate only the untried suffix from [old,new] to [new,old].
	if before > attempts && len(targets) > before {
		slices.Reverse(targets[attempts:before])
		slices.Reverse(targets[before:])
		slices.Reverse(targets[attempts:])
	}
	return targets
}

// Both DNS lanes publish immutable address lists. A single-family answer
// can be reused; a dual-stack answer needs exactly one new backing array.
func wgInterleaveAnswers(v4, v6 []netip.Addr) []netip.Addr {
	if len(v4) == 0 {
		return v6
	}
	if len(v6) == 0 {
		return v4
	}
	out := make([]netip.Addr, 0, len(v4)+len(v6))
	n := min(len(v4), len(v6))
	for i := 0; i < n; i++ {
		out = append(out, v4[i], v6[i])
	}
	out = append(out, v4[n:]...)
	return append(out, v6[n:]...)
}

// One timer per coordinator. Only the select loop calls arm or stop.
// Go 1.23+ guarantees Reset cannot deliver a tick from the previous deadline.
type wgStaggerTimer struct{ timer *time.Timer }

func (t *wgStaggerTimer) arm(delay time.Duration) <-chan time.Time {
	if t.timer == nil {
		t.timer = time.NewTimer(delay)
	} else {
		t.timer.Reset(delay)
	}
	return t.timer.C
}

func (t *wgStaggerTimer) stop() {
	if t.timer != nil {
		t.timer.Stop()
	}
}
