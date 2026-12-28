package wireguard

import (
	"net/netip"
	"slices"
)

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
		if seen == nil && len(targets) >= 32 && len(ips) >= 8 {
			// Bound speculative capacity for duplicate-heavy or filtered input.
			size := max(len(targets), min(len(ips), 512))
			seen = make(map[netip.Addr]struct{}, size)
			targets = slices.Grow(targets, size-len(targets))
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
			targets = slices.Grow(targets, min(len(ips), 32))
		}
		targets = append(targets, ip)
	}
	// Rotate only the untried suffix from [old,new] to [new,old].
	if before > attempts && len(targets) > before {
		slices.Reverse(targets[attempts:before])
		slices.Reverse(targets[before:])
		slices.Reverse(targets[attempts:])
	}
	return targets
}
