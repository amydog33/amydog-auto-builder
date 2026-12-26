package wireguard

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// The first stalled caller sets target and ready under wgResolver.mu.
// Only that caller can close ready, and only after a successful handoff.
type wgFallbackTrial struct {
	target netip.AddrPort
	ready  chan struct{}
	winner netip.Addr // published by closing ready
}

// The coordinator owns all candidate ordering and deadlines. An unbuffered
// handoff gives every successful connection exactly one owner, even on cancel.
func (n *Net) dialResolvedTCP(ctx context.Context, host string, port uint16, v4, v6 bool) (conn net.Conn, err error) {
	start := time.Now()
	a, flight, err := n.resolveHost(ctx, host)
	dnsWait := time.Since(start)
	attempts, late := 0, 0
	defer func() {
		if elapsed := time.Since(start); elapsed >= 2*time.Second && ctx.Err() != context.Canceled {
			n.resolver.mu.Lock()
			log := n.resolver.lastSlow.IsZero() || time.Since(n.resolver.lastSlow) >= 5*time.Second
			if log {
				n.resolver.lastSlow = time.Now()
			}
			n.resolver.mu.Unlock()
			if log {
				errors.LogWarning(ctx, "[WG-DIAL-SLOW] total=", elapsed.Round(time.Millisecond), " initialDNS=", dnsWait.Round(time.Millisecond), " attempts=", attempts, " lateIPs=", late, " connected=", conn != nil)
			}
		}
	}()
	if err != nil {
		return nil, &net.OpError{Op: "dial", Err: err}
	}
	const maxConc = 4
	const stagger = 220 * time.Millisecond
	var targets []netip.Addr
	add := func(ips []netip.Addr) int {
		before := len(targets)
		for _, ip := range ips {
			if (ip.Is4() && v4 || ip.Is6() && v6) && !slices.Contains(targets, ip) {
				targets = append(targets, ip)
			}
		}
		// Prefer new answers over untried stale IPs, keeping the attempted prefix
		// fixed so that an address can never be launched twice.
		if before > attempts && len(targets) > before {
			targets = slices.Concat(targets[:attempts], targets[before:], targets[attempts:before])
		}
		return len(targets) - before
	}
	add(a.ips)
	var early <-chan struct{}
	winner := a.winner
	if flight != nil {
		// A previous caller may already have connected while the second
		// family is still resolving. A refresh can also have a usable first
		// answer before this dial starts. Snapshot it before the first SYN.
		select {
		case <-flight.ready:
			n.resolver.mu.Lock()
			winner = flight.winner
			n.resolver.mu.Unlock()
			if !a.expires.IsZero() {
				late += add(flight.first)
			}
			if winner.port == port && time.Since(winner.at) < 5*time.Second {
				targets = wgPrefer(targets, winner.ip)
			}
		default:
			early = flight.ready
			winner = wgDialSample{}
		}
	}
	canRefresh := !a.retryAfter.IsZero() && !time.Now().Before(a.retryAfter) && flight == nil
	if len(targets) == 1 && flight == nil && !canRefresh {
		attempts = 1
		c, e := n.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(targets[0], port))
		if ctx.Err() != nil {
			e = &net.OpError{Op: "dial", Err: ctx.Err()}
		}
		if e != nil && c != nil {
			_ = c.Close()
			c = nil
		}
		return c, e
	}
	type result struct {
		fallback bool
		c        net.Conn
		sample   wgDialSample
		err      error
	}
	results := make(chan result)
	race, cancel := context.WithCancel(ctx)
	defer cancel()
	// A shared permit must never consume a regular slot. In particular,
	// the sixth IP can start as soon as any ordinary attempt fails.
	inFlight := 0
	fallbackActive := false
	var next time.Time
	// Keep a slot briefly available for pending DNS. Do not let a silent
	// resolver consume the remaining deadline or starve a fourth address.
	reserveUntil := time.Now().Add(1200 * time.Millisecond)
	deadline, bounded := ctx.Deadline()
	if bounded && time.Until(deadline) < 2400*time.Millisecond {
		reserveUntil = time.Now().Add(time.Until(deadline) / 2)
	}
	// A single stale address can hold the first slot for the entire caller
	// deadline. Never cancel it just because it disappeared from DNS: the
	// old address may still be the only reachable one after a lost SYN.
	stale := flight != nil && len(a.ips) == 1 && !a.expires.IsZero() && !time.Now().Before(a.freshUntil) && v4 && v6 && n.hasV4 && n.hasV6
	var rescue <-chan time.Time
	var pending *wgFallbackTrial
	// Only use a complete dual-stack answer while it is too recent for
	// another refresh. A partial answer can opt in once DNS finishes.
	eligible := func() bool {
		return v4 && v6 && len(targets) > maxConc && (!bounded || time.Until(deadline) >= 2*time.Second)
	}
	if flight == nil && !canRefresh && a.trial != nil && eligible() {
		pending = a.trial
	}
	var proven <-chan struct{}
	var permit, shared chan struct{}
	var leader, follower *wgFallbackTrial
	var confirmedIndex int
	var solo netip.Addr
	launch := func(slot chan struct{}) {
		ip := targets[attempts]
		limited := len(targets) > 1
		if !limited {
			solo = ip
		}
		remaining := len(targets) - attempts
		waves := (remaining + maxConc - 1) / maxConc
		attempts++
		if slot == nil {
			inFlight++
		} else {
			fallbackActive = true
		}
		delay := stagger
		// On warm bursts a fixed 220 ms timer launches a second SYN on every
		// healthy 300 ms connection. Only adapt the first head start, for a
		// recently proven IP with ample caller budget. Failures bypass it.
		if attempts == 1 && ip == winner.ip && port == winner.port && time.Since(winner.at) < 5*time.Second &&
			(!bounded || time.Until(deadline) >= 2*time.Second) {
			delay = max(stagger, min(320*time.Millisecond, winner.elapsed+20*time.Millisecond))
		}
		next = time.Now().Add(delay)
		go func() {
			if slot != nil {
				defer func() { <-slot }()
			}
			dialCtx := race
			if limited {
				budget := 4 * time.Second
				if until, ok := race.Deadline(); ok {
					budget = min(budget, time.Until(until)/time.Duration(waves))
				}
				var stop context.CancelFunc
				dialCtx, stop = context.WithTimeout(race, budget)
				defer stop()
			}
			sent := time.Now()
			c, e := n.DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(ip, port))
			sample := wgDialSample{ip: ip, port: port, elapsed: time.Since(sent), at: time.Now()}
			select {
			case results <- result{fallback: slot != nil, c: c, sample: sample, err: e}:
			case <-race.Done():
				if c != nil {
					_ = c.Close()
				}
			}
		}()
	}
	var refresh <-chan time.Time
	if canRefresh {
		refresh = time.After(time.Second)
	}
	var firstErr error
	refreshNow := func() {
		refresh = nil
		current, f := n.lookupFlight(ctx, host, true)
		late += add(current.ips)
		flight = f
		if f != nil {
			early = f.ready
		}
	}
	for {
		if ctx.Err() != nil {
			return nil, &net.OpError{Op: "dial", Err: ctx.Err()}
		}
		var tick <-chan time.Time
		limit := maxConc
		// A stale single address can occupy one ordinary slot while a full
		// dual-stack refresh adds a long tail. Once that tail is known and the
		// first wave has been committed, one extra ordinary attempt lets the
		// queue turn over without shortening the earlier candidates' budgets.
		// Short answers and ordinary refreshes retain the four-dial cap.
		if stale && len(targets) >= maxConc+5 && attempts >= maxConc {
			limit++
		}
		if attempts < len(targets) && inFlight < limit {
			delay := time.Until(next)
			// Three cached IPs have already stalled. Let the shared refresh
			// compete before the last slot is committed to a fourth old IP.
			if inFlight == maxConc-1 && refresh != nil && delay <= 0 && time.Now().Before(reserveUntil) {
				refreshNow()
				continue
			}
			if inFlight == maxConc-1 && flight != nil && !next.IsZero() {
				// New addresses from the first refresh reply can all be from
				// the stalled family. Leave room for the other reply for at
				// most one extra stagger. Never delay a usable alternate family.
				if late == 0 {
					delay = max(delay, time.Until(reserveUntil))
				} else if v4 && v6 && n.hasV4 && n.hasV6 && attempts == inFlight &&
					(!bounded || time.Until(deadline) >= 2*time.Second) && wgSameFamily(targets[:attempts+1]) {
					delay = max(delay, min(time.Until(reserveUntil), time.Until(next.Add(stagger))))
				}
			}
			if delay <= 0 || inFlight == 0 {
				launch(nil)
				continue
			}
			tick = time.After(delay)
		}
		if inFlight == 0 && !fallbackActive && flight == nil {
			if refresh != nil {
				refreshNow()
				continue
			}
			if firstErr == nil {
				firstErr = &net.OpError{Op: "dial", Err: errNoSuitableAddress}
			}
			return nil, firstErr
		}
		// Arm only after the fourth SYN. A slow DNS reply must neither
		// consume the timer before that point nor bypass the usual stagger.
		if pending != nil && rescue == nil && attempts == maxConc && inFlight == maxConc {
			rescue = time.After(max(time.Until(start.Add(1200*time.Millisecond)), time.Until(next)))
		}
		var done <-chan struct{}
		if flight != nil {
			done = flight.done
		}
		select {
		case <-ctx.Done():
		case <-rescue:
			rescue = nil
			if attempts == maxConc && inFlight == maxConc && attempts < len(targets) && ctx.Err() == nil {
				target := netip.AddrPortFrom(targets[attempts], port)
				n.resolver.mu.Lock()
				if n.resolver.fallbackSlots == nil {
					n.resolver.fallbackSlots = make(chan struct{}, 8)
				}
				shared = n.resolver.fallbackSlots
				if pending.ready == nil {
					pending.target = target
					pending.ready = make(chan struct{})
					leader = pending
					permit = shared
				} else if pending.target == target {
					follower = pending
					proven = pending.ready
				}
				n.resolver.mu.Unlock()
			}
			pending = nil
		case <-proven:
			proven = nil
			confirmedIndex = slices.Index(targets[attempts:], follower.winner)
			if confirmedIndex >= 0 {
				permit = shared
			}
		case permit <- struct{}{}:
			if ctx.Err() != nil {
				<-permit
			} else {
				// Do not move the original candidate until the permit is ours.
				// If a regular slot frees first, it keeps the original queue.
				if confirmedIndex > 0 {
					rest := targets[attempts:]
					copy(rest[1:confirmedIndex+1], rest[:confirmedIndex])
					rest[0] = follower.winner
				}
				launch(permit)
			}
			permit = nil
		case <-tick:
		case <-refresh:
			refreshNow()
		case <-early:
			early = nil
			late += add(flight.first)
		case <-done:
			late += add(flight.final)
			// A cold lookup has no cached expiry. For stale refreshes,
			// require that the complete answer displaced the lone old IP.
			if flight.trial != nil && eligible() && (a.expires.IsZero() ||
				stale && !slices.Contains(flight.final, a.ips[0])) {
				pending = flight.trial
			}
			if firstErr == nil {
				firstErr = flight.err
			}
			flight = nil
			early = nil
		case r := <-results:
			// A free ordinary slot takes priority over an extra permit. The
			// unbuffered results channel still owns cancellation and cleanup.
			permit = nil
			proven = nil
			if r.fallback {
				fallbackActive = false
			} else {
				inFlight--
				if r.sample.ip == solo {
					solo = netip.Addr{}
				}
			}
			if r.c != nil && r.err == nil && ctx.Err() == nil {
				cancel()
				n.resolver.promote(host, r.sample)
				if leader != nil && (r.fallback || leader.target.Addr() == r.sample.ip) {
					leader.winner = r.sample.ip
					close(leader.ready)
				}
				return r.c, nil
			}
			if r.c != nil {
				_ = r.c.Close()
			}
			if firstErr == nil {
				firstErr = r.err
			}
			// One immediate rejection may advance the elected trial by one
			// address. Never multiply silent timeouts or wake other callers
			// without a successful connection to their exact IP and port.
			if r.fallback && leader != nil && r.err != nil && r.sample.elapsed < stagger &&
				attempts == maxConc+1 && attempts < len(targets) && inFlight == maxConc &&
				ctx.Err() == nil && (!bounded || time.Until(deadline) >= 2*time.Second) {
				permit = shared
			}
			next = time.Time{}
		}
	}
}

func wgSameFamily(ips []netip.Addr) bool {
	for _, ip := range ips[1:] {
		if ip.Is4() != ips[0].Is4() {
			return false
		}
	}
	return true
}
