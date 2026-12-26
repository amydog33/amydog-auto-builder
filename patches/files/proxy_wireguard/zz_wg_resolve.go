package wireguard

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// One resolver per tunnel. Cache and flight decisions are made under the
// same lock. Published address lists are immutable, including during promotion.
type wgResolver struct {
	// Shared by all destinations on this tunnel. Only fallback dials use it.
	fallbackSlots chan struct{}
	mu            sync.Mutex
	cache         map[string]wgAnswer
	flights       map[string]*wgLookup
	lastSlow      time.Time
}

type wgAnswer struct {
	// The lookup and its cached answer must elect the same trial.
	trial                           *wgFallbackTrial
	ips                             []netip.Addr
	freshUntil, expires, retryAfter time.Time
	winner                          wgDialSample
}

type wgDialSample struct {
	ip      netip.Addr
	port    uint16
	elapsed time.Duration
	at      time.Time
}

type wgLookup struct {
	// One trial per shared refresh. Further callers wait for proof that the
	// queued address works before adding load to a congested tunnel.
	trial        *wgFallbackTrial // published with final by closing done
	ready, done  chan struct{}
	first, final []netip.Addr
	err          error
	winner       wgDialSample // guarded by wgResolver.mu, including before final publication
}

type wgFamily struct {
	ips []netip.Addr
	ttl uint32
	err error
}

func (n *Net) queryFamily(ctx context.Context, host string, typ dnsmessage.Type) wgFamily {
	if len(n.dnsServers) == 0 {
		return wgFamily{err: &net.DNSError{Err: errNoAnswerFromDNSServer.Error(), Name: host}}
	}
	p, srv, err := n.tryOneName(ctx, strings.TrimSuffix(host, ".")+".", typ)
	if err != nil {
		return wgFamily{err: err}
	}
	answer := wgFamily{ttl: 180}
	for {
		h, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			return answer
		}
		if err == nil {
			switch {
			case h.Class != dnsmessage.ClassINET || h.Type != typ:
				err = p.SkipAnswer()
			case typ == dnsmessage.TypeA:
				var a dnsmessage.AResource
				a, err = p.AResource()
				answer.ips = append(answer.ips, netip.AddrFrom4(a.A))
				answer.ttl = min(answer.ttl, h.TTL)
			default:
				var a dnsmessage.AAAAResource
				a, err = p.AAAAResource()
				answer.ips = append(answer.ips, netip.AddrFrom16(a.AAAA))
				answer.ttl = min(answer.ttl, h.TTL)
			}
		}
		if err != nil {
			return wgFamily{err: &net.DNSError{Err: errCannotUnmarshalDNSMessage.Error(), Name: host, Server: srv}}
		}
	}
}

// first is published by closing ready, final and err by closing done. The
// grace period limits foreground delay only; the DNS budget bounds both lanes.
func (n *Net) resolve(ctx context.Context, host string, f *wgLookup) {
	ctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	answers := make(chan wgFamily, 2)
	lanes := 0
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		if typ == dnsmessage.TypeA && !n.hasV4 || typ == dnsmessage.TypeAAAA && !n.hasV6 {
			continue
		}
		lanes++
		go func() { answers <- n.queryFamily(ctx, host, typ) }()
	}
	var v4, v6 []netip.Addr
	var err error
	var grace <-chan time.Time
	ttl := uint32(180)
	partial := false
	for lanes > 0 {
		select {
		case <-ctx.Done():
			partial, lanes, err = true, 0, wgLookupError(ctx, host)
		case a := <-answers:
			lanes--
			if len(a.ips) == 0 {
				if de, ok := a.err.(*net.DNSError); !ok || !de.IsNotFound {
					partial = true
				}
				if err == nil {
					err = a.err
				}
				continue
			}
			ttl = min(ttl, a.ttl)
			wait := 35 * time.Millisecond
			if a.ips[0].Is4() {
				v4 = a.ips
			} else {
				v6 = a.ips
				wait = 45 * time.Millisecond
			}
			if lanes > 0 {
				grace = time.After(wait)
			}
		case <-grace:
			f.first = slices.Concat(v4, v6)
			close(f.ready)
			grace = nil
		}
	}
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			f.final = append(f.final, v4[i])
		}
		if i < len(v6) {
			f.final = append(f.final, v6[i])
		}
	}
	r := &n.resolver
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.flights, host)
	if len(f.final) > 0 {
		now := time.Now()
		if r.cache == nil {
			r.cache = make(map[string]wgAnswer)
		}
		if _, exists := r.cache[host]; !exists && len(r.cache) >= 512 {
			for k, v := range r.cache {
				if !now.Before(v.expires) {
					delete(r.cache, k)
				}
			}
			for k := range r.cache {
				if len(r.cache) < 512 {
					break
				}
				delete(r.cache, k)
			}
		}
		fresh := time.Duration(max(ttl, 60)) * time.Second
		if partial {
			fresh = 5 * time.Second
		}
		if f.winner.ip.IsValid() {
			f.final = wgPrefer(f.final, f.winner.ip)
		}
		// Share one trial across early DNS waiters, callers receiving both
		// families at once and the first burst of cache hits. Do not retain
		// the lookup, its partial answers or its notification channels.
		if len(f.final) >= 4 && len(v4) != 0 && len(v6) != 0 {
			f.trial = &wgFallbackTrial{}
		}
		r.cache[host] = wgAnswer{ips: f.final, trial: f.trial, freshUntil: now.Add(fresh), expires: now.Add(10 * time.Minute), retryAfter: now.Add(5 * time.Second), winner: f.winner}
	} else {
		if err == nil {
			err = &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
		}
		f.err = err
	}
	close(f.done)
	if f.first == nil {
		close(f.ready)
	}
}

// A stalled dial may request one early refresh. Concurrent callers join the
// same flight; a recently queried name cannot generate a storm of retries.
func (n *Net) lookupFlight(ctx context.Context, host string, refresh bool) (wgAnswer, *wgLookup) {
	r := &n.resolver
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	a, ok := r.cache[host]
	if ok && !now.Before(a.expires) {
		delete(r.cache, host)
		a = wgAnswer{}
	}
	if f := r.flights[host]; f != nil {
		return a, f
	}
	if len(a.ips) > 0 && (now.Before(a.retryAfter) || !refresh && now.Before(a.freshUntil)) {
		return a, nil
	}
	if len(a.ips) > 0 {
		a.trial = nil // A failed refresh must not revive a previous trial.
		a.retryAfter = now.Add(5 * time.Second)
		r.cache[host] = a
	}
	if r.flights == nil {
		r.flights = make(map[string]*wgLookup)
	}
	f := &wgLookup{ready: make(chan struct{}), done: make(chan struct{})}
	r.flights[host] = f
	go n.resolve(context.WithoutCancel(ctx), host, f)
	return a, f
}

func (n *Net) resolveHost(ctx context.Context, host string) (wgAnswer, *wgLookup, error) {
	if ctx.Err() != nil {
		return wgAnswer{}, nil, wgLookupError(ctx, host)
	}
	if n.hasV4 || n.hasV6 {
		if ip, err := netip.ParseAddr(host); err == nil {
			return wgAnswer{ips: []netip.Addr{ip.WithZone("")}}, nil, nil
		}
		if isDomainName(host) {
			a, f := n.lookupFlight(ctx, host, false)
			if len(a.ips) > 0 {
				return a, f, nil
			}
			select {
			case <-ctx.Done():
				return wgAnswer{}, nil, wgLookupError(ctx, host)
			case <-f.ready:
				select {
				case <-f.done:
					return wgAnswer{ips: f.final, trial: f.trial}, nil, f.err
				default:
					return wgAnswer{ips: f.first}, f, nil
				}
			}
		}
	}
	return wgAnswer{}, nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
}

func wgLookupError(ctx context.Context, host string) error {
	return &net.DNSError{UnwrapErr: ctx.Err(), Err: ctx.Err().Error(), Name: host, IsTimeout: ctx.Err() == context.DeadlineExceeded}
}

func (n *Net) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	a, _, err := n.resolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]string, len(a.ips))
	for i, ip := range a.ips {
		ips[i] = ip.String()
	}
	return ips, nil
}

// Reorder only the current answer. An old winner cannot restore expired IPs,
// drop a late family, or extend the DNS lifetime.
func (r *wgResolver) promote(host string, sample wgDialSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.flights[host]; f != nil {
		f.winner = sample
	}
	if a, ok := r.cache[host]; ok && slices.Contains(a.ips, sample.ip) {
		a.ips = wgPrefer(a.ips, sample.ip)
		a.winner = sample
		r.cache[host] = a
	}
}

func wgPrefer(ips []netip.Addr, ip netip.Addr) []netip.Addr {
	if i := slices.Index(ips, ip); i > 0 {
		ips = slices.Clone(ips)
		// Moving a later address of the leading family to the front must
		// not push the other family behind two or more consecutive SYNs.
		// Keep its slots when possible, rotating only same-family peers.
		if ips[0].Is4() == ip.Is4() {
			for j := i - 1; j >= 0; j-- {
				if ips[j].Is4() == ip.Is4() {
					ips[i] = ips[j]
					i = j
				}
			}
		} else {
			copy(ips[1:i+1], ips[:i])
		}
		ips[0] = ip
	}
	return ips
}
