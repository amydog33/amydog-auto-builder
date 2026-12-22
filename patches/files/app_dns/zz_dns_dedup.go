package dns

import (
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
)

// [DNS-ANTI-POISON-V5.9.26] [DNS-DE-DUP-KEY-V5.9.73]
// Clients are configured by RequireFeatures callbacks. Wait until the first
// query to read their final settings, then share only immutable configuration.
type dnsClientPlan struct {
	once     sync.Once
	group    []int
	fallback []*Client
}

type dnsClientKey struct {
	name, tag                   string
	finalQuery, checkSystem     bool
	hasOption, ipv4, ipv6, fake bool
}

func (c *Client) hasIPFilter() bool {
	return c.expectedIPs != nil || c.unexpectedIPs != nil
}

func (s *DNS) initClientPlan() {
	p := &s.clientPlan
	p.group = make([]int, len(s.clients))
	var groups map[dnsClientKey]int
	for i, c := range s.clients {
		// A filtered client only deduplicates against repeated hits on itself.
		p.group[i] = i
		if c.hasIPFilter() || (c.skipFallback && s.domainMatcher == nil) {
			continue
		}
		key := dnsClientKey{name: c.Name(), tag: c.tag, finalQuery: c.finalQuery, checkSystem: c.checkSystem}
		if opt := c.ipOption; opt != nil {
			key.hasOption, key.ipv4, key.ipv6, key.fake = true, opt.IPv4Enable, opt.IPv6Enable, opt.FakeEnable
		}
		if groups == nil {
			groups = make(map[dnsClientKey]int, len(s.clients))
		}
		if id, ok := groups[key]; ok {
			p.group[i] = id
		} else {
			groups[key] = i
		}
	}
	p.fallback = s.appendFallback(make([]*Client, 0, len(s.clients)), make([]bool, len(s.clients)))
}

func (s *DNS) appendFallback(clients []*Client, used []bool) []*Client {
	for i, c := range s.clients {
		id := s.clientPlan.group[i]
		if c.skipFallback || used[id] {
			continue
		}
		used[id] = true
		clients = append(clients, c)
		if c.finalQuery {
			break
		}
	}
	return clients
}

// Return only the rule prefix actually visited, including duplicate matches
// but excluding everything beyond a final query, for the debug log.
func (s *DNS) priorityClients(matches []uint32) ([]*Client, []uint32) {
	slices.Sort(matches)
	firstIdx := s.matcherInfos[matches[0]].clientIdx
	first := s.clients[firstIdx]
	if first.finalQuery {
		return []*Client{first}, matches[:1]
	}
	// Only filtered priority matches can continue into the fallback chain.
	fallback := first.hasIPFilter() && !s.disableFallback && !s.disableFallbackIfMatch
	if len(s.clients) == 1 || (len(matches) == 1 && !fallback) {
		return []*Client{first}, matches
	}
	s.clientPlan.once.Do(s.initClientPlan)
	var small [128]bool
	used := small[:]
	if len(s.clients) > len(used) {
		used = make([]bool, len(s.clients))
	}
	used[s.clientPlan.group[firstIdx]] = true
	capacity := len(s.clients)
	if !fallback {
		capacity = min(capacity, len(matches))
	}
	clients := make([]*Client, 1, capacity)
	clients[0] = first
	for i := 1; i < len(matches); i++ {
		idx := s.matcherInfos[matches[i]].clientIdx
		id := s.clientPlan.group[idx]
		if used[id] {
			continue
		}
		used[id] = true
		c := s.clients[idx]
		clients = append(clients, c)
		if c.finalQuery {
			return clients, matches[:i+1]
		}
		fallback = fallback && c.hasIPFilter()
	}
	if fallback {
		clients = s.appendFallback(clients, used)
	}
	return clients, matches
}

func (s *DNS) sortClients(domain string) []*Client {
	var matches []uint32
	if s.domainMatcher != nil {
		matches = s.domainMatcher.Match(strings.ToLower(domain))
	}
	clients := []*Client{}
	if len(matches) != 0 {
		clients, matches = s.priorityClients(matches)
	} else if !s.disableFallback {
		// Keep the returned slice private to this query.
		if len(s.clients) == 1 {
			if !s.clients[0].skipFallback {
				clients = slices.Clone(s.clients)
			}
		} else if len(s.clients) > 1 {
			s.clientPlan.once.Do(s.initClientPlan)
			clients = slices.Clone(s.clientPlan.fallback)
		}
	}
	if log.GetSeverity() >= log.Severity_Debug {
		rules := make([]string, len(matches))
		for i, match := range matches {
			info := s.matcherInfos[match]
			rules[i] = info.domainRule + "(DNS idx:" + strconv.Itoa(int(info.clientIdx)) + ")"
		}
		names := make([]string, len(clients))
		for i, c := range clients {
			names[i] = c.Name()
		}
		logDecision(s.ctx, domain, rules, names)
	}
	if len(clients) == 0 {
		if len(s.clients) > 0 {
			clients = append(clients, s.clients[0])
			errors.LogWarning(s.ctx, "domain ", domain, " will use the first DNS: ", []string{s.clients[0].Name()})
		} else {
			errors.LogError(s.ctx, "no DNS clients available for domain ", domain, " and no default clients configured")
		}
	}
	return clients
}
