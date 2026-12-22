package dns

import (
	"context"
	"fmt"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	feature_dns "github.com/xtls/xray-core/features/dns"
)

// Sorting tests must not send DNS queries or depend on external assets.
type dedupTestServer string

func (s dedupTestServer) Name() string       { return string(s) }
func (dedupTestServer) IsDisableCache() bool { return false }
func (dedupTestServer) QueryIP(context.Context, string, feature_dns.IPOption) ([]net.IP, uint32, error) {
	panic("DNS dedup tests must not perform network queries")
}

type dedupTestMatcher []uint32

func (m dedupTestMatcher) Match(string) []uint32 { return append([]uint32(nil), m...) }
func (m dedupTestMatcher) MatchAny(string) bool  { return len(m) != 0 }

func newDedupTestClient() *Client {
	return &Client{server: dedupTestServer("upstream"), tag: "outbound"}
}

func requireDedupOrder(t *testing.T, s *DNS, want ...*Client) {
	t.Helper()
	got := s.sortClients("example.test")
	if len(got) != len(want) {
		t.Fatalf("sortClients returned %d clients, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sortClients[%d] = %p, want %p (first occurrence and order must be preserved)", i, got[i], want[i])
		}
	}
}

func TestDNSClientDedupKey(t *testing.T) {
	tests := []struct {
		name   string
		change func(a, b *Client)
		unique bool
	}{
		{"equivalent", func(a, b *Client) {}, false},
		{"different policy IDs", func(a, b *Client) { a.policyID, b.policyID = 1, 2 }, false},
		{"equal IP option values", func(a, b *Client) {
			a.ipOption = &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}
			b.ipOption = &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}
		}, false},
		{"server name", func(a, b *Client) { b.server = dedupTestServer("other") }, true},
		{"outbound tag", func(a, b *Client) { b.tag = "other" }, true},
		{"final query", func(a, b *Client) { b.finalQuery = true }, true},
		{"system strategy", func(a, b *Client) { b.checkSystem = true }, true},
		{"nil versus disabled IP options", func(a, b *Client) { b.ipOption = &feature_dns.IPOption{} }, true},
		{"IPv4 option", func(a, b *Client) {
			a.ipOption, b.ipOption = &feature_dns.IPOption{}, &feature_dns.IPOption{IPv4Enable: true}
		}, true},
		{"IPv6 option", func(a, b *Client) {
			a.ipOption, b.ipOption = &feature_dns.IPOption{}, &feature_dns.IPOption{IPv6Enable: true}
		}, true},
		{"fake option", func(a, b *Client) {
			a.ipOption, b.ipOption = &feature_dns.IPOption{}, &feature_dns.IPOption{FakeEnable: true}
		}, true},
		{"delimiter collision", func(a, b *Client) {
			// These pairs produced identical keys with the old name#tag format.
			a.server, a.tag = dedupTestServer("upstream#route"), "tag"
			b.server, b.tag = dedupTestServer("upstream"), "route#tag"
		}, true},
		{"expected IP filter", func(a, b *Client) { b.expectedIPs = &geodata.HeuristicIPMatcher{} }, true},
		{"unexpected IP filter", func(a, b *Client) { b.unexpectedIPs = &geodata.HeuristicIPMatcher{} }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := newDedupTestClient(), newDedupTestClient()
			tt.change(a, b)
			s := &DNS{ctx: context.Background(), clients: []*Client{a, b}}
			want := []*Client{a}
			if tt.unique {
				want = append(want, b)
			}
			requireDedupOrder(t, s, want...)
			// Exercise the priority-rule loop as well as the fallback loop.
			s.domainMatcher = dedupTestMatcher{0, 1, 0}
			s.matcherInfos = []*DomainMatcherInfo{{clientIdx: 0}, {clientIdx: 1}}
			requireDedupOrder(t, s, want...)
		})
	}
}

func TestDNSClientDedupFallbackPolicy(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		requireDedupOrder(t, &DNS{ctx: context.Background()})
	})
	t.Run("single client with repeated priority matches", func(t *testing.T) {
		for _, filtered := range []bool{false, true} {
			a := newDedupTestClient()
			if filtered {
				a.expectedIPs = &geodata.HeuristicIPMatcher{}
			}
			s := &DNS{ctx: context.Background(), clients: []*Client{a}}
			requireDedupOrder(t, s, a)
			s.domainMatcher = dedupTestMatcher{1, 0, 1, 0}
			s.matcherInfos = []*DomainMatcherInfo{{clientIdx: 0}, {clientIdx: 0}}
			requireDedupOrder(t, s, a)
		}
	})
	t.Run("priority ordering and first equivalent client", func(t *testing.T) {
		a, b, c := newDedupTestClient(), newDedupTestClient(), newDedupTestClient()
		c.server = dedupTestServer("other")
		s := &DNS{ctx: context.Background(), clients: []*Client{a, b, c},
			domainMatcher: dedupTestMatcher{3, 1, 2, 0, 1},
			matcherInfos:  []*DomainMatcherInfo{{clientIdx: 1}, {clientIdx: 2}, {clientIdx: 0}, {clientIdx: 1}}}
		requireDedupOrder(t, s, b, c)
	})
	t.Run("skipped client does not occupy key", func(t *testing.T) {
		a, b := newDedupTestClient(), newDedupTestClient()
		a.skipFallback = true
		requireDedupOrder(t, &DNS{ctx: context.Background(), clients: []*Client{a, b}}, b)
	})
	t.Run("final query stops selection", func(t *testing.T) {
		a, b := newDedupTestClient(), newDedupTestClient()
		a.finalQuery = true
		requireDedupOrder(t, &DNS{ctx: context.Background(), clients: []*Client{a, b}}, a)
	})
	t.Run("unfiltered priority blocks unrelated fallback", func(t *testing.T) {
		a, b := newDedupTestClient(), newDedupTestClient()
		b.server = dedupTestServer("fallback")
		s := &DNS{ctx: context.Background(), clients: []*Client{a, b},
			domainMatcher: dedupTestMatcher{0}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 0}}}
		requireDedupOrder(t, s, a)
	})
	t.Run("filtered priority preserves fallback", func(t *testing.T) {
		a, b := newDedupTestClient(), newDedupTestClient()
		a.expectedIPs = &geodata.HeuristicIPMatcher{}
		s := &DNS{ctx: context.Background(), clients: []*Client{a, b},
			domainMatcher: dedupTestMatcher{0, 0}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 0}}}
		requireDedupOrder(t, s, a, b)
		s.disableFallbackIfMatch = true
		requireDedupOrder(t, s, a)
		s.disableFallbackIfMatch = false
		s.disableFallback = true
		requireDedupOrder(t, s, a)
	})
}

var dedupBenchmarkResult []*Client

type dedupBenchmarkLogger struct{}

func (dedupBenchmarkLogger) Handle(log.Message)     {}
func (dedupBenchmarkLogger) Severity() log.Severity { return log.Severity_Error }

// Benchmark the production sorter, not a separately reimplemented key builder.
func BenchmarkDNSClientDedup(b *testing.B) {
	benchmarkDNSClientDedup(b, false)
}

func BenchmarkDNSClientDedupPriority(b *testing.B) {
	benchmarkDNSClientDedup(b, true)
}

func benchmarkDNSClientDedup(b *testing.B, priority bool) {
	log.RegisterHandler(dedupBenchmarkLogger{})
	for _, count := range []int{1, 8, 32, 128} {
		for _, duplicate := range []bool{false, true} {
			b.Run(fmt.Sprintf("clients=%d/duplicates=%t", count, duplicate), func(b *testing.B) {
				s := &DNS{ctx: context.Background()}
				var matches dedupTestMatcher
				for i := 0; i < count; i++ {
					c := newDedupTestClient()
					if !duplicate {
						c.server = dedupTestServer(fmt.Sprintf("upstream-%d", i))
					}
					c.ipOption = &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}
					s.clients = append(s.clients, c)
					if priority {
						s.matcherInfos = append(s.matcherInfos, &DomainMatcherInfo{clientIdx: uint16(i)})
						matches = append(matches, uint32(i), uint32(i))
					}
				}
				if priority {
					s.domainMatcher = matches
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					dedupBenchmarkResult = s.sortClients("example.test")
				}
			})
		}
	}
}
