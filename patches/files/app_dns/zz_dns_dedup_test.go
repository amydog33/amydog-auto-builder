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

type dedupTestServer string

func (s dedupTestServer) Name() string       { return string(s) }
func (dedupTestServer) IsDisableCache() bool { return false }
func (dedupTestServer) QueryIP(context.Context, string, feature_dns.IPOption) ([]net.IP, uint32, error) {
	panic("DNS sorter tests must not query upstreams")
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
			t.Fatalf("sortClients[%d] = %p, want %p", i, got[i], want[i])
		}
	}
}

func TestDNSClientDedupKey(t *testing.T) {
	tests := []struct {
		name   string
		change func(a, b *Client)
		want   int
	}{
		{"equivalent", func(a, b *Client) {}, 1},
		{"policy IDs are not part of the dedup key", func(a, b *Client) { a.policyID, b.policyID = 1, 2 }, 1},
		{"equal IP options", func(a, b *Client) { a.ipOption, b.ipOption = &feature_dns.IPOption{IPv4Enable: true}, &feature_dns.IPOption{IPv4Enable: true} }, 1},
		{"server name", func(a, b *Client) { b.server = dedupTestServer("other") }, 2},
		{"outbound tag", func(a, b *Client) { b.tag = "other" }, 2},
		{"final query", func(a, b *Client) { b.finalQuery = true }, 2},
		{"system strategy", func(a, b *Client) { b.checkSystem = true }, 2},
		{"nil versus disabled IP options", func(a, b *Client) { b.ipOption = &feature_dns.IPOption{} }, 2},
		{"IP option flags", func(a, b *Client) { a.ipOption = &feature_dns.IPOption{}; b.ipOption = &feature_dns.IPOption{IPv4Enable: true} }, 2},
		{"delimiter collision", func(a, b *Client) { a.server, a.tag = dedupTestServer("upstream#route"), "tag"; b.tag = "route#tag" }, 2},
		{"expected IP filter", func(a, b *Client) { b.expectedIPs = &geodata.HeuristicIPMatcher{} }, 2},
		{"unexpected IP filter", func(a, b *Client) { b.unexpectedIPs = &geodata.HeuristicIPMatcher{} }, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := newDedupTestClient(), newDedupTestClient()
			tt.change(a, b)
			want := []*Client{a}
			if tt.want == 2 { want = append(want, b) }
			s := &DNS{ctx: context.Background(), clients: []*Client{a, b}}
			requireDedupOrder(t, s, want...)
			s.domainMatcher = dedupTestMatcher{0, 1, 0}
			s.matcherInfos = []*DomainMatcherInfo{{clientIdx: 0}, {clientIdx: 1}}
			requireDedupOrder(t, s, want...)
		})
	}
}

func TestDNSClientDedupFallbackPolicy(t *testing.T) {
	t.Run("empty", func(t *testing.T) { requireDedupOrder(t, &DNS{ctx: context.Background()}) })
	t.Run("single client and repeated priority matches", func(t *testing.T) {
		for _, filtered := range []bool{false, true} {
			a := newDedupTestClient()
			if filtered { a.expectedIPs = &geodata.HeuristicIPMatcher{} }
			s := &DNS{ctx: context.Background(), clients: []*Client{a}, domainMatcher: dedupTestMatcher{1, 0, 1}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 0}, {clientIdx: 0}}}
			requireDedupOrder(t, s, a)
		}
	})
	t.Run("priority order and first equivalent client", func(t *testing.T) {
		a, b, c := newDedupTestClient(), newDedupTestClient(), newDedupTestClient()
		c.server = dedupTestServer("other")
		s := &DNS{ctx: context.Background(), clients: []*Client{a, b, c}, domainMatcher: dedupTestMatcher{2, 0, 1}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 0}, {clientIdx: 1}, {clientIdx: 2}}}
		requireDedupOrder(t, s, a, c)
	})
	t.Run("skip fallback", func(t *testing.T) {
		a, b := newDedupTestClient(), newDedupTestClient()
		a.skipFallback = true
		requireDedupOrder(t, &DNS{ctx: context.Background(), clients: []*Client{a, b}}, b)
	})
	t.Run("final query", func(t *testing.T) {
		a, b := newDedupTestClient(), newDedupTestClient()
		a.finalQuery, b.server = true, dedupTestServer("other")
		requireDedupOrder(t, &DNS{ctx: context.Background(), clients: []*Client{a, b}}, a)
	})
	t.Run("unfiltered priority blocks fallback", func(t *testing.T) {
		a, b := newDedupTestClient(), newDedupTestClient()
		b.server = dedupTestServer("fallback")
		s := &DNS{ctx: context.Background(), clients: []*Client{a, b}, domainMatcher: dedupTestMatcher{0}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 0}}}
		requireDedupOrder(t, s, a)
	})
	t.Run("filtered priority preserves fallback", func(t *testing.T) {
		a, b := newDedupTestClient(), newDedupTestClient()
		a.expectedIPs = &geodata.HeuristicIPMatcher{}
		s := &DNS{ctx: context.Background(), clients: []*Client{a, b}, domainMatcher: dedupTestMatcher{0}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 0}}}
		requireDedupOrder(t, s, a, b)
		s.disableFallbackIfMatch = true
		requireDedupOrder(t, s, a)
	})
}

var dedupBenchmarkResult []*Client

type dedupBenchmarkLogger struct{}

func (dedupBenchmarkLogger) Handle(log.Message)     {}
func (dedupBenchmarkLogger) Severity() log.Severity { return log.Severity_Error }

func BenchmarkDNSClientDedup(b *testing.B)         { benchmarkDNSClientDedup(b, false) }
func BenchmarkDNSClientDedupPriority(b *testing.B) { benchmarkDNSClientDedup(b, true) }

func benchmarkDNSClientDedup(b *testing.B, priority bool) {
	log.RegisterHandler(dedupBenchmarkLogger{})
	for _, count := range []int{1, 8, 32, 128} {
		for _, duplicate := range []bool{false, true} {
			b.Run(fmt.Sprintf("clients=%d/duplicates=%t", count, duplicate), func(b *testing.B) {
				s := &DNS{ctx: context.Background()}
				var matches dedupTestMatcher
				for i := 0; i < count; i++ {
					c := newDedupTestClient()
					if !duplicate { c.server = dedupTestServer(fmt.Sprintf("upstream-%d", i)) }
					c.ipOption = &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}
					s.clients = append(s.clients, c)
					if priority {
						s.matcherInfos = append(s.matcherInfos, &DomainMatcherInfo{clientIdx: uint16(i)})
						matches = append(matches, uint32(i), uint32(i))
					}
				}
				if priority { s.domainMatcher = matches }
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ { dedupBenchmarkResult = s.sortClients("example.test") }
			})
		}
	}
}
