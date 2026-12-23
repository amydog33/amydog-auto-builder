package dns

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"

	feature_dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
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
	t.Run("later unfiltered match stops fallback", func(t *testing.T) {
		a, b, c := newDedupTestClient(), newDedupTestClient(), newDedupTestClient()
		a.expectedIPs = &geodata.HeuristicIPMatcher{}
		c.tag = "fallback"
		s := &DNS{ctx: context.Background(), clients: []*Client{a, b, c},
			domainMatcher: dedupTestMatcher{1, 0}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 0}, {clientIdx: 1}}}
		requireDedupOrder(t, s, a, b)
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

type dedupCountingServer struct {
	dedupTestServer
	calls int
}

func (s *dedupCountingServer) Name() string {
	s.calls++
	return s.dedupTestServer.Name()
}

func TestDNSClientDedupSkipsUnusedKeys(t *testing.T) {
	for _, priority := range []bool{false, true} {
		for _, filtered := range []bool{false, true} {
			t.Run(fmt.Sprintf("priority=%t/filtered=%t", priority, filtered), func(t *testing.T) {
				server := &dedupCountingServer{dedupTestServer: "upstream"}
				client := newDedupTestClient()
				client.server = server
				if filtered {
					client.expectedIPs = &geodata.HeuristicIPMatcher{}
				}
				other := newDedupTestClient()
				other.skipFallback = true
				s := &DNS{ctx: context.Background(), clients: []*Client{client, other}}
				if priority {
					s.domainMatcher = dedupTestMatcher{1, 0, 1, 0}
					s.matcherInfos = []*DomainMatcherInfo{{clientIdx: 0}, {clientIdx: 0}}
				}
				requireDedupOrder(t, s, client)
				requireDedupOrder(t, s, client)
				wantCalls := 0
				if !filtered {
					wantCalls++ // Once for both queries, regardless of repeated hits.
				}
				if log.GetSeverity() >= log.Severity_Debug {
					wantCalls += 2
				}
				if server.calls != wantCalls {
					t.Fatalf("Name called %d times, want %d", server.calls, wantCalls)
				}
			})
		}
	}
	t.Run("skipFallback", func(t *testing.T) {
		server := &dedupCountingServer{dedupTestServer: "skipped"}
		skipped, selected := newDedupTestClient(), newDedupTestClient()
		skipped.server, skipped.skipFallback = server, true
		requireDedupOrder(t, &DNS{ctx: context.Background(), clients: []*Client{skipped, selected}}, selected)
		if server.calls != 0 {
			t.Fatalf("skipped client's Name called %d times, want zero", server.calls)
		}
	})
	t.Run("single rule never inspects other servers", func(t *testing.T) {
		server := &dedupCountingServer{dedupTestServer: "unused"}
		other, chosen := newDedupTestClient(), newDedupTestClient()
		other.server, chosen.skipFallback = server, true
		s := &DNS{ctx: context.Background(), clients: []*Client{other, chosen},
			domainMatcher: dedupTestMatcher{0}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 1}}}
		requireDedupOrder(t, s, chosen)
		if server.calls != 0 {
			t.Fatalf("unrelated server inspected %d times", server.calls)
		}
	})
}

func TestDNSClientDedupLargePriorityOrder(t *testing.T) {
	s := &DNS{ctx: context.Background()}
	var matches dedupTestMatcher
	var want []*Client
	for i := 0; i < 128; i++ {
		client := newDedupTestClient()
		client.server = dedupTestServer(fmt.Sprintf("upstream-%d", i%32))
		// Filtered clients must stay distinct even when the server name is shared.
		if i%5 == 0 {
			client.expectedIPs = &geodata.HeuristicIPMatcher{}
		}
		s.clients = append(s.clients, client)
		s.matcherInfos = append(s.matcherInfos, &DomainMatcherInfo{clientIdx: uint16(i)})
		matches = append(matches, uint32(127-i), uint32(127-i))
		if i < 32 || i%5 == 0 || i-32 < 32 && (i-32)%5 == 0 {
			want = append(want, client)
		}
	}
	s.domainMatcher = matches
	requireDedupOrder(t, s, want...)
}

type dedupDomainMatcher struct{}

func (dedupDomainMatcher) Match(domain string) []uint32 {
	switch domain {
	case "priority.test":
		return []uint32{1, 0, 0}
	case "filtered.test":
		return []uint32{2, 2}
	}
	return nil
}

func (m dedupDomainMatcher) MatchAny(domain string) bool { return len(m.Match(domain)) != 0 }

func TestDNSClientDedupConcurrentFirstUse(t *testing.T) {
	priority, normal, filtered := newDedupTestClient(), newDedupTestClient(), newDedupTestClient()
	priority.skipFallback = true
	filtered.unexpectedIPs = &geodata.HeuristicIPMatcher{}
	s := &DNS{ctx: context.Background(), clients: []*Client{priority, normal, filtered},
		domainMatcher: dedupDomainMatcher{}, matcherInfos: []*DomainMatcherInfo{{clientIdx: 0}, {clientIdx: 1}, {clientIdx: 2}}}
	cases := []struct {
		domain string
		want   []*Client
	}{
		{"PRIORITY.test", []*Client{priority}},
		{"filtered.test", []*Client{filtered, normal}},
		{"miss.test", []*Client{normal, filtered}},
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range 48 {
		wg.Go(func() {
			<-start
			tc := cases[i%len(cases)]
			if got := s.sortClients(tc.domain); !slices.Equal(got, tc.want) {
				t.Errorf("%s: got %p, want %p", tc.domain, got, tc.want)
			}
		})
	}
	close(start)
	wg.Wait()
	// A caller may modify its own result without affecting the next lookup.
	s.sortClients("miss.test")[0] = nil
	requireDedupOrder(t, s, normal, filtered)
}

func TestDNSClientDedupBeyondLocalBuffer(t *testing.T) {
	s := &DNS{ctx: context.Background(), domainMatcher: dedupTestMatcher{1, 0, 1},
		matcherInfos: []*DomainMatcherInfo{{clientIdx: 256}, {clientIdx: 128}}}
	for i := range 257 {
		c := newDedupTestClient()
		c.tag = fmt.Sprint(i)
		s.clients = append(s.clients, c)
	}
	requireDedupOrder(t, s, s.clients[256], s.clients[128])
}

type dedupLogCapture struct {
	level log.Severity
	lines []string
}

func (l *dedupLogCapture) Severity() log.Severity { return l.level }
func (l *dedupLogCapture) Handle(msg log.Message) { l.lines = append(l.lines, msg.String()) }

func TestDNSClientDedupLogging(t *testing.T) {
	// RegisterHandler has no restore API. Isolate changes from the rest of Xray's tests.
	if os.Getenv("XRAY_DNS_LOG_TEST_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDNSClientDedupLogging$")
		cmd.Env = append(os.Environ(), "XRAY_DNS_LOG_TEST_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("log test: %v\n%s", err, out)
		}
		return
	}
	l := &dedupLogCapture{level: log.Severity_Warning}
	log.RegisterHandler(l)
	a, b, c := newDedupTestClient(), newDedupTestClient(), newDedupTestClient()
	server := &dedupCountingServer{dedupTestServer: "first"}
	a.server = server
	b.server, b.finalQuery = dedupTestServer("last"), true
	s := &DNS{ctx: context.Background(), clients: []*Client{a, b, c}, domainMatcher: dedupTestMatcher{2, 1, 0, 0},
		matcherInfos: []*DomainMatcherInfo{{0, "one"}, {1, "two"}, {2, "unused"}}}
	requireDedupOrder(t, s, a, b)
	requireDedupOrder(t, s, a, b)
	if len(l.lines) != 0 || server.calls != 1 {
		t.Fatalf("debug off: messages %q, name calls %d", l.lines, server.calls)
	}
	l.level = log.Severity_Debug
	requireDedupOrder(t, s, a, b)
	if len(l.lines) != 2 || !strings.HasSuffix(l.lines[0], "matches following rules: [one(DNS idx:0) one(DNS idx:0) two(DNS idx:1)]") ||
		!strings.HasSuffix(l.lines[1], "will use DNS in order: [first last]") {
		t.Fatalf("unexpected debug messages: %q", l.lines)
	}
	l.level, l.lines = log.Severity_Warning, nil
	requireDedupOrder(t, &DNS{ctx: context.Background(), clients: []*Client{a, b}, disableFallback: true}, a)
	requireDedupOrder(t, &DNS{ctx: context.Background()})
	if len(l.lines) != 2 || !strings.HasSuffix(l.lines[0], "will use the first DNS: [first]") ||
		!strings.Contains(l.lines[1], "no DNS clients available for domain example.test") {
		t.Fatalf("missing fallback warning or error: %q", l.lines)
	}
}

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

func BenchmarkDNSClientDedupCold(b *testing.B) {
	log.RegisterHandler(dedupBenchmarkLogger{})
	for _, count := range []int{1, 8, 128} {
		b.Run(fmt.Sprintf("clients=%d", count), func(b *testing.B) {
			clients := make([]*Client, count)
			for i := range clients {
				clients[i] = newDedupTestClient()
				clients[i].tag = fmt.Sprint(i)
			}
			b.ReportAllocs()
			for b.Loop() {
				s := &DNS{ctx: context.Background(), clients: clients}
				dedupBenchmarkResult = s.sortClients("example.test")
			}
		})
	}
}

// Include Xray's real matcher with one exact match and no external assets.
func BenchmarkDNSClientDedupSingleMatch(b *testing.B) {
	log.RegisterHandler(dedupBenchmarkLogger{})
	for _, count := range []int{8, 128} {
		b.Run(fmt.Sprintf("clients=%d", count), func(b *testing.B) {
			s := &DNS{ctx: context.Background()}
			var rules []*geodata.DomainRule
			for i := range count {
				name := fmt.Sprintf("server-%d.test", i)
				rule, err := geodata.ParseDomainRule(name, geodata.Domain_Full)
				if err != nil {
					b.Fatal(err)
				}
				rules = append(rules, rule)
				c := newDedupTestClient()
				c.tag = name
				s.clients = append(s.clients, c)
				s.matcherInfos = append(s.matcherInfos, &DomainMatcherInfo{clientIdx: uint16(i), domainRule: name})
			}
			matcher, err := geodata.DomainReg.BuildDomainMatcher(rules)
			if err != nil {
				b.Fatal(err)
			}
			s.domainMatcher = matcher
			domain := s.clients[count-1].tag
			if got := s.sortClients(domain); len(got) != 1 || got[0] != s.clients[count-1] {
				b.Fatal("expected exactly one priority match")
			}
			b.ReportAllocs()
			for b.Loop() {
				dedupBenchmarkResult = s.sortClients(domain)
			}
		})
	}
}

func BenchmarkDNSClientDedupFiltered(b *testing.B) {
	log.RegisterHandler(dedupBenchmarkLogger{})
	for _, priority := range []bool{false, true} {
		b.Run(fmt.Sprintf("priority=%t", priority), func(b *testing.B) {
			s := &DNS{ctx: context.Background()}
			var matches dedupTestMatcher
			for i := 0; i < 128; i++ {
				client := newDedupTestClient()
				client.expectedIPs = &geodata.HeuristicIPMatcher{}
				s.clients = append(s.clients, client)
				s.matcherInfos = append(s.matcherInfos, &DomainMatcherInfo{clientIdx: uint16(i)})
				matches = append(matches, uint32(i), uint32(i))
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
