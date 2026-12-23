package dns

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"

	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

type cacheProbe struct {
	cache    *CacheController
	requests chan context.Context
}

func (p *cacheProbe) getCacheController() *CacheController { return p.cache }
func (p *cacheProbe) sendQuery(ctx context.Context, _ chan<- error, _ string, _ dnstypes.IPOption) {
	p.requests <- ctx
}

func TestDNSCache(t *testing.T) {
	// The default async logger waits on a channel outside the synctest clock.
	// A subprocess keeps the synchronous test logger local to these tests.
	if os.Getenv("XRAY_DNS_CACHE_CHILD") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDNSCache$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "XRAY_DNS_CACHE_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cache tests: %v\n%s", err, out)
		}
		return
	}
	log.RegisterHandler(dedupBenchmarkLogger{})
	t.Run("SharedLifetime", testDNSCacheSharedLifetime)
	t.Run("StalePolicy", testDNSCacheStalePolicy)
}

func testDNSCacheSharedLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner, closeServer := context.WithCancel(t.Context())
		defer closeServer()
		root := context.WithValue(owner, dnsKey{}, &DNS{ctx: owner, cancel: closeServer})
		p := &cacheProbe{NewCacheController("probe", false, false, 0), make(chan context.Context, 2)}
		defer p.cache.Close()
		lookup := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, _, err := fetch(ctx, p, "example.test.", dnstypes.IPOption{IPv4Enable: true})
				done <- err
			}()
			return done
		}
		ctx, cancel := context.WithCancel(root)
		first := lookup(ctx)
		shared := <-p.requests
		second := lookup(root)
		synctest.Wait()
		deadline, ok := shared.Deadline()
		if !ok || time.Until(deadline) != 2600*time.Millisecond || len(p.requests) != 0 {
			t.Fatal("shared lookup budget or singleflight changed")
		}
		cancel()
		if !errors.Is(<-first, context.Canceled) || shared.Err() != nil {
			t.Fatal("caller cancellation affected the shared lookup")
		}
		closeServer()
		synctest.Wait()
		if !errors.Is(shared.Err(), context.Canceled) {
			t.Fatal("server close did not cancel shared lookup")
		}
		<-second
	})
}

func testDNSCacheStalePolicy(t *testing.T) {
	for _, tc := range []struct {
		name            string
		age             time.Duration
		positive, stale bool
	}{
		{"positive", time.Hour, true, true}, {"expired", 24 * time.Hour, true, false}, {"empty", time.Minute, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &cacheProbe{NewCacheController("probe", false, false, 0), make(chan context.Context, 2)}
				defer p.cache.Close()
				rec := &IPRecord{Expire: time.Now().Add(-tc.age)}
				if tc.positive {
					rec.IP = []net.IP{net.ParseIP("192.0.2.1")}
				}
				p.cache.ips["example.test."] = &record{A: rec}
				start := time.Now()
				ips, ttl, err := queryIP(t.Context(), p, "example.test", dnstypes.IPOption{IPv4Enable: true})
				if tc.stale {
					if err != nil || ttl != 1 || len(ips) != 1 || time.Since(start) != 0 {
						t.Fatalf("stale response: %v %v %v", ips, ttl, err)
					}
				} else if len(ips) != 0 || time.Since(start) != 2600*time.Millisecond {
					t.Fatal("served an ineligible stale record")
				}
				// Let a stale hit's asynchronous refresh expire before leaving the bubble.
				refresh := <-p.requests
				<-refresh.Done()
				synctest.Wait()
				if !errors.Is(refresh.Err(), context.DeadlineExceeded) || len(p.requests) != 0 {
					t.Fatal("unexpected refresh lifetime or duplicate request")
				}
			})
		})
	}
}
