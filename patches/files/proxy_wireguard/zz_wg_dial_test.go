package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	wgdevice "golang.zx2c4.com/wireguard/device"
)

// The real DNS encoder, parser, caches and dial coordinator run on a virtual
// clock. Only the UDP and TCP transports are replaced; no sockets are opened.
type wgTestDNS struct {
	net.Conn
	answer func(dnsmessage.Type) (time.Duration, []string)
	closed chan struct{}
	once   sync.Once
	delay  time.Duration
	packet []byte
}

func (d *wgTestDNS) Close() error                { d.once.Do(func() { close(d.closed) }); return nil }
func (d *wgTestDNS) SetDeadline(time.Time) error { return nil }
func (d *wgTestDNS) RemoteAddr() net.Addr        { return &net.UDPAddr{Port: 53} }
func (d *wgTestDNS) Write(b []byte) (int, error) {
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		return 0, err
	}
	q := m.Questions[0]
	m.Response, m.RecursionAvailable = true, true
	delay, ips := d.answer(q.Type)
	d.delay = delay
	for _, s := range ips {
		ip := netip.MustParseAddr(s)
		r := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}}
		if ip.Is4() {
			r.Body = &dnsmessage.AResource{A: ip.As4()}
		} else {
			r.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
		}
		m.Answers = append(m.Answers, r)
	}
	var err error
	d.packet, err = m.Pack()
	return len(b), err
}
func (d *wgTestDNS) Read(b []byte) (int, error) {
	select {
	case <-time.After(d.delay):
		return copy(b, d.packet), nil
	case <-d.closed:
		return 0, io.ErrClosedPipe
	}
}

func wgTestNetwork(answer func(dnsmessage.Type) (time.Duration, []string)) *Net {
	return &Net{hasV4: true, hasV6: true, dnsServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		DialUDPAddrPort: func(_, _ netip.AddrPort) (net.Conn, error) {
			return &wgTestDNS{answer: answer, closed: make(chan struct{})}, nil
		},
	}
}

const wgTestHost = "feed.example:443"

func wgTestDial(t *testing.T, n *Net, network string, want time.Duration) {
	t.Helper()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	c, err := n.DialContext(ctx, network, wgTestHost)
	if c != nil {
		c.Close()
	}
	t.Logf("%s dial=%v err=%v", network, time.Since(start), err)
	if err != nil || c == nil || time.Since(start) > want {
		t.Errorf("dial did not succeed within %v", want)
	}
}

func wgTestConn() net.Conn { c, other := net.Pipe(); other.Close(); return c }

type wgTrackedConn struct {
	net.Conn
	closed *atomic.Int32
}

func (c *wgTrackedConn) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

func TestWGDialOwnership(t *testing.T) {
	for _, mode := range []string{"tie", "cancel", "single", "literal", "error"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var closed, attempts, queries atomic.Int32
				n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
					queries.Add(1)
					if q == dnsmessage.TypeA {
						return time.Millisecond, []string{"192.0.2.1"}
					}
					return time.Millisecond, []string{"2001:db8::1"}
				})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				host := wgTestHost
				if mode == "single" {
					n.hasV6 = false
				}
				if mode == "literal" {
					host = "[2001:db8::2]:443"
				}
				n.DialContextTCPAddrPort = func(_ context.Context, a netip.AddrPort) (net.Conn, error) {
					attempts.Add(1)
					c := &wgTrackedConn{wgTestConn(), &closed}
					if mode == "error" && a.Addr().Is4() {
						return c, io.ErrClosedPipe
					}
					if mode == "single" || mode == "literal" {
						cancel()
					} else if mode != "error" {
						if a.Addr().Is4() {
							time.Sleep(300 * time.Millisecond)
						} else {
							time.Sleep(80 * time.Millisecond)
						}
					}
					return c, nil
				}
				if mode == "cancel" {
					time.AfterFunc(250*time.Millisecond, cancel)
				}
				start := time.Now()
				c, err := n.DialContext(ctx, "tcp", host)
				if mode == "tie" || mode == "error" {
					if c == nil || err != nil {
						t.Fatal(err)
					}
					if mode == "error" && time.Since(start) > 2*time.Millisecond {
						t.Fatal("waited on immediate error")
					}
					c.Close()
				} else if c != nil || !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled dial: %v %v", c, err)
				}
				time.Sleep(time.Second)
				want := int32(2)
				if mode == "single" || mode == "literal" {
					want = 1
				}
				if attempts.Load() != want || closed.Load() != want || (mode == "literal" && queries.Load() != 0) {
					t.Fatalf("started=%d closed=%d queries=%d", attempts.Load(), closed.Load(), queries.Load())
				}
			})
		})
	}
}

func TestWGDialBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count, active, peak atomic.Int32
		n := wgTestNetwork(func(dnsmessage.Type) (time.Duration, []string) {
			return time.Millisecond, []string{"192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"}
		})
		n.hasV6 = false
		n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			count.Add(1)
			k := active.Add(1)
			defer active.Add(-1)
			for prev := peak.Load(); prev < k && !peak.CompareAndSwap(prev, k); prev = peak.Load() {
			}
			if a.Addr().String() == "192.0.2.5" {
				return wgTestConn(), nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
		defer cancel()
		start := time.Now()
		c, err := n.DialContext(ctx, "tcp", wgTestHost)
		if err != nil || c == nil {
			t.Fatal(err)
		}
		c.Close()
		synctest.Wait()
		if peak.Load() != 4 || active.Load() != 0 || count.Load() != 5 || time.Since(start) > time.Second {
			t.Fatalf("elapsed=%v peak=%d active=%d attempts=%d", time.Since(start), peak.Load(), active.Load(), count.Load())
		}
	})
}

func TestWGDialEarlyWinner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var queries atomic.Int32
		n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
			queries.Add(1)
			if q == dnsmessage.TypeA {
				return 300 * time.Millisecond, []string{"192.0.2.1"}
			}
			return time.Millisecond, []string{"2001:db8::1"}
		})
		n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a.Addr().Is4() {
				return nil, io.ErrUnexpectedEOF
			}
			return wgTestConn(), nil
		}
		wgTestDial(t, n, "tcp", 50*time.Millisecond)
		time.Sleep(400 * time.Millisecond)
		ips, err := n.LookupHost("feed.example")
		if err != nil || len(ips) != 2 || ips[0] != "2001:db8::1" {
			t.Fatalf("early winner %v: %v", ips, err)
		}
		time.Sleep(55 * time.Second)
		n.resolver.promote("feed.example", wgDialSample{ip: netip.MustParseAddr("192.0.2.1")})
		time.Sleep(6 * time.Second)
		n.LookupHost("feed.example")
		time.Sleep(400 * time.Millisecond)
		if queries.Load() != 4 {
			t.Fatalf("promotion changed TTL: %d", queries.Load())
		}
	})
}

func TestWGDialSharedRefresh(t *testing.T) {
	for _, age := range []time.Duration{10 * time.Second, 61 * time.Second} {
		t.Run(age.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var queries atomic.Int32
				n := wgTestNetwork(func(dnsmessage.Type) (time.Duration, []string) {
					if queries.Add(1) == 1 {
						return 10 * time.Millisecond, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}
					}
					return 100 * time.Millisecond, []string{"192.0.2.5"}
				})
				n.hasV6 = false
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					if a.Addr().String() == "192.0.2.5" {
						return wgTestConn(), nil
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				if _, err := n.LookupHost("feed.example"); err != nil {
					t.Fatal(err)
				}
				time.Sleep(age)
				limit := 225 * time.Millisecond
				if age < time.Minute {
					limit = 780 * time.Millisecond
				}
				var group sync.WaitGroup
				for range 24 {
					group.Go(func() { wgTestDial(t, n, "tcp", limit) })
				}
				group.Wait()
				if queries.Load() != 2 {
					t.Fatalf("refresh count %d", queries.Load())
				}
			})
		})
	}
}

// Even when the first answer fills all four slots, a delayed family should
// not spend an extra four seconds queued behind unresponsive addresses.
func TestWGDialBusyFamily(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
			if q == dnsmessage.TypeA {
				return 10 * time.Millisecond, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}
			}
			return 850 * time.Millisecond, []string{"2001:db8::1"}
		})
		n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a.Addr().Is6() {
				return wgTestConn(), nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		wgTestDial(t, n, "tcp", 900*time.Millisecond)
	})
}

func TestWGDialPartialTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var late atomic.Int32
		n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
			if q == dnsmessage.TypeA {
				return 10 * time.Millisecond, []string{"192.0.2.1"}
			}
			if late.Add(1) <= 2 {
				return 20 * time.Second, nil
			}
			return 100 * time.Millisecond, []string{"2001:db8::1"}
		})
		n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) { return wgTestConn(), nil }
		wgTestDial(t, n, "tcp", 50*time.Millisecond)
		time.Sleep(3 * time.Second)
		ips, err := n.LookupHost("feed.example")
		if err != nil || len(ips) != 1 || late.Load() != 2 {
			t.Fatalf("unexpected partial result: %v %v", ips, err)
		}
		time.Sleep(5 * time.Second)
		wgTestDial(t, n, "tcp6", 110*time.Millisecond)
		if late.Load() != 3 {
			t.Fatal("partial cache did not refresh")
		}
	})
}

type wgTestPacketConn struct {
	net.PacketConn
	read func()
}

func (*wgTestPacketConn) Close() error        { return nil }
func (*wgTestPacketConn) LocalAddr() net.Addr { return &net.UDPAddr{Port: 12345} }
func (c *wgTestPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.read()
	return 0, nil, net.ErrClosed
}

func TestWGBackoffHandover(t *testing.T) {
	old := &wgTestPacketConn{}
	newPC := &wgTestPacketConn{read: func() { t.Fatal("blocked on new socket with queued handshake reply") }}
	b := &bind{ctx: t.Context(), listenFunc: func(context.Context) (net.PacketConn, error) { return old, nil }}
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:51820"))
	old.read = func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		pkt := make([]byte, 92)
		copy(pkt, []byte{2, 1, 2, 3, 4})
		b.shadowType2Ch <- wgShadowReply{addr: addr, data: pkt}
		b.PacketConn = newPC
		b.connRef.Store(&wgConnRef{pc: newPC})
	}
	bufs, sizes, eps := [][]byte{make([]byte, 1500)}, make([]int, 1), make([]conn.Endpoint, 1)
	n, err := fns[0](bufs, sizes, eps)
	if err != nil || n != 1 || sizes[0] != 92 || eps[0].DstToString() != addr.String() || string(bufs[0][:5]) != "\x02\x00\x00\x00\x04" {
		t.Fatalf("lost or corrupted handshake reply: n=%d err=%v", n, err)
	}
}

func TestWGBackoffIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := new(wgdevice.Device), new(wgdevice.Device)
		ka, kb := new(wgdevice.Keypair), new(wgdevice.Keypair)
		for i := range uint64(9) {
			if i != 2 && i != 4 {
				wgdevice.RecordAuthenticatedRx(a, ka, i)
			}
			wgdevice.RecordAuthenticatedRx(b, kb, i)
		}
		time.Sleep(2500 * time.Millisecond)
		wgdevice.RecordAuthenticatedRx(a, ka, 9)
		wgdevice.RecordAuthenticatedRx(b, kb, 9)
		wgdevice.RecordAuthenticatedRx(a, ka, 2) // reordered into the previous window
		if _, _, _, fresh := wgdevice.GetRxLossSnapshot(nil); fresh || wgdevice.TriggerFastHandshake(nil) || wgdevice.ForceHandshakeAfterBackoff(nil) {
			t.Fatal("nil target must leave other tunnels alone")
		}
		if rx, missed, pct, fresh := wgdevice.GetRxLossSnapshot(a); !fresh || rx != 9 || missed != 1 || pct != 10 {
			t.Fatalf("first tunnel: %v %d %d %d", fresh, rx, missed, pct)
		}
		if _, _, _, fresh := wgdevice.GetRxLossSnapshot(a); fresh {
			t.Fatal("loss sample consumed twice")
		}
		if rx, missed, pct, fresh := wgdevice.GetRxLossSnapshot(b); !fresh || rx != 10 || missed != 0 || pct != 0 {
			t.Fatalf("second tunnel: %v %d %d %d", fresh, rx, missed, pct)
		}
	})
}

func TestWGBackoffWake(t *testing.T) {
	ch := make(chan struct{})
	until := time.Unix(12, 0)
	for _, mask := range []bool{true, false} {
		b := &bind{PacketConn: &net.UDPConn{}, closeCh: ch, backoffUntil: until, hasFinalMask: mask, rebindAfterBackoff: !mask}
		if b.backoffPending(ch, until, until.Add(-1)) || !b.backoffPending(ch, until, until) || b.backoffPending(make(chan struct{}), until, until) {
			t.Fatalf("incorrect lifetime (FinalMask=%t)", mask)
		}
		b.backoffUntil = until.Add(time.Second)
		if b.backoffPending(ch, until, until.Add(time.Minute)) {
			t.Fatal("obsolete timer fired")
		}
		b.backoffUntil = time.Time{}
		if b.backoffPending(ch, until, until) {
			t.Fatal("duplicate retry after recovery")
		}
	}
}

func TestWGDialLateFamily(t *testing.T) {
	for _, network := range []string{"tcp", "tcp4", "tcp6"} {
		for _, good4 := range []bool{false, true} {
			if (network == "tcp4" && !good4) || (network == "tcp6" && good4) {
				continue
			}
			t.Run(network+map[bool]string{true: "-late4", false: "-late6"}[good4], func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var queries, wrong atomic.Int32
					n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
						queries.Add(1)
						ip, delay := "2001:db8::1", 200*time.Millisecond
						if q == dnsmessage.TypeA {
							ip = "192.0.2.1"
						}
						if (q == dnsmessage.TypeA) == good4 {
							delay += 100 * time.Millisecond
						}
						return delay, []string{ip}
					})
					n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
						if a.Addr().Is4() != good4 {
							wrong.Add(1)
							<-ctx.Done()
							return nil, ctx.Err()
						}
						time.Sleep(240 * time.Millisecond)
						return wgTestConn(), nil
					}
					wgTestDial(t, n, network, 710*time.Millisecond)
					before := wrong.Load()
					wgTestDial(t, n, network, 250*time.Millisecond)
					if queries.Load() != 2 || network != "tcp" && wrong.Load() != 0 || before > 1 {
						t.Errorf("queries=%d wrong family=%d", queries.Load(), wrong.Load())
					}
				})
			})
		}
	}
}

func TestWGDialStaleRefresh(t *testing.T) {
	for _, age := range []time.Duration{10 * time.Second, 61 * time.Second, 181 * time.Second} {
		t.Run(age.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var queries atomic.Int32
				n := wgTestNetwork(func(dnsmessage.Type) (time.Duration, []string) {
					if queries.Add(1) == 1 {
						return 200 * time.Millisecond, []string{"192.0.2.1"}
					}
					return 200 * time.Millisecond, []string{"192.0.2.2"}
				})
				n.hasV6 = false
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					if a.Addr().String() == "192.0.2.1" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					time.Sleep(240 * time.Millisecond)
					return wgTestConn(), nil
				}
				if _, err := n.LookupHost("feed.example"); err != nil {
					t.Fatal(err)
				}
				time.Sleep(age)
				wgTestDial(t, n, "tcp", 1500*time.Millisecond)
				if queries.Load() != 2 {
					t.Errorf("queries=%d", queries.Load())
				}
			})
		})
	}
}

func TestWGDialFastPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var queries atomic.Int32
		n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
			queries.Add(1)
			if q == dnsmessage.TypeA {
				return 200 * time.Millisecond, []string{"192.0.2.1"}
			}
			return 400 * time.Millisecond, []string{"2001:db8::1"}
		})
		n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if !a.Addr().Is4() {
				return nil, errors.New("unexpected family")
			}
			time.Sleep(100 * time.Millisecond)
			return wgTestConn(), nil
		}
		var group sync.WaitGroup
		for range 12 {
			group.Go(func() { wgTestDial(t, n, "tcp", 335*time.Millisecond) })
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		defer cancel()
		_, err := n.LookupContextHost(ctx, "feed.example")
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsTimeout || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiter: %v", err)
		}
		group.Wait()
		time.Sleep(100 * time.Millisecond)
		ips, err := n.LookupHost("feed.example")
		if err != nil || len(ips) != 2 || queries.Load() != 2 {
			t.Fatalf("completed cache=%v err=%v queries=%d", ips, err, queries.Load())
		}
		ips[0] = "mutated"
		again, _ := n.LookupHost("feed.example")
		if again[0] == "mutated" {
			t.Fatal("caller changed cache")
		}
	})
}

func TestWGDialWarmBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var queries, primary, fallback atomic.Int32
		var stalled atomic.Bool
		n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
			queries.Add(1)
			if q == dnsmessage.TypeA {
				return time.Millisecond, []string{"192.0.2.1"}
			}
			return time.Millisecond, []string{"2001:db8::1"}
		})
		n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a.Addr().Is4() {
				primary.Add(1)
				if stalled.Load() {
					<-ctx.Done()
					return nil, ctx.Err()
				}
			} else {
				fallback.Add(1)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(300 * time.Millisecond):
				return wgTestConn(), nil
			}
		}
		wgTestDial(t, n, "tcp", 305*time.Millisecond)
		synctest.Wait()
		fallback.Store(0)
		var group sync.WaitGroup
		for range 24 {
			group.Go(func() { wgTestDial(t, n, "tcp", 300*time.Millisecond) })
		}
		group.Wait()
		synctest.Wait()
		t.Logf("warm burst: attempts=%d extra=%d", primary.Load()-1+fallback.Load(), fallback.Load())
		if fallback.Load() != 0 || primary.Load() != 25 || queries.Load() != 2 {
			t.Error("redundant dials to healthy destination")
		}
		stalled.Store(true)
		wgTestDial(t, n, "tcp", 620*time.Millisecond)
		wgTestDial(t, n, "tcp", 300*time.Millisecond)
	})
}

func TestWGDialDNSDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count atomic.Int32
		n := wgTestNetwork(func(dnsmessage.Type) (time.Duration, []string) { count.Add(1); return time.Minute, nil })
		n.hasV6 = false
		start := time.Now()
		_, err := n.LookupHost("feed.example")
		var de *net.DNSError
		if !errors.As(err, &de) || !de.Timeout() || count.Load() != 2 || time.Since(start) != 2250*time.Millisecond {
			t.Fatalf("timeout: elapsed=%v count=%d err=%v", time.Since(start), count.Load(), err)
		}
		n.dnsServers = nil
		if _, err := n.LookupHost("no-dns.example"); !errors.As(err, &de) || de.IsNotFound {
			t.Fatalf("no server: %v", err)
		}
	})
}
