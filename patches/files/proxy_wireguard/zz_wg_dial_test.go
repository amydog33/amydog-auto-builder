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

// A second wave can arrive while the other DNS family is still outstanding.
// The working address must be usable without waiting for the final cache write.
func TestWGDialPendingBurst(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "cold", true: "refresh"}[stale], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var queries, extra, good atomic.Int32
				n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
					queries.Add(1)
					if q == dnsmessage.TypeA {
						return 10 * time.Millisecond, []string{"192.0.2.1", "192.0.2.2"}
					}
					return 1500 * time.Millisecond, []string{"2001:db8::1"}
				})
				if stale {
					n.resolver.cache = map[string]wgAnswer{"feed.example": {
						ips: []netip.Addr{netip.MustParseAddr("192.0.2.99")}, expires: time.Now().Add(time.Minute),
					}}
				}
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					if a.Addr().String() != "192.0.2.2" {
						extra.Add(1)
						<-ctx.Done()
						return nil, ctx.Err()
					}
					good.Add(1)
					select {
					case <-time.After(300 * time.Millisecond):
						return wgTestConn(), nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				wgTestDial(t, n, "tcp", 750*time.Millisecond)
				synctest.Wait()
				extra.Store(0)
				start := time.Now()
				var group sync.WaitGroup
				for range 24 {
					group.Go(func() { wgTestDial(t, n, "tcp", time.Second) })
				}
				group.Wait()
				synctest.Wait()
				elapsed := time.Since(start)
				t.Logf("burst elapsed=%v extra=%d good=%d", elapsed, extra.Load(), good.Load()-1)
				if elapsed != 300*time.Millisecond || extra.Load() != 0 || good.Load() != 25 {
					t.Error("pending lookup did not reuse the working IP")
				}
				time.Sleep(2 * time.Second)
				ips, err := n.LookupHost("feed.example")
				// A, AAAA and the single 450 ms hedge for the slow AAAA.
				if err != nil || queries.Load() != 3 || len(ips) != 3 || ips[0] != "192.0.2.2" || ips[1] != "2001:db8::1" || ips[2] != "192.0.2.1" {
					t.Fatalf("final addresses=%v err=%v queries=%d", ips, err, queries.Load())
				}
			})
		})
	}
}

func TestWGDialPromotedFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
			if q == dnsmessage.TypeA {
				return time.Millisecond, []string{"192.0.2.1", "192.0.2.2"}
			}
			return time.Millisecond, []string{"2001:db8::1"}
		})
		if _, err := n.LookupHost("feed.example"); err != nil {
			t.Fatal(err)
		}
		original := n.resolver.cache["feed.example"]
		n.resolver.promote("feed.example", wgDialSample{ip: original.ips[2], at: time.Now(), port: 443})
		if original.ips[0].String() != "192.0.2.1" || original.ips[1].Is4() {
			t.Fatal("mutated a published answer")
		}
		n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a.Addr().Is6() {
				time.Sleep(240 * time.Millisecond)
				return wgTestConn(), nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		wgTestDial(t, n, "tcp", 460*time.Millisecond)
	})
}

func TestWGDialPartialWinner(t *testing.T) {
	for _, mode := range []string{"other-port", "tcp4", "tcp6", "failed", "removed"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
					if q == dnsmessage.TypeAAAA {
						return time.Millisecond, []string{"2001:db8::1", "2001:db8::2"}
					}
					return 400 * time.Millisecond, []string{"192.0.2.1"}
				})
				const host = "feed.example"
				if _, err := n.LookupHost(host); err != nil {
					t.Fatal(err)
				}
				defer time.Sleep(time.Second) // let the shared lookup finish inside synctest
				ip := netip.MustParseAddr("2001:db8::2")
				if mode == "removed" {
					ip = netip.MustParseAddr("2001:db8::99")
				}
				n.resolver.promote(host, wgDialSample{ip: ip, port: 443, at: time.Now()})
				network, address, want := "tcp", wgTestHost, "2001:db8::1"
				switch mode {
				case "other-port":
					address = host + ":80"
				case "tcp4":
					network, want = mode, "192.0.2.1"
				case "tcp6":
					network, want = mode, ip.String()
				}
				var calls atomic.Int32
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					if calls.Add(1) == 1 && mode == "failed" && a.Addr() == ip {
						return nil, io.ErrClosedPipe
					}
					if a.Addr().String() != want {
						t.Errorf("unexpected target %v", a)
					}
					return wgTestConn(), nil
				}
				start := time.Now()
				c, err := n.DialContext(t.Context(), network, address)
				if err != nil {
					t.Fatal(err)
				}
				c.Close()
				if mode == "failed" && (time.Since(start) != 0 || calls.Load() != 2) || mode != "failed" && calls.Load() != 1 {
					t.Fatalf("calls=%d elapsed=%v", calls.Load(), time.Since(start))
				}
			})
		})
	}
}

func TestWGDialLateRefresh(t *testing.T) {
	for _, mode := range []string{"late6", "late4", "silent", "tcp4", "short"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				defer time.Sleep(3 * time.Second)
				old, next := "192.0.2.99", []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
				good, first := "2001:db8::1", dnsmessage.TypeA
				if mode == "late4" {
					old, next = "2001:db8::99", []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"}
					good, first = "192.0.2.1", dnsmessage.TypeAAAA
				}
				network, limit := "tcp", 1100*time.Millisecond
				silent := mode == "silent" || mode == "tcp4" || mode == "short"
				if silent {
					good, limit = next[2], 1120*time.Millisecond
					if mode == "tcp4" {
						network, limit = mode, 900*time.Millisecond
					}
				}
				n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
					if q == first {
						return 10 * time.Millisecond, next
					}
					if silent {
						return time.Minute, nil
					}
					return 850 * time.Millisecond, []string{good}
				})
				n.resolver.cache = map[string]wgAnswer{"feed.example": {
					ips: []netip.Addr{netip.MustParseAddr(old)}, expires: time.Now().Add(time.Minute),
				}}
				// Keep the asynchronous process logger outside the virtual clock.
				n.resolver.lastSlow = time.Now()
				var active, calls atomic.Int32
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					calls.Add(1)
					if active.Add(1) > 4 {
						t.Error("exceeded concurrency cap")
					}
					defer active.Add(-1)
					if a.Addr().String() == good {
						time.Sleep(240 * time.Millisecond)
						return wgTestConn(), nil
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				if mode == "short" {
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					c, err := n.DialContext(ctx, network, wgTestHost)
					if err != nil {
						t.Fatal(err)
					}
					c.Close()
				} else {
					wgTestDial(t, n, network, limit)
				}
				synctest.Wait()
				if calls.Load() != 4 || active.Load() != 0 {
					t.Fatalf("attempts=%d active=%d", calls.Load(), active.Load())
				}
			})
		})
	}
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

func TestWGDialSharedFallback(t *testing.T) {
	for _, mode := range []string{"late", "fourth", "cancel", "slowold", "rtt330", "rtt600", "blackhole"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
					if q == dnsmessage.TypeA {
						return 10 * time.Millisecond, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
					}
					if mode == "late" {
						return 900 * time.Millisecond, []string{"2001:db8::1"}
					}
					return 850 * time.Millisecond, []string{"2001:db8::1"}
				})
				n.resolver.cache = map[string]wgAnswer{"feed.example": {ips: []netip.Addr{netip.MustParseAddr("192.0.2.99")}, expires: time.Now().Add(time.Minute)}}
				n.resolver.lastSlow = time.Now().Add(time.Minute)
				var active, peak, calls, won, quick atomic.Int32
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					calls.Add(1)
					k := active.Add(1)
					defer active.Add(-1)
					for p := peak.Load(); p < k; p = peak.Load() {
						if peak.CompareAndSwap(p, k) {
							break
						}
					}
					addr := a.Addr().String()
					wait := time.Minute
					if (mode == "late" && a.Addr().Is6()) || (mode == "fourth" && addr == "192.0.2.3") {
						wait = 240 * time.Millisecond
					}
					if mode == "rtt330" && addr == "192.0.2.3" {
						wait = 330 * time.Millisecond
					}
					if mode == "rtt600" && addr == "192.0.2.3" {
						wait = 600 * time.Millisecond
					}
					if mode == "slowold" && addr == "192.0.2.99" {
						wait = 1700 * time.Millisecond
					}
					select {
					case <-time.After(wait):
						return wgTestConn(), nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				var group sync.WaitGroup
				start := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				for range 24 {
					group.Go(func() {
						c, e := n.DialContext(ctx, "tcp", wgTestHost)
						if c != nil {
							c.Close()
						}
						if e == nil && c != nil {
							won.Add(1)
							if time.Since(start) < 2*time.Second {
								quick.Add(1)
							}
						}
					})
				}
				if mode == "cancel" {
					time.Sleep(1300 * time.Millisecond)
					cancel()
				}
				group.Wait()
				synctest.Wait()
				t.Logf("BURST %s %d %d %d %d %d", mode, time.Since(start).Milliseconds(), won.Load(), quick.Load(), peak.Load(), calls.Load())
				elapsed := time.Since(start)
				switch mode {
				case "fourth", "late", "rtt330", "rtt600":
					limit := map[string]time.Duration{"fourth": 2200, "late": 2200, "rtt330": 2600, "rtt600": 3800}[mode] * time.Millisecond
					if elapsed > limit || calls.Load() != 120 {
						t.Errorf("fallback stalled: %v attempts=%d", elapsed, calls.Load())
					}
				case "slowold", "cancel":
					if peak.Load() > 97 || calls.Load() > 97 {
						t.Error("unconfirmed fallback multiplied attempts")
					}
				case "blackhole":
					if peak.Load() > 97 || calls.Load() > 120 || elapsed > 12*time.Second {
						t.Error("blackhole amplified attempts or exceeded deadline")
					}
				}
				if peak.Load() > 96+8 || active.Load() != 0 || (mode != "cancel" && mode != "blackhole" && won.Load() != 24) || ((mode == "cancel" || mode == "blackhole") && won.Load() != 0) {
					t.Error("unexpected burst result")
				}
				if len(n.resolver.fallbackSlots) != 0 {
					t.Fatal("slot leaked")
				}
			})
		})
	}
}

// The first four IPs stall. Cold callers and a second wave of cache hits
// must elect only one trial, even if the first probe fails immediately.
func TestWGDialExtendedFallback(t *testing.T) {
	for _, mode := range []string{"cold", "cache", "late", "reject", "silent", "cancel", "short", "other-port", "full"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls, probes, active, success atomic.Int32
				n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
					if q == dnsmessage.TypeA {
						return 10 * time.Millisecond, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.3"}
					}
					if mode == "late" {
						return 900 * time.Millisecond, []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"}
					}
					return 20 * time.Millisecond, []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"}
				})
				n.resolver.lastSlow = time.Now().Add(time.Minute)
				if mode == "cache" {
					if _, err := n.LookupHost("feed.example"); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "full" {
					n.resolver.fallbackSlots = make(chan struct{}, 8)
					for range 8 {
						n.resolver.fallbackSlots <- struct{}{}
					}
				}
				start := time.Now()
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					calls.Add(1)
					if active.Add(1) > 104 {
						t.Error("exceeded tunnel allowance")
					}
					defer active.Add(-1)
					fifth := "192.0.2.3"
					if mode == "late" {
						fifth = "2001:db8::2"
					}
					addr := a.Addr().String()
					if addr == fifth {
						probes.Add(1)
						if mode == "reject" {
							return nil, io.ErrUnexpectedEOF
						}
					}
					if a.Port() != 443 && addr == fifth && time.Since(start) < 4*time.Second {
						t.Error("shared proof across ports")
					}
					if mode == "reject" {
						fifth = "2001:db8::3"
					}
					if addr == fifth && mode != "silent" {
						select {
						case <-time.After(240 * time.Millisecond):
							return wgTestConn(), nil
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				budget := 12 * time.Second
				if mode == "short" {
					budget = 1500 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(context.Background(), budget)
				defer cancel()
				var group sync.WaitGroup
				for i := range 24 {
					group.Go(func() {
						host := wgTestHost
						if i >= 12 && mode != "late" {
							time.Sleep(100 * time.Millisecond)
							if mode == "other-port" {
								host = "feed.example:8443"
							}
						}
						c, err := n.DialContext(ctx, "tcp", host)
						if c != nil {
							c.Close()
							if err == nil {
								success.Add(1)
							}
						}
					})
				}
				if mode == "cancel" {
					time.Sleep(1350 * time.Millisecond)
					cancel()
				}
				group.Wait()
				synctest.Wait()
				elapsed := time.Since(start)
				want, held := int32(24), 0
				switch mode {
				case "silent", "cancel":
					want = 0
					if mode == "cancel" && (probes.Load() != 1 || calls.Load() != 97) {
						t.Error("multiplied unconfirmed probes")
					}
				case "short":
					// Short callers already split their budget across ordinary waves.
					if n.resolver.fallbackSlots != nil {
						t.Error("short deadline used extra permit")
					}
				case "full":
					held = 8
					if elapsed > 4500*time.Millisecond {
						t.Error("ordinary slot blocked by permit")
					}
				case "other-port":
					if elapsed < 4*time.Second {
						t.Error("unexpected cross-port shortcut")
					}
				default:
					if elapsed > 2300*time.Millisecond {
						t.Errorf("fallback delayed: %v", elapsed)
					}
					if mode == "reject" && probes.Load() != 1 {
						t.Error("replayed rejected probe")
					}
				}
				if success.Load() != want || elapsed > budget || active.Load() != 0 || len(n.resolver.fallbackSlots) != held || calls.Load() > 24*6 {
					t.Fatalf("success=%d elapsed=%v active=%d held=%d calls=%d", success.Load(), elapsed, active.Load(), len(n.resolver.fallbackSlots), calls.Load())
				}
			})
		})
	}
}

func TestWGDialFallbackRefill(t *testing.T) {
	for _, mode := range []string{"sixth", "tail", "slow-old", "only-probe"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
					if q == dnsmessage.TypeA {
						return 10 * time.Millisecond, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
					}
					return 900 * time.Millisecond, []string{"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "2001:db8::5", "2001:db8::6", "2001:db8::7"}
				})
				n.resolver.cache = map[string]wgAnswer{"feed.example": {ips: []netip.Addr{netip.MustParseAddr("192.0.2.99")}, expires: time.Now().Add(time.Minute)}}
				n.resolver.lastSlow = time.Now().Add(time.Minute)
				held := 0
				if mode == "tail" {
					// No fallback capacity: the last address must still get a turn.
					held = 8
					n.resolver.fallbackSlots = make(chan struct{}, held)
					for range held {
						n.resolver.fallbackSlots <- struct{}{}
					}
				}
				var seen sync.Map
				var active atomic.Int32
				start := time.Now()
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					if _, dup := seen.LoadOrStore(a, true); dup {
						t.Errorf("repeated %v", a)
					}
					if active.Add(1) > 5 {
						t.Error("more than one fallback in flight")
					}
					defer active.Add(-1)
					addr := a.Addr().String()
					delay := time.Minute
					switch mode {
					case "sixth":
						if addr == "2001:db8::2" {
							delay = 240 * time.Millisecond
						}
					case "tail":
						if addr == "2001:db8::7" {
							delay = 240 * time.Millisecond
						}
					case "slow-old":
						if addr == "192.0.2.99" {
							delay = 5500 * time.Millisecond
						}
					case "only-probe":
						if addr == "2001:db8::1" {
							delay = 900 * time.Millisecond
						} else {
							if d := time.Until(start.Add(1500 * time.Millisecond)); d > 0 {
								time.Sleep(d)
							}
							return nil, io.ErrUnexpectedEOF
						}
					}
					select {
					case <-time.After(delay):
						return wgTestConn(), nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				limit := map[string]time.Duration{"sixth": 4500, "tail": 11500, "slow-old": 5500, "only-probe": 2150}[mode] * time.Millisecond
				wgTestDial(t, n, "tcp", limit)
				synctest.Wait()
				if active.Load() != 0 || len(n.resolver.fallbackSlots) != held {
					t.Error("dial or permit leaked")
				}
			})
		})
	}
}
func TestWGDialStaleTailBudget(t *testing.T) {
	for _, target := range []string{"2001:db8::7", "2001:db8::10"} {
		t.Run(target, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := wgTestNetwork(func(q dnsmessage.Type) (time.Duration, []string) {
					if q == dnsmessage.TypeA {
						return time.Millisecond, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
					}
					return 900 * time.Millisecond, []string{
						"2001:db8::4", "2001:db8::5", "2001:db8::6", "2001:db8::7",
						"2001:db8::8", "2001:db8::9", "2001:db8::10",
					}
				})
				n.resolver.cache = map[string]wgAnswer{
					"feed.example": {ips: []netip.Addr{netip.MustParseAddr("192.0.2.99")}, expires: time.Now().Add(time.Minute)},
				}
				n.resolver.lastSlow = time.Now().Add(time.Minute)
				n.resolver.fallbackSlots = make(chan struct{}, 8)
				for range 8 {
					n.resolver.fallbackSlots <- struct{}{}
				}
				var active, peak atomic.Int32
				start := time.Now()
				n.DialContextTCPAddrPort = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
					k := active.Add(1)
					defer active.Add(-1)
					for p := peak.Load(); p < k; p = peak.Load() {
						if peak.CompareAndSwap(p, k) {
							break
						}
					}
					if a.Addr().String() == target {
						select {
						case <-time.After(2100 * time.Millisecond):
							return wgTestConn(), nil
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				c, err := n.DialContext(ctx, "tcp", wgTestHost)
				if c != nil {
					c.Close()
				}
				synctest.Wait()
				if err != nil || c == nil || time.Since(start) >= 12*time.Second {
					t.Fatalf("tail candidate %s did not connect: elapsed=%v err=%v", target, time.Since(start), err)
				}
				if peak.Load() > 5 || active.Load() != 0 || len(n.resolver.fallbackSlots) != 8 {
					t.Fatalf("tail scheduling exceeded allowance: peak=%d active=%d slots=%d", peak.Load(), active.Load(), len(n.resolver.fallbackSlots))
				}
			})
		})
	}
}
