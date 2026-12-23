package tun

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestWARPTCPDownloadHandshake(t *testing.T) {
	for _, remote := range []bool{false, true} {
		for _, scale := range []bool{false, true} {
			for _, seq := range []uint32{77, 1 << 31, ^uint32(0) - 50} {
				l := newLink()
				var packet []byte
				l.out = func(p []byte) { packet = p }
				s := &stack{mtu: 1280, window: tcpLargeWindow, stamps: remote, tun: l}
				f := flow{src: netip.MustParseAddrPort("192.0.2.1:443"), dst: netip.MustParseAddrPort("192.0.2.2:12345")}
				c := newTCPConn(s, f)
				c.opened, c.rcvShift = make(chan struct{}), tcpWindowShift
				s.opening.Add(1)
				c.sendSyn()
				win := func() int32 { return int32(binary.BigEndian.Uint16(packet[c.ipSize+14:])) }
				if win() != 65535 {
					t.Fatal("scaled SYN")
				}
				reply := segment{flags: tcpSyn | tcpAck, seq: seq, ack: c.sndNxt, window: 65535}
				if scale {
					reply.options = []byte{3, 3, 7}
				}
				c.input(reply)
				enabled := remote && scale && warpRemoteBuildProfile == "high-throughput"
				want := int32(65535)
				if enabled {
					want = warpInitialDownload >> tcpWindowShift
				}
				if (c.download.limit > 0) != enabled || win() != want || !c.established || c.rcvAcked != seq+1 {
					t.Fatalf("remote=%v scale=%v seq=%x: window=%d want=%d", remote, scale, seq, win(), want)
				}
			}
		}
	}
}

func TestWARPTCPDownloadWindow(t *testing.T) {
	c, packets := warpRecoveryConn(t)
	c.rcvShift = tcpWindowShift
	c.download.limit = warpInitialDownload
	c.rcvAdvertised = 1 << 20
	c.rcvNxt += 4097 // cross the sequence wrap
	c.sendAck()
	step := int32(1) << c.rcvShift
	remaining := int32(1<<20 - 4097)
	if got := c.rcvAdvertised; got < remaining || got >= remaining+step {
		t.Fatalf("previous right edge lost: got=%d remaining=%d", got, remaining)
	}
	c.rcvNxt += uint32(c.rcvAdvertised)
	c.sendAck()
	if c.rcvAdvertised != warpInitialDownload {
		t.Fatal("window did not converge")
	}
	count := len(*packets)
	c.rcvLen = 1
	c.taken(1)
	if len(*packets) != count {
		t.Fatal("spurious ACK for unchanged window")
	}
	c.rcvLen = c.window - step + 1
	c.sendAck()
	if c.rcvAdvertised != 0 {
		t.Fatal("advertised beyond available space")
	}
	c.taken(c.rcvLen)
	if len(*packets) != count+2 || c.rcvAdvertised != warpInitialDownload {
		t.Fatal("zero window did not reopen")
	}
}

func TestWARPTCPDownloadSharing(t *testing.T) {
	s := &stack{}
	start := time.Now()
	newFlow := func() *tcpConn {
		return &tcpConn{stack: s, window: tcpLargeWindow, minRTT: 240 * time.Millisecond,
			download: warpDownload{limit: warpInitialDownload}, lastRxAt: start}
	}
	a, b := newFlow(), newFlow()
	advance := func(c *tcpConn, ms int, size int) {
		c.lastRxAt = start.Add(time.Duration(ms) * time.Millisecond)
		c.sampleDownload(size, true)
	}
	advance(a, 0, 1200)
	for i := 1; i <= 4; i++ {
		before := a.download.limit
		advance(a, 16*i, 24<<10)
		if a.download.limit > before*2 {
			t.Fatal("unbounded growth")
		}
	}
	solo := a.download.limit
	if solo < 360<<10 {
		t.Fatal("single flow below measured path capacity")
	}
	advance(b, 64, 1200)
	advance(b, 80, 24<<10)
	advance(a, 96, 24<<10)
	if a.download.limit >= solo*3/4 || a.download.limit <= solo/3 {
		t.Fatalf("bad share %d vs %d", a.download.limit, solo)
	}
	advance(a, 600, 1200)
	advance(a, 616, 24<<10)
	if a.download.limit != solo {
		t.Fatal("idle competitor still counted")
	}
	a.lastRxAt = start.Add(620 * time.Millisecond)
	a.sampleDownload(1<<20, false)
	if a.download.limit != solo || a.download.sample != 1<<20 {
		t.Fatal("gap changed the window or discarded the pending sample")
	}
	a.resetDownload()
	if a.download != (warpDownload{limit: warpInitialDownload}) {
		t.Fatal("roaming kept old path state")
	}
	for i := 0; i < 16; i++ {
		advance(a, 700+i, 64<<10)
	}
	if a.download.limit != min(int32(tcpLargeWindow), 64<<10*240*9/8) {
		t.Fatalf("fast path stuck at %d", a.download.limit)
	}
}

func TestWARPTCPDownloadConcurrent(t *testing.T) {
	var s, other warpStreams
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			var d warpDownload
			for range 128 {
				if n := s.active(&d, time.Now(), time.Second); n < 1 || n > 4 {
					t.Errorf("active=%d", n)
				}
			}
		})
	}
	wg.Wait()
	if other.active(new(warpDownload), time.Now(), time.Second) != 1 {
		t.Fatal("shared state across tunnels")
	}
}

func TestWARPTCPDownloadContinuousSlowSample(t *testing.T) {
	c := &tcpConn{stack: &stack{}, window: tcpLargeWindow, minRTT: 120 * time.Millisecond,
		download: warpDownload{limit: warpInitialDownload}, lastRxAt: time.Unix(10, 0)}
	c.sampleDownload(1200, true)
	for range 3 {
		c.lastRxAt = c.lastRxAt.Add(50 * time.Millisecond)
		c.sampleDownload(8<<10, true)
	}
	// Individual gaps are short even though 24 KiB takes longer than one RTT.
	if c.download.id == 0 || c.download.peak != (24<<10)*120/150 {
		t.Fatalf("continuous download ignored: id=%d peak=%d", c.download.id, c.download.peak)
	}
}

func TestWARPTCPDownloadBatchTiming(t *testing.T) {
	c := &tcpConn{stack: &stack{}, window: tcpLargeWindow, minRTT: 240 * time.Millisecond,
		download: warpDownload{limit: warpInitialDownload}, lastRxAt: time.Unix(10, 0)}
	for range 55 {
		c.sampleDownload(1228, true)
	}
	if c.download.limit != warpInitialDownload || c.download.peak != 0 {
		t.Fatalf("one timestamp produced window=%d peak=%d", c.download.limit, c.download.peak)
	}
	c.lastRxAt = c.lastRxAt.Add(20 * time.Millisecond)
	c.sampleDownload(1228, true)
	if c.download.limit != 2*warpInitialDownload || c.download.peak != 55*1228*12 {
		t.Fatalf("timed delivery lost: window=%d peak=%d", c.download.limit, c.download.peak)
	}
}

func TestWARPTCPDownloadIdleReuse(t *testing.T) {
	c := &tcpConn{stack: &stack{}, window: tcpLargeWindow, rcvShift: tcpWindowShift, minRTT: 120 * time.Millisecond,
		download: warpDownload{limit: warpInitialDownload}, lastRxAt: time.Unix(10, 0)}
	c.sampleDownload(1200, true)
	for range 4 {
		c.lastRxAt = c.lastRxAt.Add(3 * time.Millisecond)
		c.sampleDownload(24<<10, true)
	}
	c.rcvAdvertised = c.downloadWindow(c.window)
	if c.rcvAdvertised <= warpInitialDownload {
		t.Fatal("expected a grown window")
	}
	c.lastRxAt = c.lastRxAt.Add(10 * time.Second)
	c.sampleDownload(1024, true)
	if c.download.limit != warpInitialDownload || c.download.peak != 0 {
		t.Fatalf("reused stale estimate: window=%d peak=%d", c.download.limit, c.download.peak)
	}
	c.rcvNxt += 1024
	if got := c.downloadWindow(c.window); got != c.rcvAdvertised-1024 {
		t.Fatalf("after idle: advertised %d, previous promise %d", got, c.rcvAdvertised-1024)
	}
}

func TestWARPTCPDownloadResetIsolation(t *testing.T) {
	s := &stack{}
	now := time.Unix(10, 0)
	a := &tcpConn{stack: s, download: warpDownload{limit: warpInitialDownload}}
	b := &tcpConn{stack: s, download: warpDownload{limit: warpInitialDownload}}
	s.streams.active(&a.download, now, time.Second)
	s.streams.active(&b.download, now, time.Second)
	a.resetDownload()
	if got := s.streams.active(new(warpDownload), now, time.Second); got != 2 {
		t.Fatalf("reset of A should leave B and the new stream active: got %d", got)
	}
}

func TestWARPTCPDownloadBurstAcrossRTT(t *testing.T) {
	c := &tcpConn{stack: &stack{}, window: tcpLargeWindow, minRTT: 240 * time.Millisecond,
		download: warpDownload{limit: warpInitialDownload}, lastRxAt: time.Unix(10, 0)}
	// A single receive batch almost fills the initial window. The next
	// window arrives one RTT later with a small amount of jitter.
	for range 56 {
		c.sampleDownload(1228, true)
	}
	c.lastRxAt = c.lastRxAt.Add(245 * time.Millisecond)
	c.sampleDownload(1228, true)
	if c.download.limit <= warpInitialDownload || c.download.peak != 56*1228*240/245 {
		t.Fatalf("spaced bursts: window=%d peak=%d", c.download.limit, c.download.peak)
	}
}

func TestWARPTCPDownloadReorderedACK(t *testing.T) {
	if warpRemoteBuildProfile != "high-throughput" {
		t.Skip("HighThroughput active receive window")
	}
	synctest.Test(t, func(t *testing.T) {
		c, packets := warpRecoveryConn(t)
		c.rcvShift = tcpWindowShift
		c.startDownload()
		base := c.rcvNxt
		p := make([]byte, 1200)
		for range 24 {
			start := c.rcvNxt
			for _, seq := range []uint32{start + 1200, start} {
				c.input(segment{seq: seq, ack: c.sndUna, flags: tcpAck, window: 65535, payload: p})
				time.Sleep(time.Millisecond) // virtual clock
			}
		}
		h := (*packets)[len(*packets)-1][c.ipSize:]
		ack := binary.BigEndian.Uint32(h[8:]) - base
		win := int32(binary.BigEndian.Uint16(h[14:])) << c.rcvShift
		if ack != 57600 || c.rcvLen != 57600 || c.stack.streams.total.Load() != 57600 || win != 4*warpInitialDownload {
			t.Fatalf("ACK=%d readable=%d measured=%d wire window=%d", ack, c.rcvLen, c.stack.streams.total.Load(), win)
		}
		if c.download.peak != 1200*240 {
			t.Fatalf("rate distorted by reordering: peak=%d", c.download.peak)
		}
	})
}

func TestWARPTCPDownloadMovingGap(t *testing.T) {
	if warpRemoteBuildProfile != "high-throughput" {
		t.Skip("HighThroughput active receive window")
	}
	synctest.Test(t, func(t *testing.T) {
		c, _ := warpRecoveryConn(t)
		c.rcvShift = tcpWindowShift
		c.startDownload()
		base := c.rcvNxt
		add := func(offset uint32) {
			c.input(segment{seq: base + 1200*offset, ack: c.sndUna, flags: tcpAck, window: 65535, payload: make([]byte, 1200)})
			time.Sleep(time.Millisecond) // virtual clock
		}
		// Always one segment queued beyond the next hole. Every other packet
		// advances the cumulative ACK by two segments.
		add(1)
		for i := uint32(0); i < 48; i += 2 {
			add(i + 3)
			add(i)
		}
		if c.rcvNxt-base != 57600 || c.rcvHeldBytes != 1200 || c.rcvAdvertised <= warpInitialDownload {
			t.Fatalf("moving gap: ACK=%d held=%d window=%d", c.rcvNxt-base, c.rcvHeldBytes, c.rcvAdvertised)
		}
		// Filling part of a single large gap must not give us credit for all
		// the queued bytes, even when the cumulative ACK moves slightly.
		b, _ := warpRecoveryConn(t)
		b.rcvShift = tcpWindowShift
		b.startDownload()
		for i := uint32(2); i < 40; i++ {
			b.input(segment{seq: b.rcvNxt + i*1200, ack: b.sndUna, flags: tcpAck, window: 65535, payload: make([]byte, 1200)})
			time.Sleep(time.Millisecond)
		}
		b.input(segment{seq: b.rcvNxt, ack: b.sndUna, flags: tcpAck, window: 65535, payload: make([]byte, 1200)})
		if b.download.peak != 0 || b.rcvAdvertised != warpInitialDownload {
			t.Fatalf("counted undeliverable data: peak=%d window=%d", b.download.peak, b.rcvAdvertised)
		}
	})
}

func TestWARPTCPDownloadGapAccounting(t *testing.T) {
	if warpRemoteBuildProfile != "high-throughput" {
		t.Skip("HighThroughput active receive window")
	}
	c, _ := warpRecoveryConn(t)
	c.rcvShift = tcpWindowShift
	c.startDownload()
	base := c.rcvNxt
	for _, r := range [][3]int{{800, 1400, 600}, {800, 1400, 600}, {800, 1600, 800},
		{1800, 2600, 1600}, {1100, 2000, 1800}, {0, 1200, 2600}, {2400, 3000, 3000}} {
		c.input(segment{seq: base + uint32(r[0]), ack: c.sndUna, flags: tcpAck, window: 65535, payload: make([]byte, r[1]-r[0])})
		if got := c.stack.streams.total.Load(); got != uint64(r[2]) {
			t.Fatalf("after [%d,%d): counted %d unique bytes, want %d", r[0], r[1], got, r[2])
		}
	}
}
