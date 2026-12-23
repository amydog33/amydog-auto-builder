package tun

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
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
	a.sampleDownload(1<<20, false)
	if a.download.limit != solo || a.download.sample != 0 {
		t.Fatal("gap inflated estimate")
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
