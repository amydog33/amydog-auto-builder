package tun

import (
	"bytes"
	"encoding/binary"
	"testing"
	"testing/synctest"
	"time"
)

func TestWARPTCPShortGap(t *testing.T) {
	for _, mode := range []string{"gap", "reordered", "undo", "local", "no-ts", "zero-window", "partial", "retry", "no-rtt", "lost-repair"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, packets := warpRecoveryConn(t)
				if mode == "local" {
					c.stack.stamps = false
				}
				if mode == "no-ts" {
					c.stamps = false
				}
				base := c.sndUna
				oldCwnd, oldThresh := c.cwnd, c.ssthresh
				payload := bytes.Repeat([]byte{0x71}, c.mss+460)
				start := time.Now()
				if _, err := c.Write(payload); err != nil {
					t.Fatal(err)
				}
				c.mu.Lock()
				defer c.mu.Unlock()
				advance := func(d time.Duration) { c.mu.Unlock(); time.Sleep(d); c.mu.Lock() }
				advance(240 * time.Millisecond)
				end, window := c.sndNxt, uint16(65535)
				switch mode {
				case "zero-window":
					window = 0
				case "partial":
					end--
				case "retry":
					c.retransmits = 1
				case "no-rtt":
					c.minRTT = 0
				}
				c.acknowledge(segment{ack: base, window: window, options: warpSACK(base+uint32(c.mss), end)})
				if mode == "local" {
					if len(*packets) != 3 || !c.recovering {
						t.Fatal("local stack lost native immediate SACK response")
					}
					return
				}
				advance(45 * time.Millisecond)
				if len(*packets) != 2 {
					t.Fatal("no reordering allowance")
				}
				if mode == "reordered" {
					c.acknowledge(segment{ack: c.sndNxt, window: 65535})
				}
				for len(*packets) == 2 && time.Since(start) < 430*time.Millisecond {
					advance(5 * time.Millisecond)
				}
				if warpRemoteBuildProfile != "high-throughput" || (mode != "gap" && mode != "lost-repair" && mode != "undo") {
					if len(*packets) != 2 {
						t.Fatal("ineligible retransmission")
					}
					return
				}
				if len(*packets) != 3 {
					for len(*packets) == 2 && time.Since(start) < 2*time.Second {
						advance(10 * time.Millisecond)
						c.mu.Unlock()
						synctest.Wait()
						c.mu.Lock()
					}
					t.Fatalf("no early repair; first retransmission after %v", time.Since(start))
				}
				t.Logf("first repair observed at %v", time.Since(start))
				seg := (*packets)[2][c.ipSize:]
				if binary.BigEndian.Uint32(seg[4:]) != base || !bytes.Equal(seg[int(seg[12]>>4)*4:], payload[:c.mss]) || !c.timedAt.IsZero() {
					t.Fatal("incorrect retransmitted range or RTT sample")
				}
				if mode == "undo" {
					if c.cwnd >= oldCwnd {
						t.Fatal("missing congestion response")
					}
					opts := binary.BigEndian.AppendUint32([]byte{1, 1, 8, 10, 0, 0, 0, 1}, c.stampSent-300)
					c.acknowledge(segment{ack: c.sndNxt, window: 65535, flags: tcpAck, options: opts})
					if c.recovering || c.cwnd != oldCwnd || c.ssthresh != oldThresh {
						t.Fatal("spurious short repair reduced window")
					}
					return
				}
				advance(240 * time.Millisecond)
				if len(*packets) != 3 {
					t.Fatal("duplicate recovery before ACK")
				}
				if mode == "gap" {
					c.acknowledge(segment{ack: c.sndNxt, window: 65535})
				}
				advance(700 * time.Millisecond)
				if mode == "gap" && (len(*packets) != 3 || c.recovering) || mode == "lost-repair" && (len(*packets) != 4 || c.retransmits != 1) {
					t.Fatalf("RTO fallback: sent=%d retries=%d", len(*packets), c.retransmits)
				}
			})
		})
	}
}
