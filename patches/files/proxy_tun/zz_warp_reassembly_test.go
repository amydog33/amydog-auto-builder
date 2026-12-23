package tun

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

func TestWARPTCPHeldLongerRetransmission(t *testing.T) {
	if warpRemoteBuildProfile != "high-throughput" {
		t.Skip("HighThroughput remote reassembly")
	}
	c, _ := warpRecoveryConn(t)
	base := c.rcvNxt // wrap in the extended part of the second segment
	data := make([]byte, 2200)
	for i := range data {
		data[i] = byte(i)
	}
	c.receive(segment{seq: base + 1200, payload: data[1200:1600]})
	c.receive(segment{seq: base + 1200, payload: data[1200:2200]})
	c.receive(segment{seq: base, payload: data[:1200]})
	if c.rcvNxt != base+2200 || c.rcvLen != 2200 || c.rcvHeldBytes != 0 {
		t.Fatalf("all 2200 bytes arrived, ACK advanced by %d, readable=%d held=%d", c.rcvNxt-base, c.rcvLen, c.rcvHeldBytes)
	}
	got := make([]byte, len(data))
	if n, err := c.Read(got); err != nil || n != len(data) || !bytes.Equal(got, data) {
		t.Fatalf("bad reassembly: n=%d err=%v", n, err)
	}
}

func TestWARPTCPHeldSpanningGaps(t *testing.T) {
	if warpRemoteBuildProfile != "high-throughput" {
		t.Skip("HighThroughput remote reassembly")
	}
	c, packets := warpRecoveryConn(t)
	base := c.rcvNxt
	want := bytes.Repeat([]byte{7}, 5200)
	for _, r := range [][2]int{{600, 900}, {900, 1100}, {1300, 2500}, {2700, 2850}, {3050, 3400}, {3400, 3600}, {4800, 5200}} {
		p := bytes.Repeat([]byte{byte(r[0])}, r[1]-r[0])
		copy(want[r[0]:], p)
		c.hold(base+uint32(r[0]), p)
	}
	pooled := c.rcvHeld[2].data
	// Extend across two complete buffers, with partial overlaps at both ends.
	// Previously accepted bytes must be kept even when the new copy differs.
	p := bytes.Repeat([]byte{7}, 3200-1000)
	c.hold(base+1000, p)
	c.hold(base+1000, p) // duplicate
	clear(p)
	if c.rcvHeldBytes != 3400 || c.heldBlock(0) != [2]uint32{base + 600, base + 3600} {
		t.Fatalf("spanning segment left gaps: held=%d first=%v", c.rcvHeldBytes, c.heldBlock(0))
	}
	c.sendAck()
	got := (*packets)[len(*packets)-1][c.ipSize+tcpHeaderSize+tcpStamps:]
	sack := append(warpSACK(base+600, base+3600), warpSACK(base+4800, base+5200)[4:]...)
	sack[3] = 18
	if !bytes.Equal(got, sack) {
		t.Fatalf("wrong SACK blocks: %x, want %x", got, sack)
	}
	c.receive(segment{seq: base, payload: want[:600]})
	c.receive(segment{seq: base + 3600, payload: want[3600:4800]})
	if c.rcvNxt != base+5200 || c.rcvHeldBytes != 0 || len(c.rcvHeld) != 0 || pooled.Cap() != 0 {
		t.Fatal("incomplete drain or pooled buffer retained")
	}
	result := make([]byte, len(want))
	if n, err := c.Read(result); err != nil || n != len(want) || !bytes.Equal(result, want) {
		t.Fatalf("bad overlap contents: n=%d err=%v", n, err)
	}
}

func TestWARPTCPHeldCoverage(t *testing.T) {
	if warpRemoteBuildProfile != "high-throughput" {
		t.Skip("HighThroughput remote reassembly")
	}
	// Independently track every byte, including holes, duplicate payloads
	// and wraparound. Do not derive the expected ranges from SACK metadata.
	rng := rand.New(rand.NewPCG(77, 1200))
	for round := range 12 {
		c, _ := warpRecoveryConn(t)
		base := c.rcvNxt
		var want [8192]byte
		var count uint32
		for step := range 100 {
			start := 1 + rng.IntN(len(want)-1)
			end := min(len(want), start+1+rng.IntN(1200))
			value := byte(step + 1)
			c.hold(base+uint32(start), bytes.Repeat([]byte{value}, end-start))
			for i := start; i < end; i++ {
				if want[i] == 0 {
					want[i] = value
					count++
				}
			}
			if c.rcvHeldBytes != count {
				t.Fatalf("round=%d step=%d: held=%d want=%d", round, step, c.rcvHeldBytes, count)
			}
			var actual [len(want)]byte
			for i := 0; i < len(c.rcvHeld); {
				j := i
				for j < len(c.rcvHeld) {
					h := c.rcvHeld[j]
					if j > i && c.rcvHeld[j-1].seq+uint32(c.rcvHeld[j-1].data.Len()) != h.seq {
						break
					}
					copy(actual[h.seq-base:], h.data.Bytes())
					j++
				}
				if c.rcvHeld[i].run != uint32(j-i) || c.rcvHeld[j-1].run != uint32(j-i) {
					t.Fatalf("round=%d step=%d: wrong SACK run [%d,%d)", round, step, i, j)
				}
				i = j
			}
			if actual != want {
				t.Fatalf("round=%d step=%d: changed data or wrong coverage", round, step)
			}
		}
	}
}

func TestWARPTCPHeldFullQueue(t *testing.T) {
	if warpRemoteBuildProfile != "high-throughput" {
		t.Skip("HighThroughput remote reassembly")
	}
	c, _ := warpRecoveryConn(t)
	base := c.rcvNxt
	for i := range tcpHeld {
		c.hold(base+uint32(2*i+1), []byte{1})
	}
	c.hold(base+1, []byte{1, 2, 1, 2, 1, 2})
	if c.rcvHeldBytes != tcpHeld+3 || len(c.rcvHeld) != tcpHeld-2 || c.heldBlock(0) != [2]uint32{base + 1, base + 8} {
		t.Fatalf("full queue: bytes=%d segments=%d first=%v", c.rcvHeldBytes, len(c.rcvHeld), c.heldBlock(0))
	}
}
