package tun

import (
	"slices"

	"github.com/xtls/xray-core/common/buf"
)

// holdOverlap handles a segment that extends beyond the first held segment
// it overlaps. The ordinary trim in hold would discard its entire suffix.
// The left edge has already been trimmed. c.mu is held.
func (c *tcpConn) holdOverlap(i int, seq uint32, payload []byte) {
	end := seq + uint32(len(payload))
	j := i
	var covered uint32
	for j < len(c.rcvHeld) {
		h := c.rcvHeld[j]
		if int32(end-h.seq) <= 0 {
			break
		}
		if int32(end-h.seq) < h.data.Len() {
			// The final overlap ends inside this buffer. Leave it intact.
			payload = payload[:h.seq-seq]
			break
		}
		covered += uint32(h.data.Len())
		j++
	}
	if covered == uint32(len(payload)) {
		return // duplicate across several adjacent buffers
	}
	// Replace at least one complete buffer, so even a full hold queue can
	// accept a longer retransmission. Preserve bytes received first.
	merged := slices.Clone(payload)
	for _, h := range c.rcvHeld[i:j] {
		copy(merged[h.seq-seq:], h.data.Bytes())
		h.data.Release()
	}
	c.rcvHeldBytes += uint32(len(merged)) - covered
	c.rcvHeld = slices.Replace(c.rcvHeld, i, j, held{seq: seq, data: buf.FromBytes(merged)})

	// The replacement can start or end inside an existing SACK run, whose
	// old boundary lengths are now invalid. Rebuild just the joined run.
	lo, hi := i, i
	for lo > 0 && c.rcvHeld[lo-1].seq+uint32(c.rcvHeld[lo-1].data.Len()) == c.rcvHeld[lo].seq {
		lo--
	}
	for hi+1 < len(c.rcvHeld) && c.rcvHeld[hi].seq+uint32(c.rcvHeld[hi].data.Len()) == c.rcvHeld[hi+1].seq {
		hi++
	}
	run := uint32(hi - lo + 1)
	c.rcvHeld[lo].run, c.rcvHeld[hi].run = run, run
	c.rcvRecentBack = uint32(len(c.rcvHeld) - lo)
}
