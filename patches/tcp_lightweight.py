import os
import re

from .common import checked_rewrite, install_go_file, write_text_transaction


TCP_PROFILES = {
    # This profile preserves the shipped V5.9.68 TCP policy.
    "stable": {
        "window": "4 << 20",
        "large_window": "8 << 20",
        "shift": 7,
        "held": 4096,
        "initial_cwnd_mss": 48,
        "ack_every_mss": 2,
        "give_up_minutes": 2,
        "syn_rto_ticks": 5,
        "growth_factor": 4,
        "growth_ack_divisor": 8,
        "soft_loss_num": 3,
        "soft_loss_den": 4,
        "soft_loss_floor_mss": 8,
        "rto_floor_mss": 4,
    },
    # More buffering and a larger startup flight are opt-in and intentionally experimental.
    "high-throughput": {
        "window": "8 << 20",
        "large_window": "16 << 20",
        "shift": 8,
        "held": 8192,
        "initial_cwnd_mss": 64,
        "ack_every_mss": 8,
        "give_up_minutes": 2,
        "syn_rto_ticks": 5,
        "growth_factor": 6,
        "growth_ack_divisor": 4,
        "soft_loss_num": 7,
        "soft_loss_den": 8,
        "soft_loss_floor_mss": 8,
        "rto_floor_mss": 4,
    },
    # Keep RFC-like loss backoff and a longer outage tolerance; retain SACK reorder filtering.
    "weak-network": {
        "window": "4 << 20",
        "large_window": "8 << 20",
        "shift": 7,
        "held": 4096,
        "initial_cwnd_mss": 10,
        "ack_every_mss": 2,
        "give_up_minutes": 4,
        "syn_rto_ticks": 10,
        "growth_factor": None,
        "growth_ack_divisor": None,
        "soft_loss_num": None,
        "soft_loss_den": 1,
        "soft_loss_floor_mss": 2,
        "rto_floor_mss": None,
    },
}


def patch_xray_lightweight_tcp_v581(profile="stable"):
    if profile not in TCP_PROFILES:
        raise ValueError(f"Unsupported TCP build profile: {profile!r}")
    settings = TCP_PROFILES[profile]
    profile_marker = f"// [XRAY-BUILD-PROFILE:{profile}]"

    tcplw_path = os.path.join("proxy", "tun", "tcp_lightweight.go")

    with open(tcplw_path, "r", encoding="utf-8") as f:
        code = f.read()

    stack_path = os.path.join(os.path.dirname(tcplw_path), "stack.go")
    with open(stack_path, "r", encoding="utf-8") as f:
        st_code = f.read()
    existing_profiles = re.findall(r"// \[XRAY-BUILD-PROFILE:([^\]]+)\]", code)
    if existing_profiles and existing_profiles != [profile]:
        raise RuntimeError(
            f"{tcplw_path} was already built as {existing_profiles[0]!r}; "
            f"use a clean v26.12.22 source tree for {profile!r}"
        )
    already_patched = "[XRAY-TCPLW-V5.9.38]" in code
    if not already_patched and "[XRAY-TCPLW-V" in code:
        raise RuntimeError(f"{tcplw_path} 包含旧版 TCP 补丁，请使用干净的上游源码重建")

    growth_original = (
        "\t\t\t} else if !c.recovering {\n"
        "\t\t\t\t// a segment more for every cwnd that arrives\n"
        "\t\t\t\tc.cwnd = min(c.cwnd+max(uint32(uint64(c.mss)*uint64(acked)/uint64(c.cwnd)), 1), uint32(c.window))\n"
        "\t\t\t}"
    )
    if settings["growth_factor"] is None:
        growth_replacement = growth_original
    else:
        growth_replacement = (
            "\t\t\t} else if !c.recovering {\n"
            "\t\t\t\t// a segment more for every cwnd that arrives\n"
            "\t\t\t\tgrow := max(uint32(uint64(c.mss)*uint64(acked)/uint64(c.cwnd)), 1)\n"
            "\t\t\t\tif c.stack.stamps {\n"
            f"\t\t\t\t\t// [WARP-SPEED-PROFILE] {profile} window growth.\n"
            "\t\t\t\t\tgrow = min(acked, max(grow*warpRemoteGrowthFactor, acked/warpRemoteGrowthAckDivisor))\n"
            "\t\t\t\t}\n"
            "\t\t\t\tc.cwnd = min(c.cwnd+grow, uint32(c.window))\n"
            "\t\t\t}"
        )

    soft_loss_original = "\tc.ssthresh = max(min(c.cwnd, c.sndNxt-c.sndUna)/2, 2*uint32(c.mss))"
    if settings["soft_loss_num"] is None:
        soft_loss_replacement = soft_loss_original
    else:
        soft_loss_replacement = (
            soft_loss_original + "\n"
            "\tif c.stack.stamps {\n"
            f"\t\t// [WARP-SPEED-PROFILE] {profile} loss backoff.\n"
            "\t\tc.ssthresh = max(c.cwnd*warpRemoteSoftLossNumerator/warpRemoteSoftLossDenominator, warpRemoteSoftLossFloorMSS*uint32(c.mss))\n"
            "\t}"
        )

    rto_original = (
        "\t\t\t\tssthresh, recovering := c.ssthresh, c.recovering\n"
        "\t\t\t\tc.congested()\n"
        "\t\t\t\tif recovering {\n"
        "\t\t\t\t\tc.ssthresh = ssthresh\n"
        "\t\t\t\t}\n"
        "\t\t\t\tc.cwnd, c.lost = uint32(c.mss), c.sndNxt"
    )
    rto_replacement = rto_original
    if settings["rto_floor_mss"] is not None:
        rto_replacement = (
            "\t\t\t\tssthresh, recovering := c.ssthresh, c.recovering\n"
            "\t\t\t\tprevCwnd := c.cwnd\n"
            "\t\t\t\tc.congested()\n"
            "\t\t\t\tif recovering {\n"
            "\t\t\t\t\tc.ssthresh = ssthresh\n"
            "\t\t\t\t}\n"
            "\t\t\t\tc.cwnd, c.lost = uint32(c.mss), c.sndNxt\n"
            "\t\t\t\tif c.stack.stamps {\n"
            f"\t\t\t\t\t// [WARP-SPEED-PROFILE] {profile} retransmission timeout floor.\n"
            "\t\t\t\t\tc.cwnd = max(warpRemoteRTOFloorMSS*uint32(c.mss), min(c.ssthresh, prevCwnd/4))\n"
            "\t\t\t\t}"
        )

    replacements = [
        # Profile-specific remote TCP policy; local TUN connections keep upstream behavior.
        ("\ttcpWindow = 256 << 10", f"\ttcpWindow = {settings['window']} // [XRAY-TCPLW-V5.9.38] profile={profile}"),
        ("\ttcpLargeWindow = 1 << 20", f"\ttcpLargeWindow = {settings['large_window']} // [XRAY-TCPLW-V5.9.38] profile={profile}"),
        ("\ttcpWindowShift = 5", f"\ttcpWindowShift = {settings['shift']} // [XRAY-TCPLW-V5.9.38] profile={profile}"),
        ("\ttcpHeld = 1024", f"\ttcpHeld = {settings['held']} // [XRAY-TCPLW-V5.9.0] profile={profile}"),
        (
            "\tc.cwnd = tcpStart * uint32(c.mss)",
            "\tc.cwnd = tcpStart * uint32(c.mss)\n"
            "\tif c.stack.stamps {\n"
            f"\t\t// [WARP-SPEED-V5.9.34] Remote profile={profile} startup flight, capped by the peer window.\n"
            "\t\tc.cwnd = min(uint32(c.window), warpRemoteInitialCwndMSS*uint32(c.mss))\n"
            "\t}",
        ),
        (
            "\tif fin || now || c.rcvNxt-c.rcvAcked >= uint32(c.window/4) {",
            "\tackThresh := uint32(c.window / 4)\n"
            "\tif c.stack.stamps {\n"
            f"\t\t// [WARP-SPEED-V5.9.12] Remote profile={profile} ACK threshold.\n"
            "\t\tackThresh = min(ackThresh, warpRemoteAckEveryMSS*uint32(c.mss))\n"
            "\t}\n"
            "\tif fin || now || c.rcvNxt-c.rcvAcked >= ackThresh {",
        ),
        ("\ttcpGiveUpTicks    = 4 * tcpMinuteTicks", f"\ttcpGiveUpTicks    = {settings['give_up_minutes']} * tcpMinuteTicks // [XRAY-TCPLW-PROFILE] {profile}"),
        (
            "\tlostTicks int\n\tlingered  bool\n}",
            "\tlostTicks int\n"
            "\tlingered  bool\n"
            "\tlastRxAt time.Time\n"
            "\tdownload warpDownload\n"
            "\trcvHeldBytes uint32\n"
            "\tminRTT time.Duration\n"
            "\tundo warpLossUndo\n"
            "\ttailAt, gapAt time.Time\n"
            "\ttailSeq uint32\n"
            "\ttailProbed bool\n"
            "}",
        ),
        (
            "\t\ttimedAt:         time.Now(),\n\t\tretransmitTicks: tcpRetransmitTicks,\n\t}",
            "\t\ttimedAt:         time.Now(),\n"
            "\t\tretransmitTicks: tcpRetransmitTicks,\n"
            "\t}\n"
            "\tif s.stamps {\n"
            f"\t\t// [XRAY-TCPLW-PROFILE] Remote profile={profile} initial SYN RTO.\n"
            "\t\tc.retransmitTicks = warpRemoteSYNRTOTicks\n"
            "\t}",
        ),
        (growth_original, growth_replacement),
        (
            "\tif acked != 0 {\n\t\tc.sndUna = s.ack",
            "\tif acked != 0 {\n"
            """		// If the ACK drains the last SACK block and leaves just the tail of
		// the original flight, no later segment can expose that loss. Allow
		// one rescue via resend(), even if the first gap was reordering.
		if c.recovering && c.stack.stamps && c.sack && !c.sndFin && !c.sending &&
			c.sndNxt == c.recover && s.ack != c.sndNxt && c.sndNxt-s.ack <= min(uint32(c.mss), window) &&
			int32(s.ack-c.resent) >= 0 && len(c.sacked) != 0 && c.sacked[len(c.sacked)-1][1] == s.ack {
			c.lost, c.undo.cwnd = c.sndNxt, 0
		} else if c.undo.cwnd != 0 {
			// Only the first advancing ACK can disprove this retransmission.
			c.undoReorderedLoss(s)
		}
"""
            "\t\tc.gapAt = time.Time{}\n"
            "\t\tif s.ack == c.sndNxt || c.tailProbed && int32(s.ack-c.tailSeq) >= 0 {\n"
            "\t\t\tc.tailAt, c.tailProbed = time.Time{}, false\n"
            "\t\t}\n"
            "\t\tc.sndUna = s.ack",
        ),
        (
            "\t\t\t// what was sent again has arrived, and what was sent before it has not: the next segment is lost as well\n"
            "\t\t\tif end := c.sndUna + min(uint32(c.mss), c.recover-c.sndUna); int32(end-c.lost) > 0 {\n"
            "\t\t\t\tc.lost = end\n"
            "\t\t\t}",
            "\t\t\t// With remote SACK, hole() already finds every gap before a reported block.\n"
            "\t\t\t// Do not infer one more loss past it on each partial ACK. Keep RTO/PMTU lost intact.\n"
            "\t\t\tif !c.stack.stamps || !c.sack {\n"
            "\t\t\t\tif end := c.sndUna + min(uint32(c.mss), c.recover-c.sndUna); int32(end-c.lost) > 0 {\n"
            "\t\t\t\t\tc.lost = end\n"
            "\t\t\t\t}\n"
            "\t\t\t}",
        ),
        (
            "\tif !c.recovering && c.sndUna != c.sndNxt && (len(c.sacked) > 0 || !c.sack && c.dupAcks >= 3) {",
            "\tlossSignal := len(c.sacked) > 0 || !c.sack && c.dupAcks >= 3\n"
            "\tif c.stack.stamps && !c.recovering {\n"
            "\t\t// [WARP-SPEED-V5.9.38] 首次快速恢复沿用原有 SACK 区间及字节阈值。\n"
            "\t\tvar sackedBytes uint32\n"
            "\t\tfor _, b := range c.sacked {\n"
            "\t\t\tsackedBytes += b[1] - b[0]\n"
            "\t\t}\n"
            "\t\tif c.sndNxt-c.sndUna < 4*uint32(c.mss) {\n"
            "\t\t\tlossSignal = len(c.sacked) >= 2 || sackedBytes >= 2*uint32(c.mss) || (!c.sack && c.dupAcks >= 3)\n"
            "\t\t} else {\n"
            "\t\t\tlossSignal = (!c.sack && c.dupAcks >= 3) || len(c.sacked) >= 3 || sackedBytes >= 4*uint32(c.mss)\n"
            "\t\t}\n"
            "\t}\n"
            "\tvar before warpLossUndo\n"
            "\tif !c.tailAt.IsZero() && len(c.sacked) != 0 && c.gapAt.IsZero() && c.shortGap(window) {\n"
            "\t\tc.gapAt = time.Now()\n\t}\n"
            "\tif !c.recovering && c.sndUna != c.sndNxt && lossSignal {",
        ),
        (
            "\t\tc.congested()\n\t\tc.lost = c.sndUna + min(uint32(c.mss), c.sndNxt-c.sndUna)",
            """		if c.stack.stamps && c.stamps && c.sack && !c.sndFin && !c.tailProbed && c.retransmits == 0 &&
			len(c.sacked) == 1 && c.sacked[0][0]-c.sndUna <= uint32(c.mss) {
			before.cwnd, before.ssthresh = c.cwnd, c.ssthresh
		}
		c.congested()
		c.lost = c.sndUna + min(uint32(c.mss), c.sndNxt-c.sndUna)
		if c.stack.stamps && len(c.sacked) > 0 && int32(c.lost-c.sacked[0][0]) > 0 {
			c.lost = c.sacked[0][0]
		}""",
        ),
        (
            "\n\t\tc.resend()\n\t}",
            "\n\t\tc.resend()\n"
            "\t\tif before.cwnd != 0 && c.resent == c.sacked[0][0] {\n"
            "\t\t\tbefore.stamp = c.stampSent\n"
            "\t\t\tc.undo = before\n"
            "\t\t}\n"
            "\t}",
        ),
        (
            "\td := time.Since(c.timedAt)",
            "\td := time.Since(c.timedAt)\n"
            "\tif d > 0 && (c.minRTT == 0 || d < c.minRTT) {\n"
            "\t\tc.minRTT = d\n"
            "\t}",
        ),
        (
            "\tc.sacked = slices.Replace(c.sacked, i, j, [2]uint32{start, end})",
            "\tc.sacked = slices.Replace(c.sacked, i, j, [2]uint32{start, end})\n"
            "\tif len(c.sacked) > 1 {\n\t\tc.undo.cwnd = 0\n\t}",
        ),
        (
            "func (c *tcpConn) retransmit(seq, end uint32) {",
            "func (c *tcpConn) retransmit(seq, end uint32) {\n"
            "\t// Another retransmission (including RTO, PMTU or roaming) makes the ACK ambiguous.\n"
            "\tc.undo.cwnd = 0\n\tc.tailAt, c.gapAt = time.Time{}, time.Time{}",
        ),
        (
            "\t\tc.sndNxt += uint32(n)",
            """		if warpRemoteBuildProfile == "high-throughput" && c.stack.stamps && c.stamps && c.sack {
			c.tailAt, c.gapAt = time.Time{}, time.Time{}
			if flags&tcpPsh != 0 && c.sndUna != c.sndNxt && !c.recovering && !c.tailProbed && c.retransmits == 0 {
				c.tailSeq, c.tailAt = c.sndNxt, time.Now()
			}
		}
		c.sndNxt += uint32(n)""",
        ),
        (
            "\t\tif due {\n\t\t\tif c.retransmits++;",
            "\t\tif !due && !c.tailAt.IsZero() {\n\t\t\tc.repairShortGap()\n\t\t\tc.probeTail()\n\t\t}\n"
            "\t\tif due {\n\t\t\tif c.retransmits++;",
        ),
        (
            "type held struct {\n\tseq  uint32\n\tdata *buf.Buffer\n}",
            """type held struct {
	seq  uint32
	run  uint32 // segment count at both ends of a contiguous SACK block
	data *buf.Buffer
}

// The receive loop drains whole runs. Removing a prefix never splits a run.
func (c *tcpConn) heldBlock(i int) [2]uint32 {
	first := c.rcvHeld[i]
	last := c.rcvHeld[i+int(first.run)-1]
	return [2]uint32{first.seq, last.seq + uint32(last.data.Len())}
}""",
        ),
        (
            "\t// rcvLast is the seq of the last one that was put into rcvHeld\n\trcvLast uint32",
            "\t// Distance from the slice end to the most recently extended block's start.\n"
            "\t// It stays valid across prefix removal, or exceeds len(rcvHeld) once drained.\n"
            "\trcvRecentBack uint32",
        ),
        (
            "\tvar room [4][2]uint32",
            """	// Held segments are disjoint and sorted within one receive window. Equality
	// of span and byte count proves there is a single block, even across wrap.
	first, tail := c.rcvHeld[0].seq, c.rcvHeld[len(c.rcvHeld)-1]
	if end := tail.seq + uint32(tail.data.Len()); end-first == c.rcvHeldBytes {
		options := [12]byte{1, 1, 5, 10}
		binary.BigEndian.PutUint32(options[4:], first)
		binary.BigEndian.PutUint32(options[8:], end)
		c.send(c.sndNxt, tcpAck, options[:], nil)
		return
	}
	var room [4][2]uint32""",
        ),
        (
            """	n, last := 1, false
	for i := 0; i < len(c.rcvHeld); {
		start, end, recent := c.rcvHeld[i].seq, c.rcvHeld[i].seq, false
		for ; i < len(c.rcvHeld) && c.rcvHeld[i].seq == end; i++ {
			recent = recent || end == c.rcvLast
			end += uint32(c.rcvHeld[i].data.Len())
		}
		if recent {
			blocks[0], last = [2]uint32{start, end}, true
		} else if n < len(blocks) {
			blocks[n] = [2]uint32{start, end}
			n++
		}
	}
	list := blocks[:n]
	if !last {
		list = list[1:]
	}""",
            """	// Reserve the first slot even when the latest block has drained, as before.
	recent := len(c.rcvHeld) - int(c.rcvRecentBack)
	n := 1
	if recent >= 0 {
		blocks[0] = c.heldBlock(recent)
	}
	for i := 0; i < len(c.rcvHeld) && n < len(blocks); i += int(c.rcvHeld[i].run) {
		if i != recent {
			blocks[n] = c.heldBlock(i)
			n++
		}
	}
	list := blocks[:n]
	if recent < 0 {
		list = list[1:]
	}""",
        ),
        (
            "\t\tif over := int32(seq + uint32(len(payload)) - c.rcvHeld[i].seq); over > 0 {\n"
            "\t\t\tif int(over) >= len(payload) {",
            "\t\tif over := int32(seq + uint32(len(payload)) - c.rcvHeld[i].seq); over > 0 {\n"
            '\t\t\tif warpRemoteBuildProfile == "high-throughput" && c.stack.stamps && over > c.rcvHeld[i].data.Len() {\n'
            "\t\t\t\tc.holdOverlap(i, seq, payload)\n"
            "\t\t\t\treturn\n"
            "\t\t\t}\n"
            "\t\t\tif int(over) >= len(payload) {",
        ),
        (
            "\t// as much memory as it carries: the room that is left counts bytes, and a thousand tiny segments in pooled\n"
            "\t// buffers would take two megabytes\n"
            "\tb := buf.FromBytes(slices.Clone(payload))",
            """	// Bound the extra space of the 2 KiB pool class to <256 KiB per connection.
	// Tiny segments and long backlogs keep payload-sized allocations.
	var b *buf.Buffer
	if c.stack.stamps && len(c.rcvHeld) < 256 && len(payload) >= 1024 && len(payload) <= 1500 {
		b = buf.NewWithSize(int32(len(payload)))
		b.Write(payload)
	} else {
		b = buf.FromBytes(slices.Clone(payload))
	}
	c.rcvHeldBytes += uint32(b.Len())""",
        ),
        (
            "\tc.rcvHeld = slices.Insert(c.rcvHeld, i, held{seq, b})\n\tc.rcvLast = seq",
            """	// Trimming has made this insertion disjoint. Only the immediate neighbors
	// can join it; both are run boundaries. Interior counts are never read.
	c.rcvHeld = slices.Insert(c.rcvHeld, i, held{seq: seq, data: b})
	lo, hi := i, i
	if i > 0 {
		left := c.rcvHeld[i-1]
		if left.seq+uint32(left.data.Len()) == seq {
			lo -= int(left.run)
		}
	}
	if i+1 < len(c.rcvHeld) && seq+uint32(b.Len()) == c.rcvHeld[i+1].seq {
		hi += int(c.rcvHeld[i+1].run)
	}
	run := uint32(hi - lo + 1)
	c.rcvHeld[lo].run, c.rcvHeld[hi].run = run, run
	c.rcvRecentBack = uint32(len(c.rcvHeld) - lo)""",
        ),
        (
            """// queued adds to parts what of sndQueue starts at seq, size bytes at most and as many parts as it has room for,
// and returns them with their size. c.mu is held
func (c *tcpConn) queued(parts [][]byte, seq uint32, size int) ([][]byte, int) {
	skip, n := int32(seq-c.sndBase), 0
	for _, b := range c.sndQueue {
		if skip >= b.Len() {
			skip -= b.Len()
			continue
		}
		if n == size || len(parts) == cap(parts) {
			break
		}
		p := b.BytesFrom(skip)
		skip = 0
		p = p[:min(len(p), size-n)]
		parts = append(parts, p)
		n += len(p)
	}
	return parts, n
}""",
            """// A cursor belongs to a single write or retransmission. Never retain one
// on the connection: ACKs can release the queue prefix while writing.
type tcpSendCursor struct {
	queue buf.MultiBuffer
	skip  int32
}

// take borrows at most size bytes without joining buffers or changing them.
func (q *tcpSendCursor) take(parts [][]byte, size int) ([][]byte, int) {
	n := 0
	for len(q.queue) > 0 && n < size && len(parts) < cap(parts) {
		b := q.queue[0]
		if q.skip >= b.Len() {
			q.skip -= b.Len()
			q.queue = q.queue[1:]
			continue
		}
		p := b.BytesFrom(q.skip)
		p = p[:min(len(p), size-n)]
		parts = append(parts, p)
		n += len(p)
		q.skip += int32(len(p))
	}
	return parts, n
}""",
        ),
        (
            "\tfor int32(end-seq) > 0 {\n\t\tvar part [1][]byte\n"
            "\t\t_, n := c.queued(part[:0], seq, min(c.mss, int(end-seq)))",
            "\tq := tcpSendCursor{queue: c.sndQueue, skip: int32(seq - c.sndBase)}\n"
            "\tfor int32(end-seq) > 0 {\n\t\tvar part [1][]byte\n"
            "\t\t_, n := q.take(part[:0], min(c.mss, int(end-seq)))",
        ),
        (
            "\tc.writing = len(mb)",
            "\tc.writing = len(mb)\n"
            "\t// writing pins exactly this batch until the writer returns.\n"
            "\tq := tcpSendCursor{queue: mb}",
        ),
        ("\t\tp, n := c.queued(parts, c.sndNxt, most)", "\t\tp, n := q.take(parts, most)"),
        (
            "\t\th.data.Release()\n\t\tc.rcvHeld = c.rcvHeld[1:]",
            "\t\tc.rcvHeldBytes -= uint32(h.data.Len())\n"
            "\t\th.data.Release()\n\t\tc.rcvHeld[0] = held{}\n\t\tc.rcvHeld = c.rcvHeld[1:]",
        ),
        ("\tc.rcvHeld = nil", "\tc.rcvHeld = nil\n\tc.rcvHeldBytes = 0\n\tc.undo, c.tailAt, c.tailProbed = warpLossUndo{}, time.Time{}, false"),
        ("\tc.closed = true\n\tunread :=", "\tc.closed = true\n\tc.undo, c.tailAt, c.tailProbed = warpLossUndo{}, time.Time{}, false\n\tunread :="),
        (soft_loss_original, soft_loss_replacement),
        (rto_original, rto_replacement),
        (
            "\t\t\tc.opened = nil\n\t\t\tc.sendAck()",
            "\t\t\tc.opened = nil\n\t\t\tc.startDownload()\n\t\t\tc.sendAck()",
        ),
        (
            "\twindow := max(c.window-c.rcvLen, 0)",
            "\twindow := c.downloadWindow(max(c.window-c.rcvLen, 0))",
        ),
        (
            "\tnow := len(c.rcvHeld) > 0",
            "\theldBefore := c.rcvHeldBytes\n\tnow := len(c.rcvHeld) > 0",
        ),
        (
            "\t\tc.hold(seq, payload)",
            "\t\tc.hold(seq, payload)\n"
            "\t\tc.sampleDownload(int(c.rcvHeldBytes-heldBefore), false)",
        ),
        (
            "\tif fin = fin || c.rcvEnds && c.rcvNxt == c.rcvEnd; fin {",
            "\t// Count each byte at first acceptance. The ACK also advances over bytes\n"
            "\t// sampled when held, including any overlap with the incoming payload.\n"
            "\tfresh := (c.rcvNxt - seq) - (heldBefore - c.rcvHeldBytes)\n"
            "\tc.sampleDownload(int(fresh), true)\n"
            "\tif fin = fin || c.rcvEnds && c.rcvNxt == c.rcvEnd; fin {",
        ),
        (
            "c.rcvAcked != c.rcvNxt || c.rcvAdvertised < c.window/2",
            "c.rcvAcked != c.rcvNxt || c.rcvAdvertised < c.downloadTarget()/2",
        ),
        (
            "\tlimit := min(c.sndWnd, uint32(c.window))\n\tenough := limit / 2",
            "\tlimit := min(c.sndWnd, uint32(c.window))\n\tenough := min(limit/4, 16*uint32(c.mss))",
        ),
        (
            "\tsize := len(s.payload) + s.rest",
            "\tsize := len(s.payload) + s.rest\n\tif size > 0 {\n\t\tc.lastRxAt = time.Now()\n\t}",
        ),
        (
            "\tc.sndWnd = window\n\t// the writer goes on when it can write a good part of the window",
            "\tif c.blocked && c.sndUna == c.sndNxt && window > 0 {\n\t\tc.stalled = 0\n\t}\n\tc.sndWnd = window\n\t// the writer goes on when it can write a good part of the window",
        ),
        (
            "\tcase c.blocked:\n"
            "\t\t// the segment that opens the window may have been lost, this one is answered with the window\n"
            "\t\tif c.stalled++; c.stalled%tcpProbeTicks == 0 {\n"
            "\t\t\tc.send(c.sndUna-1, tcpAck, nil, nil)\n"
            "\t\t}\n"
            "\t\tc.arm(tcpTick)",
            "\tcase c.blocked:\n"
            "\t\t// the segment that opens the window may have been lost, this one is answered with the window\n"
            "\t\tif c.stalled++; c.stalled > tcpGiveUpTicks {\n"
            "\t\t\tc.abort(errTCPTimeout)\n"
            "\t\t\treturn\n"
            "\t\t} else if c.stalled%tcpProbeTicks == 0 {\n"
            "\t\t\tc.send(c.sndUna-1, tcpAck, nil, nil)\n"
            "\t\t}\n"
            "\t\tc.arm(tcpTick)",
        ),
        (
            "\tc.sack, c.stamps, c.rcvShift, c.opened = true, s.stamps, tcpWindowShift, opened\n"
            "\ts.conns[f] = c\n"
            "\ts.mu.Unlock()\n"
            "\ts.opening.Add(1)",
            "\tc.sack, c.stamps, c.rcvShift, c.opened = true, s.stamps, tcpWindowShift, opened\n"
            "\ts.conns[f] = c\n"
            "\ts.opening.Add(1)\n"
            "\tregisterWGTCPConn(c)\n"
            "\ts.mu.Unlock()",
        ),
        (
            "\tc.writable.Broadcast()\n\tc.stack.remove(c)",
            "\tc.writable.Broadcast()\n\tunregisterWGTCPConn(c)\n\tc.stack.remove(c)",
        ),
    ]

    applied = 0
    compact_code = re.sub(r"\s+", "", code)
    for idx, (old, new) in enumerate(replacements, 1):
        if already_patched:
            if compact_code.count(re.sub(r"\s+", "", new)) != 1:
                raise RuntimeError(f"[WARP/TCPLW-V5.9.12] {tcplw_path} 第 {idx} 处补丁不完整，请使用干净源码重建")
            continue
        if code.count(old) != 1:
            raise RuntimeError(f"❌ [WARP/TCPLW-V5.9.12] 第 {idx} 处锚点未匹配 ({tcplw_path}): {old.strip()}")
        code = code.replace(old, new, 1)
        applied += 1

    profile_constants = (
        "\n// [XRAY-TCPLW-PROFILE-CONSTANTS]\n"
        "const (\n"
        f'\twarpRemoteBuildProfile = "{profile}"\n'
        f"\twarpRemoteInitialCwndMSS = {settings['initial_cwnd_mss']}\n"
        f"\twarpRemoteAckEveryMSS = {settings['ack_every_mss']}\n"
        f"\twarpRemoteSYNRTOTicks = {settings['syn_rto_ticks']}\n"
        f"\twarpRemoteGrowthFactor = {settings['growth_factor'] or 0}\n"
        f"\twarpRemoteGrowthAckDivisor = {settings['growth_ack_divisor'] or 1}\n"
        f"\twarpRemoteSoftLossNumerator = {settings['soft_loss_num'] or 0}\n"
        f"\twarpRemoteSoftLossDenominator = {settings['soft_loss_den']}\n"
        f"\twarpRemoteSoftLossFloorMSS = {settings['soft_loss_floor_mss']}\n"
        f"\twarpRemoteRTOFloorMSS = {settings['rto_floor_mss'] or 0}\n"
        ")\n"
    )

    wake_helper = """

// A single SACK hole was retransmitted. Only that flight's first advancing
// ACK may undo the loss response (conservative Eifel detection, RFC 3522).
type warpLossUndo struct {
	cwnd, ssthresh, stamp uint32
}

func (c *tcpConn) undoReorderedLoss(s segment) {
	u := c.undo
	c.undo = warpLossUndo{}
	if !c.recovering || c.retransmits != 0 || c.sndFin || s.flags&tcpFin != 0 ||
		len(c.sacked) != 1 || int32(s.ack-c.sacked[0][1]) < 0 || c.headAt.IsZero() ||
		c.minRTT <= 0 || time.Since(c.headAt) >= c.minRTT/2 {
		return
	}
	var echo uint32
	for kind, value, o := nextOption(s.options); kind != 0; kind, value, o = nextOption(o) {
		switch kind {
		case 5: // A new gap or DSACK needs separate evidence.
			return
		case 8:
			if len(value) != 8 || echo != 0 {
				return
			}
			echo = binary.BigEndian.Uint32(value[4:])
			if echo == 0 {
				return
			}
		}
	}
	// TCP timestamps wrap. Reject absent, equal, later or stale echoes.
	age := time.Duration(int32(u.stamp-echo)) * time.Millisecond
	if echo == 0 || age <= 0 || age > 2*c.srtt+4*c.rttvar+tcpTick {
		return
	}
	c.cwnd, c.ssthresh, c.recovering = u.cwnd, u.ssthresh, false
}

// A short write spanning two segments cannot generate three duplicate ACKs.
// Require the entire tail to be SACKed and just one MSS missing at the head.
func (c *tcpConn) shortGap(window uint32) bool {
	return warpRemoteBuildProfile == "high-throughput" && c.stack.stamps && c.stamps && c.sack &&
		c.established && !c.closed && !c.sndFin && !c.recovering && c.retransmits == 0 && !c.tailProbed &&
		c.minRTT > 0 && c.srtt > 0 && c.retransmitTicks == c.answerTicks() &&
		c.sndNxt-c.sndUna <= window && c.tailSeq-c.sndUna == uint32(c.mss) &&
		c.sndNxt-c.tailSeq <= uint32(c.mss) && len(c.sacked) == 1 &&
		c.sacked[0] == [2]uint32{c.tailSeq, c.sndNxt}
}

func (c *tcpConn) repairShortGap() {
	if c.gapAt.IsZero() || c.sending || !c.shortGap(c.sndWnd) ||
		time.Since(c.gapAt) < max(c.minRTT/4, tcpTick/2) {
		return
	}
	// Ordinary SACK recovery handles congestion, one retransmit and RTO fallback.
	before := warpLossUndo{cwnd: c.cwnd, ssthresh: c.ssthresh}
	c.congested()
	c.lost = c.tailSeq
	c.resend()
	if c.resent == c.tailSeq {
		before.stamp = c.stampSent
		c.undo = before
	}
}

// Probe only the last segment of a multi-segment flight, after the ACKs for
// its predecessors. Use the existing tick; a due RTO always takes precedence.
func (c *tcpConn) probeTail() {
	pending := c.sndNxt - c.sndUna
	if !c.established || c.sending || c.closed || c.sndFin || c.recovering || c.tailProbed ||
		c.retransmits != 0 || len(c.sacked) != 0 || c.sndUna != c.tailSeq || pending > uint32(c.mss) ||
		pending > c.sndWnd || c.srtt <= 0 || c.retransmitTicks != c.answerTicks() ||
		time.Since(c.tailAt) < c.srtt+max(c.srtt, 4*c.rttvar, tcpTick) {
		return
	}
	// One probe until its end is acknowledged. Start the ordinary RTO from this
	// transmission so its ACK has time to return. Never time an ambiguous ACK.
	c.retransmit(c.sndUna, c.sndNxt)
	c.tailSeq = c.sndNxt
	c.tailProbed, c.stalled, c.timedAt = true, 0, time.Time{}
}

var (
	wgTCPConnsMu   sync.Mutex
	wgTCPConns     = map[*tcpConn]struct{}{}
	wgTCPWakeOnce  sync.Once
)

func registerWGTCPConn(c *tcpConn) {
	wgTCPWakeOnce.Do(func() {
		go func() {
			lastGen := errors.WGRoamGen.Load()
			ticker := time.NewTicker(120 * time.Millisecond)
			defer ticker.Stop()
			for range ticker.C {
				cur := errors.WGRoamGen.Load()
				if cur != lastGen {
					lastGen = cur
					wakeStalledWGTCPConns()
				}
			}
		}()
	})
	wgTCPConnsMu.Lock()
	wgTCPConns[c] = struct{}{}
	wgTCPConnsMu.Unlock()
}

func unregisterWGTCPConn(c *tcpConn) {
	wgTCPConnsMu.Lock()
	delete(wgTCPConns, c)
	wgTCPConnsMu.Unlock()
}

func wakeStalledWGTCPConns() {
	wgTCPConnsMu.Lock()
	list := make([]*tcpConn, 0, len(wgTCPConns))
	for c := range wgTCPConns {
		list = append(list, c)
	}
	wgTCPConnsMu.Unlock()

	type dlWakeItem struct {
		c      *tcpConn
		rcvNxt uint32
	}
	var dlWake []dlWakeItem

	now := time.Now()
	for _, c := range list {
		c.mu.Lock()
		// A sample spanning a path change cannot establish the new minimum RTT.
		if c.stack.stamps {
			c.minRTT, c.timedAt = 0, time.Time{}
			c.resetDownload()
		}
		if c.err == nil && c.sndUna != c.sndNxt && c.retransmits <= 4 {
			// 出站/建连中连接：恢复起步窗口并立刻重传，换口后无需慢爬
			c.stalled = 0
			c.recovering = false
			resetTicks := tcpRetransmitTicks
			if c.stack.stamps {
                resetTicks = max(warpRemoteSYNRTOTicks, c.answerTicks())
			}
			if c.retransmitTicks > resetTicks {
				c.retransmitTicks = resetTicks
			}
			if !c.established {
				c.sendSyn()
				c.timedAt = time.Time{}
			} else {
                minCwnd := uint32(warpRemoteInitialCwndMSS * c.mss)
				if c.cwnd < minCwnd {
					c.cwnd = minCwnd
				}
				// [V5.8.5] 直接重传卡住的首段（修复 V5.8.4 c.resend() 因 lost<=resent 空转且清零 stalled 延后 RTO 的 Bug）
				c.retransmit(c.sndUna, c.sndUna+min(uint32(c.mss), c.sndNxt-c.sndUna))
			}
			c.arm(tcpTick)
		} else if c.err == nil && c.established && c.sndUna == c.sndNxt && !c.closed &&
			(len(c.rcvHeld) > 0 || (!c.lastRxAt.IsZero() && now.Sub(c.lastRxAt) <= 15*time.Second)) {
			// [V5.9.3] 活跃下载流 (15s 内有收包或乱序等待)：发第 1 个 ACK，随后补发 2 个 DupACK 触发远端视频服务器 Fast Retransmit
			c.sendAck()
			dlWake = append(dlWake, dlWakeItem{c: c, rcvNxt: c.rcvNxt})
		}
		c.mu.Unlock()
	}

	if len(dlWake) > 0 {
		go func(items []dlWakeItem) {
			for round := 0; round < 2; round++ {
				time.Sleep(15 * time.Millisecond)
				for _, it := range items {
					it.c.mu.Lock()
					if it.c.err == nil && it.c.established && !it.c.closed && it.c.rcvNxt == it.rcvNxt {
						it.c.sendAck()
					}
					it.c.mu.Unlock()
				}
			}
		}(dlWake)
	}
}
"""
    wake_helper = profile_constants + wake_helper + f"\n{profile_marker}\n"

    if already_patched:
        if compact_code.count(re.sub(r"\s+", "", wake_helper)) != 1:
            raise RuntimeError(f"{tcplw_path} 的 TCP helper 不完整，请使用干净源码重建")
    else:
        code += wake_helper

    old_in = (
        "\tc = newTCPConn(s, f)\n"
        "\tc.synchronize(seg)\n"
        "\ts.mu.Lock()\n"
        "\tif s.closed {\n"
        "\t\ts.mu.Unlock()\n"
        "\t\treturn\n"
        "\t}\n"
        "\ts.conns[f] = c\n"
        "\ts.mu.Unlock()\n"
        "\ts.opening.Add(1)\n"
        "\tc.mu.Lock()\n"
        "\tc.sendSyn()\n"
        "\tc.arm(tcpTick)\n"
        "\tc.mu.Unlock()"
    )
    new_in = (
        "\tc = newTCPConn(s, f)\n"
        "\tc.synchronize(seg)\n"
        "\ts.mu.Lock()\n"
        "\tif s.closed {\n"
        "\t\ts.mu.Unlock()\n"
        "\t\treturn\n"
        "\t}\n"
        "\ts.conns[f] = c\n"
        "\ts.opening.Add(1)\n"
        "\tregisterWGTCPConn(c)\n"
        "\ts.mu.Unlock()\n"
        "\tc.mu.Lock()\n"
        "\tif c.err == nil {\n"
        "\t\tc.sendSyn()\n"
        "\t\tc.arm(tcpTick)\n"
        "\t}\n"
        "\tc.mu.Unlock()"
    )
    if re.sub(r"\s+", "", st_code).count(re.sub(r"\s+", "", new_in)) != 1:
        if st_code.count(old_in) != 1 or "registerWGTCPConn(c)" in st_code:
            raise RuntimeError(f"❌ [WARP/TCPLW-V5.9.10] 未能在 {stack_path} 匹配唯一入站 TCP 接纳锚点")
        st_code = st_code.replace(old_in, new_in, 1)

    opening = "\topening atomic.Int32"
    tracked = opening + "\n\tstreams warpStreams"
    if already_patched:
        if st_code.count(tracked) != 1:
            raise RuntimeError(f"{stack_path}: missing download tracker")
    elif st_code.count(opening) != 1 or "warpStreams" in st_code:
        raise RuntimeError(f"{stack_path}: unexpected TCP opening counter or download tracker")
    else:
        st_code = st_code.replace(opening, tracked, 1)

    speed_test_path = os.path.join(os.path.dirname(tcplw_path), "zz_warp_speed_test.go")
    if os.path.exists(speed_test_path):
        with open(speed_test_path, "r", encoding="utf-8") as f:
            if "[WARP-SPEED-TESTS-V5.9.12]" not in f.read():
                raise RuntimeError(f"{speed_test_path} 已存在非本补丁文件，停止覆盖")

    # The upstream assertion assumes the sender fills a quarter window before
    # the delayed ACK timer fires. Under -race a 16 MiB test flight can take
    # several ticks. Keep the full flight and every upstream assertion intact.
    test_path = os.path.join(os.path.dirname(tcplw_path), "stack_test.go")
    large_test = "func TestTCPLargeSegment(t *testing.T) {"
    timed_test = large_test + """
	// Start the process-wide roaming monitor outside the virtual clock.
	c := new(tcpConn)
	registerWGTCPConn(c)
	unregisterWGTCPConn(c)
	synctest.Test(t, checkTCPLargeSegment)
}

func checkTCPLargeSegment(t *testing.T) {"""
    test_code = checked_rewrite(test_path, [
        ('\t"testing"\n', '\t"testing"\n\t"testing/synctest"\n'),
        (large_test, timed_test),
    ])
    write_text_transaction({tcplw_path: code, stack_path: st_code, test_path: test_code})
    install_go_file("proxy_tun/zz_warp_speed_test.go", speed_test_path)
    for name in ("zz_warp_download.go", "zz_warp_download_test.go", "zz_warp_reassembly.go", "zz_warp_reassembly_test.go", "zz_warp_short_test.go"):
        install_go_file(f"proxy_tun/{name}", os.path.join(os.path.dirname(tcplw_path), name))
    print(
        f"  ✔ [WARP/TCPLW-V5.9.68/{profile}] 已升级 {tcplw_path} & {stack_path} "
        f"({applied} 处, remote window={settings['window']}, "
        f"startup={settings['initial_cwnd_mss']} MSS, give-up={settings['give_up_minutes']} min)"
    )
