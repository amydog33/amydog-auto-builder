// [WARP-SPEED-TESTS-V5.9.12]
package tun

import (
    "bytes"
    "context"
    "encoding/binary"
    "io"
    "net/netip"
    "testing"
    "testing/synctest"
    "time"

    "github.com/xtls/xray-core/common/buf"
)

func TestWARPTCPProfileParameters(t *testing.T) {
    type profileParameters struct {
        window, largeWindow, held, giveUp, initialCwnd, ackEvery, synRTO int
        shift, growth, growthDivisor, lossNumerator, lossDenominator, lossFloor, rtoFloor int
    }
    want, ok := map[string]profileParameters{
        "stable":          {4 << 20, 8 << 20, 4096, 2 * tcpMinuteTicks, 48, 2, 5, 7, 4, 8, 3, 4, 8, 4},
        "high-throughput": {8 << 20, 16 << 20, 8192, 2 * tcpMinuteTicks, 64, 8, 5, 8, 6, 4, 7, 8, 8, 4},
        "weak-network":    {4 << 20, 8 << 20, 4096, 4 * tcpMinuteTicks, 10, 2, 10, 7, 0, 1, 0, 1, 2, 0},
    }[warpRemoteBuildProfile]
    if !ok { t.Fatalf("unknown build profile %q", warpRemoteBuildProfile) }
    if tcpWindow != want.window || tcpLargeWindow != want.largeWindow || tcpHeld != want.held ||
        tcpGiveUpTicks != want.giveUp || tcpWindowShift != want.shift ||
        warpRemoteInitialCwndMSS != want.initialCwnd || warpRemoteAckEveryMSS != want.ackEvery ||
        warpRemoteSYNRTOTicks != want.synRTO || warpRemoteGrowthFactor != want.growth ||
        warpRemoteGrowthAckDivisor != want.growthDivisor || warpRemoteSoftLossNumerator != want.lossNumerator ||
        warpRemoteSoftLossDenominator != want.lossDenominator || warpRemoteSoftLossFloorMSS != want.lossFloor ||
        warpRemoteRTOFloorMSS != want.rtoFloor {
        t.Fatalf("profile %s settings differ from the locked build policy", warpRemoteBuildProfile)
    }
}

func TestWARPTCPRemoteStartupAndLossPolicy(t *testing.T) {
    for _, remote := range []bool{false, true} {
        s := &stack{mtu: 1280, window: tcpLargeWindow, stamps: remote}
        f := flow{src: netip.MustParseAddrPort("192.0.2.1:443"), dst: netip.MustParseAddrPort("192.0.2.2:12345")}
        c := newTCPConn(s, f)
        c.synchronize(segment{seq: 100, window: 65535})
        want := uint32(10 * c.mss)
        wantAfter := want / 2
        if remote {
            want = uint32(warpRemoteInitialCwndMSS * c.mss)
            if warpRemoteSoftLossNumerator > 0 {
                wantAfter = max(want*warpRemoteSoftLossNumerator/warpRemoteSoftLossDenominator, warpRemoteSoftLossFloorMSS*uint32(c.mss))
            } else {
                wantAfter = max(want/2, 2*uint32(c.mss))
            }
        }
        if c.cwnd != want { t.Fatalf("remote=%v: initial cwnd=%d, want %d", remote, c.cwnd, want) }
        c.sndNxt = c.sndUna + c.cwnd
        c.congested()
        if c.cwnd != wantAfter || c.ssthresh != wantAfter || !c.recovering {
            t.Fatalf("remote=%v: loss did not adjust flight: cwnd=%d ssthresh=%d want=%d", remote, c.cwnd, c.ssthresh, wantAfter)
        }
    }
}

func TestWARPTCPRemoteACKDoesNotWaitForLargeWindow(t *testing.T) {
    for _, remote := range []bool{false, true} {
        l := newLink()
        packets := make(chan []byte, 4)
        l.out = func(p []byte) { packets <- p }
        s := &stack{mtu: 1280, window: tcpLargeWindow, stamps: remote, tun: l}
        f := flow{src: netip.MustParseAddrPort("192.0.2.1:443"), dst: netip.MustParseAddrPort("192.0.2.2:12345")}
        c := newTCPConn(s, f)
        c.synchronize(segment{seq: 100, window: 65535})
        c.established = true
        c.rcvAcked = c.rcvNxt
        c.mu.Lock()
        func() {
            defer func() {
                c.err = io.ErrClosedPipe
                if c.timer != nil { c.timer.Stop() }
                c.rcvQueue = buf.ReleaseMulti(c.rcvQueue)
                c.mu.Unlock()
            }()
            start := c.rcvNxt
            payload := make([]byte, c.mss)
            threshold := int(warpRemoteAckEveryMSS)
            for i := 0; i < threshold; i++ {
                c.receive(segment{seq: c.rcvNxt, flags: tcpAck, payload: payload})
                if remote && i+1 < threshold {
                    select {
                    case <-packets: t.Fatal("remote ACK was emitted before the configured threshold")
                    default:
                    }
                }
            }
            if remote {
                select {
                case p := <-packets:
                    if got := binary.BigEndian.Uint32(p[c.ipSize+8:]); got != start+uint32(threshold*c.mss) {
                        t.Fatalf("ack=%d, want %d", got, start+uint32(threshold*c.mss))
                    }
                default: t.Fatal("remote ACK is waiting for the configured threshold or timer")
                }
            } else {
                select {
                case <-packets: t.Fatal("local TUN received the remote ACK policy")
                default:
                }
            }
        }()
    }
}

func TestWARPTCPRemoteRTOStillBacksOff(t *testing.T) {
    l := newLink()
    packets := make(chan []byte, 2)
    l.out = func(p []byte) { packets <- p }
    s := &stack{ctx: context.Background(), mtu: 1280, window: tcpLargeWindow, stamps: true, tun: l}
    f := flow{src: netip.MustParseAddrPort("192.0.2.1:443"), dst: netip.MustParseAddrPort("192.0.2.2:12345")}
    c := newTCPConn(s, f)
    c.synchronize(segment{seq: 100, window: 65535})
    c.established = true
    c.rcvAcked = c.rcvNxt
    payload := make([]byte, c.mss)
    c.sndQueue = buf.MergeBytes(nil, payload)
    c.sndNxt = c.sndUna + uint32(len(payload))
    c.sndBase = c.sndUna
    c.timedAt = time.Time{}
    c.stalled = c.retransmitTicks - 1
    before := c.retransmitTicks
    prevCwnd := c.cwnd
    c.tick()
    c.mu.Lock()
    defer c.mu.Unlock()
    defer func() {
        c.err = io.ErrClosedPipe
        if c.timer != nil { c.timer.Stop() }
        c.sndQueue = buf.ReleaseMulti(c.sndQueue)
    }()
    wantCwnd := uint32(c.mss)
    if warpRemoteRTOFloorMSS > 0 {
        wantCwnd = max(warpRemoteRTOFloorMSS*uint32(c.mss), min(c.ssthresh, prevCwnd/4))
    }
    if c.retransmits != 1 || c.retransmitTicks != 2*before || c.cwnd != wantCwnd {
        t.Fatalf("RTO policy changed: retransmits=%d ticks=%d cwnd=%d want=%d", c.retransmits, c.retransmitTicks, c.cwnd, wantCwnd)
    }
    select {
    case p := <-packets:
        if got := binary.BigEndian.Uint32(p[c.ipSize+4:]); got != c.sndUna || len(p)-c.ipSize-tcpHeaderSize != len(payload) {
            t.Fatalf("RTO did not retransmit the outstanding segment: seq=%d length=%d", got, len(p))
        }
    default: t.Fatal("RTO backed off without retransmitting")
    }
}

func TestWARPTCPRemoteHighRTTInitialRTO(t *testing.T) {
    l := newLink()
    packets := make(chan []byte, 4)
    l.out = func(p []byte) { packets <- p }
    s := &stack{ctx: context.Background(), mtu: 1280, window: tcpLargeWindow, stamps: true, tun: l}
    f := flow{src: netip.MustParseAddrPort("192.0.2.1:443"), dst: netip.MustParseAddrPort("192.0.2.2:12345")}
    c := newTCPConn(s, f)
    if c.retransmitTicks != warpRemoteSYNRTOTicks {
        t.Fatalf("remote initial retransmitTicks=%d, want profile ticks=%d", c.retransmitTicks, warpRemoteSYNRTOTicks)
    }
    for i := 0; i < 4; i++ {
        c.tick()
    }
    c.mu.Lock()
    if c.timer != nil { c.timer.Stop() }
    retrans := c.retransmits
    timedSet := !c.timedAt.IsZero()
    c.mu.Unlock()
    if retrans != 0 || !timedSet {
        t.Fatalf("spurious SYN retransmit at 400ms on high-RTT tunnel: retransmits=%d timedSet=%v", retrans, timedSet)
    }
    select {
    case <-packets:
        t.Fatal("unexpected SYN retransmit emitted before 500ms")
    default:
    }
}

func TestWARPTCPRemoteSingleReorderedSACKDoesNotHalveCwnd(t *testing.T) {
    l := newLink()
    l.out = func(p []byte) {}
    s := &stack{ctx: context.Background(), mtu: 1280, window: tcpLargeWindow, stamps: true, tun: l}
    f := flow{src: netip.MustParseAddrPort("192.0.2.1:443"), dst: netip.MustParseAddrPort("192.0.2.2:12345")}
    c := newTCPConn(s, f)
    c.synchronize(segment{seq: 100, window: 65535})
    c.established = true
    c.sack = true
    c.sndWnd = 65535
    c.rcvAcked = c.rcvNxt
    c.sndBase = c.sndUna
    c.sndQueue = buf.MergeBytes(nil, make([]byte, 7*c.mss))
    c.sndNxt = c.sndUna + uint32(7*c.mss)
    beforeCwnd := c.cwnd

    sack1 := make([]byte, 8)
    binary.BigEndian.PutUint32(sack1[0:4], c.sndUna+uint32(c.mss))
    binary.BigEndian.PutUint32(sack1[4:8], c.sndUna+uint32(2*c.mss))
    opt1 := append([]byte{5, 10}, sack1...)

    c.mu.Lock()
    defer func() {
        c.err = io.ErrClosedPipe
        if c.timer != nil { c.timer.Stop() }
        c.sndQueue = buf.ReleaseMulti(c.sndQueue)
        c.mu.Unlock()
    }()
    c.acknowledge(segment{seq: c.rcvNxt, ack: c.sndUna, flags: tcpAck, window: 65535, options: opt1})
    if len(c.sacked) != 1 || c.recovering || c.cwnd != beforeCwnd {
        t.Fatalf("single reordered SACK wrongly cut cwnd or ignored SACK: sacked=%d recovering=%v cwnd=%d before=%d", len(c.sacked), c.recovering, c.cwnd, beforeCwnd)
    }

    sack2 := make([]byte, 8)
    binary.BigEndian.PutUint32(sack2[0:4], c.sndUna+uint32(c.mss))
    binary.BigEndian.PutUint32(sack2[4:8], c.sndUna+uint32(3*c.mss))
    opt2 := append([]byte{5, 10}, sack2...)
    c.acknowledge(segment{seq: c.rcvNxt, ack: c.sndUna, flags: tcpAck, window: 65535, options: opt2})
    if c.recovering || c.cwnd != beforeCwnd {
        t.Fatalf("2*MSS reordered burst should not prematurely cut cwnd: recovering=%v cwnd=%d before=%d", c.recovering, c.cwnd, beforeCwnd)
    }

    sack3 := make([]byte, 8)
    binary.BigEndian.PutUint32(sack3[0:4], c.sndUna+uint32(4*c.mss))
    binary.BigEndian.PutUint32(sack3[4:8], c.sndUna+uint32(5*c.mss))
    c.acknowledge(segment{seq: c.rcvNxt, ack: c.sndUna, flags: tcpAck, window: 65535, options: append([]byte{5, 10}, sack3...)})

    sack4 := make([]byte, 8)
    binary.BigEndian.PutUint32(sack4[0:4], c.sndUna+uint32(6*c.mss))
    binary.BigEndian.PutUint32(sack4[4:8], c.sndUna+uint32(7*c.mss))
    c.acknowledge(segment{seq: c.rcvNxt, ack: c.sndUna, flags: tcpAck, window: 65535, options: append([]byte{5, 10}, sack4...)})
    wantCwnd := max(min(beforeCwnd, c.sndNxt-c.sndUna)/2, 2*uint32(c.mss))
    if warpRemoteSoftLossNumerator > 0 {
        wantCwnd = max(beforeCwnd*warpRemoteSoftLossNumerator/warpRemoteSoftLossDenominator, warpRemoteSoftLossFloorMSS*uint32(c.mss))
    }
    if !c.recovering || c.cwnd != wantCwnd {
        t.Fatalf("expected configured SACK loss recovery: recovering=%v cwnd=%d want=%d", c.recovering, c.cwnd, wantCwnd)
    }
}

// Established remote endpoint, including a measured RTT. Start near both the
// sequence and timestamp wrap points so comparisons must use serial arithmetic.
func warpRecoveryConn(t *testing.T) (*tcpConn, *[][]byte) {
    t.Helper()
    var packets [][]byte
    l := newLink()
    l.out = func(p []byte) { packets = append(packets, p) }
    s := &stack{mtu: 1280, window: tcpLargeWindow, stamps: true, tun: l}
    f := flow{src: netip.MustParseAddrPort("192.0.2.1:443"), dst: netip.MustParseAddrPort("192.0.2.2:12345")}
    c := newTCPConn(s, f)
    c.synchronize(segment{seq: ^uint32(0)-1800, window: 65535, options: []byte{4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0}})
    c.sndUna = ^uint32(0) - 1500
    c.sndBase, c.sndNxt, c.rcvAcked = c.sndUna, c.sndUna, c.rcvNxt
    c.established = true
    c.stampBase = 7 - uint32(time.Since(tcpStarted)/time.Millisecond)
    c.timedAt = time.Now().Add(-240 * time.Millisecond)
    c.clocked()
    t.Cleanup(func() {
        c.mu.Lock()
        defer c.mu.Unlock()
        c.abort(io.ErrClosedPipe)
        c.rcvQueue = buf.ReleaseMulti(c.rcvQueue)
    })
    return c, &packets
}

func warpSACK(from, to uint32) []byte {
    return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{1, 1, 5, 10}, from), to)
}

func TestWARPTCPFirstACKUndo(t *testing.T) {
    for _, scenario := range []string{"reordered", "real", "late", "missing", "stale", "future", "duplicate-ts", "more-loss", "retry", "no-timestamps", "partial", "fin", "no-rtt"} {
        t.Run(scenario, func(t *testing.T) {
            synctest.Test(t, func(t *testing.T) {
                c, packets := warpRecoveryConn(t)
                if scenario == "no-timestamps" { c.stamps = false }
                una, mss := c.sndUna, uint32(c.mss)
                c.sndQueue = buf.MergeBytes(nil, make([]byte, 10*c.mss))
                c.sndNxt += 10*mss
                c.cwnd = 32*mss // application limited: no normal window growth
                oldCwnd, oldThresh := c.cwnd, c.ssthresh
                c.acknowledge(segment{ack: una, window: 65535, options: warpSACK(una+mss, una+5*mss)})
                if len(*packets) != 1 || !c.recovering || c.cwnd >= oldCwnd || binary.BigEndian.Uint32((*packets)[0][24:]) != una {
                    t.Fatalf("first hole not repaired immediately: packets=%d cwnd=%d", len(*packets), c.cwnd)
                }
                echo := c.stampSent - 240
                ack := una + 5*mss
                switch scenario {
                case "real": echo = c.stampSent
                case "late": time.Sleep(130 * time.Millisecond)
                case "stale": echo -= 5000
                case "future": echo = c.stampSent + 1
                case "no-rtt": c.minRTT = 0
                case "partial": ack = una + mss/2
                case "retry": c.retransmit(una, una+mss)
                }
                opts := binary.BigEndian.AppendUint32([]byte{1, 1, 8, 10, 0, 0, 0, 1}, echo)
                if scenario == "missing" { opts = nil }
                if scenario == "duplicate-ts" { opts = append([]byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0}, opts...) }
                if scenario == "more-loss" { opts = append(opts, warpSACK(ack+mss, ack+3*mss)...) }
                s := segment{ack: ack, window: 65535, options: opts, flags: tcpAck}
                if scenario == "fin" { s.flags |= tcpFin }
                c.acknowledge(s)
                if scenario == "reordered" {
                    if c.recovering || c.cwnd != oldCwnd || c.ssthresh != oldThresh {
                        t.Fatalf("spurious reduction persisted: cwnd=%d ssthresh=%d", c.cwnd, c.ssthresh)
                    }
                } else if !c.recovering || c.ssthresh == oldThresh {
                    t.Fatal("ambiguous ACK undid congestion response")
                }
                if c.undo.cwnd != 0 { t.Fatal("undo available after first advancing ACK") }
                if scenario == "more-loss" {
                    if len(*packets) != 2 || binary.BigEndian.Uint32((*packets)[1][24:]) != ack {
                        t.Fatal("new SACK hole was not repaired")
                    }
                } else if scenario != "retry" {
                    for i := uint32(6); i <= 10; i++ {
                        c.acknowledge(segment{ack: una+i*mss, window: 65535})
                    }
                    if len(*packets) != 1 { t.Fatalf("partial ACKs triggered %d extra sends", len(*packets)-1) }
                }
            })
        })
    }
}

func TestWARPTCPRecoveryTail(t *testing.T) {
    for _, mode := range []string{"tail", "zero-window", "new-data", "closed", "two-left"} {
        t.Run(mode, func(t *testing.T) {
            synctest.Test(t, func(t *testing.T) {
                c, packets := warpRecoveryConn(t)
                una, mss := c.sndUna, uint32(c.mss)
                c.sndQueue = buf.MergeBytes(nil, make([]byte, 7*c.mss))
                c.sndNxt += 6*mss
                if mode == "two-left" { c.sndNxt += mss }
                ack := una + 5*mss
                c.acknowledge(segment{ack: una, window: 65535, options: warpSACK(una+mss, ack)})
                if c.undo.cwnd == 0 || len(*packets) != 1 { t.Fatal("missing initial SACK repair") }
                if mode == "closed" {
                    if err := c.Close(); err != nil { t.Fatal(err) }
                    if c.undo.cwnd != 0 || !c.tailAt.IsZero() { t.Fatal("close retained recovery state") }
                    return
                }
                if mode == "new-data" { c.sndNxt += mss; ack += mss }
                s := segment{ack: ack, flags: tcpAck, window: 65535,
                    options: binary.BigEndian.AppendUint32([]byte{1, 1, 8, 10, 0, 0, 0, 1}, c.stampSent-240)}
                if mode == "zero-window" { s.window = 0 }
                c.acknowledge(s)
                c.acknowledge(s)
                if mode == "tail" {
                    if len(*packets) != 2 || binary.BigEndian.Uint32((*packets)[1][24:]) != ack || c.resent != c.sndNxt || !c.recovering {
                        t.Fatal("expected a single rescue of the remaining tail after closing the gap")
                    }
                } else if len(*packets) != 1 { t.Fatal("speculative retransmit outside the original tail") }
            })
        })
    }
}

func TestWARPTCPRecoveryFallback(t *testing.T) {
    for _, mode := range []string{"no-sack", "local", "rto", "mtu"} {
        t.Run(mode, func(t *testing.T) {
            synctest.Test(t, func(t *testing.T) {
                c, packets := warpRecoveryConn(t)
                mss, una := uint32(c.mss), c.sndUna
                c.sndQueue = buf.MergeBytes(nil, make([]byte, 12*c.mss))
                c.sndNxt += 12*mss
                switch mode {
                case "no-sack":
                    c.sack = false
                    for range 3 { c.acknowledge(segment{ack: una, window: 65535}) }
                case "local":
                    c.stack.stamps, c.stamps = false, false
                    c.acknowledge(segment{ack: una, window: 65535, options: warpSACK(una+mss, una+5*mss)})
                    mss *= 5
                default:
                    c.acknowledge(segment{ack: una, window: 65535, options: warpSACK(una+mss, una+5*mss)})
                    if mode == "mtu" {
                        c.shrink(una, 1100)
                    } else {
                        c.stalled = c.retransmitTicks-1
                        c.tick()
                    }
                    if c.undo.cwnd != 0 || c.lost != c.sndNxt || len(*packets) < 2 { t.Fatal("lost explicit recovery range") }
                    return
                }
                c.acknowledge(segment{ack: una+mss, window: 65535})
                if len(*packets) != 2 || binary.BigEndian.Uint32((*packets)[1][24:]) != una+mss {
                    t.Fatal("fallback partial ACK did not trigger retransmission")
                }
            })
        })
    }
}

func TestWARPTCPRecoveryHoles(t *testing.T) {
    for _, mode := range []string{"ack", "timeout", "split-buffer", "resume", "mtu"} {
        t.Run(mode, func(t *testing.T) {
            synctest.Test(t, func(t *testing.T) {
                c, packets := warpRecoveryConn(t)
                una, m := c.sndUna, uint32(c.mss)
                data := make([]byte, 12*c.mss)
                for i := range data { data[i] = byte(i*19+i/257) }
                for i := 0; i < len(data); i += c.mss {
                    p := data[i:i+c.mss]
                    if mode == "split-buffer" && i == 5*c.mss {
                        c.sndQueue = append(c.sndQueue, buf.FromBytes(p[:11]))
                        p = p[11:]
                    }
                    c.sndQueue = append(c.sndQueue, buf.FromBytes(p))
                }
                // Two gaps, one on each side of sequence wrap. The final SACK
                // is extended past the recovery point by a later write.
                sack := func(start, end uint32) {
                    c.acknowledge(segment{ack: una, window: 65535, flags: tcpAck, options: warpSACK(una+start*m, una+end*m)})
                }
                c.sndNxt = una+8*m
                sack(1, 5)
                c.sndNxt += 4*m
                sack(6, 9)
                sack(6, 9)
                sack(8, 12)
                check := func(sent [][]byte) {
                    t.Helper()
                    offset := 0
                    for _, p := range sent {
                        seq := binary.BigEndian.Uint32(p[c.ipSize+4:])
                        payload := p[c.ipSize+4*int(p[c.ipSize+12]>>4):]
                        end := offset+len(payload)
                        if seq != una+uint32(offset) || len(payload) == 0 || end > 6*c.mss || (offset < c.mss && end > c.mss) || !bytes.Equal(payload, data[offset:end]) {
                            t.Fatalf("wrong retransmission: offset=%d length=%d", seq-una, len(payload))
                        }
                        offset = end
                        if offset == c.mss { offset = 5*c.mss }
                    }
                    if offset != 6*c.mss { t.Fatalf("incomplete recovery: offset=%d", offset) }
                }
                check(*packets)
                count := len(*packets)
                if !c.recovering || len(c.sacked) != 2 || c.resent != una+6*m || c.flight() != 2*m || c.undo.cwnd != 0 {
                    t.Fatal("duplicate or overlapping SACK changed the repair range")
                }
                if mode == "mtu" {
                    c.shrink(una, 1100)
                    if c.lost != c.sndNxt || c.mss >= int(m) || len(*packets) != count+1 { t.Fatal("PMTU recovery did not take precedence") }
                    return
                }
                if mode == "timeout" || mode == "split-buffer" {
                    ticks := c.retransmitTicks
                    c.stalled = ticks-1
                    c.tick()
                    if c.retransmits != 1 || c.retransmitTicks != 2*ticks || c.tailProbed { t.Fatal("RTO skipped or backoff lost") }
                    // WeakNetwork retries only one MSS before the first ACK.
                    if warpRemoteRTOFloorMSS == 0 && len(*packets) != count+1 { t.Fatal("exceeded timeout window") }
                    c.acknowledge(segment{ack: una+5*m, flags: tcpAck, window: 65535})
                    check((*packets)[count:])
                    return
                }
                original := c.sndNxt
                if mode == "resume" {
                    if _, err := c.Write([]byte{1, 2, 3}); err != nil { t.Fatal(err) }
                    count++
                }
                c.mu.Lock()
                defer c.mu.Unlock()
                c.acknowledge(segment{ack: una+5*m, flags: tcpAck, window: 65535})
                if !c.recovering || len(c.sacked) != 1 || c.resent != una+6*m || len(*packets) != count { t.Fatal("partial ACK repeated a repair") }
                c.acknowledge(segment{ack: original, flags: tcpAck, window: 65535})
                if c.recovering || len(c.sacked) != 0 || c.sndUna != original || len(*packets) != count { t.Fatal("recovery did not end cleanly") }
                if mode == "resume" && c.flight() != 3 { t.Fatal("lost track of the next write") }
            })
        })
    }
}

func TestWARPTCPRoamingRTT(t *testing.T) {
    for _, mode := range []string{"idle", "in-flight", "recovering"} {
        t.Run(mode, func(t *testing.T) {
            c, packets := warpRecoveryConn(t)
            una, mss := c.sndUna, uint32(c.mss)
            if mode != "idle" {
                c.sndQueue = buf.MergeBytes(nil, make([]byte, 6*c.mss))
                c.sndNxt += 6*mss
                c.timed, c.timedAt = c.sndNxt, time.Now().Add(-200*time.Millisecond)
                if mode == "recovering" {
                    c.acknowledge(segment{ack: una, window: 65535, options: warpSACK(una+mss, una+5*mss)})
                    if c.undo.cwnd == 0 { t.Fatal("missing pre-roam recovery state") }
                }
            }
            count := len(*packets)
            registerWGTCPConn(c)
            defer unregisterWGTCPConn(c)
            wakeStalledWGTCPConns()
            c.mu.Lock()
            defer c.mu.Unlock()
            if mode != "idle" {
                if len(*packets) != count+1 || binary.BigEndian.Uint32((*packets)[count][24:]) != una {
                    t.Fatal("roaming did not repair the outstanding head")
                }
                c.acknowledge(segment{ack: c.sndNxt, window: 65535, flags: tcpAck})
            }
            if c.minRTT != 0 || c.undo.cwnd != 0 || !c.tailAt.IsZero() {
                t.Fatal("recovery reused evidence from the previous path")
            }
        })
    }
}

func TestWARPTCPHeldSACKAndReuse(t *testing.T) {
    for _, stamps := range []bool{true, false} {
        c, packets := warpRecoveryConn(t)
        c.stamps = stamps
        base := c.rcvNxt
        p := bytes.Repeat([]byte{42}, 1200)
        c.hold(base+1200, p)
        pooled := c.rcvHeld[0].data
        c.hold(base+1200, p) // duplicate
        c.hold(base+3600, p)
        c.sendAck()
        lastSACK := func() []byte {
            packet := (*packets)[len(*packets)-1]
            start := c.ipSize + tcpHeaderSize
            if stamps { start += tcpStamps }
            return packet[start:]
        }
        want := append(warpSACK(base+3600, base+4800), warpSACK(base+1200, base+2400)[4:]...)
        want[3] = 18
        if !bytes.Equal(lastSACK(), want) { t.Fatalf("wrong SACK order: %x", lastSACK()) }
        c.hold(base+2300, bytes.Repeat([]byte{42}, 1400)) // both ends overlap
        c.sendAck()
        if c.rcvHeldBytes != 3600 || !bytes.Equal(lastSACK(), warpSACK(base+1200, base+4800)) {
            t.Fatalf("merged SACK=%x held=%d", lastSACK(), c.rcvHeldBytes)
        }
        clear(p)
        c.receive(segment{seq: base, payload: p})
        if c.rcvHeldBytes != 0 || len(c.rcvHeld) != 0 || pooled.Cap() != 0 { t.Fatal("held buffer not released") }
        got := make([]byte, 4800)
        if n, err := c.Read(got); n != len(got) || err != nil || !bytes.Equal(got, append(p, bytes.Repeat([]byte{42}, 3600)...)) {
            t.Fatalf("corrupt reassembly: read %d, %v", n, err)
        }
    }
}

func TestWARPTCPHeldPoolLimit(t *testing.T) {
    c, _ := warpRecoveryConn(t)
    p := make([]byte, 1200)
    for i := range 257 { c.hold(c.rcvNxt+uint32((i+1)*len(p)), p) }
    c.hold(c.rcvNxt+1, p[:1])
    first := c.rcvHeld[1].data
    if c.rcvHeld[0].data.Cap() != 1 || first.Cap() != 2048 || c.rcvHeld[257].data.Cap() != 1200 {
        t.Fatal("unexpected small packet, pool or overflow capacity")
    }
    c.abort(io.ErrClosedPipe)
    if first.Cap() != 0 || c.rcvHeldBytes != 0 || len(c.rcvHeld) != 0 { t.Fatal("abort retained held data") }
}

// Compare emitted bytes to a linear walk, independent of any block metadata.
func TestWARPTCPHeldBlockOrder(t *testing.T) {
    for _, stamps := range []bool{false, true} {
        c, packets := warpRecoveryConn(t)
        c.stamps = stamps
        start, slots := c.ipSize+tcpHeaderSize, 4
        if stamps { start += tcpStamps; slots-- }
        base, recent := c.rcvNxt, c.rcvNxt
        check := func() {
            t.Helper()
            c.sendAck()
            var blocks [][2]uint32
            last := -1
            for _, h := range c.rcvHeld {
                if len(blocks) == 0 || blocks[len(blocks)-1][1] != h.seq {
                    blocks = append(blocks, [2]uint32{h.seq, h.seq})
                }
                if h.seq == recent { last = len(blocks)-1 }
                blocks[len(blocks)-1][1] += uint32(h.data.Len())
            }
            var want []byte
            if len(blocks) != 0 {
                want = []byte{1, 1, 5, 2}
                add := func(v [2]uint32) {
                    want = binary.BigEndian.AppendUint32(want, v[0])
                    want = binary.BigEndian.AppendUint32(want, v[1])
                    want[3] += 8
                }
                if last >= 0 { add(blocks[last]) }
                left := slots-1
                for i, v := range blocks {
                    if i != last && left > 0 { add(v); left-- }
                }
            }
            got := (*packets)[len(*packets)-1][start:]
            if !bytes.Equal(got, want) { t.Fatalf("stamps=%v held=%d recent=%d: got %x, want %x", stamps, len(c.rcvHeld), recent, got, want) }
        }
        p := make([]byte, 100)
        // Sparse blocks, insertion on both sides, bridging, wrap, duplicate.
        for _, i := range []uint32{3, 4, 10, 23, 28, 35, 40, 55, 57, 56, 21, 22, 20, 17, 18, 19, 4, 2} {
            n := len(c.rcvHeld)
            c.hold(base+100*i, p)
            if len(c.rcvHeld) > n { recent = base+100*i }
            check()
        }
        // Drain the newest block, then drain older blocks ahead of a new one.
        c.receive(segment{seq: base, payload: make([]byte, 250)})
        check()
        recent = base+5800
        c.hold(recent, p)
        for _, end := range []uint32{1050, 1780, 3550, 4040, 5500} {
            c.receive(segment{seq: c.rcvNxt, payload: make([]byte, base+end-c.rcvNxt)})
            check()
        }
        if c.rcvNxt != base+5900 || c.rcvHeldBytes != 0 { t.Fatal("incomplete drain") }
    }
}

func TestWARPTCPWriteCursor(t *testing.T) {
    for _, segmented := range []bool{false, true} {
        c, packets := warpRecoveryConn(t)
        l := c.stack.tun.(*link)
        if segmented { l.wrong = t.Error; c.stack.segmenter = l }
        // Acknowledge a previous write during the next write, across sequence wrap.
        c.armed = true // the test supplies all ACKs synchronously
        if _, err := c.Write(make([]byte, 2048)); err != nil { t.Fatal(err) }
        base := c.sndNxt
        *packets = nil
        out := l.out
        l.out = func(p []byte) {
            out(p)
            if len(*packets) == 1 {
                c.mu.Lock()
                c.acknowledge(segment{ack: base, window: 65535})
                c.mu.Unlock()
            }
        }
        raw := make([]byte, 7031)
        for i := range raw { raw[i] = byte(i*71+i/211) }
        var mb buf.MultiBuffer
        pos := 0
        for _, n := range []int{1, 0, 3010, 79, 1000, 2941} {
            mb = append(mb, buf.FromBytes(bytes.Clone(raw[pos:pos+n])))
            pos += n
        }
        if err := c.WriteMultiBuffer(mb); err != nil { t.Fatal(err) }
        l.out = out
        if c.sndBase != base || c.sndNxt != base+uint32(len(raw)) { t.Fatal("bad send range") }
        verify := func(lo, hi int, psh bool) {
            t.Helper()
            for j, packet := range *packets {
                h := packet[c.ipSize:]
                data := h[int(h[12]>>4)*4:]
                if len(data) == 0 || len(data) > c.mss || lo+len(data) > hi || binary.BigEndian.Uint32(h[4:]) != base+uint32(lo) ||
                    !bytes.Equal(data, raw[lo:lo+len(data)]) || (h[13]&tcpPsh != 0) != (psh && lo+len(data) == hi) {
                    t.Fatalf("segmented=%v packet=%d offset=%d length=%d", segmented, j, lo, len(data))
                }
                lo += len(data)
            }
            if lo != hi { t.Fatal("payload missing") }
            *packets = nil
        }
        verify(0, len(raw), true)
        c.retransmit(base+1701, base+6703)
        verify(1701, 6703, false)
        c.acknowledge(segment{ack: c.sndNxt, window: 65535})
        if len(c.sndQueue) != 0 { t.Fatal("acknowledged data retained") }
    }
}

func TestWARPTCPTailProbe(t *testing.T) {
    for _, mode := range []string{"ack", "lost-probe", "zero-window", "isolated", "no-sack", "no-ts", "local", "fin", "jitter", "due", "new-data"} {
        t.Run(mode, func(t *testing.T) {
            synctest.Test(t, func(t *testing.T) {
                c, packets := warpRecoveryConn(t)
                c.rttvar = 0
                if mode == "jitter" { c.rttvar = 100*time.Millisecond }
                c.retransmitTicks = c.answerTicks()
                if mode == "no-sack" { c.sack = false }
                if mode == "no-ts" { c.stamps = false }
                if mode == "local" { c.stack.stamps = false }
                size := 2*c.mss
                if mode == "isolated" { size = c.mss }
                if _, err := c.Write(make([]byte, size)); err != nil { t.Fatal(err) }
                // tick() runs on a separate goroutine even with a virtual clock.
                c.mu.Lock()
                defer c.mu.Unlock()
                advance := func(d time.Duration) {
                    c.mu.Unlock()
                    time.Sleep(d)
                    c.mu.Lock()
                }
                advance(240*time.Millisecond)
                if mode == "isolated" {
                    if !c.tailAt.IsZero() { t.Fatal("isolated segment armed a probe") }
                    return
                }
                window := uint16(65535)
                if mode == "zero-window" { window = 0 }
                c.acknowledge(segment{ack: c.sndUna+uint32(c.mss), window: window})
                if mode == "fin" { c.sndFin = true }
                before, ticks := c.cwnd, c.retransmitTicks
                advance(220*time.Millisecond)
                if len(*packets) != 2 { t.Fatal("probe sent before two RTTs") }
                if mode == "due" { c.stalled = ticks-1 }
                advance(50*time.Millisecond)
                if mode == "due" {
                    if c.tailProbed || len(*packets) != 3 || c.retransmits != 1 || c.retransmitTicks != 2*ticks {
                        t.Fatal("probe preempted a due RTO")
                    }
                    return
                }
                if warpRemoteBuildProfile != "high-throughput" || (mode != "ack" && mode != "lost-probe" && mode != "new-data") {
                    if len(*packets) != 2 || c.tailProbed { t.Fatal("ineligible flight was probed") }
                    return
                }
                if len(*packets) != 3 || !c.tailProbed || c.cwnd != before || c.retransmits != 0 ||
                    binary.BigEndian.Uint32((*packets)[2][24:]) != c.sndUna {
                    t.Fatal("expected a single probe of the final unacknowledged segment")
                }
                advance(240*time.Millisecond)
                if len(*packets) != 3 { t.Fatal("RTO fired before probe ACK could return") }
                if mode == "new-data" {
                    end := c.sndNxt
                    c.mu.Unlock()
                    _, err := c.Write([]byte{1})
                    c.mu.Lock()
                    if err != nil { t.Fatal(err) }
                    c.acknowledge(segment{ack: end, window: window})
                    if c.tailProbed || c.sndUna == c.sndNxt { t.Fatal("probe state leaked into the next flight") }
                    return
                }
                if mode == "ack" { c.acknowledge(segment{ack: c.sndNxt, window: window}) }
                advance(200*time.Millisecond)
                if mode == "ack" {
                    if len(*packets) != 3 || c.tailProbed || !c.tailAt.IsZero() { t.Fatal("probe not cleared") }
                } else if len(*packets) != 4 || c.retransmits != 1 || c.retransmitTicks != 2*ticks || !c.recovering {
                    t.Fatal("lost probe did not fall back to normal timeout and backoff")
                }
            })
        })
    }
}

