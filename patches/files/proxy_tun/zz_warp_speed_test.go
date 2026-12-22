// [WARP-SPEED-TESTS-V5.9.12]
package tun

import (
    "context"
    "encoding/binary"
    "io"
    "net/netip"
    "testing"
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

