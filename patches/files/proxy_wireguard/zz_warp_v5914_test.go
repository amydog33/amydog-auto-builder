package wireguard

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestShadowType2Validation(t *testing.T) {
	pkt := make([]byte, 92)
	pkt[0] = 2
	// 模拟 Cloudflare WARP 非零 3 字节 reserved
	pkt[1], pkt[2], pkt[3] = 0x1a, 0x2b, 0x3c
	binary.LittleEndian.PutUint32(pkt[8:12], 0x11223344)

	expected := netip.MustParseAddrPort("162.159.192.1:2408")
	goodAddr := &net.UDPAddr{IP: net.ParseIP("162.159.192.1"), Port: 2408}
	mappedAddr := &net.UDPAddr{IP: net.ParseIP("::ffff:162.159.192.1"), Port: 2408}
	wrongPort := &net.UDPAddr{IP: net.ParseIP("162.159.192.1"), Port: 2409}
	wrongIP := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 2408}

	if !isValidShadowType2Packet(pkt, 0x11223344, expected, goodAddr) {
		t.Fatal("expected valid WARP Type 2 packet (with non-zero reserved) to pass")
	}
	if !isValidShadowType2Packet(pkt, 0x11223344, expected, mappedAddr) {
		t.Fatal("expected v4-mapped v6 source to match unmapped IPv4 endpoint")
	}
	if isValidShadowType2Packet(pkt, 0x99887766, expected, goodAddr) {
		t.Fatal("expected mismatched receiver_index to be rejected")
	}
	if isValidShadowType2Packet(pkt, 0x11223344, expected, wrongPort) {
		t.Fatal("expected mismatched port to be rejected")
	}
	if isValidShadowType2Packet(pkt, 0x11223344, expected, wrongIP) {
		t.Fatal("expected mismatched IP to be rejected")
	}
	if isValidShadowType2Packet(pkt[:60], 0x11223344, expected, goodAddr) {
		t.Fatal("expected truncated Type 2 packet to be rejected")
	}
}

func TestCPSTemplateParsingAndRender(t *testing.T) {
	tpl, err := ParseCPSTemplate("<b 0xc10001><t><r 6><rc 5><rd 4>")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	pkt := tpl.BuildPacket()
	if len(pkt) != 22 && len(pkt) != 23 {
		t.Fatalf("unexpected CPS length: %d", len(pkt))
	}
	if pkt[0] != 0xc1 || pkt[1] != 0x00 || pkt[2] != 0x01 {
		t.Fatalf("unexpected CPS static prefix: %x", pkt[:3])
	}
	for _, b := range pkt[18:22] {
		if b < '0' || b > '9' {
			t.Fatalf("expected digit in <rd 4>, got %q", b)
		}
	}
	if _, err := ParseCPSTemplate("<b 0xabc>"); err == nil {
		t.Fatal("expected odd hex string to fail")
	}
	if _, err := ParseCPSTemplate("<r 0>"); err == nil {
		t.Fatal("expected zero length random tag to fail")
	}
}

func TestEWMAHealthTracker(t *testing.T) {
	var h ewmaHealthTracker
	for i := 0; i < 4; i++ {
		h.RecordFailure(time.Now())
	}
	if h.ShouldDegrade() {
		t.Fatal("hysteresis should prevent degrading before 6 samples")
	}
	for i := 0; i < 4; i++ {
		h.RecordFailure(time.Now())
	}
	if !h.ShouldDegrade() {
		t.Fatal("expected tracker to mark degraded after repeated failures")
	}
	for i := 0; i < 12; i++ {
		h.RecordSuccess(120 * time.Millisecond)
	}
	if h.ShouldDegrade() {
		t.Fatal("expected tracker to recover after healthy RTT samples")
	}
}

func TestRouteWatcherCancelNoBlock(t *testing.T) {
	closed := make(chan struct{})
	close(closed)
	startWGRouteWatcher(closed, func() {})
}

func TestDefaultWARPCPSDecoy(t *testing.T) {
	cps := BuildWGHandshakeCPSPacket()
	if len(cps) == 0 || len(cps)%16 == 0 {
		t.Fatalf("expected non-empty non-mod16 CPS decoy packet, got len=%d", len(cps))
	}
}

func TestQUICCoverDecoyPackets(t *testing.T) {
	hs := BuildQUICHandshakeCoverPacket()
	if len(hs) < 78 || len(hs)%16 == 0 || (hs[0]&0x80) == 0 {
		t.Fatalf("unexpected QUIC handshake cover packet: len=%d hdr=%x", len(hs), hs[0])
	}
	ack := BuildQUICCompactAckPacket()
	if len(ack) < 43 || len(ack)%16 == 0 || (ack[0]&0xC0) != 0x40 {
		t.Fatalf("unexpected QUIC compact ack cover packet: len=%d hdr=%x", len(ack), ack[0])
	}
}

func TestWGDrainUDPBatch(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer srv.Close()

	cli, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer cli.Close()

	const total = 8
	for i := 0; i < total; i++ {
		if _, err := cli.Write([]byte{4, 0, 0, 0, byte(i)}); err != nil {
			t.Fatalf("write pkt %d: %v", i, err)
		}
	}

	bufs := make([][]byte, 16)
	for i := range bufs {
		bufs[i] = make([]byte, 64)
	}
	sizes := make([]int, 16)
	aps := make([]netip.AddrPort, 16)

	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	n0, ap0, err := srv.ReadFromUDPAddrPort(bufs[0])
	if err != nil || n0 != 5 || !ap0.IsValid() {
		t.Fatalf("read packet 0 failed: n=%d ap=%v err=%v", n0, ap0, err)
	}
	sizes[0] = n0
	aps[0] = ap0

	time.Sleep(10 * time.Millisecond)
	got := wgDrainUDPBatch(srv, bufs, sizes, aps, 1)
	if got < 2 {
		t.Fatalf("expected batch drain >= 2 packets, got %d", got)
	}
	for i := 0; i < got; i++ {
		if sizes[i] != 5 || !aps[i].IsValid() {
			t.Fatalf("invalid batch slot %d: size=%d ap=%v", i, sizes[i], aps[i])
		}
	}
}

func TestWGSendUDPBatch(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer srv.Close()

	cli, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen cli udp: %v", err)
	}
	defer cli.Close()

	const total = 6
	pkts := make([][]byte, total)
	for i := range pkts {
		pkts[i] = []byte{4, 0, 0, 0, byte(10 + i)}
	}
	if err := wgSendUDPBatch(cli, pkts, srv.LocalAddr()); err != nil {
		t.Fatalf("wgSendUDPBatch failed: %v", err)
	}

	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	tmp := make([]byte, 64)
	for i := 0; i < total; i++ {
		n, _, err := srv.ReadFromUDPAddrPort(tmp)
		if err != nil || n != 5 {
			t.Fatalf("read batch pkt %d failed: n=%d err=%v", i, n, err)
		}
	}
}

type writeCountingConn struct {
	net.Conn
	writes int
}

func (c *writeCountingConn) Write(p []byte) (int, error) {
	c.writes++
	return c.Conn.Write(p)
}

func TestWGBatchTCPConnCoalesce(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	counted := &writeCountingConn{Conn: c1}
	wrapped := wrapWGTCPConn(counted)
	bw := wrapped.(buf.Writer)
	br := wrapWGTCPConn(c2).(buf.Reader)

	payload := bytes.Repeat([]byte("abcd1234"), 1024) // 8192 bytes -> 4x 2KB buffers
	mb := buf.MergeBytes(nil, payload)
	if len(mb) < 4 {
		t.Fatalf("expected >= 4 buffers, got %d", len(mb))
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- bw.WriteMultiBuffer(mb)
	}()

	var got []byte
	for len(got) < len(payload) {
		rmb, err := br.ReadMultiBuffer()
		for _, b := range rmb {
			got = append(got, b.Bytes()...)
		}
		buf.ReleaseMulti(rmb)
		if err != nil && err != io.EOF {
			t.Fatalf("ReadMultiBuffer error: %v", err)
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteMultiBuffer error: %v", err)
	}
	if counted.writes != 1 {
		t.Fatalf("expected 4 small buffers coalesced into 1 write, got %d writes", counted.writes)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("coalesced payload mismatch: got=%d want=%d", len(got), len(payload))
	}
}

