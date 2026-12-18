package wireguard

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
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


