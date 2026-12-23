// Adapted from XTLS/Xray-core PR #7372 (MPL-2.0).
package internet

import (
	"sync"

	"github.com/xtls/xray-core/common/net"
)

// UDPPath serializes the full write with a change of endpoints. Acquire
// this lock before the udpHopConn lock, including when rotating a socket.
type UDPPath struct {
	net.PacketConn
	sync.Mutex
	Generation  uint64
	Destination net.Addr
}

func (p *UDPPath) WriteTo(b []byte, addr net.Addr) (int, error) {
	p.Lock()
	defer p.Unlock()
	return p.PacketConn.WriteTo(b, addr)
}
