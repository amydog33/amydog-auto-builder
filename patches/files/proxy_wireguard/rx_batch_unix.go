//go:build !windows

package wireguard

import (
	"net"
	"net/netip"
	"syscall"
)

// wgDrainUDPBatch 在 Linux/Android/macOS 等 Unix 系统上通过单次 RawConn.Read + MSG_DONTWAIT 批量收完缓冲队列中的 UDP 包。
func wgDrainUDPBatch(uc *net.UDPConn, bufs [][]byte, sizes []int, aps []netip.AddrPort, startIdx int) int {
	if uc == nil || startIdx >= len(bufs) || len(bufs) > len(sizes) || len(bufs) > len(aps) {
		return startIdx
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return startIdx
	}
	idx := startIdx
	_ = rc.Read(func(fd uintptr) bool {
		for idx < len(bufs) {
			nr, sa, rerr := syscall.Recvfrom(int(fd), bufs[idx], syscall.MSG_DONTWAIT)
			if rerr == syscall.EINTR {
				continue
			}
			if rerr != nil {
				break
			}
			var ap netip.AddrPort
			switch s := sa.(type) {
			case *syscall.SockaddrInet4:
				ap = netip.AddrPortFrom(netip.AddrFrom4(s.Addr), uint16(s.Port))
			case *syscall.SockaddrInet6:
				ap = netip.AddrPortFrom(netip.AddrFrom16(s.Addr).Unmap(), uint16(s.Port))
			}
			if nr <= 0 || !ap.IsValid() {
				break
			}
			sizes[idx] = nr
			aps[idx] = ap
			idx++
		}
		return true
	})
	return idx
}
