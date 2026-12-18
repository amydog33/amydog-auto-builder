//go:build windows

package wireguard

import (
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

const wgFIONREAD = 0x4004667F

var (
	modWs2_32       = syscall.NewLazyDLL("ws2_32.dll")
	procIoctlsocket = modWs2_32.NewProc("ioctlsocket")
)

// wgDrainUDPBatch 在 Windows Winsock 上利用 FIONREAD 无阻塞排空已入队 UDP 数据报，消除逐包切换与阻塞等待。
func wgDrainUDPBatch(uc *net.UDPConn, bufs [][]byte, sizes []int, aps []netip.AddrPort, startIdx int) int {
	if uc == nil || startIdx >= len(bufs) || len(bufs) > len(sizes) || len(bufs) > len(aps) {
		return startIdx
	}
	if err := procIoctlsocket.Find(); err != nil {
		return startIdx
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return startIdx
	}
	idx := startIdx
	for idx < len(bufs) {
		var avail uint32
		var ioctlOK bool
		cerr := rc.Control(func(fd uintptr) {
			r1, _, _ := procIoctlsocket.Call(fd, wgFIONREAD, uintptr(unsafe.Pointer(&avail)))
			ioctlOK = r1 == 0
		})
		if cerr != nil || !ioctlOK || avail == 0 {
			break
		}
		nr, ap, rerr := uc.ReadFromUDPAddrPort(bufs[idx])
		if rerr != nil || nr <= 0 {
			break
		}
		sizes[idx] = nr
		aps[idx] = ap
		idx++
	}
	return idx
}
