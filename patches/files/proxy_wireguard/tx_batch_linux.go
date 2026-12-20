//go:build linux

package wireguard

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// wgSendUDPBatch 在 Linux/Android 上利用 sendmmsg(WriteBatch) 将最多 64 个出站 WireGuard UDP 包合并为单次系统调用发出。
func wgSendUDPBatch(c net.PacketConn, bufs [][]byte, addr net.Addr) error {
	if len(bufs) == 0 {
		return nil
	}
	if len(bufs) == 1 || addr == nil {
		for _, p := range bufs {
			if _, err := c.WriteTo(p, addr); err != nil {
				return err
			}
		}
		return nil
	}
	uc, ok := c.(*net.UDPConn)
	isWrapped := false
	if !ok || uc == nil {
		if uw, uok := c.(interface{ UnwrapUDPConn() *net.UDPConn }); uok {
			if inner := uw.UnwrapUDPConn(); inner != nil {
				uc = inner
				isWrapped = true
			}
		}
	}
	if uc == nil {
		for _, p := range bufs {
			if _, err := c.WriteTo(p, addr); err != nil {
				return err
			}
		}
		return nil
	}

	var txStats interface{ AddWriteBytes(int64) }
	if isWrapped {
		if wc, wok := c.(interface{ AddWriteBytes(int64) }); wok {
			txStats = wc
		}
	}
	var txBytes int64
	if txStats != nil {
		defer func() {
			if txBytes > 0 {
				txStats.AddWriteBytes(txBytes)
			}
		}()
	}

	laddr, _ := uc.LocalAddr().(*net.UDPAddr)
	isV4Sock := false
	if laddr != nil && laddr.IP != nil {
		isV4Sock = laddr.IP.To4() != nil
	} else if uaddr, ok := addr.(*net.UDPAddr); ok && uaddr != nil && uaddr.IP != nil {
		isV4Sock = uaddr.IP.To4() != nil
	}
	var p4 *ipv4.PacketConn
	var p6 *ipv6.PacketConn
	if isV4Sock {
		p4 = ipv4.NewPacketConn(uc)
	} else {
		p6 = ipv6.NewPacketConn(uc)
	}

	var msgBuf [64]ipv4.Message
	var iovBuf [64][1][]byte
	for start := 0; start < len(bufs); start += len(msgBuf) {
		end := start + len(msgBuf)
		if end > len(bufs) {
			end = len(bufs)
		}
		chunk := bufs[start:end]
		for i, p := range chunk {
			iovBuf[i][0] = p
			msgBuf[i] = ipv4.Message{
				Buffers: iovBuf[i][:],
				Addr:    addr,
			}
		}
		sent := 0
		for sent < len(chunk) {
			var n int
			var err error
			if p4 != nil {
				n, err = p4.WriteBatch(msgBuf[sent:len(chunk)], 0)
			} else {
				n, err = p6.WriteBatch(msgBuf[sent:len(chunk)], 0)
			}
			if n > 0 {
				if txStats != nil {
					for k := 0; k < n && sent+k < len(chunk); k++ {
						txBytes += int64(len(chunk[sent+k]))
					}
				}
				sent += n
			}
			if err != nil || n == 0 {
				for i := sent; i < len(chunk); i++ {
					wn, werr := uc.WriteTo(chunk[i], addr)
					if werr != nil {
						return werr
					}
					if txStats != nil && wn > 0 {
						txBytes += int64(wn)
					}
				}
				break
			}
		}
	}
	return nil
}
