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
	if !ok || uc == nil {
		for _, p := range bufs {
			if _, err := c.WriteTo(p, addr); err != nil {
				return err
			}
		}
		return nil
	}

	isV4Sock := false
	if laddr, ok := uc.LocalAddr().(*net.UDPAddr); ok && laddr != nil && laddr.IP.To4() != nil {
		isV4Sock = true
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
			if isV4Sock {
				n, err = ipv4.NewPacketConn(uc).WriteBatch(msgBuf[sent:len(chunk)], 0)
			} else {
				n, err = ipv6.NewPacketConn(uc).WriteBatch(msgBuf[sent:len(chunk)], 0)
			}
			if n > 0 {
				sent += n
			}
			if err != nil {
				for i := sent; i < len(chunk); i++ {
					if _, werr := uc.WriteTo(chunk[i], addr); werr != nil {
						return werr
					}
				}
				break
			}
			if n == 0 {
				for i := sent; i < len(chunk); i++ {
					if _, werr := uc.WriteTo(chunk[i], addr); werr != nil {
						return werr
					}
				}
				break
			}
		}
	}
	return nil
}
