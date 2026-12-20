//go:build !linux

package wireguard

import "net"

// wgSendUDPBatch 在非 Linux 平台按批次顺序写入已合并预检的 UDP 载荷。
func wgSendUDPBatch(c net.PacketConn, bufs [][]byte, addr net.Addr) error {
	for _, p := range bufs {
		if _, err := c.WriteTo(p, addr); err != nil {
			return err
		}
	}
	return nil
}
