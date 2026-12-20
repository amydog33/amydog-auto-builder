package wireguard

import "encoding/binary"

type wgACKFlowKey struct {
	srcIP   [16]byte
	dstIP   [16]byte
	srcPort uint16
	dstPort uint16
	isV6    bool
}

type wgACKTrack struct {
	key    wgACKFlowKey
	ackNum uint32
	win    uint16
}

// wgParsePureTCPACK 解析无载荷、无 SACK、严格仅置位 ACK(0x10) 的 IPv4/IPv6 TCP 包。
// 仅当包为纯累计确认时返回 ok=true，确保 DupACK、SACK、ECN 与所有控制/载荷包绝不被误丢。
func wgParsePureTCPACK(pkt []byte) (key wgACKFlowKey, ackNum uint32, win uint16, ok bool) {
	if len(pkt) < 40 {
		return key, 0, 0, false
	}
	var ipHL int
	var totalLen int
	switch pkt[0] >> 4 {
	case 4:
		ipHL = int(pkt[0]&0x0f) * 4
		if ipHL < 20 || len(pkt) < ipHL+20 || pkt[9] != 6 {
			return key, 0, 0, false
		}
		// 允许 DF(0x40)，跳过任何 IPv4 分片 (MF 或 Fragment Offset != 0)
		if (pkt[6]&0x3f) != 0 || pkt[7] != 0 {
			return key, 0, 0, false
		}
		totalLen = int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen < ipHL+20 || totalLen > len(pkt) {
			return key, 0, 0, false
		}
		copy(key.srcIP[:4], pkt[12:16])
		copy(key.dstIP[:4], pkt[16:20])
	case 6:
		ipHL = 40
		if len(pkt) < 60 || pkt[6] != 6 {
			return key, 0, 0, false
		}
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		totalLen = 40 + payloadLen
		if payloadLen < 20 || totalLen > len(pkt) {
			return key, 0, 0, false
		}
		key.isV6 = true
		copy(key.srcIP[:], pkt[8:24])
		copy(key.dstIP[:], pkt[24:40])
	default:
		return key, 0, 0, false
	}

	tcp := pkt[ipHL:totalLen]
	tcpHL := int(tcp[12]>>4) * 4
	if tcpHL < 20 || tcpHL != len(tcp) {
		return key, 0, 0, false
	}
	// 严格要求仅 ACK(0x10) 置位；SYN/FIN/RST/PSH/URG/ECE/CWR 全部保留
	if tcp[13] != 0x10 {
		return key, 0, 0, false
	}
	// 扫描 TCP 选项：只要携带 SACK(kind=5) 即原样保留，绝不破坏快速重传
	for opt := 20; opt < tcpHL; {
		kind := tcp[opt]
		if kind == 0 {
			break
		}
		if kind == 1 {
			opt++
			continue
		}
		if opt+1 >= tcpHL {
			return key, 0, 0, false
		}
		olen := int(tcp[opt+1])
		if olen < 2 || opt+olen > tcpHL {
			return key, 0, 0, false
		}
		if kind == 5 {
			return key, 0, 0, false
		}
		opt += olen
	}
	key.srcPort = binary.BigEndian.Uint16(tcp[0:2])
	key.dstPort = binary.BigEndian.Uint16(tcp[2:4])
	ackNum = binary.BigEndian.Uint32(tcp[8:12])
	win = binary.BigEndian.Uint16(tcp[14:16])
	return key, ackNum, win, true
}

// wgCompactRedundantTCPACKs 借鉴 CAKE(sch_cake) ack-filter 思路：
// 在同一批出站包内反向扫描，仅丢弃已被同流后续更大 ackNum 严格覆盖的纯 TCP ACK，
// 零堆分配、零乱序、100% 保留 DupACK / SACK / ECN / FIN / SYN / RST / UDP / QUIC。
func wgCompactRedundantTCPACKs(bufs [][]byte, sizes []int, offset, n int) int {
	const maxBatch = 64
	if n < 2 || n > maxBatch || n > len(bufs) || n > len(sizes) || offset < 0 {
		return n
	}
	var seen [maxBatch]wgACKTrack
	var drop [maxBatch]bool
	seenN := 0
	dropped := 0

	for i := n - 1; i >= 0; i-- {
		sz := sizes[i]
		if sz < 40 || offset+sz > len(bufs[i]) {
			continue
		}
		key, ackNum, win, ok := wgParsePureTCPACK(bufs[i][offset : offset+sz])
		if !ok {
			continue
		}
		matched := false
		for j := 0; j < seenN; j++ {
			if seen[j].key == key {
				matched = true
				// RFC 1982 回绕安全比较 + 窗口跃迁保护：
				// 仅当后包 ackNum 严格更大且不丢失零窗恢复/缩窗信号时丢弃；
				// ackNum 相等的包可能是 DupACK，必须原样保留。
				winSafe := !(win == 0 && seen[j].win != 0) && seen[j].win >= win
				if int32(seen[j].ackNum-ackNum) > 0 && winSafe {
					drop[i] = true
					dropped++
				} else if int32(ackNum-seen[j].ackNum) > 0 {
					seen[j].ackNum = ackNum
					seen[j].win = win
				}
				break
			}
		}
		if !matched && seenN < maxBatch {
			seen[seenN] = wgACKTrack{key: key, ackNum: ackNum, win: win}
			seenN++
		}
	}

	if dropped == 0 {
		return n
	}
	dst := 0
	for i := 0; i < n; i++ {
		if drop[i] {
			continue
		}
		if dst != i {
			sz := sizes[i]
			if sz < 0 || offset+sz > len(bufs[i]) || offset+sz > len(bufs[dst]) {
				return n
			}
			if sz > 0 && &bufs[dst][offset] == &bufs[i][offset] {
				return n
			}
		}
		dst++
	}
	dst = 0
	for i := 0; i < n; i++ {
		if drop[i] {
			continue
		}
		if dst != i {
			sz := sizes[i]
			copy(bufs[dst][offset:offset+sz], bufs[i][offset:offset+sz])
			sizes[dst] = sz
		}
		dst++
	}
	return dst
}
