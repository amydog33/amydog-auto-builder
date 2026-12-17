package tls

import (
	"net"
	"time"
)

type recordFragmentConn struct {
	net.Conn
	fragmented bool
}

func findSNIMidOffset(b []byte, recLen int) int {
	end := 5 + recLen
	pos := 43 // 5(record) + 4(hs) + 2(ver) + 32(random)
	if pos >= end {
		return 0
	}
	pos += 1 + int(b[pos]) // SessionID
	if pos+2 > end {
		return 0
	}
	pos += 2 + (int(b[pos])<<8 | int(b[pos+1])) // CipherSuites
	if pos >= end {
		return 0
	}
	pos += 1 + int(b[pos]) // Compression
	if pos+2 > end {
		return 0
	}
	extEnd := pos + 2 + (int(b[pos])<<8 | int(b[pos+1]))
	if extEnd > end {
		extEnd = end
	}
	pos += 2
	for pos+4 <= extEnd {
		extType := int(b[pos])<<8 | int(b[pos+1])
		extLen := int(b[pos+2])<<8 | int(b[pos+3])
		if pos+4+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen > 5 {
			nameLen := int(b[pos+7])<<8 | int(b[pos+8])
			if nameLen > 1 && pos+9+nameLen <= extEnd {
				return pos + 4 + nameLen/2
			}
			return pos + 4 + (extLen-5)/2
		}
		pos += 4 + extLen
	}
	return 0
}

type noDelayer interface {
	SetNoDelay(bool) error
}

func (f *recordFragmentConn) Write(b []byte) (int, error) {
	if !f.fragmented && len(b) > 160 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01 {
		f.fragmented = true
		if nd, ok := f.Conn.(noDelayer); ok {
			_ = nd.SetNoDelay(true)
		}
		recLen := int(b[3])<<8 | int(b[4])
		if len(b) >= 5+recLen && recLen > 140 {
			cuts := []int{40, 110, recLen}
			if sniMid := findSNIMidOffset(b, recLen); sniMid > 40 && sniMid < recLen {
				cuts = []int{40, sniMid, recLen}
			}
			prev := 0
			for i, end := range cuts {
				chunkLen := end - prev
				rec := make([]byte, 5+chunkLen)
				rec[0], rec[1], rec[2] = b[0], b[1], b[2]
				rec[3], rec[4] = byte(chunkLen>>8), byte(chunkLen)
				copy(rec[5:], b[5+prev:5+end])
				if _, err := f.Conn.Write(rec); err != nil {
					return 0, err
				}
				if i < len(cuts)-1 {
					time.Sleep(2 * time.Millisecond)
				}
				prev = end
			}
			if len(b) > 5+recLen {
				if _, err := f.Conn.Write(b[5+recLen:]); err != nil {
					return 0, err
				}
			}
			return len(b), nil
		}
	}
	return f.Conn.Write(b)
}

func WrapRecordFragment(c net.Conn) net.Conn {
	if c == nil {
		return nil
	}
	return &recordFragmentConn{Conn: c}
}
