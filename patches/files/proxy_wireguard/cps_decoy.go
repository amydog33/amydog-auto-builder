package wireguard

import (
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	goerrors "errors"
	mrand "math/rand/v2"
	"strconv"
	"strings"
	"time"
)

const DefaultWARPHandshakeCPSTemplate = "<b 0xc10000000108><r 8><b 0x00><r 16><t><rc 12><rd 6>"
const maxCPSPacketLen = 1400

type cpsTokenKind int

const (
	cpsStaticBytes cpsTokenKind = iota
	cpsTimestamp32
	cpsRandBytes
	cpsRandChars
	cpsRandDigits
)

type cpsToken struct {
	kind  cpsTokenKind
	bytes []byte
	count int
}

type CPSTemplate struct {
	tokens []cpsToken
	estLen int
}

const (
	cpsAlphaNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	cpsDigits   = "0123456789"
)

func ParseCPSTemplate(tpl string) (*CPSTemplate, error) {
	s := strings.TrimSpace(tpl)
	if s == "" {
		return nil, goerrors.New("cps: empty template")
	}
	var tokens []cpsToken
	estLen := 0
	for len(s) > 0 {
		s = strings.TrimLeft(s, " \t\r\n")
		if len(s) == 0 {
			break
		}
		if s[0] != '<' {
			return nil, goerrors.New("cps: expected '<' tag start")
		}
		end := strings.IndexByte(s, '>')
		if end <= 1 {
			return nil, goerrors.New("cps: unclosed or empty tag")
		}
		body := strings.TrimSpace(s[1:end])
		s = s[end+1:]
		fields := strings.Fields(body)
		if len(fields) == 0 {
			return nil, goerrors.New("cps: blank tag")
		}
		switch fields[0] {
		case "b":
			if len(fields) != 2 {
				return nil, goerrors.New("cps: <b> requires hex argument")
			}
			h := strings.TrimPrefix(strings.TrimPrefix(fields[1], "0x"), "0X")
			if h == "" || len(h)%2 != 0 {
				return nil, goerrors.New("cps: invalid hex length")
			}
			raw, err := hex.DecodeString(h)
			if err != nil {
				return nil, err
			}
			estLen += len(raw)
			tokens = append(tokens, cpsToken{kind: cpsStaticBytes, bytes: raw})
		case "t":
			if len(fields) != 1 {
				return nil, goerrors.New("cps: <t> takes no argument")
			}
			estLen += 4
			tokens = append(tokens, cpsToken{kind: cpsTimestamp32})
		case "r", "rc", "rd":
			if len(fields) != 2 {
				return nil, goerrors.New("cps: random tag requires length")
			}
			n, err := strconv.Atoi(fields[1])
			if err != nil || n <= 0 || n > maxCPSPacketLen {
				return nil, goerrors.New("cps: invalid random tag count")
			}
			kind := cpsRandBytes
			if fields[0] == "rc" {
				kind = cpsRandChars
			} else if fields[0] == "rd" {
				kind = cpsRandDigits
			}
			estLen += n
			tokens = append(tokens, cpsToken{kind: kind, count: n})
		default:
			return nil, goerrors.New("cps: unknown tag " + fields[0])
		}
		if estLen > maxCPSPacketLen {
			return nil, goerrors.New("cps: rendered packet exceeds MTU cap")
		}
	}
	if len(tokens) == 0 {
		return nil, goerrors.New("cps: no tokens parsed")
	}
	return &CPSTemplate{tokens: tokens, estLen: estLen}, nil
}

func (t *CPSTemplate) BuildPacket() []byte {
	if t == nil || len(t.tokens) == 0 {
		return nil
	}
	out := make([]byte, 0, t.estLen)
	for _, tok := range t.tokens {
		switch tok.kind {
		case cpsStaticBytes:
			out = append(out, tok.bytes...)
		case cpsTimestamp32:
			var ts [4]byte
			binary.BigEndian.PutUint32(ts[:], uint32(time.Now().Unix()))
			out = append(out, ts[:]...)
		case cpsRandBytes:
			buf := make([]byte, tok.count)
			_, _ = crand.Read(buf)
			out = append(out, buf...)
		case cpsRandChars:
			for i := 0; i < tok.count; i++ {
				out = append(out, cpsAlphaNum[mrand.IntN(len(cpsAlphaNum))])
			}
		case cpsRandDigits:
			for i := 0; i < tok.count; i++ {
				out = append(out, cpsDigits[mrand.IntN(len(cpsDigits))])
			}
		}
	}
	if len(out)%16 == 0 {
		out = append(out, byte(mrand.IntN(256)))
	}
	return out
}

var defaultCPSTemplate = func() *CPSTemplate {
	tpl, err := ParseCPSTemplate(DefaultWARPHandshakeCPSTemplate)
	if err != nil {
		return nil
	}
	return tpl
}()

func BuildWGHandshakeCPSPacket() []byte {
	if defaultCPSTemplate == nil {
		return nil
	}
	return defaultCPSTemplate.BuildPacket()
}

// BuildQUICHandshakeCoverPacket 生成 RFC9000 结构合法的 QUIC v1 0-RTT 长包头诱饵 (非 16 字节对齐，含合法 varint Length)，
// 配合 Initial 首包形成 I1 -> I2 -> WG Type1 多包时序伪装，避免未收服务端回包即发 0xE1 Handshake 或错乱长度被有状态 DPI 丢弃。
func BuildQUICHandshakeCoverPacket() []byte {
	size := 78 + mrand.IntN(148)
	if size%16 == 0 {
		size += 1 + mrand.IntN(15)
	}
	dcidLen := 8
	if mrand.IntN(2) == 1 {
		dcidLen = 12
	}
	scidLen := 8
	pkt := make([]byte, size)
	_, _ = crand.Read(pkt)
	pkt[0] = 0xD1                                           // Long Header, Fixed=1, 0-RTT=01, 2-byte PN
	pkt[1], pkt[2], pkt[3], pkt[4] = 0x00, 0x00, 0x00, 0x01 // QUIC v1
	pkt[5] = byte(dcidLen)
	pos := 6 + dcidLen
	pkt[pos] = byte(scidLen)
	lenOffset := pos + 1 + scidLen
	if lenOffset+2 < size {
		rem := size - (lenOffset + 2)
		pkt[lenOffset] = 0x40 | byte((rem>>8)&0x3F)
		pkt[lenOffset+1] = byte(rem & 0xFF)
	}
	return pkt
}

// BuildQUICCompactAckPacket 生成紧凑非 16 对齐的 QUIC 1-RTT Short 头诱饵包 (43~117B)，
// 用于混入活跃 Type 4 流与 32B KeepAlive 旁路，打破纯 len%16==0 统计指纹且带宽开销极低。
func BuildQUICCompactAckPacket() []byte {
	size := 43 + mrand.IntN(75)
	if size%16 == 0 {
		size += 1 + mrand.IntN(15)
	}
	pkt := make([]byte, size)
	_, _ = crand.Read(pkt)
	pkt[0] = 0x40 | byte(mrand.IntN(64))
	return pkt
}
