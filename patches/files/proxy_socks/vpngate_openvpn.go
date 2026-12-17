package socks

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type parsedOVPNConfig struct {
	mode       string
	tcpPort    uint16
	udpPort    uint16
	cipherName string
	authName   string
	compLZO    bool
}

var (
	ovpnConfigCache sync.Map
	ovpnProtoCache  sync.Map
	ovpnPassCache   sync.Map

	ovpnBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 4096)
			return &b
		},
	}
	ovpnBatchPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65536)
			return &b
		},
	}
)

type ovpnSFCall[T any] struct {
	wg  sync.WaitGroup
	val T
	err error
}

type ovpnSingleflight[T any] struct {
	mu sync.Mutex
	m  map[string]*ovpnSFCall[T]
}

func (g *ovpnSingleflight[T]) Do(key string, fn func() (T, error)) (T, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*ovpnSFCall[T])
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := new(ovpnSFCall[T])
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	c.val, c.err = fn()
	c.wg.Done()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()
	return c.val, c.err
}

var (
	ovpnDialSF ovpnSingleflight[*sstpSession]
	ovpnDNSSF  ovpnSingleflight[[]byte]
)

func pickAnyLiveSession() *sstpSession {
	var found *sstpSession
	fastSessMap.Range(func(key, value any) bool {
		if s, ok := value.(*sstpSession); ok && isAlive(s) && s.s != nil {
			found = s
			return false
		}
		fastSessMap.Delete(key)
		return true
	})
	if found != nil {
		return found
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	for _, s := range sessPool {
		if isAlive(s) && s.s != nil {
			return s
		}
	}
	return nil
}

func buildDNSQueryA(domain string) ([]byte, uint16, error) {
	var txIDBuf [2]byte
	_, _ = rand.Read(txIDBuf[:])
	txID := binary.BigEndian.Uint16(txIDBuf[:])
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr[:])
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, fmt.Errorf("bad domain: %s", domain)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01})
	return buf.Bytes(), txID, nil
}

func parseDNSResponseIPv4(pkt []byte, expectedTxID uint16) ([]byte, uint32, error) {
	if len(pkt) < 12 || binary.BigEndian.Uint16(pkt[0:2]) != expectedTxID {
		return nil, 0, fmt.Errorf("bad dns header")
	}
	qdcount := int(binary.BigEndian.Uint16(pkt[4:6]))
	ancount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if ancount == 0 {
		return nil, 0, fmt.Errorf("no answer")
	}
	pos := 12
	skipName := func(p int) (int, bool) {
		for p < len(pkt) {
			l := int(pkt[p])
			if l == 0 {
				return p + 1, true
			}
			if (l & 0xc0) == 0xc0 {
				return p + 2, p+1 < len(pkt)
			}
			p += 1 + l
		}
		return 0, false
	}
	var ok bool
	for i := 0; i < qdcount; i++ {
		if pos, ok = skipName(pos); !ok || pos+4 > len(pkt) {
			return nil, 0, fmt.Errorf("bad qd")
		}
		pos += 4
	}
	for i := 0; i < ancount; i++ {
		if pos, ok = skipName(pos); !ok || pos+10 > len(pkt) {
			return nil, 0, fmt.Errorf("bad an")
		}
		rtype := binary.BigEndian.Uint16(pkt[pos : pos+2])
		rclass := binary.BigEndian.Uint16(pkt[pos+2 : pos+4])
		ttl := binary.BigEndian.Uint32(pkt[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(pkt[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > len(pkt) {
			return nil, 0, fmt.Errorf("bad rdata")
		}
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			ip := make([]byte, 4)
			copy(ip, pkt[pos:pos+4])
			return ip, ttl, nil
		}
		pos += rdlen
	}
	return nil, 0, fmt.Errorf("no ipv4")
}

func queryUDP53OnStack(ctx context.Context, s *stack.Stack, dnsIP [4]byte, query []byte, txID uint16) ([]byte, uint32, error) {
	conn, err := gonet.DialUDP(s, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dnsIP), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	dl := time.Now().Add(3500 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(query); err != nil {
		return nil, 0, err
	}
	var resp [512]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		return nil, 0, err
	}
	return parseDNSResponseIPv4(resp[:n], txID)
}

func queryTCP53OnStack(ctx context.Context, s *stack.Stack, dnsIP [4]byte, query []byte, txID uint16) ([]byte, uint32, error) {
	dCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	conn, err := gonet.DialContextTCP(dCtx, s, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dnsIP), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	tcpReq := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(tcpReq[0:2], uint16(len(query)))
	copy(tcpReq[2:], query)
	if _, err := conn.Write(tcpReq); err != nil {
		return nil, 0, err
	}
	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		return nil, 0, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if msgLen < 12 || msgLen > 4096 {
		return nil, 0, fmt.Errorf("bad tcp53 len")
	}
	resp := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, 0, err
	}
	return parseDNSResponseIPv4(resp, txID)
}

func queryPersistentOuterDoT(ctx context.Context, dialer internet.Dialer, sess *sstpSession, query []byte, txID uint16) ([]byte, uint32, error) {
	if dialer == nil || sess == nil {
		return nil, 0, fmt.Errorf("nil dialer or session")
	}
	tcpReq := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(tcpReq[0:2], uint16(len(query)))
	copy(tcpReq[2:], query)

	sess.dotMu.Lock()
	defer sess.dotMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}

	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if sess.dotConn == nil {
			rawConn, err := dialer.Dial(ctx, net.TCPDestination(net.ParseAddress("8.8.8.8"), 853))
			if err != nil {
				return nil, 0, err
			}
			trySetTCPNoDelay(rawConn)
			tc := tls.Client(rawConn, &tls.Config{
				ServerName:         "dns.google",
				InsecureSkipVerify: true,
				ClientSessionCache: tlsSessionCache,
			})
			if hErr := RunWithWatchdog(rawConn, 2500*time.Millisecond, func() error {
				return tc.Handshake()
			}); hErr != nil {
				_ = rawConn.Close()
				return nil, 0, hErr
			}
			sess.dotConn = tc
		}

		tc := sess.dotConn
		_ = tc.SetDeadline(time.Now().Add(1800 * time.Millisecond))
		_, wErr := tc.Write(tcpReq)
		if wErr != nil {
			_ = tc.Close()
			sess.dotConn = nil
			continue
		}
		var lenHdr [2]byte
		if _, rErr := io.ReadFull(tc, lenHdr[:]); rErr != nil {
			_ = tc.Close()
			sess.dotConn = nil
			continue
		}
		msgLen := int(binary.BigEndian.Uint16(lenHdr[:]))
		if msgLen < 12 || msgLen > 4096 {
			_ = tc.Close()
			sess.dotConn = nil
			continue
		}
		resp := make([]byte, msgLen)
		if _, rErr := io.ReadFull(tc, resp); rErr != nil {
			_ = tc.Close()
			sess.dotConn = nil
			continue
		}
		_ = tc.SetDeadline(time.Time{})
		return parseDNSResponseIPv4(resp, txID)
	}
	return nil, 0, fmt.Errorf("persistent dot failed")
}

func ovpnFastResolveIPv4(ctx context.Context, dialer internet.Dialer, sess *sstpSession, host string) ([]byte, error) {
	type sfRes struct {
		ip  []byte
		err error
	}
	done := make(chan sfRes, 1)
	go func() {
		ip, err := ovpnDNSSF.Do(host, func() ([]byte, error) {
		if cached, ok := dnsCache.Load(host); ok {
			if entry, ok := cached.(dnsEntry); ok && time.Now().Before(entry.expire) && len(entry.ip) == 4 {
				return entry.ip, nil
			}
		}
		activeSess := sess
		if !isAlive(activeSess) || activeSess.s == nil {
			activeSess = pickAnyLiveSession()
		}
		if activeSess == nil || activeSess.s == nil {
			return nil, fmt.Errorf("no active tunnel stack for dns: %s", host)
		}
		query, txID, err := buildDNSQueryA(host)
		if err != nil {
			return nil, err
		}
		type dnsRes struct {
			ip  []byte
			ttl uint32
			err error
		}

		dnsServers := [][4]byte{{1, 1, 1, 1}, {8, 8, 8, 8}}
		if activeSess.hasDHCPDNS.Load() {
			dnsServers = append([][4]byte{activeSess.dhcpDNS}, dnsServers...)
		}

		totalProbes := len(dnsServers) + 2
		resCh := make(chan dnsRes, totalProbes)
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
		defer probeCancel()

		for _, srv := range dnsServers {
			go func(ip [4]byte) {
				resIP, ttl, qErr := queryUDP53OnStack(probeCtx, activeSess.s, ip, query, txID)
				resCh <- dnsRes{ip: resIP, ttl: ttl, err: qErr}
			}(srv)
		}

		go func() {
			select {
			case <-time.After(900 * time.Millisecond):
			case <-probeCtx.Done():
				resCh <- dnsRes{err: probeCtx.Err()}
				return
			}
			resIP, ttl, qErr := queryPersistentOuterDoT(probeCtx, dialer, activeSess, query, txID)
			resCh <- dnsRes{ip: resIP, ttl: ttl, err: qErr}
		}()
		go func() {
			resIP, ttl, qErr := queryTCP53OnStack(probeCtx, activeSess.s, [4]byte{1, 1, 1, 1}, query, txID)
			resCh <- dnsRes{ip: resIP, ttl: ttl, err: qErr}
		}()

		var lastErr error
		for i := 0; i < totalProbes; i++ {
			select {
			case <-probeCtx.Done():
				return nil, fmt.Errorf("tunnel dns timeout for %s", host)
			case r := <-resCh:
				if r.err == nil && len(r.ip) == 4 {
					ttlDur := time.Duration(r.ttl) * time.Second
					if ttlDur < 10*time.Minute {
						ttlDur = 30 * time.Minute
					}
					dnsCache.Store(host, dnsEntry{ip: r.ip, expire: time.Now().Add(ttlDur)})
					return r.ip, nil
				}
				lastErr = r.err
			}
		}
		return nil, lastErr
	})
		done <- sfRes{ip: ip, err: err}
	}()
	select {
	case r := <-done:
		return r.ip, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func getOrDefaultOVPNConfig(baseKey string) *parsedOVPNConfig {
	if v, ok := ovpnConfigCache.Load(baseKey); ok {
		return v.(*parsedOVPNConfig)
	}
	return &parsedOVPNConfig{mode: "default", cipherName: "AES-128-CBC", authName: "SHA1"}
}

func cacheOVPNFromPassword(baseKey, password string) {
	pw := strings.TrimSpace(password)
	if pw == "" || pw == "vpn" {
		if prev, ok := ovpnPassCache.Load(baseKey); ok && prev.(string) != pw {
			ovpnConfigCache.Delete(baseKey)
			ovpnProtoCache.Delete(baseKey)
			ovpnPassCache.Store(baseKey, pw)
		}
		return
	}
	if prev, ok := ovpnPassCache.Load(baseKey); ok && prev.(string) == pw {
		if _, exists := ovpnConfigCache.Load(baseKey); exists {
			return
		}
	}
	ovpnPassCache.Store(baseKey, pw)
	ovpnConfigCache.Delete(baseKey)
	ovpnProtoCache.Delete(baseKey)
	if strings.HasPrefix(pw, "tcp:") {
		if p, err := strconv.Atoi(strings.TrimPrefix(pw, "tcp:")); err == nil && p > 0 && p <= 65535 {
			ovpnConfigCache.Store(baseKey, &parsedOVPNConfig{mode: "tcp", tcpPort: uint16(p), cipherName: "AES-128-CBC", authName: "SHA1"})
		}
		return
	}
	if strings.HasPrefix(pw, "udp:") {
		if p, err := strconv.Atoi(strings.TrimPrefix(pw, "udp:")); err == nil && p > 0 && p <= 65535 {
			ovpnConfigCache.Store(baseKey, &parsedOVPNConfig{mode: "udp", udpPort: uint16(p), cipherName: "AES-128-CBC", authName: "SHA1"})
		}
		return
	}
	if strings.HasPrefix(pw, "both:") {
		parts := strings.Split(strings.TrimPrefix(pw, "both:"), ":")
		if len(parts) == 2 {
			tp, e1 := strconv.Atoi(parts[0])
			up, e2 := strconv.Atoi(parts[1])
			if e1 == nil && e2 == nil && tp > 0 && tp <= 65535 && up > 0 && up <= 65535 {
				ovpnConfigCache.Store(baseKey, &parsedOVPNConfig{mode: "both", tcpPort: uint16(tp), udpPort: uint16(up), cipherName: "AES-128-CBC", authName: "SHA1"})
			}
		}
		return
	}
	if strings.HasPrefix(pw, "ovpn:") {
		encoded := strings.TrimPrefix(pw, "ovpn:")
		var raw []byte
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
			if b, err := enc.DecodeString(encoded); err == nil {
				raw = b
				break
			}
		}
		if len(raw) > 2 && raw[0] == 0x78 {
			if zr, zErr := zlib.NewReader(bytes.NewReader(raw)); zErr == nil {
				if unz, rErr := io.ReadAll(zr); rErr == nil {
					raw = unz
				}
				_ = zr.Close()
			}
		}
		if len(raw) > 0 {
			if cfg := parseOVPNText(string(raw)); cfg != nil {
				ovpnConfigCache.Store(baseKey, cfg)
			}
		}
	}
}

func parseOVPNText(text string) *parsedOVPNConfig {
	cfg := &parsedOVPNConfig{mode: "default", cipherName: "AES-128-CBC", authName: "SHA1"}
	hasTCP, hasUDP := false, false
	var remotePort uint16
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "proto":
			p := strings.ToLower(f[1])
			hasTCP = hasTCP || strings.HasPrefix(p, "tcp")
			hasUDP = hasUDP || strings.HasPrefix(p, "udp")
		case "remote":
			if len(f) >= 3 {
				if p, err := strconv.Atoi(f[2]); err == nil && p > 0 && p <= 65535 {
					remotePort = uint16(p)
				}
			}
		case "cipher", "data-ciphers":
			if strings.Contains(f[1], "256") {
				cfg.cipherName = "AES-256-CBC"
			}
		case "auth":
			if strings.EqualFold(f[1], "SHA256") {
				cfg.authName = "SHA256"
			}
		}
	}
	if hasUDP && !hasTCP && remotePort > 0 {
		cfg.mode, cfg.udpPort = "udp", remotePort
	} else if remotePort > 0 {
		cfg.tcpPort = remotePort
	}
	return cfg
}

type ovpnPacketIO interface {
	ReadPacket() ([]byte, error)
	WritePacket(pkt []byte) error
	WriteRawStream(raw []byte) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

type tcpPacketIO struct {
	raw     net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
}

func (t *tcpPacketIO) ReadPacket() ([]byte, error) {
	var lenHdr [2]byte
	if _, err := io.ReadFull(t.br, lenHdr[:]); err != nil {
		return nil, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if pktLen <= 0 || pktLen > 16384 {
		return nil, fmt.Errorf("bad tcp pkt len: %d", pktLen)
	}
	pkt := make([]byte, pktLen)
	if _, err := io.ReadFull(t.br, pkt); err != nil {
		return nil, err
	}
	return pkt, nil
}

func (t *tcpPacketIO) WritePacket(pkt []byte) error {
	totalLen := 2 + len(pkt)
	if totalLen <= 4096 {
		bufPtr := ovpnBufPool.Get().(*[]byte)
		defer ovpnBufPool.Put(bufPtr)
		out := (*bufPtr)[:totalLen]
		binary.BigEndian.PutUint16(out[0:2], uint16(len(pkt)))
		copy(out[2:], pkt)
		t.writeMu.Lock()
		defer t.writeMu.Unlock()
		_, err := t.raw.Write(out)
		return err
	}
	out := make([]byte, totalLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(pkt)))
	copy(out[2:], pkt)
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_, err := t.raw.Write(out)
	return err
}

func (t *tcpPacketIO) WriteRawStream(raw []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_, err := t.raw.Write(raw)
	return err
}

func (t *tcpPacketIO) Close() error                        { return t.raw.Close() }
func (t *tcpPacketIO) LocalAddr() net.Addr                 { return t.raw.LocalAddr() }
func (t *tcpPacketIO) RemoteAddr() net.Addr                { return t.raw.RemoteAddr() }
func (t *tcpPacketIO) SetDeadline(tm time.Time) error      { return t.raw.SetDeadline(tm) }
func (t *tcpPacketIO) SetReadDeadline(tm time.Time) error  { return t.raw.SetReadDeadline(tm) }
func (t *tcpPacketIO) SetWriteDeadline(tm time.Time) error { return t.raw.SetWriteDeadline(tm) }

type udpPacketIO struct {
	raw     net.Conn
	writeMu sync.Mutex
}

func (u *udpPacketIO) ReadPacket() ([]byte, error) {
	bufPtr := ovpnBufPool.Get().(*[]byte)
	defer ovpnBufPool.Put(bufPtr)
	n, err := u.raw.Read(*bufPtr)
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, fmt.Errorf("empty udp packet")
	}
	pkt := make([]byte, n)
	copy(pkt, (*bufPtr)[:n])
	return pkt, nil
}

func (u *udpPacketIO) WritePacket(pkt []byte) error {
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	_, err := u.raw.Write(pkt)
	return err
}

func (u *udpPacketIO) WriteRawStream(raw []byte) error     { return u.WritePacket(raw) }
func (u *udpPacketIO) Close() error                        { return u.raw.Close() }
func (u *udpPacketIO) LocalAddr() net.Addr                 { return u.raw.LocalAddr() }
func (u *udpPacketIO) RemoteAddr() net.Addr                { return u.raw.RemoteAddr() }
func (u *udpPacketIO) SetDeadline(tm time.Time) error      { return u.raw.SetDeadline(tm) }
func (u *udpPacketIO) SetReadDeadline(tm time.Time) error  { return u.raw.SetReadDeadline(tm) }
func (u *udpPacketIO) SetWriteDeadline(tm time.Time) error { return u.raw.SetWriteDeadline(tm) }

type unackedCtrlPkt struct {
	pkt      []byte
	lastSent time.Time
}

type ovpnControlConn struct {
	pktIO         ovpnPacketIO
	isUDP         bool
	localSID      [8]byte
	remoteSID     [8]byte
	hasRemote     atomic.Bool
	handshakeDone atomic.Bool
	lastRxNano    atomic.Int64

	mu         sync.Mutex
	outPktID   uint32
	unacked    map[uint32]*unackedCtrlPkt
	nextRecvID uint32
	outOfOrder map[uint32][]byte
	readBuf    []byte
	closed     bool
	closeErr   error

	notifyCh     chan struct{}
	closedCh     chan struct{}
	closedOnce   sync.Once
	resetAckCh   chan struct{}
	resetAckOnce sync.Once
	stopARQ      chan struct{}
	stopARQOnce  sync.Once

	cbMu         sync.RWMutex
	onDataPacket func([]byte)
	onConnClosed func()
	closedNotified bool
}

func newOVPNControlConn(pktIO ovpnPacketIO, isUDP bool) *ovpnControlConn {
	c := &ovpnControlConn{
		pktIO:      pktIO,
		isUDP:      isUDP,
		unacked:    make(map[uint32]*unackedCtrlPkt),
		outOfOrder: make(map[uint32][]byte),
		notifyCh:   make(chan struct{}, 1),
		closedCh:   make(chan struct{}),
		resetAckCh: make(chan struct{}),
		stopARQ:    make(chan struct{}),
	}
	c.lastRxNano.Store(time.Now().UnixNano())
	_, _ = rand.Read(c.localSID[:])
	go c.readerLoop()
	if isUDP {
		go c.arqRetransmitLoop()
	}
	return c
}

func (c *ovpnControlConn) stopRetransmit() {
	c.stopARQOnce.Do(func() { close(c.stopARQ) })
}

func (c *ovpnControlConn) fail(err error) {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.closeErr = err
	}
	c.mu.Unlock()
	c.stopRetransmit()
	c.closedOnce.Do(func() { close(c.closedCh) })
	select {
	case c.notifyCh <- struct{}{}:
	default:
	}
	c.notifyConnClosed()
}

// [OVPN-CLOSE-NOTIFY-V5.9.10] 失败和晚绑定都检查通知；回调在锁外执行，允许重入 fail。
func (c *ovpnControlConn) notifyConnClosed() {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if !closed {
		return
	}
	c.cbMu.Lock()
	var closedCb func()
	if c.onConnClosed != nil && !c.closedNotified {
		c.closedNotified = true
		closedCb = c.onConnClosed
	}
	c.cbMu.Unlock()
	if closedCb != nil {
		closedCb()
	}
}

func (c *ovpnControlConn) readerLoop() {
	for {
		pkt, err := c.pktIO.ReadPacket()
		if err != nil {
			c.fail(err)
			return
		}
		c.lastRxNano.Store(time.Now().UnixNano())
		if len(pkt) < 1 {
			continue
		}
		opcode := pkt[0] >> 3
		if opcode == 6 || opcode == 9 {
			c.cbMu.RLock()
			dataCb := c.onDataPacket
			c.cbMu.RUnlock()
			if dataCb != nil {
				dataCb(pkt)
			}
			continue
		}
		if opcode == 4 || opcode == 5 || opcode == 8 {
			c.handleControlFrame(opcode, pkt)
		}
	}
}

func (c *ovpnControlConn) arqRetransmitLoop() {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopARQ:
			return
		case <-ticker.C:
			var toResend [][]byte
			now := time.Now()
			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				return
			}
			for id := uint32(0); id <= c.outPktID; id++ {
				if item, ok := c.unacked[id]; ok && now.Sub(item.lastSent) >= 650*time.Millisecond {
					item.lastSent = now
					toResend = append(toResend, item.pkt)
				}
			}
			c.mu.Unlock()
			for _, p := range toResend {
				_ = c.pktIO.WritePacket(p)
			}
		}
	}
}

func (c *ovpnControlConn) sendAck(remotePktID uint32) {
	if !c.hasRemote.Load() {
		return
	}
	pkt := make([]byte, 22)
	pkt[0] = (5 << 3)
	copy(pkt[1:9], c.localSID[:])
	pkt[9] = 1
	binary.BigEndian.PutUint32(pkt[10:14], remotePktID)
	copy(pkt[14:22], c.remoteSID[:])
	_ = c.pktIO.WritePacket(pkt)
}

func (c *ovpnControlConn) handleControlFrame(opcode byte, pkt []byte) {
	if len(pkt) < 10 {
		return
	}
	ackLen := int(pkt[9])
	pos := 10 + 4*ackLen
	if len(pkt) < pos {
		return
	}
	c.mu.Lock()
	if !c.hasRemote.Load() {
		copy(c.remoteSID[:], pkt[1:9])
		c.hasRemote.Store(true)
	}
	for i := 0; i < ackLen; i++ {
		delete(c.unacked, binary.BigEndian.Uint32(pkt[10+4*i:14+4*i]))
	}
	c.mu.Unlock()

	if ackLen > 0 {
		pos += 8
	}
	if opcode == 5 || pos+4 > len(pkt) {
		return
	}
	remotePktID := binary.BigEndian.Uint32(pkt[pos : pos+4])
	pos += 4
	c.sendAck(remotePktID)

	c.mu.Lock()
	if remotePktID < c.nextRecvID {
		c.mu.Unlock()
		return
	}
	if opcode == 8 {
		if remotePktID == c.nextRecvID {
			c.nextRecvID++
		}
		c.mu.Unlock()
		c.resetAckOnce.Do(func() { close(c.resetAckCh) })
		return
	}
	if pos < len(pkt) {
		if remotePktID == c.nextRecvID || len(c.outOfOrder) < 128 {
			payload := make([]byte, len(pkt)-pos)
			copy(payload, pkt[pos:])
			c.outOfOrder[remotePktID] = payload
		}
	} else if remotePktID == c.nextRecvID {
		c.nextRecvID++
	}
	appended := false
	for {
		chunk, ok := c.outOfOrder[c.nextRecvID]
		if !ok {
			break
		}
		c.readBuf = append(c.readBuf, chunk...)
		delete(c.outOfOrder, c.nextRecvID)
		c.nextRecvID++
		appended = true
	}
	c.mu.Unlock()
	if appended {
		select {
		case c.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (c *ovpnControlConn) sendHardReset(ctx context.Context) error {
	pkt := make([]byte, 14)
	pkt[0] = (7 << 3)
	copy(pkt[1:9], c.localSID[:])
	c.mu.Lock()
	c.outPktID = 0
	if c.isUDP {
		c.unacked[0] = &unackedCtrlPkt{pkt: pkt, lastSent: time.Now()}
	}
	c.mu.Unlock()
	if err := c.pktIO.WritePacket(pkt); err != nil {
		return err
	}
	select {
	case <-c.resetAckCh:
		return nil
	case <-c.closedCh:
		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()
		if err != nil {
			return err
		}
		return fmt.Errorf("closed before reset ack")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *ovpnControlConn) Write(b []byte) (int, error) {
	total := len(b)
	for len(b) > 0 {
		chunk := len(b)
		if chunk > 800 {
			chunk = 800
		}
		c.mu.Lock()
		if c.closed {
			err := c.closeErr
			c.mu.Unlock()
			return 0, err
		}
		c.outPktID++
		pktID := c.outPktID
		pkt := make([]byte, 14+chunk)
		pkt[0] = (4 << 3)
		copy(pkt[1:9], c.localSID[:])
		binary.BigEndian.PutUint32(pkt[10:14], pktID)
		copy(pkt[14:], b[:chunk])
		if c.isUDP {
			c.unacked[pktID] = &unackedCtrlPkt{pkt: pkt, lastSent: time.Now()}
		}
		c.mu.Unlock()
		if err := c.pktIO.WritePacket(pkt); err != nil {
			return 0, err
		}
		b = b[chunk:]
	}
	return total, nil
}

func (c *ovpnControlConn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.readBuf) > 0 {
			n := copy(b, c.readBuf)
			c.readBuf = c.readBuf[n:]
			c.mu.Unlock()
			return n, nil
		}
		if c.closed {
			err := c.closeErr
			c.mu.Unlock()
			if err == nil {
				err = io.EOF
			}
			return 0, err
		}
		c.mu.Unlock()
		select {
		case <-c.notifyCh:
		case <-c.closedCh:
		}
	}
}

func (c *ovpnControlConn) Close() error {
	c.fail(io.ErrClosedPipe)
	return c.pktIO.Close()
}
func (c *ovpnControlConn) LocalAddr() net.Addr                 { return c.pktIO.LocalAddr() }
func (c *ovpnControlConn) RemoteAddr() net.Addr                { return c.pktIO.RemoteAddr() }
func (c *ovpnControlConn) SetDeadline(t time.Time) error       { return c.pktIO.SetDeadline(t) }
func (c *ovpnControlConn) SetReadDeadline(t time.Time) error   { return c.pktIO.SetReadDeadline(t) }
func (c *ovpnControlConn) SetWriteDeadline(t time.Time) error  { return c.pktIO.SetWriteDeadline(t) }

func openvpnPRF(secret, label, seed []byte, outLen int) []byte {
	fullSeed := append(append([]byte{}, label...), seed...)
	half := (len(secret) + 1) / 2
	s1, s2 := secret[:half], secret[len(secret)/2:]
	pHash := func(newHash func() hash.Hash, key []byte) []byte {
		var out []byte
		macA := hmac.New(newHash, key)
		macA.Write(fullSeed)
		a := macA.Sum(nil)
		for len(out) < outLen {
			mac := hmac.New(newHash, key)
			mac.Write(a)
			mac.Write(fullSeed)
			out = append(out, mac.Sum(nil)...)
			nextA := hmac.New(newHash, key)
			nextA.Write(a)
			a = nextA.Sum(nil)
		}
		return out[:outLen]
	}
	b1, b2 := pHash(md5.New, s1), pHash(sha1.New, s2)
	res := make([]byte, outLen)
	for i := 0; i < outLen; i++ {
		res[i] = b1[i] ^ b2[i]
	}
	return res
}

func clampIPv4TCPMSSInPlace(ipPkt []byte, maxMSS uint16) {
	if len(ipPkt) < 40 || (ipPkt[0]>>4) != 4 || ipPkt[9] != 6 {
		return
	}
	totLen := int(binary.BigEndian.Uint16(ipPkt[2:4]))
	if totLen < 40 || totLen > len(ipPkt) {
		return
	}
	ipPkt = ipPkt[:totLen]
	ihl := int(ipPkt[0]&0x0f) * 4
	if ihl < 20 || totLen < ihl+20 || (ipPkt[ihl+13]&0x02) == 0 {
		return
	}
	doff := int(ipPkt[ihl+12]>>4) * 4
	if doff <= 20 || totLen < ihl+doff {
		return
	}
	modified := false
	for i := ihl + 20; i < ihl+doff; {
		kind := ipPkt[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= ihl+doff {
			break
		}
		optLen := int(ipPkt[i+1])
		if optLen < 2 || i+optLen > ihl+doff {
			break
		}
		if kind == 2 && optLen == 4 {
			if binary.BigEndian.Uint16(ipPkt[i+2:i+4]) > maxMSS {
				binary.BigEndian.PutUint16(ipPkt[i+2:i+4], maxMSS)
				modified = true
			}
			break
		}
		i += optLen
	}
	if !modified {
		return
	}
	ipPkt[ihl+16], ipPkt[ihl+17] = 0, 0
	tcpLen := totLen - ihl
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ipPkt[i : i+2]))
	}
	sum += 6 + uint32(tcpLen)
	for i := ihl; i+1 < totLen; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ipPkt[i : i+2]))
	}
	if tcpLen%2 == 1 {
		sum += uint32(ipPkt[totLen-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(ipPkt[ihl+16:ihl+18], ^uint16(sum))
}

func dialOpenVPNSession(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, cfg *parsedOVPNConfig, useUDP bool, handshakeTimeout time.Duration) (*sstpSession, error) {
	if existing := tryReuseExistingSession(baseKey, slotKey); existing != nil {
		return existing, nil
	}
	protoTag := "tcp"
	if useUDP {
		protoTag = "udp"
	}
	return ovpnDialSF.Do(slotKey+"|"+protoTag, func() (*sstpSession, error) {
		if existing := tryReuseExistingSession(baseKey, slotKey); existing != nil {
			return existing, nil
		}
		return dialOpenVPNSessionCore(serverDest, dialer, baseKey, slotKey, cfg, useUDP, handshakeTimeout)
	})
}

func dialOpenVPNSessionCore(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, cfg *parsedOVPNConfig, useUDP bool, handshakeTimeout time.Duration) (*sstpSession, error) {
	if err := acquireProbeSlot(context.Background()); err != nil {
		return nil, err
	}
	defer releaseProbeSlot()

	bgCtx := context.Background()
	connCtx, connCancel := context.WithCancel(bgCtx)
	var handshakeSucceeded atomic.Bool
	defer func() {
		if !handshakeSucceeded.Load() {
			connCancel()
		}
	}()

	handshakeCtx, handshakeCancel := context.WithTimeout(bgCtx, handshakeTimeout)
	defer handshakeCancel()

	var targetDest net.Destination
	if useUDP {
		uPort := serverDest.Port
		if cfg.udpPort > 0 {
			uPort = net.Port(cfg.udpPort)
		}
		targetDest = net.UDPDestination(serverDest.Address, uPort)
	} else {
		tPort := serverDest.Port
		if cfg.tcpPort > 0 {
			tPort = net.Port(cfg.tcpPort)
		}
		targetDest = net.TCPDestination(serverDest.Address, tPort)
	}

	var ctrlMu sync.Mutex
	var ctrl *ovpnControlConn
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-handshakeCtx.Done():
			if !handshakeSucceeded.Load() {
				connCancel()
				ctrlMu.Lock()
				c := ctrl
				ctrlMu.Unlock()
				if c != nil {
					_ = c.Close()
				}
			}
		case <-stopWatch:
		}
	}()

	rawConn, err := dialer.Dial(connCtx, targetDest)
	if err != nil {
		return nil, err
	}
	if !useUDP {
		trySetTCPNoDelay(rawConn)
	}

	var pktIO ovpnPacketIO
	if useUDP {
		pktIO = &udpPacketIO{raw: rawConn}
	} else {
		pktIO = &tcpPacketIO{raw: rawConn, br: bufio.NewReaderSize(rawConn, 262144)}
	}

	cInstance := newOVPNControlConn(pktIO, useUDP)
	ctrlMu.Lock()
	ctrl = cInstance
	ctrlMu.Unlock()

	if err := ctrl.sendHardReset(handshakeCtx); err != nil {
		ctrl.Close()
		return nil, err
	}

	tlsConn := tls.Client(ctrl, &tls.Config{
		InsecureSkipVerify: true,
		ClientSessionCache: tlsSessionCache,
		MinVersion:         tls.VersionTLS10,
	})
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		ctrl.Close()
		return nil, err
	}

	var preMaster [48]byte
	var cRand1, cRand2 [32]byte
	_, _ = rand.Read(preMaster[:])
	_, _ = rand.Read(cRand1[:])
	_, _ = rand.Read(cRand2[:])

	writeStr := func(buf *bytes.Buffer, s string) {
		b := append([]byte(s), 0)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(b)))
		buf.Write(l[:])
		buf.Write(b)
	}

	cipherName, authName := cfg.cipherName, cfg.authName
	keyBits, hmacBytes := 128, 20
	if cipherName == "AES-256-CBC" {
		keyBits = 256
	}
	if authName == "SHA256" {
		hmacBytes = 32
	}
	protoOpt := "TCPv4_CLIENT"
	if useUDP {
		protoOpt = "UDPv4"
	}
	linkMTU := 1500 + 1 + hmacBytes + 16 + 4 + 1

	var kmBuf bytes.Buffer
	kmBuf.Write([]byte{0, 0, 0, 0, 2})
	kmBuf.Write(preMaster[:])
	kmBuf.Write(cRand1[:])
	kmBuf.Write(cRand2[:])
	optStr := fmt.Sprintf("V4,dev-type tun,link-mtu %d,tun-mtu 1500,proto %s,cipher %s,auth %s,keysize %d,key-method 2,tls-client", linkMTU, protoOpt, cipherName, authName, keyBits)
	writeStr(&kmBuf, optStr)
	writeStr(&kmBuf, "vpn")
	writeStr(&kmBuf, "vpn")
	writeStr(&kmBuf, "IV_VER=2.4.12\nIV_PLAT=win\nIV_NCP=2\nIV_CIPHERS=AES-128-GCM:AES-256-GCM:AES-128-CBC:AES-256-CBC\n")

	if _, err := tlsConn.Write(kmBuf.Bytes()); err != nil {
		ctrl.Close()
		return nil, err
	}

	var srvKMHdr [69]byte
	if _, err := io.ReadFull(tlsConn, srvKMHdr[:]); err != nil {
		ctrl.Close()
		return nil, err
	}
	sRand1, sRand2 := srvKMHdr[5:37], srvKMHdr[37:69]

	var optLenHdr [2]byte
	if _, err := io.ReadFull(tlsConn, optLenHdr[:]); err != nil {
		ctrl.Close()
		return nil, err
	}
	srvOptLen := int(binary.BigEndian.Uint16(optLenHdr[:]))
	var srvOptStr string
	if srvOptLen > 0 {
		if srvOptLen > 8192 {
			ctrl.Close()
			return nil, fmt.Errorf("opt len overflow")
		}
		optBytes := make([]byte, srvOptLen)
		if _, err := io.ReadFull(tlsConn, optBytes); err != nil {
			ctrl.Close()
			return nil, err
		}
		srvOptStr = strings.TrimRight(string(optBytes), "\x00")
	}

	for _, c := range []string{"AES-256-GCM", "AES-128-GCM", "AES-256-CBC", "AES-128-CBC"} {
		if strings.Contains(srvOptStr, c) {
			cipherName = c
			break
		}
	}
	if strings.Contains(srvOptStr, "SHA256") {
		authName = "SHA256"
	} else if strings.Contains(srvOptStr, "SHA1") {
		authName = "SHA1"
	}
	hasCompLZO := (strings.Contains(srvOptStr, "comp-lzo") && !strings.Contains(srvOptStr, "comp-lzo no")) ||
		(strings.Contains(srvOptStr, "compress") && !strings.Contains(srvOptStr, "compress stub-v2") && !strings.Contains(srvOptStr, "compress migrate"))

	var tlsWriteMu sync.Mutex
	sendPushReq := func() error {
		tlsWriteMu.Lock()
		defer tlsWriteMu.Unlock()
		_, wErr := tlsConn.Write([]byte("PUSH_REQUEST\x00"))
		return wErr
	}
	if err := sendPushReq(); err != nil {
		ctrl.Close()
		return nil, err
	}

	stopPushCh := make(chan struct{})
	var stopPushOnce sync.Once
	stopPush := func() { stopPushOnce.Do(func() { close(stopPushCh) }) }
	defer stopPush()

	go func() {
		ticker := time.NewTicker(1200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopPushCh:
				return
			case <-handshakeCtx.Done():
				return
			case <-ticker.C:
				_ = sendPushReq()
			}
		}
	}()

	var assignedIP []byte
	var pushDNS [4]byte
	var hasPushDNS bool
	var usePDataV2 bool
	var peerID uint32
	var pushAcc strings.Builder
	pushBuf := make([]byte, 2048)
	for attempts := 0; attempts < 30; attempts++ {
		n, err := tlsConn.Read(pushBuf)
		if err != nil {
			stopPush()
			ctrl.Close()
			return nil, err
		}
		pushAcc.Write(pushBuf[:n])
		reply := pushAcc.String()
		if strings.Contains(reply, "AUTH_FAILED") {
			stopPush()
			ctrl.Close()
			return nil, fmt.Errorf("AUTH_FAILED")
		}
		if idx := strings.Index(reply, "PUSH_REPLY"); idx != -1 {
			sub := reply[idx:]
			if strings.IndexByte(sub, 0) != -1 {
				cleanReply := strings.SplitN(sub, "\x00", 2)[0]
				for _, token := range strings.Split(cleanReply, ",") {
					parts := strings.Fields(strings.TrimSpace(token))
					if len(parts) == 0 {
						continue
					}
					switch parts[0] {
					case "ifconfig":
						if len(parts) >= 2 {
							if addr := net.ParseAddress(parts[1]); addr.Family().IsIP() {
								if ip := addr.IP().To4(); len(ip) == 4 {
									assignedIP = ip
								}
							}
						}
					case "dhcp-option":
						if len(parts) >= 3 && strings.EqualFold(parts[1], "DNS") && !hasPushDNS {
							if addr := net.ParseAddress(parts[2]); addr.Family().IsIP() {
								if ip := addr.IP().To4(); len(ip) == 4 {
									copy(pushDNS[:], ip)
									hasPushDNS = true
								}
							}
						}
					case "cipher":
						if len(parts) >= 2 {
							c := strings.ToUpper(parts[1])
							if c == "AES-128-GCM" || c == "AES-256-GCM" || c == "AES-128-CBC" || c == "AES-256-CBC" {
								cipherName = c
							}
						}
					case "peer-id":
						if len(parts) >= 2 {
							if pid, pErr := strconv.Atoi(parts[1]); pErr == nil && pid >= 0 {
								usePDataV2 = true
								peerID = uint32(pid) & 0x00FFFFFF
							}
						}
					case "comp-lzo", "compress":
						if len(parts) >= 2 && (parts[1] == "no" || parts[1] == "stub-v2") {
							hasCompLZO = false
						} else {
							hasCompLZO = true
						}
					}
				}
				if len(assignedIP) == 4 {
					break
				}
			}
		}
	}
	stopPush()

	if len(assignedIP) != 4 {
		ctrl.Close()
		return nil, fmt.Errorf("no ip assigned")
	}

	ctrl.stopRetransmit()
	ctrl.lastRxNano.Store(time.Now().UnixNano())
	ctrl.handshakeDone.Store(true)

	seed1 := append(append([]byte{}, cRand1[:]...), sRand1...)
	masterSecret := openvpnPRF(preMaster[:], []byte("OpenVPN master secret"), seed1, 48)
	var seed2 []byte
	seed2 = append(seed2, cRand2[:]...)
	seed2 = append(seed2, sRand2...)
	seed2 = append(seed2, ctrl.localSID[:]...)
	seed2 = append(seed2, ctrl.remoteSID[:]...)
	keyBlock := openvpnPRF(masterSecret, []byte("OpenVPN key expansion"), seed2, 256)

	isAEAD := strings.HasSuffix(cipherName, "-GCM")
	keyLen := 16
	if strings.Contains(cipherName, "256") {
		keyLen = 32
	}
	sendCipherBlk, err := aes.NewCipher(keyBlock[0:keyLen])
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	recvCipherBlk, err := aes.NewCipher(keyBlock[128 : 128+keyLen])
	if err != nil {
		ctrl.Close()
		return nil, err
	}

	var sendAEAD, recvAEAD cipher.AEAD
	var sendImplicitIV, recvImplicitIV [8]byte
	if isAEAD {
		if sendAEAD, err = cipher.NewGCM(sendCipherBlk); err != nil {
			ctrl.Close()
			return nil, err
		}
		if recvAEAD, err = cipher.NewGCM(recvCipherBlk); err != nil {
			ctrl.Close()
			return nil, err
		}
		copy(sendImplicitIV[:], keyBlock[64:72])
		copy(recvImplicitIV[:], keyBlock[192:200])
	}

	newAuthHash := sha1.New
	hmacSize := 20
	if authName == "SHA256" {
		newAuthHash = sha256.New
		hmacSize = 32
	}
	hmacSendKey := append([]byte{}, keyBlock[64:64+hmacSize]...)
	hmacRecvKey := append([]byte{}, keyBlock[192:192+hmacSize]...)

	hmacSendPool := sync.Pool{New: func() any { return hmac.New(newAuthHash, hmacSendKey) }}
	hmacRecvPool := sync.Pool{New: func() any { return hmac.New(newAuthHash, hmacRecvKey) }}

	mtu, mss := uint32(1360), uint16(1320)
	if useUDP {
		mtu, mss = 1180, 1140
	}
	s, ep, err := newGVisorStack(mtu)
	if err != nil {
		ctrl.Close()
		return nil, err
	}

	sess := &sstpSession{s: s, rawConn: rawConn, dead: make(chan struct{})}
	if hasPushDNS {
		sess.dhcpDNS = pushDNS
		sess.hasDHCPDNS.Store(true)
	}

	var lastActiveNano atomic.Int64
	lastActiveNano.Store(time.Now().UnixNano())

	// [OVPN-DEADONCE-V5.9.9] 标记死亡与释放资源解耦：避免 ctrl.Close()->fail()->onConnClosed()->markDead() 重入同一个 deadOnce.Do 死锁
	var deadOnce sync.Once
	sess.markDead = func() {
		first := false
		deadOnce.Do(func() {
			close(sess.dead)
			first = true
		})
		if !first {
			return
		}
		unbindSlotSession(baseKey, slotKey, sess)
		sess.closeDoT()
		connCancel()
		ctrl.Close()
		s.Close()
	}

	injectIPv4ZeroCopy := func(ipPkt []byte) {
		if ipPkt[0] == 0xfa && len(ipPkt) > 1 {
			ipPkt = ipPkt[1:]
		}
		if len(ipPkt) >= 20 && (ipPkt[0]>>4) == 4 {
			totLen := int(binary.BigEndian.Uint16(ipPkt[2:4]))
			if totLen < 20 || totLen > len(ipPkt) {
				return
			}
			ipPkt = ipPkt[:totLen]
			lastActiveNano.Store(time.Now().UnixNano())
			clampIPv4TCPMSSInPlace(ipPkt, mss)
			pBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(ipPkt),
			})
			ep.InjectInbound(header.IPv4ProtocolNumber, pBuf)
			pBuf.DecRef()
		}
	}

	ctrl.cbMu.Lock()
	ctrl.onConnClosed = sess.markDead
	ctrl.onDataPacket = func(pkt []byte) {
		if len(pkt) < 6 {
			return
		}
		opcode := pkt[0] >> 3
		if isAEAD {
			hdrLen := 5
			var pktIDBytes []byte
			if opcode == 9 {
				if len(pkt) < 8+16+1 {
					return
				}
				hdrLen, pktIDBytes = 8, pkt[4:8]
			} else if opcode == 6 {
				if len(pkt) < 5+16+1 {
					return
				}
				hdrLen, pktIDBytes = 5, pkt[1:5]
			} else {
				return
			}
			ctLen := len(pkt) - hdrLen - 16
			if ctLen <= 0 {
				return
			}
			var nonce [12]byte
			copy(nonce[0:4], pktIDBytes)
			copy(nonce[4:12], recvImplicitIV[:])

			var tag [16]byte
			copy(tag[:], pkt[hdrLen:hdrLen+16])
			copy(pkt[hdrLen:hdrLen+ctLen], pkt[hdrLen+16:hdrLen+16+ctLen])
			copy(pkt[hdrLen+ctLen:hdrLen+ctLen+16], tag[:])

			aadStart := 0
			if hdrLen == 5 {
				// [OVPN-AAD-V5.9.9] P_DATA_V1 AEAD 规范仅将 4 字节 packet_id 作为 AAD，不含首字节 opcode/key_id
				aadStart = 1
			}
			if plain, decErr := recvAEAD.Open(pkt[hdrLen:hdrLen], nonce[:], pkt[hdrLen:hdrLen+ctLen+16], pkt[aadStart:hdrLen]); decErr == nil && len(plain) > 0 {
				injectIPv4ZeroCopy(plain)
			}
			return
		}

		if opcode != 6 || len(pkt) < 1+hmacSize+16+16 {
			return
		}
		recvMAC, encBody := pkt[1:1+hmacSize], pkt[1+hmacSize:]
		h := hmacRecvPool.Get().(hash.Hash)
		h.Reset()
		h.Write(encBody)
		var macSum [32]byte
		computedMAC := h.Sum(macSum[:0])
		hmacRecvPool.Put(h)
		if !hmac.Equal(recvMAC, computedMAC) {
			return
		}
		iv, ct := encBody[:16], encBody[16:]
		if len(ct)%16 != 0 {
			return
		}
		cipher.NewCBCDecrypter(recvCipherBlk, iv).CryptBlocks(ct, ct)
		padLen := int(ct[len(ct)-1])
		if padLen < 1 || padLen > 16 || padLen > len(ct) {
			return
		}
		if plain := ct[:len(ct)-padLen]; len(plain) > 4 {
			injectIPv4ZeroCopy(plain[4:])
		}
	}
	ctrl.cbMu.Unlock()

	ctrl.notifyConnClosed()
	select {
	case <-sess.dead:
		return nil, fmt.Errorf("OpenVPN control connection closed during setup")
	default:
	}

	var dataPktID atomic.Uint32
	encodeEncryptedFrame := func(dst []byte, payload []byte, isIPPacket bool) int {
		if isIPPacket {
			lastActiveNano.Store(time.Now().UnixNano())
		}
		id := dataPktID.Add(1)
		lzoByte := 0
		if hasCompLZO {
			lzoByte = 1
		}
		if isAEAD {
			hdrLen := 5
			if usePDataV2 {
				hdrLen = 8
			}
			plainLen := lzoByte + len(payload)
			totalLen := hdrLen + 16 + plainLen
			if totalLen+16 > len(dst) {
				return 0
			}
			out := dst[:totalLen]
			if usePDataV2 {
				out[0] = (9 << 3)
				out[1], out[2], out[3] = byte(peerID>>16), byte(peerID>>8), byte(peerID)
				binary.BigEndian.PutUint32(out[4:8], id)
			} else {
				out[0] = (6 << 3)
				binary.BigEndian.PutUint32(out[1:5], id)
			}
			var nonce [12]byte
			binary.BigEndian.PutUint32(nonce[0:4], id)
			copy(nonce[4:12], sendImplicitIV[:])
			plainStart := hdrLen + 16
			if hasCompLZO {
				out[plainStart] = 0xfa
			}
			ipSlice := out[plainStart+lzoByte : totalLen]
			copy(ipSlice, payload)
			if isIPPacket {
				clampIPv4TCPMSSInPlace(ipSlice, mss)
			}
			aadStart := 0
			if hdrLen == 5 {
				aadStart = 1
			}
			sealed := sendAEAD.Seal(out[plainStart:plainStart], nonce[:], out[plainStart:totalLen], out[aadStart:hdrLen])
			copy(out[hdrLen:hdrLen+16], sealed[plainLen:plainLen+16])
			return totalLen
		}

		rawPlainLen := 4 + lzoByte + len(payload)
		padLen := 16 - (rawPlainLen % 16)
		ctLen := rawPlainLen + padLen
		totalLen := 1 + hmacSize + 16 + ctLen
		if totalLen > len(dst) {
			return 0
		}
		out := dst[:totalLen]
		out[0] = (6 << 3)
		ivStart := 1 + hmacSize
		ctStart := ivStart + 16
		_, _ = rand.Read(out[ivStart:ctStart])
		plainSlice := out[ctStart : ctStart+ctLen]
		binary.BigEndian.PutUint32(plainSlice[0:4], id)
		if hasCompLZO {
			plainSlice[4] = 0xfa
		}
		ipSlice := plainSlice[4+lzoByte : rawPlainLen]
		copy(ipSlice, payload)
		if isIPPacket {
			clampIPv4TCPMSSInPlace(ipSlice, mss)
		}
		for i := rawPlainLen; i < ctLen; i++ {
			plainSlice[i] = byte(padLen)
		}
		cipher.NewCBCEncrypter(sendCipherBlk, out[ivStart:ctStart]).CryptBlocks(plainSlice, plainSlice)
		h := hmacSendPool.Get().(hash.Hash)
		h.Reset()
		h.Write(out[ivStart:totalLen])
		h.Sum(out[1:1])
		hmacSendPool.Put(h)
		return totalLen
	}

	sendEncryptedPayload := func(payload []byte, isIPPacket bool) error {
		bufPtr := ovpnBufPool.Get().(*[]byte)
		defer ovpnBufPool.Put(bufPtr)
		n := encodeEncryptedFrame(*bufPtr, payload, isIPPacket)
		if n <= 0 {
			return fmt.Errorf("encode ovpn frame failed")
		}
		return pktIO.WritePacket((*bufPtr)[:n])
	}

	if useUDP {
		go func() {
			defer sess.markDead()
			for {
				pkt := ep.ReadContext(bgCtx)
				if pkt == nil {
					return
				}
				v := pkt.ToView()
				wErr := sendEncryptedPayload(v.AsSlice(), true)
				v.Release()
				pkt.DecRef()
				if wErr != nil {
					return
				}
			}
		}()
	} else {
		highCh := make(chan *stack.PacketBuffer, 128)
		lowCh := make(chan *stack.PacketBuffer, 128)
		go func() {
			for {
				pkt := ep.ReadContext(bgCtx)
				if pkt == nil {
					close(highCh)
					close(lowCh)
					return
				}
				if pkt.Size() <= 420 {
					select {
					case highCh <- pkt:
					case <-sess.dead:
						pkt.DecRef()
						return
					}
				} else {
					select {
					case lowCh <- pkt:
					case <-sess.dead:
						pkt.DecRef()
						return
					}
				}
			}
		}()
		go func() {
			defer sess.markDead()
			defer func() {
				hCh, lCh := highCh, lowCh
				for hCh != nil || lCh != nil {
					select {
					case p, ok := <-hCh:
						if !ok || p == nil {
							hCh = nil
						} else {
							p.DecRef()
						}
					case p, ok := <-lCh:
						if !ok || p == nil {
							lCh = nil
						} else {
							p.DecRef()
						}
					default:
						return
					}
				}
			}()
			for {
				var firstPkt *stack.PacketBuffer
				var ok bool
				select {
				case firstPkt, ok = <-highCh:
				default:
					select {
					case firstPkt, ok = <-highCh:
					case firstPkt, ok = <-lowCh:
					case <-sess.dead:
						return
					}
				}
				if !ok || firstPkt == nil {
					return
				}
				batchPtr := ovpnBatchPool.Get().(*[]byte)
				batchBuf := *batchPtr
				offset := 0

				appendPkt := func(p *stack.PacketBuffer) {
					v := p.ToView()
					n := encodeEncryptedFrame(batchBuf[offset+2:], v.AsSlice(), true)
					v.Release()
					p.DecRef()
					if n > 0 {
						binary.BigEndian.PutUint16(batchBuf[offset:offset+2], uint16(n))
						offset += 2 + n
					}
				}

				appendPkt(firstPkt)
			drainLoop:
				for i := 0; i < 31 && offset < 48000; i++ {
					select {
					case hp, ok2 := <-highCh:
						if !ok2 || hp == nil {
							break drainLoop
						}
						appendPkt(hp)
					default:
						select {
						case hp, ok2 := <-highCh:
							if !ok2 || hp == nil {
								break drainLoop
							}
							appendPkt(hp)
						case lp, ok2 := <-lowCh:
							if !ok2 || lp == nil {
								break drainLoop
							}
							appendPkt(lp)
						default:
							break drainLoop
						}
					}
				}

				var wErr error
				if offset > 0 {
					wErr = pktIO.WriteRawStream(batchBuf[:offset])
				}
				ovpnBatchPool.Put(batchPtr)
				if wErr != nil {
					return
				}
			}
		}()
	}

	go func() {
		defer sess.markDead()
		ovpnPing := []byte{0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48}
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				now := time.Now().UnixNano()
				if now-ctrl.lastRxNano.Load() > int64(25*time.Second) || now-lastActiveNano.Load() > int64(600*time.Second) {
					return
				}
				if err := sendEncryptedPayload(ovpnPing, false); err != nil {
					return
				}
			}
		}
	}()

	localIP := tcpip.AddrFromSlice(assignedIP)
	_ = s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localIP, PrefixLen: 8},
	}, stack.AddressProperties{})
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	handshakeSucceeded.Store(true)

	protoLabel := "OpenVPN-TCP"
	if useUDP {
		protoLabel = "OpenVPN-UDP"
	}
	vLabel := "P_DATA_V1"
	if usePDataV2 {
		vLabel = "P_DATA_V2"
	}
	errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate] 隧道就绪 (%s) | 协议: %s (%s/%s) | 端口: %d | IP: %s", slotKey, protoLabel, cipherName, vLabel, targetDest.Port, localIP.String()))

	slotBackoff.Delete(slotKey)
	bindSlotSession(baseKey, slotKey, sess)

	return sess, nil
}
