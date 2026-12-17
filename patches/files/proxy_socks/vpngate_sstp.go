package socks

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	stderrors "errors"
	"fmt"
	"io"
	"math/bits"
	stdnet "net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type sePipe struct {
	rawConn    net.Conn
	tlsConn    *tls.Conn
	br         *bufio.Reader
	bw         *bufio.Writer
	writeMu    sync.Mutex
	direction  uint32
	closed     atomic.Bool
	lastRxNano atomic.Int64
}

func (p *sePipe) close() {
	if p.closed.CompareAndSwap(false, true) {
		if p.rawConn != nil {
			_ = p.rawConn.Close()
		}
	}
}

func (p *sePipe) writeFrame(data []byte) error {
	if p.closed.Load() {
		return io.ErrClosedPipe
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.tlsConn != nil {
		_ = p.tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		defer p.tlsConn.SetWriteDeadline(time.Time{})
	}
	_, err := p.bw.Write(data)
	if err == nil {
		err = p.bw.Flush()
	}
	return err
}

func (p *sePipe) writeSoftEtherFrames(ethFrames [][]byte) error {
	if len(ethFrames) == 0 {
		return nil
	}
	if p.closed.Load() {
		return io.ErrClosedPipe
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.tlsConn != nil {
		_ = p.tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		defer p.tlsConn.SetWriteDeadline(time.Time{})
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ethFrames)))
	if _, err := p.bw.Write(hdr[:]); err != nil {
		return err
	}
	for _, f := range ethFrames {
		binary.BigEndian.PutUint32(hdr[:], uint32(len(f)))
		if _, err := p.bw.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := p.bw.Write(f); err != nil {
			return err
		}
	}
	return p.bw.Flush()
}

type seUDPAccel struct {
	conn           net.Conn
	connCtx        context.Context
	serverDest     net.Destination
	dialer         internet.Dialer
	readyOnce      sync.Once
	triedPorts     map[uint16]bool
	version        uint32
	plainText      bool
	fastDetect     bool
	serverPort     uint16
	serverCookie   uint32
	clientCookie   uint32
	clientKeyV1    [20]byte
	serverKeyV1    [20]byte
	aeadSend       cipher.AEAD
	aeadRecv       cipher.AEAD
	noncePrefix    [12]byte
	txSeq          atomic.Uint64
	startNano      int64
	serverTick     atomic.Uint64
	lastRecvMyTick atomic.Uint64
	lastRxNano     atomic.Int64
	ready          atomic.Bool
	readyCh        chan struct{}
	closed         atomic.Bool
	writeMu        sync.Mutex
	txPlain        [2200]byte
	txOut          [2300]byte
}

func (u *seUDPAccel) getConn() net.Conn {
	u.writeMu.Lock()
	c := u.conn
	u.writeMu.Unlock()
	return c
}

func (u *seUDPAccel) getServerPort() uint16 {
	u.writeMu.Lock()
	p := u.serverPort
	u.writeMu.Unlock()
	return p
}

func updateMaxUint64(dst *atomic.Uint64, val uint64) {
	for {
		cur := dst.Load()
		if val <= cur {
			return
		}
		if dst.CompareAndSwap(cur, val) {
			return
		}
	}
}

func (u *seUDPAccel) close() {
	if u == nil {
		return
	}
	if u.closed.CompareAndSwap(false, true) {
		u.ready.Store(false)
		u.writeMu.Lock()
		c := u.conn
		u.conn = nil
		u.writeMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}
}

func (u *seUDPAccel) isReady() bool {
	if u == nil || u.closed.Load() || !u.ready.Load() {
		return false
	}
	limit := 20 * time.Second
	if u.fastDetect {
		limit = 18 * time.Second
	}
	return time.Now().UnixNano()-u.lastRxNano.Load() < int64(limit)
}

func trySetUDPBuffers(conn net.Conn, bytes int) {
	type bufSetter interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}
	if s, ok := conn.(bufSetter); ok {
		_ = s.SetReadBuffer(bytes)
		_ = s.SetWriteBuffer(bytes)
	}
}

func (u *seUDPAccel) myTick() uint64 {
	ms := (time.Now().UnixNano() - u.startNano) / int64(time.Millisecond)
	if ms <= 0 {
		return 1
	}
	return uint64(ms)
}

func (u *seUDPAccel) sendFrame(eth []byte) error {
	if u == nil || u.closed.Load() || len(eth) > 2048 {
		return io.ErrClosedPipe
	}

	seq := u.txSeq.Add(1)
	padSize := 0
	extra := 0
	if !u.plainText {
		if len(eth) < 256 {
			padSize = int((seq*31 + uint64(len(eth))) & 0x1F)
		}
		if u.version == 1 {
			extra = 20
		}
	}
	plainLen := 23 + len(eth) + padSize + extra
	if plainLen > len(u.txPlain) {
		return io.ErrShortBuffer
	}

	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	if u.closed.Load() || u.conn == nil {
		return io.ErrClosedPipe
	}

	plain := u.txPlain[:plainLen]
	binary.BigEndian.PutUint32(plain[0:4], u.serverCookie)
	binary.BigEndian.PutUint64(plain[4:12], u.myTick())
	binary.BigEndian.PutUint64(plain[12:20], u.serverTick.Load())
	binary.BigEndian.PutUint16(plain[20:22], uint16(len(eth)))
	plain[22] = 0
	copy(plain[23:23+len(eth)], eth)
	if padSize+extra > 0 {
		clear(plain[23+len(eth) : plainLen])
	}

	var out []byte
	if u.plainText {
		out = plain
	} else if u.version >= 2 && u.aeadSend != nil {
		nonce := u.txOut[:12]
		copy(nonce[:4], u.noncePrefix[:4])
		nonce[0] |= 0x01
		binary.BigEndian.PutUint64(nonce[4:12], seq)
		out = u.aeadSend.Seal(u.txOut[:12], nonce, plain, nil)
	} else {
		iv := u.txOut[:20]
		copy(iv[:12], u.noncePrefix[:12])
		binary.BigEndian.PutUint64(iv[12:20], seq)
		var keyIn [40]byte
		copy(keyIn[:20], u.clientKeyV1[:])
		copy(keyIn[20:], iv)
		rc4Key := sha1.Sum(keyIn[:])
		c, err := rc4.NewCipher(rc4Key[:])
		if err != nil {
			return err
		}
		out = u.txOut[:20+plainLen]
		c.XORKeyStream(out[20:], plain)
	}

	_, err := u.conn.Write(out)
	return err
}

func (u *seUDPAccel) decryptPacket(pkt []byte) (uint64, byte, []byte, bool) {
	var plain []byte
	if u.plainText {
		if len(pkt) < 23 {
			return 0, 0, nil, false
		}
		plain = pkt
	} else if u.version >= 2 && u.aeadRecv != nil {
		if len(pkt) < 12+23+16 {
			return 0, 0, nil, false
		}
		p, err := u.aeadRecv.Open(pkt[12:12], pkt[:12], pkt[12:], nil)
		if err != nil || len(p) < 23 {
			return 0, 0, nil, false
		}
		plain = p
	} else {
		if len(pkt) < 20+23+20 {
			return 0, 0, nil, false
		}
		var keyIn [40]byte
		copy(keyIn[:20], u.serverKeyV1[:])
		copy(keyIn[20:], pkt[:20])
		rc4Key := sha1.Sum(keyIn[:])
		c, err := rc4.NewCipher(rc4Key[:])
		if err != nil {
			return 0, 0, nil, false
		}
		plain = pkt[20:]
		c.XORKeyStream(plain, plain)
		verify := plain[len(plain)-20:]
		for _, b := range verify {
			if b != 0 {
				return 0, 0, nil, false
			}
		}
		plain = plain[:len(plain)-20]
	}

	cookie := binary.BigEndian.Uint32(plain[0:4])
	if cookie != u.clientCookie {
		return 0, 0, nil, false
	}
	srvTick := binary.BigEndian.Uint64(plain[4:12])
	yourTick := binary.BigEndian.Uint64(plain[12:20])
	dataSize := int(binary.BigEndian.Uint16(plain[20:22]))
	compressFlag := plain[22]
	if 23+dataSize > len(plain) {
		return 0, 0, nil, false
	}

	prevSrvTick := u.serverTick.Load()
	if srvTick < prevSrvTick && (prevSrvTick-srvTick) >= 30000 {
		return 0, 0, nil, false
	}
	updateMaxUint64(&u.serverTick, srvTick)
	updateMaxUint64(&u.lastRecvMyTick, yourTick)

	return srvTick, compressFlag, plain[23 : 23+dataSize], true
}

type sstpSession struct {
	s           *stack.Stack
	rawConn     net.Conn
	tlsConn     *tls.Conn
	writeMu     sync.Mutex
	bw          *bufio.Writer
	dead        chan struct{}
	markDead    func()
	isSoftEther bool
	myMAC       [6]byte
	gwMAC       atomic.Value
	dhcpDNS     [4]byte
	hasDHCPDNS  atomic.Bool

	seSlotKey        string
	seHost           string
	seSNIHost        string
	seActivePort     net.Port
	seSessionKey     []byte
	seMaxConns       int
	seKATimeout      time.Duration
	seFrameHandler   func(eth []byte)
	seLastRxNano     atomic.Int64
	seLastActiveNano atomic.Int64
	seMgrOnce        sync.Once
	seHealCh         chan struct{}
	sePipesMu        sync.RWMutex
	sePipes          []*sePipe
	seTxRR           atomic.Uint64
	seUDP            *seUDPAccel
	seUDPOnly        bool
	seRoamGen        uint64
	seRetiring       atomic.Bool

	dotMu   sync.Mutex
	dotConn *tls.Conn
}

func (sess *sstpSession) closeDoT() {
	sess.dotMu.Lock()
	if sess.dotConn != nil {
		_ = sess.dotConn.Close()
		sess.dotConn = nil
	}
	sess.dotMu.Unlock()
}

func (sess *sstpSession) closeAllSEPipes() {
	sess.sePipesMu.Lock()
	pipes := sess.sePipes
	sess.sePipes = nil
	sess.sePipesMu.Unlock()
	for _, p := range pipes {
		p.close()
	}
}

func (sess *sstpSession) addSEPipe(p *sePipe) int {
	sess.sePipesMu.Lock()
	defer sess.sePipesMu.Unlock()
	if !isAlive(sess) {
		p.close()
		return len(sess.sePipes)
	}
	sess.sePipes = append(sess.sePipes, p)
	return len(sess.sePipes)
}

func (sess *sstpSession) activeSEPipeCount() int {
	sess.sePipesMu.RLock()
	n := len(sess.sePipes)
	sess.sePipesMu.RUnlock()
	return n
}

func (sess *sstpSession) removeSEPipe(target *sePipe) {
	target.close()
	sess.sePipesMu.Lock()
	for i, p := range sess.sePipes {
		if p == target {
			sess.sePipes = append(sess.sePipes[:i], sess.sePipes[i+1:]...)
			break
		}
	}
	remaining := len(sess.sePipes)
	sess.sePipesMu.Unlock()

	if remaining == 0 {
		if sess.markDead != nil {
			sess.markDead()
		}
		return
	}
	if sess.seHealCh != nil {
		select {
		case sess.seHealCh <- struct{}{}:
		default:
		}
	}
}

func (sess *sstpSession) pickActiveSETxPipe() *sePipe {
	sess.sePipesMu.RLock()
	defer sess.sePipesMu.RUnlock()
	n := len(sess.sePipes)
	if n == 0 {
		return nil
	}
	start := int(sess.seTxRR.Add(1) % uint64(n))
	for i := 0; i < n; i++ {
		p := sess.sePipes[(start+i)%n]
		if !p.closed.Load() && (p.direction == 0 || p.direction == 2) {
			return p
		}
	}
	for i := 0; i < n; i++ {
		p := sess.sePipes[(start+i)%n]
		if !p.closed.Load() {
			return p
		}
	}
	return nil
}

func (sess *sstpSession) snapshotActiveSETxPipes(dst []*sePipe) []*sePipe {
	sess.sePipesMu.RLock()
	for _, p := range sess.sePipes {
		if !p.closed.Load() && (p.direction == 0 || p.direction == 2) {
			dst = append(dst, p)
		}
	}
	if len(dst) == 0 {
		for _, p := range sess.sePipes {
			if !p.closed.Load() {
				dst = append(dst, p)
			}
		}
	}
	sess.sePipesMu.RUnlock()
	return dst
}

func ipv4FlowHash(ip []byte) uint32 {
	if len(ip) < 20 || (ip[0]>>4) != 4 {
		return 0
	}
	h := binary.BigEndian.Uint32(ip[16:20])
	ihl := int(ip[0]&0x0f) * 4
	if (ip[9] == 6 || ip[9] == 17) && ihl >= 20 && len(ip) >= ihl+4 {
		h ^= binary.BigEndian.Uint32(ip[ihl : ihl+4])
	}
	return h ^ (h >> 16)
}

type dnsEntry struct {
	ip     []byte
	expire time.Time
}

var (
	sessMu           sync.Mutex
	slotLocks        sync.Map
	sessPool         = make(map[string]*sstpSession)
	fastSessMap      sync.Map
	dnsCache         sync.Map
	failCache        sync.Map
	vgDeadPortCache  sync.Map
	slotBackoff      sync.Map
	sslHintPortCache sync.Map
	tlsSessionCache  = tls.NewLRUClientSessionCache(1024)
	vgProbeSem       = make(chan struct{}, 24)
	sessRR           atomic.Uint64
)

func init() {
	prewarm := map[string][]byte{
		"dns.msftncsi.com":              {131, 107, 255, 255},
		"connectivitycheck.gstatic.com": {142, 250, 190, 78},
		"cp.cloudflare.com":             {104, 16, 132, 229},
		"captive.apple.com":             {17, 253, 144, 10},
	}
	farFuture := time.Now().Add(24 * time.Hour)
	for host, ip := range prewarm {
		dnsCache.Store(host, dnsEntry{ip: ip, expire: farFuture})
	}

	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			now := time.Now()
			dnsCache.Range(func(k, v any) bool {
				if entry, ok := v.(dnsEntry); ok && now.After(entry.expire) {
					dnsCache.Delete(k)
				}
				return true
			})
			slotBackoff.Range(func(k, v any) bool {
				if t, ok := v.(time.Time); ok && now.Sub(t) > 2*time.Minute {
					slotBackoff.Delete(k)
				}
				return true
			})
			failCache.Range(func(k, v any) bool {
				if t, ok := v.(time.Time); ok && now.Sub(t) > 20*time.Second {
					failCache.Delete(k)
				}
				return true
			})
			vgDeadPortCache.Range(func(k, v any) bool {
				if t, ok := v.(time.Time); ok && now.Sub(t) > 60*time.Second {
					vgDeadPortCache.Delete(k)
				}
				return true
			})
		}
	}()
}

func trySetTCPNoDelay(conn net.Conn) {
	type noDelaySetter interface {
		SetNoDelay(bool) error
	}
	if nd, ok := conn.(noDelaySetter); ok {
		_ = nd.SetNoDelay(true)
	}
}

func RunWithWatchdog(conn net.Conn, timeout time.Duration, fn func() error) error {
	timer := time.AfterFunc(timeout, func() {
		_ = conn.Close()
	})
	err := fn()
	if !timer.Stop() {
		_ = conn.Close()
		if err == nil {
			return context.DeadlineExceeded
		}
		return stderrors.Join(context.DeadlineExceeded, err)
	}
	return err
}

func acquireProbeSlot(ctx context.Context) error {
	select {
	case vgProbeSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseProbeSlot() {
	<-vgProbeSem
}

func isDeadPort(addr string) bool {
	if v, ok := vgDeadPortCache.Load(addr); ok {
		if time.Since(v.(time.Time)) < 20*time.Second {
			return true
		}
		vgDeadPortCache.Delete(addr)
	}
	return false
}

func markDeadPort(addr string) {
	vgDeadPortCache.Store(addr, time.Now())
}

func buildCompatTLSConfig(host string) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ClientSessionCache: tlsSessionCache,
	}
}

func isAlive(sess *sstpSession) bool {
	if sess == nil {
		return false
	}
	select {
	case <-sess.dead:
		return false
	default:
		return true
	}
}

func getAliveSlot(slotKey string) *sstpSession {
	if v, ok := fastSessMap.Load(slotKey); ok && v != nil {
		s := v.(*sstpSession)
		if isAlive(s) {
			return s
		}
		fastSessMap.Delete(slotKey)
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	if existing, ok := sessPool[slotKey]; ok && isAlive(existing) {
		fastSessMap.Store(slotKey, existing)
		return existing
	}
	delete(sessPool, slotKey)
	return nil
}

func tryReuseExistingSession(baseKey, slotKey string) *sstpSession {
	if s := getAliveSlot(slotKey); s != nil {
		return s
	}
	if strings.HasSuffix(slotKey, "#0") {
		if s := getAliveSlot(baseKey + "#1"); s != nil {
			return s
		}
	}
	return nil
}

func bindSlotSession(baseKey, slotKey string, sess *sstpSession) {
	if sess == nil {
		return
	}
	sessMu.Lock()
	sessPool[slotKey] = sess
	sessMu.Unlock()
	fastSessMap.Store(slotKey, sess)
}

func unbindSlotSession(baseKey, slotKey string, sess *sstpSession) {
	sessMu.Lock()
	if cur, ok := sessPool[slotKey]; ok && cur == sess {
		delete(sessPool, slotKey)
	}
	if cur, ok := fastSessMap.Load(slotKey); ok && cur == sess {
		fastSessMap.Delete(slotKey)
	}
	sessMu.Unlock()
}

func hasAnyAliveSlot(baseKey string) bool {
	return getAliveSlot(baseKey+"#0") != nil || getAliveSlot(baseKey+"#1") != nil
}

func isProbeTestDomain(targetDest net.Destination) bool {
	if !targetDest.Address.Family().IsDomain() {
		return false
	}
	d := strings.ToLower(targetDest.Address.Domain())
	return strings.Contains(d, "msftconnecttest") ||
		strings.Contains(d, "msftncsi") ||
		strings.Contains(d, "gstatic.com") ||
		strings.Contains(d, "cp.cloudflare.com") ||
		strings.Contains(d, "captive.apple.com")
}

func isVPNGateServer(server *protocol.ServerSpec) bool {
	if server == nil || server.User == nil || server.User.Account == nil {
		return false
	}
	if acc, ok := server.User.Account.(*Account); ok {
		u := strings.ToLower(strings.TrimSpace(acc.Username))
		if u == "vpn" || u == "vpngate" {
			pw := strings.ToLower(strings.TrimSpace(acc.Password))
			baseKey := server.Destination.String()
			if pw == "ssludp" || strings.HasPrefix(pw, "ssludp:") {
				ovpnConfigCache.Delete(baseKey)
				ovpnPassCache.Store(baseKey, pw)
				ovpnProtoCache.Store(baseKey, "softether-ssl-udp")
				if strings.HasPrefix(pw, "ssludp:") {
					if p, err := strconv.Atoi(strings.TrimPrefix(pw, "ssludp:")); err == nil && p > 0 && p <= 65535 {
						sslHintPortCache.Store(baseKey, uint16(p))
					}
				}
			} else if pw == "ssl" || pw == "softether" {
				ovpnConfigCache.Delete(baseKey)
				ovpnPassCache.Store(baseKey, pw)
				ovpnProtoCache.Store(baseKey, "softether-ssl")
			} else if strings.HasPrefix(pw, "ssl:") {
				ovpnConfigCache.Delete(baseKey)
				ovpnPassCache.Store(baseKey, pw)
				ovpnProtoCache.Store(baseKey, "softether-ssl")
				if p, err := strconv.Atoi(strings.TrimPrefix(pw, "ssl:")); err == nil && p > 0 && p <= 65535 {
					sslHintPortCache.Store(baseKey, uint16(p))
				}
			} else if pw == "sstp" {
				ovpnConfigCache.Delete(baseKey)
				ovpnPassCache.Store(baseKey, pw)
				ovpnProtoCache.Store(baseKey, "ms-sstp")
			} else {
				cacheOVPNFromPassword(baseKey, acc.Password)
			}
			return true
		}
	}
	return false
}

func dialTLSWatchdog(tunnelCtx context.Context, dialer internet.Dialer, dest net.Destination, sniHost string, timeout time.Duration) (net.Conn, *tls.Conn, error) {
	addrStr := dest.String()
	if isDeadPort(addrStr) {
		return nil, nil, fmt.Errorf("端口 %s 处于死节点冷却期", addrStr)
	}
	if err := acquireProbeSlot(tunnelCtx); err != nil {
		return nil, nil, err
	}
	defer releaseProbeSlot()

	rawConn, err := dialer.Dial(tunnelCtx, dest)
	if err != nil {
		if tunnelCtx.Err() == nil && !stderrors.Is(err, context.DeadlineExceeded) {
			markDeadPort(addrStr)
		}
		return nil, nil, err
	}
	trySetTCPNoDelay(rawConn)

	tlsConn := tls.Client(rawConn, buildCompatTLSConfig(sniHost))
	if err := RunWithWatchdog(rawConn, timeout, func() error {
		return tlsConn.Handshake()
	}); err != nil {
		_ = rawConn.Close()
		if tunnelCtx.Err() == nil && !stderrors.Is(err, context.DeadlineExceeded) {
			markDeadPort(addrStr)
		}
		return nil, nil, err
	}
	return rawConn, tlsConn, nil
}

func dialTLSSerialCandidate(tunnelCtx context.Context, dialer internet.Dialer, serverDest net.Destination, sniHost string) (net.Conn, *tls.Conn, net.Port, error) {
	candidates := []net.Port{serverDest.Port}
	addCand := func(p net.Port) {
		for _, exist := range candidates {
			if exist == p {
				return
			}
		}
		candidates = append(candidates, p)
	}

	if hint, ok := sslHintPortCache.Load(serverDest.String()); ok {
		addCand(net.Port(hint.(uint16)))
	}
	if serverDest.Port == 443 {
		addCand(5555)
		addCand(992)
		addCand(1194)
	}

	if len(candidates) == 1 {
		raw, tc, err := dialTLSWatchdog(tunnelCtx, dialer, net.TCPDestination(serverDest.Address, candidates[0]), sniHost, 6500*time.Millisecond)
		return raw, tc, candidates[0], err
	}

	raceCtx, raceCancel := context.WithCancel(tunnelCtx)
	defer raceCancel()

	type dialRes struct {
		raw  net.Conn
		tc   *tls.Conn
		port net.Port
		err  error
	}
	resCh := make(chan dialRes, len(candidates))
	firstFailed := make(chan struct{})
	var winOnce, failOnce sync.Once

	launch := func(p net.Port, timeout time.Duration, isFirst bool) {
		dest := net.TCPDestination(serverDest.Address, p)
		raw, tc, err := dialTLSWatchdog(raceCtx, dialer, dest, sniHost, timeout)
		if err != nil {
			if isFirst {
				failOnce.Do(func() { close(firstFailed) })
			}
			resCh <- dialRes{port: p, err: err}
			return
		}
		won := false
		winOnce.Do(func() {
			won = true
			raceCancel()
			resCh <- dialRes{raw: raw, tc: tc, port: p}
		})
		if !won {
			_ = raw.Close()
			resCh <- dialRes{port: p, err: context.Canceled}
		}
	}

	go launch(candidates[0], 6500*time.Millisecond, true)

	go func() {
		select {
		case <-time.After(2000 * time.Millisecond):
		case <-firstFailed:
		case <-raceCtx.Done():
			return
		}
		for _, p := range candidates[1:] {
			go launch(p, 5500*time.Millisecond, false)
		}
	}()

	var lastErr error
	for i := 0; i < len(candidates); i++ {
		select {
		case <-tunnelCtx.Done():
			return nil, nil, serverDest.Port, tunnelCtx.Err()
		case r := <-resCh:
			if r.err == nil && r.tc != nil {
				return r.raw, r.tc, r.port, nil
			}
			lastErr = r.err
		}
	}
	return nil, nil, serverDest.Port, lastErr
}

func getSlotMutex(slotKey string) *sync.Mutex {
	val, _ := slotLocks.LoadOrStore(slotKey, &sync.Mutex{})
	return val.(*sync.Mutex)
}

func (sess *sstpSession) writeFrame(data []byte) error {
	sess.writeMu.Lock()
	defer sess.writeMu.Unlock()
	if sess.tlsConn != nil {
		_ = sess.tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		defer sess.tlsConn.SetWriteDeadline(time.Time{})
	}
	_, err := sess.bw.Write(data)
	if err == nil {
		err = sess.bw.Flush()
	}
	return err
}

func (sess *sstpSession) writeSoftEtherFrames(ethFrames [][]byte) error {
	if sess.seUDPOnly {
		if sess.seUDP == nil || !sess.seUDP.isReady() {
			return io.ErrClosedPipe
		}
		for _, f := range ethFrames {
			if err := sess.seUDP.sendFrame(f); err != nil {
				return err
			}
		}
		return nil
	}
	p := sess.pickActiveSETxPipe()
	if p == nil {
		return io.ErrClosedPipe
	}
	return p.writeSoftEtherFrames(ethFrames)
}

func (sess *sstpSession) sendPPPControl(proto uint16, data []byte) {
	total := 8 + len(data)
	if total > 0x3FFF {
		return
	}
	pkt := make([]byte, total)
	pkt[0], pkt[1] = 0x10, 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[4], pkt[5] = 0xff, 0x03
	binary.BigEndian.PutUint16(pkt[6:8], proto)
	copy(pkt[8:], data)
	_ = sess.writeFrame(pkt)
}

func getOrCreateSSTPSession(ctx context.Context, serverDest net.Destination, targetDest net.Destination, dialer internet.Dialer) (*sstpSession, error) {
	baseKey := serverDest.String()
	s0 := getAliveSlot(baseKey + "#0")
	s1 := getAliveSlot(baseKey + "#1")

	if s0 != nil && s0.isSoftEther {
		if s0.seUDPOnly && (s0.seUDP == nil || !s0.seUDP.isReady()) {
			s0.markDead()
			s0 = nil
		} else {
			if !isProbeTestDomain(targetDest) {
				s0.ensureSEElasticManager(serverDest, dialer)
			}
			return s0, nil
		}
	}

	if s0 != nil && s1 != nil {
		if (sessRR.Add(1) & 1) == 0 {
			return s0, nil
		}
		return s1, nil
	}

	if s0 != nil {
		if !isProbeTestDomain(targetDest) {
			slot1Key := baseKey + "#1"
			if bt, ok := slotBackoff.Load(slot1Key); !ok || time.Since(bt.(time.Time)) > 45*time.Second {
				go func() {
					_, _ = ovpnDialSF.Do(slot1Key+"|bg", func() (*sstpSession, error) {
						if existing := getAliveSlot(slot1Key); existing != nil {
							return existing, nil
						}
						sess, err := dialSlotSession(context.Background(), serverDest, dialer, baseKey, slot1Key, true)
						if err != nil {
							slotBackoff.Store(slot1Key, time.Now())
						}
						return sess, err
					})
				}()
			}
		}
		return s0, nil
	}

	if s1 != nil {
		return s1, nil
	}

	slot0Key := baseKey + "#0"
	sess, err := ovpnDialSF.Do(slot0Key+"|main", func() (*sstpSession, error) {
		if existing := tryReuseExistingSession(baseKey, slot0Key); existing != nil {
			return existing, nil
		}
		return dialSlotSession(ctx, serverDest, dialer, baseKey, slot0Key, false)
	})
	if err == nil && sess != nil && sess.isSoftEther && !isProbeTestDomain(targetDest) {
		sess.ensureSEElasticManager(serverDest, dialer)
	}
	return sess, err
}

func newGVisorStack(mtu uint32) (*stack.Stack, *channel.Endpoint, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sackEnabled := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabled)
	delayEnabled := tcpip.TCPDelayEnabled(false)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &delayEnabled)
	ccOpt := tcpip.CongestionControlOption("cubic")
	if ccErr := s.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt); ccErr != nil {
		errors.LogWarning(context.Background(), fmt.Sprintf("[gVisor] 启用 Cubic 失败: %v", ccErr))
	}
	rackOpt := tcpip.TCPRecovery(tcpip.TCPRACKLossDetection)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rackOpt)
	minRTO := tcpip.TCPMinRTOOption(300 * time.Millisecond)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &minRTO)

	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 32768, Default: 2 * 1024 * 1024, Max: 4 * 1024 * 1024}
	sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 32768, Default: 2 * 1024 * 1024, Max: 4 * 1024 * 1024}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)
	modOpt := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modOpt)

	ep := channel.New(8192, mtu, "")
	if tcpipErr := s.CreateNIC(1, ep); tcpipErr != nil {
		s.Close()
		return nil, nil, fmt.Errorf("gVisor NIC 创建失败: %v", tcpipErr)
	}
	return s, ep, nil
}

func recordNodeFailureIfNeeded(baseKey string, isBackground bool, err error) {
	if isBackground || stderrors.Is(err, context.Canceled) || errors.Cause(err) == context.Canceled {
		return
	}
	if !hasAnyAliveSlot(baseKey) {
		failCache.Store(baseKey, time.Now())
	}
}

func dialSlotSession(ctx context.Context, serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, isBackground bool) (*sstpSession, error) {
	if existing := tryReuseExistingSession(baseKey, slotKey); existing != nil {
		return existing, nil
	}

	mu := getSlotMutex(slotKey)
	mu.Lock()
	defer mu.Unlock()

	if existing := tryReuseExistingSession(baseKey, slotKey); existing != nil {
		return existing, nil
	}

	if !isBackground {
		if failTime, ok := failCache.Load(baseKey); ok {
				if time.Since(failTime.(time.Time)) < 2*time.Second {
						return nil, fmt.Errorf("节点 %s 处于失败冷却中", baseKey)
				}
				failCache.Delete(baseKey)
		}
	}

	bgCtx := context.Background()
	pCached, _ := ovpnProtoCache.Load(baseKey)
	ovpnCfg := getOrDefaultOVPNConfig(baseKey)

	if ovpnCfg.mode == "tcp" {
		sess, ovpnErr := dialOpenVPNSession(serverDest, dialer, baseKey, slotKey, ovpnCfg, false, 12*time.Second)
		if ovpnErr == nil {
			ovpnProtoCache.Store(baseKey, "openvpn-tcp")
			return sess, nil
		}
		recordNodeFailureIfNeeded(baseKey, isBackground, ovpnErr)
		return nil, ovpnErr
	}
	if ovpnCfg.mode == "udp" || pCached == "openvpn-udp" {
		sess, ovpnErr := dialOpenVPNSession(serverDest, dialer, baseKey, slotKey, ovpnCfg, true, 12*time.Second)
		if ovpnErr == nil {
			ovpnProtoCache.Store(baseKey, "openvpn-udp")
			return sess, nil
		}
		errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate-OVPN-UDP] %s 失败: %v", serverDest.String(), ovpnErr))
		recordNodeFailureIfNeeded(baseKey, isBackground, ovpnErr)
		return nil, ovpnErr
	}

	isDedicatedOVPNPort := serverDest.Port != 443 && serverDest.Port != 995 && serverDest.Port != 5555 && serverDest.Port != 992
	if pCached == "openvpn-tcp" || (pCached == nil && isDedicatedOVPNPort) {
		sess, ovpnErr := dialOpenVPNSession(serverDest, dialer, baseKey, slotKey, ovpnCfg, false, 6*time.Second)
		if ovpnErr == nil {
			ovpnProtoCache.Store(baseKey, "openvpn-tcp")
			return sess, nil
		}
		if isDedicatedOVPNPort {
			recordNodeFailureIfNeeded(baseKey, isBackground, ovpnErr)
			return nil, ovpnErr
		}
	}

	if pCached == "softether-ssl" || pCached == "softether-ssl-udp" {
		enableUDP := pCached == "softether-ssl-udp"
		sess, _, seErr := dialSoftEtherNativeSession(serverDest, dialer, baseKey, slotKey, 0, enableUDP)
		if seErr == nil {
			return sess, nil
		}
		tag := "VPNGate-SSL"
		if enableUDP {
			tag = "VPNGate-SSL-UDP"
		}
		errors.LogWarning(bgCtx, fmt.Sprintf("[%s] %s 失败（禁止回落）: %v", tag, serverDest.String(), seErr))
		recordNodeFailureIfNeeded(baseKey, isBackground, seErr)
		return nil, seErr
	}

	sstpSess, reachablePort, tlsReachable, sstpErr := dialMSSSTPSessionWithHint(serverDest, dialer, baseKey, slotKey)
	if sstpErr == nil {
		ovpnProtoCache.Store(baseKey, "ms-sstp")
		return sstpSess, nil
	}

	if tlsReachable {
		errors.LogInfo(bgCtx, fmt.Sprintf("[VPNGate] 端口 %d TLS 可达但非 SSTP (%v)，切换 SoftEther-SSL", reachablePort, sstpErr))
		seSess, _, seErr := dialSoftEtherNativeSession(serverDest, dialer, baseKey, slotKey, reachablePort, false)
		if seErr == nil {
			ovpnProtoCache.Store(baseKey, "softether-ssl")
			return seSess, nil
		}
		errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate-SSL] %s:%d 失败: %v", serverDest.Address.String(), reachablePort, seErr))
		recordNodeFailureIfNeeded(baseKey, isBackground, seErr)
		return nil, seErr
	} else {
		errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate-SSL/SSTP] %s 全候选端口 TLS 均不可达: %v", baseKey, sstpErr))
	}

	if ovpnCfg.tcpPort > 0 && net.Port(ovpnCfg.tcpPort) != serverDest.Port {
		if ovpnSess, ovpnErr := dialOpenVPNSession(serverDest, dialer, baseKey, slotKey, ovpnCfg, false, 5000*time.Millisecond); ovpnErr == nil {
			ovpnProtoCache.Store(baseKey, "openvpn-tcp")
			return ovpnSess, nil
		}
	}

	err := fmt.Errorf("节点 %s 全协议 (SSTP/SSL/OVPN) 握手均未就绪", baseKey)
	recordNodeFailureIfNeeded(baseKey, isBackground, err)
	return nil, err
}

func dialMSSSTPSession(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string) (*sstpSession, error) {
	sess, _, _, err := dialMSSSTPSessionWithHint(serverDest, dialer, baseKey, slotKey)
	return sess, err
}

func dialMSSSTPSessionWithHint(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string) (*sstpSession, net.Port, bool, error) {
	bgCtx := context.Background()
	connCtx, connCancel := context.WithCancel(bgCtx)
	var handshakeSucceeded atomic.Bool
	defer func() {
		if !handshakeSucceeded.Load() {
			connCancel()
		}
	}()

	host := serverDest.Address.String()
	sniHost := host
	if serverDest.Address.Family().IsIP() {
		sniHost = ""
	}

	rawConn, tlsConn, activePort, err := dialTLSSerialCandidate(connCtx, dialer, serverDest, sniHost)
	if err != nil {
		return nil, 0, false, err
	}

	var certHash [32]byte
	if peers := tlsConn.ConnectionState().PeerCertificates; len(peers) > 0 {
		certHash = sha256.Sum256(peers[0].Raw)
	}

	b := make([]byte, 16)
	_, _ = rand.Read(b)
	guid := fmt.Sprintf("{%08X-%04X-%04X-%04X-%012X}",
		binary.BigEndian.Uint32(b[0:4]),
		binary.BigEndian.Uint16(b[4:6]),
		binary.BigEndian.Uint16(b[6:8]),
		binary.BigEndian.Uint16(b[8:10]),
		b[10:16])

	serviceGUID := "{BA195980-CD49-458b-9E23-C84EE0ADCD75}"
	sstpReq := fmt.Sprintf("SSTP_DUPLEX_POST /sra_%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 18446744073709551615\r\nSSTPCORRELATIONID: %s\r\n\r\n", serviceGUID, host, guid)

	br := bufio.NewReaderSize(tlsConn, 262144)
	var statusLine string
	httpErr := RunWithWatchdog(rawConn, 4500*time.Millisecond, func() error {
		if _, wErr := tlsConn.Write([]byte(sstpReq)); wErr != nil {
			return wErr
		}
		var rErr error
		statusLine, rErr = br.ReadString('\n')
		return rErr
	})

	if httpErr != nil {
		_ = rawConn.Close()
		return nil, activePort, true, fmt.Errorf("SSTP HTTP 无响应/EOF: %w", httpErr)
	}
	if !strings.Contains(statusLine, "200") {
		_ = rawConn.Close()
		return nil, activePort, true, fmt.Errorf("SSTP 非 200 (%s)", strings.TrimSpace(statusLine))
	}

	headerErr := RunWithWatchdog(rawConn, 3500*time.Millisecond, func() error {
		for {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				return rErr
			}
			if line == "\r\n" || line == "\n" {
				return nil
			}
		}
	})
	if headerErr != nil {
		_ = rawConn.Close()
		return nil, activePort, true, headerErr
	}

	s, ep, err := newGVisorStack(1360)
	if err != nil {
		_ = rawConn.Close()
		return nil, activePort, false, err
	}

	sess := &sstpSession{
		s:       s,
		rawConn: rawConn,
		tlsConn: tlsConn,
		bw:      bufio.NewWriterSize(tlsConn, 262144),
		dead:    make(chan struct{}),
	}

	_ = sess.writeFrame([]byte{
		0x10, 0x01, 0x00, 0x0e,
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x01, 0x00, 0x06,
		0x00, 0x01,
	})

	var lastRxNano, lastActiveNano atomic.Int64
	nowNano := time.Now().UnixNano()
	lastRxNano.Store(nowNano)
	lastActiveNano.Store(nowNano)

	ipReady := make(chan tcpip.Address, 1)
	var once sync.Once
	var deadOnce sync.Once
	markDead := func() {
		deadOnce.Do(func() {
			close(sess.dead)
			unbindSlotSession(baseKey, slotKey, sess)
			connCancel()
			_ = rawConn.Close()
			s.Close()
			go sess.closeDoT()
		})
	}
	sess.markDead = markDead

	go func() {
		defer markDead()
		var hdr [4]byte
		rxBuf := make([]byte, 16384)
		papSent := false
		connSent := false
		var serverNonce [32]byte
		sendCallConnected := func() {
			if connSent {
				return
			}
			connSent = true
			connMsg := make([]byte, 112)
			connMsg[0], connMsg[1], connMsg[3] = 0x10, 0x01, 112
			connMsg[5], connMsg[7], connMsg[9], connMsg[11] = 0x04, 0x01, 0x03, 104
			connMsg[15] = 0x02
			copy(connMsg[16:48], serverNonce[:])
			copy(connMsg[48:80], certHash[:])
			_ = sess.writeFrame(connMsg)
		}

		for {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			lastRxNano.Store(time.Now().UnixNano())
			length := int(binary.BigEndian.Uint16(hdr[2:4]) & 0x3FFF)
			if length < 4 || length-4 > len(rxBuf) {
				return
			}
			payload := rxBuf[:length-4]
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			if (hdr[1] & 0x01) != 0 {
				if len(payload) < 2 {
					continue
				}
				msgType := binary.BigEndian.Uint16(payload[0:2])
				if msgType == 0x0002 {
					if len(payload) >= 44 {
						copy(serverNonce[:], payload[12:44])
					}
					sess.sendPPPControl(0xc021, []byte{0x01, 0x01, 0x00, 0x04})
				} else if msgType == 0x0008 {
					_ = sess.writeFrame([]byte{0x10, 0x01, 0x00, 0x08, 0x00, 0x09, 0x00, 0x00})
				} else if msgType == 0x0005 || msgType == 0x0006 {
					return
				}
				continue
			}
			p := payload
			if len(p) >= 2 && p[0] == 0xff && p[1] == 0x03 {
				p = p[2:]
			}
			if len(p) < 2 {
				continue
			}
			proto := binary.BigEndian.Uint16(p[0:2])
			pppData := p[2:]
			if len(pppData) < 4 {
				continue
			}
			pppLen := int(binary.BigEndian.Uint16(pppData[2:4]))
			if pppLen >= 4 && pppLen <= len(pppData) {
				pppData = pppData[:pppLen]
			}

			switch proto {
			case 0xc021:
				code := pppData[0]
				id := pppData[1]
				if code == 0x01 {
					opts := pppData[4:]
					needNakPAP := false
					var rejectOpts []byte
					for len(opts) >= 2 {
						optType := opts[0]
						optLen := int(opts[1])
						if optLen < 2 || optLen > len(opts) {
							break
						}
						if optType == 0x03 && optLen >= 4 {
							if binary.BigEndian.Uint16(opts[2:4]) != 0xc023 {
								needNakPAP = true
							}
						} else if optType != 0x01 && optType != 0x03 && optType != 0x05 {
							rejectOpts = append(rejectOpts, opts[:optLen]...)
						}
						opts = opts[optLen:]
					}
					if len(rejectOpts) > 0 {
						rej := make([]byte, 4+len(rejectOpts))
						rej[0], rej[1] = 0x04, id
						binary.BigEndian.PutUint16(rej[2:4], uint16(len(rej)))
						copy(rej[4:], rejectOpts)
						sess.sendPPPControl(0xc021, rej)
					} else if needNakPAP {
						sess.sendPPPControl(0xc021, []byte{0x03, id, 0x00, 0x08, 0x03, 0x04, 0xc0, 0x23})
					} else {
						sess.sendPPPControl(0xc021, append([]byte{0x02}, pppData[1:]...))
						if !papSent {
							papSent = true
							sess.sendPPPControl(0xc023, []byte{0x01, 0x01, 0x00, 0x0c, 0x03, 'v', 'p', 'n', 0x03, 'v', 'p', 'n'})
						}
					}
				} else if code == 0x02 && !papSent {
					papSent = true
					sess.sendPPPControl(0xc023, []byte{0x01, 0x01, 0x00, 0x0c, 0x03, 'v', 'p', 'n', 0x03, 'v', 'p', 'n'})
				} else if code == 0x09 {
					sess.sendPPPControl(0xc021, append([]byte{0x0a}, pppData[1:]...))
				}
			case 0xc023:
				if pppData[0] == 0x02 {
					sess.sendPPPControl(0x8021, []byte{0x01, 0x01, 0x00, 0x0a, 0x03, 0x06, 0, 0, 0, 0})
				} else if pppData[0] == 0x03 {
					return
				}
			case 0x8021:
				code := pppData[0]
				id := pppData[1]
				if code == 0x01 {
					sess.sendPPPControl(0x8021, append([]byte{0x02}, pppData[1:]...))
				} else if code == 0x03 && len(pppData) >= 10 {
					ip := pppData[6:10]
					sess.sendPPPControl(0x8021, []byte{0x01, id + 1, 0x00, 0x0a, 0x03, 0x06, ip[0], ip[1], ip[2], ip[3]})
				} else if code == 0x02 && len(pppData) >= 10 {
					sendCallConnected()
					addr := tcpip.AddrFromSlice(pppData[6:10])
					once.Do(func() {
						errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate] 隧道就绪 (%s) | 协议: MS-SSTP | 端口: %d | IP: %s", slotKey, activePort, addr.String()))
						ipReady <- addr
					})
				}
			case 0x0021:
				if len(pppData) >= 20 {
					if tot := int(binary.BigEndian.Uint16(pppData[2:4])); tot >= 20 && tot <= len(pppData) {
						pppData = pppData[:tot]
					}
					lastActiveNano.Store(time.Now().UnixNano())
					clampIPv4TCPMSSInPlace(pppData, 1320)
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
						Payload: buffer.MakeWithData(pppData),
					})
					ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
					pkt.DecRef()
				}
			}
		}
	}()

	go func() {
		defer markDead()
		var sstpHdr [8]byte
		sstpHdr[0], sstpHdr[1] = 0x10, 0x00
		sstpHdr[4], sstpHdr[5] = 0xff, 0x03
		sstpHdr[6], sstpHdr[7] = 0x00, 0x21

		writeOnePacket := func(pkt *stack.PacketBuffer) error {
			view := pkt.ToView()
			data := view.AsSlice()
			total := 8 + len(data)
			if total > 0x3FFF {
				view.Release()
				pkt.DecRef()
				return nil
			}
			clampIPv4TCPMSSInPlace(data, 1320)
			binary.BigEndian.PutUint16(sstpHdr[2:4], uint16(total))
			_, err := sess.bw.Write(sstpHdr[:])
			if err == nil {
				_, err = sess.bw.Write(data)
			}
			view.Release()
			pkt.DecRef()
			return err
		}

		for {
			pkt := ep.ReadContext(bgCtx)
			if pkt == nil {
				return
			}
			lastActiveNano.Store(time.Now().UnixNano())
			sess.writeMu.Lock()
			_ = tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
			err := writeOnePacket(pkt)
			for i := 0; i < 128 && err == nil; i++ {
				nextPkt := ep.Read()
				if nextPkt == nil {
					break
				}
				err = writeOnePacket(nextPkt)
			}
			if err == nil {
				err = sess.bw.Flush()
			}
			_ = tlsConn.SetWriteDeadline(time.Time{})
			sess.writeMu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	go func() {
		defer markDead()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				now := time.Now().UnixNano()
				if now-lastRxNano.Load() > int64(45*time.Second) || now-lastActiveNano.Load() > int64(600*time.Second) {
					return
				}
				if err := sess.writeFrame([]byte{0x10, 0x01, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00}); err != nil {
					return
				}
			}
		}
	}()

	var localIP tcpip.Address
	select {
	case localIP = <-ipReady:
	case <-sess.dead:
		markDead()
		return nil, activePort, false, fmt.Errorf("SSTP 握手中被服务端断开")
	case <-time.After(5500 * time.Millisecond):
		markDead()
		return nil, activePort, false, fmt.Errorf("SSTP PPP/IPCP 协商超时")
	}

	_ = s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localIP, PrefixLen: 8},
	}, stack.AddressProperties{})
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	handshakeSucceeded.Store(true)
	slotBackoff.Delete(slotKey)
	bindSlotSession(baseKey, slotKey, sess)
	return sess, activePort, false, nil
}

const (
	seTypeInt    uint32 = 0
	seTypeData   uint32 = 1
	seTypeStr    uint32 = 2
	seTypeUniStr uint32 = 3
	seTypeInt64  uint32 = 4
)

var seErrorNames = map[uint32]string{
	1: "connect failed", 2: "server is not VPN", 3: "disconnected", 4: "protocol error",
	7: "auth type not supported", 8: "hub not found", 9: "authentication failed",
	10: "hub stopping", 11: "session removed", 12: "access denied", 13: "session timeout",
	14: "invalid protocol", 15: "too many connection", 16: "hub is busy",
	20: "too many user session", 23: "internal error", 33: "not supported",
	63: "too many user", 105: "server can't accept", 109: "ip address denied",
}

func formatSEError(code uint32) error {
	if name, ok := seErrorNames[code]; ok {
		return fmt.Errorf("server error %d (%s)", code, name)
	}
	return fmt.Errorf("server error %d", code)
}

func softEtherSHA0(data []byte) [20]byte {
	h := [5]uint32{0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0}
	msg := append([]byte(nil), data...)
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0x00)
	}
	msg = binary.BigEndian.AppendUint64(msg, uint64(len(data))*8)

	var w [80]uint32
	for off := 0; off < len(msg); off += 64 {
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(msg[off+i*4:])
		}
		for i := 16; i < 80; i++ {
			w[i] = w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]
		}
		a, b, c, d, e := h[0], h[1], h[2], h[3], h[4]
		for i := 0; i < 80; i++ {
			var f, k uint32
			switch {
			case i < 20:
				f, k = (b&c)|(^b&d), 0x5A827999
			case i < 40:
				f, k = b^c^d, 0x6ED9EBA1
			case i < 60:
				f, k = (b&c)|(b&d)|(c&d), 0x8F1BBCDC
			default:
				f, k = b^c^d, 0xCA62C1D6
			}
			t := bits.RotateLeft32(a, 5) + f + e + k + w[i]
			a, b, c, d, e = t, a, bits.RotateLeft32(b, 30), c, d
		}
		h[0] += a
		h[1] += b
		h[2] += c
		h[3] += d
		h[4] += e
	}
	var out [20]byte
	for i, v := range h {
		binary.BigEndian.PutUint32(out[i*4:], v)
	}
	return out
}

func softEtherSecurePassword(username, password string, random []byte) [20]byte {
	upper := strings.Map(func(r rune) rune {
		if 'a' <= r && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, username)
	hashed := softEtherSHA0([]byte(password + upper))
	return softEtherSHA0(append(hashed[:], random...))
}

type seElement struct {
	name   string
	typ    uint32
	values []any
}

type sePack struct {
	elems []*seElement
}

func (p *sePack) find(name string) *seElement {
	for _, e := range p.elems {
		if strings.EqualFold(e.name, name) {
			return e
		}
	}
	return nil
}

func (p *sePack) set(name string, typ uint32, v any) {
	if e := p.find(name); e != nil {
		e.typ, e.values = typ, []any{v}
		return
	}
	p.elems = append(p.elems, &seElement{name: name, typ: typ, values: []any{v}})
}

func (p *sePack) addInt(name string, v uint32)  { p.set(name, seTypeInt, v) }
func (p *sePack) addData(name string, v []byte) { p.set(name, seTypeData, v) }
func (p *sePack) addStr(name string, v string)  { p.set(name, seTypeStr, v) }

func (p *sePack) getInt(name string) uint32 {
	e := p.find(name)
	if e == nil || e.typ != seTypeInt || len(e.values) == 0 {
		return 0
	}
	v, _ := e.values[0].(uint32)
	return v
}

func (p *sePack) getData(name string) []byte {
	e := p.find(name)
	if e == nil || e.typ != seTypeData || len(e.values) == 0 {
		return nil
	}
	v, _ := e.values[0].([]byte)
	return v
}

func (p *sePack) getStr(name string) string {
	e := p.find(name)
	if e == nil || e.typ != seTypeStr || len(e.values) == 0 {
		return ""
	}
	v, _ := e.values[0].(string)
	return v
}

func (p *sePack) marshal() []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(p.elems)))
	for _, e := range p.elems {
		b = binary.BigEndian.AppendUint32(b, uint32(len(e.name)+1))
		b = append(b, e.name...)
		b = binary.BigEndian.AppendUint32(b, e.typ)
		b = binary.BigEndian.AppendUint32(b, uint32(len(e.values)))
		for _, v := range e.values {
			switch e.typ {
			case seTypeInt:
				b = binary.BigEndian.AppendUint32(b, v.(uint32))
			case seTypeInt64:
				b = binary.BigEndian.AppendUint64(b, v.(uint64))
			case seTypeData:
				d := v.([]byte)
				b = binary.BigEndian.AppendUint32(b, uint32(len(d)))
				b = append(b, d...)
			case seTypeStr:
				s := v.(string)
				b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
				b = append(b, s...)
			case seTypeUniStr:
				s := v.(string)
				b = binary.BigEndian.AppendUint32(b, uint32(len(s)+1))
				b = append(b, s...)
				b = append(b, 0)
			}
		}
	}
	return b
}

func unmarshalSEPack(data []byte) (*sePack, error) {
	pos := 0
	u32 := func() (uint32, error) {
		if pos+4 > len(data) {
			return 0, fmt.Errorf("pack truncated")
		}
		v := binary.BigEndian.Uint32(data[pos : pos+4])
		pos += 4
		return v, nil
	}
	n, err := u32()
	if err != nil {
		return nil, err
	}
	if n > 4096 {
		return nil, fmt.Errorf("pack too many elements: %d", n)
	}
	p := &sePack{}
	for i := uint32(0); i < n; i++ {
		nameLen, err := u32()
		if err != nil || nameLen == 0 || pos+int(nameLen)-1 > len(data) {
			return nil, fmt.Errorf("pack invalid element name")
		}
		name := string(data[pos : pos+int(nameLen)-1])
		pos += int(nameLen) - 1

		typ, err := u32()
		if err != nil {
			return nil, err
		}
		num, err := u32()
		if err != nil || num == 0 || num > 4096 {
			return nil, fmt.Errorf("pack invalid value count")
		}
		e := &seElement{name: name, typ: typ, values: make([]any, 0, num)}
		for j := uint32(0); j < num; j++ {
			switch typ {
			case seTypeInt:
				v, err := u32()
				if err != nil {
					return nil, err
				}
				e.values = append(e.values, v)
			case seTypeInt64:
				if pos+8 > len(data) {
					return nil, fmt.Errorf("pack truncated int64")
				}
				v := binary.BigEndian.Uint64(data[pos : pos+8])
				pos += 8
				e.values = append(e.values, v)
			case seTypeData, seTypeStr, seTypeUniStr:
				sz, err := u32()
				if err != nil || sz > 16*1024*1024 || pos+int(sz) > len(data) {
					return nil, fmt.Errorf("pack invalid data len")
				}
				d := data[pos : pos+int(sz)]
				pos += int(sz)
				if typ == seTypeData {
					e.values = append(e.values, append([]byte(nil), d...))
				} else if typ == seTypeStr {
					e.values = append(e.values, string(d))
				} else {
					e.values = append(e.values, strings.TrimRight(string(d), "\x00"))
				}
			default:
				return nil, fmt.Errorf("pack unknown type %d", typ)
			}
		}
		p.elems = append(p.elems, e)
	}
	return p, nil
}

func writeSEHTTP(w io.Writer, path, host, contentType string, body []byte) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(http.TimeFormat))
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	b.WriteString("Keep-Alive: timeout=15; max=19\r\nConnection: Keep-Alive\r\n")
	fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	b.Write(body)
	_, err := w.Write(b.Bytes())
	return err
}

func readSEPackResponse(br *bufio.Reader) (*sePack, error) {
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http status %s", resp.Status)
	}
	n, err := strconv.Atoi(resp.Header.Get("Content-Length"))
	if err != nil || n <= 0 || n > 16*1024*1024 {
		return nil, fmt.Errorf("invalid content-length %q", resp.Header.Get("Content-Length"))
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(resp.Body, raw); err != nil {
		return nil, err
	}
	return unmarshalSEPack(raw)
}

func buildSELoginPack(uniqueID, random []byte, enableUDP bool, cliKeyV1 [20]byte, cliKeyV2 [128]byte, cliPort uint32, hubName string) []byte {
	if hubName == "" {
		hubName = "VPNGATE"
	}
	p := &sePack{}
	p.addStr("method", "login")
	p.addStr("hubname", hubName)
	p.addStr("username", "vpn")
	p.addInt("authtype", 1)
	sp := softEtherSecurePassword("vpn", "vpn", random)
	p.addData("secure_password", sp[:])
	p.addInt("use_encrypt", 1)
	p.addInt("use_compress", 0)
	if enableUDP {
		p.addInt("max_connection", 1)
		p.addInt("use_udp_acceleration", 1)
		p.addInt("udp_acceleration_max_version", 2)
		p.addInt("udp_acceleration_use_encryption", 1)
		p.addInt("udp_acceleration_client_ip", 0)
		p.addInt("udp_acceleration_client_port", cliPort)
		p.addData("udp_acceleration_client_key", cliKeyV1[:])
		p.addData("udp_acceleration_client_key_v2", cliKeyV2[:])
	} else {
		p.addInt("max_connection", 4)
		p.addInt("use_udp_acceleration", 0)
	}
	p.addInt("half_connection", 0)
	p.addInt("qos", 1)
	p.addInt("protocol", 0)

	const clientStr = "secon SoftEther Compatible Client"
	p.addStr("hello", clientStr)
	p.addInt("version", 502)
	p.addInt("build", 5187)
	p.addStr("client_str", clientStr)
	p.addInt("client_ver", 502)
	p.addInt("client_build", 5187)
	p.addInt("client_id", 0)
	p.addData("unique_id", uniqueID)
	return p.marshal()
}

func buildSEAdditionalConnectPack(sessionKey []byte) []byte {
	p := &sePack{}
	p.addStr("method", "additional_connect")
	p.addData("session_key", sessionKey)
	const clientStr = "secon SoftEther Compatible Client"
	p.addStr("client_str", clientStr)
	p.addInt("client_ver", 502)
	p.addInt("client_build", 5187)
	return p.marshal()
}

func computeIPv4Checksum(ip []byte) uint16 {
	var sum uint32
	for i := 0; i < len(ip); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func computeUDPChecksum(srcIP, dstIP, udp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2])) + uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2])) + uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += 17 + uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		return 0xFFFF
	}
	return cs
}

func buildDHCPFrame(msgType byte, xid uint32, myMAC [6]byte, reqIP, serverIP []byte) []byte {
	bootp := make([]byte, 300)
	bootp[0], bootp[1], bootp[2] = 1, 1, 6
	binary.BigEndian.PutUint32(bootp[4:8], xid)
	binary.BigEndian.PutUint16(bootp[10:12], 0x8000)
	copy(bootp[28:34], myMAC[:])
	bootp[236], bootp[237], bootp[238], bootp[239] = 99, 130, 83, 99
	idx := 240
	bootp[idx], bootp[idx+1], bootp[idx+2] = 53, 1, msgType
	idx += 3
	if len(reqIP) == 4 {
		bootp[idx], bootp[idx+1] = 50, 4
		copy(bootp[idx+2:idx+6], reqIP)
		idx += 6
	}
	if len(serverIP) == 4 {
		bootp[idx], bootp[idx+1] = 54, 4
		copy(bootp[idx+2:idx+6], serverIP)
		idx += 6
	}
	bootp[idx], bootp[idx+1], bootp[idx+2], bootp[idx+3], bootp[idx+4] = 55, 3, 1, 3, 6
	bootp[idx+5] = 255
	bootp = bootp[:idx+6]

	udpLen := 8 + len(bootp)
	ipLen := 20 + udpLen
	eth := make([]byte, 14+ipLen)
	for i := 0; i < 6; i++ {
		eth[i] = 0xff
	}
	copy(eth[6:12], myMAC[:])
	eth[12], eth[13] = 0x08, 0x00

	ip := eth[14 : 14+20]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8], ip[9] = 64, 17
	ip[16], ip[17], ip[18], ip[19] = 255, 255, 255, 255
	binary.BigEndian.PutUint16(ip[10:12], computeIPv4Checksum(ip))

	udpSeg := eth[34:]
	binary.BigEndian.PutUint16(udpSeg[0:2], 68)
	binary.BigEndian.PutUint16(udpSeg[2:4], 67)
	binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpLen))
	copy(udpSeg[8:], bootp)
	binary.BigEndian.PutUint16(udpSeg[6:8], computeUDPChecksum(ip[12:16], ip[16:20], udpSeg))
	return eth
}

func buildARPFrame(op uint16, srcMAC [6]byte, srcIP [4]byte, dstMAC [6]byte, dstIP [4]byte) []byte {
	var f [42]byte
	if op == 1 {
		copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	} else {
		copy(f[0:6], dstMAC[:])
	}
	copy(f[6:12], srcMAC[:])
	f[12], f[13] = 0x08, 0x06
	binary.BigEndian.PutUint16(f[14:16], 1)
	binary.BigEndian.PutUint16(f[16:18], 0x0800)
	f[18], f[19] = 6, 4
	binary.BigEndian.PutUint16(f[20:22], op)
	copy(f[22:28], srcMAC[:])
	copy(f[28:32], srcIP[:])
	copy(f[32:38], dstMAC[:])
	copy(f[38:42], dstIP[:])
	return f[:]
}

func parseSENatTPort(ka []byte) uint16 {
	const sig = "NATT_MY_PORT"
	idx := bytes.Index(ka, []byte(sig))
	if idx < 0 {
		return 0
	}
	tail := ka[idx+len(sig):]
	if len(tail) < 2 {
		return 0
	}
	// 4 字节大端 uint32 (0x00, 0x00, hi, lo)
	if len(tail) >= 4 && tail[0] == 0 && tail[1] == 0 {
		if p := binary.BigEndian.Uint16(tail[2:4]); p > 0 {
			return p
		}
	}
	// ASCII 十进制格式 (如 "NATT_MY_PORT40003" 或 "NATT_MY_PORT=40003")
	hasSep := tail[0] == '=' || tail[0] == ':' || tail[0] == ' '
	start := 0
	if hasSep {
		start = 1
	}
	end := start
	for end < len(tail) && end-start < 5 && tail[end] >= '0' && tail[end] <= '9' {
		end++
	}
	digits := end - start
	if digits >= 1 {
		terminated := end == len(tail) || tail[end] == 0 || tail[end] == ',' || tail[end] == ';' || tail[end] == ' ' || tail[end] == '\r' || tail[end] == '\n'
		if hasSep || digits >= 4 || (digits >= 3 && terminated) {
			if v, err := strconv.Atoi(string(tail[start:end])); err == nil && v > 0 && v <= 65535 {
				return uint16(v)
			}
		}
	}
	// 2 字节大端 uint16
	if p := binary.BigEndian.Uint16(tail[0:2]); p > 0 {
		return p
	}
	return 0
}

func (sess *sstpSession) startSEUDPReadLoop(u *seUDPAccel, udpConn net.Conn) {
	go func() {
		defer func() {
			_ = udpConn.Close()
			if u.getConn() == udpConn {
				u.close()
				if sess.seUDPOnly && sess.markDead != nil {
					sess.markDead()
				}
			}
		}()
		rxBuf := make([]byte, 4096)
		consecErr := 0
		for {
			n, rErr := udpConn.Read(rxBuf)
			if rErr != nil {
				if u.closed.Load() || !isAlive(sess) || u.getConn() != udpConn || stderrors.Is(rErr, stdnet.ErrClosed) || stderrors.Is(rErr, io.EOF) {
					return
				}
				consecErr++
				if consecErr > 15 {
					return
				}
				time.Sleep(80 * time.Millisecond)
				continue
			}
			consecErr = 0
			_, compFlag, eth, ok := u.decryptPacket(rxBuf[:n])
			if !ok {
				continue
			}
			now := time.Now().UnixNano()
			u.lastRxNano.Store(now)
			sess.seLastRxNano.Store(now)
			u.ready.Store(true)
			u.readyOnce.Do(func() {
				go func() {
					_ = u.sendFrame(nil)
				}()
				close(u.readyCh)
				errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL-UDP] 原生 UDP 加速已激活 (%s) | 版本: V%d | 明文:%v | Fast:%v | UDP端口: %d", sess.seSlotKey, u.version, u.plainText, u.fastDetect, u.getServerPort()))
			})
			if len(eth) > 0 && compFlag == 0 && sess.seFrameHandler != nil {
				sess.seFrameHandler(eth)
			}
		}
	}()
}

func (sess *sstpSession) trySwitchSEUDPPort(newPort uint16) {
	u := sess.seUDP
	if u == nil || newPort == 0 || u.closed.Load() || !isAlive(sess) {
		return
	}
	if u.ready.Load() && time.Now().UnixNano()-u.lastRxNano.Load() < int64(3*time.Second) {
		return
	}
	u.writeMu.Lock()
	if u.closed.Load() || u.serverPort == newPort || u.dialer == nil || u.connCtx == nil {
		u.writeMu.Unlock()
		return
	}
	if u.triedPorts == nil {
		u.triedPorts = make(map[uint16]bool)
	}
	if u.triedPorts[newPort] {
		u.writeMu.Unlock()
		return
	}
	u.triedPorts[newPort] = true
	oldPort := u.serverPort
	ctx := u.connCtx
	dest := u.serverDest
	dialer := u.dialer
	u.writeMu.Unlock()

	go func() {
		udpDest := net.UDPDestination(dest.Address, net.Port(newPort))
		newConn, err := dialer.Dial(ctx, udpDest)
		if err != nil {
			errors.LogWarning(context.Background(), fmt.Sprintf("[VPNGate-SSL-UDP] NAT-T 切换 UDP 端口 %d->%d 拨号失败: %v", oldPort, newPort, err))
			return
		}
		trySetUDPBuffers(newConn, 8*1024*1024)

		u.writeMu.Lock()
		if u.closed.Load() || !isAlive(sess) || (u.ready.Load() && time.Now().UnixNano()-u.lastRxNano.Load() < int64(3*time.Second)) {
			u.writeMu.Unlock()
			_ = newConn.Close()
			return
		}
		oldConn := u.conn
		u.conn = newConn
		u.serverPort = newPort
		u.writeMu.Unlock()

		errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL-UDP] 收到 NAT-T 端口通告，切换 UDP 端口: %d -> %d (%s)", oldPort, newPort, sess.seSlotKey))
		sess.startSEUDPReadLoop(u, newConn)
		if oldConn != nil {
			_ = oldConn.Close()
		}
		_ = u.sendFrame(nil)
	}()
}

func (sess *sstpSession) startSEUDPAccel(connCtx context.Context, serverDest net.Destination, dialer internet.Dialer, u *seUDPAccel) error {
	udpDest := net.UDPDestination(serverDest.Address, net.Port(u.serverPort))
	udpConn, err := dialer.Dial(connCtx, udpDest)
	if err != nil {
		u.close()
		return fmt.Errorf("UDP 拨号 %s 失败: %w", udpDest.String(), err)
	}
	trySetUDPBuffers(udpConn, 8*1024*1024)

	u.writeMu.Lock()
	u.conn = udpConn
	u.connCtx = connCtx
	u.serverDest = serverDest
	u.dialer = dialer
	u.triedPorts = map[uint16]bool{u.serverPort: true}
	u.writeMu.Unlock()

	sess.startSEUDPReadLoop(u, udpConn)

	go func() {
		for i := 0; i < 55; i++ {
			if u.closed.Load() || !isAlive(sess) {
				return
			}
			if u.ready.Load() {
				break
			}
			_ = u.sendFrame(nil)
			time.Sleep(150 * time.Millisecond)
		}

		kaInterval := 600 * time.Millisecond
		kaTimeout := 20 * time.Second
		if u.fastDetect {
			kaInterval = 500 * time.Millisecond
			kaTimeout = 18 * time.Second
		}

		ticker := time.NewTicker(kaInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				if u.closed.Load() {
					return
				}
				if u.ready.Load() && time.Now().UnixNano()-u.lastRxNano.Load() > int64(kaTimeout) {
					if !sess.seRetiring.Load() {
						errors.LogWarning(context.Background(), fmt.Sprintf("[VPNGate-SSL-UDP] UDP 连续 %v 无响应，断开会话 (%s)", kaTimeout, sess.seSlotKey))
					}
					u.close()
					if sess.seUDPOnly && sess.markDead != nil {
						sess.markDead()
					}
					return
				}
				if err := u.sendFrame(nil); err != nil {
					u.close()
					if sess.seUDPOnly && sess.markDead != nil {
						sess.markDead()
					}
					return
				}
			}
		}
	}()
	return nil
}

func (sess *sstpSession) runSEReceiveLoop(pipe *sePipe) {
	defer sess.removeSEPipe(pipe)

	var hdr [4]byte
	rxBuf := make([]byte, 65536)
	br := pipe.br

	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		now := time.Now().UnixNano()
		sess.seLastRxNano.Store(now)
		pipe.lastRxNano.Store(now)
		numPkts := binary.BigEndian.Uint32(hdr[:])

		if numPkts == 0xFFFFFFFF {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			kaLen := binary.BigEndian.Uint32(hdr[:])
			if kaLen > 65536 {
				return
			}
			if kaLen > 0 {
				if sess.seUDP != nil && kaLen <= 4096 {
					kaBuf := rxBuf[:kaLen]
					if _, err := io.ReadFull(br, kaBuf); err != nil {
						return
					}
					if natPort := parseSENatTPort(kaBuf); natPort > 0 {
						sess.trySwitchSEUDPPort(natPort)
					}
				} else {
					if _, err := io.CopyN(io.Discard, br, int64(kaLen)); err != nil {
						return
					}
				}
			}
			continue
		}
		if numPkts == 0 {
			continue
		}
		if numPkts > 1024 {
			return
		}

		for i := uint32(0); i < numPkts; i++ {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			pktLen := binary.BigEndian.Uint32(hdr[:])
			if pktLen == 0 || pktLen > 65536 {
				return
			}
			eth := rxBuf[:pktLen]
			if _, err := io.ReadFull(br, eth); err != nil {
				return
			}
			if sess.seFrameHandler != nil {
				sess.seFrameHandler(eth)
			}
		}
	}
}

func (sess *sstpSession) runSEKeepaliveLoop(pipe *sePipe) {
	defer sess.removeSEPipe(pipe)

	var kaFrame [8 + 32]byte
	binary.BigEndian.PutUint32(kaFrame[0:4], 0xFFFFFFFF)
	binary.BigEndian.PutUint32(kaFrame[4:8], 32)
	_, _ = rand.Read(kaFrame[8:])

	kaTimeout := sess.seKATimeout
	if kaTimeout <= 0 {
		kaTimeout = 30 * time.Second
	}
	kaInterval := kaTimeout / 4
	if kaInterval < 3*time.Second {
		kaInterval = 3 * time.Second
	} else if kaInterval > 10*time.Second {
		kaInterval = 10 * time.Second
	}

	ticker := time.NewTicker(kaInterval)
	defer ticker.Stop()
	for {
		select {
		case <-sess.dead:
			return
		case <-ticker.C:
			if pipe.closed.Load() {
				return
			}
			if (sess.seUDP == nil || !sess.seUDP.isReady()) && time.Now().UnixNano()-pipe.lastRxNano.Load() > int64(kaTimeout+10*time.Second) {
				return
			}
			if err := pipe.writeFrame(kaFrame[:]); err != nil {
				return
			}
		}
	}
}

func (sess *sstpSession) ensureSEElasticManager(serverDest net.Destination, dialer internet.Dialer) {
	if !sess.isSoftEther || len(sess.seSessionKey) != 20 || sess.seMaxConns <= 1 || sess.seUDP != nil || sess.seUDPOnly {
		return
	}
	sess.seMgrOnce.Do(func() {
		go func() {
			target := sess.seMaxConns
			consecFails := 0

			tryFillToTarget := func() {
				need := target - sess.activeSEPipeCount()
				if need <= 0 || !isAlive(sess) || consecFails >= 3 {
					return
				}
				var wg sync.WaitGroup
				var okCnt atomic.Int32
				for i := 0; i < need; i++ {
					wg.Add(1)
					go func(idx int) {
						defer wg.Done()
						if idx > 0 {
							select {
							case <-time.After(time.Duration(idx) * 120 * time.Millisecond):
							case <-sess.dead:
								return
							}
						}
						if !isAlive(sess) || sess.activeSEPipeCount() >= target {
							return
						}
						if sess.dialSoftEtherAdditionalPipe(serverDest, dialer) {
							okCnt.Add(1)
						}
					}(i)
				}
				wg.Wait()
				if okCnt.Load() > 0 {
					consecFails = 0
				} else {
					consecFails++
				}
			}

			tryFillToTarget()

			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-sess.dead:
					return
				case <-sess.seHealCh:
					select {
					case <-time.After(300 * time.Millisecond):
					case <-sess.dead:
						return
					}
					consecFails = 0
					tryFillToTarget()
				case <-ticker.C:
					if sess.activeSEPipeCount() < target {
						if consecFails > 0 {
							consecFails--
						}
						tryFillToTarget()
					}
				}
			}
		}()
	})
}

func (sess *sstpSession) dialSoftEtherAdditionalPipe(serverDest net.Destination, dialer internet.Dialer) bool {
	if !isAlive(sess) {
		return false
	}
	pipeCtx, pipeCancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-sess.dead:
			pipeCancel()
		case <-pipeCtx.Done():
		}
	}()

	dest := net.TCPDestination(serverDest.Address, sess.seActivePort)
	rawConn, tlsConn, err := dialTLSWatchdog(pipeCtx, dialer, dest, sess.seSNIHost, 6500*time.Millisecond)
	if err != nil {
		pipeCancel()
		return false
	}

	br := bufio.NewReaderSize(tlsConn, 262144)

	var helloPack *sePack
	err = RunWithWatchdog(rawConn, 5500*time.Millisecond, func() error {
		if wErr := writeSEHTTP(tlsConn, "/vpnsvc/connect.cgi", sess.seHost, "image/jpeg", []byte("VPNCONNECT")); wErr != nil {
			return wErr
		}
		var rErr error
		helloPack, rErr = readSEPackResponse(br)
		return rErr
	})
	if err != nil || helloPack.getInt("error") != 0 {
		_ = rawConn.Close()
		pipeCancel()
		return false
	}

	addBytes := buildSEAdditionalConnectPack(sess.seSessionKey)
	var addPack *sePack
	err = RunWithWatchdog(rawConn, 6500*time.Millisecond, func() error {
		if wErr := writeSEHTTP(tlsConn, "/vpnsvc/vpn.cgi", sess.seHost, "application/octet-stream", addBytes); wErr != nil {
			return wErr
		}
		for i := 0; i < 20; i++ {
			ap, rErr := readSEPackResponse(br)
			if rErr != nil {
				return rErr
			}
			if ap.getInt("noop") != 2 {
				addPack = ap
				return nil
			}
		}
		return fmt.Errorf("too many noop")
	})
	if err != nil || addPack == nil || addPack.getInt("error") != 0 {
		_ = rawConn.Close()
		pipeCancel()
		return false
	}

	dir := addPack.getInt("direction")
	pipe := &sePipe{
		rawConn:   rawConn,
		tlsConn:   tlsConn,
		br:        br,
		bw:        bufio.NewWriterSize(tlsConn, 262144),
		direction: dir,
	}
	pipe.lastRxNano.Store(time.Now().UnixNano())

	if !isAlive(sess) {
		pipe.close()
		pipeCancel()
		return false
	}

	totalPipes := sess.addSEPipe(pipe)
	if pipe.closed.Load() {
		pipeCancel()
		return false
	}

	errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL] 弹性管道已挂载 (%s) | 活跃管道: %d/%d | dir=%d", sess.seSlotKey, totalPipes, sess.seMaxConns, dir))

	go func() {
		sess.runSEReceiveLoop(pipe)
		pipeCancel()
	}()
	go sess.runSEKeepaliveLoop(pipe)
	return true
}

func (sess *sstpSession) startSERoamPrewarmWatcher(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string) {
	if !sess.isSoftEther {
		return
	}
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				if sess.seRetiring.Load() || !isAlive(sess) {
					return
				}
				curGen := errors.WGRoamGen.Load()
				if curGen == sess.seRoamGen {
					continue
				}
				// 主隧道已失活时让常规重连接管，禁止 HotSwap 并发抢通道
				if sess.seUDPOnly && (sess.seUDP == nil || !sess.seUDP.isReady()) {
					sess.seRoamGen = curGen
					continue
				}
				// 等待 1.5s 让外层 WireGuard 在新端口完成 Rekey 握手与 0 延迟确认
				select {
				case <-time.After(1500 * time.Millisecond):
				case <-sess.dead:
					return
				}
				if sess.seRetiring.Load() || !isAlive(sess) {
					return
				}
				var newSess *sstpSession
				var err error
				for attempt := 0; attempt < 1; attempt++ {
					if sess.seRetiring.Load() || !isAlive(sess) {
						return
					}
					newSess, _, err = dialSoftEtherNativeSessionEx(serverDest, dialer, baseKey, slotKey, sess.seActivePort, sess.seUDPOnly, false)
					if err == nil && newSess != nil {
						break
					}
					errors.LogWarning(context.Background(), fmt.Sprintf("[VPNGate-HotSwap] 漫游后新隧道预热失败 (第%d次): %v", attempt+1, err))
				}
				if err != nil || newSess == nil {
					sess.seRoamGen = errors.WGRoamGen.Load()
					continue
				}
				sessMu.Lock()
				cur := sessPool[slotKey]
				if cur == sess || cur == nil || !isAlive(cur) {
					sessPool[slotKey] = newSess
					fastSessMap.Store(slotKey, newSess)
					sessMu.Unlock()
				} else {
					sessMu.Unlock()
					newSess.markDead()
					return
				}
				sess.seRetiring.Store(true)
				errors.LogWarning(context.Background(), fmt.Sprintf("[VPNGate-HotSwap] 检测到外层漫游，新隧道已预热并无缝接管 (%s) | 旧隧道 18s 后静默回收", slotKey))
				// 旧隧道继续承载在途流量 18s（抢在 +35s 服务端看门狗之前主动平滑回收）
				time.AfterFunc(18*time.Second, func() {
					if sess.markDead != nil {
						sess.markDead()
					}
				})
				return
			}
		}
	}()
}

func dialSoftEtherNativeSession(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, knownPort net.Port, enableUDP bool) (*sstpSession, net.Port, error) {
	return dialSoftEtherNativeSessionEx(serverDest, dialer, baseKey, slotKey, knownPort, enableUDP, true)
}

func dialSoftEtherNativeSessionEx(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, knownPort net.Port, enableUDP bool, autoBind bool) (*sstpSession, net.Port, error) {
	sess, port, err := dialSoftEtherNativeSessionWithHub(serverDest, dialer, baseKey, slotKey, knownPort, enableUDP, "VPNGATE", autoBind)
	if err != nil && strings.Contains(err.Error(), "阶段[1-TLS]") && strings.Contains(err.Error(), "deadline exceeded") {
		errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL] %s 首次 TLS 超时（可能受前置握手延迟影响），立即补拨重试 1 次", serverDest.String()))
		sess, port, err = dialSoftEtherNativeSessionWithHub(serverDest, dialer, baseKey, slotKey, knownPort, enableUDP, "VPNGATE", autoBind)
	}
	if err != nil && strings.Contains(err.Error(), "server error 8") {
		errors.LogInfo(context.Background(), fmt.Sprintf("[VPNGate-SSL] %s 未找到 Hub VPNGATE，自动改用默认 Hub VPN 重试", serverDest.String()))
		return dialSoftEtherNativeSessionWithHub(serverDest, dialer, baseKey, slotKey, port, enableUDP, "VPN", autoBind)
	}
	return sess, port, err
}

func dialSoftEtherNativeSessionWithHub(serverDest net.Destination, dialer internet.Dialer, baseKey, slotKey string, knownPort net.Port, enableUDP bool, hubName string, autoBind bool) (*sstpSession, net.Port, error) {
	bgCtx := context.Background()
	roamGen := errors.WGRoamGen.Load()
	connCtx, connCancel := context.WithCancel(bgCtx)
	var handshakeSucceeded atomic.Bool
	defer func() {
		if !handshakeSucceeded.Load() {
			connCancel()
		}
	}()

	host := serverDest.Address.String()
	sniHost := host
	if serverDest.Address.Family().IsIP() {
		sniHost = ""
	}

	var rawConn net.Conn
	var tlsConn *tls.Conn
	var activePort net.Port
	var err error

	if knownPort != 0 {
		activePort = knownPort
		rawConn, tlsConn, err = dialTLSWatchdog(connCtx, dialer, net.TCPDestination(serverDest.Address, knownPort), sniHost, 6500*time.Millisecond)
	} else {
		rawConn, tlsConn, activePort, err = dialTLSSerialCandidate(connCtx, dialer, serverDest, sniHost)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("阶段[1-TLS]: %w", err)
	}

	br := bufio.NewReaderSize(tlsConn, 262144)

	var helloPack *sePack
	err = RunWithWatchdog(rawConn, 6000*time.Millisecond, func() error {
		if wErr := writeSEHTTP(tlsConn, "/vpnsvc/connect.cgi", host, "image/jpeg", []byte("VPNCONNECT")); wErr != nil {
			return wErr
		}
		var rErr error
		helloPack, rErr = readSEPackResponse(br)
		return rErr
	})
	if err != nil {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[2-connect.cgi]: %w", err)
	}
	if code := helloPack.getInt("error"); code != 0 {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[2-hello]: %w", formatSEError(code))
	}
	randomBytes := helloPack.getData("random")
	if helloPack.getStr("hello") == "" || len(randomBytes) != 20 {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[2-hello]: 非 SoftEther 服务端 (randomLen=%d)", len(randomBytes))
	}

	uniqueID := make([]byte, 20)
	_, _ = rand.Read(uniqueID)
	var cliKeyV1 [20]byte
	var cliKeyV2 [128]byte
	var portRand [4]byte
	_, _ = rand.Read(cliKeyV1[:])
	_, _ = rand.Read(cliKeyV2[:])
	_, _ = rand.Read(portRand[:])
	cliPort := 10000 + (binary.BigEndian.Uint32(portRand[:]) % 50000)

	loginBytes := buildSELoginPack(uniqueID, randomBytes, enableUDP, cliKeyV1, cliKeyV2, cliPort, hubName)

	var welcomePack *sePack
	err = RunWithWatchdog(rawConn, 7500*time.Millisecond, func() error {
		if wErr := writeSEHTTP(tlsConn, "/vpnsvc/vpn.cgi", host, "application/octet-stream", loginBytes); wErr != nil {
			return wErr
		}
		for i := 0; i < 30; i++ {
			wp, rErr := readSEPackResponse(br)
			if rErr != nil {
				return rErr
			}
			if wp.getInt("noop") != 2 {
				welcomePack = wp
				return nil
			}
		}
		return fmt.Errorf("too many noop packets")
	})
	if err != nil {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[3-vpn.cgi]: %w", err)
	}
	if code := welcomePack.getInt("error"); code != 0 {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[3-auth]: %w", formatSEError(code))
	}
	if welcomePack.getInt("Redirect") != 0 {
		_ = rawConn.Close()
		return nil, activePort, fmt.Errorf("阶段[3-auth]: cluster redirect 不支持")
	}

	kaTimeout := time.Duration(welcomePack.getInt("timeout")) * time.Millisecond
	if kaTimeout <= 0 {
		kaTimeout = 30 * time.Second
	}

	sessionKey := append([]byte(nil), welcomePack.getData("session_key")...)
	maxConns := int(welcomePack.getInt("max_connection"))
	if maxConns < 1 {
		maxConns = 1
	} else if maxConns > 4 {
		maxConns = 4
	}

	var udpAccel *seUDPAccel
	if enableUDP {
		if welcomePack.getInt("use_udp_acceleration") == 0 {
			_ = rawConn.Close()
			return nil, activePort, fmt.Errorf("服务端未开启 UDP 加速 (flag=0, port=%d, ver=%d)",
				welcomePack.getInt("udp_acceleration_server_port"),
				welcomePack.getInt("udp_acceleration_version"))
		}
		srvPort := welcomePack.getInt("udp_acceleration_server_port")
		srvCookie := welcomePack.getInt("udp_acceleration_server_cookie")
		srvCliCookie := welcomePack.getInt("udp_acceleration_client_cookie")
		ver := welcomePack.getInt("udp_acceleration_version")
		if ver == 0 {
			ver = 1
		}
		plainText := welcomePack.find("udp_acceleration_use_encryption") != nil &&
			welcomePack.getInt("udp_acceleration_use_encryption") == 0
		fastDetect := welcomePack.getInt("udp_acceleration_fast_disconnect_detect") != 0

		if srvPort == 0 || srvPort > 65535 || srvCookie == 0 || srvCliCookie == 0 {
			_ = rawConn.Close()
			return nil, activePort, fmt.Errorf("UDP 加速参数无效 (port=%d, ver=%d, srvCookie=%d, cliCookie=%d)",
				srvPort, ver, srvCookie, srvCliCookie)
		}
		u := &seUDPAccel{
			version:      ver,
			plainText:    plainText,
			fastDetect:   fastDetect,
			serverPort:   uint16(srvPort),
			serverCookie: srvCookie,
			clientCookie: srvCliCookie,
			clientKeyV1:  cliKeyV1,
			startNano:    time.Now().UnixNano(),
			readyCh:      make(chan struct{}),
		}
		_, _ = rand.Read(u.noncePrefix[:])

		srvKeyV2 := welcomePack.getData("udp_acceleration_server_key_v2")
		srvKeyV1 := welcomePack.getData("udp_acceleration_server_key")
		okKey := false
		if plainText {
			okKey = true
		} else if ver >= 2 && len(srvKeyV2) >= 32 {
			aSend, e1 := chacha20poly1305.New(cliKeyV2[:32])
			aRecv, e2 := chacha20poly1305.New(srvKeyV2[:32])
			if e1 == nil && e2 == nil {
				u.version = 2
				u.aeadSend = aSend
				u.aeadRecv = aRecv
				okKey = true
			}
		} else if len(srvKeyV1) == 20 {
			u.version = 1
			copy(u.serverKeyV1[:], srvKeyV1)
			okKey = true
		}
		if !okKey {
			_ = rawConn.Close()
			return nil, activePort, fmt.Errorf("UDP 加速密钥无效 (ver=%d, v2Len=%d, v1Len=%d)", ver, len(srvKeyV2), len(srvKeyV1))
		}
		udpAccel = u
		maxConns = 1
	}

	mtu, mss := uint32(1360), uint16(1320)
	if udpAccel != nil {
		mtu, mss = 1160, 1120
	}
	s, ep, err := newGVisorStack(mtu)
	if err != nil {
		_ = rawConn.Close()
		return nil, activePort, err
	}

	var myMAC [6]byte
	_, _ = rand.Read(myMAC[:])
	myMAC[0] = (myMAC[0] & 0xfe) | 0x02
	var defaultGW [6]byte
	for i := 0; i < 6; i++ {
		defaultGW[i] = 0xff
	}

	nowNano := time.Now().UnixNano()
	initPipe := &sePipe{
		rawConn:   rawConn,
		tlsConn:   tlsConn,
		br:        br,
		bw:        bufio.NewWriterSize(tlsConn, 262144),
		direction: 0,
	}
	initPipe.lastRxNano.Store(nowNano)

	sess := &sstpSession{
		s:            s,
		rawConn:      rawConn,
		tlsConn:      tlsConn,
		bw:           initPipe.bw,
		dead:         make(chan struct{}),
		isSoftEther:  true,
		myMAC:        myMAC,
		seSlotKey:    slotKey,
		seHost:       host,
		seSNIHost:    sniHost,
		seActivePort: activePort,
		seSessionKey: sessionKey,
		seMaxConns:   maxConns,
		seKATimeout:  kaTimeout,
		seHealCh:     make(chan struct{}, 4),
		sePipes:      []*sePipe{initPipe},
		seUDP:        udpAccel,
		seUDPOnly:    enableUDP,
		seRoamGen:    roamGen,
	}
	sess.gwMAC.Store(defaultGW)

	sess.seLastRxNano.Store(nowNano)
	sess.seLastActiveNano.Store(nowNano)

	type dhcpLease struct {
		ip        tcpip.Address
		prefixLen int
	}
	ipReady := make(chan dhcpLease, 1)
	var once sync.Once
	var deadOnce sync.Once
	var assignedIP, gatewayIP [4]byte
	var hasIP, offerReceived, gwARPResolved atomic.Bool

	markDead := func() {
		deadOnce.Do(func() {
			close(sess.dead)
			unbindSlotSession(baseKey, slotKey, sess)
			if sess.seUDP != nil {
				sess.seUDP.close()
			}
			sess.closeAllSEPipes()
			connCancel()
			s.Close()
			go sess.closeDoT()
		})
	}
	sess.markDead = markDead

	xidBytes := make([]byte, 4)
	_, _ = rand.Read(xidBytes)
	dhcpXid := binary.BigEndian.Uint32(xidBytes)

	sess.seFrameHandler = func(eth []byte) {
		if len(eth) < 14 {
			return
		}
		etherType := binary.BigEndian.Uint16(eth[12:14])
		if etherType == 0x0806 && len(eth) >= 42 {
			arpOp := binary.BigEndian.Uint16(eth[20:22])
			if arpOp == 1 && hasIP.Load() && bytes.Equal(eth[38:42], assignedIP[:]) {
				var dstMAC [6]byte
				var dstIP [4]byte
				copy(dstMAC[:], eth[22:28])
				copy(dstIP[:], eth[28:32])
				_ = sess.writeSoftEtherFrames([][]byte{buildARPFrame(2, myMAC, assignedIP, dstMAC, dstIP)})
			} else if arpOp == 2 && hasIP.Load() && bytes.Equal(eth[28:32], gatewayIP[:]) {
				var realGW [6]byte
				copy(realGW[:], eth[22:28])
				sess.gwMAC.Store(realGW)
				gwARPResolved.Store(true)
			}
			return
		}
		if etherType != 0x0800 {
			return
		}
		ipPkt := eth[14:]
		if len(ipPkt) < 20 {
			return
		}
		if tot := int(binary.BigEndian.Uint16(ipPkt[2:4])); tot >= 20 && tot <= len(ipPkt) {
			ipPkt = ipPkt[:tot]
		}
		if ipPkt[9] == 17 {
			ihl := int(ipPkt[0]&0x0f) * 4
			if ihl >= 20 && len(ipPkt) >= ihl+8+240 {
				srcPort := binary.BigEndian.Uint16(ipPkt[ihl : ihl+2])
				dstPort := binary.BigEndian.Uint16(ipPkt[ihl+2 : ihl+4])
				if srcPort == 67 && dstPort == 68 {
					bootp := ipPkt[ihl+8:]
					if binary.BigEndian.Uint32(bootp[4:8]) == dhcpXid && len(bootp) > 240 {
						yiaddr := bootp[16:20]
						var msgType byte
						var srvID, subnetMask, routerOpt, dnsOpt []byte
						opts := bootp[240:]
						for k := 0; k < len(opts); {
							code := opts[k]
							if code == 255 {
								break
							}
							if code == 0 {
								k++
								continue
							}
							if k+1 >= len(opts) {
								break
							}
							olen := int(opts[k+1])
							if k+2+olen > len(opts) {
								break
							}
							if code == 1 && olen == 4 {
								subnetMask = opts[k+2 : k+6]
							} else if code == 3 && olen >= 4 {
								routerOpt = opts[k+2 : k+6]
							} else if code == 6 && olen >= 4 {
								dnsOpt = opts[k+2 : k+6]
							} else if code == 53 && olen >= 1 {
								msgType = opts[k+2]
							} else if code == 54 && olen == 4 {
								srvID = opts[k+2 : k+6]
							}
							k += 2 + olen
						}
						if !gwARPResolved.Load() {
							var srcMAC [6]byte
							copy(srcMAC[:], eth[6:12])
							sess.gwMAC.Store(srcMAC)
						}
						if msgType == 2 {
							offerReceived.Store(true)
							_ = sess.writeSoftEtherFrames([][]byte{buildDHCPFrame(3, dhcpXid, myMAC, yiaddr, srvID)})
						} else if msgType == 5 {
							if hasIP.Load() {
								return
							}
							once.Do(func() {
								copy(assignedIP[:], yiaddr)
								if len(routerOpt) == 4 {
									copy(gatewayIP[:], routerOpt)
								}
								if len(dnsOpt) == 4 {
									copy(sess.dhcpDNS[:], dnsOpt)
									sess.hasDHCPDNS.Store(true)
								}
								hasIP.Store(true)
								if gatewayIP != ([4]byte{}) {
									_ = sess.writeSoftEtherFrames([][]byte{buildARPFrame(1, myMAC, assignedIP, [6]byte{}, gatewayIP)})
								}
								addr := tcpip.AddrFromSlice(yiaddr)
								prefixLen := 16
								if len(subnetMask) == 4 {
									mask := binary.BigEndian.Uint32(subnetMask)
									if mask != 0 && (^mask&(^mask+1)) == 0 {
										prefixLen = bits.OnesCount32(mask)
									}
								}
								modeTag := fmt.Sprintf("SoftEther-SSL (QoS=1, maxConn=%d)", maxConns)
								if udpAccel != nil {
									modeTag = fmt.Sprintf("SoftEther-SSL+UDP加速V%d (UDP:%d)", udpAccel.version, udpAccel.getServerPort())
								}
								errors.LogWarning(bgCtx, fmt.Sprintf("[VPNGate] 隧道就绪 (%s) | 协议: %s | 端口: %d | IP: %s/%d", slotKey, modeTag, activePort, addr.String(), prefixLen))
								ipReady <- dhcpLease{ip: addr, prefixLen: prefixLen}
							})
						}
					}
					return
				}
			}
		}

		sess.seLastActiveNano.Store(time.Now().UnixNano())
		clampIPv4TCPMSSInPlace(ipPkt, mss)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(ipPkt),
		})
		ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
		pkt.DecRef()
	}

	go sess.runSEReceiveLoop(initPipe)
	go sess.runSEKeepaliveLoop(initPipe)

	if enableUDP {
		if err := sess.startSEUDPAccel(connCtx, serverDest, dialer, udpAccel); err != nil {
			markDead()
			return nil, activePort, fmt.Errorf("阶段[3.5-UDP]: %w", err)
		}
		select {
		case <-udpAccel.readyCh:
		case <-sess.dead:
			markDead()
			return nil, activePort, fmt.Errorf("阶段[3.5-UDP]: 等待 UDP 握手时会话断开")
		case <-time.After(8000 * time.Millisecond):
			markDead()
			return nil, activePort, fmt.Errorf("阶段[3.5-UDP]: UDP 加速通道 8.0s 未收到服务端回包，拒绝回落 TCP")
		}
	}

	discoverFrame := buildDHCPFrame(1, dhcpXid, myMAC, nil, nil)
	_ = sess.writeSoftEtherFrames([][]byte{discoverFrame})

	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for i := 0; i < 20; i++ {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				if hasIP.Load() || offerReceived.Load() {
					return
				}
				_ = sess.writeSoftEtherFrames([][]byte{discoverFrame})
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sess.dead:
				return
			case <-ticker.C:
				now := time.Now().UnixNano()
				if now-sess.seLastRxNano.Load() > int64(kaTimeout+15*time.Second) ||
					now-sess.seLastActiveNano.Load() > int64(600*time.Second) {
					markDead()
					return
				}
			}
		}
	}()

	go func() {
		defer markDead()
		var batch [128]*stack.PacketBuffer
		var pipesBuf [4]*sePipe
		var buckets [4][]*stack.PacketBuffer
		for i := range buckets {
			buckets[i] = make([]*stack.PacketBuffer, 0, 64)
		}
		var countBuf [4]byte
		var frameHdr [18]byte
		copy(frameHdr[10:16], myMAC[:])
		frameHdr[16], frameHdr[17] = 0x08, 0x00

		var udpEthBuf [2048]byte
		copy(udpEthBuf[6:12], myMAC[:])
		udpEthBuf[12], udpEthBuf[13] = 0x08, 0x00

		flushBucket := func(pipe *sePipe, pkts []*stack.PacketBuffer) {
			if len(pkts) == 0 {
				return
			}
			gw := sess.gwMAC.Load().([6]byte)
			copy(frameHdr[4:10], gw[:])
			binary.BigEndian.PutUint32(countBuf[:], uint32(len(pkts)))

			pipe.writeMu.Lock()
			if pipe.tlsConn != nil {
				_ = pipe.tlsConn.SetWriteDeadline(time.Now().Add(8 * time.Second))
			}
			_, wErr := pipe.bw.Write(countBuf[:])
			for i, p := range pkts {
				pkts[i] = nil
				v := p.ToView()
				ipData := v.AsSlice()
				clampIPv4TCPMSSInPlace(ipData, mss)
				binary.BigEndian.PutUint32(frameHdr[0:4], uint32(14+len(ipData)))
				if wErr == nil {
					_, wErr = pipe.bw.Write(frameHdr[:])
				}
				if wErr == nil {
					_, wErr = pipe.bw.Write(ipData)
				}
				v.Release()
				p.DecRef()
			}
			if wErr == nil {
				wErr = pipe.bw.Flush()
			}
			if pipe.tlsConn != nil {
				_ = pipe.tlsConn.SetWriteDeadline(time.Time{})
			}
			pipe.writeMu.Unlock()

			if wErr != nil {
				sess.removeSEPipe(pipe)
			}
		}

		for {
			pkt := ep.ReadContext(bgCtx)
			if pkt == nil {
				return
			}
			sess.seLastActiveNano.Store(time.Now().UnixNano())
			batch[0] = pkt
			nBatch := 1
			for nBatch < 128 {
				nextPkt := ep.Read()
				if nextPkt == nil {
					break
				}
				batch[nBatch] = nextPkt
				nBatch++
			}

			if sess.seUDPOnly {
				if sess.seUDP == nil || !sess.seUDP.isReady() {
					for i := 0; i < nBatch; i++ {
						batch[i].DecRef()
						batch[i] = nil
					}
					return
				}
				gw := sess.gwMAC.Load().([6]byte)
				copy(udpEthBuf[0:6], gw[:])
				for i := 0; i < nBatch; i++ {
					p := batch[i]
					batch[i] = nil
					v := p.ToView()
					ipData := v.AsSlice()
					if 14+len(ipData) <= len(udpEthBuf) {
						clampIPv4TCPMSSInPlace(ipData, mss)
						copy(udpEthBuf[14:], ipData)
						if err := sess.seUDP.sendFrame(udpEthBuf[:14+len(ipData)]); err != nil {
							v.Release()
							p.DecRef()
							for j := i + 1; j < nBatch; j++ {
								batch[j].DecRef()
								batch[j] = nil
							}
							return
						}
					}
					v.Release()
					p.DecRef()
				}
				continue
			}

			rem := batch[:nBatch]
			txPipes := sess.snapshotActiveSETxPipes(pipesBuf[:0])
			nPipes := len(txPipes)
			if nPipes == 0 {
				for i := range rem {
					rem[i].DecRef()
					rem[i] = nil
				}
				return
			}
			if nPipes > len(buckets) {
				nPipes = len(buckets)
			}

			if nPipes == 1 {
				flushBucket(txPipes[0], rem)
				continue
			}

			for i := 0; i < nPipes; i++ {
				buckets[i] = buckets[i][:0]
			}
			for i := range rem {
				p := rem[i]
				rem[i] = nil
				v := p.ToView()
				idx := int(ipv4FlowHash(v.AsSlice()) % uint32(nPipes))
				v.Release()
				buckets[idx] = append(buckets[idx], p)
			}
			for i := 0; i < nPipes; i++ {
				flushBucket(txPipes[i], buckets[i])
			}
		}
	}()

	var lease dhcpLease
	select {
	case lease = <-ipReady:
	case <-sess.dead:
		markDead()
		return nil, activePort, fmt.Errorf("阶段[4-DHCP]: SoftEther 隧道在握手中提前断开")
	case <-time.After(6000 * time.Millisecond):
		markDead()
		return nil, activePort, fmt.Errorf("阶段[4-DHCP]: SoftEther Virtual DHCP 分配 IP 超时")
	}

	_ = s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: lease.ip, PrefixLen: lease.prefixLen},
	}, stack.AddressProperties{})
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	handshakeSucceeded.Store(true)
	slotBackoff.Delete(slotKey)
	if autoBind {
		bindSlotSession(baseKey, slotKey, sess)
	}
	sess.startSERoamPrewarmWatcher(serverDest, dialer, baseKey, slotKey)
	return sess, activePort, nil
}

func resolveFast(ctx context.Context, dialer internet.Dialer, sess *sstpSession, domain string) ([]byte, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if cached, ok := dnsCache.Load(domain); ok {
		if entry, ok := cached.(dnsEntry); ok && time.Now().Before(entry.expire) && len(entry.ip) == 4 {
			return entry.ip, nil
		}
	}
	return ovpnFastResolveIPv4(ctx, dialer, sess, domain)
}

func handleVPNGateFixedNode(ctx context.Context, serverDest net.Destination, targetDest net.Destination, link *transport.Link, dialer internet.Dialer) error {
	sess, err := getOrCreateSSTPSession(ctx, serverDest, targetDest, dialer)
	if err != nil {
		return err
	}

	var targetIP []byte
	if targetDest.Address.Family().IsIP() {
		targetIP = targetDest.Address.IP().To4()
	} else if targetDest.Address.Family().IsDomain() {
		ip, err := resolveFast(ctx, dialer, sess, targetDest.Address.Domain())
		if err != nil {
			return err
		}
		targetIP = ip
	}
	if len(targetIP) != 4 {
		return fmt.Errorf("仅支持 IPv4 目标地址")
	}

	if targetDest.Network == net.Network_UDP {
		uConn, err := gonet.DialUDP(sess.s, nil, &tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFromSlice(targetIP),
			Port: uint16(targetDest.Port),
		}, ipv4.ProtocolNumber)
		if err != nil {
			return err
		}
		defer uConn.Close()

		downErrCh := make(chan error, 1)
		upErrCh := make(chan error, 1)

		go func() {
			for {
				_ = uConn.SetReadDeadline(time.Now().Add(60 * time.Second))
				item := buf.New()
				n, rErr := uConn.Read(item.Extend(buf.Size))
				if n > 0 {
					item.Resize(0, int32(n))
					item.UDP = &targetDest
					mb := buf.MultiBuffer{item}
					if wErr := link.Writer.WriteMultiBuffer(mb); wErr != nil {
						buf.ReleaseMulti(mb)
						downErrCh <- wErr
						return
					}
				} else {
					item.Release()
				}
				if rErr != nil {
					downErrCh <- rErr
					return
				}
			}
		}()

		go func() {
			for {
				mb, rErr := link.Reader.ReadMultiBuffer()
				if !mb.IsEmpty() {
					var wErr error
					for _, b := range mb {
						_ = uConn.SetReadDeadline(time.Now().Add(60 * time.Second))
						if _, err := uConn.Write(b.Bytes()); err != nil {
							wErr = err
							break
						}
					}
					buf.ReleaseMulti(mb)
					if wErr != nil {
						upErrCh <- wErr
						return
					}
				}
				if rErr != nil {
					upErrCh <- rErr
					return
				}
			}
		}()

		select {
		case err := <-downErrCh:
			if err != nil && errors.Cause(err) != io.EOF {
				return err
			}
		case err := <-upErrCh:
			if err != nil && errors.Cause(err) != io.EOF {
				return err
			}
		case <-sess.dead:
			return io.ErrClosedPipe
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	}

	if targetDest.Network != net.Network_TCP {
		return fmt.Errorf("不支持的目标传输协议: %v", targetDest.Network)
	}

	dialCtx, cancel := context.WithTimeout(ctx, 6500*time.Millisecond)
	gConn, err := gonet.DialContextTCP(dialCtx, sess.s, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFromSlice(targetIP),
		Port: uint16(targetDest.Port),
	}, ipv4.ProtocolNumber)
	cancel()
	if err != nil {
		return err
	}
	defer gConn.Close()

	downErrCh := make(chan error, 1)
	upErrCh := make(chan error, 1)

	go func() {
		for {
			item := buf.New()
			n, rErr := gConn.Read(item.Extend(buf.Size))
			if n > 0 {
				item.Resize(0, int32(n))
				mb := buf.MultiBuffer{item}
				if wErr := link.Writer.WriteMultiBuffer(mb); wErr != nil {
					buf.ReleaseMulti(mb)
					downErrCh <- wErr
					return
				}
			} else {
				item.Release()
			}
			if rErr != nil {
				downErrCh <- rErr
				return
			}
		}
	}()

	go func() {
		for {
			mb, rErr := link.Reader.ReadMultiBuffer()
			if !mb.IsEmpty() {
				var wErr error
				for _, b := range mb {
					if _, err := gConn.Write(b.Bytes()); err != nil {
						wErr = err
						break
					}
				}
				buf.ReleaseMulti(mb)
				if wErr != nil {
					upErrCh <- wErr
					return
				}
			}
			if rErr != nil {
				if errors.Cause(rErr) == io.EOF {
					_ = gConn.CloseWrite()
				}
				upErrCh <- rErr
				return
			}
		}
	}()

	for upDone, downDone := false, false; !downDone; {
		select {
		case err := <-downErrCh:
			downDone = true
			if err != nil && errors.Cause(err) != io.EOF {
				return err
			}
		case err := <-upErrCh:
			if !upDone {
				upDone = true
				if err != nil && errors.Cause(err) != io.EOF {
					return err
				}
			}
		case <-sess.dead:
			return io.ErrClosedPipe
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
