package wireguard

import (
	"io"
	"net"
	"sync"

	"github.com/xtls/xray-core/common/buf"
)

var (
	wgTCPRxPool = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
	wgTCPTxPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024)
			return &b
		},
	}
)

// wgBatchTCPConn 为 gVisor gonet.TCPConn 补齐 Xray buf.Reader / buf.Writer 批处理接口：
// 1) ReadMultiBuffer 单次加锁最高批量读取 32KB 并切片，大幅减少 gVisor 锁竞争与唤醒开销；
// 2) WriteMultiBuffer 将同批多个 2KB 小块合并为单次连续写，消除 TCPDelayEnabled(false) 下 2KB 拆成半截碎包导致的 33% 额外加密与发包开销。
type wgBatchTCPConn struct {
	net.Conn
}

func wrapWGTCPConn(c net.Conn) net.Conn {
	if c == nil {
		return nil
	}
	return &wgBatchTCPConn{Conn: c}
}

func (w *wgBatchTCPConn) CloseWrite() error {
	if cw, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (w *wgBatchTCPConn) CloseRead() error {
	if cr, ok := w.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (w *wgBatchTCPConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	bp := wgTCPRxPool.Get().(*[]byte)
	scratch := *bp
	n, err := w.Conn.Read(scratch)
	if n > 0 {
		mb := buf.MergeBytes(nil, scratch[:n])
		wgTCPRxPool.Put(bp)
		return mb, nil
	}
	wgTCPRxPool.Put(bp)
	return nil, err
}

func (w *wgBatchTCPConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	if mb.IsEmpty() {
		return nil
	}
	if len(mb) == 1 {
		b := mb[0]
		if b == nil || b.IsEmpty() {
			return nil
		}
		return wgWriteAllTCP(w.Conn, b.Bytes())
	}
	bp := wgTCPTxPool.Get().(*[]byte)
	dst := (*bp)[:0]
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		raw := b.Bytes()
		if len(dst)+len(raw) > cap(dst) && len(dst) > 0 {
			if err := wgWriteAllTCP(w.Conn, dst); err != nil {
				wgTCPTxPool.Put(bp)
				return err
			}
			dst = dst[:0]
		}
		if len(raw) > cap(dst) {
			if err := wgWriteAllTCP(w.Conn, raw); err != nil {
				wgTCPTxPool.Put(bp)
				return err
			}
			continue
		}
		dst = append(dst, raw...)
	}
	if len(dst) > 0 {
		if err := wgWriteAllTCP(w.Conn, dst); err != nil {
			wgTCPTxPool.Put(bp)
			return err
		}
	}
	wgTCPTxPool.Put(bp)
	return nil
}

func wgWriteAllTCP(c net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := c.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
