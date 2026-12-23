package masque

import (
	"context"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/http2"
)

// TestDialWarpVerification covers HTTP/3. Exercise the TCP handshake as well.
func TestDialWarpHTTP2RejectsOtherKey(t *testing.T) {
	key, der := newWarpKey(t)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.EnableHTTP2 = true
	server.TLS, _, _ = warpServerTLS(t, &key.PublicKey, http2.NextProtoTLS)
	server.StartTLS()
	defer server.Close()

	_, otherKey, _ := warpServerTLS(t, &key.PublicKey, http2.NextProtoTLS)
	addr := server.Listener.Addr().(*gonet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, dest, warpStreamSettings(der, otherKey, http2.NextProtoTLS))
	if err == nil {
		conn.Close()
		t.Fatal("accepted the wrong WARP endpoint key")
	}
	if !strings.Contains(err.Error(), `doesn't match "publicKey"`) {
		t.Fatalf("expected a WARP public key mismatch, got %v", err)
	}
}
