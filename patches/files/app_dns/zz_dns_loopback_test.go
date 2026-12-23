package dns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/dns/dnsmessage"
)

func loopbackAnswer(wire []byte) ([]byte, error) {
	var req dnsmessage.Message
	if err := req.Unpack(wire); err != nil {
		return nil, err
	}
	if len(req.Questions) != 1 {
		return nil, fmt.Errorf("expected one question")
	}
	q := req.Questions[0]
	answer := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}}
	switch q.Type {
	case dnsmessage.TypeA:
		answer.Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}
	case dnsmessage.TypeAAAA:
		answer.Body = &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0x0d, 0xb8, 15: 1}}
	default:
		return nil, fmt.Errorf("unexpected query type: %v", q.Type)
	}
	resp := dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true}, Questions: req.Questions, Answers: []dnsmessage.Resource{answer}}
	return resp.Pack()
}

func TestDNSLoopback(t *testing.T) {
	// Keep the test trust store in a child process. Both clients must verify the
	// loopback certificate, including its IP address, using their production paths.
	if os.Getenv("XRAY_DNS_LOOPBACK_CHILD") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDNSLoopback$", "-test.timeout=45s")
		cmd.Env = append(os.Environ(), "XRAY_DNS_LOOPBACK_CHILD=1", "GODEBUG=x509usefallbackroots=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("DNS loopback: %v\n%s", err, out)
		}
		return
	}
	var httpCount, quicCount atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.URL.Path != "/dns-query" {
			http.Error(w, "expected DoH over HTTP/2", http.StatusBadRequest)
			return
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		answer, err := loopbackAnswer(wire)
		if err != nil {
			t.Error(err)
			return
		}
		httpCount.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answer)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	x509.SetFallbackRoots(roots)
	// DoQ uses Xray's bundled roots. This child has no other users of that
	// bundle, and the test certificate is trusted only until the child exits.
	(&xtls.Config{}).GetTLSConfig().RootCAs.AddCert(server.Certificate())
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: server.TLS.Certificates, NextProtos: []string{NextProtoDQ}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		for {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				return
			}
			wire, err := io.ReadAll(stream)
			if err != nil || len(wire) < 2 || int(binary.BigEndian.Uint16(wire)) != len(wire)-2 {
				t.Errorf("bad DoQ frame: %v", err)
				return
			}
			answer, err := loopbackAnswer(wire[2:])
			if err != nil {
				t.Error(err)
				return
			}
			quicCount.Add(1)
			_, err = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
			if err != nil {
				t.Error(err)
				return
			}
			_ = stream.Close()
		}
	}()
	defer func() { cancel(); <-done }()
	dohURL, _ := url.Parse(server.URL + "/dns-query")
	doqURL, _ := url.Parse("quic://" + listener.Addr().String())
	doh := NewDoHNameServer(dohURL, nil, false, false, false, 0, nil)
	defer doh.Close()
	doq, err := NewQUICNameServer(doqURL, false, false, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer doq.Close()
	for _, proto := range []string{"DoH", "DoQ"} {
		query, count, cache := doh.QueryIP, &httpCount, doh.getCacheController()
		if proto == "DoQ" {
			query, count, cache = doq.QueryIP, &quicCount, doq.getCacheController()
		}
		for i, opts := range []dnstypes.IPOption{{IPv4Enable: true}, {IPv6Enable: true}, {IPv4Enable: true, IPv6Enable: true}} {
			name := fmt.Sprintf("family%d.example.test", i)
			before := count.Load()
			want := 1
			if opts.IPv4Enable && opts.IPv6Enable {
				want = 2
			}
			for attempt := range 2 {
				if attempt == 1 {
					// updateRecord notifies subscribers before committing each family.
					// Verify the commit before measuring the second query's cache hit.
					deadline := time.Now().Add(2 * time.Second)
					for {
						r := cache.findRecords(Fqdn(name))
						if r != nil && (!opts.IPv4Enable || r.A != nil) && (!opts.IPv6Enable || r.AAAA != nil) {
							break
						}
						if time.Now().After(deadline) {
							t.Fatalf("%s %s: missing cache entry", proto, name)
						}
						time.Sleep(time.Millisecond)
					}
				}
				ips, ttl, err := query(ctx, name, opts)
				if err != nil || len(ips) != want || ttl == 0 ||
					(opts.IPv4Enable && ips[0].String() != "192.0.2.1") ||
					(opts.IPv6Enable && ips[want-1].String() != "2001:db8::1") {
					t.Fatalf("%s %s: ips=%v ttl=%d err=%v", proto, name, ips, ttl, err)
				}
			}
			if got := int(count.Load() - before); got != want {
				t.Fatalf("%s %s: %d wire requests, want %d including cache hit", proto, name, got, want)
			}
		}
	}
}
