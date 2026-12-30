package handler

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"tukuyomi/internal/sendtimeout"
)

func TestNativeHTTP1ReadHeaderTimeout(t *testing.T) {
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{
		ReadHeaderTimeout: 40 * time.Millisecond,
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("handler should not run after header timeout")
		}),
	})
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHo"); err != nil {
		t.Fatalf("write partial headers: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("status=%d want 408", resp.StatusCode)
	}
}

func TestNativeHTTP1ReadTimeoutMidBodyClosesWithoutResponse(t *testing.T) {
	bodyErr := make(chan error, 1)
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{
		ReadTimeout: 50 * time.Millisecond,
		Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			_, err := io.ReadAll(r.Body)
			bodyErr <- err
		}),
	})
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nab"); err != nil {
		t.Fatalf("write partial body: %v", err)
	}
	select {
	case err := <-bodyErr:
		if !nativeHTTP1IsTimeoutError(err) {
			t.Fatalf("body read err=%v want timeout", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handler did not observe body read timeout")
	}
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
		t.Fatal("unexpected response after mid-body read timeout")
	}
}

func TestNativeHTTP1WriteTimeoutClosesSlowClient(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	errCh := make(chan error, 1)
	ln := &nativeHTTP1SingleConnListener{conn: serverConn, addr: nativeHTTP1StaticAddr("pipe-listener")}
	srv := &nativeHTTP1Server{
		WriteTimeout: 30 * time.Millisecond,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, err := w.Write([]byte("blocked"))
			errCh <- err
		}),
	}
	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	defer srv.Close()

	if _, err := io.WriteString(clientConn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	select {
	case err := <-errCh:
		if !nativeHTTP1IsTimeoutError(err) {
			t.Fatalf("write err=%v want timeout", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handler write did not time out")
	}
}

func TestNativeHTTP1IdleTimeoutClosesKeepAlive(t *testing.T) {
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{
		IdleTimeout: 50 * time.Millisecond,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}),
	})
	defer srv.Close()

	conn, br := nativeHTTP1DialRaw(t, addr)
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := br.Peek(1); err == nil {
		t.Fatal("idle keep-alive connection stayed open")
	}
}

func TestNativeHTTP1ServeTLSPopulatesRequestState(t *testing.T) {
	cert := nativeHTTP1TestCertificate(t)
	got := make(chan struct {
		tlsOK  bool
		host   string
		remote string
		local  bool
	}, 1)
	srv, addr := nativeHTTP1StartConfiguredTLSServer(t, &nativeHTTP1Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, localOK := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
			got <- struct {
				tlsOK  bool
				host   string
				remote string
				local  bool
			}{
				tlsOK:  r.TLS != nil,
				host:   r.Host,
				remote: r.RemoteAddr,
				local:  localOK,
			}
			_, _ = w.Write([]byte("ok"))
		}),
	}, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer srv.Close()

	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatalf("tls Dial: %v", err)
	}
	defer conn.Close()
	expectedRemote := conn.LocalAddr().String()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	state := <-got
	if !state.tlsOK {
		t.Fatal("Request.TLS was nil")
	}
	if state.host != "app.example" {
		t.Fatalf("Host=%q want app.example", state.host)
	}
	if state.remote != expectedRemote {
		t.Fatalf("RemoteAddr=%q want %q", state.remote, expectedRemote)
	}
	if !state.local {
		t.Fatal("LocalAddrContextKey was not populated")
	}
}

func TestNativeHTTP1TLSHandshakeTimeoutAndH2ALPNRefusal(t *testing.T) {
	cert := nativeHTTP1TestCertificate(t)
	var handlerCalls atomicCounter
	srv, addr := nativeHTTP1StartConfiguredTLSServer(t, &nativeHTTP1Server{
		TLSHandshakeTimeout: 40 * time.Millisecond,
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			handlerCalls.Add(1)
		}),
	}, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer srv.Close()

	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("raw Dial: %v", err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := raw.Read(buf); err == nil {
		t.Fatal("stalled TLS handshake stayed readable")
	}
	_ = raw.Close()
	if got := waitNativeHTTP1TLSHandshakeFailures(srv, time.Second); got == 0 {
		t.Fatal("tlsHandshakeFailures was not incremented")
	}

	_, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err == nil {
		t.Fatal("h2-only ALPN client unexpectedly connected")
	}
	if got := handlerCalls.Load(); got != 0 {
		t.Fatalf("handlerCalls=%d want 0", got)
	}
}

func TestNativeHTTP1ServeTLSHTTP2AcceptsH2AndH1Fallback(t *testing.T) {
	cert := nativeHTTP1TestCertificate(t)
	got := make(chan string, 2)
	srv, addr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := proxyRequestContextStateFromContext(r.Context()); !ok {
				t.Error("proxy request context state missing")
			}
			if r.TLS == nil {
				t.Error("Request.TLS was nil")
			}
			got <- r.Proto
			_, _ = w.Write([]byte("ok"))
		}),
	}, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer srv.Close()

	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/h2", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("HTTP/2 RoundTrip: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("resp proto=%s want HTTP/2", resp.Proto)
	}
	if proto := <-got; proto != "HTTP/2.0" {
		t.Fatalf("handler proto=%q want HTTP/2.0", proto)
	}

	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatalf("tls Dial HTTP/1.1: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /h1 HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write HTTP/1.1 request: %v", err)
	}
	h1Resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(h1Resp.Body)
	_ = h1Resp.Body.Close()
	if h1Resp.ProtoMajor != 1 {
		t.Fatalf("h1 response proto=%s want HTTP/1.1", h1Resp.Proto)
	}
	if proto := <-got; proto != "HTTP/1.1" {
		t.Fatalf("handler proto=%q want HTTP/1.1", proto)
	}
}

func TestNativeHTTP1ServeTLSHTTP2AppliesALPNToDynamicTLSConfig(t *testing.T) {
	cert := nativeHTTP1TestCertificate(t)
	sni := make(chan string, 1)
	srv, addr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(r.Proto))
		}),
	}, &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni <- hello.ServerName
			return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
		},
	})
	defer srv.Close()

	tr := &http2.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "app.example",
	}}
	req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/dynamic", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("HTTP/2 RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("resp proto=%s want HTTP/2", resp.Proto)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "HTTP/2.0" {
		t.Fatalf("body=%q want HTTP/2.0", string(body))
	}
	select {
	case got := <-sni:
		if got != "app.example" {
			t.Fatalf("SNI=%q want app.example", got)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not observe TLS ClientHello")
	}
}

func TestNativeHTTP1ListenerWrappedRemoteAddr(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	announced := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 4242}
	wrapped := &nativeHTTP1AddrConn{Conn: serverConn, remote: announced, local: nativeHTTP1StaticAddr("proxy-local")}
	ln := &nativeHTTP1SingleConnListener{conn: wrapped, addr: nativeHTTP1StaticAddr("proxy-listener")}
	remoteCh := make(chan string, 1)
	srv := &nativeHTTP1Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteCh <- r.RemoteAddr
		_, _ = w.Write([]byte("ok"))
	})}
	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	defer srv.Close()

	if _, err := io.WriteString(clientConn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if got := <-remoteCh; got != announced.String() {
		t.Fatalf("RemoteAddr=%q want %q", got, announced.String())
	}
}

func nativeHTTP1StartConfiguredTestServer(t *testing.T, srv *nativeHTTP1Server) (*nativeHTTP1Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	if srv == nil {
		srv = &nativeHTTP1Server{}
	}
	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	return srv, ln.Addr().String()
}

func nativeHTTP1StartConfiguredTLSServer(t *testing.T, srv *nativeHTTP1Server, tlsConfig *tls.Config) (*nativeHTTP1Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	if srv == nil {
		srv = &nativeHTTP1Server{}
	}
	go func() {
		err := srv.ServeTLS(ln, tlsConfig)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("ServeTLS: %v", err)
		}
	}()
	return srv, ln.Addr().String()
}

func nativeHTTP1StartConfiguredTLSHTTP2Server(t *testing.T, srv *nativeHTTP1Server, tlsConfig *tls.Config) (*nativeHTTP1Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	if srv == nil {
		srv = &nativeHTTP1Server{}
	}
	go func() {
		err := srv.ServeTLSHTTP2(ln, tlsConfig)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("ServeTLSHTTP2: %v", err)
		}
	}()
	return srv, ln.Addr().String()
}

func nativeHTTP1TestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return cert
}

type nativeHTTP1SingleConnListener struct {
	conn net.Conn
	addr net.Addr
	once sync.Once
	done chan struct{}
}

func (l *nativeHTTP1SingleConnListener) Accept() (net.Conn, error) {
	if l.done == nil {
		l.done = make(chan struct{})
	}
	var out net.Conn
	l.once.Do(func() {
		out = l.conn
	})
	if out != nil {
		return out, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *nativeHTTP1SingleConnListener) Close() error {
	if l.done == nil {
		l.done = make(chan struct{})
	}
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (l *nativeHTTP1SingleConnListener) Addr() net.Addr {
	if l.addr != nil {
		return l.addr
	}
	return nativeHTTP1StaticAddr("single-conn")
}

type nativeHTTP1StaticAddr string

func (a nativeHTTP1StaticAddr) Network() string { return "test" }
func (a nativeHTTP1StaticAddr) String() string  { return string(a) }

type nativeHTTP1AddrConn struct {
	net.Conn
	remote net.Addr
	local  net.Addr
}

func (c *nativeHTTP1AddrConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

func (c *nativeHTTP1AddrConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return c.Conn.LocalAddr()
}

type atomicCounter struct {
	mu sync.Mutex
	n  int
}

func (c *atomicCounter) Add(n int) {
	c.mu.Lock()
	c.n += n
	c.mu.Unlock()
}

func (c *atomicCounter) Load() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func waitNativeHTTP1TLSHandshakeFailures(srv *nativeHTTP1Server, wait time.Duration) uint64 {
	if srv == nil {
		return 0
	}
	deadline := time.Now().Add(wait)
	for {
		got := srv.tlsHandshakeFailures.Load()
		if got > 0 || time.Now().After(deadline) {
			return got
		}
		time.Sleep(time.Millisecond)
	}
}

func TestNativeHTTP1ServeTLSRejectsHeaderCountAndCloses(t *testing.T) {
	cert := nativeHTTP1TestCertificate(t)
	var calls atomic.Int64
	srv, addr := nativeHTTP1StartConfiguredTLSServer(t, &nativeHTTP1Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}),
	}, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer srv.Close()

	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatalf("tls Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(headerLimitRequest("GET", "/", 1, "", 2000, "")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("status=%d content-type=%q want 431 text/plain", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if calls.Load() != 0 {
		t.Fatalf("handler called %d times", calls.Load())
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("after the response: %v, want EOF", err)
	}
}

func TestNativeHTTP1AndHTTP2RequestLimits(t *testing.T) {
	cert := nativeHTTP1TestCertificate(t)
	half := strings.Repeat("b", 2048)
	for _, proto := range []string{"http", "http/1.1", "h2"} {
		for _, tc := range []struct {
			name   string
			host   string
			types  []string
			want   int
			wantH2 int // zero for a stream reset
		}{
			{"at limits", strings.Repeat("a", 261), []string{half + half}, 204, 204},
			{"Host over limit", strings.Repeat("a", 262), nil, 400, 400},
			{"space", "a b", nil, 400, 0},
			{"tab", "a\tb", nil, 400, 0},
			{"slash", "a/b", nil, 400, 0},
			{"question mark", "a?b", nil, 400, 0},
			{"hash", "a#b", nil, 400, 0},
			{"at sign", "a@b", nil, 400, 0},
			{"quote", "a\"b", nil, 400, 0},
			{"percent", "a%b", nil, 400, 400},
			{"escaped space", "app.example.%E3%80%80", nil, 400, 400},
			{"UTF-8", "日本.example", nil, 400, 0},
			{"internationalized", "xn--wgv71a.example", nil, 204, 204},
			{"IPv6", "[2001:db8::1]:443", nil, 204, 204},
			{"Content-Type over limit", "app.example", []string{half + half + "b"}, 431, 431},
			{"two lines at limit", "app.example", []string{half, half}, 204, 204},
			{"two lines over limit", "app.example", []string{half, half + "b"}, 431, 431},
		} {
			t.Run(proto+"/"+tc.name, func(t *testing.T) {
				serverConn, clientConn := net.Pipe()
				ln := &nativeHTTP1SingleConnListener{conn: serverConn, done: make(chan struct{})}
				srv := &nativeHTTP1Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.ProtoMajor == 2 && RejectInvalidRequestHost(w, r) {
						return
					}
					if RejectExcessRequestHeaders(w, r, RequestHeaderLimits{}) {
						return
					}
					w.WriteHeader(http.StatusNoContent)
				})}
				defer srv.Close()
				defer clientConn.Close()
				_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
				go func() {
					var err error
					if proto == "http" {
						err = srv.Serve(ln)
					} else {
						err = srv.ServeTLSHTTP2(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
					}
					if err != nil && !errors.Is(err, http.ErrServerClosed) {
						t.Errorf("Serve: %v", err)
					}
				}()
				if proto != "http" {
					clientConn = tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}})
				}
				if proto == "h2" {
					if _, err := io.WriteString(clientConn, http2.ClientPreface); err != nil {
						t.Fatal(err)
					}
					fr := http2.NewFramer(clientConn, clientConn)
					fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
					if err := fr.WriteSettings(); err != nil {
						t.Fatal(err)
					}
					fields := []hpack.HeaderField{
						{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
						{Name: ":authority", Value: tc.host}, {Name: ":path", Value: "/"},
					}
					for _, value := range tc.types {
						fields = append(fields, hpack.HeaderField{Name: "content-type", Value: value})
					}
					nativeHTTP2RawWriteHeaders(t, fr, 1, true, fields...)
					for {
						frame, err := fr.ReadFrame()
						if err != nil {
							t.Fatalf("ReadFrame: %v", err)
						}
						switch f := frame.(type) {
						case *http2.RSTStreamFrame:
							if tc.wantH2 != 0 || f.StreamID != 1 || f.ErrCode != http2.ErrCodeProtocol || srv.parseErrors.Load() == 0 {
								t.Fatalf("reset=%v parse errors=%d want status=%d", f, srv.parseErrors.Load(), tc.wantH2)
							}
							return
						case *http2.MetaHeadersFrame:
							if got := f.PseudoValue("status"); got != strconv.Itoa(tc.wantH2) || srv.parseErrors.Load() != 0 {
								t.Fatalf("status=%s parse errors=%d want status=%d", got, srv.parseErrors.Load(), tc.wantH2)
							}
							return
						}
					}
				}
				raw := "GET / HTTP/1.1\r\nHost: " + tc.host + "\r\n"
				for _, value := range tc.types {
					raw += "Content-Type: " + value + "\r\n"
				}
				if _, err := io.WriteString(clientConn, raw+"\r\n"); err != nil {
					t.Fatalf("write request: %v", err)
				}
				br := bufio.NewReader(clientConn)
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("ReadResponse: %v", err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != tc.want {
					t.Fatalf("status=%d want %d", resp.StatusCode, tc.want)
				}
				if tc.want == http.StatusBadRequest {
					if !resp.Close || srv.parseErrors.Load() != 1 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
						t.Fatalf("close=%t parse errors=%d content-type=%q", resp.Close, srv.parseErrors.Load(), resp.Header.Get("Content-Type"))
					}
					if _, err := br.ReadByte(); err != io.EOF {
						t.Fatalf("after the response: %v, want EOF", err)
					}
				}
			})
		}
	}
}

func TestNativeHTTP1RequestHeaderNames(t *testing.T) {
	cert := nativeHTTP1TestCertificate(t)
	for _, field := range []struct{ name, value string }{
		{"Host", "example.com"},
		{"Transfer-Encoding", "chunked"},
		{"X-Test", "ok"},
	} {
		for _, tc := range []struct{ name, before, after string }{
			{"space", "", " "},
			{"tab", "", "\t"},
			{"VT", "\v", ""},
			{"FF", "\f", ""},
			{"CR", "\r", ""},
			{"leading U+0085", "\u0085", ""},
			{"trailing U+0085", "", "\u0085"},
			{"leading U+00A0", "\u00a0", ""},
			{"trailing U+00A0", "", "\u00a0"},
			{"leading U+3000", "\u3000", ""},
			{"trailing U+3000", "", "\u3000"},
		} {
			line := tc.before + field.name + tc.after + ": " + field.value + "\r\n\r\n"
			h, err := nativeHTTP1ReadHeaderBlock(bufio.NewReader(strings.NewReader(line)), nativeHTTP1MaxResponseHeaderBytes)
			if err != nil || h.Get(field.name) != field.value {
				t.Fatalf("upstream %q: header=%v err=%v", line, h, err)
			}
			raw := "POST / HTTP/1.1\r\n"
			if field.name != "Host" {
				raw += "Host: example.com\r\n"
			}
			raw += line
			if field.name == "Transfer-Encoding" {
				raw += "0\r\n\r\n"
			}
			for _, proto := range []string{"http", "http/1.1"} {
				t.Run(proto+"/"+field.name+"/"+tc.name, func(t *testing.T) {
					serverConn, clientConn := net.Pipe()
					ln := &nativeHTTP1SingleConnListener{conn: serverConn, done: make(chan struct{})}
					srv := &nativeHTTP1Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.WriteHeader(http.StatusNoContent)
					})}
					defer srv.Close()
					defer clientConn.Close()
					_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
					go func() {
						var err error
						if proto == "http" {
							err = srv.Serve(ln)
						} else {
							err = srv.ServeTLSHTTP2(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
						}
						if err != nil && !errors.Is(err, http.ErrServerClosed) {
							t.Errorf("Serve: %v", err)
						}
					}()
					if proto != "http" {
						clientConn = tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}})
					}
					if _, err := io.WriteString(clientConn, raw); err != nil {
						t.Fatalf("write request: %v", err)
					}
					br := bufio.NewReader(clientConn)
					resp, err := http.ReadResponse(br, nil)
					if err != nil {
						t.Fatalf("ReadResponse: %v", err)
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusBadRequest || !resp.Close || srv.parseErrors.Load() != 1 {
						t.Fatalf("status=%d close=%t parse errors=%d want 400, close and one parse error", resp.StatusCode, resp.Close, srv.parseErrors.Load())
					}
					if _, err := br.ReadByte(); err != io.EOF {
						t.Fatalf("after the response: %v, want EOF", err)
					}
				})
			}
		}
	}

	req := nativeHTTP1BuildRequestFromString(t, "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer : ok\r\n\r\n")
	if _, err := io.ReadAll(req.Body); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
}

func TestProxyHTTP1UpstreamDuringUpload(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	upstream := ln.(*net.TCPListener)
	initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig("http://"+ln.Addr().String(), `"buffer_request_body": false`))
	handler := http.HandlerFunc(ServeProxyHTTP)
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: handler})
	defer srv.Close()
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{nativeHTTP1TestCertificate(t)}}
	tlsSrv, tlsAddr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: handler}, tlsConfig)
	defer tlsSrv.Close()
	h2 := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer h2.CloseIdleConnections()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	h3Srv := &http3.Server{TLSConfig: tlsConfig.Clone(), Handler: WithProxyResponseAbort(handler)}
	go func() {
		if err := h3Srv.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	defer h3Srv.Close()
	h3 := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer h3.Close()

	upload := strings.Repeat("x", 8<<20)
	for _, client := range []struct {
		name, url string
		major     int
		transport http.RoundTripper
	}{
		{"http1", "http://" + addr, 1, nil},
		{"http2", "https://" + tlsAddr, 2, h2},
		{"http3", "https://" + pc.LocalAddr().String(), 3, h3},
	} {
		for _, framing := range []string{"content-length", "unknown-length"} {
			for _, tc := range []struct {
				name string
				want int
			}{
				{"answer and close", 413},
				{"answer and stop reading", 413},
				{"answer after part", 413},
				{"close without an answer", 502},
				{"reset", 502},
			} {
				t.Run(client.name+"/"+framing+"/"+tc.name, func(t *testing.T) {
					req, err := http.NewRequest(http.MethodPost, client.url+"/upload", strings.NewReader(upload))
					if err != nil {
						t.Fatal(err)
					}
					if framing == "unknown-length" {
						req.ContentLength = -1
					}
					done := make(chan struct{})
					go func(length int64) {
						defer close(done)
						nativeHTTP1ServeUpload(t, upstream, tc.name, length)
					}(req.ContentLength)
					t.Cleanup(func() {
						_ = upstream.SetDeadline(time.Unix(1, 0))
						<-done
						_ = upstream.SetDeadline(time.Time{})
					})

					var resp *http.Response
					if client.major == 1 {
						resp = nativeHTTP1SendUpload(t, req)
					} else {
						resp, err = (&http.Client{Transport: client.transport, Timeout: 10 * time.Second}).Do(req)
						if err != nil {
							t.Fatal(err)
						}
					}
					defer resp.Body.Close()
					body, err := io.ReadAll(resp.Body)
					if err != nil || resp.ProtoMajor != client.major || resp.StatusCode != tc.want {
						t.Fatalf("response=%s %d err=%v, want HTTP/%d %d", resp.Proto, resp.StatusCode, err, client.major, tc.want)
					}
					if tc.want == 413 && (resp.Header.Get("X-Origin") != "upload" || string(body) != "too large") {
						t.Fatalf("upstream response changed: headers=%v body=%q", resp.Header, body)
					}
				})
			}
		}
	}
}

func nativeHTTP1ServeUpload(t *testing.T, ln *net.TCPListener, action string, length int64) {
	t.Helper()
	conn, err := ln.AcceptTCP()
	if err != nil {
		t.Error(err)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		t.Error(err)
		return
	}
	if req.ProtoMajor != 1 || req.ContentLength != length {
		t.Errorf("upstream request=%s length=%d, want HTTP/1 length=%d", req.Proto, req.ContentLength, length)
	}
	switch action {
	case "reset":
		if err := conn.SetLinger(0); err != nil {
			t.Error(err)
		}
		return
	case "close without an answer":
		// Send a FIN. Closing with unread data would send another reset.
		if err := conn.CloseWrite(); err != nil {
			t.Error(err)
		}
		_, _ = io.Copy(io.Discard, conn)
		return
	case "answer after part":
		if _, err := io.CopyN(io.Discard, req.Body, 64<<10); err != nil {
			t.Error(err)
			return
		}
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 413 Content Too Large\r\nX-Origin: upload\r\nContent-Length: 9\r\n\r\ntoo large"); err != nil {
		t.Error(err)
	}
	if action == "answer and stop reading" {
		// The client must receive the response before the upstream closes.
		<-t.Context().Done()
	}
}

// Read the response even if the proxy closes the connection during the write.
func nativeHTTP1SendUpload(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", req.URL.Host)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = req.Write(conn)
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// A client that stops reading ends its request, so that the connection to the
// upstream is free again. A client that reads slowly gets the whole response,
// although that takes longer than the timeout.
func TestSendTimeoutFreesUpstreamOfStalledClient(t *testing.T) {
	const sendTimeout = 300 * time.Millisecond
	const slowParts, slowPart = 8, 1 << 20
	released := make(chan struct{}, 8)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 64<<10)
		if r.URL.Path == "/slow" {
			w.Header().Set("Content-Length", strconv.Itoa(slowParts*slowPart))
			for i := 0; i < slowParts*slowPart/len(buf); i++ {
				_, _ = w.Write(buf)
			}
			return
		}
		for {
			if _, err := w.Write(buf); err != nil {
				released <- struct{}{}
				return
			}
		}
	}))
	defer upstream.Close()
	initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(upstream.URL, `"buffer_request_body": false`))
	handler := http.HandlerFunc(ServeProxyHTTP)
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: handler, SendTimeout: sendTimeout})
	defer srv.Close()
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{nativeHTTP1TestCertificate(t)}}
	tlsSrv, tlsAddr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: handler, SendTimeout: sendTimeout}, tlsConfig)
	defer tlsSrv.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	h3Srv := &http3.Server{TLSConfig: tlsConfig.Clone(), Handler: sendtimeout.Handler(WithProxyResponseAbort(handler), sendTimeout, 0)}
	go func() { _ = h3Srv.Serve(pc) }()
	defer h3Srv.Close()

	insecure := &tls.Config{InsecureSkipVerify: true}
	h1 := &http.Transport{TLSClientConfig: insecure.Clone()}
	defer h1.CloseIdleConnections()
	h2 := &http2.Transport{TLSClientConfig: insecure.Clone()}
	defer h2.CloseIdleConnections()
	h3 := &http3.Transport{TLSClientConfig: insecure.Clone()}
	defer h3.Close()
	for _, client := range []struct {
		name, url string
		major     int
		transport http.RoundTripper
	}{
		{"http1", "http://" + addr, 1, h1},
		{"https1", "https://" + tlsAddr, 1, h1},
		{"http2", "https://" + tlsAddr, 2, h2},
		{"http3", "https://" + pc.LocalAddr().String(), 3, h3},
	} {
		t.Run(client.name, func(t *testing.T) {
			c := &http.Client{Transport: client.transport}
			stalled, err := c.Get(client.url + "/endless")
			if err != nil {
				t.Fatal(err)
			}
			defer stalled.Body.Close()
			if stalled.ProtoMajor != client.major {
				t.Fatalf("got %s", stalled.Proto)
			}
			select {
			case <-released:
			case <-time.After(20 * time.Second):
				t.Fatal("the stalled client still holds the upstream")
			}

			slow, err := c.Get(client.url + "/slow")
			if err != nil {
				t.Fatal(err)
			}
			defer slow.Body.Close()
			start := time.Now()
			for i := 0; i < slowParts; i++ {
				time.Sleep(sendTimeout / 3)
				if n, err := io.CopyN(io.Discard, slow.Body, slowPart); err != nil {
					t.Fatalf("part %d: n=%d err=%v", i, n, err)
				}
			}
			if took := time.Since(start); took < 2*sendTimeout {
				t.Fatalf("the slow response took %v, too short to show anything", took)
			}
		})
	}
}

// A connection that was accepted before the shutdown can register after it.
func TestNativeHTTP2ShutdownReachesLateConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &nativeHTTP1Server{Handler: http.NotFoundHandler()}
		srv.mu.Lock()
		if err := srv.configureHTTP2Locked(); err != nil {
			t.Fatal(err)
		}
		srv.mu.Unlock()
		client, server := net.Pipe()
		defer client.Close()
		srv.wg.Add(1)
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			done <- srv.Shutdown(ctx)
		}()
		synctest.Wait()
		go func() {
			defer srv.wg.Done()
			srv.h2.ServeConn(server, &http2.ServeConnOpts{BaseConfig: srv.h2Base, Handler: srv.h2Base.Handler})
		}()
		go func() {
			_, _ = io.WriteString(client, http2.ClientPreface)
			_ = http2.NewFramer(client, client).WriteSettings()
		}()
		for fr := http2.NewFramer(io.Discard, client); ; {
			frame, err := fr.ReadFrame()
			if err != nil {
				t.Fatalf("no GOAWAY: %v", err)
			}
			if _, ok := frame.(*http2.GoAwayFrame); ok {
				break
			}
		}
		go func() { _, _ = io.Copy(io.Discard, client) }()
		if err := <-done; err != nil {
			t.Fatalf("shutdown=%v", err)
		}
	})
}

func TestNativeHTTP2ShutdownSendsGoAwayAndDrains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		srv := &nativeHTTP1Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			_, _ = io.WriteString(w, "complete")
		})}
		open := func() *http2.Framer {
			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close() })
			srv.wg.Add(1)
			go func() {
				defer srv.wg.Done()
				srv.serveHTTP2Conn(context.Background(), server)
			}()
			if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(client, http2.ClientPreface); err != nil {
				t.Fatal(err)
			}
			fr := http2.NewFramer(client, client)
			if err := fr.WriteSettings(); err != nil {
				t.Fatal(err)
			}
			for {
				frame, err := fr.ReadFrame()
				if err != nil {
					t.Fatal(err)
				}
				if f, ok := frame.(*http2.SettingsFrame); ok && f.IsAck() {
					return fr
				}
			}
		}
		idle, active := open(), open()
		nativeHTTP2RawWriteHeaders(t, active, 1, true, hpack.HeaderField{Name: ":method", Value: "GET"}, hpack.HeaderField{Name: ":scheme", Value: "https"}, hpack.HeaderField{Name: ":authority", Value: "example.test"}, hpack.HeaderField{Name: ":path", Value: "/"})
		<-started
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			done <- srv.Shutdown(ctx)
		}()
		for i, fr := range []*http2.Framer{idle, active} {
			frame, err := fr.ReadFrame()
			for frame != nil && frame.Header().Type == http2.FrameWindowUpdate {
				frame, err = fr.ReadFrame()
			}
			goaway, ok := frame.(*http2.GoAwayFrame)
			if err != nil || !ok || goaway.ErrCode != http2.ErrCodeNo || goaway.LastStreamID != uint32(i) {
				close(release)
				t.Fatalf("connection %d: frame=%v err=%v, want GOAWAY", i, frame, err)
			}
		}
		select {
		case err := <-done:
			close(release)
			t.Fatalf("shutdown before stream ended: %v", err)
		default:
		}
		close(release)
		var body strings.Builder
		for {
			frame, err := active.ReadFrame()
			if err != nil {
				t.Fatal(err)
			}
			if f, ok := frame.(*http2.DataFrame); ok {
				body.Write(f.Data())
				if f.StreamEnded() {
					break
				}
			}
		}
		if err := <-done; err != nil || body.String() != "complete" {
			t.Fatalf("shutdown=%v response=%q", err, body.String())
		}
	})
}
