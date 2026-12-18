package handler

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tukuyomi/internal/config"
	"tukuyomi/internal/waf"
)

func TestNativeHTTP1ServerRoundTripAndKeepAlive(t *testing.T) {
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Path", r.URL.Path)
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	if _, err := io.WriteString(conn, "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatalf("write first request: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse first: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok:/one" || resp.Header.Get("X-Path") != "/one" {
		t.Fatalf("first response body=%q header=%q", string(body), resp.Header.Get("X-Path"))
	}

	if _, err := io.WriteString(conn, "GET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatalf("write second request: %v", err)
	}
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse second: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok:/two" {
		t.Fatalf("second response body=%q", string(body))
	}
	if got := srv.keepAliveReuses.Load(); got != 1 {
		t.Fatalf("keepAliveReuses=%d want 1", got)
	}
}

func TestNativeHTTP1ServerDrainsUnreadSmallRequestBodyBeforeKeepAlive(t *testing.T) {
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Path", r.URL.Path)
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	if _, err := io.WriteString(conn, "POST /clear HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"); err != nil {
		t.Fatalf("write first request: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse first: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok:/clear" {
		t.Fatalf("first status=%d body=%q", resp.StatusCode, string(body))
	}

	if _, err := io.WriteString(conn, "GET /cache-store HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatalf("write second request: %v", err)
	}
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse second: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok:/cache-store" {
		t.Fatalf("second status=%d body=%q", resp.StatusCode, string(body))
	}
	if got := srv.keepAliveReuses.Load(); got != 1 {
		t.Fatalf("keepAliveReuses=%d want 1", got)
	}
}

func TestNativeHTTP1ServerBodyInspectionBlockKeepsConnectionUsable(t *testing.T) {
	r, recorder := startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeInspectPrefix)
	srv, addr := nativeHTTP1StartTestServer(t, r)
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	attack := "q=%3Cscript%3E&pad=" + strings.Repeat("a", 4096)
	if _, err := io.WriteString(conn, "POST /form HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "+strconv.Itoa(len(attack))+"\r\n\r\n"+attack); err != nil {
		t.Fatalf("write attack request: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse attack: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("attack status=%d want=403", resp.StatusCode)
	}

	if _, err := io.WriteString(conn, "GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatalf("write next request: %v", err)
	}
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse next: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("next status=%d want=200", resp.StatusCode)
	}
	if got := srv.keepAliveReuses.Load(); got != 1 {
		t.Fatalf("keepAliveReuses=%d want 1", got)
	}
	if bodies := recorder.snapshot(); len(bodies) != 1 || bodies[0] != "" {
		t.Fatalf("upstream bodies=%d, want only the GET", len(bodies))
	}
}

func TestNativeHTTP1ServerInspectsAbsoluteFormRequestURI(t *testing.T) {
	r, _ := startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeInspectPrefix)
	if _, _, err := getLogsStatsStore().writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{{
		Path: config.DefaultBaseRuleAssetPath,
		Kind: wafRuleAssetKindBase,
		Raw:  []byte("SecRuleEngine On\nSecRule REQUEST_URI \"@beginsWith /admin\" \"id:100001,phase:1,deny,status:403,log\"\n"),
	}}, configVersionSourceImport, "", "test waf asset import", 0); err != nil {
		t.Fatalf("write waf rule assets: %v", err)
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		t.Fatalf("reload waf: %v", err)
	}
	srv, addr := nativeHTTP1StartTestServer(t, r)
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	for _, tc := range []struct {
		target string
		status int
	}{
		{target: "http://example.com/admin/users", status: http.StatusForbidden},
		{target: "/admin/users", status: http.StatusForbidden},
		{target: "http://example.com/public", status: http.StatusOK},
	} {
		if _, err := io.WriteString(conn, "GET "+tc.target+" HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
			t.Fatalf("write %s: %v", tc.target, err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("ReadResponse %s: %v", tc.target, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("%s status=%d want=%d", tc.target, resp.StatusCode, tc.status)
		}
	}
}

func TestNativeHTTP1ServerBodyInspectionExpectContinue(t *testing.T) {
	r, recorder := startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeReject)
	srv, addr := nativeHTTP1StartTestServer(t, r)
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	body := "name=alice"
	if _, err := io.WriteString(conn, "POST /form HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nExpect: 100-continue\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"); err != nil {
		t.Fatalf("write headers: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 100") {
		t.Fatalf("interim line=%q err=%v, want 100 Continue before the body is sent", line, err)
	}
	if blank, err := br.ReadString('\n'); err != nil || blank != "\r\n" {
		t.Fatalf("interim terminator=%q err=%v", blank, err)
	}
	if _, err := io.WriteString(conn, body); err != nil {
		t.Fatalf("write body: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want=200", resp.StatusCode)
	}
	if bodies := recorder.snapshot(); len(bodies) != 1 || bodies[0] != body {
		t.Fatalf("upstream bodies=%q", bodies)
	}

	conn2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn2.Close()
	br2 := bufio.NewReader(conn2)
	if _, err := io.WriteString(conn2, "POST /form HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nExpect: 100-continue\r\nContent-Length: 4096\r\n\r\n"); err != nil {
		t.Fatalf("write oversize headers: %v", err)
	}
	_ = conn2.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err = http.ReadResponse(br2, nil)
	if err != nil {
		t.Fatalf("ReadResponse oversize: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status=%d want=413 without 100 Continue", resp.StatusCode)
	}
	if _, err := br2.ReadByte(); err == nil {
		t.Fatal("connection stayed open after rejecting an unsent Expect body")
	}
	if got := len(recorder.snapshot()); got != 1 {
		t.Fatalf("oversize request reached upstream: %d bodies", got)
	}
}

func TestNativeHTTP1ServerConnectionClose(t *testing.T) {
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("bye"))
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := br.Peek(1); err == nil {
		t.Fatal("connection remained readable; want close")
	}
}

func TestNativeHTTP1ServerShutdownDrainsInFlight(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write([]byte("done"))
	}))
	defer srv.Close()

	done := make(chan error, 1)
	go func() {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
			done <- err
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			done <- err
			return
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			done <- err
			return
		}
		if string(body) != "done" {
			done <- errors.New("unexpected body")
			return
		}
		done <- nil
	}()
	<-entered
	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		shutdownDone <- srv.Shutdown(ctx)
	}()
	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown returned before in-flight request drained: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestNativeHTTP1ServerShutdownTimeout(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write([]byte("late"))
	}))
	defer func() {
		close(release)
		_ = srv.Close()
	}()
	go func() {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		_, _ = http.ReadResponse(bufio.NewReader(conn), nil)
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := srv.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown err=%v want deadline exceeded", err)
	}
}

func TestNativeHTTP1ServerShutdownClosesIdleWithoutGaugeLeak(t *testing.T) {
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("idle"))
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	deadline := time.Now().Add(time.Second)
	for srv.idleConnections.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("idleConnections=%d want 1 before shutdown", srv.idleConnections.Load())
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := srv.idleConnections.Load(); got != 0 {
		t.Fatalf("idleConnections=%d want 0 after shutdown", got)
	}
}

func TestNativeHTTP1ServerParseError(t *testing.T) {
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler should not run for parse error")
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\n folded: no\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status=%d want 400", resp.StatusCode)
	}
	if got := srv.parseErrors.Load(); got != 1 {
		t.Fatalf("parseErrors=%d want 1", got)
	}
}

func TestNativeHTTP1RequestHeaderValues(t *testing.T) {
	for _, tc := range []struct{ name, headers string }{
		{"Host leading CR", "Host: \rexample.com\r\nX-Test: ok"},
		{"Host trailing CR", "Host: example.com\r\r\nX-Test: ok"},
		{"X-Test leading CR", "Host: example.com\r\nX-Test:\t\rok"},
		{"X-Test trailing CR", "Host: example.com\r\nX-Test: ok\r \t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.headers + "\r\n\r\n"
			h, err := nativeHTTP1ReadHeaderBlock(bufio.NewReader(strings.NewReader(raw)), nativeHTTP1MaxResponseHeaderBytes)
			if err != nil || h.Get("Host") != "example.com" || h.Get("X-Test") != "ok" {
				t.Fatalf("upstream header=%v err=%v", h, err)
			}
			serverConn, clientConn := net.Pipe()
			ln := &nativeHTTP1SingleConnListener{conn: serverConn, done: make(chan struct{})}
			srv := &nativeHTTP1Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})}
			go srv.Serve(ln)
			defer srv.Close()
			defer clientConn.Close()
			_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(clientConn, "GET / HTTP/1.1\r\n"+raw); err != nil {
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

	req := nativeHTTP1BuildRequestFromString(t, "POST / HTTP/1.1\r\nHost: \texample.com\t \r\nX-Test:\t a\tb \t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: \rok\r\r\n\r\n")
	if req.Host != "example.com" || req.Header.Get("X-Test") != "a\tb" {
		t.Fatalf("Host=%q X-Test=%q", req.Host, req.Header.Get("X-Test"))
	}
	if _, err := io.ReadAll(req.Body); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
}

func TestNativeHTTP1ServerScrubsInvalidResponseHeader(t *testing.T) {
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Good", "ok")
		w.Header()["X-Bad"] = []string{"bad\nvalue"}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.Header.Get("X-Good") != "ok" {
		t.Fatalf("X-Good=%q", resp.Header.Get("X-Good"))
	}
	if strings.TrimSpace(resp.Header.Get("X-Bad")) != "" {
		t.Fatalf("X-Bad leaked: %q", resp.Header.Get("X-Bad"))
	}
}

func TestNativeHTTP1ServerReaderReuseDoesNotLeakHeadersAcrossConnections(t *testing.T) {
	seen := make(chan string, 2)
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("X-Leak")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	nativeHTTP1WriteSingleRequest(t, addr, "GET /first HTTP/1.1\r\nHost: example.com\r\nX-Leak: first\r\nConnection: close\r\n\r\n")
	nativeHTTP1WriteSingleRequest(t, addr, "GET /second HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")

	first := <-seen
	second := <-seen
	if first != "first" {
		t.Fatalf("first X-Leak=%q want first", first)
	}
	if second != "" {
		t.Fatalf("second X-Leak leaked from pooled reader: %q", second)
	}
}

func nativeHTTP1WriteSingleRequest(t *testing.T, addr string, raw string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want 200", resp.StatusCode)
	}
}

func nativeHTTP1StartTestServer(t *testing.T, handler http.Handler) (*nativeHTTP1Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := &nativeHTTP1Server{Handler: handler}
	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	return srv, ln.Addr().String()
}

func TestNativeHTTP1ServerRejectsConnectionReturnedAfterShutdown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	release := make(chan struct{})
	releaseAccept := sync.OnceFunc(func() { close(release) })
	delayed := &nativeHTTP1DelayedAcceptListener{
		Listener: ln,
		accepted: make(chan struct{}),
		release:  release,
	}
	srv := &nativeHTTP1Server{Handler: http.NotFoundHandler()}
	serveDone := make(chan struct{})
	var serveErr error
	go func() {
		serveErr = srv.Serve(delayed)
		close(serveDone)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		releaseAccept()
		select {
		case <-serveDone:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not exit during cleanup")
		}
	})

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	select {
	case <-delayed.accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("listener did not accept the connection")
	}

	// The listener owns this connection until Accept returns it to Serve.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown while Accept is returning: %v", err)
	}
	releaseAccept()
	select {
	case <-serveDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not exit after rejecting the connection")
	}
	if !errors.Is(serveErr, http.ErrServerClosed) {
		t.Fatalf("Serve error=%v, want ErrServerClosed", serveErr)
	}
	if got := srv.acceptedConnections.Load(); got != 0 {
		t.Errorf("acceptedConnections=%d, want 0", got)
	}
	if got := srv.rejectedConnections.Load(); got != 1 {
		t.Errorf("rejectedConnections=%d, want 1", got)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	var buf [1]byte
	if _, err := conn.Read(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("rejected connection read error=%v, want EOF", err)
	}
}

type nativeHTTP1DelayedAcceptListener struct {
	net.Listener
	accepted chan struct{}
	release  <-chan struct{}
}

func (ln *nativeHTTP1DelayedAcceptListener) Accept() (net.Conn, error) {
	conn, err := ln.Listener.Accept()
	if err == nil {
		close(ln.accepted)
		<-ln.release
	}
	return conn, err
}
