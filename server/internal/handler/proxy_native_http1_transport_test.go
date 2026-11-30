package handler

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeHTTP1TransportRoundTripPreservesRequestAndTrailers(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Method; got != http.MethodPost {
			t.Fatalf("method=%q want POST", got)
		}
		if got := r.Host; got == "" {
			t.Fatal("missing upstream host")
		}
		if got := r.Header.Get("X-Test"); got != "ok" {
			t.Fatalf("X-Test=%q want ok", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read upstream request body: %v", err)
		}
		if got := string(body); got != "payload" {
			t.Fatalf("body=%q want payload", got)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Trailer", "X-Upstream-Trailer")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte("created")); err != nil {
			t.Fatalf("write upstream response: %v", err)
		}
		w.Header().Set("X-Upstream-Trailer", "done")
	}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/submit?q=1", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Test", "ok")
	req.ContentLength = int64(len("payload"))

	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.StatusCode; got != http.StatusCreated {
		t.Fatalf("status=%d want=201", got)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if got := string(body); got != "created" {
		t.Fatalf("response body=%q want created", got)
	}
	if got := resp.Trailer.Get("X-Upstream-Trailer"); got != "done" {
		t.Fatalf("trailer=%q want done", got)
	}
}

func TestTukuyomiProxyUpgradeResponseDoesNotInjectConnectionClose(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		Status:     "101 Switching Protocols",
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Connection":           []string{"Upgrade"},
			"Upgrade":              []string{"websocket"},
			"Sec-Websocket-Accept": []string{"ok"},
		},
		Close: false,
	}
	var out bytes.Buffer
	if err := writeTukuyomiProxyUpgradeResponse(&out, resp, "websocket"); err != nil {
		t.Fatalf("writeTukuyomiProxyUpgradeResponse: %v", err)
	}
	raw := out.String()
	if strings.Contains(raw, "Connection: close\r\n") {
		t.Fatalf("upgrade response injected Connection: close:\n%s", raw)
	}
	if !strings.Contains(raw, "Connection: Upgrade\r\n") {
		t.Fatalf("upgrade response missing Connection: Upgrade:\n%s", raw)
	}
}

func TestNativeHTTP1TransportReusesDrainedConnection(t *testing.T) {
	var newConns atomic.Int64
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	upstream.Start()
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	for i := 0; i < 3; i++ {
		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/reuse", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip %d: %v", i, err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body %d: %v", i, err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatalf("close body %d: %v", i, err)
		}
		if string(body) != "ok" {
			t.Fatalf("body %d=%q want ok", i, string(body))
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("new connections=%d want 1", got)
	}
}

func TestNativeHTTP1TransportKeepsReleasedConnectionWhenRequestContextEnds(t *testing.T) {
	var newConns atomic.Int64
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	upstream.Start()
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	// The server cancels the request context when the proxy handler returns,
	// right after the response body is released. A non-replayable POST fails
	// if that cancel closes the pooled connection the next request takes.
	for i := 0; i < 200; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream.URL+"/reuse", io.NopCloser(strings.NewReader("payload")))
		if err != nil {
			cancel()
			t.Fatalf("NewRequest: %v", err)
		}
		req.ContentLength = int64(len("payload"))
		req.GetBody = nil
		resp, err := rt.RoundTrip(req)
		if err != nil {
			cancel()
			t.Fatalf("RoundTrip %d: %v", i, err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			cancel()
			t.Fatalf("read body %d: %v", i, err)
		}
		if err := resp.Body.Close(); err != nil {
			cancel()
			t.Fatalf("close body %d: %v", i, err)
		}
		cancel()
		if string(body) != "ok" {
			t.Fatalf("body %d=%q want ok", i, string(body))
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("new connections=%d want 1", got)
	}
}

func TestNativeHTTP1TransportDoesNotPoolConnectionClosedByRequestContext(t *testing.T) {
	var newConns atomic.Int64
	closedConns := make(chan struct{}, 4)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/empty" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			newConns.Add(1)
		case http.StateClosed:
			select {
			case closedConns <- struct{}{}:
			default:
			}
		}
	}
	upstream.Start()
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstream.URL+"/empty", nil)
	if err != nil {
		cancel()
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		cancel()
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := resp.StatusCode; got != http.StatusNoContent {
		cancel()
		t.Fatalf("status=%d want=204", got)
	}
	// The request context ends before the empty body is closed, so the
	// connection is closed and must not return to the idle pool.
	cancel()
	select {
	case <-closedConns:
	case <-time.After(5 * time.Second):
		t.Fatal("connection was not closed after the request context ended")
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}

	next, err := http.NewRequest(http.MethodPost, upstream.URL+"/next", io.NopCloser(strings.NewReader("payload")))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	next.ContentLength = int64(len("payload"))
	next.GetBody = nil
	resp, err = rt.RoundTrip(next)
	if err != nil {
		t.Fatalf("RoundTrip after context close: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body=%q want ok", string(body))
	}
	if got := newConns.Load(); got != 2 {
		t.Fatalf("new connections=%d want 2", got)
	}
}

func TestNativeHTTP1TransportRetriesStaleIdleConnectionForReplayableRequest(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	insertClosedNativeHTTP1IdleConn(t, rt, upstream.URL)

	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/retry", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip with stale idle retry: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body=%q want ok", string(body))
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits=%d want 1", got)
	}
}

func TestNativeHTTP1TransportRetriesStaleIdleConnectionForOpaqueEmptyGetBody(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	insertClosedNativeHTTP1IdleConn(t, rt, upstream.URL)

	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/retry-empty", io.NopCloser(strings.NewReader("")))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.ContentLength = 0
	req.GetBody = nil
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip with opaque empty GET stale idle retry: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body=%q want ok", string(body))
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits=%d want 1", got)
	}
}

func TestNativeHTTP1TransportRetriesStaleIdleConnectionForObservedEmptyProxyBodyCounter(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	insertClosedNativeHTTP1IdleConn(t, rt, upstream.URL)

	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/retry-counter", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Body = &proxyRequestBodyCounter{rc: io.NopCloser(strings.NewReader(""))}
	req.ContentLength = -1
	req.GetBody = nil
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip with empty proxy body counter stale idle retry: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body=%q want ok", string(body))
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits=%d want 1", got)
	}
}

func TestNativeHTTP1TransportRetriesFreshClosedConnectionForReplayableRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var accepted atomic.Int64
	errCh := make(chan error, 2)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					errCh <- err
				}
				return
			}
			if accepted.Add(1) == 1 {
				_ = conn.Close()
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					errCh <- err
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
			}(conn)
		}
	}()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/fresh-close", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip with fresh closed retry: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body=%q want ok", string(body))
	}
	if got := accepted.Load(); got != 2 {
		t.Fatalf("accepted connections=%d want 2", got)
	}
	select {
	case err := <-errCh:
		t.Fatalf("test listener error: %v", err)
	default:
	}
}

func TestNativeHTTP1TransportDoesNotRetryStaleIdleConnectionForNonReplayableBody(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	insertClosedNativeHTTP1IdleConn(t, rt, upstream.URL)

	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/no-retry", io.NopCloser(strings.NewReader("payload")))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.ContentLength = int64(len("payload"))
	req.GetBody = nil
	resp, err := rt.RoundTrip(req)
	if err == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("RoundTrip succeeded; expected stale idle error without retry (upstream hits=%d get_body_nil=%t)", hits.Load(), req.GetBody == nil)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("upstream hits=%d want 0", got)
	}
}

func TestNativeHTTP1TransportDoesNotRetryStaleIdleConnectionForUnsafeReplayableBody(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	insertClosedNativeHTTP1IdleConn(t, rt, upstream.URL)

	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/unsafe", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("RoundTrip succeeded; expected stale idle error without unsafe POST retry")
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("upstream hits=%d want 0", got)
	}
}

func TestNativeHTTP1TransportRetriesStaleIdleConnectionWithIdempotencyKey(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	insertClosedNativeHTTP1IdleConn(t, rt, upstream.URL)

	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/idempotent", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Idempotency-Key", "retry-safe")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip with idempotent stale idle retry: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body=%q want ok", string(body))
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits=%d want 1", got)
	}
}

func insertClosedNativeHTTP1IdleConn(t *testing.T, rt *nativeHTTP1Transport, rawURL string) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	client, server := net.Pipe()
	_ = client.Close()
	_ = server.Close()
	address, err := proxyDialAddress(u)
	if err != nil {
		t.Fatalf("resolve upstream dial address: %v", err)
	}
	key := nativeHTTP1ConnKey{
		scheme:     u.Scheme,
		address:    address,
		serverName: nativeHTTP1ServerName(rt.tlsConfig, u.Hostname()),
	}
	pc := &nativeHTTP1PooledConn{
		key:    key,
		conn:   client,
		br:     bufio.NewReader(client),
		bw:     bufio.NewWriter(client),
		idleAt: time.Now(),
	}
	rt.mu.Lock()
	rt.idle[key] = append(rt.idle[key], pc)
	rt.totalIdle++
	rt.active[key]++
	rt.mu.Unlock()
}

func TestNativeHTTP1TransportDoesNotReuseUndrainedBody(t *testing.T) {
	var newConns atomic.Int64
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "6")
		_, _ = w.Write([]byte("abcdef"))
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	upstream.Start()
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	first, err := http.NewRequest(http.MethodGet, upstream.URL+"/partial", nil)
	if err != nil {
		t.Fatalf("NewRequest first: %v", err)
	}
	resp, err := rt.RoundTrip(first)
	if err != nil {
		t.Fatalf("RoundTrip first: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatalf("read first byte: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close first body: %v", err)
	}

	second, err := http.NewRequest(http.MethodGet, upstream.URL+"/second", nil)
	if err != nil {
		t.Fatalf("NewRequest second: %v", err)
	}
	resp, err = rt.RoundTrip(second)
	if err != nil {
		t.Fatalf("RoundTrip second: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	if got := newConns.Load(); got != 2 {
		t.Fatalf("new connections=%d want 2", got)
	}
}

func TestNativeHTTP1TransportHonorsMaxConnsPerHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     1,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	firstReq, err := http.NewRequest(http.MethodGet, upstream.URL+"/first", nil)
	if err != nil {
		t.Fatalf("NewRequest first: %v", err)
	}
	firstResp, err := rt.RoundTrip(firstReq)
	if err != nil {
		t.Fatalf("RoundTrip first: %v", err)
	}
	defer firstResp.Body.Close()

	secondDone := make(chan error, 1)
	go func() {
		secondReq, err := http.NewRequest(http.MethodGet, upstream.URL+"/second", nil)
		if err != nil {
			secondDone <- err
			return
		}
		secondResp, err := rt.RoundTrip(secondReq)
		if err != nil {
			secondDone <- err
			return
		}
		_, _ = io.Copy(io.Discard, secondResp.Body)
		_ = secondResp.Body.Close()
		secondDone <- nil
	}()

	select {
	case err := <-secondDone:
		t.Fatalf("second request completed before first body was released: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := firstResp.Body.Close(); err != nil {
		t.Fatalf("close first body: %v", err)
	}
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("second request after release: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second request did not proceed after first body was released")
	}
}

func TestNativeHTTP1TransportUsesConfiguredTLSServerName(t *testing.T) {
	sni := make(chan string, 1)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	upstream.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni <- hello.ServerName
			return upstream.TLS, nil
		},
	}
	upstream.StartTLS()
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{
		TLS: proxyTransportTLSConfig{
			InsecureSkipVerify: true,
			ServerName:         "backend.internal",
		},
	})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/tls", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	select {
	case got := <-sni:
		if got != "backend.internal" {
			t.Fatalf("SNI=%q want backend.internal", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe TLS ClientHello")
	}
}

func TestNativeHTTP1ReadResponseRejectsOversizedHeaders(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", nativeHTTP1MaxResponseHeaderBytes) + "\r\n\r\n"
	req := httptest.NewRequest(http.MethodGet, "http://backend.example/", nil)
	_, err := nativeHTTP1ReadResponse(bufio.NewReader(strings.NewReader(raw)), req)
	if err == nil {
		t.Fatal("nativeHTTP1ReadResponse succeeded for oversized headers")
	}
}

func TestBuildProxyTransportDefaultProfileUsesNativeHTTP1(t *testing.T) {
	rt, err := buildProxyTransportFromProfile(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyTransportFromProfile: %v", err)
	}
	if _, ok := rt.(*nativeHTTP1Transport); !ok {
		t.Fatalf("transport=%T want *nativeHTTP1Transport", rt)
	}
}

type idleGapUpstream struct {
	srv    *httptest.Server
	conns  atomic.Int64
	closed chan struct{}
}

// startIdleGapUpstream closes idle keep-alive connections after idle and
// reports every closed connection on closed.
func startIdleGapUpstream(t *testing.T, idle time.Duration, useTLS bool) *idleGapUpstream {
	t.Helper()
	u := &idleGapUpstream{closed: make(chan struct{}, 64)}
	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	u.srv.Config.IdleTimeout = idle
	u.srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			u.conns.Add(1)
		case http.StateClosed:
			select {
			case u.closed <- struct{}{}:
			default:
			}
		}
	}
	if useTLS {
		u.srv.StartTLS()
	} else {
		u.srv.Start()
	}
	t.Cleanup(u.srv.Close)
	return u
}

func idleGapTransport(t *testing.T) *nativeHTTP1Transport {
	t.Helper()
	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{MaxIdleConns: 100, MaxIdleConnsPerHost: 100, MaxConnsPerHost: 100}), proxyTransportProfile{
		TLS: proxyTransportTLSConfig{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	t.Cleanup(rt.CloseIdleConnections)
	return rt
}

// idleGapPost sends a POST whose body cannot be replayed, so the transport
// cannot hide a dead connection by sending again.
func idleGapPost(rt http.RoundTripper, rawURL string) error {
	req, err := http.NewRequest(http.MethodPost, rawURL+"/p", strings.NewReader("hello"))
	if err != nil {
		return err
	}
	req.GetBody = nil
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// A pooled connection that the upstream closed while it was idle is not
// reused: the next request opens a new connection instead of failing.
func TestNativeHTTP1TransportReplacesIdleConnClosedByUpstream(t *testing.T) {
	for _, mode := range []string{"plain", "tls"} {
		t.Run(mode, func(t *testing.T) {
			up := startIdleGapUpstream(t, 100*time.Millisecond, mode == "tls")
			rt := idleGapTransport(t)
			for i := 0; i < 3; i++ {
				if err := idleGapPost(rt, up.srv.URL); err != nil {
					t.Fatalf("POST %d: %v", i+1, err)
				}
				select {
				case <-up.closed:
				case <-time.After(5 * time.Second):
					t.Fatal("upstream did not close the idle connection")
				}
				// Let the FIN reach the pooled connection on loopback.
				time.Sleep(20 * time.Millisecond)
			}
			if got := up.conns.Load(); got != 3 {
				t.Fatalf("upstream connections=%d want 3", got)
			}
		})
	}
}

// The check does not drop live connections.
func TestNativeHTTP1TransportKeepsLiveIdleConn(t *testing.T) {
	for _, mode := range []string{"plain", "tls"} {
		t.Run(mode, func(t *testing.T) {
			up := startIdleGapUpstream(t, time.Minute, mode == "tls")
			rt := idleGapTransport(t)
			for i := 0; i < 50; i++ {
				if err := idleGapPost(rt, up.srv.URL); err != nil {
					t.Fatalf("POST %d: %v", i+1, err)
				}
			}
			if got := up.conns.Load(); got != 1 {
				t.Fatalf("upstream connections=%d want 1", got)
			}
		})
	}
}

func TestNativeHTTP1IdleConnClosedByPeer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pair := func(t *testing.T) (client, server net.Conn) {
		t.Helper()
		accepted := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			accepted <- c
		}()
		client, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		server = <-accepted
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		return client, server
	}
	eventually := func(t *testing.T, conn net.Conn, want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for nativeHTTP1IdleConnClosedByPeer(conn) != want {
			if time.Now().After(deadline) {
				t.Fatalf("closed by peer=%v, want %v", !want, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	t.Run("live", func(t *testing.T) {
		client, _ := pair(t)
		if nativeHTTP1IdleConnClosedByPeer(client) {
			t.Fatal("a live connection was reported closed")
		}
	})
	t.Run("peer closed", func(t *testing.T) {
		client, server := pair(t)
		_ = server.Close()
		eventually(t, client, true)
	})
	t.Run("peer wrote unexpected data", func(t *testing.T) {
		client, server := pair(t)
		_, _ = server.Write([]byte("x"))
		eventually(t, client, true)
		// The peek does not consume the byte.
		buf := make([]byte, 1)
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := client.Read(buf); n != 1 || err != nil || buf[0] != 'x' {
			t.Fatalf("read after the check: n=%d err=%v", n, err)
		}
	})
	t.Run("closed locally", func(t *testing.T) {
		client, _ := pair(t)
		_ = client.Close()
		if !nativeHTTP1IdleConnClosedByPeer(client) {
			t.Fatal("a closed connection was reported live")
		}
	})
	t.Run("tls peer closed", func(t *testing.T) {
		client, server := pair(t)
		tlsClient := tls.Client(client, &tls.Config{InsecureSkipVerify: true})
		_ = server.Close()
		eventually(t, tlsClient, true)
	})
	t.Run("not a socket", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		if nativeHTTP1IdleConnClosedByPeer(a) {
			t.Fatal("a connection without a socket was reported closed")
		}
	})
}
