package handler

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tukuyomi/internal/waf"
)

func TestCloneProxyTransportRequestWithContextIsolatesHeaderMap(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/demo", nil)
	req.Header.Set("Traceparent", "old")
	req.Header.Set("X-Request", "one")
	ctx := context.WithValue(req.Context(), ctxKey("transport-clone-test"), "value")

	out := cloneProxyTransportRequestWithContext(req, ctx)
	if out == req {
		t.Fatal("transport request clone returned original request")
	}
	if out.Context() != ctx {
		t.Fatal("transport request clone did not attach requested context")
	}

	out.Header.Set("Traceparent", "new")
	out.Header.Set("X-Added", "yes")

	if got := req.Header.Get("Traceparent"); got != "old" {
		t.Fatalf("source traceparent=%q want old", got)
	}
	if got := req.Header.Get("X-Added"); got != "" {
		t.Fatalf("source X-Added=%q want empty", got)
	}
	if got := out.Header.Get("X-Request"); got != "one" {
		t.Fatalf("clone X-Request=%q want one", got)
	}
}

func TestCloneProxyRetryRequestDoesNotMutateSourceRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/original?keep=1", nil)
	req.Host = "proxy.local"
	req.Header.Set("Traceparent", "old")
	originalURL := req.URL.String()
	originalHost := req.Host

	classification := proxyRouteClassification{
		Source:         proxyRouteResolutionRoute,
		OriginalHost:   "proxy.local",
		RewrittenHost:  "backend.host",
		RewrittenPath:  "/rewritten",
		RewrittenQuery: "q=1",
	}
	candidate := proxyRouteTargetCandidate{
		Name:   "backend",
		Target: mustURL("http://backend.local/base?from=target"),
	}

	out, cancel, err := cloneProxyRetryRequest(req, req.Context(), classification, candidate, 0, proxyRetryPolicy{})
	if err != nil {
		t.Fatalf("cloneProxyRetryRequest: %v", err)
	}
	if cancel != nil {
		t.Fatal("cloneProxyRetryRequest returned unexpected cancel for no timeout policy")
	}
	if out == req {
		t.Fatal("retry request clone returned original request")
	}

	out.Header.Set("Traceparent", "new")
	out.URL.Path = "/mutated"

	if got := req.URL.String(); got != originalURL {
		t.Fatalf("source URL=%q want %q", got, originalURL)
	}
	if got := req.Host; got != originalHost {
		t.Fatalf("source Host=%q want %q", got, originalHost)
	}
	if got := req.Header.Get("Traceparent"); got != "old" {
		t.Fatalf("source traceparent=%q want old", got)
	}
	if got := out.URL.Scheme; got != "http" {
		t.Fatalf("retry URL scheme=%q want http", got)
	}
	if got := out.URL.Host; got != "backend.local" {
		t.Fatalf("retry URL host=%q want backend.local", got)
	}
	if got := out.Host; got != "backend.host" {
		t.Fatalf("retry Host=%q want backend.host", got)
	}
}

func TestPrepareTukuyomiProxyRequestDoesNotMutateSourceRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://proxy.local/original?keep=1", strings.NewReader("body"))
	req.Host = "proxy.local"
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("X-Custom", "one")
	req.Header.Set("X-Remove", "drop-me")
	originalURL := req.URL.String()
	originalHost := req.Host

	classification := proxyRouteClassification{
		Source:         proxyRouteResolutionRoute,
		OriginalHost:   "proxy.local",
		RewrittenHost:  "backend.host",
		RewrittenPath:  "/rewritten",
		RewrittenQuery: "q=1",
		RequestHeaderOps: ProxyRouteHeaderOperations{
			Set:    map[string]string{"X-Route": "yes"},
			Remove: []string{"X-Remove"},
		},
	}
	selection := proxyRouteTransportSelection{
		SelectedUpstream: "primary",
		HealthKey:        "primary",
		Target:           mustURL("http://backend.local/base"),
		RewrittenHost:    "backend.host",
	}
	ctx := withProxyRouteClassification(req.Context(), classification)
	ctx = withProxyRouteTransportSelection(ctx, selection)
	req = req.WithContext(ctx)

	out, _, err := prepareTukuyomiProxyRequest(req)
	if err != nil {
		t.Fatalf("prepareTukuyomiProxyRequest: %v", err)
	}
	if out == req {
		t.Fatal("outbound request reused inbound request pointer")
	}
	if out.URL == req.URL {
		t.Fatal("outbound request reused inbound URL pointer")
	}

	out.URL.Path = "/mutated"
	out.Header.Set("X-Custom", "two")
	out.Header.Set("Connection", "mutated")

	if got := req.URL.String(); got != originalURL {
		t.Fatalf("source URL=%q want %q", got, originalURL)
	}
	if got := req.Host; got != originalHost {
		t.Fatalf("source Host=%q want %q", got, originalHost)
	}
	if got := req.Header.Get("X-Custom"); got != "one" {
		t.Fatalf("source X-Custom=%q want one", got)
	}
	if got := req.Header.Get("Connection"); got != "keep-alive" {
		t.Fatalf("source Connection=%q want keep-alive", got)
	}
	if got := req.Header.Get("X-Remove"); got != "drop-me" {
		t.Fatalf("source X-Remove=%q want drop-me", got)
	}
	if got := out.URL.Host; got != "backend.local" {
		t.Fatalf("outbound URL host=%q want backend.local", got)
	}
	if got := out.Host; got != "backend.host" {
		t.Fatalf("outbound Host=%q want backend.host", got)
	}
	if got := out.Header.Get("X-Route"); got != "yes" {
		t.Fatalf("outbound X-Route=%q want yes", got)
	}
	if got := out.Header.Get("X-Remove"); got != "" {
		t.Fatalf("outbound X-Remove=%q want empty", got)
	}
}

func TestProxyRequestWithoutBodyIsSentWithoutBody(t *testing.T) {
	const (
		noFraming = ""
		zero      = "Content-Length: 0\r\n"
		chunked   = "Transfer-Encoding: chunked\r\n"
		emptyBody = "0\r\n\r\n"
	)
	for _, tc := range []struct {
		name, method, header, body string
		framing, sent              string
	}{
		{"GET", "GET", "", "", noFraming, ""},
		{"GET with a zero length", "GET", "Content-Length: 0\r\n", "", noFraming, ""},
		{"HEAD", "HEAD", "", "", noFraming, ""},
		{"DELETE", "DELETE", "", "", noFraming, ""},
		{"OPTIONS", "OPTIONS", "", "", noFraming, ""},
		{"WebSocket", "GET", "Connection: Upgrade\r\nUpgrade: websocket\r\n", "", noFraming, ""},
		{"POST", "POST", "", "", zero, ""},
		{"POST with a zero length", "POST", "Content-Length: 0\r\n", "", zero, ""},
		{"PUT", "PUT", "", "", zero, ""},
		{"PATCH", "PATCH", "", "", zero, ""},
		{"empty chunked body", "POST", chunked, emptyBody, chunked, emptyBody},
		{"chunked GET", "GET", chunked, "2\r\nhi\r\n0\r\n\r\n", chunked, "2\r\nhi\r\n0\r\n\r\n"},
		{"DELETE with a body", "DELETE", "Content-Length: 2\r\n", "hi", "Content-Length: 2\r\n", "hi"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := nativeHTTP1BuildRequestFromString(t, tc.method+" /a HTTP/1.1\r\nHost: example.com\r\n"+tc.header+"\r\n"+tc.body)
			in = attachProxyRequestBodyCounter(in)
			out, _, err := prepareTukuyomiProxyRequest(in)
			if err != nil {
				t.Fatalf("prepareTukuyomiProxyRequest: %v", err)
			}
			var wire bytes.Buffer
			if err := nativeHTTP1WriteRequest(&wire, out); err != nil {
				t.Fatalf("nativeHTTP1WriteRequest: %v", err)
			}
			head, sent, _ := strings.Cut(wire.String(), "\r\n\r\n")
			var framing string
			for _, line := range strings.SplitAfter(head+"\r\n", "\r\n") {
				if strings.HasPrefix(line, "Content-Length:") || strings.HasPrefix(line, "Transfer-Encoding:") {
					framing += line
				}
			}
			if framing != tc.framing || sent != tc.sent {
				t.Fatalf("sent framing %q and body %q, want %q and %q", framing, sent, tc.framing, tc.sent)
			}
			if bodyless := tc.sent == ""; nativeHTTP2RequestHasBody(out) == bodyless {
				t.Fatalf("HTTP/2 upstream gets a body = %v", bodyless)
			}
		})
	}
}

// The HTTP/2 and HTTP/3 servers report ContentLength -1 while a body may
// follow, so only a request known to be empty is sent without one.
func TestProxyRequestOfUnknownLengthKeepsItsBody(t *testing.T) {
	for _, tc := range []struct {
		length  int64
		hasBody bool
	}{{-1, true}, {0, false}} {
		in := httptest.NewRequest(http.MethodGet, "http://proxy.local/", io.NopCloser(strings.NewReader("")))
		in.Proto, in.ProtoMajor, in.ProtoMinor = "HTTP/3.0", 3, 0
		in.ContentLength = tc.length
		out, _, err := prepareTukuyomiProxyRequest(in)
		if err != nil {
			t.Fatalf("prepareTukuyomiProxyRequest: %v", err)
		}
		if nativeHTTP2RequestHasBody(out) != tc.hasBody || out.ContentLength != tc.length {
			t.Fatalf("ContentLength %d: has body = %v, length = %d", tc.length, !tc.hasBody, out.ContentLength)
		}
	}
}

func TestPrepareTukuyomiProxyRequestKeepsProxyHeadersListedInConnection(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/original", nil)
	req.Host = "proxy.local"
	req.Header.Set("Connection", "X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto, X-Route, X-Hop")
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.Header.Set("X-Hop", "drop-me")

	classification := proxyRouteClassification{
		Source:        proxyRouteResolutionRoute,
		OriginalHost:  "proxy.local",
		RewrittenPath: "/original",
		RequestHeaderOps: ProxyRouteHeaderOperations{
			Set: map[string]string{"X-Route": "yes"},
		},
	}
	selection := proxyRouteTransportSelection{
		SelectedUpstream: "primary",
		HealthKey:        "primary",
		Target:           mustURL("http://backend.local/base"),
	}
	ctx := withProxyRouteClassification(req.Context(), classification)
	ctx = withProxyRouteTransportSelection(ctx, selection)
	req = req.WithContext(ctx)

	out, _, err := prepareTukuyomiProxyRequest(req)
	if err != nil {
		t.Fatalf("prepareTukuyomiProxyRequest: %v", err)
	}
	clientIP, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", req.RemoteAddr, err)
	}
	if got := out.Header.Get("X-Forwarded-For"); got != clientIP {
		t.Fatalf("outbound X-Forwarded-For=%q want %q", got, clientIP)
	}
	if got := out.Header.Get("X-Forwarded-Host"); got != "proxy.local" {
		t.Fatalf("outbound X-Forwarded-Host=%q want proxy.local", got)
	}
	if got := out.Header.Get("X-Forwarded-Proto"); got != "http" {
		t.Fatalf("outbound X-Forwarded-Proto=%q want http", got)
	}
	if got := out.Header.Get("X-Route"); got != "yes" {
		t.Fatalf("outbound X-Route=%q want yes", got)
	}
	if got := out.Header.Get("X-Hop"); got != "" {
		t.Fatalf("outbound X-Hop=%q want removed", got)
	}
	if got := out.Header.Get("Connection"); got != "" {
		t.Fatalf("outbound Connection=%q want removed", got)
	}
}

func TestProxyRequestWithEmptyBodyKeepsTrailers(t *testing.T) {
	for _, tc := range []struct {
		major  int
		length int64
	}{{2, -1}, {2, 0}, {3, -1}, {3, 0}} {
		req := httptest.NewRequest(http.MethodPost, "http://proxy.local/upload", nil)
		req.ProtoMajor, req.ProtoMinor = tc.major, 0
		req.Trailer = http.Header{"X-End": nil}
		req.ContentLength = tc.length
		if tc.length == 0 {
			req.Header.Set("Content-Length", "0")
		}
		req.Body = io.NopCloser(readerFunc(func([]byte) (int, error) {
			// At EOF HTTP/2 fills the map, while HTTP/3 replaces it.
			if tc.major == 3 {
				req.Trailer = make(http.Header)
			}
			req.Trailer.Set("X-End", "done")
			return 0, io.EOF
		}))
		WithProxyResponseAbort(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := waf.CheckRequestBodyPresence(r); err != nil {
				t.Fatal(err)
			}
			out, _, err := prepareTukuyomiProxyRequest(r)
			if err != nil {
				t.Fatal(err)
			}
			if !nativeHTTP2RequestHasBody(out) || out.Trailer.Get("X-End") != "done" {
				t.Fatalf("HTTP/%d to HTTP/2: body=%T trailers=%v", tc.major, out.Body, out.Trailer)
			}
			var wire bytes.Buffer
			if err := nativeHTTP1WriteRequest(&wire, out); err != nil {
				t.Fatal(err)
			}
			upstream, err := http.ReadRequest(bufio.NewReader(&wire))
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Body.Close()
			body, err := io.ReadAll(upstream.Body)
			if err != nil || len(body) != 0 || upstream.Trailer.Get("X-End") != "done" {
				t.Fatalf("HTTP/%d to HTTP/1: body=%q trailers=%v err=%v", tc.major, body, upstream.Trailer, err)
			}
		})).ServeHTTP(httptest.NewRecorder(), req)
	}
}
