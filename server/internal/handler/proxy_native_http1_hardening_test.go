package handler

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func FuzzNativeHTTP1ParseStatusLine(f *testing.F) {
	for _, seed := range []string{
		"HTTP/1.1 200 OK\r\n",
		"HTTP/1.1 200 \r\n",
		"HTTP/1.0 404 Not Found\r\n",
		"HTTP/1.1 101 Switching Protocols\r\n",
		"HTTP/1.1 999 Weird\r\n",
		"HTTP/2.0 200 OK\r\n",
		" HTTP/1.1 200 OK\r\n",
		"HTTP/1.1 abc Nope\r\n",
		"HTTP/1.1 200 OK\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		major, minor, code, _, err := nativeHTTP1ParseStatusLine(line)
		if err != nil {
			return
		}
		if major != 1 || (minor != 0 && minor != 1) {
			t.Fatalf("accepted unsupported version %d.%d for %q", major, minor, line)
		}
		if code < 100 || code > 999 {
			t.Fatalf("accepted invalid status code %d for %q", code, line)
		}
	})
}

func TestNativeHTTP1WriteRequestBufferedReuseDoesNotLeakAcrossRequests(t *testing.T) {
	var first bytes.Buffer
	bw := bufio.NewWriter(&first)
	req1, err := http.NewRequest(http.MethodGet, "http://backend.local/one", nil)
	if err != nil {
		t.Fatalf("new request 1: %v", err)
	}
	req1.Header.Set("X-Secret-First", "do-not-leak")
	if err := nativeHTTP1WriteRequestBuffered(bw, req1); err != nil {
		t.Fatalf("write request 1: %v", err)
	}
	if !strings.Contains(first.String(), "X-Secret-First: do-not-leak") {
		t.Fatalf("first write missing expected header:\n%s", first.String())
	}

	var second bytes.Buffer
	bw.Reset(&second)
	req2, err := http.NewRequest(http.MethodGet, "http://backend.local/two", nil)
	if err != nil {
		t.Fatalf("new request 2: %v", err)
	}
	req2.Header.Set("X-Second", "ok")
	if err := nativeHTTP1WriteRequestBuffered(bw, req2); err != nil {
		t.Fatalf("write request 2: %v", err)
	}
	got := second.String()
	if strings.Contains(got, "X-Secret-First") || strings.Contains(got, "do-not-leak") || strings.Contains(got, "/one") {
		t.Fatalf("second write leaked first request data:\n%s", got)
	}
	if !strings.Contains(got, "GET /two HTTP/1.1") || !strings.Contains(got, "X-Second: ok") {
		t.Fatalf("second write missing expected request data:\n%s", got)
	}
}

func FuzzNativeHTTP1ReadHeaderBlock(f *testing.F) {
	for _, seed := range []string{
		"X-Test: ok\r\n\r\n",
		"X-Test: one\r\nX-Test: two\r\n\r\n",
		" Folded: no\r\n more\r\n\r\n",
		"Bad(Name): no\r\n\r\n",
		"X-Test: bad\x00value\r\n\r\n",
		"X-Test: lf-only\n\n",
		strings.Repeat("A", 1024) + ": ok\r\n\r\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			raw = raw[:4096]
		}
		header, err := nativeHTTP1ReadHeaderBlock(bufio.NewReader(strings.NewReader(raw)), 4096)
		if err != nil {
			return
		}
		for name, values := range header {
			if !nativeHTTP1SafeHeaderName(name) {
				t.Fatalf("accepted invalid header name %q", name)
			}
			for _, value := range values {
				if !nativeHTTP1SafeHeaderValue(value) {
					t.Fatalf("accepted invalid header value %q=%q", name, value)
				}
			}
		}
	})
}

func FuzzNativeHTTP1ChunkedRead(f *testing.F) {
	for _, seed := range []string{
		"2\r\nok\r\n0\r\n\r\n",
		"2;ext=value\r\nok\r\n0\r\nX-T: done\r\n\r\n",
		"A\r\n0123456789\r\n0\r\n\r\n",
		"ffffffffffffffff\r\n",
		"2\nok\n0\n\n",
		"2;bad\rvalue\r\nok\r\n0\r\n\r\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			raw = raw[:8192]
		}
		reader := &nativeHTTP1ChunkedReader{
			br:      bufio.NewReader(strings.NewReader(raw)),
			trailer: make(http.Header),
		}
		_, _ = io.CopyN(io.Discard, reader, 8192)
	})
}

func FuzzNativeHTTP1ReadResponse(f *testing.F) {
	for _, seed := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n2\r\nok\r\n0\r\nX-T: done\r\n\r\n",
		"HTTP/1.1 204 No Content\r\n\r\n",
		"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"HTTP/1.1 200 OK\nContent-Length: 2\n\nok",
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			raw = raw[:8192]
		}
		req := httptest.NewRequest(http.MethodGet, "http://backend.example/", nil)
		resp, err := nativeHTTP1ReadResponse(bufio.NewReader(strings.NewReader(raw)), req)
		if err != nil {
			return
		}
		if resp.StatusCode < 100 || resp.StatusCode > 999 {
			t.Fatalf("accepted invalid status code %d", resp.StatusCode)
		}
		if resp.ProtoMajor != 1 || (resp.ProtoMinor != 0 && resp.ProtoMinor != 1) {
			t.Fatalf("accepted invalid protocol %s", resp.Proto)
		}
	})
}

func FuzzNativeHTTP1WriteRequest(f *testing.F) {
	for _, seed := range []struct {
		method string
		host   string
		name   string
		value  string
	}{
		{http.MethodGet, "backend.example", "X-Test", "ok"},
		{"BAD METHOD", "backend.example", "X-Test", "ok"},
		{http.MethodGet, "bad\r\nhost", "X-Test", "ok"},
		{http.MethodGet, "backend.example", "Bad(Name)", "ok"},
		{http.MethodGet, "backend.example", "X-Test", "bad\r\nvalue"},
	} {
		f.Add(seed.method, seed.host, seed.name, seed.value)
	}
	f.Fuzz(func(t *testing.T, method string, host string, name string, value string) {
		req := httptest.NewRequest(http.MethodGet, "http://backend.example/path?q=1", nil)
		req.Method = method
		req.Host = host
		req.Header.Set(name, value)
		var out bytes.Buffer
		err := nativeHTTP1WriteRequest(&out, req)
		if err != nil {
			return
		}
		raw := out.String()
		if strings.Contains(raw, "\r\n\r\n\r\n") {
			t.Fatalf("serialized unexpected blank header injection: %q", raw)
		}
		if strings.Contains(raw, "\nX-Injected:") || strings.Contains(raw, "\rX-Injected:") {
			t.Fatalf("serialized injected header: %q", raw)
		}
	})
}

func TestNativeHTTP1WriteRequestSerializationHardening(t *testing.T) {
	t.Run("post content length", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "http://backend.example/submit?q=1", strings.NewReader("abc"))
		req.Host = "app.example"
		req.Header.Set("Content-Length", "999")
		req.Header.Set("Transfer-Encoding", "chunked")
		req.Header.Set("X-Test", "ok")
		req.ContentLength = 3
		var out bytes.Buffer
		if err := nativeHTTP1WriteRequest(&out, req); err != nil {
			t.Fatalf("nativeHTTP1WriteRequest: %v", err)
		}
		got := out.String()
		want := "POST /submit?q=1 HTTP/1.1\r\nHost: app.example\r\nX-Test: ok\r\nContent-Length: 3\r\n\r\nabc"
		if got != want {
			t.Fatalf("wire mismatch\ngot  %q\nwant %q", got, want)
		}
	})

	t.Run("unknown length chunked with trailer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "http://backend.example/chunked", io.NopCloser(strings.NewReader("hello")))
		req.ContentLength = -1
		req.Trailer = http.Header{"X-Trailer": []string{"done"}}
		var out bytes.Buffer
		if err := nativeHTTP1WriteRequest(&out, req); err != nil {
			t.Fatalf("nativeHTTP1WriteRequest: %v", err)
		}
		got := out.String()
		if !strings.Contains(got, "Transfer-Encoding: chunked\r\n\r\n") {
			t.Fatalf("missing generated chunked framing: %q", got)
		}
		if !strings.Contains(got, "\r\n0\r\nX-Trailer: done\r\n\r\n") {
			t.Fatalf("missing generated trailer: %q", got)
		}
	})

	t.Run("upgrade does not add close", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://backend.example/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Close = true
		var out bytes.Buffer
		if err := nativeHTTP1WriteRequest(&out, req); err != nil {
			t.Fatalf("nativeHTTP1WriteRequest: %v", err)
		}
		got := out.String()
		if strings.Contains(got, "Connection: close\r\n") {
			t.Fatalf("upgrade request emitted close: %q", got)
		}
		if !strings.Contains(got, "Connection: Upgrade\r\n") || !strings.Contains(got, "Upgrade: websocket\r\n") {
			t.Fatalf("upgrade headers missing: %q", got)
		}
	})

	rejects := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"bad method", func(r *http.Request) { r.Method = "BAD METHOD" }},
		{"bad host crlf", func(r *http.Request) { r.Host = "backend.example\r\nX-Injected: 1" }},
		{"bad host blank", func(r *http.Request) {
			r.Host = ""
			r.URL.Host = ""
		}},
		{"bad header name", func(r *http.Request) { r.Header.Set("Bad(Name)", "x") }},
		{"bad header value", func(r *http.Request) { r.Header.Set("X-Test", "ok\r\nX-Injected: 1") }},
		{"bad trailer name", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("x"))
			r.ContentLength = -1
			r.Trailer = http.Header{"Bad(Name)": []string{"x"}}
		}},
		{"bad trailer value", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("x"))
			r.ContentLength = -1
			r.Trailer = http.Header{"X-Trailer": []string{"ok\r\nX-Injected: 1"}}
		}},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://backend.example/path", nil)
			tc.mutate(req)
			if err := nativeHTTP1WriteRequest(io.Discard, req); err == nil {
				t.Fatal("nativeHTTP1WriteRequest accepted invalid request")
			}
		})
	}
}

func TestNativeHTTP1WriteRequestPreflightRejectsBeforeWrite(t *testing.T) {
	rejects := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"bad method", func(r *http.Request) { r.Method = "BAD METHOD" }},
		{"bad host", func(r *http.Request) { r.Host = "backend.example\r\nX-Injected: 1" }},
		{"bad header after large header", func(r *http.Request) {
			r.Header.Set("X-Large", strings.Repeat("a", 8192))
			r.Header.Set("Bad(Name)", "x")
		}},
		{"bad trailer after body", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("body"))
			r.ContentLength = -1
			r.Trailer = http.Header{"X-Trailer": []string{"ok\r\nX-Injected: 1"}}
		}},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://backend.example/path", nil)
			tc.mutate(req)
			var out bytes.Buffer
			err := nativeHTTP1WriteRequest(&out, req)
			if err == nil {
				t.Fatal("nativeHTTP1WriteRequest accepted invalid request")
			}
			if out.Len() != 0 {
				t.Fatalf("wrote partial request before validation failed: %q", out.String())
			}
		})
	}
}

func TestTukuyomiProxyUpgradeResponsePreflightRejectsBeforeWrite(t *testing.T) {
	rejects := []struct {
		name string
		res  *http.Response
	}{
		{
			name: "bad header after large header",
			res: &http.Response{
				StatusCode: http.StatusSwitchingProtocols,
				Proto:      "HTTP/1.1",
				Header: http.Header{
					"Connection": []string{"Upgrade"},
					"Upgrade":    []string{"websocket"},
					"X-Large":    []string{strings.Repeat("a", 8192)},
					"X-Bad":      []string{"ok\r\nX-Injected: 1"},
				},
			},
		},
		{
			name: "bad proto",
			res: &http.Response{
				StatusCode: http.StatusSwitchingProtocols,
				Proto:      "HTTP/2.0",
				Header: http.Header{
					"Connection": []string{"Upgrade"},
					"Upgrade":    []string{"websocket"},
				},
			},
		},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := writeTukuyomiProxyUpgradeResponse(&out, tc.res, "websocket")
			if err == nil {
				t.Fatal("writeTukuyomiProxyUpgradeResponse accepted invalid response")
			}
			if out.Len() != 0 {
				t.Fatalf("wrote partial upgrade response before validation failed: %q", out.String())
			}
		})
	}
}

type nativeHTTP1DifferentialCapture struct {
	StatusCode       int
	Status           string
	Header           http.Header
	Body             string
	Trailer          http.Header
	Close            bool
	ContentLength    int64
	TransferEncoding []string
	BodyReadWrite    bool
}

func TestNativeHTTP1Differential(t *testing.T) {
	cases := []struct {
		name   string
		script string
		mutate func(*http.Request)
	}{
		{
			name:   "content length",
			script: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Test: ok\r\n\r\nok",
		},
		{
			name:   "chunked trailer",
			script: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n2\r\nok\r\n0\r\nX-T: done\r\n\r\n",
		},
		{
			name:   "204 no body",
			script: "HTTP/1.1 204 No Content\r\n\r\n",
		},
		{
			name:   "304 no body",
			script: "HTTP/1.1 304 Not Modified\r\n\r\n",
		},
		{
			name:   "connection close body",
			script: "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbye",
		},
		{
			name:   "empty reason",
			script: "HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n",
		},
		{
			name:   "101 upgrade",
			script: "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ok\r\n\r\n",
			mutate: func(r *http.Request) {
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stock, err := nativeHTTP1RunScriptRoundTrip(t, tc.script, false, tc.mutate)
			if err != nil {
				t.Fatalf("stock transport: %v", err)
			}
			native, err := nativeHTTP1RunScriptRoundTrip(t, tc.script, true, tc.mutate)
			if err != nil {
				t.Fatalf("native transport: %v", err)
			}
			if !reflect.DeepEqual(native, stock) {
				t.Fatalf("native response differs\nnative=%#v\nstock =%#v", native, stock)
			}
		})
	}
}

func TestNativeHTTP1Smuggling(t *testing.T) {
	parserRejects := []struct {
		name string
		raw  string
	}{
		{"te cl", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"conflicting cl", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nok"},
		{"unsupported te", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"},
		{"duplicate chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n"},
		{"lf only", "HTTP/1.1 200 OK\nContent-Length: 2\n\nok"},
		{"obs fold", "HTTP/1.1 200 OK\r\nX-Test: ok\r\n folded\r\n\r\n"},
		{"bad header name", "HTTP/1.1 200 OK\r\nBad(Name): x\r\n\r\n"},
		{"bad header value nul", "HTTP/1.1 200 OK\r\nX-Test: bad\x00value\r\n\r\n"},
	}
	for _, tc := range parserRejects {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://backend.example/", nil)
			if _, err := nativeHTTP1ReadResponse(bufio.NewReader(strings.NewReader(tc.raw)), req); err == nil {
				t.Fatal("nativeHTTP1ReadResponse accepted ambiguous response")
			}
		})
	}

	t.Run("matching duplicate content length", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://backend.example/", nil)
		resp, err := nativeHTTP1ReadResponse(bufio.NewReader(strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok")), req)
		if err != nil {
			t.Fatalf("matching duplicate CL rejected: %v", err)
		}
		if resp.ContentLength != 2 {
			t.Fatalf("ContentLength=%d want 2", resp.ContentLength)
		}
	})

	bodyRejects := []struct {
		name string
		raw  string
	}{
		{"oversized chunk line", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + strings.Repeat("1", nativeHTTP1MaxChunkLineBytes+1) + "\r\n"},
		{"chunk extension cr", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;bad\rvalue\r\nok\r\n0\r\n\r\n"},
	}
	for _, tc := range bodyRejects {
		t.Run(tc.name, func(t *testing.T) {
			resp, rt, err := nativeHTTP1RoundTripRawScript(t, tc.raw, nil, nil)
			if err != nil {
				t.Fatalf("RoundTrip setup failed before body read: %v", err)
			}
			if _, err := io.ReadAll(resp.Body); err == nil {
				t.Fatal("body read accepted malformed chunked response")
			}
			_ = resp.Body.Close()
			nativeHTTP1AssertPoolEmpty(t, rt)
		})
	}
}

func TestTukuyomiProxyUpgradeAdversarial(t *testing.T) {
	rejects := []struct {
		name string
		res  *http.Response
		up   string
	}{
		{
			name: "non 101",
			up:   "websocket",
			res:  &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Proto: "HTTP/1.1", Header: http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}}},
		},
		{
			name: "empty upgrade type",
			up:   "",
			res:  &http.Response{StatusCode: http.StatusSwitchingProtocols, Status: "101 Switching Protocols", Proto: "HTTP/1.1", Header: http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}}},
		},
		{
			name: "content length on 101",
			up:   "websocket",
			res:  &http.Response{StatusCode: http.StatusSwitchingProtocols, Status: "101 Switching Protocols", Proto: "HTTP/1.1", Header: http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}, "Content-Length": []string{"1"}}},
		},
		{
			name: "transfer encoding on 101",
			up:   "websocket",
			res:  &http.Response{StatusCode: http.StatusSwitchingProtocols, Status: "101 Switching Protocols", Proto: "HTTP/1.1", Header: http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}, "Transfer-Encoding": []string{"chunked"}}},
		},
		{
			name: "header injection",
			up:   "websocket",
			res:  &http.Response{StatusCode: http.StatusSwitchingProtocols, Status: "101 Switching Protocols", Proto: "HTTP/1.1", Header: http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}, "X-Test": []string{"ok\r\nX-Injected: 1"}}},
		},
		{
			name: "bad proto",
			up:   "websocket",
			res:  &http.Response{StatusCode: http.StatusSwitchingProtocols, Status: "101 Switching Protocols", Proto: "HTTP/2.0", Header: http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}}},
		},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := writeTukuyomiProxyUpgradeResponse(&out, tc.res, tc.up); err == nil {
				t.Fatalf("writeTukuyomiProxyUpgradeResponse accepted adversarial response: %q", out.String())
			}
			if out.Len() != 0 {
				t.Fatalf("wrote partial bytes before rejecting: %q", out.String())
			}
		})
	}
}

func TestNativeHTTP1MalformedUpstream(t *testing.T) {
	t.Run("oversized trailer", func(t *testing.T) {
		raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Big\r\n\r\n0\r\nX-Big: " + strings.Repeat("a", nativeHTTP1MaxTrailerBytes) + "\r\n\r\n"
		resp, rt, err := nativeHTTP1RoundTripRawScript(t, raw, nil, nil)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		if _, err := io.ReadAll(resp.Body); err == nil {
			t.Fatal("accepted oversized trailer")
		}
		_ = resp.Body.Close()
		nativeHTTP1AssertPoolEmpty(t, rt)
	})

	premature := []struct {
		name string
		raw  string
	}{
		{"status line", "HTTP/1.1"},
		{"header block", "HTTP/1.1 200 OK\r\nContent-Length: 2"},
		{"chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"chunk body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab"},
		{"chunk terminator", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab"},
		{"chunk terminator after CR", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r"},
		{"content length body", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab"},
		{"content length body, none sent", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"},
		{"trailer block", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: done"},
	}
	for _, tc := range premature {
		t.Run("premature "+tc.name, func(t *testing.T) {
			resp, rt, err := nativeHTTP1RoundTripRawScript(t, tc.raw, nil, nil)
			if err == nil {
				_, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			if err == nil {
				t.Fatal("accepted premature upstream close")
			}
			nativeHTTP1AssertPoolEmpty(t, rt)
		})
	}

	t.Run("invalid chunk size", func(t *testing.T) {
		raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nnot-hex\r\n"
		resp, rt, err := nativeHTTP1RoundTripRawScript(t, raw, nil, nil)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		if _, err := io.ReadAll(resp.Body); err == nil {
			t.Fatal("accepted invalid chunk size")
		}
		_ = resp.Body.Close()
		nativeHTTP1AssertPoolEmpty(t, rt)
	})

	t.Run("slow drip honors context", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		rt := nativeHTTP1NewTestTransport(t)
		defer rt.CloseIdleConnections()
		_, err := nativeHTTP1RoundTripWithRawServer(t, rt, func(conn net.Conn) {
			for _, b := range []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") {
				_, _ = conn.Write([]byte{b})
				time.Sleep(25 * time.Millisecond)
			}
		}, func(req *http.Request) {
			*req = *req.WithContext(ctx)
		})
		if err == nil {
			t.Fatal("slow drip response completed despite request context timeout")
		}
		nativeHTTP1AssertPoolEmpty(t, rt)
	})
}

func nativeHTTP1RunScriptRoundTrip(t *testing.T, script string, native bool, mutate func(*http.Request)) (nativeHTTP1DifferentialCapture, error) {
	t.Helper()
	if native {
		rt := nativeHTTP1NewTestTransport(t)
		defer rt.CloseIdleConnections()
		resp, err := nativeHTTP1RoundTripWithRawServer(t, rt, func(conn net.Conn) {
			_, _ = io.WriteString(conn, script)
		}, mutate)
		if err != nil {
			return nativeHTTP1DifferentialCapture{}, err
		}
		return nativeHTTP1CaptureResponse(resp)
	}

	tr := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: false}
	defer tr.CloseIdleConnections()
	resp, err := nativeHTTP1RoundTripWithRoundTripper(t, tr, func(conn net.Conn) {
		_, _ = io.WriteString(conn, script)
	}, mutate)
	if err != nil {
		return nativeHTTP1DifferentialCapture{}, err
	}
	return nativeHTTP1CaptureResponse(resp)
}

func nativeHTTP1RoundTripRawScript(t *testing.T, script string, mutate func(*http.Request), cfg *ProxyRulesConfig) (*http.Response, *nativeHTTP1Transport, error) {
	t.Helper()
	rt := nativeHTTP1NewTestTransport(t)
	if cfg != nil {
		var err error
		rt, err = buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(*cfg), proxyTransportProfile{})
		if err != nil {
			t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
		}
	}
	resp, err := nativeHTTP1RoundTripWithRawServer(t, rt, func(conn net.Conn) {
		_, _ = io.WriteString(conn, script)
	}, mutate)
	return resp, rt, err
}

func nativeHTTP1RoundTripWithRawServer(t *testing.T, rt *nativeHTTP1Transport, write func(net.Conn), mutate func(*http.Request)) (*http.Response, error) {
	t.Helper()
	return nativeHTTP1RoundTripWithRoundTripper(t, rt, write, mutate)
}

func nativeHTTP1RoundTripWithRoundTripper(t *testing.T, rt http.RoundTripper, write func(net.Conn), mutate func(*http.Request)) (*http.Response, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw upstream: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		write(conn)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/demo?q=1", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if mutate != nil {
		mutate(req)
	}
	return rt.RoundTrip(req)
}

func nativeHTTP1CaptureResponse(resp *http.Response) (nativeHTTP1DifferentialCapture, error) {
	defer resp.Body.Close()
	cap := nativeHTTP1DifferentialCapture{
		StatusCode:       resp.StatusCode,
		Status:           resp.Status,
		Header:           cloneProxyHeader(resp.Header),
		Trailer:          make(http.Header),
		Close:            resp.Close,
		ContentLength:    resp.ContentLength,
		TransferEncoding: append([]string(nil), resp.TransferEncoding...),
	}
	if _, ok := resp.Body.(io.ReadWriteCloser); ok {
		cap.BodyReadWrite = true
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return cap, err
		}
		cap.Body = string(body)
	}
	cap.Trailer = cloneProxyHeader(resp.Trailer)
	return cap, nil
}

func nativeHTTP1NewTestTransport(t *testing.T) *nativeHTTP1Transport {
	t.Helper()
	rt, err := buildProxyNativeHTTP1Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		DialTimeout:           1,
		ResponseHeaderTimeout: 1,
		IdleConnTimeout:       1,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   10,
		MaxConnsPerHost:       10,
	}), proxyTransportProfile{})
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP1Transport: %v", err)
	}
	return rt
}

func nativeHTTP1AssertPoolEmpty(t *testing.T, rt *nativeHTTP1Transport) {
	t.Helper()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.totalIdle != 0 || len(rt.idle) != 0 || len(rt.active) != 0 || len(rt.waiters) != 0 {
		t.Fatalf("pool not empty: totalIdle=%d idle=%d active=%d waiters=%d", rt.totalIdle, len(rt.idle), len(rt.active), len(rt.waiters))
	}
}

type headerLimitCountingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *headerLimitCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}

type headerLimitCountingListener struct {
	net.Listener
	n atomic.Int64
}

func (l *headerLimitCountingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &headerLimitCountingConn{Conn: c, n: &l.n}, nil
}

// startHeaderLimitServer serves the handler-side check of 1.6.8 behind the
// parser, so a test only passes when the parser itself stops the request.
// calls counts requests that reached the handler.
func startHeaderLimitServer(t *testing.T, srv *nativeHTTP1Server) (addr string, ln *headerLimitCountingListener, calls *atomic.Int64) {
	t.Helper()
	calls = new(atomic.Int64)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if RejectExcessRequestHeaders(w, r, RequestHeaderLimits{MaxCount: srv.MaxHeaderCount}) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln = &headerLimitCountingListener{Listener: raw}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close(); _ = raw.Close() })
	return raw.Addr().String(), ln, calls
}

type headerLimitResult struct {
	status      int
	contentType string
	// end is what the client read after the response: io.EOF for a clean
	// close, another error for a reset, nil when the connection stayed open.
	end error
}

// sendHeaderLimitRequest writes raw and reads the response. After an error
// response it waits for the server to close the connection (the server drains
// for up to 500 ms first).
func sendHeaderLimitRequest(t *testing.T, addr string, raw []byte) headerLimitResult {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(raw) // may fail with a reset when the server stops reading
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return headerLimitResult{end: err}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	out := headerLimitResult{status: resp.StatusCode, contentType: resp.Header.Get("Content-Type")}
	if resp.StatusCode < 400 {
		return out
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, out.end = br.ReadByte()
	var ne net.Error
	if errors.As(out.end, &ne) && ne.Timeout() {
		out.end = nil
	}
	return out
}

func headerLimitRequest(method, target string, hosts int, extra string, fields int, tail string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, target)
	for i := 0; i < hosts; i++ {
		b.WriteString("Host: example.com\r\n")
	}
	b.WriteString(extra)
	for i := 0; i < fields; i++ {
		fmt.Fprintf(&b, "X-N%d: v\r\n", i)
	}
	b.WriteString(tail)
	b.WriteString("Connection: close\r\n\r\n")
	if strings.Contains(extra, "chunked") {
		b.WriteString("0\r\n\r\n")
	}
	return b.Bytes()
}

// The parser stops a 1 MiB header block at server.max_header_count instead of
// reading it all, for any path: the request target is chosen by the client,
// so /healthz and the admin paths on a shared listener are counted too.
func TestNativeHTTP1StopsReadingAtHeaderCount(t *testing.T) {
	for _, target := range []string{"/", "/healthz", "/tukuyomi-api/status"} {
		t.Run(target, func(t *testing.T) {
			addr, ln, calls := startHeaderLimitServer(t, &nativeHTTP1Server{})
			var b bytes.Buffer
			fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: example.com\r\n", target)
			for i := 0; b.Len() < (1<<20)-64; i++ {
				fmt.Fprintf(&b, "H%d:\r\n", i)
			}
			b.WriteString("\r\n")
			got := sendHeaderLimitRequest(t, addr, b.Bytes())
			if got.status != http.StatusRequestHeaderFieldsTooLarge || !strings.HasPrefix(got.contentType, "text/plain") {
				t.Fatalf("status=%d content-type=%q want 431 text/plain", got.status, got.contentType)
			}
			if calls.Load() != 0 {
				t.Fatalf("handler called %d times", calls.Load())
			}
			if n := ln.n.Load(); n > 64<<10+nativeHTTP1MaxUnreadRequestBodyDrainBytes {
				t.Fatalf("server read %d bytes of a 1 MiB header block, want <= 64 KiB plus the drain", n)
			}
		})
	}
}

// Exactly the limit passes and one more line gets 431. The first Host and the
// first Transfer-Encoding line do not count; every other line does, including
// repeated Host and Content-Length lines that r.Header drops or merges.
func TestNativeHTTP1HeaderCountLimitBoundaries(t *testing.T) {
	const limit = 100 // default of an unconfigured server
	cases := []struct {
		name  string
		hosts int
		extra string
		lines int // counted lines in extra and repeated hosts
	}{
		{name: "host", hosts: 1},
		{name: "repeated host", hosts: 3, lines: 2},
		{name: "chunked", hosts: 1, extra: "Transfer-Encoding: chunked\r\n"},
		{name: "repeated content-length", hosts: 1, extra: "Content-Length: 0\r\nContent-Length: 0\r\nContent-Length: 0\r\n", lines: 3},
		{name: "case variants", hosts: 1, extra: "x-case: a\r\nX-CASE: b\r\n", lines: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _, calls := startHeaderLimitServer(t, &nativeHTTP1Server{})
			// Connection: close in the tail is one counted line.
			n := limit - tc.lines - 1
			if got := sendHeaderLimitRequest(t, addr, headerLimitRequest("POST", "/", tc.hosts, tc.extra, n, "")); got.status != http.StatusNoContent {
				t.Fatalf("at the limit: status=%d want 204", got.status)
			}
			before := calls.Load()
			if got := sendHeaderLimitRequest(t, addr, headerLimitRequest("POST", "/", tc.hosts, tc.extra, n+1, "")); got.status != http.StatusRequestHeaderFieldsTooLarge {
				t.Fatalf("limit+1: status=%d want 431", got.status)
			}
			if calls.Load() != before {
				t.Fatal("limit+1 reached the handler")
			}
		})
	}
}

// Lines the request drops or merges are no way around the early check.
func TestNativeHTTP1RepeatedDroppedLinesAreBounded(t *testing.T) {
	for _, line := range []string{"Host: example.com\r\n", "Content-Length: 0\r\n", "Transfer-Encoding: chunked\r\n"} {
		t.Run(strings.TrimSpace(line), func(t *testing.T) {
			addr, ln, calls := startHeaderLimitServer(t, &nativeHTTP1Server{})
			var b bytes.Buffer
			b.WriteString("POST / HTTP/1.1\r\nHost: example.com\r\n")
			for b.Len() < (1<<20)-64 {
				b.WriteString(line)
			}
			b.WriteString("\r\n")
			got := sendHeaderLimitRequest(t, addr, b.Bytes())
			if got.status != http.StatusRequestHeaderFieldsTooLarge || calls.Load() != 0 {
				t.Fatalf("status=%d calls=%d want 431 and 0", got.status, calls.Load())
			}
			if n := ln.n.Load(); n > 64<<10+nativeHTTP1MaxUnreadRequestBodyDrainBytes {
				t.Fatalf("server read %d bytes", n)
			}
		})
	}
}

// A small limit keeps a valid chunked POST: its Host and Transfer-Encoding
// lines are not in r.Header and do not count.
func TestNativeHTTP1SmallHeaderCountKeepsChunkedRequest(t *testing.T) {
	for _, limit := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			addr, _, calls := startHeaderLimitServer(t, &nativeHTTP1Server{MaxHeaderCount: limit})
			raw := "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n" + strings.Repeat("X-A: 1\r\n", limit) + "\r\n0\r\n\r\n"
			if got := sendHeaderLimitRequest(t, addr, []byte(raw)); got.status != http.StatusNoContent {
				t.Fatalf("at the limit: status=%d want 204", got.status)
			}
			raw = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n" + strings.Repeat("X-A: 1\r\n", limit+1) + "\r\n0\r\n\r\n"
			before := calls.Load()
			if got := sendHeaderLimitRequest(t, addr, []byte(raw)); got.status != http.StatusRequestHeaderFieldsTooLarge || calls.Load() != before {
				t.Fatalf("limit+1: status=%d want 431 and no handler call", got.status)
			}
		})
	}
}

// 431 when the header block is over max_header_bytes, 414 only when the
// request line alone is, and 400 for an invalid line even when the client
// writes the words of a limit error into it.
func TestNativeHTTP1ParseErrorStatus(t *testing.T) {
	addr, _, _ := startHeaderLimitServer(t, &nativeHTTP1Server{MaxHeaderBytes: 4096})
	for _, tc := range []struct {
		name string
		raw  string
		want int
	}{
		{"one long header", "GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + strings.Repeat("a", 5000) + "\r\n\r\n", http.StatusRequestHeaderFieldsTooLarge},
		{"many headers in total", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat("X-A: "+strings.Repeat("b", 90)+"\r\n", 50) + "\r\n", http.StatusRequestHeaderFieldsTooLarge},
		{"long request line", "GET /" + strings.Repeat("a", 5000) + " HTTP/1.1\r\nHost: x\r\n\r\n", http.StatusRequestURITooLong},
		{"line fits, headers do not", "GET /" + strings.Repeat("a", 4000) + " HTTP/1.1\r\nHost: x\r\nX-A: " + strings.Repeat("b", 200) + "\r\n\r\n", http.StatusRequestHeaderFieldsTooLarge},
		{"invalid line", "GET / HTTP/1.1\r\nHost: x\r\nfoo bar\r\n\r\n", http.StatusBadRequest},
		{"invalid line with limit words", "GET / HTTP/1.1\r\nHost: x\r\nfoo exceed limit\r\n\r\n", http.StatusBadRequest},
		{"invalid name with limit words", "GET / HTTP/1.1\r\nHost: x\r\nX exceed limit: 1\r\n\r\n", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := sendHeaderLimitRequest(t, addr, []byte(tc.raw))
			if got.status != tc.want || got.end != io.EOF {
				t.Fatalf("status=%d end=%v want %d and a clean close", got.status, got.end, tc.want)
			}
		})
	}
}

// Before the limit an invalid line is 400; after it, 431.
func TestNativeHTTP1HeaderErrorOrder(t *testing.T) {
	addr, _, _ := startHeaderLimitServer(t, &nativeHTTP1Server{})
	if got := sendHeaderLimitRequest(t, addr, headerLimitRequest("GET", "/", 1, "no colon line\r\n", 10, "")); got.status != http.StatusBadRequest {
		t.Fatalf("invalid line first: status=%d want 400", got.status)
	}
	if got := sendHeaderLimitRequest(t, addr, headerLimitRequest("GET", "/", 1, "", 150, "no colon line\r\n")); got.status != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("invalid line after the limit: status=%d want 431", got.status)
	}
}

// A count rejection is a header limit rejection, not a parse error.
func TestNativeHTTP1HeaderCountCounters(t *testing.T) {
	srv := &nativeHTTP1Server{}
	addr, _, _ := startHeaderLimitServer(t, srv)
	rejected := requestHeaderLimitRejectedTotal.Load()
	parseErrors := srv.parseErrors.Load()
	if got := sendHeaderLimitRequest(t, addr, headerLimitRequest("GET", "/", 1, "", 101, "")); got.status != http.StatusRequestHeaderFieldsTooLarge || got.end != io.EOF {
		t.Fatalf("status=%d end=%v want 431 and a clean close", got.status, got.end)
	}
	if got := requestHeaderLimitRejectedTotal.Load() - rejected; got != 1 {
		t.Fatalf("header limit counter +%d want +1", got)
	}
	if got := srv.parseErrors.Load() - parseErrors; got != 0 {
		t.Fatalf("parse errors +%d want +0", got)
	}
}

// A rejection closes the connection cleanly when the rest of the request fits
// in the drain: the client reads the response and then EOF, not a reset.
func TestNativeHTTP1HeaderLimitClosesWithoutReset(t *testing.T) {
	addr, _, _ := startHeaderLimitServer(t, &nativeHTTP1Server{MaxHeaderBytes: 16 << 10})
	for name, raw := range map[string][]byte{
		"field count":  headerLimitRequest("GET", "/", 1, "", 2000, ""),
		"header bytes": []byte("GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + strings.Repeat("a", 40<<10) + "\r\n\r\n"),
		"request line": []byte("GET /" + strings.Repeat("a", 40<<10) + " HTTP/1.1\r\nHost: x\r\n\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			got := sendHeaderLimitRequest(t, addr, raw)
			if got.status == 0 || got.end != io.EOF {
				t.Fatalf("status=%d end=%v want a response and then EOF", got.status, got.end)
			}
		})
	}
}

// The second request on a keep-alive connection is counted the same way.
func TestNativeHTTP1HeaderCountOnKeepAliveRequest(t *testing.T) {
	addr, _, calls := startHeaderLimitServer(t, &nativeHTTP1Server{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	first := bytes.TrimSuffix(headerLimitRequest("GET", "/", 1, "", 10, ""), []byte("Connection: close\r\n\r\n"))
	first = append(first, "\r\n"...)
	for i, raw := range [][]byte{first, headerLimitRequest("GET", "/", 1, "", 150, "")} {
		if _, err := conn.Write(raw); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		want := []int{http.StatusNoContent, http.StatusRequestHeaderFieldsTooLarge}[i]
		if resp.StatusCode != want {
			t.Fatalf("request %d: status=%d want %d", i+1, resp.StatusCode, want)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("handler calls=%d want 1", calls.Load())
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("after the rejection: %v, want EOF", err)
	}
}

// A transport may still be sending the request body when the handler returns.
// It must not read what follows on the connection, or, as the buffered reader
// is reused, what another client sends.
func TestNativeHTTP1BodyReadsEndWithTheHandler(t *testing.T) {
	var foreign atomic.Int32
	var readers sync.WaitGroup
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, own := r.Body, r.URL.Path[1]
		readers.Add(1)
		go func() {
			defer readers.Done()
			buf := make([]byte, 64)
			for {
				n, err := body.Read(buf)
				for _, c := range buf[:n] {
					if c != own {
						foreign.Add(1)
					}
				}
				if err != nil {
					return
				}
				time.Sleep(50 * time.Microsecond)
			}
		}()
		w.WriteHeader(http.StatusNoContent)
	})})
	defer srv.Close()

	var clients sync.WaitGroup
	for c := byte('a'); c < 'i'; c++ {
		clients.Add(1)
		go func() {
			defer clients.Done()
			body := strings.Repeat(string(c), 3000)
			for range 20 {
				conn, err := net.Dial("tcp", addr)
				if err != nil {
					t.Errorf("Dial: %v", err)
					return
				}
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				for range 3 {
					_, _ = fmt.Fprintf(conn, "POST /%c HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s", c, len(body), body)
					resp, err := http.ReadResponse(br, nil)
					if err != nil || resp.StatusCode != http.StatusNoContent {
						t.Errorf("response=%v err=%v want 204", resp, err)
						break
					}
					if resp.Close {
						break
					}
				}
				_ = conn.Close()
			}
		}()
	}
	clients.Wait()
	readers.Wait()
	if n := foreign.Load(); n != 0 {
		t.Fatalf("body readers got %d bytes of other messages", n)
	}
}

// A reader that waits for a client which sends slowly must not hold up the
// response, and the connection is not used again.
func TestNativeHTTP1InterruptsBodyReadAfterHandler(t *testing.T) {
	readErr := make(chan error, 1)
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := make(chan struct{})
		go func() {
			buf := make([]byte, 8)
			_, _ = io.ReadFull(r.Body, buf[:5])
			close(started)
			_, err := r.Body.Read(buf)
			readErr <- err
		}()
		<-started
		w.WriteHeader(http.StatusUnauthorized)
	})})
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1000\r\n\r\nhello")
	br := bufio.NewReader(conn)
	start := time.Now()
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("response=%v err=%v want 401", resp, err)
	}
	if err := <-readErr; err == nil {
		t.Fatal("the late body read succeeded")
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("the response took %v", waited)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("response body: %v", err)
	}
	if b, err := br.ReadByte(); err == nil {
		t.Fatalf("got %q after the response; the connection must close in the middle of a request body", b)
	}
}

// The first read of the body writes "100 Continue". A transport does that read
// while the handler may already write the response.
func TestNativeHTTP1ContinueDoesNotMixWithTheResponse(t *testing.T) {
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		go func() { _, _ = r.Body.Read(make([]byte, 8)) }()
		w.Header().Set("Content-Length", "6")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "denied")
	})})
	defer srv.Close()
	for range 200 {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n")
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err == nil && resp.StatusCode == http.StatusContinue {
			resp, err = http.ReadResponse(br, nil)
		}
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("response=%v err=%v want 401", resp, err)
		}
		if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "denied" {
			t.Fatalf("body=%q err=%v", body, err)
		}
		_ = conn.Close()
	}
}
