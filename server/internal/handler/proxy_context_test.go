package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEnsureProxyRequestIDSetsRequestAndResponseHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/ok", nil)
	rec := httptest.NewRecorder()
	ctx := newProxyServeContext(rec, req)

	reqID := ensureProxyRequestID(ctx)

	if reqID == "" {
		t.Fatal("generated request id is empty")
	}
	if got := ctx.Request.Header.Get("X-Request-ID"); got != reqID {
		t.Fatalf("request X-Request-ID=%q want %q", got, reqID)
	}
	if got := rec.Header().Get("X-Request-ID"); got != reqID {
		t.Fatalf("response X-Request-ID=%q want %q", got, reqID)
	}
}

func TestEnsureProxyRequestIDPreservesInboundRequestID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/ok", nil)
	req.Header.Set("X-Request-ID", "req-inbound")
	rec := httptest.NewRecorder()
	ctx := newProxyServeContext(rec, req)

	reqID := ensureProxyRequestID(ctx)

	if reqID != "req-inbound" {
		t.Fatalf("request id=%q want req-inbound", reqID)
	}
	if got := rec.Header().Get("X-Request-ID"); got != "req-inbound" {
		t.Fatalf("response X-Request-ID=%q want req-inbound", got)
	}
}

func TestEnsureProxyRequestIDReplacesUnsafeInboundRequestID(t *testing.T) {
	for _, inbound := range []string{
		"../../etc/passwd",
		`..\..\windows`,
		"req id",
		"req/123",
		strings.Repeat("a", maxDBRequestIDBytes+1),
	} {
		req := httptest.NewRequest(http.MethodGet, "http://proxy.local/ok", nil)
		req.Header.Set("X-Request-ID", inbound)
		rec := httptest.NewRecorder()
		ctx := newProxyServeContext(rec, req)

		reqID := ensureProxyRequestID(ctx)

		if reqID == inbound || !isSafeInboundRequestID(reqID) {
			t.Fatalf("inbound %q: request id=%q, want a generated id", inbound, reqID)
		}
		if got := ctx.Request.Header.Get("X-Request-ID"); got != reqID {
			t.Fatalf("inbound %q: request X-Request-ID=%q want %q", inbound, got, reqID)
		}
		if got := rec.Header().Get("X-Request-ID"); got != reqID {
			t.Fatalf("inbound %q: response X-Request-ID=%q want %q", inbound, got, reqID)
		}
	}
}

func TestIsSafeInboundRequestIDKeepsCommonFormats(t *testing.T) {
	for _, inbound := range []string{
		"3f2b8c1e-4d5a-4b6c-9e7f-0a1b2c3d4e5f",
		"18f251ed21b0aa9a",
		"trace_01.abc:span",
		strings.Repeat("a", maxDBRequestIDBytes),
	} {
		if !isSafeInboundRequestID(inbound) {
			t.Fatalf("isSafeInboundRequestID(%q)=false want true", inbound)
		}
	}
}
