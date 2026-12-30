package handler

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestDynamicProxyTransportRetriesAndOpensCircuit(t *testing.T) {
	var primaryHits int
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primary.Close()

	var fallbackHits int
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer fallback.Close()

	cfg := mustValidateProxyRulesRaw(t, fmt.Sprintf(`{
  "retry_attempts": 1,
  "retry_status_codes": [503],
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "passive_unhealthy_status_codes": [503],
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30,
  "upstreams": [
    { "name": "primary", "url": %q, "weight": 1, "enabled": true },
    { "name": "fallback", "url": %q, "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    { "name": "origin", "members": ["primary", "fallback"] }
  ],
  "default_route": {
    "name": "fallback",
    "action": { "backend_pool": "origin" }
  }
}`, primary.URL, fallback.URL))

	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	transport, err := newDynamicProxyTransport(cfg, tracker)
	if err != nil {
		t.Fatalf("newDynamicProxyTransport: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "http://proxy.local/demo", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	decision := proxyRouteDecision{
		RewrittenHost: "proxy.local",
		RewrittenPath: "/demo",
		OrderedTargets: []proxyRouteTargetCandidate{
			{
				Key:     proxyBackendLookupKey("primary", primary.URL),
				Name:    "primary",
				Target:  mustURL(primary.URL),
				Weight:  1,
				Managed: true,
			},
			{
				Key:     proxyBackendLookupKey("fallback", fallback.URL),
				Name:    "fallback",
				Target:  mustURL(fallback.URL),
				Weight:  1,
				Managed: true,
			},
		},
		RetryPolicy: proxyBuildRetryPolicy(cfg),
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	_ = resp.Body.Close()

	if got := resp.StatusCode; got != http.StatusOK {
		t.Fatalf("status=%d want=%d", got, http.StatusOK)
	}
	if string(body) != "ok" {
		t.Fatalf("body=%q want=ok", string(body))
	}
	if primaryHits != 1 || fallbackHits != 1 {
		t.Fatalf("primaryHits=%d fallbackHits=%d want 1/1", primaryHits, fallbackHits)
	}

	nextReq, err := http.NewRequest(http.MethodGet, "http://proxy.local/demo", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	nextDecision, err := resolveProxyRouteDecision(nextReq, cfg, tracker)
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	if nextDecision.SelectedUpstream != "fallback" {
		t.Fatalf("selected_upstream=%s want=fallback", nextDecision.SelectedUpstream)
	}

	snapshot := tracker.Snapshot()
	var primaryState upstreamBackendStatus
	for _, backend := range snapshot.Backends {
		if backend.Name == "primary" {
			primaryState = backend
			break
		}
	}
	if primaryState.CircuitState != "open" {
		t.Fatalf("primary circuit_state=%q want=open", primaryState.CircuitState)
	}
}

func TestDynamicProxyTransportRetriesWithH2CUpstreams(t *testing.T) {
	var primaryHits int
	primary := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits++
		if r.ProtoMajor != 2 {
			t.Fatalf("primary proto major=%d want=2", r.ProtoMajor)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}), &http2.Server{}))
	defer primary.Close()

	var fallbackHits int
	fallback := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits++
		if r.ProtoMajor != 2 {
			t.Fatalf("fallback proto major=%d want=2", r.ProtoMajor)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}), &http2.Server{}))
	defer fallback.Close()

	cfg := mustValidateProxyRulesRaw(t, fmt.Sprintf(`{
  "retry_attempts": 1,
  "retry_status_codes": [503],
  "h2c_upstream": true,
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "passive_unhealthy_status_codes": [503],
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30,
  "upstreams": [
    { "name": "primary", "url": %q, "weight": 1, "enabled": true },
    { "name": "fallback", "url": %q, "weight": 1, "enabled": true }
  ]
}`, primary.URL, fallback.URL))

	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	transport, err := newDynamicProxyTransport(cfg, tracker)
	if err != nil {
		t.Fatalf("newDynamicProxyTransport: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "http://proxy.local/demo", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	decision := proxyRouteDecision{
		RewrittenHost: "proxy.local",
		RewrittenPath: "/demo",
		OrderedTargets: []proxyRouteTargetCandidate{
			{
				Key:       proxyBackendLookupKey("primary", primary.URL),
				Name:      "primary",
				Target:    mustURL(primary.URL),
				Weight:    1,
				Managed:   true,
				HTTP2Mode: proxyHTTP2ModeH2C,
			},
			{
				Key:       proxyBackendLookupKey("fallback", fallback.URL),
				Name:      "fallback",
				Target:    mustURL(fallback.URL),
				Weight:    1,
				Managed:   true,
				HTTP2Mode: proxyHTTP2ModeH2C,
			},
		},
		RetryPolicy: proxyBuildRetryPolicy(cfg),
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	_ = resp.Body.Close()

	if got := resp.StatusCode; got != http.StatusOK {
		t.Fatalf("status=%d want=%d", got, http.StatusOK)
	}
	if string(body) != "ok" {
		t.Fatalf("body=%q want=ok", string(body))
	}
	if primaryHits != 1 || fallbackHits != 1 {
		t.Fatalf("primaryHits=%d fallbackHits=%d want 1/1", primaryHits, fallbackHits)
	}
}

func TestDynamicProxyTransportRetriesAcrossMixedHTTP2Modes(t *testing.T) {
	var primaryHits int
	primary := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits++
		if r.ProtoMajor != 2 {
			t.Fatalf("primary proto major=%d want=2", r.ProtoMajor)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}), &http2.Server{}))
	defer primary.Close()

	var fallbackHits int
	fallback := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits++
		if r.ProtoMajor != 2 {
			t.Fatalf("fallback proto major=%d want=2", r.ProtoMajor)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	fallback.EnableHTTP2 = true
	fallback.StartTLS()
	defer fallback.Close()

	cfg := mustValidateProxyRulesRaw(t, fmt.Sprintf(`{
  "retry_attempts": 1,
  "retry_status_codes": [503],
  "tls_insecure_skip_verify": true,
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "passive_unhealthy_status_codes": [503],
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30,
  "upstreams": [
    { "name": "primary", "url": %q, "weight": 1, "enabled": true, "http2_mode": "h2c_prior_knowledge" },
    { "name": "fallback", "url": %q, "weight": 1, "enabled": true, "http2_mode": "force_attempt" }
  ]
}`, primary.URL, fallback.URL))

	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	transport, err := newDynamicProxyTransport(cfg, tracker)
	if err != nil {
		t.Fatalf("newDynamicProxyTransport: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "http://proxy.local/demo", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	decision := proxyRouteDecision{
		RewrittenHost: "proxy.local",
		RewrittenPath: "/demo",
		OrderedTargets: []proxyRouteTargetCandidate{
			{
				Key:          proxyBackendLookupKey("primary", primary.URL),
				Name:         "primary",
				Target:       mustURL(primary.URL),
				Weight:       1,
				Managed:      true,
				HTTP2Mode:    proxyHTTP2ModeH2C,
				TransportKey: proxyTransportKey(proxyConfiguredUpstreamTransportProfile(cfg, &cfg.Upstreams[0], cfg.Upstreams[0].HTTP2Mode)),
			},
			{
				Key:          proxyBackendLookupKey("fallback", fallback.URL),
				Name:         "fallback",
				Target:       mustURL(fallback.URL),
				Weight:       1,
				Managed:      true,
				HTTP2Mode:    proxyHTTP2ModeForceAttempt,
				TransportKey: proxyTransportKey(proxyConfiguredUpstreamTransportProfile(cfg, &cfg.Upstreams[1], cfg.Upstreams[1].HTTP2Mode)),
			},
		},
		RetryPolicy: proxyBuildRetryPolicy(cfg),
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	_ = resp.Body.Close()

	if got := resp.StatusCode; got != http.StatusOK {
		t.Fatalf("status=%d want=%d", got, http.StatusOK)
	}
	if string(body) != "ok" {
		t.Fatalf("body=%q want=ok", string(body))
	}
	if primaryHits != 1 || fallbackHits != 1 {
		t.Fatalf("primaryHits=%d fallbackHits=%d want 1/1", primaryHits, fallbackHits)
	}
}

func TestProxyRetryPolicyStatusCountsAsError(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "retry_attempts": 1,
  "retry_status_codes": [429],
  "passive_health_enabled": true,
  "passive_unhealthy_status_codes": [404]
}`)

	policy := proxyBuildRetryPolicy(cfg)

	cases := []struct {
		name string
		code int
		want bool
	}{
		{name: "success", code: http.StatusOK, want: false},
		{name: "plain_4xx", code: http.StatusBadRequest, want: false},
		{name: "retry_status", code: http.StatusTooManyRequests, want: true},
		{name: "passive_only_status", code: http.StatusNotFound, want: true},
		{name: "server_error", code: http.StatusServiceUnavailable, want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := policy.StatusCountsAsError(tc.code); got != tc.want {
				t.Fatalf("StatusCountsAsError(%d)=%v want=%v", tc.code, got, tc.want)
			}
		})
	}
}

type retryFramingUpstream struct {
	srv    *httptest.Server
	mu     sync.Mutex
	frames []string
}

// startRetryFramingUpstream answers status and records how each request was
// framed: its Content-Length and Transfer-Encoding headers and its body.
func startRetryFramingUpstream(t *testing.T, status int) *retryFramingUpstream {
	t.Helper()
	u := &retryFramingUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.frames = append(u.frames, fmt.Sprintf("CL=%q TE=%v body=%q", r.Header.Get("Content-Length"), r.TransferEncoding, body))
		u.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *retryFramingUpstream) received() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.frames...)
}

func retryPoolTransportForTest(t *testing.T, primaryURL, fallbackURL string) (http.RoundTripper, proxyRouteDecision, *upstreamHealthMonitor, ProxyRulesConfig) {
	t.Helper()
	cfg := mustValidateProxyRulesRaw(t, fmt.Sprintf(`{
  "retry_attempts": 1,
  "retry_methods": ["GET", "POST"],
  "retry_status_codes": [503],
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "upstreams": [
    { "name": "primary", "url": %q, "weight": 1, "enabled": true },
    { "name": "fallback", "url": %q, "weight": 1, "enabled": true }
  ],
  "backend_pools": [{ "name": "origin", "members": ["primary", "fallback"] }],
  "default_route": { "name": "fallback", "action": { "backend_pool": "origin" } }
}`, primaryURL, fallbackURL))
	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	transport, err := newDynamicProxyTransport(cfg, tracker)
	if err != nil {
		t.Fatalf("newDynamicProxyTransport: %v", err)
	}
	decision := proxyRouteDecision{
		RewrittenHost: "proxy.local",
		RewrittenPath: "/p",
		OrderedTargets: []proxyRouteTargetCandidate{
			{Key: proxyBackendLookupKey("primary", primaryURL), Name: "primary", Target: mustURL(primaryURL), Weight: 1, Managed: true},
			{Key: proxyBackendLookupKey("fallback", fallbackURL), Name: "fallback", Target: mustURL(fallbackURL), Weight: 1, Managed: true},
		},
		RetryPolicy: proxyBuildRetryPolicy(cfg),
	}
	return transport, decision, tracker, cfg
}

// Requests without a body are retried without buffer_request_body, and the
// retry is framed like the first attempt.
func TestProxyRetryResendsBodylessRequestWithSameFraming(t *testing.T) {
	cases := []struct {
		name          string
		method        string
		body          io.ReadCloser
		contentLength int64
	}{
		{"HTTP/1 GET without length", http.MethodGet, io.NopCloser(bytes.NewReader(nil)), -1},
		{"POST with length 0", http.MethodPost, io.NopCloser(bytes.NewReader(nil)), 0},
		{"no body", http.MethodGet, http.NoBody, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := startRetryFramingUpstream(t, http.StatusServiceUnavailable)
			fallback := startRetryFramingUpstream(t, http.StatusOK)
			transport, decision, _, _ := retryPoolTransportForTest(t, primary.srv.URL, fallback.srv.URL)
			req, _ := http.NewRequest(tc.method, "http://proxy.local/p", nil)
			req.Body, req.ContentLength, req.GetBody = tc.body, tc.contentLength, nil
			req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d want 200 from the retry", resp.StatusCode)
			}
			first, retry := primary.received(), fallback.received()
			if len(first) != 1 || len(retry) != 1 || first[0] != retry[0] {
				t.Fatalf("first attempt %v, retry %v: want one each, framed the same", first, retry)
			}
		})
	}
}

// A body that cannot be read again is sent once, and the first answer is
// returned instead of an error from a retry that cannot be sent.
func TestProxyRetryReturnsFirstAnswerForBodyThatCannotBeReplayed(t *testing.T) {
	primary := startRetryFramingUpstream(t, http.StatusServiceUnavailable)
	fallback := startRetryFramingUpstream(t, http.StatusOK)
	transport, decision, _, _ := retryPoolTransportForTest(t, primary.srv.URL, fallback.srv.URL)
	req, _ := http.NewRequest(http.MethodPost, "http://proxy.local/p", strings.NewReader("hello"))
	req.GetBody = nil // buffer_request_body=false
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want the first answer 503", resp.StatusCode)
	}
	if got := fallback.received(); len(got) != 0 {
		t.Fatalf("fallback received %v, want nothing", got)
	}
}

// A target that is skipped before anything is sent leaves the body unread,
// so the next target gets the whole body even when it cannot be replayed.
func TestProxyRetrySkipsUnavailableTargetWithoutUsingBody(t *testing.T) {
	primary := startRetryFramingUpstream(t, http.StatusOK)
	fallback := startRetryFramingUpstream(t, http.StatusOK)
	transport, decision, tracker, _ := retryPoolTransportForTest(t, primary.srv.URL, fallback.srv.URL)
	tracker.RecordPassiveFailure(proxyBackendLookupKey("primary", primary.srv.URL), http.StatusServiceUnavailable, nil)
	req, _ := http.NewRequest(http.MethodPost, "http://proxy.local/p", strings.NewReader("hello"))
	req.GetBody = nil // buffer_request_body=false
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want 200", resp.StatusCode)
	}
	if got := primary.received(); len(got) != 0 {
		t.Fatalf("unavailable primary received %v", got)
	}
	if got := fallback.received(); len(got) != 1 || !strings.Contains(got[0], `body="hello"`) {
		t.Fatalf("fallback received %v, want the whole body once", got)
	}
}

func TestProxyRetryLimitCountsSentAttempts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		retry    int
		halfOpen bool
		want     int
	}{
		{"passive", 0, false, 1}, {"half open", 0, true, 1}, {"status retry", 1, false, 2}, {"retry limit", 1, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPassiveRetryProxyForTest(t, "")
			p.tracker.mu.Lock()
			first := p.tracker.backends[0]
			if tc.halfOpen {
				p.tracker.cfg.CircuitBreakerEnabled = true
				first.CircuitState = "half_open"
			} else {
				first.Healthy = false
			}
			p.tracker.mu.Unlock()
			retry, ok := p.tracker.AcquireTarget(p.key)
			if !ok {
				t.Fatal("probe not acquired")
			}
			defer p.tracker.ReleaseTarget(p.key)
			if retry {
				defer p.tracker.EndPassiveRetry(p.key)
			}
			d := proxyRouteDecision{RewrittenPath: "/p", RetryPolicy: proxyRetryPolicy{Attempts: tc.retry, Methods: map[string]struct{}{"GET": {}}, StatusCodes: map[int]struct{}{503: {}}}}
			for _, name := range []string{"primary", "second", "third", "fourth"} {
				target := mustURL("http://" + name + ".test")
				key := name
				if name == "primary" {
					key = p.key
					target = first.Target
				}
				d.OrderedTargets = append(d.OrderedTargets, proxyRouteTargetCandidate{Key: key, Name: name, Managed: true, Target: target})
			}
			calls := 0
			p.transport.transports["test"] = testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Host != []string{"second.test", "third.test"}[calls-1] {
					t.Fatalf("attempt %d to %q", calls, r.URL.Host)
				}
				code := http.StatusOK
				if tc.retry > 0 && (calls == 1 || tc.halfOpen) {
					code = http.StatusServiceUnavailable
				}
				return &http.Response{Request: r, StatusCode: code, Body: http.NoBody}, nil
			})
			req := httptest.NewRequest(http.MethodGet, "http://proxy.test/p", nil)
			resp, err := p.transport.RoundTrip(req.WithContext(withProxyRouteDecision(req.Context(), d)))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if calls != tc.want || (resp.StatusCode == 503) != (tc.retry > 0 && tc.halfOpen) {
				t.Fatalf("sent=%d status=%d", calls, resp.StatusCode)
			}
			if got, ok := findTransportMetricsSnapshotByLabel(p.tracker.metrics.Snapshot(), transportMetricsTestLabel("primary", first.Target.String())); !ok || got.RequestsTotal != 0 || got.ErrorsUnavailable != 1 {
				t.Fatalf("skipped target metrics=%+v", got)
			}
		})
	}
}
