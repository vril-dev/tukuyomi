package handler

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/proxystickysession"
	"tukuyomi/internal/requestpath"
	"tukuyomi/internal/waf"
)

func mustValidateProxyRulesRaw(t *testing.T, raw string) ProxyRulesConfig {
	t.Helper()
	cfg, err := ValidateProxyRulesRaw(raw)
	if err != nil {
		t.Fatalf("ValidateProxyRulesRaw: %v", err)
	}
	return cfg
}

func mustResolveProxyRouteDecision(t *testing.T, cfg ProxyRulesConfig, host string, path string) proxyRouteDecision {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://proxy.local"+path, nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Host = host
	decision, err := resolveProxyRouteDecision(req, cfg, nil)
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	return decision
}

func TestValidateProxyRulesRawWithRoutes(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "svc-a", "url": "http://127.0.0.1:8081", "enabled": true },
    { "name": "fallback", "url": "http://127.0.0.1:8082", "enabled": true }
  ],
  "routes": [
    {
      "name": "service-a",
      "priority": 10,
      "match": {
        "hosts": ["API.EXAMPLE.COM.", "*.EXAMPLE.NET."],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "svc-a",
        "path_rewrite": { "prefix": "/service-a/" },
        "request_headers": {
          "set": { "X-Service": "service-a" },
          "add": { "X-Route": "service-a" },
          "remove": ["X-Debug"]
        },
        "response_headers": {
          "set": { "x-frame-options": "DENY" },
          "remove": ["x-powered-by"]
        }
      }
    }
  ],
  "default_route": {
    "name": "fallback",
    "action": {
      "upstream": "fallback"
    }
  }
}`

	cfg := mustValidateProxyRulesRaw(t, raw)
	if len(cfg.Routes) != 1 {
		t.Fatalf("routes=%d", len(cfg.Routes))
	}
	if cfg.Routes[0].Match.Path == nil || cfg.Routes[0].Match.Path.Value != "/servicea" {
		t.Fatalf("unexpected normalized path match: %#v", cfg.Routes[0].Match.Path)
	}
	if cfg.Routes[0].Match.Hosts[0] != "api.example.com" || cfg.Routes[0].Match.Hosts[1] != "*.example.net" {
		t.Fatalf("unexpected normalized hosts: %#v", cfg.Routes[0].Match.Hosts)
	}
	if cfg.Routes[0].Action.PathRewrite == nil || cfg.Routes[0].Action.PathRewrite.Prefix != "/service-a" {
		t.Fatalf("unexpected normalized path rewrite: %#v", cfg.Routes[0].Action.PathRewrite)
	}
	if cfg.Routes[0].Action.ResponseHeaders == nil || cfg.Routes[0].Action.ResponseHeaders.Set["X-Frame-Options"] != "DENY" {
		t.Fatalf("unexpected normalized response headers: %#v", cfg.Routes[0].Action.ResponseHeaders)
	}
	if cfg.DefaultRoute == nil || cfg.DefaultRoute.Name != "fallback" {
		t.Fatalf("unexpected default route: %#v", cfg.DefaultRoute)
	}
}

func TestProxyRouteAccessValidationAndDecision(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "svc-a", "url": "http://127.0.0.1:8081", "enabled": true }
  ],
  "routes": [
    {
      "name": "center-ui",
      "priority": 10,
      "match": { "path": { "type": "prefix", "value": "/center-ui" } },
      "access": {
        "allow_cidrs": ["198.51.100.10/32", "2001:db8::/32"],
        "deny_cidrs": ["203.0.113.0/24"]
      },
      "action": { "upstream": "svc-a" }
    }
  ]
}`)
	if cfg.Routes[0].Access == nil {
		t.Fatal("route access missing")
	}
	if allowed, reason, _ := proxyRouteAccessAllowed(cfg.Routes[0].Access, "198.51.100.10"); !allowed || reason != "" {
		t.Fatalf("allow CIDR denied: allowed=%v reason=%q", allowed, reason)
	}
	if allowed, reason, matched := proxyRouteAccessAllowed(cfg.Routes[0].Access, "203.0.113.8"); allowed || reason != "deny_match" || matched != "203.0.113.0/24" {
		t.Fatalf("deny CIDR decision mismatch: allowed=%v reason=%q matched=%q", allowed, reason, matched)
	}
	if allowed, reason, _ := proxyRouteAccessAllowed(cfg.Routes[0].Access, "192.0.2.10"); allowed || reason != "allow_miss" {
		t.Fatalf("allow miss decision mismatch: allowed=%v reason=%q", allowed, reason)
	}
	if allowed, reason, _ := proxyRouteAccessAllowed(cfg.Routes[0].Access, "not-an-ip"); allowed || reason != "invalid_source" {
		t.Fatalf("invalid source decision mismatch: allowed=%v reason=%q", allowed, reason)
	}

	if _, err := ValidateProxyRulesRaw(`{
  "upstreams": [
    { "name": "svc-a", "url": "http://127.0.0.1:8081", "enabled": true }
  ],
  "routes": [
    {
      "name": "bad",
      "priority": 10,
      "access": { "allow_cidrs": ["not-a-cidr"] },
      "action": { "upstream": "svc-a" }
    }
  ]
}`); err == nil || !strings.Contains(err.Error(), "routes[0].access.allow_cidrs[0]") {
		t.Fatalf("expected invalid access CIDR error, got %v", err)
	}
}

func TestProxyRouteResolutionOrderAndDryRun(t *testing.T) {
	routedRaw := `{
  "upstreams": [
    { "name": "primary", "url": "http://primary.internal:8080", "weight": 1, "enabled": true },
    { "name": "route", "url": "http://route.internal:8080", "weight": 1, "enabled": true },
    { "name": "default", "url": "http://default.internal:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "service-a",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "route",
        "path_rewrite": { "prefix": "/" }
      }
    }
  ],
  "default_route": {
    "name": "fallback",
    "action": {
      "upstream": "default"
    }
  }
}`
	noDefaultRaw := `{
  "upstreams": [
    { "name": "primary", "url": "http://fallback.internal:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "service-a",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "primary",
        "path_rewrite": { "prefix": "/" }
      }
    }
  ]
}`

	tests := []struct {
		name              string
		cfg               ProxyRulesConfig
		host              string
		path              string
		wantSource        string
		wantRoute         string
		wantRewrittenPath string
		wantUpstream      string
		wantUpstreamURL   string
		wantFinalURL      string
	}{
		{
			name:              "route wins over default and upstreams",
			cfg:               mustValidateProxyRulesRaw(t, routedRaw),
			host:              "api.example.com",
			path:              "/servicea/users",
			wantSource:        "route",
			wantRoute:         "service-a",
			wantRewrittenPath: "/users",
			wantUpstream:      "route",
			wantUpstreamURL:   "http://route.internal:8080",
			wantFinalURL:      "http://route.internal:8080/users",
		},
		{
			name:              "default route wins when no explicit route matches",
			cfg:               mustValidateProxyRulesRaw(t, routedRaw),
			host:              "www.example.com",
			path:              "/other",
			wantSource:        "default_route",
			wantRoute:         "fallback",
			wantRewrittenPath: "/other",
			wantUpstream:      "default",
			wantUpstreamURL:   "http://default.internal:8080",
			wantFinalURL:      "http://default.internal:8080/other",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision := mustResolveProxyRouteDecision(t, tt.cfg, tt.host, tt.path)
			dryRun, err := proxyRouteDryRun(tt.cfg, tt.host, tt.path)
			if err != nil {
				t.Fatalf("proxyRouteDryRun: %v", err)
			}

			if got := string(decision.Source); got != tt.wantSource {
				t.Fatalf("decision source=%s want=%s", got, tt.wantSource)
			}
			if got := dryRun.Source; got != tt.wantSource {
				t.Fatalf("dry-run source=%s want=%s", got, tt.wantSource)
			}
			if got := decision.RouteName; got != tt.wantRoute {
				t.Fatalf("decision route=%s want=%s", got, tt.wantRoute)
			}
			if got := dryRun.RouteName; got != tt.wantRoute {
				t.Fatalf("dry-run route=%s want=%s", got, tt.wantRoute)
			}
			if got := decision.RewrittenPath; got != tt.wantRewrittenPath {
				t.Fatalf("decision rewritten_path=%s want=%s", got, tt.wantRewrittenPath)
			}
			if got := dryRun.RewrittenPath; got != tt.wantRewrittenPath {
				t.Fatalf("dry-run rewritten_path=%s want=%s", got, tt.wantRewrittenPath)
			}
			if got := decision.SelectedUpstream; got != tt.wantUpstream {
				t.Fatalf("decision selected_upstream=%s want=%s", got, tt.wantUpstream)
			}
			if got := dryRun.SelectedUpstream; got != tt.wantUpstream {
				t.Fatalf("dry-run selected_upstream=%s want=%s", got, tt.wantUpstream)
			}
			if got := decision.SelectedUpstreamURL; got != tt.wantUpstreamURL {
				t.Fatalf("decision selected_upstream_url=%s want=%s", got, tt.wantUpstreamURL)
			}
			if got := dryRun.SelectedUpstreamURL; got != tt.wantUpstreamURL {
				t.Fatalf("dry-run selected_upstream_url=%s want=%s", got, tt.wantUpstreamURL)
			}
			if got := finalProxyRouteURL(decision.Target, decision.RewrittenPath, decision.RewrittenRawPath, decision.RewrittenQuery); got != tt.wantFinalURL {
				t.Fatalf("decision final_url=%s want=%s", got, tt.wantFinalURL)
			}
			if got := dryRun.FinalURL; got != tt.wantFinalURL {
				t.Fatalf("dry-run final_url=%s want=%s", got, tt.wantFinalURL)
			}
		})
	}

	cfg := mustValidateProxyRulesRaw(t, noDefaultRaw)
	req, err := http.NewRequest(http.MethodGet, "http://proxy.local/other", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Host = "www.example.com"
	if _, err := resolveProxyRouteDecision(req, cfg, nil); err == nil || !strings.Contains(err.Error(), "no proxy route matched") {
		t.Fatalf("resolveProxyRouteDecision error=%v want no proxy route matched", err)
	}
	if _, err := proxyRouteDryRun(cfg, "www.example.com", "/other"); err == nil || !strings.Contains(err.Error(), "no proxy route matched") {
		t.Fatalf("proxyRouteDryRun error=%v want no proxy route matched", err)
	}
}

func TestProxyRouteActionRequiresExplicitTarget(t *testing.T) {
	prepared, err := prepareProxyRulesRaw(`{
  "upstreams": [
    { "name": "primary", "url": "http://fallback.internal:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "catch-all",
      "priority": 10,
      "match": { "path": { "type": "prefix", "value": "/" } },
      "action": {}
    }
  ]
}`)
	if err == nil {
		t.Fatalf("prepareProxyRulesRaw succeeded unexpectedly: %#v", prepared)
	}
	if !strings.Contains(err.Error(), "routes[0].action.upstream or routes[0].action.backend_pool is required") {
		t.Fatalf("prepareProxyRulesRaw error=%v", err)
	}
}

func TestProxyRouteBackendPoolsBindSelectionPerRoute(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "localhost1", "url": "http://localhost1:8080", "weight": 1, "enabled": true },
    { "name": "localhost2", "url": "http://localhost2:8080", "weight": 1, "enabled": true },
    { "name": "localhost3", "url": "http://localhost3:8080", "weight": 1, "enabled": true },
    { "name": "localhost4", "url": "http://localhost4:8080", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    {
      "name": "site-localhost",
      "strategy": "round_robin",
      "members": ["localhost1", "localhost2"]
    },
    {
      "name": "site-app",
      "strategy": "round_robin",
      "members": ["localhost3", "localhost4"]
    }
  ],
  "routes": [
    {
      "name": "localhost-site",
      "priority": 10,
      "match": {
        "hosts": ["localhost"]
      },
      "action": {
        "backend_pool": "site-localhost"
      }
    },
    {
      "name": "app-site",
      "priority": 20,
      "match": {
        "hosts": ["app"]
      },
      "action": {
        "backend_pool": "site-app"
      }
    }
  ]
}`)

	localhostDecision := mustResolveProxyRouteDecision(t, cfg, "localhost", "/")
	if localhostDecision.RouteName != "localhost-site" {
		t.Fatalf("localhost route=%s", localhostDecision.RouteName)
	}
	if localhostDecision.SelectedUpstream != "localhost1" && localhostDecision.SelectedUpstream != "localhost2" {
		t.Fatalf("localhost selected_upstream=%s", localhostDecision.SelectedUpstream)
	}
	if strings.Contains(localhostDecision.SelectedUpstreamURL, "localhost3") || strings.Contains(localhostDecision.SelectedUpstreamURL, "localhost4") {
		t.Fatalf("localhost selected_upstream_url leaked other pool: %s", localhostDecision.SelectedUpstreamURL)
	}

	appDecision := mustResolveProxyRouteDecision(t, cfg, "app", "/")
	if appDecision.RouteName != "app-site" {
		t.Fatalf("app route=%s", appDecision.RouteName)
	}
	if appDecision.SelectedUpstream != "localhost3" && appDecision.SelectedUpstream != "localhost4" {
		t.Fatalf("app selected_upstream=%s", appDecision.SelectedUpstream)
	}
	if strings.Contains(appDecision.SelectedUpstreamURL, "localhost1") || strings.Contains(appDecision.SelectedUpstreamURL, "localhost2") {
		t.Fatalf("app selected_upstream_url leaked other pool: %s", appDecision.SelectedUpstreamURL)
	}

	dryRun, err := proxyRouteDryRun(cfg, "app", "/")
	if err != nil {
		t.Fatalf("proxyRouteDryRun: %v", err)
	}
	if dryRun.RouteName != "app-site" {
		t.Fatalf("dry_run route=%s", dryRun.RouteName)
	}
	if dryRun.SelectedUpstream != "localhost3" && dryRun.SelectedUpstream != "localhost4" {
		t.Fatalf("dry_run selected_upstream=%s", dryRun.SelectedUpstream)
	}
}

func TestProxyBackendPoolStickySessionSelectsCookieBackend(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "blue", "url": "http://blue.internal:8080", "weight": 1, "enabled": true },
    { "name": "green", "url": "http://green.internal:8080", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    {
      "name": "site-api",
      "strategy": "round_robin",
      "members": ["blue", "green"],
      "sticky_session": {
        "enabled": true,
        "cookie_name": "tky_lb_site_api",
        "ttl_seconds": 60,
        "path": "/",
        "http_only": true,
        "same_site": "lax"
      }
    }
  ],
  "routes": [
    {
      "name": "api",
      "priority": 10,
      "match": { "hosts": ["api.example.com"] },
      "action": { "backend_pool": "site-api" }
    }
  ]
}`)

	first := mustResolveProxyRouteDecision(t, cfg, "api.example.com", "/")
	if first.SelectedUpstream == "" {
		t.Fatal("first request did not select upstream")
	}
	cookie := proxystickysession.Cookie(cfg.BackendPools[0].StickySession, first.SelectedUpstream, time.Now().UTC())
	if cookie == nil {
		t.Fatal("sticky cookie was not built")
	}

	req, err := http.NewRequest(http.MethodGet, "http://proxy.local/", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Host = "api.example.com"
	req.AddCookie(cookie)
	second, err := resolveProxyRouteDecision(req, cfg, nil)
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	if second.SelectedUpstream != first.SelectedUpstream {
		t.Fatalf("sticky selected_upstream=%s want=%s", second.SelectedUpstream, first.SelectedUpstream)
	}
}

func TestProxyBackendPoolStickySessionRejectsTamperedCookie(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "blue", "url": "http://blue.internal:8080", "enabled": true },
    { "name": "green", "url": "http://green.internal:8080", "enabled": true }
  ],
  "backend_pools": [
    {
      "name": "site-api",
      "members": ["blue", "green"],
      "sticky_session": {
        "enabled": true,
        "cookie_name": "tky_lb_site_api",
        "ttl_seconds": 60,
        "path": "/"
      }
    }
  ],
  "routes": [
    {
      "name": "api",
      "priority": 10,
      "match": { "hosts": ["api.example.com"] },
      "action": { "backend_pool": "site-api" }
    }
  ]
}`)
	cookie := proxystickysession.Cookie(cfg.BackendPools[0].StickySession, "blue", time.Now().UTC())
	if cookie == nil {
		t.Fatal("sticky cookie was not built")
	}
	if _, ok := proxystickysession.ParseValue(cookie.Name, cookie.Value+"x", time.Now().UTC()); ok {
		t.Fatal("tampered sticky cookie should be rejected")
	}
}

func TestProxyBackendPoolStickySessionRejectsExpiredCookie(t *testing.T) {
	now := time.Unix(time.Now().UTC().Unix(), 0)
	value := proxystickysession.BuildValue("tky_lb_site_api", "blue", now)
	if _, ok := proxystickysession.ParseValue("tky_lb_site_api", value, now); ok {
		t.Fatal("expired sticky cookie should be rejected")
	}
}

func TestProxyBackendPoolStickySessionEncodesUpstreamNameDelimiter(t *testing.T) {
	now := time.Now().UTC()
	value := proxystickysession.BuildValue("tky_lb_site_api", "blue|west", now.Add(time.Minute))
	got, ok := proxystickysession.ParseValue("tky_lb_site_api", value, now)
	if !ok {
		t.Fatal("encoded sticky cookie should parse")
	}
	if got != "blue|west" {
		t.Fatalf("upstream=%q want blue|west", got)
	}
}

func TestProxyBackendPoolStickySessionIgnoresUnavailableBackend(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "blue", "url": "http://blue.internal:8080", "enabled": true },
    { "name": "green", "url": "http://green.internal:8080", "enabled": true }
  ],
  "backend_pools": [
    {
      "name": "site-api",
      "members": ["blue", "green"],
      "sticky_session": {
        "enabled": true,
        "cookie_name": "tky_lb_site_api",
        "ttl_seconds": 60,
        "path": "/"
      }
    }
  ],
  "routes": [
    {
      "name": "api",
      "priority": 10,
      "match": { "hosts": ["api.example.com"] },
      "action": { "backend_pool": "site-api" }
    }
  ]
}`)

	candidates, options, err := buildProxyRouteTargetCandidates(cfg, cfg.Routes[0].Action)
	if err != nil {
		t.Fatalf("buildProxyRouteTargetCandidates: %v", err)
	}
	if len(candidates) != 2 {
		t.Fatalf("candidates=%d want=2", len(candidates))
	}

	cookie := proxystickysession.Cookie(cfg.BackendPools[0].StickySession, "blue", time.Now().UTC())
	if cookie == nil {
		t.Fatal("sticky cookie was not built")
	}
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/", nil)
	req.Host = "api.example.com"
	req.AddCookie(cookie)

	health := &upstreamHealthMonitor{
		cfg: cfg,
		backends: []*proxyBackendState{
			{
				Key:        candidates[0].Key,
				Name:       "blue",
				Enabled:    true,
				AdminState: upstreamAdminStateDraining,
				Healthy:    true,
				Weight:     1,
			},
			{
				Key:        candidates[1].Key,
				Name:       "green",
				Enabled:    true,
				AdminState: upstreamAdminStateEnabled,
				Healthy:    true,
				Weight:     1,
			},
		},
	}
	ordered := orderProxyRouteCandidates(req, candidates, options, health)
	if len(ordered) == 0 {
		t.Fatal("no ordered candidates")
	}
	if got := ordered[0].Name; got != "green" {
		t.Fatalf("selected candidate=%q want green", got)
	}
}

func TestProxyBackendPoolStickySessionValidation(t *testing.T) {
	_, err := ValidateProxyRulesRaw(`{
  "upstreams": [
    { "name": "blue", "url": "http://blue.internal:8080", "enabled": true }
  ],
  "backend_pools": [
    {
      "name": "site-api",
      "members": ["blue"],
      "sticky_session": {
        "enabled": true,
        "cookie_name": "tky_lb_site_api",
        "ttl_seconds": 60,
        "path": "/",
        "same_site": "none"
      }
    }
  ]
}`)
	if err == nil {
		t.Fatal("expected SameSite=None without secure validation error")
	}
	if !strings.Contains(err.Error(), "secure must be true") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeProxyEmitsBackendPoolStickyCookie(t *testing.T) {
	blue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("blue"))
	}))
	defer blue.Close()
	green := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("green"))
	}))
	defer green.Close()

	proxyPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := fmt.Sprintf(`{
  "upstreams": [
    { "name": "blue", "url": %q, "enabled": true },
    { "name": "green", "url": %q, "enabled": true }
  ],
  "backend_pools": [
    {
      "name": "site-api",
      "strategy": "round_robin",
      "members": ["blue", "green"],
      "sticky_session": {
        "enabled": true,
        "cookie_name": "tky_lb_site_api",
        "ttl_seconds": 60,
        "path": "/",
        "http_only": true,
        "same_site": "lax"
      }
    }
  ],
  "routes": [
    {
      "name": "api",
      "priority": 10,
      "match": { "hosts": ["api.example.com"] },
      "action": { "backend_pool": "site-api" }
    }
  ]
}`, blue.URL, green.URL)
	if err := os.WriteFile(proxyPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/", nil)
	req.Host = "api.example.com"
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolve first route: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	firstBody := rec.Body.String()
	if firstBody != "blue" && firstBody != "green" {
		t.Fatalf("unexpected first body=%q", firstBody)
	}
	result := rec.Result()
	defer result.Body.Close()
	var stickyCookie *http.Cookie
	for _, cookie := range result.Cookies() {
		if cookie.Name == "tky_lb_site_api" {
			stickyCookie = cookie
			break
		}
	}
	if stickyCookie == nil {
		t.Fatal("sticky Set-Cookie was not emitted")
	}
	if !stickyCookie.HttpOnly {
		t.Fatal("sticky cookie should be HttpOnly")
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://proxy.local/", nil)
	req2.Host = "api.example.com"
	req2.AddCookie(stickyCookie)
	decision2, err := resolveProxyRouteDecision(req2, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolve second route: %v", err)
	}
	req2 = req2.WithContext(withProxyRouteDecision(req2.Context(), decision2))
	rec2 := httptest.NewRecorder()
	ServeProxy(rec2, req2)
	if secondBody := rec2.Body.String(); secondBody != firstBody {
		t.Fatalf("sticky response body=%q want=%q", secondBody, firstBody)
	}
}

func TestProxyRouteDecisionIncludesHTTP2Mode(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "tls_insecure_skip_verify": true,
  "upstreams": [
    { "name": "tls", "url": "https://tls.internal:8443", "enabled": true, "http2_mode": "force_attempt" },
    { "name": "h2c", "url": "http://h2c.internal:8080", "enabled": true, "http2_mode": "h2c_prior_knowledge" }
  ],
  "routes": [
    {
      "name": "tls-route",
      "priority": 20,
      "match": {
        "path": { "type": "prefix", "value": "/tls" }
      },
      "action": {
        "upstream": "tls"
      }
    },
    {
      "name": "h2c-route",
      "priority": 10,
      "match": {
        "path": { "type": "prefix", "value": "/h2c" }
      },
      "action": {
        "upstream": "h2c"
      }
    }
  ]
}`)

	tlsDecision := mustResolveProxyRouteDecision(t, cfg, "api.example.com", "/tls/demo")
	if got := tlsDecision.SelectedHTTP2Mode; got != proxyHTTP2ModeForceAttempt {
		t.Fatalf("tls SelectedHTTP2Mode=%q want=%q", got, proxyHTTP2ModeForceAttempt)
	}
	tlsDryRun, err := proxyRouteDryRun(cfg, "api.example.com", "/tls/demo")
	if err != nil {
		t.Fatalf("proxyRouteDryRun tls: %v", err)
	}
	if got := tlsDryRun.SelectedHTTP2Mode; got != proxyHTTP2ModeForceAttempt {
		t.Fatalf("tls dry-run SelectedHTTP2Mode=%q want=%q", got, proxyHTTP2ModeForceAttempt)
	}

	h2cDecision := mustResolveProxyRouteDecision(t, cfg, "api.example.com", "/h2c/demo")
	if got := h2cDecision.SelectedHTTP2Mode; got != proxyHTTP2ModeH2C {
		t.Fatalf("h2c SelectedHTTP2Mode=%q want=%q", got, proxyHTTP2ModeH2C)
	}
	h2cDryRun, err := proxyRouteDryRun(cfg, "api.example.com", "/h2c/demo")
	if err != nil {
		t.Fatalf("proxyRouteDryRun h2c: %v", err)
	}
	if got := h2cDryRun.SelectedHTTP2Mode; got != proxyHTTP2ModeH2C {
		t.Fatalf("h2c dry-run SelectedHTTP2Mode=%q want=%q", got, proxyHTTP2ModeH2C)
	}
}

func TestProxyRoutePrefixRewriteBoundaries(t *testing.T) {
	match := normalizeProxyRoutePathMatch(&ProxyRoutePathMatch{Type: "prefix", Value: "/servicea/"})
	tests := []struct {
		name          string
		originalPath  string
		rewritePrefix string
		wantPath      string
	}{
		{name: "prefix root no trailing slash", originalPath: "/servicea", rewritePrefix: "/", wantPath: "/"},
		{name: "prefix root trailing slash", originalPath: "/servicea/", rewritePrefix: "/", wantPath: "/"},
		{name: "prefix nested path to root", originalPath: "/servicea/foo", rewritePrefix: "/", wantPath: "/foo"},
		{name: "prefix preserved", originalPath: "/servicea/foo", rewritePrefix: "/servicea/", wantPath: "/servicea/foo"},
		{name: "prefix renamed", originalPath: "/servicea/foo", rewritePrefix: "/service-a/", wantPath: "/service-a/foo"},
		{name: "prefix renamed no double slash", originalPath: "/servicea/", rewritePrefix: "/service-a/", wantPath: "/service-a/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, rawPath, err := rewriteProxyRoutePath(tt.originalPath, match, tt.rewritePrefix)
			if err != nil {
				t.Fatalf("rewriteProxyRoutePath: %v", err)
			}
			if got != tt.wantPath {
				t.Fatalf("rewritten_path=%s want=%s", got, tt.wantPath)
			}
			if rawPath != "" {
				t.Fatalf("rewritten raw path=%s for a path without escapes", rawPath)
			}
			if strings.Contains(got, "//") && got != "/" {
				t.Fatalf("rewritten_path contains double slash: %s", got)
			}
		})
	}
}

func TestProxyRoutePreservesEncodedSuffixOnRewrite(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://primary.internal:8080", "weight": 1, "enabled": true },
    { "name": "route", "url": "http://route.internal:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "service-a",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "route",
        "path_rewrite": { "prefix": "/service-a/" }
      }
    }
  ]
}`)

	req, err := http.NewRequest(http.MethodGet, "http://proxy.local/servicea/%2Fetc", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Host = "api.example.com"

	decision, err := resolveProxyRouteDecision(req, cfg, nil)
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	if decision.RewrittenPath != "/service-a//etc" {
		t.Fatalf("rewritten_path=%s", decision.RewrittenPath)
	}
	if decision.RewrittenRawPath != "/service-a/%2Fetc" {
		t.Fatalf("rewritten_raw_path=%s", decision.RewrittenRawPath)
	}
	if got := finalProxyRouteURL(decision.Target, decision.RewrittenPath, decision.RewrittenRawPath, decision.RewrittenQuery); got != "http://route.internal:8080/service-a/%2Fetc" {
		t.Fatalf("final_url=%s", got)
	}
}

func TestValidateProxyRulesRawWithRegexRoute(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true },
    { "name": "secondary", "url": "http://127.0.0.1:8081", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "service-a-regex",
      "priority": 10,
      "match": {
        "path": { "type": "regex", "value": "^/servicea/(users|orders)/[0-9]+$" }
      },
      "action": {
        "upstream": "secondary"
      }
    }
  ]
}`)

	if got := cfg.Routes[0].Match.Path.Type; got != "regex" {
		t.Fatalf("path.type=%s", got)
	}
	if got := cfg.Routes[0].Match.Path.Value; got != "^/servicea/(users|orders)/[0-9]+$" {
		t.Fatalf("path.value=%s", got)
	}
	if cfg.Routes[0].Match.Path.compiled == nil {
		t.Fatal("compiled regex is nil")
	}
}

func TestProxyRouteRegexMatchAndPriority(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://primary.internal:8080", "weight": 1, "enabled": true },
    { "name": "prefix", "url": "http://prefix.internal:8080", "weight": 1, "enabled": true },
    { "name": "regex", "url": "http://regex.internal:8080", "weight": 1, "enabled": true },
    { "name": "regex-priority", "url": "http://regex-priority.internal:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "prefix-first",
      "priority": 10,
      "match": {
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "prefix"
      }
    },
    {
      "name": "regex-second",
      "priority": 20,
      "match": {
        "path": { "type": "regex", "value": "^/servicea/(users|orders)/[0-9]+$" }
      },
      "action": {
        "upstream": "regex"
      }
    },
    {
      "name": "regex-high-priority",
      "priority": 5,
      "match": {
        "hosts": ["regex.example.com"],
        "path": { "type": "regex", "value": "^/servicea/(users|orders)/[0-9]+$" }
      },
      "action": {
        "upstream": "regex-priority"
      }
    }
  ]
}`)

	tests := []struct {
		name       string
		host       string
		path       string
		wantRoute  string
		wantSource string
		wantFinal  string
	}{
		{
			name:       "prefix route wins when it has lower priority number",
			host:       "www.example.com",
			path:       "/servicea/users/42",
			wantRoute:  "prefix-first",
			wantSource: "route",
			wantFinal:  "http://prefix.internal:8080/servicea/users/42",
		},
		{
			name:       "regex route wins when it has the highest priority",
			host:       "regex.example.com",
			path:       "/servicea/orders/7",
			wantRoute:  "regex-high-priority",
			wantSource: "route",
			wantFinal:  "http://regex-priority.internal:8080/servicea/orders/7",
		},
		{
			name:       "regex route does not match unrelated path",
			host:       "regex.example.com",
			path:       "/servicea/orders/not-a-number",
			wantRoute:  "prefix-first",
			wantSource: "route",
			wantFinal:  "http://prefix.internal:8080/servicea/orders/not-a-number",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision := mustResolveProxyRouteDecision(t, cfg, tt.host, tt.path)
			if got := decision.RouteName; got != tt.wantRoute {
				t.Fatalf("route=%s want=%s", got, tt.wantRoute)
			}
			if got := string(decision.Source); got != tt.wantSource {
				t.Fatalf("source=%s want=%s", got, tt.wantSource)
			}
			if got := finalProxyRouteURL(decision.Target, decision.RewrittenPath, decision.RewrittenRawPath, decision.RewrittenQuery); got != tt.wantFinal {
				t.Fatalf("final_url=%s want=%s", got, tt.wantFinal)
			}

			dryRun, err := proxyRouteDryRun(cfg, tt.host, tt.path)
			if err != nil {
				t.Fatalf("proxyRouteDryRun: %v", err)
			}
			if got := dryRun.RouteName; got != tt.wantRoute {
				t.Fatalf("dry-run route=%s want=%s", got, tt.wantRoute)
			}
			if got := dryRun.FinalURL; got != tt.wantFinal {
				t.Fatalf("dry-run final_url=%s want=%s", got, tt.wantFinal)
			}
		})
	}
}

func TestProxyRouteOrderUsesPreparedPriorityOrder(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "low", "url": "http://low.internal:8080", "weight": 1, "enabled": true },
    { "name": "high", "url": "http://high.internal:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "low-priority",
      "priority": 50,
      "match": { "path": { "type": "prefix", "value": "/app/" } },
      "action": { "upstream": "low" }
    },
    {
      "name": "high-priority",
      "priority": 5,
      "match": { "path": { "type": "prefix", "value": "/app/" } },
      "action": { "upstream": "high" }
    }
  ]
}`)

	if len(cfg.routeOrder) != len(cfg.Routes) {
		t.Fatalf("prepared route order length=%d want %d", len(cfg.routeOrder), len(cfg.Routes))
	}
	if got := cfg.Routes[proxyRouteOrder(cfg)[0]].Name; got != "high-priority" {
		t.Fatalf("first prepared route=%q want high-priority", got)
	}
	decision := mustResolveProxyRouteDecision(t, cfg, "example.com", "/app/index.html")
	if got := decision.RouteName; got != "high-priority" {
		t.Fatalf("route=%q want high-priority", got)
	}

	cfg.routeOrder = nil
	fallbackDecision := mustResolveProxyRouteDecision(t, cfg, "example.com", "/app/index.html")
	if fallbackDecision.RouteName != decision.RouteName || fallbackDecision.SelectedUpstreamURL != decision.SelectedUpstreamURL {
		t.Fatalf("fallback order changed decision: got route=%q upstream=%q want route=%q upstream=%q", fallbackDecision.RouteName, fallbackDecision.SelectedUpstreamURL, decision.RouteName, decision.SelectedUpstreamURL)
	}
}

func TestProxyRouteHostRewrite(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://primary.internal:8080", "weight": 1, "enabled": true },
    { "name": "route", "url": "http://route.internal:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "host-rewrite",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "route",
        "host_rewrite": "service-a.internal"
      }
    }
  ]
}`)

	decision := mustResolveProxyRouteDecision(t, cfg, "api.example.com", "/servicea/users")
	if got := decision.RewrittenHost; got != "service-a.internal" {
		t.Fatalf("rewritten_host=%s", got)
	}

	dryRun, err := proxyRouteDryRun(cfg, "api.example.com", "/servicea/users")
	if err != nil {
		t.Fatalf("proxyRouteDryRun: %v", err)
	}
	if got := dryRun.RewrittenHost; got != "service-a.internal" {
		t.Fatalf("dry-run rewritten_host=%s", got)
	}
	if got := dryRun.FinalURL; got != "http://route.internal:8080/servicea/users" {
		t.Fatalf("dry-run final_url=%s", got)
	}
}

func TestProxyRouteKeepsOriginalHostWithoutRewrite(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://primary.internal:8080", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "name": "fallback",
    "action": { "upstream": "primary" }
  }
}`)

	decision := mustResolveProxyRouteDecision(t, cfg, "proxy.local:9090", "/")
	if got := decision.RewrittenHost; got != "proxy.local:9090" {
		t.Fatalf("rewritten_host=%s", got)
	}

	dryRun, err := proxyRouteDryRun(cfg, "proxy.local:9090", "/")
	if err != nil {
		t.Fatalf("proxyRouteDryRun: %v", err)
	}
	if got := dryRun.RewrittenHost; got != "proxy.local:9090" {
		t.Fatalf("dry-run rewritten_host=%s", got)
	}
}

func TestProxyRouteQueryRewriteAndDryRun(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://primary.internal:8080", "weight": 1, "enabled": true },
    { "name": "route", "url": "http://route.internal:8080?origin=1", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "query-rewrite",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "route",
        "path_rewrite": { "prefix": "/" },
        "query_rewrite": {
          "remove": ["debug"],
          "remove_prefixes": ["utm_"],
          "set": { "lang": "ja" },
          "add": { "preview": "1" }
        }
      }
    }
  ]
}`)

	req, err := http.NewRequest(http.MethodGet, "http://proxy.local/servicea/users?lang=en&utm_source=ads&debug=true&tag=base", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Host = "api.example.com"

	decision, err := resolveProxyRouteDecision(req, cfg, nil)
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	if decision.OriginalQuery != "lang=en&utm_source=ads&debug=true&tag=base" {
		t.Fatalf("original_query=%s", decision.OriginalQuery)
	}
	if decision.RewrittenQuery != "lang=ja&preview=1&tag=base" {
		t.Fatalf("rewritten_query=%s", decision.RewrittenQuery)
	}
	if got := finalProxyRouteURL(decision.Target, decision.RewrittenPath, decision.RewrittenRawPath, decision.RewrittenQuery); got != "http://route.internal:8080/users?origin=1&lang=ja&preview=1&tag=base" {
		t.Fatalf("final_url=%s", got)
	}

	dryRun, err := proxyRouteDryRun(cfg, "api.example.com", "/servicea/users?lang=en&utm_source=ads&debug=true&tag=base")
	if err != nil {
		t.Fatalf("proxyRouteDryRun: %v", err)
	}
	if dryRun.OriginalQuery != "lang=en&utm_source=ads&debug=true&tag=base" {
		t.Fatalf("dry-run original_query=%s", dryRun.OriginalQuery)
	}
	if dryRun.RewrittenQuery != "lang=ja&preview=1&tag=base" {
		t.Fatalf("dry-run rewritten_query=%s", dryRun.RewrittenQuery)
	}
	if dryRun.FinalURL != "http://route.internal:8080/users?origin=1&lang=ja&preview=1&tag=base" {
		t.Fatalf("dry-run final_url=%s", dryRun.FinalURL)
	}
}

func TestProxyRouteCanaryHashSelectionStable(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://primary.internal:8080", "weight": 1, "enabled": true },
    { "name": "canary", "url": "http://canary.internal:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "canary",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "primary",
        "canary_upstream": "canary",
        "canary_weight_percent": 25,
        "hash_policy": "header",
        "hash_key": "X-User"
      }
    }
  ]
}`)

	resolveForHeader := func(value string) proxyRouteDecision {
		req, err := http.NewRequest(http.MethodGet, "http://proxy.local/servicea/users", nil)
		if err != nil {
			t.Fatalf("http.NewRequest: %v", err)
		}
		req.Host = "api.example.com"
		req.Header.Set("X-User", value)
		decision, err := resolveProxyRouteDecision(req, cfg, nil)
		if err != nil {
			t.Fatalf("resolveProxyRouteDecision: %v", err)
		}
		return decision
	}

	first := resolveForHeader("user-42")
	second := resolveForHeader("user-42")
	if first.SelectedUpstreamURL != second.SelectedUpstreamURL {
		t.Fatalf("hash selection not stable: %s vs %s", first.SelectedUpstreamURL, second.SelectedUpstreamURL)
	}

	sawPrimary := false
	sawCanary := false
	for i := 0; i < 128; i++ {
		decision := resolveForHeader(fmt.Sprintf("user-%d", i))
		switch decision.SelectedUpstreamURL {
		case "http://primary.internal:8080":
			sawPrimary = true
		case "http://canary.internal:8080":
			sawCanary = true
		}
		if sawPrimary && sawCanary {
			break
		}
	}
	if !sawPrimary || !sawCanary {
		t.Fatalf("expected canary hash routing to reach both upstreams, sawPrimary=%v sawCanary=%v", sawPrimary, sawCanary)
	}
}

func TestProxyGlobalHashPolicyKeepsStickySelection(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "hash_policy": "cookie",
  "hash_key": "session",
  "upstreams": [
    { "name": "blue", "url": "http://blue.internal:8080", "weight": 1, "enabled": true },
    { "name": "green", "url": "http://green.internal:8080", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    { "name": "origin", "members": ["blue", "green"] }
  ],
  "default_route": {
    "name": "fallback",
    "action": { "backend_pool": "origin" }
  }
}`)

	resolveForCookie := func(value string) proxyRouteDecision {
		req, err := http.NewRequest(http.MethodGet, "http://proxy.local/anything", nil)
		if err != nil {
			t.Fatalf("http.NewRequest: %v", err)
		}
		req.AddCookie(&http.Cookie{Name: "session", Value: value})
		decision, err := resolveProxyRouteDecision(req, cfg, nil)
		if err != nil {
			t.Fatalf("resolveProxyRouteDecision: %v", err)
		}
		return decision
	}

	first := resolveForCookie("abc")
	second := resolveForCookie("abc")
	if first.SelectedUpstream != second.SelectedUpstream {
		t.Fatalf("sticky selection changed: %s vs %s", first.SelectedUpstream, second.SelectedUpstream)
	}
}

func TestProxyRouteHostMatchBoundaries(t *testing.T) {
	tests := []struct {
		name     string
		patterns []string
		host     string
		want     bool
	}{
		{name: "exact host match", patterns: []string{"api.example.com"}, host: "api.example.com", want: true},
		{name: "exact host strips port, case, and trailing dot", patterns: []string{"api.example.com"}, host: "API.EXAMPLE.COM.:443", want: true},
		{name: "wildcard does not match bare suffix", patterns: []string{"*.example.com"}, host: "example.com", want: false},
		{name: "wildcard matches single label", patterns: []string{"*.example.com"}, host: "a.example.com", want: true},
		{name: "wildcard matches deeper labels", patterns: []string{"*.example.com"}, host: "a.b.example.com", want: true},
		{name: "wildcard strips port and trailing dot", patterns: []string{"*.example.com."}, host: "A.B.EXAMPLE.COM.:8443", want: true},
		{name: "empty host does not match", patterns: []string{"api.example.com"}, host: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := proxyRouteHostsMatch(normalizeProxyRouteHosts(tt.patterns), tt.host)
			if got != tt.want {
				t.Fatalf("matched=%v want=%v", got, tt.want)
			}
		})
	}
}

func TestValidateProxyRulesRawRejectsInvalidActionUpstream(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{
			name: "unknown upstream name",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": { "upstream": "missing-upstream" }
    }
  ]
}`,
			wantErr: "must reference a configured direct upstream name",
		},
		{
			name: "unsupported upstream scheme",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": { "upstream": "ftp://127.0.0.1:21" }
    }
  ]
}`,
			wantErr: "must reference a configured direct upstream name",
		},
		{
			name: "relative upstream URL",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": { "upstream": "/relative" }
    }
  ]
}`,
			wantErr: "must reference a configured direct upstream name",
		},
		{
			name: "explicit route target required",
			raw: `{
  "routes": [
    {
      "priority": 10,
      "match": {
        "path": { "type": "prefix", "value": "/" }
      },
      "action": {}
    }
  ]
}`,
			wantErr: "routes[0].action.upstream or routes[0].action.backend_pool is required",
		},
		{
			name: "unknown backend pool",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": { "backend_pool": "missing-pool" }
    }
  ]
}`,
			wantErr: "backend_pool must reference a configured backend pool",
		},
		{
			name: "backend pool conflicts with explicit upstream",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    { "name": "site-primary", "members": ["primary"] }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "backend_pool": "site-primary",
        "upstream": "primary"
      }
    }
  ]
}`,
			wantErr: "backend_pool conflicts with routes[0].action.upstream",
		},
		{
			name: "backend pool member must reference named upstream only",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    { "name": "site-primary", "members": ["http://127.0.0.1:8080"] }
  ],
  "routes": [
    {
      "priority": 10,
      "action": { "backend_pool": "site-primary" }
    }
  ]
}`,
			wantErr: "must reference a configured direct upstream name",
		},
		{
			name: "backend pool rejects disabled upstream member",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": false },
    { "name": "secondary", "url": "http://127.0.0.1:8081", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    { "name": "site-primary", "members": ["primary", "secondary"] }
  ],
  "routes": [
    {
      "priority": 10,
      "action": { "backend_pool": "site-primary" }
    }
  ]
}`,
			wantErr: "references disabled upstream",
		},
		{
			name: "invalid regex path",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "match": {
        "path": { "type": "regex", "value": "^(foo$" }
      },
      "action": {
        "upstream": "primary"
      }
    }
  ]
}`,
			wantErr: "regex compile error",
		},
		{
			name: "regex path rewrite is rejected",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "match": {
        "path": { "type": "regex", "value": "^/servicea/.+$" }
      },
      "action": {
        "upstream": "primary",
        "path_rewrite": { "prefix": "/service-a/" }
      }
    }
  ]
}`,
			wantErr: "does not support regex path matches",
		},
		{
			name: "host rewrite must not include scheme",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "host_rewrite": "https://service-a.internal"
      }
    }
  ]
}`,
			wantErr: "host rewrite must not include scheme",
		},
		{
			name: "host rewrite must not use wildcard",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "host_rewrite": "*.service-a.internal"
      }
    }
  ]
}`,
			wantErr: "host rewrite does not support wildcards",
		},
		{
			name: "query rewrite rejects conflicting key",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "query_rewrite": {
          "set": { "lang": "ja" },
          "remove": ["lang"]
        }
      }
    }
  ]
}`,
			wantErr: "query_rewrite.remove.lang conflicts with routes[0].action.query_rewrite.set",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ValidateProxyRulesRaw(tt.raw)
			if err == nil {
				t.Fatal("expected validation error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error=%q want substring=%q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestValidateProxyRulesRawRejectsUnknownBackendName(t *testing.T) {
	_, err := ValidateProxyRulesRaw(`{
  "default_route": {
    "action": {
      "upstream": "missing"
    }
  }
}`)
	if err == nil {
		t.Fatal("expected validation error")
	}
	if !strings.Contains(err.Error(), `must reference a configured direct upstream name`) {
		t.Fatalf("error=%q", err.Error())
	}
}

func TestValidateProxyRulesRawRejectsRestrictedRouteHeaders(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{
			name: "reject host set",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "request_headers": {
          "set": { "Host": "malicious.example" }
        }
      }
    }
  ]
}`,
			wantErr: "header is not allowed in route request_headers",
		},
		{
			name: "reject x-forwarded add",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "request_headers": {
          "add": { "x-forwarded-for": "1.2.3.4" }
        }
      }
    }
  ]
}`,
			wantErr: "header is not allowed in route request_headers",
		},
		{
			name: "reject x-tukuyomi-upstream-name set",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "request_headers": {
          "set": { "X-Tukuyomi-Upstream-Name": "spoofed" }
        }
      }
    }
  ]
}`,
			wantErr: "header is not allowed in route request_headers",
		},
		{
			name: "reject hop-by-hop remove",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "request_headers": {
          "remove": ["cOnNection"]
        }
      }
    }
  ]
}`,
			wantErr: "header is not allowed in route request_headers",
		},
		{
			name: "reject content-length response set",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "response_headers": {
          "set": { "Content-Length": "1" }
        }
      }
    }
  ]
}`,
			wantErr: "header is not allowed in route response_headers",
		},
		{
			name: "reject set-cookie response remove",
			raw: `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "priority": 10,
      "action": {
        "upstream": "primary",
        "response_headers": {
          "remove": ["Set-Cookie"]
        }
      }
    }
  ]
}`,
			wantErr: "header is not allowed in route response_headers",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ValidateProxyRulesRaw(tt.raw)
			if err == nil {
				t.Fatal("expected validation error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error=%q want substring=%q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestProxyRouteRejectsUpstreamsWithoutRoutes(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "primary", "url": "http://primary.internal:8080", "weight": 1, "enabled": true }
  ],
  "load_balancing_strategy": "round_robin"
}`)

	req, err := http.NewRequest(http.MethodGet, "http://proxy.local/healthz", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Host = "api.example.com"
	if _, err := resolveProxyRouteDecision(req, cfg, nil); err == nil || !strings.Contains(err.Error(), "no proxy route matched") {
		t.Fatalf("resolveProxyRouteDecision error=%v want no proxy route matched", err)
	}
	if _, err := proxyRouteDryRun(cfg, "api.example.com", "/healthz"); err == nil || !strings.Contains(err.Error(), "no proxy route matched") {
		t.Fatalf("proxyRouteDryRun error=%v want no proxy route matched", err)
	}
}

func TestAppendProxyRouteLogFields_ClassificationOnlyOmitsSelectedTarget(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/servicea/users?lang=ja", nil)
	req.Host = "api.example.com"
	req = req.WithContext(withProxyRouteClassification(req.Context(), proxyRouteClassification{
		Source:           proxyRouteResolutionRoute,
		RouteName:        "service-a",
		OriginalHost:     "api.example.com",
		OriginalPath:     "/servicea/users",
		OriginalQuery:    "lang=ja",
		RewrittenHost:    "service-a.internal",
		RewrittenPath:    "/service-a/users",
		RewrittenRawPath: "/service-a/users",
		RewrittenQuery:   "lang=ja",
		LogSelection:     true,
	}))

	evt := map[string]any{
		"event": "country_block",
	}
	appendProxyRouteLogFields(evt, req)

	if got := anyToString(evt["selected_route"]); got != "service-a" {
		t.Fatalf("selected_route=%q want=service-a", got)
	}
	if got := anyToString(evt["method"]); got != http.MethodGet {
		t.Fatalf("method=%q want=%s", got, http.MethodGet)
	}
	if got := anyToString(evt["selected_upstream"]); got != "" {
		t.Fatalf("selected_upstream=%q want empty", got)
	}
	if got := anyToString(evt["selected_upstream_url"]); got != "" {
		t.Fatalf("selected_upstream_url=%q want empty", got)
	}
	if got := anyToString(evt["rewritten_host"]); got != "service-a.internal" {
		t.Fatalf("rewritten_host=%q want=service-a.internal", got)
	}
}

func TestAppendProxyRouteLogFields_TransportSelectionAddsSelectedTarget(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/servicea/users?lang=ja", nil)
	req.Host = "api.example.com"
	req = req.WithContext(withProxyRouteClassification(req.Context(), proxyRouteClassification{
		Source:           proxyRouteResolutionRoute,
		RouteName:        "service-a",
		OriginalHost:     "api.example.com",
		OriginalPath:     "/servicea/users",
		OriginalQuery:    "lang=ja",
		RewrittenHost:    "service-a.internal",
		RewrittenPath:    "/service-a/users",
		RewrittenRawPath: "/service-a/users",
		RewrittenQuery:   "lang=ja",
		LogSelection:     true,
	}))
	req = req.WithContext(withProxyRouteTransportSelection(req.Context(), proxyRouteTransportSelection{
		SelectedUpstream:    "svc-a",
		SelectedUpstreamURL: "http://svc-a.internal:8080",
		RewrittenHost:       "service-a.internal",
		StickySession: ProxyStickySessionConfig{
			Enabled:    true,
			CookieName: "tky_lb_service_a",
			TTLSeconds: 60,
			Path:       "/",
		},
		StickySessionHit: true,
	}))

	evt := map[string]any{
		"event": "proxy_access",
	}
	appendProxyRouteLogFields(evt, req)

	if got := anyToString(evt["selected_route"]); got != "service-a" {
		t.Fatalf("selected_route=%q want=service-a", got)
	}
	if got := anyToString(evt["selected_upstream"]); got != "svc-a" {
		t.Fatalf("selected_upstream=%q want=svc-a", got)
	}
	if got := anyToString(evt["selected_upstream_url"]); got != "http://svc-a.internal:8080" {
		t.Fatalf("selected_upstream_url=%q want=http://svc-a.internal:8080", got)
	}
	if got := boolValue(evt["sticky_session"]); !got {
		t.Fatalf("sticky_session=%v want=true", got)
	}
	if got := anyToString(evt["sticky_session_cookie_name"]); got != "tky_lb_service_a" {
		t.Fatalf("sticky_session_cookie_name=%q want=tky_lb_service_a", got)
	}
	if got := boolValue(evt["sticky_session_hit"]); !got {
		t.Fatalf("sticky_session_hit=%v want=true", got)
	}
}

func TestServeProxyAppliesRouteRewriteAndHeaders(t *testing.T) {
	var gotPath string
	var gotQuery string
	var gotSet string
	var gotAdd string
	var gotRemoved string
	var gotHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotSet = r.Header.Get("X-Service")
		gotAdd = r.Header.Get("X-Route")
		gotRemoved = r.Header.Get("X-Debug")
		gotHost = r.Host
		w.Header().Set("X-Upstream-Replace", "origin")
		w.Header().Add("X-Upstream-Add", "origin")
		w.Header().Set("X-Upstream-Remove", "remove-me")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "` + upstream.URL + `", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "service-a",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "primary",
        "host_rewrite": "service-a.internal",
        "path_rewrite": { "prefix": "/service-a/" },
        "query_rewrite": {
          "remove": ["debug"],
          "remove_prefixes": ["utm_"],
          "set": { "lang": "ja" },
          "add": { "preview": "1" }
        },
        "request_headers": {
          "set": { "X-Service": "service-a" },
          "add": { "X-Route": "service-a" },
          "remove": ["X-Debug"]
        },
        "response_headers": {
          "set": { "X-Upstream-Replace": "rewritten", "X-Route-Response": "service-a" },
          "add": { "X-Upstream-Add": "added" },
          "remove": ["X-Upstream-Remove"]
        }
      }
    }
  ]
}`
	if err := os.WriteFile(proxyPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write proxy.json: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/servicea/users?lang=en&utm_source=ads&debug=true&tag=base", nil)
	req.Host = "api.example.com"
	req.Header.Set("X-Debug", "remove-me")
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))

	rec := httptest.NewRecorder()
	ServeProxy(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status=%d", rec.Code)
	}
	if gotPath != "/service-a/users" {
		t.Fatalf("path=%s", gotPath)
	}
	if gotQuery != "lang=ja&preview=1&tag=base" {
		t.Fatalf("query=%s", gotQuery)
	}
	if gotSet != "service-a" {
		t.Fatalf("X-Service=%s", gotSet)
	}
	if gotAdd != "service-a" {
		t.Fatalf("X-Route=%s", gotAdd)
	}
	if gotRemoved != "" {
		t.Fatalf("X-Debug=%s", gotRemoved)
	}
	if gotHost != "service-a.internal" {
		t.Fatalf("Host=%s", gotHost)
	}
	if got := rec.Header().Get("X-Upstream-Replace"); got != "rewritten" {
		t.Fatalf("X-Upstream-Replace=%s", got)
	}
	if got := rec.Header().Values("X-Upstream-Add"); len(got) != 2 || got[0] != "origin" || got[1] != "added" {
		t.Fatalf("X-Upstream-Add=%v", got)
	}
	if got := rec.Header().Get("X-Upstream-Remove"); got != "" {
		t.Fatalf("X-Upstream-Remove=%s", got)
	}
	if got := rec.Header().Get("X-Route-Response"); got != "service-a" {
		t.Fatalf("X-Route-Response=%s", got)
	}
}

func TestServeProxyResponseHeaderSanitizeWinsAfterRouteHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "upstream")
		w.Header().Set("X-Powered-By", "php")
		w.Header().Set("X-Response-Ok", "1")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "` + upstream.URL + `", "weight": 1, "enabled": true }
  ],
  "response_header_sanitize": {
    "mode": "auto",
    "custom_remove": ["X-Internal-Leak"]
  },
  "routes": [
    {
      "name": "sanitize-last",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "primary",
        "response_headers": {
          "set": {
            "Server": "route-reintroduced",
            "X-Internal-Leak": "true",
            "X-Response-Ok": "route"
          },
          "add": {
            "X-Powered-By": "route"
          }
        }
      }
    }
  ]
}`
	if err := os.WriteFile(proxyPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write proxy.json: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/servicea/users", nil)
	req.Host = "api.example.com"
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))

	rec := httptest.NewRecorder()
	ServeProxy(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status=%d", rec.Code)
	}
	if got := rec.Header().Get("Server"); got != "" {
		t.Fatalf("server=%q", got)
	}
	if got := rec.Header().Get("X-Powered-By"); got != "" {
		t.Fatalf("x-powered-by=%q", got)
	}
	if got := rec.Header().Get("X-Internal-Leak"); got != "" {
		t.Fatalf("x-internal-leak=%q", got)
	}
	if got := rec.Header().Get("X-Response-Ok"); got != "route" {
		t.Fatalf("x-response-ok=%q", got)
	}
}

const requestPathRoutesForTest = `{
  "upstreams": [
    { "name": "app", "url": "http://127.0.0.1:8081", "enabled": true },
    { "name": "legacy", "url": "http://127.0.0.1:8083/base", "enabled": true }
  ],
  "routes": [
    { "name": "off", "priority": 1, "enabled": false,
      "match": { "path": { "type": "prefix", "value": "/" } },
      "access": { "deny_cidrs": ["0.0.0.0/0"] },
      "action": { "upstream": "app" } },
    { "name": "other-host", "priority": 2,
      "match": { "hosts": ["other.example"], "path": { "type": "prefix", "value": "/" } },
      "access": { "deny_cidrs": ["0.0.0.0/0"] },
      "action": { "upstream": "app" } },
    { "name": "public", "priority": 5,
      "match": { "path": { "type": "prefix", "value": "/public" } },
      "action": { "upstream": "app" } },
    { "name": "admin", "priority": 10,
      "match": { "path": { "type": "prefix", "value": "/admin" } },
      "access": { "allow_cidrs": ["10.0.0.0/8"] },
      "action": { "upstream": "app" } },
    { "name": "login", "priority": 20,
      "match": { "path": { "type": "exact", "value": "/login" } },
      "access": { "allow_cidrs": ["10.0.0.0/8"] },
      "action": { "upstream": "app" } },
    { "name": "matrix", "priority": 25,
      "match": { "path": { "type": "regex", "value": "^/files/[^/]*;v=[0-9]+$" } },
      "action": { "upstream": "app" } },
    { "name": "api", "priority": 26,
      "match": { "path": { "type": "prefix", "value": "/api" } },
      "action": { "upstream": "app", "request_headers": { "remove": ["X-User"] } } },
    { "name": "legacy", "priority": 30,
      "match": { "path": { "type": "prefix", "value": "/legacy/app" } },
      "action": { "upstream": "legacy", "path_rewrite": { "prefix": "/new" } } }
  ],
  "default_route": { "name": "default", "action": { "upstream": "app" } }
}`

func TestProxyRouteReadsEverySpellingOfThePath(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, requestPathRoutesForTest)
	const inside, outside = "10.1.2.3", "203.0.113.9"
	for _, tc := range []struct {
		target    string
		route     string
		refusedBy string // for a client outside allow_cidrs
		refusal   string
	}{
		{"/admin", "admin", "admin", ""},
		{"/admin/", "admin", "admin", ""},
		{"//admin", "admin", "admin", ""},
		{"/%2fadmin", "admin", "admin", ""},
		{"/%5cadmin", "admin", "admin", ""},
		{"/admin%5cx", "admin", "admin", ""},
		{"/admin;x=1", "admin", "admin", ""},
		{"/%61dmin", "admin", "admin", ""},
		{"/%2561dmin", "admin", "admin", ""},
		{"/./admin", "admin", "admin", requestpath.RefusalDotSegment},
		{"/x/../admin", "admin", "admin", requestpath.RefusalDotSegment},
		{"/x/..;/admin", "admin", "admin", requestpath.RefusalDotSegment},
		{"/x/..%2fadmin", "admin", "admin", requestpath.RefusalDotSegment},
		// The route of each reading has a say, not only the selected one.
		{"/public/../admin", "public", "admin", requestpath.RefusalDotSegment},
		{"/public/%252e%252e/admin", "public", "admin", requestpath.RefusalDotSegment},

		// An exact route is selected for its path only, but its access holds
		// with a trailing slash too.
		{"/login", "login", "login", ""},
		{"//login", "login", "login", ""},
		{"/login;x", "login", "login", ""},
		{"/login/", "default", "login", ""},
		{"//login/", "default", "login", ""},
		{"/loginx", "default", "", ""},
		{"/login/x", "default", "", ""},

		{"/files/a;v=1", "matrix", "", ""},
		{"/files/a;v=x", "default", "", ""},
		{"/api/x", "api", "", ""},
		{"//api/x", "api", "", ""},
		{"/adminx", "default", "", ""},
		{"/ADMIN", "default", "", ""},
		{"/a..", "default", "", ""},
		{"/a/..b", "default", "", ""},
		{"/.well-known/x", "default", "", ""},
		{"/admin%20", "default", "", ""},
		{"/a%00", "default", "", requestpath.RefusalControlCharacter},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://proxy.example"+tc.target, nil)
		got, err := resolveProxyRouteClassification(req, cfg)
		if err != nil {
			t.Errorf("%s: %v", tc.target, err)
			continue
		}
		if got.RouteName != tc.route || got.PathRefusal != tc.refusal {
			t.Errorf("%s: route=%q refusal=%q, want %q %q", tc.target, got.RouteName, got.PathRefusal, tc.route, tc.refusal)
		}
		allowed, refusedBy, _, _ := proxyRouteAccessRulesAllowed(got.AccessRules, outside)
		if allowed != (tc.refusedBy == "") || refusedBy != tc.refusedBy {
			t.Errorf("%s: allowed=%v refused by %q, want refused by %q", tc.target, allowed, refusedBy, tc.refusedBy)
		}
		if allowed, refusedBy, _, _ := proxyRouteAccessRulesAllowed(got.AccessRules, inside); !allowed {
			t.Errorf("%s: a client in allow_cidrs is refused by %q", tc.target, refusedBy)
		}
	}
}

// The route that the path as received selects keeps its say, so that no request
// is allowed that the literal reading alone would refuse.
func TestProxyRouteAccessIsNeverLooserThanTheReceivedPath(t *testing.T) {
	routes := []string{
		`{"name":"exact-slash","match":{"path":{"type":"exact","value":"/a/"}},"access":{"allow_cidrs":["10.0.0.0/8"]},"action":{"upstream":"app"}}`,
		`{"name":"exact","match":{"path":{"type":"exact","value":"/a"}},"access":{"allow_cidrs":["10.0.0.0/8"]},"action":{"upstream":"app"}}`,
		`{"name":"open","match":{"path":{"type":"prefix","value":"/a"}},"action":{"upstream":"app"}}`,
		`{"name":"closed","match":{"path":{"type":"prefix","value":"/b"}},"access":{"deny_cidrs":["203.0.113.0/24"]},"action":{"upstream":"app"}}`,
		`{"name":"regex","match":{"path":{"type":"regex","value":"^//|;|%2e"}},"access":{"allow_cidrs":["10.0.0.0/8"]},"action":{"upstream":"app"}}`,
	}
	parts := []string{"", "a", "b", "a;x", "..", "%2e%2e", "%252e%252e", "a%2fb", "a%5cb", "%61"}
	var paths []string
	for _, x := range parts {
		for _, y := range parts {
			for _, z := range parts {
				paths = append(paths, "/"+x+"/"+y+"/"+z)
			}
		}
		paths = append(paths, "/"+x)
	}
	for _, defaultAccess := range []string{"", `"access":{"allow_cidrs":["10.0.0.0/8"]},`} {
		for shift := range routes {
			order := slices.Concat(routes[shift:], routes[:shift])
			for i := range order {
				order[i] = strings.Replace(order[i], `{"name"`, `{"priority":`+strconv.Itoa(i+1)+`,"name"`, 1)
			}
			cfg := mustValidateProxyRulesRaw(t, `{"upstreams":[{"name":"app","url":"http://127.0.0.1:8081","enabled":true}],"routes":[`+
				strings.Join(order, ",")+`],"default_route":{"name":"default",`+defaultAccess+`"action":{"upstream":"app"}}}`)
			for _, path := range paths {
				u, err := url.ParseRequestURI(path)
				if err != nil {
					t.Fatal(err)
				}
				access := cfg.DefaultRoute.Access
				for _, i := range proxyRouteOrder(cfg) {
					if proxyRouteMatchesRoute(&cfg.Routes[i], "proxy.example", u.Path) {
						access = cfg.Routes[i].Access
						break
					}
				}
				before, _, _ := proxyRouteAccessAllowed(access, "203.0.113.9")
				req := httptest.NewRequest(http.MethodGet, "http://proxy.example/", nil)
				req.URL = u
				got, err := resolveProxyRouteClassification(req, cfg)
				if err != nil {
					t.Fatal(err)
				}
				if after, _, _, _ := proxyRouteAccessRulesAllowed(got.AccessRules, "203.0.113.9"); after && !before {
					t.Errorf("order %d, %s: allowed, but the received path alone is refused", shift, path)
				}
			}
		}
	}
}

func TestProxyRouteRewriteKeepsWhatFollowsThePrefix(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, requestPathRoutesForTest)
	for _, tc := range []struct {
		target  string
		final   string
		refusal string
	}{
		{"/legacy/app", "/base/new", ""},
		{"/legacy/app/", "/base/new/", ""},
		{"/legacy/app/x", "/base/new/x", ""},
		{"//legacy//app/x", "/base/new/x", ""},
		{"/legacy;p=1/app;q/x", "/base/new/x", ""},
		{"/%6cegacy/app/x", "/base/new/x", ""},
		{"/legacy/app/a%2Fb;c//d", "/base/new/a%2Fb;c//d", ""},
		{"/legacy/app/%61", "/base/new/%61", ""},
		{"/legacy/app/a%252Fb", "/base/new/a%252Fb", ""},
		{"/legacy%2fapp/x", "", proxyRoutePathRefusalPrefix},
		{"/legacy/app%2fx", "", proxyRoutePathRefusalPrefix},
		{"/%256cegacy/app/x", "", proxyRoutePathRefusalPrefix},
		// The dot segment is the reason, whatever the prefix looks like.
		{"/legacy/app/../../x", "", requestpath.RefusalDotSegment},
		{"/x/../legacy/app/y", "", requestpath.RefusalDotSegment},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://proxy.example"+tc.target, nil)
		d, err := resolveProxyRouteDecision(req, cfg, nil)
		if err != nil {
			t.Errorf("%s: %v", tc.target, err)
			continue
		}
		if d.Classification.PathRefusal != tc.refusal {
			t.Errorf("%s: refusal=%q want %q", tc.target, d.Classification.PathRefusal, tc.refusal)
		}
		if tc.refusal != "" {
			continue
		}
		final := finalProxyRouteURL(d.Target, d.RewrittenPath, d.RewrittenRawPath, d.RewrittenQuery)
		if want := "http://127.0.0.1:8083" + tc.final; d.RouteName != "legacy" || final != want {
			t.Errorf("%s: route=%q final=%q want %q", tc.target, d.RouteName, final, want)
		}
	}
}

func TestRewriteProxyRoutePathForms(t *testing.T) {
	for _, tc := range []struct {
		path, matchType, value, prefix string
		want, wantRaw                  string
	}{
		{"/login", "exact", "/login", "/new", "/new", ""},
		{"//login", "exact", "/login", "/new", "/new", ""},
		{"/x/y", "prefix", "/", "/new", "/new/x/y", ""},
		{"/", "prefix", "/", "/new", "/new/", ""},
		{"/a%2Fb", "prefix", "/", "/new", "/new/a/b", "/new/a%2Fb"},
		{"/a/x", "prefix", "/a", "/", "/x", ""},
		{"/a/x%2Fy", "prefix", "/a", "/new app", "/new app/x/y", "/new%20app/x%2Fy"},
		{"/a;v/x", "prefix", "/a;v", "/new", "/new/x", ""},
		{"/a//b/x", "prefix", "/a//b", "/new", "/new/x", ""},
	} {
		match := normalizeProxyRoutePathMatch(&ProxyRoutePathMatch{Type: tc.matchType, Value: tc.value})
		got, raw, err := rewriteProxyRoutePath(tc.path, match, tc.prefix)
		if err != nil || got != tc.want || raw != tc.wantRaw {
			t.Errorf("%s %s=%s to %s: %q %q %v, want %q %q", tc.path, tc.matchType, tc.value, tc.prefix, got, raw, err, tc.want, tc.wantRaw)
		}
	}
}

func TestProxyRouteDryRunReportsARefusedPath(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, requestPathRoutesForTest)
	for target, want := range map[string]string{
		"/x/../admin":     requestpath.RefusalDotSegment,
		"/legacy%2fapp/x": proxyRoutePathRefusalPrefix,
	} {
		if _, err := proxyRouteDryRun(cfg, "proxy.example", target); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err=%v, want the reason %s", target, err, want)
		}
	}
	if got, err := proxyRouteDryRun(cfg, "proxy.example", "//admin"); err != nil || got.RouteName != "admin" {
		t.Errorf("//admin: route=%q err=%v", got.RouteName, err)
	}
}

// The WAF answers first, so an attack that it knows keeps its status and its
// record. What it lets pass, or does not see at all, is refused then.
func TestProxyRefusesAmbiguousPathsAfterTheWAF(t *testing.T) {
	r, recorder := startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeInspectPrefix)
	if _, _, err := getLogsStatsStore().writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{{
		Path: config.DefaultBaseRuleAssetPath,
		Kind: wafRuleAssetKindBase,
		Raw:  []byte("SecRuleEngine On\nSecRule REQUEST_URI \"@contains etc/passwd\" \"id:100001,phase:1,deny,status:403,log\"\n"),
	}}, configVersionSourceImport, "", "test waf asset import", 0); err != nil {
		t.Fatalf("write waf rule assets: %v", err)
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		t.Fatalf("reload waf: %v", err)
	}
	prevBypass := bypassconf.GetFile()
	t.Cleanup(func() { bypassconf.SetFile(prevBypass) })
	file, err := bypassconf.Parse("/static/\n")
	if err != nil {
		t.Fatal(err)
	}
	bypassconf.SetFile(file)
	srv, addr := nativeHTTP1StartTestServer(t, r)
	defer srv.Close()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(conn)
	wantReasons := map[string]int{}
	wantBlocks, wantForwarded := 0, 0
	// One connection for all: a refusal leaves it usable, also when a part of
	// the body was not read, because no WAF looked at it or because it is
	// longer than the inspection limit.
	long := strings.Repeat("a=1&", 1024)
	for _, tc := range []struct {
		line   string
		body   string
		status int
		reason string
	}{
		{"GET /ok", "", http.StatusOK, ""},
		{"GET //ok", "", http.StatusOK, ""},
		{"GET http://example.com", "", http.StatusOK, ""},
		{"OPTIONS *", "", http.StatusOK, ""},
		{"GET *", "", http.StatusBadRequest, requestpath.RefusalAsteriskTarget},
		{"GET /x/../admin", "", http.StatusBadRequest, requestpath.RefusalDotSegment},
		{"GET /x/%252e%252e/admin", "", http.StatusBadRequest, requestpath.RefusalDotSegment},
		{"GET /a%0ab", "", http.StatusBadRequest, requestpath.RefusalControlCharacter},
		{"GET /x/../etc/passwd", "", http.StatusForbidden, ""},
		{"POST /x/../form", long, http.StatusBadRequest, requestpath.RefusalDotSegment},
		{"POST /static/./form", long, http.StatusBadRequest, requestpath.RefusalDotSegment},
		{"GET /static/a.css", "", http.StatusOK, ""},
	} {
		request := tc.line + " HTTP/1.1\r\nHost: example.com\r\n"
		if tc.body != "" {
			request += "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(tc.body)) + "\r\n"
		}
		if _, err := io.WriteString(conn, request+"\r\n"+tc.body); err != nil {
			t.Fatalf("write %s: %v", tc.line, err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read the answer to %s: %v", tc.line, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("%s: status=%d want %d", tc.line, resp.StatusCode, tc.status)
		}
		switch {
		case tc.reason != "":
			wantReasons[tc.reason]++
			if string(body) != `{"error":"invalid request path"}` || resp.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("%s: body=%q headers=%v", tc.line, body, resp.Header)
			}
		case tc.status == http.StatusForbidden:
			wantBlocks++
		default:
			wantForwarded++
		}
	}

	if got := len(recorder.snapshot()); got != wantForwarded {
		t.Errorf("the upstream got %d requests, want %d", got, wantForwarded)
	}
	events := readProxyLogEvents(t)
	reasons := map[string]int{}
	for _, evt := range events {
		if fmt.Sprint(evt["event"]) == "proxy_request_path_block" {
			reasons[fmt.Sprint(evt["reason"])]++
			if intValue(evt["status"]) != http.StatusBadRequest {
				t.Errorf("event status=%v", evt["status"])
			}
		}
	}
	if fmt.Sprint(reasons) != fmt.Sprint(wantReasons) {
		t.Errorf("events by reason=%v want %v", reasons, wantReasons)
	}
	if got := countProxyLogEvents(events, "waf_block"); got != wantBlocks {
		t.Errorf("waf_block events=%d want %d", got, wantBlocks)
	}
}

// Events show the names of the query parameters, and the values only when
// observability.request_log.query_values is set.
func TestProxyRouteLogFieldsRedactQueryValues(t *testing.T) {
	prev := config.RequestLogQueryValues
	t.Cleanup(func() { config.RequestLogQueryValues = prev })
	classification := proxyRouteClassification{OriginalQuery: "id=7&token=s3cret", RewrittenQuery: "token=s3cret&v=2"}
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/p?id=7&token=s3cret", nil)
	req = req.WithContext(withProxyRouteClassification(req.Context(), classification))
	for keep, want := range map[bool]string{
		false: "id=[redacted]&token=[redacted] token=[redacted]&v=[redacted]",
		true:  "id=7&token=s3cret token=s3cret&v=[redacted]",
	} {
		config.RequestLogQueryValues = keep
		evt := map[string]any{}
		appendProxyRouteLogFields(evt, req)
		if got := fmt.Sprint(evt["original_query"], " ", evt["rewritten_query"]); got != want {
			t.Errorf("query_values=%v: %s want %s", keep, got, want)
		}
	}
}

func TestProxyPoolMemberPreparedCandidate(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
		"upstreams":[{"name":"app","url":"http://app.test/base","enabled":true,"weight":5}],
		"backend_pools":[{"name":"pool","members":["app"]}],
		"default_route":{"name":"all","action":{"backend_pool":"pool"}}
	}`)
	allocs := testing.AllocsPerRun(100, func() {
		got, err := proxyRouteTargetCandidatesFromPoolMember(cfg, "app", 0, nil)
		if err != nil || len(got) != 1 || got[0].Weight != 5 || got[0].Target.Path != "/base" {
			t.Fatalf("got=%v err=%v", got, err)
		}
		got[0].Target.Path = "/changed"
	})
	if allocs > 3 {
		t.Fatalf("pool member allocated %.0f objects, want only the candidate and URL copies", allocs)
	}
}

func TestProxyRouteCandidateReloadAndOverrides(t *testing.T) {
	raw := `{"upstreams":[{"name":"app","url":"http://app.test/path","enabled":true,"weight":3}],"default_route":{"name":"all","action":{"upstream":"app"}}}`
	for _, host := range []string{"app.test", "other.test"} {
		prepared, err := prepareProxyRulesRawWithSitesAndVhosts(strings.ReplaceAll(raw, "app.test", host), SiteConfigFile{}, VhostConfigFile{})
		if err != nil {
			t.Fatal(err)
		}
		for _, cfg := range []ProxyRulesConfig{prepared.cfg, prepared.effectiveCfg} {
			up := cfg.Upstreams[0]
			for _, mode := range []string{"", proxyHTTP2ModeH2C} {
				got, err := proxyRouteTargetCandidateFromRefWithMode(cfg, "app", mode, 17)
				if err != nil {
					t.Fatal(err)
				}
				want, err := proxyRouteTargetCandidateFromRefWithMode(ProxyRulesConfig{Upstreams: cfg.Upstreams}, "app", mode, 17)
				if err != nil || !reflect.DeepEqual(got, want) || got.Weight != 17 || got.Target.Host != host || got.Key != proxyBackendLookupKey(up.Name, up.URL) {
					t.Fatalf("candidate=%+v fallback=%+v err=%v", got, want, err)
				}
				got.Target.Host = "changed.test"
			}
			health := newUpstreamHealthMonitorForTest(t, cfg)
			targets, err := proxyRouteTargetCandidatesFromPoolMember(cfg, "app", 0, health)
			if err != nil {
				t.Fatal(err)
			}
			weight := 11
			health.mu.Lock()
			health.backends[0].WeightOverride = &weight
			health.backends[0].AdminState = upstreamAdminStateDraining
			health.mu.Unlock()
			if a := proxyCandidateAvailabilities(health, targets)[targets[0].Key]; a.Selectable || a.Weight != weight {
				t.Fatalf("live availability=%+v", a)
			}
		}
	}
}

func BenchmarkProxyPoolMembers(b *testing.B) {
	for _, n := range []int{1, 100, 1000} {
		cfg := ProxyRulesConfig{}
		pool := ProxyBackendPool{Name: "pool"}
		for i := range n {
			name := "node-" + strconv.Itoa(i)
			cfg.Upstreams = append(cfg.Upstreams, ProxyUpstream{Name: name, URL: "http://" + name + ".test", Enabled: true})
			pool.Members = append(pool.Members, name)
		}
		cfg.BackendPools = []ProxyBackendPool{pool}
		cfg = normalizeProxyRulesConfig(cfg)
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			for b.Loop() {
				if _, _, err := buildProxyRouteTargetCandidates(cfg, ProxyRouteAction{BackendPool: "pool"}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
