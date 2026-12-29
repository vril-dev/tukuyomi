package handler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net/http"
	"net/http/httptest"

	"golang.org/x/crypto/bcrypt"
)

func TestServeProxyAppliesVhostRewriteAccessAndBasicAuth(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(filepath.Join(docroot, "public"), 0o755); err != nil {
		t.Fatalf("MkdirAll(public): %v", err)
	}
	if err := os.MkdirAll(filepath.Join(docroot, "admin"), 0o755); err != nil {
		t.Fatalf("MkdirAll(admin): %v", err)
	}
	if err := os.MkdirAll(filepath.Join(docroot, "assets"), 0o755); err != nil {
		t.Fatalf("MkdirAll(assets): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "public", "index.html"), []byte("public-index\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(public/index.html): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "admin", "index.html"), []byte("admin-index\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(admin/index.html): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "assets", "app.js"), []byte("console.log('bundle');\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(assets/app.js): %v", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs",
      "rewrite_rules": [
        {
          "pattern": "^/docs$",
          "replacement": "/public/",
          "flag": "last"
        },
        {
          "pattern": "^/public/$",
          "replacement": "/public/index.html",
          "flag": "break"
        },
        {
          "pattern": "^/bundle$",
          "replacement": "/assets/app.js",
          "flag": "break"
        },
        {
          "pattern": "^/old$",
          "replacement": "/public/index.html?from=legacy",
          "flag": "permanent",
          "preserve_query": true
        }
      ],
      "access_rules": [
        {
          "path_pattern": "/public",
          "action": "allow"
        },
        {
          "path_pattern": "/admin",
          "action": "allow",
          "cidrs": ["127.0.0.1/32"],
          "basic_auth": {
            "realm": "Ops",
            "users": [
              {
                "username": "alice",
                "password_hash": "` + string(hash) + `"
              }
            ]
          }
        },
        {
          "path_pattern": "/private",
          "action": "deny"
        }
      ],
      "basic_auth": {
        "realm": "Docs",
        "users": [
          {
            "username": "alice",
            "password_hash": "` + string(hash) + `"
          }
        ]
      }
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "docs"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	t.Run("public path bypasses vhost auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/public/index.html", nil)
		req.RemoteAddr = "203.0.113.8:41234"
		rec := serveProxyTestRequest(t, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "public-index") {
			t.Fatalf("unexpected body=%q", rec.Body.String())
		}
	})

	t.Run("ordered rewrite resolves after auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/docs", nil)
		req.RemoteAddr = "203.0.113.8:41234"
		req.SetBasicAuth("alice", "s3cret")
		rec := serveProxyTestRequest(t, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "public-index") {
			t.Fatalf("unexpected body=%q", rec.Body.String())
		}
	})

	t.Run("rewrite break serves asset", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/bundle", nil)
		req.RemoteAddr = "203.0.113.8:41234"
		req.SetBasicAuth("alice", "s3cret")
		rec := serveProxyTestRequest(t, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "bundle") {
			t.Fatalf("unexpected body=%q", rec.Body.String())
		}
	})

	t.Run("redirect preserves query", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/old?keep=1", nil)
		req.RemoteAddr = "203.0.113.8:41234"
		req.SetBasicAuth("alice", "s3cret")
		rec := serveProxyTestRequest(t, req)
		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Location"); got != "/public/index.html?from=legacy&keep=1" {
			t.Fatalf("location=%q", got)
		}
	})

	t.Run("deny rule blocks path", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/private", nil)
		req.RemoteAddr = "203.0.113.8:41234"
		rec := serveProxyTestRequest(t, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	// A rule applies to every reading of the path, and one refusal is enough.
	t.Run("rules see other spellings of the path", func(t *testing.T) {
		for _, tc := range []struct {
			target     string
			remoteAddr string
			auth       bool
			want       int
		}{
			{"/private;x=1", "203.0.113.8:41234", true, http.StatusForbidden},
			{"/%5cprivate", "203.0.113.8:41234", true, http.StatusForbidden},
			{"/x%5c..%5cprivate", "203.0.113.8:41234", true, http.StatusForbidden},
			{"/%2570rivate", "203.0.113.8:41234", true, http.StatusForbidden},
			{"/public;x=1/index.html", "203.0.113.8:41234", false, http.StatusUnauthorized},
			{"/admin;x=1/", "203.0.113.8:41234", true, http.StatusForbidden},
			{"/admin;x=1/", "127.0.0.1:41234", false, http.StatusUnauthorized},
			{"/admin;x=1/", "127.0.0.1:41234", true, http.StatusNotFound},
			{"/admin%20/", "127.0.0.1:41234", true, http.StatusNotFound},
			{"/public//index.html", "203.0.113.8:41234", false, http.StatusOK},
		} {
			req := httptest.NewRequest(http.MethodGet, "http://docs.example.com"+tc.target, nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.auth {
				req.SetBasicAuth("alice", "s3cret")
			}
			if rec := serveProxyTestRequest(t, req); rec.Code != tc.want {
				t.Errorf("%s from %s (auth %v): status=%d want %d", tc.target, tc.remoteAddr, tc.auth, rec.Code, tc.want)
			}
		}
	})

	t.Run("vhost auth applies when no path rule matches", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/", nil)
		req.RemoteAddr = "203.0.113.8:41234"
		rec := serveProxyTestRequest(t, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("WWW-Authenticate"); !strings.Contains(got, `realm="Docs"`) {
			t.Fatalf("WWW-Authenticate=%q", got)
		}
	})

	t.Run("path auth enforces cidr and credentials", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/admin/", nil)
		req.RemoteAddr = "203.0.113.8:41234"
		rec := serveProxyTestRequest(t, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}

		req = httptest.NewRequest(http.MethodGet, "http://docs.example.com/admin/", nil)
		req.RemoteAddr = "127.0.0.1:41234"
		rec = serveProxyTestRequest(t, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("WWW-Authenticate"); !strings.Contains(got, `realm="Ops"`) {
			t.Fatalf("WWW-Authenticate=%q", got)
		}

		req = httptest.NewRequest(http.MethodGet, "http://docs.example.com/admin/", nil)
		req.RemoteAddr = "127.0.0.1:41234"
		req.SetBasicAuth("alice", "s3cret")
		rec = serveProxyTestRequest(t, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "admin-index") {
			t.Fatalf("unexpected body=%q", rec.Body.String())
		}
	})
}

func TestVhostRemoteAddrAcceptsProxyProtocolRewrittenRemoteAddr(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = "198.51.100.10:45678"

	addr, ok := vhostRemoteAddr(req)
	if !ok {
		t.Fatal("expected remote addr to parse")
	}
	if got := addr.String(); got != "198.51.100.10" {
		t.Fatalf("vhostRemoteAddr=%q want=198.51.100.10", got)
	}
}

func TestBuildPHPRuntimePoolConfigIncludesINIOverrides(t *testing.T) {
	vhost := VhostConfig{
		Name:         "app",
		Mode:         "php-fpm",
		ListenPort:   9081,
		DocumentRoot: "data/runtime-sites/php-app/public",
		PHPValues: map[string]string{
			"memory_limit": "512M",
		},
		PHPAdminValues: map[string]string{
			"open_basedir": "/srv/app",
		},
	}
	body := buildPHPRuntimePoolConfig(vhost, "data/php-fpm/runtime/php83", "app", "", phpFPMPoolSettings{byName: map[string]string{}})
	if !strings.Contains(body, `php_value[memory_limit] = "512M"`) {
		t.Fatalf("pool config missing php_value override: %s", body)
	}
	if !strings.Contains(body, `php_admin_value[open_basedir] = "/srv/app"`) {
		t.Fatalf("pool config missing php_admin_value override: %s", body)
	}
}

func TestValidateVhostConfigRejectsPlaintextBasicAuthHash(t *testing.T) {
	raw := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "data/runtime-sites/static-site/public",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs",
      "basic_auth": {
        "users": [
          {
            "username": "alice",
            "password_hash": "plaintext"
          }
        ]
      }
    }
  ]
}`
	if _, err := ValidateVhostConfigRawWithInventory(raw, PHPRuntimeInventoryFile{}); err == nil || !strings.Contains(err.Error(), "password_hash must be a valid bcrypt hash") {
		t.Fatalf("ValidateVhostConfigRawWithInventory err=%v", err)
	}
}

// An unknown user name is answered after the same password check as a known
// one, so that the answer time does not show which names exist.
func TestVhostBasicAuthChecksPasswordOfUnknownUser(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	auth := &VhostBasicAuth{Users: []VhostBasicAuthUser{{Username: "alice", PasswordHash: string(hash)}}}
	refused := func(username, password string) time.Duration {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
		req.SetBasicAuth(username, password)
		start := time.Now()
		resp, err := enforceVhostBasicAuth(req, auth)
		elapsed := time.Since(start)
		if err != nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("user %q: resp=%v err=%v, want 401", username, resp, err)
		}
		return elapsed
	}
	shortest := func(username string) time.Duration {
		return min(refused(username, "wrong"), refused(username, "wrong"), refused(username, "wrong"))
	}
	known, unknown := shortest("alice"), shortest("mallory")
	if unknown < known/4 {
		t.Errorf("unknown user refused in %s, known user in %s", unknown, known)
	}
	// The password of a configured user does not let another name in.
	refused("mallory", "s3cret")
}

// Users may have hashes of different costs, as when some come from another
// tool. An unknown name takes the check of the most costly one, so that it is
// not answered faster than the slowest configured name.
func TestVhostBasicAuthChecksUnknownUserAgainstCostliestHash(t *testing.T) {
	cheap, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	costly, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	auth := &VhostBasicAuth{Users: []VhostBasicAuthUser{
		{Username: "bob", PasswordHash: string(cheap)},
		{Username: "alice", PasswordHash: string(costly)},
	}}
	refused := func(username string) time.Duration {
		t.Helper()
		shortest := time.Duration(0)
		for range 3 {
			req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			req.SetBasicAuth(username, "wrong")
			start := time.Now()
			resp, err := enforceVhostBasicAuth(req, auth)
			elapsed := time.Since(start)
			if err != nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("user %q: resp=%v err=%v, want 401", username, resp, err)
			}
			if shortest == 0 || elapsed < shortest {
				shortest = elapsed
			}
		}
		return shortest
	}
	known, unknown := refused("alice"), refused("mallory")
	if unknown < known/4 {
		t.Errorf("unknown user refused in %s, user with the costliest hash in %s", unknown, known)
	}
}

// Rewrite patterns are compiled when the configuration is read, not again for
// every request.
func TestVhostRewriteRulesAreNotCompiledPerRequest(t *testing.T) {
	cfg, err := ValidateVhostConfigRawWithInventory(`{"vhosts":[{"name":"docs","mode":"static","hostname":"127.0.0.1","listen_port":9401,"document_root":"data/runtime-sites/docs/public","rewrite_rules":[{"pattern":"^/old/([a-z]+)$","replacement":"/new/$1"}]}]}`, PHPRuntimeInventoryFile{})
	if err != nil {
		t.Fatalf("ValidateVhostConfigRawWithInventory: %v", err)
	}
	rules := cfg.Vhosts[0].RewriteRules
	if path, _, _, err := applyVhostRewriteRules("/old/page", "", rules); err != nil || path != "/new/page" {
		t.Fatalf("path=%q err=%v want /new/page", path, err)
	}
	// A path that no rule matches needs next to no memory; compiling the
	// pattern takes dozens of allocations.
	allocs := testing.AllocsPerRun(100, func() {
		_, _, _, _ = applyVhostRewriteRules("/other", "", rules)
	})
	if allocs > 5 {
		t.Errorf("allocations per request=%.0f", allocs)
	}
}

// Requests read a copy of the configuration that the runtime holds, so the
// compiled patterns have to reach it at startup and on a save.
func TestRuntimeAppsConfigKeepsCompiledRewritePatterns(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())

	raw := func(pattern string) string {
		return `{"vhosts":[{"name":"docs","mode":"static","hostname":"127.0.0.1","listen_port":9401,"document_root":"data/runtime-sites/docs/public","rewrite_rules":[{"pattern":"` + pattern + `","replacement":"/new"}]}]}`
	}
	check := func(when string) {
		t.Helper()
		rules := currentVhostConfig().Vhosts[0].RewriteRules
		if rules[0].compiled == nil || rules[0].compiled.String() != rules[0].Pattern {
			t.Errorf("%s: pattern %q is compiled as %v", when, rules[0].Pattern, rules[0].compiled)
		}
	}

	inventoryPath := filepath.Join("data", "php-fpm", "inventory.json")
	vhostPath := filepath.Join("data", "php-fpm", "vhosts.json")
	initConfigDBStoreForTest(t)
	inventory := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	importVhostRuntimeDBForTest(t, raw("^/old$"), inventory)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	check("startup")

	_, etag, _, _ := VhostConfigSnapshot()
	if _, _, err := ApplyVhostConfigRaw(etag, raw("^/older$")); err != nil {
		t.Fatalf("ApplyVhostConfigRaw: %v", err)
	}
	check("save")

	if _, _, _, err := RollbackVhostConfig(); err != nil {
		t.Fatalf("RollbackVhostConfig: %v", err)
	}
	check("rollback")
}

func serveProxyTestRequest(t *testing.T, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	return rec
}

func TestApplyVhostRewriteRulesRedirectStaysOnHost(t *testing.T) {
	rules := []VhostRewriteRule{{Pattern: "^/legacy(/.*)$", Replacement: "$1", Flag: "redirect"}}
	for _, tc := range []struct {
		requestPath string
		want        string
	}{
		{requestPath: "/legacy/docs", want: "/docs"},
		{requestPath: "/legacy//evil.example", want: "/evil.example"},
		{requestPath: `/legacy/\evil.example`, want: "/%5Cevil.example"},
		{requestPath: "/legacy/\t/evil.example", want: "/%09/evil.example"},
	} {
		_, _, resp, err := applyVhostRewriteRules(tc.requestPath, "", rules)
		if err != nil {
			t.Fatalf("%q: %v", tc.requestPath, err)
		}
		if resp == nil {
			t.Fatalf("%q: expected redirect response", tc.requestPath)
		}
		if got := resp.Header.Get("Location"); got != tc.want {
			t.Fatalf("%q: Location=%q want %q", tc.requestPath, got, tc.want)
		}
	}
}
