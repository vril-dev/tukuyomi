package handler

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrepareProxyRulesRawWithSitesAndVhostsAddsGeneratedPHPTargets(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	raw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "app"},
		},
	}))

	prepared, err := prepareProxyRulesRawWithSitesAndVhosts(raw, SiteConfigFile{}, VhostConfigFile{
		Vhosts: []VhostConfig{
			{
				Name:               "app",
				Mode:               "php-fpm",
				Hostname:           "app.example.com",
				ListenPort:         9081,
				DocumentRoot:       "apps/app/public",
				RuntimeID:          "php82",
				GeneratedTarget:    "app-php",
				LinkedUpstreamName: "app",
			},
		},
	})
	if err != nil {
		t.Fatalf("prepareProxyRulesRawWithSitesAndVhosts: %v", err)
	}

	upstream, ok := findProxyUpstreamByName(prepared.effectiveCfg.Upstreams, "app-php")
	if !ok {
		t.Fatal("generated vhost upstream not found in effective config")
	}
	if upstream.URL != "fcgi://app.example.com:9081" {
		t.Fatalf("generated upstream url=%q want=%q", upstream.URL, "fcgi://app.example.com:9081")
	}
	if upstream.GeneratedKind != proxyUpstreamGeneratedKindVhostTarget {
		t.Fatalf("generated target kind=%q want=%q", upstream.GeneratedKind, proxyUpstreamGeneratedKindVhostTarget)
	}
	if upstream.ProviderClass != proxyUpstreamProviderClassVhostManaged {
		t.Fatalf("generated target provider_class=%q want=%q", upstream.ProviderClass, proxyUpstreamProviderClassVhostManaged)
	}
	if upstream.ManagedByVhost != "app" {
		t.Fatalf("generated target managed_by_vhost=%q want=app", upstream.ManagedByVhost)
	}
	configured, ok := findProxyUpstreamByName(prepared.effectiveCfg.Upstreams, "app")
	if !ok {
		t.Fatal("configured upstream not found in effective config")
	}
	if configured.URL != "http://127.0.0.1:8080" {
		t.Fatalf("configured upstream url=%q want=%q", configured.URL, "http://127.0.0.1:8080")
	}
	if configured.GeneratedKind != "" {
		t.Fatalf("configured upstream generated kind=%q want empty", configured.GeneratedKind)
	}
	if configured.ProviderClass != proxyUpstreamProviderClassDirect {
		t.Fatalf("configured upstream provider_class=%q want=%q", configured.ProviderClass, proxyUpstreamProviderClassDirect)
	}
	if _, ok := findProxyRouteByName(prepared.effectiveCfg.Routes, "vhost:app"); ok {
		t.Fatal("vhost runtime listener must not synthesize a Host-header route")
	}
	if prepared.target == nil {
		t.Fatal("prepared target should not be nil")
	}
	if prepared.target.String() != "http://127.0.0.1:8080" {
		t.Fatalf("prepared target=%q want=%q", prepared.target.String(), "http://127.0.0.1:8080")
	}
}

func TestPrepareProxyRulesRawWithSitesAndVhostsRejectsRuntimeGeneratedRouteTarget(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	raw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "app-php"},
		},
	}))

	_, err := prepareProxyRulesRawWithSitesAndVhosts(raw, SiteConfigFile{}, VhostConfigFile{
		Vhosts: []VhostConfig{
			{
				Name:            "app",
				Mode:            "php-fpm",
				Hostname:        "app.example.com",
				ListenPort:      9081,
				DocumentRoot:    "apps/app/public",
				RuntimeID:       "php82",
				GeneratedTarget: "app-php",
			},
		},
	})
	if err == nil {
		t.Fatal("expected generated Runtime App target to be rejected")
	}
	if !strings.Contains(err.Error(), "default_route.action.upstream must reference a configured direct upstream name") {
		t.Fatalf("error=%q", err.Error())
	}
}

func TestPrepareProxyRulesRawWithSitesAndVhostsRejectsRuntimeGeneratedBackendPoolMember(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	raw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		BackendPools: []ProxyBackendPool{
			{Name: "apps", Members: []string{"app-php"}},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{BackendPool: "apps"},
		},
	}))

	_, err := prepareProxyRulesRawWithSitesAndVhosts(raw, SiteConfigFile{}, VhostConfigFile{
		Vhosts: []VhostConfig{
			{
				Name:            "app",
				Mode:            "php-fpm",
				Hostname:        "app.example.com",
				ListenPort:      9081,
				DocumentRoot:    "apps/app/public",
				RuntimeID:       "php82",
				GeneratedTarget: "app-php",
			},
		},
	})
	if err == nil {
		t.Fatal("expected generated Runtime App target backend-pool member to be rejected")
	}
	if !strings.Contains(err.Error(), "backend_pools[0].members[0] must reference a configured direct upstream name") {
		t.Fatalf("error=%q", err.Error())
	}
}

func TestSanitizeLegacyGeneratedProxyRouteTargets(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	cfg := normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
		BackendPools: []ProxyBackendPool{
			{Name: "mixed", Members: []string{"app", "app-php"}},
			{Name: "generated-only", Members: []string{"app-php"}},
		},
		Routes: []ProxyRoute{
			{
				Name:     "legacy-generated-route",
				Priority: 10,
				Match:    ProxyRouteMatch{Path: &ProxyRoutePathMatch{Type: "prefix", Value: "/legacy"}},
				Action:   ProxyRouteAction{Upstream: "app-php"},
			},
			{
				Name:     "legacy-generated-pool",
				Priority: 20,
				Match:    ProxyRouteMatch{Path: &ProxyRoutePathMatch{Type: "prefix", Value: "/legacy-pool"}},
				Action:   ProxyRouteAction{BackendPool: "generated-only"},
			},
			{
				Name:     "direct-route",
				Priority: 30,
				Match:    ProxyRouteMatch{Path: &ProxyRoutePathMatch{Type: "prefix", Value: "/direct"}},
				Action:   ProxyRouteAction{BackendPool: "mixed"},
			},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "app-php"},
		},
	})
	vhosts := VhostConfigFile{
		Vhosts: []VhostConfig{
			{
				Name:            "app",
				Mode:            "php-fpm",
				Hostname:        "app.example.com",
				ListenPort:      9081,
				DocumentRoot:    "apps/app/public",
				RuntimeID:       "php82",
				GeneratedTarget: "app-php",
			},
		},
	}

	sanitized, changed := sanitizeLegacyGeneratedProxyRouteTargets(cfg, SiteConfigFile{}, vhosts)
	if !changed {
		t.Fatal("expected legacy generated target references to be sanitized")
	}
	if sanitized.DefaultRoute != nil {
		t.Fatal("default route referencing generated target should be removed")
	}
	if len(sanitized.Routes) != 1 || sanitized.Routes[0].Name != "direct-route" {
		t.Fatalf("routes=%+v, want only direct-route", sanitized.Routes)
	}
	if len(sanitized.BackendPools) != 1 || sanitized.BackendPools[0].Name != "mixed" {
		t.Fatalf("backend pools=%+v, want only mixed", sanitized.BackendPools)
	}
	if got := sanitized.BackendPools[0].Members; len(got) != 1 || got[0] != "app" {
		t.Fatalf("mixed members=%v want [app]", got)
	}
	if _, err := prepareProxyRulesRawWithSitesAndVhosts(mustJSON(sanitized), SiteConfigFile{}, vhosts); err != nil {
		t.Fatalf("sanitized config should validate: %v", err)
	}
}

func TestSanitizeLegacyGeneratedProxyRouteTargetsKeepsExplicitDirectNameCollision(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	cfg := normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app-php", URL: "fcgi://127.0.0.1:9081", Weight: 1, Enabled: true},
		},
		BackendPools: []ProxyBackendPool{
			{Name: "apps", Members: []string{"app-php"}},
		},
		Routes: []ProxyRoute{
			{
				Name:     "explicit-direct-route",
				Priority: 10,
				Match:    ProxyRouteMatch{Path: &ProxyRoutePathMatch{Type: "prefix", Value: "/app"}},
				Action:   ProxyRouteAction{Upstream: "app-php"},
			},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{BackendPool: "apps"},
		},
	})
	vhosts := VhostConfigFile{
		Vhosts: []VhostConfig{
			{
				Name:            "app",
				Mode:            "php-fpm",
				Hostname:        "127.0.0.1",
				ListenPort:      9081,
				DocumentRoot:    "apps/app/public",
				RuntimeID:       "php82",
				GeneratedTarget: "app-php",
			},
		},
	}

	sanitized, changed := sanitizeLegacyGeneratedProxyRouteTargets(cfg, SiteConfigFile{}, vhosts)
	if changed {
		t.Fatalf("explicit direct upstream collision should not be sanitized: %+v", sanitized)
	}
	if sanitized.DefaultRoute == nil {
		t.Fatal("default route referencing explicit direct upstream pool was removed")
	}
	if len(sanitized.Routes) != 1 || sanitized.Routes[0].Name != "explicit-direct-route" {
		t.Fatalf("routes=%+v, want explicit direct route", sanitized.Routes)
	}
	if _, err := prepareProxyRulesRawWithSitesAndVhosts(mustJSON(sanitized), SiteConfigFile{}, vhosts); err != nil {
		t.Fatalf("explicit direct name collision should validate: %v", err)
	}
}

func TestPrepareProxyRulesRawWithSitesAndVhostsAllowsVhostWithoutConfiguredLinkedUpstream(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	raw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{}))

	prepared, err := prepareProxyRulesRawWithSitesAndVhosts(raw, SiteConfigFile{}, VhostConfigFile{
		Vhosts: []VhostConfig{
			{
				Name:               "app",
				Mode:               "php-fpm",
				Hostname:           "app.example.com",
				ListenPort:         9081,
				DocumentRoot:       "apps/app/public",
				RuntimeID:          "php82",
				GeneratedTarget:    "app-php",
				LinkedUpstreamName: "app",
			},
		},
	})
	if err != nil {
		t.Fatalf("prepareProxyRulesRawWithSitesAndVhosts: %v", err)
	}
	if _, ok := findProxyUpstreamByName(prepared.effectiveCfg.Upstreams, "app"); ok {
		t.Fatal("linked_upstream_name should not synthesize or require a configured upstream")
	}
	if upstream, ok := findProxyUpstreamByName(prepared.effectiveCfg.Upstreams, "app-php"); !ok {
		t.Fatal("generated vhost upstream not found")
	} else if upstream.URL != "fcgi://app.example.com:9081" {
		t.Fatalf("generated upstream url=%q want fcgi://app.example.com:9081", upstream.URL)
	}
	if _, ok := findProxyRouteByName(prepared.effectiveCfg.Routes, "vhost:app"); ok {
		t.Fatal("vhost runtime listener must not synthesize a Host-header route")
	}
}

func TestPrepareProxyRulesRawWithSitesAndVhostsKeepsConfiguredUpstreamDirect(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	raw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
	}))

	prepared, err := prepareProxyRulesRawWithSitesAndVhosts(raw, SiteConfigFile{}, VhostConfigFile{
		Vhosts: []VhostConfig{
			{
				Name:               "app",
				Mode:               "php-fpm",
				Hostname:           "app.example.com",
				ListenPort:         9081,
				DocumentRoot:       "apps/app/public",
				RuntimeID:          "php82",
				GeneratedTarget:    "app-php",
				LinkedUpstreamName: "app",
			},
		},
	})
	if err != nil {
		t.Fatalf("prepareProxyRulesRawWithSitesAndVhosts: %v", err)
	}
	upstreamCount := 0
	for _, upstream := range prepared.effectiveCfg.Upstreams {
		if upstream.Name == "app" {
			upstreamCount++
		}
	}
	if upstreamCount != 1 {
		t.Fatalf("configured upstream count=%d want=1", upstreamCount)
	}
	upstream, ok := findProxyUpstreamByName(prepared.effectiveCfg.Upstreams, "app")
	if !ok {
		t.Fatal("configured upstream missing")
	}
	if upstream.ProviderClass != proxyUpstreamProviderClassDirect {
		t.Fatalf("configured upstream provider_class=%q want=%q", upstream.ProviderClass, proxyUpstreamProviderClassDirect)
	}
	if upstream.ManagedByVhost != "" {
		t.Fatalf("configured upstream managed_by_vhost=%q want empty", upstream.ManagedByVhost)
	}
	if upstream.URL != "http://127.0.0.1:8080" {
		t.Fatalf("configured upstream url=%q want=%q", upstream.URL, "http://127.0.0.1:8080")
	}
}

func TestApplyAndRollbackVhostConfigRawMaterializesRuntimeFiles(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := os.WriteFile(vhostPath, []byte(defaultVhostConfigRaw), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8081", Weight: 1, Enabled: true},
			{Name: "primary", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
	}))
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	importVhostRuntimeDBForTest(t, defaultVhostConfigRaw, inventoryCfg)
	importProxyRuntimeDBForTest(t, proxyRaw)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	_, etag, _, _ := VhostConfigSnapshot()
	nextVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9081,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	if _, _, err := ApplyVhostConfigRaw(etag, nextVhosts); err != nil {
		t.Fatalf("ApplyVhostConfigRaw: %v", err)
	}

	snapshot := PHPRuntimeMaterializationSnapshot()
	if len(snapshot) != 1 {
		t.Fatalf("materialized runtime count=%d want=1", len(snapshot))
	}
	runtimeDir := filepath.Join(tmp, "runtime", "php82")
	configPath := filepath.Join(runtimeDir, "php-fpm.conf")
	poolPath := filepath.Join(runtimeDir, "pools", "app-php.conf")
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("stat php-fpm.conf: %v", err)
	}
	if _, err := os.Stat(poolPath); err != nil {
		t.Fatalf("stat pool file: %v", err)
	}
	configBody, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read php-fpm.conf: %v", err)
	}
	poolBody, err := os.ReadFile(poolPath)
	if err != nil {
		t.Fatalf("read pool file: %v", err)
	}
	expectedInclude := filepath.Join(runtimeDir, "pools", "*.conf")
	if !strings.Contains(string(configBody), "include = "+expectedInclude) {
		t.Fatalf("php-fpm.conf missing absolute include path: %s", string(configBody))
	}
	if socket := phpFPMSocketPath(runtimeDir, "app-php"); socket == "" {
		if !strings.Contains(string(poolBody), "\nlisten = app.example.com:9081\n") {
			t.Fatalf("pool file missing listen directive: %s", string(poolBody))
		}
	} else if !strings.Contains(string(poolBody), "\nlisten = "+socket+"\n") || !strings.Contains(string(poolBody), "\nlisten.mode = 0660\n") || strings.Contains(string(poolBody), "9081") {
		t.Fatalf("pool file does not listen on %s: %s", socket, string(poolBody))
	}
	expectedDocroot, err := filepath.Abs("apps/app/public")
	if err != nil {
		t.Fatalf("filepath.Abs(docroot): %v", err)
	}
	if !strings.Contains(string(poolBody), "chdir = "+expectedDocroot) {
		t.Fatalf("pool file missing absolute chdir: %s", string(poolBody))
	}
	if _, _, _, err := RollbackVhostConfig(); err != nil {
		t.Fatalf("RollbackVhostConfig: %v", err)
	}
	if _, err := os.Stat(runtimeDir); !os.IsNotExist(err) {
		t.Fatalf("runtime dir should be removed after rollback, err=%v", err)
	}
	if len(PHPRuntimeMaterializationSnapshot()) != 0 {
		t.Fatal("materialization snapshot should be empty after rollback")
	}
}

// In the single process model the daemon supervisor is reconciled while apply
// and rollback hold the lock of the Runtime Apps runtime. None of the paths
// below may wait for that lock again: apply, an apply that fails and is
// restored, and a rollback that fails and is restored.
func TestApplyAndRollbackVhostConfigRawReconcileDaemonSupervisorWithoutWaitingForItsOwnLock(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{{Name: "primary", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true}},
	}))
	for path, body := range map[string]string{
		inventoryPath: defaultPHPRuntimeInventoryRaw,
		vhostPath:     defaultVhostConfigRaw,
		proxyPath:     proxyRaw,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	importVhostRuntimeDBForTest(t, defaultVhostConfigRaw, inventoryCfg)
	importProxyRuntimeDBForTest(t, proxyRaw)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	if err := InitDaemonRuntimeSupervisor(); err != nil {
		t.Fatalf("InitDaemonRuntimeSupervisor: %v", err)
	}
	defer func() { _ = ShutdownDaemonRuntimeSupervisor() }()

	script := filepath.Join("data", "runtime-sites", "d1", "app", "bin", "server")
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	daemonVhosts := `{"vhosts":[{"name":"d1","mode":"daemon","enabled":true,"app_root":"data/runtime-sites/d1/app","command":"bin/server"}]}`
	brokenVhosts := `{"vhosts":[{"name":"d1","mode":"daemon","enabled":true,"app_root":"data/runtime-sites/d1/app","command":"bin/missing"}]}`
	within := func(what string, fn func() error) error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not return within 10s: it waits for the lock it holds", what)
			return nil
		}
	}
	applyRaw := func(what string, raw string) error {
		t.Helper()
		_, etag, _, _ := VhostConfigSnapshot()
		return within(what, func() error {
			_, _, err := ApplyVhostConfigRaw(etag, raw)
			return err
		})
	}
	daemonRunning := func() bool {
		for _, status := range DaemonRuntimeProcessSnapshot() {
			if status.AppID == "d1" && status.Running {
				return true
			}
		}
		return false
	}

	if err := applyRaw("apply", daemonVhosts); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !daemonRunning() {
		t.Fatalf("the daemon app should run after apply: %+v", DaemonRuntimeProcessSnapshot())
	}

	// A configuration whose daemon cannot start is refused, and the previous one is restored and reconciled.
	if err := applyRaw("failed apply", brokenVhosts); err == nil {
		t.Fatal("an apply whose daemon app cannot start should fail")
	}
	if raw, _, _, _ := VhostConfigSnapshot(); !strings.Contains(raw, "bin/server") {
		t.Fatalf("the previous configuration was not restored: %s", raw)
	}
	if !daemonRunning() {
		t.Fatalf("the daemon app of the restored configuration should run: %+v", DaemonRuntimeProcessSnapshot())
	}

	// Rollback to an empty configuration, then to one whose command no longer exists.
	if err := applyRaw("apply of an empty configuration", defaultVhostConfigRaw); err != nil {
		t.Fatalf("apply of an empty configuration: %v", err)
	}
	if daemonRunning() {
		t.Fatal("the daemon app should stop when it is removed")
	}
	if err := within("rollback", func() error {
		_, _, _, err := RollbackVhostConfig()
		return err
	}); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if !daemonRunning() {
		t.Fatalf("the daemon app should run again after rollback: %+v", DaemonRuntimeProcessSnapshot())
	}
	if err := applyRaw("apply of an empty configuration", defaultVhostConfigRaw); err != nil {
		t.Fatalf("apply of an empty configuration: %v", err)
	}
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	if err := within("failed rollback", func() error {
		_, _, _, err := RollbackVhostConfig()
		return err
	}); err == nil {
		t.Fatal("a rollback to a configuration whose daemon app cannot start should fail")
	}
	if raw, _, _, _ := VhostConfigSnapshot(); strings.Contains(raw, "d1") {
		t.Fatalf("the configuration before the rollback was not restored: %s", raw)
	}
	if specs := daemonRuntimeAppSpecsSnapshot(); len(specs) != 0 {
		t.Fatalf("the restored configuration has no daemon app, but %+v were reconciled last", specs)
	}
}

func TestRefreshPHPRuntimeMaterializationDoesNotCreateDefaultRuntimeDirForEmptyVhosts(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	t.Chdir(t.TempDir())

	if err := refreshPHPRuntimeMaterializationWithConfig(PHPRuntimeInventoryFile{}, VhostConfigFile{}); err != nil {
		t.Fatalf("refreshPHPRuntimeMaterializationWithConfig: %v", err)
	}
	if _, err := os.Stat(filepath.Join("data", "php-fpm", "runtime")); !os.IsNotExist(err) {
		t.Fatalf("empty vhost materialization should not create default runtime dir, stat err=%v", err)
	}
	if snapshot := PHPRuntimeMaterializationSnapshot(); len(snapshot) != 0 {
		t.Fatalf("materialized runtime count=%d want 0", len(snapshot))
	}
}

func TestRefreshPHPRuntimeMaterializationWritesPHPPoolSettings(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	t.Chdir(tmp)
	inventory := PHPRuntimeInventoryFile{
		Runtimes: []PHPRuntimeRecord{
			{
				RuntimeID:  "php82",
				BinaryPath: "data/php-fpm/binaries/php82/php-fpm",
				Available:  true,
			},
		},
	}
	cfg := VhostConfigFile{Vhosts: []VhostConfig{{
		Name:            "app",
		Mode:            "php-fpm",
		Hostname:        "127.0.0.1",
		ListenPort:      9081,
		DocumentRoot:    "apps/app/public",
		RuntimeID:       "php82",
		GeneratedTarget: "app-php",
		PHPPoolSettings: "pm.max_children = 8\nrequest_slowlog_timeout = 2s",
	}}}
	if err := os.MkdirAll("apps/app/public", 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := refreshPHPRuntimeMaterializationWithConfig(inventory, cfg); err != nil {
		t.Fatalf("refreshPHPRuntimeMaterializationWithConfig: %v", err)
	}
	runtimeDir := filepath.Join("data", "php-fpm", "runtime", "php82")
	poolPath := filepath.Join(runtimeDir, "pools", "app-php.conf")
	body, err := os.ReadFile(poolPath)
	if err != nil {
		t.Fatalf("read pool file: %v", err)
	}
	slowLogPath := filepath.Join(runtimeDir, "slowlogs", "app-php.slow.log")
	absSlowLogPath, err := filepath.Abs(slowLogPath)
	if err != nil {
		t.Fatalf("filepath.Abs(slowlog): %v", err)
	}
	text := string(body)
	for _, want := range []string{
		"slowlog = " + absSlowLogPath,
		"pm.max_children = 8",
		"request_slowlog_timeout = 2s",
		"request_slowlog_trace_depth = 30",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("pool config missing %q: %s", want, text)
		}
	}
	if strings.Contains(text, "pm.max_children = 4") {
		t.Fatalf("pool config contains overridden default pm.max_children: %s", text)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "slowlogs")); err != nil {
		t.Fatalf("stat slowlogs dir: %v", err)
	}
	snapshot := PHPRuntimeMaterializationSnapshot()
	if len(snapshot) != 1 {
		t.Fatalf("materialized runtime count=%d want=1", len(snapshot))
	}
	if len(snapshot[0].SlowLogFiles) != 1 || snapshot[0].SlowLogFiles[0] != slowLogPath {
		t.Fatalf("slowlog files=%+v want %q", snapshot[0].SlowLogFiles, slowLogPath)
	}
}

func TestApplyVhostConfigRawRefreshesProxyGeneratedTargets(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	initialInventory := defaultPHPRuntimeInventoryRaw
	initialVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9081,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "app"},
		},
	}))
	if err := os.WriteFile(inventoryPath, []byte(initialInventory), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := os.WriteFile(vhostPath, []byte(initialVhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, initialInventory, inventoryPath)
	importVhostRuntimeDBForTest(t, initialVhosts, inventoryCfg)
	importProxyRuntimeDBForTest(t, proxyRaw)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	cfg := currentProxyConfig()
	upstream, ok := findProxyUpstreamByName(cfg.Upstreams, "app-php")
	if !ok {
		t.Fatal("generated vhost upstream missing from current proxy config")
	}
	if upstream.URL != "fcgi://app.example.com:9081" {
		t.Fatalf("upstream url=%q want=%q", upstream.URL, "fcgi://app.example.com:9081")
	}

	_, etag, _, _ := VhostConfigSnapshot()
	updatedVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9082,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	if _, _, err := ApplyVhostConfigRaw(etag, updatedVhosts); err != nil {
		t.Fatalf("ApplyVhostConfigRaw: %v", err)
	}

	cfg = currentProxyConfig()
	upstream, ok = findProxyUpstreamByName(cfg.Upstreams, "app-php")
	if !ok {
		t.Fatal("generated vhost upstream missing from current proxy config after refresh")
	}
	if upstream.URL != "fcgi://app.example.com:9082" {
		t.Fatalf("refreshed upstream url=%q want=%q", upstream.URL, "fcgi://app.example.com:9082")
	}
}

func TestApplyVhostConfigRawIgnoresLinkedUpstreamRenameForRouting(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	initialInventory := defaultPHPRuntimeInventoryRaw
	initialVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9081,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "app"},
		},
	}))
	if err := os.WriteFile(inventoryPath, []byte(initialInventory), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := os.WriteFile(vhostPath, []byte(initialVhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, initialInventory, inventoryPath)
	importVhostRuntimeDBForTest(t, initialVhosts, inventoryCfg)
	importProxyRuntimeDBForTest(t, proxyRaw)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	_, etag, _, _ := VhostConfigSnapshot()
	updatedVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9081,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app-next"
    }
  ]
}`
	if _, _, err := ApplyVhostConfigRaw(etag, updatedVhosts); err != nil {
		t.Fatalf("ApplyVhostConfigRaw: %v", err)
	}
	cfg := currentProxyConfig()
	upstream, ok := findProxyUpstreamByName(cfg.Upstreams, "app")
	if !ok {
		t.Fatal("configured upstream app missing")
	}
	if upstream.URL != "http://127.0.0.1:8080" || upstream.ProviderClass != proxyUpstreamProviderClassDirect {
		t.Fatalf("configured upstream app changed unexpectedly: %#v", upstream)
	}
	if _, ok := findProxyRouteByName(cfg.Routes, "vhost:app"); ok {
		t.Fatal("vhost runtime listener must not synthesize a Host-header route")
	}
}

func TestApplyVhostConfigRawKeepsAlternateConfiguredUpstreamDirect(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	initialInventory := defaultPHPRuntimeInventoryRaw
	initialVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9081,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
			{Name: "app-next", URL: "http://127.0.0.1:8081", Weight: 1, Enabled: true},
			{Name: "primary", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "primary"},
		},
	}))
	if err := os.WriteFile(inventoryPath, []byte(initialInventory), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := os.WriteFile(vhostPath, []byte(initialVhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, initialInventory, inventoryPath)
	importVhostRuntimeDBForTest(t, initialVhosts, inventoryCfg)
	importProxyRuntimeDBForTest(t, proxyRaw)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	_, etag, _, _ := VhostConfigSnapshot()
	updatedVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9081,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app-next"
    }
  ]
}`
	if _, _, err := ApplyVhostConfigRaw(etag, updatedVhosts); err != nil {
		t.Fatalf("ApplyVhostConfigRaw: %v", err)
	}

	cfg := currentProxyConfig()
	prev, ok := findProxyUpstreamByName(cfg.Upstreams, "app")
	if !ok {
		t.Fatal("previous configured upstream missing after relink")
	}
	if prev.ProviderClass != proxyUpstreamProviderClassDirect {
		t.Fatalf("previous upstream provider_class=%q want=%q", prev.ProviderClass, proxyUpstreamProviderClassDirect)
	}
	if prev.URL != "http://127.0.0.1:8080" {
		t.Fatalf("previous upstream url=%q want=%q", prev.URL, "http://127.0.0.1:8080")
	}
	next, ok := findProxyUpstreamByName(cfg.Upstreams, "app-next")
	if !ok {
		t.Fatal("alternate configured upstream missing")
	}
	if next.ProviderClass != proxyUpstreamProviderClassDirect {
		t.Fatalf("provider_class=%q want=%q", next.ProviderClass, proxyUpstreamProviderClassDirect)
	}
	if next.ManagedByVhost != "" {
		t.Fatalf("managed_by_vhost=%q want empty", next.ManagedByVhost)
	}
}

func TestApplyVhostConfigRawRestoresConfiguredUpstreamWhenDeletingVhost(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	initialInventory := defaultPHPRuntimeInventoryRaw
	initialVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9081,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "app"},
		},
	}))
	if err := os.WriteFile(inventoryPath, []byte(initialInventory), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := os.WriteFile(vhostPath, []byte(initialVhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, initialInventory, inventoryPath)
	importVhostRuntimeDBForTest(t, initialVhosts, inventoryCfg)
	importProxyRuntimeDBForTest(t, proxyRaw)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	_, etag, _, _ := VhostConfigSnapshot()
	if _, _, err := ApplyVhostConfigRaw(etag, `{"vhosts":[]}`); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cfg := currentProxyConfig()
	upstream, ok := findProxyUpstreamByName(cfg.Upstreams, "app")
	if !ok {
		t.Fatal("configured upstream missing after deleting vhost")
	}
	if upstream.ProviderClass != proxyUpstreamProviderClassDirect {
		t.Fatalf("provider_class=%q want=%q", upstream.ProviderClass, proxyUpstreamProviderClassDirect)
	}
	if upstream.URL != "http://127.0.0.1:8080" {
		t.Fatalf("url=%q want=%q", upstream.URL, "http://127.0.0.1:8080")
	}
}

func TestValidateProxyRulesRawAllowsDeletingDirectUpstreamReferencedOnlyByLegacyLinkedName(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	initialInventory := defaultPHPRuntimeInventoryRaw
	initialVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "app.example.com",
      "listen_port": 9081,
      "document_root": "apps/app/public",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "app"},
		},
	}))
	if err := os.WriteFile(inventoryPath, []byte(initialInventory), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := os.WriteFile(vhostPath, []byte(initialVhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	nextRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "primary", URL: "http://127.0.0.1:8081", Weight: 1, Enabled: true},
		},
		DefaultRoute: &ProxyDefaultRoute{
			Action: ProxyRouteAction{Upstream: "primary"},
		},
	}))
	if _, err := ValidateProxyRulesRaw(nextRaw); err != nil {
		t.Fatalf("ValidateProxyRulesRaw: %v", err)
	}
}

func resetPHPProxyFoundationForTest(t *testing.T) func() {
	t.Helper()

	restore := resetPHPFoundationRuntimesForTest(t)

	proxyRuntimeMu.Lock()
	prevProxy := proxyRt
	proxyRt = nil
	proxyRuntimeMu.Unlock()

	siteRuntimeMu.Lock()
	prevSite := siteRt
	siteRt = nil
	siteRuntimeMu.Unlock()

	return func() {
		proxyRuntimeMu.Lock()
		proxyRt = prevProxy
		proxyRuntimeMu.Unlock()

		siteRuntimeMu.Lock()
		siteRt = prevSite
		siteRuntimeMu.Unlock()

		restore()
	}
}

func findProxyUpstreamByName(in []ProxyUpstream, name string) (ProxyUpstream, bool) {
	for _, upstream := range in {
		if upstream.Name == name {
			return upstream, true
		}
	}
	return ProxyUpstream{}, false
}

func findProxyRouteByName(in []ProxyRoute, name string) (ProxyRoute, bool) {
	for _, route := range in {
		if route.Name == name {
			return route, true
		}
	}
	return ProxyRoute{}, false
}

func TestPHPRuntimeDirectoryUsesOneRuntimeID(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())
	for _, id := range []string{".", "..", "php/82", `php\82`} {
		inventory := PHPRuntimeInventoryFile{Runtimes: []PHPRuntimeRecord{{RuntimeID: id, BinaryPath: "php-fpm", Available: true}}}
		cfg := VhostConfigFile{Vhosts: []VhostConfig{{
			Name: "app", Mode: "php-fpm", Hostname: "127.0.0.1", ListenPort: 9081,
			DocumentRoot: "apps/app/public", RuntimeID: id, GeneratedTarget: "app-php",
		}}}
		if err := validatePHPRuntimeInventoryFile(inventory); err == nil {
			t.Errorf("accepted runtime_id %q", id)
		}
		if err := validateVhostConfigFileWithInventories(cfg, inventory, PSGIRuntimeInventoryFile{}); err == nil {
			t.Errorf("accepted app runtime_id %q", id)
		}
		if _, _, err := buildPHPRuntimeMaterializations(inventory, cfg); err == nil {
			t.Errorf("built directory for runtime_id %q", id)
		}
	}
}

func TestPSGIRuntimeDirectoryUsesOneAppName(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())
	inventory := PSGIRuntimeInventoryFile{Runtimes: []PSGIRuntimeRecord{{RuntimeID: "perl538", Available: true}}}
	for _, name := range []string{".", " .. ", "app/site", `app\site`} {
		cfg := normalizeVhostConfigFile(VhostConfigFile{Vhosts: []VhostConfig{{
			Name: name, Mode: "psgi", Hostname: "127.0.0.1", ListenPort: 9501,
			DocumentRoot: "apps/app/public", AppRoot: "apps/app", PSGIFile: "app.psgi",
			RuntimeID: "perl538", GeneratedTarget: "app-psgi",
		}}})
		if err := validateVhostConfigFileWithInventories(cfg, PHPRuntimeInventoryFile{}, inventory); err == nil {
			t.Errorf("accepted PSGI name %q", name)
		}
		if _, _, err := buildPSGIRuntimeMaterializations(inventory, cfg); err == nil {
			t.Errorf("built directory for PSGI name %q", name)
		}
	}
}

func TestRuntimeMaterializationRequiresDirectChildDirectories(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())
	root := filepath.Join("data", "php-fpm", "runtime")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(root, "php82")); err != nil {
		t.Fatal(err)
	}
	inventory := PHPRuntimeInventoryFile{Runtimes: []PHPRuntimeRecord{{RuntimeID: "php82", BinaryPath: "php-fpm", Available: true}}}
	cfg := VhostConfigFile{Vhosts: []VhostConfig{{Name: "app", Mode: "php-fpm", RuntimeID: "php82", GeneratedTarget: "app-php"}}}
	if err := refreshPHPRuntimeMaterializationWithConfig(inventory, cfg); err == nil {
		t.Error("expected runtime directory error")
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected runtime files: %v err=%v", entries, err)
	}
}

// The runtime directory belongs to the user the runtime runs as. That user can
// plant links in it, and the Gateway (root) must not write through them.
func TestRuntimeMaterializationReplacesLinkedFilesInsteadOfWritingThroughThem(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())
	outside := t.TempDir()
	newVictim := func(name string) string {
		path := filepath.Join(outside, name)
		if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	readVictim := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	phpDir := filepath.Join("data", "php-fpm", "runtime", "php82")
	if err := os.MkdirAll(filepath.Join(phpDir, "pools"), 0o755); err != nil {
		t.Fatal(err)
	}
	phpConfigVictim, poolVictim := newVictim("php-fpm.conf"), newVictim("app-php.conf")
	phpConfig := filepath.Join(phpDir, "php-fpm.conf")
	poolFile := filepath.Join(phpDir, "pools", "app-php.conf")
	for link, target := range map[string]string{phpConfig: phpConfigVictim, poolFile: poolVictim} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	php := phpRuntimeMaterialization{
		RuntimeID:  "php82",
		RuntimeDir: phpDir,
		ConfigFile: phpConfig,
		PoolFiles:  []string{poolFile},
		ConfigBody: "[global]\n",
		Pools:      map[string]string{poolFile: "[app-php]\n"},
	}
	if err := writePHPRuntimeMaterialization(php); err != nil {
		t.Fatalf("writePHPRuntimeMaterialization: %v", err)
	}
	for path, want := range map[string]string{phpConfig: "[global]\n", poolFile: "[app-php]\n"} {
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s should be replaced by a regular file: info=%v err=%v", path, info, err)
		}
		if got := readVictim(path); got != want {
			t.Fatalf("%s=%q want %q", path, got, want)
		}
	}
	for _, victim := range []string{phpConfigVictim, poolVictim} {
		if got := readVictim(victim); got != "keep" {
			t.Fatalf("%s was written through a link: %q", victim, got)
		}
	}

	psgiDir := filepath.Join("data", "psgi", "runtime", "app")
	if err := os.MkdirAll(psgiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestVictim := newVictim("process.json")
	manifest := filepath.Join(psgiDir, "process.json")
	if err := os.Symlink(manifestVictim, manifest); err != nil {
		t.Fatal(err)
	}
	if err := writePSGIRuntimeMaterialization(PSGIRuntimeMaterializedStatus{ProcessID: "app", RuntimeDir: psgiDir, ManifestFile: manifest}); err != nil {
		t.Fatalf("writePSGIRuntimeMaterialization: %v", err)
	}
	if info, err := os.Lstat(manifest); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("manifest should be replaced by a regular file: info=%v err=%v", info, err)
	}
	if got := readVictim(manifestVictim); got != "keep" {
		t.Fatalf("manifest victim was written through a link: %q", got)
	}
}

// A user of a runtime can block the files of that runtime, here with a
// directory in the place of the configuration. The Gateway starts, and the other
// runtimes run.
func TestStartupGoesOnWhenRuntimeFilesCannotBeWritten(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())
	docroot := filepath.Join("apps", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatal(err)
	}
	inventory := PHPRuntimeInventoryFile{Runtimes: []PHPRuntimeRecord{{RuntimeID: "php82"}, {RuntimeID: "php83"}}}
	vhosts := VhostConfigFile{Vhosts: []VhostConfig{
		{Name: "blocked", Mode: "php-fpm", Hostname: "127.0.0.1", ListenPort: 9301, DocumentRoot: docroot, RuntimeID: "php82", GeneratedTarget: "blocked"},
		{Name: "good", Mode: "php-fpm", Hostname: "127.0.0.1", ListenPort: 9302, DocumentRoot: docroot, RuntimeID: "php83", GeneratedTarget: "good"},
	}}
	_, rootDir, err := buildPHPRuntimeMaterializations(inventory, vhosts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootDir, "php82", "php-fpm.conf", "x"), 0o755); err != nil {
		t.Fatal(err)
	}

	err = refreshPHPRuntimeMaterializationWithConfig(inventory, vhosts)
	if !IsRuntimeStartFailure(err) || !strings.Contains(err.Error(), "php82") || strings.Contains(err.Error(), "php83") {
		t.Fatalf("err=%v want a start failure of php82 alone", err)
	}
	if WarnRuntimeStartFailure("test", err) != nil {
		t.Fatal("the startup would end")
	}
	if _, err := os.Stat(filepath.Join(rootDir, "php83", "pools", "good.conf")); err != nil {
		t.Fatalf("the other runtime has no files: %v", err)
	}
	sup := &phpRuntimeSupervisor{
		processes: map[string]*phpRuntimeManagedProcess{}, statuses: map[string]PHPRuntimeProcessStatus{},
		restarts: map[string]phpRuntimeRestartState{}, manuallyStopped: map[string]bool{},
	}
	_ = sup.reconcile(PHPRuntimeMaterializationSnapshot())
	if status := sup.statuses["php82"]; status.LastAction != "materialize_failed" || status.LastError == "" || status.Running {
		t.Fatalf("status of the blocked runtime: %+v", status)
	}
	if status := sup.statuses["php83"]; status.LastAction == "materialize_failed" {
		t.Fatalf("status of the other runtime: %+v", status)
	}

	// The next refresh works again once the obstacle is gone.
	if err := os.RemoveAll(filepath.Join(rootDir, "php82")); err != nil {
		t.Fatal(err)
	}
	if err := refreshPHPRuntimeMaterializationWithConfig(inventory, vhosts); err != nil {
		t.Fatalf("after the obstacle was removed: %v", err)
	}
	info, err := os.Stat(filepath.Join(rootDir, "php82", phpFPMSocketDirName))
	if err != nil || info.Mode().Perm() != 0o750 {
		t.Fatalf("socket directory: %v err=%v want mode 0750", info.Mode(), err)
	}
}

// The supervisor of a version before 1.8.0 runs the pool on TCP while a worker
// of this version is activated. Only then does the worker use TCP: otherwise any
// user of the host could answer in place of a PHP-FPM that is down.
func TestDialFastCGIUsesTCPOnlyForAPoolThatListensThere(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	vhost := VhostConfig{Name: "app", Mode: "php-fpm", Hostname: "127.0.0.1", ListenPort: port, RuntimeID: "php82", GeneratedTarget: "app"}
	target := &url.URL{Scheme: "fcgi", Host: ln.Addr().String()}
	pool, ok := managedPHPFPMPool(vhost, target)
	if !ok {
		t.Skip("the path of the temporary directory is too long for a socket")
	}
	write := func(body string) {
		if err := os.MkdirAll(filepath.Dir(pool.file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pool.file, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(buildPHPRuntimePoolConfig(vhost, pool.runtimeDir, "app", "", phpFPMPoolSettings{}))
	if conn, err := dialFastCGI(t.Context(), target, vhost); err == nil {
		t.Fatalf("connected to %s for a pool that listens on a socket", conn.RemoteAddr())
	}
	write("[app]\nlisten = " + ln.Addr().String() + "\npm = ondemand\n")
	conn, err := dialFastCGI(t.Context(), target, vhost)
	if err != nil {
		t.Fatalf("pool of an earlier version: %v", err)
	}
	_ = conn.Close()

	// An SMB share, for example.
	defer func(old func(string) bool) { phpFPMSocketsUnsupported = old }(phpFPMSocketsUnsupported)
	if err := os.MkdirAll("data/php-fpm", 0o755); err != nil {
		t.Fatal(err)
	}
	if phpFPMSocketsUnsupported("data/php-fpm") {
		t.Fatal("the temporary directory has no Unix sockets")
	}
	if left, _ := filepath.Glob("data/php-fpm/.socket-check*"); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	phpFPMSocketsUnsupported = func(string) bool { return true }
	body := buildPHPRuntimePoolConfig(vhost, pool.runtimeDir, "app", "", phpFPMPoolSettings{})
	if strings.Contains(body, "listen.mode") || !strings.Contains(body, "listen.allowed_clients = 127.0.0.1\n") {
		t.Fatalf("pool without Unix sockets: %s", body)
	}
	write(body)
	if conn, err = dialFastCGI(t.Context(), target, vhost); err != nil {
		t.Fatalf("pool without Unix sockets: %v", err)
	}
	_ = conn.Close()

	// A target that is not the address of the app is another FastCGI server.
	vhost.ListenPort++
	if conn, err := dialFastCGI(t.Context(), target, vhost); err != nil {
		t.Fatalf("other FastCGI server: %v", err)
	} else {
		_ = conn.Close()
	}
}
