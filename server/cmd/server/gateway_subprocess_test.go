package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const runMainArgsEnv = "TUKUYOMI_TEST_RUN_MAIN_ARGS"

// TestRunMainInSubprocess is the program that the other tests start.
func TestRunMainInSubprocess(t *testing.T) {
	args, ok := os.LookupEnv(runMainArgsEnv)
	if !ok {
		t.Skip("started by other tests")
	}
	runMain(append([]string{"tukuyomi"}, strings.Fields(args)...))
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitForGateway(t *testing.T, client *http.Client, url string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if res, err := client.Get(url); err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the Gateway did not answer %s", url)
}

func secretGatewayEnv(work, password string) []string {
	return []string{
		"WAF_CONFIG_FILE=conf/config.json",
		"WAF_DB_IMPORT_SEED_BUNDLE_FILE=" + filepath.Join(work, "seeds/conf/config-bundle.json"),
		"WAF_DB_IMPORT_SEED_CONF_DIR=" + filepath.Join(work, "seeds/conf"),
		"WAF_RULE_ASSET_FS_ROOT=waf",
		"TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME=admin",
		"TUKUYOMI_ADMIN_BOOTSTRAP_EMAIL=admin@example.invalid",
		"TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD=" + password,
	}
}

// writeSecretGateway prepares the directory of a Gateway in work.
func writeSecretGateway(t *testing.T, work string, port int, upstream string) {
	t.Helper()
	write := func(path string, body []byte, mode os.FileMode) {
		t.Helper()
		full := filepath.Join(work, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, body, mode); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	type object = map[string]any

	write("conf/config.json", encode(object{
		"server":   object{"listen_addr": fmt.Sprintf("127.0.0.1:%d", port)},
		"storage":  object{"db_driver": "sqlite", "db_path": "db/tukuyomi.db", "hot_log_retention_days": 30, "db_sync_interval_sec": 0},
		"runtime":  object{"process_model": "single"},
		"admin":    object{"session_secret": "test-session-secret-0123456789-abcdef"},
		"crs":      object{"enable": false},
		"fp_tuner": object{"endpoint": "http://127.0.0.1:1/t?key=S3CRET-TUNER"},
		"persistent_storage": object{
			"s3":         object{"endpoint": "http://127.0.0.1:1/s?key=S3CRET-OBJECTS"},
			"azure_blob": object{"endpoint": "http://127.0.0.1:1/a?key=S3CRET-BLOBS"},
		},
		"observability": object{"tracing": object{"otlp_endpoint": "http://127.0.0.1:1/o?key=S3CRET-TRACES"}},
	}), 0o600)
	write("waf/tukuyomi.conf", read("seeds/waf/rules/tukuyomi.conf"), 0o644)
	// Stand-ins: the files of the PSGI runtime have to exist and to be executable.
	write("data/psgi/binaries/perl538/perl", []byte("#!/bin/sh\nexit 0\n"), 0o755)
	write("data/psgi/binaries/perl538/starman", []byte("#!/bin/sh\nexec sleep 60\n"), 0o755)
	write("data/psgi/binaries/perl538/modules.json", []byte(`["Starman"]`), 0o644)
	write("apps/psgi/public/index.html", []byte("ok"), 0o644)
	write("apps/psgi/app.psgi", []byte("sub { [200, [], ['ok']] };\n"), 0o644)
	write("apps/daemon/run.sh", []byte("#!/bin/sh\nexec sleep 60\n"), 0o755)

	var bundle struct {
		SchemaVersion int                        `json:"schema_version"`
		Domains       map[string]json.RawMessage `json:"domains"`
	}
	if err := json.Unmarshal(read("seeds/conf/config-bundle.json"), &bundle); err != nil {
		t.Fatal(err)
	}
	change := func(domain string, edit func(object)) {
		t.Helper()
		var value object
		if err := json.Unmarshal(bundle.Domains[domain], &value); err != nil {
			t.Fatalf("%s: %v", domain, err)
		}
		edit(value)
		bundle.Domains[domain] = encode(value)
	}
	bundle.Domains["admin_users"] = []byte(`{"users":[]}`)
	change("proxy", func(proxy object) {
		proxy["dial_timeout"] = 5
		proxy["upstreams"] = []object{{"name": "primary", "enabled": true, "weight": 1, "url": "http://svc:S3CRET-UPSTREAM-PASS@" + upstream + "?token=S3CRET-UPSTREAM-QUERY"},
			{"name": "down", "enabled": true, "weight": 1, "url": "http://127.0.0.1:1/?token=S3CRET-DOWN"}}
		proxy["health_check_headers"] = object{"Authorization": "Bearer S3CRET-HEALTH-HEADER", "X-From-Proxy": "S3CRET-PLAIN-HEADER"}
		proxy["health_check_path"] = "/health"
		proxy["access_log_mode"] = "full"
		proxy["default_route"] = object{"name": "default", "action": object{"upstream": "primary", "query_rewrite": object{"set": object{"api_key": "S3CRET-REWRITE"}}}}
		proxy["error_redirect_url"] = "http://127.0.0.1:1/e?key=S3CRET-REDIRECT"
	})
	bundle.Domains["sites"] = encode(object{"sites": []object{{
		"name": "shop", "hosts": []string{"shop.example.com"}, "default_upstream": "http://svc:S3CRET-SITE@127.0.0.1:1",
	}}})
	change("ip_reputation", func(reputation object) {
		scope := reputation["default"].(object)
		scope["enabled"] = true
		scope["feed_urls"] = []string{"http://127.0.0.1:1/feed?key=S3CRET-FEED-KEY"}
		reputation["hosts"] = object{"feed.example.com": object{"enabled": true, "feed_urls": []string{"http://127.0.0.1:1/feed?key=S3CRET-HOST-FEED", "http://127.0.0.1:1/S3CRET-FEED-PATH/recent.csv"}}}
	})
	bundle.Domains["scheduled_tasks"] = encode(object{"tasks": []object{{
		"name": "backup", "enabled": false, "schedule": "0 0 * * *",
		"command": "backup --password=S3CRET-TASK-COMMAND", "env": object{"PGPASSWORD": "S3CRET-TASK-ENV"},
	}}})
	bundle.Domains["psgi_runtime_inventory"] = []byte(`{}`)
	bundle.Domains["runtime_apps"] = encode(object{"vhosts": []object{
		{
			"name": "mt", "mode": "psgi", "hostname": "127.0.0.1", "listen_port": freeLoopbackPort(t),
			"document_root": "apps/psgi/public", "app_root": "apps/psgi", "psgi_file": "app.psgi",
			"runtime_id": "perl538", "env": object{"DB_PASSWORD": "S3CRET-PSGI-ENV"},
		},
		{
			"name": "worker", "mode": "daemon", "enabled": true, "app_root": "apps/daemon", "command": "run.sh",
			"args": []string{"--api-key=S3CRET-DAEMON-ARG"}, "env": object{"API_TOKEN": "S3CRET-DAEMON-ENV"},
		},
	}})
	write("seeds/conf/config-bundle.json", encode(bundle), 0o600)
}
