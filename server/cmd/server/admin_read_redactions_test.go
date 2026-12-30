package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"tukuyomi/internal/adminhttp"
	"tukuyomi/internal/config"
	"tukuyomi/internal/edgeconfigsnapshot"
)

func TestGatewayReadRedactionsListEveryReadRoute(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()
	engine, err := buildAdminEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	// These answer without a sign-in.
	public := map[string]bool{"GET /auth/session": true}
	routes := map[string]bool{}
	for _, route := range engine.Routes() {
		path, ok := strings.CutPrefix(route.Path, config.APIBasePath)
		if !ok {
			continue
		}
		key := route.Method + " " + path
		routes[key] = true
		if _, listed := adminhttp.GatewayReadRedactions[key]; route.Method == http.MethodGet && !listed && !public[key] {
			t.Errorf("%s is not listed: check its response for secrets", key)
		}
	}
	for key := range adminhttp.GatewayReadRedactions {
		if !routes[key] {
			t.Errorf("%s is listed but does not exist", key)
		}
	}
}

var secretMarker = regexp.MustCompile(`S3CRET-[A-Z-]+[A-Z]`)

// TestReadOnlyTokenSeesNoSecret starts a Gateway whose configuration holds a
// marker in every kind of secret, and reads every route as a user who may
// write and with a token that may not.
func TestReadOnlyTokenSeesNoSecret(t *testing.T) {
	const password = "test-owner-password-7731"
	work := t.TempDir()
	port := freeLoopbackPort(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	writeSecretGateway(t, work, port, strings.TrimPrefix(upstream.URL, "http://"))

	env := append(os.Environ(), secretGatewayEnv(work, password)...)
	command := func(args string) *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRunMainInSubprocess$")
		cmd.Dir = work
		cmd.Env = append(env[:len(env):len(env)], runMainArgsEnv+"="+args)
		return cmd
	}
	for _, args := range []string{"db-migrate", "db-import-waf-rule-assets", "db-import"} {
		if out, err := command(args).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
	}
	gateway := command("")
	var log bytes.Buffer
	gateway.Stdout, gateway.Stderr = &log, &log
	if err := gateway.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = gateway.Process.Signal(syscall.SIGTERM)
		_ = gateway.Wait()
	}
	defer stop()

	root := fmt.Sprintf("http://127.0.0.1:%d", port)
	base := root + "/tukuyomi-api"
	jar, _ := cookiejar.New(nil)
	owner := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	reader := &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	waitForGateway(t, reader, root+"/healthz")

	call := func(client *http.Client, header http.Header, method, path string, body any) (int, string) {
		t.Helper()
		var payload io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			payload = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, base+path, payload)
		if err != nil {
			t.Fatal(err)
		}
		for name, values := range header {
			req.Header[name] = values
		}
		req.Header.Set("Content-Type", "application/json")
		if client == owner {
			for _, cookie := range jar.Cookies(req.URL) {
				if cookie.Name == "tukuyomi_admin_csrf" {
					req.Header.Set("X-CSRF-Token", cookie.Value)
				}
			}
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("%s %s: read the body: %v", method, path, err)
		}
		return res.StatusCode, string(raw)
	}
	mustJSON := func(status int, body string, want int, out any) {
		t.Helper()
		if status != want {
			t.Fatalf("status=%d want %d body=%s", status, want, body)
		}
		if err := json.Unmarshal([]byte(body), out); err != nil {
			t.Fatal(err)
		}
	}

	if status, body := call(owner, nil, http.MethodPost, "/auth/login", map[string]any{"username": "admin", "password": password}); status != http.StatusOK {
		stop()
		t.Fatalf("login: %d %s\n%s", status, body, log.String())
	}
	var token struct {
		Token string `json:"token"`
	}
	status, body := call(owner, nil, http.MethodPost, "/auth/api-tokens", map[string]any{"label": "reader", "scopes": []string{"admin:read"}, "current_password": password})
	mustJSON(status, body, http.StatusCreated, &token)
	readOnly := http.Header{"Authorization": {"Bearer " + token.Token}}

	// A save gives the audit and the rollback preview an entry, and a request
	// gives the log a line.
	for _, save := range []struct{ path, old, new string }{
		{"/proxy-rules", `"dial_timeout": 5`, `"dial_timeout": 6`},
		{"/proxy-rules", `S3CRET-UPSTREAM-QUERY`, `S3CRET-UPSTREAM-QUERY-NEW`},
		{"/sites", `"shop.example.com"`, `"shop.example.net"`},
	} {
		var current struct {
			ETag string `json:"etag"`
			Raw  string `json:"raw"`
		}
		status, body = call(owner, nil, http.MethodGet, save.path, nil)
		mustJSON(status, body, http.StatusOK, &current)
		changed := strings.Replace(current.Raw, save.old, save.new, 1)
		if changed == current.Raw {
			t.Fatalf("%s: %s not found in %s", save.path, save.old, current.Raw)
		}
		if status, body := call(owner, http.Header{"If-Match": {current.ETag}}, http.MethodPut, save.path, map[string]any{"raw": changed}); status != http.StatusOK {
			t.Fatalf("save %s: %d %s", save.path, status, body)
		}
	}
	for _, host := range []string{"", "shop.example.net"} {
		req, err := http.NewRequest(http.MethodGet, root+"/log-probe", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		res, err := reader.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}

	// The error of the backend that is down comes with the first health check.
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, body := call(owner, nil, http.MethodGet, "/proxy-backends", nil); strings.Contains(body, `"last_error"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no health check of the backend that is down")
		}
	}

	keys := make([]string, 0, len(adminhttp.GatewayReadRedactions))
	for key := range adminhttp.GatewayReadRedactions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	shown := map[string]bool{}
	// Fields that need a rollback, a discovery, a finished task or no healthy
	// backend at all.
	absent := map[string]bool{
		"health.last_error":                               true,
		"entries.*.restored_from.etag":                    true,
		"backends.*.discovery_last_error":                 true,
		"health.backends.*.discovery_last_error":          true,
		"upstream_health_backends.*.discovery_last_error": true,
		"statuses.*.resolved_command":                     true,
		"statuses.*.last_error":                           true,
	}
	for _, key := range keys {
		method, path, _ := strings.Cut(key, " ")
		var payload any
		switch {
		case key == "POST /proxy-rules/dry-run":
			payload = map[string]any{"path": "/"}
		case method != http.MethodGet:
			continue
		case path == "/logs/read":
			path += "?src=waf&tail=50"
		case path == "/daemon-processes/:runtime_app_name/log":
			path = "/daemon-processes/worker/log"
		}
		_, ownerBody := call(owner, nil, method, path, payload)
		for _, marker := range secretMarker.FindAllString(ownerBody, -1) {
			shown[marker] = true
		}
		status, body := call(reader, readOnly, method, path, payload)
		if found := secretMarker.FindAllString(body, -1); len(found) > 0 {
			t.Errorf("%s shows %v to a read-only token", key, found)
		}
		rules := adminhttp.GatewayReadRedactions[key]
		if len(rules) == 0 {
			continue
		}
		if status != http.StatusOK {
			t.Errorf("%s: status=%d body=%s", key, status, body)
		}
		var full, redacted any
		if err := errors.Join(json.Unmarshal([]byte(ownerBody), &full), json.Unmarshal([]byte(body), &redacted)); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		for _, rule := range rules {
			parts := strings.Split(rule.Path, ".")
			if len(nodesAt(full, parts)) == 0 && !absent[rule.Path] {
				t.Errorf("%s has no %s: the redaction names a field that does not exist, or the test does not cover it", key, rule.Path)
			}
			for _, node := range nodesAt(redacted, parts) {
				if rule.Kind == edgeconfigsnapshot.ResponseBlank && node != "" {
					t.Errorf("%s shows %s=%v to a read-only token", key, rule.Path, node)
				}
			}
		}
	}
	for _, marker := range []string{
		"S3CRET-UPSTREAM-PASS", "S3CRET-UPSTREAM-QUERY", "S3CRET-HEALTH-HEADER", "S3CRET-REDIRECT", "S3CRET-REWRITE", "S3CRET-FEED-KEY",
		"S3CRET-TASK-COMMAND", "S3CRET-TASK-ENV", "S3CRET-PSGI-ENV", "S3CRET-DAEMON-ARG", "S3CRET-DAEMON-ENV", "S3CRET-TUNER", "S3CRET-DOWN", "S3CRET-SITE",
		"S3CRET-HOST-FEED", "S3CRET-FEED-PATH", "S3CRET-PLAIN-HEADER", "S3CRET-OBJECTS", "S3CRET-BLOBS", "S3CRET-TRACES",
	} {
		if !shown[marker] {
			t.Errorf("no route shows %s to a user who may write: the test does not cover it", marker)
		}
	}
	if status, _ := call(reader, readOnly, http.MethodPost, "/proxy-rules/dry-run", map[string]any{"path": "/", "raw": "{}"}); status != http.StatusForbidden {
		t.Errorf("dry-run of a draft with a read-only token: status=%d want %d", status, http.StatusForbidden)
	}
	stop()
	if found := secretMarker.FindAllString(log.String(), -1); len(found) > 0 {
		t.Errorf("the log of the Gateway holds %v", found)
	}
}

// nodesAt returns the values that a path of a redaction leads to.
func nodesAt(node any, parts []string) []any {
	if len(parts) == 0 {
		return []any{node}
	}
	var out []any
	switch value := node.(type) {
	case map[string]any:
		for name, member := range value {
			if parts[0] == "*" || parts[0] == name {
				out = append(out, nodesAt(member, parts[1:])...)
			}
		}
	case []any:
		if parts[0] == "*" {
			for _, item := range value {
				out = append(out, nodesAt(item, parts[1:])...)
			}
		}
	}
	return out
}
