package handler

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type testAdminAuditEntry struct {
	TS      string `json:"ts"`
	Service string `json:"service"`
	Event   string `json:"event"`
	Actor   string `json:"actor"`
	IP      string `json:"ip,omitempty"`
	Count   int    `json:"count"`
}

func TestAdminAuditActorIgnoresActorHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, tc := range []struct {
		name          string
		authenticated string
		want          string
	}{
		{name: "authenticated name", authenticated: "operator-user", want: "operator-user"},
		{name: "no authenticated name", want: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			req := httptest.NewRequest(http.MethodPut, "/", nil)
			req.Header.Set("X-Tukuyomi-Actor", "owner")
			c.Request = req
			if tc.authenticated != "" {
				c.Set("tukuyomi.admin_auth_fallback_actor", tc.authenticated)
			}

			if got := adminAuditActor(c); got != tc.want {
				t.Fatalf("actor=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestAdminAuditActorFallsBackToUnknown(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request = req

	if got := adminAuditActor(c); got != "unknown" {
		t.Fatalf("actor=%q", got)
	}
}

func TestAdminAuditActorFallsBackToSessionMarker(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request = req
	c.Set("tukuyomi.admin_auth_fallback_actor", "session:browser")

	if got := adminAuditActor(c); got != "session:browser" {
		t.Fatalf("actor=%q", got)
	}
}

func TestParseAdminAuditLimitDefaultsAndClamps(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   string
		limit int
	}{
		{name: "empty defaults", raw: "", limit: 20},
		{name: "invalid defaults", raw: "nope", limit: 20},
		{name: "zero clamps low", raw: "0", limit: 1},
		{name: "negative clamps low", raw: "-5", limit: 1},
		{name: "high clamps max", raw: "200", limit: 100},
		{name: "valid preserved", raw: "17", limit: 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseAdminAuditLimit(tc.raw); got != tc.limit {
				t.Fatalf("limit=%d want=%d", got, tc.limit)
			}
		})
	}
}

func TestAppendAndReadAdminAuditLatest(t *testing.T) {
	gin.SetMode(gin.TestMode)

	path := filepath.Join(t.TempDir(), "admin-audit.ndjson")
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	c.Set("tukuyomi.admin_auth_fallback_actor", "alice@example.com")
	req.RemoteAddr = "198.51.100.30:4000"
	req.Header.Set("X-Real-IP", "203.0.113.7")
	req.Header.Set("X-Forwarded-For", "203.0.113.8")
	c.Request = req

	for i := 1; i <= 3; i += 1 {
		info := newAdminAuditInfo(c, "test_event")
		appendAdminAudit(path, "test_audit_write_error", testAdminAuditEntry{
			TS:      info.TS,
			Service: info.Service,
			Event:   info.Event,
			Actor:   info.Actor,
			IP:      info.IP,
			Count:   i,
		})
	}

	entries, err := readAdminAuditLatest[testAdminAuditEntry](path, 2, "test")
	if err != nil {
		t.Fatalf("readAdminAuditLatest: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries=%d want=2", len(entries))
	}
	if entries[0].Count != 3 || entries[1].Count != 2 {
		t.Fatalf("counts=%v", []int{entries[0].Count, entries[1].Count})
	}
	if entries[0].Actor != "alice@example.com" {
		t.Fatalf("actor=%q", entries[0].Actor)
	}
	if entries[0].IP != "198.51.100.30" {
		t.Fatalf("ip=%q want the peer; forwarded headers from an untrusted peer are ignored", entries[0].IP)
	}
}

func TestAppendAdminAuditLogsWriteFailuresWithoutPanicking(t *testing.T) {
	path := t.TempDir()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	appendAdminAudit(path, "test_audit_write_error", map[string]any{
		"event": "test_event",
	})

	if !strings.Contains(buf.String(), `"event":"test_audit_write_error"`) {
		t.Fatalf("log output missing warning event: %s", buf.String())
	}
}

func TestReadAdminAuditLatestMissingFileReturnsEmpty(t *testing.T) {
	entries, err := readAdminAuditLatest[testAdminAuditEntry](filepath.Join(t.TempDir(), "missing.ndjson"), 20, "test")
	if err != nil {
		t.Fatalf("readAdminAuditLatest: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries=%d want=0", len(entries))
	}
}

func TestReadAdminAuditLatestDecodeErrorIsLabeled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken.ndjson")
	if err := os.WriteFile(path, []byte("{broken}\n"), 0o644); err != nil {
		t.Fatalf("write broken audit: %v", err)
	}

	_, err := readAdminAuditLatest[testAdminAuditEntry](path, 20, "proxy")
	if err == nil {
		t.Fatal("expected decode error")
	}
	if !strings.Contains(err.Error(), "decode proxy audit entry") {
		t.Fatalf("err=%v", err)
	}
}

func TestConfigVersionsRecordTheSignedInUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreSites := setSiteTLSGlobalsForTest(t)
	defer restoreSites()
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())

	site := func(upstream string) string {
		return `{"sites":[{"name":"a","hosts":["a.example.com"],"default_upstream":"` + upstream + `","tls":{"mode":"legacy"}}]}`
	}
	app := func(port string) string {
		return `{"vhosts":[{"name":"s1","mode":"static","hostname":"127.0.0.1","listen_port":` + port + `,"document_root":"data/runtime-sites/s1/public"}]}`
	}
	task := func(command string) string {
		return `{"tasks":[{"name":"a","enabled":true,"schedule":"* * * * *","timezone":"UTC","command":"` + command + `"}]}`
	}

	siteETag, _, _ := initSiteAndProxyRuntimeForTest(t, site("http://127.0.0.1:8081"))
	inventoryPath := filepath.Join("data", "php-fpm", "inventory.json")
	inventory := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	importVhostRuntimeDBForTest(t, app("9401"), inventory)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(filepath.Join("data", "php-fpm", "vhosts.json"), 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if _, err := getLogsStatsStore().writeScheduledTaskConfigVersion("", ScheduledTaskConfigFile{}, configVersionSourceImport, "", "test scheduled tasks import", 0); err != nil {
		t.Fatalf("writeScheduledTaskConfigVersion: %v", err)
	}
	if err := InitScheduledTaskRuntime(filepath.Join("data", "scheduled-tasks.json"), 2); err != nil {
		t.Fatalf("InitScheduledTaskRuntime: %v", err)
	}
	_, vhostETag, _, _ := VhostConfigSnapshot()
	_, taskETag, _, _, _ := ScheduledTaskConfigSnapshot()

	for _, tc := range []struct {
		domain   string
		put      gin.HandlerFunc
		rollback gin.HandlerFunc
		etag     string
		raw      string
	}{
		{domain: siteConfigDomain, put: PutSites, rollback: RollbackSites, etag: siteETag, raw: site("http://127.0.0.1:8082")},
		{domain: vhostConfigDomain, put: PutRuntimeApps, rollback: RollbackRuntimeApps, etag: vhostETag, raw: app("9402")},
		{domain: scheduledTaskConfigDomain, put: PutScheduledTasks, rollback: RollbackScheduledTasks, etag: taskETag, raw: task("/usr/bin/env true")},
	} {
		for _, step := range []struct {
			handler gin.HandlerFunc
			user    string
		}{{handler: tc.put, user: "alice"}, {handler: tc.rollback, user: "bob"}} {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(mustJSON(map[string]string{"raw": tc.raw})))
			c.Request.Header.Set("Content-Type", "application/json")
			c.Request.Header.Set("If-Match", tc.etag)
			c.Set("tukuyomi.admin_auth_fallback_actor", step.user)
			step.handler(c)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s by %s: status=%d body=%s", tc.domain, step.user, rec.Code, rec.Body.String())
			}
			version, found, err := getLogsStatsStore().loadActiveConfigVersion(tc.domain)
			if err != nil || !found {
				t.Fatalf("%s: load version found=%v err=%v", tc.domain, found, err)
			}
			if version.Actor != step.user {
				t.Errorf("%s %s: actor=%q want %q", tc.domain, version.Source, version.Actor, step.user)
			}
		}
	}
}
