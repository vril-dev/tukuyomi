package handler

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"tukuyomi/internal/config"
	"tukuyomi/internal/persistentstore"
)

func TestLogsStatsSQLiteStoreAggregatesAndIngestsIncrementally(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-10 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"rule_id": 942100,
			"path":    "/login",
			"country": "jp",
			"status":  403,
			"req_id":  "req-1",
		},
		{
			"ts":      now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"rule_id": "920350",
			"path":    "/admin",
			"country": "US",
			"status":  403,
			"req_id":  "req-2",
		},
		{
			"ts":    now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
			"event": "waf_hit_allow",
			"path":  "/allow",
		},
		{
			"ts":        now.Add(-20 * time.Minute).Format(time.RFC3339Nano),
			"event":     "rate_limited",
			"policy_id": "default",
			"path":      "/api",
			"country":   "JP",
			"status":    429,
			"req_id":    "req-rate",
		},
		{
			"ts":      now.Add(-25 * time.Minute).Format(time.RFC3339Nano),
			"event":   "country_block",
			"path":    "/",
			"country": "DE",
			"status":  403,
			"req_id":  "req-country",
		},
		{
			"ts":          now.Add(-30 * time.Minute).Format(time.RFC3339Nano),
			"event":       "bot_challenge",
			"flow_policy": "login",
			"path":        "/login",
			"country":     "US",
			"status":      403,
			"req_id":      "req-bot",
		},
		{
			"ts":      now.Add(-35 * time.Minute).Format(time.RFC3339Nano),
			"event":   "semantic_anomaly",
			"action":  "block",
			"path":    "/search",
			"country": "US",
			"status":  403,
			"req_id":  "req-semantic",
		},
		{
			"ts":         now.Add(-40 * time.Minute).Format(time.RFC3339Nano),
			"event":      "ip_reputation",
			"host_scope": "default",
			"path":       "/admin",
			"country":    "NL",
			"status":     403,
			"req_id":     "req-iprep",
		},
		{
			"ts":      now.Add(-45 * time.Minute).Format(time.RFC3339Nano),
			"event":   "semantic_anomaly",
			"action":  "log",
			"path":    "/observe",
			"country": "JP",
			"req_id":  "req-semantic-log",
		},
		{
			"ts":      now.Add(-50 * time.Minute).Format(time.RFC3339Nano),
			"event":   "bot_challenge_dry_run",
			"path":    "/dry-run",
			"country": "JP",
			"status":  403,
			"req_id":  "req-bot-dry",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	first := callLogsStats(t, "/tukuyomi-api/logs/stats?hours=6")
	if first.ScannedLines != len(entries) {
		t.Fatalf("first scanned_lines=%d want=%d", first.ScannedLines, len(entries))
	}
	if first.WAFBlock.TotalInScan != 2 {
		t.Fatalf("first total_in_scan=%d want=2", first.WAFBlock.TotalInScan)
	}
	if first.WAFBlock.Last1h != 1 {
		t.Fatalf("first last_1h=%d want=1", first.WAFBlock.Last1h)
	}
	if first.WAFBlock.Last24h != 2 {
		t.Fatalf("first last_24h=%d want=2", first.WAFBlock.Last24h)
	}
	if first.SecurityBlocks.TotalInScan != 7 {
		t.Fatalf("first security total_in_scan=%d want=7", first.SecurityBlocks.TotalInScan)
	}
	if first.SecurityBlocks.Last1h != 6 {
		t.Fatalf("first security last_1h=%d want=6", first.SecurityBlocks.Last1h)
	}
	if first.SecurityBlocks.Last24h != 7 {
		t.Fatalf("first security last_24h=%d want=7", first.SecurityBlocks.Last24h)
	}
	for family, want := range map[string]int{
		"waf":           2,
		"rate_limit":    1,
		"country_block": 1,
		"bot_defense":   1,
		"semantic":      1,
		"ip_reputation": 1,
	} {
		if got := securityFamilyCount(first.SecurityBlocks.ByFamily24h, family); got != want {
			t.Fatalf("first family %s count=%d want=%d", family, got, want)
		}
	}
	if got := securityTopBlockCount(first.SecurityBlocks.TopBlocks24h, "waf_block (942100)"); got != 1 {
		t.Fatalf("first top waf_block count=%d want=1", got)
	}
	if got := securityTopBlockCount(first.SecurityBlocks.TopBlocks24h, "rate_limited (default)"); got != 1 {
		t.Fatalf("first top rate_limited count=%d want=1", got)
	}

	appendNDJSONLine(t, logPath, map[string]any{
		"ts":      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
		"event":   "waf_block",
		"rule_id": 942100,
		"path":    "/login",
		"country": "DE",
		"status":  403,
		"req_id":  "req-3",
	})

	second := callLogsStats(t, "/tukuyomi-api/logs/stats?hours=6")
	if second.ScannedLines != 1 {
		t.Fatalf("second scanned_lines=%d want=1", second.ScannedLines)
	}
	if second.WAFBlock.TotalInScan != 3 {
		t.Fatalf("second total_in_scan=%d want=3", second.WAFBlock.TotalInScan)
	}
	if second.WAFBlock.Last1h != 2 {
		t.Fatalf("second last_1h=%d want=2", second.WAFBlock.Last1h)
	}
	if second.WAFBlock.Last24h != 3 {
		t.Fatalf("second last_24h=%d want=3", second.WAFBlock.Last24h)
	}
	if second.SecurityBlocks.TotalInScan != 8 {
		t.Fatalf("second security total_in_scan=%d want=8", second.SecurityBlocks.TotalInScan)
	}
	if second.SecurityBlocks.Last1h != 7 {
		t.Fatalf("second security last_1h=%d want=7", second.SecurityBlocks.Last1h)
	}
	if second.SecurityBlocks.Last24h != 8 {
		t.Fatalf("second security last_24h=%d want=8", second.SecurityBlocks.Last24h)
	}
	if got := securityTopBlockCount(second.SecurityBlocks.TopBlocks24h, "waf_block (942100)"); got != 2 {
		t.Fatalf("second top waf_block count=%d want=2", got)
	}
}

func TestLogsStatsSecurityRangeBucketsUseSelectedRange(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"rule_id": 942100,
			"path":    "/login",
			"country": "JP",
			"status":  403,
			"req_id":  "req-waf",
		},
		{
			"ts":        now.Add(-48 * time.Hour).Format(time.RFC3339Nano),
			"event":     "rate_limited",
			"policy_id": "burst",
			"path":      "/api",
			"country":   "BG",
			"status":    429,
			"req_id":    "req-rate-old",
		},
		{
			"ts":      now.Add(-48 * time.Hour).Format(time.RFC3339Nano),
			"event":   "country_block",
			"path":    "/",
			"country": "DE",
			"status":  403,
			"req_id":  "req-country-old",
		},
		{
			"ts":             now.Add(-48 * time.Hour).Format(time.RFC3339Nano),
			"event":          "proxy_route_access_block",
			"path":           "/center-ui",
			"country":        "JP",
			"status":         403,
			"reason":         "allow_miss",
			"selected_route": "center-ui",
			"req_id":         "req-route-access-old",
		},
		{
			"ts":     now.Add(-48 * time.Hour).Format(time.RFC3339Nano),
			"event":  "proxy_request_path_block",
			"path":   "/x/../admin",
			"status": 400,
			"reason": "dot_segment",
			"req_id": "req-request-path-old",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	stats := callLogsStats(t, "/tukuyomi-api/logs/stats?hours=72")
	if stats.SecurityBlocks.Last24h != 1 {
		t.Fatalf("last_24h=%d want=1", stats.SecurityBlocks.Last24h)
	}
	if got := securityFamilyCount(stats.SecurityBlocks.ByFamily24h, "rate_limit"); got != 0 {
		t.Fatalf("24h rate_limit count=%d want=0", got)
	}
	if got := securityFamilyCount(stats.SecurityBlocks.ByFamilyRange, "rate_limit"); got != 1 {
		t.Fatalf("range rate_limit count=%d want=1", got)
	}
	if got := securityFamilyCount(stats.SecurityBlocks.ByFamilyRange, "country_block"); got != 1 {
		t.Fatalf("range country_block count=%d want=1", got)
	}
	if got := securityFamilyCount(stats.SecurityBlocks.ByFamilyRange, "route_access"); got != 2 {
		t.Fatalf("range route_access count=%d want=2", got)
	}
	if got := securityTopBlockCount(stats.SecurityBlocks.TopBlocks24h, "rate_limited (burst)"); got != 0 {
		t.Fatalf("24h top rate_limited count=%d want=0", got)
	}
	if got := securityTopBlockCount(stats.SecurityBlocks.TopBlocksRange, "rate_limited (burst)"); got != 1 {
		t.Fatalf("range top rate_limited count=%d want=1", got)
	}
	if got := securityTopBlockCount(stats.SecurityBlocks.TopBlocksRange, "country_block (DE)"); got != 1 {
		t.Fatalf("range top country_block count=%d want=1", got)
	}
	if got := securityTopBlockCount(stats.SecurityBlocks.TopBlocksRange, "proxy_route_access_block (allow_miss)"); got != 1 {
		t.Fatalf("range top route_access count=%d want=1", got)
	}
	if got := securityTopBlockCount(stats.SecurityBlocks.TopBlocksRange, "proxy_request_path_block (dot_segment)"); got != 1 {
		t.Fatalf("range top request path count=%d want=1", got)
	}
}

func readGzipLinesForTest(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open gzip: %v", err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("new gzip reader: %v", err)
	}
	defer gr.Close()
	body, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}
	text := strings.TrimSpace(string(body))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func TestLogsStatsSQLiteStoreRetentionPrunesOldEvents(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-40 * 24 * time.Hour).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"rule_id": 942100,
			"path":    "/old",
			"country": "JP",
			"status":  403,
			"req_id":  "req-old",
		},
		{
			"ts":      now.Add(-30 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"rule_id": 920350,
			"path":    "/new",
			"country": "US",
			"status":  403,
			"req_id":  "req-new",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	stats := callLogsStats(t, "/tukuyomi-api/logs/stats?hours=24")
	if stats.WAFBlock.TotalInScan != 1 {
		t.Fatalf("total_in_scan=%d want=1", stats.WAFBlock.TotalInScan)
	}
	read := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=10")
	if len(read.Lines) != 1 {
		t.Fatalf("lines=%d want=1", len(read.Lines))
	}
	if got := anyToString(read.Lines[0]["req_id"]); got != "req-new" {
		t.Fatalf("req_id=%q want=req-new", got)
	}
}

func TestWAFLogArchiveCatchesUpInitialBacklog(t *testing.T) {
	restoreArchiveEnabled := config.LogArchiveEnabled
	config.LogArchiveEnabled = true
	defer func() {
		config.LogArchiveEnabled = restoreArchiveEnabled
	}()

	now := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})
	store := getLogsStatsStore()

	var raws [][]byte
	for i := 0; i < 15; i++ {
		day := time.Date(2026, 3, 20+i, 12, 0, 0, 0, time.UTC)
		raws = append(raws, []byte(fmt.Sprintf(`{"ts":%q,"event":"proxy_access","path":"/old-%02d","status":200,"req_id":"old-%02d"}`, day.Format(time.RFC3339Nano), i, i)))
	}
	raws = append(raws, []byte(fmt.Sprintf(`{"ts":%q,"event":"proxy_access","path":"/hot","status":200,"req_id":"hot"}`, now.Add(-time.Hour).Format(time.RFC3339Nano))))
	if err := store.AppendWAFEventLines(raws); err != nil {
		t.Fatalf("append waf events: %v", err)
	}

	blobStore, err := persistentstore.NewLocalBlobStore(filepath.Join(tmp, "persistent"))
	if err != nil {
		t.Fatalf("NewLocalBlobStore: %v", err)
	}
	result, err := store.archiveWAFLogs(context.Background(), wafLogArchiveOptions{
		Now:            now,
		RetentionDays:  30,
		Prefix:         "log-archives",
		MaxPartBytes:   config.DefaultLogArchiveMaxPartBytes,
		MaxPartRows:    config.DefaultLogArchiveMaxPartRows,
		MaxDaysPerRun:  31,
		StorageBackend: "local",
		BlobStore:      blobStore,
	})
	if err != nil {
		t.Fatalf("archiveWAFLogs: %v", err)
	}
	if result.DaysProcessed != 15 || result.RowsArchived != 15 || result.RowsPruned != 15 {
		t.Fatalf("result=%+v want 15 processed/archive/prune rows", result)
	}
	remaining, err := store.queryCount(`SELECT COUNT(*) FROM waf_events`)
	if err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 1 {
		t.Fatalf("remaining rows=%d want 1", remaining)
	}
	parts, err := filepath.Glob(filepath.Join(tmp, "persistent", "log-archives", "waf", "yyyy=2026", "mm=03", "dd=20", "part-*.ndjson.gz"))
	if err != nil {
		t.Fatalf("glob archive parts: %v", err)
	}
	if len(parts) != 1 {
		t.Fatalf("first day archive parts=%d want 1", len(parts))
	}
	lines := readGzipLinesForTest(t, parts[0])
	if len(lines) != 1 || !strings.Contains(lines[0], `"req_id":"old-00"`) {
		t.Fatalf("first archive lines=%v", lines)
	}
}

func TestLogsReadUsesSQLiteStoreForWAF(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-1",
			"path":    "/a",
			"rule_id": 942100,
			"country": "JP",
			"status":  403,
		},
		{
			"ts":     now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			"event":  "waf_hit_allow",
			"req_id": "req-2",
			"path":   "/b",
		},
		{
			"ts":      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-3",
			"path":    "/c",
			"rule_id": 920350,
			"country": "US",
			"status":  403,
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	first := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=2")
	if len(first.Lines) != 2 {
		t.Fatalf("first lines=%d want=2", len(first.Lines))
	}
	if got := anyToString(first.Lines[0]["req_id"]); got != "req-2" {
		t.Fatalf("first[0].req_id=%q want=req-2", got)
	}
	if got := anyToString(first.Lines[1]["req_id"]); got != "req-3" {
		t.Fatalf("first[1].req_id=%q want=req-3", got)
	}
	if first.PageStart == nil {
		t.Fatalf("first page_start is nil")
	}

	second := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=2&dir=prev&cursor="+itoa64(*first.PageStart))
	if len(second.Lines) != 1 {
		t.Fatalf("second lines=%d want=1", len(second.Lines))
	}
	if got := anyToString(second.Lines[0]["req_id"]); got != "req-1" {
		t.Fatalf("second[0].req_id=%q want=req-1", got)
	}
}

func TestLogsReadUsesSQLiteStoreCountryFilterPagination(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-jp-1",
			"path":    "/a",
			"rule_id": 942100,
			"country": "JP",
			"status":  403,
		},
		{
			"ts":      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-us-1",
			"path":    "/b",
			"rule_id": 920350,
			"country": "US",
			"status":  403,
		},
		{
			"ts":      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-jp-2",
			"path":    "/c",
			"rule_id": 949110,
			"country": "JP",
			"status":  403,
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	first := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=1&country=JP")
	if len(first.Lines) != 1 {
		t.Fatalf("first lines=%d want=1", len(first.Lines))
	}
	if got := anyToString(first.Lines[0]["req_id"]); got != "req-jp-2" {
		t.Fatalf("first[0].req_id=%q want=req-jp-2", got)
	}
	if !first.HasPrev {
		t.Fatal("first HasPrev=false want true")
	}
	if first.PageStart == nil {
		t.Fatal("first page_start is nil")
	}

	second := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=1&dir=prev&country=JP&cursor="+itoa64(*first.PageStart))
	if len(second.Lines) != 1 {
		t.Fatalf("second lines=%d want=1", len(second.Lines))
	}
	if got := anyToString(second.Lines[0]["req_id"]); got != "req-jp-1" {
		t.Fatalf("second[0].req_id=%q want=req-jp-1", got)
	}
}

func TestLogsReadUsesSQLiteStoreFreeTextSearch(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-login",
			"path":    "/admin/login",
			"rule_id": 942100,
			"country": "JP",
			"status":  403,
			"msg":     "SQL injection attempt",
		},
		{
			"ts":      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-percent-literal",
			"path":    "/percent%literal",
			"rule_id": 949110,
			"country": "JP",
			"status":  403,
		},
		{
			"ts":      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-percent-wildcard",
			"path":    "/percentXliteral",
			"rule_id": 949110,
			"country": "US",
			"status":  403,
		},
		{
			"ts":                now.Add(-30 * time.Second).Format(time.RFC3339Nano),
			"event":             "proxy_route",
			"req_id":            "req-route",
			"path":              "/",
			"route_source":      "route",
			"selected_route":    "site",
			"selected_upstream": "app",
			"country":           "JP",
		},
		{
			"ts":                now.Format(time.RFC3339Nano),
			"event":             "proxy_access",
			"req_id":            "req-access",
			"path":              "/",
			"status":            200,
			"selected_upstream": "app",
			"country":           "JP",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	sqlSearch := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=10&q=sql+injection")
	if len(sqlSearch.Lines) != 1 {
		t.Fatalf("sql search lines=%d want=1", len(sqlSearch.Lines))
	}
	if got := anyToString(sqlSearch.Lines[0]["req_id"]); got != "req-login" {
		t.Fatalf("sql search req_id=%q want=req-login", got)
	}

	literalSearch := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=10&q=percent%25literal")
	if len(literalSearch.Lines) != 1 {
		t.Fatalf("literal search lines=%d want=1", len(literalSearch.Lines))
	}
	if got := anyToString(literalSearch.Lines[0]["req_id"]); got != "req-percent-literal" {
		t.Fatalf("literal search req_id=%q want=req-percent-literal", got)
	}

	routeSearch := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=10&q=proxy_route")
	if len(routeSearch.Lines) != 1 {
		t.Fatalf("route event search lines=%d want=1", len(routeSearch.Lines))
	}
	if got := anyToString(routeSearch.Lines[0]["event"]); got != "proxy_route" {
		t.Fatalf("route event search event=%q want=proxy_route", got)
	}

	accessSearch := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=10&q=proxy_access")
	if len(accessSearch.Lines) != 1 {
		t.Fatalf("access event search lines=%d want=1", len(accessSearch.Lines))
	}
	if got := anyToString(accessSearch.Lines[0]["event"]); got != "proxy_access" {
		t.Fatalf("access event search event=%q want=proxy_access", got)
	}
}

func TestLogsReadUsesSQLiteStoreTimeRangePagination(t *testing.T) {
	gin.SetMode(gin.TestMode)

	base := time.Now().UTC().Truncate(time.Second)
	entries := []map[string]any{
		{
			"ts":      base.Add(-2 * time.Hour).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-old",
			"path":    "/old",
			"country": "JP",
			"status":  403,
		},
		{
			"ts":      base.Add(-30 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-mid",
			"path":    "/mid",
			"country": "JP",
			"status":  403,
		},
		{
			"ts":      base.Add(-5 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-new",
			"path":    "/new",
			"country": "US",
			"status":  403,
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	from := url.QueryEscape(base.Add(-1 * time.Hour).Format(time.RFC3339Nano))
	to := url.QueryEscape(base.Format(time.RFC3339Nano))
	first := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=1&from="+from+"&to="+to)
	if len(first.Lines) != 1 {
		t.Fatalf("first lines=%d want=1", len(first.Lines))
	}
	if got := anyToString(first.Lines[0]["req_id"]); got != "req-new" {
		t.Fatalf("first[0].req_id=%q want=req-new", got)
	}
	if !first.HasPrev {
		t.Fatal("first HasPrev=false want true")
	}
	if first.PageStart == nil {
		t.Fatal("first page_start is nil")
	}

	second := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&tail=1&dir=prev&from="+from+"&to="+to+"&cursor="+itoa64(*first.PageStart))
	if len(second.Lines) != 1 {
		t.Fatalf("second lines=%d want=1", len(second.Lines))
	}
	if got := anyToString(second.Lines[0]["req_id"]); got != "req-mid" {
		t.Fatalf("second[0].req_id=%q want=req-mid", got)
	}
}

func TestLogsReadUsesSQLiteStoreReqIDFilterAcrossPolicyEvents(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":         now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			"event":      "ip_reputation",
			"req_id":     "req-shared",
			"path":       "/login",
			"country":    "JP",
			"status":     403,
			"rule_id":    "UNKNOWN",
			"risk_score": 40,
		},
		{
			"ts":         now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			"event":      "bot_challenge",
			"req_id":     "req-shared",
			"path":       "/login",
			"country":    "JP",
			"status":     403,
			"rule_id":    "UNKNOWN",
			"risk_score": 85,
		},
		{
			"ts":      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-shared",
			"path":    "/login",
			"country": "JP",
			"status":  403,
			"rule_id": 942100,
		},
		{
			"ts":      now.Add(-30 * time.Second).Format(time.RFC3339Nano),
			"event":   "rate_limited",
			"req_id":  "req-other",
			"path":    "/login",
			"country": "JP",
			"status":  429,
			"rule_id": "UNKNOWN",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	read := callLogsRead(t, "/tukuyomi-api/logs/read?src=waf&req_id=req-shared")
	if len(read.Lines) != 3 {
		t.Fatalf("lines=%d want=3", len(read.Lines))
	}
	if read.HasPrev || read.HasNext || read.HasMore {
		t.Fatalf("unexpected pagination flags: %+v", read)
	}

	gotEvents := make([]string, 0, len(read.Lines))
	for _, line := range read.Lines {
		if got := anyToString(line["req_id"]); got != "req-shared" {
			t.Fatalf("req_id=%q want=req-shared", got)
		}
		gotEvents = append(gotEvents, anyToString(line["event"]))
	}
	wantEvents := []string{"ip_reputation", "bot_challenge", "waf_block"}
	if strings.Join(gotEvents, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("events=%v want=%v", gotEvents, wantEvents)
	}
}

func TestLogsDownloadUsesSQLiteStoreForWAF(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-1",
			"path":    "/a",
			"rule_id": 942100,
			"country": "JP",
			"status":  403,
		},
		{
			"ts":      "invalid-ts",
			"event":   "waf_block",
			"req_id":  "req-invalid",
			"path":    "/invalid",
			"rule_id": 999999,
			"country": "JP",
			"status":  403,
		},
		{
			"ts":      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-2",
			"path":    "/b",
			"rule_id": 920350,
			"country": "US",
			"status":  403,
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/tukuyomi-api/logs/download?src=waf", nil)
	LogsDownload(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "application/gzip" {
		t.Fatalf("content-type=%q want application/gzip", got)
	}
	if got := w.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("content-encoding=%q want empty", got)
	}

	gr, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatalf("new gzip reader: %v", err)
	}
	defer gr.Close()
	raw, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("read gzip payload: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("download lines=%d want=2 payload=%s", len(lines), string(raw))
	}
	if strings.Contains(string(raw), "req-invalid") {
		t.Fatalf("invalid timestamp row should be filtered from download payload: %s", string(raw))
	}
}

func TestLatestWAFBlockEventUsesSQLiteStoreWhenLogFileMissing(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":               now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			"event":            "waf_block",
			"req_id":           "req-1",
			"path":             "/a",
			"method":           "GET",
			"rule_id":          942100,
			"matched_variable": "ARGS:q",
			"matched_value":    "foo",
			"status":           403,
		},
		{
			"ts":               now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":            "waf_block",
			"req_id":           "req-2",
			"path":             "/b",
			"method":           "POST",
			"rule_id":          920350,
			"matched_variable": "ARGS:id",
			"matched_value":    "bar",
			"status":           403,
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected sqlite store")
	}
	if _, err := store.BuildLogsStats(logPath, 6, now); err != nil {
		t.Fatalf("seed sqlite store: %v", err)
	}

	if err := os.Remove(logPath); err != nil {
		t.Fatalf("remove waf log file: %v", err)
	}

	event, err := latestWAFBlockEvent()
	if err != nil {
		t.Fatalf("latestWAFBlockEvent error: %v", err)
	}
	if event.EventID != "req-2" {
		t.Fatalf("event_id=%q want=req-2", event.EventID)
	}
	if event.Path != "/b" {
		t.Fatalf("path=%q want=/b", event.Path)
	}
	if event.RuleID != 920350 {
		t.Fatalf("rule_id=%d want=920350", event.RuleID)
	}
	if event.MatchedVariable != "ARGS:id" {
		t.Fatalf("matched_variable=%q want=ARGS:id", event.MatchedVariable)
	}
	if event.MatchedValue != "bar" {
		t.Fatalf("matched_value=%q want=bar", event.MatchedValue)
	}
}

func TestWAFEventStoreStatusSnapshot(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"req_id":  "req-1",
			"path":    "/a",
			"rule_id": 942100,
			"country": "JP",
			"status":  403,
		},
		{
			"ts":     now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":  "waf_hit_allow",
			"req_id": "req-2",
			"path":   "/b",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected sqlite store")
	}

	s1, err := store.StatusSnapshot(logPath)
	if err != nil {
		t.Fatalf("status snapshot first call: %v", err)
	}
	if s1.TotalRows != 2 {
		t.Fatalf("total_rows=%d want=2", s1.TotalRows)
	}
	if s1.WAFBlockRows != 1 {
		t.Fatalf("waf_block_rows=%d want=1", s1.WAFBlockRows)
	}
	if s1.DBSizeBytes <= 0 {
		t.Fatalf("db_size_bytes=%d want>0", s1.DBSizeBytes)
	}
	if s1.LastIngestOffset <= 0 {
		t.Fatalf("last_ingest_offset=%d want>0", s1.LastIngestOffset)
	}
	if s1.LastIngestModTime == "" {
		t.Fatal("last_ingest_mod_time is empty")
	}
	if s1.LastSyncScannedLines != len(entries) {
		t.Fatalf("first last_sync_scanned_lines=%d want=%d", s1.LastSyncScannedLines, len(entries))
	}

	s2, err := store.StatusSnapshot(logPath)
	if err != nil {
		t.Fatalf("status snapshot second call: %v", err)
	}
	if s2.LastSyncScannedLines != 0 {
		t.Fatalf("second last_sync_scanned_lines=%d want=0", s2.LastSyncScannedLines)
	}
}

func TestInitLogsStatsStore_DisablesStoreForTests(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "tukuyomi.db")

	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init db backend: %v", err)
	}
	if getLogsStatsStore() == nil {
		t.Fatal("expected sqlite store")
	}

	if err := InitLogsStatsStore(false, "", 0); err != nil {
		t.Fatalf("disable store: %v", err)
	}
	if getLogsStatsStore() != nil {
		t.Fatal("store should be nil after explicit disable")
	}
}

func TestInitLogsStatsStoreWithBackend_FileBackendIsRejected(t *testing.T) {
	err := InitLogsStatsStoreWithBackend("file", "sqlite", "", "", 30)
	if err == nil {
		t.Fatal("expected file backend rejection")
	}
	if !strings.Contains(err.Error(), "storage backend file has been removed") {
		t.Fatalf("unexpected error: %v", err)
	}
	if getLogsStatsStore() != nil {
		t.Fatal("store should be nil after rejected backend switch")
	}
}

func TestInitLogsStatsStoreWithBackend_MySQLRequiresDSN(t *testing.T) {
	err := InitLogsStatsStoreWithBackend("db", "mysql", "", "", 30)
	if err == nil {
		t.Fatal("expected error for missing mysql dsn")
	}
	if !strings.Contains(err.Error(), "requires storage.db_dsn") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInitLogsStatsStoreWithBackend_PgSQLRequiresDSN(t *testing.T) {
	err := InitLogsStatsStoreWithBackend("db", "pgsql", "", "", 30)
	if err == nil {
		t.Fatal("expected error for missing pgsql dsn")
	}
	if !strings.Contains(err.Error(), "requires storage.db_dsn") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInitLogsStatsStoreWithBackend_InvalidBackend(t *testing.T) {
	err := InitLogsStatsStoreWithBackend("oracle", "sqlite", "ignored.db", "", 30)
	if err == nil {
		t.Fatal("expected error for invalid storage backend")
	}
	if !strings.Contains(err.Error(), "unsupported storage backend") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWAFEventStoreSQLDialectStatements(t *testing.T) {
	sqliteStore := &wafEventStore{dbDriver: logStatsDBDriverSQLite}
	if !strings.Contains(sqliteStore.insertWAFEventStmt(), "INSERT OR IGNORE") {
		t.Fatalf("sqlite insert stmt mismatch: %s", sqliteStore.insertWAFEventStmt())
	}
	if !strings.Contains(sqliteStore.upsertIngestStateStmt(), "ON CONFLICT") {
		t.Fatalf("sqlite upsert stmt mismatch: %s", sqliteStore.upsertIngestStateStmt())
	}
	if !strings.Contains(sqliteStore.upsertConfigBlobStmt(), "ON CONFLICT") {
		t.Fatalf("sqlite config blob upsert stmt mismatch: %s", sqliteStore.upsertConfigBlobStmt())
	}

	mysqlStore := &wafEventStore{dbDriver: logStatsDBDriverMySQL}
	if !strings.Contains(mysqlStore.insertWAFEventStmt(), "INSERT IGNORE") {
		t.Fatalf("mysql insert stmt mismatch: %s", mysqlStore.insertWAFEventStmt())
	}
	if !strings.Contains(mysqlStore.upsertIngestStateStmt(), "ON DUPLICATE KEY UPDATE") {
		t.Fatalf("mysql upsert stmt mismatch: %s", mysqlStore.upsertIngestStateStmt())
	}
	if !strings.Contains(mysqlStore.upsertConfigBlobStmt(), "ON DUPLICATE KEY UPDATE") {
		t.Fatalf("mysql config blob upsert stmt mismatch: %s", mysqlStore.upsertConfigBlobStmt())
	}

	pgStore := &wafEventStore{dbDriver: logStatsDBDriverPostgres}
	if !strings.Contains(pgStore.insertWAFEventStmt(), "ON CONFLICT(line_hash) DO NOTHING") {
		t.Fatalf("pgsql insert stmt mismatch: %s", pgStore.insertWAFEventStmt())
	}
	if !strings.Contains(pgStore.upsertIngestStateStmt(), `"offset" = excluded."offset"`) {
		t.Fatalf("pgsql upsert stmt mismatch: %s", pgStore.upsertIngestStateStmt())
	}
	if got := pgStore.bindSQL("SELECT * FROM config_blobs WHERE config_key = ? AND etag = ?"); got != "SELECT * FROM config_blobs WHERE config_key = $1 AND etag = $2" {
		t.Fatalf("pgsql placeholder bind=%q", got)
	}
}

func TestConfigBlobSQLiteRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "tukuyomi.db")

	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected sqlite store")
	}

	raw := []byte("ALLOW prefix=/assets methods=GET,HEAD ttl=300\n")
	if err := store.UpsertConfigBlob(cacheConfigBlobKey, raw, "", time.Unix(1700000000, 0).UTC()); err != nil {
		t.Fatalf("upsert config blob: %v", err)
	}

	gotRaw, gotETag, found, err := store.GetConfigBlob(cacheConfigBlobKey)
	if err != nil {
		t.Fatalf("get config blob: %v", err)
	}
	if !found {
		t.Fatal("expected config blob to exist")
	}
	if strings.TrimSpace(gotETag) == "" {
		t.Fatal("etag should not be empty")
	}
	if string(gotRaw) != string(raw) {
		t.Fatalf("raw mismatch: got=%q want=%q", string(gotRaw), string(raw))
	}
}

func TestConfigBlobMySQLRoundTrip(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("WAF_TEST_MYSQL_DSN"))
	if dsn == "" {
		t.Skip("WAF_TEST_MYSQL_DSN is not set")
	}

	if err := InitLogsStatsStoreWithBackend("db", "mysql", "", dsn, 30); err != nil {
		t.Fatalf("init mysql store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected mysql store")
	}
	if _, err := store.db.Exec(`DELETE FROM config_blobs WHERE config_key = ?`, cacheConfigBlobKey); err != nil {
		t.Fatalf("cleanup config_blob: %v", err)
	}

	raw := []byte("DENY prefix=/tukuyomi-api/ methods=GET,HEAD\n")
	if err := store.UpsertConfigBlob(cacheConfigBlobKey, raw, "", time.Now().UTC()); err != nil {
		t.Fatalf("upsert config blob: %v", err)
	}

	gotRaw, gotETag, found, err := store.GetConfigBlob(cacheConfigBlobKey)
	if err != nil {
		t.Fatalf("get config blob: %v", err)
	}
	if !found {
		t.Fatal("expected config blob to exist")
	}
	if strings.TrimSpace(gotETag) == "" {
		t.Fatal("etag should not be empty")
	}
	if string(gotRaw) != string(raw) {
		t.Fatalf("raw mismatch: got=%q want=%q", string(gotRaw), string(raw))
	}
}

func TestLogsStatsMySQLStoreAggregatesAndIngestsIncrementally(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("WAF_TEST_MYSQL_DSN"))
	if dsn == "" {
		t.Skip("WAF_TEST_MYSQL_DSN is not set")
	}

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Add(-8 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"rule_id": 942100,
			"path":    "/mysql-login",
			"country": "JP",
			"status":  403,
			"req_id":  "mysql-req-1",
		},
		{
			"ts":      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			"event":   "waf_block",
			"rule_id": 920350,
			"path":    "/mysql-admin",
			"country": "US",
			"status":  403,
			"req_id":  "mysql-req-2",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	if err := InitLogsStatsStoreWithBackend("db", "mysql", "", dsn, 30); err != nil {
		t.Fatalf("init mysql store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected mysql store")
	}
	if _, err := store.db.Exec(`TRUNCATE TABLE waf_events`); err != nil {
		t.Fatalf("truncate waf_events: %v", err)
	}
	if _, err := store.db.Exec(`DELETE FROM ingest_state WHERE source = ?`, logStatsStoreSourceWAF); err != nil {
		t.Fatalf("reset ingest_state: %v", err)
	}

	first := callLogsStats(t, "/tukuyomi-api/logs/stats?hours=6")
	if first.WAFBlock.TotalInScan != 2 {
		t.Fatalf("first total_in_scan=%d want=2", first.WAFBlock.TotalInScan)
	}
	if first.ScannedLines != len(entries) {
		t.Fatalf("first scanned_lines=%d want=%d", first.ScannedLines, len(entries))
	}

	appendNDJSONLine(t, logPath, map[string]any{
		"ts":      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
		"event":   "waf_block",
		"rule_id": 949110,
		"path":    "/mysql-api",
		"country": "JP",
		"status":  403,
		"req_id":  "mysql-req-3",
	})

	second := callLogsStats(t, "/tukuyomi-api/logs/stats?hours=6")
	if second.WAFBlock.TotalInScan != 3 {
		t.Fatalf("second total_in_scan=%d want=3", second.WAFBlock.TotalInScan)
	}
	if second.ScannedLines != 1 {
		t.Fatalf("second scanned_lines=%d want=1", second.ScannedLines)
	}
}

func callLogsStats(t *testing.T, path string) logsStatsResp {
	t.Helper()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, path, nil)

	LogsStats(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var out logsStatsResp
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return out
}

func securityFamilyCount(items []securityFamilyBucket, family string) int {
	for _, item := range items {
		if item.Family == family {
			return item.Count
		}
	}
	return 0
}

func securityTopBlockCount(items []securityBlockBucket, label string) int {
	for _, item := range items {
		if item.Label == label {
			return item.Count
		}
	}
	return 0
}

func appendNDJSONLine(t *testing.T, path string, entry map[string]any) {
	t.Helper()

	line, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal ndjson entry: %v", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatalf("open append file: %v", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		t.Fatalf("append ndjson entry: %v", err)
	}
}

func callLogsRead(t *testing.T, path string) readResp {
	t.Helper()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, path, nil)

	LogsRead(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var out readResp
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return out
}

func itoa64(v int64) string {
	return fmt.Sprintf("%d", v)
}

// sqliteModeSnapshot returns the permission bits of the database file and its
// -wal / -shm companions; a missing file is reported as 0.
func sqliteModeSnapshot(t *testing.T, dbPath string) map[string]os.FileMode {
	t.Helper()
	out := map[string]os.FileMode{}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Lstat(dbPath + suffix)
		if os.IsNotExist(err) {
			out[suffix] = 0
			continue
		}
		if err != nil {
			t.Fatalf("lstat %s: %v", dbPath+suffix, err)
		}
		out[suffix] = info.Mode().Perm()
	}
	return out
}

func requireSQLiteOwnerOnly(t *testing.T, dbPath string) {
	t.Helper()
	for suffix, mode := range sqliteModeSnapshot(t, dbPath) {
		if suffix != "" && mode == 0 {
			t.Fatalf("%s%s does not exist while the store is open", filepath.Base(dbPath), suffix)
		}
		if mode != 0o600 {
			t.Fatalf("%s%s mode=%04o want=0600", filepath.Base(dbPath), suffix, mode)
		}
	}
}

func requireFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", filepath.Base(path), err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode=%04o want=%04o", filepath.Base(path), got, want)
	}
}

func setTestUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

func TestSQLiteStoreCreatesOwnerOnlyFiles(t *testing.T) {
	for _, mask := range []int{0o022, 0o000} {
		t.Run(fmt.Sprintf("umask_%04o", mask), func(t *testing.T) {
			setTestUmask(t, mask)
			dir := filepath.Join(t.TempDir(), "db")
			dbPath := filepath.Join(dir, "tukuyomi.db")
			if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
				t.Fatalf("init sqlite store: %v", err)
			}
			t.Cleanup(func() { _ = InitLogsStatsStore(false, "", 0) })
			store := getLogsStatsStore()
			if err := store.UpsertConfigBlob(cacheConfigBlobKey, []byte("ALLOW prefix=/a methods=GET ttl=1\n"), "", time.Unix(1700000000, 0).UTC()); err != nil {
				t.Fatalf("upsert config blob: %v", err)
			}
			requireSQLiteOwnerOnly(t, dbPath)
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o755 {
				t.Fatalf("db dir mode=%04o want=0755 (unchanged)", info.Mode().Perm())
			}
		})
	}
}

func TestSQLiteMigrateCreatesOwnerOnlyFile(t *testing.T) {
	setTestUmask(t, 0o022)
	dbPath := filepath.Join(t.TempDir(), "db", "tukuyomi.db")
	if err := MigrateLogsStatsStoreWithBackend("db", "sqlite", dbPath, ""); err != nil {
		t.Fatalf("migrate sqlite store: %v", err)
	}
	if got := sqliteModeSnapshot(t, dbPath)[""]; got != 0o600 {
		t.Fatalf("db mode=%04o want=0600", got)
	}
}

func TestSQLiteStoreTightensExistingFiles(t *testing.T) {
	setTestUmask(t, 0o022)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tukuyomi.db")
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	dirMode := dirInfo.Mode().Perm()
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	raw := []byte("ALLOW prefix=/keep methods=GET ttl=1\n")
	if err := getLogsStatsStore().UpsertConfigBlob(cacheConfigBlobKey, raw, "", time.Unix(1700000000, 0).UTC()); err != nil {
		t.Fatalf("upsert config blob: %v", err)
	}
	if err := InitLogsStatsStore(false, "", 0); err != nil {
		t.Fatal(err)
	}

	// The state an older version leaves after a crash: the files it created
	// as 0644 (0664 for the main file under a group-friendly umask). The
	// companions must not be empty: SQLite deletes an empty -wal and creates
	// it again with the mode of the main file, which would hide a missing chmod.
	for suffix, mode := range map[string]os.FileMode{"": 0o664, "-wal": 0o644, "-shm": 0o644} {
		if suffix != "" {
			if err := os.WriteFile(dbPath+suffix, bytes.Repeat([]byte{0xAB}, 64), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(dbPath+suffix, mode); err != nil {
			t.Fatal(err)
		}
	}

	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init on existing files: %v", err)
	}
	t.Cleanup(func() { _ = InitLogsStatsStore(false, "", 0) })
	requireSQLiteOwnerOnly(t, dbPath)
	got, _, found, err := getLogsStatsStore().GetConfigBlob(cacheConfigBlobKey)
	if err != nil || !found || string(got) != string(raw) {
		t.Fatalf("data after narrowing: found=%v err=%v got=%q", found, err, got)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != dirMode {
		t.Fatalf("existing dir mode changed: want=%04o got=%v err=%v", dirMode, info, err)
	}
}

func TestSecureSQLiteDBFilesRejectsUnsafeTargets(t *testing.T) {
	setTestUmask(t, 0o022)
	dir := t.TempDir()

	if err := secureSQLiteDBFiles(dir); err == nil {
		t.Fatal("a directory must be rejected")
	}
	fifo := filepath.Join(dir, "pipe.db")
	if err := syscall.Mkfifo(fifo, 0o666); err != nil {
		t.Fatal(err)
	}
	fifoBefore, err := os.Stat(fifo)
	if err != nil {
		t.Fatal(err)
	}
	if err := secureSQLiteDBFiles(fifo); err == nil {
		t.Fatal("a named pipe must be rejected")
	}
	if info, err := os.Stat(fifo); err != nil || info.Mode() != fifoBefore.Mode() {
		t.Fatalf("named pipe mode must stay untouched: before=%v after=%v err=%v", fifoBefore.Mode(), info, err)
	}

	db := filepath.Join(dir, "a.db")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("v"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, db+"-shm"); err != nil {
		t.Fatal(err)
	}
	if err := secureSQLiteDBFiles(db); err == nil {
		t.Fatal("a symlinked -shm must be rejected")
	}
	requireFileMode(t, victim, 0o644)

	wal := filepath.Join(dir, "b.db")
	if err := os.Mkdir(wal+"-wal", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := secureSQLiteDBFiles(wal); err == nil {
		t.Fatal("a directory in place of -wal must be rejected")
	}

	dangling := filepath.Join(dir, "c.db")
	missing := filepath.Join(dir, "target.db")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	if err := secureSQLiteDBFiles(dangling); err == nil {
		t.Fatal("a dangling symlink must be rejected")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("the symlink target must not be created: %v", err)
	}
}

func TestSecureSQLiteDBFilesNarrowsCompanions(t *testing.T) {
	setTestUmask(t, 0o022)
	dir := t.TempDir()
	p := filepath.Join(dir, "x.db")
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if err := os.WriteFile(p+suffix, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := secureSQLiteDBFiles(p); err != nil {
		t.Fatalf("secure: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		requireFileMode(t, p+suffix, 0o600)
	}
	// missing companions are not an error and are not created
	q := filepath.Join(dir, "y.db")
	if err := secureSQLiteDBFiles(q); err != nil {
		t.Fatalf("secure fresh: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(q + suffix); !os.IsNotExist(err) {
			t.Fatalf("%s must not be created: %v", suffix, err)
		}
	}
}

// SQLite places -wal / -shm next to the file a symlink points to, so those are
// the companions that must be narrowed, not files next to the symlink.
func TestSecureSQLiteDBFilesNarrowsSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	linkDir := filepath.Join(dir, "link")
	for _, d := range []string{realDir, linkDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(realDir, "real.db")
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.WriteFile(target+suffix, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(linkDir, "link.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := secureSQLiteDBFiles(link); err != nil {
		t.Fatalf("secure through symlink: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		requireFileMode(t, target+suffix, 0o600)
	}
	if _, err := os.Lstat(link + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("nothing may be created next to the symlink: %v", err)
	}
}

func TestSecureSQLiteDBFilesReportsCreateFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	dir := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	p := filepath.Join(dir, "tukuyomi.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", p, "", 30); err == nil {
		t.Fatal("a database file the process cannot create must stop the start")
	} else if !strings.Contains(err.Error(), "secure db file") {
		t.Fatalf("unexpected error: %v", err)
	}
	if getLogsStatsStore() != nil {
		t.Fatal("store must stay nil after a failed start")
	}
}

// The owner gets exactly 0600, so a database file left read-only by the owner
// opens again instead of failing in SQLite.
func TestSecureSQLiteDBFilesSetsOwnerReadWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ro.db")
	if err := os.WriteFile(p, nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := secureSQLiteDBFiles(p); err != nil {
		t.Fatalf("secure: %v", err)
	}
	requireFileMode(t, p, 0o600)
}

func TestSQLiteStoreSecuresFileWhenPathHasDriverOptions(t *testing.T) {
	setTestUmask(t, 0o022)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "x.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath+"?_pragma=busy_timeout(1234)", "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = InitLogsStatsStore(false, "", 0) })
	// Canary for the driver rule the file part follows: the suffix is stripped
	// from a plain path and still reaches the driver.
	var timeout int
	if err := getLogsStatsStore().db.QueryRow(`PRAGMA busy_timeout`).Scan(&timeout); err != nil || timeout != 1234 {
		t.Fatalf("busy_timeout=%d err=%v want=1234", timeout, err)
	}
	requireSQLiteOwnerOnly(t, dbPath)
	if size, err := getLogsStatsStore().estimateDBSizeBytes(); err != nil || size <= 0 {
		t.Fatalf("db size estimate=%d err=%v want>0", size, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "?") {
			t.Fatalf("stray file %q", e.Name())
		}
	}
}

func TestSQLiteStoreRejectsNonFilePaths(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, p := range []string{
		":memory:",
		"file::memory:?cache=shared",
		"file:" + filepath.Join(t.TempDir(), "u.db"),
		"?_pragma=busy_timeout(1234)",
		filepath.Join("sub", "v.db") + "?vfs=unix-dotfile",
		filepath.Join("sub", "w.db") + "?_pragma=busy_timeout(1234)&vfs=",
		filepath.Join("sub", "q.db") + "?%zz",
	} {
		if err := InitLogsStatsStoreWithBackend("db", "sqlite", p, "", 30); err == nil {
			t.Errorf("db_path %q must be rejected", p)
		}
		if getLogsStatsStore() != nil {
			t.Errorf("store must stay nil after rejecting %q", p)
		}
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		t.Fatalf("rejected paths must leave nothing behind: %v %v", entries, err)
	}
}

func oversizedWAFEventForTest(fill string) map[string]any {
	evt := map[string]any{
		"ts":      time.Now().UTC().Format(time.RFC3339Nano),
		"service": "coraza",
		"level":   "INFO",
		"event":   "proxy_access",
		"ip":      "192.0.2.10",
		"country": "JP",
		"status":  200,
		"rule_id": 942100,
	}
	for key := range wafEventBoundedFields {
		evt[key] = fill
	}
	evt["path"] = "/" + fill
	return evt
}

func appendWAFEventForTest(t *testing.T, store *wafEventStore, evt map[string]any) {
	t.Helper()
	raw, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	if err := store.AppendWAFEventLines([][]byte{raw}); err != nil {
		t.Fatalf("AppendWAFEventLines: %v", err)
	}
}

func TestIngestWAFEventLineBoundsClientControlledFields(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	appendWAFEventForTest(t, store, oversizedWAFEventForTest(strings.Repeat("a", 100*1024)))

	var path, reqID, method, matchedVariable, rawJSON string
	if err := store.queryRow(`SELECT path, req_id, method, matched_variable, raw_json FROM waf_events`).Scan(&path, &reqID, &method, &matchedVariable, &rawJSON); err != nil {
		t.Fatalf("select row: %v", err)
	}
	for name, got := range map[string]string{"path": path, "req_id": reqID, "method": method, "matched_variable": matchedVariable} {
		if len(got) > wafEventBoundedFields[name] {
			t.Fatalf("%s column is %d bytes, want <= %d", name, len(got), wafEventBoundedFields[name])
		}
	}
	var stored map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &stored); err != nil {
		t.Fatalf("decode raw_json: %v", err)
	}
	for key, limit := range wafEventBoundedFields {
		if got := len(anyToString(stored[key])); got > limit {
			t.Fatalf("raw_json %s is %d bytes, want <= %d", key, got, limit)
		}
	}
	if got := anyToString(stored["ip"]); got != "192.0.2.10" {
		t.Fatalf("ip=%q changed", got)
	}
	if got := intValue(stored["status"]); got != 200 {
		t.Fatalf("status=%d changed", got)
	}
}

func TestIngestWAFEventLineKeepsFieldsUpToLimitUnchanged(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	evt := oversizedWAFEventForTest("x")
	for key, limit := range wafEventBoundedFields {
		evt[key] = strings.Repeat("a", limit)
	}
	raw, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	// Before the limit existed the stored JSON was the decoded event, encoded again.
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode event: %v", err)
	}
	want, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("encode event: %v", err)
	}
	if err := store.AppendWAFEventLines([][]byte{raw}); err != nil {
		t.Fatalf("AppendWAFEventLines: %v", err)
	}
	var got string
	if err := store.queryRow(`SELECT raw_json FROM waf_events`).Scan(&got); err != nil {
		t.Fatalf("select raw_json: %v", err)
	}
	if got != string(want) {
		t.Fatalf("event at the limit was changed: got %d bytes, want %d bytes", len(got), len(want))
	}
}

func TestIngestWAFEventLineCutsOnCharacterBoundary(t *testing.T) {
	for name, unit := range map[string]string{"3-byte": "あ", "4-byte": "\U0001F600"} {
		t.Run(name, func(t *testing.T) {
			store := initConfigDBStoreForTest(t)
			path := "/" + strings.Repeat(unit, 1000)
			evt := oversizedWAFEventForTest("x")
			evt["path"] = path
			appendWAFEventForTest(t, store, evt)

			var got, rawJSON string
			if err := store.queryRow(`SELECT path, raw_json FROM waf_events`).Scan(&got, &rawJSON); err != nil {
				t.Fatalf("select row: %v", err)
			}
			if !utf8.ValidString(got) || len(got) > maxDBEventFieldBytes || !strings.HasPrefix(path, got) {
				t.Fatalf("path column: valid=%v len=%d prefix=%v", utf8.ValidString(got), len(got), strings.HasPrefix(path, got))
			}
			var stored map[string]any
			if err := json.Unmarshal([]byte(rawJSON), &stored); err != nil {
				t.Fatalf("decode raw_json: %v", err)
			}
			if anyToString(stored["path"]) != got {
				t.Fatalf("raw_json path differs from the path column")
			}
		})
	}
}

func TestIngestWAFEventLineWorstCaseEscapedSize(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	// "<" is written as \u003c by encoding/json, the largest growth (6x).
	appendWAFEventForTest(t, store, oversizedWAFEventForTest(strings.Repeat("<", 100*1024)))
	var n int
	if err := store.queryRow(`SELECT LENGTH(raw_json) FROM waf_events`).Scan(&n); err != nil {
		t.Fatalf("select length: %v", err)
	}
	t.Logf("raw_json of one row with every bounded field full of '<': %d bytes", n)
	limit := 4096
	for _, fieldLimit := range wafEventBoundedFields {
		limit += fieldLimit * 6
	}
	if n > limit {
		t.Fatalf("raw_json is %d bytes, want <= %d", n, limit)
	}
}

func TestReadWAFRequestLogsFindsEventForOverlongRequestID(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	reqID := strings.Repeat("r", 5000)
	evt := oversizedWAFEventForTest("x")
	evt["req_id"] = reqID
	appendWAFEventForTest(t, store, evt)

	lines, err := store.ReadWAFRequestLogs("", reqID, "", time.Time{}, time.Time{})
	if err != nil {
		t.Fatalf("ReadWAFRequestLogs: %v", err)
	}
	if len(lines) != 1 {
		t.Fatalf("lines=%d want=1 for the full request ID", len(lines))
	}
}

func TestIngestWAFEventLineReplacesNUL(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	evt := oversizedWAFEventForTest("x")
	evt["path"] = "/a\x00b"
	evt["req_id"] = "r\x00"
	appendWAFEventForTest(t, store, evt)
	var path, reqID, rawJSON string
	if err := store.queryRow(`SELECT path, req_id, raw_json FROM waf_events`).Scan(&path, &reqID, &rawJSON); err != nil {
		t.Fatalf("select row: %v", err)
	}
	if path != "/a�b" || reqID != "r�" || strings.Contains(rawJSON, `\u0000`) {
		t.Fatalf("path=%q req_id=%q raw_json has NUL=%v", path, reqID, strings.Contains(rawJSON, `\u0000`))
	}
}

// PostgreSQL text columns reject NUL; one such event must not fail the
// events written with it.
func TestLogsStatsPostgresStoreKeepsBatchWithNUL(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("WAF_TEST_PGSQL_DSN"))
	if dsn == "" {
		t.Skip("WAF_TEST_PGSQL_DSN is not set")
	}
	if err := InitLogsStatsStoreWithBackend("db", "pgsql", "", dsn, 30); err != nil {
		t.Fatalf("init pgsql store: %v", err)
	}
	t.Cleanup(func() { _ = InitLogsStatsStore(false, "", 0) })
	store := getLogsStatsStore()
	if _, err := store.db.Exec(`DELETE FROM waf_events WHERE path IN ($1, $2)`, "/pg-nul-ok", "/pg-nul-�"); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	// Older events are pruned as they are written.
	ts := time.Now().UTC().Format(time.RFC3339)
	good := []byte(`{"ts":"` + ts + `","event":"proxy_access","path":"/pg-nul-ok","status":200}`)
	withNUL := []byte(`{"ts":"` + ts + `","event":"proxy_access","path":"/pg-nul-\u0000","status":200}`)
	if err := store.AppendWAFEventLines([][]byte{good, withNUL}); err != nil {
		t.Fatalf("AppendWAFEventLines: %v", err)
	}
	var n int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM waf_events WHERE path IN ($1, $2)`, "/pg-nul-ok", "/pg-nul-�").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Fatalf("stored %d of 2 events", n)
	}
}

// Lines that were stored before the log redacted the URL of the upstream still
// hold it.
func TestLogReadersRedactStoredUpstreamURL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	now := time.Now().UTC()
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, []map[string]any{
		{"ts": now.Add(-2 * time.Minute).Format(time.RFC3339Nano), "event": "waf_block", "req_id": "req-1", "path": "/a", "rule_id": 942100, "status": 403,
			"selected_upstream_url": "http://svc:S3CRET@127.0.0.1:8080/base?token=S3CRET"},
		{"ts": now.Add(-time.Minute).Format(time.RFC3339Nano), "event": "waf_block", "req_id": "req-2", "path": "/b", "rule_id": 942100, "status": 403,
			"selected_upstream_url": "http://[redacted]@127.0.0.1:8080/base?[redacted]"},
	})
	defer setWAFLogPathForTest(t, logPath)()
	if err := InitLogsStatsStore(true, filepath.Join(tmp, "tukuyomi.db"), 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = InitLogsStatsStore(false, "", 0) })

	for _, tc := range []struct {
		name    string
		target  string
		handler gin.HandlerFunc
		want    int
	}{
		{"read", "/logs/read?src=waf&tail=10", LogsRead, 2},
		{"read by request", "/logs/read?src=waf&req_id=req-1", LogsRead, 1},
		{"recent blocks", "/fp-tuner/recent-waf-blocks", GetFPTunerRecentWAFBlocks, 2},
		{"download", "/logs/download?src=waf", LogsDownload, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodGet, tc.target, nil)
			tc.handler(c)
			body := w.Body.Bytes()
			if w.Header().Get("Content-Type") == "application/gzip" {
				gr, err := gzip.NewReader(bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				if body, err = io.ReadAll(gr); err != nil {
					t.Fatal(err)
				}
			}
			got := string(body)
			if strings.Contains(got, "S3CRET") || strings.Count(got, "http://[redacted]@127.0.0.1:8080/base?[redacted]") != tc.want {
				t.Fatalf("status=%d body=%s", w.Code, got)
			}
			if !strings.Contains(got, `"rule_id":942100`) {
				t.Fatalf("the line lost a field: %s", got)
			}
		})
	}
}

// A search compares the stored line, so it must not find what the answer hides.
func TestLogSearchDoesNotFindRedactedURL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	now := time.Now().UTC()
	line := func(id int, url string) map[string]any {
		return map[string]any{"ts": now.Format(time.RFC3339Nano), "event": "proxy_access", "req_id": fmt.Sprintf("req-%d", id), "path": "/a?b;c", "status": 200, "selected_upstream_url": url}
	}
	// More than one batch, with the last row behind it.
	lines := []map[string]any{line(0, "http://127.0.0.1:8080/base")}
	for i := 1; i <= 501; i++ {
		lines = append(lines, line(i, "http://svc:S3CRET@127.0.0.1:8080/base?token=S3CRET"))
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, lines)
	defer setWAFLogPathForTest(t, logPath)()
	store := initConfigDBStoreForTest(t)
	download := func(query string) string {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/logs/download?src=waf&q="+query, nil)
		LogsDownload(c)
		gr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(gr)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	for query, want := range map[string]int{"s3cret": 0, "svc:s": 0, "8080/base": 502, "redacted": 501, "req-501": 1} {
		if got := strings.Count(download(query), "\n"); got != want {
			t.Errorf("q=%s: %d lines, want %d", query, got, want)
		}
	}
	// A line that an instance of the earlier version stores meanwhile.
	raw, err := json.Marshal(line(502, "http://svc:S3CRET@127.0.0.1:8080/base"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AppendWAFEventLines([][]byte{raw}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/logs/read?src=waf&tail=10&q=s3cret", nil)
	LogsRead(c)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "req-") {
		t.Errorf("read: status=%d body=%s", w.Code, w.Body.String())
	}
	if n, err := store.queryCount(`SELECT COUNT(*) FROM waf_events WHERE raw_json LIKE '%S3CRET%'`); err != nil || n != 0 {
		t.Errorf("rows with the secret=%d err=%v", n, err)
	}
}

func TestWAFLogArchiveWarnsOnBacklog(t *testing.T) {
	old := config.LogArchiveEnabled
	config.LogArchiveEnabled = true
	defer func() { config.LogArchiveEnabled = old }()
	store := initConfigDBStoreForTest(t)
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)
	now := time.Now().UTC()
	add := func(ts time.Time) {
		t.Helper()
		line := []byte(fmt.Sprintf(`{"event":"proxy_access","ts":%q,"status":200,"path":"/"}`, ts.Format(time.RFC3339Nano)))
		if err := store.AppendWAFEventLines([][]byte{line}); err != nil {
			t.Fatal(err)
		}
	}
	add(now.AddDate(0, 0, -33))
	add(now)
	if n := strings.Count(buf.String(), "tukuyomi-waf-log-archive"); n != 1 {
		t.Errorf("warnings=%d want 1: %s", n, buf.String())
	}
	if n, err := store.queryCount("SELECT COUNT(*) FROM waf_events"); err != nil || n != 2 {
		t.Fatalf("rows=%d err=%v", n, err)
	}
	store.warnIfWAFArchiveBehind(store.lastWAFArchiveCheck.Add(time.Minute - time.Nanosecond))
	if n := strings.Count(buf.String(), "tukuyomi-waf-log-archive"); n != 1 {
		t.Fatalf("throttled warnings=%d", n)
	}
	store.warnIfWAFArchiveBehind(store.lastWAFArchiveCheck.Add(time.Minute))
	if n := strings.Count(buf.String(), "tukuyomi-waf-log-archive"); n != 2 {
		t.Fatalf("repeated warnings=%d", n)
	}
	store.lastWAFArchiveCheck = time.Time{}
	if _, err := store.StatusSnapshot(filepath.Join(t.TempDir(), "missing.ndjson")); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "tukuyomi-waf-log-archive"); n != 3 {
		t.Fatalf("warnings without a log file=%d", n)
	}
	config.LogArchiveEnabled = false
	add(now.Add(time.Minute))
	if n, err := store.queryCount("SELECT COUNT(*) FROM waf_events"); err != nil || n != 2 {
		t.Fatalf("direct pruning: rows=%d err=%v", n, err)
	}
}

func TestWAFLogArchiveAllowsTimeForScheduledTask(t *testing.T) {
	old := config.LogArchiveEnabled
	config.LogArchiveEnabled = true
	defer func() { config.LogArchiveEnabled = old }()
	store := initConfigDBStoreForTest(t)
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)
	ts := time.Now().UTC().AddDate(0, 0, -31)
	line := []byte(fmt.Sprintf(`{"event":"waf_block","ts":%q,"rule_id":942100,"status":403}`, ts.Format(time.RFC3339Nano)))
	if err := store.AppendWAFEventLines([][]byte{line}); err != nil {
		t.Fatal(err)
	}
	boundary := ts.AddDate(0, 0, store.retentionDays+2)
	store.warnIfWAFArchiveBehind(boundary)
	if strings.Contains(buf.String(), "tukuyomi-waf-log-archive") {
		t.Fatalf("early warning: %s", buf.String())
	}
	store.warnIfWAFArchiveBehind(boundary.Add(time.Minute))
	if !strings.Contains(buf.String(), "tukuyomi-waf-log-archive") {
		t.Fatal("missing warning after grace period")
	}
}
