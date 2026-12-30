package handler

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/config"
	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/eventasync"
	"tukuyomi/internal/requestmeta"
)

var (
	logDirWAF = "logs/waf"

	logFiles = map[string]string{
		"waf": filepath.Join(logDirWAF, "waf-events.ndjson"),
	}

	readChunkSize   = int64(64 * 1024)
	maxLinesPerRead = 200
	maxBytesPerRead = int64(512 * 1024)

	defaultStatsScanLines  = 5000
	maxStatsScanLines      = 50000
	defaultStatsRangeHours = 24
	maxStatsRangeHours     = 14 * 24
	statsTopN              = 5
	statsSecurityTopN      = 8
	maxLogSearchQueryBytes = 256
	maxLogSearchTerms      = 8
)

const (
	wafEventAsyncQueueSize = 8192
	wafEventAsyncBatchSize = 64
)

type wafEventAsyncSink = eventasync.Sink
type wafEventAsyncWriter = eventasync.Writer
type wafEventAsyncStatusSnapshot = eventasync.StatusSnapshot

var (
	wafEventAsyncStats                         = eventasync.NewStats()
	runtimeWAFEventAsyncSink wafEventAsyncSink = newWAFEventAsyncWriter(wafEventAsyncQueueSize, wafEventAsyncBatchSize)

	wafEventAsyncWarningMu        sync.Mutex
	lastWAFEventAsyncWriteWarning time.Time
	lastWAFEventAsyncDropWarning  time.Time
)

func newWAFEventAsyncWriter(queueSize int, batchSize int) *wafEventAsyncWriter {
	return eventasync.NewWriter(queueSize, batchSize, wafEventAsyncStats, writeWAFEventAsyncBatch, logWAFEventAsyncWriteWarning)
}

func writeWAFEventAsyncBatch(raws [][]byte) error {
	if len(raws) == 0 {
		return nil
	}
	for _, raw := range raws {
		log.Println(string(raw))
		var evt map[string]any
		if err := json.Unmarshal(raw, &evt); err == nil {
			ObserveNotificationLogEvent(evt)
		}
	}
	if err := appendEncodedEventsToDB(raws); err != nil {
		return err
	}
	return nil
}

func logWAFEventAsyncWriteWarning(err error) {
	wafEventAsyncWarningMu.Lock()
	defer wafEventAsyncWarningMu.Unlock()

	now := time.Now()
	if now.Sub(lastWAFEventAsyncWriteWarning) < time.Second {
		return
	}
	lastWAFEventAsyncWriteWarning = now
	log.Printf("[WAF_EVENT][WARN] async event append failed: %v", err)
}

func logWAFEventAsyncDropWarning() {
	wafEventAsyncWarningMu.Lock()
	defer wafEventAsyncWarningMu.Unlock()

	now := time.Now()
	if now.Sub(lastWAFEventAsyncDropWarning) < time.Second {
		return
	}
	lastWAFEventAsyncDropWarning = now
	log.Printf("[WAF_EVENT][WARN] async event queue full; dropped event")
}

func enqueueEncodedWAFEvent(raw []byte) {
	if len(raw) == 0 {
		return
	}
	if runtimeWAFEventAsyncSink != nil && runtimeWAFEventAsyncSink.Enqueue(raw) {
		return
	}
	wafEventAsyncStats.AddDropped()
	logWAFEventAsyncDropWarning()
}

func emitProxyAccessLogEvent(evt map[string]any) {
	emitJSONLogAndAppendEvent(evt)
}

func WAFEventAsyncStatusSnapshot() wafEventAsyncStatusSnapshot {
	queueCurrent := 0
	queueCapacity := 0
	if writer, ok := runtimeWAFEventAsyncSink.(*wafEventAsyncWriter); ok && writer != nil {
		queueCurrent = writer.QueueCurrent()
		queueCapacity = writer.QueueCapacity()
	}
	return wafEventAsyncStats.Snapshot(queueCurrent, queueCapacity)
}

func FlushWAFEventAsync(ctx context.Context) error {
	if runtimeWAFEventAsyncSink == nil {
		return nil
	}
	return runtimeWAFEventAsyncSink.Flush(ctx)
}

func ShutdownWAFEventAsync(ctx context.Context) error {
	if runtimeWAFEventAsyncSink == nil {
		return nil
	}
	return runtimeWAFEventAsyncSink.Shutdown(ctx)
}

func FlushProxyAccessLogAsync(ctx context.Context) error {
	return FlushWAFEventAsync(ctx)
}

func ShutdownProxyAccessLogAsync(ctx context.Context) error {
	return ShutdownWAFEventAsync(ctx)
}

type logLine map[string]any

type lineIndex struct {
	Offsets []int64
	Size    int64
	ModTime time.Time
}

var (
	idxMu  sync.RWMutex
	fileIx = map[string]*lineIndex{}
)

type readResp struct {
	Lines      []logLine `json:"lines"`
	NextCursor *int64    `json:"next_cursor,omitempty"`
	PageStart  *int64    `json:"page_start,omitempty"`
	PageEnd    *int64    `json:"page_end,omitempty"`
	HasMore    bool      `json:"has_more"`
	HasPrev    bool      `json:"has_prev"`
	HasNext    bool      `json:"has_next"`
}

type statsBucket struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

type statsSeriesPoint struct {
	BucketStart string `json:"bucket_start"`
	Count       int    `json:"count"`
}

type securityFamilyBucket struct {
	Family string `json:"family"`
	Label  string `json:"label"`
	Count  int    `json:"count"`
}

type securityBlockBucket struct {
	Family string `json:"family"`
	Event  string `json:"event"`
	Key    string `json:"key"`
	Label  string `json:"label"`
	Count  int    `json:"count"`
}

type securitySeriesPoint struct {
	BucketStart  string `json:"bucket_start"`
	Total        int    `json:"total"`
	WAF          int    `json:"waf"`
	RateLimit    int    `json:"rate_limit"`
	CountryBlock int    `json:"country_block"`
	RouteAccess  int    `json:"route_access"`
	BotDefense   int    `json:"bot_defense"`
	Semantic     int    `json:"semantic"`
	IPReputation int    `json:"ip_reputation"`
}

type wafBlockStats struct {
	Last1h          int                `json:"last_1h"`
	Last24h         int                `json:"last_24h"`
	TotalInScan     int                `json:"total_in_scan"`
	TopRuleIDs24h   []statsBucket      `json:"top_rule_ids_24h"`
	TopPaths24h     []statsBucket      `json:"top_paths_24h"`
	TopCountries24h []statsBucket      `json:"top_countries_24h"`
	SeriesHourly    []statsSeriesPoint `json:"series_hourly"`
}

type securityBlockStats struct {
	Last1h            int                    `json:"last_1h"`
	Last24h           int                    `json:"last_24h"`
	TotalInScan       int                    `json:"total_in_scan"`
	ByFamily24h       []securityFamilyBucket `json:"by_family_24h"`
	ByFamilyRange     []securityFamilyBucket `json:"by_family_range"`
	TopBlocks24h      []securityBlockBucket  `json:"top_blocks_24h"`
	TopBlocksRange    []securityBlockBucket  `json:"top_blocks_range"`
	TopPaths24h       []statsBucket          `json:"top_paths_24h"`
	TopPathsRange     []statsBucket          `json:"top_paths_range"`
	TopCountries24h   []statsBucket          `json:"top_countries_24h"`
	TopCountriesRange []statsBucket          `json:"top_countries_range"`
	SeriesHourly      []securitySeriesPoint  `json:"series_hourly"`
}

type logsStatsResp struct {
	GeneratedAt     string             `json:"generated_at"`
	ScannedLines    int                `json:"scanned_lines"`
	RangeHours      int                `json:"range_hours"`
	OldestScannedTS string             `json:"oldest_scanned_ts,omitempty"`
	NewestScannedTS string             `json:"newest_scanned_ts,omitempty"`
	WAFBlock        wafBlockStats      `json:"waf_block"`
	SecurityBlocks  securityBlockStats `json:"security_blocks"`
}

func LogsRead(c *gin.Context) {
	src := c.Query("src")
	path, ok := logFiles[src]
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid src"})
		return
	}
	path = resolveLogPath(src, path)
	var store *wafEventStore
	if src == "waf" {
		store = getLogsStatsStore()
		if store == nil {
			respondConfigDBStoreRequired(c)
			return
		}
	}

	tail := clampInt(mustAtoiDefault(c.Query("tail"), 30), 1, maxLinesPerRead)
	dir := c.DefaultQuery("dir", "")
	reqIDFilter := strings.TrimSpace(c.Query("req_id"))
	var cursor *int64
	if v := c.Query("cursor"); v != "" {
		off := mustAtoi64Default(v, 0)
		cursor = &off
	}
	countryFilter := requestmeta.NormalizeCountryFilter(c.Query("country"))
	searchQuery, err := normalizeLogSearchQuery(c.Query("q"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	from, to, err := parseLogQueryTimeRange(c, false)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if reqIDFilter != "" && searchQuery != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "q cannot be combined with req_id"})
		return
	}

	if reqIDFilter != "" {
		var (
			lines []logLine
		)
		if src == "waf" {
			lines, err = store.ReadWAFRequestLogs(path, reqIDFilter, countryFilter, from, to)
		} else {
			lines, err = readByRequestID(path, reqIDFilter, countryFilter)
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				c.JSON(http.StatusOK, readResp{Lines: nil, NextCursor: nil, HasMore: false})
				return
			}

			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		normalizeLogLines(lines)
		pageStart := int64(0)
		pageEnd := int64(len(lines))
		c.JSON(http.StatusOK, readResp{
			Lines:      lines,
			NextCursor: &pageEnd,
			PageStart:  &pageStart,
			PageEnd:    &pageEnd,
			HasMore:    false,
			HasPrev:    false,
			HasNext:    false,
		})
		return
	}

	var (
		lines            []logLine
		nextCur          *int64
		hasPrev, hasNext bool
	)
	if src == "waf" {
		lines, nextCur, hasPrev, hasNext, err = store.ReadWAFLogs(path, tail, cursor, dir, countryFilter, searchQuery, from, to)
	} else {
		if searchQuery != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "q is supported only for waf logs"})
			return
		}
		lines, nextCur, hasPrev, hasNext, err = readByLine(path, tail, cursor, dir)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			c.JSON(http.StatusOK, readResp{Lines: nil, NextCursor: nil, HasMore: false})
			return
		}

		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	normalizeLogLines(lines)
	pageStart, pageEnd := computePageBounds(dir, nextCur, len(lines))
	lines = filterLinesByCountry(lines, countryFilter)

	resp := readResp{
		Lines:      lines,
		NextCursor: nextCur,
		PageStart:  pageStart,
		PageEnd:    pageEnd,
		HasPrev:    hasPrev,
		HasNext:    hasNext,
	}

	if dir == "prev" {
		resp.HasMore = hasPrev
	} else {
		resp.HasMore = hasNext
	}

	c.JSON(http.StatusOK, resp)
}

func LogsDownload(c *gin.Context) {
	src := c.Query("src")
	path, ok := logFiles[src]
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid src"})
		return
	}
	path = resolveLogPath(src, path)
	var store *wafEventStore
	if src == "waf" {
		store = getLogsStatsStore()
		if store == nil {
			respondConfigDBStoreRequired(c)
			return
		}
	}

	from, to, err := parseLogQueryTimeRange(c, true)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	countryFilter := requestmeta.NormalizeCountryFilter(c.Query("country"))
	searchQuery, err := normalizeLogSearchQuery(c.Query("q"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.Header("Content-Type", "application/gzip")
	filename := fmt.Sprintf("%s-%s.ndjson.gz", src, time.Now().Format("20060102"))
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	c.Header("X-Content-Type-Options", "nosniff")

	gw := gzip.NewWriter(c.Writer)
	defer gw.Close()

	if src == "waf" {
		if err := store.DownloadWAFLogs(path, gw, from, to, countryFilter, searchQuery); err != nil {
			c.Status(http.StatusInternalServerError)
		}
		return
	}

	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64*1024)
	for {
		b, err := br.ReadBytes('\n')
		if len(b) > 0 {
			// The search must not find what the line hides.
			b = redactRawLogLine(bytes.TrimSpace(b))
			var m map[string]any
			if json.Unmarshal(b, &m) == nil {
				if ts, ok := m["ts"].(string); ok && tsInRange(ts, from, to) && requestmeta.CountryMatchesFilter(m["country"], countryFilter) && logRawMatchesSearch(b, searchQuery) {
					if _, err := gw.Write(append(b, '\n')); err != nil {
						break
					}
				}
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}

			break
		}
	}
}

func parseLogQueryTimeRange(c *gin.Context, defaultOpenEndToNow bool) (time.Time, time.Time, error) {
	fromStr := strings.TrimSpace(c.Query("from"))
	toStr := strings.TrimSpace(c.Query("to"))
	var (
		from time.Time
		to   time.Time
		err  error
	)
	if fromStr != "" {
		from, err = parseLogQueryTime(fromStr)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid from")
		}
	}
	if toStr != "" {
		to, err = parseLogQueryTime(toStr)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid to")
		}
	}
	if toStr == "" && defaultOpenEndToNow {
		to = time.Now().UTC().Add(time.Second)
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(to) {
		return time.Time{}, time.Time{}, fmt.Errorf("from must be before to")
	}
	return from, to, nil
}

func parseLogQueryTime(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func normalizeLogSearchQuery(raw string) (string, error) {
	query := strings.TrimSpace(raw)
	if query == "" {
		return "", nil
	}
	if len(query) > maxLogSearchQueryBytes {
		return "", fmt.Errorf("q is too long: max %d bytes", maxLogSearchQueryBytes)
	}
	if len(logSearchTerms(query)) > maxLogSearchTerms {
		return "", fmt.Errorf("q has too many terms: max %d", maxLogSearchTerms)
	}
	return query, nil
}

func logSearchTerms(query string) []string {
	return strings.Fields(strings.ToLower(strings.TrimSpace(query)))
}

func logRawMatchesSearch(raw []byte, query string) bool {
	terms := logSearchTerms(query)
	if len(terms) == 0 {
		return true
	}
	haystack := strings.ToLower(string(raw))
	for _, term := range terms {
		if !strings.Contains(haystack, term) {
			return false
		}
	}
	return true
}

func LogsStats(c *gin.Context) {
	path, ok := logFiles["waf"]
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "waf log source is not configured"})
		return
	}
	path = resolveLogPath("waf", path)

	rangeHours := clampInt(mustAtoiDefault(c.Query("hours"), defaultStatsRangeHours), 1, maxStatsRangeHours)
	now := time.Now().UTC()
	store := getLogsStatsStore()
	if store == nil {
		respondConfigDBStoreRequired(c)
		return
	}
	resp, err := store.BuildLogsStats(path, rangeHours, now)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func parseLogTS(raw any) (time.Time, bool) {
	ts := strings.TrimSpace(logFieldString(raw))
	if ts == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func logFieldString(raw any) string {
	if raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case int:
		return strconv.Itoa(v)
	case int32:
		return strconv.FormatInt(int64(v), 10)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", raw)
	}
}

func normalizeStatsRuleID(raw any) string {
	v := strings.TrimSpace(logFieldString(raw))
	if v == "" || v == "<nil>" {
		return "UNKNOWN"
	}
	return v
}

func normalizeStatsRuleIDForEvent(event string, fields map[string]any) string {
	ruleID := normalizeStatsRuleID(fields["rule_id"])
	if ruleID != "UNKNOWN" {
		return ruleID
	}
	switch strings.TrimSpace(event) {
	case "rate_limited":
		return firstNonEmptyStatsValue(fields["policy_id"], fields["key_by"])
	case "country_block":
		return requestmeta.NormalizeCountryFromAny(fields["country"])
	case "proxy_route_access_block":
		return firstNonEmptyStatsValue(fields["reason"], fields["selected_route"])
	case "proxy_request_path_block":
		return firstNonEmptyStatsValue(fields["reason"])
	case "ip_reputation":
		return firstNonEmptyStatsValue(fields["host_scope"])
	case "bot_challenge", "bot_quarantine":
		return firstNonEmptyStatsValue(fields["flow_policy"], fields["action"], fields["mode"])
	case "semantic_anomaly":
		return firstNonEmptyStatsValue(fields["action"], fields["provider_attack_family"], fields["path_class"])
	default:
		return ruleID
	}
}

func firstNonEmptyStatsValue(values ...any) string {
	for _, value := range values {
		v := strings.TrimSpace(logFieldString(value))
		if v != "" && v != "<nil>" {
			return v
		}
	}
	return "UNKNOWN"
}

func securityBlockFamilyForEvent(event string, status int) string {
	switch strings.TrimSpace(event) {
	case "waf_block":
		return "waf"
	case "rate_limited":
		return "rate_limit"
	case "country_block":
		return "country_block"
	case "proxy_route_access_block", "proxy_request_path_block":
		return "route_access"
	case "ip_reputation":
		return "ip_reputation"
	case "bot_challenge", "bot_quarantine":
		return "bot_defense"
	case "semantic_anomaly":
		if status > 0 {
			return "semantic"
		}
	}
	return ""
}

func securityFamilyLabel(family string) string {
	switch family {
	case "waf":
		return "WAF"
	case "rate_limit":
		return "Rate Limit"
	case "country_block":
		return "Country Block"
	case "route_access":
		return "Route Access"
	case "bot_defense":
		return "Bot Defense"
	case "semantic":
		return "Semantic Security"
	case "ip_reputation":
		return "IP Reputation"
	default:
		return family
	}
}

func orderedSecurityFamilyBuckets(counts map[string]int) []securityFamilyBucket {
	order := []string{"waf", "rate_limit", "country_block", "route_access", "bot_defense", "semantic", "ip_reputation"}
	out := make([]securityFamilyBucket, 0, len(order))
	for _, family := range order {
		count := counts[family]
		if count == 0 {
			continue
		}
		out = append(out, securityFamilyBucket{
			Family: family,
			Label:  securityFamilyLabel(family),
			Count:  count,
		})
	}
	return out
}

func buildSecurityBlockLabel(event string, ruleID string) (string, string, string, string) {
	family := securityBlockFamilyForEvent(event, 1)
	key := strings.TrimSpace(ruleID)
	if key == "" || key == "UNKNOWN" {
		key = event
	}
	label := event
	if key != "" && key != event && key != "UNKNOWN" {
		label = fmt.Sprintf("%s (%s)", event, key)
	}
	return family, event, key, label
}

func normalizeStatsPath(raw any) string {
	v := strings.TrimSpace(logFieldString(raw))
	if v == "" || v == "<nil>" {
		return "/"
	}
	if !strings.HasPrefix(v, "/") {
		return "/"
	}
	return v
}

func topBuckets(in map[string]int, n int) []statsBucket {
	if len(in) == 0 || n <= 0 {
		return []statsBucket{}
	}
	out := make([]statsBucket, 0, len(in))
	for k, c := range in {
		out = append(out, statsBucket{Key: k, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Key < out[j].Key
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func statsHourlyRange(now time.Time, rangeHours int) (time.Time, time.Time) {
	end := now.UTC().Truncate(time.Hour).Add(time.Hour)
	start := end.Add(-time.Duration(rangeHours) * time.Hour)
	return start, end
}

func buildHourlySeries(start, end time.Time, counts map[int64]int) []statsSeriesPoint {
	if !start.Before(end) {
		return []statsSeriesPoint{}
	}
	out := make([]statsSeriesPoint, 0, int(end.Sub(start)/time.Hour))
	for t := start; t.Before(end); t = t.Add(time.Hour) {
		out = append(out, statsSeriesPoint{
			BucketStart: t.Format(time.RFC3339),
			Count:       counts[t.Unix()],
		})
	}
	return out
}

func buildSecurityHourlySeries(start, end time.Time, counts map[int64]map[string]int) []securitySeriesPoint {
	if !start.Before(end) {
		return []securitySeriesPoint{}
	}
	out := make([]securitySeriesPoint, 0, int(end.Sub(start)/time.Hour))
	for t := start; t.Before(end); t = t.Add(time.Hour) {
		bucketCounts := counts[t.Unix()]
		point := securitySeriesPoint{
			BucketStart:  t.Format(time.RFC3339),
			WAF:          bucketCounts["waf"],
			RateLimit:    bucketCounts["rate_limit"],
			CountryBlock: bucketCounts["country_block"],
			RouteAccess:  bucketCounts["route_access"],
			BotDefense:   bucketCounts["bot_defense"],
			Semantic:     bucketCounts["semantic"],
			IPReputation: bucketCounts["ip_reputation"],
		}
		point.Total = point.WAF + point.RateLimit + point.CountryBlock + point.RouteAccess + point.BotDefense + point.Semantic + point.IPReputation
		out = append(out, point)
	}
	return out
}

func resolveLogPath(src, current string) string {
	if src == "waf" {
		if p := strings.TrimSpace(config.LogFile); p != "" {
			return p
		}
		return current
	}
	if current == "" {
		return current
	}
	if _, err := os.Stat(current); err == nil {
		return current
	}
	return current
}

func buildOrUpdateIndex(path string) (*lineIndex, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}

	idxMu.Lock()
	defer idxMu.Unlock()

	li := fileIx[path]
	if li == nil || fi.Size() < li.Size || fi.ModTime().After(li.ModTime) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()

		br := bufio.NewReaderSize(f, 128*1024)
		var offs []int64
		offs = append(offs, 0)
		var pos int64
		for {
			b, err := br.ReadBytes('\n')
			if len(b) > 0 {
				pos += int64(len(b))
				offs = append(offs, pos)
			}

			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}

				return nil, err
			}
		}

		li = &lineIndex{Offsets: offs, Size: fi.Size(), ModTime: fi.ModTime()}
		fileIx[path] = li

		return li, nil
	}

	if fi.Size() > li.Size {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()

		if _, err := f.Seek(li.Size, io.SeekStart); err != nil {
			return nil, err
		}

		br := bufio.NewReaderSize(f, 128*1024)
		pos := li.Size
		for {
			b, err := br.ReadBytes('\n')
			if len(b) > 0 {
				pos += int64(len(b))
				li.Offsets = append(li.Offsets, pos)
			}

			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}

				return nil, err
			}
		}

		li.Size = fi.Size()
		li.ModTime = fi.ModTime()
	}

	return li, nil
}

func readByLine(path string, tail int, cursor *int64, dir string) ([]logLine, *int64, bool, bool, error) {
	li, err := buildOrUpdateIndex(path)
	if err != nil {
		return nil, nil, false, false, err
	}

	totalMarks := len(li.Offsets)
	if totalMarks == 0 {
		z := int64(0)
		return nil, &z, false, false, nil
	}
	totalLines := totalMarks - 1

	var cur int
	if cursor == nil {
		if tail > totalLines {
			cur = 0
		} else {
			cur = totalLines - tail
		}
	} else {
		cur = int(*cursor)
		if cur < 0 {
			cur = 0
		}
		if cur > totalLines {
			cur = totalLines
		}
	}

	var start, end int
	switch dir {
	case "prev":
		start, end = maxInt(cur-tail, 0), cur
	case "next", "":
		start, end = cur, minInt(cur+tail, totalLines)
	default:
		return nil, nil, false, false, fmt.Errorf("invalid dir")
	}

	if start >= end {
		nextCur := int64(end)
		return []logLine{}, &nextCur, start > 0, end < totalLines, nil
	}

	byteStart := li.Offsets[start]
	byteEnd := li.Offsets[end]
	size := byteEnd - byteStart

	f, err := os.Open(path)
	if err != nil {
		return nil, nil, false, false, err
	}
	defer f.Close()

	if _, err := f.Seek(byteStart, io.SeekStart); err != nil {
		return nil, nil, false, false, err
	}

	buf := make([]byte, size)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, nil, false, false, err
	}

	br := bufio.NewReaderSize(bytes.NewReader(buf), 64*1024)
	out := make([]logLine, 0, tail)
	for {
		b, err := br.ReadBytes('\n')
		if len(b) > 0 {
			var m map[string]any
			if json.Unmarshal(trimLastNewline(b), &m) == nil {
				out = append(out, m)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, nil, false, false, err
		}
	}

	var nextCur int64
	if dir == "prev" {
		nextCur = int64(start)
	} else {
		nextCur = int64(end)
	}
	hasPrev := start > 0
	hasNext := end < totalLines
	return out, &nextCur, hasPrev, hasNext, nil
}

func readByRequestID(path string, reqIDFilter string, countryFilter string) ([]logLine, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64*1024)
	out := make([]logLine, 0, 8)
	for {
		b, err := br.ReadBytes('\n')
		if len(b) > 0 {
			var m map[string]any
			if json.Unmarshal(trimLastNewline(b), &m) == nil {
				if strings.TrimSpace(anyToString(m["req_id"])) == reqIDFilter && requestmeta.CountryMatchesFilter(m["country"], countryFilter) {
					out = append(out, m)
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		ti, okI := parseLogTS(out[i]["ts"])
		tj, okJ := parseLogTS(out[j]["ts"])
		switch {
		case okI && okJ:
			return ti.Before(tj)
		case okI:
			return true
		case okJ:
			return false
		default:
			return i < j
		}
	})

	return out, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}

	if v > hi {
		return hi
	}

	return v
}

func clamp64(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}

	if v > hi {
		return hi
	}

	return v
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}

	return b
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}

	return b
}

func mustAtoiDefault(s string, d int) int {
	if s == "" {
		return d
	}

	i, _ := strconv.Atoi(s)
	if i == 0 {
		return d
	}

	return i
}

func mustAtoi64Default(s string, d int64) int64 {
	if s == "" {
		return d
	}

	i, _ := strconv.ParseInt(s, 10, 64)
	if i == 0 {
		return d
	}

	return i
}

func tsInRange(ts string, from, to time.Time) bool {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}

	if !from.IsZero() && t.Before(from) {
		return false
	}

	if !to.IsZero() && !t.Before(to) {
		return false
	}

	return true
}

func filterLinesByCountry(lines []logLine, filter string) []logLine {
	if filter == "" {
		return lines
	}

	out := make([]logLine, 0, len(lines))
	for _, line := range lines {
		if requestmeta.CountryMatchesFilter(line["country"], filter) {
			out = append(out, line)
		}
	}

	return out
}

const loggedUpstreamURLKey = "selected_upstream_url"

// redactLoggedUpstreamURL covers the lines that were stored while the log still
// took the URL of the upstream as configured.
func redactLoggedUpstreamURL(line logLine) {
	if raw, ok := line[loggedUpstreamURLKey].(string); ok {
		line[loggedUpstreamURLKey] = edgeconfigsnapshot.RedactURL(raw)
	}
}

// redactRawLogLine is redactLoggedUpstreamURL for a stored line.
func redactRawLogLine(raw []byte) []byte {
	if !bytes.Contains(raw, []byte(loggedUpstreamURLKey)) {
		return raw
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var line logLine
	if err := decoder.Decode(&line); err != nil {
		return raw
	}
	before, _ := line[loggedUpstreamURLKey].(string)
	redactLoggedUpstreamURL(line)
	if line[loggedUpstreamURLKey] == before {
		return raw
	}
	out, err := json.Marshal(line)
	if err != nil {
		return raw
	}
	return out
}

func normalizeLogLines(lines []logLine) {
	for _, line := range lines {
		redactLoggedUpstreamURL(line)
		line["country"] = requestmeta.NormalizeCountryFromAny(line["country"])
	}
}

func computePageBounds(dir string, nextCur *int64, lineCount int) (*int64, *int64) {
	if nextCur == nil {
		return nil, nil
	}

	n := int64(lineCount)
	switch dir {
	case "prev":
		start := *nextCur
		end := start + n
		return &start, &end
	default:
		end := *nextCur
		start := max64(0, end-n)
		return &start, &end
	}
}

func bytesSplitKeep(b []byte, sep byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == sep {
			out = append(out, b[start:i+1])
			start = i + 1
		}
	}

	if start < len(b) {
		out = append(out, b[start:])
	}

	return out
}

func trimLastNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		return b[:len(b)-1]
	}

	return b
}
