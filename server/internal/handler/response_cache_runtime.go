package handler

import (
	"bufio"
	"bytes"
	"container/list"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/cacheconf"
	"tukuyomi/internal/proxycompression"
)

const (
	responseCacheConfigBlobKey           = "cache_store"
	responseCacheConfigSchemaVersion     = 1
	defaultResponseCacheStoreDir         = "cache/response"
	defaultResponseCacheMaxBytes         = int64(2 * 1024 * 1024 * 1024)
	defaultResponseCacheMemoryMaxBytes   = int64(256 * 1024 * 1024)
	defaultResponseCacheMemoryMaxEntries = 4096
	proxyResponseCacheHeader             = "X-Tukuyomi-Cache"
	proxyResponseCacheRequestID          = "X-Request-ID"
	// Every entry has two files and a record in memory, even without a
	// body, so max_bytes also counts this much for each of them.
	proxyResponseCacheEntryOverhead = 4096
	// A store looks at this many entries for expired ones, so that its cost
	// does not grow with the number of entries.
	proxyResponseCacheExpireSample = 16
)

type responseCacheConfig struct {
	Enabled          bool   `json:"enabled"`
	StoreDir         string `json:"store_dir,omitempty"`
	MaxBytes         int64  `json:"max_bytes,omitempty"`
	MemoryEnabled    bool   `json:"memory_enabled,omitempty"`
	MemoryMaxBytes   int64  `json:"memory_max_bytes,omitempty"`
	MemoryMaxEntries int    `json:"memory_max_entries,omitempty"`
}

type preparedResponseCacheConfig struct {
	cfg  responseCacheConfig
	raw  string
	etag string
}

type responseCacheConfigConflictError struct {
	CurrentETag string
}

func (e responseCacheConfigConflictError) Error() string {
	return "conflict"
}

func (s *wafEventStore) loadActiveResponseCacheConfig() (responseCacheConfig, configVersionRecord, bool, error) {
	rec, found, err := s.loadActiveConfigVersion(responseCacheConfigBlobKey)
	if err != nil || !found {
		return responseCacheConfig{}, configVersionRecord{}, false, err
	}
	cfg, err := s.loadResponseCacheConfigVersion(rec.VersionID)
	if err != nil {
		return responseCacheConfig{}, configVersionRecord{}, false, err
	}
	return cfg, rec, true, nil
}

func (s *wafEventStore) writeResponseCacheConfigVersion(expectedETag string, cfg responseCacheConfig, source string, actor string, reason string, restoredFromVersionID int64) (configVersionRecord, responseCacheConfig, error) {
	cfg = normalizeResponseCacheConfig(cfg)
	if err := validateResponseCacheConfig(cfg); err != nil {
		return configVersionRecord{}, responseCacheConfig{}, err
	}
	raw, err := marshalResponseCacheConfig(cfg)
	if err != nil {
		return configVersionRecord{}, responseCacheConfig{}, err
	}
	rec, err := s.writeConfigVersion(
		responseCacheConfigBlobKey,
		responseCacheConfigSchemaVersion,
		expectedETag,
		source,
		actor,
		reason,
		configContentHash(string(raw)),
		restoredFromVersionID,
		func(tx *sql.Tx, versionID int64) error {
			_, err := s.txExec(tx, `INSERT INTO response_cache_config (version_id, enabled, store_dir, max_bytes, memory_enabled, memory_max_bytes, memory_max_entries) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				versionID, boolToDB(cfg.Enabled), cfg.StoreDir, cfg.MaxBytes, boolToDB(cfg.MemoryEnabled), cfg.MemoryMaxBytes, cfg.MemoryMaxEntries)
			return err
		},
	)
	if err != nil {
		return configVersionRecord{}, responseCacheConfig{}, err
	}
	return rec, cfg, nil
}

func (s *wafEventStore) loadResponseCacheConfigVersion(versionID int64) (responseCacheConfig, error) {
	var cfg responseCacheConfig
	var enabled, memoryEnabled int
	if err := s.queryRow(`SELECT enabled, store_dir, max_bytes, memory_enabled, memory_max_bytes, memory_max_entries FROM response_cache_config WHERE version_id = ?`, versionID).
		Scan(&enabled, &cfg.StoreDir, &cfg.MaxBytes, &memoryEnabled, &cfg.MemoryMaxBytes, &cfg.MemoryMaxEntries); err != nil {
		return responseCacheConfig{}, err
	}
	cfg.Enabled = boolFromDB(enabled)
	cfg.MemoryEnabled = boolFromDB(memoryEnabled)
	return normalizeResponseCacheConfig(cfg), nil
}

func loadRuntimeResponseCacheConfig(store *wafEventStore) ([]byte, configVersionRecord, bool, error) {
	cfg, rec, found, err := store.loadActiveResponseCacheConfig()
	if err != nil || found {
		if err != nil {
			return nil, configVersionRecord{}, false, err
		}
		raw, marshalErr := marshalResponseCacheConfig(cfg)
		return raw, rec, true, marshalErr
	}
	if legacyRaw, _, legacyFound, legacyErr := store.GetConfigBlob(responseCacheConfigBlobKey); legacyErr != nil {
		return nil, configVersionRecord{}, false, legacyErr
	} else if legacyFound {
		prepared, prepareErr := prepareResponseCacheRaw(string(legacyRaw))
		if prepareErr != nil {
			return nil, configVersionRecord{}, false, prepareErr
		}
		rec, _, err := store.writeResponseCacheConfigVersion("", prepared.cfg, configVersionSourceImport, "", "legacy response cache config import", 0)
		if err != nil {
			return nil, configVersionRecord{}, false, err
		}
		_ = store.DeleteConfigBlob(responseCacheConfigBlobKey)
		return []byte(prepared.raw), rec, true, nil
	}
	return nil, configVersionRecord{}, false, nil
}

func loadOrSeedResponseCacheConfig(store *wafEventStore, path string) ([]byte, configVersionRecord, bool, error) {
	raw, rec, found, err := loadRuntimeResponseCacheConfig(store)
	if err != nil || found {
		return raw, rec, found, err
	}

	prepared, err := defaultPreparedResponseCacheConfig()
	if err != nil {
		return nil, configVersionRecord{}, false, fmt.Errorf("prepare response cache seed: %w", err)
	}
	rec, _, err = store.writeResponseCacheConfigVersion("", prepared.cfg, configVersionSourceImport, "", "response cache config seed import", 0)
	if err != nil {
		return nil, configVersionRecord{}, false, err
	}
	return []byte(prepared.raw), rec, true, nil
}

func responseCacheExpectedETag(ifMatch string, currentRaw string, currentETag string) string {
	ifMatch = strings.TrimSpace(ifMatch)
	if ifMatch == "" || ifMatch == currentETag {
		return ifMatch
	}
	if currentRaw != "" && ifMatch == bypassconf.ComputeETag([]byte(currentRaw)) {
		return currentETag
	}
	return ifMatch
}

func defaultPreparedResponseCacheConfig() (preparedResponseCacheConfig, error) {
	raw, err := marshalResponseCacheConfig(normalizeResponseCacheConfig(responseCacheConfig{}))
	if err != nil {
		return preparedResponseCacheConfig{}, err
	}
	return prepareResponseCacheRaw(string(raw))
}

type responseCacheRuntime struct {
	mu         sync.RWMutex
	configPath string
	raw        string
	etag       string
	cfg        responseCacheConfig
	store      *proxyResponseCacheStore
}

type proxyResponseCacheStore struct {
	mu              sync.Mutex
	enabled         bool
	dir             string
	maxBytes        int64
	currentBytes    int64
	entries         map[string]*proxyResponseCacheEntry
	lru             *list.List
	hits            uint64
	misses          uint64
	stores          uint64
	evictions       uint64
	clears          uint64
	memEnabled      bool
	memMaxBytes     int64
	memMaxEntries   int
	memCurrentBytes int64
	memEntries      map[string]*proxyResponseCacheMemoryEntry
	memLRU          *list.List
	memHits         uint64
	memMisses       uint64
	memStores       uint64
	memEvictions    uint64
}

type proxyResponseCacheEntry struct {
	Key     string
	VaryKey string
	Status  int
	Header  http.Header
	Size    int64
	// Cost is what the entry counts against max_bytes: Size, the key and
	// the headers, and a fixed overhead.
	Cost          int64
	ExpiresAt     time.Time
	CreatedAt     time.Time
	AccessedAt    time.Time
	BodyPath      string
	element       *list.Element
	fillingMemory bool
}

type proxyResponseCacheMemoryEntry struct {
	Key        string
	Body       []byte
	Size       int64
	AccessedAt time.Time
	element    *list.Element
}

type proxyResponseCacheMeta struct {
	Key        string      `json:"key"`
	VaryKey    string      `json:"vary_key,omitempty"`
	Status     int         `json:"status"`
	Header     http.Header `json:"header"`
	Size       int64       `json:"size"`
	ExpiresAt  time.Time   `json:"expires_at"`
	CreatedAt  time.Time   `json:"created_at"`
	AccessedAt time.Time   `json:"accessed_at"`
}

type proxyResponseCacheStats struct {
	Enabled          bool   `json:"enabled"`
	StoreDir         string `json:"store_dir"`
	MaxBytes         int64  `json:"max_bytes"`
	SizeBytes        int64  `json:"size_bytes"`
	EntryCount       int    `json:"entry_count"`
	Hits             uint64 `json:"hits_total"`
	Misses           uint64 `json:"misses_total"`
	Stores           uint64 `json:"stores_total"`
	Evictions        uint64 `json:"evictions_total"`
	Clears           uint64 `json:"clears_total"`
	MemoryEnabled    bool   `json:"memory_enabled"`
	MemoryMaxBytes   int64  `json:"memory_max_bytes"`
	MemoryMaxEntries int    `json:"memory_max_entries"`
	MemorySizeBytes  int64  `json:"memory_size_bytes"`
	MemoryEntryCount int    `json:"memory_entry_count"`
	MemoryHits       uint64 `json:"memory_hits_total"`
	MemoryMisses     uint64 `json:"memory_misses_total"`
	MemoryStores     uint64 `json:"memory_stores_total"`
	MemoryEvictions  uint64 `json:"memory_evictions_total"`
}

type proxyResponseCacheClearResult struct {
	ClearedEntries int   `json:"cleared_entries"`
	ClearedBytes   int64 `json:"cleared_bytes"`
}

type proxyCacheStorePutBody struct {
	Enabled          bool   `json:"enabled"`
	StoreDir         string `json:"store_dir"`
	MaxBytes         int64  `json:"max_bytes"`
	MemoryEnabled    bool   `json:"memory_enabled"`
	MemoryMaxBytes   int64  `json:"memory_max_bytes"`
	MemoryMaxEntries int    `json:"memory_max_entries"`
}

type proxyResponseCacheLoadResult struct {
	Entry          proxyResponseCacheEntry
	Body           io.ReadCloser
	MemoryHit      bool
	populateMemory func()
}

type proxyHTTPCacheCaptureWriter struct {
	http.ResponseWriter
	status   int
	size     int64
	bodySize int64
	maxBytes int64
	tmpFile  *os.File
	tmpPath  string
	tmpErr   error
}

var (
	responseCacheRuntimeMu sync.RWMutex
	responseCacheRt        *responseCacheRuntime
)

func InitResponseCacheRuntime(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("cache store config path is required")
	}
	var raw []byte
	var dbETag string
	if store := getLogsStatsStore(); store != nil {
		dbRaw, rec, found, err := loadRuntimeResponseCacheConfig(store)
		if err != nil {
			return fmt.Errorf("read response cache config from db: %w", err)
		}
		if !found {
			return fmt.Errorf("normalized response cache config missing in db; run make db-import before removing seed files")
		}
		raw = dbRaw
		dbETag = rec.ETag
	}
	if len(raw) == 0 {
		fileRaw, err := os.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				return fmt.Errorf("read cache store config (%s): %w", path, err)
			}
			cfg := normalizeResponseCacheConfig(responseCacheConfig{})
			encoded, err := marshalResponseCacheConfig(cfg)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := bypassconf.AtomicWriteWithBackup(path, encoded); err != nil {
				return err
			}
			raw = encoded
		} else {
			raw = fileRaw
		}
	}

	prepared, err := prepareResponseCacheRaw(string(raw))
	if err != nil {
		return fmt.Errorf("invalid cache store config (%s): %w", path, err)
	}
	if dbETag == "" {
		dbETag = prepared.etag
	}
	store, err := newProxyResponseCacheStore(prepared.cfg)
	if err != nil {
		return fmt.Errorf("build response cache: %w", err)
	}

	responseCacheRuntimeMu.Lock()
	responseCacheRt = &responseCacheRuntime{
		configPath: path,
		raw:        prepared.raw,
		etag:       dbETag,
		cfg:        prepared.cfg,
		store:      store,
	}
	responseCacheRuntimeMu.Unlock()
	return nil
}

func currentResponseCacheRuntime() *responseCacheRuntime {
	responseCacheRuntimeMu.RLock()
	defer responseCacheRuntimeMu.RUnlock()
	return responseCacheRt
}

func ResponseCacheSnapshot() (raw string, etag string, cfg responseCacheConfig, stats proxyResponseCacheStats) {
	rt := currentResponseCacheRuntime()
	if rt == nil {
		cfg = normalizeResponseCacheConfig(responseCacheConfig{})
		return "", "", cfg, proxyResponseCacheStats{
			Enabled:  cfg.Enabled,
			StoreDir: cfg.StoreDir,
			MaxBytes: cfg.MaxBytes,
		}
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	stats = proxyResponseCacheStats{
		Enabled:          rt.cfg.Enabled,
		StoreDir:         rt.cfg.StoreDir,
		MaxBytes:         rt.cfg.MaxBytes,
		MemoryEnabled:    rt.cfg.MemoryEnabled,
		MemoryMaxBytes:   rt.cfg.MemoryMaxBytes,
		MemoryMaxEntries: rt.cfg.MemoryMaxEntries,
	}
	if rt.store != nil {
		stats = rt.store.Snapshot()
	}
	return rt.raw, rt.etag, rt.cfg, stats
}

func ValidateResponseCacheRaw(raw string) (responseCacheConfig, error) {
	prepared, err := prepareResponseCacheRaw(raw)
	if err != nil {
		return responseCacheConfig{}, err
	}
	return prepared.cfg, nil
}

func applyResponseCacheRaw(ifMatch string, raw string, actor string) (string, responseCacheConfig, error) {
	rt := currentResponseCacheRuntime()
	if rt == nil {
		return "", responseCacheConfig{}, fmt.Errorf("response cache runtime is not initialized")
	}
	prepared, err := prepareResponseCacheRaw(raw)
	if err != nil {
		return "", responseCacheConfig{}, err
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()

	if ifMatch = strings.TrimSpace(ifMatch); ifMatch != "" && ifMatch != rt.etag && ifMatch != bypassconf.ComputeETag([]byte(rt.raw)) {
		return "", responseCacheConfig{}, responseCacheConfigConflictError{CurrentETag: rt.etag}
	}

	prevETag := rt.etag
	prevStats := proxyResponseCacheStats{}
	if rt.store != nil {
		prevStats = rt.store.Snapshot()
	}

	store, err := requireConfigDBStore()
	if err != nil {
		return "", responseCacheConfig{}, err
	}
	candidateStore, err := newProxyResponseCacheStore(prepared.cfg)
	if err != nil {
		return "", responseCacheConfig{}, err
	}
	expectedETag := responseCacheExpectedETag(ifMatch, rt.raw, rt.etag)
	rec, cfg, err := store.writeResponseCacheConfigVersion(expectedETag, prepared.cfg, configVersionSourceApply, actor, "response cache config update", 0)
	if err != nil {
		if errors.Is(err, errConfigVersionConflict) {
			return "", responseCacheConfig{}, responseCacheConfigConflictError{CurrentETag: policyConfigConflictETag(store, responseCacheConfigBlobKey)}
		}
		return "", responseCacheConfig{}, err
	}
	prepared.cfg = cfg
	rt.store = candidateStore
	nextETag := rec.ETag

	rt.raw = prepared.raw
	rt.etag = nextETag
	rt.cfg = prepared.cfg

	if prevStats.StoreDir != "" && prevStats.StoreDir != prepared.cfg.StoreDir {
		log.Printf("[CACHE] switched internal cache dir from %s to %s", prevStats.StoreDir, prepared.cfg.StoreDir)
	}
	if prevETag != nextETag {
		log.Printf("[CACHE] internal cache config applied enabled=%t store_dir=%s max_bytes=%d", prepared.cfg.Enabled, prepared.cfg.StoreDir, prepared.cfg.MaxBytes)
	}

	return rt.etag, rt.cfg, nil
}

func ClearResponseCache() (proxyResponseCacheClearResult, error) {
	rt := currentResponseCacheRuntime()
	if rt == nil || rt.store == nil {
		return proxyResponseCacheClearResult{}, fmt.Errorf("response cache runtime is not initialized")
	}
	rt.mu.RLock()
	store := rt.store
	rt.mu.RUnlock()
	return store.Clear()
}

func SyncResponseCacheStoreStorage() error {
	rt := currentResponseCacheRuntime()
	path := ""
	if rt != nil {
		rt.mu.RLock()
		path = rt.configPath
		rt.mu.RUnlock()
	}
	if path == "" {
		return nil
	}
	if store := getLogsStatsStore(); store != nil {
		raw, rec, found, err := loadRuntimeResponseCacheConfig(store)
		if err != nil || !found {
			return err
		}
		prepared, err := prepareResponseCacheRaw(string(raw))
		if err != nil {
			return err
		}
		rt.mu.Lock()
		defer rt.mu.Unlock()
		if rt.store == nil {
			rt.store, err = newProxyResponseCacheStore(prepared.cfg)
			if err != nil {
				return err
			}
		} else if err := rt.store.Reconfigure(prepared.cfg); err != nil {
			return err
		}
		rt.raw = prepared.raw
		rt.etag = rec.ETag
		rt.cfg = prepared.cfg
		return nil
	}
	return nil
}

func GetResponseCacheStore(c *gin.Context) {
	raw, etag, cfg, stats := ResponseCacheSnapshot()
	c.JSON(http.StatusOK, gin.H{
		"etag":  etag,
		"raw":   raw,
		"store": cfg,
		"stats": stats,
	})
}

func ValidateResponseCacheStore(c *gin.Context) {
	var in struct {
		Raw string `json:"raw"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	cfg, err := ValidateResponseCacheRaw(in.Raw)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "messages": []string{err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "messages": []string{}, "store": cfg})
}

func PutResponseCacheStore(c *gin.Context) {
	ifMatch := c.GetHeader("If-Match")
	var in proxyCacheStorePutBody
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	raw, err := marshalResponseCacheConfig(normalizeResponseCacheConfig(responseCacheConfig{
		Enabled:          in.Enabled,
		StoreDir:         in.StoreDir,
		MaxBytes:         in.MaxBytes,
		MemoryEnabled:    in.MemoryEnabled,
		MemoryMaxBytes:   in.MemoryMaxBytes,
		MemoryMaxEntries: in.MemoryMaxEntries,
	}))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	etag, cfg, err := applyResponseCacheRaw(ifMatch, string(raw), adminAuditActor(c))
	if err != nil {
		var conflictErr responseCacheConfigConflictError
		if errors.As(err, &conflictErr) {
			c.JSON(http.StatusConflict, gin.H{"error": "conflict", "currentETag": conflictErr.CurrentETag})
			return
		}
		if respondIfConfigDBStoreRequired(c, err) {
			return
		}
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "messages": []string{err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "etag": etag, "store": cfg})
}

func ClearResponseCacheStore(c *gin.Context) {
	result, err := ClearResponseCache()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "clear": result})
}

func ServeProxyWithCache(c *gin.Context) {
	if c == nil || c.Request == nil {
		return
	}
	ServeProxyWithCacheHTTP(c.Writer, c.Request)
}

func ServeProxyWithCacheHTTP(w http.ResponseWriter, r *http.Request) {
	if w == nil || r == nil {
		return
	}
	stripAdminAuthCookiesFromProxyRequest(r)
	rt := currentResponseCacheRuntime()
	if rt == nil {
		ServeProxy(w, r)
		return
	}

	rt.mu.RLock()
	cfg := rt.cfg
	store := rt.store
	rt.mu.RUnlock()

	rs := cacheconf.Get()
	if !cfg.Enabled || store == nil || rs == nil {
		ServeProxy(w, r)
		return
	}
	if shouldBypassProxyResponseCache(r) {
		ServeProxy(w, r)
		return
	}

	rule := rs.MatchURL(r.Host, r.TLS != nil, r.Method, r.URL)
	if rule == nil {
		ServeProxy(w, r)
		return
	}

	vary := proxyEffectiveResponseCacheVary(rule.Vary)
	key := proxyResponseCacheKey(r, vary)
	if cached, ok := store.Load(key, r); ok {
		serveProxyCachedResponse(w, r, cached)
		return
	}
	storeKey := key
	if r.Method == http.MethodHead {
		headKey := proxyResponseCacheKeyForMethod(r, vary, http.MethodHead)
		if cached, ok := store.Load(headKey, r); ok {
			serveProxyCachedResponse(w, r, cached)
			return
		}
		storeKey = headKey
	}

	tmpFile, tmpPath, err := store.NewTempBodyFile()
	if err != nil {
		ServeProxy(w, r)
		return
	}
	cw := &proxyHTTPCacheCaptureWriter{
		ResponseWriter: w,
		maxBytes:       cfg.MaxBytes,
		tmpFile:        tmpFile,
		tmpPath:        tmpPath,
	}
	cw.Header().Set(proxyResponseCacheHeader, "MISS")
	ctx, state := withNewProxyRequestContextState(r.Context())
	r = r.WithContext(ctx)
	served := false
	defer func() {
		// The handler panicked, as http.ErrAbortHandler does.
		if !served {
			_ = cw.closeTemp()
			store.DiscardTemp(tmpPath)
		}
	}()
	ServeProxy(cw, r)
	served = true
	if cw.tmpFile == nil {
		return
	}
	aborted := state.ResponseAborted
	if !aborted && r.Context().Err() != nil {
		// A disconnect can race with the return from the final write.
		raw, present, lengthErr := nativeHTTP1ContentLength(cw.Header())
		length, err := strconv.ParseInt(raw, 10, 64)
		aborted = !present || lengthErr != nil || err != nil || length != cw.bodySize
	}
	if aborted {
		_ = cw.closeTemp()
		store.DiscardTemp(tmpPath)
		return
	}

	headerSnapshot := cw.Header().Clone()
	statusCode := cw.Status()
	bodySize := cw.bodySize
	_ = cw.closeTemp()

	if cw.tmpErr != nil || !shouldStoreProxyResponseMethod(r.Method, bodySize) || !shouldStoreProxyResponse(statusCode, headerSnapshot) {
		store.DiscardTemp(tmpPath)
		return
	}
	headerSnapshot = sanitizeProxyCachedResponseHeader(headerSnapshot, r, proxyResponseHeaderPolicySurfaceCacheStore)
	varyKey := proxyResponseCacheVaryKey(r, headerSnapshot)
	if !proxyResponseCacheVaryMatchesUpstream(state, headerSnapshot, varyKey) {
		store.DiscardTemp(tmpPath)
		return
	}
	ttl := rule.TTL
	if ttl <= 0 {
		ttl = 600
	}
	if err := store.Store(storeKey, varyKey, ttl, statusCode, headerSnapshot, tmpPath, bodySize); err != nil {
		store.DiscardTemp(tmpPath)
	}
}

func serveProxyCachedResponse(w http.ResponseWriter, r *http.Request, cached proxyResponseCacheLoadResult) {
	defer cached.Body.Close()
	if err := writeProxyCachedResponse(w, r, cached.Entry, cached.Body); err != nil {
		// The status is already sent: the response can only be aborted.
		markProxyResponseAborted(r.Context())
		logTukuyomiProxyCopyError(r, err)
	} else if cached.populateMemory != nil {
		cached.populateMemory()
	}
}

func prepareResponseCacheRaw(raw string) (preparedResponseCacheConfig, error) {
	var cfg responseCacheConfig
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return preparedResponseCacheConfig{}, err
	}
	cfg = normalizeResponseCacheConfig(cfg)
	if err := validateResponseCacheConfig(cfg); err != nil {
		return preparedResponseCacheConfig{}, err
	}
	outRaw, err := marshalResponseCacheConfig(cfg)
	if err != nil {
		return preparedResponseCacheConfig{}, err
	}
	return preparedResponseCacheConfig{
		cfg:  cfg,
		raw:  string(outRaw),
		etag: bypassconf.ComputeETag(outRaw),
	}, nil
}

func normalizeResponseCacheConfig(cfg responseCacheConfig) responseCacheConfig {
	out := cfg
	out.StoreDir = strings.TrimSpace(out.StoreDir)
	if out.StoreDir == "" {
		out.StoreDir = defaultResponseCacheStoreDir
	}
	if out.MaxBytes == 0 {
		out.MaxBytes = defaultResponseCacheMaxBytes
	}
	if out.MemoryEnabled {
		if out.MemoryMaxBytes == 0 {
			out.MemoryMaxBytes = defaultResponseCacheMemoryMaxBytes
		}
		if out.MemoryMaxEntries == 0 {
			out.MemoryMaxEntries = defaultResponseCacheMemoryMaxEntries
		}
	}
	return out
}

func validateResponseCacheConfig(cfg responseCacheConfig) error {
	if strings.TrimSpace(cfg.StoreDir) == "" {
		return fmt.Errorf("cache.store_dir is required")
	}
	if cfg.MaxBytes < 0 {
		return fmt.Errorf("cache.max_bytes must be >= 0")
	}
	if cfg.MemoryMaxBytes < 0 {
		return fmt.Errorf("cache.memory_max_bytes must be >= 0")
	}
	if cfg.MemoryMaxEntries < 0 {
		return fmt.Errorf("cache.memory_max_entries must be >= 0")
	}
	if cfg.Enabled && cfg.MaxBytes <= 0 {
		return fmt.Errorf("cache.max_bytes must be > 0 when enabled=true")
	}
	if !cfg.Enabled {
		return nil
	}
	if cfg.MemoryEnabled {
		if cfg.MemoryMaxBytes <= 0 {
			return fmt.Errorf("cache.memory_max_bytes must be > 0 when memory_enabled=true")
		}
		if cfg.MemoryMaxEntries <= 0 {
			return fmt.Errorf("cache.memory_max_entries must be > 0 when memory_enabled=true")
		}
	}
	return nil
}

func marshalResponseCacheConfig(cfg responseCacheConfig) ([]byte, error) {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func mustReadFile(path string) []byte {
	raw, _ := os.ReadFile(path)
	return raw
}

func newProxyResponseCacheStore(cfg responseCacheConfig) (*proxyResponseCacheStore, error) {
	s := &proxyResponseCacheStore{
		entries:    make(map[string]*proxyResponseCacheEntry),
		lru:        list.New(),
		memEntries: make(map[string]*proxyResponseCacheMemoryEntry),
		memLRU:     list.New(),
	}
	if err := s.Reconfigure(cfg); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *proxyResponseCacheStore) Reconfigure(cfg responseCacheConfig) error {
	cfg = normalizeResponseCacheConfig(cfg)
	if err := validateResponseCacheConfig(cfg); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !cfg.Enabled {
		s.enabled = false
		s.dir = cfg.StoreDir
		s.maxBytes = cfg.MaxBytes
		s.entries = make(map[string]*proxyResponseCacheEntry)
		s.currentBytes = 0
		s.lru = list.New()
		s.resetMemoryLocked(cfg)
		return nil
	}
	entries, currentBytes, lru, err := loadProxyResponseCacheEntries(cfg)
	if err != nil {
		return err
	}
	s.enabled = cfg.Enabled
	s.dir = cfg.StoreDir
	s.maxBytes = cfg.MaxBytes
	s.entries = entries
	s.currentBytes = currentBytes
	s.lru = lru
	s.resetMemoryLocked(cfg)
	s.enforceLimitLocked(0)
	return nil
}

func (s *proxyResponseCacheStore) Snapshot() proxyResponseCacheStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return proxyResponseCacheStats{
		Enabled:          s.enabled,
		StoreDir:         s.dir,
		MaxBytes:         s.maxBytes,
		SizeBytes:        s.currentBytes,
		EntryCount:       len(s.entries),
		Hits:             s.hits,
		Misses:           s.misses,
		Stores:           s.stores,
		Evictions:        s.evictions,
		Clears:           s.clears,
		MemoryEnabled:    s.memEnabled,
		MemoryMaxBytes:   s.memMaxBytes,
		MemoryMaxEntries: s.memMaxEntries,
		MemorySizeBytes:  s.memCurrentBytes,
		MemoryEntryCount: len(s.memEntries),
		MemoryHits:       s.memHits,
		MemoryMisses:     s.memMisses,
		MemoryStores:     s.memStores,
		MemoryEvictions:  s.memEvictions,
	}
}

func (s *proxyResponseCacheStore) Load(key string, r *http.Request) (proxyResponseCacheLoadResult, bool) {
	now := time.Now().UTC()
	s.mu.Lock()
	if !s.enabled {
		s.mu.Unlock()
		return proxyResponseCacheLoadResult{}, false
	}
	entry, ok := s.entries[key]
	if !ok {
		s.misses++
		if s.memEnabled {
			s.memMisses++
		}
		s.mu.Unlock()
		return proxyResponseCacheLoadResult{}, false
	}
	if !entry.ExpiresAt.After(now) {
		s.removeEntryLocked(entry)
		s.misses++
		if s.memEnabled {
			s.memMisses++
		}
		s.mu.Unlock()
		return proxyResponseCacheLoadResult{}, false
	}
	if entry.VaryKey != proxyResponseCacheVaryKey(r, entry.Header) {
		s.misses++
		if s.memEnabled {
			s.memMisses++
		}
		s.mu.Unlock()
		return proxyResponseCacheLoadResult{}, false
	}
	if memEntry, ok := s.memEntries[key]; ok {
		entry.AccessedAt = now
		memEntry.AccessedAt = now
		if entry.element != nil {
			s.lru.MoveToBack(entry.element)
		}
		if memEntry.element != nil {
			s.memLRU.MoveToBack(memEntry.element)
		}
		s.hits++
		s.memHits++
		result := proxyResponseCacheLoadResult{
			Entry:     cloneProxyResponseCacheEntry(entry),
			Body:      io.NopCloser(bytes.NewReader(memEntry.Body)),
			MemoryHit: true,
		}
		s.mu.Unlock()
		return result, true
	}
	path, size := entry.BodyPath, entry.Size
	s.mu.Unlock()

	// Bind the open file to the same entry before a replacement can reuse the path.
	body, err := openProxyResponseCacheBody(path, size)
	s.mu.Lock()
	current := s.entries[key]
	if err != nil || current != entry || !entry.ExpiresAt.After(time.Now().UTC()) {
		// With no file descriptor left, the body on disk is still good.
		if current == entry && !errors.Is(err, syscall.EMFILE) && !errors.Is(err, syscall.ENFILE) {
			s.removeEntryLocked(entry)
		}
		s.misses++
		if s.memEnabled {
			s.memMisses++
		}
		s.mu.Unlock()
		if body != nil {
			_ = body.Close()
		}
		return proxyResponseCacheLoadResult{}, false
	}
	now = time.Now().UTC()
	current.AccessedAt = now
	if current.element != nil {
		s.lru.MoveToBack(current.element)
	}
	s.hits++
	result := proxyResponseCacheLoadResult{Entry: cloneProxyResponseCacheEntry(entry), Body: body}
	if s.memEnabled {
		s.memMisses++
		if size <= s.memMaxBytes && r.Method != http.MethodHead && entry.Status != http.StatusNoContent {
			result.populateMemory = func() {
				s.populateMemory(entry, body)
			}
		}
	}
	s.mu.Unlock()
	return result, true
}

func openProxyResponseCacheBody(path string, size int64) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		_ = file.Close()
		if err == nil {
			err = fmt.Errorf("invalid cache body")
		}
		return nil, err
	}
	return file, nil
}

func (s *proxyResponseCacheStore) NewTempBodyFile() (*os.File, string, error) {
	s.mu.Lock()
	dir := s.dir
	s.mu.Unlock()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, "", err
	}
	f, err := os.CreateTemp(dir, ".tukuyomi-cache-body-*")
	if err != nil {
		return nil, "", err
	}
	return f, f.Name(), nil
}

func (s *proxyResponseCacheStore) DiscardTemp(path string) {
	if strings.TrimSpace(path) != "" {
		_ = os.Remove(path)
	}
}

func (s *proxyResponseCacheStore) Store(key string, varyKey string, ttl int, status int, header http.Header, bodyPath string, bodySize int64) error {
	if strings.TrimSpace(bodyPath) == "" || ttl <= 0 {
		return nil
	}
	s.mu.Lock()
	if !s.enabled {
		s.mu.Unlock()
		_ = os.Remove(bodyPath)
		return nil
	}
	cost := proxyResponseCacheEntryCost(key, varyKey, header, bodySize)
	if s.maxBytes > 0 && cost > s.maxBytes {
		s.mu.Unlock()
		_ = os.Remove(bodyPath)
		return nil
	}
	now := time.Now().UTC()
	hash := proxyResponseCacheHash(key)
	finalBodyPath := filepath.Join(s.dir, hash+".body")
	finalMetaPath := filepath.Join(s.dir, hash+".json")
	if existing, ok := s.entries[key]; ok {
		s.removeEntryLocked(existing)
	}
	s.evictExpiredLocked(now)
	s.enforceLimitLocked(cost)
	meta := proxyResponseCacheMeta{
		Key:        key,
		VaryKey:    varyKey,
		Status:     status,
		Header:     cloneProxyHeader(header),
		Size:       bodySize,
		ExpiresAt:  now.Add(time.Duration(ttl) * time.Second),
		CreatedAt:  now,
		AccessedAt: now,
	}
	if err := moveProxyResponseCacheFile(bodyPath, finalBodyPath); err != nil {
		s.mu.Unlock()
		_ = os.Remove(bodyPath)
		return err
	}
	if err := writeProxyResponseCacheMeta(finalMetaPath, meta); err != nil {
		_ = os.Remove(finalBodyPath)
		s.mu.Unlock()
		return err
	}
	entry := &proxyResponseCacheEntry{
		Key:        meta.Key,
		VaryKey:    meta.VaryKey,
		Status:     meta.Status,
		Header:     cloneProxyHeader(meta.Header),
		Size:       meta.Size,
		Cost:       cost,
		ExpiresAt:  meta.ExpiresAt,
		CreatedAt:  meta.CreatedAt,
		AccessedAt: meta.AccessedAt,
		BodyPath:   finalBodyPath,
	}
	entry.element = s.lru.PushBack(entry.Key)
	s.entries[key] = entry
	s.currentBytes += entry.Cost
	s.stores++
	fill := s.memEnabled && bodySize >= 0 && bodySize <= s.memMaxBytes
	s.mu.Unlock()
	if fill {
		if file, err := openProxyResponseCacheBody(finalBodyPath, bodySize); err == nil {
			defer file.Close()
			s.populateMemory(entry, file)
		}
	}
	return nil
}

var errResponseCacheBodyTooLarge = errors.New("body does not fit the memory cache")

func (s *proxyResponseCacheStore) populateMemory(entry *proxyResponseCacheEntry, file *os.File) {
	// Concurrent disk hits share one fill, independent of how slowly clients read.
	s.mu.Lock()
	if s.entries[entry.Key] != entry || s.memEntries[entry.Key] != nil || entry.fillingMemory {
		s.mu.Unlock()
		return
	}
	entry.fillingMemory = true
	size, limit := entry.Size, s.memMaxBytes
	s.mu.Unlock()

	var body []byte
	err := errResponseCacheBodyTooLarge
	if size >= 0 && size <= limit {
		body = make([]byte, size)
		_, err = file.ReadAt(body, 0)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry.fillingMemory = false
	now := time.Now().UTC()
	if err == nil && s.entries[entry.Key] == entry && entry.ExpiresAt.After(now) {
		s.storeMemoryLocked(entry.Key, body, now)
	}
}

func (s *proxyResponseCacheStore) Clear() (proxyResponseCacheClearResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := proxyResponseCacheClearResult{ClearedEntries: len(s.entries), ClearedBytes: s.currentBytes}
	removed := make(map[string]struct{}, len(s.entries)*2)
	for _, entry := range s.entries {
		removeProxyResponseCacheFile(entry.BodyPath, removed)
		removeProxyResponseCacheFile(proxyResponseCacheMetaPath(entry.BodyPath), removed)
	}
	if diskResult, err := clearProxyResponseCacheDirFiles(s.dir, removed); err != nil {
		return result, err
	} else {
		result.ClearedEntries += diskResult.ClearedEntries
		result.ClearedBytes += diskResult.ClearedBytes
	}
	s.entries = make(map[string]*proxyResponseCacheEntry)
	s.lru.Init()
	s.currentBytes = 0
	s.clearMemoryLocked()
	s.clears++
	if s.enabled {
		if err := os.MkdirAll(s.dir, 0o755); err != nil {
			return result, err
		}
	}
	return result, nil
}

func removeProxyResponseCacheFile(path string, removed map[string]struct{}) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	if removed != nil {
		if _, ok := removed[path]; ok {
			return
		}
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return
	}
	if removed != nil {
		removed[path] = struct{}{}
	}
}

func clearProxyResponseCacheDirFiles(dir string, removed map[string]struct{}) (proxyResponseCacheClearResult, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return proxyResponseCacheClearResult{}, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return proxyResponseCacheClearResult{}, nil
		}
		return proxyResponseCacheClearResult{}, err
	}
	var result proxyResponseCacheClearResult
	for _, entry := range entries {
		if entry.IsDir() || !isProxyResponseCacheOwnedFile(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if removed != nil {
			if _, ok := removed[path]; ok {
				continue
			}
		}
		info, statErr := entry.Info()
		if statErr != nil && !os.IsNotExist(statErr) {
			return result, statErr
		}
		if err := os.Remove(path); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return result, err
		}
		if removed != nil {
			removed[path] = struct{}{}
		}
		if strings.HasSuffix(entry.Name(), ".body") {
			result.ClearedEntries++
		}
		if statErr == nil {
			result.ClearedBytes += info.Size()
		}
	}
	return result, nil
}

func isProxyResponseCacheOwnedFile(name string) bool {
	if strings.HasPrefix(name, ".tukuyomi-cache-body-") || strings.HasPrefix(name, ".tukuyomi-cache-meta-") {
		return true
	}
	for _, suffix := range []string{".body", ".json"} {
		base, ok := strings.CutSuffix(name, suffix)
		if ok {
			return isProxyResponseCacheHashName(base)
		}
	}
	return false
}

func isProxyResponseCacheHashName(name string) bool {
	if len(name) != sha256.Size*2 {
		return false
	}
	for _, r := range name {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func loadProxyResponseCacheEntries(cfg responseCacheConfig) (map[string]*proxyResponseCacheEntry, int64, *list.List, error) {
	entries := make(map[string]*proxyResponseCacheEntry)
	lru := list.New()
	if err := os.MkdirAll(cfg.StoreDir, 0o755); err != nil {
		return nil, 0, nil, fmt.Errorf("prepare cache.store_dir: %w", err)
	}
	matches, err := filepath.Glob(filepath.Join(cfg.StoreDir, "*.json"))
	if err != nil {
		return nil, 0, nil, err
	}
	now := time.Now().UTC()
	loaded := make([]*proxyResponseCacheEntry, 0, len(matches))
	var currentBytes int64
	for _, metaPath := range matches {
		// store_dir may hold other files, which stay as they are.
		if !isProxyResponseCacheHashName(strings.TrimSuffix(filepath.Base(metaPath), ".json")) {
			continue
		}
		meta, err := readProxyResponseCacheMeta(metaPath)
		if err != nil {
			_ = os.Remove(metaPath)
			continue
		}
		if !meta.ExpiresAt.After(now) {
			_ = os.Remove(metaPath)
			_ = os.Remove(strings.TrimSuffix(metaPath, ".json") + ".body")
			continue
		}
		bodyPath := strings.TrimSuffix(metaPath, ".json") + ".body"
		if info, err := os.Lstat(bodyPath); err != nil || !info.Mode().IsRegular() || info.Size() != meta.Size {
			_ = os.Remove(metaPath)
			if err == nil && info.Mode().IsRegular() {
				_ = os.Remove(bodyPath)
			}
			continue
		}
		entry := &proxyResponseCacheEntry{
			Key:        meta.Key,
			VaryKey:    meta.VaryKey,
			Status:     meta.Status,
			Header:     cloneProxyHeader(meta.Header),
			Size:       meta.Size,
			ExpiresAt:  meta.ExpiresAt,
			CreatedAt:  meta.CreatedAt,
			AccessedAt: meta.AccessedAt,
			BodyPath:   bodyPath,
		}
		entry.Cost = proxyResponseCacheEntryCost(entry.Key, entry.VaryKey, entry.Header, entry.Size)
		loaded = append(loaded, entry)
	}
	sort.Slice(loaded, func(i, j int) bool { return loaded[i].AccessedAt.Before(loaded[j].AccessedAt) })
	for _, entry := range loaded {
		entry.element = lru.PushBack(entry.Key)
		entries[entry.Key] = entry
		currentBytes += entry.Cost
	}
	return entries, currentBytes, lru, nil
}

func readProxyResponseCacheMeta(path string) (proxyResponseCacheMeta, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return proxyResponseCacheMeta{}, err
	}
	var meta proxyResponseCacheMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return proxyResponseCacheMeta{}, err
	}
	return meta, nil
}

func writeProxyResponseCacheMeta(path string, meta proxyResponseCacheMeta) error {
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tukuyomi-cache-meta-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func proxyResponseCacheMetaPath(bodyPath string) string {
	return strings.TrimSuffix(bodyPath, ".body") + ".json"
}

func proxyResponseCacheHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func (s *proxyResponseCacheStore) removeEntryLocked(entry *proxyResponseCacheEntry) {
	if entry == nil {
		return
	}
	delete(s.entries, entry.Key)
	if entry.element != nil {
		s.lru.Remove(entry.element)
	}
	s.currentBytes -= entry.Cost
	if s.currentBytes < 0 {
		s.currentBytes = 0
	}
	s.removeMemoryByKeyLocked(entry.Key)
	_ = os.Remove(entry.BodyPath)
	_ = os.Remove(proxyResponseCacheMetaPath(entry.BodyPath))
}

// evictExpiredLocked removes the expired entries among a few of them, from
// a random place of the map. Every store looks again, and Load and the limit
// remove what remains.
func (s *proxyResponseCacheStore) evictExpiredLocked(now time.Time) {
	examined := 0
	for _, entry := range s.entries {
		if examined++; examined > proxyResponseCacheExpireSample {
			return
		}
		if !entry.ExpiresAt.After(now) {
			s.removeEntryLocked(entry)
			s.evictions++
		}
	}
}

func (s *proxyResponseCacheStore) enforceLimitLocked(additional int64) {
	if s.maxBytes <= 0 {
		return
	}
	for s.currentBytes+additional > s.maxBytes && s.lru.Len() > 0 {
		front := s.lru.Front()
		if front == nil {
			break
		}
		key, _ := front.Value.(string)
		entry := s.entries[key]
		if entry == nil {
			s.lru.Remove(front)
			continue
		}
		s.removeEntryLocked(entry)
		s.evictions++
	}
}

func cloneProxyResponseCacheEntry(entry *proxyResponseCacheEntry) proxyResponseCacheEntry {
	if entry == nil {
		return proxyResponseCacheEntry{}
	}
	return proxyResponseCacheEntry{
		Key:        entry.Key,
		VaryKey:    entry.VaryKey,
		Status:     entry.Status,
		Header:     cloneProxyHeader(entry.Header),
		Size:       entry.Size,
		Cost:       entry.Cost,
		ExpiresAt:  entry.ExpiresAt,
		CreatedAt:  entry.CreatedAt,
		AccessedAt: entry.AccessedAt,
		BodyPath:   entry.BodyPath,
	}
}

func proxyResponseCacheEntryCost(key, varyKey string, header http.Header, bodySize int64) int64 {
	cost := bodySize + proxyResponseCacheEntryOverhead + int64(len(key)+len(varyKey))
	for name, values := range header {
		for _, value := range values {
			cost += int64(len(name) + len(value))
		}
	}
	return cost
}

func cloneProxyHeader(in http.Header) http.Header {
	out := make(http.Header, len(in))
	for k, vals := range in {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func (s *proxyResponseCacheStore) resetMemoryLocked(cfg responseCacheConfig) {
	s.memEnabled = cfg.MemoryEnabled
	s.memMaxBytes = cfg.MemoryMaxBytes
	s.memMaxEntries = cfg.MemoryMaxEntries
	s.memCurrentBytes = 0
	s.memEntries = make(map[string]*proxyResponseCacheMemoryEntry)
	s.memLRU = list.New()
}

func (s *proxyResponseCacheStore) clearMemoryLocked() {
	s.memEntries = make(map[string]*proxyResponseCacheMemoryEntry)
	s.memLRU.Init()
	s.memCurrentBytes = 0
}

func (s *proxyResponseCacheStore) removeMemoryByKeyLocked(key string) {
	memEntry, ok := s.memEntries[key]
	if !ok {
		return
	}
	delete(s.memEntries, key)
	if memEntry.element != nil {
		s.memLRU.Remove(memEntry.element)
	}
	s.memCurrentBytes -= memEntry.Size
	if s.memCurrentBytes < 0 {
		s.memCurrentBytes = 0
	}
}

func (s *proxyResponseCacheStore) enforceMemoryLimitLocked(additional int64) {
	if !s.memEnabled || s.memMaxBytes <= 0 || s.memMaxEntries <= 0 {
		return
	}
	for (s.memCurrentBytes+additional > s.memMaxBytes || len(s.memEntries) >= s.memMaxEntries) && s.memLRU.Len() > 0 {
		front := s.memLRU.Front()
		if front == nil {
			break
		}
		key, _ := front.Value.(string)
		memEntry := s.memEntries[key]
		if memEntry == nil {
			s.memLRU.Remove(front)
			continue
		}
		s.removeMemoryByKeyLocked(key)
		s.memEvictions++
	}
}

func (s *proxyResponseCacheStore) storeMemoryLocked(key string, body []byte, accessedAt time.Time) {
	if !s.memEnabled || s.memMaxBytes <= 0 || s.memMaxEntries <= 0 {
		return
	}
	size := int64(len(body))
	if size > s.memMaxBytes {
		s.removeMemoryByKeyLocked(key)
		return
	}
	if existing, ok := s.memEntries[key]; ok {
		s.removeMemoryByKeyLocked(existing.Key)
	}
	s.enforceMemoryLimitLocked(size)
	entry := &proxyResponseCacheMemoryEntry{
		Key:        key,
		Body:       body,
		Size:       size,
		AccessedAt: accessedAt,
	}
	entry.element = s.memLRU.PushBack(entry.Key)
	s.memEntries[key] = entry
	s.memCurrentBytes += size
	s.memStores++
}

func shouldBypassProxyResponseCache(r *http.Request) bool {
	if r == nil {
		return true
	}
	if proxyUpgradeType(r.Header) != "" || strings.TrimSpace(r.Header.Get("Upgrade")) != "" {
		return true
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	default:
		return true
	}
	if !proxyRequestKnownBodyless(r) {
		return true
	}
	if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Cookie")) > 0 {
		return true
	}
	if hasProxyResponseCacheConditionalRequestHeader(r.Header) {
		return true
	}
	// The key has no range, so a partial response must not be stored under it.
	if strings.TrimSpace(r.Header.Get("Range")) != "" {
		return true
	}
	cacheControl := strings.ToLower(strings.Join(r.Header.Values("Cache-Control"), ","))
	if strings.Contains(cacheControl, "no-cache") || strings.Contains(cacheControl, "no-store") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Pragma")), "no-cache")
}

func stripAdminAuthCookiesFromProxyRequest(r *http.Request) {
	if r == nil || len(r.Header.Values("Cookie")) == 0 {
		return
	}
	allowCenterCookies := allowCenterAdminCookiesForProxyRequest(r)
	kept := make([]string, 0)
	changed := false
	for _, raw := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(raw, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, _, ok := strings.Cut(part, "=")
			if !ok {
				name = part
			}
			switch strings.TrimSpace(name) {
			case adminauth.SessionCookieName, adminauth.CSRFCookieName:
				changed = true
				continue
			case adminauth.CenterSessionCookieName, adminauth.CenterCSRFCookieName:
				if allowCenterCookies {
					kept = append(kept, part)
					continue
				}
				changed = true
				continue
			default:
				kept = append(kept, part)
			}
		}
	}
	if !changed {
		return
	}
	r.Header.Del("Cookie")
	if len(kept) > 0 {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func allowCenterAdminCookiesForProxyRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	classification, classOK := proxyRouteClassificationFromContext(r.Context())
	if !classOK || classification.Source != proxyRouteResolutionRoute {
		return false
	}
	routeName := strings.TrimSpace(classification.RouteName)
	switch routeName {
	case "center-manage-api", "center-ui":
	default:
		return false
	}
	selection, selectionOK := proxyRouteTransportSelectionFromContext(r.Context())
	if !selectionOK || strings.TrimSpace(selection.SelectedUpstream) != "center" {
		return false
	}
	selectedTarget, ok := normalizeCenterAdminCookieTargetURL(selection.SelectedUpstreamURL)
	if !ok {
		return false
	}
	if proxyRouteTargetIsLocalLoopback(selection.Target) {
		return true
	}
	status, err := currentEdgeDeviceAuthStatus()
	if err != nil ||
		!status.EdgeEnabled ||
		!status.DeviceAuthEnabled ||
		!status.IdentityConfigured ||
		status.EnrollmentStatus != edgeEnrollmentStatusApproved {
		return false
	}
	centerTarget, ok := normalizeCenterAdminCookieTargetURL(status.CenterURL)
	return ok && selectedTarget == centerTarget
}

func normalizeCenterAdminCookieTargetURL(raw string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil {
		return "", false
	}
	if parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	cleanPath := strings.TrimSpace(parsed.EscapedPath())
	if cleanPath != "" && cleanPath != "/" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(parsed.Host), true
}

func proxyPathHasCleanPrefix(pathValue string, prefix string) bool {
	pathValue = strings.TrimSpace(pathValue)
	prefix = strings.TrimRight(strings.TrimSpace(prefix), "/")
	return pathValue == prefix || strings.HasPrefix(pathValue, prefix+"/")
}

func hasProxyResponseCacheConditionalRequestHeader(header http.Header) bool {
	for _, name := range []string{"If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range"} {
		if strings.TrimSpace(header.Get(name)) != "" {
			return true
		}
	}
	return false
}

func shouldStoreProxyResponse(status int, header http.Header) bool {
	switch status {
	case http.StatusOK, http.StatusNonAuthoritativeInfo, http.StatusNoContent, http.StatusMovedPermanently, http.StatusFound, http.StatusNotFound, http.StatusGone:
	default:
		return false
	}
	if len(header.Values("Set-Cookie")) > 0 {
		return false
	}
	cacheControl := strings.ToLower(strings.Join(header.Values("Cache-Control"), ","))
	if strings.Contains(cacheControl, "no-store") || strings.Contains(cacheControl, "private") {
		return false
	}
	for _, name := range proxycompression.ParseVaryHeader(header.Values("Vary")) {
		if name == "*" {
			return false
		}
	}
	return true
}

func shouldStoreProxyResponseMethod(method string, bodySize int64) bool {
	switch method {
	case http.MethodGet:
		return true
	case http.MethodHead:
		return bodySize == 0
	default:
		return false
	}
}

func proxyResponseCacheKey(r *http.Request, vary []string) string {
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	return proxyResponseCacheKeyForMethod(r, vary, method)
}

func proxyResponseCacheKeyForMethod(r *http.Request, vary []string, method string) string {
	var b strings.Builder
	b.WriteString(method)
	b.WriteByte('\n')
	// A site may answer HTTP with a redirect to HTTPS.
	if r.TLS != nil {
		b.WriteString("https://")
	} else {
		b.WriteString("http://")
	}
	b.WriteString(strings.ToLower(strings.TrimSpace(r.Host)))
	b.WriteByte('\n')
	if r.URL != nil {
		b.WriteString(r.URL.RequestURI())
	}
	if len(vary) > 0 {
		b.WriteByte('\n')
		b.WriteString(proxyResponseCacheVaryHash(r, vary))
	}
	return b.String()
}

// The upstream may name more headers than the cache rule lists.
func proxyResponseCacheVaryKey(r *http.Request, responseHeader http.Header) string {
	return proxyResponseCacheVaryHash(r, proxycompression.ParseVaryHeader(responseHeader.Values("Vary")))
}

// proxyResponseCacheVaryMatchesUpstream reports whether the client's headers
// describe the response: the upstream got the same value for every header in
// Vary, and no header operation removed a name that the upstream listed.
func proxyResponseCacheVaryMatchesUpstream(state *proxyRequestContextState, responseHeader http.Header, varyKey string) bool {
	if state.CacheUpstreamRequest == nil {
		return varyKey == ""
	}
	vary := proxycompression.ParseVaryHeader(responseHeader.Values("Vary"))
	for _, name := range state.CacheUpstreamVary {
		if len(proxycompression.AppendVaryValue(vary, name)) != len(vary) {
			return false
		}
	}
	return proxyResponseCacheVaryKey(state.CacheUpstreamRequest, responseHeader) == varyKey
}

// Quote each field value separately so that the number and order of values
// count. Only the digest goes into the cache metadata.
func proxyResponseCacheVaryHash(r *http.Request, vary []string) string {
	if len(vary) == 0 {
		return ""
	}
	var b strings.Builder
	for _, headerName := range vary {
		name := http.CanonicalHeaderKey(strings.TrimSpace(headerName))
		values := r.Header.Values(name)
		switch name {
		case "Host":
			values = []string{r.Host}
		case "X-Forwarded-Host", "X-Forwarded-Proto":
			// The Gateway sets both from the host and scheme in the cache key.
			continue
		}
		fmt.Fprintf(&b, "%q:%q\n", name, values)
	}
	return proxyResponseCacheHash(b.String())
}

func writeProxyCachedResponse(w http.ResponseWriter, r *http.Request, entry proxyResponseCacheEntry, body io.Reader) error {
	dst := w.Header()
	reqID := dst.Get(proxyResponseCacheRequestID)
	for k := range dst {
		dst.Del(k)
	}
	for k, vals := range sanitizeProxyCachedResponseHeader(entry.Header, r, proxyResponseHeaderPolicySurfaceCacheReplay) {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	if reqID != "" {
		dst.Set(proxyResponseCacheRequestID, reqID)
	}
	if hit, rid := proxyContextWAFDebug(r.Context()); hit && currentProxyConfig().ExposeWAFDebugHeaders {
		dst.Set("X-WAF-Hit", "1")
		if rid != "" {
			dst.Set("X-WAF-RuleIDs", rid)
		}
	}
	dst.Set(proxyResponseCacheHeader, "HIT")
	w.WriteHeader(entry.Status)
	if r.Method == http.MethodHead || entry.Status == http.StatusNoContent {
		return nil
	}
	written, err := copyProxyResponseBody(w, io.LimitReader(body, entry.Size))
	if err == nil && written != entry.Size {
		return io.ErrUnexpectedEOF
	}
	return err
}

func copyProxyResponseBody(dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	for {
		nr, readErr := src.Read(buf)
		if nr > 0 {
			nw, writeErr := dst.Write(buf[:nr])
			written += int64(nw)
			if writeErr != nil {
				return written, writeErr
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return written, nil
			}
			return written, readErr
		}
	}
}

func moveProxyResponseCacheFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(src)
}

func (w *proxyHTTPCacheCaptureWriter) WriteHeader(status int) {
	if w == nil {
		return
	}
	if isProxyInformationalResponse(status) {
		// Only the final status is captured.
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *proxyHTTPCacheCaptureWriter) Write(data []byte) (int, error) {
	if w == nil {
		return 0, http.ErrHandlerTimeout
	}
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.tmpFile != nil && w.maxBytes > 0 && int64(len(data)) > w.maxBytes-w.bodySize {
		_ = w.closeTemp()
		_ = os.Remove(w.tmpPath)
	}
	if w.tmpFile != nil {
		if _, err := w.tmpFile.Write(data); err != nil && w.tmpErr == nil {
			w.tmpErr = err
		}
	}
	n, err := w.ResponseWriter.Write(data)
	w.size += int64(n)
	w.bodySize += int64(n)
	return n, err
}

func (w *proxyHTTPCacheCaptureWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *proxyHTTPCacheCaptureWriter) ReadFrom(r io.Reader) (int64, error) {
	if w == nil || r == nil {
		return 0, nil
	}
	return copyProxyResponseBody(w, r)
}

func (w *proxyHTTPCacheCaptureWriter) Status() int {
	if w == nil {
		return 0
	}
	if w.status != 0 {
		return w.status
	}
	if statusWriter, ok := w.ResponseWriter.(interface{ Status() int }); ok {
		return statusWriter.Status()
	}
	return 0
}

func (w *proxyHTTPCacheCaptureWriter) Size() int {
	if w == nil {
		return 0
	}
	if w.size > 0 {
		if w.size > int64(^uint(0)>>1) {
			return int(^uint(0) >> 1)
		}
		return int(w.size)
	}
	if sizeWriter, ok := w.ResponseWriter.(interface{ Size() int }); ok {
		return sizeWriter.Size()
	}
	return 0
}

func (w *proxyHTTPCacheCaptureWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *proxyHTTPCacheCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacker not supported")
	}
	return hijacker.Hijack()
}

func (w *proxyHTTPCacheCaptureWriter) Push(target string, opts *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, opts)
}

func (w *proxyHTTPCacheCaptureWriter) closeTemp() error {
	if w.tmpFile == nil {
		return nil
	}
	err := w.tmpFile.Close()
	w.tmpFile = nil
	return err
}
