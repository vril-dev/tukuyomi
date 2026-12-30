package handler

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	oteltrace "go.opentelemetry.io/otel/trace"

	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/logredact"
	"tukuyomi/internal/observability"
	"tukuyomi/internal/proxyaccesslog"
	"tukuyomi/internal/proxycompression"
	"tukuyomi/internal/proxydiscovery"
	"tukuyomi/internal/proxyerror"
	"tukuyomi/internal/proxytransportmetrics"
	"tukuyomi/internal/runtimefiles"
	"tukuyomi/internal/spool"
)

const (
	defaultProxyDialTimeoutSec           = 5
	defaultProxyResponseHeaderTimeoutSec = 10
	defaultProxyIdleConnTimeoutSec       = 90
	defaultProxyUpstreamKeepAliveSec     = 30
	defaultProxyExpectContinueSec        = 1
	defaultProxyMaxIdleConns             = 100
	defaultProxyMaxIdleConnsPerHost      = 100
	defaultProxyMaxConnsPerHost          = 600
	defaultProxyHealthCheckIntervalSec   = 15
	defaultProxyHealthCheckTimeoutSec    = 2
	defaultProxyHealthCheckBodyLimit     = 64 * 1024
	defaultProxyDiscoveryRefreshSec      = 10
	defaultProxyDiscoveryTimeoutMS       = 1000
	defaultProxyDiscoveryMaxTargets      = 32
	maxProxyDiscoveryRefreshSec          = 3600
	maxProxyDiscoveryTimeoutMS           = 10000
	maxProxyDiscoveryTargets             = 256

	proxyHTTP2ModeDefault      = "default"
	proxyHTTP2ModeForceAttempt = "force_attempt"
	proxyHTTP2ModeH2C          = "h2c_prior_knowledge"
)

type ProxyResponseCompressionConfig = proxycompression.Config

var supportedProxyResponseCompressionAlgorithms = proxycompression.SupportedAlgorithms()

var proxyTransportLatencyBucketsSeconds = proxytransportmetrics.DefaultLatencyBucketsSeconds()

const (
	proxyTransportErrorKindTransport   = proxytransportmetrics.ErrorKindTransport
	proxyTransportErrorKindStatus      = proxytransportmetrics.ErrorKindStatus
	proxyTransportErrorKindUnavailable = proxytransportmetrics.ErrorKindUnavailable

	proxyTransportRetryReasonTransport   = proxytransportmetrics.RetryReasonTransport
	proxyTransportRetryReasonStatus      = proxytransportmetrics.RetryReasonStatus
	proxyTransportRetryReasonUnavailable = proxytransportmetrics.RetryReasonUnavailable

	proxyTransportPassiveFailureReasonTransport = proxytransportmetrics.PassiveFailureReasonTransport
	proxyTransportPassiveFailureReasonStatus    = proxytransportmetrics.PassiveFailureReasonStatus

	proxyTransportCircuitStateClosed   = proxytransportmetrics.CircuitStateClosed
	proxyTransportCircuitStateHalfOpen = proxytransportmetrics.CircuitStateHalfOpen
	proxyTransportCircuitStateOpen     = proxytransportmetrics.CircuitStateOpen
)

type proxyTransportMetrics = proxytransportmetrics.Metrics
type proxyTransportMetricsSnapshot = proxytransportmetrics.Snapshot
type proxyTransportUpstreamMetricsSnapshot = proxytransportmetrics.UpstreamSnapshot

func newProxyTransportMetrics() *proxyTransportMetrics {
	return proxytransportmetrics.New()
}

func proxyTransportMetricLabelsSet(labels []string) map[string]struct{} {
	return proxytransportmetrics.LabelsSet(labels)
}

func proxyTransportMetricsUpstreamLabel(name string, target *url.URL, managed bool) string {
	return proxytransportmetrics.UpstreamLabel(name, target, managed)
}

type proxyDNSLookup = proxydiscovery.DNSLookup
type defaultProxyDNSLookup = proxydiscovery.DefaultDNSLookup
type proxyDiscoveryRuntimeState = proxydiscovery.State

var proxyDNSLookupProvider proxyDNSLookup = defaultProxyDNSLookup{}

func proxyDiscoveryConfig(in ProxyDiscoveryConfig) proxydiscovery.Config {
	return proxydiscovery.Config{
		Type:               in.Type,
		Hostname:           in.Hostname,
		Scheme:             in.Scheme,
		Port:               in.Port,
		RecordTypes:        append([]string(nil), in.RecordTypes...),
		Service:            in.Service,
		Proto:              in.Proto,
		Name:               in.Name,
		RefreshIntervalSec: in.RefreshIntervalSec,
		TimeoutMS:          in.TimeoutMS,
		MaxTargets:         in.MaxTargets,
	}
}

func proxyDiscoveryUpstream(in ProxyUpstream) proxydiscovery.Upstream {
	return proxydiscovery.Upstream{
		Name:      in.Name,
		Enabled:   in.Enabled,
		Discovery: proxyDiscoveryConfig(in.Discovery),
	}
}

func proxyDiscoveryUpstreams(cfg ProxyRulesConfig) []proxydiscovery.Upstream {
	upstreams := proxyConfiguredUpstreams(cfg)
	out := make([]proxydiscovery.Upstream, 0, len(upstreams))
	for _, upstream := range upstreams {
		out = append(out, proxyDiscoveryUpstream(upstream))
	}
	return out
}

func proxyConfigHasDiscovery(cfg ProxyRulesConfig) bool {
	return proxydiscovery.HasDiscovery(proxyDiscoveryUpstreams(cfg))
}

func proxyDiscoveryStatesInitial(cfg ProxyRulesConfig) map[string]proxyDiscoveryRuntimeState {
	return proxydiscovery.StatesInitial(proxyDiscoveryUpstreams(cfg), proxyDNSLookupProvider)
}

func refreshProxyDiscoveryStates(cfg ProxyRulesConfig, prev map[string]proxyDiscoveryRuntimeState, now time.Time, force bool, lookup proxyDNSLookup) map[string]proxyDiscoveryRuntimeState {
	return proxydiscovery.RefreshStates(proxyDiscoveryUpstreams(cfg), prev, now, force, lookup)
}

func resolveProxyDiscoveryUpstream(upstream ProxyUpstream, prev proxyDiscoveryRuntimeState, now time.Time) proxyDiscoveryRuntimeState {
	return proxydiscovery.ResolveUpstream(proxyDiscoveryUpstream(upstream), prev, now, proxyDNSLookupProvider)
}

func lookupProxyDiscoveryTargets(ctx context.Context, cfg ProxyDiscoveryConfig) ([]string, error) {
	return proxydiscovery.LookupTargets(ctx, proxyDiscoveryConfig(cfg), proxyDNSLookupProvider)
}

func proxyDiscoveryRecordTypeFlags(recordTypes []string) (allowA bool, allowAAAA bool) {
	return proxydiscovery.RecordTypeFlags(recordTypes)
}

func proxyDiscoveryURL(scheme string, host string, port int) string {
	return proxydiscovery.URL(scheme, host, port)
}

func proxyDiscoverySource(cfg ProxyDiscoveryConfig) string {
	return proxydiscovery.Source(proxyDiscoveryConfig(cfg))
}

func uniqueProxyStrings(in []string) []string {
	return proxydiscovery.UniqueStrings(in)
}

func proxyDiscoveryNextRefreshDelay(states map[string]proxyDiscoveryRuntimeState, now time.Time) time.Duration {
	return proxydiscovery.NextRefreshDelay(states, now)
}

func proxyDiscoveryStatusSnapshot(states map[string]proxyDiscoveryRuntimeState) []upstreamDiscoveryStatus {
	snapshot := proxydiscovery.StatusSnapshot(states)
	if len(snapshot) == 0 {
		return nil
	}
	out := make([]upstreamDiscoveryStatus, 0, len(snapshot))
	for _, state := range snapshot {
		out = append(out, upstreamDiscoveryStatus{
			UpstreamName:  state.UpstreamName,
			Type:          state.Type,
			Source:        state.Source,
			Targets:       append([]string(nil), state.Targets...),
			TargetCount:   state.TargetCount,
			LastLookupAt:  formatProxyTime(state.LastLookupAt),
			LastSuccessAt: formatProxyTime(state.LastSuccessAt),
			LastFailureAt: formatProxyTime(state.LastFailureAt),
			LastError:     state.LastError,
			NextRefreshAt: formatProxyTime(state.NextRefreshAt),
		})
	}
	return out
}

type ProxyRulesConfig struct {
	Upstreams                      []ProxyUpstream                   `json:"upstreams,omitempty"`
	BackendPools                   []ProxyBackendPool                `json:"backend_pools,omitempty"`
	LoadBalancingStrategy          string                            `json:"load_balancing_strategy,omitempty"`
	HashPolicy                     string                            `json:"hash_policy,omitempty"`
	HashKey                        string                            `json:"hash_key,omitempty"`
	Routes                         []ProxyRoute                      `json:"routes,omitempty"`
	DefaultRoute                   *ProxyDefaultRoute                `json:"default_route,omitempty"`
	DialTimeout                    int                               `json:"dial_timeout"`
	ResponseHeaderTimeout          int                               `json:"response_header_timeout"`
	IdleConnTimeout                int                               `json:"idle_conn_timeout"`
	UpstreamKeepAliveSec           int                               `json:"upstream_keepalive_sec"`
	MaxIdleConns                   int                               `json:"max_idle_conns"`
	MaxIdleConnsPerHost            int                               `json:"max_idle_conns_per_host"`
	MaxConnsPerHost                int                               `json:"max_conns_per_host"`
	ForceHTTP2                     bool                              `json:"force_http2"`
	H2CUpstream                    bool                              `json:"h2c_upstream"`
	DisableCompression             bool                              `json:"disable_compression"`
	ExposeWAFDebugHeaders          bool                              `json:"expose_waf_debug_headers"`
	EmitUpstreamNameRequestHeader  bool                              `json:"emit_upstream_name_request_header"`
	AccessLogMode                  string                            `json:"access_log_mode,omitempty"`
	ResponseCompression            ProxyResponseCompressionConfig    `json:"response_compression"`
	ExpectContinueTimeout          int                               `json:"expect_continue_timeout"`
	ResponseHeaderSanitize         ProxyResponseHeaderSanitizeConfig `json:"response_header_sanitize,omitempty"`
	TLSInsecureSkipVerify          bool                              `json:"tls_insecure_skip_verify"`
	TLSCABundle                    string                            `json:"tls_ca_bundle,omitempty"`
	TLSMinVersion                  string                            `json:"tls_min_version,omitempty"`
	TLSMaxVersion                  string                            `json:"tls_max_version,omitempty"`
	TLSClientCert                  string                            `json:"tls_client_cert"`
	TLSClientKey                   string                            `json:"tls_client_key"`
	RetryAttempts                  int                               `json:"retry_attempts,omitempty"`
	RetryBackoffMS                 int                               `json:"retry_backoff_ms,omitempty"`
	RetryPerTryTimeoutMS           int                               `json:"retry_per_try_timeout_ms,omitempty"`
	RetryStatusCodes               []int                             `json:"retry_status_codes,omitempty"`
	RetryMethods                   []string                          `json:"retry_methods,omitempty"`
	PassiveHealthEnabled           bool                              `json:"passive_health_enabled,omitempty"`
	PassiveFailureThreshold        int                               `json:"passive_failure_threshold,omitempty"`
	PassiveUnhealthyStatusCodes    []int                             `json:"passive_unhealthy_status_codes,omitempty"`
	CircuitBreakerEnabled          bool                              `json:"circuit_breaker_enabled,omitempty"`
	CircuitBreakerOpenSec          int                               `json:"circuit_breaker_open_sec,omitempty"`
	CircuitBreakerHalfOpenRequests int                               `json:"circuit_breaker_half_open_requests,omitempty"`

	BufferRequestBody      bool  `json:"buffer_request_body"`
	MaxResponseBufferBytes int64 `json:"max_response_buffer_bytes"`
	FlushIntervalMS        int   `json:"flush_interval_ms"`

	HealthCheckPath              string            `json:"health_check_path"`
	HealthCheckInterval          int               `json:"health_check_interval_sec"`
	HealthCheckTimeout           int               `json:"health_check_timeout_sec"`
	HealthCheckHeaders           map[string]string `json:"health_check_headers,omitempty"`
	HealthCheckExpectedBody      string            `json:"health_check_expected_body,omitempty"`
	HealthCheckExpectedBodyRegex string            `json:"health_check_expected_body_regex,omitempty"`
	ErrorHTMLFile                string            `json:"error_html_file"`
	ErrorRedirectURL             string            `json:"error_redirect_url"`

	responseHeaderSanitizePolicy proxyResponseHeaderSanitizePolicy    `json:"-"`
	routeOrder                   []int                                `json:"-"`
	upstreamCandidates           map[string]proxyRouteTargetCandidate `json:"-"`
}

type ProxyUpstreamTLSConfig struct {
	ServerName string `json:"server_name,omitempty"`
	CABundle   string `json:"ca_bundle,omitempty"`
	MinVersion string `json:"min_version,omitempty"`
	MaxVersion string `json:"max_version,omitempty"`
	ClientCert string `json:"client_cert,omitempty"`
	ClientKey  string `json:"client_key,omitempty"`
}

type ProxyUpstream struct {
	Name           string                 `json:"name,omitempty"`
	URL            string                 `json:"url,omitempty"`
	Weight         int                    `json:"weight,omitempty"`
	Enabled        bool                   `json:"enabled"`
	HTTP2Mode      string                 `json:"http2_mode,omitempty"`
	TLS            ProxyUpstreamTLSConfig `json:"tls,omitempty"`
	Discovery      ProxyDiscoveryConfig   `json:"discovery,omitempty"`
	Generated      bool                   `json:"-"`
	GeneratedKind  string                 `json:"-"`
	ProviderClass  string                 `json:"-"`
	ManagedByVhost string                 `json:"-"`
}

type ProxyDiscoveryConfig struct {
	Type               string   `json:"type,omitempty"`
	Hostname           string   `json:"hostname,omitempty"`
	Scheme             string   `json:"scheme,omitempty"`
	Port               int      `json:"port,omitempty"`
	RecordTypes        []string `json:"record_types,omitempty"`
	Service            string   `json:"service,omitempty"`
	Proto              string   `json:"proto,omitempty"`
	Name               string   `json:"name,omitempty"`
	RefreshIntervalSec int      `json:"refresh_interval_sec,omitempty"`
	TimeoutMS          int      `json:"timeout_ms,omitempty"`
	MaxTargets         int      `json:"max_targets,omitempty"`
}

const (
	proxyUpstreamGeneratedKindNone             = ""
	proxyUpstreamGeneratedKindVhostTarget      = "vhost_target"
	proxyUpstreamGeneratedKindSiteTarget       = "site_target"
	proxyUpstreamGeneratedKindDiscoveredTarget = "discovered_target"

	proxyUpstreamProviderClassDirect       = "direct"
	proxyUpstreamProviderClassVhostManaged = "vhost_managed"
	proxyUpstreamProviderClassDiscovered   = "discovered"
)

func proxyUpstreamProviderClass(upstream ProxyUpstream) string {
	if strings.TrimSpace(upstream.ProviderClass) != "" {
		return upstream.ProviderClass
	}
	if upstream.Generated {
		return proxyUpstreamProviderClassVhostManaged
	}
	return proxyUpstreamProviderClassDirect
}

func proxyUpstreamIsDirect(upstream ProxyUpstream) bool {
	return proxyUpstreamProviderClass(upstream) == proxyUpstreamProviderClassDirect
}

func proxyUpstreamIsVhostManaged(upstream ProxyUpstream) bool {
	return proxyUpstreamProviderClass(upstream) == proxyUpstreamProviderClassVhostManaged
}

type proxyTransportTLSConfig struct {
	InsecureSkipVerify bool
	CABundle           string
	MinVersion         string
	MaxVersion         string
	ServerName         string
	ClientCert         string
	ClientKey          string
}

type proxyTransportProfile struct {
	HTTP2Mode string
	TLS       proxyTransportTLSConfig
}

type proxyRulesPreparedUpdate struct {
	cfg          ProxyRulesConfig
	effectiveCfg ProxyRulesConfig
	target       *url.URL
	raw          string
	etag         string
	errRes       proxyerror.Response
}

type proxyRulesConflictError struct {
	CurrentETag string
}

func (e proxyRulesConflictError) Error() string {
	return "conflict"
}

type proxyRollbackEntry struct {
	Raw       string `json:"raw"`
	ETag      string `json:"etag,omitempty"`
	Timestamp string `json:"timestamp"`
}

type proxyRuntime struct {
	mu            sync.RWMutex
	configPath    string
	raw           string
	etag          string
	cfg           ProxyRulesConfig
	effectiveCfg  ProxyRulesConfig
	target        *url.URL
	proxyEngine   http.Handler
	transport     *dynamicProxyTransport
	health        *upstreamHealthMonitor
	errRes        proxyerror.Response
	versionID     int64
	rollbackMax   int
	rollbackStack []proxyRollbackEntry
}

var (
	proxyRuntimeMu sync.RWMutex
	proxyRt        *proxyRuntime
)

func InitProxyRuntime(configPath string, rollbackMax int) error {
	path := strings.TrimSpace(configPath)
	if path == "" {
		return fmt.Errorf("proxy config path is required")
	}
	prepared, versionID, err := loadProxyRulesStartupPrepared(path)
	if err != nil {
		return err
	}

	health, err := newUpstreamHealthMonitor(prepared.effectiveCfg)
	if err != nil {
		return fmt.Errorf("build upstream health monitor: %w", err)
	}
	transport, err := newDynamicProxyTransport(prepared.effectiveCfg, health)
	if err != nil {
		health.Close()
		return fmt.Errorf("build proxy transport: %w", err)
	}
	flushInterval := time.Duration(prepared.effectiveCfg.FlushIntervalMS) * time.Millisecond
	engine, err := newProxyEngine(transport, config.ProxyEngineMode, flushInterval)
	if err != nil {
		health.Close()
		closeIdleProxyRoundTripper(transport)
		return err
	}

	rt := &proxyRuntime{
		configPath:    path,
		raw:           prepared.raw,
		etag:          prepared.etag,
		cfg:           prepared.cfg,
		effectiveCfg:  prepared.effectiveCfg,
		target:        prepared.target,
		proxyEngine:   engine,
		transport:     transport,
		errRes:        prepared.errRes,
		versionID:     versionID,
		rollbackMax:   clampProxyRollbackMax(rollbackMax),
		rollbackStack: make([]proxyRollbackEntry, 0, clampProxyRollbackMax(rollbackMax)),
	}
	rt.health = health
	proxyaccesslog.SetRuntimeMode(prepared.effectiveCfg.AccessLogMode)

	proxyRuntimeMu.Lock()
	previous := proxyRt
	proxyRt = rt
	proxyRuntimeMu.Unlock()
	if previous != nil {
		previous.health.Close()
	}

	emitProxyConfigApplied("proxy transport initialized", prepared.effectiveCfg)
	emitProxyTLSInsecureWarning(prepared.effectiveCfg)
	return nil
}

func loadProxyRulesStartupPrepared(path string) (proxyRulesPreparedUpdate, int64, error) {
	if store := getLogsStatsStore(); store != nil {
		cfg, rec, found, err := store.loadActiveProxyConfig()
		if err != nil {
			return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("read normalized proxy config from db: %w", err)
		}
		if found {
			startupSites := currentSiteConfig()
			startupVhosts := currentVhostConfig()
			sanitizedCfg, sanitized := sanitizeLegacyGeneratedProxyRouteTargets(cfg, startupSites, startupVhosts)
			prepared, err := prepareProxyRulesRawWithSitesAndVhosts(mustJSON(sanitizedCfg), startupSites, startupVhosts)
			if err != nil {
				return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("invalid normalized proxy config: %w", err)
			}
			if sanitized {
				rec, err = store.writeProxyConfigVersion(rec.ETag, prepared.cfg, configVersionSourceApply, "", "remove legacy generated proxy route targets", 0)
				if err != nil {
					return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("persist sanitized proxy config: %w", err)
				}
			}
			prepared.etag = rec.ETag
			return prepared, rec.VersionID, nil
		}

		dbRaw, _, found, err := store.GetConfigBlob(proxyRulesConfigBlobKey)
		if err != nil {
			return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("read legacy proxy_rules blob: %w", err)
		}
		if found {
			prepared, err := prepareProxyRulesRaw(string(dbRaw))
			if err != nil {
				return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("invalid legacy proxy config: %w", err)
			}
			rec, err = store.writeProxyConfigVersion("", prepared.cfg, configVersionSourceImport, "", "legacy proxy import", 0)
			if err != nil {
				return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("import normalized proxy config: %w", err)
			}
			_ = store.DeleteConfigBlob(proxyRulesConfigBlobKey)
			prepared.etag = rec.ETag
			return prepared, rec.VersionID, nil
		}
		return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("normalized proxy config missing in db; run make db-import before removing seed files")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("read proxy config (%s): %w", path, err)
	}
	prepared, err := prepareProxyRulesRaw(string(raw))
	if err != nil {
		return proxyRulesPreparedUpdate{}, 0, fmt.Errorf("invalid proxy config (%s): %w", path, err)
	}
	return prepared, 0, nil
}

func sanitizeLegacyGeneratedProxyRouteTargets(cfg ProxyRulesConfig, sites SiteConfigFile, vhosts VhostConfigFile) (ProxyRulesConfig, bool) {
	configuredDirectNames := make(map[string]struct{}, len(cfg.Upstreams))
	for _, upstream := range cfg.Upstreams {
		if proxyUpstreamIsConfiguredDirect(upstream) {
			if name := strings.TrimSpace(upstream.Name); name != "" {
				configuredDirectNames[name] = struct{}{}
			}
		}
	}
	generatedNames := make(map[string]struct{})
	for _, upstream := range generatedVhostUpstreams(vhosts) {
		if name := strings.TrimSpace(upstream.Name); name != "" {
			if _, configured := configuredDirectNames[name]; configured {
				continue
			}
			generatedNames[name] = struct{}{}
		}
	}
	for _, upstream := range siteGeneratedUpstreams(sites) {
		if name := strings.TrimSpace(upstream.Name); name != "" {
			if _, configured := configuredDirectNames[name]; configured {
				continue
			}
			generatedNames[name] = struct{}{}
		}
	}
	if len(generatedNames) == 0 {
		return cfg, false
	}

	out := cfg
	changed := false
	removedPools := make(map[string]struct{})
	if len(cfg.BackendPools) > 0 {
		pools := make([]ProxyBackendPool, 0, len(cfg.BackendPools))
		for _, pool := range cfg.BackendPools {
			next := pool
			if len(pool.Members) > 0 {
				members := make([]string, 0, len(pool.Members))
				for _, member := range pool.Members {
					if _, generated := generatedNames[strings.TrimSpace(member)]; generated {
						changed = true
						continue
					}
					members = append(members, member)
				}
				next.Members = members
			}
			if len(next.Members) == 0 && len(pool.Members) > 0 {
				removedPools[strings.TrimSpace(pool.Name)] = struct{}{}
				changed = true
				continue
			}
			pools = append(pools, next)
		}
		out.BackendPools = pools
	}

	if len(cfg.Routes) > 0 {
		routes := make([]ProxyRoute, 0, len(cfg.Routes))
		for _, route := range cfg.Routes {
			if proxyRouteActionReferencesGeneratedTarget(route.Action, generatedNames, removedPools) {
				changed = true
				continue
			}
			routes = append(routes, route)
		}
		out.Routes = routes
	}

	if cfg.DefaultRoute != nil && proxyRouteActionReferencesGeneratedTarget(cfg.DefaultRoute.Action, generatedNames, removedPools) {
		out.DefaultRoute = nil
		changed = true
	}

	return out, changed
}

func proxyRouteActionReferencesGeneratedTarget(action ProxyRouteAction, generatedNames map[string]struct{}, removedPools map[string]struct{}) bool {
	if _, generated := generatedNames[strings.TrimSpace(action.Upstream)]; generated {
		return true
	}
	if _, generated := generatedNames[strings.TrimSpace(action.CanaryUpstream)]; generated {
		return true
	}
	if _, removed := removedPools[strings.TrimSpace(action.BackendPool)]; removed {
		return true
	}
	return false
}

func rewriteTukuyomiProxyRequest(in *http.Request, out *http.Request) *http.Request {
	if in == nil || out == nil {
		return out
	}
	cfg := currentProxyConfig()
	target := currentProxyTarget()
	selection, selectionOK := proxyRouteTransportSelectionFromContext(in.Context())
	classification, classOK := proxyRouteClassificationFromContext(in.Context())
	if selectionOK && selection.Target != nil {
		target = selection.Target
	}
	if target == nil {
		target, _ = proxyPrimaryTarget(currentProxyConfig())
	}
	rewrittenPath := in.URL.Path
	rewrittenRawPath := in.URL.RawPath
	if classOK {
		rewrittenPath = classification.RewrittenPath
		rewrittenRawPath = classification.RewrittenRawPath
	}
	rewrittenQuery := in.URL.RawQuery
	if classOK {
		rewrittenQuery = classification.RewrittenQuery
	}
	rewriteProxyOutgoingURL(out, target, rewrittenPath, rewrittenRawPath, rewrittenQuery)
	setTukuyomiProxyXForwarded(out.Header, in)
	out.Header.Del(proxyObservabilityUpstreamNameHeader)
	outboundHost := in.Host
	if selectionOK && strings.TrimSpace(selection.RewrittenHost) != "" {
		outboundHost = selection.RewrittenHost
	}
	out.Host = outboundHost
	if classOK || selectionOK {
		if classOK {
			applyProxyRouteHeaders(out.Header, classification.RequestHeaderOps)
		}
		if cfg.EmitUpstreamNameRequestHeader && selectionOK && selection.HealthKey != "" {
			if upstreamName := strings.TrimSpace(selection.SelectedUpstream); upstreamName != "" {
				out.Header.Set(proxyObservabilityUpstreamNameHeader, upstreamName)
			}
		}
		originalCtx := out.Context()
		ctx := originalCtx
		if classOK {
			ctx = withProxyRouteClassification(ctx, classification)
		}
		if selectionOK {
			ctx = withProxyRouteTransportSelection(ctx, selection)
		}
		if selectionOK && selection.HealthKey != "" {
			ctx = withProxySelectedUpstream(ctx, selection.HealthKey)
		}
		if ctx != originalCtx {
			out = out.WithContext(ctx)
		}
	}
	return out
}

func handleProxyRoundTripError(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() == context.Canceled {
		markProxyResponseAborted(r.Context())
		return
	}
	currentProxyErrorResponse().Write(w, r)
	evt := map[string]any{
		"ts":       time.Now().UTC().Format(time.RFC3339Nano),
		"service":  "coraza",
		"level":    "ERROR",
		"event":    "proxy_error",
		"path":     requestPath(r),
		"trace_id": observability.TraceIDFromContext(r.Context()),
		"ip":       requestRemoteIP(r),
		"status":   proxyResponseStatus(w, http.StatusBadGateway),
		"error":    err.Error(),
	}
	appendProxyRequestContextLogFields(evt, r)
	appendProxyRouteLogFields(evt, r)
	appendProxyTransferLogFields(evt, r, w)
	emitJSONLogAndAppendEvent(evt)
	log.Printf("[PROXY][ERROR] upstream unavailable method=%s path=%s err=%v", r.Method, r.URL.Path, err)
}

func proxyRuntimeInstance() *proxyRuntime {
	proxyRuntimeMu.RLock()
	defer proxyRuntimeMu.RUnlock()
	return proxyRt
}

func currentProxyTarget() *url.URL {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return nil
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if rt.target == nil {
		return nil
	}
	out := *rt.target
	return &out
}

func currentProxyConfig() ProxyRulesConfig {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return normalizeProxyRulesConfig(ProxyRulesConfig{})
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.effectiveCfg
}

type proxyResponseSanitizeWriter struct {
	http.ResponseWriter
	req     *http.Request
	applied bool
}

func wrapProxyResponseSanitizeWriter(w http.ResponseWriter, req *http.Request) http.ResponseWriter {
	if w == nil || req == nil {
		return w
	}
	if _, ok := w.(*proxyResponseSanitizeWriter); ok {
		return w
	}
	return &proxyResponseSanitizeWriter{ResponseWriter: w, req: req}
}

func (w *proxyResponseSanitizeWriter) ensure() {
	if w.applied {
		return
	}
	w.applied = true
	sanitizeProxyResponseHeaderMapInPlace(w.Header(), w.req, proxyResponseHeaderPolicySurfaceLive)
}

func (w *proxyResponseSanitizeWriter) WriteHeader(statusCode int) {
	if isProxyInformationalResponse(statusCode) {
		sanitizeProxyResponseHeaderMapInPlace(w.Header(), w.req, proxyResponseHeaderPolicySurfaceLive)
		w.ResponseWriter.WriteHeader(statusCode)
		return
	}
	w.ensure()
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *proxyResponseSanitizeWriter) Write(p []byte) (int, error) {
	w.ensure()
	return w.ResponseWriter.Write(p)
}

func (w *proxyResponseSanitizeWriter) Status() int {
	if sw, ok := w.ResponseWriter.(interface{ Status() int }); ok {
		return sw.Status()
	}
	return 0
}

func (w *proxyResponseSanitizeWriter) Size() int {
	if sw, ok := w.ResponseWriter.(interface{ Size() int }); ok {
		return sw.Size()
	}
	return -1
}

func (w *proxyResponseSanitizeWriter) WriteString(s string) (int, error) {
	w.ensure()
	if sw, ok := w.ResponseWriter.(io.StringWriter); ok {
		return sw.WriteString(s)
	}
	return w.ResponseWriter.Write([]byte(s))
}

func (w *proxyResponseSanitizeWriter) ReadFrom(r io.Reader) (int64, error) {
	w.ensure()
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(w.ResponseWriter, r)
}

func (w *proxyResponseSanitizeWriter) Flush() {
	w.ensure()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func isProxyInformationalResponse(statusCode int) bool {
	return statusCode >= 100 && statusCode < 200 && statusCode != http.StatusSwitchingProtocols
}

func (w *proxyResponseSanitizeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.ensure()
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *proxyResponseSanitizeWriter) Push(target string, opts *http.PushOptions) error {
	w.ensure()
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func currentProxyErrorResponse() proxyerror.Response {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return proxyerror.Response{}
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.errRes
}

func ServeProxy(w http.ResponseWriter, r *http.Request) {
	rt := proxyRuntimeInstance()
	if rt == nil || rt.proxyEngine == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"proxy runtime is not initialized"}`))
		return
	}
	wrapped := wrapProxyResponseSanitizeWriter(w, r)
	if decision, ok := proxyRouteDecisionFromContext(r.Context()); ok && shouldServeDirectProxyTarget(decision.Target) {
		if err := serveDirectProxyTarget(wrapped, r, decision); err != nil {
			if proxyContextResponseAborted(r.Context()) {
				log.Printf("[PROXY][ERROR] direct target response copy failed method=%s path=%s err=%v", r.Method, r.URL.Path, err)
				return
			}
			if bodyErr := proxyRequestBodyReadError(r); bodyErr != nil {
				writeProxyRequestBodyReadError(wrapped, r, bodyErr)
				return
			}
			log.Printf("[PROXY][ERROR] direct target unavailable method=%s path=%s err=%v", r.Method, r.URL.Path, err)
			currentProxyErrorResponse().Write(wrapped, r)
		}
		return
	}
	rt.proxyEngine.ServeHTTP(wrapped, r)
}

func ProxyRulesSnapshot() (raw string, etag string, cfg ProxyRulesConfig, health upstreamHealthStatus, rollbackDepth int) {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return "", "", normalizeProxyRulesConfig(ProxyRulesConfig{}), upstreamHealthStatus{Status: "disabled"}, 0
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	health = upstreamHealthStatus{Status: "disabled"}
	if rt.health != nil {
		health = rt.health.Snapshot()
	}
	return rt.raw, rt.etag, rt.cfg, health, len(rt.rollbackStack)
}

func ProxyTransportMetricsSnapshot() proxyTransportMetricsSnapshot {
	rt := proxyRuntimeInstance()
	if rt == nil || rt.health == nil {
		return proxyTransportMetricsSnapshot{
			BucketBounds: append([]float64(nil), proxyTransportLatencyBucketsSeconds...),
		}
	}
	return rt.health.TransportMetricsSnapshot()
}

func ProxyBackendStatusByKey(key string) (upstreamBackendStatus, bool) {
	rt := proxyRuntimeInstance()
	if rt == nil || rt.health == nil || strings.TrimSpace(key) == "" {
		return upstreamBackendStatus{}, false
	}
	return rt.health.BackendStatusByKey(key)
}

func (m *upstreamHealthMonitor) BackendStatusByKey(key string) (upstreamBackendStatus, bool) {
	if m == nil || strings.TrimSpace(key) == "" {
		return upstreamBackendStatus{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	for _, backend := range m.backends {
		if backend == nil || backend.Key != key {
			continue
		}
		return proxyBackendStatus(m.cfg, backend, now), true
	}
	return upstreamBackendStatus{}, false
}

func ProxyRollbackPreview() (proxyRollbackEntry, error) {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return proxyRollbackEntry{}, fmt.Errorf("proxy runtime is not initialized")
	}

	rt.mu.RLock()
	defer rt.mu.RUnlock()

	if len(rt.rollbackStack) == 0 {
		return proxyRollbackEntry{}, fmt.Errorf("no rollback snapshot")
	}
	return rt.rollbackStack[len(rt.rollbackStack)-1], nil
}

func ValidateProxyRulesRaw(raw string) (ProxyRulesConfig, error) {
	prepared, err := prepareProxyRulesRaw(raw)
	if err != nil {
		return ProxyRulesConfig{}, err
	}
	return prepared.cfg, nil
}

// ErrProxyRulesRedacted reports proxy rules that still hold the marker which
// the configuration snapshot puts in place of a secret.
var ErrProxyRulesRedacted = errors.New("proxy rules contain a redacted value")

// checkProxyRulesNotRedacted refuses proxy rules taken from a configuration
// snapshot without the secrets filled in again. Applying them would replace the
// real secret of the Gateway with the marker.
func checkProxyRulesNotRedacted(raw []byte) error {
	// Rules that are not JSON hold no marker; the validation that follows reports
	// them.
	path, found, _ := edgeconfigsnapshot.RedactedMarker(proxyConfigDomain, raw)
	if found {
		return fmt.Errorf("%w at %s; enter the actual value", ErrProxyRulesRedacted, path)
	}
	return nil
}

func NormalizeProxyRulesRawStandalone(raw string) (string, string, ProxyRulesConfig, error) {
	// A marker can make the rules invalid in other ways (a URL with the marker as
	// user information does not parse), so look for it before validating.
	if err := checkProxyRulesNotRedacted([]byte(raw)); err != nil {
		return "", "", ProxyRulesConfig{}, err
	}
	prepared, err := prepareProxyRulesRawWithSitesAndVhosts(raw, SiteConfigFile{}, VhostConfigFile{})
	if err != nil {
		return "", "", ProxyRulesConfig{}, err
	}
	return prepared.raw, prepared.etag, prepared.cfg, nil
}

func ApplyProxyRulesRaw(ifMatch string, raw string) (string, ProxyRulesConfig, error) {
	return applyProxyRulesRaw(ifMatch, raw, "")
}

func applyProxyRulesRaw(ifMatch string, raw string, actor string) (string, ProxyRulesConfig, error) {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return "", ProxyRulesConfig{}, fmt.Errorf("proxy runtime is not initialized")
	}
	prepared, err := prepareProxyRulesRaw(raw)
	if err != nil {
		return "", ProxyRulesConfig{}, err
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()

	if ifMatch = strings.TrimSpace(ifMatch); ifMatch != "" && ifMatch != rt.etag {
		return "", ProxyRulesConfig{}, proxyRulesConflictError{CurrentETag: rt.etag}
	}

	prevRaw := rt.raw
	prevETag := rt.etag
	prevTarget := rt.target
	prevVersionID := rt.versionID

	nextETag, nextVersionID, err := persistProxyConfigAuthoritative(rt.configPath, rt.etag, prepared, configVersionSourceApply, actor, 0)
	if err != nil {
		if errors.Is(err, errConfigVersionConflict) {
			return "", ProxyRulesConfig{}, proxyRulesConflictError{CurrentETag: rt.etag}
		}
		return "", ProxyRulesConfig{}, err
	}
	prepared.etag = nextETag
	if err := rt.transport.Update(prepared.effectiveCfg); err != nil {
		if prevPrepared, prepErr := prepareProxyRulesRaw(prevRaw); prepErr == nil {
			if restoredETag, restoredVersionID, restoreErr := persistProxyConfigAuthoritative(rt.configPath, prepared.etag, prevPrepared, configVersionSourceRollback, actor, prevVersionID); restoreErr == nil {
				rt.etag = restoredETag
				rt.versionID = restoredVersionID
			}
		}
		return "", ProxyRulesConfig{}, err
	}

	rt.raw = prepared.raw
	rt.etag = prepared.etag
	rt.cfg = prepared.cfg
	rt.effectiveCfg = prepared.effectiveCfg
	rt.target = prepared.target
	rt.errRes = prepared.errRes
	rt.versionID = nextVersionID
	proxyaccesslog.SetRuntimeMode(prepared.effectiveCfg.AccessLogMode)
	flushInterval := time.Duration(prepared.effectiveCfg.FlushIntervalMS) * time.Millisecond
	if setter, ok := rt.proxyEngine.(proxyEngineFlushIntervalSetter); ok {
		setter.SetFlushInterval(flushInterval)
	}
	if rt.health != nil {
		if err := rt.health.Update(prepared.effectiveCfg); err != nil {
			if prevPrepared, prepErr := prepareProxyRulesRaw(prevRaw); prepErr == nil {
				if restoredETag, restoredVersionID, restoreErr := persistProxyConfigAuthoritative(rt.configPath, prepared.etag, prevPrepared, configVersionSourceRollback, actor, prevVersionID); restoreErr == nil {
					rt.etag = restoredETag
					rt.versionID = restoredVersionID
				}
			}
			return "", ProxyRulesConfig{}, err
		}
	}
	rt.pushRollbackLocked(proxyRollbackEntry{
		Raw:       prevRaw,
		ETag:      prevETag,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})

	emitProxyConfigApplied("proxy rules updated", prepared.effectiveCfg)
	emitProxyTLSInsecureWarning(prepared.effectiveCfg)
	if !proxyURLSame(prevTarget, prepared.target) {
		log.Printf("[PROXY][INFO] upstream changed from=%s to=%s", proxyTargetLabel(prevTarget), proxyTargetLabel(prepared.target))
	}

	return rt.etag, rt.cfg, nil
}

func RollbackProxyRules() (string, ProxyRulesConfig, proxyRollbackEntry, error) {
	return rollbackProxyRules("")
}

func rollbackProxyRules(actor string) (string, ProxyRulesConfig, proxyRollbackEntry, error) {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return "", ProxyRulesConfig{}, proxyRollbackEntry{}, fmt.Errorf("proxy runtime is not initialized")
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()

	if len(rt.rollbackStack) == 0 {
		return "", ProxyRulesConfig{}, proxyRollbackEntry{}, fmt.Errorf("no rollback snapshot")
	}
	entry := rt.rollbackStack[len(rt.rollbackStack)-1]
	rt.rollbackStack = rt.rollbackStack[:len(rt.rollbackStack)-1]

	prepared, err := prepareProxyRulesRaw(entry.Raw)
	if err != nil {
		rt.pushRollbackLocked(entry)
		return "", ProxyRulesConfig{}, proxyRollbackEntry{}, err
	}

	prevRaw := rt.raw
	prevTarget := rt.target
	prevVersionID := rt.versionID
	restoredVersionID := int64(0)
	if store := getLogsStatsStore(); store != nil {
		if foundID, found, err := store.findProxyVersionIDByETag(entry.ETag); err == nil && found {
			restoredVersionID = foundID
		}
	}

	nextETag, nextVersionID, err := persistProxyConfigAuthoritative(rt.configPath, rt.etag, prepared, configVersionSourceRollback, actor, restoredVersionID)
	if err != nil {
		if errors.Is(err, errConfigVersionConflict) {
			return "", ProxyRulesConfig{}, proxyRollbackEntry{}, proxyRulesConflictError{CurrentETag: rt.etag}
		}
		rt.pushRollbackLocked(entry)
		return "", ProxyRulesConfig{}, proxyRollbackEntry{}, err
	}
	prepared.etag = nextETag
	if err := rt.transport.Update(prepared.effectiveCfg); err != nil {
		if prevPrepared, prepErr := prepareProxyRulesRaw(prevRaw); prepErr == nil {
			if restoredETag, restoredVersionID, restoreErr := persistProxyConfigAuthoritative(rt.configPath, prepared.etag, prevPrepared, configVersionSourceApply, actor, prevVersionID); restoreErr == nil {
				rt.etag = restoredETag
				rt.versionID = restoredVersionID
			}
		}
		rt.pushRollbackLocked(entry)
		return "", ProxyRulesConfig{}, proxyRollbackEntry{}, err
	}

	rt.raw = prepared.raw
	rt.etag = prepared.etag
	rt.cfg = prepared.cfg
	rt.effectiveCfg = prepared.effectiveCfg
	rt.target = prepared.target
	rt.errRes = prepared.errRes
	rt.versionID = nextVersionID
	proxyaccesslog.SetRuntimeMode(prepared.effectiveCfg.AccessLogMode)
	flushInterval := time.Duration(prepared.effectiveCfg.FlushIntervalMS) * time.Millisecond
	if setter, ok := rt.proxyEngine.(proxyEngineFlushIntervalSetter); ok {
		setter.SetFlushInterval(flushInterval)
	}
	if rt.health != nil {
		if err := rt.health.Update(prepared.effectiveCfg); err != nil {
			if prevPrepared, prepErr := prepareProxyRulesRaw(prevRaw); prepErr == nil {
				if restoredETag, restoredVersionID, restoreErr := persistProxyConfigAuthoritative(rt.configPath, prepared.etag, prevPrepared, configVersionSourceApply, actor, prevVersionID); restoreErr == nil {
					rt.etag = restoredETag
					rt.versionID = restoredVersionID
				}
			}
			rt.pushRollbackLocked(entry)
			return "", ProxyRulesConfig{}, proxyRollbackEntry{}, err
		}
	}

	emitProxyConfigApplied("proxy rules rollback applied", prepared.effectiveCfg)
	emitProxyTLSInsecureWarning(prepared.effectiveCfg)
	if !proxyURLSame(prevTarget, prepared.target) {
		log.Printf("[PROXY][INFO] upstream changed by rollback from=%s to=%s", proxyTargetLabel(prevTarget), proxyTargetLabel(prepared.target))
	}
	return rt.etag, rt.cfg, entry, nil
}

func ProxyProbe(raw string, upstreamName string, timeout time.Duration) (ProxyRulesConfig, string, int64, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if timeout < 100*time.Millisecond {
		timeout = 100 * time.Millisecond
	}
	if timeout > 10*time.Second {
		timeout = 10 * time.Second
	}

	var cfg ProxyRulesConfig
	var effectiveCfg ProxyRulesConfig
	if strings.TrimSpace(raw) == "" {
		_, _, cfg, _, _ = ProxyRulesSnapshot()
		effectiveCfg = currentProxyConfig()
	} else {
		prepared, err := prepareProxyRulesRawWithSitesAndVhosts(
			raw,
			currentSiteConfig(),
			currentVhostConfig(),
		)
		if err != nil {
			return ProxyRulesConfig{}, "", 0, err
		}
		cfg = prepared.cfg
		effectiveCfg = prepared.effectiveCfg
	}

	address, latencyMS, err := probeProxyUpstream(effectiveCfg, strings.TrimSpace(upstreamName), timeout)
	return cfg, address, latencyMS, err
}

func prepareProxyRulesRaw(raw string) (proxyRulesPreparedUpdate, error) {
	return prepareProxyRulesRawWithSitesAndVhosts(raw, currentSiteConfig(), currentVhostConfig())
}

func prepareProxyRulesRawWithSites(raw string, sites SiteConfigFile) (proxyRulesPreparedUpdate, error) {
	return prepareProxyRulesRawWithSitesAndVhosts(raw, sites, currentVhostConfig())
}

func prepareProxyRulesRawWithSitesAndVhosts(raw string, sites SiteConfigFile, vhosts VhostConfigFile) (proxyRulesPreparedUpdate, error) {
	cfg, effectiveCfg, target, errRes, err := parseProxyRulesRaw(raw, sites, vhosts)
	if err != nil {
		return proxyRulesPreparedUpdate{}, err
	}
	normalizedRaw := mustJSON(cfg)
	return proxyRulesPreparedUpdate{
		cfg:          cfg,
		effectiveCfg: effectiveCfg,
		target:       target,
		raw:          normalizedRaw,
		etag:         bypassconf.ComputeETag([]byte(normalizedRaw)),
		errRes:       errRes,
	}, nil
}

func parseProxyRulesRaw(raw string, sites SiteConfigFile, vhosts VhostConfigFile) (ProxyRulesConfig, ProxyRulesConfig, *url.URL, proxyerror.Response, error) {
	var in ProxyRulesConfig
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("invalid json")
	}
	return normalizeAndValidateProxyRules(in, sites, vhosts)
}

func normalizeAndValidateProxyRules(in ProxyRulesConfig, sites SiteConfigFile, vhosts VhostConfigFile) (ProxyRulesConfig, ProxyRulesConfig, *url.URL, proxyerror.Response, error) {
	cfg := normalizeProxyRulesConfig(in)
	effectiveCfg := cfg
	mergedUpstreams, err := mergeGeneratedVhostUpstreams(effectiveCfg.Upstreams, generatedVhostUpstreams(vhosts))
	if err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	mergedUpstreams, err = mergeGeneratedVhostUpstreams(mergedUpstreams, siteGeneratedUpstreams(sites))
	if err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	effectiveCfg.Upstreams = mergedUpstreams
	effectiveCfg.Routes = append(append([]ProxyRoute(nil), effectiveCfg.Routes...), vhostGeneratedRoutes(vhosts)...)
	effectiveCfg.Routes = append(effectiveCfg.Routes, siteGeneratedRoutes(sites)...)
	effectiveCfg.routeOrder = sortedProxyRouteIndexes(effectiveCfg.Routes)
	effectiveCfg.upstreamCandidates = prepareProxyUpstreamCandidates(effectiveCfg)

	if effectiveCfg.DialTimeout <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("dial_timeout must be > 0")
	}
	if effectiveCfg.ResponseHeaderTimeout <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("response_header_timeout must be > 0")
	}
	if effectiveCfg.IdleConnTimeout <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("idle_conn_timeout must be > 0")
	}
	if effectiveCfg.UpstreamKeepAliveSec <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("upstream_keepalive_sec must be > 0")
	}
	if effectiveCfg.MaxIdleConns <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("max_idle_conns must be > 0")
	}
	if effectiveCfg.MaxIdleConnsPerHost <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("max_idle_conns_per_host must be > 0")
	}
	if effectiveCfg.MaxConnsPerHost <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("max_conns_per_host must be > 0")
	}
	if effectiveCfg.ExpectContinueTimeout <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("expect_continue_timeout must be > 0")
	}
	if effectiveCfg.MaxResponseBufferBytes < 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("max_response_buffer_bytes must be >= 0")
	}
	if effectiveCfg.FlushIntervalMS < 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("flush_interval_ms must be >= 0")
	}
	if err := proxyaccesslog.ValidateMode(effectiveCfg.AccessLogMode); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := proxycompression.ValidateConfig(effectiveCfg.ResponseCompression, effectiveCfg.MaxResponseBufferBytes); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if effectiveCfg.RetryAttempts < 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("retry_attempts must be >= 0")
	}
	if effectiveCfg.RetryBackoffMS < 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("retry_backoff_ms must be >= 0")
	}
	if effectiveCfg.RetryPerTryTimeoutMS < 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("retry_per_try_timeout_ms must be >= 0")
	}
	if effectiveCfg.PassiveFailureThreshold < 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("passive_failure_threshold must be >= 0")
	}
	if effectiveCfg.CircuitBreakerOpenSec < 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("circuit_breaker_open_sec must be >= 0")
	}
	if effectiveCfg.CircuitBreakerHalfOpenRequests < 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("circuit_breaker_half_open_requests must be >= 0")
	}
	if effectiveCfg.HealthCheckInterval <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("health_check_interval_sec must be > 0")
	}
	if effectiveCfg.HealthCheckTimeout <= 0 {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("health_check_timeout_sec must be > 0")
	}
	if effectiveCfg.HealthCheckPath != "" && !strings.HasPrefix(effectiveCfg.HealthCheckPath, "/") {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("health_check_path must start with '/'")
	}
	if effectiveCfg.HealthCheckPath == "" {
		if len(effectiveCfg.HealthCheckHeaders) > 0 {
			return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("health_check_headers requires health_check_path")
		}
		if effectiveCfg.HealthCheckExpectedBody != "" {
			return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("health_check_expected_body requires health_check_path")
		}
		if effectiveCfg.HealthCheckExpectedBodyRegex != "" {
			return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("health_check_expected_body_regex requires health_check_path")
		}
	}
	if err := validateProxyHealthCheckConfig(effectiveCfg); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := validateProxyUpstreams(effectiveCfg); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if effectiveCfg.ErrorHTMLFile != "" && effectiveCfg.ErrorRedirectURL != "" {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("error_html_file and error_redirect_url are mutually exclusive")
	}
	if err := validateProxyResponseHeaderSanitizeConfig(effectiveCfg.ResponseHeaderSanitize); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := validateProxyHashPolicy(effectiveCfg.HashPolicy, effectiveCfg.HashKey, "hash_policy"); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := validateProxyRetryStatusCodes(effectiveCfg.RetryStatusCodes, "retry_status_codes"); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := validateProxyRetryMethods(effectiveCfg.RetryMethods, "retry_methods"); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := validateProxyRetryConfiguration(effectiveCfg); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := validateProxyPassiveCircuitConfiguration(effectiveCfg); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if proxyRulesHasGlobalTLSConfig(effectiveCfg) && !proxyRulesHasHTTPSUpstream(effectiveCfg) {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, fmt.Errorf("global upstream TLS settings require at least one https upstream")
	}
	if err := validateProxyHTTP2Configuration(effectiveCfg); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if err := validateProxyRoutes(effectiveCfg); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	target, err := proxyPreparedPrimaryTarget(effectiveCfg)
	if err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	if _, err := proxyTransportProfileCatalog(effectiveCfg); err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	errRes, err := proxyerror.New(proxyerror.Config{
		HTMLFile:    effectiveCfg.ErrorHTMLFile,
		RedirectURL: effectiveCfg.ErrorRedirectURL,
	})
	if err != nil {
		return ProxyRulesConfig{}, ProxyRulesConfig{}, nil, proxyerror.Response{}, err
	}
	return cfg, effectiveCfg, target, errRes, nil
}

func normalizeProxyRulesConfig(in ProxyRulesConfig) ProxyRulesConfig {
	out := in
	if out.DialTimeout == 0 {
		out.DialTimeout = defaultProxyDialTimeoutSec
	}
	if out.ResponseHeaderTimeout == 0 {
		out.ResponseHeaderTimeout = defaultProxyResponseHeaderTimeoutSec
	}
	if out.IdleConnTimeout == 0 {
		out.IdleConnTimeout = defaultProxyIdleConnTimeoutSec
	}
	if out.UpstreamKeepAliveSec == 0 {
		out.UpstreamKeepAliveSec = defaultProxyUpstreamKeepAliveSec
	}
	if out.MaxIdleConns == 0 {
		out.MaxIdleConns = defaultProxyMaxIdleConns
	}
	if out.MaxIdleConnsPerHost == 0 {
		out.MaxIdleConnsPerHost = defaultProxyMaxIdleConnsPerHost
	}
	if out.MaxConnsPerHost == 0 {
		out.MaxConnsPerHost = defaultProxyMaxConnsPerHost
	}
	if out.ExpectContinueTimeout == 0 {
		out.ExpectContinueTimeout = defaultProxyExpectContinueSec
	}
	out.TLSCABundle = strings.TrimSpace(out.TLSCABundle)
	out.TLSMinVersion = normalizeProxyTLSVersion(out.TLSMinVersion)
	out.TLSMaxVersion = normalizeProxyTLSVersion(out.TLSMaxVersion)
	out.TLSClientCert = strings.TrimSpace(out.TLSClientCert)
	out.TLSClientKey = strings.TrimSpace(out.TLSClientKey)
	out.ErrorHTMLFile = strings.TrimSpace(out.ErrorHTMLFile)
	out.ErrorRedirectURL = strings.TrimSpace(out.ErrorRedirectURL)
	out.ResponseHeaderSanitize = normalizeProxyResponseHeaderSanitizeConfig(out.ResponseHeaderSanitize)
	out.ResponseCompression = proxycompression.NormalizeConfig(out.ResponseCompression)
	out.AccessLogMode = proxyaccesslog.NormalizeMode(out.AccessLogMode)
	out.LoadBalancingStrategy = normalizeProxyLoadBalancingStrategy(out.LoadBalancingStrategy)
	out.HashPolicy = normalizeProxyHashPolicy(out.HashPolicy)
	out.HashKey = strings.TrimSpace(out.HashKey)
	out.RetryStatusCodes = normalizeProxyStatusCodeList(out.RetryStatusCodes)
	out.RetryMethods = normalizeProxyMethodList(out.RetryMethods)
	out.PassiveUnhealthyStatusCodes = normalizeProxyStatusCodeList(out.PassiveUnhealthyStatusCodes)
	out.Upstreams = normalizeProxyUpstreams(out.Upstreams)
	out.BackendPools = normalizeProxyBackendPools(out.BackendPools)
	out.Routes = normalizeProxyRoutes(out.Routes)
	out.routeOrder = sortedProxyRouteIndexes(out.Routes)
	out.upstreamCandidates = prepareProxyUpstreamCandidates(out)
	out.DefaultRoute = normalizeProxyDefaultRoute(out.DefaultRoute)
	out.HealthCheckPath = normalizeProxyHealthCheckPath(out.HealthCheckPath)
	out.HealthCheckHeaders = normalizeProxyHealthCheckHeaders(out.HealthCheckHeaders)
	out.HealthCheckExpectedBody = strings.TrimSpace(out.HealthCheckExpectedBody)
	out.HealthCheckExpectedBodyRegex = strings.TrimSpace(out.HealthCheckExpectedBodyRegex)
	if out.HealthCheckInterval == 0 {
		out.HealthCheckInterval = defaultProxyHealthCheckIntervalSec
	}
	if out.HealthCheckTimeout == 0 {
		out.HealthCheckTimeout = defaultProxyHealthCheckTimeoutSec
	}
	out.responseHeaderSanitizePolicy = buildProxyResponseHeaderSanitizePolicy(out.ResponseHeaderSanitize)
	return out
}

func reloadProxyRuntimeWithSites(sites SiteConfigFile) error {
	return reloadProxyRuntimeWithSitesAndVhosts(sites, currentVhostConfig())
}

func reloadProxyRuntimeWithSitesAndVhosts(sites SiteConfigFile, vhosts VhostConfigFile) error {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return nil
	}
	prepared, err := prepareProxyRulesRawWithSitesAndVhosts(rt.raw, sites, vhosts)
	if err != nil {
		return err
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if err := rt.transport.Update(prepared.effectiveCfg); err != nil {
		return err
	}
	rt.effectiveCfg = prepared.effectiveCfg
	rt.target = prepared.target
	rt.errRes = prepared.errRes
	proxyaccesslog.SetRuntimeMode(prepared.effectiveCfg.AccessLogMode)
	flushInterval := time.Duration(prepared.effectiveCfg.FlushIntervalMS) * time.Millisecond
	if setter, ok := rt.proxyEngine.(proxyEngineFlushIntervalSetter); ok {
		setter.SetFlushInterval(flushInterval)
	}
	if rt.health != nil {
		if err := rt.health.Update(prepared.effectiveCfg); err != nil {
			return err
		}
	}
	emitProxyConfigApplied("proxy runtime refreshed from site config", prepared.effectiveCfg)
	emitProxyTLSInsecureWarning(prepared.effectiveCfg)
	return nil
}

func normalizeProxyHealthCheckPath(v string) string {
	x := strings.TrimSpace(v)
	if x == "" {
		return ""
	}
	if !strings.HasPrefix(x, "/") {
		x = "/" + x
	}
	return x
}

func normalizeProxyTLSVersion(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "default":
		return ""
	case "tls1.2", "1.2", "tls12", "1_2":
		return "tls1.2"
	case "tls1.3", "1.3", "tls13", "1_3":
		return "tls1.3"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

func parseProxyTLSVersion(v string, field string) (uint16, error) {
	switch normalizeProxyTLSVersion(v) {
	case "":
		return 0, nil
	case "tls1.2":
		return tls.VersionTLS12, nil
	case "tls1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("%s must be tls1.2 or tls1.3", field)
	}
}

func normalizeProxyHealthCheckHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for name, value := range in {
		nextName := canonicalProxyRouteHeaderName(name)
		if nextName == "" {
			continue
		}
		out[nextName] = strings.TrimSpace(value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateProxyHealthCheckConfig(cfg ProxyRulesConfig) error {
	for name, value := range cfg.HealthCheckHeaders {
		if err := validateProxyRouteHeaderName(name, nil, "health_check_headers"); err != nil {
			return fmt.Errorf("health_check_headers.%s: %w", name, err)
		}
		if strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("health_check_headers.%s: header value must not contain CR or LF", name)
		}
	}
	if cfg.HealthCheckExpectedBody != "" && cfg.HealthCheckExpectedBodyRegex != "" {
		return fmt.Errorf("health_check_expected_body and health_check_expected_body_regex are mutually exclusive")
	}
	if cfg.HealthCheckExpectedBodyRegex != "" {
		if _, err := regexp.Compile(cfg.HealthCheckExpectedBodyRegex); err != nil {
			return fmt.Errorf("health_check_expected_body_regex: %w", err)
		}
	}
	return nil
}

func validateProxyUpstreams(cfg ProxyRulesConfig) error {
	for i, upstream := range cfg.Upstreams {
		field := fmt.Sprintf("upstreams[%d]", i)
		if strings.TrimSpace(upstream.Name) == "" {
			return fmt.Errorf("%s.name is required", field)
		}
		if upstream.Weight <= 0 {
			return fmt.Errorf("%s.weight must be > 0", field)
		}
		hasURL := strings.TrimSpace(upstream.URL) != ""
		hasDiscovery := proxyUpstreamDiscoveryEnabled(upstream)
		switch {
		case hasURL && hasDiscovery:
			return fmt.Errorf("%s.url conflicts with %s.discovery", field, field)
		case !hasURL && !hasDiscovery:
			return fmt.Errorf("%s.url or %s.discovery is required", field, field)
		case hasURL:
			if _, err := parseProxyUpstreamURL(field+".url", upstream.URL); err != nil {
				return err
			}
		case hasDiscovery:
			if err := validateProxyDiscoveryConfig(upstream.Discovery, field+".discovery"); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateProxyDiscoveryConfig(cfg ProxyDiscoveryConfig, field string) error {
	switch cfg.Type {
	case "dns":
		if err := validateProxyDiscoveryHostname(cfg.Hostname, field+".hostname"); err != nil {
			return err
		}
		if cfg.Port <= 0 || cfg.Port > 65535 {
			return fmt.Errorf("%s.port must be between 1 and 65535", field)
		}
		if len(cfg.RecordTypes) == 0 {
			return fmt.Errorf("%s.record_types must contain A or AAAA", field)
		}
		for i, recordType := range cfg.RecordTypes {
			switch strings.ToUpper(strings.TrimSpace(recordType)) {
			case "A", "AAAA":
			default:
				return fmt.Errorf("%s.record_types[%d] must be A or AAAA", field, i)
			}
		}
	case "dns_srv":
		if err := validateProxyDiscoveryToken(cfg.Service, field+".service"); err != nil {
			return err
		}
		if cfg.Proto != "tcp" {
			return fmt.Errorf("%s.proto must be tcp", field)
		}
		if err := validateProxyDiscoveryHostname(cfg.Name, field+".name"); err != nil {
			return err
		}
	case "":
		return nil
	default:
		return fmt.Errorf("%s.type must be dns or dns_srv", field)
	}
	switch cfg.Scheme {
	case "http", "https":
	default:
		return fmt.Errorf("%s.scheme must be http or https", field)
	}
	if cfg.RefreshIntervalSec < 1 || cfg.RefreshIntervalSec > maxProxyDiscoveryRefreshSec {
		return fmt.Errorf("%s.refresh_interval_sec must be between 1 and %d", field, maxProxyDiscoveryRefreshSec)
	}
	if cfg.TimeoutMS < 50 || cfg.TimeoutMS > maxProxyDiscoveryTimeoutMS {
		return fmt.Errorf("%s.timeout_ms must be between 50 and %d", field, maxProxyDiscoveryTimeoutMS)
	}
	if cfg.MaxTargets < 1 || cfg.MaxTargets > maxProxyDiscoveryTargets {
		return fmt.Errorf("%s.max_targets must be between 1 and %d", field, maxProxyDiscoveryTargets)
	}
	return nil
}

func validateProxyDiscoveryHostname(value string, field string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(value) > 253 {
		return fmt.Errorf("%s must be <= 253 characters", field)
	}
	if strings.ContainsAny(value, " \t\r\n/\\?#:@[]") {
		return fmt.Errorf("%s must be a DNS name without whitespace, port, path, query, or fragment", field)
	}
	if strings.Contains(value, "://") {
		return fmt.Errorf("%s must not include scheme", field)
	}
	trimmed := strings.TrimSuffix(value, ".")
	if trimmed == "" {
		return fmt.Errorf("%s is required", field)
	}
	for _, label := range strings.Split(trimmed, ".") {
		if label == "" {
			return fmt.Errorf("%s contains an empty DNS label", field)
		}
		if len(label) > 63 {
			return fmt.Errorf("%s labels must be <= 63 characters", field)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("%s labels must not start or end with hyphen", field)
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return fmt.Errorf("%s contains an invalid DNS label character", field)
		}
	}
	return nil
}

func validateProxyDiscoveryToken(value string, field string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(value) > 63 {
		return fmt.Errorf("%s must be <= 63 characters", field)
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return fmt.Errorf("%s contains an invalid character", field)
	}
	return nil
}

func normalizeProxyUpstreamTLSConfig(in ProxyUpstreamTLSConfig) ProxyUpstreamTLSConfig {
	out := in
	out.ServerName = strings.TrimSpace(out.ServerName)
	out.CABundle = strings.TrimSpace(out.CABundle)
	out.MinVersion = normalizeProxyTLSVersion(out.MinVersion)
	out.MaxVersion = normalizeProxyTLSVersion(out.MaxVersion)
	out.ClientCert = strings.TrimSpace(out.ClientCert)
	out.ClientKey = strings.TrimSpace(out.ClientKey)
	return out
}

func validateProxyTransportTLSConfig(cfg proxyTransportTLSConfig, field string) error {
	if (cfg.ClientCert == "") != (cfg.ClientKey == "") {
		return fmt.Errorf("%s client_cert and client_key must be set together", field)
	}
	minVersion, err := parseProxyTLSVersion(cfg.MinVersion, field+".min_version")
	if err != nil {
		return err
	}
	maxVersion, err := parseProxyTLSVersion(cfg.MaxVersion, field+".max_version")
	if err != nil {
		return err
	}
	if minVersion != 0 && maxVersion != 0 && minVersion > maxVersion {
		return fmt.Errorf("%s min_version must be <= max_version", field)
	}
	return nil
}

func normalizeProxyLoadBalancingStrategy(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "round_robin":
		return "round_robin"
	case "least_conn":
		return "least_conn"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

func normalizeProxyHTTP2Mode(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", proxyHTTP2ModeDefault:
		return proxyHTTP2ModeDefault
	case proxyHTTP2ModeForceAttempt, "force_http2":
		return proxyHTTP2ModeForceAttempt
	case proxyHTTP2ModeH2C, "h2c":
		return proxyHTTP2ModeH2C
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

func validateProxyHTTP2Mode(mode string, field string) error {
	switch normalizeProxyHTTP2Mode(mode) {
	case proxyHTTP2ModeDefault, proxyHTTP2ModeForceAttempt, proxyHTTP2ModeH2C:
		return nil
	default:
		return fmt.Errorf("%s must be one of default|force_attempt|h2c_prior_knowledge", field)
	}
}

func proxyGlobalHTTP2Mode(cfg ProxyRulesConfig) string {
	if cfg.H2CUpstream {
		return proxyHTTP2ModeH2C
	}
	if cfg.ForceHTTP2 {
		return proxyHTTP2ModeForceAttempt
	}
	return proxyHTTP2ModeDefault
}

func proxyConfiguredHTTP2Mode(cfg ProxyRulesConfig, explicit string) string {
	mode := normalizeProxyHTTP2Mode(explicit)
	if mode == proxyHTTP2ModeDefault {
		return proxyGlobalHTTP2Mode(cfg)
	}
	return mode
}

func normalizeProxyUpstreams(in []ProxyUpstream) []ProxyUpstream {
	if len(in) == 0 {
		return nil
	}
	out := make([]ProxyUpstream, 0, len(in))
	enabledCount := 0
	for i, upstream := range in {
		next := upstream
		next.Name = strings.TrimSpace(next.Name)
		next.URL = strings.TrimSpace(next.URL)
		next.HTTP2Mode = normalizeProxyHTTP2Mode(next.HTTP2Mode)
		next.TLS = normalizeProxyUpstreamTLSConfig(next.TLS)
		next.Discovery = normalizeProxyDiscoveryConfig(next.Discovery)
		next.ProviderClass = proxyUpstreamProviderClass(next)
		if next.ProviderClass != proxyUpstreamProviderClassVhostManaged {
			next.ManagedByVhost = ""
		}
		if next.Weight <= 0 {
			next.Weight = 1
		}
		if next.Name == "" {
			next.Name = fmt.Sprintf("upstream-%d", i+1)
		}
		if next.Enabled {
			enabledCount++
		}
		out = append(out, next)
	}
	if enabledCount == 0 {
		for i := range out {
			out[i].Enabled = true
		}
	}
	return out
}

func normalizeProxyDiscoveryConfig(in ProxyDiscoveryConfig) ProxyDiscoveryConfig {
	out := in
	out.Type = strings.ToLower(strings.TrimSpace(out.Type))
	out.Hostname = strings.TrimSpace(out.Hostname)
	out.Scheme = strings.ToLower(strings.TrimSpace(out.Scheme))
	if proxyDiscoveryEnabled(out) && out.Scheme == "" {
		out.Scheme = "http"
	}
	out.Service = strings.TrimSpace(out.Service)
	out.Proto = strings.ToLower(strings.TrimSpace(out.Proto))
	if out.Type == "dns_srv" && out.Proto == "" {
		out.Proto = "tcp"
	}
	out.Name = strings.TrimSpace(out.Name)
	out.RecordTypes = normalizeProxyDiscoveryRecordTypes(out.RecordTypes)
	if out.Type == "dns" && len(out.RecordTypes) == 0 {
		out.RecordTypes = []string{"A", "AAAA"}
	}
	if proxyDiscoveryEnabled(out) && out.RefreshIntervalSec == 0 {
		out.RefreshIntervalSec = defaultProxyDiscoveryRefreshSec
	}
	if proxyDiscoveryEnabled(out) && out.TimeoutMS == 0 {
		out.TimeoutMS = defaultProxyDiscoveryTimeoutMS
	}
	if proxyDiscoveryEnabled(out) && out.MaxTargets == 0 {
		out.MaxTargets = defaultProxyDiscoveryMaxTargets
	}
	return out
}

func normalizeProxyDiscoveryRecordTypes(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, raw := range in {
		next := strings.ToUpper(strings.TrimSpace(raw))
		switch next {
		case "A", "AAAA":
		default:
			next = strings.ToUpper(strings.TrimSpace(raw))
		}
		if next == "" {
			continue
		}
		if _, ok := seen[next]; ok {
			continue
		}
		seen[next] = struct{}{}
		out = append(out, next)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func proxyDiscoveryEnabled(cfg ProxyDiscoveryConfig) bool {
	return strings.TrimSpace(cfg.Type) != ""
}

func proxyUpstreamDiscoveryEnabled(upstream ProxyUpstream) bool {
	return proxyDiscoveryEnabled(upstream.Discovery)
}

func mergeGeneratedVhostUpstreams(existing []ProxyUpstream, generated []ProxyUpstream) ([]ProxyUpstream, error) {
	out := append([]ProxyUpstream(nil), existing...)
	seen := make(map[string]struct{}, len(existing))
	for _, upstream := range existing {
		if upstream.Name != "" {
			seen[upstream.Name] = struct{}{}
		}
	}
	for _, upstream := range generated {
		if upstream.Name == "" {
			continue
		}
		if _, ok := seen[upstream.Name]; ok {
			continue
		}
		upstream.Generated = true
		seen[upstream.Name] = struct{}{}
		out = append(out, upstream)
	}
	return out, nil
}

func parseProxyUpstreamURL(field, raw string) (*url.URL, error) {
	target, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%s parse error: %w", field, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(target.Scheme))
	switch scheme {
	case "http", "https", "psgi", "static":
		if target.Host == "" {
			return nil, fmt.Errorf("%s must include scheme and host", field)
		}
	case "fcgi":
		if target.Host == "" && strings.TrimSpace(target.Path) == "" {
			return nil, fmt.Errorf("%s must include host:port or /unix.sock path", field)
		}
	default:
		return nil, fmt.Errorf("%s scheme must be http, https, fcgi, psgi, or static", field)
	}
	return target, nil
}

func proxyPrimaryTarget(cfg ProxyRulesConfig) (*url.URL, error) {
	upstreams := proxyConfiguredUpstreams(cfg)
	if len(upstreams) == 0 {
		if target, ok, err := proxyRouteFallbackTarget(cfg); err != nil {
			return nil, err
		} else if ok {
			return target, nil
		}
		return nil, fmt.Errorf("no explicit upstream or route target is configured")
	}
	var firstEnabled *url.URL
	hasEnabledDiscovery := false
	for i, upstream := range upstreams {
		if proxyUpstreamDiscoveryEnabled(upstream) {
			if upstream.Enabled {
				hasEnabledDiscovery = true
			}
			continue
		}
		target, err := parseProxyUpstreamURL(fmt.Sprintf("upstreams[%d].url", i), upstream.URL)
		if err != nil {
			return nil, err
		}
		if upstream.Weight <= 0 {
			return nil, fmt.Errorf("upstreams[%d].weight must be > 0", i)
		}
		if upstream.Enabled && firstEnabled == nil {
			firstEnabled = target
		}
	}
	if firstEnabled != nil {
		return firstEnabled, nil
	}
	if hasEnabledDiscovery {
		return nil, nil
	}
	return nil, fmt.Errorf("at least one upstream must be enabled")
}

func proxyPreparedPrimaryTarget(cfg ProxyRulesConfig) (*url.URL, error) {
	if len(proxyConfiguredUpstreams(cfg)) == 0 {
		if target, ok, err := proxyRouteFallbackTarget(cfg); err != nil {
			return nil, err
		} else if ok {
			return target, nil
		}
		return nil, nil
	}
	return proxyPrimaryTarget(cfg)
}

func proxyRulesHasHTTPSUpstream(cfg ProxyRulesConfig) bool {
	for _, upstream := range cfg.Upstreams {
		if !upstream.Enabled {
			continue
		}
		if proxyUpstreamDiscoveryEnabled(upstream) {
			if strings.EqualFold(upstream.Discovery.Scheme, "https") {
				return true
			}
			continue
		}
		target, err := url.Parse(strings.TrimSpace(upstream.URL))
		if err == nil && strings.EqualFold(target.Scheme, "https") {
			return true
		}
	}
	return false
}

func proxyRulesHasGlobalTLSConfig(cfg ProxyRulesConfig) bool {
	return cfg.TLSInsecureSkipVerify ||
		strings.TrimSpace(cfg.TLSCABundle) != "" ||
		strings.TrimSpace(cfg.TLSMinVersion) != "" ||
		strings.TrimSpace(cfg.TLSMaxVersion) != "" ||
		strings.TrimSpace(cfg.TLSClientCert) != "" ||
		strings.TrimSpace(cfg.TLSClientKey) != ""
}

func proxyUpstreamHasTLSConfig(upstream ProxyUpstream) bool {
	tlsCfg := upstream.TLS
	return strings.TrimSpace(tlsCfg.ServerName) != "" ||
		strings.TrimSpace(tlsCfg.CABundle) != "" ||
		strings.TrimSpace(tlsCfg.MinVersion) != "" ||
		strings.TrimSpace(tlsCfg.MaxVersion) != "" ||
		strings.TrimSpace(tlsCfg.ClientCert) != "" ||
		strings.TrimSpace(tlsCfg.ClientKey) != ""
}

func proxyRulesConfiguredTargets(cfg ProxyRulesConfig) ([]*url.URL, error) {
	targets := make([]*url.URL, 0)
	addTarget := func(field, raw string) error {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil
		}
		target, err := parseProxyUpstreamURL(field, raw)
		if err != nil {
			return err
		}
		targets = append(targets, target)
		return nil
	}

	if len(cfg.Upstreams) > 0 {
		for i, upstream := range cfg.Upstreams {
			if !upstream.Enabled {
				continue
			}
			if proxyUpstreamDiscoveryEnabled(upstream) {
				continue
			}
			if err := addTarget(fmt.Sprintf("upstreams[%d].url", i), upstream.URL); err != nil {
				return nil, err
			}
		}
	}
	return targets, nil
}

func proxyRulesHasExplicitHTTP2Overrides(cfg ProxyRulesConfig) bool {
	for _, upstream := range cfg.Upstreams {
		if normalizeProxyHTTP2Mode(upstream.HTTP2Mode) != proxyHTTP2ModeDefault {
			return true
		}
	}
	if cfg.DefaultRoute != nil {
		if normalizeProxyHTTP2Mode(cfg.DefaultRoute.Action.UpstreamHTTP2Mode) != proxyHTTP2ModeDefault {
			return true
		}
		if normalizeProxyHTTP2Mode(cfg.DefaultRoute.Action.CanaryUpstreamHTTP2Mode) != proxyHTTP2ModeDefault {
			return true
		}
	}
	for _, route := range cfg.Routes {
		if normalizeProxyHTTP2Mode(route.Action.UpstreamHTTP2Mode) != proxyHTTP2ModeDefault {
			return true
		}
		if normalizeProxyHTTP2Mode(route.Action.CanaryUpstreamHTTP2Mode) != proxyHTTP2ModeDefault {
			return true
		}
	}
	return false
}

func resolveProxyHTTP2ValidationTarget(cfg ProxyRulesConfig, ref string, field string) (*url.URL, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, nil
	}
	matchCount := 0
	for i, upstream := range cfg.Upstreams {
		if upstream.Name != ref {
			continue
		}
		matchCount++
		if matchCount > 1 {
			return nil, fmt.Errorf("%s references duplicated upstream name %q", field, ref)
		}
		if !proxyUpstreamAllowedAsRouteTarget(upstream) {
			return nil, fmt.Errorf("%s must reference a configured direct upstream name", field)
		}
		if proxyUpstreamDiscoveryEnabled(upstream) {
			return &url.URL{Scheme: upstream.Discovery.Scheme}, nil
		}
		target, err := parseProxyUpstreamURL(fmt.Sprintf("upstreams[%d].url", i), upstream.URL)
		if err != nil {
			return nil, err
		}
		return target, nil
	}
	return nil, nil
}

func validateProxyHTTP2ModeTarget(cfg ProxyRulesConfig, ref string, explicitMode string, field string) error {
	mode := proxyConfiguredHTTP2Mode(cfg, explicitMode)
	if mode != proxyHTTP2ModeH2C {
		return nil
	}
	target, err := resolveProxyHTTP2ValidationTarget(cfg, ref, field)
	if err != nil {
		return err
	}
	if target == nil {
		return nil
	}
	if !strings.EqualFold(target.Scheme, "http") {
		return fmt.Errorf("%s with http2_mode=h2c_prior_knowledge requires an http upstream", field)
	}
	return nil
}

func validateProxyHTTP2Configuration(cfg ProxyRulesConfig) error {
	if err := validateProxyTransportTLSConfig(proxyTransportTLSConfig{
		InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
		CABundle:           cfg.TLSCABundle,
		MinVersion:         cfg.TLSMinVersion,
		MaxVersion:         cfg.TLSMaxVersion,
		ClientCert:         cfg.TLSClientCert,
		ClientKey:          cfg.TLSClientKey,
	}, "tls"); err != nil {
		return err
	}
	for i, upstream := range cfg.Upstreams {
		if !upstream.Enabled {
			continue
		}
		if err := validateProxyTransportTLSConfig(proxyTransportTLSConfig{
			ServerName: upstream.TLS.ServerName,
			CABundle:   upstream.TLS.CABundle,
			MinVersion: upstream.TLS.MinVersion,
			MaxVersion: upstream.TLS.MaxVersion,
			ClientCert: upstream.TLS.ClientCert,
			ClientKey:  upstream.TLS.ClientKey,
		}, fmt.Sprintf("upstreams[%d].tls", i)); err != nil {
			return err
		}
		if err := validateProxyHTTP2Mode(upstream.HTTP2Mode, fmt.Sprintf("upstreams[%d].http2_mode", i)); err != nil {
			return err
		}
		if proxyUpstreamHasTLSConfig(upstream) {
			if proxyUpstreamDiscoveryEnabled(upstream) {
				if !strings.EqualFold(upstream.Discovery.Scheme, "https") {
					return fmt.Errorf("upstreams[%d].tls requires an https upstream", i)
				}
			} else {
				target, err := parseProxyUpstreamURL(fmt.Sprintf("upstreams[%d].url", i), upstream.URL)
				if err != nil {
					return err
				}
				if !strings.EqualFold(target.Scheme, "https") {
					return fmt.Errorf("upstreams[%d].tls requires an https upstream", i)
				}
			}
		}
		mode := proxyConfiguredHTTP2Mode(cfg, upstream.HTTP2Mode)
		if mode == proxyHTTP2ModeH2C {
			if proxyUpstreamDiscoveryEnabled(upstream) {
				if !strings.EqualFold(upstream.Discovery.Scheme, "http") {
					return fmt.Errorf("upstreams[%d].http2_mode=h2c_prior_knowledge requires an http upstream", i)
				}
				continue
			}
			target, err := parseProxyUpstreamURL(fmt.Sprintf("upstreams[%d].url", i), upstream.URL)
			if err != nil {
				return err
			}
			if !strings.EqualFold(target.Scheme, "http") {
				return fmt.Errorf("upstreams[%d].http2_mode=h2c_prior_knowledge requires an http upstream", i)
			}
		}
	}
	if cfg.H2CUpstream && proxyRulesHasExplicitHTTP2Overrides(cfg) {
		return fmt.Errorf("h2c_upstream cannot be combined with per-upstream http2_mode overrides")
	}
	if cfg.DefaultRoute != nil && proxyRouteEnabled(cfg.DefaultRoute.Enabled) {
		if err := validateProxyHTTP2ModeTarget(cfg, cfg.DefaultRoute.Action.Upstream, cfg.DefaultRoute.Action.UpstreamHTTP2Mode, "default_route.action.upstream"); err != nil {
			return err
		}
		if err := validateProxyHTTP2ModeTarget(cfg, cfg.DefaultRoute.Action.CanaryUpstream, cfg.DefaultRoute.Action.CanaryUpstreamHTTP2Mode, "default_route.action.canary_upstream"); err != nil {
			return err
		}
	}
	for i, route := range cfg.Routes {
		if !proxyRouteEnabled(route.Enabled) {
			continue
		}
		if err := validateProxyHTTP2ModeTarget(cfg, route.Action.Upstream, route.Action.UpstreamHTTP2Mode, fmt.Sprintf("routes[%d].action.upstream", i)); err != nil {
			return err
		}
		if err := validateProxyHTTP2ModeTarget(cfg, route.Action.CanaryUpstream, route.Action.CanaryUpstreamHTTP2Mode, fmt.Sprintf("routes[%d].action.canary_upstream", i)); err != nil {
			return err
		}
	}
	if !cfg.H2CUpstream {
		return nil
	}
	for _, upstream := range cfg.Upstreams {
		if !upstream.Enabled || !proxyUpstreamDiscoveryEnabled(upstream) {
			continue
		}
		if !strings.EqualFold(upstream.Discovery.Scheme, "http") {
			return fmt.Errorf("h2c_upstream requires all configured upstreams to use http")
		}
		if proxyUpstreamHasTLSConfig(upstream) {
			return fmt.Errorf("h2c_upstream cannot be combined with upstream TLS settings")
		}
	}
	targets, err := proxyRulesConfiguredTargets(cfg)
	if err != nil {
		return err
	}
	for _, target := range targets {
		if target == nil {
			continue
		}
		if !strings.EqualFold(target.Scheme, "http") {
			return fmt.Errorf("h2c_upstream requires all configured upstreams to use http")
		}
	}
	if proxyRulesHasGlobalTLSConfig(cfg) {
		return fmt.Errorf("h2c_upstream cannot be combined with upstream TLS settings")
	}
	return nil
}

func proxyUpstreamHTTP2Mode(cfg ProxyRulesConfig) string {
	return proxyGlobalHTTP2Mode(cfg)
}

func proxyGlobalTransportProfile(cfg ProxyRulesConfig, explicitMode string) proxyTransportProfile {
	return proxyConfiguredUpstreamTransportProfile(cfg, nil, explicitMode)
}

func proxyConfiguredUpstreamTransportProfile(cfg ProxyRulesConfig, upstream *ProxyUpstream, explicitMode string) proxyTransportProfile {
	mode := explicitMode
	if upstream != nil && strings.TrimSpace(mode) == "" {
		mode = upstream.HTTP2Mode
	}
	profile := proxyTransportProfile{
		HTTP2Mode: proxyConfiguredHTTP2Mode(cfg, mode),
		TLS: proxyTransportTLSConfig{
			InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
			CABundle:           cfg.TLSCABundle,
			MinVersion:         cfg.TLSMinVersion,
			MaxVersion:         cfg.TLSMaxVersion,
			ClientCert:         cfg.TLSClientCert,
			ClientKey:          cfg.TLSClientKey,
		},
	}
	if upstream == nil {
		return profile
	}
	if next := strings.TrimSpace(upstream.TLS.ServerName); next != "" {
		profile.TLS.ServerName = next
	}
	if next := strings.TrimSpace(upstream.TLS.CABundle); next != "" {
		profile.TLS.CABundle = next
	}
	if next := strings.TrimSpace(upstream.TLS.MinVersion); next != "" {
		profile.TLS.MinVersion = next
	}
	if next := strings.TrimSpace(upstream.TLS.MaxVersion); next != "" {
		profile.TLS.MaxVersion = next
	}
	if next := strings.TrimSpace(upstream.TLS.ClientCert); next != "" {
		profile.TLS.ClientCert = next
	}
	if next := strings.TrimSpace(upstream.TLS.ClientKey); next != "" {
		profile.TLS.ClientKey = next
	}
	return profile
}

func proxyTransportKey(profile proxyTransportProfile) string {
	raw, err := json.Marshal(profile)
	if err != nil {
		return normalizeProxyHTTP2Mode(profile.HTTP2Mode)
	}
	return string(raw)
}

func normalizeProxyTransportTLSConfig(cfg proxyTransportTLSConfig) proxyTransportTLSConfig {
	cfg.CABundle = strings.TrimSpace(cfg.CABundle)
	cfg.MinVersion = normalizeProxyTLSVersion(cfg.MinVersion)
	cfg.MaxVersion = normalizeProxyTLSVersion(cfg.MaxVersion)
	cfg.ServerName = strings.TrimSpace(cfg.ServerName)
	cfg.ClientCert = strings.TrimSpace(cfg.ClientCert)
	cfg.ClientKey = strings.TrimSpace(cfg.ClientKey)
	return cfg
}

func normalizeProxyTransportProfile(profile proxyTransportProfile) proxyTransportProfile {
	profile.HTTP2Mode = normalizeProxyHTTP2Mode(profile.HTTP2Mode)
	profile.TLS = normalizeProxyTransportTLSConfig(profile.TLS)
	return profile
}

func proxyTransportProfileFromKey(key string) (proxyTransportProfile, bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return proxyTransportProfile{}, false
	}
	var profile proxyTransportProfile
	if err := json.Unmarshal([]byte(key), &profile); err != nil {
		return proxyTransportProfile{}, false
	}
	return normalizeProxyTransportProfile(profile), true
}

func proxyTransportTLSSpecificity(cfg proxyTransportTLSConfig) int {
	score := 0
	if cfg.CABundle != "" {
		score++
	}
	if cfg.MinVersion != "" {
		score++
	}
	if cfg.MaxVersion != "" {
		score++
	}
	if cfg.ServerName != "" {
		score++
	}
	if cfg.ClientCert != "" {
		score++
	}
	if cfg.ClientKey != "" {
		score++
	}
	return score
}

func proxySelectTransportByMode(profiles map[string]proxyTransportProfile, transports map[string]http.RoundTripper, desired proxyTransportProfile, mode string) http.RoundTripper {
	mode = normalizeProxyHTTP2Mode(mode)
	if mode == "" {
		mode = proxyHTTP2ModeDefault
	}
	desired = normalizeProxyTransportProfile(desired)
	if rt, ok := transports[proxyTransportKey(desired)]; ok && rt != nil {
		return rt
	}
	bestKey := ""
	bestScore := -1 << 30
	keys := make([]string, 0, len(profiles))
	for key := range profiles {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		profile := normalizeProxyTransportProfile(profiles[key])
		if normalizeProxyHTTP2Mode(profile.HTTP2Mode) != mode {
			continue
		}
		rt := transports[key]
		if rt == nil {
			continue
		}
		score := 0
		if profile.TLS.InsecureSkipVerify == desired.TLS.InsecureSkipVerify {
			score += 32
		}
		if profile.TLS.CABundle == desired.TLS.CABundle {
			score += 16
		}
		if profile.TLS.MinVersion == desired.TLS.MinVersion {
			score += 8
		}
		if profile.TLS.MaxVersion == desired.TLS.MaxVersion {
			score += 8
		}
		if profile.TLS.ServerName == desired.TLS.ServerName {
			score += 16
		}
		if profile.TLS.ClientCert == desired.TLS.ClientCert {
			score += 12
		}
		if profile.TLS.ClientKey == desired.TLS.ClientKey {
			score += 12
		}
		score -= proxyTransportTLSSpecificity(profile.TLS)
		if bestKey == "" || score > bestScore {
			bestKey = key
			bestScore = score
		}
	}
	if bestKey != "" {
		return transports[bestKey]
	}
	return nil
}

func proxyTransportProfileCatalog(cfg ProxyRulesConfig) (map[string]proxyTransportProfile, error) {
	out := make(map[string]proxyTransportProfile)
	addProfile := func(profile proxyTransportProfile) {
		out[proxyTransportKey(profile)] = profile
	}
	addProfile(proxyGlobalTransportProfile(cfg, proxyHTTP2ModeDefault))
	addProfile(proxyGlobalTransportProfile(cfg, proxyHTTP2ModeForceAttempt))
	addProfile(proxyGlobalTransportProfile(cfg, proxyHTTP2ModeH2C))
	for i := range cfg.Upstreams {
		profile := proxyConfiguredUpstreamTransportProfile(cfg, &cfg.Upstreams[i], cfg.Upstreams[i].HTTP2Mode)
		addProfile(profile)
	}
	for key, profile := range out {
		if _, err := buildProxyTransportFromProfile(cfg, profile); err != nil {
			return nil, fmt.Errorf("transport profile %q: %w", key, err)
		}
	}
	return out, nil
}

func closeIdleProxyRoundTripper(rt http.RoundTripper) {
	if closer, ok := rt.(interface{ CloseIdleConnections() }); ok && closer != nil {
		closer.CloseIdleConnections()
	}
}

func closeIdleProxyTransportSet(transports map[string]http.RoundTripper) {
	if len(transports) == 0 {
		return
	}
	seen := map[http.RoundTripper]struct{}{}
	for _, rt := range transports {
		if rt == nil {
			continue
		}
		if _, ok := seen[rt]; ok {
			continue
		}
		seen[rt] = struct{}{}
		closeIdleProxyRoundTripper(rt)
	}
}

func persistProxyConfigAuthoritative(path string, expectedETag string, prepared proxyRulesPreparedUpdate, source string, actor string, restoredFromVersionID int64) (string, int64, error) {
	store, err := requireConfigDBStore()
	if err != nil {
		return "", 0, err
	}
	reason := "proxy config update"
	if strings.TrimSpace(source) == configVersionSourceRollback {
		reason = "proxy config rollback"
	}
	rec, err := store.writeProxyConfigVersion(expectedETag, prepared.cfg, source, actor, reason, restoredFromVersionID)
	if err != nil {
		return "", 0, err
	}
	return rec.ETag, rec.VersionID, nil
}

func mustJSON(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(b) + "\n"
}

func clampProxyRollbackMax(v int) int {
	if v <= 0 {
		return 8
	}
	if v > 64 {
		return 64
	}
	return v
}

func (rt *proxyRuntime) pushRollbackLocked(entry proxyRollbackEntry) {
	if strings.TrimSpace(entry.Raw) == "" {
		return
	}
	if rt.rollbackMax <= 0 {
		return
	}
	rt.rollbackStack = append(rt.rollbackStack, entry)
	if len(rt.rollbackStack) > rt.rollbackMax {
		trim := len(rt.rollbackStack) - rt.rollbackMax
		rt.rollbackStack = append([]proxyRollbackEntry(nil), rt.rollbackStack[trim:]...)
	}
}

func proxyURLSame(a, b *url.URL) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.String() == b.String()
}

func safeProxyURL(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "-"
	}
	return v
}

func proxyTargetLabel(target *url.URL) string {
	if target == nil {
		return "-"
	}
	if value := strings.TrimSpace(target.String()); value != "" {
		return edgeconfigsnapshot.RedactURL(value)
	}
	return "-"
}

// proxyTracedURL is the URL of an upstream request without the credentials that
// the configuration puts into it.
func proxyTracedURL(target *url.URL) string {
	traced := *target
	traced.User = nil
	traced.RawQuery = logredact.QueryNames(target.RawQuery)
	return traced.String()
}

func safeProxyValue(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "-"
	}
	return v
}

func emitProxyConfigApplied(msg string, cfg ProxyRulesConfig) {
	log.Printf("[PROXY][INFO] %s proxy_engine_mode=%s upstream=%s upstream_count=%d strategy=%s force_http2=%t h2c_upstream=%t disable_compression=%t expose_waf_debug_headers=%t emit_upstream_name_request_header=%t response_compression_enabled=%t response_compression_algorithms=%s response_compression_min_bytes=%d response_compression_mime_types=%d upstream_keepalive_sec=%d expect_continue_timeout=%ds buffer_request_body=%t max_response_buffer_bytes=%d flush_interval_ms=%d health_check_path=%s health_check_interval_sec=%d health_check_timeout_sec=%d error_html_file=%s error_redirect_url=%s response_header_sanitize_mode=%s response_header_sanitize_remove=%d response_header_sanitize_keep=%d response_header_sanitize_debug=%t tls_insecure_skip_verify=%t mtls=%t", msg, normalizeProxyEngineMode(config.ProxyEngineMode), proxyDisplayUpstream(cfg), len(proxyConfiguredUpstreams(cfg)), cfg.LoadBalancingStrategy, cfg.ForceHTTP2, cfg.H2CUpstream, cfg.DisableCompression, cfg.ExposeWAFDebugHeaders, cfg.EmitUpstreamNameRequestHeader, cfg.ResponseCompression.Enabled, strings.Join(cfg.ResponseCompression.Algorithms, ","), cfg.ResponseCompression.MinBytes, len(cfg.ResponseCompression.MIMETypes), cfg.UpstreamKeepAliveSec, cfg.ExpectContinueTimeout, cfg.BufferRequestBody, cfg.MaxResponseBufferBytes, cfg.FlushIntervalMS, cfg.HealthCheckPath, cfg.HealthCheckInterval, cfg.HealthCheckTimeout, safeProxyValue(cfg.ErrorHTMLFile), safeProxyValue(edgeconfigsnapshot.RedactURL(cfg.ErrorRedirectURL)), cfg.ResponseHeaderSanitize.Mode, len(cfg.ResponseHeaderSanitize.CustomRemove), len(cfg.ResponseHeaderSanitize.CustomKeep), cfg.ResponseHeaderSanitize.DebugLog, cfg.TLSInsecureSkipVerify, cfg.TLSClientCert != "")
}

func emitProxyTLSInsecureWarning(cfg ProxyRulesConfig) {
	if !cfg.TLSInsecureSkipVerify {
		return
	}
	log.Printf("[PROXY][WARN] tls_insecure_skip_verify=true: backend TLS certificate verification is disabled")
}

type dynamicProxyTransport struct {
	mu         sync.RWMutex
	profiles   map[string]proxyTransportProfile
	transports map[string]http.RoundTripper
	tracker    *upstreamHealthMonitor
}

func newDynamicProxyTransport(cfg ProxyRulesConfig, tracker *upstreamHealthMonitor) (*dynamicProxyTransport, error) {
	profiles, err := proxyTransportProfileCatalog(cfg)
	if err != nil {
		return nil, err
	}
	transports, err := buildProxyTransportSet(cfg, profiles)
	if err != nil {
		return nil, err
	}
	return &dynamicProxyTransport{profiles: profiles, transports: transports, tracker: tracker}, nil
}

func cloneProxyTransportRequestWithContext(req *http.Request, ctx context.Context) *http.Request {
	out := req.WithContext(ctx)
	out.Header = cloneProxyHeaderMapForMutation(req.Header, 2)
	return out
}

func cloneProxyRetryBaseRequest(req *http.Request, ctx context.Context) *http.Request {
	if ctx == nil {
		ctx = req.Context()
	}
	if req.Form != nil || req.PostForm != nil || req.MultipartForm != nil {
		return req.Clone(ctx)
	}
	out := req.WithContext(ctx)
	out.URL = cloneURL(req.URL)
	out.Header = cloneProxyHeaderMap(req.Header)
	out.Trailer = cloneProxyHeaderMap(req.Trailer)
	if req.TransferEncoding != nil {
		out.TransferEncoding = append([]string(nil), req.TransferEncoding...)
	}
	return out
}

func cloneProxyHeaderMapForMutation(src http.Header, extra int) http.Header {
	if src == nil {
		return make(http.Header, extra)
	}
	dst := make(http.Header, len(src)+extra)
	for name, values := range src {
		dst[name] = values
	}
	return dst
}

func cloneProxyHeaderMap(src http.Header) http.Header {
	if src == nil {
		return nil
	}
	dst := make(http.Header, len(src))
	for name, values := range src {
		dst[name] = values
	}
	return dst
}

func (d *dynamicProxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	d.mu.RLock()
	profiles := d.profiles
	transports := d.transports
	tracker := d.tracker
	d.mu.RUnlock()
	var metrics *proxyTransportMetrics
	if tracker != nil {
		metrics = tracker.metrics
	}
	baseCtx := req.Context()
	if err := baseCtx.Err(); err != nil {
		return nil, err
	}
	ctx := baseCtx
	var span oteltrace.Span
	traceUpstream := observability.TracingEnabled()
	if traceUpstream {
		tracer := otel.Tracer("tukuyomi/upstream")
		ctx, span = tracer.Start(
			baseCtx,
			"proxy.upstream",
			oteltrace.WithSpanKind(oteltrace.SpanKindClient),
			oteltrace.WithAttributes(
				attribute.String("http.request.method", req.Method),
				attribute.String("server.address", req.URL.Host),
				attribute.String("url.full", proxyTracedURL(req.URL)),
			),
		)
	}
	classification, _ := proxyRouteClassificationFromContext(baseCtx)
	selection, _ := proxyRouteTransportSelectionFromContext(baseCtx)
	targets := selection.OrderedTargets
	if len(targets) == 0 && selection.Target != nil {
		targets = []proxyRouteTargetCandidate{{
			Key:          selection.HealthKey,
			Name:         selection.SelectedUpstream,
			Target:       cloneURL(selection.Target),
			Weight:       1,
			Managed:      selection.HealthKey != "",
			HTTP2Mode:    normalizeProxyHTTP2Mode(selection.SelectedHTTP2Mode),
			TransportKey: selection.SelectedTransportKey,
		}}
	}
	retryPolicy := classification.RetryPolicy
	maxAttempts := 1
	if retryPolicy.Enabled() && retryPolicy.AllowsMethod(req.Method) {
		maxAttempts += retryPolicy.Attempts
	}
	if len(targets) > 0 && len(targets) < maxAttempts {
		maxAttempts = len(targets)
	}
	if len(targets) == 0 {
		rt := proxyRoundTripperForCandidate(profiles, transports, "", selection.SelectedTransportKey, selection.SelectedHTTP2Mode)
		outReq := req
		if traceUpstream {
			outReq = cloneProxyTransportRequestWithContext(req, ctx)
			otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(outReq.Header))
		}
		resp, err := rt.RoundTrip(outReq)
		endProxyTransportSpan(span, resp, err)
		return resp, err
	}
	if !traceUpstream && len(targets) == 1 && maxAttempts == 1 && proxyOutgoingRequestMatchesCandidate(req, classification, targets[0]) {
		return roundTripSingleProxyTargetFast(req, targets[0], selection, profiles, transports, tracker, metrics, retryPolicy)
	}

	var lastErr error
	// A body that cannot be read again allows a single sent attempt:
	// another one would fail before it is sent and hide the first answer.
	// Targets skipped before sending do not use the body up.
	bodyReplayable := req.Body == nil || req.GetBody != nil || proxyRequestKnownBodyless(req)
	sentAttempts := 0
	for i, candidate := range targets {
		if err := baseCtx.Err(); err != nil {
			lastErr = err
			break
		}
		if normalizeProxyHTTP2Mode(candidate.HTTP2Mode) == proxyHTTP2ModeDefault && selection.SelectedHTTP2Mode != "" {
			candidate.HTTP2Mode = selection.SelectedHTTP2Mode
		}
		if tracker != nil && candidate.Key != "" {
			passiveRetry, ok := tracker.AcquireTarget(candidate.Key)
			if !ok {
				if metrics != nil {
					metrics.RecordError(candidate.Name, candidate.Target, candidate.Managed, proxyTransportErrorKindUnavailable)
					if i+1 < len(targets) {
						metrics.RecordRetry(candidate.Name, candidate.Target, candidate.Managed, proxyTransportRetryReasonUnavailable)
					}
				}
				lastErr = fmt.Errorf("backend unavailable for retry target %q", candidate.Name)
				continue
			}
			if passiveRetry {
				// The answer is recorded before RoundTrip returns.
				defer tracker.EndPassiveRetry(candidate.Key)
			}
		}

		attemptReq, cancel, err := cloneProxyRetryRequest(req, ctx, classification, candidate, sentAttempts, retryPolicy)
		if err != nil {
			if tracker != nil && candidate.Key != "" {
				tracker.ReleaseTarget(candidate.Key)
			}
			lastErr = err
			break
		}
		otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(attemptReq.Header))
		attemptStarted := time.Now()
		attemptRT := proxyRoundTripperForCandidate(profiles, transports, candidate.TransportKey, selection.SelectedTransportKey, candidate.HTTP2Mode)
		sentAttempts++
		canRetry := sentAttempts < maxAttempts && i+1 < len(targets) && bodyReplayable
		resp, err := attemptRT.RoundTrip(attemptReq)
		if metrics != nil {
			metrics.RecordAttempt(candidate.Name, candidate.Target, candidate.Managed, time.Since(attemptStarted))
		}
		// A per-attempt timeout still counts against the upstream.
		clientCanceled := baseCtx.Err() == context.Canceled
		if clientCanceled {
			closeProxyResponseBody(resp)
			err = context.Canceled
		}
		if err != nil && (clientCanceled || proxyRequestBodyReadError(req) != nil || proxyClientRequestBuildError(req, err) != nil) {
			// The client cancelled, did not finish its body or sent a
			// request that cannot be forwarded.
			if tracker != nil && candidate.Key != "" {
				tracker.ReleaseTarget(candidate.Key)
			}
			if cancel != nil {
				cancel()
			}
			endProxyTransportSpan(span, nil, err)
			return nil, err
		}
		if err != nil {
			if tracker != nil && candidate.Key != "" {
				if !isNativeRequestBuildError(err) {
					tracker.RecordPassiveFailure(candidate.Key, 0, err)
				}
				tracker.ReleaseTarget(candidate.Key)
			}
			if metrics != nil {
				metrics.RecordError(candidate.Name, candidate.Target, candidate.Managed, proxyTransportErrorKindTransport)
				if canRetry {
					metrics.RecordRetry(candidate.Name, candidate.Target, candidate.Managed, proxyTransportRetryReasonTransport)
				}
			}
			if cancel != nil {
				cancel()
			}
			lastErr = err
			if canRetry {
				if retryPolicy.Backoff > 0 {
					select {
					case <-baseCtx.Done():
					case <-time.After(retryPolicy.Backoff):
					}
				}
				continue
			}
			endProxyTransportSpan(span, nil, err)
			return nil, err
		}

		passiveUnhealthyStatus := retryPolicy.PassiveUnhealthyStatus(resp.StatusCode)
		statusCountsAsError := retryPolicy.StatusCountsAsError(resp.StatusCode)
		shouldRetryStatus := canRetry && retryPolicy.RetryableStatus(resp.StatusCode)
		if shouldRetryStatus {
			if tracker != nil && candidate.Key != "" {
				if passiveUnhealthyStatus {
					tracker.RecordPassiveFailure(candidate.Key, resp.StatusCode, nil)
				} else {
					tracker.RecordPassiveSuccess(candidate.Key, resp.StatusCode)
				}
				tracker.ReleaseTarget(candidate.Key)
			}
			if metrics != nil {
				metrics.RecordError(candidate.Name, candidate.Target, candidate.Managed, proxyTransportErrorKindStatus)
				metrics.RecordRetry(candidate.Name, candidate.Target, candidate.Managed, proxyTransportRetryReasonStatus)
			}
			if resp.Body != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
				_ = resp.Body.Close()
			}
			if cancel != nil {
				cancel()
			}
			if retryPolicy.Backoff > 0 {
				select {
				case <-baseCtx.Done():
				case <-time.After(retryPolicy.Backoff):
				}
			}
			lastErr = fmt.Errorf("retryable status code: %d", resp.StatusCode)
			continue
		}

		if tracker != nil && candidate.Key != "" {
			if passiveUnhealthyStatus {
				tracker.RecordPassiveFailure(candidate.Key, resp.StatusCode, nil)
			} else {
				tracker.RecordPassiveSuccess(candidate.Key, resp.StatusCode)
			}
		}
		if metrics != nil && statusCountsAsError {
			metrics.RecordError(candidate.Name, candidate.Target, candidate.Managed, proxyTransportErrorKindStatus)
		}
		if resp == nil || resp.Body == nil {
			if tracker != nil && candidate.Key != "" {
				tracker.ReleaseTarget(candidate.Key)
			}
			if cancel != nil {
				cancel()
			}
			endProxyTransportSpan(span, resp, nil)
			return resp, nil
		}
		resp.Body = &proxyTrackedReadCloser{
			ReadCloser: resp.Body,
			ctx:        attemptReq.Context(),
			tracker:    tracker,
			key:        candidate.Key,
			status:     resp.StatusCode,
			release: func() {
				if tracker != nil && candidate.Key != "" {
					tracker.ReleaseTarget(candidate.Key)
				}
				if cancel != nil {
					cancel()
				}
			},
			span: span,
		}
		return resp, nil
	}
	endProxyTransportSpan(span, nil, lastErr)
	return nil, lastErr
}

func proxyOutgoingRequestMatchesCandidate(req *http.Request, classification proxyRouteClassification, candidate proxyRouteTargetCandidate) bool {
	if req == nil || req.URL == nil || candidate.Target == nil {
		return false
	}
	if classification.RewrittenPath == "" {
		return false
	}
	expectedReqURL := url.URL{
		Path:     classification.RewrittenPath,
		RawPath:  classification.RewrittenRawPath,
		RawQuery: classification.RewrittenQuery,
	}
	expectedPath, expectedRawPath := joinProxyURLPath(candidate.Target, &expectedReqURL)
	expectedQuery := expectedReqURL.RawQuery
	if candidate.Target.RawQuery != "" {
		if expectedQuery == "" {
			expectedQuery = candidate.Target.RawQuery
		} else {
			expectedQuery = candidate.Target.RawQuery + "&" + expectedQuery
		}
	}
	expectedHost := resolveProxyRouteForwardedHost(classification.OriginalHost, candidate.Target.Host, classification.RewrittenHost, classification.Source)
	return req.URL.Scheme == candidate.Target.Scheme &&
		req.URL.Host == candidate.Target.Host &&
		req.URL.Path == expectedPath &&
		req.URL.RawPath == expectedRawPath &&
		req.URL.RawQuery == expectedQuery &&
		strings.TrimSpace(req.Host) == expectedHost
}

func roundTripSingleProxyTargetFast(req *http.Request, candidate proxyRouteTargetCandidate, selection proxyRouteTransportSelection, profiles map[string]proxyTransportProfile, transports map[string]http.RoundTripper, tracker *upstreamHealthMonitor, metrics *proxyTransportMetrics, retryPolicy proxyRetryPolicy) (*http.Response, error) {
	if normalizeProxyHTTP2Mode(candidate.HTTP2Mode) == proxyHTTP2ModeDefault && selection.SelectedHTTP2Mode != "" {
		candidate.HTTP2Mode = selection.SelectedHTTP2Mode
	}
	if tracker != nil && candidate.Key != "" {
		passiveRetry, ok := tracker.AcquireTarget(candidate.Key)
		if !ok {
			if metrics != nil {
				metrics.RecordError(candidate.Name, candidate.Target, candidate.Managed, proxyTransportErrorKindUnavailable)
			}
			return nil, fmt.Errorf("backend unavailable for retry target %q", candidate.Name)
		}
		if passiveRetry {
			// The answer is recorded before this function returns.
			defer tracker.EndPassiveRetry(candidate.Key)
		}
	}

	attemptStarted := time.Now()
	attemptRT := proxyRoundTripperForCandidate(profiles, transports, candidate.TransportKey, selection.SelectedTransportKey, candidate.HTTP2Mode)
	resp, err := attemptRT.RoundTrip(req)
	if metrics != nil {
		metrics.RecordAttempt(candidate.Name, candidate.Target, candidate.Managed, time.Since(attemptStarted))
	}
	clientCanceled := req.Context().Err() == context.Canceled
	if clientCanceled {
		closeProxyResponseBody(resp)
		err = context.Canceled
	}
	if err != nil && (clientCanceled || proxyRequestBodyReadError(req) != nil || proxyClientRequestBuildError(req, err) != nil) {
		// Client errors and cancellations do not count against the upstream.
		if tracker != nil && candidate.Key != "" {
			tracker.ReleaseTarget(candidate.Key)
		}
		return nil, err
	}
	if err != nil {
		if tracker != nil && candidate.Key != "" {
			if !isNativeRequestBuildError(err) {
				tracker.RecordPassiveFailure(candidate.Key, 0, err)
			}
			tracker.ReleaseTarget(candidate.Key)
		}
		if metrics != nil {
			metrics.RecordError(candidate.Name, candidate.Target, candidate.Managed, proxyTransportErrorKindTransport)
		}
		return nil, err
	}

	passiveUnhealthyStatus := resp != nil && retryPolicy.PassiveUnhealthyStatus(resp.StatusCode)
	statusCountsAsError := resp != nil && retryPolicy.StatusCountsAsError(resp.StatusCode)
	if tracker != nil && candidate.Key != "" {
		if passiveUnhealthyStatus {
			tracker.RecordPassiveFailure(candidate.Key, resp.StatusCode, nil)
		} else if resp != nil {
			tracker.RecordPassiveSuccess(candidate.Key, resp.StatusCode)
		}
	}
	if metrics != nil && statusCountsAsError {
		metrics.RecordError(candidate.Name, candidate.Target, candidate.Managed, proxyTransportErrorKindStatus)
	}
	if resp == nil || resp.Body == nil {
		if tracker != nil && candidate.Key != "" {
			tracker.ReleaseTarget(candidate.Key)
		}
		return resp, nil
	}
	if tracker != nil && candidate.Key != "" {
		resp.Body = &proxyTrackedReadCloser{
			ReadCloser: resp.Body,
			ctx:        req.Context(),
			tracker:    tracker,
			key:        candidate.Key,
			status:     resp.StatusCode,
			release: func() {
				tracker.ReleaseTarget(candidate.Key)
			},
		}
	}
	return resp, nil
}

func (d *dynamicProxyTransport) Update(cfg ProxyRulesConfig) error {
	if d == nil {
		return nil
	}
	profiles, err := proxyTransportProfileCatalog(cfg)
	if err != nil {
		return err
	}
	transports, err := buildProxyTransportSet(cfg, profiles)
	if err != nil {
		return err
	}
	d.mu.Lock()
	old := d.transports
	d.profiles = profiles
	d.transports = transports
	d.mu.Unlock()
	closeIdleProxyTransportSet(old)
	return nil
}

type proxyTrackedReadCloser struct {
	io.ReadCloser
	ctx      context.Context
	tracker  *upstreamHealthMonitor
	key      string
	status   int
	bodyDone atomic.Bool
	once     sync.Once
	release  func()
	span     oteltrace.Span
}

func cloneProxyRetryRequest(req *http.Request, ctx context.Context, classification proxyRouteClassification, candidate proxyRouteTargetCandidate, attempt int, retryPolicy proxyRetryPolicy) (*http.Request, context.CancelFunc, error) {
	if req == nil {
		return nil, nil, fmt.Errorf("request is required")
	}
	out := cloneProxyRetryBaseRequest(req, ctx)
	// attempt counts the attempts already sent: only those have read the body.
	if attempt > 0 && req.Body != nil {
		if req.GetBody == nil {
			if !proxyRequestKnownBodyless(req) {
				return nil, nil, fmt.Errorf("request body is not rewindable for retry")
			}
			// An empty body of the same kind as the first attempt's, so the
			// retry is written with the same framing: http.NoBody stays
			// http.NoBody, anything else gets the empty reader the HTTP/1
			// codec builds. Never req.Body itself: the first attempt's sender
			// may still be reading it (native HTTP/2).
			if req.Body == http.NoBody {
				out.Body = http.NoBody
			} else {
				out.Body = io.NopCloser(bytes.NewReader(nil))
			}
		} else {
			body, err := req.GetBody()
			if err != nil {
				return nil, nil, err
			}
			out.Body = body
		}
	}
	if out.URL == nil {
		out.URL = &url.URL{}
	}
	rewriteProxyOutgoingURL(out, candidate.Target, classification.RewrittenPath, classification.RewrittenRawPath, classification.RewrittenQuery)
	out.Host = resolveProxyRouteForwardedHost(classification.OriginalHost, candidate.Target.Host, classification.RewrittenHost, classification.Source)
	var cancel context.CancelFunc
	if retryPolicy.PerTryTimeout > 0 {
		ctx, nextCancel := context.WithTimeout(out.Context(), retryPolicy.PerTryTimeout)
		out = out.WithContext(ctx)
		cancel = nextCancel
	}
	return out, cancel, nil
}

// proxyRequestKnownBodyless reports whether req carries no body by its own
// framing, without reading the body. An HTTP/1 request with neither
// Content-Length nor Transfer-Encoding has no body (RFC 9112 section 6.3); the
// HTTP/1 codec reports it as ContentLength -1. HTTP/2 and HTTP/3 also report
// -1 for a body of unknown length, so there only ContentLength 0 counts.
func proxyRequestKnownBodyless(req *http.Request) bool {
	if req.Body == http.NoBody {
		return true
	}
	if len(req.TransferEncoding) > 0 {
		return false
	}
	return req.ContentLength == 0 || (req.ContentLength < 0 && req.ProtoMajor == 1)
}

func (r *proxyTrackedReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err == nil || r.tracker == nil || r.status == http.StatusSwitchingProtocols || r.bodyDone.Swap(true) {
		return n, err
	}
	if r.ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, http.ErrAbortHandler) {
		return n, err
	}
	r.tracker.recordPassiveBody(r.key, r.status, err)
	return n, err
}

func (r *proxyTrackedReadCloser) Close() error {
	if r == nil || r.ReadCloser == nil {
		return nil
	}
	r.bodyDone.Store(true)
	err := r.ReadCloser.Close()
	r.once.Do(func() {
		if r.release != nil {
			r.release()
		}
		if r.span != nil {
			r.span.End()
		}
	})
	return err
}

func (r *proxyTrackedReadCloser) Write(p []byte) (int, error) {
	if rw, ok := r.ReadCloser.(io.Writer); ok {
		return rw.Write(p)
	}
	return 0, fmt.Errorf("response body does not support write")
}

func endProxyTransportSpan(span oteltrace.Span, resp *http.Response, err error) {
	if span == nil {
		return
	}
	if resp != nil {
		span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
	}
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	} else {
		span.SetStatus(codes.Ok, "")
	}
	span.End()
}

func buildProxyTransport(cfg ProxyRulesConfig) http.RoundTripper {
	rt, err := buildProxyTransportFromProfile(cfg, proxyGlobalTransportProfile(cfg, proxyGlobalHTTP2Mode(cfg)))
	if err != nil || rt == nil {
		if err == nil {
			err = fmt.Errorf("nil proxy transport")
		}
		return proxyStaticErrorTransport{err: fmt.Errorf("proxy transport initialization failed: %w", err)}
	}
	return rt
}

func buildProxyTransportSet(cfg ProxyRulesConfig, profiles map[string]proxyTransportProfile) (map[string]http.RoundTripper, error) {
	out := make(map[string]http.RoundTripper, len(profiles))
	for key, profile := range profiles {
		rt, err := buildProxyTransportFromProfile(cfg, profile)
		if err != nil {
			closeIdleProxyTransportSet(out)
			return nil, err
		}
		out[key] = rt
	}
	return out, nil
}

func buildProxyTransportFromProfile(cfg ProxyRulesConfig, profile proxyTransportProfile) (http.RoundTripper, error) {
	switch normalizeProxyHTTP2Mode(profile.HTTP2Mode) {
	case proxyHTTP2ModeForceAttempt:
		return buildProxyNativeHTTP2Transport(cfg, profile, proxyHTTP2ModeForceAttempt)
	case proxyHTTP2ModeH2C:
		return buildProxyNativeHTTP2Transport(cfg, profile, proxyHTTP2ModeH2C)
	default:
		return buildProxyNativeHTTP1Transport(cfg, profile)
	}
}

func proxyRoundTripperForCandidate(profiles map[string]proxyTransportProfile, transports map[string]http.RoundTripper, transportKey string, fallbackKey string, mode string) http.RoundTripper {
	if transportKey != "" {
		if rt, ok := transports[transportKey]; ok && rt != nil {
			return rt
		}
	}
	if fallbackKey != "" {
		if rt, ok := transports[fallbackKey]; ok && rt != nil {
			return rt
		}
	}
	fallbackProfile := normalizeProxyTransportProfile(proxyTransportProfile{HTTP2Mode: normalizeProxyHTTP2Mode(mode)})
	if profile, ok := proxyTransportProfileFromKey(transportKey); ok {
		fallbackProfile = profile
	}
	if profile, ok := proxyTransportProfileFromKey(fallbackKey); ok {
		fallbackProfile = profile
	}
	if rt := proxySelectTransportByMode(profiles, transports, fallbackProfile, fallbackProfile.HTTP2Mode); rt != nil {
		return rt
	}
	for _, rt := range transports {
		if rt != nil {
			return rt
		}
	}
	return proxyStaticErrorTransport{err: fmt.Errorf("proxy transport is not available for mode %q", mode)}
}

type proxyStaticErrorTransport struct {
	err error
}

func (t proxyStaticErrorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	if t.err != nil {
		return nil, t.err
	}
	return nil, fmt.Errorf("proxy transport is not available")
}

func proxyUpstreamKeepAliveDuration(cfg ProxyRulesConfig) time.Duration {
	sec := cfg.UpstreamKeepAliveSec
	if sec <= 0 {
		sec = defaultProxyUpstreamKeepAliveSec
	}
	return time.Duration(sec) * time.Second
}

func buildProxyTLSClientConfigForProfile(profile proxyTransportTLSConfig) (*tls.Config, error) {
	certPath := strings.TrimSpace(profile.ClientCert)
	keyPath := strings.TrimSpace(profile.ClientKey)
	if (certPath == "") != (keyPath == "") {
		return nil, fmt.Errorf("tls_client_cert and tls_client_key must be set together")
	}
	caBundle := strings.TrimSpace(profile.CABundle)
	minVersion, err := parseProxyTLSVersion(profile.MinVersion, "tls_min_version")
	if err != nil {
		return nil, err
	}
	maxVersion, err := parseProxyTLSVersion(profile.MaxVersion, "tls_max_version")
	if err != nil {
		return nil, err
	}
	serverName := strings.TrimSpace(profile.ServerName)
	if certPath == "" && caBundle == "" && minVersion == 0 && maxVersion == 0 && serverName == "" && !profile.InsecureSkipVerify {
		return nil, nil
	}

	tlsCfg := &tls.Config{InsecureSkipVerify: profile.InsecureSkipVerify}
	if minVersion != 0 {
		tlsCfg.MinVersion = minVersion
	}
	if maxVersion != 0 {
		tlsCfg.MaxVersion = maxVersion
	}
	if serverName != "" {
		tlsCfg.ServerName = serverName
	}
	if caBundle != "" {
		raw, err := os.ReadFile(caBundle)
		if err != nil {
			return nil, fmt.Errorf("load proxy tls ca bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("load proxy tls ca bundle: no certificates found")
		}
		tlsCfg.RootCAs = pool
	}
	if certPath == "" {
		return tlsCfg, nil
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load proxy tls client certificate: %w", err)
	}
	tlsCfg.Certificates = []tls.Certificate{cert}
	return tlsCfg, nil
}

// maxBufferedProxyRequestBodyBytes bounds buffer_request_body with the same
// default as Runtime App request bodies.
const maxBufferedProxyRequestBodyBytes = defaultVhostMaxRequestBodyBytes

var errBufferedProxyRequestBodyTooLarge = errors.New("buffered proxy request body exceeds limit")

func maybeBufferProxyRequestBody(req *http.Request) error {
	cfg := currentProxyConfig()
	if !cfg.BufferRequestBody || req == nil || req.Body == nil {
		return nil
	}
	_, err := spoolRequestBody(req, maxBufferedProxyRequestBodyBytes, errBufferedProxyRequestBodyTooLarge)
	return err
}

func bufferedProxyRequestBodyErrorStatus(err error) int {
	switch {
	case errors.Is(err, errBufferedProxyRequestBodyTooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, spool.ErrFull), errors.Is(err, spool.ErrWrite):
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadRequest
	}
}

// spooledRequestBody is a request body that was read to its end.
type spooledRequestBody struct {
	io.Reader
	buffer *spool.Buffer
}

// Close leaves the buffer to closeSpooledRequestBody: a transport closes the
// body, and a retry reads it again.
func (*spooledRequestBody) Close() error { return nil }

// closeSpooledRequestBody frees the buffer at the end of the request.
func closeSpooledRequestBody(req *http.Request) {
	if req == nil {
		return
	}
	if body, ok := req.Body.(*spooledRequestBody); ok {
		_ = body.buffer.Close()
	}
}

// spoolRequestBody reads the body of req to its end and replaces it with one
// that can be read again. A body above limit is tooLarge.
func spoolRequestBody(req *http.Request, limit int64, tooLarge error) (*spool.Buffer, error) {
	if req == nil || req.Body == nil {
		return nil, nil
	}
	if req.ContentLength > limit {
		return nil, fmt.Errorf("%w: content_length=%d limit=%d", tooLarge, req.ContentLength, limit)
	}
	var buffer *spool.Buffer
	if body, ok := req.Body.(*spooledRequestBody); ok {
		buffer = body.buffer
	} else {
		var err error
		buffer, _, err = spool.Read(req.Body, limit+1)
		if err == nil && buffer.Size() > limit {
			err = fmt.Errorf("%w: limit=%d", tooLarge, limit)
		}
		if err != nil {
			_ = buffer.Close()
			logSpoolFull(err)
			return nil, err
		}
		_ = req.Body.Close()
	}
	open := func() io.ReadCloser { return &spooledRequestBody{Reader: buffer.Reader(), buffer: buffer} }
	req.Body = open()
	req.GetBody = func() (io.ReadCloser, error) { return open(), nil }
	req.ContentLength = buffer.Size()
	return buffer, nil
}

var lastSpoolFullWarning atomic.Int64

// logSpoolFull warns at most once a minute, as logRejectedRequestHeaders does.
func logSpoolFull(err error) {
	if !errors.Is(err, spool.ErrFull) && !errors.Is(err, spool.ErrWrite) {
		return
	}
	now := time.Now().UnixNano()
	prev := lastSpoolFullWarning.Load()
	if now-prev < int64(time.Minute) || !lastSpoolFullWarning.CompareAndSwap(prev, now) {
		return
	}
	log.Printf("[PROXY][WARN] answered a request with 503: %v (at most %d bytes in %s for all bodies)", err, int64(spool.TotalFileBytes), runtimefiles.TempDir)
}

func maybeBufferProxyResponseBody(res *http.Response) error {
	cfg := currentProxyConfig()
	if cfg.MaxResponseBufferBytes <= 0 || res == nil || res.Body == nil {
		return nil
	}
	if res.Request != nil && res.Request.Method == http.MethodHead {
		return nil
	}
	if isDirectStaticResponse(res) {
		return nil
	}
	if shouldStreamProxyResponseBody(res.Request) {
		return nil
	}
	if res.ContentLength > cfg.MaxResponseBufferBytes && res.ContentLength > 0 {
		return fmt.Errorf("upstream response exceeds max_response_buffer_bytes")
	}
	lr := io.LimitReader(res.Body, cfg.MaxResponseBufferBytes+1)
	body, err := io.ReadAll(lr)
	if err != nil {
		return err
	}
	if int64(len(body)) > cfg.MaxResponseBufferBytes {
		return fmt.Errorf("upstream response exceeds max_response_buffer_bytes")
	}
	_ = res.Body.Close()
	res.Body = io.NopCloser(bytes.NewReader(body))
	res.ContentLength = int64(len(body))
	if res.Header != nil {
		res.Header.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
	return nil
}

func shouldStreamProxyResponseBody(req *http.Request) bool {
	if req == nil || req.URL == nil {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodPost:
	default:
		return false
	}
	path := strings.TrimSpace(req.URL.Path)
	if path == "" {
		return false
	}
	for _, endpoint := range []string{
		"/v1/runtime-artifact-download",
		"/v1/proxy-rules-bundle-download",
		"/v1/waf-rule-artifact-download",
		"/v1/app-deploy-package-download",
	} {
		if path == endpoint || strings.HasSuffix(path, endpoint) {
			return true
		}
	}
	for _, marker := range []string{
		"/waf-rules/bundles/",
		"/app-deployments/packages/",
	} {
		if strings.Contains(path, marker) && strings.HasSuffix(path, "/download") {
			return true
		}
	}
	return false
}

func probeProxyUpstream(in ProxyRulesConfig, upstreamName string, timeout time.Duration) (string, int64, error) {
	target, err := proxyProbeTarget(in, upstreamName)
	if err != nil {
		return "", 0, err
	}
	network, address, displayAddress, err := proxyProbeEndpoint(target)
	if err != nil {
		return displayAddress, 0, err
	}
	start := time.Now()
	conn, err := net.DialTimeout(network, address, timeout)
	if err != nil {
		return displayAddress, 0, err
	}
	_ = conn.Close()
	return displayAddress, time.Since(start).Milliseconds(), nil
}

func proxyProbeTarget(cfg ProxyRulesConfig, upstreamName string) (*url.URL, error) {
	if upstreamName != "" {
		target, ok, err := proxyRouteConfiguredTarget(cfg, upstreamName)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("configured upstream %q not found", upstreamName)
		}
		return target, nil
	}
	if cfg.DefaultRoute != nil && proxyRouteEnabled(cfg.DefaultRoute.Enabled) {
		if target, ok, err := proxyRouteConfiguredTarget(cfg, cfg.DefaultRoute.Action.Upstream); err != nil {
			return nil, err
		} else if ok {
			return target, nil
		}
	}
	return proxyPrimaryTarget(cfg)
}

func proxyProbeEndpoint(target *url.URL) (string, string, string, error) {
	if target == nil {
		return "", "", "", fmt.Errorf("upstream target is required")
	}
	scheme := strings.ToLower(strings.TrimSpace(target.Scheme))
	switch scheme {
	case "fcgi":
		if strings.TrimSpace(target.Host) == "" && strings.TrimSpace(target.Path) != "" {
			socketPath := filepath.Clean(strings.TrimSpace(target.Path))
			return "unix", socketPath, socketPath, nil
		}
	case "static":
		return "", "", target.String(), fmt.Errorf("static upstream targets do not support network probing")
	}
	address, err := proxyDialAddress(target)
	if err != nil {
		return "", "", "", err
	}
	return "tcp", address, address, nil
}

func proxyConfiguredUpstreams(cfg ProxyRulesConfig) []ProxyUpstream {
	if len(cfg.Upstreams) == 0 {
		return nil
	}
	out := make([]ProxyUpstream, 0, len(cfg.Upstreams))
	for _, upstream := range cfg.Upstreams {
		if upstream.Generated {
			continue
		}
		out = append(out, upstream)
	}
	return out
}

func proxyMaterializedBackendUpstreams(cfg ProxyRulesConfig, discovery map[string]proxyDiscoveryRuntimeState) []ProxyUpstream {
	defs := proxyConfiguredUpstreams(cfg)
	if len(defs) == 0 {
		return nil
	}
	out := make([]ProxyUpstream, 0, len(defs))
	for _, upstream := range defs {
		if !proxyUpstreamDiscoveryEnabled(upstream) {
			out = append(out, upstream)
			continue
		}
		state, ok := discovery[upstream.Name]
		if !ok || len(state.Targets) == 0 {
			continue
		}
		for _, target := range state.Targets {
			next := upstream
			next.URL = target
			next.Generated = true
			next.GeneratedKind = proxyUpstreamGeneratedKindDiscoveredTarget
			next.ProviderClass = proxyUpstreamProviderClassDiscovered
			out = append(out, next)
		}
	}
	return out
}

func proxyBackendsVisibleUpstreams(cfg ProxyRulesConfig) []ProxyUpstream {
	if len(cfg.Upstreams) == 0 {
		return nil
	}
	out := make([]ProxyUpstream, 0, len(cfg.Upstreams))
	seen := make(map[string]struct{}, len(cfg.Upstreams))
	for _, upstream := range cfg.Upstreams {
		if !proxyUpstreamVisibleInBackendsSurface(upstream) {
			continue
		}
		key := strings.TrimSpace(upstream.Name) + "\x00" + strings.TrimSpace(upstream.URL)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, upstream)
	}
	return out
}

func proxyUpstreamVisibleInBackendsSurface(upstream ProxyUpstream) bool {
	return proxyUpstreamIsDirect(upstream)
}

func proxyDisplayUpstream(cfg ProxyRulesConfig) string {
	upstreams := proxyConfiguredUpstreams(cfg)
	if len(upstreams) == 0 {
		return "-"
	}
	names := make([]string, 0, len(upstreams))
	for _, upstream := range upstreams {
		if !upstream.Enabled {
			continue
		}
		if proxyUpstreamDiscoveryEnabled(upstream) {
			names = append(names, "discovery:"+proxyDiscoverySource(upstream.Discovery))
			continue
		}
		names = append(names, edgeconfigsnapshot.RedactURL(upstream.URL))
	}
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, ",")
}

func proxyDialAddress(target *url.URL) (string, error) {
	if target == nil {
		return "", fmt.Errorf("upstream target is required")
	}
	host := strings.TrimSpace(target.Host)
	if host == "" {
		return "", fmt.Errorf("upstream host is required")
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host, nil
	}
	host = target.Hostname()
	if host == "" {
		return "", fmt.Errorf("upstream host is required")
	}
	port := target.Port()
	if port == "" {
		switch strings.ToLower(strings.TrimSpace(target.Scheme)) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", fmt.Errorf("unsupported upstream scheme: %s", target.Scheme)
		}
	}
	return net.JoinHostPort(host, port), nil
}

func mustURL(raw string) *url.URL {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return &url.URL{}
	}
	return u
}

type upstreamHealthStatus struct {
	Enabled                                bool                      `json:"enabled"`
	Status                                 string                    `json:"status"`
	Strategy                               string                    `json:"strategy,omitempty"`
	Endpoint                               string                    `json:"endpoint,omitempty"`
	HealthCheckPath                        string                    `json:"health_check_path"`
	HealthCheckInterval                    int                       `json:"health_check_interval_sec"`
	HealthCheckTimeout                     int                       `json:"health_check_timeout_sec"`
	HealthCheckHeaders                     map[string]string         `json:"health_check_headers,omitempty"`
	HealthCheckExpectedBodyConfigured      bool                      `json:"health_check_expected_body_configured"`
	HealthCheckExpectedBodyRegexConfigured bool                      `json:"health_check_expected_body_regex_configured"`
	CheckedAt                              string                    `json:"checked_at,omitempty"`
	LastSuccessAt                          string                    `json:"last_success_at,omitempty"`
	LastFailureAt                          string                    `json:"last_failure_at,omitempty"`
	ConsecutiveFailures                    int                       `json:"consecutive_failures"`
	LastError                              string                    `json:"last_error,omitempty"`
	LastStatusCode                         int                       `json:"last_status_code,omitempty"`
	LastLatencyMS                          int64                     `json:"last_latency_ms,omitempty"`
	ActiveBackends                         int                       `json:"active_backends"`
	HealthyBackends                        int                       `json:"healthy_backends"`
	Backends                               []upstreamBackendStatus   `json:"backends,omitempty"`
	Discovery                              []upstreamDiscoveryStatus `json:"discovery,omitempty"`
}

type upstreamDiscoveryStatus struct {
	UpstreamName  string   `json:"upstream_name"`
	Type          string   `json:"type"`
	Source        string   `json:"source"`
	Targets       []string `json:"targets,omitempty"`
	TargetCount   int      `json:"target_count"`
	LastLookupAt  string   `json:"last_lookup_at,omitempty"`
	LastSuccessAt string   `json:"last_success_at,omitempty"`
	LastFailureAt string   `json:"last_failure_at,omitempty"`
	LastError     string   `json:"last_error,omitempty"`
	NextRefreshAt string   `json:"next_refresh_at,omitempty"`
}

type upstreamBackendStatus struct {
	Key                    string `json:"key"`
	Name                   string `json:"name"`
	URL                    string `json:"url"`
	ProviderClass          string `json:"provider_class,omitempty"`
	ManagedByVhost         string `json:"managed_by_vhost,omitempty"`
	DiscoveryType          string `json:"discovery_type,omitempty"`
	DiscoverySource        string `json:"discovery_source,omitempty"`
	DiscoveryLastLookupAt  string `json:"discovery_last_lookup_at,omitempty"`
	DiscoveryLastSuccessAt string `json:"discovery_last_success_at,omitempty"`
	DiscoveryLastFailureAt string `json:"discovery_last_failure_at,omitempty"`
	DiscoveryLastError     string `json:"discovery_last_error,omitempty"`
	RuntimeOpsSupported    bool   `json:"runtime_ops_supported"`
	HTTP2Mode              string `json:"http2_mode,omitempty"`
	AdminState             string `json:"admin_state,omitempty"`
	HealthState            string `json:"health_state,omitempty"`
	ConfiguredWeight       int    `json:"configured_weight,omitempty"`
	WeightOverride         int    `json:"weight_override,omitempty"`
	EffectiveWeight        int    `json:"effective_weight,omitempty"`
	EffectiveSelectable    bool   `json:"effective_selectable"`
	Enabled                bool   `json:"enabled"`
	Healthy                bool   `json:"healthy"`
	InFlight               int    `json:"inflight"`
	PassiveFailures        int    `json:"passive_failures,omitempty"`
	CircuitState           string `json:"circuit_state,omitempty"`
	CircuitOpenedAt        string `json:"circuit_opened_at,omitempty"`
	CircuitReopenAt        string `json:"circuit_reopen_at,omitempty"`
	Endpoint               string `json:"endpoint,omitempty"`
	CheckedAt              string `json:"checked_at,omitempty"`
	LastSuccessAt          string `json:"last_success_at,omitempty"`
	LastFailureAt          string `json:"last_failure_at,omitempty"`
	ConsecutiveFailures    int    `json:"consecutive_failures"`
	LastError              string `json:"last_error,omitempty"`
	LastStatusCode         int    `json:"last_status_code,omitempty"`
	LastLatencyMS          int64  `json:"last_latency_ms,omitempty"`
}

type proxyTargetSelection struct {
	Key          string
	Name         string
	Target       *url.URL
	HTTP2Mode    string
	TransportKey string
}

type proxyBackendState struct {
	Key                    string
	Name                   string
	URL                    string
	ProviderClass          string
	DiscoveryType          string
	DiscoverySource        string
	DiscoveryLastLookupAt  string
	DiscoveryLastSuccessAt string
	DiscoveryLastFailureAt string
	DiscoveryLastError     string
	HTTP2Mode              string
	TransportKey           string
	TransportProfile       proxyTransportProfile
	Target                 *url.URL
	Weight                 int
	WeightOverride         *int
	Enabled                bool
	AdminState             upstreamAdminState
	Healthy                bool
	InFlight               int
	PassiveFailures        int
	PassiveBodyFailures    int
	CircuitState           string
	CircuitOpenedAt        time.Time
	CircuitReopenAt        time.Time
	HalfOpenRequests       int
	Endpoint               string
	CheckedAt              string
	LastSuccessAt          string
	LastFailureAt          string
	ConsecutiveFailures    int
	LastError              string
	LastStatusCode         int
	LastLatencyMS          int64
	// PassiveRetryAt and PassiveRetrying bring back a backend that passive
	// health ejected when no active health check can do it: after PassiveRetryAt
	// one request is sent to it, and PassiveRetrying holds the others until
	// that request has its answer.
	PassiveRetryAt  time.Time
	PassiveRetrying bool
}

type monitorDNSLookup struct {
	ctx      context.Context
	delegate proxyDNSLookup
}

func (l monitorDNSLookup) lookupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(l.ctx, cancel)
	if l.ctx.Err() != nil {
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}

func (l monitorDNSLookup) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	ctx, cancel := l.lookupContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return l.delegate.LookupIPAddr(ctx, host)
}

func (l monitorDNSLookup) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	ctx, cancel := l.lookupContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	return l.delegate.LookupSRV(ctx, service, proto, name)
}

type upstreamHealthMonitor struct {
	mu        sync.RWMutex
	cfg       ProxyRulesConfig
	updates   uint64 // counts Update, which replaces cfg
	status    upstreamHealthStatus
	backends  []*proxyBackendState
	discovery map[string]proxyDiscoveryRuntimeState
	metrics   *proxyTransportMetrics
	wakeCh    chan struct{}
	stopCh    <-chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	lookup    proxyDNSLookup
	workers   sync.WaitGroup
	closed    bool
	running   bool
	rrCursor  uint64
}

func newUpstreamHealthMonitor(initial ProxyRulesConfig) (*upstreamHealthMonitor, error) {
	cfg := normalizeProxyRulesConfig(initial)
	discovery := proxyDiscoveryStatesInitial(cfg)
	backends, err := buildProxyBackendStatesWithDiscovery(cfg, nil, discovery)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &upstreamHealthMonitor{
		cfg:       cfg,
		metrics:   newProxyTransportMetrics(),
		wakeCh:    make(chan struct{}, 1),
		stopCh:    ctx.Done(),
		ctx:       ctx,
		cancel:    cancel,
		lookup:    monitorDNSLookup{ctx: ctx, delegate: proxyDNSLookupProvider},
		status:    upstreamHealthStatus{Status: "disabled"},
		backends:  backends,
		discovery: discovery,
	}
	m.metrics.SyncUpstreams(proxyActiveTransportMetricLabels(cfg, backends))
	m.applyConfigLocked(cfg)
	if m.status.Enabled || proxyConfigHasDiscovery(cfg) {
		m.running = true
		m.workers.Add(1)
		go m.run()
	}
	return m, nil
}

// Close cancels monitoring and waits for in-flight lookups and probes to exit.
func (m *upstreamHealthMonitor) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		if m.cancel != nil {
			m.cancel()
		}
	}
	m.mu.Unlock()
	m.workers.Wait()
}

func (m *upstreamHealthMonitor) Snapshot() upstreamHealthStatus {
	if m == nil {
		return upstreamHealthStatus{Status: "disabled"}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	snapshot := m.statusLocked(time.Now().UTC())
	if len(snapshot.HealthCheckHeaders) > 0 {
		headers := make(map[string]string, len(snapshot.HealthCheckHeaders))
		for name, value := range snapshot.HealthCheckHeaders {
			headers[name] = value
		}
		snapshot.HealthCheckHeaders = headers
	}
	return snapshot
}

func (m *upstreamHealthMonitor) TransportMetricsSnapshot() proxyTransportMetricsSnapshot {
	if m == nil {
		return proxyTransportMetricsSnapshot{
			BucketBounds: append([]float64(nil), proxyTransportLatencyBucketsSeconds...),
		}
	}
	return m.metrics.Snapshot()
}

func (m *upstreamHealthMonitor) Update(next ProxyRulesConfig) error {
	if m == nil {
		return nil
	}
	next = normalizeProxyRulesConfig(next)
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return fmt.Errorf("upstream health monitor is closed")
	}
	m.workers.Add(1)
	defer m.workers.Done()
	prevDiscovery := copyProxyDiscoveryStates(m.discovery)
	prevBackends := make([]*proxyBackendState, 0, len(m.backends))
	for _, backend := range m.backends {
		if backend == nil {
			continue
		}
		cp := *backend
		cp.Target = cloneURL(backend.Target)
		prevBackends = append(prevBackends, &cp)
	}
	m.mu.RUnlock()
	nextDiscovery := refreshProxyDiscoveryStates(next, prevDiscovery, time.Now().UTC(), true, m.lookup)
	if m.ctx.Err() != nil {
		return fmt.Errorf("upstream health monitor is closed")
	}
	nextBackends, err := buildProxyBackendStatesWithDiscovery(next, prevBackends, nextDiscovery)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fmt.Errorf("upstream health monitor is closed")
	}
	m.cfg = next
	m.updates++
	prevLiveBackends := m.backends
	carryProxyBackendHealth(prevLiveBackends, nextBackends)
	m.backends = nextBackends
	m.discovery = nextDiscovery
	if proxyBackendSetChanged(prevLiveBackends, m.backends) {
		m.metrics.ResetUpstreams(proxyActiveTransportMetricLabels(next, m.backends))
	} else {
		m.metrics.SyncUpstreams(proxyActiveTransportMetricLabels(next, m.backends))
	}
	m.applyConfigLocked(next)
	shouldStart := !m.running && (m.status.Enabled || proxyConfigHasDiscovery(next))
	if shouldStart {
		m.running = true
		m.workers.Add(1)
	}
	m.mu.Unlock()
	if shouldStart {
		go m.run()
	}
	m.triggerWake()
	return nil
}

func (m *upstreamHealthMonitor) SelectTarget() (proxyTargetSelection, bool) {
	if m == nil {
		return proxyTargetSelection{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	idx, ok := m.selectBackendIndexLocked()
	if !ok {
		return proxyTargetSelection{}, false
	}
	backend := m.backends[idx]
	backend.InFlight++
	return proxyTargetSelection{
		Key:          backend.Key,
		Name:         backend.Name,
		Target:       cloneURL(backend.Target),
		HTTP2Mode:    backend.HTTP2Mode,
		TransportKey: backend.TransportKey,
	}, true
}

func (m *upstreamHealthMonitor) ReleaseTarget(key string) {
	if m == nil || strings.TrimSpace(key) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, backend := range m.backends {
		if backend.Key != key {
			continue
		}
		if backend.InFlight > 0 {
			backend.InFlight--
		}
		if backend.HalfOpenRequests > 0 {
			backend.HalfOpenRequests--
		}
		break
	}
}

// proxyBackendStickyID is the key of the backend, unless the key covers
// credentials in the URL: a client can read the id in its cookie.
func proxyBackendStickyID(backend *proxyBackendState) string {
	target := backend.Target.String()
	if redacted := edgeconfigsnapshot.RedactURL(target); redacted != target {
		return proxyBackendLookupKey(backend.Name, redacted)
	}
	return backend.Key
}

func (m *upstreamHealthMonitor) RouteCandidatesForUpstream(cfg ProxyRulesConfig, upstream ProxyUpstream, weight int, explicitMode string) []proxyRouteTargetCandidate {
	if m == nil || strings.TrimSpace(upstream.Name) == "" {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]proxyRouteTargetCandidate, 0)
	for _, backend := range m.backends {
		if backend == nil || backend.Name != upstream.Name || backend.ProviderClass != proxyUpstreamProviderClassDiscovered {
			continue
		}
		mode := explicitMode
		if normalizeProxyHTTP2Mode(mode) == proxyHTTP2ModeDefault {
			mode = upstream.HTTP2Mode
		}
		out = append(out, proxyRouteTargetCandidate{
			Key:          backend.Key,
			Name:         backend.Name,
			Target:       cloneURL(backend.Target),
			Weight:       proxyPositiveWeight(weight),
			Managed:      true,
			HTTP2Mode:    proxyConfiguredHTTP2Mode(cfg, mode),
			TransportKey: backend.TransportKey,
			StickyID:     proxyBackendStickyID(backend),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Target.String() < out[j].Target.String()
	})
	return out
}

// AcquireTarget reports whether a request may be sent to the target. With
// passiveRetry the request is the one that tries an ejected backend again, and
// the caller calls EndPassiveRetry when it has the answer or gives up.
func (m *upstreamHealthMonitor) AcquireTarget(key string) (passiveRetry bool, ok bool) {
	if m == nil || strings.TrimSpace(key) == "" {
		return false, true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, backend := range m.backends {
		if backend == nil || backend.Key != key {
			continue
		}
		if !proxyBackendSelectableLocked(m.cfg, backend, now) {
			return false, false
		}
		if m.cfg.CircuitBreakerEnabled && backend.CircuitState == "open" && !backend.CircuitReopenAt.IsZero() && !now.Before(backend.CircuitReopenAt) {
			backend.CircuitState = "half_open"
			m.metrics.RecordCircuitTransition(backend.Name, backend.Target, true, proxyTransportCircuitStateHalfOpen)
		}
		backend.InFlight++
		if backend.CircuitState == "half_open" {
			backend.HalfOpenRequests++
		}
		if proxyBackendAwaitsPassiveRetry(m.cfg, backend) {
			backend.PassiveRetrying = true
			return true, true
		}
		return false, true
	}
	return false, true
}

// EndPassiveRetry lets the backend be tried again, unless the answer to the
// retry restored it or started the next wait.
func (m *upstreamHealthMonitor) EndPassiveRetry(key string) {
	if m == nil || strings.TrimSpace(key) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, backend := range m.backends {
		if backend == nil || backend.Key != key {
			continue
		}
		backend.PassiveRetrying = false
		return
	}
}

func (m *upstreamHealthMonitor) RecordPassiveFailure(key string, statusCode int, err error) {
	if m == nil || strings.TrimSpace(key) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, backend := range m.backends {
		if backend == nil || backend.Key != key {
			continue
		}
		backend.PassiveFailures++
		m.recordPassiveFailureLocked(backend, statusCode, err, backend.PassiveFailures)
		return
	}
}

// A successful header precedes each broken body, so the two streaks are independent.
func (m *upstreamHealthMonitor) recordPassiveBody(key string, statusCode int, err error) {
	if key == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, backend := range m.backends {
		if backend == nil || backend.Key != key {
			continue
		}
		if errors.Is(err, io.EOF) {
			backend.PassiveBodyFailures = 0
		} else {
			backend.PassiveBodyFailures++
			m.recordPassiveFailureLocked(backend, statusCode, err, backend.PassiveBodyFailures)
		}
		return
	}
}

func (m *upstreamHealthMonitor) recordPassiveFailureLocked(backend *proxyBackendState, statusCode int, err error, failures int) {
	now := time.Now().UTC()
	backend.LastFailureAt = now.Format(time.RFC3339Nano)
	backend.LastStatusCode = statusCode
	if err != nil {
		backend.LastError = err.Error()
		m.metrics.RecordPassiveFailure(backend.Name, backend.Target, true, proxyTransportPassiveFailureReasonTransport)
	} else if statusCode > 0 {
		backend.LastError = fmt.Sprintf("unexpected status code: %d", statusCode)
		m.metrics.RecordPassiveFailure(backend.Name, backend.Target, true, proxyTransportPassiveFailureReasonStatus)
	}
	if m.cfg.PassiveHealthEnabled && failures >= proxyPassiveFailureThreshold(m.cfg) {
		backend.Healthy = false
		backend.PassiveRetryAt = now.Add(proxyCircuitOpenDuration(m.cfg))
	}
	if m.cfg.CircuitBreakerEnabled && failures >= proxyPassiveFailureThreshold(m.cfg) && backend.CircuitState != "open" {
		backend.CircuitState = "open"
		backend.CircuitOpenedAt = now
		backend.CircuitReopenAt = now.Add(proxyCircuitOpenDuration(m.cfg))
		m.metrics.RecordCircuitTransition(backend.Name, backend.Target, true, proxyTransportCircuitStateOpen)
	}
}

func (m *upstreamHealthMonitor) RecordPassiveSuccess(key string, statusCode int) {
	if m == nil || strings.TrimSpace(key) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, backend := range m.backends {
		if backend == nil || backend.Key != key {
			continue
		}
		backend.LastSuccessAt = now.Format(time.RFC3339Nano)
		backend.LastStatusCode = statusCode
		// Nothing is sent to an ejected backend until its wait is over, so this
		// answer belongs to a request from before the failures.
		if (m.cfg.CircuitBreakerEnabled && backend.CircuitState == "open" && now.Before(backend.CircuitReopenAt)) ||
			(m.cfg.PassiveHealthEnabled && !backend.Healthy && now.Before(backend.PassiveRetryAt)) {
			return
		}
		backend.LastError = ""
		backend.PassiveFailures = 0
		backend.Healthy = true
		backend.PassiveRetryAt = time.Time{}
		if backend.CircuitState != "" {
			m.metrics.RecordCircuitTransition(backend.Name, backend.Target, true, proxyTransportCircuitStateClosed)
		}
		backend.CircuitState = ""
		backend.CircuitOpenedAt = time.Time{}
		backend.CircuitReopenAt = time.Time{}
		backend.HalfOpenRequests = 0
		return
	}
}

func (m *upstreamHealthMonitor) run() {
	defer m.workers.Done()
	for {
		select {
		case <-m.stopCh:
			return
		default:
		}
		cfg := m.currentConfig()
		discoveryWait := m.refreshDiscoveryIfDue(false)
		healthEnabled := proxyHealthCheckEnabled(cfg)
		if !healthEnabled && discoveryWait == 0 {
			m.awaitWake()
			continue
		}
		if healthEnabled {
			backends := m.backendsSnapshot()
			for _, backend := range backends {
				select {
				case <-m.stopCh:
					return
				default:
				}
				if backend == nil || !backend.Enabled {
					continue
				}
				if !proxyBackendSupportsHTTPHealth(backend.Target) {
					continue
				}
				checkedAt := time.Now().UTC()
				statusCode, latencyMS, err := checkProxyBackendHealthContext(m.ctx, cfg, backend.Target, backend.TransportProfile)
				m.recordResult(backend.Key, checkedAt, statusCode, latencyMS, err)
			}
		}
		wait := proxyHealthCheckInterval(cfg)
		if !healthEnabled || (discoveryWait > 0 && discoveryWait < wait) {
			wait = discoveryWait
		}
		m.waitOrWake(wait)
	}
}

func (m *upstreamHealthMonitor) refreshDiscoveryIfDue(force bool) time.Duration {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	cfg, updates := m.cfg, m.updates
	prev := copyProxyDiscoveryStates(m.discovery)
	m.mu.RUnlock()
	if !proxyConfigHasDiscovery(cfg) {
		return 0
	}
	now := time.Now().UTC()
	next := refreshProxyDiscoveryStates(cfg, prev, now, force, m.lookup)
	if m.ctx.Err() != nil {
		return 0
	}
	wait := proxyDiscoveryNextRefreshDelay(next, now)
	if !force && proxyDiscoveryStatesEqual(prev, next) {
		return wait
	}
	nextBackends, err := buildProxyBackendStatesWithDiscovery(cfg, m.backendsSnapshot(), next)
	if err != nil {
		return wait
	}
	m.mu.Lock()
	if m.updates != updates {
		// A configuration was applied during the lookups. It looked the names up
		// itself, and this result belongs to the configuration before it.
		m.mu.Unlock()
		return wait
	}
	prevBackends := m.backends
	carryProxyBackendHealth(prevBackends, nextBackends)
	m.backends = nextBackends
	m.discovery = next
	if proxyBackendSetChanged(prevBackends, m.backends) {
		m.metrics.ResetUpstreams(proxyActiveTransportMetricLabels(cfg, m.backends))
	} else {
		m.metrics.SyncUpstreams(proxyActiveTransportMetricLabels(cfg, m.backends))
	}
	m.mu.Unlock()
	return wait
}

func copyProxyDiscoveryStates(in map[string]proxyDiscoveryRuntimeState) map[string]proxyDiscoveryRuntimeState {
	return proxydiscovery.CopyStates(in)
}

func proxyDiscoveryStatesEqual(left map[string]proxyDiscoveryRuntimeState, right map[string]proxyDiscoveryRuntimeState) bool {
	return proxydiscovery.StatesEqual(left, right)
}

func (m *upstreamHealthMonitor) currentConfig() ProxyRulesConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *upstreamHealthMonitor) applyConfigLocked(cfg ProxyRulesConfig) {
	m.status.Enabled = proxyHealthCheckEnabled(cfg)
	m.status.Strategy = cfg.LoadBalancingStrategy
	m.status.HealthCheckPath = cfg.HealthCheckPath
	m.status.HealthCheckInterval = cfg.HealthCheckInterval
	m.status.HealthCheckTimeout = cfg.HealthCheckTimeout
	m.status.HealthCheckHeaders = normalizeProxyHealthCheckHeaders(cfg.HealthCheckHeaders)
	m.status.HealthCheckExpectedBodyConfigured = strings.TrimSpace(cfg.HealthCheckExpectedBody) != ""
	m.status.HealthCheckExpectedBodyRegexConfigured = strings.TrimSpace(cfg.HealthCheckExpectedBodyRegex) != ""
}

func (m *upstreamHealthMonitor) recordResult(key string, checkedAt time.Time, statusCode int, latencyMS int64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	for _, backend := range m.backends {
		if backend.Key != key {
			continue
		}
		backend.CheckedAt = checkedAt.Format(time.RFC3339Nano)
		backend.LastStatusCode = statusCode
		backend.LastLatencyMS = latencyMS
		if err == nil {
			backend.Healthy = true
			backend.LastSuccessAt = backend.CheckedAt
			backend.ConsecutiveFailures = 0
			backend.LastError = ""
			backend.PassiveFailures = 0
			backend.PassiveRetryAt = time.Time{}
			if backend.CircuitState != "" {
				m.metrics.RecordCircuitTransition(backend.Name, backend.Target, true, proxyTransportCircuitStateClosed)
			}
			backend.CircuitState = ""
			backend.CircuitOpenedAt = time.Time{}
			backend.CircuitReopenAt = time.Time{}
			backend.HalfOpenRequests = 0
		} else {
			backend.Healthy = false
			backend.LastFailureAt = backend.CheckedAt
			backend.ConsecutiveFailures++
			backend.LastError = err.Error()
		}
		break
	}
}

func (m *upstreamHealthMonitor) backendsSnapshot() []*proxyBackendState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*proxyBackendState, 0, len(m.backends))
	for _, backend := range m.backends {
		if backend == nil {
			continue
		}
		cp := *backend
		cp.Target = cloneURL(backend.Target)
		out = append(out, &cp)
	}
	return out
}

func (m *upstreamHealthMonitor) selectBackendIndexLocked() (int, bool) {
	if len(m.backends) == 0 {
		return -1, false
	}
	now := time.Now().UTC()
	candidates := make([]int, 0, len(m.backends))
	for i, backend := range m.backends {
		if backend == nil {
			continue
		}
		if !proxyBackendSelectableLocked(m.cfg, backend, now) {
			continue
		}
		candidates = append(candidates, i)
	}
	if len(candidates) == 0 {
		return -1, false
	}
	switch m.cfg.LoadBalancingStrategy {
	case "least_conn":
		best := candidates[0]
		for _, idx := range candidates[1:] {
			if proxyBackendLessLoaded(m.backends[idx], m.backends[best]) {
				best = idx
			}
		}
		return best, true
	default:
		totalWeight := 0
		for _, idx := range candidates {
			totalWeight += proxyBackendEffectiveWeight(m.backends[idx])
		}
		if totalWeight <= 0 {
			return candidates[0], true
		}
		selected := int(m.rrCursor % uint64(totalWeight))
		m.rrCursor++
		acc := 0
		for _, idx := range candidates {
			acc += proxyBackendEffectiveWeight(m.backends[idx])
			if selected < acc {
				return idx, true
			}
		}
		return candidates[0], true
	}
}

// statusLocked builds the status from the backends as they are now. Requests
// change backend state several times each, and the list costs time proportional
// to the number of backends, so it is built when it is read, not on every change.
func (m *upstreamHealthMonitor) statusLocked(now time.Time) upstreamHealthStatus {
	status := m.status
	backends := make([]upstreamBackendStatus, 0, len(m.backends))
	activeCount := 0
	healthyCount := 0
	var aggregate upstreamBackendStatus
	var aggregateSet bool

	for _, backend := range m.backends {
		if backend == nil {
			continue
		}
		if backend.Enabled {
			activeCount++
		}
		if backend.Enabled && backend.Healthy {
			healthyCount++
		}
		entry := proxyBackendStatus(m.cfg, backend, now)
		backends = append(backends, entry)
		if !aggregateSet && backend.Enabled {
			aggregate = entry
			aggregateSet = true
		}
	}

	status.Backends = backends
	status.Discovery = proxyDiscoveryStatusSnapshot(m.discovery)
	status.ActiveBackends = activeCount
	status.HealthyBackends = healthyCount
	status.Endpoint = aggregate.Endpoint
	status.CheckedAt = aggregate.CheckedAt
	status.LastSuccessAt = aggregate.LastSuccessAt
	status.LastFailureAt = aggregate.LastFailureAt
	status.ConsecutiveFailures = aggregate.ConsecutiveFailures
	status.LastError = aggregate.LastError
	status.LastStatusCode = aggregate.LastStatusCode
	status.LastLatencyMS = aggregate.LastLatencyMS

	switch {
	case !status.Enabled:
		status.Status = "disabled"
	case healthyCount > 0 && healthyCount == activeCount:
		status.Status = "healthy"
	case healthyCount > 0:
		status.Status = "degraded"
	case activeCount > 0:
		checked := false
		for _, backend := range backends {
			if backend.CheckedAt != "" {
				checked = true
				break
			}
		}
		if checked {
			status.Status = "unhealthy"
		} else {
			status.Status = "unknown"
		}
	default:
		status.Status = "unknown"
	}
	return status
}

// proxyBackendStatus does not store the derived values in the backend, so it is
// safe under the read lock.
func proxyBackendStatus(cfg ProxyRulesConfig, backend *proxyBackendState, now time.Time) upstreamBackendStatus {
	weightOverride := 0
	if backend.WeightOverride != nil {
		weightOverride = *backend.WeightOverride
	}
	return upstreamBackendStatus{
		Key:                    backend.Key,
		Name:                   backend.Name,
		URL:                    backend.URL,
		ProviderClass:          backend.ProviderClass,
		DiscoveryType:          backend.DiscoveryType,
		DiscoverySource:        backend.DiscoverySource,
		DiscoveryLastLookupAt:  backend.DiscoveryLastLookupAt,
		DiscoveryLastSuccessAt: backend.DiscoveryLastSuccessAt,
		DiscoveryLastFailureAt: backend.DiscoveryLastFailureAt,
		DiscoveryLastError:     backend.DiscoveryLastError,
		RuntimeOpsSupported:    true,
		HTTP2Mode:              backend.HTTP2Mode,
		AdminState:             string(backend.AdminState),
		HealthState:            proxyBackendHealthState(cfg, backend),
		ConfiguredWeight:       backend.Weight,
		WeightOverride:         weightOverride,
		EffectiveWeight:        proxyBackendEffectiveWeight(backend),
		EffectiveSelectable:    proxyBackendSelectableLocked(cfg, backend, now),
		Enabled:                backend.Enabled,
		Healthy:                backend.Healthy,
		InFlight:               backend.InFlight,
		PassiveFailures:        max(backend.PassiveFailures, backend.PassiveBodyFailures),
		CircuitState:           backend.CircuitState,
		CircuitOpenedAt:        formatProxyTime(backend.CircuitOpenedAt),
		CircuitReopenAt:        formatProxyTime(backend.CircuitReopenAt),
		Endpoint:               backend.Endpoint,
		CheckedAt:              backend.CheckedAt,
		LastSuccessAt:          backend.LastSuccessAt,
		LastFailureAt:          backend.LastFailureAt,
		ConsecutiveFailures:    backend.ConsecutiveFailures,
		LastError:              backend.LastError,
		LastStatusCode:         backend.LastStatusCode,
		LastLatencyMS:          backend.LastLatencyMS,
	}
}

func (m *upstreamHealthMonitor) triggerWake() {
	if m == nil {
		return
	}
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *upstreamHealthMonitor) awaitWake() {
	if m == nil {
		return
	}
	select {
	case <-m.wakeCh:
	case <-m.stopCh:
	}
}

func (m *upstreamHealthMonitor) waitOrWake(wait time.Duration) {
	if wait <= 0 {
		wait = time.Duration(defaultProxyHealthCheckIntervalSec) * time.Second
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-m.wakeCh:
	case <-m.stopCh:
	}
}

func proxyHealthCheckEnabled(cfg ProxyRulesConfig) bool {
	return strings.TrimSpace(cfg.HealthCheckPath) != ""
}

func proxyBackendSupportsHTTPHealth(target *url.URL) bool {
	if target == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(target.Scheme)) {
	case "http", "https":
		return true
	default:
		return false
	}
}

func proxyHealthCheckInterval(cfg ProxyRulesConfig) time.Duration {
	sec := cfg.HealthCheckInterval
	if sec <= 0 {
		sec = defaultProxyHealthCheckIntervalSec
	}
	return time.Duration(sec) * time.Second
}

func proxyHealthCheckTimeout(cfg ProxyRulesConfig) time.Duration {
	sec := cfg.HealthCheckTimeout
	if sec <= 0 {
		sec = defaultProxyHealthCheckTimeoutSec
	}
	return time.Duration(sec) * time.Second
}

func proxyPassiveFailureThreshold(cfg ProxyRulesConfig) int {
	if cfg.PassiveFailureThreshold > 0 {
		return cfg.PassiveFailureThreshold
	}
	return 3
}

// proxyCircuitOpenDuration is also the wait before a passive health retry. The
// limit of 3600 is validated only with the circuit breaker enabled, so it is
// applied here too.
func proxyCircuitOpenDuration(cfg ProxyRulesConfig) time.Duration {
	if cfg.CircuitBreakerOpenSec > 0 {
		return time.Duration(min(cfg.CircuitBreakerOpenSec, 3600)) * time.Second
	}
	return 30 * time.Second
}

func proxyCircuitHalfOpenRequests(cfg ProxyRulesConfig) int {
	if cfg.CircuitBreakerHalfOpenRequests > 0 {
		return cfg.CircuitBreakerHalfOpenRequests
	}
	return 1
}

func proxyBackendSelectableLocked(cfg ProxyRulesConfig, backend *proxyBackendState, now time.Time) bool {
	if backend == nil || !backend.Enabled {
		return false
	}
	if backend.AdminState != upstreamAdminStateEnabled {
		return false
	}
	if cfg.CircuitBreakerEnabled {
		switch backend.CircuitState {
		case "open":
			if !backend.CircuitReopenAt.IsZero() && now.Before(backend.CircuitReopenAt) {
				return false
			}
		case "half_open":
			if backend.HalfOpenRequests >= proxyCircuitHalfOpenRequests(cfg) {
				return false
			}
		}
	}
	if proxyBackendAwaitsPassiveRetry(cfg, backend) {
		return !backend.PassiveRetrying && !now.Before(backend.PassiveRetryAt)
	}
	if proxyHealthCheckEnabled(cfg) || cfg.PassiveHealthEnabled {
		return backend.Healthy
	}
	return true
}

// proxyBackendAwaitsPassiveRetry reports whether only a request can bring the
// backend back: passive health ejected it and there is no active health check.
func proxyBackendAwaitsPassiveRetry(cfg ProxyRulesConfig, backend *proxyBackendState) bool {
	return cfg.PassiveHealthEnabled && !proxyHealthCheckEnabled(cfg) && !backend.Healthy
}

// carryProxyBackendHealth copies the health of the live backend states onto
// the new ones, with the retries in flight. It runs under the write lock: the
// new states were built from a copy taken before the lookups, and a request or
// a retry that ended in between would otherwise be undone. A retry that
// succeeded would leave the backend out, and one that ended would stay in
// flight and block every later one.
func carryProxyBackendHealth(prev []*proxyBackendState, next []*proxyBackendState) {
	live := make(map[string]*proxyBackendState, len(prev))
	for _, backend := range prev {
		if backend != nil {
			live[backend.Key] = backend
		}
	}
	for _, backend := range next {
		if backend == nil {
			continue
		}
		backend.PassiveRetrying = false
		if prevState, ok := live[backend.Key]; ok {
			copyProxyBackendHealth(backend, prevState)
			backend.PassiveRetrying = prevState.PassiveRetrying
		}
	}
}

// copyProxyBackendHealth copies what health checks and requests have recorded
// about a backend.
func copyProxyBackendHealth(dst *proxyBackendState, src *proxyBackendState) {
	dst.Healthy = src.Healthy
	dst.InFlight = src.InFlight
	dst.CheckedAt = src.CheckedAt
	dst.LastSuccessAt = src.LastSuccessAt
	dst.LastFailureAt = src.LastFailureAt
	dst.ConsecutiveFailures = src.ConsecutiveFailures
	dst.LastError = src.LastError
	dst.LastStatusCode = src.LastStatusCode
	dst.LastLatencyMS = src.LastLatencyMS
	dst.PassiveFailures = src.PassiveFailures
	dst.PassiveBodyFailures = src.PassiveBodyFailures
	dst.CircuitState = src.CircuitState
	dst.CircuitOpenedAt = src.CircuitOpenedAt
	dst.CircuitReopenAt = src.CircuitReopenAt
	dst.HalfOpenRequests = src.HalfOpenRequests
	dst.PassiveRetryAt = src.PassiveRetryAt
}

func proxyBackendEffectiveWeight(backend *proxyBackendState) int {
	if backend == nil {
		return 1
	}
	if backend.WeightOverride != nil {
		return proxyPositiveWeight(*backend.WeightOverride)
	}
	return proxyPositiveWeight(backend.Weight)
}

func formatProxyTime(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format(time.RFC3339Nano)
}

func proxyHealthEndpoint(cfg ProxyRulesConfig, target *url.URL) (string, error) {
	if target == nil {
		return "", fmt.Errorf("upstream target is required")
	}
	if !proxyBackendSupportsHTTPHealth(target) {
		return "", fmt.Errorf("health checks require an http or https upstream")
	}
	endpoint := *target
	endpoint.Path = cfg.HealthCheckPath
	endpoint.RawPath = ""
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	return endpoint.String(), nil
}

func checkProxyBackendHealth(cfg ProxyRulesConfig, target *url.URL, profile proxyTransportProfile) (statusCode int, latencyMS int64, err error) {
	return checkProxyBackendHealthContext(context.Background(), cfg, target, profile)
}

func checkProxyBackendHealthContext(parent context.Context, cfg ProxyRulesConfig, target *url.URL, profile proxyTransportProfile) (statusCode int, latencyMS int64, err error) {
	endpoint, err := proxyHealthEndpoint(cfg, target)
	if err != nil {
		return 0, 0, err
	}
	ctx, cancel := context.WithTimeout(parent, proxyHealthCheckTimeout(cfg))
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, 0, err
	}
	for name, value := range cfg.HealthCheckHeaders {
		req.Header.Set(name, value)
	}

	transport, err := buildProxyTransportFromProfile(cfg, profile)
	if err != nil {
		return 0, 0, err
	}
	defer closeIdleProxyRoundTripper(transport)

	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		err := checkSameOriginRedirect(req, via)
		if err != nil && !errors.Is(err, errTooManyRedirects) {
			// The backend answered. Another server is not part of its health.
			return http.ErrUseLastResponse
		}
		return err
	}}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	latency := time.Since(start).Milliseconds()
	if err := validateProxyHealthCheckResponse(cfg, resp); err != nil {
		return resp.StatusCode, latency, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return resp.StatusCode, latency, nil
	}
	return resp.StatusCode, latency, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
}

func validateProxyHealthCheckResponse(cfg ProxyRulesConfig, resp *http.Response) error {
	if strings.TrimSpace(cfg.HealthCheckExpectedBody) == "" && strings.TrimSpace(cfg.HealthCheckExpectedBodyRegex) == "" {
		return nil
	}
	if resp == nil || resp.Body == nil {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, defaultProxyHealthCheckBodyLimit))
	if err != nil {
		return err
	}
	if cfg.HealthCheckExpectedBody != "" {
		if !strings.Contains(string(body), cfg.HealthCheckExpectedBody) {
			return fmt.Errorf("health check body did not contain expected text")
		}
		return nil
	}
	if cfg.HealthCheckExpectedBodyRegex != "" {
		re, err := regexp.Compile(cfg.HealthCheckExpectedBodyRegex)
		if err != nil {
			return err
		}
		if !re.Match(body) {
			return fmt.Errorf("health check body did not match expected regex")
		}
		return nil
	}
	return nil
}

func buildProxyBackendStates(cfg ProxyRulesConfig, prev []*proxyBackendState) ([]*proxyBackendState, error) {
	return buildProxyBackendStatesWithDiscovery(cfg, prev, nil)
}

func buildProxyBackendStatesWithDiscovery(cfg ProxyRulesConfig, prev []*proxyBackendState, discovery map[string]proxyDiscoveryRuntimeState) ([]*proxyBackendState, error) {
	prevMap := make(map[string]*proxyBackendState, len(prev))
	for _, backend := range prev {
		if backend == nil {
			continue
		}
		prevMap[backend.Key] = backend
	}

	runtimeOverrides, err := loadUpstreamRuntimeOverrides(cfg)
	if err != nil {
		return nil, err
	}
	defs := proxyMaterializedBackendUpstreams(cfg, discovery)
	out := make([]*proxyBackendState, 0, len(defs))
	for i, upstream := range defs {
		target, err := parseProxyUpstreamURL(fmt.Sprintf("upstreams[%d].url", i), upstream.URL)
		if err != nil {
			continue
		}
		key := proxyBackendLookupKey(upstream.Name, target.String())
		state := &proxyBackendState{
			Key:              key,
			Name:             upstream.Name,
			URL:              target.String(),
			ProviderClass:    proxyUpstreamProviderClass(upstream),
			HTTP2Mode:        proxyConfiguredHTTP2Mode(cfg, upstream.HTTP2Mode),
			TransportProfile: proxyConfiguredUpstreamTransportProfile(cfg, &upstream, upstream.HTTP2Mode),
			Target:           target,
			Weight:           upstream.Weight,
			Enabled:          upstream.Enabled,
			AdminState:       upstreamAdminStateEnabled,
			Healthy:          true,
		}
		if proxyUpstreamProviderClass(upstream) == proxyUpstreamProviderClassDiscovered {
			state.DiscoveryType = upstream.Discovery.Type
			state.DiscoverySource = proxyDiscoverySource(upstream.Discovery)
			if discoveryState, ok := discovery[upstream.Name]; ok {
				state.DiscoveryLastLookupAt = formatProxyTime(discoveryState.LastLookupAt)
				state.DiscoveryLastSuccessAt = formatProxyTime(discoveryState.LastSuccessAt)
				state.DiscoveryLastFailureAt = formatProxyTime(discoveryState.LastFailureAt)
				state.DiscoveryLastError = discoveryState.LastError
			}
		}
		state.TransportKey = proxyTransportKey(state.TransportProfile)
		if state.Weight <= 0 {
			state.Weight = 1
		}
		if override, ok := runtimeOverrides.Backends[key]; ok {
			if override.AdminState != nil {
				state.AdminState = *override.AdminState
			}
			if override.WeightOverride != nil {
				weight := *override.WeightOverride
				state.WeightOverride = &weight
			}
		}
		if prevState, ok := prevMap[key]; ok {
			copyProxyBackendHealth(state, prevState)
		}
		if endpoint, err := proxyHealthEndpoint(cfg, target); err == nil {
			state.Endpoint = endpoint
		}
		out = append(out, state)
	}
	return out, nil
}

func proxyBackendMetricLabels(backends []*proxyBackendState) []string {
	labels := make([]string, 0, len(backends))
	for _, backend := range backends {
		if backend == nil {
			continue
		}
		labels = append(labels, proxyTransportMetricsUpstreamLabel(backend.Name, backend.Target, true))
	}
	return labels
}

func proxyActiveTransportMetricLabels(cfg ProxyRulesConfig, backends []*proxyBackendState) []string {
	active := proxyTransportMetricLabelsSet(proxyBackendMetricLabels(backends))
	appendRouteTargets := func(action ProxyRouteAction) {
		for _, ref := range []string{action.Upstream, action.CanaryUpstream} {
			candidate, err := proxyRouteTargetCandidateFromRef(cfg, ref, 1)
			if err != nil || candidate.Target == nil {
				continue
			}
			label := proxyTransportMetricsUpstreamLabel(candidate.Name, candidate.Target, candidate.Managed)
			if strings.TrimSpace(label) == "" {
				continue
			}
			active[label] = struct{}{}
		}
	}
	if cfg.DefaultRoute != nil && proxyRouteEnabled(cfg.DefaultRoute.Enabled) {
		appendRouteTargets(cfg.DefaultRoute.Action)
	}
	for _, route := range cfg.Routes {
		if !proxyRouteEnabled(route.Enabled) {
			continue
		}
		appendRouteTargets(route.Action)
	}
	labels := make([]string, 0, len(active))
	for label := range active {
		labels = append(labels, label)
	}
	return labels
}

func proxyBackendSetChanged(prev []*proxyBackendState, next []*proxyBackendState) bool {
	if len(prev) != len(next) {
		return true
	}
	if len(prev) == 0 {
		return false
	}

	prevKeys := make(map[string]int, len(prev))
	for _, backend := range prev {
		if backend == nil {
			continue
		}
		prevKeys[backend.Key]++
	}
	nextKeys := make(map[string]int, len(next))
	for _, backend := range next {
		if backend == nil {
			continue
		}
		nextKeys[backend.Key]++
	}
	if len(prevKeys) != len(nextKeys) {
		return true
	}
	for key, count := range prevKeys {
		if nextKeys[key] != count {
			return true
		}
	}
	return false
}

func proxyBackendLessLoaded(a, b *proxyBackendState) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	left := int64(a.InFlight) * int64(b.Weight)
	right := int64(b.InFlight) * int64(a.Weight)
	if left == right {
		return a.Name < b.Name
	}
	return left < right
}

func cloneURL(in *url.URL) *url.URL {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}

func asProxyRulesConflict(err error, target *proxyRulesConflictError) bool {
	if err == nil || target == nil {
		return false
	}
	var c proxyRulesConflictError
	if !errors.As(err, &c) {
		return false
	}
	*target = c
	return true
}
