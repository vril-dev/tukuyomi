package adminguard

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/config"
	"tukuyomi/internal/requestmeta"
	"tukuyomi/internal/requeststate"
)

const (
	endpointAPI = "api"
	endpointUI  = "ui"
)

type accessControl struct {
	mu sync.RWMutex

	mode              string
	trustForwardedFor bool
	trustedCIDRs      []netip.Prefix
}

type RateLimitStats struct {
	Requests uint64
	Allowed  uint64
	Blocked  uint64
}

type RateLimitDecision struct {
	Allowed           bool
	StatusCode        int
	RetryAfterSeconds int
}

type rateLimiter struct {
	enabled           bool
	rps               float64
	burst             float64
	statusCode        int
	retryAfterSeconds int

	mu      sync.Mutex
	buckets map[string]*tokenBucket
	index   requeststate.Index
	stats   RateLimitStats
}

type tokenBucket struct {
	Tokens float64
	Last   time.Time
}

var (
	defaultTrustedCIDRs = []string{
		"127.0.0.1/32",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}

	guardMu         sync.RWMutex
	currentAccess   *accessControl
	currentRate     *rateLimiter
	currentAttempts = newPasswordAttemptTable()
)

func Init() error {
	access, err := newAccessControl()
	if err != nil {
		return err
	}
	rate := newRateLimiter()
	guardMu.Lock()
	currentAccess = access
	currentRate = rate
	currentAttempts = newPasswordAttemptTable()
	guardMu.Unlock()
	return nil
}

func AccessMiddleware(endpointKind string) gin.HandlerFunc {
	return func(c *gin.Context) {
		access := currentAccessControl()
		if access != nil && !access.allowsEndpoint(c.Request, endpointKind) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.Next()
	}
}

func RateLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		limiter := currentRateLimiter()
		if limiter != nil {
			decision := limiter.Evaluate(c.Request)
			if !decision.Allowed {
				if decision.RetryAfterSeconds > 0 {
					c.Header("Retry-After", strconv.Itoa(decision.RetryAfterSeconds))
				}
				c.AbortWithStatusJSON(decision.StatusCode, gin.H{"error": "admin rate limit exceeded"})
				return
			}
		}
		c.Next()
	}
}

func CheckUIAccess(r *http.Request) bool {
	access := currentAccessControl()
	return access == nil || access.allowsEndpoint(r, endpointUI)
}

func EvaluateUIRateLimit(r *http.Request) RateLimitDecision {
	limiter := currentRateLimiter()
	if limiter == nil {
		return RateLimitDecision{Allowed: true}
	}
	return limiter.Evaluate(r)
}

func StatsSnapshot() RateLimitStats {
	limiter := currentRateLimiter()
	if limiter == nil {
		return RateLimitStats{}
	}
	return limiter.Stats()
}

func TrustedForwardedHeaders(r *http.Request) bool {
	if r == nil {
		return false
	}

	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	sourceIP, ok := parseIPLiteral(host)
	if !ok {
		return false
	}
	return isTrustedIP(trustedCIDRsSnapshot(), sourceIP)
}

func currentAccessControl() *accessControl {
	guardMu.RLock()
	defer guardMu.RUnlock()
	return currentAccess
}

func currentRateLimiter() *rateLimiter {
	guardMu.RLock()
	defer guardMu.RUnlock()
	return currentRate
}

func newAccessControl() (*accessControl, error) {
	access := &accessControl{}
	if err := access.Update(); err != nil {
		return nil, err
	}
	return access, nil
}

func (a *accessControl) Update() error {
	mode := strings.ToLower(strings.TrimSpace(config.AdminExternalMode))
	if mode == "" {
		mode = "api_only_external"
	}
	switch mode {
	case "deny_external", "api_only_external", "full_external":
	default:
		return fmt.Errorf("admin.external_mode must be one of: deny_external, api_only_external, full_external")
	}

	cidrs := append([]string(nil), config.AdminTrustedCIDRs...)
	if len(cidrs) == 0 {
		cidrs = append([]string(nil), defaultTrustedCIDRs...)
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return err
		}
		prefixes = append(prefixes, prefix)
	}

	a.mu.Lock()
	a.mode = mode
	a.trustForwardedFor = config.AdminTrustForwardedFor
	a.trustedCIDRs = prefixes
	a.mu.Unlock()
	return nil
}

func (a *accessControl) allowsEndpoint(r *http.Request, endpointKind string) bool {
	if a == nil {
		return true
	}
	a.mu.RLock()
	mode := a.mode
	trustForwardedFor := a.trustForwardedFor
	trustedCIDRs := append([]netip.Prefix(nil), a.trustedCIDRs...)
	a.mu.RUnlock()

	clientIP, ok := resolveClientIP(r, trustForwardedFor, trustedCIDRs)
	if !ok {
		return false
	}
	if isTrustedIP(trustedCIDRs, clientIP) {
		return true
	}

	switch mode {
	case "full_external":
		return true
	case "api_only_external":
		return endpointKind == endpointAPI
	default:
		return false
	}
}

func newRateLimiter() *rateLimiter {
	rl := &rateLimiter{
		buckets: make(map[string]*tokenBucket),
	}
	rl.Update()
	return rl
}

func (r *rateLimiter) Update() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.enabled = config.AdminRateLimitEnabled
	r.rps = float64(config.AdminRateLimitRPS)
	r.burst = float64(config.AdminRateLimitBurst)
	r.statusCode = config.AdminRateLimitStatusCode
	r.retryAfterSeconds = config.AdminRateLimitRetryAfter
	if r.statusCode == 0 {
		r.statusCode = http.StatusTooManyRequests
	}
	if !r.enabled {
		r.buckets = make(map[string]*tokenBucket)
		r.index = requeststate.Index{}
	}
}

func (r *rateLimiter) Evaluate(req *http.Request) RateLimitDecision {
	if r == nil {
		return RateLimitDecision{Allowed: true}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stats.Requests++
	if !r.enabled || r.rps <= 0 || r.burst <= 0 {
		r.stats.Allowed++
		return RateLimitDecision{Allowed: true}
	}
	now := time.Now().UTC()
	key := rateLimitKey(req)
	bucket := r.buckets[key]
	if bucket == nil {
		bucket = &tokenBucket{Tokens: r.burst, Last: now}
	}
	elapsed := now.Sub(bucket.Last).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	bucket.Tokens += elapsed * r.rps
	if bucket.Tokens > r.burst {
		bucket.Tokens = r.burst
	}
	bucket.Last = now
	requeststate.Store(&r.index, r.buckets, key, bucket, now, now.Add(10*time.Minute+time.Nanosecond))
	if bucket.Tokens < 1 {
		r.stats.Blocked++
		return RateLimitDecision{
			Allowed:           false,
			StatusCode:        r.statusCode,
			RetryAfterSeconds: r.retryAfterSeconds,
		}
	}
	bucket.Tokens--
	r.stats.Allowed++
	return RateLimitDecision{Allowed: true}
}

func (r *rateLimiter) Stats() RateLimitStats {
	if r == nil {
		return RateLimitStats{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// rateLimitKey keys the admin bucket by the TCP peer only. Request headers
// are chosen by the client, so a header in the key would give a client a new
// bucket for every value it sends.
func rateLimitKey(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	return remoteIP(r)
}

func remoteIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func isTrustedIP(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func trustedCIDRsSnapshot() []netip.Prefix {
	access := currentAccessControl()
	if access == nil {
		return nil
	}
	access.mu.RLock()
	defer access.mu.RUnlock()
	return append([]netip.Prefix(nil), access.trustedCIDRs...)
}

// resolveClientIP returns the admin client address. With
// admin.trust_forwarded_for, a peer inside admin.trusted_cidrs may name the
// client in X-Forwarded-For, read from the right as on the public listeners.
func resolveClientIP(r *http.Request, trustForwarded bool, trustedCIDRs []netip.Prefix) (netip.Addr, bool) {
	trust := requestmeta.TrustedProxies{}
	if trustForwarded {
		trust = requestmeta.TrustedProxies{Header: requestmeta.HeaderXForwardedFor, Prefixes: trustedCIDRs}
	}
	ip, _, ok := requestmeta.ClientAddr(r, trust)
	return ip, ok
}

// ClientIP returns the admin client address as admin access control sees
// it, or the peer as it is when it cannot be parsed.
func ClientIP(r *http.Request) string {
	trustForwarded := false
	var trustedCIDRs []netip.Prefix
	if access := currentAccessControl(); access != nil {
		access.mu.RLock()
		trustForwarded = access.trustForwardedFor
		trustedCIDRs = append([]netip.Prefix(nil), access.trustedCIDRs...)
		access.mu.RUnlock()
	}
	if ip, ok := resolveClientIP(r, trustForwarded, trustedCIDRs); ok {
		return ip.String()
	}
	return remoteIP(r)
}

func parseIPLiteral(raw string) (netip.Addr, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return netip.Addr{}, false
	}
	if idx := strings.IndexByte(value, '%'); idx >= 0 {
		value = value[:idx]
	}
	ip, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}
