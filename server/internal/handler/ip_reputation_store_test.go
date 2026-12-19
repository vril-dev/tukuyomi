package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/requeststate"
)

func TestIPReputationStoreApplyPenaltyExpires(t *testing.T) {
	store, err := newIPReputationStore(ipReputationConfig{
		Enabled:            true,
		BlockStatusCode:    403,
		RefreshIntervalSec: 60,
		RequestTimeoutSec:  5,
	})
	if err != nil {
		t.Fatalf("newIPReputationStore() unexpected error: %v", err)
	}

	now := time.Unix(1_700_100_000, 0).UTC()
	if ok := store.ApplyPenalty("203.0.113.10", 2*time.Minute, now); !ok {
		t.Fatal("expected dynamic penalty to be applied")
	}
	if !store.isBlockedAt("203.0.113.10", now.Add(time.Minute)) {
		t.Fatal("penalized IP should be blocked before TTL expires")
	}
	if store.isBlockedAt("203.0.113.10", now.Add(3*time.Minute)) {
		t.Fatal("penalized IP should not remain blocked after TTL expires")
	}
}

func TestIPReputationStoreApplyPenaltyRespectsAllowlist(t *testing.T) {
	store, err := newIPReputationStore(ipReputationConfig{
		Enabled:            true,
		Allowlist:          []string{"203.0.113.11/32"},
		BlockStatusCode:    403,
		RefreshIntervalSec: 60,
		RequestTimeoutSec:  5,
	})
	if err != nil {
		t.Fatalf("newIPReputationStore() unexpected error: %v", err)
	}

	now := time.Unix(1_700_100_100, 0).UTC()
	if ok := store.ApplyPenalty("203.0.113.11", 5*time.Minute, now); ok {
		t.Fatal("allowlisted IP should not receive dynamic penalty")
	}
	if store.isBlockedAt("203.0.113.11", now.Add(time.Minute)) {
		t.Fatal("allowlisted IP should never be blocked by dynamic penalty")
	}
}

func TestEvaluateIPReputationForHost_UsesHostScopePrecedence(t *testing.T) {
	restore := saveIPReputationStateForTest()
	defer restore()

	rt, err := ValidateIPReputationRaw(`{
  "default": {
    "enabled": true,
    "blocklist": ["203.0.113.10"],
    "block_status_code": 451
  },
  "hosts": {
    "admin.example.com": {
      "blocklist": ["203.0.113.11"],
      "block_status_code": 452
    },
    "admin.example.com:8443": {
      "blocklist": ["203.0.113.12"],
      "block_status_code": 453
    }
  }
}`)
	if err != nil {
		t.Fatalf("ValidateIPReputationRaw() unexpected error: %v", err)
	}

	ipReputationMu.Lock()
	ipReputationRuntime = &rt
	ipReputationStoreRT = rt.Default.Store
	ipReputationMu.Unlock()

	blocked, status, scope := EvaluateIPReputationForHost("admin.example.com:8443", true, "203.0.113.12")
	if !blocked || status != 453 || scope != "admin.example.com:8443" {
		t.Fatalf("port-specific scope mismatch: blocked=%v status=%d scope=%q", blocked, status, scope)
	}

	blocked, status, scope = EvaluateIPReputationForHost("admin.example.com:443", true, "203.0.113.11")
	if !blocked || status != 452 || scope != "admin.example.com" {
		t.Fatalf("host scope mismatch: blocked=%v status=%d scope=%q", blocked, status, scope)
	}

	blocked, status, scope = EvaluateIPReputationForHost("www.example.com", true, "203.0.113.10")
	if !blocked || status != 451 || scope != ipReputationDefaultScope {
		t.Fatalf("default scope mismatch: blocked=%v status=%d scope=%q", blocked, status, scope)
	}
}

func TestApplyIPReputationPenaltyForScope_IsolatesDynamicPenalties(t *testing.T) {
	restore := saveIPReputationStateForTest()
	defer restore()

	rt, err := ValidateIPReputationRaw(`{
  "default": {
    "enabled": false
  },
  "hosts": {
    "one.example.com": {
      "enabled": true,
      "block_status_code": 451
    },
    "two.example.com": {
      "enabled": true,
      "block_status_code": 452
    }
  }
}`)
	if err != nil {
		t.Fatalf("ValidateIPReputationRaw() unexpected error: %v", err)
	}

	ipReputationMu.Lock()
	ipReputationRuntime = &rt
	ipReputationStoreRT = rt.Default.Store
	ipReputationMu.Unlock()

	now := time.Now().UTC()
	clientIP := "203.0.113.25"
	if ok := ApplyIPReputationPenaltyForScope("one.example.com", clientIP, 2*time.Minute, now); !ok {
		t.Fatal("expected host-scoped penalty to be applied")
	}

	blocked, status, scope := EvaluateIPReputationForHost("one.example.com", true, clientIP)
	if !blocked || status != http.StatusUnavailableForLegalReasons || scope != "one.example.com" {
		t.Fatalf("penalized host mismatch: blocked=%v status=%d scope=%q", blocked, status, scope)
	}

	if blocked, _, _ := EvaluateIPReputationForHost("two.example.com", true, clientIP); blocked {
		t.Fatal("penalty should not leak into another host scope")
	}
	if blocked, _, _ := EvaluateIPReputationForHost("www.example.com", true, clientIP); blocked {
		t.Fatal("penalty should not leak into default scope")
	}

	if snapshot := IPReputationStatusForHost("one.example.com", true); snapshot.DynamicPenaltyCount != 1 {
		t.Fatalf("host scope dynamic penalty count=%d want=1", snapshot.DynamicPenaltyCount)
	}
	if snapshot := IPReputationStatusForHost("two.example.com", true); snapshot.DynamicPenaltyCount != 0 {
		t.Fatalf("other host dynamic penalty count=%d want=0", snapshot.DynamicPenaltyCount)
	}
}

func TestEvaluateIPReputationForHost_FailClosedOnFeedErrorsBlocksByDefault(t *testing.T) {
	restore := saveIPReputationStateForTest()
	defer restore()

	missingFeed := filepath.Join(t.TempDir(), "missing-feed.txt")
	rt, err := ValidateIPReputationRaw(`{
  "default": {
    "enabled": true,
    "feed_urls": ["` + missingFeed + `"],
    "allowlist": ["203.0.113.11/32"],
    "block_status_code": 451,
    "fail_open": false
  }
}`)
	if err != nil {
		t.Fatalf("ValidateIPReputationRaw() unexpected error: %v", err)
	}

	startRuntimeIPReputation(&rt)
	ipReputationMu.Lock()
	ipReputationRuntime = &rt
	ipReputationStoreRT = rt.Default.Store
	ipReputationMu.Unlock()

	blocked, status, scope := EvaluateIPReputationForHost("www.example.com", true, "203.0.113.10")
	if !blocked || status != 451 || scope != ipReputationDefaultScope {
		t.Fatalf("fail-closed scope mismatch: blocked=%v status=%d scope=%q", blocked, status, scope)
	}

	if blocked, _, _ := EvaluateIPReputationForHost("www.example.com", true, "203.0.113.11"); blocked {
		t.Fatal("explicit allowlist should still pass during fail-closed feed outage")
	}

	if snapshot := IPReputationStatus(); snapshot.LastRefreshError == "" {
		t.Fatal("expected refresh error snapshot during fail-closed feed outage")
	}
}

func TestEvaluateIPReputationForHost_FailOpenOnFeedErrorsUsesLocalListsOnly(t *testing.T) {
	restore := saveIPReputationStateForTest()
	defer restore()

	missingFeed := filepath.Join(t.TempDir(), "missing-feed.txt")
	rt, err := ValidateIPReputationRaw(`{
  "default": {
    "enabled": true,
    "feed_urls": ["` + missingFeed + `"],
    "blocklist": ["203.0.113.12/32"],
    "block_status_code": 451,
    "fail_open": true
  }
}`)
	if err != nil {
		t.Fatalf("ValidateIPReputationRaw() unexpected error: %v", err)
	}

	startRuntimeIPReputation(&rt)
	ipReputationMu.Lock()
	ipReputationRuntime = &rt
	ipReputationStoreRT = rt.Default.Store
	ipReputationMu.Unlock()

	if blocked, _, _ := EvaluateIPReputationForHost("www.example.com", true, "203.0.113.10"); blocked {
		t.Fatal("feed outage with fail-open should not deny by default")
	}

	blocked, status, scope := EvaluateIPReputationForHost("www.example.com", true, "203.0.113.12")
	if !blocked || status != 451 || scope != ipReputationDefaultScope {
		t.Fatalf("local blocklist should still apply during fail-open outage: blocked=%v status=%d scope=%q", blocked, status, scope)
	}
}

func TestIPReputationStoreBoundsDynamicPenalties(t *testing.T) {
	store, err := newIPReputationStore(ipReputationConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const limit = requeststate.MaxCounters
	now := time.Unix(1200, 0).UTC()
	for i := range limit + 1 {
		store.ApplyPenalty(fmt.Sprintf("2001:db8::%x:%x", i>>16, i&0xffff), time.Minute, now)
	}
	if len(store.dynamicBlock) != limit || store.isBlockedAt("2001:db8::", now) || !store.isBlockedAt("2001:db8::1", now) {
		t.Fatalf("unexpected dynamic penalties after update, keys=%d", len(store.dynamicBlock))
	}
}

// ipReputationFeedForTest serves one blocked address and counts the requests.
func ipReputationFeedForTest(t *testing.T, address string) (url string, requests *atomic.Int32) {
	t.Helper()
	requests = new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(address + "\n"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, requests
}

func ipReputationJSONForTest(t *testing.T, method, handlerPath string, h gin.HandlerFunc, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(method, handlerPath, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	h(c)
	return rec
}

func TestIPReputationFeedsAreFetchedOnlyWhenAConfigurationIsApplied(t *testing.T) {
	restore := saveIPReputationStateForTest()
	defer restore()
	initConfigDBStoreForTest(t)

	defaultURL, defaultHits := ipReputationFeedForTest(t, "203.0.113.50")
	hostURL, hostHits := ipReputationFeedForTest(t, "203.0.113.51")
	raw := `{"default":{"enabled":true,"feed_urls":["` + defaultURL + `"],"refresh_interval_sec":3600},` +
		`"hosts":{"app.example.com":{"feed_urls":["` + hostURL + `"]}}}`
	body := mustJSON(map[string]string{"raw": raw})
	hits := func() (int32, int32) { return defaultHits.Load(), hostHits.Load() }
	expectHits := func(step string, wantDefault, wantHost int32) {
		t.Helper()
		if d, h := hits(); d != wantDefault || h != wantHost {
			t.Fatalf("%s: fetches default=%d host=%d, want %d and %d", step, d, h, wantDefault, wantHost)
		}
	}

	if _, err := ValidateIPReputationRaw(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := normalizeIPReputationPolicyRaw(raw); err != nil {
		t.Fatal(err)
	}
	if rec := ipReputationJSONForTest(t, http.MethodPost, "/ip-reputation/validate", ValidateIPReputation, body); rec.Code != http.StatusOK {
		t.Fatalf("validate: %d %s", rec.Code, rec.Body)
	}
	expectHits("validate", 0, 0)

	// An invalid host scope after a valid default scope must not leave the
	// default scope running.
	bad := `{"default":{"enabled":true,"feed_urls":["` + defaultURL + `"]},"hosts":{"app.example.com":{"allowlist":["not an address"]}}}`
	if _, err := ValidateIPReputationRaw(bad); err == nil {
		t.Fatal("expected an error")
	}
	expectHits("invalid host scope", 0, 0)

	if rec := ipReputationJSONForTest(t, http.MethodPut, "/ip-reputation", PutIPReputation, body); rec.Code != http.StatusOK {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	expectHits("first apply", 1, 1)
	first := currentIPReputationRuntime()
	if blocked, _, scope := EvaluateIPReputationForHost("app.example.com", true, "203.0.113.51"); !blocked || scope != "app.example.com" {
		t.Fatalf("host feed was not loaded: blocked=%v scope=%q", blocked, scope)
	}
	if blocked, _, _ := EvaluateIPReputationForHost("www.example.com", true, "203.0.113.50"); !blocked {
		t.Fatal("default feed was not loaded")
	}

	if rec := ipReputationJSONForTest(t, http.MethodGet, "/ip-reputation", GetIPReputation, ""); rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := ipReputationJSONForTest(t, http.MethodPost, "/ip-reputation/validate", ValidateIPReputation, body); rec.Code != http.StatusOK {
		t.Fatalf("validate: %d %s", rec.Code, rec.Body)
	}
	if err := SyncIPReputationStorage(); err != nil {
		t.Fatal(err)
	}
	expectHits("read and validate after apply, plus storage sync", 2, 2)

	// Applying again replaces the runtime: one more fetch each, and the old
	// refresh loops stop.
	if rec := ipReputationJSONForTest(t, http.MethodPut, "/ip-reputation", PutIPReputation, mustJSON(map[string]string{"raw": raw, "note": "again"})); rec.Code != http.StatusOK {
		t.Fatalf("put again: %d %s", rec.Code, rec.Body)
	}
	expectHits("second apply", 3, 3)
	if first == currentIPReputationRuntime() {
		t.Fatal("runtime was not replaced")
	}
	if first.Default.Store.ctx.Err() == nil || first.Hosts["app.example.com"].Store.ctx.Err() == nil {
		t.Fatal("the replaced runtime keeps refreshing")
	}
}

func TestDedupeIPPrefixesKeepsFirstOccurrenceMasked(t *testing.T) {
	if got := dedupeIPPrefixes(nil); got != nil {
		t.Fatalf("dedupeIPPrefixes(nil)=%v want nil", got)
	}
	in := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("203.0.113.9/24"),
		netip.MustParsePrefix("203.0.113.0/25"),
		netip.MustParsePrefix("2001:db8::1/64"),
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("2001:db8::/64"),
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("203.0.113.0/25"),
		netip.MustParsePrefix("2001:db8::/64"),
	}
	if got := dedupeIPPrefixes(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("dedupeIPPrefixes()=%v want %v", got, want)
	}
}

func TestDedupeIPPrefixesLargeListInLinearTime(t *testing.T) {
	const unique = 100_000
	in := make([]netip.Prefix, 0, 2*unique)
	for i := range unique {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		in = append(in, netip.PrefixFrom(addr, 32), netip.PrefixFrom(addr, 32))
	}

	start := time.Now()
	out := dedupeIPPrefixes(in)
	elapsed := time.Since(start)

	if len(out) != unique {
		t.Fatalf("len(out)=%d want %d", len(out), unique)
	}
	// Comparing every entry with every kept one takes seconds at this size.
	if elapsed > time.Second {
		t.Fatalf("removing duplicates from %d entries took %v", len(in), elapsed)
	}
}

func TestIPReputationStoreRefreshDedupesFeedEntries(t *testing.T) {
	const unique = 1000
	var feed strings.Builder
	for i := range unique {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff)
		fmt.Fprintf(&feed, "%s\n%s/32\n", ip, ip)
	}
	feed.WriteString("!10.0.0.5\n")
	path := filepath.Join(t.TempDir(), "feed.txt")
	if err := os.WriteFile(path, []byte(feed.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := newIPReputationStore(ipReputationConfig{
		Enabled:            true,
		FeedURLs:           []string{path},
		RefreshIntervalSec: 3600,
		RequestTimeoutSec:  5,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.start()

	status := store.Status(ipReputationConfig{})
	if status.LastRefreshError != "" || status.FeedBlockCount != unique || status.FeedAllowCount != 1 || status.EffectiveBlockCount != unique-1 {
		t.Fatalf("unexpected counts after refresh: %+v", status)
	}
	if store.isBlockedAt("10.0.0.5", time.Now().UTC()) || !store.isBlockedAt("10.0.0.6", time.Now().UTC()) {
		t.Fatal("allowlisted feed entry must stay allowed and the rest must stay blocked")
	}
}
