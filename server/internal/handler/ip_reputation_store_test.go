package handler

import (
	"context"
	"fmt"
	"math/rand/v2"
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

func TestIPReputationLookupSharesReadLock(t *testing.T) {
	store, err := newIPReputationStore(ipReputationConfig{Enabled: true, Blocklist: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.mu.RLock()
	defer store.mu.RUnlock()
	result := make(chan bool, 1)
	go func() { result <- store.IsBlocked("192.0.2.1") }()
	select {
	case blocked := <-result:
		if !blocked {
			t.Fatal("blocklist did not match")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("lookup waited for another reader")
	}
}

func TestIPReputationLookupMatchesScan(t *testing.T) {
	contains := func(prefixes []netip.Prefix, ip netip.Addr) bool {
		for _, p := range prefixes {
			if p.Contains(ip.Unmap()) {
				return true
			}
		}
		return false
	}
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 0))
		cfg := ipReputationConfig{
			Enabled:   true,
			Blocklist: []string{"192.0.2.0/24", "2001:db8::/32", "::ffff:192.0.2.0/120", "::ffff:203.0.113.1"},
			Allowlist: []string{"192.0.2.0/26", "2001:db8:1::/48"},
		}
		queries := []string{"192.0.2.100", "::ffff:192.0.2.5", "2001:db8:1::1", "2001:db8:2::1", "fe80::1%eth0", "bad", "::ffff:203.0.113.1"}
		for i := range 24 {
			var raw [16]byte
			for j := range raw {
				raw[j] = byte(r.Uint32())
			}
			ip := netip.AddrFrom16(raw)
			if i%3 != 0 {
				ip = netip.AddrFrom4([4]byte(raw[:4]))
				queries = append(queries, ip.String())
				if i%3 == 1 {
					ip = netip.AddrFrom16(ip.As16())
				}
			}
			queries = append(queries, ip.String())
			p := netip.PrefixFrom(ip, r.IntN(ip.BitLen()+1))
			cfg.Blocklist = append(cfg.Blocklist, p.String())
			if r.IntN(2) == 0 {
				cfg.Allowlist = append(cfg.Allowlist, netip.PrefixFrom(ip, r.IntN(ip.BitLen()+1)).String())
			}
		}
		store, err := newIPReputationStore(cfg)
		if err != nil {
			t.Fatal(err)
		}
		allow, _ := parseIPPrefixList(cfg.Allowlist)
		block, _ := parseIPPrefixList(cfg.Blocklist)
		var active []netip.Prefix
		for _, p := range block {
			covered := false
			for _, a := range allow {
				covered = covered || a.Bits() <= p.Bits() && a.Contains(p.Addr())
			}
			if !covered {
				active = append(active, p)
			}
		}
		if status := store.Status(cfg); status.EffectiveAllowCount != len(allow) || status.EffectiveBlockCount != len(active) {
			t.Fatalf("seed %d counts: %+v", seed, status)
		}
		for _, query := range queries {
			ip, _ := netip.ParseAddr(query)
			want := !contains(allow, ip) && contains(block, ip)
			if got := store.IsBlocked(query); got != want {
				t.Fatalf("seed %d, %s: blocked=%t want %t", seed, query, got, want)
			}
		}
		store.Close()
	}
}

func TestIPReputationFeedSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed")
	const limit = 8 << 20
	const first = "192.0.2.1\n"
	padding := strings.Repeat("#"+strings.Repeat("x", 4094)+"\n", limit/4096)
	data := first + padding[:limit-len(first)]
	store, err := newIPReputationStore(ipReputationConfig{Enabled: true, FailOpen: true, FeedURLs: []string{path}})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, extra := range []string{"", "\n"} {
		if err := os.WriteFile(path, []byte(data+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		err := store.refresh(t.Context())
		if (err != nil) != (extra != "") || store.IsBlocked("192.0.2.1") != (extra == "") {
			t.Fatalf("size %d: err=%v status=%+v", len(data+extra), err, store.Status(ipReputationConfig{}))
		}
	}
}

func TestIPReputationFeedErrorRedactsSecrets(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, source := range []string{
		"https://feed-user:feed-secret@example.test/feed?api=feed-key#fragment",
		"https://feed-user:feed-secret@%zz/feed?api=feed-key",
		"file://feed-user:feed-secret@%zz/feed?api=feed-key",
	} {
		store, err := newIPReputationStore(ipReputationConfig{Enabled: true, FailOpen: true, FeedURLs: []string{source}})
		if err != nil {
			t.Fatal(err)
		}
		err = store.refresh(ctx)
		store.Close()
		if err == nil {
			t.Fatal("expected feed failure")
		}
		for _, msg := range []string{err.Error(), store.Status(ipReputationConfig{}).LastRefreshError} {
			if msg == "" || strings.Contains(msg, "feed-user") || strings.Contains(msg, "feed-secret") || strings.Contains(msg, "feed-key") || strings.Contains(msg, "fragment") {
				t.Errorf("unsafe error %q", msg)
			}
		}
	}
}

func TestIPReputationRefreshPublishesWholeSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed")
	cfg := ipReputationConfig{
		Enabled: true, FailOpen: true,
		FeedURLs:  []string{path, path + ".missing"},
		Allowlist: []string{"192.0.2.0/26"},
		Blocklist: []string{"192.0.2.0/24"},
	}
	store, err := newIPReputationStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			status := store.Status(cfg)
			if status.FeedAllowCount != status.FeedBlockCount || status.EffectiveAllowCount != 1+status.FeedAllowCount || status.EffectiveBlockCount != 1+status.FeedBlockCount {
				t.Errorf("inconsistent refresh: %+v", status)
				return
			}
			if store.IsBlocked("::ffff:192.0.2.1") || store.ApplyPenalty("192.0.2.1", time.Minute, time.Now()) {
				t.Error("configured allowlist not applied")
				return
			}
		}
	}()
	defer func() { close(stop); <-done }()
	for range 10 {
		if err := os.WriteFile(path, []byte("!2001:db8::1\n2001:db8::/32\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := store.refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !store.IsBlocked("192.0.2.100") || store.IsBlocked("192.0.2.1") || !store.IsBlocked("2001:db8::2") || store.ApplyPenalty("2001:db8::1", time.Minute, time.Now()) {
			t.Fatal("partial success must use the merged lists")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := store.refresh(t.Context()); err == nil {
			t.Fatal("expected both feeds to fail")
		}
		if !store.IsBlocked("192.0.2.100") || store.IsBlocked("2001:db8::2") || !store.ApplyPenalty("2001:db8::1", time.Minute, time.Now()) {
			t.Fatal("fail-open must check the local blocklist after the local allowlist")
		}
	}
}

func TestIPReputationFeedStatusOmitsResponseBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, r.URL.RequestURI(), http.StatusForbidden)
	}))
	defer srv.Close()
	store, err := newIPReputationStore(ipReputationConfig{Enabled: true, FeedURLs: []string{srv.URL + "/feed?api=feed-key"}})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := store.Status(ipReputationConfig{}).LastRefreshError; got != "feed 1: status=403" {
		t.Fatalf("unexpected feed error %q", got)
	}
}
