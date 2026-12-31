package wafexclusion

import (
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
)

const fileHostLine = `SecRule REQUEST_HEADERS:Host "@rx ^shop\.example\.com(:443)?$" "id:190000123,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'"`

func sample(change func(*Exclusion)) Exclusion {
	e := Exclusion{
		Origin: OriginLocal, Host: "shop.example.com", Scheme: "https", Path: "/search", PathMatch: PathExact,
		Targets: []Target{{RuleID: 942100, Variable: "ARGS:q"}},
	}
	if change != nil {
		change(&e)
	}
	return e
}

// blocked reports whether a rule on ARGS:q still blocks a request to host and path when
// the directives are loaded first or last.
func blocked(t *testing.T, first, last, host, rawPath string) bool {
	t.Helper()
	const rule = `SecRuleEngine On
SecRule ARGS:q "@contains attack" "id:942100,phase:2,deny,status:403"
SecRule ARGS:p "@contains attack" "id:942101,phase:2,deny,status:403"
`
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(first + rule + last))
	if err != nil {
		t.Fatalf("load %q: %v", first+last, err)
	}
	tx := w.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 1234, "192.0.2.2", 443)
	tx.ProcessURI(rawPath+"?q=attack", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", host)
	if tx.ProcessRequestHeaders() != nil {
		return true
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		t.Fatal(err)
	}
	return it != nil
}

func TestPathMatchCoversOnlyItsPaths(t *testing.T) {
	tests := []struct {
		path                   string
		prefix, exact, subtree bool
	}{
		{"/search", true, true, true},
		{"/%73earch", true, true, true},
		{"/search/", true, false, true},
		{"/search/a", true, false, true},
		{"/search-internal", true, false, false},
		{"/searchx/y", true, false, false},
		{"/search;a=1", true, false, false},
		{"/Search", false, false, false},
		{"/search%0A", true, false, false},
		{"/other/search", false, false, false},
	}
	for _, tc := range tests {
		for match, want := range map[string]bool{PathPrefix: tc.prefix, PathExact: tc.exact, PathSubtree: tc.subtree} {
			e := sample(func(e *Exclusion) { e.PathMatch, e.ID = match, MinID })
			if passes := !blocked(t, e.Directives(), "", "shop.example.com", tc.path); passes != want {
				t.Errorf("%s with %s: passes=%v, want %v", tc.path, match, passes, want)
			}
		}
	}
}

func TestAwkwardPathsMatchThemselves(t *testing.T) {
	for _, path := range []string{
		"/", "/p(1)/a+b.html", "/a b", "/a?b", "/a%41", "/検索", "/a.b", "/a|b", "/a$", "/^a", "/[id]/x", "/{id}", "/a*b",
		"/dir/", "/it's", "/a,b;c", "/#top", "/(?:/|$)",
	} {
		for _, match := range []string{PathExact, PathSubtree} {
			e := sample(func(e *Exclusion) { e.Path, e.PathMatch, e.ID = path, match, MinID })
			if err := e.Validate(); err != nil {
				t.Fatalf("%q: %v", path, err)
			}
			raw := (&url.URL{Path: path}).EscapedPath()
			if blocked(t, e.Directives(), "", "shop.example.com", raw) {
				t.Errorf("%s %q does not match itself", match, path)
			}
			if blocked(t, e.Directives(), "", "shop.example.com", strings.TrimSuffix(raw, "/")+"/below") != (match == PathExact) {
				t.Errorf("%s %q: wrong result for a path below it", match, path)
			}
			if path != "/" && !blocked(t, e.Directives(), "", "shop.example.com", "/unrelated") {
				t.Errorf("%s %q covers another path", match, path)
			}
		}
	}
}

func TestHostCondition(t *testing.T) {
	tests := []struct {
		host, scheme string
		passes       []string
		blocks       []string
	}{
		{"shop.example.com", "https", []string{"shop.example.com", "SHOP.example.com", "shop.example.com:443"}, []string{"shop.example.com:80", "shopxexample.com", "a.shop.example.com", "shop.example.com.evil.test"}},
		{"shop.example.com", "http", []string{"shop.example.com", "shop.example.com:80"}, []string{"shop.example.com:443"}},
		{"shop.example.com:8443", "https", []string{"shop.example.com:8443"}, []string{"shop.example.com", "shop.example.com:443"}},
		{"shop.example.com", "", []string{"shop.example.com"}, []string{"shop.example.com:443"}},
		{"shop.example.com:443", "", []string{"shop.example.com", "shop.example.com:443"}, []string{"shop.example.com:80"}},
		{"[2001:db8::1]", "https", []string{"[2001:db8::1]", "[2001:db8::1]:443"}, []string{"[2001:db8::2]"}},
	}
	for _, tc := range tests {
		e := sample(func(e *Exclusion) {
			e.ID = MinID
			e.Host, e.Scheme = NormalizeHostScope(tc.host, tc.scheme)
		})
		if err := e.Validate(); err != nil {
			t.Fatalf("%s %s: %v", tc.host, tc.scheme, err)
		}
		for _, host := range tc.passes {
			if blocked(t, e.Directives(), "", host, "/search") {
				t.Errorf("%s (%s) does not cover Host %s", tc.host, tc.scheme, host)
			}
		}
		for _, host := range tc.blocks {
			if !blocked(t, e.Directives(), "", host, "/search") {
				t.Errorf("%s (%s) covers Host %s", tc.host, tc.scheme, host)
			}
		}
	}
}

func TestExpiryNeedsNoReload(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{{now.Add(time.Hour), false}, {now.Add(-time.Second), true}, {time.Time{}, false}} {
		e := sample(func(e *Exclusion) { e.ID, e.ExpiresAt = MinID, tc.at })
		if got := blocked(t, e.Directives(), "", "shop.example.com", "/search"); got != tc.want {
			t.Errorf("expires_at %v: blocked=%v", tc.at, got)
		}
		if e.Expired(now) != tc.want {
			t.Errorf("Expired(%v) = %v", tc.at, !tc.want)
		}
		if strings.Contains(e.RuleText(), "TIME_EPOCH") {
			t.Error("the text for the operator holds the expiry")
		}
	}

	if CheckExpiry(time.Time{}, now) != nil || CheckExpiry(now.Add(time.Hour), now) != nil {
		t.Error("a valid expiry is refused")
	}
	if CheckExpiry(now, now) == nil || CheckExpiry(now.AddDate(11, 0, 0), now) == nil {
		t.Error("an expiry in the past or in 11 years is accepted")
	}
}

func TestRuleTextIsReadBack(t *testing.T) {
	for _, host := range [][2]string{{"shop.example.com", "https"}, {"shop.example.com", "http"}, {"shop.example.com:8443", ""}, {"shop.example.com:443", ""}, {"[2001:db8::1]", "https"}} {
		for _, path := range []string{"/", "/search", "/search/", "/p(1)/[id] +?%41", "/検索", "/(?:/|$)"} {
			for _, match := range []string{PathExact, PathSubtree, PathPrefix} {
				want := sample(func(e *Exclusion) {
					e.Host, e.Scheme, e.Path, e.PathMatch, e.LoadedLast = host[0], host[1], path, match, match == PathPrefix
					e.Targets = []Target{{942100, "ARGS:q"}, {942190, "ARGS:items[0].search-word"}}
				})
				got, err := ParseRuleText(want.RuleText())
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("%v %s %s: got %+v, %v", host, path, match, got, err)
				}
			}
		}
	}
}

// The ID of a prefix exclusion is the one that v1.9.0 gives it, so that a text that an
// operator adds again is known as the same.
func TestRuleTextOfV190(t *testing.T) {
	const want = `SecRule REQUEST_HEADERS:Host "@rx ^shop\.example\.com(:443)?$" "id:196455945,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'"
SecRule REQUEST_URI "@beginsWith /search" "ctl:ruleRemoveTargetById=942100;ARGS:q,ctl:ruleRemoveTargetById=942190;ARGS:q"`
	e := sample(func(e *Exclusion) {
		e.PathMatch = PathPrefix
		e.Targets = append(e.Targets, Target{942190, "ARGS:q"})
	})
	if got := e.RuleText(); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestValidateRefuses(t *testing.T) {
	tests := map[string]func(*Exclusion){
		"macro in the path":        func(e *Exclusion) { e.Path = "/%{tx.x}" },
		"quote in the path":        func(e *Exclusion) { e.Path = `/a" "id:1` },
		"backslash":                func(e *Exclusion) { e.Path = `/a\b` },
		"line break":               func(e *Exclusion) { e.Path = "/a\nSecRuleRemoveById 1-999999" },
		"space around the path":    func(e *Exclusion) { e.Path = "/a " },
		"not UTF-8":                func(e *Exclusion) { e.Path = "/\xff" },
		"replacement character":    func(e *Exclusion) { e.Path = "/\uFFFD" },
		"long path":                func(e *Exclusion) { e.Path = "/" + strings.Repeat("a", maxPathBytes) },
		"relative path":            func(e *Exclusion) { e.Path = "search" },
		"no path":                  func(e *Exclusion) { e.Path = "" },
		"prefix loaded first":      func(e *Exclusion) { e.PathMatch = PathPrefix },
		"unknown path_match":       func(e *Exclusion) { e.PathMatch = "regex" },
		"no host":                  func(e *Exclusion) { e.Host = "" },
		"host in upper case":       func(e *Exclusion) { e.Host = "Shop.example.com" },
		"macro in the host":        func(e *Exclusion) { e.Host = "%{tx.x}" },
		"quote in the host":        func(e *Exclusion) { e.Host = `a" "id:1` },
		"only a quote in the host": func(e *Exclusion) { e.Host = `a"b` },
		"backslash in the host":    func(e *Exclusion) { e.Host = `a\b` },
		"port next to a scheme":    func(e *Exclusion) { e.Host = "shop.example.com:443" },
		"unknown scheme":           func(e *Exclusion) { e.Scheme = "ftp" },
		"no target":                func(e *Exclusion) { e.Targets = nil },
		"six targets":              func(e *Exclusion) { e.Targets = manyTargets(6) },
		"same target twice":        func(e *Exclusion) { e.Targets = append(e.Targets, e.Targets[0]) },
		"anomaly score rule":       func(e *Exclusion) { e.Targets[0].RuleID = 949110 },
		"request body limit":       func(e *Exclusion) { e.Targets[0].RuleID = 1090200 },
		"rule 0":                   func(e *Exclusion) { e.Targets[0].RuleID = 0 },
		"rule ID out of range":     func(e *Exclusion) { e.Targets[0].RuleID = maxRuleID + 1 },
		"whole collection":         func(e *Exclusion) { e.Targets[0].Variable = "ARGS" },
		"collection without a key": func(e *Exclusion) { e.Targets[0].Variable = "ARGS:" },
		"action in the variable":   func(e *Exclusion) { e.Targets[0].Variable = "ARGS:q,ctl:ruleEngine=Off" },
		"no origin":                func(e *Exclusion) { e.Origin = "" },
		"Center without its ID":    func(e *Exclusion) { e.Origin = OriginCenter },
		"Center, loaded last":      func(e *Exclusion) { e.Origin, e.CenterID, e.LoadedLast = OriginCenter, 1, true },
		"local with a Center ID":   func(e *Exclusion) { e.CenterID = 1 },
		"proposal_id":              func(e *Exclusion) { e.ProposalID = "a\nb" },
		"long reason":              func(e *Exclusion) { e.Reason = strings.Repeat("a", MaxReasonBytes+1) },
		"reason not UTF-8":         func(e *Exclusion) { e.Reason = "\xff" },
		"model not UTF-8":          func(e *Exclusion) { e.Model = "\xff" },
		"expiry before 1970":       func(e *Exclusion) { e.ExpiresAt = time.Unix(-1, 0) },
	}
	if err := sample(nil).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range tests {
		if sample(change).Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := sample(func(e *Exclusion) { e.Targets = manyTargets(5) }).Validate(); err != nil {
		t.Errorf("five targets: %v", err)
	}
}

func manyTargets(n int) []Target {
	targets := make([]Target, n)
	for i := range targets {
		targets[i] = Target{RuleID: 942100 + i, Variable: "ARGS:q"}
	}
	return targets
}

func TestParseRuleTextRefuses(t *testing.T) {
	good := sample(nil).RuleText()
	for name, text := range map[string]string{
		"empty":               "",
		"one line":            strings.Split(good, "\n")[0],
		"three lines":         good + "\nSecRuleEngine Off",
		"another action":      strings.Replace(good, "ctl:ruleRemoveTargetById", "ctl:ruleRemoveById", 1),
		"engine off":          strings.Replace(good, ";ARGS:q", ";ARGS:q,ctl:ruleEngine=Off", 1),
		"host pattern":        strings.Replace(good, `^shop\.example\.com`, `^.*`, 1),
		"unquoted dot":        strings.Replace(good, `shop\.example`, `shop.example`, 1),
		"needless escape":     strings.Replace(good, `^shop`, `^\shop`, 1),
		"another port":        strings.Replace(good, "(:443)?", "(:444)?", 1),
		"another phase":       strings.Replace(good, "phase:1", "phase:2", 1),
		"path pattern":        strings.Replace(good, `"@streq /search"`, `"@rx ^/.*(?:/|$)"`, 1),
		"subtree without end": strings.Replace(good, `"@streq /search"`, `"@rx ^/search"`, 1),
		"subtree with two":    strings.Replace(good, `"@streq /search"`, `"@rx ^/search/(?:/|$)"`, 1),
	} {
		if text == good {
			t.Fatalf("%s: the text was not changed", name)
		}
		if e, err := ParseRuleText(text); err == nil {
			t.Errorf("%s: accepted as %+v", name, e)
		}
	}
}

func FuzzParseRuleText(f *testing.F) {
	f.Add(sample(nil).RuleText())
	f.Add(sample(func(e *Exclusion) { e.PathMatch, e.Path = PathSubtree, "/a(1)/" }).RuleText())
	f.Add(sample(func(e *Exclusion) { e.PathMatch, e.Host, e.Scheme = PathPrefix, "a:8080", "" }).RuleText())
	f.Fuzz(func(t *testing.T, text string) {
		e, err := ParseRuleText(text)
		if err != nil {
			return
		}
		again, err := ParseRuleText(e.RuleText())
		if err != nil || !again.SameEffect(e) {
			t.Fatalf("%q was read as %+v and then as %+v, %v", text, e, again, err)
		}
		e.ID = MinID
		if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(e.Directives())); err != nil {
			t.Fatalf("the WAF does not load %q: %v", e.Directives(), err)
		}
	})
}

func TestDocumentAdd(t *testing.T) {
	now := time.Now()
	doc := NewDocument()
	doc, first, duplicate, err := doc.Add(sample(nil), now)
	if err != nil || duplicate || first.ID != MinID {
		t.Fatalf("first: %+v %v %v", first, duplicate, err)
	}
	same := sample(func(e *Exclusion) { e.Reason = "again" })
	after, existing, duplicate, err := doc.Add(same, now)
	if err != nil || !duplicate || existing.ID != first.ID || len(after.Exclusions) != 1 {
		t.Fatalf("same again: %+v %v %v", existing, duplicate, err)
	}

	// The order of the targets makes no other exclusion, the scope does.
	two := sample(func(e *Exclusion) { e.Targets = []Target{{1, "ARGS:a"}, {2, "ARGS:a"}} })
	twoReversed := sample(func(e *Exclusion) { e.Targets = []Target{{2, "ARGS:a"}, {1, "ARGS:a"}} })
	if !two.SameEffect(twoReversed) || two.SameEffect(sample(nil)) {
		t.Error("SameEffect is wrong for the targets")
	}
	for _, change := range []func(*Exclusion){
		func(e *Exclusion) { e.PathMatch = PathSubtree },
		func(e *Exclusion) { e.Path = "/searc" },
		func(e *Exclusion) { e.Scheme = "" },
		func(e *Exclusion) { e.Origin, e.CenterID = OriginCenter, 7 },
	} {
		before := len(doc.Exclusions)
		if doc, _, duplicate, err = doc.Add(sample(change), now); err != nil || duplicate || len(doc.Exclusions) != before+1 {
			t.Fatalf("another exclusion: %v %v", duplicate, err)
		}
	}

	raw, err := doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	read, err := ParseDocument(raw)
	if err != nil || !reflect.DeepEqual(read, doc) {
		t.Fatalf("read back: %+v, %v", read, err)
	}
}

func TestDocumentReplacesAnExpiredExclusion(t *testing.T) {
	now := time.Now()
	doc, old, _, err := NewDocument().Add(sample(func(e *Exclusion) { e.ExpiresAt = now.Add(time.Hour) }), now)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Hour)
	doc, added, duplicate, err := doc.Add(sample(nil), later)
	if err != nil || duplicate || added.ID == old.ID || len(doc.Exclusions) != 1 {
		t.Fatalf("got %+v duplicate=%v err=%v", doc, duplicate, err)
	}
}

// An exclusion of a rule file does not reach phase 1. The approved one with the same scope
// does, so it is no duplicate.
func TestDocumentReplacesAnExclusionThatLoadsLast(t *testing.T) {
	now := time.Now()
	last := sample(func(e *Exclusion) { e.LoadedLast = true })
	doc, old, _, err := NewDocument().Add(last, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, duplicate, err := doc.Add(last, now); err != nil || !duplicate {
		t.Fatalf("the same again: duplicate=%v err=%v", duplicate, err)
	}
	doc, added, duplicate, err := doc.Add(sample(nil), now)
	if err != nil || duplicate || added.ID == old.ID || len(doc.Exclusions) != 1 || doc.Exclusions[0].LoadedLast {
		t.Fatalf("got %+v duplicate=%v err=%v", doc, duplicate, err)
	}
	if after, _, duplicate, err := doc.Add(last, now); err != nil || !duplicate || !reflect.DeepEqual(after, doc) {
		t.Fatalf("back to the rule file: %+v duplicate=%v err=%v", after, duplicate, err)
	}
	if !doc.HasSameEffect(last) || doc.HasSameEffect(centerSample(1, nil)) || doc.HasSameEffect(sample(func(e *Exclusion) { e.Path = "/b" })) {
		t.Error("HasSameEffect is wrong")
	}
}

func TestDocumentNeverUsesAnIDTwice(t *testing.T) {
	now := time.Now()
	doc, first, _, _ := NewDocument().Add(sample(nil), now)
	doc, err := doc.Remove(first.ID)
	if err != nil || len(doc.Exclusions) != 0 {
		t.Fatal(doc, err)
	}
	raw, _ := doc.Marshal()
	if doc, err = ParseDocument(raw); err != nil {
		t.Fatal(err)
	}
	if _, second, _, _ := doc.Add(sample(nil), now); second.ID != first.ID+1 {
		t.Errorf("ID %d after %d was removed", second.ID, first.ID)
	}
	if _, err := doc.Remove(first.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second removal: %v", err)
	}

	doc.NextID = MaxID + 1
	if _, _, _, err := doc.Add(sample(nil), now); err == nil {
		t.Error("an ID out of the range was given")
	}
}

func TestDocumentLimit(t *testing.T) {
	now := time.Now()
	doc := NewDocument()
	var err error
	for i := range MaxExclusions {
		if doc, _, _, err = doc.Add(sample(func(e *Exclusion) { e.Targets[0].RuleID = i + 1 }), now); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err = doc.Add(sample(func(e *Exclusion) { e.Path = "/other" }), now); !errors.Is(err, ErrTooMany) {
		t.Errorf("exclusion %d: %v", MaxExclusions+1, err)
	}
	if _, _, duplicate, err := doc.Add(sample(func(e *Exclusion) { e.Targets[0].RuleID = 1 }), now); err != nil || !duplicate {
		t.Errorf("a known one in a full list: %v %v", duplicate, err)
	}
}

func TestDocumentChangesLeaveTheOriginal(t *testing.T) {
	now := time.Now()
	doc, first, _, _ := NewDocument().Add(sample(nil), now)
	changed := first
	changed.PathMatch = PathSubtree
	next, err := doc.Replace(changed)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := doc.Find(first.ID); got.PathMatch != PathExact {
		t.Error("Replace changed the original")
	}
	if got, _ := next.Find(first.ID); got.PathMatch != PathSubtree {
		t.Error("Replace changed nothing")
	}
	changed.Path = "bad"
	if _, err := doc.Replace(changed); err == nil {
		t.Error("Replace accepted an invalid exclusion")
	}
	changed.ID = MaxID
	if _, err := doc.Replace(changed); !errors.Is(err, ErrNotFound) {
		t.Errorf("Replace of an unknown ID: %v", err)
	}
}

func TestParseDocumentRefuses(t *testing.T) {
	doc, _, _, _ := NewDocument().Add(sample(nil), time.Now())
	good, err := doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDocument(good); err != nil {
		t.Fatal(err)
	}
	change := func(edit func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		edit(m)
		raw, _ := json.Marshal(m)
		return raw
	}
	entry := func(m map[string]any) map[string]any { return m["exclusions"].([]any)[0].(map[string]any) }
	for name, raw := range map[string][]byte{
		"no JSON":             []byte("x"),
		"cut":                 good[:len(good)-1],
		"no schema_version":   change(func(m map[string]any) { delete(m, "schema_version") }),
		"negative version":    change(func(m map[string]any) { m["schema_version"] = -1 }),
		"next_id behind":      change(func(m map[string]any) { m["next_id"] = MinID }),
		"next_id too large":   change(func(m map[string]any) { m["next_id"] = MaxID + 2 }),
		"ID of a rule file":   change(func(m map[string]any) { entry(m)["id"] = 190000001 }),
		"ID used twice":       change(func(m map[string]any) { m["exclusions"] = []any{entry(m), entry(m)} }),
		"path with a macro":   change(func(m map[string]any) { entry(m)["path"] = "/%{tx.x}" }),
		"anomaly score rule":  change(func(m map[string]any) { entry(m)["targets"].([]any)[0].(map[string]any)["rule_id"] = 949110 }),
		"unreadable expiry":   change(func(m map[string]any) { entry(m)["expires_at"] = "tomorrow" }),
		"origin that is none": change(func(m map[string]any) { entry(m)["origin"] = "else" }),
	} {
		if _, err := ParseDocument(raw); err == nil || errors.Is(err, ErrUnknownSchema) {
			t.Errorf("%s: %v", name, err)
		}
	}
	later := change(func(m map[string]any) { m["schema_version"], m["exclusions"] = 2, "another form" })
	if _, err := ParseDocument(later); !errors.Is(err, ErrUnknownSchema) {
		t.Errorf("a later version: %v", err)
	}
}

func TestDirectivesKeepOldExclusionsLast(t *testing.T) {
	now := time.Now()
	doc := NewDocument()
	for _, match := range []string{PathPrefix, PathExact, PathSubtree} {
		doc, _, _, _ = doc.Add(sample(func(e *Exclusion) { e.PathMatch, e.LoadedLast = match, match == PathPrefix }), now)
	}
	if len(doc.Exclusions) != 3 {
		t.Fatalf("got %+v", doc)
	}
	first, last := doc.Directives()
	if strings.Count(first, "chain") != 2 || strings.Contains(first, "@beginsWith") {
		t.Errorf("first: %s", first)
	}
	if strings.Count(last, "chain") != 1 || !strings.Contains(last, "@beginsWith") {
		t.Errorf("last: %s", last)
	}
	if blocked(t, first, last, "shop.example.com", "/search") {
		t.Error("the exclusions have no effect")
	}

	narrower := doc.Exclusions[0]
	narrower.PathMatch, narrower.Path = PathExact, "/narrower"
	doc, err := doc.Replace(narrower)
	if err != nil {
		t.Fatal(err)
	}
	if first, last := doc.Directives(); strings.Contains(first, "/narrower") || !strings.Contains(last, "/narrower") {
		t.Errorf("the narrower scope changed the place: first %s last %s", first, last)
	}
}

func TestNormalizeHostRefuses(t *testing.T) {
	for _, host := range []string{"", "a b", "a/b", "http://a", `a"b`, `a\b`, "%e3%81%82.example", "[fe80::1%25eth0]", "[fe80::1%25{tx.x}]"} {
		if got := NormalizeHost(host); got != "" {
			t.Errorf("%q: %q", host, got)
		}
	}
}

func TestNarrowerPathMatch(t *testing.T) {
	order := []string{PathPrefix, PathSubtree, PathExact}
	for i, current := range order {
		for j, next := range order {
			if got := NarrowerPathMatch(current, next); got != (j > i) {
				t.Errorf("%s to %s: %v", current, next, got)
			}
		}
	}
	if NarrowerPathMatch(PathPrefix, "regex") {
		t.Error("an unknown form is narrower")
	}
}

func TestFromRuleFile(t *testing.T) {
	const own = `SecRuleEngine On

# a rule of the operator
SecRule REQUEST_HEADERS:Host "@streq shop.example.com" "id:200001,phase:1,pass,nolog,chain,msg:'mine'"
SecRule REQUEST_URI "@beginsWith /a" "ctl:ruleRemoveTargetById=942100;ARGS:q"
`
	const path = `SecRule REQUEST_URI "@beginsWith /search" "ctl:ruleRemoveTargetById=942100;ARGS:q"`
	v181Host := strings.Replace(strings.Replace(fileHostLine, "t:lowercase,", "", 1), "tukuyomi fp_tuner scoped exclusion", "text of a model", 1)
	block := func(id, host, path string) string {
		return "\n# fp-tuner proposal=" + id + " applied_at=2026-12-30T01:02:03Z\n" + host + "\n" + path + "\n"
	}

	got := FromRuleFile([]byte(own + block("fp-1", fileHostLine, path) + block("fp-2", v181Host, strings.Replace(path, "/search", "/old", 1)) + "\n# end\n"))
	if len(got.Exclusions) != 2 || len(got.Warnings) != 0 {
		t.Fatalf("got %+v", got)
	}
	if want := own + "\n# end\n"; string(got.Rest) != want {
		t.Errorf("rest\n%q\nwant\n%q", got.Rest, want)
	}
	want := sample(func(e *Exclusion) {
		e.PathMatch, e.LoadedLast, e.ProposalID = PathPrefix, true, "fp-1"
		e.CreatedAt = time.Date(2026, 12, 30, 1, 2, 3, 0, time.UTC)
	})
	if !reflect.DeepEqual(got.Exclusions[0], want) {
		t.Errorf("got %+v\nwant %+v", got.Exclusions[0], want)
	}
	if got.Exclusions[1].Path != "/old" || got.Exclusions[1].ProposalID != "fp-2" {
		t.Errorf("v1.8.1: %+v", got.Exclusions[1])
	}

	// Windows line ends, no comment, and a text that was added from the list.
	for name, file := range map[string]string{
		"CRLF":       strings.ReplaceAll(own+block("fp-1", fileHostLine, path), "\n", "\r\n"),
		"no comment": own + fileHostLine + "\n" + path,
		"exact":      own + sample(nil).RuleText() + "\n",
	} {
		if got := FromRuleFile([]byte(file)); len(got.Exclusions) != 1 || !got.Exclusions[0].LoadedLast || strings.Contains(string(got.Rest), "fp_tuner") {
			t.Errorf("%s: %+v rest %q", name, got.Exclusions, got.Rest)
		}
	}
}

func TestFromRuleFileLeavesTheRest(t *testing.T) {
	path := `SecRule REQUEST_URI "@beginsWith /search" "ctl:ruleRemoveTargetById=942100;ARGS:q"`
	comment := "# fp-tuner proposal=fp-1 applied_at=2026-12-30T01:02:03Z\n"
	for name, tc := range map[string]struct {
		file     string
		warnings int
	}{
		"nothing":             {"SecRuleEngine On\n", 0},
		"empty":               {"", 0},
		"commented out":       {comment + "#" + fileHostLine + "\n#" + path + "\n", 0},
		"comment at the end":  {comment, 0},
		"comment then blank":  {comment + "\nSecRuleEngine On\n", 0},
		"edited path line":    {comment + fileHostLine + "\n" + strings.Replace(path, "@beginsWith", "@contains", 1) + "\n", 1},
		"edited host line":    {comment + strings.Replace(fileHostLine, "phase:1", "phase:2", 1) + "\n" + path + "\n", 1},
		"edited, no comment":  {strings.Replace(fileHostLine, "phase:1", "phase:2", 1) + "\n" + path + "\n", 1},
		"another directive":   {comment + "SecRuleRemoveById 942100\n", 1},
		"host line at end":    {comment + fileHostLine, 1},
		"score rule":          {comment + fileHostLine + "\n" + strings.Replace(path, "942100", "949110", 1) + "\n", 1},
		"within another rule": {"SecRule ARGS \"@rx a\" \\\n" + fileHostLine + "\n" + path + "\n", 0},
	} {
		got := FromRuleFile([]byte(tc.file))
		if len(got.Exclusions) != 0 || string(got.Rest) != tc.file || len(got.Warnings) != tc.warnings {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func centerSample(id int, change func(*Exclusion)) Exclusion {
	return sample(func(e *Exclusion) {
		e.Origin, e.CenterID = OriginCenter, id
		if change != nil {
			change(e)
		}
	})
}

func TestReplaceCenter(t *testing.T) {
	now := time.Now()
	doc, local, _, _ := NewDocument().Add(sample(nil), now)
	set := []Exclusion{centerSample(1, nil), centerSample(2, func(e *Exclusion) { e.Path = "/b" })}
	raw, revision, err := MarshalCenterSet(set)
	if err != nil {
		t.Fatal(err)
	}
	if read, err := ParseCenterSet(raw); err != nil || !reflect.DeepEqual(read, set) {
		t.Fatalf("read back: %+v %v", read, err)
	}
	if doc, err = doc.ReplaceCenter(revision, set); err != nil {
		t.Fatal(err)
	}
	if len(doc.Exclusions) != 3 || doc.Exclusions[0].ID != local.ID || doc.CenterRevision != revision || !doc.HasCenter() {
		t.Fatalf("first set: %+v", doc)
	}
	firstID, secondID := doc.Exclusions[1].ID, doc.Exclusions[2].ID

	// The first is narrowed or gets an expiry, the second means something else now.
	next := []Exclusion{
		centerSample(1, func(e *Exclusion) {
			e.PathMatch, e.ExpiresAt = PathSubtree, now.Add(time.Hour).UTC().Truncate(time.Second)
		}),
		centerSample(2, func(e *Exclusion) { e.Path = "/c" }),
	}
	if doc, err = doc.ReplaceCenter(revision, next); err != nil {
		t.Fatal(err)
	}
	if doc.Exclusions[1].ID != firstID || doc.Exclusions[1].PathMatch != PathSubtree || doc.Exclusions[2].ID == secondID {
		t.Fatalf("second set: %+v", doc.Exclusions)
	}
	if doc, err = doc.ReplaceCenter(revision, nil); err != nil || len(doc.Exclusions) != 1 || doc.HasCenter() {
		t.Fatalf("empty set: %+v %v", doc, err)
	}

	full := NewDocument()
	for i := range MaxExclusions - 1 {
		full, _, _, _ = full.Add(sample(func(e *Exclusion) { e.Targets[0].RuleID = i + 1 }), now)
	}
	if after, err := full.ReplaceCenter(revision, set); !errors.Is(err, ErrTooMany) || !reflect.DeepEqual(after, full) {
		t.Errorf("too many together: %v", err)
	}
	if _, err := full.ReplaceCenter(revision, set[:1]); err != nil {
		t.Errorf("the last place: %v", err)
	}
	if _, err := full.ReplaceCenter(revision, []Exclusion{sample(nil)}); err == nil {
		t.Error("an exclusion of a Gateway was taken for one of Center")
	}
	if _, err := full.ReplaceCenter("x", nil); err == nil {
		t.Error("a revision that is no hash was accepted")
	}
}

func TestCenterSetRefuses(t *testing.T) {
	for name, set := range map[string][]Exclusion{
		"local":          {sample(nil)},
		"prefix":         {centerSample(1, func(e *Exclusion) { e.PathMatch = PathPrefix })},
		"rule ID":        {centerSample(1, func(e *Exclusion) { e.ID = MinID })},
		"ID twice":       {centerSample(1, nil), centerSample(1, func(e *Exclusion) { e.Path = "/b" })},
		"path":           {centerSample(1, func(e *Exclusion) { e.Path = "/%{tx.x}" })},
		"too many":       make([]Exclusion, MaxExclusions+1),
		"too many bytes": largeCenterSet(),
	} {
		if _, _, err := MarshalCenterSet(set); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, raw := range map[string]string{
		"no JSON":           "x",
		"no schema_version": `{"exclusions":[]}`,
		"one bad of two":    `{"schema_version":1,"exclusions":[{"origin":"center","center_id":1,"host":"a","path":"/","path_match":"exact","targets":[{"rule_id":1,"matched_variable":"ARGS:q"}]},{"origin":"center","center_id":2}]}`,
		"too large":         strings.Repeat(" ", MaxCenterSetBytes+1),
	} {
		if _, err := ParseCenterSet([]byte(raw)); err == nil || errors.Is(err, ErrUnknownSchema) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseCenterSet([]byte(`{"schema_version":2}`)); !errors.Is(err, ErrUnknownSchema) {
		t.Errorf("a later version: %v", err)
	}
}

func largeCenterSet() []Exclusion {
	set := make([]Exclusion, MaxExclusions)
	for i := range set {
		set[i] = centerSample(i+1, func(e *Exclusion) {
			e.Path = "/" + strings.Repeat("<", maxPathBytes-10) // six bytes each in JSON
			e.Targets = manyTargets(MaxTargets)
			for j := range e.Targets {
				e.Targets[j].Variable = "ARGS:" + strings.Repeat("b", maxNameBytes-5)
			}
			e.Targets[0].RuleID = i + 1
			e.Reason = strings.Repeat("c", MaxReasonBytes)
		})
	}
	return set
}
