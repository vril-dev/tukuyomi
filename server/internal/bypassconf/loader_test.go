package bypassconf

import (
	"net/url"
	"strings"
	"testing"

	"tukuyomi/internal/requestpath"
)

// onePath is a request path whose two readings are the same.
func onePath(p string) requestpath.Paths {
	return requestpath.Paths{Literal: p, Canonical: p, Settled: p}
}

// readPaths returns the readings of an escaped request target.
func readPaths(t *testing.T, target string) requestpath.Paths {
	t.Helper()
	u, err := url.ParseRequestURI(target)
	if err != nil {
		t.Fatalf("ParseRequestURI(%q): %v", target, err)
	}
	return requestpath.FromURL(u)
}

func TestMatchNeedsBothReadingsOfThePath(t *testing.T) {
	prev := GetFile()
	t.Cleanup(func() { SetFile(prev) })
	SetFile(File{Default: Scope{Entries: []Entry{
		{Path: "/static/"},
		{Path: "/wp-admin/admin-ajax.php"},
		{Path: "/rule/", ExtraRule: "rule.conf"},
		{Path: "/upload/", RequestBody: RequestBodySkip},
	}}})

	tests := []struct {
		target string
		action Action
	}{
		// Spellings inside an exempted prefix stay exempted.
		{"/static/a.css", ACTION_BYPASS},
		{"/static//a", ACTION_BYPASS},
		{"/static/a%2Fb", ACTION_BYPASS},
		{"/static/a%2fb/c.js", ACTION_BYPASS},
		{"/static/a;v=1/b.css", ACTION_BYPASS},
		{"/wp-admin/admin-ajax.php", ACTION_BYPASS},
		{"/wp-admin/admin-ajax.php/", ACTION_BYPASS},
		{"//wp-admin///admin-ajax.php", ACTION_BYPASS},
		// A path that one reading takes out of the prefix is not exempted.
		{"/static/../admin", ACTION_NONE},
		{"/static/%2e%2e/admin", ACTION_NONE},
		{"/static/..%2fadmin", ACTION_NONE},
		{"/static/..%5cadmin", ACTION_NONE},
		{"/static/..;/admin", ACTION_NONE},
		{"//static//..//admin", ACTION_NONE},
		{"/a/../static/a.css", ACTION_NONE},
		{"/%73tatic/../admin", ACTION_NONE},
		// An escape written twice is not decoded for the match of the first two
		// readings, but the settled reading decodes it: an application that
		// decodes the path again reads another resource.
		{"/static/%252e%252e/a.css", ACTION_NONE},
		{"/api/%252e%252e/wp-admin/admin-ajax.php", ACTION_NONE},
		{"/a/../wp-admin/admin-ajax.php", ACTION_NONE},
		{"/wp-admin/admin-ajax.php/x", ACTION_NONE},
		{"/wp-admin/%2e%2e/wp-login.php", ACTION_NONE},
		// An entry that names another rule file holds the same way.
		{"/rule/x", ACTION_RULE},
		{"/rule//x", ACTION_RULE},
		{"/rule/..%2fother", ACTION_NONE},
		{"/x/../rule/y", ACTION_NONE},
	}
	for _, tc := range tests {
		got := Match("example.com", readPaths(t, tc.target), false)
		if got.Action != tc.action {
			t.Errorf("Match(%q) = %+v, want action %d", tc.target, got, tc.action)
		}
	}

	// Request body options are an exemption too.
	if got := Match("example.com", readPaths(t, "/upload/a%2Fb"), false); got.RequestBody == nil || !got.RequestBody.Skip {
		t.Errorf("an encoded slash inside the prefix must keep the body option: %+v", got)
	}
	for _, target := range []string{"/upload/../x", "/upload/..%2fx", "/x/%2e%2e/upload/a"} {
		if got := Match("example.com", readPaths(t, target), false); got.RequestBody != nil {
			t.Errorf("Match(%q) = %+v, want no body option", target, got)
		}
	}
}

func TestParseValid(t *testing.T) {
	raw := `
# comment
/about/
/about/admin.php conf/rules/admin.conf
`

	got, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	entries := GetEntries(got)
	if len(entries) != 2 {
		t.Fatalf("len(Parse()) = %d, want 2", len(entries))
	}
	if entries[0].Path != "/about/" || entries[0].ExtraRule != "" {
		t.Fatalf("entry[0] = %+v", entries[0])
	}
	if entries[1].Path != "/about/admin.php" || entries[1].ExtraRule != "conf/rules/admin.conf" {
		t.Fatalf("entry[1] = %+v", entries[1])
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []string{
		"about/",
		"/admin rules/admin",
		"/admin conf/rules/admin.conf extra",
	}

	for _, tc := range cases {
		t.Run(tc, func(t *testing.T) {
			if _, err := Parse(tc); err == nil {
				t.Fatalf("Parse(%q) expected error, got nil", tc)
			}
		})
	}
}

func TestParseJSON(t *testing.T) {
	raw := `{
  "default": {
    "entries": [
      { "path": "/about/" }
    ]
  },
  "hosts": {
    "example.com": {
      "entries": [
        { "path": "/admin", "extra_rule": "conf/rules/admin.conf" }
      ]
    }
  }
}`
	got, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse(JSON) error = %v", err)
	}
	if len(got.Default.Entries) != 1 {
		t.Fatalf("len(default.entries) = %d, want 1", len(got.Default.Entries))
	}
	if got.Default.Entries[0].Path != "/about/" || got.Default.Entries[0].ExtraRule != "" {
		t.Fatalf("default.entry[0] = %+v", got.Default.Entries[0])
	}
	scope, ok := got.Hosts["example.com"]
	if !ok {
		t.Fatalf("expected example.com host scope, got %v", got.Hosts)
	}
	if len(scope.Entries) != 1 || scope.Entries[0].Path != "/admin" || scope.Entries[0].ExtraRule != "conf/rules/admin.conf" {
		t.Fatalf("host entries = %+v", scope.Entries)
	}
}

func TestParseRejectsDuplicateNormalizedHosts(t *testing.T) {
	_, err := Parse(`{"default":{"entries":[]},"hosts":{"example.com":{"entries":[]},"example.com.":{"entries":[]}}}`)
	if err == nil || !strings.Contains(err.Error(), `duplicate normalized host scope "example.com"`) {
		t.Fatalf("Parse() error = %v, want duplicate host scope", err)
	}
}

func TestMatchPrefersRuleOverBypass(t *testing.T) {
	mu.Lock()
	fileState = File{
		Default: Scope{
			Entries: []Entry{
				{Path: "/admin"},
				{Path: "/admin", ExtraRule: "conf/rules/admin.conf"},
			},
		},
	}
	mu.Unlock()

	got := Match("example.com", onePath("/admin"), false)
	if got.Action != ACTION_RULE || got.ExtraRule != "conf/rules/admin.conf" {
		t.Fatalf("Match() = %+v, want ACTION_RULE with extra rule", got)
	}
}

func TestMatchPrefersHostPortOverHostAndDefault(t *testing.T) {
	mu.Lock()
	fileState = File{
		Default: Scope{
			Entries: []Entry{{Path: "/shared/"}},
		},
		Hosts: map[string]Scope{
			"example.com": {
				Entries: []Entry{{Path: "/host/"}},
			},
			"example.com:8080": {
				Entries: []Entry{{Path: "/port/"}},
			},
		},
	}
	mu.Unlock()

	if got := Match("example.com:8080", onePath("/port/test"), false); got.Action != ACTION_BYPASS {
		t.Fatalf("port host match = %+v want bypass", got)
	}
	if got := Match("example.com", onePath("/host/test"), false); got.Action != ACTION_BYPASS {
		t.Fatalf("host match = %+v want bypass", got)
	}
	if got := Match("other.example.com", onePath("/shared/test"), false); got.Action != ACTION_BYPASS {
		t.Fatalf("default match = %+v want bypass", got)
	}
}

func TestMatchUsesHostScopeForHostSpellingsThatRouteToTheHost(t *testing.T) {
	mu.Lock()
	fileState = File{
		Default: Scope{
			Entries: []Entry{{Path: "/shared/"}},
		},
		Hosts: map[string]Scope{
			"admin.example.com": {},
		},
	}
	mu.Unlock()

	for _, host := range []string{
		"admin.example.com",
		"ADMIN.example.com",
		"admin.example.com.",
		"admin.example.com:abc",
		"admin.example.com:99999",
		"user@admin.example.com",
		"admin.example.com/x",
	} {
		if got := Match(host, onePath("/shared/test"), true); got.Action != ACTION_NONE {
			t.Fatalf("Match(%q) = %+v want host scope without bypass", host, got)
		}
	}
	if got := Match("other.example.com", onePath("/shared/test"), true); got.Action != ACTION_BYPASS {
		t.Fatalf("other host match = %+v want default bypass", got)
	}
}

func TestMatchTreatsHTTPDefaultPortAsEquivalent(t *testing.T) {
	mu.Lock()
	fileState = File{
		Hosts: map[string]Scope{
			"example.com:80": {
				Entries: []Entry{{Path: "/http-only/"}},
			},
		},
	}
	mu.Unlock()

	if got := Match("example.com", onePath("/http-only/index.html"), false); got.Action != ACTION_BYPASS {
		t.Fatalf("default port match = %+v want bypass", got)
	}
}
