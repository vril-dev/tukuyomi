package cacheconf

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFromBytesLegacy(t *testing.T) {
	rs, err := LoadFromBytes([]byte("ALLOW prefix=/assets/ methods=GET,HEAD ttl=600 vary=Accept-Encoding\n"))
	if err != nil {
		t.Fatalf("LoadFromBytes(legacy) error = %v", err)
	}
	if rs == nil || len(rs.Rules) != 1 {
		t.Fatalf("rules=%v", rs)
	}
	if rs.Rules[0].Kind != "ALLOW" || rs.Rules[0].Prefix != "/assets/" {
		t.Fatalf("rule=%+v", rs.Rules[0])
	}
}

func TestLoadFromBytesJSON(t *testing.T) {
	rs, err := LoadFromBytes([]byte(`{
  "rules": [
    {
      "kind": "DENY",
      "match": { "type": "exact", "value": "/tukuyomi-api/" },
      "methods": ["GET", "HEAD"],
      "ttl": 600
    }
  ]
}`))
	if err != nil {
		t.Fatalf("LoadFromBytes(JSON) error = %v", err)
	}
	if rs == nil || len(rs.Rules) != 1 {
		t.Fatalf("rules=%v", rs)
	}
	if rs.Rules[0].Kind != "DENY" || rs.Rules[0].Exact != "/tukuyomi-api/" {
		t.Fatalf("rule=%+v", rs.Rules[0])
	}
}

func TestLoadFromBytesJSONCanonicalHostScopes(t *testing.T) {
	rs, err := LoadFromBytes([]byte(`{
  "default": {
    "rules": [
      {
        "kind": "ALLOW",
        "match": { "type": "prefix", "value": "/assets/" },
        "methods": ["GET", "HEAD"],
        "ttl": 600
      }
    ]
  },
  "hosts": {
    "admin.example.com": {
      "rules": [
        {
          "kind": "DENY",
          "match": { "type": "prefix", "value": "/" },
          "methods": ["GET", "HEAD"],
          "ttl": 60
        }
      ]
    }
  }
}`))
	if err != nil {
		t.Fatalf("LoadFromBytes(canonical) error = %v", err)
	}
	if rs == nil || len(rs.Rules) != 1 {
		t.Fatalf("default rules=%v", rs)
	}
	if len(rs.Hosts) != 1 {
		t.Fatalf("hosts=%v", rs.Hosts)
	}
	if _, ok := rs.Hosts["admin.example.com"]; !ok {
		t.Fatalf("hosts=%v", rs.Hosts)
	}
	if rule, allow := rs.Match("admin.example.com", false, "GET", "/assets/app.js"); allow || rule == nil || rule.Kind != "DENY" {
		t.Fatalf("admin host match = (%+v,%v) want DENY,false", rule, allow)
	}
	if rule, allow := rs.Match("www.example.com", false, "GET", "/assets/app.js"); !allow || rule == nil || rule.Kind != "ALLOW" {
		t.Fatalf("default host match = (%+v,%v) want ALLOW,true", rule, allow)
	}
}

func TestLoadJSONFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "cache.json")
	if err := os.WriteFile(path, []byte(`{
  "rules": [
    {
      "kind": "ALLOW",
      "match": { "type": "prefix", "value": "/assets/" },
      "methods": ["GET", "HEAD"],
      "ttl": 900
    }
  ]
}`), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	rs, err := Load(path)
	if err != nil {
		t.Fatalf("Load(JSON file) error = %v", err)
	}
	if rs == nil || len(rs.Rules) != 1 {
		t.Fatalf("rules=%v", rs)
	}
	if rs.Rules[0].Kind != "ALLOW" || rs.Rules[0].Prefix != "/assets/" || rs.Rules[0].TTL != 900 {
		t.Fatalf("rule=%+v", rs.Rules[0])
	}
}

// A response is stored only when every reading of the path selects the same
// ALLOW rule, because a server can answer with what another reading names.
func TestMatchURLNeedsTheSameRuleForEveryReading(t *testing.T) {
	rs, err := LoadFromBytes([]byte(`DENY exact=/private methods=GET
ALLOW prefix=/static/img/ methods=GET ttl=60
ALLOW prefix=/static/ methods=GET ttl=600
ALLOW regex=\.css$ methods=GET ttl=600
ALLOW exact=/page methods=GET ttl=60
ALLOW regex=^/private methods=GET ttl=60
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		ttl    int // zero when the response must not be stored
	}{
		{"/static/a.js", 600},
		{"/static//a.js", 600},
		{"/static/a%2Fb.js", 600},
		{"/static/img/a.png", 60},
		{"/static//img/a.png", 0},
		{"/theme/a.css", 600},
		{"/account;x.css", 0},
		{"/account%3bx.css", 0},
		{"/account%253bx.css", 0},
		{"/private", 0},
		{"/private/", 0},
		{"//private", 0},
		{"/private;x", 0},
		{"/private/x", 60},
		{"/page", 60},
		{"/page/", 0},
		{"/other", 0},
	} {
		u, err := url.ParseRequestURI(tc.target)
		if err != nil {
			t.Fatal(err)
		}
		ttl := 0
		if rule := rs.MatchURL("example.com", false, "GET", u); rule != nil {
			ttl = rule.TTL
		}
		if ttl != tc.ttl {
			t.Errorf("%s: ttl=%d want %d", tc.target, ttl, tc.ttl)
		}
	}
}
