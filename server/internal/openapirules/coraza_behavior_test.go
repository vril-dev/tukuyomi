package openapirules

import (
	"bufio"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/corazawaf/coraza/v3"
)

// These tests pin the Coraza behaviour that the generated rules rely on.
// If a Coraza upgrade changes any of it, the generator must change too.

const jsonBodyDirectives = `
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:1,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
`

type probeRequest struct {
	method, uri, contentType, body string
}

func probe(t *testing.T, rules string, root fstest.MapFS, r probeRequest) map[int]string {
	t.Helper()
	cfg := coraza.NewWAFConfig().WithDirectives(jsonBodyDirectives + rules)
	if root != nil {
		cfg = cfg.WithRootFS(root)
	}
	w, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	tx := w.NewTransaction()
	defer tx.Close()
	method := r.method
	if method == "" {
		method = "GET"
	}
	tx.ProcessURI(r.uri, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.test")
	if r.contentType != "" {
		tx.AddRequestHeader("Content-Type", r.contentType)
	}
	if it := tx.ProcessRequestHeaders(); it == nil && r.body != "" {
		if _, _, err := tx.WriteRequestBody([]byte(r.body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	matched := map[int]string{}
	for _, m := range tx.MatchedRules() {
		value := ""
		if d := m.MatchedDatas(); len(d) > 0 {
			value = d[0].Value()
		}
		matched[m.Rule().ID()] = value
	}
	return matched
}

func TestCorazaRestpathIsUnanchoredAndFillsArgsPath(t *testing.T) {
	rules := `
SecRule REQUEST_FILENAME "@restpath /users/{id}" "id:10,phase:2,pass,log"
SecRule REQUEST_FILENAME "@restpath \A/users/{id}\z" "id:11,phase:2,pass,log"
SecRule ARGS_PATH:id "@rx ." "id:12,phase:2,pass,log"
`
	got := probe(t, rules, nil, probeRequest{uri: "/users/5"})
	if _, ok := got[11]; !ok || got[12] != "5" {
		t.Fatalf("anchored restpath did not match or fill ARGS_PATH: %v", got)
	}
	got = probe(t, rules, nil, probeRequest{uri: "/x/users/5/y"})
	if _, ok := got[10]; !ok {
		t.Fatal("unanchored @restpath no longer matches inside the path; the anchors may be unnecessary")
	}
	if _, ok := got[11]; ok {
		t.Fatal("anchored @restpath matched a longer path")
	}
}

func TestCorazaRestpathRejectsDashedGroupNames(t *testing.T) {
	_, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`SecRule REQUEST_FILENAME "@restpath \A/{device-id}\z" "id:1,phase:2,pass"`))
	if err == nil {
		t.Fatal("a dashed placeholder now compiles; parameter keys may no longer need renaming")
	}
}

func TestCorazaRxIsMultiline(t *testing.T) {
	rules := `
SecRule ARGS_GET:v "!@rx ^[0-9]+$" "id:20,phase:2,pass,log"
SecRule ARGS_GET:v "!@rx \A[0-9]+\z" "id:21,phase:2,pass,log"
`
	got := probe(t, rules, nil, probeRequest{uri: "/?v=1%0Aselect"})
	if _, ok := got[20]; ok {
		t.Fatal("^...$ no longer matches per line; \\A...\\z may be unnecessary")
	}
	if _, ok := got[21]; !ok {
		t.Fatal(`\A...\z let a line break through`)
	}
}

func TestCorazaLengthCountsBytes(t *testing.T) {
	rules := `SecRule ARGS_GET:v "@rx ." "id:30,phase:2,t:none,t:length,pass,log"`
	got := probe(t, rules, nil, probeRequest{uri: "/?v=%E3%81%82"})
	if got[30] != "3" {
		t.Fatalf("t:length of one 3-byte character = %q, want 3", got[30])
	}
}

func TestCorazaRequestBodyLengthStaysZeroForJSON(t *testing.T) {
	rules := `
SecRule REQUEST_BODY_LENGTH "@rx ." "id:40,phase:2,pass,log"
SecRule TX:json_request_body "@rx ." "id:41,phase:2,t:none,t:length,pass,log"
`
	got := probe(t, rules, nil, probeRequest{method: "POST", uri: "/", contentType: "application/json", body: `{"a":"bcd"}`})
	if got[40] != "0" {
		t.Fatalf("REQUEST_BODY_LENGTH = %q; if the JSON processor now sets it, the size check can use it", got[40])
	}
	if got[41] != "11" {
		t.Fatalf("length of TX:json_request_body = %q, want 11", got[41])
	}
}

func TestCorazaValidateSchemaReadsRelativePathsAndIgnoresFormat(t *testing.T) {
	schema := `{"type":"object","properties":{"id":{"type":"string","format":"uuid"},"n":{"type":"string","maxLength":2}}}`
	root := fstest.MapFS{"s/a.json": {Data: []byte(schema)}}
	rules := `SecRule TX:json_request_body "@validateSchema s/a.json" "id:50,phase:2,pass,log"`
	for body, violates := range map[string]bool{
		`{"n":"ab"}`:    false,
		`{"n":"abc"}`:   true,
		`{"n":"あい"}`:    false,
		`{"id":"nope"}`: false,
	} {
		_, got := probe(t, rules, root, probeRequest{method: "POST", uri: "/", contentType: "application/json", body: body})[50]
		if got != violates {
			t.Fatalf("body %s: violation = %v, want %v", body, got, violates)
		}
	}
	for _, p := range []string{"/s/a.json", "./s/a.json"} {
		cfg := coraza.NewWAFConfig().WithRootFS(root).WithDirectives(fmt.Sprintf(`SecRule TX:json_request_body "@validateSchema %s" "id:51,phase:2,pass"`, p))
		if _, err := coraza.NewWAF(cfg); err == nil {
			t.Fatalf("schema path %q now loads; relative paths may not be required", p)
		}
	}
}

func TestCorazaArgsCoversQueryPathAndForm(t *testing.T) {
	rules := `
SecRule REQUEST_FILENAME "@restpath \A/a/{id}\z" "id:60,phase:2,pass,nolog"
SecAction "id:61,phase:2,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:id"
SecRule ARGS "@rx x" "id:62,phase:2,pass,log,tag:'OWASP_CRS'"
SecRule ARGS:id "@rx ." "id:63,phase:2,pass,log"
`
	got := probe(t, rules, nil, probeRequest{method: "POST", uri: "/a/x?id=x", contentType: "application/x-www-form-urlencoded", body: "id=x"})
	if _, ok := got[62]; ok {
		t.Fatal("the CRS exclusion did not remove ARGS:id")
	}
	if _, ok := got[63]; !ok {
		t.Fatal("ARGS:id no longer matches")
	}
}

func TestCorazaTargetRemovalIgnoresCase(t *testing.T) {
	rules := `
SecAction "id:70,phase:2,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:id"
SecRule ARGS "@rx x" "id:71,phase:2,pass,log,tag:'OWASP_CRS'"
`
	got := probe(t, rules, nil, probeRequest{method: "POST", uri: "/z", contentType: "application/x-www-form-urlencoded", body: "ID=x"})
	if _, ok := got[71]; ok {
		t.Fatal("ARGS:id no longer removes ARGS:ID; the exclusion guard may not need to ignore case")
	}
}

func TestCorazaNormalisePathCollapsesSegments(t *testing.T) {
	rules := `SecRule REQUEST_FILENAME "@restpath \A/a/{id}\z" "id:73,phase:2,t:none,t:normalisePath,pass,log"`
	for _, u := range []string{"//a/7", "/a/./7", "/b/../a/7", "/a//7"} {
		if _, ok := probe(t, rules, nil, probeRequest{uri: u})[73]; !ok {
			t.Fatalf("%s does not match /a/{id} after t:normalisePath", u)
		}
	}
}

// TestCorazaStopsReadingAtALongLine pins why checkLineLengths exists, and its
// limit: the rule after the longest line that fits loads, and one more byte
// drops it without an error.
func TestCorazaStopsReadingAtALongLine(t *testing.T) {
	rules := func(lineLength int) string {
		const head, tail = `SecRule ARGS_GET:v "@rx \A`, `\z" "id:40,phase:2,pass,nolog"` + "\n"
		return head + strings.Repeat("a", lineLength-len(head)-len(tail)) + tail + `SecAction "id:41,phase:2,pass,log"` + "\n"
	}
	longest := rules(bufio.MaxScanTokenSize)
	if _, ok := probe(t, longest, nil, probeRequest{uri: "/"})[41]; !ok {
		t.Fatal("the rule after the longest line that fits did not load")
	}
	if err := checkLineLengths(longest); err != nil {
		t.Fatal(err)
	}
	tooLong := rules(bufio.MaxScanTokenSize + 1)
	if _, ok := probe(t, tooLong, nil, probeRequest{uri: "/"})[41]; ok {
		t.Fatal("Coraza now reads longer lines; checkLineLengths may be unnecessary")
	}
	if err := checkLineLengths(tooLong); err == nil {
		t.Fatal("checkLineLengths accepted a line that Coraza cannot read")
	}
}

func TestCorazaRunsSetvarBeforeTheChainMatches(t *testing.T) {
	rules := `
SecRule REQUEST_METHOD "@streq GET" "id:50,phase:2,pass,nolog,setvar:'tx.head=1',chain"
    SecRule REQUEST_METHOD "@streq POST" "t:none,setvar:'tx.tail=1'"
SecRule &TX:head "@eq 1" "id:51,phase:2,pass,log"
SecRule &TX:tail "@eq 1" "id:52,phase:2,pass,log"
`
	got := probe(t, rules, nil, probeRequest{uri: "/"})
	if _, ok := got[51]; !ok {
		t.Fatal("setvar on the first rule of a chain now waits for the whole chain; it may move back there")
	}
	if _, ok := got[52]; ok {
		t.Fatal("setvar on the last rule ran although the chain did not match")
	}
}
