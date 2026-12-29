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
// If a Coraza upgrade changes any of it, the generator must change too. The
// rules must also keep working on Gateways that run tukuyomi 1.7.0 (Coraza
// 3.8.1) and 1.7.1 to 1.7.5 (Coraza 3.8.2); the comments say where those
// versions differ.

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

// TestCorazaRestpathQuotesItsTextAndAnchorsTheStart pins why a path takes two
// @restpath rules. Coraza 3.8.2 quotes the text outside the placeholders and
// anchors only the start, so the template is written as it is. Coraza 3.8.1
// read the argument as an unanchored expression, which the second argument,
// with \A, \z and escapes, is written for; here it never matches.
func TestCorazaRestpathQuotesItsTextAndAnchorsTheStart(t *testing.T) {
	rules := `
SecRule REQUEST_FILENAME "@restpath /v1.0/users/{id}" "id:10,phase:2,pass,log"
SecRule REQUEST_FILENAME "@restpath \A/v1\.0/users/{id}\z" "id:11,phase:2,pass,log"
SecRule ARGS_PATH:id "@rx ." "id:12,phase:2,pass,log"
`
	got := probe(t, rules, nil, probeRequest{uri: "/v1.0/users/5"})
	if _, ok := got[10]; !ok || got[12] != "5" {
		t.Fatalf("@restpath did not match or fill ARGS_PATH: %v", got)
	}
	if _, ok := got[11]; ok {
		t.Fatal("the argument for Coraza 3.8.1 matched; it would add values of its own")
	}
	for _, uri := range []string{"/v1x0/users/5", "/x/v1.0/users/5"} {
		if _, ok := probe(t, rules, nil, probeRequest{uri: uri})[10]; ok {
			t.Fatalf("@restpath matched %s: the fixed text is not quoted or the start is not anchored", uri)
		}
	}
	if _, ok := probe(t, rules, nil, probeRequest{uri: "/v1.0/users/5/x"})[10]; !ok {
		t.Fatal("@restpath now anchors the end; the path rule may not need @rx any more")
	}
}

// TestCorazaRestpathReadsTheRawPathWhenItHoldsAnEscape pins why a path with an
// encoded slash or backslash is refused before the path rules. REQUEST_FILENAME
// is the decoded path, so @rx sees "/a/v1/users/5"; Coraza from 3.8.2 takes the
// segments for @restpath from the raw path when it holds a "%", so the template
// does not match and ARGS_PATH stays empty. Only REQUEST_URI_RAW shows the escape
// on every version: 3.9.0 decodes REQUEST_URI.
func TestCorazaRestpathReadsTheRawPathWhenItHoldsAnEscape(t *testing.T) {
	rules := `
SecRule REQUEST_FILENAME "@rx \A/a/v1/users/[^?/]+\z" "id:20,phase:2,pass,log"
SecRule REQUEST_FILENAME "@restpath /a/v1/users/{id}" "id:21,phase:2,pass,log"
SecRule REQUEST_URI_RAW "@rx (?i)\A[^?]*%(?:2f|5c)" "id:22,phase:2,pass,log"
SecRule REQUEST_URI "@streq /a/v1/users/5" "id:23,phase:2,pass,log"
`
	got := probe(t, rules, nil, probeRequest{uri: "/a%2fv1/users/5"})
	if _, ok := got[20]; !ok {
		t.Fatalf("@rx on the decoded path no longer matches: %v", got)
	}
	if _, ok := got[21]; ok {
		t.Fatal("@restpath now matches a path with an encoded slash; the generated rules may not need to refuse it")
	}
	if _, ok := got[22]; !ok {
		t.Fatalf("the raw path no longer holds the escape: %v", got)
	}
	if _, ok := got[23]; !ok {
		t.Fatalf("REQUEST_URI is no longer decoded: %v", got)
	}
	if _, ok := probe(t, rules, nil, probeRequest{uri: "/a/v1/users/5"})[21]; !ok {
		t.Fatal("@restpath must still match a path without an escape")
	}
	if _, ok := probe(t, rules, nil, probeRequest{uri: "/a/v1/users/5?x=%2f"})[22]; ok {
		t.Fatal("an escape in the query counts as an escape in the path")
	}
}

func TestCorazaRestpathRejectsDashedGroupNames(t *testing.T) {
	_, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`SecRule REQUEST_FILENAME "@restpath \A/{device-id}\z" "id:1,phase:2,pass"`))
	if err == nil {
		t.Fatal("a dashed placeholder now compiles; parameter keys may no longer need renaming")
	}
}

// TestCorazaRxAnchorsTheWholeValue pins what ^ and $ mean in @rx. From 3.9.0
// they match at the start and end of the value only. Coraza 3.8.2 gives them
// that meaning in a negated @rx only, and 3.8.1 in neither, so value checks for
// those Gateways use \A and \z.
func TestCorazaRxAnchorsTheWholeValue(t *testing.T) {
	rules := `
SecRule ARGS_GET:v "@rx ^[0-9]+$" "id:20,phase:2,pass,log"
SecRule ARGS_GET:v "!@rx \A[0-9]+\z" "id:21,phase:2,pass,log"
`
	got := probe(t, rules, nil, probeRequest{uri: "/?v=1%0Aselect"})
	if _, ok := got[20]; ok {
		t.Fatal("^...$ matches per line again; base rules that use ^ and $ change their meaning")
	}
	if _, ok := got[21]; !ok {
		t.Fatal(`\A...\z let a line break through`)
	}
}

// TestCorazaRxExpandsMacros pins why "%" in a pattern is written as \x{25}:
// Coraza from 3.8.2 expands %{...} in an @rx argument, 3.8.1 did not.
func TestCorazaRxExpandsMacros(t *testing.T) {
	rules := `
SecAction "id:25,phase:1,pass,nolog,setvar:'tx.n=zz'"
SecRule ARGS_GET:v "@rx \Aa%{tx.n}b\z" "id:26,phase:2,pass,log"
SecRule ARGS_GET:v "@rx \Aa\x{25}{tx.n}b\z" "id:27,phase:2,pass,log"
`
	if _, ok := probe(t, rules, nil, probeRequest{uri: "/?v=azzb"})[26]; !ok {
		t.Fatal("%{tx.n} in @rx is no longer expanded; \\x{25} may be unnecessary")
	}
	got := probe(t, rules, nil, probeRequest{uri: "/?v=a%25%7Btx.n%7Db"})
	if _, ok := got[27]; !ok {
		t.Fatal(`\x{25}{tx.n} does not match the text "%{tx.n}"`)
	}
}

func TestCorazaLengthCountsBytes(t *testing.T) {
	rules := `SecRule ARGS_GET:v "@rx ." "id:30,phase:2,t:none,t:length,pass,log"`
	got := probe(t, rules, nil, probeRequest{uri: "/?v=%E3%81%82"})
	if got[30] != "3" {
		t.Fatalf("t:length of one 3-byte character = %q, want 3", got[30])
	}
}

// TestCorazaRequestBodyLengthUnderJSON pins the two lengths the size checks
// read. Coraza 3.8.1 left REQUEST_BODY_LENGTH at 0 under the JSON processor,
// which is why the length of TX:json_request_body is checked as well.
func TestCorazaRequestBodyLengthUnderJSON(t *testing.T) {
	rules := `
SecRule REQUEST_BODY_LENGTH "@rx ." "id:40,phase:2,pass,log"
SecRule TX:json_request_body "@rx ." "id:41,phase:2,t:none,t:length,pass,log"
`
	got := probe(t, rules, nil, probeRequest{method: "POST", uri: "/", contentType: "application/json", body: `{"a":"bcd"}`})
	if got[40] != "11" {
		t.Fatalf("REQUEST_BODY_LENGTH = %q, want 11", got[40])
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
SecRule REQUEST_FILENAME "@restpath /a/{id}" "id:60,phase:2,pass,nolog"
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
	if got := probe(t, rules, nil, probeRequest{uri: "/a/x"}); got[63] != "x" {
		t.Fatalf("ARGS:id does not hold the path parameter: %v", got)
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

// TestCorazaTargetRemovalFoldsUnicode pins why the exclusion guard also
// matches every field name that is not ASCII: Coraza lower-cases keys with
// Unicode rules, which (?i) does not follow.
func TestCorazaTargetRemovalFoldsUnicode(t *testing.T) {
	rules := `
SecRule ARGS_POST_NAMES "@rx (?i)\A(?:id|kid)\z" "id:74,phase:2,t:none,pass,log"
SecAction "id:75,phase:2,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:id,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:kid"
SecRule ARGS "@rx x" "id:76,phase:2,pass,log,tag:'OWASP_CRS'"
`
	for _, name := range []string{"\u0130d", "\u212aid"} {
		got := probe(t, rules, nil, probeRequest{method: "POST", uri: "/z", contentType: "application/x-www-form-urlencoded", body: name + "=x"})
		if _, ok := got[76]; ok {
			t.Fatalf("the exclusion no longer removes the field %q; the guard may not need to match names that are not ASCII", name)
		}
		if _, ok := got[74]; ok {
			t.Fatalf("(?i) now matches the field %q", name)
		}
	}
}

func TestCorazaNormalisePathCollapsesSegments(t *testing.T) {
	rules := `
SecRule REQUEST_FILENAME "@rx \A/a/[^?/]+\z" "id:73,phase:2,t:none,t:normalisePath,pass,log"
SecRule REQUEST_FILENAME "@restpath /a/{id}" "id:77,phase:2,t:none,t:normalisePath,pass,nolog"
SecRule ARGS_PATH:id "@rx ." "id:78,phase:2,pass,log"
`
	for _, u := range []string{"//a/7", "/a/./7", "/b/../a/7", "/a//7"} {
		got := probe(t, rules, nil, probeRequest{uri: u})
		if _, ok := got[73]; !ok || got[78] != "7" {
			t.Fatalf("%s does not match /a/{id} after t:normalisePath: %v", u, got)
		}
	}
}

// TestCheckLineLengthsKeepsTheLimitOfCoraza381 pins the limit of checkLineLengths.
// Coraza 3.8.1 (tukuyomi 1.7.0 Gateways) stops reading a rule file at a line
// longer than bufio.MaxScanTokenSize, without an error. Coraza 3.8.2 reads
// such a line, so only the generator's side of the limit is tested here.
func TestCheckLineLengthsKeepsTheLimitOfCoraza381(t *testing.T) {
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
