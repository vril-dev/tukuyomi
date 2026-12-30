package waf

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"

	"tukuyomi/internal/config"
)

func TestSplitRuleFiles(t *testing.T) {
	in := " rules/a.conf, ,rules/b.conf ,, rules/c.conf "
	got := splitRuleFiles(in)
	want := []string{"rules/a.conf", "rules/b.conf", "rules/c.conf"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("splitRuleFiles() = %v, want %v", got, want)
	}
}

func TestDiscoverCRSRuleFiles(t *testing.T) {
	dir := t.TempDir()
	setup := filepath.Join(dir, "crs-setup.conf")
	mustWrite(t, setup, "")
	mustWrite(t, filepath.Join(dir, "REQUEST-901-INITIALIZATION.conf"), "")
	mustWrite(t, filepath.Join(dir, "REQUEST-920-PROTOCOL-ENFORCEMENT.conf"), "")
	mustWrite(t, filepath.Join(dir, "zzz.conf.example"), "")

	got, err := discoverCRSRuleFiles(setup, dir)
	if err != nil {
		t.Fatalf("discoverCRSRuleFiles() error = %v", err)
	}

	want := []string{
		filepath.Join(dir, "REQUEST-901-INITIALIZATION.conf"),
		filepath.Join(dir, "REQUEST-920-PROTOCOL-ENFORCEMENT.conf"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discoverCRSRuleFiles() = %v, want %v", got, want)
	}
}

func TestComposeInitialRuleFiles_WithCRS(t *testing.T) {
	dir := t.TempDir()
	setup := filepath.Join(dir, "crs-setup.conf")
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	mustWrite(t, setup, "")
	mustWrite(t, filepath.Join(rulesDir, "REQUEST-901-INITIALIZATION.conf"), "")

	got, err := composeInitialRuleFiles("tukuyomi.conf", true, setup, rulesDir, filepath.Join(dir, "crs-disabled.conf"))
	if err != nil {
		t.Fatalf("composeInitialRuleFiles() error = %v", err)
	}

	want := []string{
		setup,
		filepath.Join(rulesDir, "REQUEST-901-INITIALIZATION.conf"),
		"tukuyomi.conf",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("composeInitialRuleFiles() = %v, want %v", got, want)
	}
}

func TestComposeInitialRuleFiles_WithoutCRS(t *testing.T) {
	got, err := composeInitialRuleFiles("tukuyomi.conf", false, "", "", filepath.Join(t.TempDir(), "crs-disabled.conf"))
	if err != nil {
		t.Fatalf("composeInitialRuleFiles() error = %v", err)
	}
	want := []string{"tukuyomi.conf"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("composeInitialRuleFiles() = %v, want %v", got, want)
	}
}

func TestComposeInitialRuleFiles_MissingCRS(t *testing.T) {
	_, err := composeInitialRuleFiles("tukuyomi.conf", true, "missing-setup.conf", "missing-dir", filepath.Join(t.TempDir(), "crs-disabled.conf"))
	if err == nil {
		t.Fatal("expected error when CRS is enabled and files are missing")
	}
}

func TestComposeInitialRuleFiles_WithCRSDisabledFile(t *testing.T) {
	dir := t.TempDir()
	setup := filepath.Join(dir, "crs-setup.conf")
	rulesDir := filepath.Join(dir, "rules")
	disabledFile := filepath.Join(dir, "crs-disabled.conf")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	mustWrite(t, setup, "")
	mustWrite(t, filepath.Join(rulesDir, "REQUEST-901-INITIALIZATION.conf"), "")
	mustWrite(t, filepath.Join(rulesDir, "REQUEST-920-PROTOCOL-ENFORCEMENT.conf"), "")
	mustWrite(t, disabledFile, "REQUEST-920-PROTOCOL-ENFORCEMENT.conf\n")

	got, err := composeInitialRuleFiles("tukuyomi.conf", true, setup, rulesDir, disabledFile)
	if err != nil {
		t.Fatalf("composeInitialRuleFiles() error = %v", err)
	}

	want := []string{
		setup,
		filepath.Join(rulesDir, "REQUEST-901-INITIALIZATION.conf"),
		"tukuyomi.conf",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("composeInitialRuleFiles() = %v, want %v", got, want)
	}
}

func TestComposeInitialRuleFilesFromAssetsSkipsDisabledBaseRules(t *testing.T) {
	bundle := RuleAssetBundle{Assets: []RuleAsset{
		{Path: "enabled.conf", Kind: ruleAssetKindBase, Raw: []byte("SecRuleEngine On\n")},
		{Path: "disabled.conf", Kind: ruleAssetKindBase, Raw: []byte("SecRequestBodyAccess On\n"), Disabled: true},
	}}

	got, err := composeInitialRuleFilesFromAssets(bundle, "", false, "", "", nil)
	if err != nil {
		t.Fatalf("composeInitialRuleFilesFromAssets() error = %v", err)
	}

	want := []string{"enabled.conf"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("composeInitialRuleFilesFromAssets() = %v, want %v", got, want)
	}
}

func TestBuildWAF_BlocksMaliciousQuery(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "test.conf")
	mustWrite(t, rulePath, `
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS "@rx (?i)<script>" "id:100001,phase:2,deny,status:403,log,msg:'block-xss'"
`)

	w, err := buildWAF([]string{rulePath})
	if err != nil {
		t.Fatalf("buildWAF() error = %v", err)
	}

	tx := w.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.local")
	if err := tx.ProcessRequestHeaders(); err != nil {
		t.Fatalf("ProcessRequestHeaders() error = %v", err)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatalf("ProcessRequestBody() error = %v", err)
	}

	it := tx.Interruption()
	if it == nil {
		t.Fatal("expected interruption, got nil")
	}
	if it.Status != 403 {
		t.Fatalf("interruption status = %d, want 403", it.Status)
	}
}

func TestBuildWAF_AllowsBenignQuery(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "test.conf")
	mustWrite(t, rulePath, `
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS "@rx (?i)<script>" "id:100001,phase:2,deny,status:403,log,msg:'block-xss'"
`)

	w, err := buildWAF([]string{rulePath})
	if err != nil {
		t.Fatalf("buildWAF() error = %v", err)
	}

	tx := w.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/?q=hello-world", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.local")
	if err := tx.ProcessRequestHeaders(); err != nil {
		t.Fatalf("ProcessRequestHeaders() error = %v", err)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatalf("ProcessRequestBody() error = %v", err)
	}
	if it := tx.Interruption(); it != nil {
		t.Fatalf("unexpected interruption: status=%d rule=%d", it.Status, it.RuleID)
	}
}

func TestCorazaEngineAddsHTTPFramingHeaders(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "test.conf")
	mustWrite(t, rulePath, `
SecRuleEngine On
SecRule &REQUEST_HEADERS:Content-Length "@eq 0" "id:100002,phase:1,deny,status:403,log,msg:'missing content length'"
`)

	w, err := buildWAF([]string{rulePath})
	if err != nil {
		t.Fatalf("buildWAF() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.local/center-api/devices/test/runtime-builds", strings.NewReader(`{"runtime_family":"php-fpm","runtime_id":"php83"}`))
	req.Host = "example.local"
	decision, err := corazaEngine{w: w}.InspectRequest(req)
	if err != nil {
		t.Fatalf("InspectRequest() error = %v", err)
	}
	if decision.Interruption != nil {
		t.Fatalf("unexpected interruption: status=%d rule=%d", decision.Interruption.Status, decision.Interruption.RuleID)
	}
}

func TestCorazaEngineUnknownLengthBody(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "test.conf")
	mustWrite(t, rulePath, `
SecRuleEngine On
SecRule REQUEST_HEADERS:Transfer-Encoding "@streq chunked" "id:100001,phase:1,deny,status:403,log"
SecRule REQUEST_HEADERS:Content-Length "@eq 0" "id:100002,phase:1,deny,status:400,log"
`)
	w, err := buildWAF([]string{rulePath})
	if err != nil {
		t.Fatalf("buildWAF() error = %v", err)
	}
	for _, tc := range []struct {
		name, method, contentType, body, mode string
		skip                                  bool
		read, ruleID                          int
	}{
		{"empty GET", "GET", "", "", "enforce", false, 0, 0},
		{"empty HEAD", "HEAD", "", "", "enforce", false, 0, 0},
		{"empty POST", "POST", "", "", "enforce", false, 0, 100002},
		{"empty JSON", "POST", "application/json", "", "detect", false, 0, 100002},
		{"one byte", "POST", "", "a", "enforce", false, 1, 100001},
		{"no type", "GET", "", "abc", "enforce", false, 1, 100001},
		{"JSON", "POST", "application/json", "[1]", "enforce", false, 3, 100001},
		{"body detect", "POST", "application/json", "[1]", "detect", false, 3, 100001},
		{"body off", "POST", "application/json", "[1]", "off", false, 0, 100001},
		{"route skip", "POST", "application/json", "[1]", "enforce", true, 0, 100001},
		{"stream", "POST", "application/grpc", "abc", "enforce", false, 0, 100001},
		{"skipped stream", "POST", "application/grpc+json", "abc", "enforce", true, 0, 100001},
		{"empty stream", "POST", "application/grpc", "", "enforce", false, 0, 100001},
	} {
		for _, major := range []int{2, 3} {
			t.Run("HTTP/"+strconv.Itoa(major)+"/"+tc.name, func(t *testing.T) {
				setRequestBodyPolicy(t, tc.mode, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
				engine := WithRequestBodyOverride(corazaEngine{w: w}, RequestBodyOverride{Skip: tc.skip})
				req := httptest.NewRequest(tc.method, "/", nil)
				req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/"+strconv.Itoa(major)+".0", major, 0
				req.ContentLength = -1
				if tc.contentType != "" {
					req.Header.Set("Content-Type", tc.contentType)
				}
				body := &countingReplayBody{r: strings.NewReader(tc.body)}
				req.Body = body
				d, err := engine.InspectRequest(req)
				if err != nil {
					t.Fatalf("InspectRequest() error = %v", err)
				}
				got := 0
				if d.Interruption != nil {
					got = d.Interruption.RuleID
				}
				if got != tc.ruleID || body.read != tc.read {
					t.Fatalf("rule=%d read=%d want rule=%d read=%d", got, body.read, tc.ruleID, tc.read)
				}
				wantLength := int64(0)
				if tc.ruleID == 100001 {
					wantLength = -1
				}
				if req.ContentLength != wantLength || req.Header.Get("Transfer-Encoding") != "" || len(req.TransferEncoding) != 0 {
					t.Fatalf("forwarded request: length=%d header=%v transfer encoding=%v", req.ContentLength, req.Header, req.TransferEncoding)
				}
				if got := readForwardedBody(t, req); got != tc.body || body.read != len(tc.body) {
					t.Fatalf("forwarded=%q counted=%d, want %q counted %d", got, body.read, tc.body, len(tc.body))
				}
			})
		}
	}
}

func TestCorazaEngineUnknownLengthReadError(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "test.conf")
	mustWrite(t, rulePath, `
SecRuleEngine On
SecRule REQUEST_HEADERS:Transfer-Encoding "@streq chunked" "id:100001,phase:1,deny,status:403,log"
`)
	w, err := buildWAF([]string{rulePath})
	if err != nil {
		t.Fatalf("buildWAF() error = %v", err)
	}
	for _, contentType := range []string{"", "application/json"} {
		req := httptest.NewRequest(http.MethodPost, "/", iotest.ErrReader(io.ErrUnexpectedEOF))
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		d, err := corazaEngine{w: w}.InspectRequest(req)
		if !errors.Is(err, io.ErrUnexpectedEOF) || req.ContentLength != -1 || d.Interruption == nil || d.Interruption.RuleID != 100001 {
			t.Fatalf("type=%q error=%v length=%d interruption=%+v", contentType, err, req.ContentLength, d.Interruption)
		}
	}
}

func TestCorazaEngineInspectsRequestURIWithoutSchemeAndHost(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "test.conf")
	mustWrite(t, rulePath, `
SecRuleEngine On
SecRule REQUEST_URI "@beginsWith /admin" "id:100001,phase:1,deny,status:403,log,msg:'admin prefix'"
SecRule REQUEST_URI_RAW "@streq /exact/a%2Fb?q=1" "id:100002,phase:1,deny,status:403,log,msg:'exact uri'"
SecRule REQUEST_URI "@streq /decoded/a/b?q=x y" "id:100007,phase:1,deny,status:403,log,msg:'decoded uri'"
SecRule REQUEST_URI "@streq *" "id:100003,phase:1,deny,status:403,log,msg:'asterisk form'"
SecRule REQUEST_METHOD "@streq CONNECT" "id:100004,phase:1,deny,status:403,log,msg:'connect uri',chain"
SecRule REQUEST_URI "@streq /"
SecRule REQUEST_URI "@beginsWith /api/legacy/" "id:100005,phase:1,pass,nolog,ctl:ruleRemoveById=100006"
SecRule ARGS "@contains attack" "id:100006,phase:2,deny,status:403,log,msg:'attack arg'"
`)

	w, err := buildWAF([]string{rulePath})
	if err != nil {
		t.Fatalf("buildWAF() error = %v", err)
	}

	// quic-go v0.60 and later set the scheme and host on every HTTP/3 request URL.
	http3Request := httptest.NewRequest(http.MethodGet, "/admin/users?a=1", nil)
	http3Request.URL.Scheme = "https"
	http3Request.URL.Host = "example.local"

	tests := []struct {
		name   string
		req    *http.Request
		ruleID int
	}{
		{name: "origin-form", req: httptest.NewRequest(http.MethodGet, "/admin/users?a=1", nil), ruleID: 100001},
		{name: "http absolute-form", req: httptest.NewRequest(http.MethodGet, "http://example.local/admin/users?a=1", nil), ruleID: 100001},
		{name: "https absolute-form", req: httptest.NewRequest(http.MethodGet, "https://example.local/admin/users?a=1", nil), ruleID: 100001},
		{name: "http3 request URL", req: http3Request, ruleID: 100001},
		{name: "encoded slash and query kept in the raw URI", req: httptest.NewRequest(http.MethodGet, "https://example.local/exact/a%2Fb?q=1", nil), ruleID: 100002},
		{name: "path and query decoded once in the URI", req: httptest.NewRequest(http.MethodGet, "https://example.local/decoded/a%2Fb?q=x%20y", nil), ruleID: 100007},
		{name: "asterisk-form", req: httptest.NewRequest(http.MethodOptions, "*", nil), ruleID: 100003},
		{name: "connect authority-form", req: httptest.NewRequest(http.MethodConnect, "example.local:443", nil), ruleID: 100004},
		{name: "prefix exclusion on absolute-form", req: httptest.NewRequest(http.MethodGet, "https://example.local/api/legacy/run?x=attack", nil), ruleID: 0},
		{name: "outside the exclusion", req: httptest.NewRequest(http.MethodGet, "https://example.local/api/other?x=attack", nil), ruleID: 100006},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision, err := corazaEngine{w: w}.InspectRequest(tt.req)
			if err != nil {
				t.Fatalf("InspectRequest() error = %v", err)
			}
			got := 0
			if decision.Interruption != nil {
				got = decision.Interruption.RuleID
			}
			if got != tt.ruleID {
				t.Fatalf("interruption rule=%d want=%d (url=%q)", got, tt.ruleID, tt.req.URL.String())
			}
		})
	}
}

func TestSeedBaseRules(t *testing.T) {
	w, err := buildWAF([]string{filepath.Join("..", "..", "..", "seeds", "waf", "rules", "tukuyomi.conf")})
	if err != nil {
		t.Fatalf("buildWAF() error = %v", err)
	}
	tests := []struct {
		method string
		target string
		ruleID int
	}{
		{"TRACE", "/", 100001},
		{"GET", "/.env", 100002},
		{"GET", "/app/.env?x=1", 100002},
		{"GET", "/%2eenv", 100002},
		{"GET", "/.git/config", 100002},
		{"GET", "/.env.local", 100002},
		{"GET", "/app/.ENV.production.local", 100002},
		{"GET", "/.env~", 100002},
		{"GET", "/.env-old", 100002},
		{"GET", "/.env;x=1", 100002},
		{"GET", "/.env.local%3Bx/y", 100002},
		{"GET", "/.git;x/config", 100002},
		{"GET", "/.environment", 0},
		{"GET", "/.github/workflows", 0},
		{"GET", "/docs/my.env.local", 0},
		{"GET", "/static/..;/admin", 100003},
		{"GET", "/static/..%3Bx=1/admin", 100003},
		{"GET", "/static/a..;v=1", 0},
		{"GET", "/a/../../etc/passwd", 100003},
		{"GET", "/static/%2e%2e/%2e%2e/etc/passwd", 100003},
		{"GET", "/static/.%2e/.%2e/etc/passwd", 100003},
		{"GET", "/static/%2e./etc/passwd", 100003},
		{"GET", "/static/%2E%2E/etc/passwd", 100003},
		{"GET", "/static/..%2f..%2fetc/passwd", 100003},
		{"GET", "/static/..%5c..%5cetc/passwd", 100003},
		{"GET", "/static/%2e%2e", 100003},
		{"GET", "/blog/loading.../post", 0},
		{"GET", "/a/....//b", 0},
		{"GET", "/a/.../b", 0},
		{"GET", "/a?f=../../etc/passwd", 100008},
		{"GET", "/a?f=..%5C..%5Cwindows", 100008},
		{"GET", "/a?f=%252e%252e%252f%252e%252e%252fx", 100008},
		{"GET", "/a?f=%252e%252e%252fx", 0},
		{"GET", "/a?f=.././../x", 100008},
		{"GET", "/a?f=..//..//etc/passwd", 100008},
		{"GET", "/a?f=..%2f%2f..%2fx", 100008},
		{"GET", "/a?f=%2e%2e%2f/%2e%2e%2f/x", 100008},
		{"GET", "/a?f=..%5c.%5c..%5cx", 100008},
		{"GET", "/a?text=see+./../images/a.png", 0},
		{"GET", "/a?text=see+..//images/a.png", 0},
		{"GET", "/a?text=see+../images/a.png", 0},
		{"GET", "/a?range=1..%2F2", 0},
		{"GET", "/a?onError=continue", 0},
		{"GET", "/a?onload=cb", 0},
		{"GET", "/a?autoonload=1", 0},
		{"GET", "/a?q=1+union+select+1", 100004},
		{"GET", "/a%27%20or%201%3D1--%20x", 100004},
		{"GET", "/a?q=%3Cscript%3Ealert(1)%3C/script%3E", 100005},
		{"GET", "/a?q=javascript:x", 100006},
		{"GET", "/a?q=onload+=", 0},
		{"GET", "/wp-login.php", 0},
		{"GET", "/xmlrpc.php", 0},
		{"GET", "/environment/.well-known/x", 0},
		{"GET", "/docs/a.git", 0},
		{"GET", "/a?next=/.env", 0},
		{"GET", "/a?q=select+a+seat+from+the+list", 0},
		{"GET", "/a?q=1...2", 0},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.target, nil)
			decision, err := corazaEngine{w: w}.InspectRequest(req)
			if err != nil {
				t.Fatalf("InspectRequest() error = %v", err)
			}
			got := 0
			if decision.Interruption != nil {
				got = decision.Interruption.RuleID
			}
			if got != tt.ruleID {
				t.Fatalf("interruption rule=%d want=%d", got, tt.ruleID)
			}
		})
	}
}

func TestEngineSelectionRejectsCorazaExtraRulesForNonCorazaMode(t *testing.T) {
	oldMode := config.WAFEngineMode
	config.WAFEngineMode = "mod_security"
	defer func() {
		config.WAFEngineMode = oldMode
	}()

	if got := GetBaseEngine(); got != nil {
		t.Fatalf("GetBaseEngine()=%T, want nil for unavailable non-Coraza mode", got)
	}
	if _, err := GetEngineForExtraRule("custom.conf"); err == nil || !strings.Contains(err.Error(), "mod_security") {
		t.Fatalf("GetEngineForExtraRule() error=%v, want mod_security availability error", err)
	}
}

func TestBlockedLogLineIsReadableAndStaysOnOneLine(t *testing.T) {
	const rules = "SecRuleEngine On\n" +
		"SecRule ARGS \"@contains attack\" \"id:1,phase:1,deny,status:403,log,msg:'test attack'\""

	path := filepath.Join(t.TempDir(), "rules.conf")
	mustWrite(t, path, rules)

	builders := map[string]func() (coraza.WAF, error){
		"files":      func() (coraza.WAF, error) { return buildWAF([]string{path}) },
		"directives": func() (coraza.WAF, error) { return buildWAFWithDirectives([]byte(rules)) },
	}
	query, matched := config.RequestLogQueryValues, config.RequestLogMatchedValues
	t.Cleanup(func() { config.RequestLogQueryValues, config.RequestLogMatchedValues = query, matched })
	for name, tc := range map[string]struct {
		builder                string
		queryValues, matchText bool
		uri, matched           string
	}{
		"files":          {"files", true, true, `URI="/search?q=attack\nsecond"`, `"ARGS" "q" "attack\nsecond"`},
		"directives":     {"directives", true, true, `URI="/search?q=attack\nsecond"`, `"ARGS" "q" "attack\nsecond"`},
		"defaults":       {"files", false, true, `URI="/search?q=[redacted]"`, `"ARGS" "q" "attack\nsecond"`},
		"without values": {"directives", false, false, `URI="/search?q=[redacted]"`, `"ARGS" "q" "[redacted]"`},
	} {
		t.Run(name, func(t *testing.T) {
			config.RequestLogQueryValues, config.RequestLogMatchedValues = tc.queryValues, tc.matchText
			w, err := builders[tc.builder]()
			if err != nil {
				t.Fatalf("build waf: %v", err)
			}

			var buf bytes.Buffer
			prev := log.Writer()
			log.SetOutput(&buf)
			defer log.SetOutput(prev)

			tx := w.NewTransaction()
			defer tx.Close()
			tx.ProcessURI("/search?q=attack%0asecond", http.MethodGet, "HTTP/1.1")
			tx.ProcessRequestHeaders()

			got := buf.String()
			for _, want := range []string{
				tc.uri,
				`MSG="test attack"`,
				tc.matched,
			} {
				if !strings.Contains(got, want) {
					t.Fatalf("log %q does not contain %q", got, want)
				}
			}
			if strings.Contains(got, "%!") || strings.Count(got, "\n") != 1 {
				t.Fatalf("log is not one readable line: %q", got)
			}
		})
	}
}

func mustWrite(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", path, err)
	}
}

// Everyone can send a request that phase 1 refuses, so it must not fill the log
// with an error of its own.
func TestInspectRequestLogsNoErrorAfterARefusalInTheHeaderPhase(t *testing.T) {
	var out bytes.Buffer
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDebugLogger(debuglog.Default().WithLevel(debuglog.LevelInfo).WithOutput(&out)).
		WithDirectives(`SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_FILENAME "@streq /refused" "id:100002,phase:1,deny,status:403,log"
SecRule ARGS "@streq evil" "id:100003,phase:2,deny,status:403,log"`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		body   string
		ruleID int
	}{
		{"/refused", "", 100002},
		{"/refused", "a=evil", 100002},
		{"/a", "a=evil", 100003},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		decision, err := corazaEngine{w: w}.InspectRequest(req)
		if err != nil || decision.Interruption == nil || decision.Interruption.RuleID != tc.ruleID {
			t.Fatalf("%s %q: interruption=%+v err=%v want rule %d", tc.target, tc.body, decision.Interruption, err, tc.ruleID)
		}
	}
	if out.Len() > 0 {
		t.Fatalf("log = %s", out.String())
	}
}
