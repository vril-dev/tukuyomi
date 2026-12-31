package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/fptunercheck"
	"tukuyomi/internal/fptunerllm"
	"tukuyomi/internal/waf"
	"tukuyomi/internal/wafblocks"
	"tukuyomi/internal/wafexclusion"
)

func containsExactString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func testScopedFPTunerRuleLine(host, scheme, path string, ruleID int, variable string) string {
	return buildFPTunerRuleLine(fpTunerEventInput{Host: host, Scheme: scheme, Path: path, RuleID: ruleID, MatchedVariable: variable})
}

func TestDecodeFPTunerProviderResponseWrapped(t *testing.T) {
	raw := []byte(`{"proposal":{"id":"fp-1","summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""}}`)

	decision, err := decodeFPTunerProviderResponse(raw)
	if err != nil {
		t.Fatalf("decodeFPTunerProviderResponse wrapped error: %v", err)
	}
	if decision.Proposal == nil {
		t.Fatal("proposal is nil")
	}
	if decision.Proposal.ID != "fp-1" {
		t.Fatalf("proposal.ID=%q want=fp-1", decision.Proposal.ID)
	}
}

func TestDecodeFPTunerProviderResponseDirect(t *testing.T) {
	raw := []byte(`{"id":"fp-2","summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""}`)

	decision, err := decodeFPTunerProviderResponse(raw)
	if err != nil {
		t.Fatalf("decodeFPTunerProviderResponse direct error: %v", err)
	}
	if decision.Proposal == nil {
		t.Fatal("proposal is nil")
	}
	if decision.Proposal.ID != "fp-2" {
		t.Fatalf("proposal.ID=%q want=fp-2", decision.Proposal.ID)
	}
}

func TestDecodeFPTunerProviderResponseNoProposal(t *testing.T) {
	raw := []byte(`{"decision":"no_proposal","reason":"Looks like a real attack payload, not a credible false positive.","confidence":0.1}`)

	decision, err := decodeFPTunerProviderResponse(raw)
	if err != nil {
		t.Fatalf("decodeFPTunerProviderResponse no_proposal error: %v", err)
	}
	if decision.NoProposal == nil {
		t.Fatal("no_proposal is nil")
	}
	if decision.NoProposal.Decision != "no_proposal" {
		t.Fatalf("decision=%q want=no_proposal", decision.NoProposal.Decision)
	}
	if !strings.Contains(decision.NoProposal.Reason, "real attack payload") {
		t.Fatalf("reason=%q", decision.NoProposal.Reason)
	}
}

func TestDecodeFPTunerProviderResponseRefusalIsNeverAProposal(t *testing.T) {
	const rule = `"summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@streq a.example\" \"id:190123,phase:1,pass,nolog,chain,msg:'m'\"\nSecRule REQUEST_URI \"@beginsWith /\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""`
	refusals := map[string]string{
		"decision beside a proposal": `{"decision":"no_proposal","reason":"attack","proposal":{` + rule + `}}`,
		"decision inside a proposal": `{"proposal":{"decision":"no_proposal","reason":"attack",` + rule + `}}`,
		"decision beside a rule":     `{"decision":"NO_PROPOSAL","reason":"attack",` + rule + `}`,
		"both objects":               `{"no_proposal":{"reason":"attack"},"proposal":{` + rule + `}}`,
	}
	for name, raw := range refusals {
		decision, err := decodeFPTunerProviderResponse([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if decision.Proposal != nil || decision.NoProposal == nil || decision.NoProposal.Reason != "attack" {
			t.Fatalf("%s: decision=%+v", name, decision)
		}
	}

	for name, raw := range map[string]string{
		"unknown decision":          `{"decision":"reject",` + rule + `}`,
		"unknown decision, wrapped": `{"proposal":{"decision":"reject",` + rule + `}}`,
		"decision of another type":  `{"decision":["no_proposal"],` + rule + `}`,
		"refusal of another type":   `{"no_proposal":"attack",` + rule + `}`,
	} {
		if decision, err := decodeFPTunerProviderResponse([]byte(raw)); err == nil {
			t.Fatalf("%s: decision=%+v", name, decision)
		}
	}

	decision, err := decodeFPTunerProviderResponse([]byte(`{"proposal":{"decision":"proposal",` + rule + `}}`))
	if err != nil || decision.Proposal == nil || decision.Proposal.RuleLine == "" {
		t.Fatalf("explicit proposal: decision=%+v err=%v", decision, err)
	}
}

func TestMaskSensitiveText(t *testing.T) {
	in := "Authorization=Bearer abc.def.ghi token=supersecret1234567890123456 email=a@example.com ip=10.1.2.3"
	out := maskSensitiveText(in)
	if strings.Contains(out, "supersecret1234567890123456") {
		t.Fatalf("token should be masked: %s", out)
	}
	if strings.Contains(out, "a@example.com") {
		t.Fatalf("email should be masked: %s", out)
	}
	if strings.Contains(out, "10.1.2.3") {
		t.Fatalf("ip should be masked: %s", out)
	}
}

func TestMaskSensitiveTextKnowsTheFormsOfASecret(t *testing.T) {
	for in, want := range map[string]string{
		`{"user":"taro","password":"hunter2","n":1}`:    `{"user":"taro","password":"[redacted]","n":1}`,
		`{"Client-Secret" : "a\"b c", "x": "y"}`:        `{"Client-Secret" : "[redacted]", "x": "y"}`,
		`{"a":"{\"api_key\":\"abc 123\",\"b\":1}"}`:     `{"a":"{\"api_key\":"[redacted]",\"b\":1}"}`,
		`{"password":"cut off in the mid`:               `{"password":"[redacted]"`,
		`{'token': 'abc'}`:                              `{'token': "[redacted]"}`,
		`{"card":{"pin":1234},"ok":true}`:               `{"card":{"pin":"[redacted]"},"ok":true}`,
		`password: hunter2, next`:                       `password: [redacted], next`,
		`db_password=hunter2&x=1`:                       `db_password=[redacted]&x=1`,
		`<user>taro</user><Password>hunter2</Password>`: `<user>taro</user><Password>[redacted]</Password>`,
		`Authorization: Basic dGFybzpodW50ZXIy`:         `Authorization: Basic [redacted-token]`,
		`Basic dGFybzpodW50ZXIyM`:                       `Basic [redacted-token]`,
		`postgres://taro:hunter2@db/x`:                  `postgres://[redacted]@db/x`,
		`from 2001:db8::8a2e:370:7334, or`:              `from [redacted-ip], or`,
		`call 090-1234-5678 or +81 90-1234-5678`:        `call [redacted-number] or +[redacted-number]`,
		`tel 0312345678`:                                `tel [redacted-number]`,
	} {
		if got := maskSensitiveText(in); got != want {
			t.Errorf("%s\ngot  %s\nwant %s", in, got, want)
		}
	}
	// The AI has to see ordinary text and attacks as they are.
	for _, in := range []string{
		`basic training for the union select committee`, `the key: of the door`, `{"monkey":"banana","keyboard":"x","author":"y"}`,
		`std::dead_beef a::b 12:34:56`, `1' or '1'='1' --`, `<script>alert(1)</script>`, `2026-12-31 10.5 1,234`, `https://shop.example/a?b=c`, `SELECT password FROM users`,
	} {
		if got := maskSensitiveText(in); got != in {
			t.Errorf("%s was changed to %s", in, got)
		}
	}
}

func TestMaskFPTunerProviderInputMasksPathBySegment(t *testing.T) {
	for path, want := range map[string]string{
		"/api/v1/products/search/items":                 "/api/v1/products/search/items",
		"/wp-content/plugins/example/ajax.php":          "/wp-content/plugins/example/ajax.php",
		"/reset/Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA/confirm": "/reset/[redacted-token]/confirm",
		"/users/a@example.com/edit":                     "/users/[redacted-email]/edit",
		"/hosts/10.1.2.3/":                              "/hosts/[redacted-ip]/",
		"/v/token=abc":                                  "/v/token=[redacted]",
	} {
		if got := maskFPTunerProviderInput(fpTunerEventInput{Path: path}).Path; got != want {
			t.Errorf("path %q: got %q want=%q", path, got, want)
		}
	}
}

func TestLatestSecurityEventFallsBackToSemanticAnomaly(t *testing.T) {
	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":      now.Format(time.RFC3339Nano),
			"event":   "semantic_anomaly",
			"req_id":  "req-sem-1",
			"method":  "POST",
			"path":    "/login",
			"action":  "block",
			"score":   5,
			"status":  403,
			"reason":  "temporal:ip_burst",
			"reasons": "temporal:ip_burst",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	event, source, err := latestSecurityEvent()
	if err != nil {
		t.Fatalf("latestSecurityEvent error: %v", err)
	}
	if source != "security_log" {
		t.Fatalf("source=%q want=security_log", source)
	}
	if event.EventType != "semantic_anomaly" {
		t.Fatalf("event_type=%q want=semantic_anomaly", event.EventType)
	}
	if event.Path != "/login" {
		t.Fatalf("path=%q want=/login", event.Path)
	}
	if event.Score != 5 {
		t.Fatalf("score=%d want=5", event.Score)
	}
}

func TestLatestSecurityEventUsesWAFBlockMatchedValue(t *testing.T) {
	if err := InitLogsStatsStore(false, "", 0); err != nil {
		t.Fatalf("disable sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":               now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":            "semantic_anomaly",
			"req_id":           "req-sem-1",
			"method":           "POST",
			"path":             "/semantic",
			"status":           403,
			"reason":           "temporal:ip_burst",
			"reasons":          "temporal:ip_burst",
			"matched_value":    "should-not-win",
			"matched_variable": "ARGS:mode",
		},
		{
			"ts":               now.Format(time.RFC3339Nano),
			"event":            "waf_block",
			"req_id":           "req-waf-1",
			"method":           "GET",
			"original_scheme":  "https",
			"original_host":    "login.example.com:8443",
			"path":             "/login",
			"rule_id":          942100,
			"status":           403,
			"matched_variable": "ARGS:username",
			"matched_value":    "admin@example.com",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	event, source, err := latestSecurityEvent()
	if err != nil {
		t.Fatalf("latestSecurityEvent error: %v", err)
	}
	if source != "waf_log" {
		t.Fatalf("source=%q want=waf_log", source)
	}
	if event.EventType != "" {
		t.Fatalf("event_type=%q want empty for latestWAFBlockEvent path", event.EventType)
	}
	if event.RuleID != 942100 {
		t.Fatalf("rule_id=%d want=942100", event.RuleID)
	}
	if event.Host != "login.example.com:8443" {
		t.Fatalf("host=%q want=login.example.com:8443", event.Host)
	}
	if event.Scheme != "https" {
		t.Fatalf("scheme=%q want=https", event.Scheme)
	}
	if event.MatchedVariable != "ARGS:username" {
		t.Fatalf("matched_variable=%q want=ARGS:username", event.MatchedVariable)
	}
	if event.MatchedValue != "admin@example.com" {
		t.Fatalf("matched_value=%q want=admin@example.com", event.MatchedValue)
	}
}

func TestLatestSecurityEventFallsBackToOriginalQueryForLowSignalWAFBlock(t *testing.T) {
	if err := InitLogsStatsStore(false, "", 0); err != nil {
		t.Fatalf("disable sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":               now.Format(time.RFC3339Nano),
			"event":            "waf_block",
			"req_id":           "req-waf-low-signal",
			"method":           "GET",
			"original_scheme":  "http",
			"original_host":    "localhost:80",
			"path":             "/",
			"rule_id":          949110,
			"status":           403,
			"matched_variable": "TX:blocking_inbound_anomaly_score",
			"matched_value":    "25",
			"original_query":   "%3Cscript%3Ewindow.alert(document.cookie);%3C/script%3E",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	event, source, err := latestSecurityEvent()
	if err != nil {
		t.Fatalf("latestSecurityEvent error: %v", err)
	}
	if source != "waf_log" {
		t.Fatalf("source=%q want=waf_log", source)
	}
	if event.RuleID != 949110 {
		t.Fatalf("rule_id=%d want=949110", event.RuleID)
	}
	if event.Host != "localhost:80" {
		t.Fatalf("host=%q want=localhost:80", event.Host)
	}
	if event.Scheme != "http" {
		t.Fatalf("scheme=%q want=http", event.Scheme)
	}
	if event.Query != "<script>window.alert(document.cookie);</script>" {
		t.Fatalf("query=%q want decoded query payload", event.Query)
	}
	if event.MatchedVariable != "QUERY_STRING" {
		t.Fatalf("matched_variable=%q want=QUERY_STRING", event.MatchedVariable)
	}
	if event.MatchedValue != "<script>window.alert(document.cookie);</script>" {
		t.Fatalf("matched_value=%q want decoded query payload", event.MatchedValue)
	}
}

func TestLatestSecurityEventFallsBackToOriginalQueryForUnsafeMatchedVariable(t *testing.T) {
	if err := InitLogsStatsStore(false, "", 0); err != nil {
		t.Fatalf("disable sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":               now.Format(time.RFC3339Nano),
			"event":            "waf_block",
			"req_id":           "req-waf-unsafe-var",
			"method":           "GET",
			"original_scheme":  "http",
			"original_host":    "localhost:80",
			"path":             "/",
			"rule_id":          941100,
			"status":           403,
			"matched_variable": "ARGS_NAMES:<script>window.alert(document.cookie);</script>",
			"matched_value":    "<script>window.alert(document.cookie);</script>",
			"original_query":   "%3Cscript%3Ewindow.alert(document.cookie);%3C/script%3E",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)

	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	event, source, err := latestSecurityEvent()
	if err != nil {
		t.Fatalf("latestSecurityEvent error: %v", err)
	}
	if source != "waf_log" {
		t.Fatalf("source=%q want=waf_log", source)
	}
	if event.MatchedVariable != "QUERY_STRING" {
		t.Fatalf("matched_variable=%q want=QUERY_STRING", event.MatchedVariable)
	}
	if event.Query != "<script>window.alert(document.cookie);</script>" {
		t.Fatalf("query=%q want decoded query payload", event.Query)
	}
}

func TestDecodeJSONBodyStrictRejectsUnknownFields(t *testing.T) {
	gin.SetMode(gin.TestMode)
	body := []byte(`{"event":{"path":"/search"},"unknown":"x"}`)
	req := httptest.NewRequest("POST", "/tukuyomi-api/fp-tuner/propose", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	var payload fpTunerProposeBody
	err := decodeJSONBodyStrict(c, &payload)
	if err == nil {
		t.Fatal("decodeJSONBodyStrict should reject unknown fields")
	}
}

func TestDecodeJSONBodyStrictSingleObject(t *testing.T) {
	gin.SetMode(gin.TestMode)
	obj := fpTunerApplyBody{
		Proposal: fpTunerProposal{
			ID:         "fp-1",
			RuleLine:   testScopedFPTunerRuleLine("search.example.com", "https", "/search", 100004, "ARGS:q"),
			TargetPath: "tukuyomi.conf",
		},
	}
	raw, _ := json.Marshal(obj)
	req := httptest.NewRequest("POST", "/tukuyomi-api/fp-tuner/apply", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	var payload fpTunerApplyBody
	if err := decodeJSONBodyStrict(c, &payload); err != nil {
		t.Fatalf("decodeJSONBodyStrict returned error: %v", err)
	}
	if payload.Proposal.ID != "fp-1" {
		t.Fatalf("proposal id mismatch: %q", payload.Proposal.ID)
	}
}

func TestProposalHashStable(t *testing.T) {
	p := fpTunerProposal{
		ID:         "fp-1",
		TargetPath: "tukuyomi.conf",
		RuleLine:   testScopedFPTunerRuleLine("search.example.com", "https", "/search", 100004, "ARGS:q"),
	}
	h1 := proposalHash(p)
	h2 := proposalHash(p)
	if h1 == "" || h1 != h2 {
		t.Fatalf("proposalHash should be stable and non-empty: %q %q", h1, h2)
	}
}

func TestApprovalTokenLifecycle(t *testing.T) {
	prevTTL := config.FPTunerApprovalTTL
	config.FPTunerApprovalTTL = 60 * time.Second
	defer func() { config.FPTunerApprovalTTL = prevTTL }()

	fpApprovalMu.Lock()
	fpApprovalStore = map[string]fpApprovalEntry{}
	fpApprovalMu.Unlock()

	proposal := fpTunerProposal{
		ID:         "fp-1",
		TargetPath: "tukuyomi.conf",
		Reason:     "why",
		RuleLine:   testScopedFPTunerRuleLine("search.example.com", "https", "/search", 100004, "ARGS:q"),
	}
	token, err := issueFPTunerApprovalToken(proposal, fpApprovalEntry{Provider: "claude", Model: "m", CheckStatus: "passes"})
	if err != nil {
		t.Fatalf("issueFPTunerApprovalToken error: %v", err)
	}
	if token == "" {
		t.Fatal("approval token should not be empty")
	}

	proposal.Reason = "changed by the client"
	if entry, err := consumeFPTunerApprovalToken(token, proposal); err != nil || entry.Reason != "why" || entry.Provider != "claude" || entry.Model != "m" || entry.CheckStatus != "passes" {
		t.Fatalf("consumeFPTunerApprovalToken first call: entry=%+v err=%v", entry, err)
	}
	if _, err := consumeFPTunerApprovalToken(token, proposal); err == nil {
		t.Fatal("consumeFPTunerApprovalToken should reject reused token")
	}
}

func TestApprovalTokenProposalMismatch(t *testing.T) {
	prevTTL := config.FPTunerApprovalTTL
	config.FPTunerApprovalTTL = 60 * time.Second
	defer func() { config.FPTunerApprovalTTL = prevTTL }()

	fpApprovalMu.Lock()
	fpApprovalStore = map[string]fpApprovalEntry{}
	fpApprovalMu.Unlock()

	p1 := fpTunerProposal{
		ID:         "fp-1",
		TargetPath: "tukuyomi.conf",
		RuleLine:   testScopedFPTunerRuleLine("search.example.com", "https", "/search", 100004, "ARGS:q"),
	}
	p1.RuleLineSubtree = strings.Replace(p1.RuleLine, "/search", "/subtree", 1)
	change := func(edit func(*fpTunerProposal)) fpTunerProposal {
		p := p1
		edit(&p)
		return p
	}
	for name, tc := range map[string]struct {
		proposal fpTunerProposal
		ok       bool
	}{
		"same":           {p1, true},
		"subtree":        {change(func(p *fpTunerProposal) { p.RuleLine = p.RuleLineSubtree }), true},
		"another text":   {change(func(p *fpTunerProposal) { p.RuleLine = strings.Replace(p.RuleLine, "/search", "/users", 1) }), false},
		"own subtree":    {change(func(p *fpTunerProposal) { p.RuleLine, p.RuleLineSubtree = "x", "x" }), false},
		"another ID":     {change(func(p *fpTunerProposal) { p.ID = "fp-2" }), false},
		"another target": {change(func(p *fpTunerProposal) { p.TargetPath = "other.conf" }), true},
	} {
		token, err := issueFPTunerApprovalToken(p1, fpApprovalEntry{})
		if err != nil {
			t.Fatalf("issueFPTunerApprovalToken error: %v", err)
		}
		if _, err := consumeFPTunerApprovalToken(token, tc.proposal); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := consumeFPTunerApprovalToken(token, p1); err == nil {
			t.Errorf("%s: the token was valid twice", name)
		}
	}
}

func TestProposeFPTuningHTTPModeSanitizesProviderPayload(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var captured fpTunerProviderRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("provider request method=%s want=POST", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-provider-key" {
			t.Errorf("provider auth header=%q", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			t.Errorf("provider decode error: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"proposal":{"id":"fp-http-001","summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""}}`))
	}))
	defer srv.Close()

	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.RulesFile = "tukuyomi.conf"
	config.CRSEnable = false
	config.FPTunerEndpoint = srv.URL
	config.FPTunerAPIKey = "test-provider-key"
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = false

	reqBody := `{
		"target_path":"tukuyomi.conf",
		"event":{
			"scheme":"https",
			"host":"search.example.com",
			"path":"/search",
			"query":"token=sensitive-value&email=a@example.com&ip=10.1.2.3",
			"rule_id":100004,
			"matched_variable":"ARGS:q",
			"matched_value":"token=sensitive-value&email=a@example.com&ip=10.1.2.3"
		}
	}`
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/fp-tuner/propose", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	ProposeFPTuning(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}

	var out struct {
		OK       bool   `json:"ok"`
		Mode     string `json:"mode"`
		Proposal struct {
			ID string `json:"id"`
		} `json:"proposal"`
		Approval struct {
			Required bool `json:"required"`
		} `json:"approval"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("response decode error: %v", err)
	}
	if !out.OK {
		t.Fatalf("response ok=false: %s", w.Body.String())
	}
	if out.Mode != "http" {
		t.Fatalf("mode=%q want=http", out.Mode)
	}
	if out.Proposal.ID != "fp-http-001" {
		t.Fatalf("proposal id=%q want=fp-http-001", out.Proposal.ID)
	}
	if out.Approval.Required {
		t.Fatal("approval.required should be false in this test")
	}

	if captured.TargetPath != "tukuyomi.conf" {
		t.Fatalf("provider target_path=%q want=tukuyomi.conf", captured.TargetPath)
	}
	if captured.Input.Host != "search.example.com" {
		t.Fatalf("provider input host=%q want=search.example.com", captured.Input.Host)
	}
	if captured.Input.Scheme != "https" {
		t.Fatalf("provider input scheme=%q want=https", captured.Input.Scheme)
	}
	if !containsExactString(captured.Constraints, "Target engine is Coraza with ModSecurity-compatible exclusion syntax") {
		t.Fatalf("constraints missing Coraza guidance: %#v", captured.Constraints)
	}
	if !containsExactString(captured.Constraints, "Rule must be a two-line chain: REQUEST_HEADERS:Host exact match, or a default-port-aware regex for http:80 / https:443 only, then REQUEST_URI @beginsWith with ctl:ruleRemoveTargetById") {
		t.Fatalf("constraints missing host-aware chain guidance: %#v", captured.Constraints)
	}
	if !containsExactString(captured.Constraints, "If this is not a credible false positive or evidence is insufficient, return no_proposal with reason") {
		t.Fatalf("constraints missing no_proposal guidance: %#v", captured.Constraints)
	}
	if strings.Contains(captured.Input.MatchedValue, "a@example.com") {
		t.Fatalf("provider input contains unmasked email: %q", captured.Input.MatchedValue)
	}
	if strings.Contains(captured.Input.MatchedValue, "sensitive-value") {
		t.Fatalf("provider input contains unmasked token: %q", captured.Input.MatchedValue)
	}
	if strings.Contains(captured.Input.MatchedValue, "10.1.2.3") {
		t.Fatalf("provider input contains unmasked ip: %q", captured.Input.MatchedValue)
	}
	if !strings.Contains(captured.Input.MatchedValue, "token=[redacted]") {
		t.Fatalf("provider input missing redacted token marker: %q", captured.Input.MatchedValue)
	}
	if !strings.Contains(captured.Input.MatchedValue, "[redacted-email]") {
		t.Fatalf("provider input missing redacted email marker: %q", captured.Input.MatchedValue)
	}
	if !strings.Contains(captured.Input.MatchedValue, "[redacted-ip]") {
		t.Fatalf("provider input missing redacted ip marker: %q", captured.Input.MatchedValue)
	}
	if !strings.Contains(captured.Input.Query, "token=[redacted]") || !strings.Contains(captured.Input.Query, "[redacted-email]") || !strings.Contains(captured.Input.Query, "[redacted-ip]") {
		t.Fatalf("provider input query was not masked: %q", captured.Input.Query)
	}
}

func TestBuildFPTunerProposeResultScopesRuleToObservedPath(t *testing.T) {
	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = true

	for _, path := range []string{
		"/search",
		"/reset/Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA",
		"/users/a@example.com/edit",
	} {
		var sentPath, rulePath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var in fpTunerProviderRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("provider decode error: %v", err)
			}
			sentPath = in.Input.Path
			if rulePath != "" {
				in.Input.Path = rulePath
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"proposal": map[string]any{
				"summary": "ok", "rule_line": buildFPTunerRuleLine(in.Input),
			}})
		}))
		config.FPTunerEndpoint = srv.URL
		event := normalizeFPTunerEventInput(fpTunerEventInput{
			Scheme: "https", Host: "shop.example.com", Path: path, RuleID: 942190,
			MatchedVariable: "ARGS:q", MatchedValue: "union select committee members",
		})

		result, _, err := buildFPTunerProposeResult(context.Background(), event, "tukuyomi.conf", config.FPTunerRequireApproval)
		if err != nil {
			t.Fatalf("path %q: %v", path, err)
		}
		if masked := path != "/search"; masked != strings.Contains(sentPath, "[redacted-") {
			t.Fatalf("path %q: provider got %q", path, sentPath)
		}
		parsed, err := parseFPTunerRuleLine(result.Proposal.RuleLine)
		if err != nil {
			t.Fatalf("path %q: %v", path, err)
		}
		if err := validateFPTunerProposalBinding(parsed, event); err != nil || parsed.PathMatch != wafexclusion.PathExact {
			t.Fatalf("path %q: %+v %v", path, parsed, err)
		}
		subtree, err := parseFPTunerRuleLine(result.Proposal.RuleLineSubtree)
		if err != nil || subtree.PathMatch != wafexclusion.PathSubtree || subtree.Path != path {
			t.Fatalf("path %q: %+v %v", path, subtree, err)
		}
		// The token has to match the rule that the operator sees.
		if _, err := consumeFPTunerApprovalToken(result.Approval.Token, *result.Proposal); err != nil {
			t.Fatalf("path %q: %v", path, err)
		}

		rulePath = "/"
		if _, _, err := buildFPTunerProposeResult(context.Background(), event, "tukuyomi.conf", config.FPTunerRequireApproval); err == nil {
			t.Fatalf("path %q: a rule for %q was accepted", path, rulePath)
		}
		srv.Close()
	}
}

func TestProposeFPTuningRejectsMismatchedTargetRuleID(t *testing.T) {
	gin.SetMode(gin.TestMode)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"proposal":{"id":"fp-http-unsafe-001","summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=999999;ARGS:q\""}}`))
	}))
	defer srv.Close()

	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.RulesFile = "tukuyomi.conf"
	config.CRSEnable = false
	config.FPTunerEndpoint = srv.URL
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = false

	reqBody := `{
		"target_path":"tukuyomi.conf",
		"event":{
			"scheme":"https",
			"host":"search.example.com",
			"path":"/search",
			"rule_id":100004,
			"matched_variable":"ARGS:q",
			"matched_value":"select * from users"
		}
	}`
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/fp-tuner/propose", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	ProposeFPTuning(c)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "observed rule_id 100004") {
		t.Fatalf("unexpected body=%s", w.Body.String())
	}
}

func TestProposeFPTuningRejectsMismatchedHost(t *testing.T) {
	gin.SetMode(gin.TestMode)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"proposal":{"id":"fp-http-unsafe-host","summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@rx ^admin\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""}}`))
	}))
	defer srv.Close()

	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.RulesFile = "tukuyomi.conf"
	config.CRSEnable = false
	config.FPTunerEndpoint = srv.URL
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = false

	reqBody := `{
		"target_path":"tukuyomi.conf",
		"event":{
			"scheme":"https",
			"host":"search.example.com",
			"path":"/search",
			"rule_id":100004,
			"matched_variable":"ARGS:q",
			"matched_value":"select * from users"
		}
	}`
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/fp-tuner/propose", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	ProposeFPTuning(c)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "observed host scope") || !strings.Contains(w.Body.String(), "search") {
		t.Fatalf("unexpected body=%s", w.Body.String())
	}
}

func TestProposeFPTuningRejectsMismatchedVariable(t *testing.T) {
	gin.SetMode(gin.TestMode)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"proposal":{"id":"fp-http-unsafe-002","summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:username\""}}`))
	}))
	defer srv.Close()

	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.RulesFile = "tukuyomi.conf"
	config.CRSEnable = false
	config.FPTunerEndpoint = srv.URL
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = false

	reqBody := `{
		"target_path":"tukuyomi.conf",
		"event":{
			"scheme":"https",
			"host":"search.example.com",
			"path":"/search",
			"rule_id":100004,
			"matched_variable":"ARGS:q",
			"matched_value":"select * from users"
		}
	}`
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/fp-tuner/propose", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	ProposeFPTuning(c)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "observed matched_variable") || !strings.Contains(w.Body.String(), "ARGS:q") {
		t.Fatalf("unexpected body=%s", w.Body.String())
	}
}

func TestRequestFPTunerProposalHTTPStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "provider failed", http.StatusBadGateway)
	}))
	defer srv.Close()

	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.FPTunerEndpoint = srv.URL
	config.FPTunerTimeout = 2 * time.Second

	_, err := requestFPTunerProposalHTTP(context.Background(), fpTunerProviderRequest{
		Version:    "v1",
		TargetPath: "tukuyomi.conf",
		Input: fpTunerEventInput{
			Host:            "search.example.com",
			Path:            "/search",
			RuleID:          100004,
			MatchedVariable: "ARGS:q",
		},
	})
	if err == nil {
		t.Fatal("requestFPTunerProposalHTTP should fail on provider non-2xx")
	}
	if !strings.Contains(err.Error(), "provider returned HTTP 502") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// The scripts are shipped apart from the Gateway, so the test runs the bridge
// and each provider script in front of a mock LLM API.
func TestFPTunerProviderScripts(t *testing.T) {
	for _, name := range []string{"bash", "curl", "jq", "python3"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}
	scripts, err := filepath.Abs("../../../scripts")
	if err != nil {
		t.Fatal(err)
	}

	const key = "provider-test-key"
	// The rule and the types are what current models answer; the Gateway accepts
	// only the rule that the bridge builds from the event.
	const proposalText = `{"decision":"proposal","id":10005,"summary":"ok","confidence":"medium","rule_line":"SecRule REQUEST_HEADERS:Host \"@streq my-shop.example.com\" \"id:1000001,phase:1,pass,nolog,chain\"\n  SecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=942190;ARGS:q\""}`
	const refusalText = `{"decision":"no_proposal","reason":"real attack","confidence":0.97}`
	apis := []struct {
		name   string
		script string
		path   string
		env    []string
		effort string // environment variable
		sent   string // field of the request
		answer func(text string) string
		cut    string
	}{
		{
			name: "claude", script: "fp_tuner_provider_claude.sh", path: "/v1/messages",
			env:    []string{"FP_TUNER_CLAUDE_API_KEY=" + key, "FP_TUNER_CLAUDE_MODEL=test-model", "FP_TUNER_CLAUDE_BASE_URL=%s"},
			effort: "FP_TUNER_CLAUDE_EFFORT", sent: `"output_config":{"effort":"low"}`,
			answer: func(text string) string {
				return fmt.Sprintf(`{"stop_reason":"end_turn","content":[{"type":"thinking","thinking":""},{"type":"text","text":%q}]}`, text)
			},
			cut: `{"stop_reason":"max_tokens","content":[{"type":"thinking","thinking":""}]}`,
		},
		{
			name: "openai responses", script: "fp_tuner_provider_openai.sh", path: "/v1/responses",
			env:    []string{"FP_TUNER_OPENAI_API_KEY=" + key, "FP_TUNER_OPENAI_MODEL=test-model", "FP_TUNER_OPENAI_BASE_URL=%s/v1"},
			effort: "FP_TUNER_OPENAI_EFFORT", sent: `"reasoning":{"effort":"low"}`,
			answer: func(text string) string {
				return fmt.Sprintf(`{"status":"completed","output":[{"type":"reasoning","summary":[]},{"type":"message","content":[{"type":"output_text","text":%q}]}]}`, text)
			},
			cut: `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[]}`,
		},
		{
			name: "openai chat", script: "fp_tuner_provider_openai.sh", path: "/v1/chat/completions",
			env:    []string{"FP_TUNER_OPENAI_API_KEY=" + key, "FP_TUNER_OPENAI_MODEL=test-model", "FP_TUNER_OPENAI_BASE_URL=%s/v1", "FP_TUNER_OPENAI_API_TYPE=chat"},
			effort: "FP_TUNER_OPENAI_EFFORT", sent: `"reasoning_effort":"low"`,
			answer: func(text string) string {
				return fmt.Sprintf(`{"choices":[{"finish_reason":"stop","message":{"content":%q}}]}`, text)
			},
			cut: `{"choices":[{"finish_reason":"length","message":{"content":"{"}}]}`,
		},
	}

	for _, api := range apis {
		t.Run(api.name, func(t *testing.T) {
			var status int
			var answer, sent string
			llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != api.path {
					t.Errorf("path=%q want=%q", r.URL.Path, api.path)
				}
				if got := r.Header.Get("x-api-key") + r.Header.Get("Authorization"); strings.TrimPrefix(got, "Bearer ") != key {
					t.Errorf("credential=%q", got)
				}
				raw, _ := io.ReadAll(r.Body)
				var body map[string]any
				if err := json.Unmarshal(raw, &body); err != nil {
					t.Errorf("decode request: %v", err)
				}
				var compact bytes.Buffer
				_ = json.Compact(&compact, raw)
				sent = compact.String()
				if body["model"] != "test-model" {
					t.Errorf("model=%v", body["model"])
				}
				// Current models answer 400 to a sampling parameter.
				for _, name := range []string{"temperature", "top_p", "top_k"} {
					if _, ok := body[name]; ok {
						t.Errorf("request has %s", name)
					}
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, answer)
			}))
			defer llm.Close()

			restore := saveFPTunerConfigForTest(t)
			defer restore()
			config.FPTunerTimeout = 20 * time.Second
			config.FPTunerEndpoint = startFPTunerBridgeForTest(t, scripts, api.script, api.env, llm.URL)
			request := fpTunerProviderRequest{TargetPath: "tukuyomi.conf", Input: fpTunerEventInput{
				Scheme: "https", Host: "my-shop.example.com", Path: "/search", RuleID: 942190, MatchedVariable: "ARGS:q",
			}}

			status, answer = http.StatusOK, api.answer(proposalText)
			decision, err := requestFPTunerProposalHTTP(context.Background(), request)
			if err != nil || decision.Proposal == nil {
				t.Fatalf("proposal: decision=%+v err=%v", decision, err)
			}
			parsed, err := parseFPTunerRuleLine(decision.Proposal.RuleLine)
			if err != nil {
				t.Fatalf("rule_line=%q: %v", decision.Proposal.RuleLine, err)
			}
			if err := validateFPTunerProposalBinding(parsed, request.Input); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(sent, "effort") {
				t.Fatalf("effort was sent without the setting: %s", sent)
			}

			answer = api.answer(refusalText)
			decision, err = requestFPTunerProposalHTTP(context.Background(), request)
			if err != nil || decision.Proposal != nil || decision.NoProposal == nil || decision.NoProposal.Reason != "real attack" {
				t.Fatalf("no_proposal: decision=%+v err=%v", decision, err)
			}

			for _, failure := range []struct {
				status int
				answer string
				want   string
			}{
				{http.StatusOK, api.answer(`{"decision":"reject","summary":"attack"}`), "provider decision must be"},
				{http.StatusOK, api.answer(`{"reason":"cannot tell"}`), "neither a proposal nor no_proposal"},
				{http.StatusOK, api.cut, "stopped before the end"},
				{http.StatusBadRequest, `{"error":{"message":"unknown model"}}`, "HTTP 400: unknown model"},
			} {
				status, answer = failure.status, failure.answer
				decision, err = requestFPTunerProposalHTTP(context.Background(), request)
				if err == nil || !strings.Contains(err.Error(), failure.want) {
					t.Fatalf("want %q: decision=%+v err=%v", failure.want, decision, err)
				}
			}

			status, answer = http.StatusOK, api.answer(proposalText)
			for effort, want := range map[string]string{"low": "", "Low;x": "must be an effort level"} {
				config.FPTunerEndpoint = startFPTunerBridgeForTest(t, scripts, api.script, append([]string{api.effort + "=" + effort}, api.env...), llm.URL)
				sent = ""
				_, err := requestFPTunerProposalHTTP(context.Background(), request)
				if want == "" && (err != nil || !strings.Contains(sent, api.sent)) {
					t.Fatalf("effort %q: request=%s err=%v", effort, sent, err)
				}
				if want != "" && (err == nil || !strings.Contains(err.Error(), want) || sent != "") {
					t.Fatalf("effort %q: request=%s err=%v", effort, sent, err)
				}
			}
		})
	}
}

func startFPTunerBridgeForTest(t *testing.T, scripts, provider string, env []string, llmURL string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()

	cmd := exec.Command("python3", filepath.Join(scripts, "fp_tuner_provider_bridge.py"))
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		fmt.Sprintf("FP_TUNER_BRIDGE_PORT=%d", addr.Port),
		"FP_TUNER_BRIDGE_MODE=command",
		"FP_TUNER_BRIDGE_COMMAND='" + filepath.Join(scripts, provider) + "'",
	}
	for _, entry := range env {
		cmd.Env = append(cmd.Env, strings.ReplaceAll(entry, "%s", llmURL))
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	base := "http://" + addr.String()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		resp, err := http.Get(base + "/healthz")
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return base + "/propose"
		}
	}
	t.Fatal("the bridge did not start")
	return ""
}

// The rules score a request and a last one blocks it, as CRS does.
func TestFPTunerExclusionTakesEffectOnScoredRules(t *testing.T) {
	r, _ := startBodyInspectionProxyForTest(t, 4096, config.WAFRequestBodyOversizeInspectPrefix)
	restore := saveFPTunerConfigForTest(t)
	defer restore()
	if _, _, err := getLogsStatsStore().writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{{
		Path: config.DefaultBaseRuleAssetPath,
		Kind: wafRuleAssetKindBase,
		Raw: []byte(`SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_FILENAME "@rx ." "id:901340,phase:1,pass,nolog,setvar:tx.score=0"
SecRule REQUEST_HEADERS:User-Agent "@contains scanner" "id:913100,phase:1,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule ARGS|REQUEST_COOKIES "@contains union select" "id:942190,phase:2,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule REQUEST_HEADERS:X-Note "@contains note" "id:920350,phase:2,pass,log,severity:WARNING,setvar:tx.score=+3"
SecRule ARGS:own "@streq blocked" "id:100777,phase:2,deny,status:403,log"
SecRule ARGS:flag "@streq 1" "id:100778,phase:2,pass,nolog,setvar:tx.flag=1"
SecRule TX:flag "@eq 1" "id:100779,phase:2,deny,status:403,log"
SecRule ARGS "@contains twice" "id:942350,phase:2,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule TX:score "@ge 5" "id:949110,phase:2,deny,status:403,log"
SecRule ARGS "@contains twice" "id:100004,phase:2,deny,status:403,log"
`),
	}}, configVersionSourceImport, "", "test waf asset import", 0); err != nil {
		t.Fatalf("write waf rule assets: %v", err)
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		t.Fatalf("reload waf: %v", err)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"stop_reason":"end_turn","content":[{"type":"text","text":"{\"decision\":\"proposal\",\"summary\":\"ok\"}"}]}`)
	}))
	defer provider.Close()
	config.FPTunerProvider = fptunerllm.ProviderClaude
	config.FPTunerEndpoint = provider.URL
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = true

	assetsBefore, assetsRecBefore, _, err := getLogsStatsStore().loadActiveWAFRuleAssets()
	if err != nil {
		t.Fatal(err)
	}

	type request struct{ host, path, query, header, value, body string }
	send := func(in request) int {
		t.Helper()
		method := http.MethodGet
		if in.body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "http://"+in.host+in.path+"?"+in.query, strings.NewReader(in.body))
		if in.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if in.header != "" {
			req.Header.Set(in.header, in.value)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code
	}
	call := func(handler gin.HandlerFunc, body any) (int, map[string]json.RawMessage) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
		handler(c)
		var out map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("response %q: %v", rec.Body.String(), err)
		}
		return rec.Code, out
	}
	lastBlock := func() map[string]any {
		t.Helper()
		events := readProxyLogEvents(t)
		for i := len(events) - 1; i >= 0; i-- {
			if events[i]["event"] == "waf_block" {
				return events[i]
			}
		}
		t.Fatal("no waf_block event")
		return nil
	}

	const attack = "union+select+password"
	for _, tc := range []struct {
		name     string
		in       request
		rule     int
		variable string
	}{
		{"argument beside a lower score", request{host: "a.example", path: "/search", query: "q=union+select+committee", header: "X-Note", value: "note"}, 942190, "ARGS:q"},
		{"argument with a hyphen", request{host: "b.example", path: "/search", query: "search-word=union+select+committee"}, 942190, "ARGS:search-word"},
		{"argument with brackets", request{host: "c.example", path: "/search", query: "items%5B0%5D=union+select+committee"}, 942190, "ARGS:items[0]"},
		{"cookie", request{host: "d.example", path: "/search", header: "Cookie", value: "my-pref=union select committee"}, 942190, "REQUEST_COOKIES:my-pref"},
		{"JSON body", request{host: "e.example", path: "/search", body: `{"items":[{"search-word":"union select committee"}]}`}, 942190, "ARGS:json.items.0.search-word"},
		{"rule that blocks by itself", request{host: "f.example", path: "/search", query: "own=blocked"}, 100777, "ARGS:own"},
		{"host in capitals", request{host: "Shop.Example", path: "/search", query: "q=union+select+committee"}, 942190, "ARGS:q"},
		{"two rules in one approval", request{host: "h.example", path: "/search", query: "q=twice"}, 942350, "ARGS:q,ctl:ruleRemoveTargetById=100004;ARGS:q"},
		{"request header phase", request{host: "i.example", path: "/search", header: "User-Agent", value: "scanner"}, 913100, "REQUEST_HEADERS:User-Agent"},
	} {
		if got := send(tc.in); got != http.StatusForbidden {
			t.Fatalf("%s: status=%d before the exclusion", tc.name, got)
		}
		event := lastBlock()
		if anyToInt(event["matched_rule_id"]) != tc.rule {
			t.Fatalf("%s: event=%v", tc.name, event)
		}
		status, proposed := call(ProposeFPTuning, map[string]any{})
		if status != http.StatusOK {
			t.Fatalf("%s: propose status=%d body=%s", tc.name, status, proposed)
		}
		var proposal fpTunerProposal
		var approval fpTunerApproval
		var check fptunercheck.Result
		if json.Unmarshal(proposed["proposal"], &proposal) != nil || json.Unmarshal(proposed["approval"], &approval) != nil || json.Unmarshal(proposed["check"], &check) != nil {
			t.Fatalf("%s: propose body=%s", tc.name, proposed)
		}
		if check.Status != fptunercheck.StatusPasses || len(check.Targets) != strings.Count(proposal.RuleLine, "ruleRemoveTargetById") {
			t.Fatalf("%s: check=%+v", tc.name, check)
		}
		if want := fmt.Sprintf(`"ctl:ruleRemoveTargetById=%d;%s"`, tc.rule, tc.variable); !strings.HasSuffix(proposal.RuleLine, want) {
			t.Fatalf("%s: rule_line=%q want suffix %q", tc.name, proposal.RuleLine, want)
		}
		if status, applied := call(ApplyFPTuning, map[string]any{"proposal": proposal, "simulate": false, "approval_token": approval.Token}); status != http.StatusOK {
			t.Fatalf("%s: apply status=%d body=%s", tc.name, status, applied)
		}
		if got := send(tc.in); got != http.StatusOK {
			t.Fatalf("%s: status=%d after the exclusion", tc.name, got)
		}
		for name, other := range map[string]request{
			"other argument": {host: tc.in.host, path: tc.in.path, query: "z=" + attack},
			"other path":     {host: tc.in.host, path: "/other", query: "q=" + attack},
			"path below":     {host: tc.in.host, path: tc.in.path + "/below", query: "q=" + attack, header: tc.in.header, value: tc.in.value},
			"longer path":    {host: tc.in.host, path: tc.in.path + "-internal", query: "q=" + attack},
			"other host":     {host: "z.example", path: tc.in.path, query: "q=" + attack},
		} {
			if got := send(other); got != http.StatusForbidden {
				t.Fatalf("%s: %s: status=%d", tc.name, name, got)
			}
		}
	}

	// The exclusions have a place of their own. Center compares the revision of the rule
	// assets, so an exclusion must not change it.
	if assets, rec, _, err := getLogsStatsStore().loadActiveWAFRuleAssets(); err != nil || rec.ETag != assetsRecBefore.ETag || !reflect.DeepEqual(assets, assetsBefore) {
		t.Fatalf("the rule assets changed: %v", err)
	}
	if state, err := getLogsStatsStore().loadWAFExclusions(); err != nil || len(state.Document.Exclusions) != 9 || state.Document.Exclusions[0].Provider != fptunerllm.ProviderClaude {
		t.Fatalf("exclusions: %+v %v", state, err)
	}

	// These would be applied and change nothing, so they are refused.
	for _, tc := range []struct {
		name string
		in   request
		rule any
		want string
	}{
		{"rule on TX only", request{host: "g.example", path: "/", query: "flag=1"}, nil, "rule_id is required"},
		{"name that a rule cannot carry", request{host: "g.example", path: "/", query: "a%22b=union+select+x"}, 942190, "matched_variable is required"},
		{"argument without a name", request{host: "g.example", path: "/", query: "=union+select+x"}, 942190, "matched_variable is required"},
		{"macro in the path", request{host: "g.example", path: "/%25%7Btx.x%7D", query: "q=union+select+x"}, 942190, "path is required"},
		{"path that is not UTF-8", request{host: "g.example", path: "/caf%E9/s", query: "q=union+select+x"}, 942190, "path is required"},
	} {
		if got := send(tc.in); got != http.StatusForbidden {
			t.Fatalf("%s: status=%d", tc.name, got)
		}
		event := lastBlock()
		if got, ok := event["matched_rule_id"]; !ok || anyToInt(got) != anyToInt(tc.rule) {
			t.Fatalf("%s: event=%v", tc.name, event)
		}
		if status, body := call(ProposeFPTuning, map[string]any{}); status != http.StatusUnprocessableEntity || !strings.Contains(string(body["error"]), tc.want) {
			t.Fatalf("%s: propose status=%d body=%s", tc.name, status, body)
		}
	}
	config.WAFRequestBodyOversizeAction = config.WAFRequestBodyOversizeReject
	if got := send(request{host: "g.example", path: "/", body: `{"a":"` + strings.Repeat("x", 5000) + `"}`}); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("body over the limit: status=%d", got)
	}
	if event := lastBlock(); event["matched_rule_id"] != nil || anyToInt(event["rule_id"]) != 1090220 {
		t.Fatalf("body over the limit: event=%v", event)
	}
	if status, body := call(ProposeFPTuning, map[string]any{}); status != http.StatusUnprocessableEntity {
		t.Fatalf("body over the limit: propose status=%d body=%s", status, body)
	}

	prevBypass := bypassconf.GetFile()
	t.Cleanup(func() { bypassconf.SetFile(prevBypass) })
	bypass, err := bypassconf.Parse("/static/ extra.conf\n")
	if err != nil {
		t.Fatal(err)
	}
	bypassconf.SetFile(bypass)
	manual := map[string]any{"event": map[string]any{"host": "g.example", "path": "/static/x", "rule_id": 942190, "matched_variable": "ARGS:q", "matched_value": "union select x"}}
	if status, body := call(ProposeFPTuning, manual); status != http.StatusUnprocessableEntity || !strings.Contains(string(body["error"]), "bypass entry") {
		t.Fatalf("bypassed path: status=%d body=%s", status, body)
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/?limit=3", nil)
	GetFPTunerRecentWAFBlocks(c)
	var recent fpTunerRecentWAFBlocksResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &recent); err != nil || len(recent.Lines) != 3 {
		t.Fatalf("recent blocks: %s err=%v", rec.Body.String(), err)
	}
	for i, want := range []int{0, 942190, 942190} {
		if got := anyToInt(recent.Lines[i]["rule_id"]); got != want {
			t.Fatalf("recent block %d: rule_id=%d want=%d", i, got, want)
		}
	}
}

func TestRequestFPTunerProposalSelectsTheProvider(t *testing.T) {
	restore := saveFPTunerConfigForTest(t)
	defer restore()
	var sent string
	answer := `{"decision":"proposal","title":"t","summary":"s","reason":"r","confidence":0.7}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		sent = string(raw)
		text, _ := json.Marshal(answer)
		switch config.FPTunerProvider {
		case fptunerllm.ProviderClaude:
			_, _ = fmt.Fprintf(w, `{"stop_reason":"end_turn","content":[{"type":"text","text":%s}]}`, text)
		case fptunerllm.ProviderOpenAI:
			_, _ = fmt.Fprintf(w, `{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":%s}]}]}`, text)
		default:
			_, _ = io.WriteString(w, answer)
		}
	}))
	defer srv.Close()
	config.FPTunerEndpoint = srv.URL
	config.FPTunerAPIKey = "test-provider-key"
	config.FPTunerModel = "test-model"
	config.FPTunerEffort = "high"
	config.FPTunerTimeout = 5 * time.Second
	config.FPTunerRequireApproval = false
	event := normalizeFPTunerEventInput(fpTunerEventInput{
		Scheme: "https", Host: "shop.example.com", Path: "/users/a@example.com/edit", RuleID: 941110,
		MatchedVariable: "ARGS:q", MatchedValue: "what does <script> do? a@example.com",
	})

	for provider, mode := range map[string]string{"": "http", "http": "http", "openai": "openai", "claude": "claude"} {
		config.FPTunerProvider = provider
		answer = `{"decision":"proposal","title":"t","summary":"s","reason":"r","confidence":0.7}`
		result, gotMode, err := buildFPTunerProposeResult(context.Background(), event, "tukuyomi.conf", config.FPTunerRequireApproval)
		if err != nil || gotMode != mode {
			t.Fatalf("provider %q: mode=%q err=%v", provider, gotMode, err)
		}
		if p := result.Proposal; p == nil || p.Title != "t" || p.Reason != "r" || p.Confidence != 0.7 || p.RuleLine != newFPTunerExclusion(event, wafexclusion.PathExact, []fptunercheck.Target{{RuleID: 941110, Variable: "ARGS:q"}}).RuleText() {
			t.Fatalf("provider %q: result=%+v", provider, result)
		}
		if !strings.Contains(sent, "test-model") || !strings.Contains(sent, `"effort":"high"`) || strings.Contains(sent, "a@example.com") {
			t.Fatalf("provider %q: request=%s", provider, sent)
		}
		// The event is a string in the request: "\\u003c" would reach the model as text.
		if mode != "http" && (strings.Contains(sent, `\\u003c`) || strings.Contains(sent, "ruleRemoveTargetById")) {
			t.Fatalf("provider %q: request=%s", provider, sent)
		}

		answer = `{"decision":"no_proposal","title":"","summary":"","reason":"attack","confidence":0.9}`
		result, _, err = buildFPTunerProposeResult(context.Background(), event, "tukuyomi.conf", config.FPTunerRequireApproval)
		if err != nil || result.Proposal != nil || result.NoProposal == nil || result.NoProposal.Reason != "attack" {
			t.Fatalf("provider %q: result=%+v err=%v", provider, result, err)
		}
	}
}

func TestFPTunerRefusesTextThatChangesTheRule(t *testing.T) {
	event := normalizeFPTunerEventInput(fpTunerEventInput{Host: "a.example", Scheme: "http", Path: "/s", RuleID: 942190, MatchedVariable: "ARGS:q"})
	for path, valid := range map[string]bool{
		"/search":                       true,
		"/a%20b/日本語/(x)":                true,
		"/%{tx.x}":                      false,
		"/a/%{REQUEST_HEADERS.X-P}":     false,
		`/foo\`:                         false,
		"/caf\xe9":                      false,
		"/caf\ufffd":                    false,
		"/" + strings.Repeat("a", 2048): false,
	} {
		if got := wafexclusion.NormalizePath(path); (got != "") != valid {
			t.Errorf("path %q: got %q", path, got)
		}
		line := strings.Replace(buildFPTunerRuleLine(event), "@beginsWith /s", "@beginsWith "+path, 1)
		if _, err := parseFPTunerRuleLine(line); (err == nil) != valid {
			t.Errorf("apply with path %q: err=%v", path, err)
		}
	}
	for variable, valid := range map[string]bool{
		"ARGS:q": true, "REQUEST_URI": true, "QUERY_STRING": true, "TX:score": true,
		"ARGS": false, "ARGS:": false, "ARGS_GET": false, "REQUEST_COOKIES": false, "REQUEST_HEADERS": false, "TX": false, "XML": false, "REQUEST_URI:": false,
	} {
		if got := wafexclusion.NormalizeVariable(variable); (got != "") != valid {
			t.Errorf("variable %q: got %q", variable, got)
		}
		line := strings.Replace(buildFPTunerRuleLine(event), ";ARGS:q", ";"+variable, 1)
		if _, err := parseFPTunerRuleLine(line); (err == nil) != valid {
			t.Errorf("apply with variable %q: err=%v", variable, err)
		}
	}

	const injected = "fp-1\nSecRuleRemoveById 949110\n#"
	if got := fillFPTunerProposalDefaults(fpTunerProposal{ID: injected}, event, "tukuyomi.conf").ID; !wafexclusion.ProposalIDAllowed(got) {
		t.Errorf("proposal id %q", got)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	body, _ := json.Marshal(map[string]any{"proposal": fpTunerProposal{ID: injected, RuleLine: buildFPTunerRuleLine(event)}})
	c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	ApplyFPTuning(c)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "proposal.id") {
		t.Errorf("apply: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestFPTunerKeepsCredentialsFromTheProvider(t *testing.T) {
	restore := saveFPTunerConfigForTest(t)
	defer restore()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the provider was asked") }))
	defer srv.Close()
	config.FPTunerEndpoint = srv.URL
	config.FPTunerTimeout = 2 * time.Second
	for variable, credential := range map[string]bool{
		"ARGS:password": true, "ARGS:user[passwd]": true, "ARGS:client_secret": true, "ARGS:json.login.accessToken": true, "ARGS:apiKey": true,
		"ARGS:pwd": true, "ARGS:card": true, "REQUEST_COOKIES:PHPSESSID": true, "REQUEST_COOKIES:JSESSIONID": true, "REQUEST_COOKIES:sid": true,
		"REQUEST_HEADERS:Authorization": true, "REQUEST_HEADERS:Cookie": true, "REQUEST_HEADERS:X-Api-Key": true,
		"ARGS:keyword": false, "ARGS:author": false, "ARGS:postcode": false, "ARGS:monkey": false, "ARGS:q": false, "REQUEST_URI": false,
	} {
		if got := fpTunerCredentialVariable(variable); got != credential {
			t.Errorf("%s: credential=%v", variable, got)
		}
		if !credential {
			continue
		}
		event := normalizeFPTunerEventInput(fpTunerEventInput{Host: "a.example", Path: "/login", RuleID: 942190, MatchedVariable: variable, MatchedValue: "Pa55'--"})
		result, mode, err := buildFPTunerProposeResult(context.Background(), event, "tukuyomi.conf", config.FPTunerRequireApproval)
		if err != nil || mode != "local" || result.Proposal != nil || result.NoProposal == nil || result.Approval.Token != "" {
			t.Errorf("%s: mode=%q result=%+v err=%v", variable, mode, result, err)
		}
	}
	for in, want := range map[string]string{
		"client_secret=s3cr3t&q=1":       "client_secret=[redacted]&q=1",
		"id_token=abc x-api-key=k1":      "id_token=[redacted] x-api-key=[redacted]",
		"pwd=a&sid=b&keyword=c&author=d": "pwd=[redacted]&sid=[redacted]&keyword=c&author=d",
		"card 4111 1111 1111 1111 ok":    "card [redacted-number] ok",
		"1 or 1=1 limit 10":              "1 or 1=1 limit 10",
	} {
		if got := maskSensitiveText(in); got != want {
			t.Errorf("mask %q: got %q want %q", in, got, want)
		}
	}
}

func TestProposeFPTuningLimitsAndAudit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := saveFPTunerConfigForTest(t)
	defer restore()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls++; calls > 1 {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"decision":"proposal","summary":"ok"}`)
	}))
	defer srv.Close()
	config.FPTunerEndpoint = srv.URL
	config.FPTunerModel = "test-model"
	config.FPTunerTimeout = 2 * time.Second
	config.RulesFile = "tukuyomi.conf"
	propose := func(ctx context.Context, n int) *httptest.ResponseRecorder {
		events := make([]map[string]any, n)
		for i := range events {
			events[i] = map[string]any{"event_id": fmt.Sprintf("e%d", i), "host": "a.example", "path": "/", "rule_id": 942190, "matched_variable": "ARGS:q"}
		}
		body, _ := json.Marshal(map[string]any{"target_path": "tukuyomi.conf", "events": events})
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)).WithContext(ctx)
		ProposeFPTuning(c)
		return rec
	}
	if rec := propose(context.Background(), fpTunerMaxEvents+1); rec.Code != http.StatusUnprocessableEntity || calls != 0 {
		t.Fatalf("too many events: status=%d calls=%d body=%s", rec.Code, calls, rec.Body.String())
	}
	if rec := propose(context.Background(), 3); rec.Code != http.StatusBadGateway || calls != 2 {
		t.Fatalf("status=%d calls=%d body=%s", rec.Code, calls, rec.Body.String())
	}
	raw, err := os.ReadFile(config.FPTunerAuditFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"event":"fp_tuner_propose_error"`, `"event_id":"e1"`, `"decision":"proposal"`, `"model":"test-model"`, `HTTP 500`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("audit log has no %s: %s", want, raw)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rec := propose(ctx, 1); rec.Code != http.StatusBadGateway || calls != 2 {
		t.Fatalf("a request that is gone: status=%d calls=%d", rec.Code, calls)
	}
}

func TestFPTunerRuleLineTargets(t *testing.T) {
	event := normalizeFPTunerEventInput(fpTunerEventInput{Host: "a.example", Scheme: "http", Path: "/s", RuleID: 942100, MatchedVariable: "ARGS:q"})
	parsed, err := parseFPTunerRuleLine(newFPTunerExclusion(event, wafexclusion.PathPrefix, []fptunercheck.Target{
		{RuleID: 942100, Variable: "ARGS:q"}, {RuleID: 100004, Variable: "ARGS_GET:q"},
	}).RuleText())
	if err != nil || len(parsed.Targets) != 2 {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	// Only the Gateway adds rules: a provider may name the observed one alone.
	if err := validateFPTunerProposalBinding(parsed, event); err == nil {
		t.Fatal("a provider rule with further targets was accepted")
	}
	for name, actions := range map[string]string{
		"other action":    "ctl:ruleRemoveTargetById=1;ARGS:q,deny",
		"rule removal":    "ctl:ruleRemoveById=1",
		"engine off":      "ctl:ruleRemoveTargetById=1;ARGS:q,ctl:ruleEngine=Off",
		"evaluation rule": "ctl:ruleRemoveTargetById=1;ARGS:q,ctl:ruleRemoveTargetById=949110;ARGS:q",
		"space":           "ctl:ruleRemoveTargetById=1;ARGS:q, ctl:ruleRemoveTargetById=2;ARGS:q",
		"trailing comma":  "ctl:ruleRemoveTargetById=1;ARGS:q,",
		"too many":        strings.Repeat("ctl:ruleRemoveTargetById=1;ARGS:q,", fptunercheck.MaxTargets) + "ctl:ruleRemoveTargetById=2;ARGS:q",
	} {
		bad := strings.Replace(buildFPTunerRuleLine(event), "ctl:ruleRemoveTargetById=942100;ARGS:q", actions, 1)
		if _, err := parseFPTunerRuleLine(bad); err == nil {
			t.Errorf("%s was accepted: %q", name, bad)
		}
	}
}

func TestFPTunerRefusesTheAnomalyEvaluationRule(t *testing.T) {
	// An event of a version without matched_rule_id.
	event, ok := fpTunerEventInputFromLogLine(logLine{
		"event": "waf_block", "original_host": "a.example", "path": "/", "rule_id": float64(949110),
		"matched_variable": "ARGS:q", "matched_value": "x",
	})
	if !ok {
		t.Fatal("event was not read")
	}
	if _, _, err := resolveFPTunerEventInputs(fpTunerProposeBody{Event: &event}); err == nil || !strings.Contains(err.Error(), "anomaly score") {
		t.Fatalf("err=%v", err)
	}
	event.RuleID = 1090220
	if _, _, err := resolveFPTunerEventInputs(fpTunerProposeBody{Event: &event}); err == nil || !strings.Contains(err.Error(), "request body inspection") {
		t.Fatalf("err=%v", err)
	}
	line := testScopedFPTunerRuleLine("a.example", "http", "/", 949110, "TX:blocking_inbound_anomaly_score")
	if _, err := parseFPTunerRuleLine(line); err == nil || !strings.Contains(err.Error(), "anomaly score") {
		t.Fatalf("err=%v", err)
	}
}

func TestResolveFPTunerEventInputsRejectsMixedInput(t *testing.T) {
	_, _, err := resolveFPTunerEventInputs(fpTunerProposeBody{
		Event: &fpTunerEventInput{Path: "/search"},
		Events: []fpTunerEventInput{
			{Path: "/login"},
		},
	})
	if err == nil {
		t.Fatal("resolveFPTunerEventInputs should reject mixed event and events")
	}
}

func TestResolveFPTunerEventInputsRejectsMissingManualFields(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    fpTunerProposeBody
		wantErr string
	}{
		{
			name: "missing host",
			body: fpTunerProposeBody{
				Event: &fpTunerEventInput{
					Path:            "/",
					RuleID:          941100,
					MatchedVariable: "QUERY_STRING",
				},
			},
			wantErr: "event.host is required",
		},
		{
			name: "missing path",
			body: fpTunerProposeBody{
				Event: &fpTunerEventInput{
					Host:            "search.example.com",
					RuleID:          941100,
					MatchedVariable: "QUERY_STRING",
				},
			},
			wantErr: `event.path is required, in UTF-8 and without \ and %{`,
		},
		{
			name: "missing rule_id",
			body: fpTunerProposeBody{
				Event: &fpTunerEventInput{
					Host:            "search.example.com",
					Path:            "/",
					MatchedVariable: "QUERY_STRING",
				},
			},
			wantErr: "event.rule_id is required",
		},
		{
			name: "missing matched_variable",
			body: fpTunerProposeBody{
				Event: &fpTunerEventInput{
					Host:   "search.example.com",
					Path:   "/",
					RuleID: 941100,
				},
			},
			wantErr: "event.matched_variable is required",
		},
		{
			name: "missing batch matched_variable",
			body: fpTunerProposeBody{
				Events: []fpTunerEventInput{
					{
						Host:   "search.example.com",
						Path:   "/",
						RuleID: 941100,
					},
				},
			},
			wantErr: "events[0].matched_variable is required",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := resolveFPTunerEventInputs(tc.body)
			if err == nil {
				t.Fatal("resolveFPTunerEventInputs should reject incomplete manual input")
			}
			if err.Error() != tc.wantErr {
				t.Fatalf("err=%q want=%q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestResolveFPTunerEventInputsRejectsIncompleteLatestEvent(t *testing.T) {
	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":     now.Format(time.RFC3339Nano),
			"event":  "semantic_anomaly",
			"req_id": "req-sem-1",
			"method": "GET",
			"path":   "/login",
			"status": 403,
			"reason": "temporal:ip_burst",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)
	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	if err := InitLogsStatsStore(false, "", 0); err != nil {
		t.Fatalf("disable sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	_, _, err := resolveFPTunerEventInputs(fpTunerProposeBody{})
	if err == nil {
		t.Fatal("resolveFPTunerEventInputs should reject incomplete latest event")
	}
	if err.Error() != "latest_event.host is required" {
		t.Fatalf("err=%q want latest_event.host is required", err.Error())
	}
}

func TestProposeFPTuningBatchHTTPReturnsV2(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var callCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		if callCount == 1 {
			_, _ = w.Write([]byte(`{"proposal":{"id":"fp-http-batch-001","summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""}}`))
			return
		}
		_, _ = w.Write([]byte(`{"proposal":{"id":"fp-http-batch-002","summary":"ok","rule_line":"SecRule REQUEST_HEADERS:Host \"@rx ^login\\.example\\.com(:443)?$\" \"id:190124,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /login\" \"ctl:ruleRemoveTargetById=100005;ARGS:username\""}}`))
	}))
	defer srv.Close()

	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.RulesFile = "tukuyomi.conf"
	config.CRSEnable = false
	config.FPTunerEndpoint = srv.URL
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = false

	reqBody := `{
		"target_path":"tukuyomi.conf",
		"events":[
			{"scheme":"https","host":"search.example.com","path":"/search","rule_id":100004,"matched_variable":"ARGS:q","matched_value":"q=test"},
			{"scheme":"https","host":"login.example.com","path":"/login","rule_id":100005,"matched_variable":"ARGS:username","matched_value":"admin"}
		]
	}`
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/fp-tuner/propose", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	ProposeFPTuning(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}

	var out struct {
		OK              bool   `json:"ok"`
		Count           int    `json:"count"`
		ContractVersion string `json:"contract_version"`
		Proposals       []struct {
			Input struct {
				Host string `json:"host"`
				Path string `json:"path"`
			} `json:"input"`
			Proposal struct {
				ID string `json:"id"`
			} `json:"proposal"`
		} `json:"proposals"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("response decode error: %v", err)
	}
	if !out.OK {
		t.Fatalf("response ok=false: %s", w.Body.String())
	}
	if out.ContractVersion != "fp_tuner.v2" {
		t.Fatalf("contract_version=%q want=fp_tuner.v2", out.ContractVersion)
	}
	if out.Count != 2 || len(out.Proposals) != 2 {
		t.Fatalf("count/proposals mismatch: count=%d proposals=%d body=%s", out.Count, len(out.Proposals), w.Body.String())
	}
	if callCount != 2 {
		t.Fatalf("provider call count=%d want=2", callCount)
	}
	if out.Proposals[0].Input.Host != "search.example.com" || out.Proposals[1].Input.Host != "login.example.com" {
		t.Fatalf("unexpected batch proposal hosts: %s", w.Body.String())
	}
	if out.Proposals[0].Input.Path != "/search" || out.Proposals[1].Input.Path != "/login" {
		t.Fatalf("unexpected batch proposal order: %s", w.Body.String())
	}
}

func TestProposeFPTuningUnsafeProposalReturns422(t *testing.T) {
	gin.SetMode(gin.TestMode)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"proposal":{"id":"fp-http-unsafe","summary":"bad","rule_line":"SecAction \"id:1,phase:1,pass\""}}`))
	}))
	defer srv.Close()

	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.RulesFile = "tukuyomi.conf"
	config.CRSEnable = false
	config.FPTunerEndpoint = srv.URL
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = false

	reqBody := `{
		"target_path":"tukuyomi.conf",
		"event":{"host":"search.example.com","path":"/search","rule_id":100004,"matched_variable":"ARGS:q","matched_value":"q=test"}
	}`
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/fp-tuner/propose", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	ProposeFPTuning(c)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "provider returned unsafe proposal") {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
}

func TestProposeFPTuningNoProposalReturns200(t *testing.T) {
	gin.SetMode(gin.TestMode)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision":"no_proposal","reason":"Attack-like XSS payload in QUERY_STRING; do not exclude.","confidence":0.08}`))
	}))
	defer srv.Close()

	restore := saveFPTunerConfigForTest(t)
	defer restore()
	config.RulesFile = "tukuyomi.conf"
	config.CRSEnable = false
	config.FPTunerEndpoint = srv.URL
	config.FPTunerTimeout = 2 * time.Second
	config.FPTunerRequireApproval = true

	reqBody := `{
		"target_path":"tukuyomi.conf",
		"event":{"host":"localhost:80","path":"/","query":"<script>alert(1)</script>","rule_id":941100,"matched_variable":"QUERY_STRING","matched_value":"<script>alert(1)</script>"}
	}`
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/fp-tuner/propose", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	ProposeFPTuning(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		OK         bool               `json:"ok"`
		Proposal   *fpTunerProposal   `json:"proposal"`
		NoProposal *fpTunerNoProposal `json:"no_proposal"`
		Approval   fpTunerApproval    `json:"approval"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !out.OK {
		t.Fatalf("response ok=false: %s", w.Body.String())
	}
	if out.Proposal != nil {
		t.Fatalf("proposal should be nil: %s", w.Body.String())
	}
	if out.NoProposal == nil {
		t.Fatalf("no_proposal should be present: %s", w.Body.String())
	}
	if out.Approval.Required {
		t.Fatalf("approval.required should be false on no_proposal: %s", w.Body.String())
	}
}

func TestGetFPTunerAuditReturnsNewestFirstAndClampsLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "fp-tuner-audit.ndjson")
	restore := setFPTunerAuditFileForTest(t, auditPath)
	defer restore()

	lines := make([][]byte, 0, 105)
	for i := 0; i < 105; i += 1 {
		entry, err := json.Marshal(fpTunerAuditEntry{
			TS:           "2026-04-01T00:00:00Z",
			Service:      "coraza",
			Event:        "fp_tuner_apply_success",
			Actor:        "alice@example.com",
			ProposalID:   "fp-1",
			ProposalHash: "hash-1",
			TargetPath:   "tukuyomi.conf",
			Count:        i,
		})
		if err != nil {
			t.Fatalf("marshal audit entry: %v", err)
		}
		lines = append(lines, append(entry, '\n'))
	}
	if err := os.WriteFile(auditPath, bytes.Join(lines, nil), 0o644); err != nil {
		t.Fatalf("write audit file: %v", err)
	}

	for _, tc := range []struct {
		name      string
		query     string
		wantCount int
		wantFirst int
		wantLast  int
	}{
		{
			name:      "default limit",
			query:     "/fp-tuner:audit",
			wantCount: 20,
			wantFirst: 104,
			wantLast:  85,
		},
		{
			name:      "limit zero clamps to one",
			query:     "/fp-tuner:audit?limit=0",
			wantCount: 1,
			wantFirst: 104,
			wantLast:  104,
		},
		{
			name:      "limit high clamps to hundred",
			query:     "/fp-tuner:audit?limit=200",
			wantCount: 100,
			wantFirst: 104,
			wantLast:  5,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodGet, tc.query, nil)

			GetFPTunerAudit(c)

			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			var body struct {
				Entries []fpTunerAuditEntry `json:"entries"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if len(body.Entries) != tc.wantCount {
				t.Fatalf("entries=%d want=%d", len(body.Entries), tc.wantCount)
			}
			if body.Entries[0].Count != tc.wantFirst {
				t.Fatalf("first count=%d want=%d", body.Entries[0].Count, tc.wantFirst)
			}
			if body.Entries[len(body.Entries)-1].Count != tc.wantLast {
				t.Fatalf("last count=%d want=%d", body.Entries[len(body.Entries)-1].Count, tc.wantLast)
			}
		})
	}
}

func TestGetFPTunerRecentWAFBlocksReturnsRequestedWAFBlockRows(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Now().UTC()
	entries := []map[string]any{
		{
			"ts":     now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			"event":  "proxy_route",
			"req_id": "req-route-1",
			"path":   "/",
		},
		{
			"ts":               now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			"event":            "waf_block",
			"req_id":           "req-waf-1",
			"method":           "GET",
			"original_scheme":  "http",
			"original_host":    "localhost:80",
			"path":             "/",
			"rule_id":          949110,
			"status":           403,
			"matched_variable": "TX:blocking_inbound_anomaly_score",
			"matched_value":    "25",
			"original_query":   "%3Csvg%20onload%3Dalert(1)%3E",
		},
		{
			"ts":     now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			"event":  "proxy_route",
			"req_id": "req-route-2",
			"path":   "/",
		},
		{
			"ts":               now.Format(time.RFC3339Nano),
			"event":            "waf_block",
			"req_id":           "req-waf-2",
			"method":           "GET",
			"original_scheme":  "https",
			"original_host":    "search.example.com:8443",
			"path":             "/",
			"rule_id":          941100,
			"status":           403,
			"matched_variable": "QUERY_STRING",
			"matched_value":    "<script>alert(1)</script>",
		},
	}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "waf-events.ndjson")
	writeNDJSONFile(t, logPath, entries)
	restoreLogPath := setWAFLogPathForTest(t, logPath)
	defer restoreLogPath()

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStore(true, dbPath, 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/fp-tuner/recent-waf-blocks?limit=2", nil)

	GetFPTunerRecentWAFBlocks(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var out fpTunerRecentWAFBlocksResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(out.Lines) != 2 {
		t.Fatalf("lines=%d want=2 body=%s", len(out.Lines), w.Body.String())
	}
	if got := anyToString(out.Lines[0]["req_id"]); got != "req-waf-2" {
		t.Fatalf("first req_id=%q want=req-waf-2", got)
	}
	if got := anyToString(out.Lines[0]["original_host"]); got != "search.example.com:8443" {
		t.Fatalf("first original_host=%q want=search.example.com:8443", got)
	}
	if got := anyToString(out.Lines[1]["req_id"]); got != "req-waf-1" {
		t.Fatalf("second req_id=%q want=req-waf-1", got)
	}
	if got := anyToString(out.Lines[1]["matched_variable"]); got != "QUERY_STRING" {
		t.Fatalf("fallback matched_variable=%q want=QUERY_STRING", got)
	}
	if got := anyToString(out.Lines[1]["matched_value"]); got != "<svg onload=alert(1)>" {
		t.Fatalf("fallback matched_value=%q want decoded query payload", got)
	}
}

func TestGetFPTunerAuditMissingFileReturnsEmpty(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "missing-fp-tuner-audit.ndjson")
	restore := setFPTunerAuditFileForTest(t, auditPath)
	defer restore()

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/fp-tuner:audit", nil)

	GetFPTunerAudit(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Entries []fpTunerAuditEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(body.Entries) != 0 {
		t.Fatalf("entries=%d want=0", len(body.Entries))
	}
}

func saveFPTunerConfigForTest(t *testing.T) func() {
	t.Helper()
	oldRulesFile := config.RulesFile
	oldCRSEnable := config.CRSEnable
	oldProvider := config.FPTunerProvider
	oldEndpoint := config.FPTunerEndpoint
	oldAPIKey := config.FPTunerAPIKey
	oldModel := config.FPTunerModel
	oldEffort := config.FPTunerEffort
	oldTimeout := config.FPTunerTimeout
	oldRequireApproval := config.FPTunerRequireApproval
	oldAuditFile := config.FPTunerAuditFile
	config.FPTunerAuditFile = filepath.Join(t.TempDir(), "fp-tuner-audit.ndjson")
	return func() {
		config.RulesFile = oldRulesFile
		config.CRSEnable = oldCRSEnable
		config.FPTunerProvider = oldProvider
		config.FPTunerEndpoint = oldEndpoint
		config.FPTunerAPIKey = oldAPIKey
		config.FPTunerModel = oldModel
		config.FPTunerEffort = oldEffort
		config.FPTunerTimeout = oldTimeout
		config.FPTunerRequireApproval = oldRequireApproval
		config.FPTunerAuditFile = oldAuditFile
	}
}

func setFPTunerAuditFileForTest(t *testing.T, path string) func() {
	t.Helper()
	prev := config.FPTunerAuditFile
	config.FPTunerAuditFile = path
	return func() {
		config.FPTunerAuditFile = prev
	}
}

func TestClampTextKeepsRuneBoundary(t *testing.T) {
	cases := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"within the limit", "abc", 3, "abc"},
		{"ascii cut", "abcdef", 3, "abc"},
		{"cut would split a 3-byte character", "ab\u3042", 3, "ab"},
		{"cut after a whole 3-byte character", "a\u3042b", 4, "a\u3042"},
		{"cut would split a 4-byte character at its second byte", "a\U0001F600", 2, "a"},
		{"cut would split a 4-byte character at its fourth byte", "a\U0001F600", 4, "a"},
		{"limit zero", "abc", 0, ""},
		{"only continuation bytes stay bounded", "\x80\x80\x80\x80\x80\x80", 4, "\x80"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := clampText(tc.in, tc.max)
			if got != tc.want {
				t.Fatalf("clampText(%q, %d)=%q want=%q", tc.in, tc.max, got, tc.want)
			}
			if utf8.ValidString(tc.in) && !utf8.ValidString(got) {
				t.Fatalf("clampText(%q, %d)=%q is not valid UTF-8", tc.in, tc.max, got)
			}
		})
	}
}

const exclusionRulesForTest = `SecRuleEngine On
SecRule REQUEST_METHOD "@streq PURGE" "id:100001,phase:1,deny,status:405,log"
SecRule ARGS "@contains blocked" "id:942100,phase:2,deny,status:403,log"
`

func writeRuleAssetForTest(t *testing.T, store *wafEventStore, raw string, disabled bool) {
	t.Helper()
	assets := []wafRuleAssetVersion{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Raw: []byte(exclusionRulesForTest + raw), Disabled: disabled},
		{Path: "rules/own.conf", Kind: wafRuleAssetKindBase, Raw: []byte("SecRequestBodyAccess On\n")},
	}
	if _, _, err := store.writeWAFRuleAssetsVersion("", assets, configVersionSourceImport, "", "test", 0); err != nil {
		t.Fatal(err)
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		t.Fatal(err)
	}
}

// What a client sent leaves the Gateway only in the masked form.
func TestFPTunerBlocksForCenterAreMasked(t *testing.T) {
	line := func(change map[string]any) logLine {
		ln := logLine{
			"ts": "2026-12-31T03:00:00.5Z", "event": "waf_block", "req_id": "req-7f", "ip": "198.51.100.7", "method": "post", "original_scheme": "https",
			"original_host": "Shop.example.com", "path": "/users/taro@example.com/edit", "original_query": "q=x&session=query-secret", "status": 403,
			"rule_id": 949110, "matched_rule_id": 942100, "matched_rule_phase": "request_body", "matched_variable": "ARGS:q",
			"matched_value": "taro@example.com 192.0.2.1 password=hunter2 4111 1111 1111 1111",
		}
		for key, value := range change {
			ln[key] = value
		}
		return ln
	}
	block := func(change map[string]any) wafblocks.Block {
		t.Helper()
		event, ok := fpTunerEventInputFromLogLine(line(change))
		if !ok {
			t.Fatal("no event")
		}
		return newFPTunerBlock(event)
	}

	got := block(nil)
	want := wafblocks.Block{
		Scheme: "https", Host: "shop.example.com", Path: "/users/[redacted-email]/edit", Method: "POST", RuleID: 942100, Variable: "ARGS:q",
		Value: "[redacted-email] [redacted-ip] password=[redacted] [redacted-number]", Proposable: true, At: time.Date(2026, 12, 31, 3, 0, 0, 5e8, time.UTC),
	}
	if got != want {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	for _, variable := range []string{"ARGS:password", "REQUEST_HEADERS:Authorization", "REQUEST_COOKIES:JSESSIONID", "REQUEST_COOKIES:uid", "ARGS:my password"} {
		if got := block(map[string]any{"matched_variable": variable, "matched_value": "hunter2"}); got.Value != "" || !got.ValueWithheld {
			t.Errorf("%s: %+v", variable, got)
		}
	}
	for name, tc := range map[string]struct {
		change   map[string]any
		variable string
	}{
		"score rule":     {map[string]any{"matched_rule_id": 949110}, "ARGS:q"},
		"no host":        {map[string]any{"original_host": "a b"}, "ARGS:q"},
		"any text as it": {map[string]any{"matched_variable": "ARGS:taro@example.com"}, "ARGS:[redacted-email]"},
	} {
		if got := block(tc.change); got.Proposable || got.Variable != tc.variable {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for _, change := range []map[string]any{nil, {"matched_variable": "ARGS:password"}, {"matched_rule_id": 949110}} {
		raw, _, err := wafblocks.Summarize([]wafblocks.Block{block(change)}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"taro@", "192.0.2.1", "198.51.100.7", "hunter2", "4111", "query-secret", "req-7f"} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s leaves the Gateway: %s", secret, raw)
			}
		}
	}
}

func TestEdgeWAFBlocksAreSentWhenTheyChanged(t *testing.T) {
	initConfigDBStoreForTest(t)
	file, on := config.LogFile, config.FPTunerCenterEnabled
	t.Cleanup(func() { config.LogFile, config.FPTunerCenterEnabled = file, on })
	config.LogFile, config.FPTunerCenterEnabled = filepath.Join(t.TempDir(), "waf.ndjson"), true
	uploads, answer, revision := 0, http.StatusOK, ""
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploads++
		body, _ := io.ReadAll(r.Body)
		raw, err := wafblocks.DecodeUpload(body)
		if err != nil {
			t.Error(err)
		}
		if answer == http.StatusOK {
			revision = wafblocks.Revision(raw)
		}
		w.WriteHeader(answer)
	}))
	defer center.Close()
	identity, err := newEdgeDeviceIdentity("gateway-a", "default")
	if err != nil {
		t.Fatal(err)
	}
	identity.CenterURL = center.URL
	push := func(age time.Duration, want int, what string) {
		t.Helper()
		edgeWAFBlocksUpload.lastAt = edgeWAFBlocksUpload.lastAt.Add(-age)
		pushEdgeWAFBlocks(context.Background(), identity, &edgeWAFBlocksStatus{Revision: revision})
		if uploads != want {
			t.Fatalf("%s: %d uploads, want %d", what, uploads, want)
		}
	}
	logBlock := func(path string) {
		t.Helper()
		f, err := os.OpenFile(config.LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, _ = fmt.Fprintf(f, `{"ts":"2026-12-31T03:00:00Z","event":"waf_block","method":"GET","original_host":"a.example","path":%q,"rule_id":942100,"matched_variable":"ARGS:q","matched_value":"x"}`+"\n", path)
	}

	push(0, 1, "an empty log")
	push(0, 1, "again")
	push(edgeWAFBlocksUploadInterval, 1, "unchanged after the interval")
	logBlock("/a")
	push(0, 1, "changed within the interval")
	push(edgeWAFBlocksUploadInterval, 2, "changed after the interval")
	logBlock("/b")
	answer = http.StatusServiceUnavailable
	push(edgeWAFBlocksUploadInterval, 3, "Center fails")
	push(0, 3, "right after the failure")
	answer = http.StatusOK
	push(edgeWAFBlocksUploadInterval, 4, "Center is back")

	// Another Center has nothing yet and must not wait for the interval.
	identity.DeviceID, revision = "gateway-b", ""
	push(0, 5, "another enrollment")
	config.FPTunerCenterEnabled = false
	push(0, 6, "turned off")
}

func TestErrorsForCenterHoldNoInternals(t *testing.T) {
	internal := errors.New("open /srv/secret/waf.ndjson: dial tcp 10.0.0.5:3306")
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"internal":       {internal, fpTunerInternalErrorForCenter},
		"token":          {&fpTunerProposeError{Status: http.StatusInternalServerError, Message: "failed", Details: internal.Error(), Err: internal}, fpTunerInternalErrorForCenter},
		"provider":       {&fpTunerProposeError{Status: http.StatusBadGateway, Message: internal.Error(), Err: internal}, fpTunerProviderErrorForCenter},
		"rejected":       {&fpTunerProposeError{Status: http.StatusUnprocessableEntity, Message: internal.Error(), Err: fmt.Errorf("%w: %v", fptunercheck.ErrExclusionRejected, internal)}, fptunercheck.ErrExclusionRejected.Error()},
		"not applicable": {&fpTunerProposeError{Status: http.StatusUnprocessableEntity, Message: "a bypass entry", Details: internal.Error()}, "a bypass entry"},
		"refusal":        {fmt.Errorf("wrapped: %w", fpTunerRefusal("ask again")), "ask again"},
	} {
		if got := fpTunerErrorForCenter(tc.err); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}

	check := &fptunercheck.Result{Status: fptunercheck.StatusStillBlocked, BlockedBy: &fptunercheck.Target{RuleID: 1, Variable: "ARGS:taro@example.com"}}
	if got := fpTunerCheckForCenter(check); got.BlockedBy.Variable != "ARGS:[redacted-email]" || check.BlockedBy.Variable != "ARGS:taro@example.com" {
		t.Errorf("name of a variable: %+v, the original %+v", got.BlockedBy, check.BlockedBy)
	}
	check.BlockedBy.Variable = "ARGS:q"
	if got := fpTunerCheckForCenter(check); got != check {
		t.Errorf("ordinary name: %+v", got)
	}
}

func centerProposalForTest(t *testing.T, taskID string) *fpTunerCenterProposal {
	t.Helper()
	kept := &fpTunerCenterProposal{
		proposal: fpTunerProposal{ID: "fp-1", RuleLine: exclusionForTest("/search", wafexclusion.PathExact, 942100).RuleText(), RuleLineSubtree: exclusionForTest("/search", wafexclusion.PathSubtree, 942100).RuleText(), Reason: "why"},
		result:   wafblocks.Result{TaskID: taskID, Action: wafblocks.ActionPropose, Outcome: wafblocks.OutcomeProposed},
	}
	var err error
	if kept.token, err = issueFPTunerApprovalToken(kept.proposal, fpApprovalEntry{Provider: "claude", Model: "m", CheckStatus: "passes"}); err != nil {
		t.Fatal(err)
	}
	return kept
}

func TestApplyForCenterOutlivesARestart(t *testing.T) {
	store := setupExclusionsForTest(t)
	id := strings.Repeat("a", 32)
	kept := centerProposalForTest(t, id)
	task := wafblocks.Task{ID: id, Action: wafblocks.ActionApply, Actor: "bob", RuleHash: wafblocks.RuleHash(kept.proposal.RuleLineSubtree)}
	first := applyFPTunerForCenter(task, kept)
	if first.Outcome != wafblocks.OutcomeApplied || first.ExclusionID != wafexclusion.MinID {
		t.Fatalf("first: %+v", first)
	}
	// The result was lost with the process, and so was the proposal.
	if again := applyFPTunerForCenter(task, nil); again != first {
		t.Errorf("again: %+v", again)
	}
	state, err := store.loadWAFExclusions()
	if err != nil || len(state.Document.Exclusions) != 1 || state.Document.Exclusions[0].PathMatch != wafexclusion.PathSubtree {
		t.Fatalf("list: %+v %v", state, err)
	}

	// Another approval of the same exclusion changes nothing.
	id = strings.Repeat("b", 32)
	kept = centerProposalForTest(t, id)
	if got := applyFPTunerForCenter(wafblocks.Task{ID: id, Actor: "bob", RuleHash: task.RuleHash}, kept); got.Outcome != wafblocks.OutcomeApplied || !got.Duplicate || got.ExclusionID != first.ExclusionID {
		t.Errorf("duplicate: %+v", got)
	}
	for name, change := range map[string]func(task *wafblocks.Task, kept *fpTunerCenterProposal){
		"expired": func(task *wafblocks.Task, _ *fpTunerCenterProposal) { task.ExpiresAt = time.Now().Add(-time.Minute) },
		"too late": func(_ *wafblocks.Task, kept *fpTunerCenterProposal) {
			fpApprovalMu.Lock()
			defer fpApprovalMu.Unlock()
			delete(fpApprovalStore, kept.token)
		},
		"other proposal": func(_ *wafblocks.Task, kept *fpTunerCenterProposal) { kept.result.TaskID = strings.Repeat("d", 32) },
		"no proposal": func(_ *wafblocks.Task, kept *fpTunerCenterProposal) {
			kept.result.Outcome = wafblocks.OutcomeNoProposal
		},
	} {
		id = strings.Repeat("c", 32)
		kept = centerProposalForTest(t, id)
		task := wafblocks.Task{ID: id, Actor: "bob", RuleHash: wafblocks.RuleHash(kept.proposal.RuleLine)}
		change(&task, kept)
		if got := applyFPTunerForCenter(task, kept); got.Outcome != wafblocks.OutcomeFailed || got.Error == "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if state, err := store.loadWAFExclusions(); err != nil || len(state.Document.Exclusions) != 1 {
		t.Errorf("list: %+v %v", state, err)
	}
}

// There is one proposal at a time. A new task ends the last one, and so does the end of
// the process.
func TestCenterProposalsRunOneAtATime(t *testing.T) {
	setupExclusionsForTest(t)
	file := config.LogFile
	t.Cleanup(func() { config.LogFile = file })
	config.LogFile = filepath.Join(t.TempDir(), "waf.ndjson")
	if err := os.WriteFile(config.LogFile, []byte(`{"ts":"2026-12-31T03:00:00Z","event":"waf_block","method":"GET","original_host":"a.example","path":"/search","rule_id":942100,"matched_variable":"ARGS:q","matched_value":"blocked"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := fpTunerBlockReport()
	if err != nil || len(report.Groups) != 1 {
		t.Fatalf("%+v %v", report, err)
	}
	asked := make(chan struct{}, 10)
	provider := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the server notices the end of the client after that
		asked <- struct{}{}
		<-r.Context().Done()
	}))
	defer provider.Close()
	config.FPTunerProvider, config.FPTunerEndpoint, config.FPTunerAPIKey, config.FPTunerTimeout = fptunerllm.ProviderClaude, provider.URL, "k", time.Minute
	task := func(id string) wafblocks.Task {
		return wafblocks.Task{ID: strings.Repeat(id, 32), Action: wafblocks.ActionPropose, Actor: "alice", GroupID: report.Groups[0].ID}
	}
	run := func(id string) bool {
		_, ready := runFPTunerCenterTask(task(id))
		return ready
	}
	if run("a") || run("a") {
		t.Fatal("ready before the model answered")
	}
	<-asked
	if run("b") {
		t.Fatal("the second task has the result of the first")
	}
	for range 200 {
		if run("b"); len(asked) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("the second task did not start")
	}
	stopFPTunerCenterWork()
	fpTunerCenterWork.mu.Lock()
	defer fpTunerCenterWork.mu.Unlock()
	if fpTunerCenterWork.running != "" || fpTunerCenterWork.proposal != nil {
		t.Errorf("after the end: running %q, proposal %+v", fpTunerCenterWork.running, fpTunerCenterWork.proposal)
	}
}

func setupExclusionsForTest(t *testing.T) *wafEventStore {
	t.Helper()
	gin.SetMode(gin.TestMode)
	store := initConfigDBStoreForTest(t)
	t.Cleanup(saveRulesFileConfigForTest())
	t.Cleanup(saveFPTunerConfigForTest(t))
	config.RulesFile, config.CRSEnable, config.FPTunerRequireApproval = config.DefaultBaseRuleAssetPath, false, false
	writeRuleAssetForTest(t, store, "", false)
	return store
}

// exclusionAPI sends requests to the routes of the exclusions as cmd/server has them.
func exclusionAPI(t *testing.T, method, path, ifMatch string, body any) (int, map[string]any) {
	t.Helper()
	r := gin.New()
	r.POST("/fp-tuner/apply", ApplyFPTuning)
	r.GET("/fp-tuner/exclusions", GetFPTunerExclusions)
	r.PUT("/fp-tuner/exclusions/:id", PutFPTunerExclusion)
	r.DELETE("/fp-tuner/exclusions/:id", DeleteFPTunerExclusion)
	r.POST("/fp-tuner/exclusions:adopt", PostFPTunerExclusionsAdopt)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: %d %q", method, path, rec.Code, rec.Body.String())
	}
	return rec.Code, out
}

func exclusionForTest(path, pathMatch string, ruleID int) wafexclusion.Exclusion {
	return newFPTunerExclusion(fpTunerEventInput{Host: "a.example", Scheme: "http", Path: path}, pathMatch, []fptunercheck.Target{{RuleID: ruleID, Variable: "ARGS:q"}})
}

func applyExclusionForTest(t *testing.T, exclusion wafexclusion.Exclusion, extra map[string]any) (int, map[string]any) {
	t.Helper()
	body := map[string]any{"proposal": map[string]any{"id": "fp-1", "rule_line": exclusion.RuleText(), "reason": "why"}, "simulate": false}
	for k, v := range extra {
		body[k] = v
	}
	return exclusionAPI(t, http.MethodPost, "/fp-tuner/apply", "", body)
}

func wafBlocksForTest(t *testing.T, path string) bool {
	t.Helper()
	engine, err := waf.NewTrialEngine(func() waf.RuleExclusions {
		exclusions, err := loadWAFExclusionsForWAF()
		if err != nil {
			t.Fatal(err)
		}
		return exclusions
	}())
	if err != nil {
		t.Fatal(err)
	}
	decision, err := engine.InspectRequest(httptest.NewRequest(http.MethodGet, "http://a.example"+path+"?q=blocked", nil))
	if err != nil {
		t.Fatal(err)
	}
	return decision.Interruption != nil
}

func TestFPTunerExclusionLifecycle(t *testing.T) {
	setupExclusionsForTest(t)
	status, list := exclusionAPI(t, http.MethodGet, "/fp-tuner/exclusions", "", nil)
	if status != http.StatusOK || list["etag"] != "" || len(list["exclusions"].([]any)) != 0 || len(list["in_rule_files"].([]any)) != 0 {
		t.Fatalf("empty list: %d %v", status, list)
	}

	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	status, applied := applyExclusionForTest(t, exclusionForTest("/search", wafexclusion.PathSubtree, 942100), map[string]any{"expires_at": expiry})
	if status != http.StatusOK || applied["exclusion_id"] != float64(wafexclusion.MinID) || applied["etag"] == "" {
		t.Fatalf("apply: %d %v", status, applied)
	}
	if wafBlocksForTest(t, "/search") || wafBlocksForTest(t, "/search/a") || !wafBlocksForTest(t, "/search-internal") {
		t.Fatal("the exclusion covers the wrong paths")
	}
	// The same again keeps the expiry.
	status, again := applyExclusionForTest(t, exclusionForTest("/search", wafexclusion.PathSubtree, 942100), nil)
	if status != http.StatusOK || again["duplicate"] != true || again["exclusion_id"] != applied["exclusion_id"] || again["etag"] != applied["etag"] {
		t.Fatalf("same again: %d %v", status, again)
	}
	_, list = exclusionAPI(t, http.MethodGet, "/fp-tuner/exclusions", "", nil)
	entry := list["exclusions"].([]any)[0].(map[string]any)
	if entry["status"] != "active" || entry["expires_at"] != expiry.Format(time.RFC3339) || entry["reason"] != "why" || entry["created_by"] == "" || !strings.Contains(entry["rule_line"].(string), "@rx ^/search") {
		t.Fatalf("list: %v", entry)
	}

	path := fmt.Sprintf("/fp-tuner/exclusions/%d", wafexclusion.MinID)
	for name, tc := range map[string]struct {
		path, ifMatch string
		body          any
		status        int
	}{
		"old ETag":            {path, "old", map[string]any{"expires_at": nil}, http.StatusConflict},
		"nothing to change":   {path, "", map[string]any{}, http.StatusBadRequest},
		"unknown field":       {path, "", map[string]any{"host": "b.example"}, http.StatusBadRequest},
		"wider scope":         {path, "", map[string]any{"path_match": "prefix"}, http.StatusUnprocessableEntity},
		"unknown scope":       {path, "", map[string]any{"path_match": "regex"}, http.StatusUnprocessableEntity},
		"expiry in the past":  {path, "", map[string]any{"expires_at": "2020-01-01T00:00:00Z"}, http.StatusUnprocessableEntity},
		"expiry of no time":   {path, "", map[string]any{"expires_at": "soon"}, http.StatusUnprocessableEntity},
		"unknown ID":          {path + "9", "", map[string]any{"expires_at": nil}, http.StatusNotFound},
		"ID that is no digit": {"/fp-tuner/exclusions/x", "", map[string]any{"expires_at": nil}, http.StatusBadRequest},
	} {
		if status, body := exclusionAPI(t, http.MethodPut, tc.path, tc.ifMatch, tc.body); status != tc.status {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}

	status, changed := exclusionAPI(t, http.MethodPut, path, applied["etag"].(string), map[string]any{"expires_at": nil, "path_match": "exact"})
	if status != http.StatusOK {
		t.Fatalf("change: %d %v", status, changed)
	}
	if view := changed["exclusion"].(map[string]any); view["expires_at"] != nil || view["path_match"] != "exact" {
		t.Fatalf("change: %v", view)
	}
	if wafBlocksForTest(t, "/search") || !wafBlocksForTest(t, "/search/a") {
		t.Fatal("the narrower scope has no effect")
	}
	if status, body := exclusionAPI(t, http.MethodPut, path, "", map[string]any{"path_match": "subtree"}); status != http.StatusUnprocessableEntity || !wafBlocksForTest(t, "/search/a") {
		t.Fatalf("back to the wider scope: %d %v", status, body)
	}

	// Narrowing to the scope of another exclusion would leave two that look the same.
	if status, second := applyExclusionForTest(t, exclusionForTest("/search", wafexclusion.PathSubtree, 942100), nil); status != http.StatusOK || second["exclusion_id"] != float64(wafexclusion.MinID+1) {
		t.Fatalf("second: %d %v", status, second)
	}
	if status, body := exclusionAPI(t, http.MethodPut, fmt.Sprintf("/fp-tuner/exclusions/%d", wafexclusion.MinID+1), "", map[string]any{"path_match": "exact"}); status != http.StatusUnprocessableEntity {
		t.Errorf("same scope twice: %d %v", status, body)
	}

	for _, id := range []int{wafexclusion.MinID, wafexclusion.MinID + 1} {
		if status, body := exclusionAPI(t, http.MethodDelete, fmt.Sprintf("/fp-tuner/exclusions/%d", id), "", nil); status != http.StatusOK {
			t.Fatalf("remove: %d %v", status, body)
		}
	}
	if status, _ := exclusionAPI(t, http.MethodDelete, path, "", nil); status != http.StatusNotFound {
		t.Errorf("remove again: %d", status)
	}
	if !wafBlocksForTest(t, "/search") {
		t.Fatal("the removed exclusion is still in effect")
	}
	if _, third := applyExclusionForTest(t, exclusionForTest("/search", wafexclusion.PathExact, 942100), nil); third["exclusion_id"] != float64(wafexclusion.MinID+2) {
		t.Errorf("an ID was used again: %v", third)
	}
	raw, err := os.ReadFile(config.FPTunerAuditFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"event":"fp_tuner_exclusion_update"`, `"event":"fp_tuner_exclusion_delete"`, `"event":"fp_tuner_apply_success"`, `"exclusion_id":199000001`, `"path_match":"subtree"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("audit log has no %s", want)
		}
	}
}

func TestFPTunerApplyRefusesABadExpiry(t *testing.T) {
	setupExclusionsForTest(t)
	exclusion := exclusionForTest("/search", wafexclusion.PathExact, 942100)
	for _, expiry := range []time.Time{time.Now().Add(-time.Minute), time.Now().AddDate(11, 0, 0)} {
		if status, body := applyExclusionForTest(t, exclusion, map[string]any{"expires_at": expiry}); status != http.StatusUnprocessableEntity {
			t.Errorf("%v: %d %v", expiry, status, body)
		}
	}
	if status, body := applyExclusionForTest(t, exclusion, map[string]any{"simulate": true}); status != http.StatusOK || body["simulated"] != true || body["exclusion_id"] != nil {
		t.Errorf("simulate: %d %v", status, body)
	}
	if !wafBlocksForTest(t, "/search") {
		t.Error("a simulation or a refused request changed the WAF")
	}
}

// purgeIsBlockedForTest sends a request that only rule 100001 blocks, in phase 1.
func purgeIsBlockedForTest(t *testing.T) bool {
	t.Helper()
	exclusions, err := loadWAFExclusionsForWAF()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := waf.NewTrialEngine(exclusions)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := engine.InspectRequest(httptest.NewRequest("PURGE", "http://a.example/search", nil))
	if err != nil {
		t.Fatal(err)
	}
	return decision.Interruption != nil
}

func TestFPTunerExclusionsReachPhase1AndOldOnesDoNot(t *testing.T) {
	setupExclusionsForTest(t)
	for match, want := range map[string]bool{wafexclusion.PathPrefix: true, wafexclusion.PathExact: false} {
		exclusion := exclusionForTest("/search", match, 100001)
		exclusion.Targets[0].Variable = "REQUEST_METHOD"
		status, body := applyExclusionForTest(t, exclusion, nil)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %v", match, status, body)
		}
		if got := purgeIsBlockedForTest(t); got != want {
			t.Errorf("%s: blocked=%v", match, got)
		}
		if status, body := exclusionAPI(t, http.MethodDelete, fmt.Sprintf("/fp-tuner/exclusions/%v", int(body["exclusion_id"].(float64))), "", nil); status != http.StatusOK {
			t.Fatalf("remove: %v", body)
		}
	}
}

// An exclusion of a rule file never had an effect on a rule of phase 1. A narrower scope
// must not give it one: that takes an approved exclusion.
func TestNarrowingAnOldExclusionDoesNotReachPhase1(t *testing.T) {
	store := setupExclusionsForTest(t)
	old := exclusionForTest("/search", wafexclusion.PathPrefix, 100001)
	old.Targets[0].Variable = "REQUEST_METHOD"
	writeRuleAssetForTest(t, store, fileExclusionForTest(old, "fp-1"), false)
	if status, body := exclusionAPI(t, http.MethodPost, "/fp-tuner/exclusions:adopt", "", nil); status != http.StatusOK || body["moved"] != float64(1) {
		t.Fatalf("adopt: %d %v", status, body)
	}
	path := fmt.Sprintf("/fp-tuner/exclusions/%d", wafexclusion.MinID)
	for _, match := range []string{wafexclusion.PathSubtree, wafexclusion.PathExact} {
		status, body := exclusionAPI(t, http.MethodPut, path, "", map[string]any{"path_match": match})
		if status != http.StatusOK {
			t.Fatalf("%s: %d %v", match, status, body)
		}
		if view := body["exclusion"].(map[string]any); view["path_match"] != match || view["loaded_last"] != true {
			t.Errorf("%s: %v", match, view)
		}
		if !purgeIsBlockedForTest(t) {
			t.Errorf("%s: the narrower exclusion reaches phase 1", match)
		}
	}
	if status, body := exclusionAPI(t, http.MethodPut, path, "", map[string]any{"path_match": wafexclusion.PathPrefix}); status != http.StatusUnprocessableEntity {
		t.Errorf("back to the wider scope: %d %v", status, body)
	}
	approved := old
	approved.PathMatch, approved.LoadedLast = wafexclusion.PathExact, false
	if status, body := applyExclusionForTest(t, approved, nil); status != http.StatusOK || body["duplicate"] != nil {
		t.Fatalf("apply: %d %v", status, body)
	}
	if purgeIsBlockedForTest(t) {
		t.Error("the approved exclusion does not reach phase 1")
	}
	state, err := store.loadWAFExclusions()
	if err != nil || len(state.Document.Exclusions) != 1 || state.Document.Exclusions[0].LoadedLast {
		t.Errorf("list: %+v %v", state, err)
	}
}

func TestWAFExclusionsStoreConflictAndRollback(t *testing.T) {
	store := setupExclusionsForTest(t)
	empty, err := store.loadWAFExclusions()
	if err != nil {
		t.Fatal(err)
	}
	add := func(state wafExclusionState, path string) wafexclusion.Document {
		doc, _, _, err := state.Document.Add(exclusionForTest(path, wafexclusion.PathExact, 942100), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	first, err := store.saveWAFExclusions(empty, add(empty, "/検索/😀"), configVersionSourceApply, "a", "test")
	if err != nil {
		t.Fatal(err)
	}
	if read, err := store.loadWAFExclusions(); err != nil || !reflect.DeepEqual(read.Document, first.Document) || read.ETag != first.ETag {
		t.Fatalf("read back: %+v %v", read, err)
	}
	// Both began with an empty list, or with the first one.
	if _, err := store.saveWAFExclusions(empty, add(empty, "/b"), configVersionSourceApply, "b", "test"); !errors.Is(err, errConfigVersionConflict) {
		t.Fatalf("second first list: %v", err)
	}
	second, err := store.saveWAFExclusions(first, add(first, "/c"), configVersionSourceApply, "a", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.saveWAFExclusions(first, add(first, "/d"), configVersionSourceApply, "b", "test"); !errors.Is(err, errConfigVersionConflict) {
		t.Fatalf("old list: %v", err)
	}

	// A rule file with the ID of the next exclusion makes the WAF refuse it.
	clash := fmt.Sprintf("SecAction \"id:%d,phase:1,pass,nolog\"\n", second.Document.NextID)
	writeRuleAssetForTest(t, store, clash, false)
	if status, body := applyExclusionForTest(t, exclusionForTest("/e", wafexclusion.PathExact, 942100), nil); status != http.StatusUnprocessableEntity {
		t.Fatalf("clash: %d %v", status, body)
	}
	restored, err := store.saveWAFExclusions(second, add(second, "/e"), configVersionSourceApply, "a", "test")
	if !errors.Is(err, errWAFExclusionsReload) {
		t.Fatalf("reload failure: %v", err)
	}
	read, err := store.loadWAFExclusions()
	if err != nil || !reflect.DeepEqual(read.Document.Exclusions, second.Document.Exclusions) || read.Document.NextID != second.Document.NextID+1 || read.ETag != restored.ETag {
		t.Fatalf("after the rollback: %+v %v", read, err)
	}
	if status, body := applyExclusionForTest(t, exclusionForTest("/e", wafexclusion.PathExact, 942100), nil); status != http.StatusOK {
		t.Fatalf("with the next ID: %d %v", status, body)
	}
	// The other way round: a rule file cannot take the ID of an exclusion.
	if err := waf.ValidateWithRuleOverride(config.DefaultBaseRuleAssetPath, []byte(fmt.Sprintf("SecAction \"id:%d,phase:1,pass,nolog\"\n", wafexclusion.MinID))); err == nil {
		t.Error("a base rule with the ID of an exclusion was accepted")
	}
}

func TestWAFExclusionsOfALaterVersionAreLeftAlone(t *testing.T) {
	store := setupExclusionsForTest(t)
	if status, body := applyExclusionForTest(t, exclusionForTest("/search", wafexclusion.PathExact, 942100), nil); status != http.StatusOK {
		t.Fatal(body)
	}
	edit := func(raw string) {
		t.Helper()
		if _, err := store.exec(`UPDATE waf_rule_asset_contents SET raw_text = ? WHERE asset_path = ?`, raw, wafExclusionsAssetPath); err != nil {
			t.Fatal(err)
		}
	}
	const later = `{"schema_version":2,"next_id":199000002,"exclusions":[{"id":199000001,"method":"POST"}]}`
	edit(later)
	if exclusions, err := loadWAFExclusionsForWAF(); err != nil || exclusions != (waf.RuleExclusions{}) {
		t.Fatalf("WAF: %+v %v", exclusions, err)
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		t.Fatal(err)
	}
	if status, body := exclusionAPI(t, http.MethodGet, "/fp-tuner/exclusions", "", nil); status != http.StatusInternalServerError || !strings.Contains(body["error"].(string), "later version") {
		t.Errorf("list: %d %v", status, body)
	}
	if status, _ := applyExclusionForTest(t, exclusionForTest("/other", wafexclusion.PathExact, 942100), nil); status != http.StatusInternalServerError {
		t.Errorf("apply: %d", status)
	}
	if status, _ := exclusionAPI(t, http.MethodDelete, "/fp-tuner/exclusions/199000001", "", nil); status != http.StatusInternalServerError {
		t.Errorf("remove: %d", status)
	}

	edit(`{"schema_version":1`)
	if _, err := loadWAFExclusionsForWAF(); err == nil || !strings.Contains(err.Error(), wafExclusionsConfigDomain) {
		t.Errorf("a broken list: %v", err)
	}
	if err := waf.ReloadBaseWAF(); err == nil {
		t.Error("the WAF was loaded without the broken list")
	}
	edit(`{"schema_version":1,"next_id":199000002,"exclusions":[]}`)
}

func fileExclusionForTest(exclusion wafexclusion.Exclusion, id string) string {
	return "\n# fp-tuner proposal=" + id + " applied_at=2026-12-30T01:02:03Z\n" + exclusion.RuleText() + "\n"
}

func TestImportKeepsTheExclusionsOfRuleFiles(t *testing.T) {
	store := setupExclusionsForTest(t)
	root := t.TempDir()
	t.Setenv("WAF_RULE_ASSET_FS_ROOT", root)
	config.CRSSetupFile, config.CRSRulesDir = "", ""
	seed := filepath.Join(root, filepath.FromSlash(config.DefaultBaseRuleAssetPath))
	if err := os.MkdirAll(filepath.Dir(seed), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seed, []byte(exclusionRulesForTest), 0o644); err != nil {
		t.Fatal(err)
	}
	old := exclusionForTest("/search", wafexclusion.PathPrefix, 942100)
	other := exclusionForTest("/other", wafexclusion.PathPrefix, 942100)
	edited := strings.Replace(fileExclusionForTest(exclusionForTest("/edited", wafexclusion.PathPrefix, 942100), "fp-3"), "@beginsWith", "@contains", 1)
	writeRuleAssetForTest(t, store, fileExclusionForTest(old, "fp-1")+fileExclusionForTest(other, "fp-2")+edited, false)
	before := map[string]bool{}
	for _, path := range []string{"/search", "/search-internal", "/other", "/none"} {
		before[path] = wafBlocksForTest(t, path)
	}
	if before["/search-internal"] || !before["/none"] {
		t.Fatalf("before: %v", before)
	}

	for run := 1; run <= 2; run++ {
		if err := ImportWAFRuleAssetsStorage(); err != nil {
			t.Fatal(err)
		}
		state, err := store.loadWAFExclusions()
		if err != nil || len(state.Document.Exclusions) != 2 || state.Document.NextID != wafexclusion.MinID+2 {
			t.Fatalf("run %d: %+v %v", run, state, err)
		}
		if e := state.Document.Exclusions[0]; e.PathMatch != wafexclusion.PathPrefix || e.ProposalID != "fp-1" || e.CreatedAt.IsZero() || !e.ExpiresAt.IsZero() {
			t.Fatalf("run %d: %+v", run, e)
		}
		raw, _, _, _, err := loadEditableWAFRuleAsset(config.DefaultBaseRuleAssetPath)
		if err != nil || string(raw) != exclusionRulesForTest {
			t.Fatalf("run %d: rule file %q %v", run, raw, err)
		}
		if err := waf.ReloadBaseWAF(); err != nil {
			t.Fatal(err)
		}
		for path, want := range before {
			if got := wafBlocksForTest(t, path); got != want {
				t.Errorf("run %d: %s blocked=%v, before the import %v", run, path, got, want)
			}
		}
	}

	// A list that has the exclusion with an expiry keeps it. A disabled file has no effect.
	state, _ := store.loadWAFExclusions()
	withExpiry := state.Document.Exclusions[0]
	withExpiry.ExpiresAt = time.Now().Add(time.Hour)
	doc, err := state.Document.Replace(withExpiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.saveWAFExclusions(state, doc, configVersionSourceApply, "a", "test"); err != nil {
		t.Fatal(err)
	}
	writeRuleAssetForTest(t, store, fileExclusionForTest(old, "fp-1"), false)
	if err := ImportWAFRuleAssetsStorage(); err != nil {
		t.Fatal(err)
	}
	writeRuleAssetForTest(t, store, fileExclusionForTest(exclusionForTest("/disabled", wafexclusion.PathPrefix, 942100), "fp-4"), true)
	if err := ImportWAFRuleAssetsStorage(); err != nil {
		t.Fatal(err)
	}
	state, err = store.loadWAFExclusions()
	if err != nil || len(state.Document.Exclusions) != 2 || state.Document.Exclusions[0].ExpiresAt.IsZero() {
		t.Fatalf("after the other imports: %+v %v", state, err)
	}

	// The text in the file has no expiry. It must not bring back what has expired.
	expired := state.Document.Exclusions[0]
	expired.ExpiresAt = time.Now().Add(-time.Hour)
	if doc, err = state.Document.Replace(expired); err != nil {
		t.Fatal(err)
	}
	if _, err := store.saveWAFExclusions(state, doc, configVersionSourceApply, "a", "test"); err != nil {
		t.Fatal(err)
	}
	writeRuleAssetForTest(t, store, fileExclusionForTest(old, "fp-1"), false)
	if err := ImportWAFRuleAssetsStorage(); err != nil {
		t.Fatal(err)
	}
	state, err = store.loadWAFExclusions()
	if err != nil || len(state.Document.Exclusions) != 2 || state.Document.Exclusions[0].ID != expired.ID || !state.Document.Exclusions[0].Expired(time.Now()) || !wafBlocksForTest(t, "/search") {
		t.Fatalf("an expired exclusion came back: %+v %v", state, err)
	}
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) {
	f(p)
	return len(p), nil
}

// Another process changes the list while the import moves the exclusions of the file.
func TestImportTriesAgainAfterAConflictInTheExclusions(t *testing.T) {
	store := setupExclusionsForTest(t)
	root := t.TempDir()
	t.Setenv("WAF_RULE_ASSET_FS_ROOT", root)
	config.CRSSetupFile, config.CRSRulesDir = "", ""
	seed := filepath.Join(root, filepath.FromSlash(config.DefaultBaseRuleAssetPath))
	if err := os.MkdirAll(filepath.Dir(seed), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seed, []byte(exclusionRulesForTest), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, body := applyExclusionForTest(t, exclusionForTest("/first", wafexclusion.PathExact, 942100), nil); status != http.StatusOK {
		t.Fatal(body)
	}
	state, err := store.loadWAFExclusions()
	if err != nil {
		t.Fatal(err)
	}
	setETag := func(etag string) {
		if _, err := store.exec(`UPDATE config_domains SET current_etag = ? WHERE domain = ?`, etag, wafExclusionsConfigDomain); err != nil {
			t.Error(err)
		}
	}
	// The score rule cannot be moved, so every attempt writes a line to the log before it
	// reads the list.
	score := strings.Replace(fileExclusionForTest(exclusionForTest("/score", wafexclusion.PathPrefix, 942100), "fp-2"), "=942100;", "=949110;", 1)
	writeRuleAssetForTest(t, store, fileExclusionForTest(exclusionForTest("/search", wafexclusion.PathPrefix, 942100), "fp-1")+score, false)
	setETag("changed by another process")
	attempts := 0
	log.SetOutput(writerFunc(func(line []byte) {
		if bytes.Contains(line, []byte("cannot be moved")) {
			if attempts++; attempts == 2 {
				setETag(state.ETag)
			}
		}
	}))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if err := ImportWAFRuleAssetsStorage(); err != nil || attempts != 2 {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
	if state, err = store.loadWAFExclusions(); err != nil || len(state.Document.Exclusions) != 2 {
		t.Fatalf("list: %+v %v", state, err)
	}
}

// Without fp_tuner.model, the list and the audit log name the model that judged.
func TestFPTunerRecordsTheDefaultModel(t *testing.T) {
	store := setupExclusionsForTest(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"stop_reason":"end_turn","content":[{"type":"text","text":"{\"reason\":\"r\",\"decision\":\"proposal\",\"confidence\":0.9,\"title\":\"t\",\"summary\":\"s\"}"}]}`)
	}))
	defer srv.Close()
	config.FPTunerProvider, config.FPTunerModel, config.FPTunerEndpoint = fptunerllm.ProviderClaude, "", srv.URL
	config.FPTunerTimeout, config.FPTunerRequireApproval = 5*time.Second, true
	propose := func(variable string) map[string]any {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"event": map[string]any{"scheme": "http", "host": "a.example", "path": "/search", "rule_id": 942100, "matched_variable": variable, "matched_value": "blocked"}})
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		ProposeFPTuning(c)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("propose: %d %s", rec.Code, rec.Body.String())
		}
		return out
	}
	proposed := propose("ARGS:q")
	apply := map[string]any{"proposal": proposed["proposal"], "simulate": false, "approval_token": proposed["approval"].(map[string]any)["token"]}
	if status, body := exclusionAPI(t, http.MethodPost, "/fp-tuner/apply", "", apply); status != http.StatusOK {
		t.Fatalf("apply: %d %v", status, body)
	}
	state, err := store.loadWAFExclusions()
	if err != nil || len(state.Document.Exclusions) != 1 || state.Document.Exclusions[0].Model != fptunerllm.DefaultClaudeModel {
		t.Fatalf("list: %+v %v", state, err)
	}
	// No model sees the value of a credential, so none is named.
	propose("ARGS:password")
	raw, err := os.ReadFile(config.FPTunerAuditFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("audit log: %s", raw)
	}
	for i, want := range []bool{true, true, false} {
		if strings.Contains(lines[i], `"model":"`+fptunerllm.DefaultClaudeModel+`"`) != want {
			t.Errorf("line %d, model expected %v: %s", i+1, want, lines[i])
		}
	}
}

func TestAdoptMovesTheExclusionsOfRuleFiles(t *testing.T) {
	store := setupExclusionsForTest(t)
	old := exclusionForTest("/search", wafexclusion.PathPrefix, 942100)
	writeRuleAssetForTest(t, store, fileExclusionForTest(old, "fp-1"), false)
	_, list := exclusionAPI(t, http.MethodGet, "/fp-tuner/exclusions", "", nil)
	found := list["in_rule_files"].([]any)
	if len(found) != 1 || found[0].(map[string]any)["file"] != config.DefaultBaseRuleAssetPath || found[0].(map[string]any)["path"] != "/search" {
		t.Fatalf("list: %v", list)
	}
	if status, body := exclusionAPI(t, http.MethodPost, "/fp-tuner/exclusions:adopt", "old", nil); status != http.StatusConflict {
		t.Fatalf("old ETag: %d %v", status, body)
	}
	status, body := exclusionAPI(t, http.MethodPost, "/fp-tuner/exclusions:adopt", "", nil)
	if status != http.StatusOK || body["moved"] != float64(1) {
		t.Fatalf("adopt: %d %v", status, body)
	}
	_, list = exclusionAPI(t, http.MethodGet, "/fp-tuner/exclusions", "", nil)
	if len(list["in_rule_files"].([]any)) != 0 || len(list["exclusions"].([]any)) != 1 || list["etag"] != body["etag"] {
		t.Fatalf("list: %v", list)
	}
	if wafBlocksForTest(t, "/search-internal") || !wafBlocksForTest(t, "/other") {
		t.Error("the scope changed")
	}
	if status, body := exclusionAPI(t, http.MethodPost, "/fp-tuner/exclusions:adopt", "", nil); status != http.StatusOK || body["moved"] != float64(0) {
		t.Errorf("again: %d %v", status, body)
	}

	// The WAF refuses the exclusion: both the file and the list are as before.
	state, _ := store.loadWAFExclusions()
	clash := fmt.Sprintf("SecAction \"id:%d,phase:1,pass,nolog\"\n", state.Document.NextID)
	writeRuleAssetForTest(t, store, clash+fileExclusionForTest(exclusionForTest("/new", wafexclusion.PathPrefix, 942100), "fp-2"), false)
	if status, body := exclusionAPI(t, http.MethodPost, "/fp-tuner/exclusions:adopt", "", nil); status != http.StatusInternalServerError {
		t.Fatalf("clash: %d %v", status, body)
	}
	after, err := store.loadWAFExclusions()
	raw, _, _, _, rawErr := loadEditableWAFRuleAsset(config.DefaultBaseRuleAssetPath)
	if err != nil || rawErr != nil || len(after.Document.Exclusions) != 1 || !strings.Contains(string(raw), "/new") {
		t.Fatalf("after the rollback: %+v %v %q", after, err, raw)
	}
}
