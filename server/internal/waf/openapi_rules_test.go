package waf

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"tukuyomi/internal/config"
	"tukuyomi/internal/openapirules"
)

// These tests load rules generated from an OpenAPI description the way a
// gateway loads a Center bundle: through the rule asset composition, with
// the generated file in the CRS rules directory so that it runs before the
// CRS rules, and the body schema in the rule asset file system.

const (
	oasTestCRSSetup  = "rules/crs/crs-setup.conf"
	oasTestCRSRules  = "rules/crs/rules"
	oasTestRulesPath = "rules/crs/rules/REQUEST-900-TUKUYOMI-OPENAPI-device-api.conf"
	oasTestAssetDir  = "rules/tukuyomi-openapi/device-api"
	oasTestAPIKey    = "k"
	oasTestDeviceID  = "123e4567-e89b-12d3-a456-426614174000"
)

func generateOpenAPITestRules(t *testing.T, mode string) *openapirules.Output {
	t.Helper()
	return generateOpenAPITestRulesFrom(t, "device-api.yaml", mode)
}

func generateOpenAPITestRulesFrom(t *testing.T, file, mode string) *openapirules.Output {
	t.Helper()
	spec, err := os.ReadFile("../openapirules/testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	out, err := openapirules.Generate(openapirules.Input{
		Files:     []openapirules.File{{Path: file, Data: spec}},
		Overrides: []byte("policy:\n  mode: " + mode + "\n"),
		Options:   openapirules.Options{AssetDir: oasTestAssetDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func openAPITestEngine(t *testing.T, out *openapirules.Output) corazaEngine {
	t.Helper()
	assets := []RuleAsset{
		{Path: oasTestCRSSetup, Kind: ruleAssetKindCRSSetup, Raw: []byte("SecRuleEngine On\n")},
		{Path: oasTestRulesPath, Kind: ruleAssetKindCRSAsset, Raw: out.Conf},
		// Stands in for a CRS rule: it rejects any argument equal to "42"
		// or "zz".
		{Path: oasTestCRSRules + "/REQUEST-942-TEST.conf", Kind: ruleAssetKindCRSAsset, Raw: []byte(
			`SecRule ARGS "@rx \A(?:42|zz)\z" "id:942999,phase:2,deny,status:403,log,tag:'OWASP_CRS',tag:'attack-sqli'"` + "\n")},
		{Path: "tukuyomi.conf", Kind: ruleAssetKindBase, Raw: []byte("SecRequestBodyAccess On\n")},
	}
	for _, s := range out.Schemas {
		assets = append(assets, RuleAsset{Path: s.Path, Kind: ruleAssetKindCRSAsset, Raw: s.Data})
	}
	bundle := RuleAssetBundle{Assets: assets}
	files, err := composeInitialRuleFilesFromAssets(bundle, "tukuyomi.conf", true, oasTestCRSSetup, oasTestCRSRules, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{oasTestCRSSetup, oasTestRulesPath, oasTestCRSRules + "/REQUEST-942-TEST.conf", "tukuyomi.conf"}
	if strings.Join(files, ",") != strings.Join(want, ",") {
		t.Fatalf("rule files = %v, want %v", files, want)
	}
	w, err := buildWAFWithRoot(files, newMemoryRuleFS(bundle.Assets))
	if err != nil {
		t.Fatalf("load generated rules: %v", err)
	}
	return corazaEngine{w: w}
}

type oasCase struct {
	name        string
	method      string
	target      string
	contentType string
	body        string
	chunked     bool
	noLength    bool
	noAPIKey    bool
	status      int
	// check names the lock key of the rule that must reject the request.
	check string
}

func (c oasCase) request() *http.Request {
	method := c.method
	if method == "" {
		method = http.MethodGet
	}
	var req *http.Request
	if c.body != "" {
		req = httptest.NewRequest(method, "http://device.example.com"+c.target, strings.NewReader(c.body))
	} else {
		req = httptest.NewRequest(method, "http://device.example.com"+c.target, nil)
	}
	if c.contentType != "" {
		req.Header.Set("Content-Type", c.contentType)
	}
	if !c.noAPIKey {
		req.Header.Set("X-Api-Key", oasTestAPIKey)
	}
	req.Header.Set("X-Device-Id", oasTestDeviceID)
	if c.chunked {
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
	}
	if c.noLength {
		// HTTP/2 and HTTP/3 requests may come without Content-Length and
		// without Transfer-Encoding.
		req.ContentLength = -1
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
	}
	return req
}

func oasCases() []oasCase {
	user := `{"name":"ann"}`
	bigUser := `{"name":"ann","tags":["` + strings.Repeat("a", 9000) + `"]}`
	return []oasCase{
		{name: "declared request passes", target: "/api/v1/users/7?limit=10&fields=a,b"},
		{name: "HEAD follows GET", method: http.MethodHead, target: "/api/v1/users/7"},
		{name: "path outside the scope is untouched", target: "/static/app.js?x=1"},
		{name: "path parameter of the wrong type", target: "/api/v1/users/abc", status: 400, check: "op GET /users/{id} | path:id | value"},
		{name: "integer below its minimum", target: "/api/v1/users/0", status: 400, check: "op GET /users/{id} | path:id | minimum"},
		{name: "line break cannot hide a payload", target: "/api/v1/users/7?limit=1%0Aselect", status: 400, check: "op GET /users/{id} | query:limit | value"},
		{name: "unknown query parameter", target: "/api/v1/users/7?debug=1", status: 400, check: "op GET /users/{id} | unknown_query"},
		{name: "query parameter twice", target: "/api/v1/users/7?limit=1&limit=2", status: 400, check: "op GET /users/{id} | duplicate"},
		{name: "query parameter too long", target: "/api/v1/users/7?fields=" + strings.Repeat("a", 65), status: 400, check: "op GET /users/{id} | query:fields | max_length"},
		{name: "missing credentials", target: "/api/v1/users/7", noAPIKey: true, status: 400, check: "op GET /users/{id} | security"},
		{name: "longer path is not a match", target: "/api/v1/users/7/extra", status: 404, check: "global | unknown_endpoint"},
		{name: "unknown endpoint", target: "/api/v1/nothing", status: 404, check: "global | unknown_endpoint"},
		{name: "method not allowed", method: http.MethodDelete, target: "/api/v1/users/me", status: 405, check: "path /users/me | method_not_allowed"},
		{name: "fixed path wins over the template", target: "/api/v1/users/me"},
		{name: "partial template", target: "/api/v1/files/report.json"},
		{name: "partial template value checked", target: "/api/v1/files/a.b.json", status: 400, check: "op GET /files/{name}.json | path:name | pattern"},
		{name: "JSON body passes", method: http.MethodPost, target: "/api/v1/users", contentType: "application/json", body: user},
		{name: "wrong content type", method: http.MethodPost, target: "/api/v1/users", contentType: "text/plain", body: user, status: 415, check: "op POST /users | body | content_type"},
		{name: "declared body too large", method: http.MethodPost, target: "/api/v1/users", contentType: "application/json", body: bigUser, status: 413, check: "op POST /users | body | size"},
		// Coraza 3.8.1 (tukuyomi 1.7.0 Gateways) leaves REQUEST_BODY_LENGTH
		// at 0 for JSON; there the size_json check answers instead.
		{name: "chunked body too large", method: http.MethodPost, target: "/api/v1/users", contentType: "application/json", body: bigUser, chunked: true, status: 413, check: "op POST /users | body | size"},
		{name: "body against its schema", method: http.MethodPost, target: "/api/v1/users", contentType: "application/json", body: `{"name":"ann","role":"admin"}`, status: 400, check: "op POST /users | body | schema"},
		{name: "required body missing", method: http.MethodPost, target: "/api/v1/users", status: 400, check: "op POST /users | body | required"},
		{name: "form body passes", method: http.MethodPut, target: "/api/v1/devices/" + oasTestDeviceID + "/settings?mode=eco", contentType: "application/x-www-form-urlencoded", body: "interval=10&label=x"},
		{name: "form field of the wrong type", method: http.MethodPut, target: "/api/v1/devices/" + oasTestDeviceID + "/settings?mode=eco", contentType: "application/x-www-form-urlencoded", body: "interval=ten", status: 400, check: "op PUT /devices/{device-id}/settings | form form:interval | value"},
		{name: "missing form field", method: http.MethodPut, target: "/api/v1/devices/" + oasTestDeviceID + "/settings?mode=eco", contentType: "application/x-www-form-urlencoded", body: "label=x", status: 400, check: "op PUT /devices/{device-id}/settings | form | required"},
		{name: "JSON body without a content type", method: http.MethodPost, target: "/api/v1/users", body: user, status: 415, check: "op POST /users | body | content_type_missing"},
		{name: "unknown form field", method: http.MethodPut, target: "/api/v1/devices/" + oasTestDeviceID + "/settings?mode=eco", contentType: "application/x-www-form-urlencoded", body: "interval=10&admin=1", status: 400, check: "op PUT /devices/{device-id}/settings | form | unknown"},
		{name: "enum", method: http.MethodPut, target: "/api/v1/devices/" + oasTestDeviceID + "/settings?mode=turbo", contentType: "application/x-www-form-urlencoded", body: "interval=10", status: 400, check: "op PUT /devices/{device-id}/settings | query:mode | value"},
		{name: "doubled slashes are normalised", target: "/api/v1//users/abc", status: 400, check: "op GET /users/{id} | path:id | value"},
		{name: "dot segments are normalised", target: "/api/v1/x/../nothing", status: 404, check: "global | unknown_endpoint"},
		// Coraza 3.8.1 cuts a path parameter at a decoded "?", 3.8.2 does
		// not; the path rule leaves such a path out on both.
		{name: "encoded question mark in a path parameter", target: "/api/v1/users/1%3F2", status: 404, check: "global | unknown_endpoint"},
		// An encoded slash or backslash makes the template match (decoded path)
		// and the extraction of the parameters (raw path) disagree.
		{name: "encoded slash in the fixed part", target: "/api%2fv1/users/abc", status: 404, check: "global | encoded_separator"},
		{name: "encoded slash in the fixed part, upper case", target: "/api/v1%2Fusers/abc", status: 404, check: "global | encoded_separator"},
		{name: "encoded slash before the value", target: "/api/v1/users%2f7", status: 404, check: "global | encoded_separator"},
		{name: "encoded slash after the value", target: "/api/v1/users/7%2f", status: 404, check: "global | encoded_separator"},
		{name: "encoded backslash after the value", target: "/api/v1/users/7%5c", status: 404, check: "global | encoded_separator"},
		{name: "encoded slash in the scope of a valid path", target: "/api%2Fv1/users/me", status: 404, check: "global | encoded_separator"},
		// The query is not the path: the value is judged by its own check.
		{name: "encoded slash in the query only", target: "/api/v1/users/7?limit=10&fields=a%2Fb", status: 400, check: "op GET /users/{id} | query:fields | pattern"},
		{name: "encoded slash outside the scope", target: "/static/a%2fb"},
		{name: "HTTP/2 body without Content-Length passes", method: http.MethodPost, target: "/api/v1/users", contentType: "application/json", body: user, noLength: true},
		// Coraza 3.8.1 answers 400 from the parse_error check: it does not
		// count the bytes of a JSON body that it cannot parse.
		{name: "body beyond the inspection limit is rejected", method: http.MethodPost, target: "/api/v1/users", contentType: "application/json", body: `{"name":"ann","role":"` + strings.Repeat("a", 20*1024) + `"}`, noLength: true, status: 413, check: "op POST /users | body | size"},
		{name: "renamed path parameter", method: http.MethodPut, target: "/api/v1/devices/not-a-uuid/settings?mode=eco", contentType: "application/x-www-form-urlencoded", body: "interval=10", status: 400, check: "op PUT /devices/{device-id}/settings | path:device-id | value"},
	}
}

func lockIDs(t *testing.T, out *openapirules.Output) map[string]int {
	t.Helper()
	l, err := openapirules.ParseLock(out.Lock)
	if err != nil {
		t.Fatal(err)
	}
	return l.Rules
}

func openAPIRuleIDs(d Decision) []int {
	var ids []int
	for _, m := range d.Matches {
		for _, tag := range m.Tags {
			if tag == openapirules.RuleTag {
				ids = append(ids, m.RuleID)
				break
			}
		}
	}
	return ids
}

func TestGeneratedOpenAPIRulesEnforce(t *testing.T) {
	setRequestBodyPolicy(t, config.WAFRequestBodyModeEnforce, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
	out := generateOpenAPITestRules(t, openapirules.ModeEnforce)
	engine := openAPITestEngine(t, out)
	ids := lockIDs(t, out)

	for _, c := range oasCases() {
		t.Run(c.name, func(t *testing.T) {
			d, err := engine.InspectRequest(c.request())
			if err != nil {
				t.Fatalf("inspect: %v", err)
			}
			if c.status == 0 {
				if d.Interruption != nil {
					t.Fatalf("rejected by rule %d with %d; matches %v", d.Interruption.RuleID, d.Interruption.Status, openAPIRuleIDs(d))
				}
				return
			}
			if d.Interruption == nil {
				t.Fatalf("not rejected, want %d by %s; matches %v", c.status, c.check, openAPIRuleIDs(d))
			}
			if d.Interruption.Status != c.status {
				t.Fatalf("status = %d by rule %d, want %d", d.Interruption.Status, d.Interruption.RuleID, c.status)
			}
			if want := ids[c.check]; want == 0 || d.Interruption.RuleID != want {
				t.Fatalf("rejected by rule %d, want %s (%d)", d.Interruption.RuleID, c.check, want)
			}
		})
	}
}

// TestGeneratedOpenAPIRulesDetect checks that detect mode logs the same
// first violation that enforce mode rejects, and rejects nothing itself.
func TestGeneratedOpenAPIRulesDetect(t *testing.T) {
	setRequestBodyPolicy(t, config.WAFRequestBodyModeEnforce, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
	out := generateOpenAPITestRules(t, openapirules.ModeDetect)
	engine := openAPITestEngine(t, out)
	ids := lockIDs(t, out)

	for _, c := range oasCases() {
		t.Run(c.name, func(t *testing.T) {
			d, err := engine.InspectRequest(c.request())
			if err != nil {
				t.Fatalf("inspect: %v", err)
			}
			if d.Interruption != nil {
				t.Fatalf("detect mode rejected with %d by rule %d", d.Interruption.Status, d.Interruption.RuleID)
			}
			got := openAPIRuleIDs(d)
			if c.status == 0 {
				if len(got) != 0 {
					t.Fatalf("logged %v for a valid request", got)
				}
				return
			}
			if len(got) == 0 || got[0] != ids[c.check] {
				t.Fatalf("first logged rule = %v, want %s (%d)", got, c.check, ids[c.check])
			}
		})
	}
}

// TestGeneratedOpenAPIRulesExcludeCheckedValuesFromCRS checks that a value
// proven to be an integer is left out of the CRS rules, and that the
// exclusion does not apply when any check failed.
func TestGeneratedOpenAPIRulesExcludeCheckedValuesFromCRS(t *testing.T) {
	for _, mode := range []string{openapirules.ModeEnforce, openapirules.ModeDetect} {
		t.Run(mode, func(t *testing.T) {
			out := generateOpenAPITestRules(t, mode)
			engine := openAPITestEngine(t, out)
			for _, c := range []struct {
				target string
				body   string
				crs    bool
			}{
				{target: "/api/v1/users/42?limit=42"},
				{target: "/api/v1/users/42?limit=42&fields=a", crs: false},
				// "fields" is a free string, so the CRS keeps checking it.
				{target: "/api/v1/users/7?fields=zz", crs: true},
			} {
				req := oasCase{target: c.target}.request()
				d, err := engine.InspectRequest(req)
				if err != nil {
					t.Fatal(err)
				}
				hit := d.Interruption != nil && d.Interruption.RuleID == 942999
				if hit != c.crs {
					t.Fatalf("%s: CRS rule hit = %v, want %v", c.target, hit, c.crs)
				}
			}
			if mode != openapirules.ModeDetect {
				return
			}
			// In detect mode a failed check does not reject, so the
			// exclusion must not apply either.
			for _, target := range []string{"/api/v1/users/42?debug=42", "/api/v1/users/42?id=42"} {
				d, err := engine.InspectRequest(oasCase{target: target}.request())
				if err != nil {
					t.Fatal(err)
				}
				if d.Interruption == nil || d.Interruption.RuleID != 942999 {
					t.Fatalf("%s: the CRS rule must still apply after a failed check, got %+v", target, d.Interruption)
				}
			}
			// A form field of the same name, in any case, on an operation
			// without a body keeps the CRS checks. Coraza lower-cases
			// "\u0130d" to "id" too.
			for _, body := range []string{"id=42", "ID=42", "\u0130d=42"} {
				req := httptest.NewRequest(http.MethodGet, "http://device.example.com/api/v1/users/7", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("X-Api-Key", oasTestAPIKey)
				req.Header.Set("X-Device-Id", oasTestDeviceID)
				d, err := engine.InspectRequest(req)
				if err != nil {
					t.Fatal(err)
				}
				if d.Interruption == nil || d.Interruption.RuleID != 942999 {
					t.Fatalf("form field %s: the CRS rule must still apply, got %+v", body, d.Interruption)
				}
			}
		})
	}
}

// TestGeneratedOpenAPIBodyRulesFollowTheBodyMode documents that a request
// body check only rejects when the WAF request body mode is enforce, as with
// every other rule that looks at the body.
func TestGeneratedOpenAPIBodyRulesFollowTheBodyMode(t *testing.T) {
	setRequestBodyPolicy(t, config.WAFRequestBodyModeDetect, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
	out := generateOpenAPITestRules(t, openapirules.ModeEnforce)
	engine := openAPITestEngine(t, out)
	req := oasCase{method: http.MethodPost, target: "/api/v1/users", contentType: "application/json", body: `{"name":"ann","role":"admin"}`}.request()
	d, err := engine.InspectRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if d.Interruption != nil {
		t.Fatalf("body detect mode rejected: %+v", d.Interruption)
	}
	if d.RequestBody.DryRun == nil || d.RequestBody.DryRun.Status != 400 {
		t.Fatalf("dry run = %+v, want the schema rejection", d.RequestBody.DryRun)
	}
	if fmt.Sprint(d.RequestBody.DryRun.RuleID) != fmt.Sprint(lockIDs(t, out)["op POST /users | body | schema"]) {
		t.Fatalf("dry run rule = %d", d.RequestBody.DryRun.RuleID)
	}
}

func TestGeneratedOpenAPIRulesUndeclaredBody(t *testing.T) {
	spec, err := os.ReadFile("../openapirules/testdata/device-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const target = "/api/v1/users/7"
	const check = "op GET /users/{id} | undeclared_body"
	for _, tc := range []struct {
		name, overrides string
		reject, log     bool
	}{
		{"default", "", false, true},
		{"enforce", "policy: {mode: enforce}", true, true},
		{"log", "policy: {mode: enforce, undeclared_body: log}", false, true},
		{"pass", "policy: {mode: enforce, undeclared_body: pass}", false, false},
		{"operation", "operations:\n  GET /users/{id}: {enforce: enforce}", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := openapirules.Generate(openapirules.Input{
				Files:     []openapirules.File{{Path: "device-api.yaml", Data: spec}},
				Overrides: []byte(tc.overrides),
				Options:   openapirules.Options{AssetDir: oasTestAssetDir},
			})
			if err != nil {
				t.Fatal(err)
			}
			engine := openAPITestEngine(t, out)
			want := lockIDs(t, out)[check]
			for _, c := range []struct {
				bodyMode string
				major    int
				oasCase
			}{
				{"enforce", 1, oasCase{name: "zero length", target: target}},
				{"enforce", 1, oasCase{name: "Content-Length", target: target, body: "x"}},
				{"off", 1, oasCase{name: "chunked", target: target, body: "x", chunked: true}},
				{"enforce", 1, oasCase{name: "HEAD follows GET", method: "HEAD", target: target, body: "x"}},
				{"detect", 2, oasCase{name: "HTTP/2", target: target, body: "{}", contentType: "application/json"}},
				{"off", 3, oasCase{name: "HTTP/3", target: target, body: "x", contentType: "application/octet-stream"}},
			} {
				t.Run(c.name, func(t *testing.T) {
					setRequestBodyPolicy(t, c.bodyMode, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
					req := c.request()
					if c.major >= 2 {
						req.Proto, req.ProtoMajor, req.ProtoMinor = fmt.Sprintf("HTTP/%d.0", c.major), c.major, 0
						req.ContentLength = -1
					}
					if c.body == "" {
						req.Header.Set("Content-Length", "0")
					}
					d, err := engine.InspectRequest(req)
					if err != nil {
						t.Fatal(err)
					}
					if tc.reject && c.body != "" {
						if d.Interruption == nil || d.Interruption.RuleID != want || d.Interruption.Status != 400 {
							t.Fatalf("got %+v, want 400 by %s (%d)", d.Interruption, check, want)
						}
					} else if d.Interruption != nil {
						t.Fatalf("unexpected rejection: %+v", d.Interruption)
					}
					got := openAPIRuleIDs(d)
					if tc.log && c.body != "" {
						if len(got) != 1 || got[0] != want {
							t.Fatalf("logged %v, want %s (%d)", got, check, want)
						}
					} else if len(got) != 0 {
						t.Fatalf("logged %v", got)
					}
				})
			}
		})
	}
}

// oasEdgeCase is a request to testdata/edge-api.yaml.
type oasEdgeCase struct {
	name        string
	method      string
	target      string
	contentType string
	body        string
	header      string
	// length is the Content-Length header; "" leaves it out.
	length  string
	chunked bool
	http2   bool
	status  int
	check   string
}

func (c oasEdgeCase) request() *http.Request {
	var req *http.Request
	if c.body != "" {
		req = httptest.NewRequest(c.method, "http://device.example.com"+c.target, strings.NewReader(c.body))
	} else {
		req = httptest.NewRequest(c.method, "http://device.example.com"+c.target, nil)
	}
	if c.contentType != "" {
		req.Header.Set("Content-Type", c.contentType)
	}
	if c.header != "" {
		req.Header.Set(c.header, "k")
	}
	if c.length != "" {
		req.Header.Set("Content-Length", c.length)
	} else if c.body != "" {
		req.ContentLength = -1
	}
	if c.chunked {
		req.TransferEncoding = []string{"chunked"}
	}
	if c.http2 {
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
	}
	return req
}

func multipartBody(size int) (contentType, body string) {
	const boundary = "edge"
	return "multipart/form-data; boundary=" + boundary,
		"--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n" +
			strings.Repeat("a", size) + "\r\n--" + boundary + "--\r\n"
}

// TestGeneratedOpenAPIRulesEdgeCases covers bodies whose type, length or
// presence the WAF cannot read from one header, paths that overlap inside a
// segment, and the CRS exclusion next to chained checks.
func TestGeneratedOpenAPIRulesEdgeCases(t *testing.T) {
	const valid, invalid = `{"name":"ann"}`, `{"name":"ann","role":"admin"}`
	multipartType, small := multipartBody(16)
	_, large := multipartBody(12000)
	cases := []struct {
		bodyMode string
		oasEdgeCase
	}{
		{"enforce", oasEdgeCase{name: "optional body without a content type", method: "POST", target: "/api/notes", body: invalid, length: "29", status: 415, check: "op POST /notes | body | content_type_missing"}},
		{"enforce", oasEdgeCase{name: "optional chunked body without a content type", method: "POST", target: "/api/notes", body: invalid, chunked: true, status: 415, check: "op POST /notes | body | content_type_missing"}},
		{"enforce", oasEdgeCase{name: "required HTTP/2 body without a content type", method: "POST", target: "/api/items/1", body: invalid, http2: true, status: 415, check: "op POST /items/{id} | body | content_type_missing"}},
		{"enforce", oasEdgeCase{name: "optional body left out", method: "POST", target: "/api/notes"}},
		{"enforce", oasEdgeCase{name: "optional body left out with a zero length", method: "POST", target: "/api/notes", length: "0"}},
		{"enforce", oasEdgeCase{name: "required body left out", method: "POST", target: "/api/items/1", contentType: "application/json", status: 400, check: "op POST /items/{id} | body | required"}},
		{"enforce", oasEdgeCase{name: "JSON body that cannot be parsed", method: "POST", target: "/api/items/1", contentType: "application/json", body: `{"name":"ann"`, length: "13", status: 400, check: "op POST /items/{id} | body | parse_error"}},
		{"enforce", oasEdgeCase{name: "required body left out on HTTP/2", method: "POST", target: "/api/items/1", contentType: "application/json", length: "0", http2: true, status: 400, check: "op POST /items/{id} | body | required"}},
		{"enforce", oasEdgeCase{name: "upload of a type the WAF does not read on HTTP/2", method: "POST", target: "/api/uploads", contentType: "application/octet-stream", body: "abc", http2: true}},
		{"enforce", oasEdgeCase{name: "multipart upload on HTTP/2", method: "POST", target: "/api/uploads", contentType: multipartType, body: small, http2: true}},
		{"enforce", oasEdgeCase{name: "large multipart upload without a length", method: "POST", target: "/api/uploads", contentType: multipartType, body: large, http2: true, status: 413, check: "op POST /uploads | body | size"}},
		{"off", oasEdgeCase{name: "body inspection off, JSON on HTTP/2", method: "POST", target: "/api/items/1", contentType: "application/json", body: valid, http2: true}},
		{"off", oasEdgeCase{name: "body inspection off, form", method: "POST", target: "/api/forms", contentType: "application/x-www-form-urlencoded", body: "count=1", length: "7"}},
		{"enforce", oasEdgeCase{name: "longer fixed text in a segment wins", method: "POST", target: "/api/files/a:cancel"}},
		{"enforce", oasEdgeCase{name: "shorter path still matches", method: "GET", target: "/api/files/a"}},
		{"enforce", oasEdgeCase{name: "checked value next to a required body is left out of the CRS", method: "POST", target: "/api/items/42", contentType: "application/json", body: valid, length: "14"}},
		{"enforce", oasEdgeCase{name: "checked value with the second credential is left out of the CRS", method: "GET", target: "/api/search?id=42", header: "X-Second"}},
		{"enforce", oasEdgeCase{name: "neither credential", method: "GET", target: "/api/search?id=42", status: 400, check: "op GET /search | security"}},
	}
	enforce := generateOpenAPITestRulesFrom(t, "edge-api.yaml", openapirules.ModeEnforce)
	detect := generateOpenAPITestRulesFrom(t, "edge-api.yaml", openapirules.ModeDetect)
	engine, detectEngine := openAPITestEngine(t, enforce), openAPITestEngine(t, detect)
	ids := lockIDs(t, enforce)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setRequestBodyPolicy(t, c.bodyMode, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
			d, err := engine.InspectRequest(c.request())
			if err != nil {
				t.Fatal(err)
			}
			want := ids[c.check]
			switch {
			case c.status == 0 && d.Interruption != nil:
				t.Fatalf("rejected by rule %d with %d", d.Interruption.RuleID, d.Interruption.Status)
			case c.status != 0 && (want == 0 || d.Interruption == nil || d.Interruption.RuleID != want || d.Interruption.Status != c.status):
				t.Fatalf("got %+v, want %d by %s (%d)", d.Interruption, c.status, c.check, want)
			}

			d, err = detectEngine.InspectRequest(c.request())
			if err != nil {
				t.Fatal(err)
			}
			if c.status == 0 {
				if d.Interruption != nil || len(openAPIRuleIDs(d)) != 0 {
					t.Fatalf("detect mode: got %+v, logged %v for a valid request", d.Interruption, openAPIRuleIDs(d))
				}
				return
			}
			if got := openAPIRuleIDs(d); len(got) == 0 || got[0] != want {
				t.Fatalf("detect mode logged %v, want %s (%d) first", got, c.check, want)
			}
		})
	}
}

func TestGeneratedOpenAPIRulesRequireContentLength(t *testing.T) {
	spec, err := os.ReadFile("../openapirules/testdata/edge-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const overrides = `
operations:
  POST /uploads:
    body: {max_bytes: 3, require_content_length: true}
  POST /notes:
    body: {require_content_length: true}
`
	for _, mode := range []string{openapirules.ModeEnforce, openapirules.ModeDetect} {
		out, err := openapirules.Generate(openapirules.Input{
			Files:     []openapirules.File{{Path: "edge-api.yaml", Data: spec}},
			Overrides: []byte("policy:\n  mode: " + mode + "\n" + overrides),
			Options:   openapirules.Options{AssetDir: oasTestAssetDir},
		})
		if err != nil {
			t.Fatal(err)
		}
		engine := openAPITestEngine(t, out)
		ids := lockIDs(t, out)
		for _, c := range []struct {
			bodyMode string
			oasEdgeCase
		}{
			{"enforce", oasEdgeCase{name: "at limit", method: "POST", target: "/api/uploads", contentType: "application/octet-stream", body: "abc", length: "3"}},
			{"off", oasEdgeCase{name: "over limit", method: "POST", target: "/api/uploads", contentType: "application/octet-stream", body: "abcd", length: "4", status: 413, check: "op POST /uploads | body | size"}},
			{"off", oasEdgeCase{name: "no length", method: "POST", target: "/api/uploads", contentType: "application/octet-stream", body: "abc", status: 411, check: "op POST /uploads | body | require_content_length"}},
			{"detect", oasEdgeCase{name: "JSON without length", method: "POST", target: "/api/notes", contentType: "application/json", body: "{}", status: 411, check: "op POST /notes | body | require_content_length"}},
			{"enforce", oasEdgeCase{name: "no length or type", method: "POST", target: "/api/notes", body: "{}", status: 411, check: "op POST /notes | body | require_content_length"}},
			{"enforce", oasEdgeCase{name: "optional body absent", method: "POST", target: "/api/notes"}},
			{"enforce", oasEdgeCase{name: "required body absent", method: "POST", target: "/api/uploads", status: 400, check: "op POST /uploads | body | required"}},
			{"enforce", oasEdgeCase{name: "other operation", method: "POST", target: "/api/items/1", contentType: "application/json", body: "{}"}},
		} {
			for _, major := range []int{1, 2, 3} {
				t.Run(fmt.Sprintf("%s/HTTP/%d/%s", mode, major, c.name), func(t *testing.T) {
					setRequestBodyPolicy(t, c.bodyMode, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
					req := c.request()
					if major >= 2 {
						req.Proto, req.ProtoMajor, req.ProtoMinor = fmt.Sprintf("HTTP/%d.0", major), major, 0
						if major == 3 && c.length == "" {
							req.ContentLength = -1
						}
					} else if req.ContentLength < 0 {
						req.TransferEncoding = []string{"chunked"}
					}
					d, err := engine.InspectRequest(req)
					if err != nil {
						t.Fatal(err)
					}
					want := ids[c.check]
					if mode == openapirules.ModeEnforce && c.status != 0 {
						if want == 0 || d.Interruption == nil || d.Interruption.RuleID != want || d.Interruption.Status != c.status {
							t.Fatalf("got %+v, want %d by %s (%d)", d.Interruption, c.status, c.check, want)
						}
					} else if d.Interruption != nil {
						t.Fatalf("unexpected rejection: %+v", d.Interruption)
					}
					got := openAPIRuleIDs(d)
					if c.status == 0 && len(got) != 0 || c.status != 0 && (len(got) == 0 || got[0] != want) {
						t.Fatalf("logged %v, want %s (%d) first", got, c.check, want)
					}
				})
			}
		}
	}
}

func TestGeneratedOpenAPIOptionalBodyWithoutTypeOrLength(t *testing.T) {
	out := generateOpenAPITestRulesFrom(t, "edge-api.yaml", openapirules.ModeEnforce)
	engine := openAPITestEngine(t, out)
	want := lockIDs(t, out)["op POST /notes | body | content_type_missing"]
	for _, major := range []int{2, 3} {
		for _, mode := range []string{"enforce", "detect", "off"} {
			t.Run(fmt.Sprintf("HTTP/%d/%s", major, mode), func(t *testing.T) {
				setRequestBodyPolicy(t, mode, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
				req := oasEdgeCase{method: "POST", target: "/api/notes", body: "{}"}.request()
				req.Proto, req.ProtoMajor, req.ProtoMinor = fmt.Sprintf("HTTP/%d.0", major), major, 0
				d, err := engine.InspectRequest(req)
				if err != nil {
					t.Fatal(err)
				}
				if want == 0 || d.Interruption == nil || d.Interruption.RuleID != want || d.Interruption.Status != 415 {
					t.Fatalf("got %+v, want 415 by rule %d", d.Interruption, want)
				}
				if got := readForwardedBody(t, req); got != "{}" {
					t.Fatalf("forwarded body = %q", got)
				}
			})
		}
	}
}

func TestGeneratedOpenAPIRulesEmptyStreamWithContentType(t *testing.T) {
	spec, err := os.ReadFile("../openapirules/testdata/edge-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const overrides = `
policy: {mode: enforce}
operations:
  POST /uploads:
    body: {required: false, require_content_length: true}
`
	out, err := openapirules.Generate(openapirules.Input{
		Files:     []openapirules.File{{Path: "edge-api.yaml", Data: spec}},
		Overrides: []byte(overrides),
		Options:   openapirules.Options{AssetDir: oasTestAssetDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	engine := openAPITestEngine(t, out)
	for _, c := range []oasEdgeCase{
		{name: "no headers", method: "POST", target: "/api/uploads"},
		{name: "zero length", method: "POST", target: "/api/uploads", contentType: "application/octet-stream", length: "0"},
		{name: "optional", method: "POST", target: "/api/uploads", contentType: "application/octet-stream", status: 411},
		{name: "undeclared", method: "POST", target: "/api/files/doc:cancel", contentType: "text/plain", status: 400},
		{name: "empty GET", method: "GET", target: "/api/files/doc", contentType: "text/plain"},
		{name: "empty GET, inspection off", method: "GET", target: "/api/files/doc", contentType: "application/json"},
		{name: "GET with a body", method: "GET", target: "/api/files/doc", contentType: "application/json", body: "{}", status: 400},
	} {
		t.Run(c.name, func(t *testing.T) {
			setRequestBodyPolicy(t, config.WAFRequestBodyModeOff, config.DefaultWAFRequestBodyInspectLimit, config.WAFRequestBodyOversizeInspectPrefix)
			req := c.request()
			req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/3.0", 3, 0
			if c.length == "" {
				req.ContentLength = -1
			}
			d, err := engine.InspectRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			status := 0
			if d.Interruption != nil {
				status = d.Interruption.Status
			}
			if status != c.status {
				t.Fatalf("interruption=%+v, want status %d", d.Interruption, c.status)
			}
		})
	}
}
