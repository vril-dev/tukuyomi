package openapirules

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files in testdata/golden")

const testAssetDir = "rules/tukuyomi-openapi/test"

func readTestFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func generateFromFile(t *testing.T, name string, overrides, lock []byte) *Output {
	t.Helper()
	out, err := Generate(Input{
		Files:     []File{{Path: filepath.Base(name), Data: readTestFile(t, name)}},
		Overrides: overrides,
		Lock:      lock,
		Options:   Options{AssetDir: testAssetDir},
	})
	if err != nil {
		t.Fatalf("Generate(%s): %v", name, err)
	}
	return out
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test with -update to create it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from the golden file (run go test with -update after checking the change)\n--- got ---\n%s", name, got)
	}
}

func TestGenerateMatchesGoldenFiles(t *testing.T) {
	out := generateFromFile(t, "device-api.yaml", nil, nil)
	checkGolden(t, "device-api.conf", out.Conf)
	checkGolden(t, "device-api.ir.yaml", out.IRYAML)
	checkGolden(t, "device-api.lock.yaml", out.Lock)
	if len(out.Schemas) != 1 {
		t.Fatalf("schemas = %d, want 1", len(out.Schemas))
	}
	if out.Schemas[0].Path != testAssetDir+"/schemas/createUser.json" {
		t.Fatalf("schema path = %q", out.Schemas[0].Path)
	}
	checkGolden(t, "device-api.createUser.json", out.Schemas[0].Data)
}

func TestGenerateIsDeterministic(t *testing.T) {
	first := generateFromFile(t, "device-api.yaml", nil, nil)
	for i := 0; i < 5; i++ {
		again := generateFromFile(t, "device-api.yaml", nil, nil)
		t.Logf("run %d", i)
		assertSameOutput(t, first, again)
	}
	// Feeding the lock back in changes nothing.
	withLock := generateFromFile(t, "device-api.yaml", nil, first.Lock)
	assertSameOutput(t, first, withLock)
}

func assertSameOutput(t *testing.T, a, b *Output) {
	t.Helper()
	if !bytes.Equal(a.Conf, b.Conf) {
		t.Fatal("rule files differ")
	}
	if !bytes.Equal(a.IRYAML, b.IRYAML) {
		t.Fatalf("IR differs\n%s\n---\n%s", a.IRYAML, b.IRYAML)
	}
	if !bytes.Equal(a.Lock, b.Lock) {
		t.Fatal("lock files differ")
	}
	if len(a.Schemas) != len(b.Schemas) {
		t.Fatal("schema counts differ")
	}
	for i := range a.Schemas {
		if a.Schemas[i].Path != b.Schemas[i].Path || !bytes.Equal(a.Schemas[i].Data, b.Schemas[i].Data) {
			t.Fatalf("schema %s differs", a.Schemas[i].Path)
		}
	}
}

func TestGeneratedFilesStartWithSourceGeneratorAndMode(t *testing.T) {
	out := generateFromFile(t, "device-api.yaml", []byte("policy:\n  mode: enforce\n"), nil)
	sum := out.IR.Source.SHA256
	if len(sum) != 64 {
		t.Fatalf("sha256 = %q", sum)
	}
	head := string(out.Conf[:bytes.IndexByte(out.Conf, '\n')*6])
	for _, want := range []string{"source sha256: " + sum, "generator: " + GeneratorVersion, "mode: enforce"} {
		if !strings.Contains(head, want) {
			t.Fatalf("rule file header lacks %q:\n%s", want, head)
		}
	}
	for _, f := range [][]byte{out.Lock, out.IRYAML} {
		if !bytes.HasPrefix(f, []byte("# ")) || !bytes.Contains(f[:300], []byte(sum)) || !bytes.Contains(f[:300], []byte("mode: enforce")) {
			t.Fatalf("header missing in:\n%s", f[:300])
		}
	}
	if !bytes.Contains(out.Schemas[0].Data, []byte(`"$comment": "tukuyomi OpenAPI allow rules; source sha256:`+sum)) {
		t.Fatalf("schema lacks the header comment:\n%s", out.Schemas[0].Data)
	}
}

var ruleIDPattern = regexp.MustCompile(`id:(\d+)`)

// ruleIDsByKey reads the lock of a generation.
func lockRules(t *testing.T, out *Output) map[string]int {
	t.Helper()
	l, err := ParseLock(out.Lock)
	if err != nil {
		t.Fatal(err)
	}
	return l.Rules
}

func TestLockKeepsIDsAndNeverReusesThem(t *testing.T) {
	spec := string(readTestFile(t, "device-api.yaml"))
	first, err := Generate(Input{Files: []File{{Path: "a.yaml", Data: []byte(spec)}}, Options: Options{AssetDir: testAssetDir}})
	if err != nil {
		t.Fatal(err)
	}
	before := lockRules(t, first)

	// Drop the "limit" query parameter and add "offset".
	changed := strings.Replace(spec, "        - name: limit\n", "        - name: offset\n", 1)
	if changed == spec {
		t.Fatal("test spec did not change")
	}
	second, err := Generate(Input{Files: []File{{Path: "a.yaml", Data: []byte(changed)}}, Lock: first.Lock, Options: Options{AssetDir: testAssetDir}})
	if err != nil {
		t.Fatal(err)
	}
	after := lockRules(t, second)

	for key, id := range before {
		if after[key] != id {
			t.Fatalf("%s moved from %d to %d", key, id, after[key])
		}
	}
	used := map[int]string{}
	for key, id := range before {
		used[id] = key
	}
	for key, id := range after {
		if _, existed := before[key]; existed {
			continue
		}
		if prev, ok := used[id]; ok {
			t.Fatalf("new check %s reuses ID %d of %s", key, id, prev)
		}
	}
	limitID := before["op GET /users/{id} | query:limit | value"]
	if limitID == 0 {
		t.Fatal("limit check missing from the first lock")
	}
	if strings.Contains(string(second.Conf), fmt.Sprintf("id:%d,", limitID)) {
		t.Fatalf("removed check's ID %d is still emitted", limitID)
	}
	if after["op GET /users/{id} | query:offset | value"] == 0 {
		t.Fatal("offset check missing from the second lock")
	}
}

func TestRuleIDsStayInRangeAndAreUnique(t *testing.T) {
	out := generateFromFile(t, "device-api.yaml", []byte("policy:\n  rule_id_base: 70000\n"), nil)
	seen := map[string]bool{}
	for _, m := range ruleIDPattern.FindAllStringSubmatch(string(out.Conf), -1) {
		id := m[1]
		if seen[id] {
			t.Fatalf("ID %s is emitted twice", id)
		}
		seen[id] = true
		if id < "70000" || id > "79999" || len(id) != 5 {
			t.Fatalf("ID %s is outside 70000-79999", id)
		}
	}
	if len(seen) != out.RuleCount {
		t.Fatalf("rule count %d, IDs %d", out.RuleCount, len(seen))
	}
}

func TestRuleIDBaseChangeResetsTheLock(t *testing.T) {
	first := generateFromFile(t, "device-api.yaml", nil, nil)
	second := generateFromFile(t, "device-api.yaml", []byte("policy:\n  rule_id_base: 70000\n"), first.Lock)
	if !hasWarning(second.Warnings, WarnLockReset) {
		t.Fatal("expected a LOCK_RESET warning")
	}
	for _, id := range lockRules(t, second) {
		if id < 70000 {
			t.Fatalf("ID %d kept from the old range", id)
		}
	}
}

func TestRuleIDBaseMustAvoidTukuyomiAndCRSRanges(t *testing.T) {
	for _, base := range []int{0, 60050, 95000, 100000, 190000, 895000, 900000} {
		_, err := Generate(Input{
			Files:     []File{{Path: "a.yaml", Data: readTestFile(t, "device-api.yaml")}},
			Overrides: []byte(fmt.Sprintf("policy:\n  rule_id_base: %d\n", base)),
			Options:   Options{AssetDir: testAssetDir},
		})
		if err == nil {
			t.Fatalf("rule_id_base %d was accepted", base)
		}
	}
}

func hasWarning(ws []Warning, code string) bool {
	for _, w := range ws {
		if w.Code == code {
			return true
		}
	}
	return false
}

func warningAt(ws []Warning, at, code string) *Warning {
	for i := range ws {
		if ws[i].At == at && ws[i].Code == code {
			return &ws[i]
		}
	}
	return nil
}

func TestWarningsForLoosePlaces(t *testing.T) {
	out := generateFromFile(t, "device-api.yaml", nil, nil)
	w := warningAt(out.Warnings, "POST /users body.NewUser.name", WarnNoMaxLength)
	if w == nil || w.Applied == nil || *w.Applied != DefaultPolicy().DefaultMaxLength {
		t.Fatalf("missing NO_MAX_LENGTH for the body field: %+v", out.Warnings)
	}
	if warningAt(out.Warnings, "POST /users body", WarnNoMaxBodyBytes) == nil {
		t.Fatal("missing NO_MAX_BODY_BYTES")
	}
	if warningAt(out.Warnings, "PUT /devices/{device-id}/settings path.device-id", WarnPathParamRenamed) == nil {
		t.Fatal("missing PATH_PARAM_RENAMED")
	}
}

func TestOverridesChangeTheRules(t *testing.T) {
	overrides := []byte(`
policy:
  mode: enforce
  unknown_endpoint: log
operations:
  GET /users/{id}:
    enforce: detect
    params:
      - in: query
        name: fields
        max_length: 16
  POST /users:
    body:
      max_bytes: 2048
      validate_schema: false
  GET /nothing:
    enforce: enforce
`)
	out := generateFromFile(t, "device-api.yaml", overrides, nil)
	conf := string(out.Conf)
	if !strings.Contains(conf, "mode: enforce") {
		t.Fatal("rule set mode not applied")
	}
	if !strings.Contains(conf, "--- GET /users/{id} (getUser) mode=detect ---") {
		t.Fatal("operation mode not applied")
	}
	if !strings.Contains(conf, `SecRule ARGS_GET:fields "@gt 16"`) {
		t.Fatal("max_length override not applied")
	}
	if !strings.Contains(conf, `"@gt 2048"`) || strings.Contains(conf, "@validateSchema") {
		t.Fatal("body override not applied")
	}
	if len(out.Schemas) != 0 {
		t.Fatal("schema still emitted after validate_schema: false")
	}
	if !strings.Contains(conf, "msg:'OpenAPI: unknown endpoint'") || strings.Contains(conf, "deny,status:404") {
		t.Fatal("unknown_endpoint: log must log without rejecting")
	}
	if warningAt(out.Warnings, "GET /nothing", WarnOverrideUnmatched) == nil {
		t.Fatal("missing OVERRIDE_UNMATCHED")
	}
	if warningAt(out.Warnings, "POST /users body", WarnNoMaxBodyBytes) != nil {
		t.Fatal("NO_MAX_BODY_BYTES should be gone once max_bytes is set")
	}
}

func TestUndeclaredBodyPolicy(t *testing.T) {
	const key = "op GET /users/{id} | undeclared_body"
	first := generateFromFile(t, "device-api.yaml", []byte("policy:\n  undeclared_body: pass\n"), nil)
	before := lockRules(t, first)
	if before[key] != 0 || strings.Contains(string(first.Conf), "undeclared request body") {
		t.Fatal("undeclared_body: pass emitted a check")
	}
	second := generateFromFile(t, "device-api.yaml", nil, first.Lock)
	after := lockRules(t, second)
	if after[key] == 0 || !bytes.Contains(second.IRYAML, []byte("undeclared_body: deny")) {
		t.Fatal("missing default undeclared body check")
	}
	for k, id := range before {
		if after[k] != id {
			t.Fatalf("%s moved from %d to %d", k, id, after[k])
		}
	}
	if after["op POST /users | undeclared_body"] != 0 || after["op PUT /devices/{device-id}/settings | undeclared_body"] != 0 {
		t.Fatal("undeclared body check emitted for a declared body")
	}
	_, err := Generate(Input{
		Files:     []File{{Path: "a.yaml", Data: readTestFile(t, "device-api.yaml")}},
		Overrides: []byte("policy:\n  undeclared_body: block\n"),
		Options:   Options{AssetDir: testAssetDir},
	})
	if err == nil || !strings.Contains(err.Error(), "policy.undeclared_body must be deny, log or pass") {
		t.Fatalf("undeclared_body: block: %v", err)
	}
}

func TestRequireContentLengthOverride(t *testing.T) {
	const key = "op POST /uploads | body | require_content_length"
	first := generateFromFile(t, "edge-api.yaml", nil, nil)
	if lockRules(t, first)[key] != 0 {
		t.Fatal("Content-Length is required by default")
	}
	if warningAt(first.Warnings, "POST /uploads body", WarnBodySizeNotMeasured) == nil {
		t.Fatal("missing BODY_SIZE_NOT_MEASURED for the default size limit")
	}
	overrides := []byte(`
policy:
  mode: enforce
operations:
  POST /uploads:
    body:
      max_bytes: 2048
      require_content_length: true
  GET /search:
    body:
      require_content_length: true
`)
	out := generateFromFile(t, "edge-api.yaml", overrides, first.Lock)
	after := lockRules(t, out)
	if after[key] == 0 || !bytes.Contains(out.Conf, []byte("deny,status:411")) || !bytes.Contains(out.IRYAML, []byte("require_content_length: true")) {
		t.Fatal("require_content_length override not applied")
	}
	for k, id := range lockRules(t, first) {
		if after[k] != id {
			t.Fatalf("%s moved from %d to %d", k, id, after[k])
		}
	}
	if !bytes.Contains(out.Conf, []byte(`"@gt 2048"`)) || warningAt(out.Warnings, "POST /uploads body", WarnNoMaxBodyBytes) != nil {
		t.Fatal("max_bytes override not applied")
	}
	if warningAt(out.Warnings, "POST /uploads body", WarnBodySizeNotMeasured) != nil || warningAt(out.Warnings, "POST /uploads body", WarnBodyNotValidated) == nil {
		t.Fatalf("unexpected warnings: %+v", out.Warnings)
	}
	if warningAt(out.Warnings, "GET /search body", WarnOverrideUnmatched) == nil {
		t.Fatal("missing OVERRIDE_UNMATCHED")
	}
}

func TestBodySizeNotMeasured(t *testing.T) {
	spec := string(readTestFile(t, "edge-api.yaml"))
	for _, tc := range []struct {
		contentType string
		warn        bool
	}{
		{"application/octet-stream", true},
		{"text/plain", true},
		{"application/*", true},
		{"application/xml", false},
		{"application/problem+json", false},
		{"application/x-amz-json-1.1", false},
	} {
		data := strings.Replace(spec, "application/octet-stream", tc.contentType, 1)
		out, err := Generate(Input{
			Files:     []File{{Path: "a.yaml", Data: []byte(data)}},
			Overrides: []byte("operations:\n  POST /uploads:\n    body: {max_bytes: 100, require_content_length: false}\n"),
			Options:   Options{AssetDir: testAssetDir},
		})
		if err != nil {
			t.Fatal(err)
		}
		w := warningAt(out.Warnings, "POST /uploads body", WarnBodySizeNotMeasured)
		if (w != nil) != tc.warn || w != nil && !strings.Contains(w.Message, tc.contentType) {
			t.Fatalf("%s: warning = %+v, want warning = %v", tc.contentType, w, tc.warn)
		}
	}
}

func TestOverridesRejectTyposAndBadValues(t *testing.T) {
	for _, overrides := range []string{
		"policy:\n  mod: enforce\n",
		"policy:\n  mode: block\n",
		"operations:\n  GET /users/{id}:\n    enforce: always\n",
		"operations:\n  GET /users/{id}:\n    params:\n      - in: query\n        name: fields\n        pattern: \"(?=x)\"\n",
	} {
		_, err := Generate(Input{
			Files:     []File{{Path: "a.yaml", Data: readTestFile(t, "device-api.yaml")}},
			Overrides: []byte(overrides),
			Options:   Options{AssetDir: testAssetDir},
		})
		if err == nil {
			t.Fatalf("overrides accepted:\n%s", overrides)
		}
	}
}

func TestSwagger2IsConvertedAndBasePathBecomesTheScope(t *testing.T) {
	out := generateFromFile(t, "swagger2/sensor.yaml", nil, nil)
	if out.IR.Source.Format != FormatSwagger2 {
		t.Fatalf("format = %q", out.IR.Source.Format)
	}
	if out.IR.ScopePrefix != "/v2" {
		t.Fatalf("scope = %q, want /v2", out.IR.ScopePrefix)
	}
	conf := string(out.Conf)
	for _, want := range []string{
		`"!@rx \A/v2/readings\z"`,
		`SecRule ARGS_POST:offset`,
		`@validateSchema ` + testAssetDir + `/schemas/addReading.json`,
		`SecRule ARGS_GET:since "!@rx \A(?:[0-9]{4}-`,
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("rule file lacks %q", want)
		}
	}
}

func TestExternalRefsResolveOnlyAgainstUploadedFiles(t *testing.T) {
	var files []File
	for _, name := range []string{"main.yaml", "common/params.yaml", "common/schemas.yaml"} {
		files = append(files, File{Path: name, Data: readTestFile(t, filepath.Join("multi", name))})
	}
	out, err := Generate(Input{Files: files, Main: "main.yaml", Options: Options{AssetDir: testAssetDir}})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(out.Conf)
	if !strings.Contains(conf, `SecRule ARGS_PATH:itemId "!@rx \A(?:[0-9A-Fa-f]{8}`) {
		t.Fatalf("parameter from the other file was not used:\n%s", conf)
	}
	if !strings.Contains(conf, `"!@rx \A(?:application/merge-patch+json)`) && !strings.Contains(conf, `application/merge\x{2d}patch\x{2b}json`) && !strings.Contains(conf, `application/merge-patch\x{2b}json`) {
		t.Fatalf("content type missing:\n%s", conf)
	}
	schema := string(out.Schemas[0].Data)
	for _, want := range []string{`"exclusiveMinimum": 0`, `"string",`, `"null"`} {
		if !strings.Contains(schema, want) {
			t.Fatalf("schema lacks %s:\n%s", want, schema)
		}
	}

	// The main file alone cannot resolve its references.
	if _, err := Generate(Input{Files: files[:1], Options: Options{AssetDir: testAssetDir}}); err == nil {
		t.Fatal("missing referenced file was accepted")
	}

	// References to URLs are not fetched.
	remote := strings.Replace(string(files[0].Data), "common/params.yaml#", "https://example.com/params.yaml#", 1)
	_, err = Generate(Input{Files: []File{{Path: "main.yaml", Data: []byte(remote)}, files[1], files[2]}, Main: "main.yaml", Options: Options{AssetDir: testAssetDir}})
	if err == nil || !strings.Contains(err.Error(), "not fetched") {
		t.Fatalf("URL reference error = %v", err)
	}

	// A reference outside the upload finds nothing.
	outside := strings.Replace(string(files[0].Data), "common/params.yaml#", "../params.yaml#", 1)
	if _, err := Generate(Input{Files: []File{{Path: "main.yaml", Data: []byte(outside)}, files[1], files[2]}, Main: "main.yaml", Options: Options{AssetDir: testAssetDir}}); err == nil {
		t.Fatal("reference outside the upload was accepted")
	}
}

func TestFileNamesMustStayInsideTheUpload(t *testing.T) {
	data := readTestFile(t, "device-api.yaml")
	for _, name := range []string{"/etc/openapi.yaml", "../openapi.yaml", "a/../../openapi.yaml", "a\nb.yaml", "a\xff.yaml"} {
		if _, err := Load([]File{{Path: name, Data: data}}, ""); err == nil {
			t.Fatalf("file name %q accepted", name)
		}
	}
}

func TestMainFileIsChosenWhenOnlyOneLooksLikeADescription(t *testing.T) {
	var files []File
	for _, name := range []string{"main.yaml", "common/params.yaml", "common/schemas.yaml"} {
		files = append(files, File{Path: name, Data: readTestFile(t, filepath.Join("multi", name))})
	}
	l, err := Load(files, "")
	if err != nil {
		t.Fatal(err)
	}
	if l.Main != "main.yaml" {
		t.Fatalf("main = %q", l.Main)
	}
	twice := append(files, File{Path: "copy.yaml", Data: files[0].Data})
	if _, err := Load(twice, ""); !errors.Is(err, ErrAmbiguousMain) {
		t.Fatalf("err = %v, want ErrAmbiguousMain", err)
	}
}

// TestHostileStringsCannotInjectDirectives feeds a description whose
// strings try to close the quoted rule text or add a directive.
func TestHostileStringsCannotInjectDirectives(t *testing.T) {
	spec := `openapi: 3.0.3
info:
  title: "evil\" \nSecRuleEngine Off\n#"
  version: "1\r\nSecAction \"id:1,deny\""
servers:
  - url: /api
paths:
  /x/{id}:
    get:
      operationId: "op\"\nSecRuleEngine Off"
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
            pattern: "^[a-z\"]+\n$"
            maxLength: 10
        - name: q
          in: query
          schema:
            type: string
            enum: ["a\"b", "%{tx.x}", "c\nSecRuleEngine Off", "d'e"]
        - name: "bad name\""
          in: query
          schema:
            type: string
        - name: "X-Evil\nSecRuleEngine Off"
          in: header
          schema:
            type: string
      responses:
        "200":
          description: ok
  "/y'z/{p\"q}":
    get:
      responses:
        "200":
          description: ok
`
	out, err := Generate(Input{Files: []File{{Path: "evil.yaml", Data: []byte(spec)}}, Options: Options{AssetDir: testAssetDir}})
	if err != nil {
		t.Fatal(err)
	}
	directives := 0
	for _, line := range strings.Split(string(out.Conf), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "SecRule "), strings.HasPrefix(trimmed, "SecAction "), strings.HasPrefix(trimmed, "SecMarker "):
			directives++
		default:
			t.Fatalf("unexpected line %q", line)
		}
	}
	if directives == 0 {
		t.Fatal("no rules generated")
	}
	if !hasWarning(out.Warnings, WarnUnsupportedName) {
		t.Fatal("bad parameter names should be reported")
	}
	if err := Check(out.Conf, out.Schemas); err != nil {
		t.Fatal(err)
	}
}

func TestSetOverridesModeKeepsTheRestOfTheFile(t *testing.T) {
	in := []byte("# operator notes\npolicy:\n  unknown_endpoint: log # keep\noperations:\n  GET /users/{id}:\n    enforce: detect\n")
	out, err := SetOverridesMode(in, ModeEnforce)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# operator notes", "mode: enforce", "unknown_endpoint: log # keep", "enforce: detect"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("result lacks %q:\n%s", want, out)
		}
	}
	again, err := SetOverridesMode(out, ModeDetect)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(again), "mode:") != 1 || !strings.Contains(string(again), "mode: detect") {
		t.Fatalf("mode not replaced:\n%s", again)
	}
	empty, err := SetOverridesMode(nil, ModeEnforce)
	if err != nil || strings.TrimSpace(string(empty)) != "policy:\n  mode: enforce" {
		t.Fatalf("empty overrides: %q, %v", empty, err)
	}
}

// TestRuleTooLongForAGatewayIsRefused checks that a rule longer than the line
// Coraza can read fails the generation instead of cutting the rule file short.
func TestRuleTooLongForAGatewayIsRefused(t *testing.T) {
	spec := func(values int) []byte {
		var enum []string
		for i := range values {
			enum = append(enum, fmt.Sprintf("value-number-%05d", i))
		}
		return []byte("openapi: 3.0.3\ninfo: {title: long, version: '1'}\nservers: [{url: /api}]\npaths:\n  /a:\n    get:\n      parameters:\n        - {name: q, in: query, schema: {type: string, enum: [" + strings.Join(enum, ", ") + "]}}\n      responses: {'200': {description: ok}}\n")
	}
	if _, err := Generate(Input{Files: []File{{Path: "a.yaml", Data: spec(3000)}}, Options: Options{AssetDir: testAssetDir}}); err != nil {
		t.Fatalf("enum that fits: %v", err)
	}
	_, err := Generate(Input{Files: []File{{Path: "a.yaml", Data: spec(4000)}}, Options: Options{AssetDir: testAssetDir}})
	if err == nil || !strings.Contains(err.Error(), "GET /a") {
		t.Fatalf("err = %v, want one that names GET /a", err)
	}
}

func TestLongTitlesAreCutBetweenCharacters(t *testing.T) {
	for n := 50; n < 80; n++ {
		title := strings.Repeat("月", n)
		out, err := Generate(Input{
			Files:   []File{{Path: "a.yaml", Data: []byte("openapi: 3.0.3\ninfo: {title: " + title + ", version: '1'}\nservers: [{url: /api}]\npaths:\n  /a:\n    get:\n      operationId: " + title + "\n      responses: {'200': {description: ok}}\n")}},
			Options: Options{AssetDir: testAssetDir},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !utf8.Valid(out.Conf) {
			t.Fatalf("title of %d characters: the rule file is not valid UTF-8", n)
		}
	}
}

func TestPathsWithMoreFixedTextComeFirst(t *testing.T) {
	out := generateFromFile(t, "edge-api.yaml", nil, nil)
	conf := string(out.Conf)
	long, short := strings.Index(conf, "=== path /api/files/{name}:cancel ==="), strings.Index(conf, "=== path /api/files/{name} ===")
	if long < 0 || short < 0 || long > short {
		t.Fatalf("/files/{name}:cancel at %d, /files/{name} at %d", long, short)
	}
}

// TestPathsThatCoraza381CannotReadAreRefused checks that a path whose fixed
// text Coraza 3.8.1 would read as a broken expression fails generation: a
// tukuyomi 1.7.0 Gateway would refuse the whole rule file.
func TestPathsThatCoraza381CannotReadAreRefused(t *testing.T) {
	spec := func(path string) []File {
		return []File{{Path: "a.yaml", Data: []byte("openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  '" + path + "':\n    get:\n      parameters: [{name: id, in: path, required: true, schema: {type: string}}]\n      responses: {'200': {description: ok}}\n")}}
	}
	for _, path := range []string{"/w/(x/{id}", "/w/(*x)/{id}"} {
		if _, err := Generate(Input{Files: spec(path), Options: Options{AssetDir: testAssetDir}}); err == nil || !strings.Contains(err.Error(), "tukuyomi 1.7.0") {
			t.Fatalf("%s: err = %v, want a refusal that names tukuyomi 1.7.0", path, err)
		}
	}
	for _, path := range []string{"/w/(x)/{id}", "/v1.0/a+b/{id}"} {
		if _, err := Generate(Input{Files: spec(path), Options: Options{AssetDir: testAssetDir}}); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}
