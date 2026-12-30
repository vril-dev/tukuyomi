package center

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/config"
	"tukuyomi/internal/edgeartifactbundle"
	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/handler"
	"tukuyomi/internal/openapirules"
	"tukuyomi/internal/pgtest"
)

type openAPITestServer struct {
	t        *testing.T
	engine   http.Handler
	cookies  []*http.Cookie
	csrf     string
	deviceID string
	keyID    string
}

func newOpenAPITestServer(t *testing.T) *openAPITestServer {
	t.Helper()
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	t.Cleanup(restore)
	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	t.Cleanup(func() { handler.InitLogsStatsStore(false, "", 0) })
	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if _, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}
	fixture := signedEnrollmentFixtureForTest(t, "openapi-device", "key-1", "nonce-openapi", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BootstrapApprovedDevice(context.Background(), BootstrapApprovedDeviceInput{
		DeviceID:                   fixture.Request.DeviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyPEM:               string(publicKeyPEM),
		PublicKeyFingerprintSHA256: fixture.Fingerprint,
		Actor:                      "test",
	}); err != nil {
		t.Fatalf("BootstrapApprovedDevice: %v", err)
	}
	engine, err := NewEngine(RuntimeConfig{APIBasePath: "/center-api", UIBasePath: "/center-ui"})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cookies, csrf := loginCenterForTest(t, engine)
	return &openAPITestServer{t: t, engine: engine, cookies: cookies, csrf: csrf.Value, deviceID: fixture.Request.DeviceID, keyID: fixture.Request.KeyID}
}

// reportBundle stores files as the device's current WAF rule bundle, as if
// the device had applied it and reported it.
func (s *openAPITestServer) reportBundle(files []edgeartifactbundle.RuleFile, at int64) string {
	s.t.Helper()
	built, err := edgeartifactbundle.BuildBundle(files, time.Unix(at, 0).UTC())
	if err != nil {
		s.t.Fatal(err)
	}
	parsed, err := edgeartifactbundle.Parse(built.Compressed)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := StoreRuleArtifactBundle(context.Background(), RuleArtifactBundleInsert{
		DeviceID: s.deviceID, BundleRevision: parsed.Revision, BundleHash: parsed.BundleHash,
		CompressedSize: parsed.CompressedSize, UncompressedSize: parsed.UncompressedSize,
		FileCount: parsed.FileCount, Files: parsed.Files, ReceivedAtUnix: at, Source: RuleArtifactBundleSourceGateway,
	}); err != nil {
		s.t.Fatal(err)
	}
	builder := edgeconfigsnapshot.New(s.deviceID, s.keyID, "test-build", "go-test")
	builder.AddValueDomain("waf_rule_assets", "waf-rule-assets:"+strconv.FormatInt(at, 10), map[string]any{
		"bundle_revision": parsed.Revision,
		"assets":          []map[string]any{},
	})
	snapshot, err := builder.Build()
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := StoreDeviceConfigSnapshot(context.Background(), DeviceConfigSnapshotInsert{
		DeviceID: s.deviceID, Revision: snapshot.Revision, PayloadHash: snapshot.PayloadHash,
		PayloadJSON: snapshot.PayloadRaw, ReceivedAtUnix: at,
	}); err != nil {
		s.t.Fatal(err)
	}
	return parsed.Revision
}

func (s *openAPITestServer) reportBundleRevision(revision string, at int64) {
	s.t.Helper()
	files, err := LoadWAFRuleBundleForDevice(context.Background(), s.deviceID, revision)
	if err != nil {
		s.t.Fatal(err)
	}
	var rules []edgeartifactbundle.RuleFile
	for _, f := range files.Files {
		full, err := LoadWAFRuleBundleFileForDevice(context.Background(), s.deviceID, revision, f.Path)
		if err != nil {
			s.t.Fatal(err)
		}
		rules = append(rules, edgeartifactbundle.RuleFile{Path: f.Path, Kind: f.Kind, ETag: f.ETag, Disabled: f.Disabled, Body: full.Body})
	}
	if got := s.reportBundle(rules, at); got != revision {
		s.t.Fatalf("re-reported bundle %s, want %s", got, revision)
	}
	if err := UpsertWAFRuleApplyStatus(context.Background(), WAFRuleApplyStatusRecord{
		DeviceID:              s.deviceID,
		DesiredBundleRevision: revision,
		LocalBundleRevision:   revision,
		ApplyState:            "applied",
		LastAttemptAtUnix:     at,
		UpdatedAtUnix:         at,
	}); err != nil {
		s.t.Fatal(err)
	}
}

func (s *openAPITestServer) deploymentState(setID int64) string {
	s.t.Helper()
	detail, err := LoadOpenAPIRuleSet(context.Background(), setID)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, d := range detail.RuleSet.Deployments {
		if d.DeviceID == s.deviceID {
			return d.State
		}
	}
	return ""
}

func (s *openAPITestServer) do(method, target, body, contentType string) *httptest.ResponseRecorder {
	s.t.Helper()
	headers := map[string]string{adminauth.CSRFHeaderName: s.csrf}
	if contentType != "" {
		headers["Content-Type"] = contentType
	}
	return performRequestWithCookies(s.engine, method, target, body, headers, s.cookies)
}

func (s *openAPITestServer) importSpec(name string, files map[string]string, order []string) *httptest.ResponseRecorder {
	s.t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.WriteField("name", name)
	for _, p := range order {
		part, err := w.CreateFormFile("files", p[strings.LastIndex(p, "/")+1:])
		if err != nil {
			s.t.Fatal(err)
		}
		part.Write([]byte(files[p]))
		_ = w.WriteField("paths", p)
	}
	w.Close()
	return s.do(http.MethodPost, "/center-api/openapi-rule-sets/import", buf.String(), w.FormDataContentType())
}

func decodeOpenAPIDetail(t *testing.T, rec *httptest.ResponseRecorder) OpenAPIRuleSetDetail {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var detail OpenAPIRuleSetDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	return detail
}

func TestCenterOpenAPIRuleSetImportPreviewDeployAndRemove(t *testing.T) {
	s := newOpenAPITestServer(t)
	spec, err := os.ReadFile("../openapirules/testdata/device-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	baseFiles := []edgeartifactbundle.RuleFile{
		{Path: "rules/crs/crs-setup.conf", Kind: "crs_setup", Body: []byte("SecRuleEngine On\n")},
		{Path: "rules/crs/rules/REQUEST-901-INITIALIZATION.conf", Kind: "crs_asset", Body: []byte("SecAction \"id:901000,phase:1,pass,nolog\"\n")},
		// The CRS ships empty placeholder files.
		{Path: "rules/crs/plugins/empty-after.conf", Kind: "crs_asset"},
		{Path: "tukuyomi.conf", Kind: "base", Body: []byte("SecRequestBodyAccess On\n")},
	}
	s.reportBundle(baseFiles, 1000)

	// Import (取込) and inspect (点検).
	detail := decodeOpenAPIDetail(t, s.importSpec("device-api", map[string]string{"api/device-api.yaml": string(spec)}, []string{"api/device-api.yaml"}))
	if detail.RuleSet.Name != "device-api" || detail.Revision.Mode != "detect" || detail.Revision.RuleCount == 0 {
		t.Fatalf("unexpected import result: %+v", detail.RuleSet)
	}
	if detail.Revision.MainFile != "api/device-api.yaml" || detail.RuleSet.SourceTitle != "device-api" {
		t.Fatalf("main file %q, title %q", detail.Revision.MainFile, detail.RuleSet.SourceTitle)
	}
	if len(detail.Revision.Warnings) == 0 || detail.ConfDiff != "" || detail.Previous != nil {
		t.Fatalf("first revision: warnings %d, diff %q", len(detail.Revision.Warnings), detail.ConfDiff)
	}
	if !strings.Contains(detail.Revision.Conf, "@validateSchema rules/tukuyomi-openapi/device-api/schemas/createUser.json") {
		t.Fatal("schema path in the rules does not point at the asset directory")
	}
	setID := detail.RuleSet.RuleSetID
	base := "/center-api/openapi-rule-sets/" + strconv.FormatInt(setID, 10)

	// A broken description is reported with its reason.
	bad := s.importSpec("device-api", map[string]string{"a.yaml": "openapi: 3.0.3\npaths: [\n"}, []string{"a.yaml"})
	if bad.Code != http.StatusUnprocessableEntity || !strings.Contains(bad.Body.String(), "error") {
		t.Fatalf("broken description: %d %s", bad.Code, bad.Body.String())
	}

	// Re-import a changed description: the preview shows the difference.
	changed := strings.Replace(string(spec), "maximum: 100", "maximum: 200", 1)
	detail = decodeOpenAPIDetail(t, s.importSpec("device-api", map[string]string{"api/device-api.yaml": changed}, []string{"api/device-api.yaml"}))
	if detail.Previous == nil || !strings.Contains(detail.ConfDiff, "-SecRule ARGS_GET:limit \"@gt 100\"") || !strings.Contains(detail.ConfDiff, "+SecRule ARGS_GET:limit \"@gt 200\"") {
		t.Fatalf("diff does not show the change:\n%s", detail.ConfDiff)
	}

	// Overrides with a typo are rejected; valid ones regenerate.
	typo := s.do(http.MethodPut, base+"/overrides", `{"overrides_yaml":"policy:\n  mod: enforce\n"}`, "application/json")
	if typo.Code != http.StatusUnprocessableEntity {
		t.Fatalf("typo in overrides: %d %s", typo.Code, typo.Body.String())
	}
	detail = decodeOpenAPIDetail(t, s.do(http.MethodPut, base+"/overrides", `{"overrides_yaml":"# keep me\npolicy:\n  unknown_endpoint: log\n"}`, "application/json"))
	if detail.Revision.ChangeKind != OpenAPIRuleChangeOverrides || !strings.Contains(detail.Revision.Conf, "msg:'OpenAPI: unknown endpoint'") {
		t.Fatalf("overrides not applied: %s", detail.Revision.ChangeKind)
	}

	// Deploy in detect mode onto the device's current rules.
	rec := s.do(http.MethodPost, base+"/deployments", `{"device_id":"`+s.deviceID+`"}`, "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body.String())
	}
	var deployed OpenAPIRuleSetDeployResult
	if err := json.Unmarshal(rec.Body.Bytes(), &deployed); err != nil {
		t.Fatal(err)
	}
	if deployed.ConfPath != "rules/crs/rules/REQUEST-900-TUKUYOMI-OPENAPI-device-api.conf" || deployed.ConfKind != "crs_asset" {
		t.Fatalf("rules placed at %s (%s)", deployed.ConfPath, deployed.ConfKind)
	}
	if deployed.Assignment == nil || deployed.Assignment.BundleRevision != deployed.Bundle.BundleRevision || deployed.Deployment.Mode != "detect" {
		t.Fatalf("assignment: %+v", deployed.Assignment)
	}
	bundle, err := LoadWAFRuleBundleForDevice(context.Background(), s.deviceID, deployed.Bundle.BundleRevision)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{}
	for _, f := range bundle.Files {
		paths[f.Path] = f.Kind
	}
	for p, kind := range map[string]string{
		"rules/crs/crs-setup.conf":                                  "crs_setup",
		"rules/crs/rules/REQUEST-901-INITIALIZATION.conf":           "crs_asset",
		"tukuyomi.conf":                                             "base",
		deployed.ConfPath:                                           "crs_asset",
		"rules/tukuyomi-openapi/device-api/schemas/createUser.json": "crs_asset",
	} {
		if paths[p] != kind {
			t.Fatalf("bundle file %s has kind %q, want %q (files %v)", p, paths[p], kind, paths)
		}
	}

	// While the device has not applied the request, another deployment
	// would drop it, so Center refuses.
	if state := s.deploymentState(setID); state != OpenAPIDeploymentPending {
		t.Fatalf("state before the device applies = %q", state)
	}
	if rec := s.do(http.MethodPost, base+"/deployments", `{"device_id":"`+s.deviceID+`"}`, "application/json"); rec.Code != http.StatusConflict {
		t.Fatalf("deploy over a pending request: %d %s", rec.Code, rec.Body.String())
	}

	// Switch to enforce and deploy again after the device applied the
	// detect rules: the generated files are replaced, not duplicated.
	s.reportBundleRevision(deployed.Bundle.BundleRevision, 2000)
	if state := s.deploymentState(setID); state != OpenAPIDeploymentApplied {
		t.Fatalf("state after the device applied = %q", state)
	}
	detail = decodeOpenAPIDetail(t, s.do(http.MethodPost, base+"/mode", `{"mode":"enforce"}`, "application/json"))
	if detail.Revision.Mode != "enforce" || !strings.Contains(detail.Revision.OverridesYAML, "# keep me") || !strings.Contains(detail.Revision.OverridesYAML, "unknown_endpoint: log") {
		t.Fatalf("mode switch lost overrides:\n%s", detail.Revision.OverridesYAML)
	}
	rec = s.do(http.MethodPost, base+"/deployments", `{"device_id":"`+s.deviceID+`"}`, "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("deploy enforce: %d %s", rec.Code, rec.Body.String())
	}
	var enforced OpenAPIRuleSetDeployResult
	_ = json.Unmarshal(rec.Body.Bytes(), &enforced)
	if enforced.Bundle.FileCount != len(bundle.Files) {
		t.Fatalf("file count %d after redeploy, want %d", enforced.Bundle.FileCount, len(bundle.Files))
	}
	file, err := LoadWAFRuleBundleFileForDevice(context.Background(), s.deviceID, enforced.Bundle.BundleRevision, deployed.ConfPath)
	if err != nil || !strings.Contains(string(file.Body), "# mode: enforce") {
		t.Fatalf("redeployed rules are not in enforce mode: %v", err)
	}
	s.reportBundleRevision(enforced.Bundle.BundleRevision, 3000)

	// A second rule set with the same rule IDs cannot join the device.
	other := decodeOpenAPIDetail(t, s.importSpec("other-api", map[string]string{"o.yaml": string(spec)}, []string{"o.yaml"}))
	otherBase := "/center-api/openapi-rule-sets/" + strconv.FormatInt(other.RuleSet.RuleSetID, 10)
	clash := s.do(http.MethodPost, otherBase+"/deployments", `{"device_id":"`+s.deviceID+`"}`, "application/json")
	if clash.Code != http.StatusConflict {
		t.Fatalf("ID clash: %d %s", clash.Code, clash.Body.String())
	}
	decodeOpenAPIDetail(t, s.do(http.MethodPut, otherBase+"/overrides", `{"overrides_yaml":"policy:\n  rule_id_base: 70000\n"}`, "application/json"))
	rec = s.do(http.MethodPost, otherBase+"/deployments", `{"device_id":"`+s.deviceID+`"}`, "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("deploy with its own range: %d %s", rec.Code, rec.Body.String())
	}
	var both OpenAPIRuleSetDeployResult
	_ = json.Unmarshal(rec.Body.Bytes(), &both)
	s.reportBundleRevision(both.Bundle.BundleRevision, 4000)
	// The device runs a bundle that holds both rule sets.
	if state := s.deploymentState(setID); state != OpenAPIDeploymentApplied {
		t.Fatalf("first rule set state after the second was deployed = %q", state)
	}

	// A deployed rule set cannot be deleted; remove it from the device first.
	if rec := s.do(http.MethodPost, base+"/delete", "", ""); rec.Code != http.StatusConflict {
		t.Fatalf("delete while deployed: %d", rec.Code)
	}
	rec = s.do(http.MethodPost, base+"/deployments/remove", `{"device_id":"`+s.deviceID+`"}`, "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body.String())
	}
	var removed OpenAPIRuleSetDeployResult
	_ = json.Unmarshal(rec.Body.Bytes(), &removed)
	after, err := LoadWAFRuleBundleForDevice(context.Background(), s.deviceID, removed.Bundle.BundleRevision)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range after.Files {
		if owner, ok := openAPIRuleFileOwner(f.Path); ok && owner == "device-api" {
			t.Fatalf("file %s left after removal", f.Path)
		}
	}
	if rec := s.do(http.MethodPost, base+"/delete", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if rec := s.do(http.MethodGet, base, "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted rule set still found: %d", rec.Code)
	}
}

func TestCenterOpenAPIRuleSetWaitsForTheDeviceRules(t *testing.T) {
	s := newOpenAPITestServer(t)
	spec, err := os.ReadFile("../openapirules/testdata/device-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	detail := decodeOpenAPIDetail(t, s.importSpec("device-api", map[string]string{"a.yaml": string(spec)}, []string{"a.yaml"}))
	rec := s.do(http.MethodPost, "/center-api/openapi-rule-sets/"+strconv.FormatInt(detail.RuleSet.RuleSetID, 10)+"/deployments", `{"device_id":"`+s.deviceID+`"}`, "application/json")
	if rec.Code != http.StatusConflict {
		t.Fatalf("deploy without a reported bundle: %d %s", rec.Code, rec.Body.String())
	}
}

// TestCenterOpenAPIRuleSetKeepsLongTitles checks that a title that the rule
// file has to cut is stored; PostgreSQL refuses text cut inside a character.
func TestCenterOpenAPIRuleSetKeepsLongTitles(t *testing.T) {
	s := newOpenAPITestServer(t)
	title := strings.Repeat("月", 70)
	spec := "openapi: 3.0.3\ninfo: {title: " + title + ", version: '1'}\nservers: [{url: /api}]\npaths:\n  /a:\n    get: {responses: {'200': {description: ok}}}\n"
	detail := decodeOpenAPIDetail(t, s.importSpec("long-title", map[string]string{"a.yaml": spec}, []string{"a.yaml"}))
	if detail.RuleSet.SourceTitle != title {
		t.Fatalf("title = %q", detail.RuleSet.SourceTitle)
	}
}

func TestClampStringCutsBetweenCharacters(t *testing.T) {
	for maxBytes, want := range map[int]string{3: "月", 4: "月", 5: "月", 6: "月月", 9: "月月月"} {
		if got := clampString("月月月", maxBytes); got != want {
			t.Fatalf("clampString at %d bytes = %q, want %q", maxBytes, got, want)
		}
	}
	if got := clampString("abcdef", 4); got != "abcd" {
		t.Fatalf("clampString = %q", got)
	}
}

// TestCenterOpenAPIRuleSetRefusesAStaleRevision checks that a revision built
// from one that is no longer current is not stored.
func TestCenterOpenAPIRuleSetRefusesAStaleRevision(t *testing.T) {
	s := newOpenAPITestServer(t)
	spec, err := os.ReadFile("../openapirules/testdata/device-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	first := decodeOpenAPIDetail(t, s.importSpec("device-api", map[string]string{"a.yaml": string(spec)}, []string{"a.yaml"}))
	setID := first.RuleSet.RuleSetID
	if _, err := SetOpenAPIRuleSetMode(context.Background(), setID, "enforce", "other"); err != nil {
		t.Fatal(err)
	}
	files := []openapirules.File{{Path: "a.yaml", Data: spec}}
	out, err := generateOpenAPIRules("device-api", files, "a.yaml", "", first.Revision.LockYAML)
	if err != nil {
		t.Fatal(err)
	}
	err = withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := insertOpenAPIRuleSetRevisionTx(context.Background(), tx, driver, setID, first.Revision.RevisionID, OpenAPIRuleChangeOverrides, files, "a.yaml", "", out, "late", 1); err != nil {
			return err
		}
		return tx.Commit()
	})
	if !errors.Is(err, ErrOpenAPIRuleSetChanged) {
		t.Fatalf("err = %v, want ErrOpenAPIRuleSetChanged", err)
	}
	detail, err := LoadOpenAPIRuleSet(context.Background(), setID)
	if err != nil || detail.Revision.Mode != "enforce" || len(detail.Revisions) != 2 {
		t.Fatalf("current mode %q with %d revisions, err %v", detail.Revision.Mode, len(detail.Revisions), err)
	}
}

func TestCenterOpenAPIRuleSetWithoutCRSLoadsAsBaseRules(t *testing.T) {
	files := []WAFRuleBundleFileRecord{{Path: "tukuyomi.conf", Kind: "base", Body: []byte("SecRuleEngine On\n")}}
	merged, confPath, kind, err := mergeOpenAPIRuleFiles(files, "device-api", OpenAPIRuleSetRevision{Conf: "# rule ids: 60000-69999\n"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if confPath != "rules/tukuyomi-openapi/device-api.conf" || kind != "base" || len(merged) != 2 {
		t.Fatalf("placement %s (%s), %d files", confPath, kind, len(merged))
	}
}

func TestUnifiedLineDiff(t *testing.T) {
	a := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	b := "a\nb\nC\nd\ne\nf\ng\nh\ni\nj\nk\n"
	got := unifiedLineDiff(a, b, "old", "new")
	want := "--- old\n+++ new\n@@ -1,6 +1,6 @@\n a\n b\n-c\n+C\n d\n e\n f\n@@ -8,3 +8,4 @@\n h\n i\n j\n+k\n"
	if got != want {
		t.Fatalf("diff:\n%s\nwant:\n%s", got, want)
	}
	if unifiedLineDiff(a, a, "old", "new") != "" {
		t.Fatal("equal texts must give no diff")
	}
}

func TestOpenAPIDeployExcludesDelete(t *testing.T) {
	s := newOpenAPITestServer(t)
	spec, err := os.ReadFile("../openapirules/testdata/device-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s.reportBundle([]edgeartifactbundle.RuleFile{
		{Path: "tukuyomi.conf", Kind: "base", Body: []byte("SecRequestBodyAccess On\n")},
	}, 1000)
	detail := decodeOpenAPIDetail(t, s.importSpec("set-a", map[string]string{"a.yaml": string(spec)}, []string{"a.yaml"}))
	ctx := context.Background()
	id := detail.RuleSet.RuleSetID
	var deployErr error
	deployed := make(chan struct{})
	go func() {
		_, deployErr = DeployOpenAPIRuleSet(ctx, OpenAPIRuleSetDeploy{DeviceID: s.deviceID, RuleSetID: id, Actor: "test"})
		close(deployed)
	}()
	// Once the new bundle is stored, deployment has already read the rule set.
waitForBundle:
	for countRowsForTest(t, "SELECT COUNT(*) FROM center_rule_artifact_bundles") < 2 {
		select {
		case <-deployed:
			break waitForBundle
		default:
		}
	}
	deleteErr := DeleteOpenAPIRuleSet(ctx, id)
	<-deployed
	if deployErr != nil {
		t.Fatal(deployErr)
	}
	if !errors.Is(deleteErr, ErrOpenAPIRuleSetDeployed) {
		t.Fatalf("delete: %v", deleteErr)
	}
	if n := countRowsForTest(t, "SELECT COUNT(*) FROM center_openapi_rule_set_deployments"); n != 1 {
		t.Fatalf("deployments=%d", n)
	}
}

func TestOpenAPIConcurrentDeploysKeepPendingAssignment(t *testing.T) {
	s := newOpenAPITestServer(t)
	spec, err := os.ReadFile("../openapirules/testdata/device-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s.reportBundle([]edgeartifactbundle.RuleFile{
		{Path: "tukuyomi.conf", Kind: "base", Body: []byte("SecRequestBodyAccess On\n")},
	}, 1000)
	a := decodeOpenAPIDetail(t, s.importSpec("set-a", map[string]string{"a.yaml": string(spec)}, []string{"a.yaml"}))
	b := decodeOpenAPIDetail(t, s.importSpec("set-b", map[string]string{"b.yaml": string(spec)}, []string{"b.yaml"}))
	ctx := context.Background()
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, id := range []int64{a.RuleSet.RuleSetID, b.RuleSet.RuleSetID} {
		go func() {
			<-start
			_, err := DeployOpenAPIRuleSet(ctx, OpenAPIRuleSetDeploy{DeviceID: s.deviceID, RuleSetID: id, Actor: "test"})
			errs <- err
		}()
	}
	close(start)
	first, second := <-errs, <-errs
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrOpenAPIRuleSetRequestPending) {
		t.Fatalf("deployments: %v, %v", first, second)
	}
	view, err := WAFRulesDeploymentForDevice(ctx, s.deviceID)
	if err != nil || view.Assignment == nil {
		t.Fatalf("assignment: %+v, %v", view.Assignment, err)
	}
	if n := countRowsForTest(t, "SELECT COUNT(*) FROM center_openapi_rule_set_deployments WHERE bundle_revision = ", view.Assignment.BundleRevision); n != 1 {
		t.Fatalf("deployments for assignment=%d", n)
	}
}
