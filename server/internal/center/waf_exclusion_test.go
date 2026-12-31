package center

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/config"
	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/handler"
	"tukuyomi/internal/pgtest"
	"tukuyomi/internal/waf"
	"tukuyomi/internal/wafexclusion"
)

const wafExclusionRulesForTest = `SecRuleEngine On
SecRule REQUEST_HEADERS:User-Agent "@contains scanner" "id:913100,phase:1,deny,status:403,log"
SecRule ARGS "@contains blocked" "id:942100,phase:2,deny,status:403,log"
`

// wafExclusionGateway is a Gateway that is enrolled at the Center of the test. Both run
// in this process and share its DB, so the test covers the exchange between them.
type wafExclusionGateway struct {
	t      *testing.T
	router *gin.Engine
	center *httptest.Server
	// answer replaces the answer of Center to a path when it returns true.
	answer func(http.ResponseWriter, *http.Request) bool
	paths  []string
}

func newWAFExclusionGateway(t *testing.T) *wafExclusionGateway {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Cleanup(configureCenterAuthTest(t))
	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	t.Cleanup(func() { handler.InitLogsStatsStore(false, "", 0) })
	edge, auth, approval, rules, crs, setup, crsRules, audit := config.EdgeEnabled, config.EdgeDeviceAuthEnabled, config.EdgeRequireDeviceApproval, config.RulesFile, config.CRSEnable, config.CRSSetupFile, config.CRSRulesDir, config.FPTunerAuditFile
	t.Cleanup(func() {
		config.EdgeEnabled, config.EdgeDeviceAuthEnabled, config.EdgeRequireDeviceApproval = edge, auth, approval
		config.RulesFile, config.CRSEnable, config.CRSSetupFile, config.CRSRulesDir, config.FPTunerAuditFile = rules, crs, setup, crsRules, audit
	})
	config.EdgeEnabled, config.EdgeDeviceAuthEnabled, config.EdgeRequireDeviceApproval = true, true, true
	config.RulesFile, config.CRSEnable, config.CRSSetupFile, config.CRSRulesDir = config.DefaultBaseRuleAssetPath, false, "", ""
	config.FPTunerAuditFile = t.TempDir() + "/audit.ndjson"
	writeSeedRuleForTest(t, wafExclusionRulesForTest)
	if err := handler.ImportWAFRuleAssetsStorage(); err != nil {
		t.Fatal(err)
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		t.Fatal(err)
	}

	g := &wafExclusionGateway{t: t}
	centerRouter := gin.New()
	registerDeviceEnrollmentRoutes(centerRouter, RuntimeConfig{RequireSignedDeviceUploadHeaders: true})
	g.center = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.paths = append(g.paths, r.URL.Path)
		if g.answer != nil && g.answer(w, r) {
			return
		}
		centerRouter.ServeHTTP(w, r)
	}))
	t.Cleanup(g.center.Close)
	g.router = gin.New()
	g.router.POST("/enroll", handler.PostEdgeDeviceEnrollment)
	g.router.POST("/refresh", handler.PostEdgeDeviceStatusRefresh)
	g.router.POST("/apply", handler.ApplyFPTuning)
	g.router.GET("/exclusions", handler.GetFPTunerExclusions)
	g.router.DELETE("/exclusions/:id", handler.DeleteFPTunerExclusion)

	_, token, err := CreateEnrollmentToken(context.Background(), EnrollmentTokenCreate{Label: "e2e", MaxUses: 1, CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if rec := serveGatewayForTest(g.router, "/enroll", `{"center_url":"`+g.center.URL+`","enrollment_token":"`+token+`","device_id":"gateway-a","key_id":"default"}`); rec.Code != http.StatusAccepted {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body.String())
	}
	pending, err := ListEnrollments(context.Background(), "pending", 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending: %+v %v", pending, err)
	}
	if _, err := ApproveEnrollment(context.Background(), pending[0].EnrollmentID, "test"); err != nil {
		t.Fatal(err)
	}
	return g
}

func writeSeedRuleForTest(t *testing.T, raw string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("WAF_RULE_ASSET_FS_ROOT", root)
	path := filepath.Join(root, filepath.FromSlash(config.DefaultBaseRuleAssetPath))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (g *wafExclusionGateway) refresh() {
	g.t.Helper()
	g.paths = nil
	rec := serveGatewayForTest(g.router, "/refresh", `{}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enrollment_status":"approved"`) {
		g.t.Fatalf("refresh: %d %s", rec.Code, rec.Body.String())
	}
}

func (g *wafExclusionGateway) exclusions() []wafexclusion.Exclusion {
	g.t.Helper()
	rec := httptest.NewRecorder()
	g.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/exclusions", nil))
	var out struct {
		Exclusions []wafexclusion.Exclusion `json:"exclusions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		g.t.Fatalf("exclusions: %d %s", rec.Code, rec.Body.String())
	}
	return out.Exclusions
}

func (g *wafExclusionGateway) deviceState() WAFExclusionDeviceState {
	g.t.Helper()
	view, err := ListWAFExclusions(context.Background())
	if err != nil || len(view.Devices) != 1 {
		g.t.Fatalf("list: %+v %v", view, err)
	}
	return view.Devices[0]
}

// blocks reports whether the running WAF blocks the request.
func (g *wafExclusionGateway) blocks(path, userAgent string) bool {
	g.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://shop.example.com"+path+"?q=blocked", nil)
	if userAgent != "" {
		req = httptest.NewRequest(http.MethodGet, "http://shop.example.com"+path, nil)
		req.Header.Set("User-Agent", userAgent)
	}
	decision, err := waf.GetBaseEngine().InspectRequest(req)
	if err != nil {
		g.t.Fatal(err)
	}
	return decision.Interruption != nil
}

func exclusionInputForTest(path string) wafexclusion.Exclusion {
	return wafexclusion.Exclusion{Host: "shop.example.com", Scheme: "http", Path: path, Targets: []wafexclusion.Target{{RuleID: 942100, Variable: "ARGS:q"}}}
}

func TestCenterDistributesWAFExclusions(t *testing.T) {
	g := newWAFExclusionGateway(t)
	ctx := context.Background()
	if state := g.deviceState(); state.State != WAFExclusionStateUnsupported {
		t.Fatalf("before the first snapshot: %+v", state)
	}
	if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/search"), []string{"gateway-a"}, "op"); !errors.Is(err, ErrWAFExclusionInvalid) {
		t.Fatalf("a device that has reported nothing: %v", err)
	}
	g.refresh()
	if state := g.deviceState(); state.State != WAFExclusionStateApplied || slices.Contains(g.paths, "/v1/waf-exclusions-download") {
		t.Fatalf("nothing to send: %+v %v", state, g.paths)
	}

	// A local exclusion stays in place through everything below.
	local := wafexclusion.Exclusion{Origin: wafexclusion.OriginLocal, Host: "shop.example.com", Scheme: "http", Path: "/local", PathMatch: wafexclusion.PathExact, Targets: []wafexclusion.Target{{RuleID: 942100, Variable: "ARGS:q"}}}
	body, _ := json.Marshal(map[string]any{"proposal": map[string]any{"rule_line": local.RuleText()}, "simulate": false})
	requireApproval := config.FPTunerRequireApproval
	config.FPTunerRequireApproval = false
	t.Cleanup(func() { config.FPTunerRequireApproval = requireApproval })
	if rec := serveGatewayForTest(g.router, "/apply", string(body)); rec.Code != http.StatusOK {
		t.Fatalf("apply: %s", rec.Body.String())
	}

	first, etag, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/search"), []string{"gateway-a"}, "op")
	if err != nil {
		t.Fatal(err)
	}
	agent := exclusionInputForTest("/agent")
	agent.PathMatch = wafexclusion.PathSubtree
	agent.Targets = []wafexclusion.Target{{RuleID: 913100, Variable: "REQUEST_HEADERS:User-Agent"}}
	second, etag, err := CreateWAFExclusion(ctx, etag, agent, []string{"gateway-a"}, "op")
	if err != nil || second.CenterID != first.CenterID+1 {
		t.Fatalf("second: %+v %v", second, err)
	}
	if state := g.deviceState(); state.State != WAFExclusionStatePending || state.DesiredCount != 2 {
		t.Fatalf("before the status: %+v", state)
	}
	if !g.blocks("/search", "") {
		t.Fatal("the exclusion is in effect too early")
	}
	g.refresh()
	if state := g.deviceState(); state.State != WAFExclusionStateApplied || state.LocalCount != 1 {
		t.Fatalf("after the status: %+v", state)
	}
	if g.blocks("/search", "") || g.blocks("/local", "") || g.blocks("/agent/x", "scanner") || !g.blocks("/other", "") || !g.blocks("/other", "scanner") {
		t.Fatal("the exclusions cover the wrong requests")
	}
	applied := g.exclusions()
	if len(applied) != 3 || applied[1].Origin != wafexclusion.OriginCenter || applied[1].CenterID != first.CenterID || applied[1].CreatedBy != "op" {
		t.Fatalf("applied: %+v", applied)
	}
	g.refresh()
	if slices.Contains(g.paths, "/v1/waf-exclusions-download") {
		t.Errorf("the set was downloaded again: %v", g.paths)
	}

	// The Gateway cannot change what Center manages.
	rec := httptest.NewRecorder()
	g.router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/exclusions/%d", applied[1].ID), nil))
	if rec.Code != http.StatusConflict {
		t.Errorf("removal on the Gateway: %d %s", rec.Code, rec.Body.String())
	}

	// A change keeps the rule ID on the Gateway. A removal arrives too.
	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	subtree := wafexclusion.PathSubtree
	if _, etag, err = UpdateWAFExclusion(ctx, etag, first.CenterID, WAFExclusionChange{ExpiresAt: &expiry, PathMatch: &subtree}, "op2"); err != nil {
		t.Fatal(err)
	}
	if _, etag, err = DeleteWAFExclusion(ctx, etag, second.CenterID); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	changed := g.exclusions()
	if len(changed) != 2 || changed[1].ID != applied[1].ID || !changed[1].ExpiresAt.Equal(expiry) || changed[1].PathMatch != subtree {
		t.Fatalf("changed: %+v", changed)
	}
	if g.blocks("/search/a", "") || !g.blocks("/agent/x", "scanner") {
		t.Fatal("the change has no effect")
	}
	if _, _, err := DeleteWAFExclusion(ctx, etag, first.CenterID); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	if raw, err := os.ReadFile(config.FPTunerAuditFile); err != nil || !strings.Contains(string(raw), `"event":"fp_tuner_center_exclusions"`) {
		t.Errorf("audit log: %s %v", raw, err)
	}
	if left := g.exclusions(); len(left) != 1 || left[0].Origin != wafexclusion.OriginLocal || !g.blocks("/search", "") {
		t.Fatalf("after the last removal: %+v", left)
	}
	if state := g.deviceState(); state.State != WAFExclusionStateApplied || state.LocalCount != 1 {
		t.Errorf("after the last removal: %+v", state)
	}

	reported, omitted, err := ReportedWAFExclusions(ctx, "gateway-a")
	if err != nil || omitted || len(reported) != 1 || reported[0].Path != "/local" || reported[0].CreatedBy != "" {
		t.Errorf("reported: %+v %v %v", reported, omitted, err)
	}
}

func TestGatewayRefusesABadSetOfCenter(t *testing.T) {
	g := newWAFExclusionGateway(t)
	ctx := context.Background()
	g.refresh()
	if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/search"), []string{"gateway-a"}, "op"); err != nil {
		t.Fatal(err)
	}
	g.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/waf-exclusions-download" {
			return false
		}
		_, _ = w.Write([]byte(`{"schema_version":1,"exclusions":[]}`))
		return true
	}
	g.refresh()
	if state := g.deviceState(); state.State != WAFExclusionStateFailed || !strings.Contains(state.Error, "revision") {
		t.Fatalf("another text: %+v", state)
	}
	if !g.blocks("/search", "") || len(g.exclusions()) != 0 {
		t.Fatal("the bad set was applied")
	}
	if raw, err := os.ReadFile(config.FPTunerAuditFile); err != nil || !strings.Contains(string(raw), `"event":"fp_tuner_center_exclusions_error"`) {
		t.Errorf("audit log: %s %v", raw, err)
	}
	// The same revision is not tried with every status.
	g.answer = nil
	g.refresh()
	if slices.Contains(g.paths, "/v1/waf-exclusions-download") {
		t.Fatalf("tried again at once: %v", g.paths)
	}
	// Another revision is.
	if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/b"), []string{"gateway-a"}, "op"); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	if state := g.deviceState(); state.State != WAFExclusionStateApplied || g.blocks("/search", "") {
		t.Fatalf("the next set: %+v", state)
	}

	// A set that changed during the download is no failure.
	if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/c"), []string{"gateway-a"}, "op"); err != nil {
		t.Fatal(err)
	}
	g.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/waf-exclusions-download" {
			return false
		}
		if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/d"), []string{"gateway-a"}, "op"); err != nil {
			t.Error(err)
		}
		g.answer = nil
		return false
	}
	g.refresh()
	if state := g.deviceState(); state.State != WAFExclusionStatePending || len(g.exclusions()) != 2 {
		t.Fatalf("a change during the download: %+v", state)
	}
	if err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		report, _, err := loadWAFExclusionReportTx(ctx, db, driver, "gateway-a")
		if report.ErrorRevision != "" {
			t.Errorf("the Gateway counts it as a failure: %+v", report)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	if state := g.deviceState(); state.State != WAFExclusionStateApplied || len(g.exclusions()) != 4 {
		t.Fatalf("the status after it: %+v", state)
	}
}

// A Center of v1.9.0 stores the snapshots without a report about the exclusions, and the
// Gateway does not send an unchanged snapshot again.
func TestCenterReadsTheStoredSnapshotOfAGateway(t *testing.T) {
	g := newWAFExclusionGateway(t)
	ctx := context.Background()
	g.refresh()
	forget := func(change string) {
		t.Helper()
		if err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
			_, err := db.ExecContext(ctx, change+` WHERE config_key = `+placeholder(driver, 1), wafExclusionStateBlobKey("gateway-a"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	forget(`DELETE FROM config_blobs`)
	if state := g.deviceState(); state.State != WAFExclusionStateApplied {
		t.Fatalf("without a report: %+v", state)
	}
	forget(`DELETE FROM config_blobs`)
	if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/search"), []string{"gateway-a"}, "op"); err != nil {
		t.Fatalf("without a report: %v", err)
	}
	g.refresh()
	forget(`UPDATE config_blobs SET raw_text = '{"device_id":"gateway-a","snapshot_revision":"old","supported":false}'`)
	if state := g.deviceState(); state.State != WAFExclusionStateApplied || state.DesiredCount != 1 {
		t.Fatalf("with the report of an older snapshot: %+v", state)
	}
}

func TestGatewayAsksAgainAfterAChangeWithoutCenter(t *testing.T) {
	g := newWAFExclusionGateway(t)
	ctx := context.Background()
	g.refresh()
	if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/search"), []string{"gateway-a"}, "op"); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	setStatus := func(status string) {
		t.Helper()
		if err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
			_, err := db.ExecContext(ctx, `UPDATE center_devices SET status = `+placeholder(driver, 1), status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	setStatus(DeviceStatusRevoked)
	_ = serveGatewayForTest(g.router, "/refresh", `{}`)
	rec := httptest.NewRecorder()
	g.router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/exclusions/%d", g.exclusions()[0].ID), nil))
	if rec.Code != http.StatusOK || !g.blocks("/search", "") {
		t.Fatalf("removal while the device is revoked: %d %s", rec.Code, rec.Body.String())
	}
	setStatus(DeviceStatusApproved)
	g.refresh()
	if state := g.deviceState(); state.State != WAFExclusionStateApplied || len(g.exclusions()) != 1 || g.blocks("/search", "") {
		t.Fatalf("after the approval: %+v %+v", state, g.exclusions())
	}
}

func TestArchivedDeviceLeavesNoReport(t *testing.T) {
	ctx := context.Background()
	g := newWAFExclusionGateway(t)
	g.refresh()
	reports := func() (reports map[string]wafExclusionDeviceReport) {
		t.Helper()
		if err := withCenterDB(ctx, func(db *sql.DB, driver string) (err error) {
			reports, err = loadWAFExclusionReports(ctx, db, driver)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return reports
	}
	if got := reports(); len(got) != 1 {
		t.Fatalf("before: %+v", got)
	}
	if _, err := RevokeDeviceApproval(ctx, "gateway-a", "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := ArchiveDeviceApproval(ctx, "gateway-a", "op"); err != nil {
		t.Fatal(err)
	}
	if got := reports(); len(got) != 0 {
		t.Errorf("after: %+v", got)
	}
}

func TestWAFExclusionDeviceState(t *testing.T) {
	const a, b = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for name, tc := range map[string]struct {
		domain string
		set    WAFExclusionSet
		want   string
	}{
		"no domain":            {"", WAFExclusionSet{Revision: a}, WAFExclusionStateUnsupported},
		"applied":              {`{"raw":{"center_revision":"` + a + `","count":3,"center_count":2}}`, WAFExclusionSet{Revision: a, Count: 2}, WAFExclusionStateApplied},
		"one is missing":       {`{"raw":{"center_revision":"` + a + `","count":1,"center_count":1}}`, WAFExclusionSet{Revision: a, Count: 2}, WAFExclusionStatePending},
		"another revision":     {`{"raw":{"center_revision":"` + b + `","count":2,"center_count":2}}`, WAFExclusionSet{Revision: a, Count: 2}, WAFExclusionStatePending},
		"nothing wanted":       {`{"raw":{"count":4}}`, WAFExclusionSet{Revision: a}, WAFExclusionStateApplied},
		"nothing wanted, some": {`{"raw":{"center_revision":"` + b + `","count":4,"center_count":4}}`, WAFExclusionSet{Revision: a}, WAFExclusionStatePending},
		"failed":               {`{"raw":{"center_error":{"revision":"` + a + `","message":"no"}}}`, WAFExclusionSet{Revision: a, Count: 1}, WAFExclusionStateFailed},
		"failed before":        {`{"raw":{"center_error":{"revision":"` + b + `","message":"no"}}}`, WAFExclusionSet{Revision: a, Count: 1}, WAFExclusionStatePending},
		"error of the domain":  {`{"error":"cannot be read"}`, WAFExclusionSet{Revision: a}, WAFExclusionStateFailed},
		"no object":            {`{"raw":[1]}`, WAFExclusionSet{Revision: a}, WAFExclusionStateFailed},
		"long revision":        {`{"raw":{"center_revision":"` + strings.Repeat("a", 1000) + `"}}`, WAFExclusionSet{Revision: a}, WAFExclusionStateFailed},
	} {
		payload := `{"domains":{}}`
		if tc.domain != "" {
			payload = `{"domains":{"waf_exclusions":` + tc.domain + `}}`
		}
		report := newWAFExclusionReport([]byte(payload))
		if state := wafExclusionDeviceState("d", tc.set, report); state.State != tc.want || (state.Error != "") != (tc.want == WAFExclusionStateFailed) {
			t.Errorf("%s: %+v", name, state)
		}
		if len(report.CenterRevision) > 64 || len(report.ErrorRevision) > 64 {
			t.Errorf("%s: %+v", name, report)
		}
	}
	if report := newWAFExclusionReport([]byte("x")); report.Supported || report.Error == "" {
		t.Errorf("no JSON: %+v", report)
	}
}

// Every device sends its status every few seconds, so the list must not be read again.
func TestWAFExclusionSetsAreShared(t *testing.T) {
	doc := wafExclusionDocument{SchemaVersion: wafExclusionsSchemaVersion, NextID: wafexclusion.MaxExclusions + 1}
	devices := make([]string, maxWAFExclusionDevices)
	for i := range devices {
		devices[i] = fmt.Sprintf("device-%04d", i)
	}
	for i := range wafexclusion.MaxExclusions {
		exclusion := exclusionInputForTest(fmt.Sprintf("/p%d", i))
		exclusion.Origin, exclusion.CenterID, exclusion.PathMatch = wafexclusion.OriginCenter, i+1, wafexclusion.PathExact
		doc.Exclusions = append(doc.Exclusions, WAFExclusionRecord{Exclusion: exclusion, Devices: devices})
	}
	doc.Exclusions[0].Devices = devices[1:]
	if err := doc.validate(); err != nil {
		t.Fatal(err)
	}
	index := newWAFExclusionIndex(doc, "x")
	for i, deviceID := range devices {
		set, err := index.setForDevice(deviceID)
		if err != nil {
			t.Fatal(err)
		}
		if want := wafexclusion.MaxExclusions - map[bool]int{true: 1}[i == 0]; set.Count != want {
			t.Fatalf("%s: %d exclusions, want %d", deviceID, set.Count, want)
		}
	}
	if len(index.sets) != 2 {
		t.Errorf("%d texts for two different sets", len(index.sets))
	}
	if set, err := index.setForDevice("unknown"); err != nil || set.Count != 0 || set.Revision == "" {
		t.Errorf("unknown device: %+v %v", set, err)
	}
}

// v1.9.0 answers without fp_tuner and does not know the download.
func TestGatewayWithACenterOfAnEarlierVersion(t *testing.T) {
	g := newWAFExclusionGateway(t)
	g.refresh()
	if _, _, err := CreateWAFExclusion(context.Background(), "", exclusionInputForTest("/search"), []string{"gateway-a"}, "op"); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	g.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/device-status" {
			_, _ = w.Write([]byte(`{"status":"approved","device_id":"gateway-a","key_id":"default","product_id":"","checked_at_unix":1}`))
			return true
		}
		return false
	}
	g.refresh()
	if g.blocks("/search", "") || len(g.exclusions()) != 1 {
		t.Fatal("the exclusions of Center are gone")
	}
}

func TestWAFExclusionDownloadIsForTheDeviceOnly(t *testing.T) {
	g := newWAFExclusionGateway(t)
	g.refresh()
	set, err := WAFExclusionSetForDevice(context.Background(), "gateway-a")
	if err != nil {
		t.Fatal(err)
	}
	// Neither an unsigned request nor one of an unknown device gets the set.
	for _, body := range []string{
		`{}`,
		`{"device_id":"gateway-a","key_id":"default","bundle_revision":"` + set.Revision + `"}`,
		`{"unknown":1}`,
	} {
		resp, err := http.Post(g.center.URL+"/v1/waf-exclusions-download", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode < 400 || resp.StatusCode >= 500 {
			t.Errorf("%s: %d", body, resp.StatusCode)
		}
	}
}

func reportWAFExclusionsForTest(t *testing.T, deviceID, domain string) {
	t.Helper()
	payload := edgeconfigsnapshot.Payload{Domains: map[string]edgeconfigsnapshot.Domain{}}
	if domain != "" {
		payload.Domains[wafExclusionsSnapshotDomain] = edgeconfigsnapshot.Domain{Raw: json.RawMessage(domain)}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	revision := wafexclusion.CenterSetRevision(append(raw, []byte(time.Now().String())...))
	if _, err := StoreDeviceConfigSnapshot(context.Background(), DeviceConfigSnapshotInsert{DeviceID: deviceID, Revision: revision, PayloadHash: revision, PayloadJSON: raw}); err != nil {
		t.Fatal(err)
	}
}

func TestCenterWAFExclusionAPI(t *testing.T) {
	s := newOpenAPITestServer(t)
	call := func(method, path, ifMatch, body string) (int, map[string]any) {
		t.Helper()
		headers := map[string]string{"Content-Type": "application/json", adminauth.CSRFHeaderName: s.csrf}
		if ifMatch != "" {
			headers["If-Match"] = ifMatch
		}
		rec := performRequestWithCookies(s.engine, method, "/center-api"+path, body, headers, s.cookies)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: %d %q", method, path, rec.Code, rec.Body.String())
		}
		return rec.Code, out
	}
	reportWAFExclusionsForTest(t, s.deviceID, `{"center_revision":"","count":1,"center_count":0,"exclusions":[{"id":199000001,"origin":"local","host":"a.example","path":"/x","path_match":"exact","targets":[{"rule_id":1,"matched_variable":"ARGS:q"}]}]}`)
	status, list := call(http.MethodGet, "/waf-exclusions", "", "")
	if status != http.StatusOK || list["etag"] != "" || len(list["exclusions"].([]any)) != 0 || len(list["devices"].([]any)) != 1 {
		t.Fatalf("empty: %d %v", status, list)
	}
	if status, reported := call(http.MethodGet, "/devices/"+s.deviceID+"/waf-exclusions", "", ""); status != http.StatusOK || len(reported["exclusions"].([]any)) != 1 {
		t.Fatalf("reported: %d %v", status, reported)
	}

	entry := func(change map[string]any) string {
		body := map[string]any{"host": "Shop.example.com", "scheme": "https", "path": "/search", "targets": []map[string]any{{"rule_id": 942100, "matched_variable": "ARGS:q"}}, "reason": "検索語", "devices": []string{s.deviceID}}
		for k, v := range change {
			body[k] = v
		}
		raw, _ := json.Marshal(body)
		return string(raw)
	}
	for name, change := range map[string]map[string]any{
		"prefix":           {"path_match": "prefix"},
		"macro":            {"path": "/%{tx.x}"},
		"no host":          {"host": ""},
		"whole collection": {"targets": []map[string]any{{"rule_id": 942100, "matched_variable": "ARGS"}}},
		"score rule":       {"targets": []map[string]any{{"rule_id": 949110, "matched_variable": "ARGS:q"}}},
		"no target":        {"targets": []map[string]any{}},
		"past expiry":      {"expires_at": "2020-01-01T00:00:00Z"},
		"unknown device":   {"devices": []string{"nobody"}},
		"device twice":     {"devices": []string{s.deviceID, s.deviceID}},
		"long reason":      {"reason": strings.Repeat("理", 171)},
	} {
		if status, body := call(http.MethodPost, "/waf-exclusions", "", entry(change)); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
	if status, _ := call(http.MethodPost, "/waf-exclusions", "", entry(map[string]any{"origin": "local"})); status != http.StatusBadRequest {
		t.Errorf("unknown field: %d", status)
	}

	status, created := call(http.MethodPost, "/waf-exclusions", "", entry(nil))
	if status != http.StatusOK {
		t.Fatalf("create: %d %v", status, created)
	}
	view := created["exclusion"].(map[string]any)
	if view["center_id"] != float64(1) || view["host"] != "shop.example.com" || view["path_match"] != "exact" || view["created_by"] != "center-admin" || view["status"] != "active" || !strings.Contains(view["rule_line"].(string), "@streq /search") {
		t.Fatalf("created: %v", view)
	}
	if status, body := call(http.MethodPost, "/waf-exclusions", "", entry(nil)); status != http.StatusUnprocessableEntity {
		t.Errorf("the same again: %d %v", status, body)
	}
	if status, body := call(http.MethodPost, "/waf-exclusions", "old", entry(map[string]any{"path": "/b"})); status != http.StatusConflict || body["currentETag"] != created["etag"] {
		t.Errorf("old ETag: %d %v", status, body)
	}
	status, changed := call(http.MethodPut, "/waf-exclusions/1", created["etag"].(string), `{"path_match":"subtree","expires_at":"2027-06-01T00:00:00Z","devices":[]}`)
	if status != http.StatusOK {
		t.Fatalf("change: %d %v", status, changed)
	}
	if view := changed["exclusion"].(map[string]any); view["path_match"] != "subtree" || view["expires_at"] != "2027-06-01T00:00:00Z" || len(view["devices"].([]any)) != 0 || view["updated_by"] != "center-admin" {
		t.Errorf("changed: %v", view)
	}
	if status, changed = call(http.MethodPut, "/waf-exclusions/1", "", `{"expires_at":null}`); status != http.StatusOK || changed["exclusion"].(map[string]any)["expires_at"] != nil {
		t.Errorf("no expiry: %d %v", status, changed)
	}
	for path, body := range map[string]string{"/waf-exclusions/1": `{"path_match":"regex"}`, "/waf-exclusions/1?": `{"devices":["nobody"]}`} {
		if status, out := call(http.MethodPut, path, "", body); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %v", body, status, out)
		}
	}
	if status, _ := call(http.MethodPut, "/waf-exclusions/9", "", `{}`); status != http.StatusNotFound {
		t.Errorf("unknown ID: %d", status)
	}
	if status, _ := call(http.MethodPost, "/waf-exclusions/x/delete", "", ""); status != http.StatusBadRequest {
		t.Errorf("ID that is no number: %d", status)
	}
	if status, _ := call(http.MethodPost, "/waf-exclusions/1/delete", "", ""); status != http.StatusOK {
		t.Errorf("remove: %d", status)
	}
	// An ID is never used again: a Gateway knows an exclusion by it.
	if _, again := call(http.MethodPost, "/waf-exclusions", "", entry(nil)); again["exclusion"].(map[string]any)["center_id"] != float64(2) {
		t.Errorf("created again: %v", again)
	}

	// A Gateway that went back to an earlier version reports nothing.
	reportWAFExclusionsForTest(t, s.deviceID, "")
	_, list = call(http.MethodGet, "/waf-exclusions", "", "")
	if device := list["devices"].([]any)[0].(map[string]any); device["state"] != WAFExclusionStateUnsupported {
		t.Errorf("after the downgrade: %v", device)
	}
}

func TestCenterKeepsAWAFExclusionListOfALaterVersion(t *testing.T) {
	s := newOpenAPITestServer(t)
	reportWAFExclusionsForTest(t, s.deviceID, `{"center_revision":"","count":0,"center_count":0,"exclusions":[]}`)
	ctx := context.Background()
	if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/search"), []string{s.deviceID}, "op"); err != nil {
		t.Fatal(err)
	}
	if err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		_, err := db.ExecContext(ctx, `UPDATE config_blobs SET raw_text = '{"schema_version":2,"next_id":2,"exclusions":[]}' WHERE config_key = `+placeholder(driver, 1), wafExclusionsBlobKey)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateWAFExclusion(ctx, "", exclusionInputForTest("/b"), nil, "op"); err == nil {
		t.Error("the list of a later version was overwritten")
	}
	if _, err := WAFExclusionSetForDevice(ctx, s.deviceID); err == nil {
		t.Error("a set was built from the list of a later version")
	}
}
