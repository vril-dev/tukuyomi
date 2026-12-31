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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/config"
	"tukuyomi/internal/wafblocks"
)

const wafBlocksUploadPathForTest = "/v1/waf-blocks-upload"

func newWAFBlockGateway(t *testing.T, enabled bool) *wafExclusionGateway {
	t.Helper()
	g := newWAFExclusionGateway(t)
	file, on := config.LogFile, config.FPTunerCenterEnabled
	t.Cleanup(func() { config.LogFile, config.FPTunerCenterEnabled = file, on })
	config.LogFile, config.FPTunerCenterEnabled = t.TempDir()+"/waf.ndjson", enabled
	return g
}

func (g *wafExclusionGateway) logBlock(path, value string) {
	g.t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"ts": time.Now().UTC().Format(time.RFC3339Nano), "event": "waf_block", "req_id": "r-" + value, "ip": "198.51.100.7", "method": "GET", "original_scheme": "https",
		"original_host": "shop.example.com", "path": path, "original_query": "q=" + value, "status": 403, "rule_id": 949110,
		"matched_rule_id": 942100, "matched_variable": "ARGS:q", "matched_value": value,
	})
	f, err := os.OpenFile(config.LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		g.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		g.t.Fatal(err)
	}
}

// sends refreshes the status and reports whether the Gateway sent its blocks.
func (g *wafExclusionGateway) sends() bool {
	g.t.Helper()
	g.refresh()
	return slices.Contains(g.paths, wafBlocksUploadPathForTest)
}

func (g *wafExclusionGateway) blockView() WAFBlocksView {
	g.t.Helper()
	view, err := LoadWAFBlocks(context.Background(), "gateway-a")
	if err != nil {
		g.t.Fatal(err)
	}
	return view
}

func TestGatewaySendsNoBlocksUnlessItIsSetTo(t *testing.T) {
	g := newWAFBlockGateway(t, false)
	g.logBlock("/search", "union select")
	if g.sends() || g.sends() {
		t.Fatalf("paths: %v", g.paths)
	}
	if view := g.blockView(); view.Enabled || view.ReceivedAtUnix != 0 || !view.Supported || len(view.Groups) != 0 {
		t.Fatalf("view: %+v", view)
	}

	// An operator who asks for them learns that the Gateway sends none.
	if err := RequestWAFBlocks(context.Background(), "gateway-a"); err != nil {
		t.Fatal(err)
	}
	if view := g.blockView(); view.RequestedAtUnix == 0 {
		t.Fatalf("view: %+v", view)
	}
	first, second := g.sends(), g.sends()
	if view := g.blockView(); !first || second || view.Enabled || view.ReceivedAtUnix == 0 || view.RequestedAtUnix != 0 || len(view.Groups) != 0 {
		t.Fatalf("sent %v %v, view: %+v", first, second, view)
	}
}

func TestGatewaySendsItsBlocks(t *testing.T) {
	ctx := context.Background()
	g := newWAFBlockGateway(t, true)
	g.logBlock("/search", "one")
	g.logBlock("/search", "two")
	sent := g.sends()
	view := g.blockView()
	if !sent || !view.Enabled || view.Records != 2 || len(view.Groups) != 1 || view.Groups[0].Count != 2 || view.Groups[0].Value != "two" {
		t.Fatalf("sent %v, view: %+v", sent, view)
	}
	if status, err := WAFBlocksStatusForDevice(ctx, "gateway-a"); err != nil || len(status.Revision) != 64 || status.Requested {
		t.Fatalf("status: %+v %v", status, err)
	}

	// Within the interval, only a request of an operator brings the new blocks.
	g.logBlock("/other", "three")
	if sent, view := g.sends(), g.blockView(); sent || len(view.Groups) != 1 {
		t.Fatalf("sent %v, view: %+v", sent, view)
	}
	if err := RequestWAFBlocks(ctx, "gateway-a"); err != nil {
		t.Fatal(err)
	}
	if err := RequestWAFBlocks(ctx, "gateway-a"); err != nil {
		t.Fatalf("a second request: %v", err)
	}
	if sent, view := g.sends(), g.blockView(); !sent || len(view.Groups) != 2 || view.Groups[0].Path != "/other" || view.RequestedAtUnix != 0 {
		t.Fatalf("sent %v, view: %+v", sent, view)
	}

	// The request is answered also when nothing has changed.
	if err := RequestWAFBlocks(ctx, "gateway-a"); err != nil {
		t.Fatal(err)
	}
	if sent, view := g.sends(), g.blockView(); !sent || view.RequestedAtUnix != 0 {
		t.Fatalf("sent %v, view: %+v", sent, view)
	}

	// The setting is turned off: Center forgets the blocks.
	config.FPTunerCenterEnabled = false
	first, second := g.sends(), g.sends()
	if view := g.blockView(); !first || second || view.Enabled || len(view.Groups) != 0 || view.ReceivedAtUnix == 0 {
		t.Fatalf("sent %v %v, view: %+v", first, second, view)
	}
	if err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM config_blobs WHERE raw_text LIKE '%shop.example.com%'`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("%d texts in the DB still hold blocks", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A Center of v1.9.0 answers without fp_tuner, and one between the steps without blocks.
func TestGatewaySendsNoBlocksToAnEarlierCenter(t *testing.T) {
	g := newWAFBlockGateway(t, true)
	g.logBlock("/search", "one")
	for _, answer := range []string{"", `,"fp_tuner":{}`} {
		g.answer = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v1/device-status" {
				return false
			}
			_, _ = w.Write([]byte(`{"status":"approved","device_id":"gateway-a","key_id":"default","product_id":"","checked_at_unix":1` + answer + `}`))
			return true
		}
		if g.sends() {
			t.Fatalf("paths: %v", g.paths)
		}
	}
}

func TestCenterRefusesBlocks(t *testing.T) {
	ctx := context.Background()
	g := newWAFBlockGateway(t, true)
	g.logBlock("/search", "one")
	var signed *http.Request
	var body []byte
	g.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == wafBlocksUploadPathForTest && signed == nil {
			signed = r.Clone(ctx)
			body = make([]byte, r.ContentLength)
			_, _ = r.Body.Read(body)
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	g.refresh()
	if signed == nil || g.blockView().ReceivedAtUnix != 0 {
		t.Fatalf("paths: %v", g.paths)
	}
	send := func(header http.Header, body string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, g.center.URL+wafBlocksUploadPathForTest, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header = header
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if status := send(http.Header{}, string(body)); status != http.StatusUnauthorized {
		t.Errorf("without a signature: %d", status)
	}
	other, err := wafblocks.EncodeUpload([]byte(`{"schema_version":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if status := send(signed.Header, string(other)); status != http.StatusBadRequest {
		t.Errorf("another body: %d", status)
	}
	// The signature was used above.
	if status := send(signed.Header, string(body)); status < 400 || status >= 500 {
		t.Errorf("the same request again: %d", status)
	}
	if view := g.blockView(); view.ReceivedAtUnix != 0 {
		t.Fatalf("view: %+v", view)
	}

	for name, raw := range map[string]string{"no JSON": "x", "later schema": `{"schema_version":2}`, "too large": strings.Repeat(" ", wafblocks.MaxReportBytes+1)} {
		if _, err := StoreWAFBlocks(ctx, "gateway-a", []byte(raw)); !errors.Is(err, ErrWAFBlocksInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	raw, _, err := wafblocks.Disabled().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StoreWAFBlocks(ctx, "unknown", raw); !errors.Is(err, ErrDeviceStatusNotFound) {
		t.Errorf("unknown device: %v", err)
	}
	if _, err := RevokeDeviceApproval(ctx, "gateway-a", "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := StoreWAFBlocks(ctx, "gateway-a", raw); !errors.Is(err, ErrDeviceStatusNotFound) {
		t.Errorf("revoked device: %v", err)
	}
	if err := RequestWAFBlocks(ctx, "gateway-a"); !errors.Is(err, ErrWAFBlocksInvalid) {
		t.Errorf("request to a revoked device: %v", err)
	}
}

func TestWAFBlocksGoWithTheDevice(t *testing.T) {
	ctx := context.Background()
	g := newWAFBlockGateway(t, true)
	g.logBlock("/search", "one")
	g.refresh()
	if err := RequestWAFBlocks(ctx, "gateway-a"); err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		t.Helper()
		if err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
			return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM config_blobs WHERE config_key LIKE 'center_waf_blocks%'`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 2 {
		t.Fatalf("%d rows", n)
	}
	if _, err := RevokeDeviceApproval(ctx, "gateway-a", "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := ArchiveDeviceApproval(ctx, "gateway-a", "op"); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Errorf("%d rows are left", n)
	}
}

func TestCenterWAFBlocksAPI(t *testing.T) {
	ctx := context.Background()
	g := newWAFBlockGateway(t, true)
	r := gin.New()
	role := adminauth.AdminRoleOwner
	r.Use(func(c *gin.Context) {
		c.Set("tukuyomi.admin_principal", adminauth.Principal{Role: role, AuthKind: adminauth.AuthKindSession})
	})
	registerCenterWAFBlockRoutes(r.Group(""))
	call := func(method, path string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: %d %q", method, path, rec.Code, rec.Body.String())
		}
		return rec.Code, out
	}
	// Nothing was reported yet, so Center does not know that the Gateway can send blocks.
	if status, body := call(http.MethodPost, "/devices/gateway-a/waf-blocks/request"); status != http.StatusUnprocessableEntity {
		t.Errorf("before the first snapshot: %d %v", status, body)
	}
	if status, body := call(http.MethodGet, "/devices/gateway-a/waf-blocks"); status != http.StatusOK || body["supported"] != false {
		t.Errorf("before the first snapshot: %d %v", status, body)
	}
	g.logBlock("/search", "one")
	g.refresh()
	if status, body := call(http.MethodPost, "/devices/gateway-a/waf-blocks/request"); status != http.StatusAccepted {
		t.Errorf("request: %d %v", status, body)
	}
	status, body := call(http.MethodGet, "/devices/gateway-a/waf-blocks")
	if status != http.StatusOK || body["enabled"] != true || body["can_write"] != true || body["requested_at_unix"] == float64(0) || body["received_at_unix"] == float64(0) {
		t.Fatalf("view: %d %v", status, body)
	}
	group := body["groups"].([]any)[0].(map[string]any)
	keys := make([]string, 0, len(group))
	for key := range group {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if want := "count first_at host id last_at matched_value matched_variable method path proposable rule_id scheme"; strings.Join(keys, " ") != want {
		t.Errorf("fields of a group: %v", keys)
	}
	for path, want := range map[string]int{"/devices/unknown/waf-blocks": http.StatusNotFound, "/devices/" + strings.Repeat("a", 200) + "/waf-blocks": http.StatusBadRequest} {
		if status, body := call(http.MethodGet, path); status != want {
			t.Errorf("%.40s: %d %v", path, status, body)
		}
	}

	role = adminauth.AdminRoleViewer
	if _, body := call(http.MethodGet, "/devices/gateway-a/waf-blocks"); body["can_write"] != false {
		t.Errorf("viewer: %v", body)
	}
	readOnly := config.AdminReadOnly
	t.Cleanup(func() { config.AdminReadOnly = readOnly })
	role, config.AdminReadOnly = adminauth.AdminRoleOwner, true
	if _, body := call(http.MethodGet, "/devices/gateway-a/waf-blocks"); body["can_write"] != false {
		t.Errorf("read-only Center: %v", body)
	}

	// A Gateway that comes back later does not answer an old request.
	if err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		_, err := db.ExecContext(ctx, `UPDATE config_blobs SET updated_at_unix = updated_at_unix - 1000 WHERE config_key LIKE '`+wafBlocksRequestPrefix+`%'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if status, err := WAFBlocksStatusForDevice(ctx, "gateway-a"); err != nil || status.Requested {
		t.Errorf("an old request: %+v %v", status, err)
	}
	if _, body := call(http.MethodGet, "/devices/gateway-a/waf-blocks"); body["requested_at_unix"] != float64(0) {
		t.Errorf("an old request: %v", fmt.Sprint(body))
	}
}
