package center

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestCenterReadRedactionsListEveryReadRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()
	engine, err := NewEngine(RuntimeConfig{APIBasePath: "/center-manage-api", UIBasePath: "/center-ui", ExperimentalAppDeployEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// These answer without a sign-in, or only to a client that opens a stream.
	other := map[string]bool{"GET /auth/session": true, "GET /remote-ssh/operator-stream": true}
	routes := map[string]bool{}
	for _, route := range engine.Routes() {
		path, ok := strings.CutPrefix(route.Path, "/center-manage-api")
		if !ok {
			continue
		}
		key := route.Method + " " + path
		routes[key] = true
		if _, listed := centerReadRedactions[key]; route.Method == http.MethodGet && !listed && !other[key] {
			t.Errorf("%s is not listed: check its response for secrets", key)
		}
	}
	for key := range centerReadRedactions {
		if !routes[key] {
			t.Errorf("%s is listed but does not exist", key)
		}
	}
}

func TestReadOnlyTokenSeesNoSecretOfADevice(t *testing.T) {
	s := newOpenAPITestServer(t)
	ctx := context.Background()
	engine, err := NewEngine(RuntimeConfig{APIBasePath: "/center-api", UIBasePath: "/center-ui", ExperimentalAppDeployEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	s.engine = engine
	const etag = "S3CRET-ETAG"
	// A Gateway of an earlier version left the URL of a site as it was.
	revision := strings.Repeat("a", 64)
	snapshot := `{"schema_version":1,"config_revision":"` + revision + `","device_id":"` + s.deviceID + `","domains":{` +
		`"sites":{"etag":"` + etag + `","raw":{"sites":[{"name":"shop","default_upstream":"http://svc:S3CRET@127.0.0.1:1/?token=S3CRET"}]}},` +
		`"upstream_runtime":{"raw":{"backends":{"next--S3CRET":{"weight_override":2}}}},` +
		`"proxy":{"etag":"` + etag + `","raw":{"upstreams":[{"name":"next","url":"http://[redacted]@upstream.example:8081"}]}}}}`
	if _, err := StoreDeviceConfigSnapshot(ctx, DeviceConfigSnapshotInsert{DeviceID: s.deviceID, Revision: revision, PayloadHash: revision, PayloadJSON: []byte(snapshot)}); err != nil {
		t.Fatal(err)
	}
	bundle, err := BuildProxyRuleBundleForDevice(ctx, ProxyRuleBundleBuild{
		DeviceID: s.deviceID, SourceProxyETag: etag, CreatedBy: "test",
		Raw: `{"upstreams":[{"name":"next","url":"http://svc:S3CRET@127.0.0.1:8081"}],"health_check_path":"/health","health_check_headers":{"X-From-Center":"S3CRET"}}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AssignProxyRuleBundleToDevice(ctx, ProxyRuleAssignmentUpdate{DeviceID: s.deviceID, BundleRevision: bundle.BundleRevision, AssignedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	created := s.do(http.MethodPost, "/center-api/auth/api-tokens", `{"label":"reader","scopes":["admin:read"],"current_password":"center-admin-password"}`, "application/json")
	var token struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &token); err != nil || token.Token == "" {
		t.Fatalf("create token: status=%d err=%v body=%s", created.Code, err, created.Body.String())
	}

	device := "/center-api/devices/" + s.deviceID
	for _, tc := range []struct{ path, shown string }{
		{device + "/config-snapshot", "http://[redacted]@127.0.0.1:1/?[redacted]"},
		{device + "/config-snapshots/" + revision, "http://[redacted]@127.0.0.1:1/?[redacted]"},
		{device + "/proxy-rules", "http://[redacted]@upstream.example:8081"},
		{device + "/proxy-rules/bundles/" + bundle.BundleRevision, "http://[redacted]@127.0.0.1:8081"},
	} {
		if owner := s.do(http.MethodGet, tc.path, "", ""); owner.Code != http.StatusOK || !strings.Contains(owner.Body.String(), "S3CRET") {
			t.Fatalf("%s: owner: status=%d body=%s", tc.path, owner.Code, owner.Body.String())
		}
		reader := performRequest(s.engine, http.MethodGet, tc.path, "", map[string]string{"Authorization": "Bearer " + token.Token})
		body := reader.Body.String()
		if reader.Code != http.StatusOK || !strings.Contains(body, tc.shown) {
			t.Errorf("%s: read-only token: status=%d body=%s", tc.path, reader.Code, body)
		}
		for _, secret := range []string{"S3CRET", bundle.PayloadETag, bundle.PayloadHash} {
			if strings.Contains(body, secret) {
				t.Errorf("%s shows %s to a read-only token: %s", tc.path, secret, body)
			}
		}
	}
	for _, file := range []string{"/files?path=wp-config.php", "/download"} {
		path := device + "/app-deployments/packages/" + revision + file
		if owner := s.do(http.MethodGet, path, "", ""); owner.Code != http.StatusNotFound {
			t.Errorf("%s: owner: status=%d body=%s", path, owner.Code, owner.Body.String())
		}
		if reader := performRequest(s.engine, http.MethodGet, path, "", map[string]string{"Authorization": "Bearer " + token.Token}); reader.Code != http.StatusForbidden {
			t.Errorf("%s: read-only token: status=%d body=%s", path, reader.Code, reader.Body.String())
		}
	}
}
