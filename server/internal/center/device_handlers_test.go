package center

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/appdeploybundle"
)

func TestDeviceUploadRoutesLimitConcurrentBodyReads(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prevAppDeploy := centerExperimentalAppDeployDeviceAPI.Load()
	defer centerExperimentalAppDeployDeviceAPI.Store(prevAppDeploy)

	arrivals := make(chan struct{}, 16)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if c.GetHeader("X-Test-Held-Upload") != "" {
			arrivals <- struct{}{}
		}
		c.Next()
	})
	registerDeviceEnrollmentRoutes(r, RuntimeConfig{ExperimentalAppDeployEnabled: true})
	server := httptest.NewServer(r)
	defer server.Close()

	snapshotURL := server.URL + "/v1/device-config-snapshot"
	ruleArtifactURL := server.URL + "/v1/rule-artifact-bundle"
	daemonLogURL := server.URL + "/v1/daemon-log-archive-upload"
	baselineURL := server.URL + "/v1/app-deploy-baseline-upload"

	t.Run("config snapshot and rule artifact share a limit", func(t *testing.T) {
		release := holdDeviceUploadSlotsForTest(t, snapshotURL, MaxConcurrentDeviceUploadBodies, arrivals)
		defer release()
		expectDeviceUploadBusyForTest(t, ruleArtifactURL, "device_upload")
		release()
		expectDeviceUploadHandledForTest(t, ruleArtifactURL)
	})

	t.Run("daemon log uploads have their own limit", func(t *testing.T) {
		release := holdDeviceUploadSlotsForTest(t, daemonLogURL, MaxConcurrentDaemonLogArchiveUploadBodies, arrivals)
		defer release()
		expectDeviceUploadBusyForTest(t, daemonLogURL, "daemon_log_upload")
		expectDeviceUploadHandledForTest(t, baselineURL)
		release()
		expectDeviceUploadHandledForTest(t, daemonLogURL)
	})

	t.Run("baseline uploads wait for the slot", func(t *testing.T) {
		release := holdDeviceUploadSlotsForTest(t, baselineURL, MaxConcurrentAppDeployBaselineUploadBodies, arrivals)
		defer release()
		done := make(chan int, 1)
		go func() {
			res, err := http.Post(baselineURL, "application/json", strings.NewReader("{}"))
			if err != nil {
				done <- 0
				return
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			done <- res.StatusCode
		}()
		select {
		case status := <-done:
			t.Fatalf("queued baseline upload finished with %d while the slot was held", status)
		case <-time.After(300 * time.Millisecond):
		}
		release()
		select {
		case status := <-done:
			if status != http.StatusUnprocessableEntity {
				t.Fatalf("queued baseline upload status=%d want the handler to reject the empty request", status)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("queued baseline upload did not run after the slot was released")
		}
	})
}

func expectDeviceUploadBusyForTest(t *testing.T, url string, scope string) {
	t.Helper()
	res := waitForDeviceUploadStatusForTest(t, url, func(status int) bool { return status == http.StatusServiceUnavailable })
	if got := res.Header.Get("Retry-After"); got == "" {
		t.Fatal("busy response has no Retry-After")
	}
	if got := res.Header.Get("X-Tukuyomi-Overload-Scope"); got != scope {
		t.Fatalf("overload scope=%q want %q", got, scope)
	}
}

func expectDeviceUploadHandledForTest(t *testing.T, url string) {
	t.Helper()
	res := waitForDeviceUploadStatusForTest(t, url, func(status int) bool { return status != http.StatusServiceUnavailable })
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("POST %s status=%d want the handler to reject the empty request", url, res.StatusCode)
	}
}

// holdDeviceUploadSlotsForTest keeps n uploads open on url with bodies that
// never finish, and returns once the server has received all of them. Other
// requests must not start before that: a rejected upload whose body never
// finishes gets its 503 only when the body is closed.
func holdDeviceUploadSlotsForTest(t *testing.T, url string, n int, arrivals <-chan struct{}) func() {
	t.Helper()
	writers := make([]*io.PipeWriter, 0, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		pr, pw := io.Pipe()
		writers = append(writers, pw)
		req, err := http.NewRequest(http.MethodPost, url, pr)
		if err != nil {
			t.Fatalf("new held upload: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-Held-Upload", "1")
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := http.DefaultClient.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
			}
		}()
		select {
		case <-arrivals:
		case <-time.After(5 * time.Second):
			t.Fatal("held upload did not reach the server")
		}
	}
	// The limit is taken right after the arrival middleware returns.
	time.Sleep(100 * time.Millisecond)
	released := false
	return func() {
		if released {
			return
		}
		released = true
		for _, pw := range writers {
			_ = pw.Close()
		}
		wg.Wait()
	}
}

func waitForDeviceUploadStatusForTest(t *testing.T, url string, done func(int) bool) *http.Response {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		res, err := http.Post(url, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("POST %s: %v", url, err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if done(res.StatusCode) {
			return res
		}
		if time.Now().After(deadline) {
			t.Fatalf("POST %s status=%d did not reach the expected state", url, res.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestDeviceStatusResponseFitsGatewayLimit builds the largest status response
// that Center sends for valid data and checks that a Gateway reads all of it.
func TestDeviceStatusResponseFitsGatewayLimit(t *testing.T) {
	// "<" is escaped to six bytes in JSON, the worst case for a script.
	script := strings.Repeat("<", appdeploybundle.MaxScriptBytes)
	roots := make([]AppDeployRootRecord, 8)
	for i := range roots {
		path := strings.Repeat("p", 512)
		roots[i] = AppDeployRootRecord{RootID: "root", RuntimeField: "document_root", SourcePath: path, PackagePrefix: path, TargetSubpath: path, RuntimeSubpath: path}
	}
	runtimes := make([]RuntimeDeviceAssignment, 16)
	for i := range runtimes {
		runtimes[i] = RuntimeDeviceAssignment{RuntimeFamily: "php-fpm", RuntimeID: "php85", ArtifactRevision: strings.Repeat("a", 64), ArtifactHash: strings.Repeat("b", 64), DetectedVersion: strings.Repeat("v", 128), DesiredState: "installed"}
	}
	body, err := json.Marshal(gin.H{
		"status": "approved", "device_id": strings.Repeat("d", 128), "key_id": strings.Repeat("k", 128), "product_id": strings.Repeat("p", 191), "checked_at_unix": int64(1700000000),
		"runtime_assignments":           runtimes,
		"proxy_rule_assignment":         ProxyRuleDeviceAssignment{BundleRevision: strings.Repeat("a", 64), PayloadHash: strings.Repeat("b", 64), PayloadETag: strings.Repeat("e", 128), SourceProxyETag: strings.Repeat("e", 128)},
		"waf_rule_assignment":           WAFRuleDeviceAssignment{BundleRevision: strings.Repeat("a", 64), BaseBundleRevision: strings.Repeat("b", 64)},
		"remote_ssh_session":            RemoteSSHDeviceSession{OperatorPublicKey: strings.Repeat("o", MaxRemoteSSHPublicKeyBytes), CenterSigningPublicKey: strings.Repeat("c", 256), Signature: strings.Repeat("s", 256)},
		"app_deploy_assignment":         AppDeployDeviceAssignment{AppID: strings.Repeat("a", 64), Roots: roots, PreSwitchScript: script, PostSwitchScript: script},
		"rule_artifact_upload_required": true, "config_snapshot_upload_required": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(body) <= 8*1024 {
		t.Fatalf("the worst case response is only %d bytes", len(body))
	}
	t.Logf("largest valid status response: %d bytes, limit %d bytes", len(body), appdeploybundle.MaxStatusResponseBytes)
	if int64(len(body)) > appdeploybundle.MaxStatusResponseBytes {
		t.Fatalf("a valid status response of %d bytes does not fit the %d bytes that a Gateway reads", len(body), appdeploybundle.MaxStatusResponseBytes)
	}
}
