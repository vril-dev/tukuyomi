package handler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/appdeploybundle"
	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/edgeartifactbundle"
	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/openapirules"
	"tukuyomi/internal/runtimeartifactbundle"
	"tukuyomi/internal/waf"
)

func TestPostEdgeDeviceEnrollmentCreatesIdentityAndSendsSignedRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)
	store := getLogsStatsStore()
	if _, _, err := store.writeRequestCountryGeoIPConfigVersion("", requestCountryGeoIPConfigVersion{
		Present: true,
		Raw:     []byte("AccountID 123\nLicenseKey secret-license\nEditionIDs GeoLite2-Country\n"),
		Summary: requestCountryGeoIPConfigSummary{
			EditionIDs:              []string{"GeoLite2-Country"},
			SupportedCountryEdition: "GeoLite2-Country",
			HasAccountID:            true,
			HasLicenseKey:           true,
		},
	}, configVersionSourceImport, "", "test GeoIP config import", 0); err != nil {
		t.Fatalf("writeRequestCountryGeoIPConfigVersion: %v", err)
	}
	if _, _, err := store.writeRequestCountryMMDBAssetVersion("", requestCountryMMDBAssetVersion{
		Present: true,
		Raw:     []byte("test-mmdb-bytes"),
	}, configVersionSourceImport, "", "test MMDB asset import", 0); err != nil {
		t.Fatalf("writeRequestCountryMMDBAssetVersion: %v", err)
	}
	restoreConfig := saveConfigFilePathForTest(t, writeSettingsConfigFixture(t))
	defer restoreConfig()
	oldAllowInsecureDefaults := config.AllowInsecureDefaults
	oldRemoteSSHCenterSigningKey := config.RemoteSSHGatewayCenterSigningPublicKey
	config.AllowInsecureDefaults = true
	config.RemoteSSHGatewayCenterSigningPublicKey = ""
	defer func() {
		config.AllowInsecureDefaults = oldAllowInsecureDefaults
		config.RemoteSSHGatewayCenterSigningPublicKey = oldRemoteSSHCenterSigningKey
	}()

	centerCalls := 0
	statusCalls := 0
	snapshotCalls := 0
	signingKeyCalls := 0
	centerDeviceStatus := "approved"
	centerSigningPublicKey := "ed25519:" + base64.StdEncoding.EncodeToString(bytesOfLengthForTest(ed25519.PublicKeySize, 0x21))
	var capturedPublicKey ed25519.PublicKey
	var capturedFingerprint string
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			centerCalls++
			expectedToken := "tky_enroll_test"
			if centerCalls == 2 {
				expectedToken = "tky_enroll_replace"
			}
			if got := r.Header.Get("X-Enrollment-Token"); got != expectedToken {
				t.Fatalf("token=%q want %q", got, expectedToken)
			}
			var req edgeDeviceEnrollmentWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode enrollment: %v", err)
			}
			if req.DeviceID != "edge-device-1" || req.KeyID != "default" {
				t.Fatalf("unexpected identity in enrollment: %+v", req)
			}
			nextPublicKey := verifySignedEdgeEnrollmentForTest(t, req)
			if centerCalls == 1 {
				capturedPublicKey = nextPublicKey
				capturedFingerprint = req.PublicKeyFingerprintSHA256
			} else if req.PublicKeyFingerprintSHA256 != capturedFingerprint {
				t.Fatalf("replacement enrollment rotated device key fingerprint=%q want %q", req.PublicKeyFingerprintSHA256, capturedFingerprint)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		case "/v1/device-status":
			statusCalls++
			var req edgeDeviceStatusWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			verifySignedEdgeStatusForTest(t, req, capturedPublicKey, capturedFingerprint)
			_, _ = w.Write([]byte(`{"status":"` + centerDeviceStatus + `","device_id":"edge-device-1","key_id":"default","product_id":"product-a","checked_at_unix":1700000000}`))
		case "/v1/device-config-snapshot":
			snapshotCalls++
			var req edgeDeviceConfigSnapshotWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode config snapshot: %v", err)
			}
			verifySignedEdgeConfigSnapshotForTest(t, req, capturedPublicKey, capturedFingerprint)
			assertEdgeConfigSnapshotHasDomains(t, req.Snapshot, []string{
				appConfigDomain,
				proxyConfigDomain,
				siteConfigDomain,
				tlsBindingConfigDomain,
				vhostConfigDomain,
				phpRuntimeInventoryConfigDomain,
				psgiRuntimeInventoryConfigDomain,
				scheduledTaskConfigDomain,
				responseCacheConfigBlobKey,
				upstreamRuntimeConfigDomain,
				requestCountryGeoIPConfigDomain,
				requestCountryMMDBConfigDomain,
			})
			if strings.Contains(string(req.Snapshot), "secret-license") || strings.Contains(string(req.Snapshot), "test-mmdb-bytes") {
				t.Fatalf("config snapshot leaked GeoIP secret or MMDB payload: %s", string(req.Snapshot))
			}
			_, _ = w.Write([]byte(`{"status":"stored","config_revision":` + quoteJSON(req.ConfigRevision) + `,"received_at_unix":1700000001}`))
		case "/v1/remote-ssh/signing-key":
			signingKeyCalls++
			_, _ = w.Write([]byte(`{"public_key":` + quoteJSON(centerSigningPublicKey) + `,"algorithm":"ed25519"}`))
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer center.Close()

	router := gin.New()
	router.GET("/edge/device-auth", GetEdgeDeviceAuthStatus)
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)
	router.POST("/edge/device-auth/refresh", PostEdgeDeviceStatusRefresh)
	router.POST("/edge/device-auth/remote-ssh/signing-key/refresh", PostEdgeRemoteSSHSigningKeyRefresh)

	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-1","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}
	if centerCalls != 1 {
		t.Fatalf("centerCalls=%d want 1", centerCalls)
	}
	if !strings.Contains(rec.Body.String(), `"identity_configured":true`) || !strings.Contains(rec.Body.String(), `"enrollment_status":"pending"`) {
		t.Fatalf("unexpected enrollment response: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"proxy_locked":true`) {
		t.Fatalf("pending enrollment should lock proxy: %s", rec.Body.String())
	}
	pendingDuplicate := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_pending_duplicate","device_id":"edge-device-1","key_id":"default"}`
	pendingDuplicateRec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", pendingDuplicate)
	if pendingDuplicateRec.Code != http.StatusConflict {
		t.Fatalf("pending duplicate code=%d body=%s", pendingDuplicateRec.Code, pendingDuplicateRec.Body.String())
	}
	if centerCalls != 1 {
		t.Fatalf("pending duplicate should not call center, centerCalls=%d", centerCalls)
	}

	status := performEdgeDeviceRequest(router, http.MethodGet, "/edge/device-auth", "")
	if status.Code != http.StatusOK {
		t.Fatalf("status code=%d body=%s", status.Code, status.Body.String())
	}
	if !strings.Contains(status.Body.String(), `"device_id":"edge-device-1"`) || !strings.Contains(status.Body.String(), `"center_url":`+quoteJSON(center.URL)) {
		t.Fatalf("status missing identity: %s", status.Body.String())
	}
	if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonNotApproved {
		t.Fatalf("pending identity gate=%+v", gate)
	}

	refresh := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/refresh", `{}`)
	if refresh.Code != http.StatusOK {
		t.Fatalf("refresh code=%d body=%s", refresh.Code, refresh.Body.String())
	}
	if statusCalls != 1 {
		t.Fatalf("statusCalls=%d want 1", statusCalls)
	}
	if !strings.Contains(refresh.Body.String(), `"enrollment_status":"approved"`) ||
		!strings.Contains(refresh.Body.String(), `"center_product_id":"product-a"`) ||
		!strings.Contains(refresh.Body.String(), `"config_snapshot_revision":"`) ||
		!strings.Contains(refresh.Body.String(), `"proxy_locked":false`) {
		t.Fatalf("unexpected refresh response: %s", refresh.Body.String())
	}
	if snapshotCalls != 1 {
		t.Fatalf("snapshotCalls=%d want 1", snapshotCalls)
	}
	if gate := currentEdgeProxyGateState(); gate.Locked {
		t.Fatalf("approved identity should unlock proxy, gate=%+v", gate)
	}
	_, _, importedCfg, err := loadAppConfigStorage(false)
	if err != nil {
		t.Fatalf("load app config after center signing key import: %v", err)
	}
	if importedCfg.RemoteSSH.Gateway.CenterSigningPublicKey != centerSigningPublicKey {
		t.Fatalf("imported center signing key=%q want %q", importedCfg.RemoteSSH.Gateway.CenterSigningPublicKey, centerSigningPublicKey)
	}
	if config.RemoteSSHGatewayCenterSigningPublicKey != centerSigningPublicKey {
		t.Fatalf("runtime center signing key=%q want %q", config.RemoteSSHGatewayCenterSigningPublicKey, centerSigningPublicKey)
	}
	if signingKeyCalls != 1 {
		t.Fatalf("signingKeyCalls=%d want 1", signingKeyCalls)
	}
	rotatedCenterSigningPublicKey := "ed25519:" + base64.StdEncoding.EncodeToString(bytesOfLengthForTest(ed25519.PublicKeySize, 0x22))
	centerSigningPublicKey = rotatedCenterSigningPublicKey
	missingConfirm := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/remote-ssh/signing-key/refresh", `{}`)
	if missingConfirm.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing confirm signing key refresh code=%d body=%s", missingConfirm.Code, missingConfirm.Body.String())
	}
	explicitRefresh := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/remote-ssh/signing-key/refresh", `{"confirm":true}`)
	if explicitRefresh.Code != http.StatusOK {
		t.Fatalf("explicit signing key refresh code=%d body=%s", explicitRefresh.Code, explicitRefresh.Body.String())
	}
	if !strings.Contains(explicitRefresh.Body.String(), quoteJSON(rotatedCenterSigningPublicKey)) {
		t.Fatalf("explicit signing key refresh did not return rotated key: %s", explicitRefresh.Body.String())
	}
	_, _, refreshedCfg, err := loadAppConfigStorage(false)
	if err != nil {
		t.Fatalf("load app config after explicit signing key refresh: %v", err)
	}
	if refreshedCfg.RemoteSSH.Gateway.CenterSigningPublicKey != rotatedCenterSigningPublicKey {
		t.Fatalf("refreshed center signing key=%q want %q", refreshedCfg.RemoteSSH.Gateway.CenterSigningPublicKey, rotatedCenterSigningPublicKey)
	}
	if config.RemoteSSHGatewayCenterSigningPublicKey != rotatedCenterSigningPublicKey {
		t.Fatalf("runtime refreshed center signing key=%q want %q", config.RemoteSSHGatewayCenterSigningPublicKey, rotatedCenterSigningPublicKey)
	}
	if signingKeyCalls != 2 {
		t.Fatalf("signingKeyCalls=%d want 2", signingKeyCalls)
	}

	mismatch := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"other-device"}`
	mismatchRec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", mismatch)
	if mismatchRec.Code != http.StatusConflict {
		t.Fatalf("mismatch code=%d body=%s", mismatchRec.Code, mismatchRec.Body.String())
	}
	if centerCalls != 1 {
		t.Fatalf("identity mismatch should not call center, centerCalls=%d", centerCalls)
	}
	approvedDuplicate := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_approved_duplicate","device_id":"edge-device-1","key_id":"default"}`
	approvedDuplicateRec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", approvedDuplicate)
	if approvedDuplicateRec.Code != http.StatusConflict {
		t.Fatalf("approved duplicate code=%d body=%s", approvedDuplicateRec.Code, approvedDuplicateRec.Body.String())
	}
	if centerCalls != 1 {
		t.Fatalf("approved duplicate should not call center, centerCalls=%d", centerCalls)
	}

	centerDeviceStatus = "revoked"
	revokedRefresh := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/refresh", `{}`)
	if revokedRefresh.Code != http.StatusOK {
		t.Fatalf("revoked refresh code=%d body=%s", revokedRefresh.Code, revokedRefresh.Body.String())
	}
	if !strings.Contains(revokedRefresh.Body.String(), `"enrollment_status":"revoked"`) ||
		!strings.Contains(revokedRefresh.Body.String(), `"proxy_locked":true`) {
		t.Fatalf("unexpected revoked refresh response: %s", revokedRefresh.Body.String())
	}
	if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonNotApproved {
		t.Fatalf("revoked identity should lock proxy, gate=%+v", gate)
	}

	replacement := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_replace"}`
	replacementRec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", replacement)
	if replacementRec.Code != http.StatusAccepted {
		t.Fatalf("replacement enroll code=%d body=%s", replacementRec.Code, replacementRec.Body.String())
	}
	if centerCalls != 2 {
		t.Fatalf("replacement enrollment did not call center, centerCalls=%d", centerCalls)
	}
	if !strings.Contains(replacementRec.Body.String(), `"device_id":"edge-device-1"`) ||
		!strings.Contains(replacementRec.Body.String(), `"enrollment_status":"pending"`) ||
		!strings.Contains(replacementRec.Body.String(), `"proxy_locked":true`) {
		t.Fatalf("unexpected replacement enrollment response: %s", replacementRec.Body.String())
	}

	centerDeviceStatus = "approved"
	reapprovedRefresh := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/refresh", `{}`)
	if reapprovedRefresh.Code != http.StatusOK {
		t.Fatalf("reapproved refresh code=%d body=%s", reapprovedRefresh.Code, reapprovedRefresh.Body.String())
	}
	if !strings.Contains(reapprovedRefresh.Body.String(), `"enrollment_status":"approved"`) ||
		!strings.Contains(reapprovedRefresh.Body.String(), `"proxy_locked":false`) {
		t.Fatalf("unexpected reapproved refresh response: %s", reapprovedRefresh.Body.String())
	}
}

func TestPostEdgeDeviceEnrollmentFallsBackWhenRootReturnsNonCenter200(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-protected-fallback.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	rootCalls := 0
	protectedCalls := 0
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			rootCalls++
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><title>default app</title>"))
		case "/center-api/v1/enroll":
			protectedCalls++
			if got := r.Header.Get("X-Enrollment-Token"); got != "tky_enroll_test" {
				t.Fatalf("token=%q want tky_enroll_test", got)
			}
			var req edgeDeviceEnrollmentWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode enrollment: %v", err)
			}
			if req.DeviceID != "edge-device-1" || req.KeyID != "default" {
				t.Fatalf("unexpected identity in enrollment: %+v", req)
			}
			verifySignedEdgeEnrollmentForTest(t, req)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending","device_id":"edge-device-1","key_id":"default"}`))
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer center.Close()

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)

	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-1","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rootCalls != 1 || protectedCalls != 1 {
		t.Fatalf("rootCalls=%d protectedCalls=%d want 1 each", rootCalls, protectedCalls)
	}
	if !strings.Contains(rec.Body.String(), `"enrollment_status":"pending"`) ||
		!strings.Contains(rec.Body.String(), `"center_url":`+quoteJSON(center.URL+"/center-api")) {
		t.Fatalf("unexpected enrollment response: %s", rec.Body.String())
	}
}

func TestPostEdgeDeviceEnrollmentKeepsEnteredCenterURLWhenAllCandidatesFail(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-enroll-all-fail.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	var calls int32
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<!doctype html><title>bad gateway</title>"))
	}))
	defer center.Close()

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)

	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-1","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("center calls=%d want root and protected candidates", got)
	}
	identity, found, err := loadEdgeDeviceIdentity(getLogsStatsStore())
	if err != nil || !found {
		t.Fatalf("loadEdgeDeviceIdentity found=%v err=%v", found, err)
	}
	if identity.CenterURL != center.URL {
		t.Fatalf("center_url=%q want entered %q", identity.CenterURL, center.URL)
	}
}

func TestEdgeDeviceStatusRefreshKeepsCenterURLUntilACandidateAccepts(t *testing.T) {
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-refresh-center-url.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	var centerDown atomic.Bool
	centerDown.Store(true)
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if centerDown.Load() {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<!doctype html><title>bad gateway</title>"))
			return
		}
		switch r.URL.Path {
		case "/center-api/v1/device-status":
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer center.Close()

	store := getLogsStatsStore()
	identity := newEdgeDeviceIdentityForTest(t)
	identity.EnrollmentStatus = edgeEnrollmentStatusApproved
	identity.CenterURL = center.URL
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		t.Fatalf("upsertEdgeDeviceIdentity: %v", err)
	}

	if _, err := refreshEdgeDeviceCenterStatus(context.Background()); err == nil {
		t.Fatal("refresh succeeded while every Center candidate failed")
	}
	stored, found, err := loadEdgeDeviceIdentity(store)
	if err != nil || !found {
		t.Fatalf("loadEdgeDeviceIdentity found=%v err=%v", found, err)
	}
	if stored.CenterURL != center.URL {
		t.Fatalf("center_url after failed refresh=%q want %q", stored.CenterURL, center.URL)
	}

	centerDown.Store(false)
	if _, err := refreshEdgeDeviceCenterStatus(context.Background()); err != nil {
		t.Fatalf("refresh through protected candidate: %v", err)
	}
	stored, found, err = loadEdgeDeviceIdentity(store)
	if err != nil || !found {
		t.Fatalf("loadEdgeDeviceIdentity found=%v err=%v", found, err)
	}
	if want := center.URL + "/center-api"; stored.CenterURL != want {
		t.Fatalf("center_url after accepted refresh=%q want %q", stored.CenterURL, want)
	}
}

func TestBootstrapCenterProtectedGatewayEnablesEdgeAndApprovesIdentity(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "gateway.db")
	configPath := filepath.Join(tmp, "config.json")
	raw := `{
  "edge": {
    "enabled": false,
    "device_auth": {
      "enabled": false,
      "status_refresh_interval_sec": 0
    }
  },
  "storage": {
    "db_driver": "sqlite",
    "db_path": "db/tukuyomi.db",
    "db_dsn": ""
  }
}`
	if err := os.WriteFile(configPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	restoreConfig := saveConfigFilePathForTest(t, configPath)
	defer restoreConfig()
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)
	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected db store")
	}
	if _, err := store.writeProxyConfigVersion("", ProxyRulesConfig{}, configVersionSourceImport, "", "test proxy seed", 0); err != nil {
		t.Fatalf("write proxy seed: %v", err)
	}
	seedBypass, err := bypassconf.MarshalJSON(bypassconf.File{Default: bypassconf.Scope{Entries: []bypassconf.Entry{
		{Path: "/healthz"},
	}}})
	if err != nil {
		t.Fatalf("marshal bypass seed: %v", err)
	}
	if _, err := store.writePolicyJSONConfigVersion("", mustPolicyJSONSpec(bypassConfigBlobKey), seedBypass, configVersionSourceImport, "", "test bypass seed", 0); err != nil {
		t.Fatalf("write bypass seed: %v", err)
	}

	first, err := BootstrapCenterProtectedGateway(context.Background(), CenterProtectedGatewayBootstrapOptions{
		CenterURL:                "http://127.0.0.1:9092",
		GatewayAPIBasePath:       "/center-api",
		CenterAPIBasePath:        "/center-manage-api",
		CenterUIBasePath:         "/center-ui",
		DeviceID:                 "gateway-a",
		CenterTLSCABundleFile:    "conf/center-ca.pem",
		CenterTLSServerName:      "center.example.local",
		GatewayAdminExternalMode: "full_external",
	})
	if err != nil {
		t.Fatalf("BootstrapCenterProtectedGateway prepare: %v", err)
	}
	if !first.AppConfigUpdated {
		t.Fatal("expected bootstrap to update app_config")
	}
	if first.DeviceID != "gateway-a" || first.KeyID != "default" {
		t.Fatalf("unexpected identity: %+v", first)
	}
	if !strings.Contains(first.PublicKeyPEM, "BEGIN PUBLIC KEY") {
		t.Fatalf("public key PEM missing header: %q", first.PublicKeyPEM)
	}
	if first.EnrollmentStatus != edgeEnrollmentStatusLocal {
		t.Fatalf("status=%q want local", first.EnrollmentStatus)
	}

	_, _, cfg, err := loadAppConfigStorage(false)
	if err != nil {
		t.Fatalf("load app config: %v", err)
	}
	if !cfg.Edge.Enabled || !cfg.Edge.DeviceAuth.Enabled {
		t.Fatalf("edge config was not enabled: %+v", cfg.Edge)
	}
	if cfg.Edge.DeviceAuth.StatusRefreshIntervalSec != config.DefaultEdgeDeviceStatusRefreshSec {
		t.Fatalf("poll interval=%d want %d", cfg.Edge.DeviceAuth.StatusRefreshIntervalSec, config.DefaultEdgeDeviceStatusRefreshSec)
	}
	if cfg.RemoteSSH.Gateway.CenterTLSCABundleFile != "conf/center-ca.pem" || cfg.RemoteSSH.Gateway.CenterTLSServerName != "center.example.local" {
		t.Fatalf("center tls trust settings were not bootstrapped: %+v", cfg.RemoteSSH.Gateway)
	}
	if cfg.Admin.ExternalMode != "full_external" {
		t.Fatalf("admin external mode=%q want full_external", cfg.Admin.ExternalMode)
	}
	proxyCfg, proxyRec, found, err := store.loadActiveProxyConfig()
	if err != nil {
		t.Fatalf("load proxy config: %v", err)
	}
	if !found {
		t.Fatal("proxy config was not seeded")
	}
	if len(proxyCfg.Upstreams) != 1 || proxyCfg.Upstreams[0].Name != "center" || proxyCfg.Upstreams[0].URL != "http://127.0.0.1:9092" {
		t.Fatalf("center upstream was not bootstrapped: %+v", proxyCfg.Upstreams)
	}
	if len(proxyCfg.Routes) != 3 || proxyCfg.Routes[0].Name != "center-api" || proxyCfg.Routes[1].Name != "center-manage-api" || proxyCfg.Routes[2].Name != "center-ui" {
		t.Fatalf("center routes were not bootstrapped: %+v", proxyCfg.Routes)
	}
	if proxyCfg.Routes[0].Match.Path == nil || proxyCfg.Routes[0].Match.Path.Value != "/center-api" {
		t.Fatalf("center device api route match mismatch: %+v", proxyCfg.Routes[0])
	}
	if proxyCfg.Routes[0].Action.PathRewrite == nil || proxyCfg.Routes[0].Action.PathRewrite.Prefix != "/" {
		t.Fatalf("center device api route rewrite mismatch: %+v", proxyCfg.Routes[0].Action)
	}
	if proxyCfg.Routes[1].Match.Path == nil || proxyCfg.Routes[1].Match.Path.Value != "/center-manage-api" {
		t.Fatalf("center api route match mismatch: %+v", proxyCfg.Routes[1])
	}
	if proxyCfg.Routes[1].Action.PathRewrite != nil {
		t.Fatalf("center api route rewrite mismatch: %+v", proxyCfg.Routes[1].Action)
	}
	bypassRaw, bypassRec, found, err := store.loadActivePolicyJSONConfig(mustPolicyJSONSpec(bypassConfigBlobKey))
	if err != nil {
		t.Fatalf("load bypass config: %v", err)
	}
	if !found {
		t.Fatal("bypass config was not preserved")
	}
	parsedBypass, err := bypassconf.Parse(string(bypassRaw))
	if err != nil {
		t.Fatalf("parse bypass config: %v raw=%s", err, string(bypassRaw))
	}
	for _, entry := range parsedBypass.Default.Entries {
		if strings.TrimRight(entry.Path, "/") == "/center-api" || strings.TrimRight(entry.Path, "/") == "/center-manage-api" || strings.TrimRight(entry.Path, "/") == "/center-ui" {
			t.Fatalf("center route leaked into WAF bypass: %s", string(bypassRaw))
		}
	}
	if !strings.Contains(string(bypassRaw), `"/healthz"`) {
		t.Fatalf("unrelated bypass entry was not preserved: %s", string(bypassRaw))
	}

	_, appETag, operatorCfg, err := loadAppConfigStorage(false)
	if err != nil {
		t.Fatalf("load operator app config: %v", err)
	}
	operatorCfg.Admin.ExternalMode = "deny_external"
	operatorCfg.Admin.TrustedCIDRs = []string{"127.0.0.1/32", "::1/128", "198.51.100.10/32"}
	if _, err := persistSettingsAppConfig(operatorCfg, appETag, ""); err != nil {
		t.Fatalf("persist operator app config: %v", err)
	}

	proxyCfg.Routes[1].Match.Hosts = []string{"center.example.test"}
	proxyCfg.Routes[1].Access = &ProxyRouteAccess{
		AllowCIDRs: []string{"127.0.0.1/32", "::1/128", "198.51.100.10/32"},
		DenyCIDRs:  []string{"203.0.113.0/24"},
	}
	proxyCfg.Routes[2].Match.Hosts = []string{"center.example.test"}
	proxyCfg.Routes[2].Access = &ProxyRouteAccess{
		AllowCIDRs: []string{"127.0.0.1/32", "::1/128", "198.51.100.10/32"},
	}
	if _, err := store.writeProxyConfigVersion(proxyRec.ETag, proxyCfg, configVersionSourceApply, "operator", "operator proxy access lock", 0); err != nil {
		t.Fatalf("persist operator proxy config: %v", err)
	}
	operatorBypass, err := bypassconf.MarshalJSON(bypassconf.File{Default: bypassconf.Scope{Entries: []bypassconf.Entry{
		{Path: "/center-api"},
		{Path: "/center-manage-api"},
		{Path: "/center-ui"},
		{Path: "/healthz"},
	}}})
	if err != nil {
		t.Fatalf("marshal operator bypass config: %v", err)
	}
	if _, err := store.writePolicyJSONConfigVersion(bypassRec.ETag, mustPolicyJSONSpec(bypassConfigBlobKey), operatorBypass, configVersionSourceApply, "operator", "operator bypass lock", 0); err != nil {
		t.Fatalf("persist operator bypass config: %v", err)
	}

	second, err := BootstrapCenterProtectedGateway(context.Background(), CenterProtectedGatewayBootstrapOptions{
		CenterURL:          "http://127.0.0.1:9092",
		GatewayAPIBasePath: "/center-api",
		CenterAPIBasePath:  "/center-manage-api",
		CenterUIBasePath:   "/center-ui",
		DeviceID:           "gateway-a",
		MarkApproved:       true,
	})
	if err != nil {
		t.Fatalf("BootstrapCenterProtectedGateway approve: %v", err)
	}
	if second.AppConfigUpdated {
		t.Fatal("second bootstrap should be idempotent for app_config")
	}
	_, _, afterCfg, err := loadAppConfigStorage(false)
	if err != nil {
		t.Fatalf("load app config after second bootstrap: %v", err)
	}
	if afterCfg.Admin.ExternalMode != "deny_external" {
		t.Fatalf("admin external mode reset to %q", afterCfg.Admin.ExternalMode)
	}
	if strings.Join(afterCfg.Admin.TrustedCIDRs, ",") != "127.0.0.1/32,::1/128,198.51.100.10/32" {
		t.Fatalf("admin trusted cidrs reset: %+v", afterCfg.Admin.TrustedCIDRs)
	}
	proxyAfterCfg, _, found, err := store.loadActiveProxyConfig()
	if err != nil {
		t.Fatalf("load proxy config after second bootstrap: %v", err)
	}
	if !found {
		t.Fatal("proxy config missing after second bootstrap")
	}
	if got := strings.Join(proxyAfterCfg.Routes[0].Match.Hosts, ","); got != "center.example.test" {
		t.Fatalf("center-api hosts were not inherited: %q", got)
	}
	if proxyAfterCfg.Routes[0].Access != nil {
		t.Fatalf("center-api should not inherit manage API source restrictions: %+v", proxyAfterCfg.Routes[0].Access)
	}
	if got := strings.Join(proxyAfterCfg.Routes[1].Match.Hosts, ","); got != "center.example.test" {
		t.Fatalf("center-manage-api hosts reset: %q", got)
	}
	if proxyAfterCfg.Routes[1].Access == nil ||
		strings.Join(proxyAfterCfg.Routes[1].Access.AllowCIDRs, ",") != "127.0.0.1/32,::1/128,198.51.100.10/32" ||
		strings.Join(proxyAfterCfg.Routes[1].Access.DenyCIDRs, ",") != "203.0.113.0/24" {
		t.Fatalf("center-manage-api access reset: %+v", proxyAfterCfg.Routes[1].Access)
	}
	if got := strings.Join(proxyAfterCfg.Routes[2].Match.Hosts, ","); got != "center.example.test" {
		t.Fatalf("center-ui hosts reset: %q", got)
	}
	if proxyAfterCfg.Routes[2].Access == nil ||
		strings.Join(proxyAfterCfg.Routes[2].Access.AllowCIDRs, ",") != "127.0.0.1/32,::1/128,198.51.100.10/32" {
		t.Fatalf("center-ui access reset: %+v", proxyAfterCfg.Routes[2].Access)
	}
	bypassAfterRaw, _, found, err := store.loadActivePolicyJSONConfig(mustPolicyJSONSpec(bypassConfigBlobKey))
	if err != nil {
		t.Fatalf("load bypass config after second bootstrap: %v", err)
	}
	if !found {
		t.Fatal("bypass config missing after second bootstrap")
	}
	for _, want := range []string{`"path": "/center-api"`, `"path": "/center-manage-api"`, `"path": "/center-ui"`, `"path": "/healthz"`} {
		if !strings.Contains(string(bypassAfterRaw), want) {
			t.Fatalf("operator bypass entry %s reset: %s", want, string(bypassAfterRaw))
		}
	}
	if second.PublicKeyFingerprintSHA256 != first.PublicKeyFingerprintSHA256 {
		t.Fatalf("fingerprint rotated: %q != %q", second.PublicKeyFingerprintSHA256, first.PublicKeyFingerprintSHA256)
	}
	if second.EnrollmentStatus != edgeEnrollmentStatusApproved {
		t.Fatalf("status=%q want approved", second.EnrollmentStatus)
	}
	status, err := currentEdgeDeviceAuthStatus()
	if err != nil {
		t.Fatalf("currentEdgeDeviceAuthStatus: %v", err)
	}
	if status.EnrollmentStatus != edgeEnrollmentStatusApproved || status.CenterURL != "http://127.0.0.1:9092" {
		t.Fatalf("unexpected current status: %+v", status)
	}
}

func TestBootstrapCenterProtectedGatewayRejectsInvalidAdminExternalMode(t *testing.T) {
	_, err := BootstrapCenterProtectedGateway(context.Background(), CenterProtectedGatewayBootstrapOptions{
		CenterURL:                "http://127.0.0.1:9092",
		GatewayAdminExternalMode: "public",
	})
	if err == nil {
		t.Fatal("expected invalid admin external mode error")
	}
	if !strings.Contains(err.Error(), "gateway admin external mode") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEdgeDeviceStatusAutoRefreshUpdatesCachedApproval(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-auto-refresh.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	statusCalls := 0
	snapshotCalls := 0
	var capturedPublicKey ed25519.PublicKey
	var capturedFingerprint string
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var req edgeDeviceEnrollmentWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode enrollment: %v", err)
			}
			capturedPublicKey = verifySignedEdgeEnrollmentForTest(t, req)
			capturedFingerprint = req.PublicKeyFingerprintSHA256
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		case "/v1/device-status":
			statusCalls++
			var req edgeDeviceStatusWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			verifySignedEdgeStatusForTest(t, req, capturedPublicKey, capturedFingerprint)
			_, _ = w.Write([]byte(`{"status":"approved","device_id":"edge-device-1","key_id":"default","product_id":"product-a","checked_at_unix":1700000000}`))
		case "/v1/device-config-snapshot":
			snapshotCalls++
			var req edgeDeviceConfigSnapshotWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode config snapshot: %v", err)
			}
			verifySignedEdgeConfigSnapshotForTest(t, req, capturedPublicKey, capturedFingerprint)
			_, _ = w.Write([]byte(`{"status":"stored","config_revision":` + quoteJSON(req.ConfigRevision) + `,"received_at_unix":1700000001}`))
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer center.Close()

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)

	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-1","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}

	status, attempted, err := autoRefreshEdgeDeviceCenterStatus(context.Background())
	if err != nil {
		t.Fatalf("autoRefreshEdgeDeviceCenterStatus: %v", err)
	}
	if !attempted {
		t.Fatal("auto refresh should attempt after enrollment")
	}
	if statusCalls != 1 {
		t.Fatalf("statusCalls=%d want 1", statusCalls)
	}
	if status.EnrollmentStatus != edgeEnrollmentStatusApproved || status.ProxyLocked {
		t.Fatalf("unexpected auto refresh status: %+v", status)
	}
	if snapshotCalls != 1 || status.ConfigSnapshotRevision == "" {
		t.Fatalf("config snapshot not pushed, calls=%d status=%+v", snapshotCalls, status)
	}
	if gate := currentEdgeProxyGateState(); gate.Locked {
		t.Fatalf("approved identity should unlock proxy, gate=%+v", gate)
	}
}

func TestApplyEdgeRuntimeRemovalDeletesUnusedManagedPHPBundle(t *testing.T) {
	restoreRuntime := resetPHPFoundationRuntimesForTest(t)
	defer restoreRuntime()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	t.Chdir(tmp)
	inventoryPath := filepath.Join("data", "php-fpm", "inventory.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php83", testPHPRuntimeArtifactOptions{})
	rootDir := phpRuntimeRootDirFromInventoryPath(inventoryPath)
	bundleDir := filepath.Join(rootDir, "binaries", "php83")
	runtimeDir := filepath.Join(rootDir, "runtime", "php83")
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		t.Fatalf("mkdir runtime dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "php-fpm.conf"), []byte("[global]\n"), 0o600); err != nil {
		t.Fatalf("write runtime config: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}

	applyEdgeRuntimeRemoval(edgeRuntimeDeviceAssignment{
		RuntimeFamily: "php-fpm",
		RuntimeID:     "php83",
		DesiredState:  "removed",
	})

	if _, err := os.Stat(bundleDir); !os.IsNotExist(err) {
		t.Fatalf("bundle dir stat err=%v, want not exist", err)
	}
	if _, err := os.Stat(runtimeDir); !os.IsNotExist(err) {
		t.Fatalf("runtime dir stat err=%v, want not exist", err)
	}
	status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("php-fpm", "php83")]
	if status.ApplyState != "removed" || status.ApplyError != "" {
		t.Fatalf("apply status=%+v, want removed without error", status)
	}
	summary := currentEdgeRuntimeInventorySummary()
	if len(summary) != 1 || summary[0].RuntimeFamily != "php-fpm" || summary[0].RuntimeID != "php83" || summary[0].ApplyState != "removed" {
		t.Fatalf("summary=%+v, want virtual removed runtime", summary)
	}
}

func TestApplyEdgeRuntimeRemovalBlocksReferencedPHPRuntime(t *testing.T) {
	restoreRuntime := resetPHPFoundationRuntimesForTest(t)
	defer restoreRuntime()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	t.Chdir(tmp)
	inventoryPath := filepath.Join("data", "php-fpm", "inventory.json")
	vhostPath := filepath.Join(tmp, "data", "php-fpm", "vhosts.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{"vhosts":[{"name":"app","mode":"php-fpm","hostname":"127.0.0.1","listen_port":19083,"document_root":"data/runtime-sites/app/public","runtime_id":"php83","generated_target":"app-php"}]}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php83", testPHPRuntimeArtifactOptions{})
	bundleDir := filepath.Join(phpRuntimeRootDirFromInventoryPath(inventoryPath), "binaries", "php83")
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}

	applyEdgeRuntimeRemoval(edgeRuntimeDeviceAssignment{
		RuntimeFamily: "php-fpm",
		RuntimeID:     "php83",
		DesiredState:  "removed",
	})

	if _, err := os.Stat(bundleDir); err != nil {
		t.Fatalf("bundle dir should remain: %v", err)
	}
	status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("php-fpm", "php83")]
	if status.ApplyState != "blocked" || !strings.Contains(status.ApplyError, "app-php") {
		t.Fatalf("apply status=%+v, want blocked with generated target", status)
	}
}

func TestApplyEdgeRuntimeInstallDownloadsAndInstallsPHPArtifact(t *testing.T) {
	restoreRuntime := resetPHPFoundationRuntimesForTest(t)
	defer restoreRuntime()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	t.Chdir(tmp)
	inventoryPath := filepath.Join("data", "php-fpm", "inventory.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}

	artifact := buildGatewayRuntimeArtifactForTest(t, "php83")
	identity := newEdgeDeviceIdentityForTest(t)
	publicKey := publicKeyFromEdgeIdentityForTest(t, identity)
	downloadCalls := 0
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/runtime-artifact-download" {
			t.Fatalf("unexpected path=%q", r.URL.Path)
		}
		downloadCalls++
		var req edgeRuntimeArtifactDownloadWireRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode download request: %v", err)
		}
		verifySignedEdgeRuntimeArtifactDownloadForTest(t, req, publicKey, identity.PublicKeyFingerprintSHA256)
		if req.ArtifactRevision != artifact.Revision || req.ArtifactHash != artifact.ArtifactHash {
			t.Fatalf("download request artifact=%s/%s want %s/%s", req.ArtifactRevision, req.ArtifactHash, artifact.Revision, artifact.ArtifactHash)
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(artifact.Compressed)
	}))
	defer center.Close()
	identity.CenterURL = center.URL

	applyEdgePHPRuntimeInstall(context.Background(), identity, assignmentForRuntimeArtifactForTest(artifact), "php83")

	if downloadCalls != 1 {
		t.Fatalf("downloadCalls=%d want 1", downloadCalls)
	}
	bundleDir := filepath.Join(phpRuntimeRootDirFromInventoryPath(inventoryPath), "binaries", "php83")
	for _, name := range []string{"php-fpm", "php", "modules.json", "runtime.json", "rootfs/usr/local/sbin/php-fpm", "rootfs/usr/bin/php", "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"} {
		if _, err := os.Stat(filepath.Join(bundleDir, filepath.FromSlash(name))); err != nil {
			t.Fatalf("installed file %s missing: %v", name, err)
		}
	}
	rawManifest, err := os.ReadFile(filepath.Join(bundleDir, "runtime.json"))
	if err != nil {
		t.Fatalf("read installed runtime manifest: %v", err)
	}
	var manifest phpRuntimeArtifactManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		t.Fatalf("decode installed runtime manifest: %v", err)
	}
	if manifest.BinaryPath != "data/php-fpm/binaries/php83/php-fpm" || manifest.CLIBinaryPath != "data/php-fpm/binaries/php83/php" {
		t.Fatalf("installed manifest paths=%q/%q, want relative data paths", manifest.BinaryPath, manifest.CLIBinaryPath)
	}
	status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("php-fpm", "php83")]
	if status.ApplyState != "installed" || status.ArtifactRevision != artifact.Revision || status.ArtifactHash != artifact.ArtifactHash {
		t.Fatalf("apply status=%+v, want installed artifact", status)
	}
	summary := currentEdgeRuntimeInventorySummary()
	if len(summary) != 1 || summary[0].RuntimeID != "php83" || summary[0].Source != "center" ||
		summary[0].ArtifactRevision != artifact.Revision || summary[0].ArtifactHash != artifact.ArtifactHash ||
		summary[0].ApplyState != "installed" {
		t.Fatalf("summary=%+v, want installed center runtime", summary)
	}
}

func TestApplyEdgeRuntimeInstallDownloadsAndInstallsPSGIArtifact(t *testing.T) {
	restoreRuntime := resetPHPFoundationRuntimesForTest(t)
	defer restoreRuntime()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	t.Chdir(tmp)
	inventoryPath := filepath.Join("data", "psgi", "inventory.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPSGIRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := InitPSGIRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPSGIRuntimeInventoryRuntime: %v", err)
	}

	artifact := buildGatewayPSGIRuntimeArtifactForTest(t, "perl538")
	identity := newEdgeDeviceIdentityForTest(t)
	publicKey := publicKeyFromEdgeIdentityForTest(t, identity)
	downloadCalls := 0
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/runtime-artifact-download" {
			t.Fatalf("unexpected path=%q", r.URL.Path)
		}
		downloadCalls++
		var req edgeRuntimeArtifactDownloadWireRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode download request: %v", err)
		}
		verifySignedEdgeRuntimeArtifactDownloadForTest(t, req, publicKey, identity.PublicKeyFingerprintSHA256)
		if req.ArtifactRevision != artifact.Revision || req.ArtifactHash != artifact.ArtifactHash {
			t.Fatalf("download request artifact=%s/%s want %s/%s", req.ArtifactRevision, req.ArtifactHash, artifact.Revision, artifact.ArtifactHash)
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(artifact.Compressed)
	}))
	defer center.Close()
	identity.CenterURL = center.URL

	applyEdgePSGIRuntimeInstall(context.Background(), identity, assignmentForRuntimeArtifactForTest(artifact), "perl538")

	if downloadCalls != 1 {
		t.Fatalf("downloadCalls=%d want 1", downloadCalls)
	}
	bundleDir := filepath.Join(psgiRuntimeRootDirFromInventoryPath(inventoryPath), "binaries", "perl538")
	for _, name := range []string{"perl", "starman", "modules.json", "runtime.json", "rootfs/usr/bin/perl", "rootfs/usr/bin/starman", "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"} {
		if _, err := os.Stat(filepath.Join(bundleDir, filepath.FromSlash(name))); err != nil {
			t.Fatalf("installed file %s missing: %v", name, err)
		}
	}
	rawManifest, err := os.ReadFile(filepath.Join(bundleDir, "runtime.json"))
	if err != nil {
		t.Fatalf("read installed runtime manifest: %v", err)
	}
	var manifest psgiRuntimeArtifactManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		t.Fatalf("decode installed runtime manifest: %v", err)
	}
	if manifest.PerlPath != "data/psgi/binaries/perl538/perl" || manifest.StarmanPath != "data/psgi/binaries/perl538/starman" {
		t.Fatalf("installed manifest paths=%q/%q, want relative data paths", manifest.PerlPath, manifest.StarmanPath)
	}
	status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("psgi", "perl538")]
	if status.ApplyState != "installed" || status.ArtifactRevision != artifact.Revision || status.ArtifactHash != artifact.ArtifactHash {
		t.Fatalf("apply status=%+v, want installed artifact", status)
	}
	var found bool
	for _, item := range currentEdgeRuntimeInventorySummary() {
		if item.RuntimeFamily != "psgi" || item.RuntimeID != "perl538" {
			continue
		}
		found = true
		if item.Source != "center" || item.ArtifactRevision != artifact.Revision ||
			item.ArtifactHash != artifact.ArtifactHash || item.ApplyState != "installed" {
			t.Fatalf("summary item=%+v, want installed center PSGI runtime", item)
		}
	}
	if !found {
		t.Fatalf("summary missing installed PSGI runtime: %+v", currentEdgeRuntimeInventorySummary())
	}
}

func TestApplyEdgeRuntimeInstallRejectsHashMismatch(t *testing.T) {
	restoreRuntime := resetPHPFoundationRuntimesForTest(t)
	defer restoreRuntime()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "data", "php-fpm", "inventory.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}

	artifact := buildGatewayRuntimeArtifactForTest(t, "php83")
	identity := newEdgeDeviceIdentityForTest(t)
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(artifact.Compressed)
	}))
	defer center.Close()
	identity.CenterURL = center.URL
	assignment := assignmentForRuntimeArtifactForTest(artifact)
	assignment.ArtifactHash = strings.Repeat("a", 64)

	applyEdgePHPRuntimeInstall(context.Background(), identity, assignment, "php83")

	status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("php-fpm", "php83")]
	if status.ApplyState != "failed" || !strings.Contains(status.ApplyError, "hash mismatch") {
		t.Fatalf("apply status=%+v, want failed hash mismatch", status)
	}
	bundleDir := filepath.Join(phpRuntimeRootDirFromInventoryPath(inventoryPath), "binaries", "php83")
	if _, err := os.Stat(bundleDir); !os.IsNotExist(err) {
		t.Fatalf("bundle dir stat err=%v, want not exist", err)
	}
}

func TestApplyEdgeRuntimeInstallKeepsRunningPHPRuntimeWhenDownloadFails(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	docroot := filepath.Join(tmp, "apps", "app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	port := closedLocalTCPPort(t)
	listenAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	vhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "127.0.0.1",
      "listen_port": ` + strconv.Itoa(port) + `,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "runtime_id": "php83",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8081", Weight: 1, Enabled: true},
			{Name: "primary", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
	}))
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php83", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.3",
		Version:     "PHP 8.3.99 (fpm-fcgi)",
		RunUser:     strconv.Itoa(os.Geteuid()),
		RunGroup:    strconv.Itoa(os.Getegid()),
		BinaryBody:  fakePHPRuntimeSupervisorBinaryBody(),
	})
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	importVhostRuntimeDBForTest(t, vhosts, inventoryCfg)
	importProxyRuntimeDBForTest(t, proxyRaw)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	if err := InitPHPRuntimeSupervisor(); err != nil {
		t.Fatalf("InitPHPRuntimeSupervisor: %v", err)
	}
	waitForTCPState(t, listenAddr, true)
	defer func() {
		_ = StopPHPRuntimeProcess("php83")
		waitForTCPState(t, listenAddr, false)
	}()
	before := PHPRuntimeProcessSnapshot()
	if len(before) != 1 || !before[0].Running || before[0].PID <= 0 {
		t.Fatalf("runtime before install=%+v, want one running process", before)
	}

	artifact := buildGatewayRuntimeArtifactForTest(t, "php83")
	identity := newEdgeDeviceIdentityForTest(t)
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(artifact.Compressed)
	}))
	defer center.Close()
	identity.CenterURL = center.URL
	assignment := assignmentForRuntimeArtifactForTest(artifact)
	assignment.ArtifactHash = strings.Repeat("a", 64)

	applyEdgePHPRuntimeInstall(context.Background(), identity, assignment, "php83")

	status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("php-fpm", "php83")]
	if status.ApplyState != "failed" || !strings.Contains(status.ApplyError, "hash mismatch") {
		t.Fatalf("apply status=%+v, want failed hash mismatch", status)
	}
	after := PHPRuntimeProcessSnapshot()
	if len(after) != 1 || !after[0].Running || after[0].PID != before[0].PID {
		t.Fatalf("runtime after failed download=%+v, want the same process still running (pid %d)", after, before[0].PID)
	}
	waitForTCPState(t, listenAddr, true)
}

type recordingRuntimeInstallController struct {
	localRuntimeAppProcessController
	mu           sync.Mutex
	calls        []string
	stopErr      error
	reconcileErr error
}

func (c *recordingRuntimeInstallController) record(call string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call)
}

func (c *recordingRuntimeInstallController) PHPRuntimeProcessSnapshot() []PHPRuntimeProcessStatus {
	return []PHPRuntimeProcessStatus{{RuntimeID: "php83", Running: true}}
}

func (c *recordingRuntimeInstallController) StopPHPRuntimeProcess(runtimeID string) error {
	c.record("stop " + runtimeID)
	return c.stopErr
}

func (c *recordingRuntimeInstallController) ReconcilePHPRuntimeSupervisor() error {
	return c.reconcileErr
}

func (c *recordingRuntimeInstallController) StartPHPRuntimeProcess(runtimeID string) error {
	c.record("start " + runtimeID)
	return nil
}

func (c *recordingRuntimeInstallController) PSGIRuntimeProcessSnapshot() []PSGIRuntimeProcessStatus {
	return []PSGIRuntimeProcessStatus{{ProcessID: "app", RuntimeID: "perl538", Running: true}}
}

func (c *recordingRuntimeInstallController) StopPSGIProcess(processID string) error {
	c.record("stop " + processID)
	return c.stopErr
}

func (c *recordingRuntimeInstallController) ReconcilePSGIRuntimeSupervisor() error {
	return c.reconcileErr
}

func (c *recordingRuntimeInstallController) StartPSGIProcess(processID string) error {
	c.record("start " + processID)
	return nil
}

func TestApplyEdgeRuntimeInstallStartsStoppedRuntimeAgainOnlyWhenInstallFails(t *testing.T) {
	cases := []struct {
		name       string
		family     string
		runtimeID  string
		processID  string
		binaryMode int64
		stopErr    error
		reconErr   error
		wantState  string
		wantError  string
	}{
		{"php-fpm installed", "php-fpm", "php83", "php83", 0o755, nil, nil, "installed", ""},
		{"php-fpm install fails", "php-fpm", "php83", "php83", 0o644, nil, nil, "failed", "not executable"},
		{"php-fpm reconcile fails after the install", "php-fpm", "php83", "php83", 0o755, nil, errors.New("reconcile boom"), "failed", "reconcile boom"},
		{"php-fpm stop fails", "php-fpm", "php83", "php83", 0o755, errors.New("stop boom"), nil, "failed", "stop boom"},
		{"psgi installed", "psgi", "perl538", "app", 0o755, nil, nil, "installed", ""},
		{"psgi install fails", "psgi", "perl538", "app", 0o644, nil, nil, "failed", "not executable"},
		{"psgi reconcile fails after the install", "psgi", "perl538", "app", 0o755, nil, errors.New("reconcile boom"), "failed", "reconcile boom"},
		{"psgi stop fails", "psgi", "perl538", "app", 0o755, errors.New("stop boom"), nil, "failed", "stop boom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restoreRuntime := resetPHPFoundationRuntimesForTest(t)
			defer restoreRuntime()
			restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
			defer restoreAssignments()
			controller := &recordingRuntimeInstallController{stopErr: tc.stopErr, reconcileErr: tc.reconErr}
			SetRuntimeAppProcessController(controller)
			defer ResetRuntimeAppProcessController()

			t.Chdir(t.TempDir())
			inventoryPath := filepath.Join("data", tc.family, "inventory.json")
			if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
				t.Fatalf("mkdir inventory: %v", err)
			}
			var artifact runtimeartifactbundle.Build
			if tc.family == "psgi" {
				if err := os.WriteFile(inventoryPath, []byte(defaultPSGIRuntimeInventoryRaw), 0o600); err != nil {
					t.Fatalf("write inventory: %v", err)
				}
				if err := InitPSGIRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
					t.Fatalf("InitPSGIRuntimeInventoryRuntime: %v", err)
				}
				artifact = buildGatewayPSGIRuntimeArtifactWithBinaryModeForTest(t, tc.runtimeID, tc.binaryMode)
			} else {
				if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
					t.Fatalf("write inventory: %v", err)
				}
				if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
					t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
				}
				artifact = buildGatewayRuntimeArtifactWithBinaryModeForTest(t, tc.runtimeID, tc.binaryMode)
			}
			center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(artifact.Compressed)
			}))
			defer center.Close()
			identity := newEdgeDeviceIdentityForTest(t)
			identity.CenterURL = center.URL

			if tc.family == "psgi" {
				applyEdgePSGIRuntimeInstall(context.Background(), identity, assignmentForRuntimeArtifactForTest(artifact), tc.runtimeID)
			} else {
				applyEdgePHPRuntimeInstall(context.Background(), identity, assignmentForRuntimeArtifactForTest(artifact), tc.runtimeID)
			}

			status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey(tc.family, tc.runtimeID)]
			if status.ApplyState != tc.wantState {
				t.Fatalf("apply status=%+v want state %q", status, tc.wantState)
			}
			if !strings.Contains(status.ApplyError, tc.wantError) {
				t.Fatalf("apply error=%q want it to keep %q", status.ApplyError, tc.wantError)
			}
			controller.mu.Lock()
			calls := append([]string(nil), controller.calls...)
			controller.mu.Unlock()
			if want := []string{"stop " + tc.processID, "start " + tc.processID}; !slices.Equal(calls, want) {
				t.Fatalf("calls=%v want %v", calls, want)
			}
		})
	}
}

// threePSGIProcessController runs three processes of one runtime; starting one
// of them fails.
type threePSGIProcessController struct {
	localRuntimeAppProcessController
	mu      sync.Mutex
	calls   []string
	startAt string
}

func (c *threePSGIProcessController) PSGIRuntimeProcessSnapshot() []PSGIRuntimeProcessStatus {
	return []PSGIRuntimeProcessStatus{
		{ProcessID: "a", RuntimeID: "perl538", Running: true},
		{ProcessID: "b", RuntimeID: "perl538", Running: true},
		{ProcessID: "c", RuntimeID: "perl538", Running: true},
	}
}

func (c *threePSGIProcessController) StopPSGIProcess(processID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, "stop "+processID)
	return nil
}

func (c *threePSGIProcessController) ReconcilePSGIRuntimeSupervisor() error { return nil }

func (c *threePSGIProcessController) StartPSGIProcess(processID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, "start "+processID)
	if processID == c.startAt {
		return errors.New("start boom " + processID)
	}
	return nil
}

func TestApplyEdgePSGIRuntimeInstallStartsEveryProcessWhenOneDoesNotStart(t *testing.T) {
	for _, failing := range []string{"a", "b", "c"} {
		t.Run("start of "+failing+" fails", func(t *testing.T) {
			restoreRuntime := resetPHPFoundationRuntimesForTest(t)
			defer restoreRuntime()
			restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
			defer restoreAssignments()
			controller := &threePSGIProcessController{startAt: failing}
			SetRuntimeAppProcessController(controller)
			defer ResetRuntimeAppProcessController()

			t.Chdir(t.TempDir())
			inventoryPath := filepath.Join("data", "psgi", "inventory.json")
			if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
				t.Fatalf("mkdir inventory: %v", err)
			}
			if err := os.WriteFile(inventoryPath, []byte(defaultPSGIRuntimeInventoryRaw), 0o600); err != nil {
				t.Fatalf("write inventory: %v", err)
			}
			if err := InitPSGIRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
				t.Fatalf("InitPSGIRuntimeInventoryRuntime: %v", err)
			}
			artifact := buildGatewayPSGIRuntimeArtifactWithBinaryModeForTest(t, "perl538", 0o755)
			center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(artifact.Compressed)
			}))
			defer center.Close()
			identity := newEdgeDeviceIdentityForTest(t)
			identity.CenterURL = center.URL

			applyEdgePSGIRuntimeInstall(context.Background(), identity, assignmentForRuntimeArtifactForTest(artifact), "perl538")

			status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("psgi", "perl538")]
			if status.ApplyState != "failed" || !strings.Contains(status.ApplyError, "start boom "+failing) {
				t.Fatalf("apply status=%+v, want failed with the error of %s", status, failing)
			}
			controller.mu.Lock()
			calls := append([]string(nil), controller.calls...)
			controller.mu.Unlock()
			want := []string{"stop a", "stop b", "stop c", "start a", "start b", "start c"}
			if !slices.Equal(calls, want) {
				t.Fatalf("calls=%v want %v", calls, want)
			}
		})
	}
}

func TestInstallEdgePHPRuntimeArtifactRejectsTargetMismatch(t *testing.T) {
	restoreRuntime := resetPHPFoundationRuntimesForTest(t)
	defer restoreRuntime()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "data", "php-fpm", "inventory.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}

	artifact := buildGatewayRuntimeArtifactForTest(t, "php83")
	artifact.Manifest.Target.DistroVersion = artifact.Manifest.Target.DistroVersion + "-mismatch"
	if edgeRuntimeArtifactTargetMatchesGateway(artifact.Manifest.Target) {
		t.Fatal("test target should not match gateway platform")
	}
	if err := installEdgePHPRuntimeArtifact(artifact.Compressed, runtimeartifactbundle.Parsed{
		Manifest:         artifact.Manifest,
		Files:            nil,
		Revision:         artifact.Revision,
		ArtifactHash:     artifact.ArtifactHash,
		CompressedSize:   artifact.CompressedSize,
		UncompressedSize: artifact.UncompressedSize,
		FileCount:        artifact.FileCount,
	}, assignmentForRuntimeArtifactForTest(artifact)); err == nil {
		t.Fatal("install should reject mismatched target before extraction")
	}
}

func TestApplyEdgeRuntimeRemovalDeletesUnusedManagedPSGIBundle(t *testing.T) {
	restoreRuntime := resetPHPFoundationRuntimesForTest(t)
	defer restoreRuntime()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "data", "psgi", "inventory.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPSGIRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	writeTestPSGIRuntimeArtifact(t, inventoryPath, "perl538")
	rootDir := psgiRuntimeRootDirFromInventoryPath(inventoryPath)
	bundleDir := filepath.Join(rootDir, "binaries", "perl538")
	runtimeDir := filepath.Join(rootDir, "runtime", "perl538")
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		t.Fatalf("mkdir runtime dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "process.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write runtime manifest: %v", err)
	}
	if err := InitPSGIRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPSGIRuntimeInventoryRuntime: %v", err)
	}

	applyEdgeRuntimeRemoval(edgeRuntimeDeviceAssignment{
		RuntimeFamily: "psgi",
		RuntimeID:     "perl538",
		DesiredState:  "removed",
	})

	if _, err := os.Stat(bundleDir); !os.IsNotExist(err) {
		t.Fatalf("bundle dir stat err=%v, want not exist", err)
	}
	if _, err := os.Stat(runtimeDir); !os.IsNotExist(err) {
		t.Fatalf("runtime dir stat err=%v, want not exist", err)
	}
	status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("psgi", "perl538")]
	if status.ApplyState != "removed" || status.ApplyError != "" {
		t.Fatalf("apply status=%+v, want removed without error", status)
	}
	var found bool
	for _, item := range currentEdgeRuntimeInventorySummary() {
		if item.RuntimeFamily == "psgi" && item.RuntimeID == "perl538" {
			found = true
			if item.ApplyState != "removed" {
				t.Fatalf("summary item=%+v, want removed", item)
			}
		}
	}
	if !found {
		t.Fatalf("summary missing virtual PSGI removal: %+v", currentEdgeRuntimeInventorySummary())
	}
	pruneCompletedEdgeRuntimeApplyStatuses(nil)
	for _, item := range currentEdgeRuntimeInventorySummary() {
		if item.RuntimeFamily == "psgi" && item.RuntimeID == "perl538" {
			t.Fatalf("removed virtual runtime should be pruned after Center stops sending assignment: %+v", item)
		}
	}
}

func TestPruneCompletedEdgeRuntimeApplyStatusesKeepsDesiredRemoval(t *testing.T) {
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	setEdgeRuntimeApplyStatus(edgeRuntimeApplyStatus{
		RuntimeFamily: "psgi",
		RuntimeID:     "perl538",
		ApplyState:    "removed",
	})
	pruneCompletedEdgeRuntimeApplyStatuses([]edgeRuntimeDeviceAssignment{
		{
			RuntimeFamily: "psgi",
			RuntimeID:     "perl538",
			DesiredState:  "removed",
		},
	})
	if _, ok := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("psgi", "perl538")]; !ok {
		t.Fatal("removed status should remain while Center still sends the removal assignment")
	}

	pruneCompletedEdgeRuntimeApplyStatuses(nil)
	if _, ok := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("psgi", "perl538")]; ok {
		t.Fatal("removed status should be pruned after Center stops sending the removal assignment")
	}
}

func TestApplyEdgeRuntimeRemovalBlocksReferencedPSGIRuntime(t *testing.T) {
	restoreRuntime := resetPHPFoundationRuntimesForTest(t)
	defer restoreRuntime()
	restoreAssignments := resetEdgeRuntimeAssignmentStateForTest(t)
	defer restoreAssignments()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "data", "psgi", "inventory.json")
	vhostPath := filepath.Join(tmp, "data", "psgi", "vhosts.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPSGIRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{"vhosts":[{"name":"mt-site","mode":"psgi","hostname":"127.0.0.1","listen_port":19538,"document_root":"data/mt/mt-static","runtime_id":"perl538","app_root":"data/mt/MT","psgi_file":"mt.psgi","generated_target":"mt-psgi"}]}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	writeTestPSGIRuntimeArtifact(t, inventoryPath, "perl538")
	bundleDir := filepath.Join(psgiRuntimeRootDirFromInventoryPath(inventoryPath), "binaries", "perl538")
	if err := InitPSGIRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPSGIRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}

	applyEdgeRuntimeRemoval(edgeRuntimeDeviceAssignment{
		RuntimeFamily: "psgi",
		RuntimeID:     "perl538",
		DesiredState:  "removed",
	})

	if _, err := os.Stat(bundleDir); err != nil {
		t.Fatalf("bundle dir should remain: %v", err)
	}
	status := edgeRuntimeApplyStatusSnapshot()[edgeRuntimeAssignmentKey("psgi", "perl538")]
	if status.ApplyState != "blocked" || !strings.Contains(status.ApplyError, "mt-psgi") {
		t.Fatalf("apply status=%+v, want blocked with generated target", status)
	}
}

func TestEdgeDeviceStatusAutoRefreshUploadsRuleArtifactOncePerRevisionUnlessCenterRequires(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-rule-artifact.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("store is nil")
	}
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: "rules/tukuyomi.conf", Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n"), ETag: "rule-etag-1"},
		{Path: "rules/crs/REQUEST-901-INITIALIZATION.conf", Kind: wafRuleAssetKindCRSAsset, Raw: []byte("SecRule ARGS \"@rx test\" \"id:901000,phase:1,pass\"\n"), ETag: "rule-etag-2", Disabled: true},
	}, configVersionSourceImport, "test", "test rule artifact upload", 0); err != nil {
		t.Fatalf("writeWAFRuleAssetsVersion: %v", err)
	}

	statusCalls := 0
	snapshotCalls := 0
	artifactCalls := 0
	var capturedPublicKey ed25519.PublicKey
	var capturedFingerprint string
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var req edgeDeviceEnrollmentWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode enrollment: %v", err)
			}
			capturedPublicKey = verifySignedEdgeEnrollmentForTest(t, req)
			capturedFingerprint = req.PublicKeyFingerprintSHA256
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		case "/v1/device-status":
			statusCalls++
			var req edgeDeviceStatusWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			verifySignedEdgeStatusForTest(t, req, capturedPublicKey, capturedFingerprint)
			resp := `{"status":"approved","device_id":"edge-device-rule","key_id":"default","product_id":"product-a","checked_at_unix":1700000000`
			if statusCalls == 3 {
				resp += `,"rule_artifact_upload_required":true`
			}
			if statusCalls == 4 {
				resp += `,"config_snapshot_upload_required":true`
			}
			resp += `}`
			_, _ = w.Write([]byte(resp))
		case "/v1/rule-artifact-bundle":
			artifactCalls++
			var req edgeRuleArtifactBundleWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode rule artifact: %v", err)
			}
			parsed := verifySignedEdgeRuleArtifactBundleForTest(t, req, capturedPublicKey, capturedFingerprint)
			if parsed.FileCount != 2 || parsed.Files[0].Path != "rules/crs/REQUEST-901-INITIALIZATION.conf" || parsed.Files[0].Disabled ||
				parsed.Files[1].Path != "rules/tukuyomi.conf" || string(parsed.Files[1].Body) != "SecRuleEngine On\n" {
				t.Fatalf("unexpected parsed rule artifact: %+v", parsed)
			}
			_, _ = w.Write([]byte(`{"status":"stored","bundle_revision":` + quoteJSON(req.BundleRevision) + `,"received_at_unix":1700000001}`))
		case "/v1/device-config-snapshot":
			snapshotCalls++
			var req edgeDeviceConfigSnapshotWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode config snapshot: %v", err)
			}
			verifySignedEdgeConfigSnapshotForTest(t, req, capturedPublicKey, capturedFingerprint)
			if !strings.Contains(string(req.Snapshot), `"bundle_revision"`) {
				t.Fatalf("config snapshot does not reference rule artifact bundle: %s", string(req.Snapshot))
			}
			_, _ = w.Write([]byte(`{"status":"stored","config_revision":` + quoteJSON(req.ConfigRevision) + `,"received_at_unix":1700000002}`))
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer center.Close()

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)

	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-rule","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}

	status, attempted, err := autoRefreshEdgeDeviceCenterStatus(context.Background())
	if err != nil {
		t.Fatalf("first autoRefreshEdgeDeviceCenterStatus: %v", err)
	}
	if !attempted {
		t.Fatal("first auto refresh should attempt")
	}
	if artifactCalls != 1 || snapshotCalls != 1 || status.RuleArtifactRevision == "" || status.ConfigSnapshotRevision == "" {
		t.Fatalf("first refresh did not upload artifact and snapshot: artifact=%d snapshot=%d status=%+v", artifactCalls, snapshotCalls, status)
	}

	status, attempted, err = autoRefreshEdgeDeviceCenterStatus(context.Background())
	if err != nil {
		t.Fatalf("second autoRefreshEdgeDeviceCenterStatus: %v", err)
	}
	if !attempted {
		t.Fatal("second auto refresh should attempt")
	}
	if statusCalls != 2 {
		t.Fatalf("statusCalls=%d want 2", statusCalls)
	}
	if artifactCalls != 1 || snapshotCalls != 1 {
		t.Fatalf("unchanged revision should not reupload: artifact=%d snapshot=%d status=%+v", artifactCalls, snapshotCalls, status)
	}

	status, attempted, err = autoRefreshEdgeDeviceCenterStatus(context.Background())
	if err != nil {
		t.Fatalf("third autoRefreshEdgeDeviceCenterStatus: %v", err)
	}
	if !attempted {
		t.Fatal("third auto refresh should attempt")
	}
	if statusCalls != 3 {
		t.Fatalf("statusCalls=%d want 3", statusCalls)
	}
	if artifactCalls != 2 || snapshotCalls != 1 {
		t.Fatalf("center-required upload should resend artifact without rebuilding snapshot: artifact=%d snapshot=%d status=%+v", artifactCalls, snapshotCalls, status)
	}

	status, attempted, err = autoRefreshEdgeDeviceCenterStatus(context.Background())
	if err != nil {
		t.Fatalf("fourth autoRefreshEdgeDeviceCenterStatus: %v", err)
	}
	if !attempted {
		t.Fatal("fourth auto refresh should attempt")
	}
	if statusCalls != 4 {
		t.Fatalf("statusCalls=%d want 4", statusCalls)
	}
	if artifactCalls != 2 || snapshotCalls != 2 {
		t.Fatalf("center-required config snapshot upload should resend snapshot only: artifact=%d snapshot=%d status=%+v", artifactCalls, snapshotCalls, status)
	}
}

func TestApplyEdgeWAFRuleArtifactBundleWritesDBAndReloads(t *testing.T) {
	restoreRules := saveRulesFileConfigForTest()
	defer restoreRules()

	tmp := t.TempDir()
	t.Setenv("WAF_RULE_ASSET_FS_ROOT", tmp)
	config.RulesFile = config.DefaultBaseRuleAssetPath
	config.CRSEnable = false

	dbPath := filepath.Join(tmp, "edge-waf-apply.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("store is nil")
	}
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n"), ETag: "rule-etag-current"},
	}, configVersionSourceImport, "test", "test WAF apply seed", 0); err != nil {
		t.Fatalf("writeWAFRuleAssetsVersion seed: %v", err)
	}

	next, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Body: []byte("SecRuleEngine DetectionOnly\n"), ETag: "rule-etag-next"},
	}, time.Unix(2000, 0).UTC())
	if err != nil {
		t.Fatalf("BuildBundle: %v", err)
	}
	parsed, err := edgeartifactbundle.Parse(next.Compressed)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := applyEdgeWAFRuleArtifactBundle(parsed, "center:gateway-a"); err != nil {
		t.Fatalf("applyEdgeWAFRuleArtifactBundle: %v", err)
	}

	assets, version, found, err := store.loadActiveWAFRuleAssets()
	if err != nil || !found {
		t.Fatalf("loadActiveWAFRuleAssets found=%v err=%v", found, err)
	}
	if version.Actor != "center:gateway-a" {
		t.Fatalf("actor=%q want the Center device", version.Actor)
	}
	got, ok := wafRuleAssetMap(assets)[config.DefaultBaseRuleAssetPath]
	if !ok {
		t.Fatalf("missing applied rule asset: %+v", assets)
	}
	if string(got.Raw) != "SecRuleEngine DetectionOnly\n" || got.ETag != "rule-etag-next" {
		t.Fatalf("applied asset mismatch: %+v", got)
	}
	currentRevision, err := currentEdgeWAFRuleBundleRevision()
	if err != nil {
		t.Fatalf("currentEdgeWAFRuleBundleRevision: %v", err)
	}
	if currentRevision != parsed.Revision {
		t.Fatalf("current revision=%s want=%s", currentRevision, parsed.Revision)
	}
}

// TestApplyEdgeWAFRuleArtifactBundleWithOpenAPIRules applies a bundle laid
// out the way Center deploys OpenAPI rules: the rule file in the CRS rules
// directory and the body schema elsewhere in the asset tree, both as CRS
// assets. The Gateway must keep the revision Center computed and load the
// rules before the CRS.
func TestApplyEdgeWAFRuleArtifactBundleWithOpenAPIRules(t *testing.T) {
	restoreRules := saveRulesFileConfigForTest()
	defer restoreRules()

	tmp := t.TempDir()
	t.Setenv("WAF_RULE_ASSET_FS_ROOT", tmp)
	config.RulesFile = config.DefaultBaseRuleAssetPath
	config.CRSEnable = true
	config.CRSSetupFile = "rules/crs/crs-setup.conf"
	config.CRSRulesDir = "rules/crs/rules"
	config.CRSDisabledFile = ""

	dbPath := filepath.Join(tmp, "edge-waf-openapi.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("store is nil")
	}
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n")},
		{Path: "rules/crs/crs-setup.conf", Kind: wafRuleAssetKindCRSSetup, Raw: []byte("SecDefaultAction \"phase:2,log,auditlog,pass\"\n")},
		{Path: "rules/crs/rules/REQUEST-901-INITIALIZATION.conf", Kind: wafRuleAssetKindCRSAsset, Raw: []byte("SecAction \"id:901000,phase:1,pass,nolog\"\n")},
	}, configVersionSourceImport, "test", "test WAF apply seed", 0); err != nil {
		t.Fatalf("writeWAFRuleAssetsVersion seed: %v", err)
	}

	spec, err := os.ReadFile("../openapirules/testdata/device-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	out, err := openapirules.Generate(openapirules.Input{
		Files:     []openapirules.File{{Path: "device-api.yaml", Data: spec}},
		Overrides: []byte("policy:\n  mode: enforce\n"),
		Options:   openapirules.Options{AssetDir: "rules/tukuyomi-openapi/device-api"},
	})
	if err != nil {
		t.Fatal(err)
	}
	files := []edgeartifactbundle.RuleFile{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Body: []byte("SecRuleEngine On\n")},
		{Path: "rules/crs/crs-setup.conf", Kind: wafRuleAssetKindCRSSetup, Body: []byte("SecDefaultAction \"phase:2,log,auditlog,pass\"\n")},
		{Path: "rules/crs/rules/REQUEST-901-INITIALIZATION.conf", Kind: wafRuleAssetKindCRSAsset, Body: []byte("SecAction \"id:901000,phase:1,pass,nolog\"\n")},
		{Path: "rules/crs/rules/" + openapirules.CRSRuleFileName("device-api"), Kind: wafRuleAssetKindCRSAsset, Body: out.Conf},
	}
	for _, schema := range out.Schemas {
		files = append(files, edgeartifactbundle.RuleFile{Path: schema.Path, Kind: wafRuleAssetKindCRSAsset, Body: schema.Data})
	}
	for i := range files {
		files[i].ETag = bypassconf.ComputeETag(files[i].Body)
	}
	built, err := edgeartifactbundle.BuildBundle(files, time.Unix(2000, 0).UTC())
	if err != nil {
		t.Fatalf("BuildBundle: %v", err)
	}
	parsed, err := edgeartifactbundle.Parse(built.Compressed)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := applyEdgeWAFRuleArtifactBundle(parsed, "center:gateway-a"); err != nil {
		t.Fatalf("applyEdgeWAFRuleArtifactBundle: %v", err)
	}
	currentRevision, err := currentEdgeWAFRuleBundleRevision()
	if err != nil {
		t.Fatalf("currentEdgeWAFRuleBundleRevision: %v", err)
	}
	if currentRevision != parsed.Revision {
		t.Fatalf("current revision=%s want=%s", currentRevision, parsed.Revision)
	}

	engine := waf.GetBaseEngine()
	if engine == nil {
		t.Fatal("no WAF engine after the apply")
	}
	req := httptest.NewRequest(http.MethodGet, "http://device.example.com/api/v1/users/abc", nil)
	req.Header.Set("X-Api-Key", "k")
	req.Header.Set("X-Device-Id", "123e4567-e89b-12d3-a456-426614174000")
	decision, err := engine.InspectRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Interruption == nil || decision.Interruption.Status != http.StatusBadRequest {
		t.Fatalf("decision = %+v, want a 400 from the OpenAPI rules", decision.Interruption)
	}
}

func TestApplyEdgeWAFRuleAssignmentBlocksStaleBase(t *testing.T) {
	restoreRules := saveRulesFileConfigForTest()
	defer restoreRules()
	restoreWAFState := resetEdgeWAFRuleAssignmentStateForTest(t)
	defer restoreWAFState()

	tmp := t.TempDir()
	t.Setenv("WAF_RULE_ASSET_FS_ROOT", tmp)
	config.RulesFile = config.DefaultBaseRuleAssetPath
	config.CRSEnable = false

	dbPath := filepath.Join(tmp, "edge-waf-stale.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("store is nil")
	}
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n"), ETag: "rule-etag-current"},
	}, configVersionSourceImport, "test", "test WAF stale seed", 0); err != nil {
		t.Fatalf("writeWAFRuleAssetsVersion seed: %v", err)
	}
	currentRevision, err := currentEdgeWAFRuleBundleRevision()
	if err != nil {
		t.Fatalf("currentEdgeWAFRuleBundleRevision: %v", err)
	}

	applyEdgeWAFRuleAssignment(context.Background(), &edgeDeviceIdentityRecord{CenterURL: "http://127.0.0.1"}, &edgeWAFRuleDeviceAssignment{
		BundleRevision:     strings.Repeat("a", 64),
		BaseBundleRevision: strings.Repeat("b", 64),
		CompressedSize:     1,
		UncompressedSize:   1,
		FileCount:          1,
	})

	status := edgeWAFRuleApplyStatusSnapshot()
	if status == nil {
		t.Fatal("expected WAF apply status")
	}
	if status.ApplyState != "blocked" || status.LocalBundleRevision != currentRevision || !strings.Contains(status.ApplyError, "changed after assignment") {
		t.Fatalf("WAF apply status=%+v, want stale-base blocked with current revision %s", status, currentRevision)
	}
}

func TestEdgeDeviceStatusAutoRefreshAppliesWAFRuleAssignment(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()
	restoreRules := saveRulesFileConfigForTest()
	defer restoreRules()
	restoreWAFState := resetEdgeWAFRuleAssignmentStateForTest(t)
	defer restoreWAFState()

	tmp := t.TempDir()
	t.Setenv("WAF_RULE_ASSET_FS_ROOT", tmp)
	config.RulesFile = config.DefaultBaseRuleAssetPath
	config.CRSEnable = false

	dbPath := filepath.Join(tmp, "edge-waf-polling.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("store is nil")
	}
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n"), ETag: "rule-etag-current"},
	}, configVersionSourceImport, "test", "test WAF polling seed", 0); err != nil {
		t.Fatalf("writeWAFRuleAssetsVersion seed: %v", err)
	}
	baseRevision, err := currentEdgeWAFRuleBundleRevision()
	if err != nil {
		t.Fatalf("currentEdgeWAFRuleBundleRevision: %v", err)
	}
	next, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Body: []byte("SecRuleEngine DetectionOnly\n"), ETag: "rule-etag-next"},
	}, time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatalf("BuildBundle: %v", err)
	}

	statusCalls := 0
	downloadCalls := 0
	snapshotCalls := 0
	var capturedPublicKey ed25519.PublicKey
	var capturedFingerprint string
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var req edgeDeviceEnrollmentWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode enrollment: %v", err)
			}
			capturedPublicKey = verifySignedEdgeEnrollmentForTest(t, req)
			capturedFingerprint = req.PublicKeyFingerprintSHA256
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		case "/v1/device-status":
			statusCalls++
			var req edgeDeviceStatusWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			verifySignedEdgeStatusForTest(t, req, capturedPublicKey, capturedFingerprint)
			if statusCalls == 2 {
				if req.WAFRuleApplyStatus == nil || req.WAFRuleApplyStatus.ApplyState != "applied" || req.WAFRuleApplyStatus.LocalBundleRevision != next.Revision {
					t.Fatalf("second status missing WAF applied report: %+v", req.WAFRuleApplyStatus)
				}
			}
			if statusCalls == 1 {
				_, _ = w.Write([]byte(`{"status":"approved","device_id":"edge-waf-device","key_id":"default","product_id":"product-a","checked_at_unix":1700000000,"waf_rule_assignment":{"bundle_revision":` +
					quoteJSON(next.Revision) + `,"base_bundle_revision":` + quoteJSON(baseRevision) + `,"compressed_size":` + strconv.FormatInt(next.CompressedSize, 10) +
					`,"uncompressed_size":` + strconv.FormatInt(next.UncompressedSize, 10) + `,"file_count":` + strconv.Itoa(next.FileCount) + `,"assigned_at_unix":1700000000}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"approved","device_id":"edge-waf-device","key_id":"default","product_id":"product-a","checked_at_unix":1700000001}`))
		case "/v1/waf-rule-artifact-download":
			downloadCalls++
			var req edgeWAFRuleArtifactDownloadWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode WAF artifact download: %v", err)
			}
			verifySignedEdgeWAFRuleArtifactDownloadForTest(t, req, capturedPublicKey, capturedFingerprint)
			if req.BundleRevision != next.Revision {
				t.Fatalf("download revision=%s want=%s", req.BundleRevision, next.Revision)
			}
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(next.Compressed)
		case "/v1/device-config-snapshot":
			snapshotCalls++
			var req edgeDeviceConfigSnapshotWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode config snapshot: %v", err)
			}
			verifySignedEdgeConfigSnapshotForTest(t, req, capturedPublicKey, capturedFingerprint)
			if !strings.Contains(string(req.Snapshot), next.Revision) {
				t.Fatalf("config snapshot does not reference applied WAF bundle: %s", string(req.Snapshot))
			}
			_, _ = w.Write([]byte(`{"status":"stored","config_revision":` + quoteJSON(req.ConfigRevision) + `,"received_at_unix":1700000002}`))
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer center.Close()

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)

	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-waf-device","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}

	if _, attempted, err := autoRefreshEdgeDeviceCenterStatus(context.Background()); err != nil || !attempted {
		t.Fatalf("first autoRefreshEdgeDeviceCenterStatus attempted=%v err=%v", attempted, err)
	}
	if downloadCalls != 1 || snapshotCalls != 1 {
		t.Fatalf("first refresh download=%d snapshot=%d want 1 each", downloadCalls, snapshotCalls)
	}
	status := edgeWAFRuleApplyStatusSnapshot()
	if status == nil || status.ApplyState != "applied" || status.LocalBundleRevision != next.Revision {
		t.Fatalf("WAF apply status after first refresh=%+v", status)
	}
	assets, _, found, err := store.loadActiveWAFRuleAssets()
	if err != nil || !found {
		t.Fatalf("loadActiveWAFRuleAssets found=%v err=%v", found, err)
	}
	got, ok := wafRuleAssetMap(assets)[config.DefaultBaseRuleAssetPath]
	if !ok || string(got.Raw) != "SecRuleEngine DetectionOnly\n" {
		t.Fatalf("applied WAF asset mismatch ok=%v asset=%+v assets=%+v", ok, got, assets)
	}

	if _, attempted, err := autoRefreshEdgeDeviceCenterStatus(context.Background()); err != nil || !attempted {
		t.Fatalf("second autoRefreshEdgeDeviceCenterStatus attempted=%v err=%v", attempted, err)
	}
	if statusCalls != 2 {
		t.Fatalf("statusCalls=%d want 2", statusCalls)
	}
	if status := edgeWAFRuleApplyStatusSnapshot(); status != nil {
		t.Fatalf("terminal WAF status should be pruned after report: %+v", status)
	}
}

func TestEdgeDeviceStatusRefreshSerializesConcurrentArtifactUploads(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-rule-artifact-concurrent.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("store is nil")
	}
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: "rules/tukuyomi.conf", Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n"), ETag: "rule-etag-1"},
	}, configVersionSourceImport, "test", "test concurrent rule artifact upload", 0); err != nil {
		t.Fatalf("writeWAFRuleAssetsVersion: %v", err)
	}

	var statusCalls int32
	var snapshotCalls int32
	var artifactCalls int32
	artifactStarted := make(chan struct{})
	releaseArtifact := make(chan struct{})
	var capturedPublicKey ed25519.PublicKey
	var capturedFingerprint string
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var req edgeDeviceEnrollmentWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode enrollment: %v", err)
			}
			capturedPublicKey = verifySignedEdgeEnrollmentForTest(t, req)
			capturedFingerprint = req.PublicKeyFingerprintSHA256
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		case "/v1/device-status":
			atomic.AddInt32(&statusCalls, 1)
			var req edgeDeviceStatusWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			verifySignedEdgeStatusForTest(t, req, capturedPublicKey, capturedFingerprint)
			_, _ = w.Write([]byte(`{"status":"approved","device_id":"edge-device-rule","key_id":"default","product_id":"product-a","checked_at_unix":1700000000}`))
		case "/v1/rule-artifact-bundle":
			if atomic.AddInt32(&artifactCalls, 1) == 1 {
				close(artifactStarted)
				<-releaseArtifact
			}
			var req edgeRuleArtifactBundleWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode rule artifact: %v", err)
			}
			parsed := verifySignedEdgeRuleArtifactBundleForTest(t, req, capturedPublicKey, capturedFingerprint)
			if parsed.FileCount != 1 {
				t.Fatalf("file_count=%d want 1", parsed.FileCount)
			}
			_, _ = w.Write([]byte(`{"status":"stored","bundle_revision":` + quoteJSON(req.BundleRevision) + `,"received_at_unix":1700000001}`))
		case "/v1/device-config-snapshot":
			atomic.AddInt32(&snapshotCalls, 1)
			var req edgeDeviceConfigSnapshotWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode config snapshot: %v", err)
			}
			verifySignedEdgeConfigSnapshotForTest(t, req, capturedPublicKey, capturedFingerprint)
			_, _ = w.Write([]byte(`{"status":"stored","config_revision":` + quoteJSON(req.ConfigRevision) + `,"received_at_unix":1700000002}`))
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer center.Close()

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)

	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-rule","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}

	refreshDone := make(chan error, 2)
	runRefresh := func() {
		status, attempted, err := autoRefreshEdgeDeviceCenterStatus(context.Background())
		if err != nil {
			refreshDone <- err
			return
		}
		if !attempted {
			refreshDone <- errors.New("refresh was not attempted")
			return
		}
		if status.EnrollmentStatus != edgeEnrollmentStatusApproved {
			refreshDone <- fmt.Errorf("status=%s want approved", status.EnrollmentStatus)
			return
		}
		refreshDone <- nil
	}
	go runRefresh()
	select {
	case <-artifactStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first refresh did not start artifact upload")
	}
	go runRefresh()
	time.Sleep(50 * time.Millisecond)
	if got := atomic.LoadInt32(&statusCalls); got != 1 {
		t.Fatalf("concurrent refresh should wait for the active refresh, statusCalls=%d", got)
	}
	if got := atomic.LoadInt32(&artifactCalls); got != 1 {
		t.Fatalf("concurrent refresh duplicated artifact upload, artifactCalls=%d", got)
	}
	close(releaseArtifact)
	for i := 0; i < 2; i++ {
		select {
		case err := <-refreshDone:
			if err != nil {
				t.Fatalf("refresh %d: %v", i+1, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("refresh %d did not finish", i+1)
		}
	}
	if got := atomic.LoadInt32(&artifactCalls); got != 1 {
		t.Fatalf("artifactCalls=%d want 1", got)
	}
	if got := atomic.LoadInt32(&snapshotCalls); got != 1 {
		t.Fatalf("snapshotCalls=%d want 1", got)
	}
}

func TestEdgeDeviceStatusRefreshSkipsConfigSnapshotWhenRuleArtifactFails(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-rule-artifact-failure.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("store is nil")
	}
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: "rules/tukuyomi.conf", Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n"), ETag: "rule-etag-1"},
	}, configVersionSourceImport, "test", "test failed rule artifact upload", 0); err != nil {
		t.Fatalf("writeWAFRuleAssetsVersion: %v", err)
	}

	var snapshotCalls int32
	var capturedPublicKey ed25519.PublicKey
	var capturedFingerprint string
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var req edgeDeviceEnrollmentWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode enrollment: %v", err)
			}
			capturedPublicKey = verifySignedEdgeEnrollmentForTest(t, req)
			capturedFingerprint = req.PublicKeyFingerprintSHA256
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		case "/v1/device-status":
			var req edgeDeviceStatusWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			verifySignedEdgeStatusForTest(t, req, capturedPublicKey, capturedFingerprint)
			_, _ = w.Write([]byte(`{"status":"approved","device_id":"edge-device-rule","key_id":"default","product_id":"product-a","checked_at_unix":1700000000}`))
		case "/v1/rule-artifact-bundle":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"rule artifact store unavailable"}`))
		case "/v1/device-config-snapshot":
			atomic.AddInt32(&snapshotCalls, 1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer center.Close()

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)

	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-rule","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}

	status, attempted, err := autoRefreshEdgeDeviceCenterStatus(context.Background())
	if err != nil {
		t.Fatalf("autoRefreshEdgeDeviceCenterStatus: %v", err)
	}
	if !attempted {
		t.Fatal("refresh should attempt")
	}
	if status.RuleArtifactError == "" {
		t.Fatalf("rule artifact failure was not recorded: %+v", status)
	}
	if status.ConfigSnapshotRevision != "" || atomic.LoadInt32(&snapshotCalls) != 0 {
		t.Fatalf("config snapshot should wait for accepted rule artifact: snapshotCalls=%d status=%+v", snapshotCalls, status)
	}
}

func TestEdgeDeviceStatusRefreshLoopWakesAfterEnrollment(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-loop-refresh.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)
	statusSeen := make(chan struct{}, 1)
	snapshotSeen := make(chan struct{}, 1)
	var capturedPublicKey ed25519.PublicKey
	var capturedFingerprint string
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var req edgeDeviceEnrollmentWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode enrollment: %v", err)
			}
			capturedPublicKey = verifySignedEdgeEnrollmentForTest(t, req)
			capturedFingerprint = req.PublicKeyFingerprintSHA256
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		case "/v1/device-status":
			var req edgeDeviceStatusWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			verifySignedEdgeStatusForTest(t, req, capturedPublicKey, capturedFingerprint)
			select {
			case statusSeen <- struct{}{}:
			default:
			}
			_, _ = w.Write([]byte(`{"status":"approved","device_id":"edge-device-1","key_id":"default","product_id":"product-a","checked_at_unix":1700000000}`))
		case "/v1/device-config-snapshot":
			var req edgeDeviceConfigSnapshotWireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode config snapshot: %v", err)
			}
			verifySignedEdgeConfigSnapshotForTest(t, req, capturedPublicKey, capturedFingerprint)
			select {
			case snapshotSeen <- struct{}{}:
			default:
			}
			_, _ = w.Write([]byte(`{"status":"stored","config_revision":` + quoteJSON(req.ConfigRevision) + `,"received_at_unix":1700000001}`))
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer center.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := StartEdgeDeviceStatusRefreshLoop(ctx, time.Hour)
	defer func() {
		cancel()
		<-done
	}()

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)
	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-1","key_id":"default"}`
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}

	select {
	case <-statusSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("status refresh loop was not woken after enrollment")
	}
	select {
	case <-snapshotSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("config snapshot was not pushed after approval")
	}
	deadline := time.After(2 * time.Second)
	for {
		if gate := currentEdgeProxyGateState(); !gate.Locked {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("approved identity should unlock proxy after wake, gate=%+v", currentEdgeProxyGateState())
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestEdgeDeviceStatusRefreshLoopCancelsInFlightRequest(t *testing.T) {
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", filepath.Join(t.TempDir(), "edge-cancel.db"), "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	requestStarted := make(chan struct{})
	requestCanceled := make(chan struct{})
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req edgeDeviceStatusWireRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode status: %v", err)
			return
		}
		close(requestStarted)
		<-r.Context().Done()
		close(requestCanceled)
	}))
	defer center.Close()
	identity, err := newEdgeDeviceIdentity("edge-cancel", "default")
	if err != nil {
		t.Fatalf("newEdgeDeviceIdentity: %v", err)
	}
	identity.CenterURL = center.URL
	if err := upsertEdgeDeviceIdentity(getLogsStatsStore(), identity); err != nil {
		t.Fatalf("upsertEdgeDeviceIdentity: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := StartEdgeDeviceStatusRefreshLoop(ctx, time.Hour)
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-requestStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not start a Center request")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh loop did not stop after cancellation")
	}
	select {
	case <-requestCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight Center request was not canceled")
	}
	edgeDeviceStatusRefreshTriggerMu.RLock()
	trigger := edgeDeviceStatusRefreshTrigger
	edgeDeviceStatusRefreshTriggerMu.RUnlock()
	if trigger != nil {
		t.Fatal("stopped refresh loop retained its trigger")
	}
	TriggerEdgeDeviceStatusRefresh()
}

func TestEdgeDeviceStatusRefreshLoopStopPreservesReplacementTrigger(t *testing.T) {
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()
	ctx, cancel := context.WithCancel(context.Background())
	done := StartEdgeDeviceStatusRefreshLoop(ctx, time.Hour)
	defer func() {
		cancel()
		<-done
	}()
	replacementCtx, cancelReplacement := context.WithCancel(context.Background())
	replacementDone := StartEdgeDeviceStatusRefreshLoop(replacementCtx, time.Hour)
	defer func() {
		cancelReplacement()
		<-replacementDone
	}()
	edgeDeviceStatusRefreshTriggerMu.RLock()
	replacementTrigger := edgeDeviceStatusRefreshTrigger
	edgeDeviceStatusRefreshTriggerMu.RUnlock()
	cancel()
	<-done
	edgeDeviceStatusRefreshTriggerMu.RLock()
	trigger := edgeDeviceStatusRefreshTrigger
	edgeDeviceStatusRefreshTriggerMu.RUnlock()
	if trigger != replacementTrigger || trigger == nil {
		t.Fatal("stopping the old loop removed the replacement trigger")
	}
}

func TestCurrentEdgeProxyGateStateSkipsStoreWhenApprovalGateIsOff(t *testing.T) {
	restoreEdgeRuntime := setEdgeRuntimeForTest(false, false)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-gate-off.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)
	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("logs stats store is nil")
	}

	cases := []struct {
		name            string
		edgeEnabled     bool
		requireApproval bool
	}{
		{name: "edge disabled", edgeEnabled: false, requireApproval: false},
		{name: "edge disabled with approval flag", edgeEnabled: false, requireApproval: true},
		{name: "edge enabled without approval", edgeEnabled: true, requireApproval: false},
	}

	store.mu.Lock()
	for _, tc := range cases {
		config.EdgeEnabled = tc.edgeEnabled
		config.EdgeDeviceAuthEnabled = tc.edgeEnabled
		config.EdgeRequireDeviceApproval = tc.requireApproval
		done := make(chan edgeProxyGateState, 1)
		go func() { done <- currentEdgeProxyGateState() }()
		select {
		case gate := <-done:
			if gate.Locked {
				store.mu.Unlock()
				t.Fatalf("%s: gate locked: %+v", tc.name, gate)
			}
		case <-time.After(2 * time.Second):
			store.mu.Unlock()
			<-done
			t.Fatalf("%s: gate waited for the store lock", tc.name)
		}
	}
	store.mu.Unlock()

	if err := store.db.Close(); err != nil {
		t.Fatalf("close store db: %v", err)
	}
	for _, tc := range cases {
		config.EdgeEnabled = tc.edgeEnabled
		config.EdgeDeviceAuthEnabled = tc.edgeEnabled
		config.EdgeRequireDeviceApproval = tc.requireApproval
		if gate := currentEdgeProxyGateState(); gate.Locked {
			t.Fatalf("%s: gate locked on store error: %+v", tc.name, gate)
		}
	}

	config.EdgeEnabled = true
	config.EdgeDeviceAuthEnabled = true
	config.EdgeRequireDeviceApproval = true
	if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonStoreError {
		t.Fatalf("approval gate on store error=%+v want locked with %q", gate, edgeProxyLockReasonStoreError)
	}
}

func TestEdgeDeviceUploadBodyHashMatchesCenterVector(t *testing.T) {
	// Center computes the same value in center.deviceUploadBodyHash, and its
	// tests check the same vector.
	got := edgeDeviceUploadBodyHash("/v1/device-config-snapshot", strings.Repeat("ab", 32))
	const want = "f066826cc5728195f6273622772b37dc38ea5fc800c7f6a10da4e92449b806c0"
	if got != want {
		t.Fatalf("edgeDeviceUploadBodyHash=%s want %s", got, want)
	}
}

func TestEdgeDeviceUploadsSendSignedHeaders(t *testing.T) {
	identity := newEdgeDeviceIdentityForTest(t)
	publicKey := publicKeyFromEdgeIdentityForTest(t, identity)
	type captured struct {
		path   string
		header http.Header
		body   []byte
	}
	captures := make(chan captured, 1)
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upload: %v", err)
		}
		captures <- captured{path: r.URL.Path, header: r.Header.Clone(), body: body}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer center.Close()

	ctx := context.Background()
	uploads := []struct {
		endpoint string
		send     func(url string) error
	}{
		{endpoint: "/v1/device-config-snapshot", send: func(url string) error {
			_, _, err := sendEdgeDeviceConfigSnapshot(ctx, identity, url, edgeDeviceConfigSnapshotWireRequest{DeviceID: identity.DeviceID})
			return err
		}},
		{endpoint: "/v1/rule-artifact-bundle", send: func(url string) error {
			_, _, err := sendEdgeRuleArtifactBundle(ctx, identity, url, edgeRuleArtifactBundleWireRequest{DeviceID: identity.DeviceID})
			return err
		}},
		{endpoint: "/v1/app-deploy-baseline-upload", send: func(url string) error {
			_, _, err := sendEdgeAppDeployBaselineUpload(ctx, identity, url, edgeAppDeployBaselineUploadWireRequest{DeviceID: identity.DeviceID})
			return err
		}},
		{endpoint: "/v1/daemon-log-archive-upload", send: func(url string) error {
			_, _, err := sendEdgeDaemonLogArchiveUpload(ctx, identity, url, edgeDaemonLogArchiveUploadWireRequest{DeviceID: identity.DeviceID})
			return err
		}},
	}
	for _, upload := range uploads {
		t.Run(upload.endpoint, func(t *testing.T) {
			if err := upload.send(center.URL + upload.endpoint); err != nil {
				t.Fatalf("send: %v", err)
			}
			got := <-captures
			if got.path != upload.endpoint {
				t.Fatalf("path=%q want %q", got.path, upload.endpoint)
			}
			if got.header.Get("X-Tukuyomi-Device-ID") != identity.DeviceID ||
				got.header.Get("X-Tukuyomi-Key-ID") != identity.KeyID ||
				got.header.Get("X-Tukuyomi-Public-Key-Fingerprint-SHA256") != identity.PublicKeyFingerprintSHA256 {
				t.Fatalf("identity headers=%v", got.header)
			}
			contentSum := sha256.Sum256(got.body)
			contentHash := hex.EncodeToString(contentSum[:])
			if got.header.Get("X-Tukuyomi-Content-SHA256") != contentHash {
				t.Fatalf("content hash header=%q want hash of the sent body %q", got.header.Get("X-Tukuyomi-Content-SHA256"), contentHash)
			}
			bodyHash := got.header.Get("X-Tukuyomi-Body-Hash")
			if bodyHash != edgeDeviceUploadBodyHash(upload.endpoint, contentHash) {
				t.Fatalf("body hash header=%q is not bound to %s", bodyHash, upload.endpoint)
			}
			signature, err := base64.StdEncoding.DecodeString(got.header.Get("X-Tukuyomi-Signature"))
			if err != nil {
				t.Fatalf("decode signature: %v", err)
			}
			message := edgeEnrollmentSignedMessage(identity.DeviceID, identity.KeyID, got.header.Get("X-Tukuyomi-Timestamp"), got.header.Get("X-Tukuyomi-Nonce"), bodyHash)
			if !ed25519.Verify(publicKey, []byte(message), signature) {
				t.Fatal("upload header signature does not verify with the device key")
			}
		})
	}
}

func TestPostEdgeDeviceEnrollmentRequiresEnabledRuntime(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(false, false)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-disabled.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)
	rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", `{"center_url":"http://127.0.0.1:9092","enrollment_token":"token"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("disabled code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPostEdgeDeviceEnrollmentRejectsInvalidBoundaryInput(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()

	dbPath := filepath.Join(t.TempDir(), "edge-device-invalid.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer InitLogsStatsStore(false, "", 0)

	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)

	cases := []struct {
		name string
		body string
		want int
	}{
		{
			name: "trailing JSON",
			body: `{"center_url":"http://127.0.0.1","enrollment_token":"token"} {}`,
			want: http.StatusBadRequest,
		},
		{
			name: "token too long",
			body: `{"center_url":"http://127.0.0.1","enrollment_token":"` + strings.Repeat("x", edgeEnrollmentTokenMaxBytes+1) + `"}`,
			want: http.StatusBadRequest,
		},
		{
			name: "center path dot segment",
			body: `{"center_url":"http://127.0.0.1/center-api/../admin","enrollment_token":"token"}`,
			want: http.StatusBadRequest,
		},
		{
			name: "center credentials",
			body: `{"center_url":"http://user:pass@127.0.0.1","enrollment_token":"token"}`,
			want: http.StatusBadRequest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", tc.body)
			if rec.Code != tc.want {
				t.Fatalf("code=%d want %d body=%s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestCenterDeviceAPIURLUsesConfiguredGatewayBasePath(t *testing.T) {
	base, enrollURL, err := normalizeCenterEnrollmentURL("https://center.example.com/center-api")
	if err != nil {
		t.Fatalf("normalizeCenterEnrollmentURL: %v", err)
	}
	if base != "https://center.example.com/center-api" {
		t.Fatalf("base=%q", base)
	}
	if enrollURL != "https://center.example.com/center-api/v1/enroll" {
		t.Fatalf("enrollURL=%q", enrollURL)
	}
	statusURL, err := centerDeviceStatusURL(base)
	if err != nil {
		t.Fatalf("centerDeviceStatusURL: %v", err)
	}
	if statusURL != "https://center.example.com/center-api/v1/device-status" {
		t.Fatalf("statusURL=%q", statusURL)
	}
	signingKeyURL, err := centerRemoteSSHSigningKeyURL(base)
	if err != nil {
		t.Fatalf("centerRemoteSSHSigningKeyURL: %v", err)
	}
	if signingKeyURL != "https://center.example.com/center-api/v1/remote-ssh/signing-key" {
		t.Fatalf("signingKeyURL=%q", signingKeyURL)
	}
}

func TestCenterDeviceAPIURLNormalizesCopiedEndpointURL(t *testing.T) {
	base, enrollURL, err := normalizeCenterEnrollmentURL("https://center.example.com/center-api/v1/enroll")
	if err != nil {
		t.Fatalf("normalizeCenterEnrollmentURL: %v", err)
	}
	if base != "https://center.example.com/center-api" {
		t.Fatalf("base=%q", base)
	}
	if enrollURL != "https://center.example.com/center-api/v1/enroll" {
		t.Fatalf("enrollURL=%q", enrollURL)
	}
}

func TestCenterDeviceAPIURLCandidatesFallbackToProtectedDefault(t *testing.T) {
	candidates, err := centerDeviceStatusURLCandidates("https://center.example.com")
	if err != nil {
		t.Fatalf("centerDeviceStatusURLCandidates: %v", err)
	}
	if len(candidates) != 2 {
		t.Fatalf("len(candidates)=%d", len(candidates))
	}
	if candidates[0].EndpointURL != "https://center.example.com/v1/device-status" {
		t.Fatalf("primary=%q", candidates[0].EndpointURL)
	}
	if candidates[1].BaseURL != "https://center.example.com/center-api" ||
		candidates[1].EndpointURL != "https://center.example.com/center-api/v1/device-status" {
		t.Fatalf("fallback=%+v", candidates[1])
	}
}

func TestCenterDeviceAPIURLCandidatesFallbackFromLocalProtectedGatewayPath(t *testing.T) {
	candidates, err := centerDeviceStatusURLCandidates("http://127.0.0.1:9092/center-api")
	if err != nil {
		t.Fatalf("centerDeviceStatusURLCandidates: %v", err)
	}
	if len(candidates) != 2 {
		t.Fatalf("len(candidates)=%d", len(candidates))
	}
	if candidates[0].EndpointURL != "http://127.0.0.1:9092/center-api/v1/device-status" {
		t.Fatalf("primary=%q", candidates[0].EndpointURL)
	}
	if candidates[1].BaseURL != "http://127.0.0.1:9092" ||
		candidates[1].EndpointURL != "http://127.0.0.1:9092/v1/device-status" {
		t.Fatalf("fallback=%+v", candidates[1])
	}

	customCandidates, err := centerDeviceStatusURLCandidates("http://localhost:9092/gateway-api")
	if err != nil {
		t.Fatalf("custom centerDeviceStatusURLCandidates: %v", err)
	}
	if len(customCandidates) != 2 {
		t.Fatalf("len(customCandidates)=%d", len(customCandidates))
	}
	if customCandidates[1].BaseURL != "http://localhost:9092" ||
		customCandidates[1].EndpointURL != "http://localhost:9092/v1/device-status" {
		t.Fatalf("custom fallback=%+v", customCandidates[1])
	}
}

func TestCenterProtectedGatewayDeviceAPIRouteRewritesToCenterDeviceAPI(t *testing.T) {
	routes := centerProtectedGatewayRoutes(centerProtectedGatewayRouteConfig{
		GatewayAPIBasePath: centerProtectedDefaultGatewayAPIPath,
		CenterAPIBasePath:  centerProtectedDefaultCenterAPIPath,
		CenterUIBasePath:   centerProtectedDefaultCenterUIPath,
	})
	if len(routes) == 0 || routes[0].Name != "center-api" {
		t.Fatalf("device api route missing: %+v", routes)
	}
	got, _, err := rewriteProxyRoutePath("/center-api/v1/device-status", routes[0].Match.Path, routes[0].Action.PathRewrite.Prefix)
	if err != nil {
		t.Fatalf("rewriteProxyRoutePath: %v", err)
	}
	if got != "/v1/device-status" {
		t.Fatalf("rewritten path=%q", got)
	}
}

func TestEdgeProxyRuleAssignmentBaseMatchesSameContentGeneration(t *testing.T) {
	if !edgeProxyRuleAssignmentBaseMatches(
		"proxy:23:2a652ffdf1c197900c218af0ee3001e096c95f",
		"proxy:21:2a652ffdf1c197900c218af0ee3001e096c95f",
	) {
		t.Fatal("same proxy content hash across generations should match")
	}
	if edgeProxyRuleAssignmentBaseMatches(
		"proxy:23:2a652ffdf1c197900c218af0ee3001e096c95f",
		"proxy:21:different",
	) {
		t.Fatal("different proxy content hash should not match")
	}
	if edgeProxyRuleAssignmentBaseMatches("", "proxy:21:2a652ffdf1c197900c218af0ee3001e096c95f") {
		t.Fatal("empty current etag should not match")
	}
}

func TestCenterURLNeedsHTTPS(t *testing.T) {
	old := config.AllowInsecureDefaults
	t.Cleanup(func() { config.AllowInsecureDefaults = old })
	for _, tc := range []struct {
		url               string
		refused, insecure bool
	}{
		{url: "https://center.example.test", refused: false},
		{url: "http://127.0.0.1:9092/center-api", refused: false},
		{url: "http://[::1]:9092", refused: false},
		{url: "http://localhost:9092", refused: false},
		{url: "http://center.example.test", refused: true},
		{url: "http://192.0.2.10:9092/center-api", refused: true},
		{url: "http://localhost.example.test", refused: true},
		{url: "http://center.example.test", refused: false, insecure: true},
		{url: "", refused: false},
	} {
		config.AllowInsecureDefaults = tc.insecure
		if got := centerURLRefused(tc.url); got != tc.refused {
			t.Fatalf("%q insecure=%v: refused=%v want %v", tc.url, tc.insecure, got, tc.refused)
		}
	}
}

func TestHTTPSCenterURLKeepsTheHost(t *testing.T) {
	for _, tc := range []struct{ saved, requested, want string }{
		{"http://center.example.test:9092", "https://center.example.test", "https://center.example.test"},
		{"http://center.example.test:9092", "https://CENTER.example.test:9443/center-api/v1/enroll", "https://center.example.test:9443/center-api"},
		{"http://center.example.test/site/center-api", "https://center.example.test/site/center-api", "https://center.example.test/site/center-api"},
		{"http://192.0.2.10:9092", "https://192.0.2.10:9443", "https://192.0.2.10:9443"},
		{"http://[2001:db8::1]:9092", "https://[2001:db8::1]", "https://[2001:db8::1]"},
		{"http://center.example.test", "https://other.example.test", ""},
		{"http://center.example.test", "https://center.example.test.other.test", ""},
		{"http://center.example.test", "https://center.example.test@other.test", ""},
		{"http://center.example.test", "http://127.0.0.1:9092", ""},
		{"http://center.example.test", "http://center.example.test:9093", ""},
		{"http://center.example.test", "https://center.example.test/other", ""},
	} {
		got, err := httpsCenterURL(tc.saved, tc.requested)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Fatalf("%s to %s: got %q err=%v want %q", tc.saved, tc.requested, got, err, tc.want)
		}
	}
}

// An update from an earlier version leaves an approved Gateway with an http
// address of its Center.
func TestApprovedGatewayChangesARefusedCenterURL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Cleanup(setEdgeRuntimeForTest(true, true))
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", filepath.Join(t.TempDir(), "center-url.db"), "", 30); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { InitLogsStatsStore(false, "", 0) })
	store := getLogsStatsStore()
	identity := newEdgeDeviceIdentityForTest(t)
	identity.EnrollmentStatus = edgeEnrollmentStatusApproved
	// The final dot makes it another name than localhost, which may use http.
	identity.CenterURL = "http://localhost.:9092/center-api"
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		t.Fatal(err)
	}

	answer := http.StatusServiceUnavailable
	center := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/v1/device-status") {
			t.Errorf("request to %s", r.URL.Path)
		}
		w.WriteHeader(answer)
		_, _ = w.Write([]byte(`{"status":"approved"}`))
	}))
	t.Cleanup(center.Close)
	oldCA, oldName := config.RemoteSSHGatewayCenterTLSCABundleFile, config.RemoteSSHGatewayCenterTLSServerName
	t.Cleanup(func() {
		config.RemoteSSHGatewayCenterTLSCABundleFile, config.RemoteSSHGatewayCenterTLSServerName = oldCA, oldName
	})
	config.RemoteSSHGatewayCenterTLSServerName = "example.com"
	centerURL := "https://localhost.:" + strconv.Itoa(center.Listener.Addr().(*net.TCPAddr).Port)
	config.RemoteSSHGatewayCenterTLSCABundleFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(config.RemoteSSHGatewayCenterTLSCABundleFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: center.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.GET("/status", GetEdgeDeviceAuthStatus)
	router.POST("/enroll", PostEdgeDeviceEnrollment)
	router.POST("/refresh", PostEdgeDeviceStatusRefresh)
	saved := func() string {
		t.Helper()
		rec, _, err := loadEdgeDeviceIdentity(store)
		if err != nil {
			t.Fatal(err)
		}
		return rec.CenterURL
	}

	if rec := performEdgeDeviceRequest(router, http.MethodPost, "/refresh", ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "must use https") {
		t.Fatalf("refresh=%d %s", rec.Code, rec.Body.String())
	}
	if rec := performEdgeDeviceRequest(router, http.MethodGet, "/status", ""); !strings.Contains(rec.Body.String(), `"center_url_refused":true`) || !strings.Contains(rec.Body.String(), `"center_status_error":"center URL must use https`) {
		t.Fatalf("status=%s", rec.Body.String())
	}
	change := func(url string) *httptest.ResponseRecorder {
		return performEdgeDeviceRequest(router, http.MethodPost, "/enroll", `{"center_url":`+quoteJSON(url)+`}`)
	}
	if rec := change("http://192.0.2.10"); rec.Code != http.StatusBadRequest || saved() != identity.CenterURL {
		t.Fatalf("change to another http address=%d saved=%s", rec.Code, saved())
	}
	// Another server must not take over the approved device.
	if rec := change(center.URL); rec.Code != http.StatusBadRequest || saved() != identity.CenterURL || !strings.Contains(rec.Body.String(), "keep the host") {
		t.Fatalf("change to another host=%d saved=%s body=%s", rec.Code, saved(), rec.Body.String())
	}
	if rec := change(centerURL); rec.Code != http.StatusBadGateway || saved() != identity.CenterURL {
		t.Fatalf("change while the Center does not answer=%d saved=%s", rec.Code, saved())
	}
	answer = http.StatusOK
	rec := change(centerURL)
	if rec.Code < 200 || rec.Code > 299 || !strings.HasPrefix(saved(), centerURL) {
		t.Fatalf("change=%d saved=%s body=%s", rec.Code, saved(), rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"center_url_refused":false`) || !strings.Contains(rec.Body.String(), `"enrollment_status":"approved"`) {
		t.Fatalf("body=%s", rec.Body.String())
	}
	// From now on it is an ordinary approved Gateway again.
	if rec := change("https://other.example.test"); rec.Code < 400 || !strings.HasPrefix(saved(), centerURL) {
		t.Fatalf("change of an accepted address=%d saved=%s", rec.Code, saved())
	}
}

func TestAppDeployScriptsAreRefusedAsRoot(t *testing.T) {
	old := edgeAppDeployEUID
	t.Cleanup(func() { edgeAppDeployEUID = old })
	edgeAppDeployEUID = func() int { return 0 }
	if err := checkEdgeAppDeployScriptUser("", " \n"); err != nil {
		t.Fatalf("no scripts: %v", err)
	}
	if err := checkEdgeAppDeployScriptUser("", "echo ok"); err == nil {
		t.Fatal("a script was accepted as root")
	}
	edgeAppDeployEUID = func() int { return 1000 }
	if err := checkEdgeAppDeployScriptUser("echo ok", "echo ok"); err != nil {
		t.Fatalf("as an ordinary user: %v", err)
	}
}

func performEdgeDeviceRequest(router http.Handler, method string, path string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func verifySignedEdgeEnrollmentForTest(t *testing.T, req edgeDeviceEnrollmentWireRequest) ed25519.PublicKey {
	t.Helper()
	if req.BodyHash != edgeEnrollmentBodyHash(req) {
		t.Fatalf("body_hash mismatch")
	}
	pemBytes, err := base64.StdEncoding.DecodeString(req.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("public key b64: %v", err)
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatalf("invalid public key PEM")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("public key is not Ed25519")
	}
	sum := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(sum[:]) != req.PublicKeyFingerprintSHA256 {
		t.Fatalf("fingerprint mismatch")
	}
	signature, err := base64.StdEncoding.DecodeString(req.SignatureB64)
	if err != nil {
		t.Fatalf("signature b64: %v", err)
	}
	if !ed25519.Verify(pub, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)), signature) {
		t.Fatalf("signature verification failed")
	}
	return pub
}

func verifySignedEdgeStatusForTest(t *testing.T, req edgeDeviceStatusWireRequest, pub ed25519.PublicKey, fingerprint string) {
	t.Helper()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key was not captured")
	}
	if req.BodyHash != edgeDeviceStatusBodyHash(req) {
		t.Fatalf("status body_hash mismatch")
	}
	if req.PublicKeyFingerprintSHA256 != fingerprint {
		t.Fatalf("fingerprint=%q want %q", req.PublicKeyFingerprintSHA256, fingerprint)
	}
	signature, err := base64.StdEncoding.DecodeString(req.SignatureB64)
	if err != nil {
		t.Fatalf("signature b64: %v", err)
	}
	if !ed25519.Verify(pub, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)), signature) {
		t.Fatalf("status signature verification failed")
	}
}

func verifySignedEdgeConfigSnapshotForTest(t *testing.T, req edgeDeviceConfigSnapshotWireRequest, pub ed25519.PublicKey, fingerprint string) {
	t.Helper()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key was not captured")
	}
	if req.BodyHash != edgeDeviceConfigSnapshotBodyHash(req) {
		t.Fatalf("config snapshot body_hash mismatch")
	}
	if req.PublicKeyFingerprintSHA256 != fingerprint {
		t.Fatalf("fingerprint=%q want %q", req.PublicKeyFingerprintSHA256, fingerprint)
	}
	if !json.Valid(req.Snapshot) {
		t.Fatalf("config snapshot is not valid JSON")
	}
	sum := sha256.Sum256(req.Snapshot)
	if hex.EncodeToString(sum[:]) != req.PayloadHash {
		t.Fatalf("config snapshot payload_hash mismatch")
	}
	if req.ConfigRevision == "" {
		t.Fatalf("config snapshot revision is empty")
	}
	signature, err := base64.StdEncoding.DecodeString(req.SignatureB64)
	if err != nil {
		t.Fatalf("signature b64: %v", err)
	}
	if !ed25519.Verify(pub, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)), signature) {
		t.Fatalf("config snapshot signature verification failed")
	}
}

func assertEdgeConfigSnapshotHasDomains(t *testing.T, raw json.RawMessage, domains []string) {
	t.Helper()
	var payload struct {
		Domains map[string]json.RawMessage `json:"domains"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode config snapshot domains: %v", err)
	}
	for _, domain := range domains {
		if _, ok := payload.Domains[domain]; !ok {
			t.Fatalf("config snapshot missing domain %q: %s", domain, string(raw))
		}
	}
}

func verifySignedEdgeRuleArtifactBundleForTest(t *testing.T, req edgeRuleArtifactBundleWireRequest, pub ed25519.PublicKey, fingerprint string) edgeartifactbundle.Parsed {
	t.Helper()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key was not captured")
	}
	if req.BodyHash != edgeRuleArtifactBundleBodyHash(req) {
		t.Fatalf("rule artifact body_hash mismatch")
	}
	if req.PublicKeyFingerprintSHA256 != fingerprint {
		t.Fatalf("fingerprint=%q want %q", req.PublicKeyFingerprintSHA256, fingerprint)
	}
	bundle, err := base64.StdEncoding.DecodeString(req.BundleB64)
	if err != nil {
		t.Fatalf("rule artifact bundle b64: %v", err)
	}
	sum := sha256.Sum256(bundle)
	if hex.EncodeToString(sum[:]) != req.BundleHash {
		t.Fatalf("rule artifact bundle_hash mismatch")
	}
	parsed, err := edgeartifactbundle.Parse(bundle)
	if err != nil {
		t.Fatalf("parse rule artifact bundle: %v", err)
	}
	if parsed.Revision != req.BundleRevision {
		t.Fatalf("rule artifact revision=%q want %q", parsed.Revision, req.BundleRevision)
	}
	if parsed.BundleHash != req.BundleHash {
		t.Fatalf("parsed bundle_hash=%q want %q", parsed.BundleHash, req.BundleHash)
	}
	if parsed.CompressedSize != req.CompressedSize {
		t.Fatalf("compressed_size=%d want %d", parsed.CompressedSize, req.CompressedSize)
	}
	if parsed.UncompressedSize != req.UncompressedSize {
		t.Fatalf("uncompressed_size=%d want %d", parsed.UncompressedSize, req.UncompressedSize)
	}
	if parsed.FileCount != req.FileCount {
		t.Fatalf("file_count=%d want %d", parsed.FileCount, req.FileCount)
	}
	signature, err := base64.StdEncoding.DecodeString(req.SignatureB64)
	if err != nil {
		t.Fatalf("signature b64: %v", err)
	}
	if !ed25519.Verify(pub, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)), signature) {
		t.Fatalf("rule artifact signature verification failed")
	}
	return parsed
}

func verifySignedEdgeRuntimeArtifactDownloadForTest(t *testing.T, req edgeRuntimeArtifactDownloadWireRequest, pub ed25519.PublicKey, fingerprint string) {
	t.Helper()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key was not captured")
	}
	if req.BodyHash != edgeRuntimeArtifactDownloadBodyHash(req) {
		t.Fatalf("runtime artifact download body_hash mismatch")
	}
	if req.PublicKeyFingerprintSHA256 != fingerprint {
		t.Fatalf("fingerprint=%q want %q", req.PublicKeyFingerprintSHA256, fingerprint)
	}
	signature, err := base64.StdEncoding.DecodeString(req.SignatureB64)
	if err != nil {
		t.Fatalf("signature b64: %v", err)
	}
	if !ed25519.Verify(pub, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)), signature) {
		t.Fatalf("runtime artifact download signature verification failed")
	}
}

func verifySignedEdgeWAFRuleArtifactDownloadForTest(t *testing.T, req edgeWAFRuleArtifactDownloadWireRequest, pub ed25519.PublicKey, fingerprint string) {
	t.Helper()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key was not captured")
	}
	if req.BodyHash != edgeWAFRuleArtifactDownloadBodyHash(req) {
		t.Fatalf("WAF rule artifact download body_hash mismatch")
	}
	if req.PublicKeyFingerprintSHA256 != fingerprint {
		t.Fatalf("fingerprint=%q want %q", req.PublicKeyFingerprintSHA256, fingerprint)
	}
	signature, err := base64.StdEncoding.DecodeString(req.SignatureB64)
	if err != nil {
		t.Fatalf("signature b64: %v", err)
	}
	if !ed25519.Verify(pub, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)), signature) {
		t.Fatalf("WAF rule artifact download signature verification failed")
	}
}

func setEdgeRuntimeForTest(enabled bool, deviceAuthEnabled bool) func() {
	oldEdgeEnabled := config.EdgeEnabled
	oldDeviceAuthEnabled := config.EdgeDeviceAuthEnabled
	oldRequireDeviceApproval := config.EdgeRequireDeviceApproval
	config.EdgeEnabled = enabled
	config.EdgeDeviceAuthEnabled = deviceAuthEnabled
	config.EdgeRequireDeviceApproval = enabled
	return func() {
		config.EdgeEnabled = oldEdgeEnabled
		config.EdgeDeviceAuthEnabled = oldDeviceAuthEnabled
		config.EdgeRequireDeviceApproval = oldRequireDeviceApproval
	}
}

func resetEdgeRuntimeAssignmentStateForTest(t *testing.T) func() {
	t.Helper()

	edgeRuntimeAssignmentMu.Lock()
	prevActive := edgeRuntimeAssignmentActive
	edgeRuntimeAssignmentActive = map[string]struct{}{}
	edgeRuntimeAssignmentMu.Unlock()

	edgeRuntimeApplyStatusMu.Lock()
	prevStatuses := edgeRuntimeApplyStatuses
	edgeRuntimeApplyStatuses = map[string]edgeRuntimeApplyStatus{}
	edgeRuntimeApplyStatusMu.Unlock()

	return func() {
		edgeRuntimeAssignmentMu.Lock()
		edgeRuntimeAssignmentActive = prevActive
		edgeRuntimeAssignmentMu.Unlock()

		edgeRuntimeApplyStatusMu.Lock()
		edgeRuntimeApplyStatuses = prevStatuses
		edgeRuntimeApplyStatusMu.Unlock()
	}
}

func resetEdgeWAFRuleAssignmentStateForTest(t *testing.T) func() {
	t.Helper()

	edgeWAFRuleAssignmentMu.Lock()
	prevActive := edgeWAFRuleAssignmentActive
	edgeWAFRuleAssignmentActive = false
	edgeWAFRuleAssignmentMu.Unlock()

	edgeWAFRuleApplyStatusMu.Lock()
	prevStatus := edgeWAFRuleApplyStatusCurrent
	edgeWAFRuleApplyStatusCurrent = nil
	edgeWAFRuleApplyStatusMu.Unlock()

	return func() {
		edgeWAFRuleAssignmentMu.Lock()
		edgeWAFRuleAssignmentActive = prevActive
		edgeWAFRuleAssignmentMu.Unlock()

		edgeWAFRuleApplyStatusMu.Lock()
		edgeWAFRuleApplyStatusCurrent = prevStatus
		edgeWAFRuleApplyStatusMu.Unlock()
	}
}

func newEdgeDeviceIdentityForTest(t *testing.T) edgeDeviceIdentityRecord {
	t.Helper()
	identity, err := newEdgeDeviceIdentity("edge-runtime-install", "default")
	if err != nil {
		t.Fatalf("newEdgeDeviceIdentity: %v", err)
	}
	return identity
}

func publicKeyFromEdgeIdentityForTest(t *testing.T, identity edgeDeviceIdentityRecord) ed25519.PublicKey {
	t.Helper()
	_, publicDER, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("parseEdgeDevicePrivateKey: %v", err)
	}
	publicAny, err := x509.ParsePKIXPublicKey(publicDER)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	publicKey, ok := publicAny.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("public key is not Ed25519")
	}
	return publicKey
}

func buildGatewayRuntimeArtifactForTest(t *testing.T, runtimeID string) runtimeartifactbundle.Build {
	t.Helper()
	return buildGatewayRuntimeArtifactWithBinaryModeForTest(t, runtimeID, 0o755)
}

func buildGatewayRuntimeArtifactWithBinaryModeForTest(t *testing.T, runtimeID string, binaryMode int64) runtimeartifactbundle.Build {
	t.Helper()
	platform := currentEdgeGatewayPlatformMetadata()
	if platform.OS != "linux" || platform.Arch == "" || platform.DistroID == "" || platform.DistroVersion == "" {
		t.Skipf("runtime artifact install test requires linux platform metadata, got %+v", platform)
	}
	build, err := runtimeartifactbundle.BuildBundle(runtimeartifactbundle.BuildInput{
		RuntimeFamily:   runtimeartifactbundle.RuntimeFamilyPHPFPM,
		RuntimeID:       runtimeID,
		DisplayName:     defaultDisplayNameForRuntimeID(runtimeID),
		DetectedVersion: "8.3.30",
		Target: runtimeartifactbundle.TargetKey{
			OS:            platform.OS,
			Arch:          platform.Arch,
			KernelVersion: platform.KernelVersion,
			DistroID:      platform.DistroID,
			DistroIDLike:  platform.DistroIDLike,
			DistroVersion: platform.DistroVersion,
		},
		BuilderVersion: "test-builder",
		BuilderProfile: "test-profile",
		GeneratedAt:    time.Unix(1000, 0).UTC(),
		Files: []runtimeartifactbundle.File{
			{
				ArchivePath: "runtime.json",
				FileKind:    "metadata",
				Mode:        0o644,
				Body:        []byte(`{"runtime_id":"` + runtimeID + `","display_name":"` + defaultDisplayNameForRuntimeID(runtimeID) + `","detected_version":"8.3.30","binary_path":"data/php-fpm/binaries/` + runtimeID + `/php-fpm","cli_binary_path":"data/php-fpm/binaries/` + runtimeID + `/php","source":"center"}`),
			},
			{ArchivePath: "modules.json", FileKind: "metadata", Mode: 0o644, Body: []byte(`["core","date"]`)},
			{ArchivePath: "php-fpm", FileKind: "binary", Mode: binaryMode, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "php", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "rootfs/usr/local/sbin/php-fpm", FileKind: "rootfs", Mode: 0o755, Body: []byte("php-fpm-binary")},
			{ArchivePath: "rootfs/usr/bin/php", FileKind: "rootfs", Mode: 0o755, Body: []byte("php-binary")},
			{ArchivePath: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", FileKind: "rootfs", Mode: 0o755, Body: []byte("loader")},
		},
	})
	if err != nil {
		t.Fatalf("build runtime artifact: %v", err)
	}
	return build
}

func buildGatewayPSGIRuntimeArtifactForTest(t *testing.T, runtimeID string) runtimeartifactbundle.Build {
	t.Helper()
	return buildGatewayPSGIRuntimeArtifactWithBinaryModeForTest(t, runtimeID, 0o755)
}

func buildGatewayPSGIRuntimeArtifactWithBinaryModeForTest(t *testing.T, runtimeID string, binaryMode int64) runtimeartifactbundle.Build {
	t.Helper()
	platform := currentEdgeGatewayPlatformMetadata()
	if platform.OS != "linux" || platform.Arch == "" || platform.DistroID == "" || platform.DistroVersion == "" {
		t.Skipf("runtime artifact install test requires linux platform metadata, got %+v", platform)
	}
	build, err := runtimeartifactbundle.BuildBundle(runtimeartifactbundle.BuildInput{
		RuntimeFamily:   runtimeartifactbundle.RuntimeFamilyPSGI,
		RuntimeID:       runtimeID,
		DisplayName:     defaultDisplayNameForPSGIRuntimeID(runtimeID),
		DetectedVersion: "v5.38.5",
		Target: runtimeartifactbundle.TargetKey{
			OS:            platform.OS,
			Arch:          platform.Arch,
			KernelVersion: platform.KernelVersion,
			DistroID:      platform.DistroID,
			DistroIDLike:  platform.DistroIDLike,
			DistroVersion: platform.DistroVersion,
		},
		BuilderVersion: "test-builder",
		BuilderProfile: "test-profile",
		GeneratedAt:    time.Unix(1000, 0).UTC(),
		Files: []runtimeartifactbundle.File{
			{
				ArchivePath: "runtime.json",
				FileKind:    "metadata",
				Mode:        0o644,
				Body:        []byte(`{"runtime_id":"` + runtimeID + `","display_name":"` + defaultDisplayNameForPSGIRuntimeID(runtimeID) + `","detected_version":"v5.38.5","perl_path":"data/psgi/binaries/` + runtimeID + `/perl","starman_path":"data/psgi/binaries/` + runtimeID + `/starman","source":"center"}`),
			},
			{ArchivePath: "modules.json", FileKind: "metadata", Mode: 0o644, Body: []byte(`["plack","starman"]`)},
			{ArchivePath: "perl", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "starman", FileKind: "binary", Mode: binaryMode, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "rootfs/usr/bin/perl", FileKind: "rootfs", Mode: 0o755, Body: []byte("perl-binary")},
			{ArchivePath: "rootfs/usr/bin/starman", FileKind: "rootfs", Mode: 0o755, Body: []byte("starman-binary")},
			{ArchivePath: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", FileKind: "rootfs", Mode: 0o755, Body: []byte("loader")},
		},
	})
	if err != nil {
		t.Fatalf("build PSGI runtime artifact: %v", err)
	}
	return build
}

func assignmentForRuntimeArtifactForTest(artifact runtimeartifactbundle.Build) edgeRuntimeDeviceAssignment {
	return edgeRuntimeDeviceAssignment{
		RuntimeFamily:    artifact.Manifest.RuntimeFamily,
		RuntimeID:        artifact.Manifest.RuntimeID,
		ArtifactRevision: artifact.Revision,
		ArtifactHash:     artifact.ArtifactHash,
		CompressedSize:   artifact.CompressedSize,
		UncompressedSize: artifact.UncompressedSize,
		FileCount:        artifact.FileCount,
		DetectedVersion:  artifact.Manifest.DetectedVersion,
		DesiredState:     "installed",
		AssignedAtUnix:   time.Now().UTC().Unix(),
	}
}

func writeTestPSGIRuntimeArtifact(t *testing.T, inventoryPath string, runtimeID string) {
	t.Helper()

	runtimeDir := filepath.Join(psgiRuntimeRootDirFromInventoryPath(inventoryPath), "binaries", runtimeID)
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		t.Fatalf("mkdir psgi runtime dir: %v", err)
	}
	for _, name := range []string{"perl", "starman"} {
		if err := os.WriteFile(filepath.Join(runtimeDir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	modulesRaw, err := json.Marshal([]string{"plack", "starman"})
	if err != nil {
		t.Fatalf("marshal psgi modules: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "modules.json"), append(modulesRaw, '\n'), 0o600); err != nil {
		t.Fatalf("write modules.json: %v", err)
	}
	manifest := psgiRuntimeArtifactManifest{
		RuntimeID:       runtimeID,
		DisplayName:     defaultDisplayNameForPSGIRuntimeID(runtimeID),
		DetectedVersion: "v5.38.5",
		PerlPath:        filepath.ToSlash(filepath.Join(runtimeDir, "perl")),
		StarmanPath:     filepath.ToSlash(filepath.Join(runtimeDir, "starman")),
		Source:          "bundled",
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal psgi manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "runtime.json"), append(manifestRaw, '\n'), 0o600); err != nil {
		t.Fatalf("write runtime.json: %v", err)
	}
}

func TestEdgePHPFPMAppDeployRootsUseSourceParentForPublicDocumentRoot(t *testing.T) {
	roots := edgePHPFPMAppDeployRoots("app-1", VhostConfig{
		DocumentRoot: "data/runtime-sites/app-1/public",
	})
	if len(roots) != 1 {
		t.Fatalf("len(roots)=%d want 1", len(roots))
	}
	root := roots[0]
	if root.RootID != "source_root" {
		t.Fatalf("RootID=%q want source_root", root.RootID)
	}
	if root.RuntimeField != "document_root" {
		t.Fatalf("RuntimeField=%q want document_root", root.RuntimeField)
	}
	if root.SourcePath != "data/runtime-sites/app-1" {
		t.Fatalf("SourcePath=%q want data/runtime-sites/app-1", root.SourcePath)
	}
	if root.PackagePrefix != "" || root.TargetSubpath != "" {
		t.Fatalf("package/target=%q/%q want root/root", root.PackagePrefix, root.TargetSubpath)
	}
	if root.RuntimeSubpath != "public" {
		t.Fatalf("RuntimeSubpath=%q want public", root.RuntimeSubpath)
	}
	if !root.Required {
		t.Fatalf("Required=false want true")
	}
}

func TestEdgePHPFPMAppDeployRootsFallbackForNonPublicDocumentRoot(t *testing.T) {
	roots := edgePHPFPMAppDeployRoots("plain-site", VhostConfig{
		DocumentRoot: "data/runtime-sites/plain-site",
	})
	if len(roots) != 1 {
		t.Fatalf("len(roots)=%d want 1", len(roots))
	}
	root := roots[0]
	if root.RootID != "document_root" {
		t.Fatalf("RootID=%q want document_root", root.RootID)
	}
	if root.SourcePath != "data/runtime-sites/plain-site" {
		t.Fatalf("SourcePath=%q want data/runtime-sites/plain-site", root.SourcePath)
	}
	if root.PackagePrefix != "public" || root.TargetSubpath != "public" || root.RuntimeSubpath != "public" {
		t.Fatalf("package/target/runtime=%q/%q/%q want public/public/public", root.PackagePrefix, root.TargetSubpath, root.RuntimeSubpath)
	}
}

func TestEdgeAppDeploySourcePathAllowedForAppRequiresAppDirectory(t *testing.T) {
	for _, sourcePath := range []string{"data/runtime-sites/app-1", "data/runtime-sites/app-1/public"} {
		if !edgeAppDeploySourcePathAllowedForApp(sourcePath, "app-1") {
			t.Fatalf("source_path=%q rejected for app-1", sourcePath)
		}
	}
	for _, sourcePath := range []string{"data/runtime-sites/app-10", "data/runtime-sites/samples/app-1", "data/runtime-sites/app"} {
		if edgeAppDeploySourcePathAllowedForApp(sourcePath, "app-1") {
			t.Fatalf("source_path=%q accepted for app-1", sourcePath)
		}
	}
}

func TestEdgeRuntimeAvailableForAppDeployRequiresInstalledRuntime(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()

	tmp := t.TempDir()
	phpInventoryPath := filepath.Join(tmp, "php-inventory.json")
	psgiInventoryPath := filepath.Join(tmp, "psgi-inventory.json")
	if err := os.WriteFile(phpInventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write php inventory: %v", err)
	}
	if err := os.WriteFile(psgiInventoryPath, []byte(defaultPSGIRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write psgi inventory: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(phpInventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitPSGIRuntimeInventoryRuntime(psgiInventoryPath, 2); err != nil {
		t.Fatalf("InitPSGIRuntimeInventoryRuntime: %v", err)
	}
	if ok, message := edgeRuntimeAvailableForAppDeploy("php-fpm", "php85"); ok || !strings.Contains(message, "not installed") {
		t.Fatalf("php availability ok=%v message=%q want not installed", ok, message)
	}
	if ok, message := edgeRuntimeAvailableForAppDeploy("psgi", "perl538"); ok || !strings.Contains(message, "not installed") {
		t.Fatalf("psgi availability ok=%v message=%q want not installed", ok, message)
	}

	writeTestPHPRuntimeArtifact(t, phpInventoryPath, "php85", testPHPRuntimeArtifactOptions{})
	writeTestPSGIRuntimeArtifact(t, psgiInventoryPath, "perl538")
	if err := InitPHPRuntimeInventoryRuntime(phpInventoryPath, 2); err != nil {
		t.Fatalf("reinit php inventory: %v", err)
	}
	if err := InitPSGIRuntimeInventoryRuntime(psgiInventoryPath, 2); err != nil {
		t.Fatalf("reinit psgi inventory: %v", err)
	}
	if ok, message := edgeRuntimeAvailableForAppDeploy("php-fpm", "php85"); !ok {
		t.Fatalf("php availability ok=false message=%q", message)
	}
	if ok, message := edgeRuntimeAvailableForAppDeploy("psgi", "perl538"); !ok {
		t.Fatalf("psgi availability ok=false message=%q", message)
	}
	if ok, message := edgeRuntimeAvailableForAppDeploy("daemon", ""); !ok {
		t.Fatalf("daemon availability ok=false message=%q", message)
	}
}

func TestCurrentEdgeAppDeployCandidatesIncludesDaemonAppRoot(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()

	tmp := t.TempDir()
	vhostPath := filepath.Join(tmp, "vhosts.json")
	raw := `{
  "vhosts": [{
    "name": "mqtt-broker",
    "mode": "daemon",
    "enabled": true,
    "app_root": "data/runtime-sites/mqtt-broker/app",
    "command": "bin/server"
  }]
}`
	if err := os.WriteFile(vhostPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	candidates := currentEdgeAppDeployCandidates()
	if len(candidates) != 1 {
		t.Fatalf("candidates=%+v want one daemon candidate", candidates)
	}
	candidate := candidates[0]
	if candidate.AppID != "mqtt-broker" || candidate.RuntimeFamily != "daemon" || candidate.RuntimeID != "" {
		t.Fatalf("candidate=%+v want daemon mqtt-broker without runtime_id", candidate)
	}
	if len(candidate.Roots) != 1 {
		t.Fatalf("roots=%+v want one app_root", candidate.Roots)
	}
	root := candidate.Roots[0]
	if root.RootID != "app_root" || root.RuntimeField != "app_root" {
		t.Fatalf("root id/field=%q/%q want app_root/app_root", root.RootID, root.RuntimeField)
	}
	if root.SourcePath != "data/runtime-sites/mqtt-broker/app" {
		t.Fatalf("source_path=%q", root.SourcePath)
	}
	if root.PackagePrefix != "app" || root.TargetSubpath != "app" || root.RuntimeSubpath != "app" {
		t.Fatalf("package/target/runtime=%q/%q/%q want app/app/app", root.PackagePrefix, root.TargetSubpath, root.RuntimeSubpath)
	}
}

func TestCurrentEdgeAppDeployCandidatesMarksManagedDaemonWithoutAdoptionSource(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()

	tmp := t.TempDir()
	vhostPath := filepath.Join(tmp, "vhosts.json")
	raw := `{
  "vhosts": [{
    "name": "mqtt-broker",
    "mode": "daemon",
    "enabled": true,
    "app_root": "data/app-deployments/mqtt-broker/current/app",
    "command": "bin/server"
  }]
}`
	if err := os.WriteFile(vhostPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	candidates := currentEdgeAppDeployCandidates()
	if len(candidates) != 1 {
		t.Fatalf("candidates=%+v want one daemon candidate", candidates)
	}
	candidate := candidates[0]
	if !candidate.Managed {
		t.Fatalf("candidate.Managed=false want true")
	}
	if len(candidate.Roots) != 1 {
		t.Fatalf("roots=%+v want one app_root", candidate.Roots)
	}
	if candidate.Roots[0].SourcePath != "" {
		t.Fatalf("managed daemon source_path=%q want empty", candidate.Roots[0].SourcePath)
	}
}

func TestNormalizeEdgeAppDeployRootAllowsSourceRootAndRejectsUnsafeSourcePath(t *testing.T) {
	root, ok := normalizeEdgeAppDeployRoot(edgeAppDeployRoot{
		RootID:         "source_root",
		RuntimeField:   "document_root",
		SourcePath:     "data/runtime-sites/app",
		PackagePrefix:  ".",
		TargetSubpath:  ".",
		RuntimeSubpath: "public",
		Required:       true,
	})
	if !ok {
		t.Fatalf("normalizeEdgeAppDeployRoot rejected valid source root")
	}
	if root.SourcePath != "data/runtime-sites/app" {
		t.Fatalf("SourcePath=%q want data/runtime-sites/app", root.SourcePath)
	}
	if root.PackagePrefix != "" || root.TargetSubpath != "" {
		t.Fatalf("package/target=%q/%q want empty", root.PackagePrefix, root.TargetSubpath)
	}
	if root.RuntimeSubpath != "public" {
		t.Fatalf("RuntimeSubpath=%q want public", root.RuntimeSubpath)
	}
	for _, sourcePath := range []string{"/srv/app", "etc", "data", "data/vhosts/app"} {
		if _, ok := normalizeEdgeAppDeployRoot(edgeAppDeployRoot{
			RootID:        "source_root",
			RuntimeField:  "document_root",
			SourcePath:    sourcePath,
			PackagePrefix: ".",
			TargetSubpath: ".",
		}); ok {
			t.Fatalf("normalizeEdgeAppDeployRoot accepted unsafe source path %q", sourcePath)
		}
	}
}

func TestEdgeAppDeployRootForArchivePathAllowsRootPackagePrefix(t *testing.T) {
	root, rel, ok := edgeAppDeployRootForArchivePath([]edgeAppDeployBoundRoot{{
		Root: edgeAppDeployRoot{
			RootID:        "source_root",
			PackagePrefix: "",
		},
	}}, "public/index.php")
	if !ok {
		t.Fatalf("edgeAppDeployRootForArchivePath rejected root package prefix")
	}
	if root.Root.RootID != "source_root" {
		t.Fatalf("RootID=%q want source_root", root.Root.RootID)
	}
	if rel != "public/index.php" {
		t.Fatalf("rel=%q want public/index.php", rel)
	}
}

func TestEdgeAppDeployBindingRootsRejectsUnsafeAdoptionSourceFallback(t *testing.T) {
	_, _, err := edgeAppDeployBindingRoots("app-1", VhostConfig{
		DocumentRoot: "/etc",
	}, edgeAppDeployDeviceAssignment{
		Operation: "adopt",
		Roots: []edgeAppDeployRoot{{
			RootID:         "source_root",
			RuntimeField:   "document_root",
			PackagePrefix:  "",
			TargetSubpath:  "",
			RuntimeSubpath: "public",
			Required:       true,
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "source_path must be under data/runtime-sites") {
		t.Fatalf("err=%v want source_path boundary error", err)
	}
}

func TestEdgeAppDeployBindingRootsAllowsInitialManagedTransition(t *testing.T) {
	managedRoot, roots, err := edgeAppDeployBindingRoots("app-1", VhostConfig{
		DocumentRoot: "data/runtime-sites/app-1/public",
	}, edgeAppDeployDeviceAssignment{
		Operation: "deploy",
		Roots: []edgeAppDeployRoot{{
			RootID:         "source_root",
			RuntimeField:   "document_root",
			SourcePath:     "data/runtime-sites/app-1/public",
			PackagePrefix:  "public",
			TargetSubpath:  "public",
			RuntimeSubpath: "public",
			Required:       true,
		}},
	})
	if err != nil {
		t.Fatalf("edgeAppDeployBindingRoots: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(managedRoot), "data/app-deployments/app-1") {
		t.Fatalf("managedRoot=%q", managedRoot)
	}
	if len(roots) != 1 {
		t.Fatalf("roots=%d want 1", len(roots))
	}
	if got, want := filepath.ToSlash(roots[0].RuntimePath), filepath.ToSlash(roots[0].SourcePath); got != want {
		t.Fatalf("RuntimePath=%q SourcePath=%q want initial transition from source path", got, want)
	}
	if got := edgeAppDeployManagedRuntimePath("app-1", roots[0].Root); got != "data/app-deployments/app-1/current/public" {
		t.Fatalf("managed runtime path=%q", got)
	}
	if !strings.HasSuffix(filepath.ToSlash(roots[0].ExpectedPath), "data/app-deployments/app-1/current/public") {
		t.Fatalf("ExpectedPath=%q", roots[0].ExpectedPath)
	}
}

func TestEdgeAppDeployBindingRootsRejectsUnexpectedUnmanagedDeployPath(t *testing.T) {
	_, _, err := edgeAppDeployBindingRoots("app-1", VhostConfig{
		DocumentRoot: "data/runtime-sites/other/public",
	}, edgeAppDeployDeviceAssignment{
		Operation: "deploy",
		Roots: []edgeAppDeployRoot{{
			RootID:         "source_root",
			RuntimeField:   "document_root",
			SourcePath:     "data/runtime-sites/app-1/public",
			PackagePrefix:  "public",
			TargetSubpath:  "public",
			RuntimeSubpath: "public",
			Required:       true,
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "must point to data/app-deployments/app-1/current/public") {
		t.Fatalf("err=%v want managed path error", err)
	}
}

func TestLinkEdgeAppDeployPersistentPathsCreatesStableSymlinks(t *testing.T) {
	stageDir := t.TempDir()
	managedRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stageDir, "app", "bin"), 0o755); err != nil {
		t.Fatalf("mkdir stage: %v", err)
	}
	binding := edgeAppDeployBinding{
		RuntimeFamily:   "daemon",
		ManagedRoot:     managedRoot,
		PersistentPaths: []string{"state", "logs/data"},
		Roots: []edgeAppDeployBoundRoot{{
			Root: edgeAppDeployRoot{
				RuntimeField:  "app_root",
				TargetSubpath: "app",
			},
		}},
	}
	if err := linkEdgeAppDeployPersistentPaths(stageDir, managedRoot, binding); err != nil {
		t.Fatalf("link persistent paths: %v", err)
	}
	for _, rel := range []string{"state", "logs/data"} {
		linkPath := filepath.Join(stageDir, "app", filepath.FromSlash(rel))
		info, err := os.Lstat(linkPath)
		if err != nil {
			t.Fatalf("lstat %s: %v", rel, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s is not a symlink", rel)
		}
		target, err := filepath.EvalSymlinks(linkPath)
		if err != nil {
			t.Fatalf("eval %s: %v", rel, err)
		}
		want := filepath.Join(managedRoot, "persistent", filepath.FromSlash(rel))
		if filepath.Clean(target) != filepath.Clean(want) {
			t.Fatalf("target %s=%q want %q", rel, target, want)
		}
	}
}

func TestLinkEdgeAppDeployPersistentPathsRejectsPackagedPath(t *testing.T) {
	stageDir := t.TempDir()
	managedRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stageDir, "app", "state"), 0o755); err != nil {
		t.Fatalf("mkdir packaged state: %v", err)
	}
	binding := edgeAppDeployBinding{
		RuntimeFamily:   "daemon",
		ManagedRoot:     managedRoot,
		PersistentPaths: []string{"state"},
		Roots: []edgeAppDeployBoundRoot{{
			Root: edgeAppDeployRoot{
				RuntimeField:  "app_root",
				TargetSubpath: "app",
			},
		}},
	}
	err := linkEdgeAppDeployPersistentPaths(stageDir, managedRoot, binding)
	if err == nil || !strings.Contains(err.Error(), "must not be included in the app package") {
		t.Fatalf("err=%v want packaged persistent path rejection", err)
	}
}

func TestExtractEdgeAppDeployPackageDropsGroupWorldWritableBits(t *testing.T) {
	stageDir := t.TempDir()
	parsed := appdeploybundle.Parsed{
		Files: []appdeploybundle.File{{
			Path: "app/config.txt",
			Mode: 0o666,
			Body: []byte("config"),
		}},
	}
	roots := []edgeAppDeployBoundRoot{{
		Root: edgeAppDeployRoot{
			RuntimeField:  "app_root",
			PackagePrefix: "app",
			TargetSubpath: "app",
		},
	}}
	if err := extractEdgeAppDeployPackageToStage(parsed, stageDir, roots); err != nil {
		t.Fatalf("extractEdgeAppDeployPackageToStage: %v", err)
	}
	info, err := os.Stat(filepath.Join(stageDir, "app", "config.txt"))
	if err != nil {
		t.Fatalf("stat extracted file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("mode=%#o want 0644", got)
	}
}

func TestPrepareEdgeAppDeployDaemonCommandRestoresShebangExecutableBit(t *testing.T) {
	stageDir := t.TempDir()
	commandPath := filepath.Join(stageDir, "app", "bin", "sample-broker-daemon")
	if err := os.MkdirAll(filepath.Dir(commandPath), 0o755); err != nil {
		t.Fatalf("mkdir command dir: %v", err)
	}
	if err := os.WriteFile(commandPath, []byte("#!/bin/sh\nexit 0\n"), 0o644); err != nil {
		t.Fatalf("write command: %v", err)
	}
	binding := edgeAppDeployBinding{
		RuntimeFamily: "daemon",
		Command:       "bin/sample-broker-daemon",
		Roots: []edgeAppDeployBoundRoot{{
			Root: edgeAppDeployRoot{
				RuntimeField:  "app_root",
				TargetSubpath: "app",
			},
		}},
	}
	if err := prepareEdgeAppDeployDaemonCommand(stageDir, binding); err != nil {
		t.Fatalf("prepareEdgeAppDeployDaemonCommand: %v", err)
	}
	info, err := os.Stat(commandPath)
	if err != nil {
		t.Fatalf("stat command: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("mode=%#o want 0755", got)
	}
}

func TestPrepareEdgeAppDeployDaemonCommandRejectsNonExecutableWithoutShebang(t *testing.T) {
	stageDir := t.TempDir()
	commandPath := filepath.Join(stageDir, "app", "bin", "sample-broker-daemon")
	if err := os.MkdirAll(filepath.Dir(commandPath), 0o755); err != nil {
		t.Fatalf("mkdir command dir: %v", err)
	}
	if err := os.WriteFile(commandPath, []byte("plain text\n"), 0o644); err != nil {
		t.Fatalf("write command: %v", err)
	}
	binding := edgeAppDeployBinding{
		RuntimeFamily: "daemon",
		Command:       "bin/sample-broker-daemon",
		Roots: []edgeAppDeployBoundRoot{{
			Root: edgeAppDeployRoot{
				RuntimeField:  "app_root",
				TargetSubpath: "app",
			},
		}},
	}
	err := prepareEdgeAppDeployDaemonCommand(stageDir, binding)
	if err == nil || !strings.Contains(err.Error(), "is not executable") {
		t.Fatalf("err=%v want not executable", err)
	}
}

func TestExtractEdgeRuntimeArtifactCreatesHardlinks(t *testing.T) {
	build := buildTestRuntimeArtifactWithHardlink(t)
	parsed, err := runtimeartifactbundle.Parse(build.Compressed)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	stageDir := t.TempDir()
	if err := extractEdgeRuntimeArtifactToStage(build.Compressed, parsed, stageDir); err != nil {
		t.Fatalf("extractEdgeRuntimeArtifactToStage: %v", err)
	}
	sourceInfo, err := os.Stat(filepath.Join(stageDir, "rootfs", "usr", "lib", "x86_64-linux-gnu", "ld-linux-x86-64.so.2"))
	if err != nil {
		t.Fatalf("stat source: %v", err)
	}
	linkInfo, err := os.Stat(filepath.Join(stageDir, "rootfs", "lib", "ld-linux-x86-64.so.2"))
	if err != nil {
		t.Fatalf("stat hardlink: %v", err)
	}
	if !os.SameFile(sourceInfo, linkInfo) {
		t.Fatalf("runtime hardlink was not preserved as same file")
	}
}

func buildTestRuntimeArtifactWithHardlink(t *testing.T) runtimeartifactbundle.Build {
	t.Helper()
	build, err := runtimeartifactbundle.BuildBundle(runtimeartifactbundle.BuildInput{
		RuntimeFamily:   runtimeartifactbundle.RuntimeFamilyPSGI,
		RuntimeID:       "perl540",
		DisplayName:     "Perl 5.40",
		DetectedVersion: "v5.40.0",
		Target: runtimeartifactbundle.TargetKey{
			OS:            "linux",
			Arch:          "amd64",
			KernelVersion: "6.8.0-test",
			DistroID:      "ubuntu",
			DistroIDLike:  "debian",
			DistroVersion: "24.04",
		},
		BuilderVersion: "test-builder",
		BuilderProfile: "ubuntu-24.04-amd64",
		GeneratedAt:    time.Unix(1000, 0).UTC(),
		Files: []runtimeartifactbundle.File{
			{
				ArchivePath: "runtime.json",
				FileKind:    "metadata",
				Mode:        0o644,
				Body:        []byte(`{"runtime_id":"perl540","display_name":"Perl 5.40","detected_version":"v5.40.0","perl_path":"data/psgi/binaries/perl540/perl","starman_path":"data/psgi/binaries/perl540/starman","source":"bundled"}`),
			},
			{ArchivePath: "modules.json", FileKind: "metadata", Mode: 0o644, Body: []byte(`["plack","starman"]`)},
			{ArchivePath: "perl", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "starman", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "rootfs/usr/local/bin/perl", FileKind: "rootfs", Mode: 0o755, Body: []byte("perl-binary")},
			{ArchivePath: "rootfs/usr/local/bin/starman", FileKind: "rootfs", Mode: 0o755, Body: []byte("starman-binary")},
			{ArchivePath: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", FileKind: "rootfs", Mode: 0o755, Body: []byte("loader")},
			{ArchivePath: "rootfs/lib/ld-linux-x86-64.so.2", FileKind: "rootfs", LinkTarget: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"},
		},
	})
	if err != nil {
		t.Fatalf("BuildBundle: %v", err)
	}
	return build
}

func quoteJSON(value string) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

func TestEdgeConfigSnapshotRedactsStoredPolicySecrets(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	for domain, raw := range map[string]string{
		notificationConfigBlobKey: `{"enabled":true,"sinks":[
			{"name":"hook","type":"webhook","enabled":true,"webhook_url":"https://hooks.example/LEAK-WEBHOOK","headers":{"X-Token":"LEAK-HEADER"}},
			{"name":"mail","type":"email","enabled":true,"smtp_address":"smtp.example:587","smtp_username":"SMTP-USER","smtp_password":"SMTP-PASS","from":"a@example.com","to":["b@example.com"]}]}`,
		botDefenseConfigBlobKey:   `{"default":{"enabled":true,"mode":"suspicious","challenge_secret":"LEAK-CHALLENGE"}}`,
		ipReputationConfigBlobKey: `{"default":{"enabled":true,"feed_urls":["https://feed.example/list.txt?token=FEED-TOKEN"]}}`,
	} {
		spec := mustPolicyJSONSpec(domain)
		var normalized []byte
		var err error
		switch domain {
		case notificationConfigBlobKey:
			normalized, err = normalizeNotificationPolicyRaw(raw)
		case botDefenseConfigBlobKey:
			normalized, err = normalizeBotDefensePolicyRaw(raw)
		default:
			normalized, err = normalizeIPReputationPolicyRaw(raw)
		}
		if err != nil {
			t.Fatalf("normalize %s: %v", domain, err)
		}
		if _, err := store.writePolicyJSONConfigVersion("", spec, normalized, configVersionSourceImport, "", "test import", 0); err != nil {
			t.Fatalf("write %s: %v", domain, err)
		}
	}

	build, err := buildEdgeConfigSnapshot(newEdgeDeviceIdentityForTest(t))
	if err != nil {
		t.Fatalf("buildEdgeConfigSnapshot: %v", err)
	}
	payload := string(build.PayloadRaw)
	for _, secret := range []string{"LEAK-WEBHOOK", "LEAK-HEADER", "SMTP-USER", "SMTP-PASS", "LEAK-CHALLENGE", "FEED-TOKEN"} {
		if strings.Contains(payload, secret) {
			t.Errorf("config snapshot leaked %s: %s", secret, payload)
		}
	}
	for _, keep := range []string{"smtp.example:587", "a@example.com", "feed.example/list.txt"} {
		if !strings.Contains(payload, keep) {
			t.Errorf("config snapshot lost %s: %s", keep, payload)
		}
	}
	var decoded struct {
		Domains       map[string]struct{ Error string } `json:"domains"`
		RedactedPaths []string                          `json:"redacted_paths"`
	}
	if err := json.Unmarshal(build.PayloadRaw, &decoded); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	for name, domain := range decoded.Domains {
		// app_config and upstream_runtime need files that this test does not set up.
		if strings.Contains(domain.Error, "not listed") {
			t.Errorf("domain %s failed: %s", name, domain.Error)
		}
		if domain.Error != "" && !strings.HasPrefix(domain.Error, "the configuration ") {
			t.Errorf("domain %s: the error text is not the generic one: %s", name, domain.Error)
		}
	}
	for _, path := range []string{
		"notification_rules.sinks.*.smtp_password",
		"bot_defense_rules.default.challenge_secret",
		"ip_reputation_rules.default.feed_urls.*",
	} {
		if !slices.Contains(decoded.RedactedPaths, path) {
			t.Errorf("redacted path %s is missing in %v", path, decoded.RedactedPaths)
		}
	}
}

func TestEdgeConfigSnapshotRedactsSecretsOfRuntimeDomains(t *testing.T) {
	tasks, err := json.Marshal(ScheduledTaskConfigFile{Tasks: []ScheduledTaskRecord{{
		Name: "nightly", Enabled: true, Schedule: "0 3 * * *", Command: "run.sh --token LEAK-TASK-COMMAND", Args: []string{"LEAK-TASK-ARG"}, Env: map[string]string{"DB_PASSWORD": "LEAK-TASK-ENV"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	vhosts, err := json.Marshal(VhostConfigFile{Vhosts: []VhostConfig{{
		Name: "app", Env: map[string]string{"APP_SECRET": "LEAK-VHOST-ENV"},
		Args:           []string{"--token", "LEAK-VHOST-ARG"},
		PHPValues:      map[string]string{"mysqli.default_pw": "LEAK-PHP-VALUE"},
		PHPAdminValues: map[string]string{"auto_prepend_file": "LEAK-PHP-ADMIN-VALUE"},
		BasicAuth:      &VhostBasicAuth{Users: []VhostBasicAuthUser{{Username: "u", PasswordHash: "LEAK-BASIC-HASH"}}},
		AccessRules:    []VhostAccessRule{{PathPattern: "/admin", BasicAuth: &VhostBasicAuth{Users: []VhostBasicAuthUser{{Username: "w", PasswordHash: "LEAK-RULE-HASH"}}}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := json.Marshal(ProxyRulesConfig{
		Upstreams:          []ProxyUpstream{{Name: "a", URL: "https://u:LEAK-URL-PASS@up.example/?key=LEAK-URL-KEY", Enabled: true}},
		HealthCheckHeaders: map[string]string{"Authorization": "LEAK-HEALTH-AUTH"},
		Routes: []ProxyRoute{{Name: "r", Action: ProxyRouteAction{
			HashKey:        "X-User",
			RequestHeaders: &ProxyRouteHeaderOperations{Set: map[string]string{"X-Api-Key": "LEAK-ROUTE-HEADER", "X-Env": "prod"}},
			QueryRewrite:   &ProxyRouteQueryOperations{Set: map[string]string{"access_token": "LEAK-ROUTE-QUERY"}},
		}}},
		DefaultRoute: &ProxyDefaultRoute{Action: ProxyRouteAction{RequestHeaders: &ProxyRouteHeaderOperations{Add: map[string]string{"Cookie": "LEAK-DEFAULT-COOKIE"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var appCfg config.AppConfigFile
	appCfg.FPTuner.Endpoint = "https://user:LEAK-FP-ENDPOINT@fp.example/v1"
	appCfg.Observability.Tracing.OTLPEndpoint = "https://u:LEAK-OTLP@otel.example:4318"
	appCfg.Persistent.S3.Endpoint = "https://AKIA:LEAK-S3-ENDPOINT@s3.example"
	appCfg.Persistent.AzureBlob.Endpoint = "https://acct.blob.example/?sig=LEAK-AZURE-SAS"
	appCfg.Admin.SessionSecret = "LEAK-SESSION"
	appRaw, err := json.Marshal(appCfg)
	if err != nil {
		t.Fatal(err)
	}
	builder := edgeconfigsnapshot.New("edge-1", "default", "test", "go-test")
	builder.AddRawDomain(appConfigDomain, "etag", appRaw)
	builder.AddRawDomain(scheduledTaskConfigDomain, "etag", tasks)
	builder.AddRawDomain(vhostConfigDomain, "etag", vhosts)
	builder.AddRawDomain(proxyConfigDomain, "etag", proxy)
	build, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	payload := string(build.PayloadRaw)
	if strings.Contains(payload, "LEAK-") {
		t.Errorf("config snapshot leaked a secret: %s", payload)
	}
	if !strings.Contains(payload, "fp.example/v1") || !strings.Contains(payload, "s3.example") || !strings.Contains(payload, "otel.example:4318") {
		t.Errorf("config snapshot lost the host of an endpoint: %s", payload)
	}
	if !strings.Contains(payload, `"X-Env":"prod"`) || !strings.Contains(payload, `"name":"nightly"`) || !strings.Contains(payload, `"X-User"`) {
		t.Errorf("config snapshot lost a value that is not a secret: %s", payload)
	}
}

func TestEdgeConfigSnapshotDomainsHaveRedactionPolicy(t *testing.T) {
	for _, domain := range []string{
		appConfigDomain, proxyConfigDomain, siteConfigDomain, tlsBindingConfigDomain, vhostConfigDomain,
		phpRuntimeInventoryConfigDomain, psgiRuntimeInventoryConfigDomain, scheduledTaskConfigDomain,
		responseCacheConfigBlobKey, upstreamRuntimeConfigDomain,
		cacheConfigBlobKey, bypassConfigBlobKey, countryBlockConfigBlobKey, rateLimitConfigBlobKey,
		botDefenseConfigBlobKey, semanticConfigBlobKey, notificationConfigBlobKey, ipReputationConfigBlobKey,
		crsDisabledConfigDomain, overrideRulesConfigDomain, wafRuleAssetsConfigDomain,
		requestCountryGeoIPConfigDomain, requestCountryMMDBConfigDomain,
	} {
		if !edgeconfigsnapshot.HasRedactionPolicy(domain) {
			t.Errorf("config snapshot domain %q has no redaction policy", domain)
		}
	}
}

func TestNormalizeProxyRulesRawStandaloneRefusesRedactedValues(t *testing.T) {
	for _, raw := range []string{
		`{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}],"health_check_path":"/healthz","health_check_headers":{"Authorization":"[redacted]"}}`,
		`{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}],"default_route":{"action":{"upstream":"a","request_headers":{"set":{"X-Api-Key":"[redacted]"}}}}}`,
		`{"upstreams":[{"name":"a","url":"http://[redacted]@127.0.0.1:8080/"}]}`,
	} {
		_, _, _, err := NormalizeProxyRulesRawStandalone(raw)
		if !errors.Is(err, ErrProxyRulesRedacted) {
			t.Errorf("NormalizeProxyRulesRawStandalone(%s) err=%v want ErrProxyRulesRedacted", raw, err)
		}
	}
	raw := `{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}],"health_check_path":"/healthz","health_check_headers":{"Authorization":"Bearer real"}}`
	if _, _, _, err := NormalizeProxyRulesRawStandalone(raw); err != nil {
		t.Fatalf("NormalizeProxyRulesRawStandalone(real value): %v", err)
	}
	// The text is a legal value in fields that the snapshot does not redact.
	for _, raw := range []string{
		`{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}],"routes":[{"name":"keep [redacted] logs","match":{"path":{"type":"prefix","value":"/x"}},"action":{"upstream":"a"}}]}`,
		`{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}],"default_route":{"action":{"upstream":"a","response_headers":{"set":{"X-Audit":"[redacted]"}}}}}`,
		`{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}],"health_check_path":"/healthz","health_check_expected_body":"[redacted]"}`,
	} {
		if _, _, _, err := NormalizeProxyRulesRawStandalone(raw); err != nil {
			t.Errorf("NormalizeProxyRulesRawStandalone(%s): %v, want it to be accepted", raw, err)
		}
	}
}

func TestEdgeProxyRuleAssignmentRefusesRedactedBundle(t *testing.T) {
	proxyPath := filepath.Join(t.TempDir(), "proxy.json")
	currentRaw := `{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080","weight":1,"enabled":true}],"health_check_path":"/healthz","health_check_headers":{"Authorization":"Bearer real"}}`
	if err := os.WriteFile(proxyPath, []byte(currentRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	initConfigDBStoreForTest(t)
	importProxyRuntimeDBForTest(t, currentRaw)
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	_, currentETag, _, _, _ := ProxyRulesSnapshot()

	body := []byte(`{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080","weight":1,"enabled":true}],"health_check_path":"/healthz","health_check_headers":{"Authorization":"[redacted]"}}`)
	sum := sha256.Sum256(body)
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/proxy-rules-bundle-download" {
			t.Errorf("path=%q", r.URL.Path)
		}
		_, _ = w.Write(body)
	}))
	defer center.Close()
	identity := newEdgeDeviceIdentityForTest(t)
	identity.CenterURL = center.URL

	applyEdgeProxyRuleAssignment(context.Background(), identity, &edgeProxyRuleDeviceAssignment{
		BundleRevision:  strings.Repeat("a", 64),
		PayloadHash:     hex.EncodeToString(sum[:]),
		PayloadETag:     bypassconf.ComputeETag(body),
		SourceProxyETag: currentETag,
		SizeBytes:       int64(len(body)),
	})

	status := edgeProxyRuleApplyStatusSnapshot()
	if status == nil || status.ApplyState != "failed" || !strings.Contains(status.ApplyError, "redacted") {
		t.Fatalf("apply status = %+v, want failed because of redacted values", status)
	}
	raw, etag, _, _, _ := ProxyRulesSnapshot()
	if etag != currentETag || !strings.Contains(raw, "Bearer real") {
		t.Fatalf("the proxy rules of the Gateway were replaced: etag=%q raw=%s", etag, raw)
	}
}

// enrollEdgeDeviceForStatusTest enrolls a device with a Center stub that answers
// the status request with statusBody and returns the Center.
func enrollEdgeDeviceForStatusTest(t *testing.T, statusBody []byte) *httptest.Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	t.Cleanup(restoreEdgeRuntime)
	dbPath := filepath.Join(t.TempDir(), "edge-device-status.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	t.Cleanup(func() { InitLogsStatsStore(false, "", 0) })

	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending"}`))
		case "/v1/device-status":
			_, _ = w.Write(statusBody)
		case "/center-api/v1/device-status":
			// The fallback address of a Center URL without a path.
			t.Errorf("the status request was repeated on %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		default:
			// Uploads that follow an approval are not what the status tests look at.
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(center.Close)
	router := gin.New()
	router.POST("/edge/device-auth/enroll", PostEdgeDeviceEnrollment)
	body := `{"center_url":` + quoteJSON(center.URL) + `,"enrollment_token":"tky_enroll_test","device_id":"edge-device-status","key_id":"default"}`
	if rec := performEdgeDeviceRequest(router, http.MethodPost, "/edge/device-auth/enroll", body); rec.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", rec.Code, rec.Body.String())
	}
	return center
}

func TestEdgeDeviceStatusRefreshReadsLargeStatusResponse(t *testing.T) {
	// A Center sends the pre and post switch scripts of an app deployment in the
	// status response: 64 KiB each, and every "<" takes six bytes in JSON.
	script := strings.Repeat("<", appdeploybundle.MaxScriptBytes)
	statusBody, err := json.Marshal(map[string]any{
		"status": "approved", "device_id": "edge-device-status", "key_id": "default", "product_id": "product-a", "checked_at_unix": 1700000000,
		"proxy_rule_assignment": map[string]any{"bundle_revision": strings.Repeat("ab", 32), "payload_hash": strings.Repeat("cd", 32), "payload_etag": "etag", "size_bytes": 10},
		"app_deploy_assignment": map[string]any{"request_id": 1, "pre_switch_script": script, "post_switch_script": script},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(statusBody) < 8*1024*10 {
		t.Fatalf("test status response is only %d bytes", len(statusBody))
	}
	enrollEdgeDeviceForStatusTest(t, statusBody)
	t.Cleanup(func() {
		edgeProxyRuleApplyStatusMu.Lock()
		edgeProxyRuleApplyStatusCurrent = nil
		edgeProxyRuleApplyStatusMu.Unlock()
	})

	status, err := refreshEdgeDeviceCenterStatus(context.Background())
	if err != nil {
		t.Fatalf("refreshEdgeDeviceCenterStatus: %v", err)
	}
	if status.EnrollmentStatus != edgeEnrollmentStatusApproved {
		t.Fatalf("status=%+v, want approved", status)
	}
	// The announced proxy rules were looked at: without a base etag they are blocked.
	applied := edgeProxyRuleApplyStatusSnapshot()
	if applied == nil || applied.DesiredBundleRevision != strings.Repeat("ab", 32) {
		t.Fatalf("the assignment of the status response was not handled: %+v", applied)
	}
}

func TestEdgeDeviceStatusRefreshRejectsOversizedStatusResponse(t *testing.T) {
	padding := strings.Repeat("x", int(appdeploybundle.MaxStatusResponseBytes))
	statusBody := []byte(`{"status":"approved","device_id":"edge-device-status","key_id":"default","padding":"` + padding + `"}`)
	enrollEdgeDeviceForStatusTest(t, statusBody)

	_, err := refreshEdgeDeviceCenterStatus(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err=%v, want a response size error", err)
	}
	identity, found, loadErr := loadEdgeDeviceIdentity(getLogsStatsStore())
	if loadErr != nil || !found || !strings.Contains(identity.CenterStatusError, "exceeds") {
		t.Fatalf("the size error is not recorded: found=%v err=%v status error=%q", found, loadErr, identity.CenterStatusError)
	}
	if identity.EnrollmentStatus == edgeEnrollmentStatusApproved {
		t.Fatalf("a response that was not read must not approve the device")
	}
}

func edgeProcessGoneForTest(pid int) bool {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	// "pid (name) S ...": a zombie only waits to be reaped.
	end := bytes.LastIndexByte(stat, ')')
	return end >= 0 && end+2 < len(stat) && stat[end+2] == 'Z'
}

func TestRunEdgeAppDeployScriptStopsChildrenAtTimeout(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("needs /proc")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	// The shell waits for a child that holds the output open, and the timeout is
	// shorter than the child lives.
	script := "sleep 8 & echo $! > " + pidFile + "; wait"
	start := time.Now()
	_, err := runEdgeAppDeployScript(context.Background(), script, dir, 1, edgeAppDeployBinding{}, "rev", appdeploybundle.Parsed{})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err=%v, want a timeout", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("returned after %s although the timeout is 1s", elapsed)
	}
	raw, readErr := os.ReadFile(pidFile)
	if readErr != nil {
		t.Fatalf("read child pid: %v", readErr)
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if convErr != nil {
		t.Fatalf("child pid %q: %v", raw, convErr)
	}
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	deadline := time.Now().Add(2 * time.Second)
	for !edgeProcessGoneForTest(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("the child of the script (pid %d) is still running after the timeout", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunEdgeAppDeployScriptDoesNotWaitForChildOutput(t *testing.T) {
	oldDelay := edgeAppDeployScriptWaitDelay
	edgeAppDeployScriptWaitDelay = 200 * time.Millisecond
	defer func() { edgeAppDeployScriptWaitDelay = oldDelay }()

	// The script is done at once, but a child keeps the output open.
	start := time.Now()
	output, err := runEdgeAppDeployScript(context.Background(), "sleep 6 & echo started", t.TempDir(), 30, edgeAppDeployBinding{}, "rev", appdeploybundle.Parsed{})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("runEdgeAppDeployScript: %v", err)
	}
	if !strings.Contains(output, "started") {
		t.Fatalf("output=%q", output)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("waited %s for the output of a child", elapsed)
	}
}

func TestRunEdgeAppDeployScriptReportsFailure(t *testing.T) {
	output, err := runEdgeAppDeployScript(context.Background(), "echo before; exit 3", t.TempDir(), 30, edgeAppDeployBinding{}, "rev", appdeploybundle.Parsed{})
	if err == nil || !strings.Contains(err.Error(), "failed") || !strings.Contains(output, "before") {
		t.Fatalf("output=%q err=%v, want a failure with the output", output, err)
	}
}

type edgeRedirectSeen struct {
	method  string
	path    string
	bodyLen int
	signed  bool
}

// edgeRedirectCenterForTest is a Center on https plus an http address that
// redirects to it (mode "upgrade") or to another host (mode "otherhost"). Mode
// "downgrade" lets the https Center redirect to http.
type edgeRedirectCenterForTest struct {
	secure *httptest.Server
	plain  *httptest.Server
	other  *httptest.Server
	mu     sync.Mutex
	seen   []edgeRedirectSeen
	others int
	code   int
	mode   string
}

func newEdgeRedirectCenterForTest(t *testing.T) *edgeRedirectCenterForTest {
	t.Helper()
	rc := &edgeRedirectCenterForTest{}
	answer := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/remote-ssh/signing-key" {
			_, _ = w.Write([]byte(`{"public_key":"ed25519:` + base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)) + `","algorithm":"ed25519"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"approved"}`))
	}
	rc.secure = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rc.mode == "downgrade" {
			http.Redirect(w, r, rc.other.URL+r.URL.Path, rc.code)
			return
		}
		body, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		rc.seen = append(rc.seen, edgeRedirectSeen{r.Method, r.URL.Path, len(body), r.Header.Get("X-Tukuyomi-Device-ID") != ""})
		rc.mu.Unlock()
		answer(w, r)
	}))
	rc.other = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.mu.Lock()
		rc.others++
		rc.mu.Unlock()
		answer(w, r)
	}))
	rc.plain = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := rc.secure.URL
		if rc.mode == "otherhost" {
			// Same server, another host name.
			target = strings.Replace(rc.other.URL, "127.0.0.1", "localhost", 1)
		}
		http.Redirect(w, r, target+r.URL.Path, rc.code)
	}))
	t.Cleanup(rc.secure.Close)
	t.Cleanup(rc.other.Close)
	t.Cleanup(rc.plain.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rc.secure.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	old := config.RemoteSSHGatewayCenterTLSCABundleFile
	config.RemoteSSHGatewayCenterTLSCABundleFile = caFile
	t.Cleanup(func() { config.RemoteSSHGatewayCenterTLSCABundleFile = old })
	return rc
}

func TestEdgeCenterRequestsFollowOnlyRedirectsToTheSameHost(t *testing.T) {
	rc := newEdgeRedirectCenterForTest(t)
	identity := newEdgeDeviceIdentityForTest(t)
	identity.EnrollmentStatus = edgeEnrollmentStatusApproved
	var appCfg config.AppConfigFile
	appCfg.RemoteSSH.Gateway.CenterTLSCABundleFile = config.RemoteSSHGatewayCenterTLSCABundleFile

	// send makes the three kinds of request that a Gateway sends to Center: a POST
	// with a body, a POST with a body and signed headers, and a GET.
	send := func(base, call string) error {
		identity.CenterURL = base
		switch call {
		case "status":
			_, _, err := sendEdgeDeviceStatus(context.Background(), base+"/v1/device-status", edgeDeviceStatusWireRequest{DeviceID: "d"})
			return err
		case "snapshot":
			_, _, err := sendEdgeDeviceConfigSnapshot(context.Background(), identity, base+"/v1/device-config-snapshot", edgeDeviceConfigSnapshotWireRequest{DeviceID: identity.DeviceID})
			return err
		default:
			_, err := fetchEdgeRemoteSSHCenterSigningPublicKeyForIdentity(context.Background(), identity, appCfg)
			return err
		}
	}
	reset := func(mode string, code int) {
		rc.mu.Lock()
		rc.seen, rc.others, rc.mode, rc.code = nil, 0, mode, code
		rc.mu.Unlock()
	}

	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, call := range []string{"status", "snapshot", "signing-key"} {
			name := fmt.Sprintf("%d %s", code, call)
			keepsMethod := code == http.StatusTemporaryRedirect || code == http.StatusPermanentRedirect || call == "signing-key"

			// An http Center URL whose server redirects to https on the same host.
			reset("upgrade", code)
			err := send(rc.plain.URL, call)
			rc.mu.Lock()
			seen := append([]edgeRedirectSeen(nil), rc.seen...)
			rc.mu.Unlock()
			if keepsMethod {
				if err != nil || len(seen) != 1 {
					t.Errorf("%s upgrade: err=%v seen=%+v, want the request to arrive once", name, err, seen)
				} else if call != "signing-key" && (seen[0].method != http.MethodPost || seen[0].bodyLen == 0) {
					t.Errorf("%s upgrade: the request changed on the way: %+v", name, seen[0])
				} else if call == "snapshot" && !seen[0].signed {
					t.Errorf("%s upgrade: the signed headers were dropped", name)
				}
			} else if err == nil || !strings.Contains(err.Error(), "redirected a POST request") || len(seen) != 0 {
				// A POST would arrive as a GET without its body.
				t.Errorf("%s upgrade: err=%v seen=%+v, want a refusal", name, err, seen)
			}

			// Another host name never gets the request.
			reset("otherhost", code)
			err = send(rc.plain.URL, call)
			rc.mu.Lock()
			others := rc.others
			rc.mu.Unlock()
			if err == nil || !strings.Contains(err.Error(), "another host") || others != 0 {
				t.Errorf("%s other host: err=%v requests that reached the other host=%d, want a refusal", name, err, others)
			}

			// A Center on https never sends a request on to http.
			reset("downgrade", code)
			err = send(rc.secure.URL, call)
			rc.mu.Lock()
			others = rc.others
			rc.mu.Unlock()
			if err == nil || others != 0 {
				t.Errorf("%s downgrade: err=%v requests that reached http=%d, want a refusal", name, err, others)
			}
		}
	}
}

func TestCheckEdgeCenterRedirect(t *testing.T) {
	newReq := func(method, rawURL string) *http.Request {
		req, err := http.NewRequest(method, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	for _, tc := range []struct {
		name string
		from string
		to   string
		ok   bool
	}{
		{"same origin", "https://center.example/a", "https://center.example/b", true},
		{"same origin, default port written", "https://center.example/a", "https://center.example:443/b", true},
		{"http to https, same host", "http://center.example/a", "https://center.example/a", true},
		{"http to https, same host, other port", "http://center.example:8080/a", "https://center.example:8443/a", true},
		{"host name case", "http://Center.Example/a", "https://center.example/a", true},
		{"http to https, other host", "http://center.example/a", "https://other.example/a", false},
		{"http to https, subdomain", "http://center.example/a", "https://www.center.example/a", false},
		{"https to http", "https://center.example/a", "http://center.example/a", false},
		{"http to http, other port", "http://center.example/a", "http://center.example:81/a", false},
		{"https, other port", "https://center.example/a", "https://center.example:8443/a", false},
	} {
		err := checkEdgeCenterRedirect(newReq(http.MethodPost, tc.to), []*http.Request{newReq(http.MethodPost, tc.from)})
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	if err := checkEdgeCenterRedirect(newReq(http.MethodGet, "https://center.example/b"), []*http.Request{newReq(http.MethodPost, "https://center.example/a")}); err == nil {
		t.Error("a POST that turns into a GET must be refused")
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = newReq(http.MethodGet, "https://center.example/a")
	}
	if err := checkEdgeCenterRedirect(newReq(http.MethodGet, "https://center.example/b"), via); !errors.Is(err, errTooManyRedirects) {
		t.Errorf("err=%v, want errTooManyRedirects", err)
	}
}

// The deadline can pass while the output of a script that has ended is read,
// because a child keeps it open. The result of the script decides.
func TestRunEdgeAppDeployScriptDeadlineDuringOutputWait(t *testing.T) {
	oldDelay := edgeAppDeployScriptWaitDelay
	edgeAppDeployScriptWaitDelay = 2500 * time.Millisecond
	defer func() { edgeAppDeployScriptWaitDelay = oldDelay }()

	for _, tc := range []struct {
		name    string
		script  string
		wantErr string
	}{
		{"succeeded", "sleep 8 & echo done", ""},
		{"failed", "sleep 8 & echo before; exit 3", "failed: exit status 3"},
	} {
		start := time.Now()
		output, err := runEdgeAppDeployScript(context.Background(), tc.script, t.TempDir(), 1, edgeAppDeployBinding{}, "rev", appdeploybundle.Parsed{})
		if elapsed := time.Since(start); elapsed < 2*time.Second || elapsed > 6*time.Second {
			t.Errorf("%s: returned after %s, want the output wait of 2.5s to run past the 1s deadline", tc.name, elapsed)
		}
		if tc.wantErr == "" && (err != nil || !strings.Contains(output, "done")) {
			t.Errorf("%s: output=%q err=%v, want success", tc.name, output, err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err=%v, want %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestInstallEdgeAppDeployReleasePermissions(t *testing.T) {
	root := t.TempDir()
	binding := edgeAppDeployBinding{RuntimeFamily: "daemon", Command: "run", ManagedRoot: root, Roots: []edgeAppDeployBoundRoot{{Root: edgeAppDeployRoot{RuntimeField: "app_root", TargetSubpath: "app"}}}}
	downloaded := edgeDownloadedAppDeployPackage{PackageRevision: strings.Repeat("a", 64), Parsed: appdeploybundle.Parsed{Files: []appdeploybundle.File{{Path: "run", Body: []byte("#!/bin/sh\nexit 0\n"), Mode: 0o755}}}}
	release, _, err := installEdgeAppDeployPackage(t.Context(), binding, edgeAppDeployDeviceAssignment{}, downloaded)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(release)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("release=%v err=%v", info, err)
	}
	// A release of an earlier version is closed to the runtime user.
	if err := os.Chmod(release, 0o700); err != nil {
		t.Fatal(err)
	}
	again, _, err := installEdgeAppDeployPackage(t.Context(), binding, edgeAppDeployDeviceAssignment{}, downloaded)
	if err != nil || again != release {
		t.Fatalf("release=%q err=%v", again, err)
	}
	if info, err := os.Stat(release); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("reused release=%v err=%v", info, err)
	}
	downloaded.PackageRevision = strings.Repeat("b", 64)
	downloaded.Parsed.Files = nil
	if _, _, err := installEdgeAppDeployPackage(t.Context(), binding, edgeAppDeployDeviceAssignment{}, downloaded); err == nil {
		t.Fatal("accepted empty package")
	}
	entries, err := os.ReadDir(filepath.Join(root, "releases"))
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(release) {
		t.Fatalf("releases=%v err=%v", entries, err)
	}
}

func TestInstallEdgeRuntimeArtifactPermissions(t *testing.T) {
	defer resetPHPFoundationRuntimesForTest(t)()
	t.Chdir(t.TempDir())
	for _, artifact := range []runtimeartifactbundle.Build{buildGatewayRuntimeArtifactForTest(t, "php83"), buildGatewayPSGIRuntimeArtifactForTest(t, "perl538")} {
		parsed, err := runtimeartifactbundle.Parse(artifact.Compressed)
		if err != nil {
			t.Fatal(err)
		}
		assignment := assignmentForRuntimeArtifactForTest(artifact)
		install := installEdgePHPRuntimeArtifact
		if assignment.RuntimeFamily == "psgi" {
			install = installEdgePSGIRuntimeArtifact
		}
		for range 2 {
			if err := install(artifact.Compressed, parsed, assignment); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join("data", assignment.RuntimeFamily, "binaries", assignment.RuntimeID)
			if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o755 {
				t.Errorf("%s=%v err=%v", dir, info, err)
			}
		}
	}
}

func TestBootstrapCenterProtectedGatewayPreservesEmptyExternalMode(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "gateway.db")
	configPath := filepath.Join(tmp, "config.json")
	raw := `{"admin":{"external_mode":""},"storage":{"db_driver":"sqlite","db_path":"db/tukuyomi.db","db_dsn":""}}`
	if err := os.WriteFile(configPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := saveConfigFilePathForTest(t, configPath)
	defer restore()
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatal(err)
	}
	defer InitLogsStatsStore(false, "", 0)

	if _, err := bootstrapCenterProtectedGatewayAppConfig(0, "", "", ""); err != nil {
		t.Fatal(err)
	}
	_, _, after, err := loadAppConfigStorage(true)
	if err != nil {
		t.Fatal(err)
	}
	if after.Admin.ExternalMode != "" {
		t.Fatalf("external_mode=%q, want empty", after.Admin.ExternalMode)
	}
}

func TestEdgeProxyGateCachesOnlyIdentityStatus(t *testing.T) {
	restore := setEdgeRuntimeForTest(true, true)
	defer restore()
	store := initConfigDBStoreForTest(t)
	identity := newEdgeDeviceIdentityForTest(t)
	if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonIdentityMissing {
		t.Fatalf("missing: %+v", gate)
	}
	identity.EnrollmentStatus = edgeEnrollmentStatusApproved
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		t.Fatal(err)
	}
	if gate := currentEdgeProxyGateState(); gate.Locked {
		t.Fatalf("approved: %+v", gate)
	}
	config.EdgeDeviceAuthEnabled = false
	if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonAuthDisabled {
		t.Fatalf("disabled: %+v", gate)
	}
	config.EdgeDeviceAuthEnabled = true
	cached := store.edgeProxyIdentity.Load()
	if cached == nil || cached.expiresAt.After(time.Now().Add(time.Second)) {
		t.Fatalf("invalid identity cache: %+v", cached)
	}
	fresh := *cached
	fresh.expiresAt = time.Now().Add(time.Hour)
	store.edgeProxyIdentity.Store(&fresh)
	if _, err := store.exec("UPDATE edge_device_identities SET enrollment_status = ?", edgeEnrollmentStatusRevoked); err != nil {
		t.Fatal(err)
	}
	if gate := currentEdgeProxyGateState(); gate.Locked {
		t.Fatalf("cache miss after external change: %+v", gate)
	}
	expired := *store.edgeProxyIdentity.Load()
	expired.expiresAt = time.Now()
	store.edgeProxyIdentity.Store(&expired)
	if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonNotApproved {
		t.Fatalf("expired: %+v", gate)
	}
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		t.Fatal(err)
	}
	if gate := currentEdgeProxyGateState(); gate.Locked {
		t.Fatalf("re-approved: %+v", gate)
	}
	identity.EnrollmentStatus = edgeEnrollmentStatusPending
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		t.Fatal(err)
	}
	if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonNotApproved {
		t.Fatalf("pending: %+v", gate)
	}
}

func TestEdgeProxyGateCacheConcurrentRefresh(t *testing.T) {
	restore := setEdgeRuntimeForTest(true, true)
	defer restore()
	store := initConfigDBStoreForTest(t)
	identity := newEdgeDeviceIdentityForTest(t)
	for range 10 {
		identity.EnrollmentStatus = edgeEnrollmentStatusApproved
		if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		done := make(chan struct{})
		go func() {
			<-start
			currentEdgeProxyGateState()
			close(done)
		}()
		identity.EnrollmentStatus = edgeEnrollmentStatusRevoked
		close(start)
		err := upsertEdgeDeviceIdentity(store, identity)
		<-done
		if err != nil {
			t.Fatal(err)
		}
		if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonNotApproved {
			t.Fatalf("revoked: %+v", gate)
		}
	}
}

func TestEdgeProxyGateCacheIsLocalToStore(t *testing.T) {
	restore := setEdgeRuntimeForTest(true, true)
	defer restore()
	store := initConfigDBStoreForTest(t)
	identity := newEdgeDeviceIdentityForTest(t)
	identity.EnrollmentStatus = edgeEnrollmentStatusApproved
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		t.Fatal(err)
	}
	if gate := currentEdgeProxyGateState(); gate.Locked {
		t.Fatal(gate)
	}
	next := initConfigDBStoreForTest(t)
	if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonIdentityMissing {
		t.Fatal(gate)
	}
	if err := next.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := upsertEdgeDeviceIdentity(next, identity); err == nil {
		t.Fatal("write to closed store succeeded")
	}
	for range 2 {
		if gate := currentEdgeProxyGateState(); !gate.Locked || gate.Reason != edgeProxyLockReasonStoreError {
			t.Fatal(gate)
		}
	}
}

func TestReplaceEdgeManagedRuntimeDirRefusesLinkedStage(t *testing.T) {
	base, target := t.TempDir(), t.TempDir()
	if err := os.Chmod(target, 0o700); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(base, "stage")
	if err := os.Symlink(target, stage); err != nil {
		t.Fatal(err)
	}
	if err := replaceEdgeManagedRuntimeDir(base, "php-fpm", "php83", stage); err == nil {
		t.Error("accepted linked stage")
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("target=%v err=%v", info, err)
	}
}

func TestPrepareEdgeAppDeployDaemonCommandRejectsEscapingLink(t *testing.T) {
	root := t.TempDir()
	victimDir := t.TempDir()
	victim := filepath.Join(victimDir, "victim.sh")
	if err := os.WriteFile(victim, []byte("#!/bin/sh\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o660); err != nil {
		t.Fatal(err)
	}
	persistent := filepath.Join(root, "persistent", "bin")
	if err := os.MkdirAll(persistent, 0o755); err != nil {
		t.Fatal(err)
	}
	// What a process that can write to persistent storage can leave there.
	if err := os.Symlink(victim, filepath.Join(persistent, "run.sh")); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(root, "releases", ".stage")
	if err := os.MkdirAll(filepath.Join(stage, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	binding := edgeAppDeployBinding{
		RuntimeFamily:   "daemon",
		ManagedRoot:     root,
		Command:         "bin/run.sh",
		PersistentPaths: []string{"bin"},
		Roots:           []edgeAppDeployBoundRoot{{}},
	}
	binding.Roots[0].Root.RuntimeField = "app_root"
	binding.Roots[0].Root.TargetSubpath = "app"
	if err := linkEdgeAppDeployPersistentPaths(stage, root, binding); err != nil {
		t.Fatal(err)
	}
	err := prepareEdgeAppDeployPackageBeforeSwitch(stage, binding)
	info, statErr := os.Stat(victim)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if err == nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("outside command: mode=%o err=%v", info.Mode().Perm(), err)
	}
}

func TestPrepareEdgeAppDeployDaemonCommandRequiresRegularFile(t *testing.T) {
	stage := t.TempDir()
	app := filepath.Join(stage, "app")
	if err := os.Mkdir(app, 0o755); err != nil {
		t.Fatal(err)
	}
	binding := edgeAppDeployBinding{RuntimeFamily: "daemon", Command: "run", Roots: []edgeAppDeployBoundRoot{{Root: edgeAppDeployRoot{RuntimeField: "app_root", TargetSubpath: "app"}}}}
	command := filepath.Join(app, "run")
	if err := syscall.Mkfifo(command, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := prepareEdgeAppDeployDaemonCommand(stage, binding); err == nil {
		t.Error("accepted a pipe")
	}
	if err := os.Remove(command); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "script"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("script", command); err != nil {
		t.Fatal(err)
	}
	if err := prepareEdgeAppDeployDaemonCommand(stage, binding); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(command); err != nil || info.Mode()&0o111 == 0 {
		t.Fatalf("local command: %+v, %v", info, err)
	}
}
