package center

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/config"
	"tukuyomi/internal/edgeartifactbundle"
	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/handler"
	"tukuyomi/internal/pgtest"
	"tukuyomi/internal/runtimeartifactbundle"
)

func TestRuntimeConfigFromEnvDefaults(t *testing.T) {
	t.Setenv(ListenAddrEnv, "")
	t.Setenv(APIBasePathEnv, "")
	t.Setenv(GatewayAPIBasePathEnv, "")
	t.Setenv(UIBasePathEnv, "")
	t.Setenv(TLSEnabledEnv, "")
	t.Setenv(ClientAllowCIDRsEnv, "")
	t.Setenv(ManageAPIAllowCIDRsEnv, "")
	t.Setenv(CenterAPIAllowCIDRsEnv, "")

	cfg, err := RuntimeConfigFromEnv()
	if err != nil {
		t.Fatalf("RuntimeConfigFromEnv: %v", err)
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Fatalf("listen=%q want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if cfg.APIBasePath != DefaultAPIBasePath {
		t.Fatalf("api=%q want %q", cfg.APIBasePath, DefaultAPIBasePath)
	}
	if cfg.GatewayAPIBasePath != DefaultGatewayAPIBasePath {
		t.Fatalf("gateway api=%q want %q", cfg.GatewayAPIBasePath, DefaultGatewayAPIBasePath)
	}
	if cfg.UIBasePath != DefaultUIBasePath {
		t.Fatalf("ui=%q want %q", cfg.UIBasePath, DefaultUIBasePath)
	}
	if len(cfg.ClientAllowCIDRs) != 0 || len(cfg.CenterAPIAllowCIDRs) != 0 {
		t.Fatalf("client/api allow CIDRs should default any: %+v", cfg)
	}
	if strings.Join(cfg.ManageAPIAllowCIDRs, ",") != strings.Join(defaultCenterManageAPIAllowCIDRs, ",") {
		t.Fatalf("manage allow CIDRs=%v want %v", cfg.ManageAPIAllowCIDRs, defaultCenterManageAPIAllowCIDRs)
	}
	if cfg.TLSEnabled {
		t.Fatal("tls should default off")
	}
}

func TestRuntimeConfigFromEnvAcceptsManualTLS(t *testing.T) {
	certFile, keyFile := writeCenterTLSFilesForTest(t)
	t.Setenv(TLSEnabledEnv, "true")
	t.Setenv(TLSCertFileEnv, certFile)
	t.Setenv(TLSKeyFileEnv, keyFile)
	t.Setenv(TLSMinVersionEnv, "tls1.3")

	cfg, err := RuntimeConfigFromEnv()
	if err != nil {
		t.Fatalf("RuntimeConfigFromEnv: %v", err)
	}
	if !cfg.TLSEnabled || cfg.TLSCertFile != certFile || cfg.TLSKeyFile != keyFile || cfg.TLSMinVersion != "tls1.3" {
		t.Fatalf("unexpected TLS config: %+v", cfg)
	}
}

func TestRuntimeConfigFromEnvRejectsTLSWithoutPair(t *testing.T) {
	t.Setenv(TLSEnabledEnv, "true")
	t.Setenv(TLSCertFileEnv, "")
	t.Setenv(TLSKeyFileEnv, "")

	if _, err := RuntimeConfigFromEnv(); err == nil {
		t.Fatal("expected missing TLS pair to be rejected")
	}
}

func TestRuntimeConfigFromEnvRejectsInvalidTLSMinVersion(t *testing.T) {
	t.Setenv(TLSEnabledEnv, "false")
	t.Setenv(TLSMinVersionEnv, "ssl3")

	if _, err := RuntimeConfigFromEnv(); err == nil {
		t.Fatal("expected invalid TLS minimum version to be rejected")
	}
}

func TestRuntimeConfigFromEnvRejectsUnsafeBasePath(t *testing.T) {
	t.Setenv(ListenAddrEnv, "")
	t.Setenv(APIBasePathEnv, "/center-api/../bad")
	t.Setenv(GatewayAPIBasePathEnv, "")
	t.Setenv(UIBasePathEnv, "")

	if _, err := RuntimeConfigFromEnv(); err == nil {
		t.Fatal("expected unsafe api base path to be rejected")
	}
}

func TestRuntimeConfigFromEnvRejectsInvalidSourceCIDR(t *testing.T) {
	t.Setenv(ClientAllowCIDRsEnv, "not-a-cidr")

	if _, err := RuntimeConfigFromEnv(); err == nil {
		t.Fatal("expected invalid source CIDR to be rejected")
	}
}

func TestRuntimeConfigFromEnvAcceptsSplitGatewayAPIBasePath(t *testing.T) {
	t.Setenv(APIBasePathEnv, "/center-manage-api")
	t.Setenv(GatewayAPIBasePathEnv, "/center-api")
	t.Setenv(UIBasePathEnv, "/center-ui")
	t.Setenv(ClientAllowCIDRsEnv, "198.51.100.10, 2001:db8::/32")
	t.Setenv(ManageAPIAllowCIDRsEnv, "127.0.0.1")
	t.Setenv(CenterAPIAllowCIDRsEnv, "203.0.113.0/24")

	cfg, err := RuntimeConfigFromEnv()
	if err != nil {
		t.Fatalf("RuntimeConfigFromEnv: %v", err)
	}
	if cfg.APIBasePath != "/center-manage-api" || cfg.GatewayAPIBasePath != "/center-api" || cfg.UIBasePath != "/center-ui" {
		t.Fatalf("unexpected split API paths: %+v", cfg)
	}
	if strings.Join(cfg.ClientAllowCIDRs, ",") != "198.51.100.10/32,2001:db8::/32" ||
		strings.Join(cfg.ManageAPIAllowCIDRs, ",") != "127.0.0.1/32" ||
		strings.Join(cfg.CenterAPIAllowCIDRs, ",") != "203.0.113.0/24" {
		t.Fatalf("unexpected allow CIDRs: %+v", cfg)
	}
}

func TestCenterSourceIPAllowlists(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine, err := NewEngine(RuntimeConfig{
		APIBasePath:         "/center-manage-api",
		GatewayAPIBasePath:  "/center-api",
		UIBasePath:          "/center-ui",
		ClientAllowCIDRs:    []string{"198.51.100.0/24"},
		ManageAPIAllowCIDRs: []string{"127.0.0.1/32"},
		CenterAPIAllowCIDRs: []string{"203.0.113.0/24"},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	uiAllowed := performRequestFrom(engine, http.MethodGet, "/center-ui", "", nil, "198.51.100.10:12345")
	if uiAllowed.Code == http.StatusForbidden {
		t.Fatalf("ui allowed source was forbidden: %s", uiAllowed.Body.String())
	}
	uiDenied := performRequestFrom(engine, http.MethodGet, "/center-ui", "", nil, "203.0.113.10:12345")
	if uiDenied.Code != http.StatusForbidden {
		t.Fatalf("ui denied code=%d body=%s", uiDenied.Code, uiDenied.Body.String())
	}

	manageAllowed := performRequestFrom(engine, http.MethodGet, "/center-manage-api/auth/session", "", nil, "127.0.0.1:12345")
	if manageAllowed.Code == http.StatusForbidden {
		t.Fatalf("manage api local source was forbidden: %s", manageAllowed.Body.String())
	}
	manageDenied := performRequestFrom(engine, http.MethodGet, "/center-manage-api/auth/session", "", nil, "198.51.100.10:12345")
	if manageDenied.Code != http.StatusForbidden {
		t.Fatalf("manage api denied code=%d body=%s", manageDenied.Code, manageDenied.Body.String())
	}

	centerAPIAllowed := performRequestFrom(engine, http.MethodPost, "/v1/enroll", "{}", map[string]string{"Content-Type": "application/json"}, "203.0.113.10:12345")
	if centerAPIAllowed.Code == http.StatusForbidden {
		t.Fatalf("center api allowed source was forbidden: %s", centerAPIAllowed.Body.String())
	}
	centerAPIDenied := performRequestFrom(engine, http.MethodPost, "/v1/enroll", "{}", map[string]string{"Content-Type": "application/json"}, "198.51.100.10:12345")
	if centerAPIDenied.Code != http.StatusForbidden {
		t.Fatalf("center api denied code=%d body=%s", centerAPIDenied.Code, centerAPIDenied.Body.String())
	}
}

func TestCenterUIUsesManageAPIBaseWhenServedThroughGateway(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine, err := NewEngine(RuntimeConfig{
		APIBasePath:        "/center-manage-api",
		GatewayAPIBasePath: "/center-api",
		UIBasePath:         "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	rec := performRequest(engine, http.MethodGet, "/center-ui", "", map[string]string{
		"X-Forwarded-Host": "tukuyomi.example.com",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("center ui code=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"apiBasePath":"/center-manage-api"`) {
		t.Fatalf("center ui did not inject management api base: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"apiBasePath":"/center-api"`) {
		t.Fatalf("center ui incorrectly injected gateway api base: %s", rec.Body.String())
	}
}

func TestCenterManageAPIDefaultsToLocalSources(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine, err := NewEngine(RuntimeConfig{
		APIBasePath:        "/center-api",
		GatewayAPIBasePath: "/center-api",
		UIBasePath:         "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	local := performRequestFrom(engine, http.MethodGet, "/center-api/auth/session", "", nil, "127.0.0.1:12345")
	if local.Code == http.StatusForbidden {
		t.Fatalf("local manage api source was forbidden: %s", local.Body.String())
	}
	external := performRequestFrom(engine, http.MethodGet, "/center-api/auth/session", "", nil, "203.0.113.10:12345")
	if external.Code != http.StatusForbidden {
		t.Fatalf("external manage api code=%d body=%s", external.Code, external.Body.String())
	}
}

func TestCenterLoginFlowUsesIsolatedAdminCookies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	created, err := handler.EnsureAdminBootstrapOwnerFromEnv()
	if err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	}
	if !created {
		t.Fatal("bootstrap admin was not created")
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}

	engine, err := NewEngine(RuntimeConfig{
		APIBasePath: "/center-api",
		UIBasePath:  "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	sessionBefore := performRequest(engine, http.MethodGet, "/center-api/auth/session", "", nil)
	if sessionBefore.Code != http.StatusOK {
		t.Fatalf("session before code=%d body=%s", sessionBefore.Code, sessionBefore.Body.String())
	}
	if authenticatedBool(t, sessionBefore.Body.Bytes()) {
		t.Fatal("session before login is authenticated")
	}

	loginBody := `{"identifier":"center-admin","password":"center-admin-password"}`
	login := performRequest(engine, http.MethodPost, "/center-api/auth/login", loginBody, map[string]string{
		"Content-Type": "application/json",
	})
	if login.Code != http.StatusOK {
		t.Fatalf("login code=%d body=%s", login.Code, login.Body.String())
	}
	cookies := login.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login did not issue cookies")
	}
	cookieNames := adminauth.CenterCookieNames()
	centerSessionCookie := cookieByNameForTest(cookies, cookieNames.Session)
	centerCSRFCookie := cookieByNameForTest(cookies, cookieNames.CSRF)
	if centerSessionCookie == nil || centerCSRFCookie == nil {
		t.Fatalf("login did not issue center cookies %q/%q: %v", cookieNames.Session, cookieNames.CSRF, cookies)
	}
	if cookieByNameForTest(cookies, adminauth.SessionCookieName) != nil || cookieByNameForTest(cookies, adminauth.CSRFCookieName) != nil {
		t.Fatalf("center login must not issue gateway admin cookies: %v", cookies)
	}
	if !strings.Contains(login.Body.String(), `"session_cookie":"`+cookieNames.Session+`"`) || !strings.Contains(login.Body.String(), `"csrf_cookie_name":"`+cookieNames.CSRF+`"`) {
		t.Fatalf("login response does not report center cookie names: %s", login.Body.String())
	}

	wrongCookieReq := httptest.NewRequest(http.MethodGet, "/center-api/auth/session", nil)
	wrongCookieReq.RemoteAddr = "127.0.0.1:12345"
	wrongCookieReq.AddCookie(&http.Cookie{Name: adminauth.SessionCookieName, Value: centerSessionCookie.Value})
	wrongCookieSession := httptest.NewRecorder()
	engine.ServeHTTP(wrongCookieSession, wrongCookieReq)
	if wrongCookieSession.Code != http.StatusOK {
		t.Fatalf("wrong-cookie session code=%d body=%s", wrongCookieSession.Code, wrongCookieSession.Body.String())
	}
	if authenticatedBool(t, wrongCookieSession.Body.Bytes()) {
		t.Fatal("center accepted gateway admin cookie name")
	}

	req := httptest.NewRequest(http.MethodGet, "/center-api/auth/session", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	sessionAfter := httptest.NewRecorder()
	engine.ServeHTTP(sessionAfter, req)
	if sessionAfter.Code != http.StatusOK {
		t.Fatalf("session after code=%d body=%s", sessionAfter.Code, sessionAfter.Body.String())
	}
	if !authenticatedBool(t, sessionAfter.Body.Bytes()) {
		t.Fatal("session after login is not authenticated")
	}

	ui := performRequest(engine, http.MethodGet, "/center-ui", "", nil)
	if ui.Code != http.StatusOK {
		t.Fatalf("ui code=%d body=%s", ui.Code, ui.Body.String())
	}
	if !strings.Contains(ui.Body.String(), "Tukuyomi Center") {
		t.Fatal("center ui response does not contain product title")
	}
}

func TestCenterRequiresInitialPasswordChange(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	created, err := handler.EnsureAdminBootstrapOwnerFromEnv()
	if err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	}
	if !created {
		t.Fatal("bootstrap admin was not created")
	}
	// As for an administrator from a seed file.
	if err := handler.WithConfigDBStore(func(db *sql.DB, _ string) error {
		_, err := db.Exec("UPDATE admin_users SET must_change_password = TRUE")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}

	engine, err := NewEngine(RuntimeConfig{
		APIBasePath: "/center-api",
		UIBasePath:  "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cookies, csrf := loginCenterForTest(t, engine)
	status := performRequestWithCookies(engine, http.MethodGet, "/center-api/status", "", nil, cookies)
	if status.Code != http.StatusForbidden || !strings.Contains(status.Body.String(), "password change required") {
		t.Fatalf("initial status code=%d body=%s", status.Code, status.Body.String())
	}
	password := performRequestWithCookies(engine, http.MethodPut, "/center-api/auth/password",
		`{"current_password":"center-admin-password","new_password":"updated center password"}`, map[string]string{
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrf.Value,
		}, cookies)
	if password.Code != http.StatusOK {
		t.Fatalf("initial password change code=%d body=%s", password.Code, password.Body.String())
	}
	cookies, _ = loginCenterWithCredentialsForTest(t, engine, "center-admin", "updated center password")
	status = performRequestWithCookies(engine, http.MethodGet, "/center-api/status", "", nil, cookies)
	if status.Code != http.StatusOK {
		t.Fatalf("status after password change code=%d body=%s", status.Code, status.Body.String())
	}
}

func TestCenterAuthIgnoresGlobalAuthDisable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if created, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	} else if !created {
		t.Fatal("bootstrap admin was not created")
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}
	config.APIAuthDisable = true

	engine, err := NewEngine(RuntimeConfig{
		APIBasePath: "/center-api",
		UIBasePath:  "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	session := performRequest(engine, http.MethodGet, "/center-api/auth/session", "", nil)
	if session.Code != http.StatusOK {
		t.Fatalf("session code=%d body=%s", session.Code, session.Body.String())
	}
	if authenticatedBool(t, session.Body.Bytes()) || strings.Contains(session.Body.String(), `"mode":"disabled"`) {
		t.Fatalf("center auth should remain required when global auth disable is true: %s", session.Body.String())
	}

	protected := performRequest(engine, http.MethodGet, "/center-api/settings", "", nil)
	if protected.Code != http.StatusUnauthorized {
		t.Fatalf("protected code=%d body=%s", protected.Code, protected.Body.String())
	}

	login := performRequest(engine, http.MethodPost, "/center-api/auth/login", `{"identifier":"center-admin","password":"center-admin-password"}`, map[string]string{
		"Content-Type": "application/json",
	})
	if login.Code != http.StatusOK || !strings.Contains(login.Body.String(), `"mode":"session"`) {
		t.Fatalf("login code=%d body=%s", login.Code, login.Body.String())
	}
}

func TestCenterMFAUsesManagementAPIAndCenterCookies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if created, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	} else if !created {
		t.Fatal("bootstrap admin was not created")
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}

	engine, err := NewEngine(RuntimeConfig{
		APIBasePath:        "/center-manage-api",
		GatewayAPIBasePath: "/center-api",
		UIBasePath:         "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cookies, csrfCookie := loginCenterAtForTest(t, engine, "/center-manage-api")
	cookieNames := adminauth.CenterCookieNames()

	status := performRequestWithCookies(engine, http.MethodGet, "/center-manage-api/auth/mfa", "", nil, cookies)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"enabled":false`) {
		t.Fatalf("mfa status code=%d body=%s", status.Code, status.Body.String())
	}
	deviceAPIStatus := performRequestWithCookies(engine, http.MethodGet, "/center-api/auth/mfa", "", nil, cookies)
	if deviceAPIStatus.Code == http.StatusOK {
		t.Fatalf("gateway/device api unexpectedly exposes management MFA endpoint: %s", deviceAPIStatus.Body.String())
	}

	setup := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-manage-api/auth/mfa/setup",
		`{"current_password":"center-admin-password"}`,
		map[string]string{
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if setup.Code != http.StatusCreated {
		t.Fatalf("mfa setup code=%d body=%s", setup.Code, setup.Body.String())
	}
	var setupResp struct {
		SetupID    string `json:"setup_id"`
		Secret     string `json:"secret"`
		OtpauthURI string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(setup.Body.Bytes(), &setupResp); err != nil {
		t.Fatalf("decode mfa setup: %v", err)
	}
	if setupResp.SetupID == "" || setupResp.Secret == "" || !strings.HasPrefix(setupResp.OtpauthURI, "otpauth://totp/") {
		t.Fatalf("invalid mfa setup response: %+v", setupResp)
	}
	code, _, err := adminauth.TOTPCode(setupResp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	enableBody, _ := json.Marshal(map[string]string{
		"setup_id": setupResp.SetupID,
		"code":     code,
	})
	enable := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-manage-api/auth/mfa/enable",
		string(enableBody),
		map[string]string{
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if enable.Code != http.StatusOK {
		t.Fatalf("mfa enable code=%d body=%s", enable.Code, enable.Body.String())
	}
	var enableResp struct {
		Enabled       bool     `json:"enabled"`
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(enable.Body.Bytes(), &enableResp); err != nil {
		t.Fatalf("decode mfa enable: %v", err)
	}
	if !enableResp.Enabled || len(enableResp.RecoveryCodes) == 0 {
		t.Fatalf("mfa enable response=%+v", enableResp)
	}

	loginBody := `{"identifier":"center-admin","password":"center-admin-password"}`
	login := performRequest(engine, http.MethodPost, "/center-manage-api/auth/login", loginBody, map[string]string{
		"Content-Type": "application/json",
	})
	if login.Code != http.StatusOK {
		t.Fatalf("mfa login code=%d body=%s", login.Code, login.Body.String())
	}
	var challenge struct {
		Authenticated  bool   `json:"authenticated"`
		MFARequired    bool   `json:"mfa_required"`
		ChallengeToken string `json:"challenge_token"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode mfa challenge: %v", err)
	}
	if challenge.Authenticated || !challenge.MFARequired || challenge.ChallengeToken == "" {
		t.Fatalf("unexpected mfa challenge response=%+v body=%s", challenge, login.Body.String())
	}
	if cookie := cookieByNameForTest(login.Result().Cookies(), cookieNames.Session); cookie != nil && cookie.Value != "" {
		t.Fatalf("mfa challenge issued a non-empty center session cookie: %+v", cookie)
	}

	verifyCode, _, err := adminauth.TOTPCode(setupResp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("TOTPCode verify: %v", err)
	}
	verifyBody, _ := json.Marshal(map[string]string{
		"challenge_token": challenge.ChallengeToken,
		"code":            verifyCode,
	})
	verify := performRequest(engine, http.MethodPost, "/center-manage-api/auth/mfa/verify", string(verifyBody), map[string]string{
		"Content-Type": "application/json",
	})
	if verify.Code != http.StatusOK {
		t.Fatalf("mfa verify code=%d body=%s", verify.Code, verify.Body.String())
	}
	verifyCookies := verify.Result().Cookies()
	if cookieByNameForTest(verifyCookies, cookieNames.Session) == nil || cookieByNameForTest(verifyCookies, cookieNames.CSRF) == nil {
		t.Fatalf("mfa verify did not issue center cookies %q/%q: %v", cookieNames.Session, cookieNames.CSRF, verifyCookies)
	}
	if cookieByNameForTest(verifyCookies, adminauth.SessionCookieName) != nil || cookieByNameForTest(verifyCookies, adminauth.CSRFCookieName) != nil {
		t.Fatalf("mfa verify must not issue gateway admin cookies: %v", verifyCookies)
	}

	login = performRequest(engine, http.MethodPost, "/center-manage-api/auth/login", loginBody, map[string]string{
		"Content-Type": "application/json",
	})
	if login.Code != http.StatusOK {
		t.Fatalf("recovery login code=%d body=%s", login.Code, login.Body.String())
	}
	if err := json.Unmarshal(login.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode recovery challenge: %v", err)
	}
	recoveryBody, _ := json.Marshal(map[string]string{
		"challenge_token": challenge.ChallengeToken,
		"code":            enableResp.RecoveryCodes[0],
	})
	recovery := performRequest(engine, http.MethodPost, "/center-manage-api/auth/mfa/verify", string(recoveryBody), map[string]string{
		"Content-Type": "application/json",
	})
	if recovery.Code != http.StatusOK {
		t.Fatalf("recovery verify code=%d body=%s", recovery.Code, recovery.Body.String())
	}

	login = performRequest(engine, http.MethodPost, "/center-manage-api/auth/login", loginBody, map[string]string{
		"Content-Type": "application/json",
	})
	if login.Code != http.StatusOK {
		t.Fatalf("reused recovery login code=%d body=%s", login.Code, login.Body.String())
	}
	if err := json.Unmarshal(login.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode reused recovery challenge: %v", err)
	}
	reusedBody, _ := json.Marshal(map[string]string{
		"challenge_token": challenge.ChallengeToken,
		"code":            enableResp.RecoveryCodes[0],
	})
	reused := performRequest(engine, http.MethodPost, "/center-manage-api/auth/mfa/verify", string(reusedBody), map[string]string{
		"Content-Type": "application/json",
	})
	if reused.Code != http.StatusUnauthorized {
		t.Fatalf("reused recovery code=%d want=%d body=%s", reused.Code, http.StatusUnauthorized, reused.Body.String())
	}
}

func TestBootstrapApprovedDeviceCreatesApprovedDeviceAndRejectsTrustChange(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()
	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "gateway-a", "default", "nonce-bootstrap-a", time.Now().UTC())
	publicPEMBytes, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	rec, err := BootstrapApprovedDevice(context.Background(), BootstrapApprovedDeviceInput{
		DeviceID:                   fixture.Request.DeviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyPEM:               string(publicPEMBytes),
		PublicKeyFingerprintSHA256: fixture.Request.PublicKeyFingerprintSHA256,
	})
	if err != nil {
		t.Fatalf("BootstrapApprovedDevice: %v", err)
	}
	if rec.DeviceID != "gateway-a" || rec.Status != DeviceStatusApproved || rec.PublicKeyFingerprintSHA256 != fixture.Request.PublicKeyFingerprintSHA256 {
		t.Fatalf("unexpected device record: %+v", rec)
	}
	enrollments, err := ListEnrollments(context.Background(), EnrollmentStatusApproved, 10)
	if err != nil {
		t.Fatalf("ListEnrollments: %v", err)
	}
	if len(enrollments) != 1 || enrollments[0].DeviceID != "gateway-a" || enrollments[0].Status != EnrollmentStatusApproved {
		t.Fatalf("unexpected approved enrollments: %+v", enrollments)
	}

	again, err := BootstrapApprovedDevice(context.Background(), BootstrapApprovedDeviceInput{
		DeviceID:                   fixture.Request.DeviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyPEM:               string(publicPEMBytes),
		PublicKeyFingerprintSHA256: fixture.Request.PublicKeyFingerprintSHA256,
	})
	if err != nil {
		t.Fatalf("BootstrapApprovedDevice idempotent: %v", err)
	}
	if again.ApprovedEnrollmentID != rec.ApprovedEnrollmentID {
		t.Fatalf("approved enrollment changed: %d != %d", again.ApprovedEnrollmentID, rec.ApprovedEnrollmentID)
	}

	other := signedEnrollmentFixtureForTest(t, "gateway-a", "default", "nonce-bootstrap-b", time.Now().UTC())
	otherPEM, err := base64.StdEncoding.DecodeString(other.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode other public key: %v", err)
	}
	_, err = BootstrapApprovedDevice(context.Background(), BootstrapApprovedDeviceInput{
		DeviceID:                   other.Request.DeviceID,
		KeyID:                      other.Request.KeyID,
		PublicKeyPEM:               string(otherPEM),
		PublicKeyFingerprintSHA256: other.Request.PublicKeyFingerprintSHA256,
	})
	if err == nil || !strings.Contains(err.Error(), "different trust material") {
		t.Fatalf("expected trust conflict, got %v", err)
	}
}

func TestCenterSettingsEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()
	old := struct {
		dbDriver                      string
		hotLogRetentionDays           int
		fileRetention                 time.Duration
		adminReadOnly                 bool
		remoteSSHCenterEnabled        bool
		remoteSSHMaxTTL               time.Duration
		remoteSSHIdleTimeout          time.Duration
		remoteSSHMaxSessionsTotal     int
		remoteSSHMaxSessionsPerDevice int
	}{
		dbDriver:                      config.DBDriver,
		hotLogRetentionDays:           config.HotLogRetentionDays,
		fileRetention:                 config.FileRetention,
		adminReadOnly:                 config.AdminReadOnly,
		remoteSSHCenterEnabled:        config.RemoteSSHCenterEnabled,
		remoteSSHMaxTTL:               config.RemoteSSHMaxTTL,
		remoteSSHIdleTimeout:          config.RemoteSSHIdleTimeout,
		remoteSSHMaxSessionsTotal:     config.RemoteSSHMaxSessionsTotal,
		remoteSSHMaxSessionsPerDevice: config.RemoteSSHMaxSessionsPerDevice,
	}
	defer func() {
		config.DBDriver = old.dbDriver
		config.HotLogRetentionDays = old.hotLogRetentionDays
		config.FileRetention = old.fileRetention
		config.AdminReadOnly = old.adminReadOnly
		config.RemoteSSHCenterEnabled = old.remoteSSHCenterEnabled
		config.RemoteSSHMaxTTL = old.remoteSSHMaxTTL
		config.RemoteSSHIdleTimeout = old.remoteSSHIdleTimeout
		config.RemoteSSHMaxSessionsTotal = old.remoteSSHMaxSessionsTotal
		config.RemoteSSHMaxSessionsPerDevice = old.remoteSSHMaxSessionsPerDevice
	}()
	config.DBDriver = "sqlite"
	config.HotLogRetentionDays = 45
	config.FileRetention = 14 * 24 * time.Hour
	config.AdminReadOnly = false
	config.RemoteSSHCenterEnabled = false
	config.RemoteSSHMaxTTL = time.Duration(config.DefaultRemoteSSHMaxTTLSec) * time.Second
	config.RemoteSSHIdleTimeout = time.Duration(config.DefaultRemoteSSHIdleTimeoutSec) * time.Second
	config.RemoteSSHMaxSessionsTotal = config.DefaultRemoteSSHMaxSessionsTotal
	config.RemoteSSHMaxSessionsPerDevice = config.DefaultRemoteSSHMaxSessionsPerDevice

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 45); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if created, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	} else if !created {
		t.Fatal("bootstrap admin was not created")
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}

	engine, err := NewEngine(RuntimeConfig{
		ListenAddr:  "127.0.0.1:19092",
		APIBasePath: "/center-manage-api",
		UIBasePath:  "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cookies, csrfCookie := loginCenterAtForTest(t, engine, "/center-manage-api")
	signingKey := performRequestWithCookies(engine, http.MethodGet, "/center-manage-api/remote-ssh/signing-key", "", nil, cookies)
	if signingKey.Code != http.StatusOK {
		t.Fatalf("signing key code=%d body=%s", signingKey.Code, signingKey.Body.String())
	}
	var signingKeyPayload struct {
		PublicKey string `json:"public_key"`
		Algorithm string `json:"algorithm"`
	}
	if err := json.Unmarshal(signingKey.Body.Bytes(), &signingKeyPayload); err != nil {
		t.Fatalf("unmarshal signing key: %v", err)
	}
	if signingKeyPayload.PublicKey == "" || signingKeyPayload.Algorithm != "ed25519" {
		t.Fatalf("signing key payload mismatch: %+v", signingKeyPayload)
	}
	missingRotateConfirm := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-manage-api/remote-ssh/signing-key/rotate",
		`{"confirm":false}`,
		map[string]string{
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if missingRotateConfirm.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing rotate confirm code=%d body=%s", missingRotateConfirm.Code, missingRotateConfirm.Body.String())
	}
	rotatedSigningKey := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-manage-api/remote-ssh/signing-key/rotate",
		`{"confirm":true}`,
		map[string]string{
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if rotatedSigningKey.Code != http.StatusOK {
		t.Fatalf("rotate signing key code=%d body=%s", rotatedSigningKey.Code, rotatedSigningKey.Body.String())
	}
	var rotatedSigningKeyPayload struct {
		PublicKey string `json:"public_key"`
		Algorithm string `json:"algorithm"`
	}
	if err := json.Unmarshal(rotatedSigningKey.Body.Bytes(), &rotatedSigningKeyPayload); err != nil {
		t.Fatalf("unmarshal rotated signing key: %v", err)
	}
	if rotatedSigningKeyPayload.PublicKey == "" || rotatedSigningKeyPayload.PublicKey == signingKeyPayload.PublicKey || rotatedSigningKeyPayload.Algorithm != "ed25519" {
		t.Fatalf("rotated signing key payload mismatch: before=%+v after=%+v", signingKeyPayload, rotatedSigningKeyPayload)
	}
	settings := performRequestWithCookies(engine, http.MethodGet, "/center-manage-api/settings", "", nil, cookies)
	if settings.Code != http.StatusOK {
		t.Fatalf("settings code=%d body=%s", settings.Code, settings.Body.String())
	}
	var payload centerSettingsPayload
	if err := json.Unmarshal(settings.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	if payload.Runtime.Mode != "center" || payload.Runtime.ListenAddr != "127.0.0.1:19092" || payload.Runtime.APIBasePath != "/center-manage-api" || payload.Runtime.GatewayAPIBasePath != "/center-api" || payload.Runtime.UIBasePath != "/center-ui" {
		t.Fatalf("runtime settings mismatch: %+v", payload.Runtime)
	}
	if payload.Storage.DBDriver != "sqlite" || payload.Storage.HotLogRetentionDays != 45 || payload.Storage.FileRetentionDays != 14 {
		t.Fatalf("storage settings mismatch: %+v", payload.Storage)
	}
	if payload.Access.ReadOnly {
		t.Fatalf("access settings mismatch: %+v", payload.Access)
	}
	if payload.Config.EnrollmentTokenDefaultMaxUses != EnrollmentTokenDefaultMaxUses ||
		payload.Config.EnrollmentTokenDefaultTTLSeconds != 0 ||
		payload.Config.AdminSessionTTLSeconds != 3600 {
		t.Fatalf("config settings mismatch: %+v", payload.Config)
	}
	if payload.Config.ListenAddr != "127.0.0.1:19092" || payload.Config.APIBasePath != "/center-manage-api" || payload.Config.GatewayAPIBasePath != "/center-api" || payload.Config.UIBasePath != "/center-ui" ||
		payload.Config.TLSMode != centerSettingsTLSModeOff || payload.Config.TLSMinVersion != "tls1.2" || payload.RestartRequired {
		t.Fatalf("listener settings mismatch: restart=%v config=%+v", payload.RestartRequired, payload.Config)
	}
	if len(payload.Config.ClientAllowCIDRs) != 0 ||
		strings.Join(payload.Config.ManageAPIAllowCIDRs, ",") != strings.Join(defaultCenterManageAPIAllowCIDRs, ",") ||
		len(payload.Config.CenterAPIAllowCIDRs) != 0 {
		t.Fatalf("source allowlist settings mismatch: %+v", payload.Config)
	}
	if payload.Config.RemoteSSH == nil ||
		payload.Config.RemoteSSH.Center.Enabled ||
		payload.Config.RemoteSSH.Center.MaxTTLSec != config.DefaultRemoteSSHMaxTTLSec ||
		payload.Config.RemoteSSH.Center.IdleTimeoutSec != config.DefaultRemoteSSHIdleTimeoutSec ||
		payload.Config.RemoteSSH.Center.MaxSessionsTotal != config.DefaultRemoteSSHMaxSessionsTotal ||
		payload.Config.RemoteSSH.Center.MaxSessionsPerDevice != config.DefaultRemoteSSHMaxSessionsPerDevice {
		t.Fatalf("remote ssh center settings mismatch: %+v", payload.Config.RemoteSSH)
	}
	update := performRequestWithCookies(
		engine,
		http.MethodPut,
		"/center-manage-api/settings",
		`{"config":{"enrollment_token_default_max_uses":3,"enrollment_token_default_ttl_seconds":86400,"admin_session_ttl_seconds":7200}}`,
		map[string]string{
			"If-Match":               payload.ETag,
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if update.Code != http.StatusOK {
		t.Fatalf("update settings code=%d body=%s", update.Code, update.Body.String())
	}
	var updated centerSettingsPayload
	if err := json.Unmarshal(update.Body.Bytes(), &updated); err != nil {
		t.Fatalf("unmarshal updated settings: %v", err)
	}
	if updated.Config.EnrollmentTokenDefaultMaxUses != 3 ||
		updated.Config.EnrollmentTokenDefaultTTLSeconds != 86400 ||
		updated.Config.AdminSessionTTLSeconds != 7200 ||
		config.AdminSessionTTL != 2*time.Hour {
		t.Fatalf("updated config mismatch: %+v", updated.Config)
	}
	if updated.RestartRequired {
		t.Fatalf("token-only settings update should not require restart: %+v", updated)
	}
	token, _, err := CreateEnrollmentToken(context.Background(), EnrollmentTokenCreate{CreatedBy: "test"})
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	if token.MaxUses != 3 || token.ExpiresAtUnix <= time.Now().UTC().Unix() {
		t.Fatalf("token did not use settings defaults: %+v", token)
	}

	remoteSSHUpdate := performRequestWithCookies(
		engine,
		http.MethodPut,
		"/center-manage-api/settings",
		`{"config":{"enrollment_token_default_max_uses":3,"enrollment_token_default_ttl_seconds":86400,"admin_session_ttl_seconds":7200,"remote_ssh":{"center":{"enabled":true,"max_ttl_sec":600,"idle_timeout_sec":120,"max_sessions_total":4,"max_sessions_per_device":2}}}}`,
		map[string]string{
			"If-Match":               updated.ETag,
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if remoteSSHUpdate.Code != http.StatusOK {
		t.Fatalf("remote ssh settings code=%d body=%s", remoteSSHUpdate.Code, remoteSSHUpdate.Body.String())
	}
	var remoteSSHUpdated centerSettingsPayload
	if err := json.Unmarshal(remoteSSHUpdate.Body.Bytes(), &remoteSSHUpdated); err != nil {
		t.Fatalf("unmarshal remote ssh settings: %v", err)
	}
	if remoteSSHUpdated.RestartRequired {
		t.Fatalf("remote ssh settings update should not require restart: %+v", remoteSSHUpdated)
	}
	if remoteSSHUpdated.Config.RemoteSSH == nil ||
		!remoteSSHUpdated.Config.RemoteSSH.Center.Enabled ||
		remoteSSHUpdated.Config.RemoteSSH.Center.MaxTTLSec != 600 ||
		remoteSSHUpdated.Config.RemoteSSH.Center.IdleTimeoutSec != 120 ||
		remoteSSHUpdated.Config.RemoteSSH.Center.MaxSessionsTotal != 4 ||
		remoteSSHUpdated.Config.RemoteSSH.Center.MaxSessionsPerDevice != 2 ||
		!config.RemoteSSHCenterEnabled ||
		config.RemoteSSHMaxTTL != 600*time.Second ||
		config.RemoteSSHIdleTimeout != 120*time.Second ||
		config.RemoteSSHMaxSessionsTotal != 4 ||
		config.RemoteSSHMaxSessionsPerDevice != 2 {
		t.Fatalf("remote ssh runtime settings mismatch: payload=%+v runtime enabled=%v ttl=%s idle=%s total=%d per=%d",
			remoteSSHUpdated.Config.RemoteSSH,
			config.RemoteSSHCenterEnabled,
			config.RemoteSSHMaxTTL,
			config.RemoteSSHIdleTimeout,
			config.RemoteSSHMaxSessionsTotal,
			config.RemoteSSHMaxSessionsPerDevice,
		)
	}

	listenerUpdate := performRequestWithCookies(
		engine,
		http.MethodPut,
		"/center-manage-api/settings",
		`{"config":{"enrollment_token_default_max_uses":3,"enrollment_token_default_ttl_seconds":86400,"admin_session_ttl_seconds":7200,"listen_addr":"127.0.0.1:19192","api_base_path":"/center-manage-api","gateway_api_base_path":"/center-api","ui_base_path":"/center-ui","tls_mode":"off","tls_min_version":"tls1.3","client_allow_cidrs":["198.51.100.0/24"],"manage_api_allow_cidrs":["127.0.0.1"],"center_api_allow_cidrs":["203.0.113.0/24"],"remote_ssh":{"center":{"enabled":true,"max_ttl_sec":600,"idle_timeout_sec":120,"max_sessions_total":4,"max_sessions_per_device":2}}}}`,
		map[string]string{
			"If-Match":               remoteSSHUpdated.ETag,
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if listenerUpdate.Code != http.StatusOK {
		t.Fatalf("listener settings code=%d body=%s", listenerUpdate.Code, listenerUpdate.Body.String())
	}
	var listenerUpdated centerSettingsPayload
	if err := json.Unmarshal(listenerUpdate.Body.Bytes(), &listenerUpdated); err != nil {
		t.Fatalf("unmarshal listener settings: %v", err)
	}
	if !listenerUpdated.RestartRequired || listenerUpdated.Config.ListenAddr != "127.0.0.1:19192" || listenerUpdated.Config.APIBasePath != "/center-manage-api" || listenerUpdated.Config.GatewayAPIBasePath != "/center-api" || listenerUpdated.Config.TLSMinVersion != "tls1.3" ||
		strings.Join(listenerUpdated.Config.ClientAllowCIDRs, ",") != "198.51.100.0/24" ||
		strings.Join(listenerUpdated.Config.ManageAPIAllowCIDRs, ",") != "127.0.0.1/32" ||
		strings.Join(listenerUpdated.Config.CenterAPIAllowCIDRs, ",") != "203.0.113.0/24" {
		t.Fatalf("listener update should require restart: %+v", listenerUpdated)
	}

	badTLS := performRequestWithCookies(
		engine,
		http.MethodPut,
		"/center-manage-api/settings",
		`{"config":{"tls_mode":"manual"}}`,
		map[string]string{
			"If-Match":               listenerUpdated.ETag,
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if badTLS.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad tls settings code=%d body=%s", badTLS.Code, badTLS.Body.String())
	}

	badTLSVersion := performRequestWithCookies(
		engine,
		http.MethodPut,
		"/center-manage-api/settings",
		`{"config":{"tls_mode":"off","tls_min_version":"ssl3"}}`,
		map[string]string{
			"If-Match":               listenerUpdated.ETag,
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if badTLSVersion.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad tls min version code=%d body=%s", badTLSVersion.Code, badTLSVersion.Body.String())
	}

	badCIDR := performRequestWithCookies(
		engine,
		http.MethodPut,
		"/center-manage-api/settings",
		`{"config":{"manage_api_allow_cidrs":["not-a-cidr"]}}`,
		map[string]string{
			"If-Match":               listenerUpdated.ETag,
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if badCIDR.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad source cidr code=%d body=%s", badCIDR.Code, badCIDR.Body.String())
	}

	badSessionTTL := performRequestWithCookies(
		engine,
		http.MethodPut,
		"/center-manage-api/settings",
		`{"config":{"admin_session_ttl_seconds":299}}`,
		map[string]string{
			"If-Match":               listenerUpdated.ETag,
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		},
		cookies,
	)
	if badSessionTTL.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad session ttl code=%d body=%s", badSessionTTL.Code, badSessionTTL.Body.String())
	}
}

func TestCenterRuntimeBuildStoresArtifactAndAssignsDevice(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()
	restoreBuilder := replaceRuntimeBuildRunnerForTest(fakeRuntimeBuildRunner{})
	defer restoreBuilder()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if _, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}
	insertRuntimeBuildDeviceForTest(t)

	engine, err := NewEngine(RuntimeConfig{
		APIBasePath: "/center-api",
		UIBasePath:  "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cookies, csrfCookie := loginCenterForTest(t, engine)

	capabilities := performRequestWithCookies(engine, http.MethodGet, "/center-api/runtime-builder/capabilities", "", nil, cookies)
	if capabilities.Code != http.StatusOK ||
		!strings.Contains(capabilities.Body.String(), `"php_fpm_supported":true`) ||
		!strings.Contains(capabilities.Body.String(), `"psgi_supported":true`) {
		t.Fatalf("capabilities code=%d body=%s", capabilities.Code, capabilities.Body.String())
	}
	var capabilityView RuntimeBuilderCapabilities
	if err := json.Unmarshal(capabilities.Body.Bytes(), &capabilityView); err != nil {
		t.Fatalf("decode runtime builder capabilities: %v", err)
	}
	psgiSupported := map[string]bool{}
	for _, runtime := range capabilityView.Runtimes {
		if runtime.RuntimeFamily == RuntimeFamilyPSGI && runtime.Supported {
			psgiSupported[runtime.RuntimeID] = true
		}
	}
	for _, runtimeID := range []string{"perl536", "perl538", "perl540"} {
		if !psgiSupported[runtimeID] {
			t.Fatalf("capabilities missing supported PSGI runtime %s: %+v", runtimeID, capabilityView.Runtimes)
		}
	}
	start := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/build-device-1/runtime-builds",
		`{"runtime_family":"php-fpm","runtime_id":"php83","assign":true,"reason":"test build"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if start.Code != http.StatusAccepted {
		t.Fatalf("start runtime build code=%d body=%s", start.Code, start.Body.String())
	}
	var startResp runtimeBuildJobResponseForTest
	if err := json.Unmarshal(start.Body.Bytes(), &startResp); err != nil {
		t.Fatalf("decode start runtime build: %v", err)
	}
	if startResp.Job.JobID == "" {
		t.Fatalf("start response missing job: %+v", startResp)
	}
	listStarted := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/build-device-1/runtime-builds", "", nil, cookies)
	if listStarted.Code != http.StatusOK {
		t.Fatalf("list runtime builds code=%d body=%s", listStarted.Code, listStarted.Body.String())
	}
	var listStartedResp runtimeBuildJobsResponseForTest
	if err := json.Unmarshal(listStarted.Body.Bytes(), &listStartedResp); err != nil {
		t.Fatalf("decode runtime build list: %v", err)
	}
	if !runtimeBuildJobListContains(listStartedResp.Jobs, startResp.Job.JobID) {
		t.Fatalf("runtime build list missing started job %q: %+v", startResp.Job.JobID, listStartedResp.Jobs)
	}

	var job RuntimeBuildJob
	for i := 0; i < 50; i++ {
		status := performRequestWithCookies(engine, http.MethodGet, "/center-api/runtime-builds/"+startResp.Job.JobID, "", nil, cookies)
		if status.Code != http.StatusOK {
			t.Fatalf("runtime build status code=%d body=%s", status.Code, status.Body.String())
		}
		var statusResp runtimeBuildJobResponseForTest
		if err := json.Unmarshal(status.Body.Bytes(), &statusResp); err != nil {
			t.Fatalf("decode runtime build status: %v", err)
		}
		job = statusResp.Job
		if job.Status == RuntimeBuildStatusSucceeded || job.Status == RuntimeBuildStatusFailed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.Status != RuntimeBuildStatusSucceeded || job.Artifact == nil || job.Assignment == nil {
		t.Fatalf("runtime build job=%+v, want succeeded artifact and assignment", job)
	}
	if job.Artifact.RuntimeFamily != RuntimeFamilyPHPFPM || job.Artifact.RuntimeID != "php83" {
		t.Fatalf("artifact identity unexpected: %+v", job.Artifact)
	}
	if job.Assignment.DesiredArtifactRevision != job.Artifact.ArtifactRevision || job.Assignment.DesiredState != RuntimeAssignmentDesiredInstalled {
		t.Fatalf("assignment unexpected: %+v artifact=%+v", job.Assignment, job.Artifact)
	}

	startPSGI := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/build-device-1/runtime-builds",
		`{"runtime_family":"psgi","runtime_id":"perl540","assign":true,"reason":"test psgi build"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if startPSGI.Code != http.StatusAccepted {
		t.Fatalf("start PSGI runtime build code=%d body=%s", startPSGI.Code, startPSGI.Body.String())
	}
	var startPSGIResp runtimeBuildJobResponseForTest
	if err := json.Unmarshal(startPSGI.Body.Bytes(), &startPSGIResp); err != nil {
		t.Fatalf("decode start PSGI runtime build: %v", err)
	}
	var psgiJob RuntimeBuildJob
	for i := 0; i < 50; i++ {
		status := performRequestWithCookies(engine, http.MethodGet, "/center-api/runtime-builds/"+startPSGIResp.Job.JobID, "", nil, cookies)
		if status.Code != http.StatusOK {
			t.Fatalf("PSGI runtime build status code=%d body=%s", status.Code, status.Body.String())
		}
		var statusResp runtimeBuildJobResponseForTest
		if err := json.Unmarshal(status.Body.Bytes(), &statusResp); err != nil {
			t.Fatalf("decode PSGI runtime build status: %v", err)
		}
		psgiJob = statusResp.Job
		if psgiJob.Status == RuntimeBuildStatusSucceeded || psgiJob.Status == RuntimeBuildStatusFailed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if psgiJob.Status != RuntimeBuildStatusSucceeded || psgiJob.Artifact == nil || psgiJob.Assignment == nil {
		t.Fatalf("PSGI runtime build job=%+v, want succeeded artifact and assignment", psgiJob)
	}
	if psgiJob.Artifact.RuntimeFamily != RuntimeFamilyPSGI || psgiJob.Artifact.RuntimeID != "perl540" {
		t.Fatalf("PSGI artifact identity unexpected: %+v", psgiJob.Artifact)
	}
	listCompleted := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/build-device-1/runtime-builds", "", nil, cookies)
	if listCompleted.Code != http.StatusOK {
		t.Fatalf("list completed runtime builds code=%d body=%s", listCompleted.Code, listCompleted.Body.String())
	}
	var listCompletedResp runtimeBuildJobsResponseForTest
	if err := json.Unmarshal(listCompleted.Body.Bytes(), &listCompletedResp); err != nil {
		t.Fatalf("decode completed runtime build list: %v", err)
	}
	if !runtimeBuildJobListContains(listCompletedResp.Jobs, job.JobID) || !runtimeBuildJobListContains(listCompletedResp.Jobs, psgiJob.JobID) {
		t.Fatalf("runtime build list missing completed jobs %q/%q: %+v", job.JobID, psgiJob.JobID, listCompletedResp.Jobs)
	}

	deployment := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/build-device-1/runtime-deployment", "", nil, cookies)
	if deployment.Code != http.StatusOK {
		t.Fatalf("runtime deployment code=%d body=%s", deployment.Code, deployment.Body.String())
	}
	if !strings.Contains(deployment.Body.String(), `"artifact_revision":"`+job.Artifact.ArtifactRevision+`"`) ||
		!strings.Contains(deployment.Body.String(), `"artifact_revision":"`+psgiJob.Artifact.ArtifactRevision+`"`) ||
		!strings.Contains(deployment.Body.String(), `"desired_state":"installed"`) {
		t.Fatalf("runtime deployment missing built artifact assignment: %s", deployment.Body.String())
	}
}

func TestStoreRuntimeArtifactBundleIsIdempotentForSameRevision(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	first, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build first artifact: %v", err)
	}
	second, err := runtimeArtifactBundleForStoreTest(time.Unix(2000, 123456789).UTC())
	if err != nil {
		t.Fatalf("build second artifact: %v", err)
	}
	if first.Revision != second.Revision {
		t.Fatalf("revision changed for same runtime content: first=%s second=%s", first.Revision, second.Revision)
	}
	if first.ArtifactHash == second.ArtifactHash {
		t.Fatal("test setup expected generated_at to change archive hash")
	}

	storedFirst, err := StoreRuntimeArtifactBundle(context.Background(), first.Compressed, "test")
	if err != nil {
		t.Fatalf("store first artifact: %v", err)
	}
	storedSecond, err := StoreRuntimeArtifactBundle(context.Background(), second.Compressed, "test")
	if err != nil {
		t.Fatalf("store duplicate artifact: %v", err)
	}
	if storedSecond.ArtifactRevision != storedFirst.ArtifactRevision ||
		storedSecond.ArtifactHash != storedFirst.ArtifactHash {
		t.Fatalf("duplicate artifact did not return existing record: first=%+v second=%+v", storedFirst, storedSecond)
	}
}

func TestStoreRuntimeArtifactBundleRestoresMissingPayloadFile(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	first, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build first artifact: %v", err)
	}
	rebuilt, err := runtimeArtifactBundleForStoreTest(time.Unix(2000, 123456789).UTC())
	if err != nil {
		t.Fatalf("build rebuilt artifact: %v", err)
	}
	if rebuilt.Revision != first.Revision || rebuilt.ArtifactHash == first.ArtifactHash {
		t.Fatal("test setup expected the same revision and another archive hash")
	}
	stored, err := StoreRuntimeArtifactBundle(context.Background(), first.Compressed, "test")
	if err != nil {
		t.Fatalf("store artifact: %v", err)
	}
	payload := func() ([]byte, error) {
		return readCenterPayloadFile(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt, stored.CompressedSize, stored.ArtifactHash)
	}
	removeCenterPayloadFile(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt)

	// A rebuilt archive has another hash than the stored one, so it cannot stand in.
	if _, err := StoreRuntimeArtifactBundle(context.Background(), rebuilt.Compressed, "test"); err != nil {
		t.Fatalf("store rebuilt artifact: %v", err)
	}
	if _, err := payload(); !errors.Is(err, errCenterPayloadFileNotFound) {
		t.Fatalf("payload read after rebuilt import err=%v want not found", err)
	}

	again, err := StoreRuntimeArtifactBundle(context.Background(), first.Compressed, "test")
	if err != nil {
		t.Fatalf("re-import artifact: %v", err)
	}
	if again.Stored || again.ArtifactHash != stored.ArtifactHash {
		t.Fatalf("re-import changed the record: stored=%+v again=%+v", stored, again)
	}
	if body, err := payload(); err != nil || !bytes.Equal(body, first.Compressed) {
		t.Fatalf("payload after re-import err=%v match=%v want restored", err, bytes.Equal(body, first.Compressed))
	}
}

func TestStoreRuntimeArtifactBundleRepairsDamagedPayloadFile(t *testing.T) {
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	first, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := runtimeArtifactBundleForStoreTest(time.Unix(2000, 123456789).UTC())
	if err != nil {
		t.Fatal(err)
	}
	stored, err := StoreRuntimeArtifactBundle(ctx, first.Compressed, "test")
	if err != nil {
		t.Fatal(err)
	}
	target, err := centerPayloadFilePath(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt)
	if err != nil {
		t.Fatal(err)
	}
	for _, damaged := range [][]byte{first.Compressed[:len(first.Compressed)/2], bytes.Repeat([]byte("x"), len(first.Compressed))} {
		if err := os.WriteFile(target, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := StoreRuntimeArtifactBundle(ctx, rebuilt.Compressed, "test"); err != nil {
			t.Fatal(err)
		}
		if body, err := os.ReadFile(target); err != nil || !bytes.Equal(body, damaged) {
			t.Fatalf("an archive with a different hash replaced the file: %v", err)
		}
		again, err := StoreRuntimeArtifactBundle(ctx, first.Compressed, "test")
		if err != nil || again.Stored || again.ArtifactHash != stored.ArtifactHash {
			t.Errorf("re-import: stored=%v hash=%q err=%v", again.Stored, again.ArtifactHash, err)
		}
		if body, err := os.ReadFile(target); err != nil || !bytes.Equal(body, first.Compressed) {
			t.Errorf("payload not restored after re-import: %v", err)
		}
	}
	if entries, err := os.ReadDir(filepath.Dir(target)); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected files after repair: %v, %v", entries, err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := StoreRuntimeArtifactBundle(ctx, first.Compressed, "test"); !errors.Is(err, ErrRuntimeArtifactInvalid) {
		t.Fatalf("read error: %v, want ErrRuntimeArtifactInvalid", err)
	}
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		t.Fatalf("directory replaced after read error: %v", err)
	}
}

func TestRuntimeArtifactRepairAndDeleteKeepStoredHash(t *testing.T) {
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	first, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := runtimeArtifactBundleForStoreTest(time.Unix(2000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	stored, err := StoreRuntimeArtifactBundle(ctx, first.Compressed, "test")
	if err != nil {
		t.Fatal(err)
	}
	target, err := centerPayloadFilePath(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, bytes.Repeat([]byte("x"), 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	const importers = 6
	errs := make(chan error, importers+1)
	go func() {
		<-start
		errs <- DeleteRuntimeArtifact(ctx, stored.ArtifactRevision)
	}()
	for i := 0; i < importers; i++ {
		go func() {
			<-start
			_, err := StoreRuntimeArtifactBundle(ctx, first.Compressed, "test")
			errs <- err
		}()
	}
	close(start)
	for i := 0; i < importers+1; i++ {
		if err := <-errs; err != nil {
			t.Errorf("repair or delete: %v", err)
		}
	}
	again, err := StoreRuntimeArtifactBundle(ctx, rebuilt.Compressed, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readCenterPayloadFile(centerPayloadRuntimeArtifacts, again.ArtifactRevision, centerPayloadRuntimeArtifactExt, again.CompressedSize, again.ArtifactHash); err != nil {
		t.Fatalf("payload does not match stored hash: %v", err)
	}
}

func TestStoreRuntimeArtifactBundleRestoresMissingPayloadFileConcurrently(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	first, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build artifact: %v", err)
	}
	stored, err := StoreRuntimeArtifactBundle(context.Background(), first.Compressed, "test")
	if err != nil {
		t.Fatalf("store artifact: %v", err)
	}
	removeCenterPayloadFile(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt)

	const importers = 6
	start := make(chan struct{})
	errs := make(chan error, importers)
	for i := 0; i < importers; i++ {
		go func() {
			<-start
			_, err := StoreRuntimeArtifactBundle(context.Background(), first.Compressed, "test")
			errs <- err
		}()
	}
	close(start)
	for i := 0; i < importers; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent re-import: %v", err)
		}
	}
	body, err := readCenterPayloadFile(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt, stored.CompressedSize, stored.ArtifactHash)
	if err != nil || !bytes.Equal(body, first.Compressed) {
		t.Fatalf("payload after concurrent re-import err=%v match=%v want restored", err, bytes.Equal(body, first.Compressed))
	}
}

func TestStoreRuntimeArtifactBundleReportsAPayloadFileThatCannotBeRestored(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	first, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build artifact: %v", err)
	}
	stored, err := StoreRuntimeArtifactBundle(context.Background(), first.Compressed, "test")
	if err != nil {
		t.Fatalf("store artifact: %v", err)
	}
	removeCenterPayloadFile(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt)
	target, err := centerPayloadFilePath(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt)
	if err != nil {
		t.Fatalf("payload path: %v", err)
	}
	if err := os.Chmod(filepath.Dir(target), 0o500); err != nil {
		t.Fatalf("make the payload directory read-only: %v", err)
	}
	defer os.Chmod(filepath.Dir(target), 0o700)

	if _, err := StoreRuntimeArtifactBundle(context.Background(), first.Compressed, "test"); !errors.Is(err, ErrRuntimeArtifactInvalid) {
		t.Fatalf("re-import that cannot write err=%v want ErrRuntimeArtifactInvalid", err)
	}
}

func TestRuntimeArtifactPayloadUsesFileStorageAndMigratesLegacyBlob(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	build, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build artifact: %v", err)
	}
	stored, err := StoreRuntimeArtifactBundle(context.Background(), build.Compressed, "test")
	if err != nil {
		t.Fatalf("StoreRuntimeArtifactBundle: %v", err)
	}
	var blobColumnExists bool
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		var err error
		blobColumnExists, err = centerDBColumnExists(db, driver, "center_runtime_artifacts", "artifact_blob")
		return err
	}); err != nil {
		t.Fatalf("inspect artifact blob column: %v", err)
	}
	if blobColumnExists {
		t.Fatal("fresh runtime artifact schema unexpectedly has artifact_blob column")
	}
	fileBody, err := readCenterPayloadFile(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt, stored.CompressedSize, stored.ArtifactHash)
	if err != nil {
		t.Fatalf("read file-backed runtime artifact: %v", err)
	}
	if !bytes.Equal(fileBody, build.Compressed) {
		t.Fatal("file-backed runtime artifact body mismatch")
	}

	deviceID := "runtime-file-backed-device"
	fixture := signedEnrollmentFixtureForTest(t, deviceID, "key-1", "nonce-runtime-file-backed", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		_, err := db.ExecContext(context.Background(), `
UPDATE center_devices
   SET os = `+placeholder(driver, 1)+`,
       arch = `+placeholder(driver, 2)+`,
       kernel_version = `+placeholder(driver, 3)+`,
       distro_id = `+placeholder(driver, 4)+`,
       distro_id_like = `+placeholder(driver, 5)+`,
       distro_version = `+placeholder(driver, 6)+`,
       runtime_deployment_supported = 1
 WHERE device_id = `+placeholder(driver, 7),
			"linux", "amd64", "6.8.0-test", "ubuntu", "debian", "24.04", deviceID)
		return err
	}); err != nil {
		t.Fatalf("update device platform: %v", err)
	}
	if _, err := AssignRuntimeArtifactToDevice(context.Background(), RuntimeAssignmentUpdate{
		DeviceID:         deviceID,
		RuntimeFamily:    RuntimeFamilyPHPFPM,
		RuntimeID:        "php83",
		ArtifactRevision: stored.ArtifactRevision,
		Reason:           "test",
		AssignedBy:       "test",
		AssignedAtUnix:   1002,
	}); err != nil {
		t.Fatalf("AssignRuntimeArtifactToDevice: %v", err)
	}
	_, downloaded, err := RuntimeArtifactDownloadForDevice(context.Background(), deviceID, RuntimeFamilyPHPFPM, "php83", stored.ArtifactRevision, stored.ArtifactHash)
	if err != nil {
		t.Fatalf("RuntimeArtifactDownloadForDevice: %v", err)
	}
	if !bytes.Equal(downloaded, build.Compressed) {
		t.Fatal("downloaded runtime artifact body mismatch")
	}

	removeCenterPayloadFile(centerPayloadRuntimeArtifacts, stored.ArtifactRevision, centerPayloadRuntimeArtifactExt)
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		columnType := "BLOB"
		if driver == "pgsql" {
			columnType = "BYTEA"
		}
		if _, err := db.ExecContext(context.Background(), `ALTER TABLE center_runtime_artifacts ADD COLUMN artifact_blob `+columnType); err != nil {
			return err
		}
		_, err := db.ExecContext(context.Background(), `
UPDATE center_runtime_artifacts
   SET artifact_blob = `+placeholder(driver, 1)+`
 WHERE artifact_revision = `+placeholder(driver, 2), build.Compressed, stored.ArtifactRevision)
		return err
	}); err != nil {
		t.Fatalf("restore legacy artifact blob: %v", err)
	}
	_, downloaded, err = RuntimeArtifactDownloadForDevice(context.Background(), deviceID, RuntimeFamilyPHPFPM, "php83", stored.ArtifactRevision, stored.ArtifactHash)
	if err != nil {
		t.Fatalf("legacy RuntimeArtifactDownloadForDevice: %v", err)
	}
	if !bytes.Equal(downloaded, build.Compressed) {
		t.Fatal("legacy downloaded runtime artifact body mismatch")
	}
	if _, err := MigrateCenterPayloadBlobs(context.Background()); err != nil {
		t.Fatalf("MigrateCenterPayloadBlobs: %v", err)
	}
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		var err error
		blobColumnExists, err = centerDBColumnExists(db, driver, "center_runtime_artifacts", "artifact_blob")
		return err
	}); err != nil {
		t.Fatalf("inspect migrated artifact blob column: %v", err)
	}
	if blobColumnExists {
		t.Fatal("migrated runtime artifact schema still has artifact_blob column")
	}
}

func TestCenterProxyRuleAssignmentQueue(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "proxy-rule-device", "key-1", "nonce-proxy-rule", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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

	currentRaw, currentETag, _, err := handler.NormalizeProxyRulesRawStandalone(`{"upstreams":[{"name":"current","url":"http://127.0.0.1:8080"}]}`)
	if err != nil {
		t.Fatalf("normalize current proxy rules: %v", err)
	}
	builder := edgeconfigsnapshot.New(fixture.Request.DeviceID, fixture.Request.KeyID, "test-build", "go-test")
	builder.AddRawDomain("proxy", currentETag, []byte(currentRaw))
	snapshot, err := builder.Build()
	if err != nil {
		t.Fatalf("build config snapshot: %v", err)
	}
	if _, err := StoreDeviceConfigSnapshot(context.Background(), DeviceConfigSnapshotInsert{
		DeviceID:       fixture.Request.DeviceID,
		Revision:       snapshot.Revision,
		PayloadHash:    snapshot.PayloadHash,
		PayloadJSON:    snapshot.PayloadRaw,
		ReceivedAtUnix: time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatalf("StoreDeviceConfigSnapshot: %v", err)
	}

	bundle, err := BuildProxyRuleBundleForDevice(context.Background(), ProxyRuleBundleBuild{
		DeviceID:             fixture.Request.DeviceID,
		Raw:                  `{"upstreams":[{"name":"next","url":"http://127.0.0.1:8081"}]}`,
		SourceConfigRevision: snapshot.Revision,
		SourceProxyETag:      currentETag,
		CreatedBy:            "tester",
	})
	if err != nil {
		t.Fatalf("BuildProxyRuleBundleForDevice: %v", err)
	}
	if bundle.BundleRevision == "" || bundle.PayloadETag == "" || bundle.PayloadHash == "" {
		t.Fatalf("bundle missing identity: %+v", bundle)
	}
	assignment, err := AssignProxyRuleBundleToDevice(context.Background(), ProxyRuleAssignmentUpdate{
		DeviceID:       fixture.Request.DeviceID,
		BundleRevision: bundle.BundleRevision,
		Reason:         "test assignment",
		AssignedBy:     "tester",
	})
	if err != nil {
		t.Fatalf("AssignProxyRuleBundleToDevice: %v", err)
	}
	if assignment.BundleRevision != bundle.BundleRevision || assignment.BaseProxyETag != currentETag {
		t.Fatalf("assignment mismatch: %+v bundle=%+v", assignment, bundle)
	}
	pending, err := PendingProxyRuleAssignmentForDevice(context.Background(), fixture.Request.DeviceID, time.Now().UTC().Unix())
	if err != nil {
		t.Fatalf("PendingProxyRuleAssignmentForDevice: %v", err)
	}
	if pending == nil || pending.BundleRevision != bundle.BundleRevision || pending.PayloadETag != bundle.PayloadETag {
		t.Fatalf("pending assignment mismatch: %+v bundle=%+v", pending, bundle)
	}
	if cleared, err := ClearProxyRuleAssignment(context.Background(), fixture.Request.DeviceID); !errors.Is(err, ErrProxyRuleAssignmentDispatched) || cleared {
		t.Fatalf("ClearProxyRuleAssignment dispatched cleared=%v err=%v", cleared, err)
	}
	downloaded, body, err := ProxyRuleBundleDownloadForDevice(context.Background(), fixture.Request.DeviceID, bundle.BundleRevision, bundle.PayloadHash)
	if err != nil {
		t.Fatalf("ProxyRuleBundleDownloadForDevice: %v", err)
	}
	if downloaded.PayloadETag != bundle.PayloadETag || string(body) != string(bundle.PayloadJSON) {
		t.Fatalf("downloaded bundle mismatch: downloaded=%+v body=%s bundle=%+v", downloaded, string(body), bundle)
	}
	if err := UpsertProxyRuleApplyStatus(context.Background(), ProxyRuleApplyStatusRecord{
		DeviceID:              fixture.Request.DeviceID,
		DesiredBundleRevision: bundle.BundleRevision,
		LocalProxyETag:        "proxy:38:" + proxyRuleETagContentHash(bundle.PayloadETag),
		ApplyState:            "applied",
		UpdatedAtUnix:         time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatalf("UpsertProxyRuleApplyStatus: %v", err)
	}
	view, err := ProxyRulesDeploymentForDevice(context.Background(), fixture.Request.DeviceID)
	if err != nil {
		t.Fatalf("ProxyRulesDeploymentForDevice: %v", err)
	}
	if view.Assignment != nil {
		t.Fatalf("terminal proxy rule assignment must be removed: %+v", view.Assignment)
	}
	if view.ApplyStatus == nil || view.ApplyStatus.ApplyState != "applied" {
		t.Fatalf("apply status missing: %+v", view.ApplyStatus)
	}
	if len(view.Bundles) != 1 || view.Bundles[0].ApplyState != "applied" || view.Bundles[0].AppliedAtUnix <= 0 {
		t.Fatalf("bundle apply history missing: %+v", view.Bundles)
	}
}

func TestCenterWAFRuleAssignmentQueue(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "waf-rule-device", "key-1", "nonce-waf-rule", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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

	currentBuild, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: "rules/tukuyomi.conf", Kind: "base", ETag: "rule-etag-current", Body: []byte("SecRuleEngine On\n")},
	}, time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build current WAF bundle: %v", err)
	}
	parsedCurrent, err := edgeartifactbundle.Parse(currentBuild.Compressed)
	if err != nil {
		t.Fatalf("parse current WAF bundle: %v", err)
	}
	if _, err := StoreRuleArtifactBundle(context.Background(), RuleArtifactBundleInsert{
		DeviceID:         fixture.Request.DeviceID,
		BundleRevision:   parsedCurrent.Revision,
		BundleHash:       parsedCurrent.BundleHash,
		CompressedSize:   parsedCurrent.CompressedSize,
		UncompressedSize: parsedCurrent.UncompressedSize,
		FileCount:        parsedCurrent.FileCount,
		Files:            parsedCurrent.Files,
		ReceivedAtUnix:   time.Now().UTC().Unix(),
		Source:           RuleArtifactBundleSourceGateway,
	}); err != nil {
		t.Fatalf("StoreRuleArtifactBundle current gateway source: %v", err)
	}
	builder := edgeconfigsnapshot.New(fixture.Request.DeviceID, fixture.Request.KeyID, "test-build", "go-test")
	builder.AddValueDomain("waf_rule_assets", "waf-rule-assets:1:current", map[string]any{
		"bundle_revision": currentBuild.Revision,
		"assets": []map[string]any{
			{
				"path":       "rules/tukuyomi.conf",
				"kind":       "base",
				"etag":       "rule-etag-current",
				"disabled":   false,
				"size_bytes": len("SecRuleEngine On\n"),
			},
		},
	})
	snapshot, err := builder.Build()
	if err != nil {
		t.Fatalf("build config snapshot: %v", err)
	}
	if _, err := StoreDeviceConfigSnapshot(context.Background(), DeviceConfigSnapshotInsert{
		DeviceID:       fixture.Request.DeviceID,
		Revision:       snapshot.Revision,
		PayloadHash:    snapshot.PayloadHash,
		PayloadJSON:    snapshot.PayloadRaw,
		ReceivedAtUnix: time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatalf("StoreDeviceConfigSnapshot: %v", err)
	}

	nextBuild, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: "rules/tukuyomi.conf", Kind: "base", ETag: "rule-etag-next", Body: []byte("SecRuleEngine DetectionOnly\n")},
		{Path: "rules/crs/REQUEST-901-INITIALIZATION.conf", Kind: "crs_asset", ETag: "rule-etag-crs", Body: []byte("SecRule ARGS \"@rx test\" \"id:901000,phase:1,pass\"\n")},
	}, time.Unix(2000, 0).UTC())
	if err != nil {
		t.Fatalf("build next WAF bundle: %v", err)
	}
	parsedNext, err := edgeartifactbundle.Parse(nextBuild.Compressed)
	if err != nil {
		t.Fatalf("parse next WAF bundle: %v", err)
	}
	if _, err := StoreRuleArtifactBundle(context.Background(), RuleArtifactBundleInsert{
		DeviceID:         fixture.Request.DeviceID,
		BundleRevision:   parsedNext.Revision,
		BundleHash:       parsedNext.BundleHash,
		CompressedSize:   parsedNext.CompressedSize,
		UncompressedSize: parsedNext.UncompressedSize,
		FileCount:        parsedNext.FileCount,
		Files:            parsedNext.Files,
		ReceivedAtUnix:   time.Now().UTC().Unix(),
		Source:           RuleArtifactBundleSourceCenter,
	}); err != nil {
		t.Fatalf("StoreRuleArtifactBundle: %v", err)
	}
	adminDownloaded, adminBody, err := DownloadWAFRuleBundleForDevice(context.Background(), fixture.Request.DeviceID, parsedNext.Revision)
	if err != nil {
		t.Fatalf("DownloadWAFRuleBundleForDevice: %v", err)
	}
	adminZip, err := zip.NewReader(bytes.NewReader(adminBody), int64(len(adminBody)))
	if err != nil {
		t.Fatalf("open admin-downloaded WAF bundle zip: %v", err)
	}
	adminZipNames := map[string]struct{}{}
	for _, file := range adminZip.File {
		adminZipNames[file.Name] = struct{}{}
	}
	if adminDownloaded.BundleRevision != parsedNext.Revision {
		t.Fatalf("admin downloaded bundle mismatch: downloaded=%+v next=%+v", adminDownloaded, parsedNext)
	}
	if _, ok := adminZipNames["rules/tukuyomi.conf"]; !ok {
		t.Fatalf("admin zip missing logical WAF rule path: %v", adminZipNames)
	}
	if _, ok := adminZipNames["rules/crs/REQUEST-901-INITIALIZATION.conf"]; !ok {
		t.Fatalf("admin zip missing logical CRS path: %v", adminZipNames)
	}
	if _, ok := adminZipNames["_tukuyomi/manifest.json"]; !ok {
		t.Fatalf("admin zip missing operator manifest: %v", adminZipNames)
	}

	assignment, err := AssignWAFRuleBundleToDevice(context.Background(), WAFRuleAssignmentUpdate{
		DeviceID:       fixture.Request.DeviceID,
		BundleRevision: parsedNext.Revision,
		Reason:         "test assignment",
		AssignedBy:     "tester",
	})
	if err != nil {
		t.Fatalf("AssignWAFRuleBundleToDevice: %v", err)
	}
	if assignment.BundleRevision != parsedNext.Revision || assignment.BaseBundleRevision != currentBuild.Revision {
		t.Fatalf("assignment mismatch: %+v current=%s next=%s", assignment, currentBuild.Revision, parsedNext.Revision)
	}
	pending, err := PendingWAFRuleAssignmentForDevice(context.Background(), fixture.Request.DeviceID, time.Now().UTC().Unix())
	if err != nil {
		t.Fatalf("PendingWAFRuleAssignmentForDevice: %v", err)
	}
	if pending == nil || pending.BundleRevision != parsedNext.Revision || pending.FileCount != parsedNext.FileCount {
		t.Fatalf("pending assignment mismatch: %+v next=%+v", pending, parsedNext)
	}
	if cleared, err := ClearWAFRuleAssignment(context.Background(), fixture.Request.DeviceID); !errors.Is(err, ErrWAFRuleAssignmentDispatched) || cleared {
		t.Fatalf("ClearWAFRuleAssignment dispatched cleared=%v err=%v", cleared, err)
	}
	downloaded, body, err := WAFRuleArtifactDownloadForDevice(context.Background(), fixture.Request.DeviceID, parsedNext.Revision)
	if err != nil {
		t.Fatalf("WAFRuleArtifactDownloadForDevice: %v", err)
	}
	reparsed, err := edgeartifactbundle.Parse(body)
	if err != nil {
		t.Fatalf("parse downloaded WAF bundle: %v", err)
	}
	if downloaded.BundleRevision != parsedNext.Revision || reparsed.Revision != parsedNext.Revision {
		t.Fatalf("downloaded bundle mismatch: downloaded=%+v reparsed=%+v next=%+v", downloaded, reparsed, parsedNext)
	}
	if int64(len(body)) != pending.CompressedSize || reparsed.CompressedSize != pending.CompressedSize || reparsed.UncompressedSize != pending.UncompressedSize {
		t.Fatalf("pending metadata does not match rebuilt download: pending=%+v reparsed=%+v len=%d", pending, reparsed, len(body))
	}
	if err := UpsertWAFRuleApplyStatus(context.Background(), WAFRuleApplyStatusRecord{
		DeviceID:              fixture.Request.DeviceID,
		DesiredBundleRevision: parsedNext.Revision,
		LocalBundleRevision:   parsedNext.Revision,
		ApplyState:            "applied",
		UpdatedAtUnix:         time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatalf("UpsertWAFRuleApplyStatus: %v", err)
	}
	gatewayReported, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: "rules/tukuyomi.conf", Kind: "base", ETag: "gateway-etag-next", Body: []byte("SecRuleEngine DetectionOnly\n")},
		{Path: "rules/crs/REQUEST-901-INITIALIZATION.conf", Kind: "crs_asset", ETag: "gateway-etag-crs", Body: []byte("SecRule ARGS \"@rx test\" \"id:901000,phase:1,pass\"\n")},
	}, time.Unix(3000, 0).UTC())
	if err != nil {
		t.Fatalf("build gateway-reported WAF bundle: %v", err)
	}
	parsedGatewayReported, err := edgeartifactbundle.Parse(gatewayReported.Compressed)
	if err != nil {
		t.Fatalf("parse gateway-reported WAF bundle: %v", err)
	}
	if parsedGatewayReported.Revision == parsedNext.Revision {
		t.Fatalf("gateway-reported bundle should differ when Gateway local etags differ")
	}
	if _, err := StoreRuleArtifactBundle(context.Background(), RuleArtifactBundleInsert{
		DeviceID:         fixture.Request.DeviceID,
		BundleRevision:   parsedGatewayReported.Revision,
		BundleHash:       parsedGatewayReported.BundleHash,
		CompressedSize:   parsedGatewayReported.CompressedSize,
		UncompressedSize: parsedGatewayReported.UncompressedSize,
		FileCount:        parsedGatewayReported.FileCount,
		Files:            parsedGatewayReported.Files,
		ReceivedAtUnix:   time.Now().UTC().Unix(),
		Source:           RuleArtifactBundleSourceGateway,
	}); err != nil {
		t.Fatalf("StoreRuleArtifactBundle gateway-reported: %v", err)
	}
	view, err := WAFRulesDeploymentForDevice(context.Background(), fixture.Request.DeviceID)
	if err != nil {
		t.Fatalf("WAFRulesDeploymentForDevice: %v", err)
	}
	if view.Assignment != nil {
		t.Fatalf("terminal WAF rule assignment must be removed: %+v", view.Assignment)
	}
	if view.ApplyStatus == nil || view.ApplyStatus.ApplyState != "applied" {
		t.Fatalf("apply status missing: %+v", view.ApplyStatus)
	}
	if len(view.Bundles) != 2 {
		t.Fatalf("bundle apply history missing: %+v", view.Bundles)
	}
	var foundApplied, foundCurrent, foundUnreferencedGateway bool
	for _, bundle := range view.Bundles {
		switch bundle.BundleRevision {
		case parsedNext.Revision:
			foundApplied = bundle.ApplyState == "applied" && bundle.AppliedAtUnix > 0
		case parsedCurrent.Revision:
			foundCurrent = bundle.Source == RuleArtifactBundleSourceGateway
		case parsedGatewayReported.Revision:
			foundUnreferencedGateway = true
		}
	}
	if !foundApplied || !foundCurrent || foundUnreferencedGateway {
		t.Fatalf("saved WAF bundles mismatch: applied=%v current=%v unreferenced=%v bundles=%+v", foundApplied, foundCurrent, foundUnreferencedGateway, view.Bundles)
	}
}

// A report that repeats what the Center holds must be accepted: MySQL counts
// only changed rows, and a heartbeat in the same second with the same
// inventory changes none.
func TestTouchApprovedDeviceHeartbeatAcceptsTheSameReportTwice(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "heartbeat-device", "key-1", "nonce-heartbeat", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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
	inventory := DeviceRuntimeInventory{RuntimeRole: "gateway", BuildVersion: "test-build", GoVersion: "go-test", OS: "linux", Arch: "amd64"}
	seenAt := time.Now().UTC().Unix()
	for attempt := 1; attempt <= 2; attempt++ {
		if err := TouchApprovedDeviceHeartbeat(context.Background(), fixture.Request.DeviceID, seenAt, inventory); err != nil {
			t.Fatalf("TouchApprovedDeviceHeartbeat attempt %d: %v", attempt, err)
		}
	}

	// A revoked device is still refused.
	if _, err := RevokeDeviceApproval(context.Background(), fixture.Request.DeviceID, "tester"); err != nil {
		t.Fatalf("RevokeDeviceApproval: %v", err)
	}
	if err := TouchApprovedDeviceHeartbeat(context.Background(), fixture.Request.DeviceID, seenAt, inventory); !errors.Is(err, ErrDeviceStatusNotFound) {
		t.Fatalf("TouchApprovedDeviceHeartbeat of a revoked device err=%v want ErrDeviceStatusNotFound", err)
	}
}

// An assignment that exists is replaced, and a later report of a bundle does
// not move the time the bundle was applied. SQLite and PostgreSQL do this with
// ON CONFLICT, MySQL with ON DUPLICATE KEY UPDATE.
func TestCenterRuleDistributionUpdatesRowsThatExist(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "rule-update-device", "key-1", "nonce-rule-update", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	deviceID := fixture.Request.DeviceID
	if _, err := BootstrapApprovedDevice(context.Background(), BootstrapApprovedDeviceInput{
		DeviceID:                   deviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyPEM:               string(publicKeyPEM),
		PublicKeyFingerprintSHA256: fixture.Fingerprint,
		Actor:                      "test",
	}); err != nil {
		t.Fatalf("BootstrapApprovedDevice: %v", err)
	}

	t.Run("proxy", func(t *testing.T) {
		build := func(name string) ProxyRuleBundleRecord {
			t.Helper()
			bundle, err := BuildProxyRuleBundleForDevice(context.Background(), ProxyRuleBundleBuild{
				DeviceID:        deviceID,
				Raw:             `{"upstreams":[{"name":"` + name + `","url":"http://127.0.0.1:8080"}]}`,
				SourceProxyETag: "proxy:1:" + name,
				CreatedBy:       "tester",
			})
			if err != nil {
				t.Fatalf("BuildProxyRuleBundleForDevice %s: %v", name, err)
			}
			return bundle
		}
		first, second := build("first"), build("second")
		for i, bundle := range []ProxyRuleBundleRecord{first, second} {
			assignment, err := AssignProxyRuleBundleToDevice(context.Background(), ProxyRuleAssignmentUpdate{
				DeviceID:       deviceID,
				BundleRevision: bundle.BundleRevision,
				Reason:         "assignment " + strconv.Itoa(i+1),
				AssignedBy:     "tester",
				AssignedAtUnix: int64(1000 * (i + 1)),
			})
			if err != nil {
				t.Fatalf("AssignProxyRuleBundleToDevice %d: %v", i+1, err)
			}
			if assignment.BundleRevision != bundle.BundleRevision || assignment.Reason != "assignment "+strconv.Itoa(i+1) || assignment.DispatchedAtUnix != 0 {
				t.Fatalf("assignment %d was not replaced: %+v", i+1, assignment)
			}
		}
		report := func(state, apply string, at int64) {
			t.Helper()
			if err := UpsertProxyRuleApplyStatus(context.Background(), ProxyRuleApplyStatusRecord{
				DeviceID:              deviceID,
				DesiredBundleRevision: first.BundleRevision,
				LocalProxyETag:        "proxy:1:local",
				ApplyState:            state,
				ApplyError:            apply,
				UpdatedAtUnix:         at,
			}); err != nil {
				t.Fatalf("UpsertProxyRuleApplyStatus %s: %v", state, err)
			}
		}
		check := func(state, apply string, appliedAt int64) {
			t.Helper()
			view, err := ProxyRulesDeploymentForDevice(context.Background(), deviceID)
			if err != nil {
				t.Fatalf("ProxyRulesDeploymentForDevice: %v", err)
			}
			for _, bundle := range view.Bundles {
				if bundle.BundleRevision != first.BundleRevision {
					continue
				}
				if bundle.ApplyState != state || bundle.ApplyError != apply || bundle.AppliedAtUnix != appliedAt {
					t.Fatalf("history state=%q error=%q applied_at=%d want %q %q %d", bundle.ApplyState, bundle.ApplyError, bundle.AppliedAtUnix, state, apply, appliedAt)
				}
				return
			}
			t.Fatalf("bundle %s is not in the history: %+v", first.BundleRevision, view.Bundles)
		}
		report("applied", "", 3000)
		check("applied", "", 3000)
		report("failed", "refused", 4000)
		check("failed", "refused", 3000)
		report("applied", "", 5000)
		check("applied", "", 5000)
	})

	t.Run("waf", func(t *testing.T) {
		store := func(body string, at int64) edgeartifactbundle.Parsed {
			t.Helper()
			built, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
				{Path: "rules/tukuyomi.conf", Kind: "base", ETag: "etag-" + body, Body: []byte(body + "\n")},
			}, time.Unix(at, 0).UTC())
			if err != nil {
				t.Fatalf("build WAF bundle: %v", err)
			}
			parsed, err := edgeartifactbundle.Parse(built.Compressed)
			if err != nil {
				t.Fatalf("parse WAF bundle: %v", err)
			}
			if _, err := StoreRuleArtifactBundle(context.Background(), RuleArtifactBundleInsert{
				DeviceID:         deviceID,
				BundleRevision:   parsed.Revision,
				BundleHash:       parsed.BundleHash,
				CompressedSize:   parsed.CompressedSize,
				UncompressedSize: parsed.UncompressedSize,
				FileCount:        parsed.FileCount,
				Files:            parsed.Files,
				ReceivedAtUnix:   at,
				Source:           RuleArtifactBundleSourceCenter,
			}); err != nil {
				t.Fatalf("StoreRuleArtifactBundle: %v", err)
			}
			return parsed
		}
		first, second := store("SecRuleEngine On", 1000), store("SecRuleEngine DetectionOnly", 2000)
		for i, bundle := range []edgeartifactbundle.Parsed{first, second} {
			assignment, err := AssignWAFRuleBundleToDevice(context.Background(), WAFRuleAssignmentUpdate{
				DeviceID:       deviceID,
				BundleRevision: bundle.Revision,
				Reason:         "assignment " + strconv.Itoa(i+1),
				AssignedBy:     "tester",
				AssignedAtUnix: int64(1000 * (i + 1)),
			})
			if err != nil {
				t.Fatalf("AssignWAFRuleBundleToDevice %d: %v", i+1, err)
			}
			if assignment.BundleRevision != bundle.Revision || assignment.Reason != "assignment "+strconv.Itoa(i+1) || assignment.DispatchedAtUnix != 0 {
				t.Fatalf("assignment %d was not replaced: %+v", i+1, assignment)
			}
		}
		report := func(state, apply string, at int64) {
			t.Helper()
			if err := UpsertWAFRuleApplyStatus(context.Background(), WAFRuleApplyStatusRecord{
				DeviceID:              deviceID,
				DesiredBundleRevision: first.Revision,
				LocalBundleRevision:   first.Revision,
				ApplyState:            state,
				ApplyError:            apply,
				UpdatedAtUnix:         at,
			}); err != nil {
				t.Fatalf("UpsertWAFRuleApplyStatus %s: %v", state, err)
			}
		}
		check := func(state, apply string, appliedAt int64) {
			t.Helper()
			view, err := WAFRulesDeploymentForDevice(context.Background(), deviceID)
			if err != nil {
				t.Fatalf("WAFRulesDeploymentForDevice: %v", err)
			}
			for _, bundle := range view.Bundles {
				if bundle.BundleRevision != first.Revision {
					continue
				}
				if bundle.ApplyState != state || bundle.ApplyError != apply || bundle.AppliedAtUnix != appliedAt {
					t.Fatalf("history state=%q error=%q applied_at=%d want %q %q %d", bundle.ApplyState, bundle.ApplyError, bundle.AppliedAtUnix, state, apply, appliedAt)
				}
				return
			}
			t.Fatalf("bundle %s is not in the history: %+v", first.Revision, view.Bundles)
		}
		report("applied", "", 3000)
		check("applied", "", 3000)
		report("failed", "refused", 4000)
		check("failed", "refused", 3000)
		report("applied", "", 5000)
		check("applied", "", 5000)
	})
}

// Several status calls and rule requests of one device run at the same time,
// as a Gateway that retries does. Every one of them must succeed: the upserts
// and the delete-then-insert of the inventory must not deadlock or fail on a
// duplicate. Each request writes other values: at the repeatable read level of
// MySQL, a request that writes the values another request has just committed
// does not read that row back.
func TestCenterDeviceReportsAndRuleRequestsRunConcurrently(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "concurrent-device", "key-1", "nonce-concurrent", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	deviceID := fixture.Request.DeviceID
	if _, err := BootstrapApprovedDevice(context.Background(), BootstrapApprovedDeviceInput{
		DeviceID:                   deviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyPEM:               string(publicKeyPEM),
		PublicKeyFingerprintSHA256: fixture.Fingerprint,
		Actor:                      "test",
	}); err != nil {
		t.Fatalf("BootstrapApprovedDevice: %v", err)
	}
	bundle, err := BuildProxyRuleBundleForDevice(context.Background(), ProxyRuleBundleBuild{
		DeviceID:        deviceID,
		Raw:             `{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}]}`,
		SourceProxyETag: "proxy:1:a",
	})
	if err != nil {
		t.Fatalf("BuildProxyRuleBundleForDevice: %v", err)
	}
	inventory := DeviceRuntimeInventory{
		RuntimeRole: "gateway",
		OS:          "linux",
		Arch:        "amd64",
		RuntimeInventory: []DeviceRuntimeSummary{
			{RuntimeFamily: "php-fpm", RuntimeID: "php83", DisplayName: "PHP 8.3", DetectedVersion: "8.3.30", Source: "bundled", Available: true},
			{RuntimeFamily: "psgi", RuntimeID: "perl540", DisplayName: "Perl 5.40", DetectedVersion: "5.40.0", Source: "bundled", Available: true},
		},
	}

	const workers, rounds = 6, 15
	start := make(chan struct{})
	errs := make(chan error, workers*rounds*3)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			for i := 0; i < rounds; i++ {
				at := time.Now().UTC().Unix()
				if err := TouchApprovedDeviceHeartbeat(context.Background(), deviceID, at, inventory); err != nil {
					errs <- fmt.Errorf("heartbeat: %w", err)
				}
				if err := UpsertProxyRuleApplyStatus(context.Background(), ProxyRuleApplyStatusRecord{
					DeviceID:              deviceID,
					DesiredBundleRevision: bundle.BundleRevision,
					LocalProxyETag:        "proxy:1:x",
					ApplyState:            "applied",
					UpdatedAtUnix:         at,
				}); err != nil {
					errs <- fmt.Errorf("apply status: %w", err)
				}
				if _, err := AssignProxyRuleBundleToDevice(context.Background(), ProxyRuleAssignmentUpdate{
					DeviceID:       deviceID,
					BundleRevision: bundle.BundleRevision,
					Reason:         fmt.Sprintf("worker %d round %d", w, i),
					AssignedBy:     "tester",
				}); err != nil {
					errs <- fmt.Errorf("assign: %w", err)
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent request failed: %v", err)
	}
}

func TestCenterWAFRuleArtifactUploadRequiredForMissingBundle(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "waf-rule-missing-device", "key-1", "nonce-waf-rule-missing", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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
	configRequired, err := DeviceConfigSnapshotUploadRequiredForDevice(context.Background(), fixture.Request.DeviceID)
	if err != nil {
		t.Fatalf("DeviceConfigSnapshotUploadRequiredForDevice missing: %v", err)
	}
	if !configRequired {
		t.Fatal("missing config snapshot should require upload")
	}

	build, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: "rules/tukuyomi.conf", Kind: "base", ETag: "rule-etag-current", Body: []byte("SecRuleEngine On\n")},
	}, time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build WAF bundle: %v", err)
	}
	builder := edgeconfigsnapshot.New(fixture.Request.DeviceID, fixture.Request.KeyID, "test-build", "go-test")
	builder.AddValueDomain("waf_rule_assets", "waf-rule-assets:1:current", map[string]any{
		"bundle_revision": build.Revision,
		"assets": []map[string]any{
			{
				"path":       "rules/tukuyomi.conf",
				"kind":       "base",
				"etag":       "rule-etag-current",
				"disabled":   false,
				"size_bytes": len("SecRuleEngine On\n"),
			},
		},
	})
	snapshot, err := builder.Build()
	if err != nil {
		t.Fatalf("build config snapshot: %v", err)
	}
	if _, err := StoreDeviceConfigSnapshot(context.Background(), DeviceConfigSnapshotInsert{
		DeviceID:       fixture.Request.DeviceID,
		Revision:       snapshot.Revision,
		PayloadHash:    snapshot.PayloadHash,
		PayloadJSON:    snapshot.PayloadRaw,
		ReceivedAtUnix: time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatalf("StoreDeviceConfigSnapshot: %v", err)
	}
	configRequired, err = DeviceConfigSnapshotUploadRequiredForDevice(context.Background(), fixture.Request.DeviceID)
	if err != nil {
		t.Fatalf("DeviceConfigSnapshotUploadRequiredForDevice stored: %v", err)
	}
	if configRequired {
		t.Fatal("stored config snapshot should not require upload")
	}

	required, err := WAFRuleArtifactUploadRequiredForDevice(context.Background(), fixture.Request.DeviceID)
	if err != nil {
		t.Fatalf("WAFRuleArtifactUploadRequiredForDevice missing: %v", err)
	}
	if !required {
		t.Fatal("missing current WAF bundle should require upload")
	}

	parsed, err := edgeartifactbundle.Parse(build.Compressed)
	if err != nil {
		t.Fatalf("parse WAF bundle: %v", err)
	}
	if _, err := StoreRuleArtifactBundle(context.Background(), RuleArtifactBundleInsert{
		DeviceID:         fixture.Request.DeviceID,
		BundleRevision:   parsed.Revision,
		BundleHash:       parsed.BundleHash,
		CompressedSize:   parsed.CompressedSize,
		UncompressedSize: parsed.UncompressedSize,
		FileCount:        parsed.FileCount,
		Files:            parsed.Files,
		ReceivedAtUnix:   time.Now().UTC().Unix(),
		Source:           RuleArtifactBundleSourceGateway,
	}); err != nil {
		t.Fatalf("StoreRuleArtifactBundle: %v", err)
	}
	required, err = WAFRuleArtifactUploadRequiredForDevice(context.Background(), fixture.Request.DeviceID)
	if err != nil {
		t.Fatalf("WAFRuleArtifactUploadRequiredForDevice stored: %v", err)
	}
	if required {
		t.Fatal("stored current WAF bundle should not require upload")
	}
}

func TestCenterWAFRuleBundleImportZipPreservesLogicalPaths(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "waf-rule-upload-device", "key-1", "nonce-waf-upload", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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

	currentBuild, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: "rules/tukuyomi.conf", Kind: "base", ETag: "rule-etag-current", Body: []byte("SecRuleEngine On\n")},
	}, time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build current WAF bundle: %v", err)
	}
	builder := edgeconfigsnapshot.New(fixture.Request.DeviceID, fixture.Request.KeyID, "test-build", "go-test")
	builder.AddValueDomain("waf_rule_assets", "waf-rule-assets:1:current", map[string]any{
		"bundle_revision": currentBuild.Revision,
		"assets": []map[string]any{
			{"path": "rules/tukuyomi.conf", "kind": "base", "etag": "rule-etag-current", "disabled": false, "size_bytes": len("SecRuleEngine On\n")},
		},
	})
	snapshot, err := builder.Build()
	if err != nil {
		t.Fatalf("build config snapshot: %v", err)
	}
	if _, err := StoreDeviceConfigSnapshot(context.Background(), DeviceConfigSnapshotInsert{
		DeviceID:       fixture.Request.DeviceID,
		Revision:       snapshot.Revision,
		PayloadHash:    snapshot.PayloadHash,
		PayloadJSON:    snapshot.PayloadRaw,
		ReceivedAtUnix: time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatalf("StoreDeviceConfigSnapshot: %v", err)
	}

	upload := operatorWAFZipForTest(t, map[string][]byte{
		"waf-rules/waf-rules/rules/tukuyomi.conf":                             []byte("SecRuleEngine DetectionOnly\n"),
		"waf-rules/waf-rules/rules/crs/rules/REQUEST-901-INITIALIZATION.conf": []byte("SecRule ARGS \"@rx test\" \"id:901000,phase:1,pass\"\n"),
		"waf-rules/waf-rules/rules/crs/rules/REQUEST-901.conf.example":        []byte("# example rule\n"),
		"waf-rules/waf-rules/rules/crs/data/unicode.mapping":                  []byte("ff01:21\n"),
		"waf-rules/waf-rules/data/coraza-support.data":                        []byte("support\n"),
	})
	imported, err := ImportWAFRuleBundleForDevice(context.Background(), WAFRuleBundleImport{
		DeviceID: fixture.Request.DeviceID,
		Archive:  upload,
		Assign:   true,
		Reason:   "test upload",
		Actor:    "tester",
	})
	if err != nil {
		t.Fatalf("ImportWAFRuleBundleForDevice: %v", err)
	}
	if !imported.Stored || imported.Assignment == nil || imported.Assignment.BaseBundleRevision != currentBuild.Revision {
		t.Fatalf("import result unexpected: %+v current=%s", imported, currentBuild.Revision)
	}
	if imported.Bundle.Source != RuleArtifactBundleSourceCenter {
		t.Fatalf("imported source=%q want %q", imported.Bundle.Source, RuleArtifactBundleSourceCenter)
	}
	if len(imported.StrippedRootPrefixes) != 2 ||
		imported.StrippedRootPrefixes[0] != "waf-rules" ||
		imported.StrippedRootPrefixes[1] != "waf-rules" {
		t.Fatalf("stripped roots=%v want two waf-rules wrappers", imported.StrippedRootPrefixes)
	}

	detail, err := LoadWAFRuleBundleForDevice(context.Background(), fixture.Request.DeviceID, imported.Bundle.BundleRevision)
	if err != nil {
		t.Fatalf("LoadWAFRuleBundleForDevice: %v", err)
	}
	filesByPath := map[string]WAFRuleBundleFileRecord{}
	for _, file := range detail.Files {
		filesByPath[file.Path] = file
	}
	for _, path := range []string{
		"rules/tukuyomi.conf",
		"rules/crs/rules/REQUEST-901-INITIALIZATION.conf",
		"rules/crs/rules/REQUEST-901.conf.example",
		"rules/crs/data/unicode.mapping",
		"data/coraza-support.data",
	} {
		if _, ok := filesByPath[path]; !ok {
			t.Fatalf("imported bundle missing %s: %+v", path, detail.Files)
		}
	}
	if filesByPath["rules/crs/data/unicode.mapping"].Kind != "crs_asset" ||
		filesByPath["rules/crs/rules/REQUEST-901.conf.example"].Kind != "crs_asset" ||
		filesByPath["data/coraza-support.data"].Kind != "crs_asset" {
		t.Fatalf("CRS support/example files not kept as CRS assets: %+v", detail.Files)
	}

	adminDownloaded, adminBody, err := DownloadWAFRuleBundleForDevice(context.Background(), fixture.Request.DeviceID, imported.Bundle.BundleRevision)
	if err != nil {
		t.Fatalf("DownloadWAFRuleBundleForDevice: %v", err)
	}
	adminZip, err := zip.NewReader(bytes.NewReader(adminBody), int64(len(adminBody)))
	if err != nil {
		t.Fatalf("open admin-downloaded WAF zip: %v", err)
	}
	adminZipNames := map[string]struct{}{}
	for _, file := range adminZip.File {
		adminZipNames[file.Name] = struct{}{}
	}
	if adminDownloaded.BundleRevision != imported.Bundle.BundleRevision {
		t.Fatalf("admin downloaded revision=%s want %s", adminDownloaded.BundleRevision, imported.Bundle.BundleRevision)
	}
	if _, ok := adminZipNames["rules/crs/data/unicode.mapping"]; !ok {
		t.Fatalf("admin zip missing logical data path: %v", adminZipNames)
	}
	if _, ok := adminZipNames["_tukuyomi/manifest.json"]; !ok {
		t.Fatalf("admin zip missing manifest: %v", adminZipNames)
	}

	pending, err := PendingWAFRuleAssignmentForDevice(context.Background(), fixture.Request.DeviceID, time.Now().UTC().Unix())
	if err != nil {
		t.Fatalf("PendingWAFRuleAssignmentForDevice: %v", err)
	}
	if pending == nil || pending.BundleRevision != imported.Bundle.BundleRevision || pending.FileCount != 5 {
		t.Fatalf("pending assignment mismatch: %+v imported=%+v", pending, imported)
	}
	downloaded, body, err := WAFRuleArtifactDownloadForDevice(context.Background(), fixture.Request.DeviceID, imported.Bundle.BundleRevision)
	if err != nil {
		t.Fatalf("WAFRuleArtifactDownloadForDevice: %v", err)
	}
	reparsed, err := edgeartifactbundle.Parse(body)
	if err != nil {
		t.Fatalf("parse downloaded Gateway WAF artifact: %v", err)
	}
	if downloaded.BundleRevision != imported.Bundle.BundleRevision || reparsed.Revision != imported.Bundle.BundleRevision {
		t.Fatalf("Gateway artifact mismatch: downloaded=%+v reparsed=%+v imported=%+v", downloaded, reparsed, imported)
	}
}

func TestStoreRuleArtifactBundlePromotesGatewayDuplicateToCenter(t *testing.T) {
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "waf-rule-promote-device", "key-1", "nonce-waf-promote", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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

	built, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: "rules/tukuyomi.conf", Kind: "base", ETag: "same", Body: []byte("SecRuleEngine DetectionOnly\n")},
	}, time.Unix(4000, 0).UTC())
	if err != nil {
		t.Fatalf("build WAF bundle: %v", err)
	}
	parsed, err := edgeartifactbundle.Parse(built.Compressed)
	if err != nil {
		t.Fatalf("parse WAF bundle: %v", err)
	}
	gatewayStored, err := StoreRuleArtifactBundle(context.Background(), RuleArtifactBundleInsert{
		DeviceID:         fixture.Request.DeviceID,
		BundleRevision:   parsed.Revision,
		BundleHash:       parsed.BundleHash,
		CompressedSize:   parsed.CompressedSize,
		UncompressedSize: parsed.UncompressedSize,
		FileCount:        parsed.FileCount,
		Files:            parsed.Files,
		ReceivedAtUnix:   time.Now().UTC().Unix(),
		Source:           RuleArtifactBundleSourceGateway,
	})
	if err != nil {
		t.Fatalf("StoreRuleArtifactBundle gateway source: %v", err)
	}
	if !gatewayStored.Stored || gatewayStored.Source != RuleArtifactBundleSourceGateway {
		t.Fatalf("gateway store mismatch: %+v", gatewayStored)
	}
	centerStored, err := StoreRuleArtifactBundle(context.Background(), RuleArtifactBundleInsert{
		DeviceID:         fixture.Request.DeviceID,
		BundleRevision:   parsed.Revision,
		BundleHash:       parsed.BundleHash,
		CompressedSize:   parsed.CompressedSize,
		UncompressedSize: parsed.UncompressedSize,
		FileCount:        parsed.FileCount,
		Files:            parsed.Files,
		ReceivedAtUnix:   time.Now().UTC().Unix(),
		Source:           RuleArtifactBundleSourceCenter,
	})
	if err != nil {
		t.Fatalf("StoreRuleArtifactBundle center duplicate: %v", err)
	}
	if centerStored.Stored || centerStored.Source != RuleArtifactBundleSourceCenter {
		t.Fatalf("center duplicate should promote source without inserting: %+v", centerStored)
	}
	view, err := WAFRulesDeploymentForDevice(context.Background(), fixture.Request.DeviceID)
	if err != nil {
		t.Fatalf("WAFRulesDeploymentForDevice: %v", err)
	}
	if len(view.Bundles) != 1 || view.Bundles[0].BundleRevision != parsed.Revision || view.Bundles[0].Source != RuleArtifactBundleSourceCenter {
		t.Fatalf("promoted bundle missing from saved bundles: %+v", view.Bundles)
	}
}

func TestCenterDeviceEnrollmentApprovalFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if created, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	} else if !created {
		t.Fatal("bootstrap admin was not created")
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}

	engine, err := NewEngine(RuntimeConfig{
		APIBasePath: "/center-api",
		UIBasePath:  "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cookies, csrfCookie := loginCenterForTest(t, engine)
	expiredTokenResp := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens", `{"label":"expired","expires_at_unix":1}`, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if expiredTokenResp.Code != http.StatusBadRequest {
		t.Fatalf("expired token code=%d body=%s", expiredTokenResp.Code, expiredTokenResp.Body.String())
	}

	defaultTokenResp := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens", `{"label":"default max uses"}`, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if defaultTokenResp.Code != http.StatusCreated {
		t.Fatalf("create default token code=%d body=%s", defaultTokenResp.Code, defaultTokenResp.Body.String())
	}
	var defaultToken struct {
		Record EnrollmentTokenRecord `json:"record"`
	}
	if err := json.Unmarshal(defaultTokenResp.Body.Bytes(), &defaultToken); err != nil {
		t.Fatalf("decode default token response: %v body=%s", err, defaultTokenResp.Body.String())
	}
	if defaultToken.Record.MaxUses != EnrollmentTokenDefaultMaxUses {
		t.Fatalf("default token max uses=%d want=%d", defaultToken.Record.MaxUses, EnrollmentTokenDefaultMaxUses)
	}

	tokenResp := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens", `{"label":"factory batch","max_uses":5}`, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if tokenResp.Code != http.StatusCreated {
		t.Fatalf("create token code=%d body=%s", tokenResp.Code, tokenResp.Body.String())
	}
	var createdToken struct {
		Token  string                `json:"token"`
		Record EnrollmentTokenRecord `json:"record"`
	}
	if err := json.Unmarshal(tokenResp.Body.Bytes(), &createdToken); err != nil {
		t.Fatalf("decode token response: %v body=%s", err, tokenResp.Body.String())
	}
	if createdToken.Token == "" || createdToken.Record.TokenID <= 0 || createdToken.Record.UseCount != 0 {
		t.Fatalf("unexpected created token: %+v", createdToken)
	}

	revokedTokenResp := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens", `{"label":"revoked","max_uses":1}`, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if revokedTokenResp.Code != http.StatusCreated {
		t.Fatalf("create revoked token code=%d body=%s", revokedTokenResp.Code, revokedTokenResp.Body.String())
	}
	var revokedToken struct {
		Token  string                `json:"token"`
		Record EnrollmentTokenRecord `json:"record"`
	}
	if err := json.Unmarshal(revokedTokenResp.Body.Bytes(), &revokedToken); err != nil {
		t.Fatalf("decode revoked token response: %v body=%s", err, revokedTokenResp.Body.String())
	}
	revoke := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens/"+strconv.FormatInt(revokedToken.Record.TokenID, 10)+"/revoke", "", map[string]string{
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if revoke.Code != http.StatusOK {
		t.Fatalf("revoke token code=%d body=%s", revoke.Code, revoke.Body.String())
	}

	rejectedEnrollment := signedEnrollmentForTest(t, "edge-device-revoked", "key-1", "nonce-revoked", time.Now().UTC())
	rejectedEnrollmentBody, err := json.Marshal(rejectedEnrollment)
	if err != nil {
		t.Fatalf("marshal rejected enrollment: %v", err)
	}
	revokedEnroll := performRequest(engine, http.MethodPost, "/v1/enroll", string(rejectedEnrollmentBody), map[string]string{
		"Content-Type":       "application/json",
		"X-Enrollment-Token": revokedToken.Token,
	})
	if revokedEnroll.Code != http.StatusForbidden {
		t.Fatalf("revoked enroll code=%d body=%s", revokedEnroll.Code, revokedEnroll.Body.String())
	}

	pendingTokenResp := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens", `{"label":"pending revoked","max_uses":1}`, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if pendingTokenResp.Code != http.StatusCreated {
		t.Fatalf("create pending token code=%d body=%s", pendingTokenResp.Code, pendingTokenResp.Body.String())
	}
	var pendingToken struct {
		Token  string                `json:"token"`
		Record EnrollmentTokenRecord `json:"record"`
	}
	if err := json.Unmarshal(pendingTokenResp.Body.Bytes(), &pendingToken); err != nil {
		t.Fatalf("decode pending token response: %v body=%s", err, pendingTokenResp.Body.String())
	}
	pendingRevokedFixture := signedEnrollmentFixtureForTest(t, "edge-device-pending-revoked", "key-1", "nonce-pending-revoked", time.Now().UTC())
	pendingRevokedBody, err := json.Marshal(pendingRevokedFixture.Request)
	if err != nil {
		t.Fatalf("marshal pending revoked enrollment: %v", err)
	}
	pendingRevokedEnroll := performRequest(engine, http.MethodPost, "/v1/enroll", string(pendingRevokedBody), map[string]string{
		"Content-Type":       "application/json",
		"X-Enrollment-Token": pendingToken.Token,
	})
	if pendingRevokedEnroll.Code != http.StatusAccepted {
		t.Fatalf("pending revoked enroll code=%d body=%s", pendingRevokedEnroll.Code, pendingRevokedEnroll.Body.String())
	}
	revokePendingToken := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens/"+strconv.FormatInt(pendingToken.Record.TokenID, 10)+"/revoke", "", map[string]string{
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if revokePendingToken.Code != http.StatusOK {
		t.Fatalf("revoke pending token code=%d body=%s", revokePendingToken.Code, revokePendingToken.Body.String())
	}
	rejectedStatusReq := signedDeviceStatusForTest(t, pendingRevokedFixture, "nonce-status-rejected", time.Now().UTC())
	rejectedStatusBody, err := json.Marshal(rejectedStatusReq)
	if err != nil {
		t.Fatalf("marshal rejected status: %v", err)
	}
	rejectedStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(rejectedStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if rejectedStatus.Code != http.StatusOK {
		t.Fatalf("rejected status code=%d body=%s", rejectedStatus.Code, rejectedStatus.Body.String())
	}
	if !strings.Contains(rejectedStatus.Body.String(), `"status":"rejected"`) {
		t.Fatalf("rejected status body=%s", rejectedStatus.Body.String())
	}

	enrollmentFixture := signedEnrollmentFixtureForTest(t, "edge-device-1", "key-1", "nonce-12345678", time.Now().UTC())
	enrollmentBody, err := json.Marshal(enrollmentFixture.Request)
	if err != nil {
		t.Fatalf("marshal enrollment: %v", err)
	}
	missingTokenEnroll := performRequest(engine, http.MethodPost, "/v1/enroll", string(enrollmentBody), map[string]string{
		"Content-Type": "application/json",
	})
	if missingTokenEnroll.Code != http.StatusUnauthorized {
		t.Fatalf("missing token enroll code=%d body=%s", missingTokenEnroll.Code, missingTokenEnroll.Body.String())
	}
	enroll := performRequest(engine, http.MethodPost, "/v1/enroll", string(enrollmentBody), map[string]string{
		"Content-Type":       "application/json",
		"X-Enrollment-Token": createdToken.Token,
	})
	if enroll.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", enroll.Code, enroll.Body.String())
	}
	var enrollResp struct {
		Status       string `json:"status"`
		EnrollmentID int64  `json:"enrollment_id"`
	}
	if err := json.Unmarshal(enroll.Body.Bytes(), &enrollResp); err != nil {
		t.Fatalf("decode enroll response: %v body=%s", err, enroll.Body.String())
	}
	if enrollResp.Status != EnrollmentStatusPending || enrollResp.EnrollmentID <= 0 {
		t.Fatalf("unexpected enroll response: %+v", enrollResp)
	}

	replay := performRequest(engine, http.MethodPost, "/v1/enroll", string(enrollmentBody), map[string]string{
		"Content-Type":       "application/json",
		"X-Enrollment-Token": createdToken.Token,
	})
	if replay.Code != http.StatusConflict {
		t.Fatalf("replay code=%d body=%s", replay.Code, replay.Body.String())
	}

	pendingStatusReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-pending", time.Now().UTC())
	pendingStatusBody, err := json.Marshal(pendingStatusReq)
	if err != nil {
		t.Fatalf("marshal pending status: %v", err)
	}
	pendingStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(pendingStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if pendingStatus.Code != http.StatusOK {
		t.Fatalf("pending status code=%d body=%s", pendingStatus.Code, pendingStatus.Body.String())
	}
	if !strings.Contains(pendingStatus.Body.String(), `"status":"pending"`) {
		t.Fatalf("pending status body=%s", pendingStatus.Body.String())
	}

	tokens := performRequestWithCookies(engine, http.MethodGet, "/center-api/enrollment-tokens", "", nil, cookies)
	if tokens.Code != http.StatusOK {
		t.Fatalf("list tokens code=%d body=%s", tokens.Code, tokens.Body.String())
	}
	if !strings.Contains(tokens.Body.String(), `"use_count":1`) || !strings.Contains(tokens.Body.String(), `"status":"revoked"`) {
		t.Fatalf("token list missing use/revoke state: %s", tokens.Body.String())
	}

	before := performRequestWithCookies(engine, http.MethodGet, "/center-api/status", "", nil, cookies)
	if before.Code != http.StatusOK {
		t.Fatalf("status before code=%d body=%s", before.Code, before.Body.String())
	}
	countsBefore := decodeCenterStatusForTest(t, before.Body.Bytes())
	if countsBefore.PendingEnrollments != 1 || countsBefore.ApprovedDevices != 0 || countsBefore.TotalDevices != 0 {
		t.Fatalf("unexpected counts before approve: %+v", countsBefore)
	}

	list := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/enrollments?status=pending", "", nil, cookies)
	if list.Code != http.StatusOK {
		t.Fatalf("list code=%d body=%s", list.Code, list.Body.String())
	}
	if !strings.Contains(list.Body.String(), "edge-device-1") {
		t.Fatalf("pending list missing device: %s", list.Body.String())
	}
	if !strings.Contains(list.Body.String(), `"enrollment_token_id":`+strconv.FormatInt(createdToken.Record.TokenID, 10)) {
		t.Fatalf("pending list missing linked enrollment token id: %s", list.Body.String())
	}

	approve := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/enrollments/"+strconv.FormatInt(enrollResp.EnrollmentID, 10)+"/approve",
		"",
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if approve.Code != http.StatusOK {
		t.Fatalf("approve code=%d body=%s", approve.Code, approve.Body.String())
	}

	legacyPlatformStatusReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-platform-compat", time.Now().UTC())
	legacyPlatformStatusReq.RuntimeDeploymentSupported = false
	legacyPlatformStatusReq.RuntimeInventory = nil
	legacyPlatformStatusReq.BodyHash = platformDeviceStatusBodyHash(legacyPlatformStatusReq)
	legacyPlatformStatusReq.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(enrollmentFixture.PrivateKey, []byte(signedEnvelopeMessage(legacyPlatformStatusReq.DeviceID, legacyPlatformStatusReq.KeyID, legacyPlatformStatusReq.Timestamp, legacyPlatformStatusReq.Nonce, legacyPlatformStatusReq.BodyHash))))
	legacyPlatformStatusBody, err := json.Marshal(legacyPlatformStatusReq)
	if err != nil {
		t.Fatalf("marshal legacy platform status: %v", err)
	}
	legacyPlatformStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(legacyPlatformStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if legacyPlatformStatus.Code != http.StatusOK {
		t.Fatalf("legacy platform status code=%d body=%s", legacyPlatformStatus.Code, legacyPlatformStatus.Body.String())
	}

	approvedStatusReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-approved", time.Now().UTC())
	approvedStatusBody, err := json.Marshal(approvedStatusReq)
	if err != nil {
		t.Fatalf("marshal approved status: %v", err)
	}
	approvedStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(approvedStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if approvedStatus.Code != http.StatusOK {
		t.Fatalf("approved status code=%d body=%s", approvedStatus.Code, approvedStatus.Body.String())
	}
	if !strings.Contains(approvedStatus.Body.String(), `"status":"approved"`) {
		t.Fatalf("approved status body=%s", approvedStatus.Body.String())
	}

	runtimeArtifact, err := runtimeartifactbundle.BuildBundle(runtimeartifactbundle.BuildInput{
		RuntimeFamily:   runtimeartifactbundle.RuntimeFamilyPHPFPM,
		RuntimeID:       "php83",
		DisplayName:     "PHP 8.3",
		DetectedVersion: "8.3.30",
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
				Body:        []byte(`{"runtime_id":"php83","display_name":"PHP 8.3","detected_version":"8.3.30","source":"bundled"}`),
			},
			{ArchivePath: "modules.json", FileKind: "metadata", Mode: 0o644, Body: []byte(`["core","date"]`)},
			{ArchivePath: "php-fpm", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "php", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "rootfs/usr/local/sbin/php-fpm", FileKind: "rootfs", Mode: 0o755, Body: []byte("php-fpm-binary")},
			{ArchivePath: "rootfs/usr/bin/php", FileKind: "rootfs", Mode: 0o755, Body: []byte("php-binary")},
			{ArchivePath: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", FileKind: "rootfs", Mode: 0o755, Body: []byte("loader")},
		},
	})
	if err != nil {
		t.Fatalf("build runtime artifact: %v", err)
	}
	artifactRevision := runtimeArtifact.Revision
	importRuntime := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/runtime-artifacts/import",
		`{"artifact_b64":"`+base64.StdEncoding.EncodeToString(runtimeArtifact.Compressed)+`"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if importRuntime.Code != http.StatusCreated {
		t.Fatalf("import runtime artifact code=%d body=%s", importRuntime.Code, importRuntime.Body.String())
	}
	if !strings.Contains(importRuntime.Body.String(), `"artifact_revision":"`+artifactRevision+`"`) ||
		!strings.Contains(importRuntime.Body.String(), `"storage_state":"stored"`) {
		t.Fatalf("runtime artifact import response unexpected: %s", importRuntime.Body.String())
	}
	runtimeDeployment := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/edge-device-1/runtime-deployment", "", nil, cookies)
	if runtimeDeployment.Code != http.StatusOK {
		t.Fatalf("runtime deployment code=%d body=%s", runtimeDeployment.Code, runtimeDeployment.Body.String())
	}
	if !strings.Contains(runtimeDeployment.Body.String(), `"artifact_revision":"`+artifactRevision+`"`) ||
		!strings.Contains(runtimeDeployment.Body.String(), `"storage_state":"stored"`) {
		t.Fatalf("runtime deployment missing compatible artifact: %s", runtimeDeployment.Body.String())
	}
	assignRuntime := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/edge-device-1/runtime-assignments",
		`{"runtime_family":"php-fpm","runtime_id":"php83","artifact_revision":"`+artifactRevision+`","reason":"test assignment"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if assignRuntime.Code != http.StatusOK {
		t.Fatalf("assign runtime code=%d body=%s", assignRuntime.Code, assignRuntime.Body.String())
	}
	if !strings.Contains(assignRuntime.Body.String(), `"desired_artifact_revision":"`+artifactRevision+`"`) {
		t.Fatalf("assign runtime response missing revision: %s", assignRuntime.Body.String())
	}
	assignedStatusReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-assigned", time.Now().UTC())
	assignedStatusBody, err := json.Marshal(assignedStatusReq)
	if err != nil {
		t.Fatalf("marshal assigned status: %v", err)
	}
	assignedStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(assignedStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if assignedStatus.Code != http.StatusOK {
		t.Fatalf("assigned status code=%d body=%s", assignedStatus.Code, assignedStatus.Body.String())
	}
	if !strings.Contains(assignedStatus.Body.String(), `"runtime_assignments"`) ||
		!strings.Contains(assignedStatus.Body.String(), `"artifact_revision":"`+artifactRevision+`"`) {
		t.Fatalf("assigned status missing runtime assignment: %s", assignedStatus.Body.String())
	}
	dispatchedDeployment := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/edge-device-1/runtime-deployment", "", nil, cookies)
	if dispatchedDeployment.Code != http.StatusOK {
		t.Fatalf("dispatched deployment code=%d body=%s", dispatchedDeployment.Code, dispatchedDeployment.Body.String())
	}
	var dispatchedView RuntimeDeploymentView
	if err := json.Unmarshal(dispatchedDeployment.Body.Bytes(), &dispatchedView); err != nil {
		t.Fatalf("decode dispatched deployment: %v body=%s", err, dispatchedDeployment.Body.String())
	}
	if len(dispatchedView.Assignments) != 0 {
		t.Fatalf("dispatched assignment must be hidden from pending queue: %+v", dispatchedView.Assignments)
	}
	clearDispatched := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/edge-device-1/runtime-assignments/clear",
		`{"runtime_family":"php-fpm","runtime_id":"php83"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if clearDispatched.Code != http.StatusConflict {
		t.Fatalf("clear dispatched runtime code=%d body=%s", clearDispatched.Code, clearDispatched.Body.String())
	}
	downloadRuntimeReq := signedRuntimeArtifactDownloadForTest(t, enrollmentFixture, "nonce-runtime-download", time.Now().UTC(), runtimeArtifact)
	downloadRuntimeBody, err := json.Marshal(downloadRuntimeReq)
	if err != nil {
		t.Fatalf("marshal runtime download: %v", err)
	}
	downloadRuntime := performRequest(
		engine,
		http.MethodPost,
		"/v1/runtime-artifact-download",
		string(downloadRuntimeBody),
		map[string]string{"Content-Type": "application/json"},
	)
	if downloadRuntime.Code != http.StatusOK {
		t.Fatalf("download runtime code=%d body=%s", downloadRuntime.Code, downloadRuntime.Body.String())
	}
	if !bytes.Equal(downloadRuntime.Body.Bytes(), runtimeArtifact.Compressed) {
		t.Fatalf("download runtime body mismatch")
	}
	if downloadRuntime.Header().Get("X-Tukuyomi-Runtime-Artifact-Revision") != artifactRevision ||
		downloadRuntime.Header().Get("X-Tukuyomi-Runtime-Artifact-Hash") != runtimeArtifact.ArtifactHash ||
		!strings.Contains(downloadRuntime.Header().Get("Content-Disposition"), "php83-"+artifactRevision[:12]+".tar.gz") {
		t.Fatalf("download runtime headers unexpected: %v", downloadRuntime.Header())
	}
	psgiRuntimeArtifact, err := psgiRuntimeArtifactBundleForStoreTest("perl540", time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatalf("build psgi runtime artifact: %v", err)
	}
	importPSGIRuntime := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/runtime-artifacts/import",
		`{"artifact_b64":"`+base64.StdEncoding.EncodeToString(psgiRuntimeArtifact.Compressed)+`"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if importPSGIRuntime.Code != http.StatusCreated {
		t.Fatalf("import psgi runtime artifact code=%d body=%s", importPSGIRuntime.Code, importPSGIRuntime.Body.String())
	}
	assignPSGIRuntime := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/edge-device-1/runtime-assignments",
		`{"runtime_family":"psgi","runtime_id":"perl540","artifact_revision":"`+psgiRuntimeArtifact.Revision+`","reason":"test psgi assignment"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if assignPSGIRuntime.Code != http.StatusOK {
		t.Fatalf("assign psgi runtime code=%d body=%s", assignPSGIRuntime.Code, assignPSGIRuntime.Body.String())
	}
	downloadPSGIRuntimeReq := signedRuntimeArtifactDownloadForTest(t, enrollmentFixture, "nonce-runtime-download-psgi", time.Now().UTC(), psgiRuntimeArtifact)
	downloadPSGIRuntimeBody, err := json.Marshal(downloadPSGIRuntimeReq)
	if err != nil {
		t.Fatalf("marshal psgi runtime download: %v", err)
	}
	downloadPSGIRuntime := performRequest(
		engine,
		http.MethodPost,
		"/v1/runtime-artifact-download",
		string(downloadPSGIRuntimeBody),
		map[string]string{"Content-Type": "application/json"},
	)
	if downloadPSGIRuntime.Code != http.StatusOK {
		t.Fatalf("download psgi runtime code=%d body=%s", downloadPSGIRuntime.Code, downloadPSGIRuntime.Body.String())
	}
	if downloadPSGIRuntime.Header().Get("X-Tukuyomi-Runtime-Family") != RuntimeFamilyPSGI ||
		downloadPSGIRuntime.Header().Get("X-Tukuyomi-Runtime-ID") != "perl540" {
		t.Fatalf("download psgi runtime headers unexpected: %v", downloadPSGIRuntime.Header())
	}
	installedStatusReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-installed", time.Now().UTC())
	installedStatusReq.RuntimeInventory[0].Source = "center"
	installedStatusReq.RuntimeInventory[0].ArtifactRevision = artifactRevision
	installedStatusReq.RuntimeInventory[0].ArtifactHash = runtimeArtifact.ArtifactHash
	installedStatusReq.RuntimeInventory[0].ApplyState = "installed"
	installedStatusReq.RuntimeInventory = append(installedStatusReq.RuntimeInventory, DeviceRuntimeSummary{
		RuntimeFamily:    "psgi",
		RuntimeID:        "perl540",
		DisplayName:      "Perl 5.40",
		DetectedVersion:  "v5.40.0",
		Source:           "center",
		Available:        true,
		ModuleCount:      157,
		UsageReported:    true,
		ArtifactRevision: psgiRuntimeArtifact.Revision,
		ArtifactHash:     psgiRuntimeArtifact.ArtifactHash,
		ApplyState:       "installed",
	})
	resignDeviceStatusForTest(t, enrollmentFixture, &installedStatusReq)
	installedStatusBody, err := json.Marshal(installedStatusReq)
	if err != nil {
		t.Fatalf("marshal installed status: %v", err)
	}
	installedStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(installedStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if installedStatus.Code != http.StatusOK {
		t.Fatalf("installed status code=%d body=%s", installedStatus.Code, installedStatus.Body.String())
	}
	if strings.Contains(installedStatus.Body.String(), `"runtime_assignments"`) {
		t.Fatalf("installed status should not return completed assignment: %s", installedStatus.Body.String())
	}
	removeRuntime := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/edge-device-1/runtime-assignments/remove",
		`{"runtime_family":"php-fpm","runtime_id":"php83","reason":"test removal"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if removeRuntime.Code != http.StatusOK {
		t.Fatalf("remove runtime code=%d body=%s", removeRuntime.Code, removeRuntime.Body.String())
	}
	if !strings.Contains(removeRuntime.Body.String(), `"desired_state":"removed"`) {
		t.Fatalf("remove runtime response missing removed state: %s", removeRuntime.Body.String())
	}
	removalStatusReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-removal", time.Now().UTC())
	removalStatusBody, err := json.Marshal(removalStatusReq)
	if err != nil {
		t.Fatalf("marshal removal status: %v", err)
	}
	removalStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(removalStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if removalStatus.Code != http.StatusOK {
		t.Fatalf("removal status code=%d body=%s", removalStatus.Code, removalStatus.Body.String())
	}
	if !strings.Contains(removalStatus.Body.String(), `"desired_state":"removed"`) {
		t.Fatalf("removal status missing runtime removal assignment: %s", removalStatus.Body.String())
	}
	removePSGI := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/edge-device-1/runtime-assignments/remove",
		`{"runtime_family":"psgi","runtime_id":"perl538","reason":"test psgi removal"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if removePSGI.Code != http.StatusOK {
		t.Fatalf("remove psgi code=%d body=%s", removePSGI.Code, removePSGI.Body.String())
	}
	if !strings.Contains(removePSGI.Body.String(), `"runtime_family":"psgi"`) || !strings.Contains(removePSGI.Body.String(), `"desired_state":"removed"`) {
		t.Fatalf("remove psgi response unexpected: %s", removePSGI.Body.String())
	}
	virtualRemovedReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-virtual-removed", time.Now().UTC())
	virtualRemovedReq.RuntimeInventory = []DeviceRuntimeSummary{
		{
			RuntimeFamily: "php-fpm",
			RuntimeID:     "php83",
			Source:        "center",
			Available:     false,
			UsageReported: true,
			ApplyState:    "removed",
		},
		{
			RuntimeFamily: "psgi",
			RuntimeID:     "perl538",
			Source:        "center",
			Available:     false,
			UsageReported: true,
			ApplyState:    "removed",
		},
	}
	virtualRemovedReq.BodyHash = deviceStatusBodyHash(virtualRemovedReq)
	virtualRemovedReq.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(enrollmentFixture.PrivateKey, []byte(signedEnvelopeMessage(virtualRemovedReq.DeviceID, virtualRemovedReq.KeyID, virtualRemovedReq.Timestamp, virtualRemovedReq.Nonce, virtualRemovedReq.BodyHash))))
	virtualRemovedBody, err := json.Marshal(virtualRemovedReq)
	if err != nil {
		t.Fatalf("marshal virtual removed status: %v", err)
	}
	virtualRemovedStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(virtualRemovedBody), map[string]string{
		"Content-Type": "application/json",
	})
	if virtualRemovedStatus.Code != http.StatusOK {
		t.Fatalf("virtual removed status code=%d body=%s", virtualRemovedStatus.Code, virtualRemovedStatus.Body.String())
	}
	virtualRemovedDeployment := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/edge-device-1/runtime-deployment", "", nil, cookies)
	if virtualRemovedDeployment.Code != http.StatusOK {
		t.Fatalf("virtual removed deployment code=%d body=%s", virtualRemovedDeployment.Code, virtualRemovedDeployment.Body.String())
	}
	var virtualRemovedView RuntimeDeploymentView
	if err := json.Unmarshal(virtualRemovedDeployment.Body.Bytes(), &virtualRemovedView); err != nil {
		t.Fatalf("decode virtual removed deployment: %v body=%s", err, virtualRemovedDeployment.Body.String())
	}
	if len(virtualRemovedView.Assignments) != 0 {
		t.Fatalf("completed removal assignments must leave pending queue: %+v", virtualRemovedView.Assignments)
	}
	for _, runtime := range virtualRemovedView.Device.RuntimeInventory {
		if runtime.RuntimeFamily == "psgi" && runtime.RuntimeID == "perl538" {
			t.Fatalf("virtual removed runtime must not remain in runtime inventory: %+v", runtime)
		}
	}
	removedStatusByRuntime := map[string]bool{}
	for _, status := range virtualRemovedView.ApplyStatus {
		if status.ApplyState == "removed" {
			removedStatusByRuntime[status.RuntimeFamily+":"+status.RuntimeID] = true
		}
	}
	if !removedStatusByRuntime["php-fpm:php83"] || !removedStatusByRuntime["psgi:perl538"] {
		t.Fatalf("virtual removed status did not update apply status: %+v", virtualRemovedView.ApplyStatus)
	}
	reassignRuntime := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/edge-device-1/runtime-assignments",
		`{"runtime_family":"php-fpm","runtime_id":"php83","artifact_revision":"`+artifactRevision+`","reason":"test clear before dispatch"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if reassignRuntime.Code != http.StatusOK {
		t.Fatalf("reassign runtime code=%d body=%s", reassignRuntime.Code, reassignRuntime.Body.String())
	}
	clearRuntime := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/edge-device-1/runtime-assignments/clear",
		`{"runtime_family":"php-fpm","runtime_id":"php83"}`,
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if clearRuntime.Code != http.StatusOK {
		t.Fatalf("clear runtime code=%d body=%s", clearRuntime.Code, clearRuntime.Body.String())
	}
	if !strings.Contains(clearRuntime.Body.String(), `"cleared":true`) {
		t.Fatalf("clear runtime response unexpected: %s", clearRuntime.Body.String())
	}
	downloadClearedReq := signedRuntimeArtifactDownloadForTest(t, enrollmentFixture, "nonce-runtime-download-cleared", time.Now().UTC(), runtimeArtifact)
	downloadClearedBody, err := json.Marshal(downloadClearedReq)
	if err != nil {
		t.Fatalf("marshal cleared runtime download: %v", err)
	}
	downloadCleared := performRequest(
		engine,
		http.MethodPost,
		"/v1/runtime-artifact-download",
		string(downloadClearedBody),
		map[string]string{"Content-Type": "application/json"},
	)
	if downloadCleared.Code != http.StatusNotFound {
		t.Fatalf("download cleared runtime code=%d body=%s", downloadCleared.Code, downloadCleared.Body.String())
	}
	restoredStatusReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-restored", time.Now().UTC())
	restoredStatusBody, err := json.Marshal(restoredStatusReq)
	if err != nil {
		t.Fatalf("marshal restored status: %v", err)
	}
	restoredStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(restoredStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if restoredStatus.Code != http.StatusOK {
		t.Fatalf("restored status code=%d body=%s", restoredStatus.Code, restoredStatus.Body.String())
	}

	configRevision := strings.Repeat("a", 64)
	configSnapshotReq := signedDeviceConfigSnapshotForTest(t, enrollmentFixture, "nonce-config-approved", time.Now().UTC(), configRevision, []byte(`{"schema_version":1,"domains":{"proxy":{"etag":"test","raw":{"routes":[]}}}}`))
	configSnapshotBody, err := json.Marshal(configSnapshotReq)
	if err != nil {
		t.Fatalf("marshal config snapshot: %v", err)
	}
	configSnapshot := performRequest(engine, http.MethodPost, "/v1/device-config-snapshot", string(configSnapshotBody), map[string]string{
		"Content-Type": "application/json",
	})
	if configSnapshot.Code != http.StatusOK {
		t.Fatalf("config snapshot code=%d body=%s", configSnapshot.Code, configSnapshot.Body.String())
	}
	if !strings.Contains(configSnapshot.Body.String(), `"config_revision":"`+configRevision+`"`) {
		t.Fatalf("config snapshot response missing revision: %s", configSnapshot.Body.String())
	}

	after := performRequestWithCookies(engine, http.MethodGet, "/center-api/status", "", nil, cookies)
	if after.Code != http.StatusOK {
		t.Fatalf("status after code=%d body=%s", after.Code, after.Body.String())
	}
	countsAfter := decodeCenterStatusForTest(t, after.Body.Bytes())
	if countsAfter.PendingEnrollments != 0 || countsAfter.ApprovedDevices != 1 || countsAfter.TotalDevices != 1 {
		t.Fatalf("unexpected counts after approve: %+v", countsAfter)
	}

	devices := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices", "", nil, cookies)
	if devices.Code != http.StatusOK {
		t.Fatalf("devices code=%d body=%s", devices.Code, devices.Body.String())
	}
	if !strings.Contains(devices.Body.String(), `"status":"approved"`) {
		t.Fatalf("approved device missing: %s", devices.Body.String())
	}
	if !strings.Contains(devices.Body.String(), `"enrollment_token_id":`+strconv.FormatInt(createdToken.Record.TokenID, 10)) {
		t.Fatalf("approved device missing linked enrollment token id: %s", devices.Body.String())
	}
	if !strings.Contains(devices.Body.String(), `"runtime_role":"gateway"`) ||
		!strings.Contains(devices.Body.String(), `"build_version":"v1.2.0-test"`) ||
		!strings.Contains(devices.Body.String(), `"go_version":"go1.26.2-test"`) {
		t.Fatalf("approved device missing runtime inventory: %s", devices.Body.String())
	}
	if !strings.Contains(devices.Body.String(), `"os":"linux"`) ||
		!strings.Contains(devices.Body.String(), `"arch":"amd64"`) ||
		!strings.Contains(devices.Body.String(), `"distro_id":"ubuntu"`) ||
		!strings.Contains(devices.Body.String(), `"distro_version":"24.04"`) {
		t.Fatalf("approved device missing platform inventory: %s", devices.Body.String())
	}
	if !strings.Contains(devices.Body.String(), `"runtime_deployment_supported":true`) ||
		!strings.Contains(devices.Body.String(), `"runtime_family":"php-fpm"`) ||
		!strings.Contains(devices.Body.String(), `"runtime_id":"php83"`) ||
		!strings.Contains(devices.Body.String(), `"module_count":42`) {
		t.Fatalf("approved device missing runtime summary: %s", devices.Body.String())
	}
	if !strings.Contains(devices.Body.String(), `"config_snapshot_revision":"`+configRevision+`"`) ||
		!strings.Contains(devices.Body.String(), `"config_snapshot_bytes":`) {
		t.Fatalf("approved device missing config snapshot metadata: %s", devices.Body.String())
	}
	download := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/edge-device-1/config-snapshot", "", nil, cookies)
	if download.Code != http.StatusOK {
		t.Fatalf("config snapshot download code=%d body=%s", download.Code, download.Body.String())
	}
	if !strings.Contains(download.Body.String(), `"schema_version":1`) || !strings.Contains(download.Header().Get("Content-Disposition"), "edge-device-1-config-aaaaaaaaaaaa.json") {
		t.Fatalf("config snapshot download unexpected: disposition=%q body=%s", download.Header().Get("Content-Disposition"), download.Body.String())
	}

	configRevision2 := strings.Repeat("b", 64)
	configSnapshotReq2 := signedDeviceConfigSnapshotForTest(t, enrollmentFixture, "nonce-config-approved-2", time.Now().UTC(), configRevision2, []byte(`{"schema_version":2,"domains":{"proxy":{"etag":"test-2","raw":{"routes":[{"name":"r2"}]}}}}`))
	configSnapshotBody2, err := json.Marshal(configSnapshotReq2)
	if err != nil {
		t.Fatalf("marshal second config snapshot: %v", err)
	}
	configSnapshot2 := performRequest(engine, http.MethodPost, "/v1/device-config-snapshot", string(configSnapshotBody2), map[string]string{
		"Content-Type": "application/json",
	})
	if configSnapshot2.Code != http.StatusOK {
		t.Fatalf("second config snapshot code=%d body=%s", configSnapshot2.Code, configSnapshot2.Body.String())
	}
	history := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/edge-device-1/config-snapshots?limit=1&offset=0", "", nil, cookies)
	if history.Code != http.StatusOK {
		t.Fatalf("config snapshot history code=%d body=%s", history.Code, history.Body.String())
	}
	var historyResp DeviceConfigSnapshotListResult
	if err := json.Unmarshal(history.Body.Bytes(), &historyResp); err != nil {
		t.Fatalf("decode config snapshot history: %v body=%s", err, history.Body.String())
	}
	if historyResp.Limit != 1 || historyResp.Offset != 0 || historyResp.NextOffset != 1 || len(historyResp.Snapshots) != 1 {
		t.Fatalf("unexpected config snapshot history paging: %+v", historyResp)
	}
	if historyResp.Snapshots[0].Revision != configRevision2 || len(historyResp.Snapshots[0].PayloadJSON) != 0 {
		t.Fatalf("config snapshot history should expose latest metadata only: %+v", historyResp.Snapshots[0])
	}
	if strings.Contains(history.Body.String(), "schema_version") || strings.Contains(history.Body.String(), "routes") {
		t.Fatalf("config snapshot history leaked payload: %s", history.Body.String())
	}
	clampedHistory := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/edge-device-1/config-snapshots?limit=1000", "", nil, cookies)
	if clampedHistory.Code != http.StatusOK {
		t.Fatalf("clamped config snapshot history code=%d body=%s", clampedHistory.Code, clampedHistory.Body.String())
	}
	if !strings.Contains(clampedHistory.Body.String(), `"limit":6`) {
		t.Fatalf("config snapshot history did not clamp limit: %s", clampedHistory.Body.String())
	}
	revisionDownload := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/edge-device-1/config-snapshots/"+configRevision+"?download=1", "", nil, cookies)
	if revisionDownload.Code != http.StatusOK {
		t.Fatalf("config snapshot revision download code=%d body=%s", revisionDownload.Code, revisionDownload.Body.String())
	}
	if !strings.Contains(revisionDownload.Body.String(), `"schema_version":1`) || !strings.Contains(revisionDownload.Header().Get("Content-Disposition"), "edge-device-1-config-aaaaaaaaaaaa.json") {
		t.Fatalf("config snapshot revision download unexpected: disposition=%q body=%s", revisionDownload.Header().Get("Content-Disposition"), revisionDownload.Body.String())
	}
	invalidRevision := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/edge-device-1/config-snapshots/not-a-revision", "", nil, cookies)
	if invalidRevision.Code != http.StatusBadRequest {
		t.Fatalf("invalid revision code=%d body=%s", invalidRevision.Code, invalidRevision.Body.String())
	}

	ruleBundle, err := edgeartifactbundle.BuildBundle([]edgeartifactbundle.RuleFile{
		{Path: "rules/tukuyomi.conf", Kind: "base", ETag: "rule-1", Body: []byte("SecRuleEngine On\n")},
		{Path: "rules/crs/REQUEST-901.conf", Kind: "crs_asset", ETag: "rule-2", Disabled: true, Body: []byte("SecRule ARGS \"@rx test\" \"id:901\"\n")},
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("build rule artifact bundle: %v", err)
	}
	ruleReq := signedRuleArtifactBundleForTest(t, enrollmentFixture, "nonce-rule-artifact", time.Now().UTC(), ruleBundle)
	ruleBody, err := json.Marshal(ruleReq)
	if err != nil {
		t.Fatalf("marshal rule artifact bundle: %v", err)
	}
	ruleUpload := performRequest(engine, http.MethodPost, "/v1/rule-artifact-bundle", string(ruleBody), map[string]string{
		"Content-Type": "application/json",
	})
	if ruleUpload.Code != http.StatusOK {
		t.Fatalf("rule artifact upload code=%d body=%s", ruleUpload.Code, ruleUpload.Body.String())
	}
	if !strings.Contains(ruleUpload.Body.String(), `"status":"stored"`) || !strings.Contains(ruleUpload.Body.String(), `"bundle_revision":"`+ruleBundle.Revision+`"`) {
		t.Fatalf("rule artifact upload response unexpected: %s", ruleUpload.Body.String())
	}
	ruleReplay := performRequest(engine, http.MethodPost, "/v1/rule-artifact-bundle", string(ruleBody), map[string]string{
		"Content-Type": "application/json",
	})
	if ruleReplay.Code != http.StatusConflict || !strings.Contains(ruleReplay.Body.String(), ErrDeviceRequestReplay.Error()) {
		t.Fatalf("replayed rule artifact upload code=%d body=%s", ruleReplay.Code, ruleReplay.Body.String())
	}
	ruleBody, err = json.Marshal(signedRuleArtifactBundleForTest(t, enrollmentFixture, "nonce-rule-artifact-again", time.Now().UTC(), ruleBundle))
	if err != nil {
		t.Fatalf("marshal rule artifact bundle: %v", err)
	}
	ruleUploadDuplicate := performRequest(engine, http.MethodPost, "/v1/rule-artifact-bundle", string(ruleBody), map[string]string{
		"Content-Type": "application/json",
	})
	if ruleUploadDuplicate.Code != http.StatusOK {
		t.Fatalf("duplicate rule artifact upload code=%d body=%s", ruleUploadDuplicate.Code, ruleUploadDuplicate.Body.String())
	}
	if !strings.Contains(ruleUploadDuplicate.Body.String(), `"status":"duplicate"`) {
		t.Fatalf("duplicate rule artifact response unexpected: %s", ruleUploadDuplicate.Body.String())
	}
	var ruleFileCount int
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		return db.QueryRow(`SELECT COUNT(*) FROM center_rule_artifact_files WHERE device_id = `+placeholder(driver, 1)+` AND bundle_revision = `+placeholder(driver, 2), "edge-device-1", ruleBundle.Revision).Scan(&ruleFileCount)
	}); err != nil {
		t.Fatalf("count rule artifact files: %v", err)
	}
	if ruleFileCount != 2 {
		t.Fatalf("rule artifact file count=%d want 2", ruleFileCount)
	}
	malformedRuleReq := signedRuleArtifactBytesForTest(t, enrollmentFixture, "nonce-rule-artifact-bad", time.Now().UTC(), strings.Repeat("c", 64), []byte("not-gzip"))
	malformedRuleBody, err := json.Marshal(malformedRuleReq)
	if err != nil {
		t.Fatalf("marshal malformed rule artifact bundle: %v", err)
	}
	malformedRuleUpload := performRequest(engine, http.MethodPost, "/v1/rule-artifact-bundle", string(malformedRuleBody), map[string]string{
		"Content-Type": "application/json",
	})
	if malformedRuleUpload.Code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed rule artifact upload code=%d body=%s", malformedRuleUpload.Code, malformedRuleUpload.Body.String())
	}

	revokeApprovedToken := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens/"+strconv.FormatInt(createdToken.Record.TokenID, 10)+"/revoke", "", map[string]string{
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if revokeApprovedToken.Code != http.StatusOK {
		t.Fatalf("revoke approved token code=%d body=%s", revokeApprovedToken.Code, revokeApprovedToken.Body.String())
	}

	revokedStatusReq := signedDeviceStatusForTest(t, enrollmentFixture, "nonce-status-revoked", time.Now().UTC())
	revokedStatusBody, err := json.Marshal(revokedStatusReq)
	if err != nil {
		t.Fatalf("marshal revoked status: %v", err)
	}
	revokedStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(revokedStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if revokedStatus.Code != http.StatusOK {
		t.Fatalf("revoked status code=%d body=%s", revokedStatus.Code, revokedStatus.Body.String())
	}
	if !strings.Contains(revokedStatus.Body.String(), `"status":"revoked"`) {
		t.Fatalf("revoked status body=%s", revokedStatus.Body.String())
	}

	afterRevoke := performRequestWithCookies(engine, http.MethodGet, "/center-api/status", "", nil, cookies)
	if afterRevoke.Code != http.StatusOK {
		t.Fatalf("status after revoke code=%d body=%s", afterRevoke.Code, afterRevoke.Body.String())
	}
	countsAfterRevoke := decodeCenterStatusForTest(t, afterRevoke.Body.Bytes())
	if countsAfterRevoke.PendingEnrollments != 0 || countsAfterRevoke.ApprovedDevices != 0 || countsAfterRevoke.TotalDevices != 1 {
		t.Fatalf("unexpected counts after revoke: %+v", countsAfterRevoke)
	}

	devicesAfterRevoke := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices", "", nil, cookies)
	if devicesAfterRevoke.Code != http.StatusOK {
		t.Fatalf("devices after revoke code=%d body=%s", devicesAfterRevoke.Code, devicesAfterRevoke.Body.String())
	}
	if !strings.Contains(devicesAfterRevoke.Body.String(), `"status":"revoked"`) ||
		!strings.Contains(devicesAfterRevoke.Body.String(), `"enrollment_token_status":"revoked"`) ||
		!strings.Contains(devicesAfterRevoke.Body.String(), `"enrollment_token_prefix":"`) {
		t.Fatalf("revoked device missing token revoke state: %s", devicesAfterRevoke.Body.String())
	}
}

func TestCenterDeviceRevokeApprovalFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if created, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	} else if !created {
		t.Fatal("bootstrap admin was not created")
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}

	engine, err := NewEngine(RuntimeConfig{
		APIBasePath: "/center-api",
		UIBasePath:  "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cookies, csrfCookie := loginCenterForTest(t, engine)
	tokenResp := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens", `{"label":"factory revoke","max_uses":3}`, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if tokenResp.Code != http.StatusCreated {
		t.Fatalf("create token code=%d body=%s", tokenResp.Code, tokenResp.Body.String())
	}
	var createdToken struct {
		Token  string                `json:"token"`
		Record EnrollmentTokenRecord `json:"record"`
	}
	if err := json.Unmarshal(tokenResp.Body.Bytes(), &createdToken); err != nil {
		t.Fatalf("decode token response: %v body=%s", err, tokenResp.Body.String())
	}

	fixture := signedEnrollmentFixtureForTest(t, "edge-device-revoke-action", "key-1", "nonce-revoke-action", time.Now().UTC())
	enrollmentBody, err := json.Marshal(fixture.Request)
	if err != nil {
		t.Fatalf("marshal enrollment: %v", err)
	}
	enroll := performRequest(engine, http.MethodPost, "/v1/enroll", string(enrollmentBody), map[string]string{
		"Content-Type":       "application/json",
		"X-Enrollment-Token": createdToken.Token,
	})
	if enroll.Code != http.StatusAccepted {
		t.Fatalf("enroll code=%d body=%s", enroll.Code, enroll.Body.String())
	}
	var enrollResp struct {
		EnrollmentID int64 `json:"enrollment_id"`
	}
	if err := json.Unmarshal(enroll.Body.Bytes(), &enrollResp); err != nil {
		t.Fatalf("decode enroll response: %v body=%s", err, enroll.Body.String())
	}

	approve := performRequestWithCookies(
		engine,
		http.MethodPost,
		"/center-api/devices/enrollments/"+strconv.FormatInt(enrollResp.EnrollmentID, 10)+"/approve",
		"",
		map[string]string{adminauth.CSRFHeaderName: csrfCookie.Value},
		cookies,
	)
	if approve.Code != http.StatusOK {
		t.Fatalf("approve code=%d body=%s", approve.Code, approve.Body.String())
	}

	archiveApproved := performRequestWithCookies(engine, http.MethodPost, "/center-api/devices/edge-device-revoke-action/archive", "", map[string]string{
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if archiveApproved.Code != http.StatusConflict {
		t.Fatalf("archive approved device code=%d body=%s", archiveApproved.Code, archiveApproved.Body.String())
	}

	revoke := performRequestWithCookies(engine, http.MethodPost, "/center-api/devices/edge-device-revoke-action/revoke", "", map[string]string{
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if revoke.Code != http.StatusOK {
		t.Fatalf("revoke device code=%d body=%s", revoke.Code, revoke.Body.String())
	}
	if !strings.Contains(revoke.Body.String(), `"status":"revoked"`) ||
		!strings.Contains(revoke.Body.String(), `"revoked_by":"center-admin"`) {
		t.Fatalf("revoke response missing revoked state: %s", revoke.Body.String())
	}

	statusReq := signedDeviceStatusForTest(t, fixture, "nonce-status-revoked-action", time.Now().UTC())
	statusBody, err := json.Marshal(statusReq)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	status := performRequest(engine, http.MethodPost, "/v1/device-status", string(statusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if status.Code != http.StatusOK {
		t.Fatalf("status code=%d body=%s", status.Code, status.Body.String())
	}
	if !strings.Contains(status.Body.String(), `"status":"revoked"`) {
		t.Fatalf("status body missing revoked state: %s", status.Body.String())
	}

	archive := performRequestWithCookies(engine, http.MethodPost, "/center-api/devices/edge-device-revoke-action/archive", "", map[string]string{
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if archive.Code != http.StatusOK {
		t.Fatalf("archive device code=%d body=%s", archive.Code, archive.Body.String())
	}
	if !strings.Contains(archive.Body.String(), `"status":"archived"`) ||
		!strings.Contains(archive.Body.String(), `"archived_by":"center-admin"`) {
		t.Fatalf("archive response missing archived state: %s", archive.Body.String())
	}

	archivedStatusReq := signedDeviceStatusForTest(t, fixture, "nonce-status-archived-action", time.Now().UTC())
	archivedStatusBody, err := json.Marshal(archivedStatusReq)
	if err != nil {
		t.Fatalf("marshal archived status: %v", err)
	}
	archivedStatus := performRequest(engine, http.MethodPost, "/v1/device-status", string(archivedStatusBody), map[string]string{
		"Content-Type": "application/json",
	})
	if archivedStatus.Code != http.StatusOK {
		t.Fatalf("archived status code=%d body=%s", archivedStatus.Code, archivedStatus.Body.String())
	}
	if !strings.Contains(archivedStatus.Body.String(), `"status":"archived"`) {
		t.Fatalf("archived status body missing archived state: %s", archivedStatus.Body.String())
	}

	pending := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices/enrollments?status=pending", "", nil, cookies)
	if pending.Code != http.StatusOK {
		t.Fatalf("pending list code=%d body=%s", pending.Code, pending.Body.String())
	}
	if strings.Contains(pending.Body.String(), "edge-device-revoke-action") {
		t.Fatalf("revoked registered device was moved back to pending approvals: %s", pending.Body.String())
	}

	defaultDevices := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices", "", nil, cookies)
	if defaultDevices.Code != http.StatusOK {
		t.Fatalf("default devices code=%d body=%s", defaultDevices.Code, defaultDevices.Body.String())
	}
	if strings.Contains(defaultDevices.Body.String(), "edge-device-revoke-action") {
		t.Fatalf("archived device remained in default registered list: %s", defaultDevices.Body.String())
	}

	archivedDevices := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices?include_archived=1", "", nil, cookies)
	if archivedDevices.Code != http.StatusOK {
		t.Fatalf("archived devices code=%d body=%s", archivedDevices.Code, archivedDevices.Body.String())
	}
	if !strings.Contains(archivedDevices.Body.String(), `"status":"archived"`) ||
		!strings.Contains(archivedDevices.Body.String(), `"archived_by":"center-admin"`) {
		t.Fatalf("archived device missing from include_archived list: %s", archivedDevices.Body.String())
	}

	revokeToken := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens/"+strconv.FormatInt(createdToken.Record.TokenID, 10)+"/revoke", "", map[string]string{
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if revokeToken.Code != http.StatusOK {
		t.Fatalf("revoke token after archive code=%d body=%s", revokeToken.Code, revokeToken.Body.String())
	}
	archivedDevicesAfterTokenRevoke := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices?include_archived=1", "", nil, cookies)
	if archivedDevicesAfterTokenRevoke.Code != http.StatusOK {
		t.Fatalf("archived devices after token revoke code=%d body=%s", archivedDevicesAfterTokenRevoke.Code, archivedDevicesAfterTokenRevoke.Body.String())
	}
	if !strings.Contains(archivedDevicesAfterTokenRevoke.Body.String(), `"status":"archived"`) ||
		!strings.Contains(archivedDevicesAfterTokenRevoke.Body.String(), `"enrollment_token_status":"revoked"`) {
		t.Fatalf("token revoke changed archived device state unexpectedly: %s", archivedDevicesAfterTokenRevoke.Body.String())
	}

	countsResp := performRequestWithCookies(engine, http.MethodGet, "/center-api/status", "", nil, cookies)
	if countsResp.Code != http.StatusOK {
		t.Fatalf("status counts code=%d body=%s", countsResp.Code, countsResp.Body.String())
	}
	counts := decodeCenterStatusForTest(t, countsResp.Body.Bytes())
	if counts.TotalDevices != 0 || counts.ApprovedDevices != 0 || counts.PendingEnrollments != 0 {
		t.Fatalf("unexpected counts after device revoke: %+v", counts)
	}
}

func TestCenterAccountManagementFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if created, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv: %v", err)
	} else if !created {
		t.Fatal("bootstrap admin was not created")
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}

	engine, err := NewEngine(RuntimeConfig{
		APIBasePath: "/center-api",
		UIBasePath:  "/center-ui",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cookies, csrfCookie := loginCenterForTest(t, engine)
	account := performRequestWithCookies(engine, http.MethodGet, "/center-api/auth/account", "", nil, cookies)
	if account.Code != http.StatusOK {
		t.Fatalf("account code=%d body=%s", account.Code, account.Body.String())
	}
	if !strings.Contains(account.Body.String(), `"username":"center-admin"`) {
		t.Fatalf("account body missing username: %s", account.Body.String())
	}

	updateBody := `{"username":"center-admin2","email":"center-admin@example.test","current_password":"center-admin-password"}`
	update := performRequestWithCookies(engine, http.MethodPut, "/center-api/auth/account", updateBody, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if update.Code != http.StatusOK {
		t.Fatalf("update account code=%d body=%s", update.Code, update.Body.String())
	}
	if !strings.Contains(update.Body.String(), `"username":"center-admin2"`) || !strings.Contains(update.Body.String(), `"email":"center-admin@example.test"`) {
		t.Fatalf("updated account body missing identity: %s", update.Body.String())
	}

	tokenCreateBody := `{"label":"remote ssh cli","scopes":["admin:write"],"current_password":"center-admin-password"}`
	tokenCreate := performRequestWithCookies(engine, http.MethodPost, "/center-api/auth/api-tokens", tokenCreateBody, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if tokenCreate.Code != http.StatusCreated {
		t.Fatalf("token create code=%d body=%s", tokenCreate.Code, tokenCreate.Body.String())
	}
	var tokenCreated struct {
		Token  string `json:"token"`
		Record struct {
			TokenID int64 `json:"token_id"`
			Active  bool  `json:"active"`
		} `json:"record"`
	}
	if err := json.Unmarshal(tokenCreate.Body.Bytes(), &tokenCreated); err != nil {
		t.Fatalf("decode created token: %v", err)
	}
	if tokenCreated.Token == "" || tokenCreated.Record.TokenID <= 0 || !tokenCreated.Record.Active {
		t.Fatalf("unexpected token create response: %s", tokenCreate.Body.String())
	}

	tokenList := performRequestWithCookies(engine, http.MethodGet, "/center-api/auth/api-tokens", "", nil, cookies)
	if tokenList.Code != http.StatusOK {
		t.Fatalf("token list code=%d body=%s", tokenList.Code, tokenList.Body.String())
	}
	if strings.Contains(tokenList.Body.String(), tokenCreated.Token) {
		t.Fatalf("token list leaked secret token: %s", tokenList.Body.String())
	}

	tokenSettings := performRequest(engine, http.MethodGet, "/center-api/settings", "", map[string]string{
		"Authorization": "Bearer " + tokenCreated.Token,
	})
	if tokenSettings.Code != http.StatusOK {
		t.Fatalf("token settings code=%d body=%s", tokenSettings.Code, tokenSettings.Body.String())
	}

	tokenRevoke := performRequestWithCookies(engine, http.MethodPost, fmt.Sprintf("/center-api/auth/api-tokens/%d/revoke", tokenCreated.Record.TokenID), "", map[string]string{
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if tokenRevoke.Code != http.StatusOK {
		t.Fatalf("token revoke code=%d body=%s", tokenRevoke.Code, tokenRevoke.Body.String())
	}
	revokedTokenSettings := performRequest(engine, http.MethodGet, "/center-api/settings", "", map[string]string{
		"Authorization": "Bearer " + tokenCreated.Token,
	})
	if revokedTokenSettings.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token settings code=%d body=%s", revokedTokenSettings.Code, revokedTokenSettings.Body.String())
	}

	passwordBody := `{"current_password":"center-admin-password","new_password":"new center password"}`
	password := performRequestWithCookies(engine, http.MethodPut, "/center-api/auth/password", passwordBody, map[string]string{
		"Content-Type":           "application/json",
		adminauth.CSRFHeaderName: csrfCookie.Value,
	}, cookies)
	if password.Code != http.StatusOK {
		t.Fatalf("password code=%d body=%s", password.Code, password.Body.String())
	}
	if !strings.Contains(password.Body.String(), `"reauth_required":true`) {
		t.Fatalf("password response missing reauth_required: %s", password.Body.String())
	}

	oldSession := performRequestWithCookies(engine, http.MethodGet, "/center-api/auth/session", "", nil, cookies)
	if oldSession.Code != http.StatusOK {
		t.Fatalf("old session code=%d body=%s", oldSession.Code, oldSession.Body.String())
	}
	if authenticatedBool(t, oldSession.Body.Bytes()) {
		t.Fatal("old session remained authenticated after password change")
	}

	loginCenterWithCredentialsForTest(t, engine, "center-admin2", "new center password")
}

func configureCenterAuthTest(t *testing.T) func() {
	t.Helper()
	old := struct {
		dbPath                 string
		persistentLocalBaseDir string
		adminSessionSecret     string
		adminSessionTTL        time.Duration
		apiAuthDisable         bool
		adminExternalMode      string
		adminTrustedCIDRs      []string
		adminTrustForwardedFor bool
		requestLogEnabled      bool
	}{
		dbPath:                 config.DBPath,
		persistentLocalBaseDir: config.PersistentStorageLocalBaseDir,
		adminSessionSecret:     config.AdminSessionSecret,
		adminSessionTTL:        config.AdminSessionTTL,
		apiAuthDisable:         config.APIAuthDisable,
		adminExternalMode:      config.AdminExternalMode,
		adminTrustedCIDRs:      append([]string(nil), config.AdminTrustedCIDRs...),
		adminTrustForwardedFor: config.AdminTrustForwardedFor,
		requestLogEnabled:      config.RequestLogEnabled,
	}
	config.DBPath = filepath.Join(t.TempDir(), "center-test.db")
	config.PersistentStorageLocalBaseDir = filepath.Join(t.TempDir(), "persistent")
	config.AdminSessionSecret = "center-test-session-secret-123456789"
	config.AdminSessionTTL = time.Hour
	config.APIAuthDisable = false
	config.AdminExternalMode = "full_external"
	config.AdminTrustedCIDRs = []string{"127.0.0.1/32", "::1/128"}
	config.AdminTrustForwardedFor = false
	config.RequestLogEnabled = false
	return func() {
		config.DBPath = old.dbPath
		config.PersistentStorageLocalBaseDir = old.persistentLocalBaseDir
		config.AdminSessionSecret = old.adminSessionSecret
		config.AdminSessionTTL = old.adminSessionTTL
		config.APIAuthDisable = old.apiAuthDisable
		config.AdminExternalMode = old.adminExternalMode
		config.AdminTrustedCIDRs = old.adminTrustedCIDRs
		config.AdminTrustForwardedFor = old.adminTrustForwardedFor
		config.RequestLogEnabled = old.requestLogEnabled
	}
}

func performRequest(engine http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	return performRequestFrom(engine, method, target, body, headers, "127.0.0.1:12345")
}

func performRequestFrom(engine http.Handler, method, target, body string, headers map[string]string, remoteAddr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = remoteAddr
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func performRequestWithCookies(engine http.Handler, method, target, body string, headers map[string]string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

type runtimeBuildJobResponseForTest struct {
	Job RuntimeBuildJob `json:"job"`
}

type runtimeBuildJobsResponseForTest struct {
	Jobs []RuntimeBuildJob `json:"jobs"`
}

func runtimeBuildJobListContains(jobs []RuntimeBuildJob, jobID string) bool {
	for _, job := range jobs {
		if job.JobID == jobID {
			return true
		}
	}
	return false
}

func runtimeArtifactBundleForStoreTest(generatedAt time.Time, extra ...runtimeartifactbundle.File) (runtimeartifactbundle.Build, error) {
	return runtimeartifactbundle.BuildBundle(runtimeartifactbundle.BuildInput{
		RuntimeFamily:   runtimeartifactbundle.RuntimeFamilyPHPFPM,
		RuntimeID:       "php83",
		DisplayName:     "PHP 8.3",
		DetectedVersion: "8.3.30",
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
		GeneratedAt:    generatedAt,
		Files: append([]runtimeartifactbundle.File{
			{
				ArchivePath: "runtime.json",
				FileKind:    "metadata",
				Mode:        0o644,
				Body:        []byte(`{"runtime_id":"php83","display_name":"PHP 8.3","detected_version":"8.3.30","binary_path":"data/php-fpm/binaries/php83/php-fpm","cli_binary_path":"data/php-fpm/binaries/php83/php","source":"bundled"}`),
			},
			{ArchivePath: "modules.json", FileKind: "metadata", Mode: 0o644, Body: []byte(`["core","date"]`)},
			{ArchivePath: "php-fpm", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "php", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "rootfs/usr/local/sbin/php-fpm", FileKind: "rootfs", Mode: 0o755, Body: []byte("php-fpm-binary")},
			{ArchivePath: "rootfs/usr/bin/php", FileKind: "rootfs", Mode: 0o755, Body: []byte("php-binary")},
			{ArchivePath: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", FileKind: "rootfs", Mode: 0o755, Body: []byte("loader")},
		}, extra...),
	})
}

func psgiRuntimeArtifactBundleForStoreTest(runtimeID string, generatedAt time.Time) (runtimeartifactbundle.Build, error) {
	displayName, detectedVersion := fakePSGIRuntimeBuildVersion(runtimeID)
	return runtimeartifactbundle.BuildBundle(runtimeartifactbundle.BuildInput{
		RuntimeFamily:   runtimeartifactbundle.RuntimeFamilyPSGI,
		RuntimeID:       runtimeID,
		DisplayName:     displayName,
		DetectedVersion: detectedVersion,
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
		GeneratedAt:    generatedAt,
		Files: []runtimeartifactbundle.File{
			{
				ArchivePath: "runtime.json",
				FileKind:    "metadata",
				Mode:        0o644,
				Body:        []byte(`{"runtime_id":"` + runtimeID + `","display_name":"` + displayName + `","detected_version":"` + detectedVersion + `","perl_path":"data/psgi/binaries/` + runtimeID + `/perl","starman_path":"data/psgi/binaries/` + runtimeID + `/starman","source":"bundled"}`),
			},
			{ArchivePath: "modules.json", FileKind: "metadata", Mode: 0o644, Body: []byte(`["plack","starman"]`)},
			{ArchivePath: "perl", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "starman", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "rootfs/usr/bin/perl", FileKind: "rootfs", Mode: 0o755, Body: []byte("perl-binary")},
			{ArchivePath: "rootfs/usr/bin/starman", FileKind: "rootfs", Mode: 0o755, Body: []byte("starman-binary")},
			{ArchivePath: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", FileKind: "rootfs", Mode: 0o755, Body: []byte("loader")},
		},
	})
}

type fakeRuntimeBuildRunner struct{}

func (fakeRuntimeBuildRunner) Capabilities(context.Context) RuntimeBuilderCapabilities {
	return RuntimeBuilderCapabilities{
		Available:       true,
		DockerAvailable: true,
		PHPFPMSupported: true,
		PSGISupported:   true,
		Runtimes: []RuntimeBuildRuntimeState{
			{RuntimeFamily: RuntimeFamilyPHPFPM, RuntimeID: "php83", Supported: true},
			{RuntimeFamily: RuntimeFamilyPHPFPM, RuntimeID: "php84", Supported: true},
			{RuntimeFamily: RuntimeFamilyPHPFPM, RuntimeID: "php85", Supported: true},
			{RuntimeFamily: RuntimeFamilyPSGI, RuntimeID: "perl536", Supported: true},
			{RuntimeFamily: RuntimeFamilyPSGI, RuntimeID: "perl538", Supported: true},
			{RuntimeFamily: RuntimeFamilyPSGI, RuntimeID: "perl540", Supported: true},
		},
	}
}

func (fakeRuntimeBuildRunner) Build(_ context.Context, req centerRuntimeBuildExecution) (runtimeartifactbundle.Build, string, error) {
	if req.RuntimeFamily == RuntimeFamilyPSGI {
		displayName, detectedVersion := fakePSGIRuntimeBuildVersion(req.RuntimeID)
		built, err := runtimeartifactbundle.BuildBundle(runtimeartifactbundle.BuildInput{
			RuntimeFamily:   req.RuntimeFamily,
			RuntimeID:       req.RuntimeID,
			DisplayName:     displayName,
			DetectedVersion: detectedVersion,
			Target: runtimeartifactbundle.TargetKey{
				OS:            req.Target.OS,
				Arch:          req.Target.Arch,
				KernelVersion: req.Target.KernelVersion,
				DistroID:      req.Target.DistroID,
				DistroIDLike:  req.Target.DistroIDLike,
				DistroVersion: req.Target.DistroVersion,
			},
			BuilderVersion: "test-builder",
			BuilderProfile: "test-profile",
			GeneratedAt:    time.Unix(1000, 0).UTC(),
			Files: []runtimeartifactbundle.File{
				{
					ArchivePath: "runtime.json",
					FileKind:    "metadata",
					Mode:        0o644,
					Body:        []byte(`{"runtime_id":"` + req.RuntimeID + `","display_name":"` + displayName + `","detected_version":"` + detectedVersion + `","perl_path":"data/psgi/binaries/` + req.RuntimeID + `/perl","starman_path":"data/psgi/binaries/` + req.RuntimeID + `/starman","source":"bundled"}`),
				},
				{ArchivePath: "modules.json", FileKind: "metadata", Mode: 0o644, Body: []byte(`["plack","starman"]`)},
				{ArchivePath: "perl", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
				{ArchivePath: "starman", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
				{ArchivePath: "rootfs/usr/bin/perl", FileKind: "rootfs", Mode: 0o755, Body: []byte("perl-binary")},
				{ArchivePath: "rootfs/usr/bin/starman", FileKind: "rootfs", Mode: 0o755, Body: []byte("starman-binary")},
				{ArchivePath: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", FileKind: "rootfs", Mode: 0o755, Body: []byte("loader")},
			},
		})
		return built, "fake psgi build complete", err
	}
	built, err := runtimeartifactbundle.BuildBundle(runtimeartifactbundle.BuildInput{
		RuntimeFamily:   req.RuntimeFamily,
		RuntimeID:       req.RuntimeID,
		DisplayName:     "PHP 8.3",
		DetectedVersion: "8.3.30",
		Target: runtimeartifactbundle.TargetKey{
			OS:            req.Target.OS,
			Arch:          req.Target.Arch,
			KernelVersion: req.Target.KernelVersion,
			DistroID:      req.Target.DistroID,
			DistroIDLike:  req.Target.DistroIDLike,
			DistroVersion: req.Target.DistroVersion,
		},
		BuilderVersion: "test-builder",
		BuilderProfile: "test-profile",
		GeneratedAt:    time.Unix(1000, 0).UTC(),
		Files: []runtimeartifactbundle.File{
			{
				ArchivePath: "runtime.json",
				FileKind:    "metadata",
				Mode:        0o644,
				Body:        []byte(`{"runtime_id":"` + req.RuntimeID + `","display_name":"PHP 8.3","detected_version":"8.3.30","binary_path":"data/php-fpm/binaries/php83/php-fpm","cli_binary_path":"data/php-fpm/binaries/php83/php","source":"bundled"}`),
			},
			{ArchivePath: "modules.json", FileKind: "metadata", Mode: 0o644, Body: []byte(`["core","date"]`)},
			{ArchivePath: "php-fpm", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "php", FileKind: "binary", Mode: 0o755, Body: []byte("#!/bin/sh\n")},
			{ArchivePath: "rootfs/usr/local/sbin/php-fpm", FileKind: "rootfs", Mode: 0o755, Body: []byte("php-fpm-binary")},
			{ArchivePath: "rootfs/usr/bin/php", FileKind: "rootfs", Mode: 0o755, Body: []byte("php-binary")},
			{ArchivePath: "rootfs/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", FileKind: "rootfs", Mode: 0o755, Body: []byte("loader")},
		},
	})
	return built, "fake build complete", err
}

func fakePSGIRuntimeBuildVersion(runtimeID string) (string, string) {
	switch runtimeID {
	case "perl536":
		return "Perl 5.36", "v5.36.0"
	case "perl540":
		return "Perl 5.40", "v5.40.0"
	default:
		return "Perl 5.38", "v5.38.5"
	}
}

func replaceRuntimeBuildRunnerForTest(next centerRuntimeBuildRunner) func() {
	runtimeBuildMu.Lock()
	oldRunner := runtimeBuildRunner
	oldJobs := runtimeBuildJobs
	oldLocks := runtimeBuildLocks
	runtimeBuildRunner = next
	runtimeBuildJobs = map[string]RuntimeBuildJob{}
	runtimeBuildLocks = map[string]string{}
	runtimeBuildMu.Unlock()
	return func() {
		runtimeBuildMu.Lock()
		runtimeBuildRunner = oldRunner
		runtimeBuildJobs = oldJobs
		runtimeBuildLocks = oldLocks
		runtimeBuildMu.Unlock()
	}
}

func insertRuntimeBuildDeviceForTest(t *testing.T) {
	t.Helper()
	now := time.Now().UTC().Unix()
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		_, err := db.ExecContext(context.Background(), `
INSERT INTO center_devices
    (device_id, key_id, public_key_pem, public_key_fingerprint_sha256, status,
     approved_at_unix, approved_by, created_at_unix, updated_at_unix, last_seen_at_unix,
     runtime_role, build_version, go_version, os, arch, kernel_version,
     distro_id, distro_id_like, distro_version, runtime_deployment_supported)
VALUES
    (`+placeholders(driver, 20, 1)+`)`,
			"build-device-1",
			"default",
			"test-public-key",
			strings.Repeat("b", 64),
			DeviceStatusApproved,
			now,
			"test",
			now,
			now,
			now,
			"gateway",
			"test-build",
			"go-test",
			"linux",
			goruntime.GOARCH,
			"6.8.0-test",
			"ubuntu",
			"debian",
			"24.04",
			1,
		)
		return err
	}); err != nil {
		t.Fatalf("insert runtime build device: %v", err)
	}
}

func loginCenterForTest(t *testing.T, engine http.Handler) ([]*http.Cookie, *http.Cookie) {
	t.Helper()
	return loginCenterWithCredentialsAtForTest(t, engine, "/center-api", "center-admin", "center-admin-password")
}

func loginCenterAtForTest(t *testing.T, engine http.Handler, apiBasePath string) ([]*http.Cookie, *http.Cookie) {
	t.Helper()
	return loginCenterWithCredentialsAtForTest(t, engine, apiBasePath, "center-admin", "center-admin-password")
}

func loginCenterWithCredentialsForTest(t *testing.T, engine http.Handler, identifier string, password string) ([]*http.Cookie, *http.Cookie) {
	t.Helper()
	return loginCenterWithCredentialsAtForTest(t, engine, "/center-api", identifier, password)
}

func loginCenterWithCredentialsAtForTest(t *testing.T, engine http.Handler, apiBasePath string, identifier string, password string) ([]*http.Cookie, *http.Cookie) {
	t.Helper()
	loginPayload, err := json.Marshal(map[string]string{
		"identifier": identifier,
		"password":   password,
	})
	if err != nil {
		t.Fatalf("marshal login payload: %v", err)
	}
	login := performRequest(engine, http.MethodPost, strings.TrimRight(apiBasePath, "/")+"/auth/login", string(loginPayload), map[string]string{
		"Content-Type": "application/json",
	})
	if login.Code != http.StatusOK {
		t.Fatalf("login code=%d body=%s", login.Code, login.Body.String())
	}
	cookies := login.Result().Cookies()
	csrfCookie := cookieByNameForTest(cookies, adminauth.CenterCookieNames().CSRF)
	if csrfCookie == nil {
		t.Fatalf("login did not issue csrf cookie: %v", cookies)
	}
	return cookies, csrfCookie
}

func cookieByNameForTest(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

type signedEnrollmentFixture struct {
	Request     EnrollmentRequest
	PrivateKey  ed25519.PrivateKey
	Fingerprint string
}

func signedEnrollmentForTest(t *testing.T, deviceID, keyID, nonce string, ts time.Time) EnrollmentRequest {
	return signedEnrollmentFixtureForTest(t, deviceID, keyID, nonce, ts).Request
}

func signedEnrollmentFixtureForTest(t *testing.T, deviceID, keyID, nonce string, ts time.Time) signedEnrollmentFixture {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	publicKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKeyDER})
	if len(publicKeyPEM) == 0 {
		t.Fatal("public key pem is empty")
	}
	fingerprint := sha256.Sum256(publicKeyDER)
	req := EnrollmentRequest{
		DeviceID:                   deviceID,
		KeyID:                      keyID,
		PublicKeyPEMB64:            base64.StdEncoding.EncodeToString(publicKeyPEM),
		PublicKeyFingerprintSHA256: hex.EncodeToString(fingerprint[:]),
		Timestamp:                  ts.UTC().Format(time.RFC3339Nano),
		Nonce:                      nonce,
	}
	req.BodyHash = enrollmentBodyHash(req)
	req.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(signedEnvelopeMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash))))
	return signedEnrollmentFixture{
		Request:     req,
		PrivateKey:  privateKey,
		Fingerprint: req.PublicKeyFingerprintSHA256,
	}
}

func signedDeviceStatusForTest(t *testing.T, fixture signedEnrollmentFixture, nonce string, ts time.Time) DeviceStatusRequest {
	t.Helper()
	req := DeviceStatusRequest{
		DeviceID:                   fixture.Request.DeviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyFingerprintSHA256: fixture.Fingerprint,
		Timestamp:                  ts.UTC().Format(time.RFC3339Nano),
		Nonce:                      nonce,
		RuntimeRole:                "gateway",
		BuildVersion:               "v1.2.0-test",
		GoVersion:                  "go1.26.2-test",
		OS:                         "linux",
		Arch:                       "amd64",
		KernelVersion:              "6.8.0-test",
		DistroID:                   "ubuntu",
		DistroIDLike:               "debian",
		DistroVersion:              "24.04",
		RuntimeDeploymentSupported: true,
		RuntimeInventory: []DeviceRuntimeSummary{
			{
				RuntimeFamily:   "php-fpm",
				RuntimeID:       "php83",
				DisplayName:     "PHP 8.3",
				DetectedVersion: "8.3.30",
				Source:          "bundled",
				Available:       true,
				ModuleCount:     42,
				UsageReported:   true,
			},
			{
				RuntimeFamily:   "psgi",
				RuntimeID:       "perl538",
				DisplayName:     "Perl 5.38",
				DetectedVersion: "v5.38.5",
				Source:          "bundled",
				Available:       true,
				ModuleCount:     157,
				UsageReported:   true,
			},
		},
	}
	req.BodyHash = deviceStatusBodyHash(req)
	req.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(fixture.PrivateKey, []byte(signedEnvelopeMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash))))
	return req
}

func resignDeviceStatusForTest(t *testing.T, fixture signedEnrollmentFixture, req *DeviceStatusRequest) {
	t.Helper()
	req.BodyHash = deviceStatusBodyHash(*req)
	req.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(fixture.PrivateKey, []byte(signedEnvelopeMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash))))
}

func signedDeviceConfigSnapshotForTest(t *testing.T, fixture signedEnrollmentFixture, nonce string, ts time.Time, revision string, payload []byte) DeviceConfigSnapshotRequest {
	t.Helper()
	sum := sha256.Sum256(payload)
	req := DeviceConfigSnapshotRequest{
		DeviceID:                   fixture.Request.DeviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyFingerprintSHA256: fixture.Fingerprint,
		Timestamp:                  ts.UTC().Format(time.RFC3339Nano),
		Nonce:                      nonce,
		ConfigRevision:             revision,
		PayloadHash:                hex.EncodeToString(sum[:]),
		Snapshot:                   append(json.RawMessage(nil), payload...),
	}
	req.BodyHash = deviceConfigSnapshotBodyHash(req)
	req.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(fixture.PrivateKey, []byte(signedEnvelopeMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash))))
	return req
}

func signedRuleArtifactBundleForTest(t *testing.T, fixture signedEnrollmentFixture, nonce string, ts time.Time, bundle edgeartifactbundle.Build) RuleArtifactBundleRequest {
	t.Helper()
	return signedRuleArtifactBytesForTest(t, fixture, nonce, ts, bundle.Revision, bundle.Compressed)
}

func signedRuleArtifactBytesForTest(t *testing.T, fixture signedEnrollmentFixture, nonce string, ts time.Time, revision string, bundle []byte) RuleArtifactBundleRequest {
	t.Helper()
	sum := sha256.Sum256(bundle)
	req := RuleArtifactBundleRequest{
		DeviceID:                   fixture.Request.DeviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyFingerprintSHA256: fixture.Fingerprint,
		Timestamp:                  ts.UTC().Format(time.RFC3339Nano),
		Nonce:                      nonce,
		BundleRevision:             revision,
		BundleHash:                 hex.EncodeToString(sum[:]),
		CompressedSize:             int64(len(bundle)),
		UncompressedSize:           1,
		FileCount:                  1,
		BundleB64:                  base64.StdEncoding.EncodeToString(bundle),
	}
	if parsed, err := edgeartifactbundle.Parse(bundle); err == nil {
		req.UncompressedSize = parsed.UncompressedSize
		req.FileCount = parsed.FileCount
	}
	req.BodyHash = ruleArtifactBundleBodyHash(req)
	req.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(fixture.PrivateKey, []byte(signedEnvelopeMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash))))
	return req
}

func signedRuntimeArtifactDownloadForTest(t *testing.T, fixture signedEnrollmentFixture, nonce string, ts time.Time, bundle runtimeartifactbundle.Build) RuntimeArtifactDownloadRequest {
	t.Helper()
	req := RuntimeArtifactDownloadRequest{
		DeviceID:                   fixture.Request.DeviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyFingerprintSHA256: fixture.Fingerprint,
		Timestamp:                  ts.UTC().Format(time.RFC3339Nano),
		Nonce:                      nonce,
		RuntimeFamily:              bundle.Manifest.RuntimeFamily,
		RuntimeID:                  bundle.Manifest.RuntimeID,
		ArtifactRevision:           bundle.Revision,
		ArtifactHash:               bundle.ArtifactHash,
	}
	req.BodyHash = runtimeArtifactDownloadBodyHash(req)
	req.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(fixture.PrivateKey, []byte(signedEnvelopeMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash))))
	return req
}

func decodeCenterStatusForTest(t *testing.T, raw []byte) DeviceCounts {
	t.Helper()
	var payload DeviceCounts
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode center status: %v body=%s", err, string(raw))
	}
	return payload
}

func authenticatedBool(t *testing.T, raw []byte) bool {
	t.Helper()
	var payload struct {
		Authenticated bool `json:"authenticated"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode session: %v body=%s", err, string(raw))
	}
	return payload.Authenticated
}

func operatorWAFZipForTest(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write(files[name]); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func writeCenterTLSFilesForTest(t *testing.T) (string, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	certDER, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, publicKey, privateKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "center.crt")
	keyFile := filepath.Join(dir, "center.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile
}

func TestCenterProxyRulesRefuseRedactedValues(t *testing.T) {
	gin.SetMode(gin.TestMode)
	raw := `{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}],"health_check_path":"/healthz","health_check_headers":{"Authorization":"[redacted]"}}`

	router := gin.New()
	router.POST("/devices/:device_id/proxy-rules/validate", postCenterDeviceProxyRulesValidate)
	body, err := json.Marshal(map[string]string{"raw": raw})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/devices/proxy-rule-device/proxy-rules/validate", bytes.NewReader(body)))
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "health_check_headers.Authorization") {
		t.Fatalf("validate code=%d body=%s, want 422 naming the redacted value", rec.Code, rec.Body.String())
	}

	_, err = normalizeProxyRuleBundleBuild(ProxyRuleBundleBuild{DeviceID: "proxy-rule-device", SourceProxyETag: "etag", Raw: raw})
	if !errors.Is(err, ErrProxyRuleInvalid) || !errors.Is(err, handler.ErrProxyRulesRedacted) {
		t.Fatalf("normalizeProxyRuleBundleBuild err=%v, want invalid proxy rules because of a redacted value", err)
	}
	rec = httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	respondProxyRuleError(c, err)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "health_check_headers.Authorization") {
		t.Fatalf("respondProxyRuleError code=%d body=%s, want 400 naming the redacted value", rec.Code, rec.Body.String())
	}
}

func TestCenterDeviceStatusDoesNotUpdateRevokedOrArchivedDevice(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "edge-device-stale", "key-1", "nonce-stale", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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
	// The apply history of a bundle needs the bundle in this Center.
	bundle, err := BuildProxyRuleBundleForDevice(context.Background(), ProxyRuleBundleBuild{
		DeviceID:        fixture.Request.DeviceID,
		Raw:             `{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}]}`,
		SourceProxyETag: "etag",
		CreatedBy:       "test",
	})
	if err != nil {
		t.Fatalf("BuildProxyRuleBundleForDevice: %v", err)
	}
	router := gin.New()
	registerDeviceEnrollmentRoutes(router, RuntimeConfig{})

	report := func(nonce, build string, runtimeID string) *httptest.ResponseRecorder {
		t.Helper()
		req := signedDeviceStatusForTest(t, fixture, nonce, time.Now().UTC())
		req.BuildVersion = build
		req.RuntimeInventory = []DeviceRuntimeSummary{{RuntimeFamily: "php-fpm", RuntimeID: runtimeID, DisplayName: runtimeID, DetectedVersion: "8", Source: "bundled", Available: true}}
		req.ProxyRuleApplyStatus = &DeviceProxyRuleApplyStatus{DesiredBundleRevision: bundle.BundleRevision, LocalProxyETag: build, ApplyState: "applied"}
		resignDeviceStatusForTest(t, fixture, &req)
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		rec := performRequest(router, http.MethodPost, "/v1/device-status", string(body), map[string]string{"Content-Type": "application/json"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status code=%d body=%s", rec.Code, rec.Body.String())
		}
		return rec
	}
	stored := func() (DeviceRecord, []string, string) {
		t.Helper()
		var device DeviceRecord
		var runtimes []string
		var applyETag string
		if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
			if err := loadDeviceByIDTx(context.Background(), db, driver, "edge-device-stale", &device); err != nil {
				return err
			}
			rows, err := db.Query(`SELECT runtime_id FROM center_device_runtime_summaries WHERE device_id = `+placeholder(driver, 1), "edge-device-stale")
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return err
				}
				runtimes = append(runtimes, id)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			err = db.QueryRow(`SELECT local_proxy_etag FROM center_device_proxy_rule_apply_status WHERE device_id = `+placeholder(driver, 1), "edge-device-stale").Scan(&applyETag)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}); err != nil {
			t.Fatalf("load device: %v", err)
		}
		return device, runtimes, applyETag
	}

	if body := report("nonce-approved", "v-approved", "php83").Body.String(); !strings.Contains(body, `"status":"approved"`) {
		t.Fatalf("approved status body=%s", body)
	}
	device, runtimes, applyETag := stored()
	if device.BuildVersion != "v-approved" || len(runtimes) != 1 || runtimes[0] != "php83" || applyETag != "v-approved" {
		t.Fatalf("an approved device must update its status: %+v runtimes=%v apply=%q", device, runtimes, applyETag)
	}

	for _, step := range []struct {
		state string
		do    func() error
	}{
		{"revoked", func() error {
			_, err := RevokeDeviceApproval(context.Background(), "edge-device-stale", "test")
			return err
		}},
		{"archived", func() error {
			_, err := ArchiveDeviceApproval(context.Background(), "edge-device-stale", "test")
			return err
		}},
	} {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.state, err)
		}
		before, _, _ := stored()
		if err := TouchApprovedDeviceHeartbeat(context.Background(), "edge-device-stale", time.Now().UTC().Unix(), DeviceRuntimeInventory{BuildVersion: "v-direct"}); !errors.Is(err, ErrDeviceStatusNotFound) {
			t.Fatalf("TouchApprovedDeviceHeartbeat for a %s device err=%v, want ErrDeviceStatusNotFound", step.state, err)
		}
		body := report("nonce-"+step.state, "v-"+step.state, "php84").Body.String()
		if !strings.Contains(body, `"status":"`+step.state+`"`) {
			t.Fatalf("%s device must still learn its state: %s", step.state, body)
		}
		device, runtimes, applyETag := stored()
		if device.BuildVersion != "v-approved" || device.LastSeenAtUnix != before.LastSeenAtUnix || device.UpdatedAtUnix != before.UpdatedAtUnix ||
			len(runtimes) != 1 || runtimes[0] != "php83" || applyETag != "v-approved" {
			t.Fatalf("a %s device changed its stored status: %+v runtimes=%v apply=%q", step.state, device, runtimes, applyETag)
		}
	}
}

func TestCenterReadOnlyBlocksEveryChangingAPIRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)
	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if created, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil || !created {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv created=%v err=%v", created, err)
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}
	engine, err := NewEngine(RuntimeConfig{APIBasePath: "/center-api", UIBasePath: "/center-ui", ExperimentalAppDeployEnabled: true})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cookies, csrfCookie := loginCenterForTest(t, engine)

	config.AdminReadOnly = true
	defer func() { config.AdminReadOnly = false }()

	// Routes that must keep working: signing in and out, and the check of rules
	// that changes nothing.
	open := map[string]bool{
		"POST /center-api/auth/login":                              true,
		"POST /center-api/auth/logout":                             true,
		"POST /center-api/auth/mfa/verify":                         true,
		"POST /center-api/devices/:device_id/proxy-rules/validate": true,
	}
	// Reading stays possible.
	if rec := performRequestWithCookies(engine, http.MethodGet, "/center-api/devices", "", nil, cookies); rec.Code != http.StatusOK {
		t.Fatalf("GET /devices in read-only mode: %d %s", rec.Code, rec.Body.String())
	}
	routes := engine.Routes()
	sort.SliceStable(routes, func(i, j int) bool {
		// Logging out ends the session that the other requests use.
		return routes[j].Path == "/center-api/auth/logout" && routes[i].Path != routes[j].Path
	})
	changing := 0
	for _, route := range routes {
		if !strings.HasPrefix(route.Path, "/center-api/") || route.Method == http.MethodGet || route.Method == http.MethodHead || route.Method == http.MethodOptions {
			continue
		}
		target := route.Path
		for _, part := range strings.Split(route.Path, "/") {
			if strings.HasPrefix(part, ":") {
				target = strings.Replace(target, part, "1", 1)
			}
		}
		rec := performRequestWithCookies(engine, route.Method, target, `{}`, map[string]string{
			"Content-Type":           "application/json",
			adminauth.CSRFHeaderName: csrfCookie.Value,
		}, cookies)
		blocked := rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), `"read_only":true`)
		key := route.Method + " " + route.Path
		if open[key] {
			if blocked {
				t.Errorf("%s must work in read-only mode: %d %s", key, rec.Code, rec.Body.String())
			}
			continue
		}
		changing++
		if !blocked {
			t.Errorf("%s is not blocked in read-only mode: %d %s", key, rec.Code, rec.Body.String())
		}
	}
	if changing < 30 {
		t.Fatalf("only %d changing routes were found", changing)
	}
}

func TestCenterEnrollmentTokenRevokeEndsRunningRemoteSSHRelay(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)
	t.Setenv(handler.AdminBootstrapUsernameEnv, "center-admin")
	t.Setenv(handler.AdminBootstrapPasswordEnv, "center-admin-password")
	if created, err := handler.EnsureAdminBootstrapOwnerFromEnv(); err != nil || !created {
		t.Fatalf("EnsureAdminBootstrapOwnerFromEnv created=%v err=%v", created, err)
	}
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}
	oldEnabled, oldTTL, oldTotal, oldPerDevice := config.RemoteSSHCenterEnabled, config.RemoteSSHMaxTTL, config.RemoteSSHMaxSessionsTotal, config.RemoteSSHMaxSessionsPerDevice
	config.RemoteSSHCenterEnabled, config.RemoteSSHMaxTTL, config.RemoteSSHMaxSessionsTotal, config.RemoteSSHMaxSessionsPerDevice = true, 15*time.Minute, 16, 1
	defer func() {
		config.RemoteSSHCenterEnabled, config.RemoteSSHMaxTTL, config.RemoteSSHMaxSessionsTotal, config.RemoteSSHMaxSessionsPerDevice = oldEnabled, oldTTL, oldTotal, oldPerDevice
	}()

	engine, err := NewEngine(RuntimeConfig{APIBasePath: "/center-api", UIBasePath: "/center-ui"})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cookies, csrfCookie := loginCenterForTest(t, engine)
	adminHeaders := map[string]string{"Content-Type": "application/json", adminauth.CSRFHeaderName: csrfCookie.Value}
	tokenResp := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens", `{"label":"relay","max_uses":1}`, adminHeaders, cookies)
	var createdToken struct {
		Token  string                `json:"token"`
		Record EnrollmentTokenRecord `json:"record"`
	}
	if tokenResp.Code != http.StatusCreated || json.Unmarshal(tokenResp.Body.Bytes(), &createdToken) != nil {
		t.Fatalf("create token code=%d body=%s", tokenResp.Code, tokenResp.Body.String())
	}
	fixture := signedEnrollmentFixtureForTest(t, "edge-device-relay", "key-1", "nonce-relay", time.Now().UTC())
	enrollmentBody, err := json.Marshal(fixture.Request)
	if err != nil {
		t.Fatal(err)
	}
	enroll := performRequest(engine, http.MethodPost, "/v1/enroll", string(enrollmentBody), map[string]string{"Content-Type": "application/json", "X-Enrollment-Token": createdToken.Token})
	var enrolled struct {
		EnrollmentID int64 `json:"enrollment_id"`
	}
	if enroll.Code != http.StatusAccepted || json.Unmarshal(enroll.Body.Bytes(), &enrolled) != nil {
		t.Fatalf("enroll code=%d body=%s", enroll.Code, enroll.Body.String())
	}
	approve := performRequestWithCookies(engine, http.MethodPost, "/center-api/devices/enrollments/"+strconv.FormatInt(enrolled.EnrollmentID, 10)+"/approve", "", adminHeaders, cookies)
	if approve.Code != http.StatusOK {
		t.Fatalf("approve code=%d body=%s", approve.Code, approve.Body.String())
	}

	ctx := context.Background()
	if _, err := UpsertRemoteSSHPolicy(ctx, RemoteSSHPolicyUpdate{DeviceID: "edge-device-relay", Enabled: true, MaxTTLSec: 600, RequireReason: true, UpdatedAtUnix: time.Now().UTC().Unix()}); err != nil {
		t.Fatalf("UpsertRemoteSSHPolicy: %v", err)
	}
	session, err := CreateRemoteSSHSession(ctx, RemoteSSHSessionCreate{DeviceID: "edge-device-relay", Reason: "maintenance", OperatorPublicKey: remoteSSHPublicKeyForTest(t), CreatedAtUnix: time.Now().UTC().Unix()})
	if err != nil {
		t.Fatalf("CreateRemoteSSHSession: %v", err)
	}
	gateway, operator, attached := startRemoteSSHRelayForTest(t, session.SessionID)
	if !relayCarriesDataForTest(t, gateway, operator) {
		t.Fatal("the relay does not carry data before the revocation")
	}

	revoke := performRequestWithCookies(engine, http.MethodPost, "/center-api/enrollment-tokens/"+strconv.FormatInt(createdToken.Record.TokenID, 10)+"/revoke", "", adminHeaders, cookies)
	if revoke.Code != http.StatusOK {
		t.Fatalf("revoke token code=%d body=%s", revoke.Code, revoke.Body.String())
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-attached:
			if err == nil || !strings.Contains(err.Error(), "device revoked") {
				t.Fatalf("attach error=%v, want the relay to end because the device was revoked", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the relay of a device that was revoked with its token is still running")
		}
	}
}

// A Gateway can report the apply status of a bundle that this Center does not
// have, for example after the Center database was restored. On PostgreSQL the
// history table has a foreign key to the bundles.
func TestCenterDeviceStatusAcceptsApplyStatusOfUnknownBundle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := configureCenterAuthTest(t)
	defer restore()

	driver, dsn := pgtest.Store(t)
	if err := handler.InitLogsStatsStoreWithBackend("db", driver, config.DBPath, dsn, 32); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer handler.InitLogsStatsStore(false, "", 0)

	fixture := signedEnrollmentFixtureForTest(t, "edge-device-unknown-bundle", "key-1", "nonce-unknown-bundle", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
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
	router := gin.New()
	registerDeviceEnrollmentRoutes(router, RuntimeConfig{})

	req := signedDeviceStatusForTest(t, fixture, "nonce-unknown-bundle-status", time.Now().UTC())
	req.ProxyRuleApplyStatus = &DeviceProxyRuleApplyStatus{DesiredBundleRevision: strings.Repeat("a", 64), LocalProxyETag: "etag-proxy", ApplyState: "applied"}
	req.WAFRuleApplyStatus = &DeviceWAFRuleApplyStatus{DesiredBundleRevision: strings.Repeat("b", 64), LocalBundleRevision: strings.Repeat("c", 64), ApplyState: "applied"}
	resignDeviceStatusForTest(t, fixture, &req)
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rec := performRequest(router, http.MethodPost, "/v1/device-status", string(body), map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"approved"`) {
		t.Fatalf("status code=%d body=%s", rec.Code, rec.Body.String())
	}

	var proxyETag, wafLocal string
	var history int
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		if err := db.QueryRow(`SELECT local_proxy_etag FROM center_device_proxy_rule_apply_status WHERE device_id = `+placeholder(driver, 1), "edge-device-unknown-bundle").Scan(&proxyETag); err != nil {
			return err
		}
		if err := db.QueryRow(`SELECT local_bundle_revision FROM center_device_waf_rule_apply_status WHERE device_id = `+placeholder(driver, 1), "edge-device-unknown-bundle").Scan(&wafLocal); err != nil {
			return err
		}
		for _, table := range []string{"center_device_proxy_rule_apply_history", "center_device_waf_rule_apply_history"} {
			var rows int
			if err := db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE device_id = `+placeholder(driver, 1), "edge-device-unknown-bundle").Scan(&rows); err != nil {
				return err
			}
			history += rows
		}
		return nil
	}); err != nil {
		t.Fatalf("load apply status: %v", err)
	}
	if proxyETag != "etag-proxy" || wafLocal != strings.Repeat("c", 64) || history != 0 {
		t.Fatalf("the reported status was not kept, or a history of an unknown bundle was written: proxy=%q waf=%q history rows=%d", proxyETag, wafLocal, history)
	}
}

func TestEnrollmentDeviceIDCollation(t *testing.T) {
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	if !pgtest.Enabled() && !pgtest.MySQLEnabled() {
		// Exercise the collision path with SQLite as well as MySQL.
		if err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
			var ddl string
			if err := db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='center_devices'").Scan(&ddl); err != nil {
				return err
			}
			if _, err := db.Exec("DROP TABLE center_devices"); err != nil {
				return err
			}
			_, err := db.Exec(strings.Replace(ddl, "device_id TEXT", "device_id TEXT COLLATE NOCASE", 1))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	owner := signedEnrollmentFixtureForTest(t, "Edge-1", "key-1", "nonce-owner-1", time.Now().UTC())
	key, _ := base64.StdEncoding.DecodeString(owner.Request.PublicKeyPEMB64)
	input := BootstrapApprovedDeviceInput{DeviceID: "Edge-1", KeyID: "key-1", PublicKeyPEM: string(key), PublicKeyFingerprintSHA256: owner.Fingerprint}
	if _, err := BootstrapApprovedDevice(ctx, input); err != nil {
		t.Fatal(err)
	}
	input.DeviceID = "EDGE-1"
	if !pgtest.Enabled() {
		if _, err := BootstrapApprovedDevice(ctx, input); !errors.Is(err, ErrDeviceIDConflict) {
			t.Errorf("bootstrap collision: %v", err)
		}
	}
	if _, err := RevokeDeviceApproval(ctx, "Edge-1", "test"); err != nil {
		t.Fatal(err)
	}
	enr := pendingReplacementForTest(t, input.DeviceID)
	if list, err := ListEnrollments(ctx, EnrollmentStatusPending, 100); err != nil || len(list) != 1 || list[0].ReplacesDeviceID != "" {
		t.Fatalf("pending: %+v, %v", list, err)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Params = gin.Params{{Key: "enrollment_id", Value: strconv.FormatInt(enr.EnrollmentID, 10)}}
	postCenterDeviceEnrollmentApprove(c)
	devices, err := ListDevices(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if pgtest.Enabled() {
		if w.Code != http.StatusOK || len(devices) != 2 {
			t.Fatalf("approval: %d, devices=%d", w.Code, len(devices))
		}
		return
	}
	if w.Code != http.StatusConflict || len(devices) != 1 || devices[0].Status != DeviceStatusRevoked || devices[0].PublicKeyFingerprintSHA256 != owner.Fingerprint {
		t.Fatalf("approval: %d, devices=%+v", w.Code, devices)
	}
	if _, err := RejectEnrollment(ctx, enr.EnrollmentID, "test", "collision"); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentDeviceIDDatabaseCollation(t *testing.T) {
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	storedID := "EDGE-1"
	if pgtest.MySQLEnabled() {
		// Only a pre-existing row can contain an accent outside the accepted ID alphabet.
		storedID = "Édge-1"
	}
	insertRemoteSSHApprovedDeviceForTest(t, storedID)
	enr := pendingReplacementForTest(t, "Edge-1")
	_, err := ApproveEnrollment(ctx, enr.EnrollmentID, "test")
	if pgtest.MySQLEnabled() {
		if !errors.Is(err, ErrDeviceIDConflict) {
			t.Fatalf("accent collision: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if devices, err := ListDevices(ctx, true); err != nil || len(devices) != 2 {
		t.Fatalf("devices: %+v, %v", devices, err)
	}
}

func pendingReplacementForTest(t *testing.T, deviceID string) EnrollmentRecord {
	t.Helper()
	ctx := context.Background()
	_, token, err := CreateEnrollmentToken(ctx, EnrollmentTokenCreate{Label: "test", CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	other := signedEnrollmentFixtureForTest(t, deviceID, "key-2", "nonce-other-2", time.Now().UTC())
	key, _ := base64.StdEncoding.DecodeString(other.Request.PublicKeyPEMB64)
	enr, err := CreatePendingEnrollment(ctx, enrollmentInsert{DeviceID: deviceID, KeyID: "key-2", PublicKeyPEM: string(key), PublicKeyFingerprintSHA256: other.Fingerprint, LicenseKeyHash: enrollmentTokenHash(token), NonceHash: strings.Repeat("a", 64), BodyHash: strings.Repeat("b", 64), SignatureB64: "c2ln"})
	if err != nil {
		t.Fatal(err)
	}
	return enr
}

func TestPendingEnrollmentNamesReplacedDevice(t *testing.T) {
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	const id = "Edge-1"
	enr := pendingReplacementForTest(t, id)
	check := func(want string) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/?status=all", nil)
		getCenterDeviceEnrollments(c)
		var body struct {
			Enrollments []struct {
				Replaces string `json:"replaces_device_id"`
			} `json:"enrollments"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Enrollments) != 1 || body.Enrollments[0].Replaces != want {
			t.Fatalf("want replacement %q, got %s", want, w.Body)
		}
	}
	check("")
	insertRemoteSSHApprovedDeviceForTest(t, id)
	check(id)
	if _, err := ApproveEnrollment(ctx, enr.EnrollmentID, "test"); err != nil {
		t.Fatal(err)
	}
	check("")
}

func TestCenterSettingsConcurrentSessionCreate(t *testing.T) {
	setupRemoteSSHStoreTest(t)
	oldTTL, oldIdle := config.AdminSessionTTL, config.RemoteSSHIdleTimeout
	defer func() { config.AdminSessionTTL, config.RemoteSSHIdleTimeout = oldTTL, oldIdle }()
	cfg := CenterSettingsConfig{AdminSessionTTLSeconds: 3600, RemoteSSH: &CenterSettingsRemoteSSHConfig{Center: CenterSettingsRemoteSSHCenterConfig{Enabled: true, MaxTTLSec: 900, IdleTimeoutSec: 300, MaxSessionsTotal: 16, MaxSessionsPerDevice: 1}}}
	key := remoteSSHPublicKeyForTest(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 10; i++ {
			_ = displayCenterSettingsConfig(RuntimeConfig{}, CenterSettingsConfig{})
			_, err := CreateRemoteSSHSession(context.Background(), RemoteSSHSessionCreate{DeviceID: "no-such-device", Reason: "test", OperatorPublicKey: key})
			if !errors.Is(err, ErrDeviceStatusNotFound) {
				t.Errorf("session: %v", err)
				return
			}
		}
	}()
	close(start)
	for i := 0; i < 10; i++ {
		if err := applyCenterMutableSettings(cfg); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
}

// At repeatable read, an identical MySQL upsert creates no new row version.
// Each writer must still see the first assignment.
func TestCenterIdenticalFirstAssignmentsRunConcurrently(t *testing.T) {
	s := newOpenAPITestServer(t)
	ctx := context.Background()
	if err := TouchApprovedDeviceHeartbeat(ctx, s.deviceID, 1000, DeviceRuntimeInventory{
		OS: "linux", Arch: "amd64", DistroID: "ubuntu", DistroIDLike: "debian", DistroVersion: "24.04",
		RuntimeDeploymentSupported: true,
		RuntimeInventory: []DeviceRuntimeSummary{
			{RuntimeFamily: RuntimeFamilyPHPFPM, RuntimeID: "php84", Available: true, UsageReported: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	proxy, err := BuildProxyRuleBundleForDevice(ctx, ProxyRuleBundleBuild{
		DeviceID: s.deviceID, SourceProxyETag: "proxy:1:a",
		Raw: `{"upstreams":[{"name":"a","url":"http://127.0.0.1:8080"}]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	waf := s.reportBundle([]edgeartifactbundle.RuleFile{{Path: "tukuyomi.conf", Kind: "base", Body: []byte("SecRuleEngine On\n")}}, 1000)
	build, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := StoreRuntimeArtifactBundle(ctx, build.Compressed, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		write func() (string, error)
		want  string
	}{
		{"proxy", func() (string, error) {
			rec, err := AssignProxyRuleBundleToDevice(ctx, ProxyRuleAssignmentUpdate{DeviceID: s.deviceID, BundleRevision: proxy.BundleRevision, AssignedAtUnix: 1001})
			return rec.BundleRevision, err
		}, proxy.BundleRevision},
		{"waf", func() (string, error) {
			rec, err := AssignWAFRuleBundleToDevice(ctx, WAFRuleAssignmentUpdate{DeviceID: s.deviceID, BundleRevision: waf, AssignedAtUnix: 1001})
			return rec.BundleRevision, err
		}, waf},
		{"install", func() (string, error) {
			rec, err := AssignRuntimeArtifactToDevice(ctx, RuntimeAssignmentUpdate{DeviceID: s.deviceID, RuntimeFamily: RuntimeFamilyPHPFPM, RuntimeID: "php83", ArtifactRevision: artifact.ArtifactRevision, AssignedAtUnix: 1001})
			return rec.DesiredArtifactRevision, err
		}, artifact.ArtifactRevision},
		{"remove", func() (string, error) {
			rec, err := RequestRuntimeRemovalForDevice(ctx, RuntimeAssignmentUpdate{DeviceID: s.deviceID, RuntimeFamily: RuntimeFamilyPHPFPM, RuntimeID: "php84", AssignedAtUnix: 1001})
			return rec.DesiredState, err
		}, RuntimeAssignmentDesiredRemoved},
		{"remote-ssh", func() (string, error) {
			rec, err := UpsertRemoteSSHPolicy(ctx, RemoteSSHPolicyUpdate{DeviceID: s.deviceID, Enabled: true, MaxTTLSec: 600, RequireReason: true, UpdatedAtUnix: 1001})
			return rec.DeviceID, err
		}, s.deviceID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < 6; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if got, err := tc.write(); err != nil || got != tc.want {
						t.Errorf("write returned %q, %v, want %q", got, err, tc.want)
					}
				}()
			}
			close(start)
			wg.Wait()
		})
	}
}
