package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/adminguard"
	"tukuyomi/internal/adminseed"
	"tukuyomi/internal/config"
	"tukuyomi/internal/middleware"
)

func TestAdminLoginRejectsLegacyAPIKeyPayload(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	r := gin.New()
	RegisterAdminAuthRoutes(r)

	loginBody, _ := json.Marshal(map[string]string{"api_key": "old-shared-key"})
	loginReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRes := httptest.NewRecorder()
	r.ServeHTTP(loginRes, loginReq)

	if loginRes.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want=%d body=%s", loginRes.Code, http.StatusUnauthorized, loginRes.Body.String())
	}
}

func TestAdminLoginHonorsAdminAccessMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	config.AdminExternalMode = "deny_external"
	config.AdminTrustedCIDRs = []string{"127.0.0.1/32"}
	config.AdminTrustForwardedFor = false
	config.AdminRateLimitEnabled = false
	initAdminGuardsForTest(t)

	r := gin.New()
	RegisterAdminAuthRoutes(r)

	loginBody, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "password",
	})
	loginReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.RemoteAddr = "203.0.113.10:12345"
	loginRes := httptest.NewRecorder()
	r.ServeHTTP(loginRes, loginReq)

	if loginRes.Code != http.StatusForbidden {
		t.Fatalf("status=%d want=%d body=%s", loginRes.Code, http.StatusForbidden, loginRes.Body.String())
	}
}

func TestAdminLoginHonorsAdminRateLimitMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	config.AdminExternalMode = "full_external"
	config.AdminRateLimitEnabled = true
	config.AdminRateLimitRPS = 1
	config.AdminRateLimitBurst = 1
	config.AdminRateLimitStatusCode = http.StatusTooManyRequests
	config.AdminRateLimitRetryAfter = 1
	initAdminGuardsForTest(t)

	r := gin.New()
	RegisterAdminAuthRoutes(r)

	store := initConfigDBStoreForTest(t)
	passwordHash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if _, err := store.createAdminUser("admin", "", adminauth.AdminRoleOwner, passwordHash, false, time.Now().UTC()); err != nil {
		t.Fatalf("create admin user: %v", err)
	}

	loginBody, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "correct horse battery staple",
	})

	// The first request has no password to check. That takes long on a busy machine, and
	// the limit lets another request pass after a second.
	firstReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", strings.NewReader("{"))
	firstReq.Header.Set("Content-Type", "application/json")
	firstReq.RemoteAddr = "127.0.0.1:12345"
	firstRes := httptest.NewRecorder()
	r.ServeHTTP(firstRes, firstReq)
	if firstRes.Code != http.StatusBadRequest {
		t.Fatalf("first login status=%d want=%d body=%s", firstRes.Code, http.StatusBadRequest, firstRes.Body.String())
	}

	secondReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(loginBody))
	secondReq.Header.Set("Content-Type", "application/json")
	secondReq.RemoteAddr = "127.0.0.1:12345"
	secondRes := httptest.NewRecorder()
	r.ServeHTTP(secondRes, secondReq)
	if secondRes.Code != http.StatusTooManyRequests {
		t.Fatalf("second login status=%d want=%d body=%s", secondRes.Code, http.StatusTooManyRequests, secondRes.Body.String())
	}
}

func TestAdminAuthDBPasswordSessionFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	store := initConfigDBStoreForTest(t)
	passwordHash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if _, err := store.createAdminUser("admin", "admin@example.test", adminauth.AdminRoleOwner, passwordHash, true, time.Now().UTC()); err != nil {
		t.Fatalf("create admin user: %v", err)
	}

	r := gin.New()
	RegisterAdminAuthRoutes(r)
	protected := r.Group(config.APIBasePath, middleware.AdminAuth())
	protected.POST("/protected", func(c *gin.Context) {
		principalValue, ok := c.Get("tukuyomi.admin_principal")
		if !ok {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "missing principal"})
			return
		}
		principal, ok := principalValue.(adminauth.Principal)
		if !ok {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "invalid principal"})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"mode":     c.GetString("tukuyomi.admin_auth_mode"),
			"username": principal.Username,
			"role":     principal.Role,
		})
	})

	loginBody, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "correct horse battery staple",
	})
	loginReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRes := httptest.NewRecorder()
	r.ServeHTTP(loginRes, loginReq)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login status=%d want=%d body=%s", loginRes.Code, http.StatusOK, loginRes.Body.String())
	}

	sessionCookie := findCookie(loginRes.Result().Cookies(), adminauth.SessionCookieName)
	csrfCookie := findCookie(loginRes.Result().Cookies(), adminauth.CSRFCookieName)
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatalf("expected db session and csrf cookies, got=%v", loginRes.Result().Cookies())
	}
	if !bytes.Contains(loginRes.Body.Bytes(), []byte(`"username":"admin"`)) {
		t.Fatalf("expected username in login body, got=%s", loginRes.Body.String())
	}
	if !bytes.Contains(loginRes.Body.Bytes(), []byte(`"must_change_password":true`)) {
		t.Fatalf("expected must_change_password in login body, got=%s", loginRes.Body.String())
	}

	sessionReq := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/auth/session", nil)
	sessionReq.AddCookie(sessionCookie)
	sessionReq.AddCookie(csrfCookie)
	sessionRes := httptest.NewRecorder()
	r.ServeHTTP(sessionRes, sessionReq)
	if sessionRes.Code != http.StatusOK {
		t.Fatalf("session status=%d want=%d body=%s", sessionRes.Code, http.StatusOK, sessionRes.Body.String())
	}
	if !bytes.Contains(sessionRes.Body.Bytes(), []byte(`"username":"admin"`)) {
		t.Fatalf("expected username in session body, got=%s", sessionRes.Body.String())
	}
	if !bytes.Contains(sessionRes.Body.Bytes(), []byte(`"must_change_password":true`)) {
		t.Fatalf("expected must_change_password in session body, got=%s", sessionRes.Body.String())
	}

	protectedReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/protected", nil)
	protectedReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	protectedReq.AddCookie(sessionCookie)
	protectedReq.AddCookie(csrfCookie)
	protectedRes := httptest.NewRecorder()
	r.ServeHTTP(protectedRes, protectedReq)
	if protectedRes.Code != http.StatusForbidden || !strings.Contains(protectedRes.Body.String(), "password change required") {
		t.Fatalf("protected status=%d body=%s", protectedRes.Code, protectedRes.Body.String())
	}

	logoutReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/logout", nil)
	logoutReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	logoutReq.AddCookie(sessionCookie)
	logoutReq.AddCookie(csrfCookie)
	logoutRes := httptest.NewRecorder()
	r.ServeHTTP(logoutRes, logoutReq)
	if logoutRes.Code != http.StatusOK {
		t.Fatalf("logout status=%d want=%d body=%s", logoutRes.Code, http.StatusOK, logoutRes.Body.String())
	}

	afterLogoutReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/protected", nil)
	afterLogoutReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	afterLogoutReq.AddCookie(sessionCookie)
	afterLogoutReq.AddCookie(csrfCookie)
	afterLogoutRes := httptest.NewRecorder()
	r.ServeHTTP(afterLogoutRes, afterLogoutReq)
	if afterLogoutRes.Code != http.StatusUnauthorized {
		t.Fatalf("after logout status=%d want=%d body=%s", afterLogoutRes.Code, http.StatusUnauthorized, afterLogoutRes.Body.String())
	}
}

func TestAdminAuthRequiresPasswordChangeForSessionsAndTokens(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/custom-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	store := initConfigDBStoreForTest(t)
	hash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	user, err := store.createAdminUser("admin", "", adminauth.AdminRoleOwner, hash, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	pat, _, err := store.createAdminPersonalAccessToken(user.UserID, "ci", []string{"admin:write"}, nil, config.AdminSessionSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	r := gin.New()
	registerAdminAuthManagementRoutesForTest(r)
	r.GET(config.APIBasePath+"/status", middleware.AdminAuth(), func(c *gin.Context) { c.Status(http.StatusOK) })
	session, csrf := loginAdminForTest(t, r, "admin", "correct horse battery staple")
	for _, path := range []string{"/status", "/auth/account", "/auth/mfa", "/auth/api-tokens"} {
		req := httptest.NewRequest(http.MethodGet, config.APIBasePath+path, nil)
		req.AddCookie(session)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		if res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "password change required") {
			t.Errorf("%s status=%d body=%s", path, res.Code, res.Body.String())
		}
	}

	tokenReq := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/status", nil)
	tokenReq.Header.Set("Authorization", "Bearer "+pat.Token)
	res := httptest.NewRecorder()
	r.ServeHTTP(res, tokenReq)
	if res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "password change required") {
		t.Errorf("token status=%d body=%s", res.Code, res.Body.String())
	}

	body := `{"current_password":"correct horse battery staple","new_password":"new secure password"}`
	req := httptest.NewRequest(http.MethodPut, config.APIBasePath+"/auth/password", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(adminauth.CSRFHeaderName, csrf.Value)
	req.AddCookie(session)
	req.AddCookie(csrf)
	res = httptest.NewRecorder()
	r.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("password status=%d body=%s", res.Code, res.Body.String())
	}
	res = httptest.NewRecorder()
	r.ServeHTTP(res, tokenReq)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("token after password change status=%d body=%s want 401", res.Code, res.Body.String())
	}
}

func TestAdminAPITokensAreLimitedAndOldOnesRemoved(t *testing.T) {
	store := setupAdminPasswordCheckTest(t)
	now := time.Unix(1_800_000_000, 0).UTC()
	create := func(at time.Time, expiresAt *time.Time) (int64, error) {
		_, id, err := store.createAdminPersonalAccessToken(1, "label", []string{"admin:read"}, expiresAt, config.AdminSessionSecret, at)
		return id, err
	}
	expiry := now.Add(time.Hour)
	expired, err := create(now, &expiry)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := create(now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.revokeAdminPersonalAccessToken(1, revoked, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Hour)
	for i := 0; i < maxActiveAdminAPITokens; i++ {
		if _, err := create(later, nil); err != nil {
			t.Fatalf("token %d: %v", i+1, err)
		}
	}
	if _, err := create(later, nil); !errors.Is(err, errAdminAuthTokenLimit) {
		t.Fatalf("one token too many: err=%v", err)
	}
	for _, id := range []int64{expired, revoked} {
		if _, found, err := store.loadAdminPersonalAccessToken(1, id, later); err != nil || !found {
			t.Fatalf("token %d left the list early: found=%v err=%v", id, found, err)
		}
	}
	_, _ = create(now.Add(adminAPITokenHistoryTTL+2*time.Hour), nil)
	for _, id := range []int64{expired, revoked} {
		if _, found, err := store.loadAdminPersonalAccessToken(1, id, later); err != nil || found {
			t.Fatalf("token %d is kept after %v: found=%v err=%v", id, adminAPITokenHistoryTTL, found, err)
		}
	}
	if tokens, err := store.listAdminPersonalAccessTokens(1, later); err != nil || len(tokens) != maxActiveAdminAPITokens {
		t.Fatalf("tokens=%d err=%v want the %d without an end", len(tokens), err, maxActiveAdminAPITokens)
	}
}

func TestAdminAuthDBPersonalAccessTokenFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	store := initConfigDBStoreForTest(t)
	passwordHash, err := adminauth.HashPassword("unused-password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user, err := store.createAdminUser("automation", "", adminauth.AdminRoleOperator, passwordHash, false, time.Now().UTC())
	if err != nil {
		t.Fatalf("create admin user: %v", err)
	}
	pat, _, err := store.createAdminPersonalAccessToken(user.UserID, "ci", []string{"admin:read"}, nil, config.AdminSessionSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	r := gin.New()
	protected := r.Group(config.APIBasePath, middleware.AdminAuth())
	protected.GET("/protected", func(c *gin.Context) {
		principalValue, ok := c.Get("tukuyomi.admin_principal")
		if !ok {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "missing principal"})
			return
		}
		principal, ok := principalValue.(adminauth.Principal)
		if !ok {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "invalid principal"})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"mode":     c.GetString("tukuyomi.admin_auth_mode"),
			"username": principal.Username,
			"role":     principal.Role,
			"scopes":   principal.Scopes,
		})
	})

	req := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/protected", nil)
	req.Header.Set("Authorization", "Bearer "+pat.Token)
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if !bytes.Contains(res.Body.Bytes(), []byte(`"mode":"token"`)) {
		t.Fatalf("expected token mode, got=%s", res.Body.String())
	}
	if !bytes.Contains(res.Body.Bytes(), []byte(`"username":"automation"`)) {
		t.Fatalf("expected automation username, got=%s", res.Body.String())
	}
}

func TestAdminAuthManagementAccountAndPasswordFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	store := initConfigDBStoreForTest(t)
	passwordHash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if _, err := store.createAdminUser("admin", "admin@example.test", adminauth.AdminRoleOwner, passwordHash, false, time.Now().UTC()); err != nil {
		t.Fatalf("create admin user: %v", err)
	}

	r := gin.New()
	registerAdminAuthManagementRoutesForTest(r)
	sessionCookie, csrfCookie := loginAdminForTest(t, r, "admin", "correct horse battery staple")

	accountReq := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/auth/account", nil)
	accountReq.AddCookie(sessionCookie)
	accountReq.AddCookie(csrfCookie)
	accountRes := httptest.NewRecorder()
	r.ServeHTTP(accountRes, accountReq)
	if accountRes.Code != http.StatusOK {
		t.Fatalf("account status=%d want=%d body=%s", accountRes.Code, http.StatusOK, accountRes.Body.String())
	}
	if !bytes.Contains(accountRes.Body.Bytes(), []byte(`"email":"admin@example.test"`)) {
		t.Fatalf("expected account email, got=%s", accountRes.Body.String())
	}

	wrongUpdateBody, _ := json.Marshal(map[string]string{
		"username":         "admin2",
		"email":            "admin2@example.test",
		"current_password": "wrong password",
	})
	wrongUpdateReq := httptest.NewRequest(http.MethodPut, config.APIBasePath+"/auth/account", bytes.NewReader(wrongUpdateBody))
	wrongUpdateReq.Header.Set("Content-Type", "application/json")
	wrongUpdateReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	wrongUpdateReq.AddCookie(sessionCookie)
	wrongUpdateReq.AddCookie(csrfCookie)
	wrongUpdateRes := httptest.NewRecorder()
	r.ServeHTTP(wrongUpdateRes, wrongUpdateReq)
	if wrongUpdateRes.Code != http.StatusForbidden {
		t.Fatalf("wrong update status=%d want=%d body=%s", wrongUpdateRes.Code, http.StatusForbidden, wrongUpdateRes.Body.String())
	}

	updateBody, _ := json.Marshal(map[string]string{
		"username":         "admin2",
		"email":            "admin2@example.test",
		"current_password": "correct horse battery staple",
	})
	updateReq := httptest.NewRequest(http.MethodPut, config.APIBasePath+"/auth/account", bytes.NewReader(updateBody))
	updateReq.Header.Set("Content-Type", "application/json")
	updateReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	updateReq.AddCookie(sessionCookie)
	updateReq.AddCookie(csrfCookie)
	updateRes := httptest.NewRecorder()
	r.ServeHTTP(updateRes, updateReq)
	if updateRes.Code != http.StatusOK {
		t.Fatalf("update status=%d want=%d body=%s", updateRes.Code, http.StatusOK, updateRes.Body.String())
	}
	if !bytes.Contains(updateRes.Body.Bytes(), []byte(`"username":"admin2"`)) {
		t.Fatalf("expected updated username, got=%s", updateRes.Body.String())
	}

	passwordBody, _ := json.Marshal(map[string]string{
		"current_password": "correct horse battery staple",
		"new_password":     "new secure password",
	})
	passwordReq := httptest.NewRequest(http.MethodPut, config.APIBasePath+"/auth/password", bytes.NewReader(passwordBody))
	passwordReq.Header.Set("Content-Type", "application/json")
	passwordReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	passwordReq.AddCookie(sessionCookie)
	passwordReq.AddCookie(csrfCookie)
	passwordRes := httptest.NewRecorder()
	r.ServeHTTP(passwordRes, passwordReq)
	if passwordRes.Code != http.StatusOK {
		t.Fatalf("password status=%d want=%d body=%s", passwordRes.Code, http.StatusOK, passwordRes.Body.String())
	}
	if !bytes.Contains(passwordRes.Body.Bytes(), []byte(`"reauth_required":true`)) {
		t.Fatalf("expected reauth_required, got=%s", passwordRes.Body.String())
	}

	oldSessionReq := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/auth/session", nil)
	oldSessionReq.AddCookie(sessionCookie)
	oldSessionReq.AddCookie(csrfCookie)
	oldSessionRes := httptest.NewRecorder()
	r.ServeHTTP(oldSessionRes, oldSessionReq)
	if oldSessionRes.Code != http.StatusOK {
		t.Fatalf("old session status=%d want=%d body=%s", oldSessionRes.Code, http.StatusOK, oldSessionRes.Body.String())
	}
	if !bytes.Contains(oldSessionRes.Body.Bytes(), []byte(`"authenticated":false`)) {
		t.Fatalf("old session should be invalid, got=%s", oldSessionRes.Body.String())
	}

	loginAdminForTest(t, r, "admin2", "new secure password")
}

func TestAdminAuthMFASetupLoginAndRecoveryCodeFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	store := initConfigDBStoreForTest(t)
	passwordHash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if _, err := store.createAdminUser("admin", "admin@example.test", adminauth.AdminRoleOwner, passwordHash, false, time.Now().UTC()); err != nil {
		t.Fatalf("create admin user: %v", err)
	}

	r := gin.New()
	registerAdminAuthManagementRoutesForTest(r)
	sessionCookie, csrfCookie := loginAdminForTest(t, r, "admin", "correct horse battery staple")

	setupBody, _ := json.Marshal(map[string]string{
		"current_password": "correct horse battery staple",
	})
	setupReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/setup", bytes.NewReader(setupBody))
	setupReq.Header.Set("Content-Type", "application/json")
	setupReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	setupReq.AddCookie(sessionCookie)
	setupReq.AddCookie(csrfCookie)
	setupRes := httptest.NewRecorder()
	r.ServeHTTP(setupRes, setupReq)
	if setupRes.Code != http.StatusCreated {
		t.Fatalf("mfa setup status=%d want=%d body=%s", setupRes.Code, http.StatusCreated, setupRes.Body.String())
	}
	var setup adminMFASetupResponse
	if err := json.Unmarshal(setupRes.Body.Bytes(), &setup); err != nil {
		t.Fatalf("decode mfa setup: %v", err)
	}
	if setup.SetupID == "" || setup.Secret == "" || !strings.HasPrefix(setup.OtpauthURI, "otpauth://totp/") {
		t.Fatalf("invalid mfa setup response: %+v", setup)
	}
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFASetupCreated); got != 1 {
		t.Fatalf("mfa setup audit count=%d want 1", got)
	}

	code, _, err := adminauth.TOTPCode(setup.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	enableBody, _ := json.Marshal(map[string]string{
		"setup_id": setup.SetupID,
		"code":     code,
	})
	enableReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/enable", bytes.NewReader(enableBody))
	enableReq.Header.Set("Content-Type", "application/json")
	enableReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	enableReq.AddCookie(sessionCookie)
	enableReq.AddCookie(csrfCookie)
	enableRes := httptest.NewRecorder()
	r.ServeHTTP(enableRes, enableReq)
	if enableRes.Code != http.StatusOK {
		t.Fatalf("mfa enable status=%d want=%d body=%s", enableRes.Code, http.StatusOK, enableRes.Body.String())
	}
	var enabled adminMFAEnableResponse
	if err := json.Unmarshal(enableRes.Body.Bytes(), &enabled); err != nil {
		t.Fatalf("decode mfa enable: %v", err)
	}
	if !enabled.Enabled || len(enabled.RecoveryCodes) != adminMFARecoveryCodeCount {
		t.Fatalf("mfa enabled response=%+v", enabled)
	}
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFAEnabled); got != 1 {
		t.Fatalf("mfa enabled audit count=%d want 1", got)
	}

	duplicateEnableReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/enable", bytes.NewReader(enableBody))
	duplicateEnableReq.Header.Set("Content-Type", "application/json")
	duplicateEnableReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	duplicateEnableReq.AddCookie(sessionCookie)
	duplicateEnableReq.AddCookie(csrfCookie)
	duplicateEnableRes := httptest.NewRecorder()
	r.ServeHTTP(duplicateEnableRes, duplicateEnableReq)
	if duplicateEnableRes.Code != http.StatusConflict {
		t.Fatalf("duplicate mfa enable status=%d want=%d body=%s", duplicateEnableRes.Code, http.StatusConflict, duplicateEnableRes.Body.String())
	}

	resetupReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/setup", bytes.NewReader(setupBody))
	resetupReq.Header.Set("Content-Type", "application/json")
	resetupReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	resetupReq.AddCookie(sessionCookie)
	resetupReq.AddCookie(csrfCookie)
	resetupRes := httptest.NewRecorder()
	r.ServeHTTP(resetupRes, resetupReq)
	if resetupRes.Code != http.StatusConflict {
		t.Fatalf("mfa setup while enabled status=%d want=%d body=%s", resetupRes.Code, http.StatusConflict, resetupRes.Body.String())
	}

	loginBody, _ := json.Marshal(map[string]string{
		"identifier": "admin",
		"password":   "correct horse battery staple",
	})
	loginReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRes := httptest.NewRecorder()
	r.ServeHTTP(loginRes, loginReq)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("mfa login status=%d want=%d body=%s", loginRes.Code, http.StatusOK, loginRes.Body.String())
	}
	var challenge struct {
		Authenticated  bool   `json:"authenticated"`
		MFARequired    bool   `json:"mfa_required"`
		ChallengeToken string `json:"challenge_token"`
	}
	if err := json.Unmarshal(loginRes.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode mfa login challenge: %v", err)
	}
	if challenge.Authenticated || !challenge.MFARequired || challenge.ChallengeToken == "" {
		t.Fatalf("unexpected mfa challenge response=%+v body=%s", challenge, loginRes.Body.String())
	}
	if cookie := findCookie(loginRes.Result().Cookies(), adminauth.SessionCookieName); cookie != nil && cookie.Value != "" {
		t.Fatalf("mfa challenge response issued a non-empty session cookie: %+v", cookie)
	}

	verifyCode, _, err := adminauth.TOTPCode(setup.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("TOTPCode verify: %v", err)
	}
	verifyBody, _ := json.Marshal(map[string]string{
		"challenge_token": challenge.ChallengeToken,
		"code":            verifyCode,
	})
	verifyReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/verify", bytes.NewReader(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyRes := httptest.NewRecorder()
	r.ServeHTTP(verifyRes, verifyReq)
	if verifyRes.Code != http.StatusOK {
		t.Fatalf("mfa verify status=%d want=%d body=%s", verifyRes.Code, http.StatusOK, verifyRes.Body.String())
	}
	if findCookie(verifyRes.Result().Cookies(), adminauth.SessionCookieName) == nil {
		t.Fatalf("mfa verify response did not issue a session cookie")
	}
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFAVerified); got != 1 {
		t.Fatalf("mfa verify audit count=%d want 1", got)
	}

	loginRes = httptest.NewRecorder()
	loginReq = httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(loginRes, loginReq)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("second mfa login status=%d want=%d body=%s", loginRes.Code, http.StatusOK, loginRes.Body.String())
	}
	if err := json.Unmarshal(loginRes.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode second mfa login challenge: %v", err)
	}
	verifyBody, _ = json.Marshal(map[string]string{
		"challenge_token": challenge.ChallengeToken,
		"code":            enabled.RecoveryCodes[0],
	})
	verifyReq = httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/verify", bytes.NewReader(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyRes = httptest.NewRecorder()
	r.ServeHTTP(verifyRes, verifyReq)
	if verifyRes.Code != http.StatusOK {
		t.Fatalf("mfa recovery verify status=%d want=%d body=%s", verifyRes.Code, http.StatusOK, verifyRes.Body.String())
	}
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFAVerified); got != 2 {
		t.Fatalf("mfa verify audit count after recovery=%d want 2", got)
	}

	loginRes = httptest.NewRecorder()
	loginReq = httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(loginRes, loginReq)
	if err := json.Unmarshal(loginRes.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode third mfa login challenge: %v", err)
	}
	verifyBody, _ = json.Marshal(map[string]string{
		"challenge_token": challenge.ChallengeToken,
		"code":            enabled.RecoveryCodes[0],
	})
	verifyReq = httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/verify", bytes.NewReader(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyRes = httptest.NewRecorder()
	r.ServeHTTP(verifyRes, verifyReq)
	if verifyRes.Code != http.StatusUnauthorized {
		t.Fatalf("reused recovery code status=%d want=%d body=%s", verifyRes.Code, http.StatusUnauthorized, verifyRes.Body.String())
	}
}

func TestAdminMFAEmergencyDisableClearsMFAAndAudits(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.AdminSessionSecret = "session-secret-123456"
	store := initConfigDBStoreForTest(t)
	now := time.Now().UTC()
	passwordHash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user, err := store.createAdminUser("admin", "admin@example.test", adminauth.AdminRoleOwner, passwordHash, false, now)
	if err != nil {
		t.Fatalf("create admin user: %v", err)
	}
	setup, err := store.createAdminMFASetup(user, now)
	if err != nil {
		t.Fatalf("create mfa setup: %v", err)
	}
	code, _, err := adminauth.TOTPCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	if _, err := store.enableAdminMFAFromSetup(user.UserID, setup.SetupID, code, now); err != nil {
		t.Fatalf("enable mfa: %v", err)
	}
	status, err := store.loadAdminMFAStatus(user.UserID, now)
	if err != nil {
		t.Fatalf("load mfa status: %v", err)
	}
	if !status.Enabled || status.RecoveryCodesRemaining == 0 {
		t.Fatalf("mfa should be enabled before emergency disable: %+v", status)
	}

	result, err := DisableAdminMFAForUser(AdminMFAEmergencyDisableRequest{
		Username: "admin",
		Reason:   "lost authenticator",
		Now:      now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("DisableAdminMFAForUser: %v", err)
	}
	if result.UserID != user.UserID || result.Username != user.Username || !result.WasEnabled {
		t.Fatalf("unexpected disable result: %+v", result)
	}
	status, err = store.loadAdminMFAStatus(user.UserID, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("load mfa status after disable: %v", err)
	}
	if status.Enabled || status.RecoveryCodesRemaining != 0 {
		t.Fatalf("mfa should be disabled: %+v", status)
	}
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFAEmergencyDisabled); got != 1 {
		t.Fatalf("emergency audit count=%d want 1", got)
	}
}

func TestAdminAuthManagementAPITokenFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	store := initConfigDBStoreForTest(t)
	passwordHash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if _, err := store.createAdminUser("admin", "admin@example.test", adminauth.AdminRoleOwner, passwordHash, false, time.Now().UTC()); err != nil {
		t.Fatalf("create admin user: %v", err)
	}

	r := gin.New()
	registerAdminAuthManagementRoutesForTest(r)
	protected := r.Group(config.APIBasePath, middleware.AdminAuth())
	protected.POST("/protected", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})
	sessionCookie, csrfCookie := loginAdminForTest(t, r, "admin", "correct horse battery staple")

	createBody, _ := json.Marshal(map[string]any{
		"label":            "deploy",
		"scopes":           []string{"admin:write"},
		"current_password": "correct horse battery staple",
	})
	createReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/api-tokens", bytes.NewReader(createBody))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	createReq.AddCookie(sessionCookie)
	createReq.AddCookie(csrfCookie)
	createRes := httptest.NewRecorder()
	r.ServeHTTP(createRes, createReq)
	if createRes.Code != http.StatusCreated {
		t.Fatalf("create token status=%d want=%d body=%s", createRes.Code, http.StatusCreated, createRes.Body.String())
	}
	var created adminAPITokenCreateResponse
	if err := json.Unmarshal(createRes.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created token: %v", err)
	}
	if !strings.HasPrefix(created.Token, adminauth.PersonalAccessTokenPrefix) {
		t.Fatalf("token prefix mismatch: %q", created.Token)
	}
	if created.Record.TokenID <= 0 || !created.Record.Active {
		t.Fatalf("created record=%+v", created.Record)
	}

	listReq := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/auth/api-tokens", nil)
	listReq.AddCookie(sessionCookie)
	listReq.AddCookie(csrfCookie)
	listRes := httptest.NewRecorder()
	r.ServeHTTP(listRes, listReq)
	if listRes.Code != http.StatusOK {
		t.Fatalf("list token status=%d want=%d body=%s", listRes.Code, http.StatusOK, listRes.Body.String())
	}
	if bytes.Contains(listRes.Body.Bytes(), []byte(created.Token)) {
		t.Fatalf("list response leaked token secret: %s", listRes.Body.String())
	}

	tokenReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/protected", nil)
	tokenReq.Header.Set("Authorization", "Bearer "+created.Token)
	tokenRes := httptest.NewRecorder()
	r.ServeHTTP(tokenRes, tokenReq)
	if tokenRes.Code != http.StatusOK {
		t.Fatalf("token protected status=%d want=%d body=%s", tokenRes.Code, http.StatusOK, tokenRes.Body.String())
	}

	revokeReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/api-tokens/"+strconv.FormatInt(created.Record.TokenID, 10)+"/revoke", nil)
	revokeReq.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
	revokeReq.AddCookie(sessionCookie)
	revokeReq.AddCookie(csrfCookie)
	revokeRes := httptest.NewRecorder()
	r.ServeHTTP(revokeRes, revokeReq)
	if revokeRes.Code != http.StatusOK {
		t.Fatalf("revoke token status=%d want=%d body=%s", revokeRes.Code, http.StatusOK, revokeRes.Body.String())
	}

	revokedTokenReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/protected", nil)
	revokedTokenReq.Header.Set("Authorization", "Bearer "+created.Token)
	revokedTokenRes := httptest.NewRecorder()
	r.ServeHTTP(revokedTokenRes, revokedTokenReq)
	if revokedTokenRes.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token status=%d want=%d body=%s", revokedTokenRes.Code, http.StatusUnauthorized, revokedTokenRes.Body.String())
	}
}

func TestAdminAuthManagementRejectsTokenAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	store := initConfigDBStoreForTest(t)
	passwordHash, err := adminauth.HashPassword("unused-password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user, err := store.createAdminUser("automation", "", adminauth.AdminRoleOperator, passwordHash, false, time.Now().UTC())
	if err != nil {
		t.Fatalf("create admin user: %v", err)
	}
	pat, _, err := store.createAdminPersonalAccessToken(user.UserID, "ci", []string{"admin:write"}, nil, config.AdminSessionSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	r := gin.New()
	registerAdminAuthManagementRoutesForTest(r)

	req := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/auth/account", nil)
	req.Header.Set("Authorization", "Bearer "+pat.Token)
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("status=%d want=%d body=%s", res.Code, http.StatusForbidden, res.Body.String())
	}
}

func TestEnsureAdminBootstrapOwnerFromEnvCreatesOnlyWhenEmpty(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminAuthConfig()
	defer restore()

	config.AdminSessionSecret = "session-secret-123456"
	store := initConfigDBStoreForTest(t)
	t.Setenv(AdminBootstrapUsernameEnv, "owner")
	t.Setenv(AdminBootstrapEmailEnv, "owner@example.test")
	t.Setenv(AdminBootstrapPasswordEnv, "correct horse battery staple")

	created, err := EnsureAdminBootstrapOwnerFromEnv()
	if err != nil {
		t.Fatalf("bootstrap owner: %v", err)
	}
	if !created {
		t.Fatalf("created=false want true")
	}

	principal, ok, err := store.authenticateAdminPassword("owner", "correct horse battery staple", time.Now().UTC())
	if err != nil {
		t.Fatalf("authenticate bootstrap owner: %v", err)
	}
	if !ok {
		t.Fatalf("authenticate bootstrap owner ok=false want true")
	}
	if principal.Role != adminauth.AdminRoleOwner {
		t.Fatalf("role=%q want owner", principal.Role)
	}
	if principal.MustChangePassword {
		t.Fatal("a password that the operator chose must be changed")
	}

	created, err = EnsureAdminBootstrapOwnerFromEnv()
	if err != nil {
		t.Fatalf("second bootstrap owner: %v", err)
	}
	if created {
		t.Fatalf("second bootstrap created=true want false")
	}
	count, err := store.countAdminUsers()
	if err != nil {
		t.Fatalf("count admin users: %v", err)
	}
	if count != 1 {
		t.Fatalf("admin user count=%d want 1", count)
	}
}

func TestImportAdminUsersSeedStorageCreatesInitialOwner(t *testing.T) {
	gin.SetMode(gin.TestMode)

	store := initConfigDBStoreForTest(t)
	seedDir := t.TempDir()
	seedRaw := []byte(`{
  "users": [
    {
      "username": "seed-admin",
      "email": "seed-admin@example.test",
      "role": "owner",
      "password": "correct horse battery staple",
      "must_change_password": true
    }
  ]
}`)
	if err := os.WriteFile(filepath.Join(seedDir, startupAdminUsersSeedName), seedRaw, 0o600); err != nil {
		t.Fatalf("write admin user seed: %v", err)
	}
	t.Setenv(startupSeedConfDirEnv, seedDir)

	if err := importAdminUsersSeedStorage(); err != nil {
		t.Fatalf("import admin user seed: %v", err)
	}
	count, err := store.countAdminUsers()
	if err != nil {
		t.Fatalf("count admin users: %v", err)
	}
	if count != 1 {
		t.Fatalf("admin user count=%d want 1", count)
	}
	principal, ok, err := store.authenticateAdminPassword("seed-admin", "correct horse battery staple", time.Now().UTC())
	if err != nil {
		t.Fatalf("authenticate seed admin: %v", err)
	}
	if !ok {
		t.Fatalf("authenticate seed admin ok=false want true")
	}
	if principal.Role != adminauth.AdminRoleOwner {
		t.Fatalf("seed admin role=%q want owner", principal.Role)
	}
	if !principal.MustChangePassword {
		t.Fatalf("seed admin must_change_password=false want true")
	}

	if err := importAdminUsersSeedStorage(); err != nil {
		t.Fatalf("second import admin user seed: %v", err)
	}
	count, err = store.countAdminUsers()
	if err != nil {
		t.Fatalf("count admin users after second import: %v", err)
	}
	if count != 1 {
		t.Fatalf("admin user count after second import=%d want 1", count)
	}
}

// The bundled seed holds no password: the import makes one and shows it once.
func TestImportBundledAdminUsersSeedGeneratesPassword(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	t.Setenv("WAF_DB_IMPORT_SEED_BUNDLE_FILE", filepath.Join("..", "..", "..", "seeds", "conf", "config-bundle.json"))
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	if err := importAdminUsersSeedStorage(); err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`generated password: (\S+)`).FindStringSubmatch(logged.String())
	if match == nil {
		t.Fatalf("the generated password was not shown: %s", logged.String())
	}
	now := time.Now().UTC()
	principal, ok, err := store.authenticateAdminPassword("admin", match[1], now)
	if err != nil || !ok || !principal.MustChangePassword {
		t.Fatalf("shown password: ok=%v must_change=%v err=%v", ok, principal.MustChangePassword, err)
	}
	if _, ok, _ := store.authenticateAdminPassword("admin", adminseed.PublishedPassword, now); ok {
		t.Fatal("the published password signs in")
	}
	logged.Reset()
	if err := importAdminUsersSeedStorage(); err != nil || logged.Len() != 0 {
		t.Fatalf("second import: err=%v log=%s", err, logged.String())
	}
}

func TestImportAdminUsersSeedUsesOwnerFromEnv(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	t.Setenv("WAF_DB_IMPORT_SEED_BUNDLE_FILE", filepath.Join("..", "..", "..", "seeds", "conf", "config-bundle.json"))
	t.Setenv(AdminBootstrapUsernameEnv, "boss")
	t.Setenv(AdminBootstrapPasswordEnv, adminseed.PublishedPassword)
	if err := importAdminUsersSeedStorage(); err == nil || !strings.Contains(err.Error(), AdminBootstrapPasswordEnv) {
		t.Fatalf("published password in the environment: err=%v", err)
	}
	t.Setenv(AdminBootstrapPasswordEnv, "correct horse battery staple")
	if err := importAdminUsersSeedStorage(); err != nil {
		t.Fatal(err)
	}
	if count, err := store.countAdminUsers(); err != nil || count != 1 {
		t.Fatalf("users=%d err=%v want only the owner of the environment", count, err)
	}
	if _, ok, err := store.authenticateAdminPassword("boss", "correct horse battery staple", time.Now().UTC()); err != nil || !ok {
		t.Fatalf("owner of the environment: ok=%v err=%v", ok, err)
	}
}

func TestPrepareAdminUsersSeedRejectsPasswordChangeDisabled(t *testing.T) {
	raw := []byte(`{
  "users": [
    {
      "username": "seed-admin",
      "role": "owner",
      "password": "correct horse battery staple",
      "must_change_password": false
    }
  ]
}`)
	if _, err := prepareAdminUsersSeed(raw); err == nil || !strings.Contains(err.Error(), "must_change_password") {
		t.Fatalf("prepareAdminUsersSeed err=%v want must_change_password rejection", err)
	}
}

func registerAdminAuthManagementRoutesForTest(r *gin.Engine) {
	RegisterAdminAuthRoutes(r)
	api := r.Group(config.APIBasePath, middleware.AdminAuth())
	api.GET("/auth/account", GetAdminAccount)
	api.PUT("/auth/account", PutAdminAccount)
	api.PUT("/auth/password", PutAdminPassword)
	api.GET("/auth/mfa", GetAdminMFA)
	api.POST("/auth/mfa/setup", PostAdminMFASetup)
	api.POST("/auth/mfa/enable", PostAdminMFAEnable)
	api.POST("/auth/mfa/recovery-codes/regenerate", PostAdminMFARecoveryCodesRegenerate)
	api.POST("/auth/mfa/disable", PostAdminMFADisable)
	api.GET("/auth/api-tokens", GetAdminAPITokens)
	api.POST("/auth/api-tokens", PostAdminAPIToken)
	api.POST("/auth/api-tokens/:token_id/revoke", PostAdminAPITokenRevoke)
}

func loginAdminForTest(t *testing.T, r *gin.Engine, identifier string, password string) (*http.Cookie, *http.Cookie) {
	t.Helper()
	loginBody, _ := json.Marshal(map[string]string{
		"identifier": identifier,
		"password":   password,
	})
	loginReq := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRes := httptest.NewRecorder()
	r.ServeHTTP(loginRes, loginReq)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login status=%d want=%d body=%s", loginRes.Code, http.StatusOK, loginRes.Body.String())
	}
	sessionCookie := findCookie(loginRes.Result().Cookies(), adminauth.SessionCookieName)
	csrfCookie := findCookie(loginRes.Result().Cookies(), adminauth.CSRFCookieName)
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatalf("expected session and csrf cookies, got=%v", loginRes.Result().Cookies())
	}
	return sessionCookie, csrfCookie
}

func countAdminAuthAuditForTest(t *testing.T, store *wafEventStore, eventType string) int {
	t.Helper()
	var count int
	if err := store.queryRow(`SELECT COUNT(*) FROM admin_auth_audit WHERE event_type = ?`, eventType).Scan(&count); err != nil {
		t.Fatalf("count admin auth audit: %v", err)
	}
	return count
}

func saveAdminAuthConfig() func() {
	oldBasePath := config.APIBasePath
	oldDisable := config.APIAuthDisable
	oldSecret := config.AdminSessionSecret
	oldTTL := config.AdminSessionTTL
	oldExternalMode := config.AdminExternalMode
	oldTrustedCIDRs := append([]string(nil), config.AdminTrustedCIDRs...)
	oldTrustForwardedFor := config.AdminTrustForwardedFor
	oldRateLimitEnabled := config.AdminRateLimitEnabled
	oldRateLimitRPS := config.AdminRateLimitRPS
	oldRateLimitBurst := config.AdminRateLimitBurst
	oldRateLimitStatusCode := config.AdminRateLimitStatusCode
	oldRateLimitRetryAfter := config.AdminRateLimitRetryAfter
	return func() {
		config.APIBasePath = oldBasePath
		config.APIAuthDisable = oldDisable
		config.AdminSessionSecret = oldSecret
		config.AdminSessionTTL = oldTTL
		config.AdminExternalMode = oldExternalMode
		config.AdminTrustedCIDRs = oldTrustedCIDRs
		config.AdminTrustForwardedFor = oldTrustForwardedFor
		config.AdminRateLimitEnabled = oldRateLimitEnabled
		config.AdminRateLimitRPS = oldRateLimitRPS
		config.AdminRateLimitBurst = oldRateLimitBurst
		config.AdminRateLimitStatusCode = oldRateLimitStatusCode
		config.AdminRateLimitRetryAfter = oldRateLimitRetryAfter
		_ = InitAdminGuards()
	}
}

func allowAdminGuardsForTest(t *testing.T) {
	t.Helper()
	config.AdminExternalMode = "full_external"
	config.AdminTrustedCIDRs = nil
	config.AdminTrustForwardedFor = false
	config.AdminRateLimitEnabled = false
	initAdminGuardsForTest(t)
}

func initAdminGuardsForTest(t *testing.T) {
	t.Helper()
	if err := InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func TestAdminMFAVerifyEndsChallengeAfterFiveCodeChecks(t *testing.T) {
	r, store, user, secret, _ := setupAdminMFAUserForTest(t)

	challenge := postAdminMFALoginForTest(t, r)
	for i := 0; i < adminMFAChallengeMaxAttempts; i++ {
		res := postAdminMFAVerifyForTest(r, challenge, wrongAdminTOTPCodeForTest(t, secret))
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d status=%d want=%d body=%s", i+1, res.Code, http.StatusUnauthorized, res.Body.String())
		}
	}
	res := postAdminMFAVerifyForTest(r, challenge, currentAdminTOTPCodeForTest(t, secret))
	if res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "mfa challenge is invalid or expired") {
		t.Fatalf("correct code after %d checks status=%d body=%s want 403 invalid or expired", adminMFAChallengeMaxAttempts, res.Code, res.Body.String())
	}

	res = postAdminMFAVerifyForTest(r, postAdminMFALoginForTest(t, r), currentAdminTOTPCodeForTest(t, secret))
	if res.Code != http.StatusOK {
		t.Fatalf("new challenge status=%d want=%d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if failed, lockedUntil := adminMFALockStateForTest(t, store, user.UserID); failed != 0 || lockedUntil != 0 {
		t.Fatalf("after success failed_attempts=%d locked_until_unix=%d want 0 0", failed, lockedUntil)
	}
}

func TestAdminMFAVerifyLocksAuthenticatorCodesAcrossChallenges(t *testing.T) {
	r, store, user, secret, recoveryCodes := setupAdminMFAUserForTest(t)

	failAdminMFAUntilLockedForTest(t, r, secret)
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFALocked); got != 1 {
		t.Fatalf("mfa_locked audit count=%d want 1", got)
	}

	challenge := postAdminMFALoginForTest(t, r)
	res := postAdminMFAVerifyForTest(r, challenge, currentAdminTOTPCodeForTest(t, secret))
	if res.Code != http.StatusTooManyRequests {
		t.Fatalf("correct code while locked status=%d want=%d body=%s", res.Code, http.StatusTooManyRequests, res.Body.String())
	}
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFALocked); got != 1 {
		t.Fatalf("mfa_locked audit count while locked=%d want 1", got)
	}

	res = postAdminMFAVerifyForTest(r, challenge, recoveryCodes[0])
	if res.Code != http.StatusOK {
		t.Fatalf("recovery code while locked status=%d want=%d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if failed, lockedUntil := adminMFALockStateForTest(t, store, user.UserID); failed != 0 || lockedUntil != 0 {
		t.Fatalf("after recovery code failed_attempts=%d locked_until_unix=%d want 0 0", failed, lockedUntil)
	}

	failAdminMFAUntilLockedForTest(t, r, secret)
	if _, err := store.exec(`UPDATE admin_mfa_totp SET locked_until_unix = ? WHERE user_id = ?`, time.Now().UTC().Unix()-1, user.UserID); err != nil {
		t.Fatalf("end lock: %v", err)
	}
	res = postAdminMFAVerifyForTest(r, postAdminMFALoginForTest(t, r), currentAdminTOTPCodeForTest(t, secret))
	if res.Code != http.StatusOK {
		t.Fatalf("correct code after the lock ended status=%d want=%d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
}

func TestAdminMFAVerifyParallelWrongCodesStopAtTheUserLimit(t *testing.T) {
	r, store, user, secret, _ := setupAdminMFAUserForTest(t)

	const challenges = 6
	tokens := make([]string, 0, challenges)
	for i := 0; i < challenges; i++ {
		tokens = append(tokens, postAdminMFALoginForTest(t, r))
	}
	wrong := wrongAdminTOTPCodeForTest(t, secret)
	codes := make(chan int, challenges*adminMFAChallengeMaxAttempts)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, token := range tokens {
		for i := 0; i < adminMFAChallengeMaxAttempts; i++ {
			wg.Add(1)
			go func(token string) {
				defer wg.Done()
				<-start
				codes <- postAdminMFAVerifyForTest(r, token, wrong).Code
			}(token)
		}
	}
	close(start)
	wg.Wait()
	close(codes)

	counts := map[int]int{}
	for code := range codes {
		counts[code]++
	}
	if counts[http.StatusUnauthorized] > adminMFAMaxFailedAttempts-1 {
		t.Fatalf("checked wrong codes=%d want at most %d (statuses=%v)", counts[http.StatusUnauthorized], adminMFAMaxFailedAttempts-1, counts)
	}
	if counts[http.StatusUnauthorized]+counts[http.StatusTooManyRequests] != challenges*adminMFAChallengeMaxAttempts {
		t.Fatalf("unexpected statuses=%v", counts)
	}
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFALocked); got != 1 {
		t.Fatalf("mfa_locked audit count=%d want 1", got)
	}
	if _, lockedUntil := adminMFALockStateForTest(t, store, user.UserID); lockedUntil <= time.Now().UTC().Unix() {
		t.Fatalf("locked_until_unix=%d want a lock in the future", lockedUntil)
	}
}

func TestAdminMFADisableWithWrongCodesCountsTowardTheLock(t *testing.T) {
	r, store, user, secret, _ := setupAdminMFAUserForTest(t)
	sessionCookie, csrfCookie := postAdminMFALoginWithCodeForTest(t, r, secret)

	wrong := wrongAdminTOTPCodeForTest(t, secret)
	var res *httptest.ResponseRecorder
	for i := 0; i < adminMFAMaxFailedAttempts; i++ {
		body, _ := json.Marshal(map[string]string{
			"current_password": "correct horse battery staple",
			"code":             wrong,
		})
		req := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/disable", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(adminauth.CSRFHeaderName, csrfCookie.Value)
		req.AddCookie(sessionCookie)
		req.AddCookie(csrfCookie)
		res = httptest.NewRecorder()
		r.ServeHTTP(res, req)
		if i < adminMFAMaxFailedAttempts-1 && res.Code != http.StatusForbidden {
			t.Fatalf("wrong disable code %d status=%d want=%d body=%s", i+1, res.Code, http.StatusForbidden, res.Body.String())
		}
	}
	if res.Code != http.StatusTooManyRequests || res.Header().Get("Retry-After") == "" {
		t.Fatalf("last wrong disable code status=%d retry-after=%q want 429 with Retry-After body=%s", res.Code, res.Header().Get("Retry-After"), res.Body.String())
	}
	if got := countAdminAuthAuditForTest(t, store, adminAuthAuditEventMFALocked); got != 1 {
		t.Fatalf("mfa_locked audit count=%d want 1", got)
	}
	if enabled, err := store.adminMFAEnabled(user.UserID); err != nil || !enabled {
		t.Fatalf("mfa enabled=%v err=%v want still enabled", enabled, err)
	}
	verify := postAdminMFAVerifyForTest(r, postAdminMFALoginForTest(t, r), currentAdminTOTPCodeForTest(t, secret))
	if verify.Code != http.StatusTooManyRequests {
		t.Fatalf("login verify after disable failures status=%d want=%d body=%s", verify.Code, http.StatusTooManyRequests, verify.Body.String())
	}
}

func TestAdminMFAEmergencyDisableAndEnableAgainClearTheLock(t *testing.T) {
	r, store, user, secret, _ := setupAdminMFAUserForTest(t)
	failAdminMFAUntilLockedForTest(t, r, secret)

	if _, err := DisableAdminMFAForUser(AdminMFAEmergencyDisableRequest{Username: user.Username, Reason: "locked out"}); err != nil {
		t.Fatalf("DisableAdminMFAForUser: %v", err)
	}
	now := time.Now().UTC()
	setup, err := store.createAdminMFASetup(user, now)
	if err != nil {
		t.Fatalf("create mfa setup: %v", err)
	}
	code, _, err := adminauth.TOTPCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	if _, err := store.enableAdminMFAFromSetup(user.UserID, setup.SetupID, code, now); err != nil {
		t.Fatalf("enable mfa again: %v", err)
	}
	if failed, lockedUntil := adminMFALockStateForTest(t, store, user.UserID); failed != 0 || lockedUntil != 0 {
		t.Fatalf("after enabling again failed_attempts=%d locked_until_unix=%d want 0 0", failed, lockedUntil)
	}
	res := postAdminMFAVerifyForTest(r, postAdminMFALoginForTest(t, r), currentAdminTOTPCodeForTest(t, setup.Secret))
	if res.Code != http.StatusOK {
		t.Fatalf("verify after enabling again status=%d want=%d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
}

func TestUpsertAdminMFATOTPStatementResetsAttemptLimits(t *testing.T) {
	for _, driver := range []string{logStatsDBDriverSQLite, logStatsDBDriverMySQL, logStatsDBDriverPostgres} {
		stmt := (&wafEventStore{dbDriver: driver}).upsertAdminMFATOTPStatement()
		if !strings.Contains(stmt, "failed_attempts = 0") || !strings.Contains(stmt, "locked_until_unix = 0") {
			t.Fatalf("driver %s upsert does not reset the attempt limits:\n%s", driver, stmt)
		}
	}
}

// setupAdminMFAUserForTest creates an owner with MFA enabled and the admin
// rate limiter disabled, so only the MFA attempt limits apply.
func setupAdminMFAUserForTest(t *testing.T) (*gin.Engine, *wafEventStore, adminUserRecord, string, []string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	restore := saveAdminAuthConfig()
	t.Cleanup(restore)
	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	allowAdminGuardsForTest(t)

	store := initConfigDBStoreForTest(t)
	now := time.Now().UTC()
	passwordHash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user, err := store.createAdminUser("admin", "admin@example.test", adminauth.AdminRoleOwner, passwordHash, false, now)
	if err != nil {
		t.Fatalf("create admin user: %v", err)
	}
	setup, err := store.createAdminMFASetup(user, now)
	if err != nil {
		t.Fatalf("create mfa setup: %v", err)
	}
	code, _, err := adminauth.TOTPCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	recoveryCodes, err := store.enableAdminMFAFromSetup(user.UserID, setup.SetupID, code, now)
	if err != nil {
		t.Fatalf("enable mfa: %v", err)
	}
	r := gin.New()
	registerAdminAuthManagementRoutesForTest(r)
	return r, store, user, setup.Secret, recoveryCodes
}

func postAdminMFALoginForTest(t *testing.T, r *gin.Engine) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"identifier": "admin",
		"password":   "correct horse battery staple",
	})
	req := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	var challenge struct {
		MFARequired    bool   `json:"mfa_required"`
		ChallengeToken string `json:"challenge_token"`
	}
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &challenge) != nil || !challenge.MFARequired || challenge.ChallengeToken == "" {
		t.Fatalf("mfa login status=%d body=%s want an mfa challenge", res.Code, res.Body.String())
	}
	return challenge.ChallengeToken
}

func postAdminMFAVerifyForTest(r *gin.Engine, challengeToken string, code string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{
		"challenge_token": challengeToken,
		"code":            code,
	})
	req := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/mfa/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	return res
}

func postAdminMFALoginWithCodeForTest(t *testing.T, r *gin.Engine, secret string) (*http.Cookie, *http.Cookie) {
	t.Helper()
	res := postAdminMFAVerifyForTest(r, postAdminMFALoginForTest(t, r), currentAdminTOTPCodeForTest(t, secret))
	if res.Code != http.StatusOK {
		t.Fatalf("mfa verify status=%d want=%d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	sessionCookie := findCookie(res.Result().Cookies(), adminauth.SessionCookieName)
	csrfCookie := findCookie(res.Result().Cookies(), adminauth.CSRFCookieName)
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatalf("expected session and csrf cookies, got=%v", res.Result().Cookies())
	}
	return sessionCookie, csrfCookie
}

// failAdminMFAUntilLockedForTest sends wrong codes over two challenges until
// the user limit is reached and checks that the last one starts the lock.
func failAdminMFAUntilLockedForTest(t *testing.T, r *gin.Engine, secret string) {
	t.Helper()
	wrong := wrongAdminTOTPCodeForTest(t, secret)
	var challenge string
	for i := 0; i < adminMFAMaxFailedAttempts; i++ {
		if i%adminMFAChallengeMaxAttempts == 0 {
			challenge = postAdminMFALoginForTest(t, r)
		}
		res := postAdminMFAVerifyForTest(r, challenge, wrong)
		if i < adminMFAMaxFailedAttempts-1 {
			if res.Code != http.StatusUnauthorized {
				t.Fatalf("wrong code %d status=%d want=%d body=%s", i+1, res.Code, http.StatusUnauthorized, res.Body.String())
			}
			continue
		}
		retryAfter, err := strconv.Atoi(res.Header().Get("Retry-After"))
		if res.Code != http.StatusTooManyRequests || err != nil || retryAfter < 1 || retryAfter > int(adminMFALockDuration/time.Second) {
			t.Fatalf("wrong code %d status=%d retry-after=%q body=%s want 429 within the lock", i+1, res.Code, res.Header().Get("Retry-After"), res.Body.String())
		}
		if !strings.Contains(res.Body.String(), "too many failed mfa attempts") {
			t.Fatalf("lock body=%s", res.Body.String())
		}
	}
}

func currentAdminTOTPCodeForTest(t *testing.T, secret string) string {
	t.Helper()
	code, _, err := adminauth.TOTPCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	return code
}

// wrongAdminTOTPCodeForTest returns a six-digit code that does not match any
// step the server could accept around now.
func wrongAdminTOTPCodeForTest(t *testing.T, secret string) string {
	t.Helper()
	now := time.Now().UTC()
	valid := map[string]bool{}
	for step := -2; step <= 2; step++ {
		code, _, err := adminauth.TOTPCode(secret, now.Add(time.Duration(step)*time.Duration(adminauth.TOTPPeriodSeconds)*time.Second))
		if err != nil {
			t.Fatalf("TOTPCode: %v", err)
		}
		valid[code] = true
	}
	for candidate := 0; ; candidate++ {
		code := strconv.Itoa(1000000 + candidate)[1:]
		if !valid[code] {
			return code
		}
	}
}

func adminMFALockStateForTest(t *testing.T, store *wafEventStore, userID int64) (int64, int64) {
	t.Helper()
	var failed, lockedUntil int64
	if err := store.queryRow(`SELECT failed_attempts, locked_until_unix FROM admin_mfa_totp WHERE user_id = ?`, userID).Scan(&failed, &lockedUntil); err != nil {
		t.Fatalf("load mfa lock state: %v", err)
	}
	return failed, lockedUntil
}

type adminAuthReadCounter struct {
	r io.Reader
	n int
}

func (c *adminAuthReadCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func setupAdminPasswordCheckTest(t *testing.T) *wafEventStore {
	t.Helper()
	gin.SetMode(gin.TestMode)
	restore := saveAdminAuthConfig()
	t.Cleanup(restore)
	config.APIBasePath = "/tukuyomi-api"
	config.APIAuthDisable = false
	config.AdminSessionSecret = "session-secret-123456"
	config.AdminSessionTTL = time.Hour
	config.AdminExternalMode = "full_external"
	initAdminGuardsForTest(t)
	store := initConfigDBStoreForTest(t)
	passwordHash, err := adminauth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if _, err := store.createAdminUser("admin", "", adminauth.AdminRoleOwner, passwordHash, false, time.Now().UTC()); err != nil {
		t.Fatalf("create admin user: %v", err)
	}
	if _, err := store.createAdminUser("gone", "", adminauth.AdminRoleViewer, passwordHash, false, time.Now().UTC()); err != nil {
		t.Fatalf("create disabled user: %v", err)
	}
	if _, err := store.exec(`UPDATE admin_users SET disabled_at_unix = ? WHERE username_normalized = ?`, time.Now().UTC().Unix(), "gone"); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	return store
}

func postAdminLoginForTest(r *gin.Engine, identifier, password string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"identifier": identifier, "password": password})
	req := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.10:1234"
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	return res
}

// The sign-in and MFA bodies are read up to 8 KiB, not to their end.
func TestAdminAuthBodiesAreLimited(t *testing.T) {
	setupAdminPasswordCheckTest(t)
	r := gin.New()
	RegisterAdminAuthRoutes(r)
	for _, path := range []string{"/auth/login", "/auth/mfa/verify"} {
		t.Run(path, func(t *testing.T) {
			rc := &adminAuthReadCounter{r: io.MultiReader(strings.NewReader(`{"identifier":"admin","password":"`), strings.NewReader(strings.Repeat("a", 32<<20)), strings.NewReader(`"}`))}
			req := httptest.NewRequest(http.MethodPost, config.APIBasePath+path, rc)
			req.Header.Set("Content-Type", "application/json")
			res := httptest.NewRecorder()
			r.ServeHTTP(res, req)
			if res.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400", res.Code)
			}
			if rc.n > 64<<10 {
				t.Fatalf("read %d bytes of a 32 MiB body", rc.n)
			}
		})
	}
	// A body under the limit is still parsed.
	if res := postAdminLoginForTest(r, "admin", strings.Repeat("a", 6000)); res.Code != http.StatusUnauthorized {
		t.Fatalf("7 KiB login: status=%d want 401", res.Code)
	}
}

// A password over the length argon2id accepts is wrong credentials, not an
// internal error.
func TestAdminLoginTooLongPasswordIsUnauthorized(t *testing.T) {
	setupAdminPasswordCheckTest(t)
	r := gin.New()
	RegisterAdminAuthRoutes(r)
	if res := postAdminLoginForTest(r, "admin", strings.Repeat("a", 1025)); res.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s want 401", res.Code, res.Body.String())
	}
}

// Ten wrong passwords lock the user name for the client address, for the
// sign-in and for the password checks of a session, and for no other address.
func TestAdminPasswordAttemptsAreLimited(t *testing.T) {
	store := setupAdminPasswordCheckTest(t)
	const password = "correct horse battery staple"
	r := gin.New()
	registerAdminAuthManagementRoutesForTest(r)
	session, csrf := loginAdminForTest(t, r, "admin", password)

	for _, name := range []string{"admin", "nobody"} {
		for i := 0; i < adminguard.PasswordMaxFailedAttempts; i++ {
			if res := postAdminLoginForTest(r, name, "wrong password"); res.Code != http.StatusUnauthorized {
				t.Fatalf("%s attempt %d: status=%d body=%s", name, i+1, res.Code, res.Body.String())
			}
		}
		res := postAdminLoginForTest(r, name, password)
		if res.Code != http.StatusTooManyRequests {
			t.Fatalf("%s after the limit: status=%d body=%s want 429", name, res.Code, res.Body.String())
		}
		if after, err := strconv.Atoi(res.Header().Get("Retry-After")); err != nil || after < 1 || after > int(adminguard.PasswordLockDuration/time.Second) {
			t.Fatalf("%s Retry-After=%q", name, res.Header().Get("Retry-After"))
		}
	}
	// loginAdminForTest signs in from another address.
	loginAdminForTest(t, r, "admin", password)

	putAccount := func(current string) int {
		body, _ := json.Marshal(map[string]string{"current_password": current, "username": "admin"})
		req := httptest.NewRequest(http.MethodPut, config.APIBasePath+"/auth/account", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(adminauth.CSRFHeaderName, csrf.Value)
		req.AddCookie(session)
		req.AddCookie(csrf)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		return res.Code
	}
	for i := 0; i < adminguard.PasswordMaxFailedAttempts-1; i++ {
		if code := putAccount("wrong password"); code != http.StatusForbidden {
			t.Fatalf("session attempt %d: status=%d want 403", i+1, code)
		}
	}
	if code := putAccount(password); code != http.StatusOK {
		t.Fatalf("correct password on the last attempt: status=%d want 200", code)
	}
	if _, err := store.exec("DELETE FROM admin_auth_audit WHERE event_type = 'password_locked'"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < adminguard.PasswordMaxFailedAttempts-1; i++ {
		putAccount("wrong password")
	}
	if n := countAdminAuthAuditForTest(t, store, "password_locked"); n != 0 {
		t.Fatalf("lock records after a correct password and %d wrong ones: %d", adminguard.PasswordMaxFailedAttempts-1, n)
	}
	putAccount("wrong password")
	if n := countAdminAuthAuditForTest(t, store, "password_locked"); n != 1 {
		t.Fatalf("lock records after session password checks: %d", n)
	}
	if code := putAccount(password); code != http.StatusTooManyRequests {
		t.Fatalf("session after the limit: status=%d want 429", code)
	}
}

// Unknown and disabled users take a password check too, so the answer time
// does not tell which names exist.
func TestAdminLoginChecksPasswordForUnknownUsers(t *testing.T) {
	setupAdminPasswordCheckTest(t)
	r := gin.New()
	RegisterAdminAuthRoutes(r)
	// The fastest of a few sign-ins, so a pause of the machine does not
	// decide the comparison.
	timed := func(identifier string) time.Duration {
		var fastest time.Duration
		for i := 0; i < 3; i++ {
			start := time.Now()
			if res := postAdminLoginForTest(r, identifier, "wrong password"); res.Code != http.StatusUnauthorized {
				t.Fatalf("%s: status=%d want 401", identifier, res.Code)
			}
			if d := time.Since(start); i == 0 || d < fastest {
				fastest = d
			}
		}
		return fastest
	}
	known := timed("admin")
	for _, identifier := range []string{"nobody", "gone"} {
		if got := timed(identifier); got < known/4 {
			t.Fatalf("%s took %v, a known user %v: the password check was skipped", identifier, got, known)
		}
	}
}

// Sign-ins wait for a free password check slot and get 503 when none is free
// in time; the rejection is counted.
func TestAdminLoginPasswordCheckLimit(t *testing.T) {
	setupAdminPasswordCheckTest(t)
	guard := middleware.NewQueuedConcurrencyGuard(1, 1, 300*time.Millisecond, "admin_login")
	r := gin.New()
	registerAdminAuthRoutesAtWithCookieNames(r, config.APIBasePath, adminauth.DefaultCookieNames(), true, guard)

	if !guard.Acquire() {
		t.Fatal("could not take the only slot")
	}
	rejected := adminPasswordCheckRejectedTotal.Load()
	res := postAdminLoginForTest(r, "admin", "correct horse battery staple")
	if res.Code != http.StatusServiceUnavailable || !strings.Contains(res.Body.String(), "admin_login") {
		t.Fatalf("slot taken: status=%d body=%s want 503 admin_login", res.Code, res.Body.String())
	}
	if got := adminPasswordCheckRejectedTotal.Load() - rejected; got != 1 {
		t.Fatalf("rejections +%d want +1", got)
	}
	// A sign-in that is not even well formed does not wait for a slot.
	if res := postAdminLoginForTest(r, "admin", ""); res.Code != http.StatusUnauthorized {
		t.Fatalf("empty password: status=%d want 401", res.Code)
	}
	// A queued sign-in gets the slot when it is released.
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- postAdminLoginForTest(r, "admin", "correct horse battery staple") }()
	time.Sleep(50 * time.Millisecond)
	guard.Release()
	if res := <-done; res.Code != http.StatusOK {
		t.Fatalf("queued sign-in: status=%d body=%s want 200", res.Code, res.Body.String())
	}
	if res := postAdminLoginForTest(r, "admin", "correct horse battery staple"); res.Code != http.StatusOK {
		t.Fatalf("free slot: status=%d want 200", res.Code)
	}
}

// Signed-in password checks have their own slots, so they work while the
// sign-in slots are full, and are limited the same way.
func TestAdminPasswordCheckLimitForSignedInRoutes(t *testing.T) {
	setupAdminPasswordCheckTest(t)
	loginGuard := middleware.NewQueuedConcurrencyGuard(1, 0, 0, "admin_login")
	checkGuard := middleware.NewQueuedConcurrencyGuard(1, 0, 0, "admin_password_check")
	r := gin.New()
	registerAdminAuthRoutesAtWithCookieNames(r, config.APIBasePath, adminauth.DefaultCookieNames(), true, loginGuard)
	api := r.Group(config.APIBasePath, middleware.AdminAuth())
	api.PUT("/auth/account", AdminPasswordCheckLimit(checkGuard), PutAdminAccount)
	session, csrf := loginAdminForTest(t, r, "admin", "correct horse battery staple")

	putAccount := func() *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"current_password": "correct horse battery staple", "username": "admin"})
		req := httptest.NewRequest(http.MethodPut, config.APIBasePath+"/auth/account", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(adminauth.CSRFHeaderName, csrf.Value)
		req.AddCookie(session)
		req.AddCookie(csrf)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		return res
	}
	if !loginGuard.Acquire() {
		t.Fatal("could not take the sign-in slot")
	}
	defer loginGuard.Release()
	if res := putAccount(); res.Code != http.StatusOK {
		t.Fatalf("sign-in slots full: status=%d body=%s want 200", res.Code, res.Body.String())
	}
	if !checkGuard.Acquire() {
		t.Fatal("could not take the password check slot")
	}
	res := putAccount()
	checkGuard.Release()
	if res.Code != http.StatusServiceUnavailable || !strings.Contains(res.Body.String(), "admin_password_check") {
		t.Fatalf("password check slots full: status=%d body=%s want 503", res.Code, res.Body.String())
	}
}

func TestAdminAuthAuditSessionAndCredentialChanges(t *testing.T) {
	store := setupAdminPasswordCheckTest(t)
	r := gin.New()
	registerAdminAuthManagementRoutesForTest(r)
	const password = "correct horse battery staple"
	session, csrf := loginAdminForTest(t, r, "admin", password)
	do := func(method, path string, body map[string]any, want int) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, config.APIBasePath+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(adminauth.CSRFHeaderName, csrf.Value)
		req.AddCookie(session)
		req.AddCookie(csrf)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s: status=%d want %d", path, res.Code, want)
		}
		return res
	}
	res := do(http.MethodPost, "/auth/api-tokens", map[string]any{"label": "deploy", "scopes": []string{"admin:read"}, "current_password": password}, http.StatusCreated)
	var created adminAPITokenCreateResponse
	if err := json.Unmarshal(res.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	path := "/auth/api-tokens/" + strconv.FormatInt(created.Record.TokenID, 10) + "/revoke"
	do(http.MethodPost, path, nil, http.StatusOK)
	do(http.MethodPost, path, nil, http.StatusNotFound)
	do(http.MethodPut, "/auth/password", map[string]any{"current_password": password, "new_password": "another secure password"}, http.StatusOK)
	for _, event := range []string{"signed_in", "api_token_created", "api_token_revoked", "password_changed"} {
		if n := countAdminAuthAuditForTest(t, store, event); n != 1 {
			t.Errorf("%s count=%d", event, n)
			continue
		}
		var username, metadata string
		if err := store.queryRow("SELECT username,metadata_json FROM admin_auth_audit WHERE event_type = ?", event).Scan(&username, &metadata); err != nil {
			t.Fatal(err)
		}
		if username != "admin" || strings.Contains(metadata, created.Token) || strings.Contains(metadata, password) {
			t.Errorf("unexpected audit data for %s", event)
		}
		if strings.HasPrefix(event, "api_token_") {
			var m struct {
				TokenID int64 `json:"token_id"`
			}
			if err := json.Unmarshal([]byte(metadata), &m); err != nil || m.TokenID != created.Record.TokenID {
				t.Errorf("missing token ID for %s", event)
			}
		}
	}
}

func TestAdminPasswordLockAudit(t *testing.T) {
	store := setupAdminPasswordCheckTest(t)
	r := gin.New()
	RegisterAdminAuthRoutes(r)
	lock := func(name, addr string) {
		t.Helper()
		for attempt := 1; attempt <= adminguard.PasswordMaxFailedAttempts+1; attempt++ {
			want := http.StatusUnauthorized
			if attempt > adminguard.PasswordMaxFailedAttempts {
				want = http.StatusTooManyRequests
			}
			body, _ := json.Marshal(map[string]string{"identifier": name, "password": "wrong password"})
			req := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/auth/login", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = addr
			res := httptest.NewRecorder()
			r.ServeHTTP(res, req)
			if res.Code != want {
				t.Fatalf("%s from %s, attempt %d: status=%d want %d", name, addr, attempt, res.Code, want)
			}
			if attempt == adminguard.PasswordMaxFailedAttempts-1 && name == "admin" && addr == "192.0.2.1:1" && countAdminAuthAuditForTest(t, store, "password_locked") != 0 {
				t.Fatal("recorded before the lock")
			}
		}
	}
	// Whoever has no account cannot fill the table: neither with names that do
	// not exist nor with more addresses.
	lock("unknown-account", "192.0.2.1:1")
	if n := countAdminAuthAuditForTest(t, store, "password_locked"); n != 0 {
		t.Fatalf("records of an unknown name=%d", n)
	}
	lock("admin", "192.0.2.1:1")
	lock("admin", "192.0.2.2:1")
	if n := countAdminAuthAuditForTest(t, store, "password_locked"); n != 1 {
		t.Fatalf("records of one account=%d want 1", n)
	}
	var username, ip string
	if err := store.queryRow("SELECT username, ip FROM admin_auth_audit WHERE event_type = 'password_locked'").Scan(&username, &ip); err != nil || username != "admin" || ip != "192.0.2.1" {
		t.Fatalf("username=%q ip=%q err=%v", username, ip, err)
	}
	// A lock after that time is a new record.
	if _, err := store.exec("UPDATE admin_auth_audit SET created_at_unix = created_at_unix - ?", int64(adminguard.PasswordLockDuration/time.Second)+1); err != nil {
		t.Fatal(err)
	}
	lock("admin", "192.0.2.3:1")
	if n := countAdminAuthAuditForTest(t, store, "password_locked"); n != 2 {
		t.Fatalf("records after the time of a lock=%d want 2", n)
	}
}

func TestAdminAuthAuditUserAgent(t *testing.T) {
	store := setupAdminPasswordCheckTest(t)
	for _, agent := range []string{"client\xff", strings.Repeat("a", 511) + "あ"} {
		if err := store.recordAdminAuthAudit("signed_in", adminUserRecord{}, "session", "", true, "", agent, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		var stored string
		if err := store.queryRow("SELECT user_agent FROM admin_auth_audit ORDER BY event_id DESC LIMIT 1").Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if !utf8.ValidString(stored) || len(stored) > 512 || stored == "" {
			t.Errorf("invalid stored User-Agent, bytes=%d", len(stored))
		}
	}
	user, found, err := store.loadAdminUserForLogin("admin")
	if err != nil || !found {
		t.Fatalf("load user: %v", err)
	}
	if _, _, err := store.createAdminMFAChallenge(user.UserID, "", "client\xff", time.Now()); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := store.queryRow("SELECT user_agent FROM admin_mfa_challenges WHERE user_id = ?", user.UserID).Scan(&stored); err != nil || !utf8.ValidString(stored) {
		t.Fatalf("invalid challenge User-Agent: %v", err)
	}
}

func TestAdminLoginSurvivesAuditFailure(t *testing.T) {
	store := setupAdminPasswordCheckTest(t)
	if _, err := store.exec("DROP TABLE admin_auth_audit"); err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	RegisterAdminAuthRoutes(r)
	loginAdminForTest(t, r, "admin", "correct horse battery staple")
}
