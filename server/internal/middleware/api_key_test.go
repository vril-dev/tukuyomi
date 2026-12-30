package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/config"
)

func TestAdminAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAuthConfig()
	defer restore()

	tests := []struct {
		name         string
		authDisabled bool
		resolver     AdminAuthResolver
		expectedCode int
	}{
		{
			name:         "auth disabled allows request",
			authDisabled: true,
			expectedCode: http.StatusOK,
		},
		{
			name:         "resolver principal accepted",
			authDisabled: false,
			resolver: func(*gin.Context) (AdminAuthResult, bool, error) {
				return AdminAuthResult{
					Principal: adminauth.Principal{
						UserID:   1,
						Username: "admin",
						Role:     adminauth.AdminRoleOwner,
						AuthKind: adminauth.AuthKindSession,
					},
					Mode:          string(adminauth.AuthKindSession),
					FallbackActor: "admin",
				}, true, nil
			},
			expectedCode: http.StatusOK,
		},
		{
			name:         "missing credential rejected",
			authDisabled: false,
			resolver: func(*gin.Context) (AdminAuthResult, bool, error) {
				return AdminAuthResult{}, false, nil
			},
			expectedCode: http.StatusUnauthorized,
		},
		{
			name:         "resolver error rejected",
			authDisabled: false,
			resolver: func(*gin.Context) (AdminAuthResult, bool, error) {
				return AdminAuthResult{}, false, errors.New("invalid credential")
			},
			expectedCode: http.StatusUnauthorized,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			config.APIAuthDisable = tc.authDisabled
			SetAdminAuthResolver(tc.resolver)
			t.Cleanup(func() {
				SetAdminAuthResolver(nil)
			})

			r := gin.New()
			r.Use(AdminAuth())
			r.GET("/protected", func(c *gin.Context) {
				c.Status(http.StatusOK)
			})

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			w := httptest.NewRecorder()

			r.ServeHTTP(w, req)
			if w.Code != tc.expectedCode {
				t.Fatalf("status=%d want=%d", w.Code, tc.expectedCode)
			}
		})
	}
}

func TestAdminAuthSetsPrincipalContext(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAuthConfig()
	defer restore()

	config.APIAuthDisable = false
	SetAdminAuthResolver(func(*gin.Context) (AdminAuthResult, bool, error) {
		return AdminAuthResult{
			Principal: adminauth.Principal{
				UserID:       7,
				Username:     "operator",
				Role:         adminauth.AdminRoleOperator,
				AuthKind:     adminauth.AuthKindToken,
				CredentialID: "11",
				Scopes:       []string{"admin:read"},
			},
			Mode:          string(adminauth.AuthKindToken),
			FallbackActor: "operator",
		}, true, nil
	})
	defer SetAdminAuthResolver(nil)

	r := gin.New()
	r.Use(AdminAuth())
	r.GET("/protected", func(c *gin.Context) {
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
			"actor":    c.GetString("tukuyomi.admin_actor"),
			"mode":     c.GetString("tukuyomi.admin_auth_mode"),
			"username": principal.Username,
		})
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", w.Code, http.StatusOK, w.Body.String())
	}
	if got := w.Body.String(); got == "" || !containsAll(got, `"actor":"operator"`, `"mode":"token"`, `"username":"operator"`) {
		t.Fatalf("unexpected body=%s", got)
	}
}

func TestAdminAuthTokenScopeRestrictsMutations(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAuthConfig()
	defer restore()

	config.APIAuthDisable = false
	SetAdminAuthResolver(func(*gin.Context) (AdminAuthResult, bool, error) {
		return AdminAuthResult{
			Principal: adminauth.Principal{
				UserID:       7,
				Username:     "operator",
				Role:         adminauth.AdminRoleOperator,
				AuthKind:     adminauth.AuthKindToken,
				CredentialID: "11",
				Scopes:       []string{"admin:read"},
			},
			Mode:          string(adminauth.AuthKindToken),
			FallbackActor: "operator",
		}, true, nil
	})
	defer SetAdminAuthResolver(nil)

	r := gin.New()
	r.Use(AdminAuth())
	routes := map[string]int{
		"/protected":             http.StatusForbidden,
		"/proxy-rules/dry-run":   http.StatusOK,
		"/proxy-rules/probe":     http.StatusForbidden,
		"/runtime-apps/validate": http.StatusForbidden,
	}
	for path, want := range routes {
		r.POST(path, func(c *gin.Context) {
			c.Status(http.StatusOK)
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
		if w.Code != want {
			t.Errorf("POST %s: status=%d want=%d body=%s", path, w.Code, want, w.Body.String())
		}
	}
}

func TestAdminAuthWriteTokenAllowsMutation(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAuthConfig()
	defer restore()

	config.APIAuthDisable = false
	SetAdminAuthResolver(func(*gin.Context) (AdminAuthResult, bool, error) {
		return AdminAuthResult{
			Principal: adminauth.Principal{
				UserID:       7,
				Username:     "operator",
				Role:         adminauth.AdminRoleOperator,
				AuthKind:     adminauth.AuthKindToken,
				CredentialID: "11",
				Scopes:       []string{"admin:write"},
			},
			Mode:          string(adminauth.AuthKindToken),
			FallbackActor: "operator",
		}, true, nil
	})
	defer SetAdminAuthResolver(nil)

	r := gin.New()
	r.Use(AdminAuth())
	r.POST("/protected", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/protected", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", w.Code, http.StatusOK, w.Body.String())
	}
}

func saveAuthConfig() func() {
	oldDisable := config.APIAuthDisable
	adminAuthResolverMu.RLock()
	oldResolver := adminAuthResolver
	adminAuthResolverMu.RUnlock()
	return func() {
		config.APIAuthDisable = oldDisable
		SetAdminAuthResolver(oldResolver)
	}
}

func containsAll(value string, needles ...string) bool {
	for _, needle := range needles {
		if !strings.Contains(value, needle) {
			return false
		}
	}
	return true
}

func TestAdminAuthViewerMayOnlyReadAndProtectTheOwnSignIn(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAuthConfig()
	defer restore()
	config.APIAuthDisable = false
	principal := adminauth.Principal{UserID: 7, Username: "viewer"}
	SetAdminAuthResolver(func(*gin.Context) (AdminAuthResult, bool, error) {
		return AdminAuthResult{Principal: principal, Mode: string(principal.AuthKind)}, true, nil
	})
	defer SetAdminAuthResolver(nil)

	r := gin.New()
	api := r.Group("/api", AdminAuth())
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
		api.Handle(method, "/rules", ok)
	}
	api.PUT("/auth/password", ok)
	api.PUT("/auth/account", ok)
	api.POST("/auth/api-tokens", ok)
	api.POST("/auth/api-tokens/:token_id/revoke", ok)
	api.POST("/auth/mfa/enable", ok)
	api.POST("/proxy-rules/dry-run", ok)
	api.POST("/proxy-rules/probe", ok)
	api.POST("/proxy-rules/validate", ok)
	api.PUT("/proxy-rules/dry-run", ok)

	for _, tc := range []struct {
		role   adminauth.AdminRole
		kind   adminauth.AuthKind
		method string
		path   string
		want   int
	}{
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodGet, "/api/rules", http.StatusOK},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPost, "/api/rules", http.StatusForbidden},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPut, "/api/rules", http.StatusForbidden},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodDelete, "/api/rules", http.StatusForbidden},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPut, "/api/auth/password", http.StatusOK},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPost, "/api/auth/mfa/enable", http.StatusOK},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPost, "/api/auth/api-tokens/3/revoke", http.StatusOK},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPost, "/api/auth/api-tokens", http.StatusForbidden},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPut, "/api/auth/account", http.StatusForbidden},
		// A token made while the viewer could still make one has the write scope.
		{adminauth.AdminRoleViewer, adminauth.AuthKindToken, http.MethodGet, "/api/rules", http.StatusOK},
		{adminauth.AdminRoleViewer, adminauth.AuthKindToken, http.MethodPut, "/api/rules", http.StatusForbidden},
		{adminauth.AdminRoleOperator, adminauth.AuthKindSession, http.MethodPut, "/api/rules", http.StatusOK},
		{adminauth.AdminRoleOwner, adminauth.AuthKindSession, http.MethodPut, "/api/rules", http.StatusOK},
		// A dry-run changes nothing. A probe connects to an address of the caller.
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPost, "/api/proxy-rules/dry-run", http.StatusOK},
		{adminauth.AdminRoleViewer, adminauth.AuthKindToken, http.MethodPost, "/api/proxy-rules/dry-run", http.StatusOK},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPut, "/api/proxy-rules/dry-run", http.StatusForbidden},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPost, "/api/proxy-rules/probe", http.StatusForbidden},
		{adminauth.AdminRoleViewer, adminauth.AuthKindSession, http.MethodPost, "/api/proxy-rules/validate", http.StatusForbidden},
	} {
		principal.Role, principal.AuthKind = tc.role, tc.kind
		principal.Scopes = []string{"admin:write"}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s %s %s: status=%d want %d body=%s", tc.role, tc.kind, tc.method, tc.path, w.Code, tc.want, w.Body.String())
		}
	}
}
