package adminhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/config"
)

func TestReadOnlyMutationMiddlewareAllowsWhenDisabled(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminReadOnlyConfig()
	defer restore()
	config.AdminReadOnly = false

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/mutate", nil)

	called := false
	ReadOnlyMutationMiddleware()(c)
	if !c.IsAborted() {
		called = true
	}

	if !called {
		t.Fatal("middleware should allow request when read-only is disabled")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d", rec.Code, http.StatusOK)
	}
}

func TestReadOnlyMutationMiddlewareBlocksWhenEnabled(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveAdminReadOnlyConfig()
	defer restore()
	config.AdminReadOnly = true

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/mutate", nil)

	ReadOnlyMutationMiddleware()(c)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), ReadOnlyMessage) {
		t.Fatalf("body=%q missing message %q", rec.Body.String(), ReadOnlyMessage)
	}
}

func TestReadOnlyMutationMiddlewareAllowsOnlyRequiredPasswordChange(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := saveAdminReadOnlyConfig()
	defer restore()
	config.AdminReadOnly = true

	r := gin.New()
	principal := adminauth.Principal{UserID: 1, Username: "admin", Role: adminauth.AdminRoleOwner, AuthKind: adminauth.AuthKindSession, MustChangePassword: true}
	r.Use(func(c *gin.Context) { c.Set("tukuyomi.admin_principal", principal) }, ReadOnlyMutationMiddleware())
	r.PUT(config.APIBasePath+"/auth/password", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.PUT(config.APIBasePath+"/auth/account", func(c *gin.Context) { c.Status(http.StatusOK) })
	// Center has its own API base path.
	r.PUT("/center-api/auth/password", func(c *gin.Context) { c.Status(http.StatusOK) })
	for _, tc := range []struct {
		path     string
		required bool
		want     int
	}{
		{config.APIBasePath + "/auth/password", true, http.StatusOK},
		{config.APIBasePath + "/auth/account", true, http.StatusForbidden},
		{config.APIBasePath + "/auth/password", false, http.StatusForbidden},
		{"/center-api/auth/password", true, http.StatusOK},
		{"/center-api/auth/password", false, http.StatusForbidden},
	} {
		principal.MustChangePassword = tc.required
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s required=%v status=%d want=%d", tc.path, tc.required, rec.Code, tc.want)
		}
	}
}

func saveAdminReadOnlyConfig() func() {
	old := config.AdminReadOnly
	return func() {
		config.AdminReadOnly = old
	}
}
