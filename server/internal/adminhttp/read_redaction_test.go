package adminhttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/edgeconfigsnapshot"
)

func readRedactionEngine(principal *adminauth.Principal) *gin.Engine {
	gin.SetMode(gin.TestMode)
	routes := ReadRedactions{
		"GET /secret":    {{Path: "value"}, {Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank}},
		"GET /plain":     nil,
		"GET /broken":    {{Path: "value"}},
		"GET /panics":    {{Path: "value"}},
		"GET /empty":     {{Path: "value"}},
		"PUT /own-login": nil,
	}
	engine := gin.New()
	engine.Use(gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, _ any) { c.AbortWithStatus(http.StatusInternalServerError) }))
	api := engine.Group("/api", func(c *gin.Context) {
		if principal != nil {
			c.Set("tukuyomi.admin_principal", *principal)
		}
	}, routes.Middleware("/api"))
	body := func(status int, text string) gin.HandlerFunc {
		return func(c *gin.Context) {
			c.Header("ETag", `"hash"`)
			c.Header("Content-Length", strconv.Itoa(len(text)))
			c.Header("Content-Disposition", "attachment")
			c.Data(status, "application/json", []byte(text))
		}
	}
	api.GET("/secret", body(http.StatusConflict, `{"etag":"abc","value":"a longer S3CRET than the marker"}`))
	api.GET("/plain", body(http.StatusOK, `not JSON`))
	api.GET("/broken", body(http.StatusOK, `S3CRET`))
	api.GET("/panics", func(c *gin.Context) {
		c.String(http.StatusOK, "S3CRET")
		panic("handler failed")
	})
	api.GET("/empty", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	api.GET("/unlisted", body(http.StatusOK, `{"value":"S3CRET"}`))
	api.PUT("/own-login", body(http.StatusOK, `{"ok":true}`))
	return engine
}

func TestReadRedactionMiddleware(t *testing.T) {
	const original = `{"etag":"abc","value":"a longer S3CRET than the marker"}`
	reader := &adminauth.Principal{Role: adminauth.AdminRoleOwner, AuthKind: adminauth.AuthKindToken, Scopes: []string{"admin:read"}}
	viewer := &adminauth.Principal{Role: adminauth.AdminRoleViewer, AuthKind: adminauth.AuthKindSession}
	viewerToken := &adminauth.Principal{Role: adminauth.AdminRoleViewer, AuthKind: adminauth.AuthKindToken, Scopes: []string{"admin:write"}}
	owner := &adminauth.Principal{Role: adminauth.AdminRoleOwner, AuthKind: adminauth.AuthKindSession}
	writer := &adminauth.Principal{Role: adminauth.AdminRoleOperator, AuthKind: adminauth.AuthKindToken, Scopes: []string{"admin:write"}}

	for _, tc := range []struct {
		name      string
		principal *adminauth.Principal
		method    string
		path      string
		status    int
		body      string
	}{
		{"owner", owner, http.MethodGet, "/api/secret", http.StatusConflict, original},
		{"write token", writer, http.MethodGet, "/api/secret", http.StatusConflict, original},
		{"no authentication", nil, http.MethodGet, "/api/secret", http.StatusConflict, original},
		{"owner on a route that is not listed", owner, http.MethodGet, "/api/unlisted", http.StatusOK, `{"value":"S3CRET"}`},
		{"read token", reader, http.MethodGet, "/api/secret", http.StatusConflict, `{"etag":"","value":"[redacted]"}`},
		{"viewer", viewer, http.MethodGet, "/api/secret", http.StatusConflict, `{"etag":"","value":"[redacted]"}`},
		{"token of a viewer", viewerToken, http.MethodGet, "/api/secret", http.StatusConflict, `{"etag":"","value":"[redacted]"}`},
		{"route without secrets", viewer, http.MethodGet, "/api/plain", http.StatusOK, `not JSON`},
		{"own account", viewer, http.MethodPut, "/api/own-login", http.StatusOK, `{"ok":true}`},
		{"route that is not listed", viewer, http.MethodGet, "/api/unlisted", http.StatusForbidden, `{"error":"this response needs a sign-in with write access"}`},
		{"response that cannot be read", viewer, http.MethodGet, "/api/broken", http.StatusInternalServerError, `{"error":"response cannot be redacted"}`},
		{"panic", viewer, http.MethodGet, "/api/panics", http.StatusInternalServerError, ``},
		{"no body", viewer, http.MethodGet, "/api/empty", http.StatusNoContent, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A real server checks the length that the handler has announced.
			server := httptest.NewServer(readRedactionEngine(tc.principal))
			defer server.Close()
			req, err := http.NewRequest(tc.method, server.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got := readAll(t, res)
			if res.StatusCode != tc.status || got != tc.body {
				t.Fatalf("status=%d body=%s\nwant %d %s", res.StatusCode, got, tc.status, tc.body)
			}
			if tc.status == http.StatusInternalServerError && tc.body != "" && res.Header.Get("Content-Disposition") != "" {
				t.Fatal("the error is offered as a download")
			}
			if redacted := tc.body != original && tc.path == "/api/secret"; redacted && res.Header.Get("ETag") != "" {
				t.Fatalf("ETag=%q belongs to the body before the redaction", res.Header.Get("ETag"))
			}
		})
	}
}

func readAll(t *testing.T, res *http.Response) string {
	t.Helper()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read the body: %v", err)
	}
	return string(raw)
}
