package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSetupTracingDisabledClearsEnabledFlag(t *testing.T) {
	tracingEnabled.Store(true)
	shutdown, err := SetupTracing(context.Background(), TracingConfig{Enabled: false})
	if err != nil {
		t.Fatalf("SetupTracing disabled: %v", err)
	}
	if shutdown == nil {
		t.Fatal("SetupTracing disabled returned nil shutdown")
	}
	if TracingEnabled() {
		t.Fatal("TracingEnabled()=true want false")
	}
}

func TestGinTracingMiddlewareNoopsWhenTracingDisabled(t *testing.T) {
	tracingEnabled.Store(false)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(GinTracingMiddleware())
	router.GET("/demo", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/demo", nil)
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("X-Trace-ID"); got != "" {
		t.Fatalf("X-Trace-ID=%q want empty", got)
	}
}

// The access log looks through the writers that wrap the connection's writer to
// find out whether the response has been sent.
func TestHTTPTracingStatusWriterUnwraps(t *testing.T) {
	rec := httptest.NewRecorder()
	var w http.ResponseWriter = &httpTracingStatusWriter{ResponseWriter: rec}
	unwrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
	if !ok || unwrapper.Unwrap() != http.ResponseWriter(rec) {
		t.Fatal("the writer does not unwrap to the writer it wraps")
	}
}

// An upstream can send 103 Early Hints or 100 Continue before its answer. The
// final status must still reach the client and the span, not 200.
func TestHTTPTracingHandlerKeepsFinalStatusAfterInformationalResponse(t *testing.T) {
	tracingEnabled.Store(true)
	defer tracingEnabled.Store(false)
	tracedStatus := make(chan int, 1)
	handler := HTTPTracingHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</app.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "missing")
		if traced, ok := w.(*httpTracingStatusWriter); ok {
			tracedStatus <- traced.Status()
		}
	}))
	srv := httptest.NewServer(handler)
	defer srv.Close()

	var informational []int
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
			informational = append(informational, code)
			return nil
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status=%d want %d", res.StatusCode, http.StatusNotFound)
	}
	if len(informational) != 1 || informational[0] != http.StatusEarlyHints {
		t.Fatalf("informational responses=%v want [103]", informational)
	}
	if got := <-tracedStatus; got != http.StatusNotFound {
		t.Fatalf("traced status=%d want %d", got, http.StatusNotFound)
	}
}
