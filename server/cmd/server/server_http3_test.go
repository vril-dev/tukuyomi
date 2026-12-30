package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"tukuyomi/internal/config"
	"tukuyomi/internal/handler"
	"tukuyomi/internal/middleware"
	"tukuyomi/internal/serverruntime"
	"tukuyomi/internal/waf"
)

func TestServerHTTP3AltSvcHeader(t *testing.T) {
	t.Parallel()

	got, err := serverHTTP3AltSvcHeader(":9443", 86400)
	if err != nil {
		t.Fatalf("serverHTTP3AltSvcHeader: %v", err)
	}
	if got != `h3=":9443"; ma=86400` {
		t.Fatalf("unexpected alt-svc header: %q", got)
	}
}

func TestWrapHTTP3AltSvcHandlerAddsHeader(t *testing.T) {
	t.Parallel()

	req, err := http.NewRequest(http.MethodGet, "https://proxy.example.test/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	rec := httptest.NewRecorder()
	wrapHTTP3AltSvcHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), `h3=":443"; ma=86400`).ServeHTTP(rec, req)
	if got := rec.Header().Get("Alt-Svc"); got != `h3=":443"; ma=86400` {
		t.Fatalf("unexpected Alt-Svc header: %q", got)
	}
}

func TestHTTP3ServerStartsAndAdvertisesAltSvc(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()
	serverruntime.ResetHTTP3Status()

	certFile, keyFile := writeServerTLSFiles(t, []string{"127.0.0.1", "localhost"})
	tlsConfig, err := config.BuildServerTLSConfig(certFile, keyFile, "tls1.2")
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	port := reserveLocalPort(t)
	addr := net.JoinHostPort("127.0.0.1", port)
	config.ListenAddr = addr
	config.ServerTLSEnabled = true
	config.ServerHTTP3Enabled = true
	config.ServerHTTP3AltSvcMaxAgeSec = 86400
	config.ServerMaxHeaderBytes = 1 << 20
	config.ServerIdleTimeout = 30 * time.Second

	baseHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	http3Srv, altSvc, err := buildManagedServerHTTP3Server(tlsConfig, baseHandler)
	if err != nil {
		t.Fatalf("buildManagedServerHTTP3Server: %v", err)
	}
	if altSvc == "" {
		t.Fatal("expected Alt-Svc header value")
	}
	http3Lifecycle := newManagedServerLifecycle(2 * time.Second)
	if err := runHTTP3Server(http3Lifecycle, nil, http3Srv); err != nil {
		t.Fatalf("runHTTP3Server: %v", err)
	}
	defer func() {
		if err := http3Lifecycle.shutdown(); err != nil {
			t.Fatalf("http3 shutdown: %v", err)
		}
	}()

	httpsSrv := &http.Server{
		Addr:      addr,
		Handler:   wrapHTTP3AltSvcHandler(baseHandler, altSvc),
		TLSConfig: tlsConfig,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- httpsSrv.ListenAndServeTLS("", "")
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpsSrv.Shutdown(ctx)
		select {
		case err := <-errCh:
			if err != nil && err != http.ErrServerClosed {
				t.Fatalf("https server exit: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for https server shutdown")
		}
	}()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	var resp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err = client.Get("https://" + addr + "/")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("https request failed: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d body=%s", resp.StatusCode, string(body))
	}
	if got := resp.Header.Get("Alt-Svc"); !strings.Contains(got, `h3=":`) || !strings.Contains(got, `ma=86400`) {
		t.Fatalf("unexpected Alt-Svc header: %q", got)
	}
	if !serverruntime.HTTP3StatusSnapshot().Advertised {
		t.Fatal("expected advertised http3 runtime status")
	}

	http3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer http3Transport.Close()
	http3Client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: http3Transport,
	}
	http3Resp, err := http3Client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("http3 request failed: %v", err)
	}
	defer http3Resp.Body.Close()
	http3Body, err := io.ReadAll(http3Resp.Body)
	if err != nil {
		t.Fatalf("ReadAll(http3): %v", err)
	}
	if http3Resp.StatusCode != http.StatusOK || string(http3Body) != "ok" {
		t.Fatalf("unexpected http3 response: status=%d body=%q", http3Resp.StatusCode, string(http3Body))
	}
}

func newHTTP3RequestBodyTestEngine(t *testing.T, rules string) waf.Engine {
	t.Helper()
	prevRulesFile, prevCRSEnable := config.RulesFile, config.CRSEnable
	prevMode, prevLimit, prevOversize := config.WAFRequestBodyMode, config.WAFRequestBodyInspectLimitBytes, config.WAFRequestBodyOversizeAction
	t.Cleanup(func() {
		config.RulesFile, config.CRSEnable = prevRulesFile, prevCRSEnable
		config.WAFRequestBodyMode, config.WAFRequestBodyInspectLimitBytes, config.WAFRequestBodyOversizeAction = prevMode, prevLimit, prevOversize
	})
	config.RulesFile = config.DefaultBaseRuleAssetPath
	config.CRSEnable = false
	config.WAFRequestBodyMode = config.WAFRequestBodyModeEnforce
	config.WAFRequestBodyInspectLimitBytes = 1024
	config.WAFRequestBodyOversizeAction = config.WAFRequestBodyOversizeInspectPrefix

	tmp := t.TempDir()
	stageRoot := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(stageRoot, 0o755); err != nil {
		t.Fatalf("mkdir stage: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageRoot, config.DefaultBaseRuleAssetPath), []byte(rules), 0o644); err != nil {
		t.Fatalf("write base rule: %v", err)
	}
	t.Setenv("WAF_RULE_ASSET_FS_ROOT", stageRoot)
	if err := handler.InitLogsStatsStoreWithBackend("db", "sqlite", filepath.Join(tmp, "tukuyomi.db"), "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = handler.InitLogsStatsStore(false, "", 0) })
	if err := handler.ImportWAFRuleAssetsStorage(); err != nil {
		t.Fatalf("import waf rule assets: %v", err)
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		t.Fatalf("reload waf: %v", err)
	}
	engine := waf.GetBaseEngine()
	if engine == nil {
		t.Fatal("expected base WAF engine")
	}
	return engine
}

func TestHTTP3RequestBodyIsInspectedAndForwardedWhole(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()
	serverruntime.ResetHTTP3Status()

	engine := newHTTP3RequestBodyTestEngine(t, "SecRuleEngine On\nSecRule ARGS \"@rx (?i)<script>\" \"id:100001,phase:2,deny,status:403,log\"\nSecRule REQUEST_URI \"@beginsWith /admin\" \"id:100002,phase:1,deny,status:403,log\"\n")

	certFile, keyFile := writeServerTLSFiles(t, []string{"127.0.0.1", "localhost"})
	tlsConfig, err := config.BuildServerTLSConfig(certFile, keyFile, "tls1.2")
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}
	config.ServerTLSEnabled = true
	config.ServerHTTP3Enabled = true
	config.ServerHTTP3AltSvcMaxAgeSec = 86400
	config.ServerMaxHeaderBytes = 1 << 20
	config.ServerIdleTimeout = 30 * time.Second

	appHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decision, err := engine.InspectRequest(r)
		if err != nil {
			t.Errorf("InspectRequest: %v", err)
		}
		if it := decision.Interruption; it != nil {
			w.WriteHeader(it.Status)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read forwarded body: %v", err)
		}
		w.Header().Set("X-Forwarded-Body-Bytes", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
	})
	// Another test may take the reserved UDP port before the listener binds,
	// so retry with a fresh port on a bind conflict.
	var addr string
	var http3Lifecycle *managedServerLifecycle
	for attempt := 1; ; attempt++ {
		addr = net.JoinHostPort("127.0.0.1", reserveLocalUDPPort(t))
		config.ListenAddr = addr
		http3Srv, _, err := buildManagedServerHTTP3ServerForAddr(addr, tlsConfig, appHandler)
		if err != nil {
			t.Fatalf("buildManagedServerHTTP3ServerForAddr: %v", err)
		}
		http3Lifecycle = newManagedServerLifecycle(2 * time.Second)
		err = runHTTP3Server(http3Lifecycle, nil, http3Srv)
		if err == nil {
			break
		}
		if attempt >= 5 || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("runHTTP3Server: %v", err)
		}
	}
	defer func() {
		if err := http3Lifecycle.shutdown(); err != nil {
			t.Fatalf("http3 shutdown: %v", err)
		}
	}()

	transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	post := func(body string, knownLength bool) *http.Response {
		t.Helper()
		newRequest := func() *http.Request {
			var reader io.Reader = strings.NewReader(body)
			if !knownLength {
				reader = io.MultiReader(strings.NewReader(body))
			}
			req, err := http.NewRequest(http.MethodPost, "https://"+addr+"/form", reader)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			if !knownLength {
				req.ContentLength = -1
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return req
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp, err := client.Do(newRequest())
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return resp
			}
			if time.Now().After(deadline) {
				t.Fatalf("http3 request failed: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	if resp := post("q=%3Cscript%3E&pad="+strings.Repeat("a", 4096), true); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("http3 body attack status=%d want=403", resp.StatusCode)
	}
	large := "name=alice&pad=" + strings.Repeat("a", 4096)
	for _, knownLength := range []bool{true, false} {
		resp := post(large, knownLength)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-Body-Bytes") != strconv.Itoa(len(large)) {
			t.Fatalf("knownLength=%t status=%d forwarded=%q want %d", knownLength, resp.StatusCode, resp.Header.Get("X-Forwarded-Body-Bytes"), len(large))
		}
	}

	// REQUEST_URI rules anchored at "/" must match over HTTP/3 as well, even
	// when the HTTP/3 server sets the scheme and host on the request URL.
	resp, err := client.Get("https://" + addr + "/admin/users?a=1")
	if err != nil {
		t.Fatalf("http3 GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("http3 REQUEST_URI prefix rule status=%d want=403", resp.StatusCode)
	}
}

func TestHTTP2AndHTTP3UnknownLengthBody(t *testing.T) {
	engine := newHTTP3RequestBodyTestEngine(t, `
SecRuleEngine On
SecRule REQUEST_URI "@beginsWith /optional" "id:100001,phase:1,deny,status:415,log,chain"
SecRule REQUEST_HEADERS:Transfer-Encoding "@streq chunked"
`)
	started := make(chan struct{}, 1)
	appHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/optional/late" {
			started <- struct{}{}
		}
		d, err := engine.InspectRequest(r)
		if err != nil {
			t.Errorf("InspectRequest: %v", err)
		}
		if r.Header.Get("Transfer-Encoding") != "" || len(r.TransferEncoding) != 0 {
			t.Error("Transfer-Encoding added to the forwarded request")
		}
		if it := d.Interruption; it != nil {
			w.WriteHeader(it.Status)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read forwarded body: %v", err)
		}
		w.Header().Set("X-Forwarded-Length", strconv.FormatInt(r.ContentLength, 10))
		w.Header().Set("X-Forwarded-Trailer", r.Trailer.Get("X-End"))
		_, _ = w.Write(body)
	})
	check := func(t *testing.T, major int, client *http.Client, url string) {
		t.Helper()
		client.Timeout = 5 * time.Second
		for _, tc := range []struct {
			name, method, path, body, trailer string
			status                            int
		}{
			{"GET", "GET", "/optional", "", "", 200},
			{"HEAD", "HEAD", "/optional", "", "", 200},
			{"empty DATA", "GET", "/optional", "", "", 200},
			{"one byte", "POST", "/optional", "x", "", 415},
			{"late body", "POST", "/optional/late", "abc", "", 415},
			{"trailers", "POST", "/echo", "abc", "done", 200},
			{"trailers only", "POST", "/optional", "", "done", 200},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var reader io.Reader
				if tc.path == "/optional/late" {
					pr, pw := io.Pipe()
					defer pr.Close()
					reader = pr
					go func() {
						defer pw.Close()
						select {
						case <-started:
							_, _ = io.WriteString(pw, tc.body)
						case <-t.Context().Done():
						}
					}()
				} else if tc.name == "empty DATA" || tc.method == "POST" {
					reader = io.MultiReader(strings.NewReader(tc.body))
				}
				req, err := http.NewRequest(tc.method, url+tc.path, reader)
				if err != nil {
					t.Fatal(err)
				}
				if reader != nil {
					req.ContentLength = -1
				}
				if tc.trailer != "" {
					req.Trailer = http.Header{"X-End": {tc.trailer}}
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil || resp.ProtoMajor != major || resp.StatusCode != tc.status {
					t.Fatalf("response=%s %d err=%v, want HTTP/%d %d", resp.Proto, resp.StatusCode, err, major, tc.status)
				}
				if tc.status == 200 {
					length := "-1"
					if tc.body == "" {
						length = "0"
					}
					// quic-go sets the trailer on its own request, not on the
					// copy that the handler gets.
					trailer := tc.trailer
					if major == 3 {
						trailer = ""
					}
					if string(body) != tc.body || resp.Header.Get("X-Forwarded-Length") != length || resp.Header.Get("X-Forwarded-Trailer") != trailer {
						t.Fatalf("forwarded body=%q headers=%v", body, resp.Header)
					}
				}
			})
		}
	}
	t.Run("HTTP/3", func(t *testing.T) {
		restore := setServerTLSGlobalsForTest(t)
		defer restore()
		serverruntime.ResetHTTP3Status()
		defer serverruntime.ResetHTTP3Status()
		config.ServerTLSEnabled = true
		config.ServerHTTP3Enabled = true
		certFile, keyFile := writeServerTLSFiles(t, []string{"127.0.0.1", "localhost"})
		tlsConfig, err := config.BuildServerTLSConfig(certFile, keyFile, "tls1.2")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		addr := pc.LocalAddr().String()
		srv, _, err := buildManagedServerHTTP3ServerForAddr(addr, tlsConfig, appHandler)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if err := srv.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("Serve: %v", err)
			}
		}()
		defer srv.Close()
		transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		defer transport.Close()
		check(t, 3, &http.Client{Transport: transport}, "https://"+addr)
	})
	t.Run("HTTP/2", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(appHandler)
		srv.EnableHTTP2 = true
		srv.StartTLS()
		defer srv.Close()
		check(t, 2, srv.Client(), srv.URL)
	})
}

// The three listeners read a request path the same way: the same route, the
// same access decision, the same refusal and the same path at the upstream.
func TestRequestPathsReadTheSameOverEveryProtocol(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()
	serverruntime.ResetHTTP3Status()
	defer serverruntime.ResetHTTP3Status()
	config.ServerTLSEnabled = true
	config.ServerHTTP3Enabled = true
	// Not the rules that an earlier test left. The proxy rules come from a file.
	newHTTP3RequestBodyTestEngine(t, "SecRuleEngine Off\n")
	if err := handler.InitLogsStatsStore(false, "", 0); err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Target", r.RequestURI)
		w.Header().Set("X-Upstream-User", r.Header.Get("X-User"))
	}))
	defer upstream.Close()
	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{
  "upstreams": [{"name": "app", "url": "`+upstream.URL+`", "weight": 1, "enabled": true}],
  "routes": [
    {"name": "admin", "priority": 10, "match": {"path": {"type": "prefix", "value": "/admin"}},
     "access": {"deny_cidrs": ["127.0.0.0/8"]}, "action": {"upstream": "app"}},
    {"name": "login", "priority": 20, "match": {"path": {"type": "exact", "value": "/login"}},
     "access": {"deny_cidrs": ["127.0.0.0/8"]}, "action": {"upstream": "app"}},
    {"name": "api", "priority": 30, "match": {"path": {"type": "prefix", "value": "/api"}},
     "action": {"upstream": "app", "request_headers": {"remove": ["X-User"]}}},
    {"name": "legacy", "priority": 40, "match": {"path": {"type": "prefix", "value": "/legacy"}},
     "action": {"upstream": "app", "path_rewrite": {"prefix": "/new"}}}
  ],
  "default_route": {"name": "fallback", "action": {"upstream": "app"}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := handler.InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	publicHandler, err := buildPublicHandler(nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeServerTLSFiles(t, []string{"127.0.0.1", "localhost"})
	tlsConfig, err := config.BuildServerTLSConfig(certFile, keyFile, "tls1.2")
	if err != nil {
		t.Fatal(err)
	}

	check := func(t *testing.T, major int, client *http.Client, base string) {
		t.Helper()
		client.Timeout = 10 * time.Second
		for _, tc := range []struct {
			target   string
			status   int
			upstream string // target at the upstream, for 200
			user     string
		}{
			{"/admin", 403, "", ""},
			{"//admin", 403, "", ""},
			{"/%2fadmin", 403, "", ""},
			{"/admin;x=1", 403, "", ""},
			{"/admin%5Cx", 403, "", ""},
			{"/%2561dmin", 403, "", ""},
			{"/x/../admin", 403, "", ""},
			{"/x/..%2fadmin", 403, "", ""},
			{"/login", 403, "", ""},
			{"/login/", 403, "", ""},
			{"//login", 403, "", ""},
			{"/x/../y", 400, "", ""},
			{"/./y", 400, "", ""},
			{"/x/%2e%2e/y", 400, "", ""},
			{"/x/%252e%252e/y", 400, "", ""},
			{"/x/..;/y", 400, "", ""},
			{"/legacy/../../y", 400, "", ""},
			{"/legacy%2fx", 400, "", ""},
			{"/y%00", 400, "", ""},
			{"/y%0A", 400, "", ""},
			{"/api/x", 200, "/api/x", ""},
			{"//api/x", 200, "//api/x", ""},
			{"/y", 200, "/y", "mallory"},
			{"//y", 200, "//y", "mallory"},
			{"/a%2Fb", 200, "/a%2Fb", "mallory"},
			{"/a;v=1", 200, "/a;v=1", "mallory"},
			{"/100%2525", 200, "/100%2525", "mallory"},
			{"/y%20", 200, "/y%20", "mallory"},
			{"/%E3%81%82", 200, "/%E3%81%82", "mallory"},
			{"/legacy/a%2Fb", 200, "/new/a%2Fb", "mallory"},
			{"//legacy/x", 200, "/new/x", "mallory"},
			// Not covered: rules are case-sensitive and a prefix is not a name.
			{"/ADMIN", 200, "/ADMIN", "mallory"},
			{"/adminx", 200, "/adminx", "mallory"},
		} {
			req, err := http.NewRequest(http.MethodGet, base+tc.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-User", "mallory")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", tc.target, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.ProtoMajor != major {
				t.Fatalf("%s: %s, want HTTP/%d", tc.target, resp.Proto, major)
			}
			if target, user := resp.Header.Get("X-Upstream-Target"), resp.Header.Get("X-Upstream-User"); resp.StatusCode != tc.status || target != tc.upstream || user != tc.user {
				t.Errorf("%s: status=%d upstream=%q user=%q, want %d %q %q", tc.target, resp.StatusCode, target, user, tc.status, tc.upstream, tc.user)
			}
		}
	}

	serve := func(t *testing.T, run func(*handler.NativeHTTP1Server, net.Listener) error) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &handler.NativeHTTP1Server{Handler: publicHandler}
		go func() {
			if err := run(srv, ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("Serve: %v", err)
			}
		}()
		t.Cleanup(func() { _ = srv.Close() })
		return ln.Addr().String()
	}
	t.Run("HTTP/1", func(t *testing.T) {
		addr := serve(t, func(srv *handler.NativeHTTP1Server, ln net.Listener) error { return srv.Serve(ln) })
		transport := &http.Transport{}
		defer transport.CloseIdleConnections()
		check(t, 1, &http.Client{Transport: transport}, "http://"+addr)
	})
	t.Run("HTTP/2", func(t *testing.T) {
		addr := serve(t, func(srv *handler.NativeHTTP1Server, ln net.Listener) error {
			return srv.ServeTLSHTTP2(ln, tlsConfig.Clone())
		})
		transport := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		defer transport.CloseIdleConnections()
		check(t, 2, &http.Client{Transport: transport}, "https://"+addr)
	})
	t.Run("HTTP/3", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		addr := pc.LocalAddr().String()
		srv, _, err := buildManagedServerHTTP3ServerForAddr(addr, tlsConfig, publicHandler)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if err := srv.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("Serve: %v", err)
			}
		}()
		defer srv.Close()
		transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		defer transport.Close()
		check(t, 3, &http.Client{Transport: transport}, "https://"+addr)
	})
}

func reserveLocalUDPPort(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer conn.Close()
	_, port, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	return port
}

func reserveLocalPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	return port
}

// A streamed proxy response whose upstream body ends early must reset the
// HTTP/3 stream instead of ending it as a complete response.
func TestHTTP3AbortsStreamedResponseWithShortUpstreamBody(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()
	serverruntime.ResetHTTP3Status()

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				// One complete chunk, so the client gets the header, then a
				// chunk cut inside its data.
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n64\r\n"+strings.Repeat("A", 30))
			}()
		}
	}()
	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{
  "upstreams": [{"name": "primary", "url": "http://`+upstream.Addr().String()+`", "weight": 1, "enabled": true}],
  "default_route": {"name": "fallback", "action": {"upstream": "primary"}},
  "max_response_buffer_bytes": 0
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := handler.InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	certFile, keyFile := writeServerTLSFiles(t, []string{"127.0.0.1", "localhost"})
	tlsConfig, err := config.BuildServerTLSConfig(certFile, keyFile, "tls1.2")
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}
	config.ServerTLSEnabled = true
	config.ServerHTTP3Enabled = true
	config.ServerHTTP3AltSvcMaxAgeSec = 86400
	config.ServerMaxHeaderBytes = 1 << 20
	config.ServerIdleTimeout = 30 * time.Second

	var addr string
	var http3Lifecycle *managedServerLifecycle
	for attempt := 1; ; attempt++ {
		addr = net.JoinHostPort("127.0.0.1", reserveLocalUDPPort(t))
		config.ListenAddr = addr
		http3Srv, _, err := buildManagedServerHTTP3ServerForAddr(addr, tlsConfig, http.HandlerFunc(handler.ServeProxy))
		if err != nil {
			t.Fatalf("buildManagedServerHTTP3ServerForAddr: %v", err)
		}
		http3Lifecycle = newManagedServerLifecycle(2 * time.Second)
		err = runHTTP3Server(http3Lifecycle, nil, http3Srv)
		if err == nil {
			break
		}
		if attempt >= 5 || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("runHTTP3Server: %v", err)
		}
	}
	defer func() { _ = http3Lifecycle.shutdown() }()

	transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get("https://" + addr + "/short")
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("http3 request failed: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err == nil {
			t.Fatalf("read a complete %d byte body over HTTP/3 for a cut upstream response", len(body))
		}
		return
	}
}

// http3FieldSection encodes fields as a QPACK field section of literal field
// lines with literal names (RFC 9204, section 4.5.6).
func http3FieldSection(fields [][2]string) []byte {
	appendString := func(b []byte, first byte, prefixBits int, v string) []byte {
		n, limit := len(v), 1<<prefixBits-1
		if n < limit {
			b = append(b, first|byte(n))
		} else {
			b = append(b, first|byte(limit))
			for n -= limit; n >= 128; n /= 128 {
				b = append(b, byte(n%128)|0x80)
			}
			b = append(b, byte(n))
		}
		return append(b, v...)
	}
	section := []byte{0, 0} // no dynamic table
	for _, f := range fields {
		section = appendString(section, 0x20, 3, f[0])
		section = appendString(section, 0, 7, f[1])
	}
	return section
}

func TestHTTP3RequestLimits(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()
	serverruntime.ResetHTTP3Status()
	defer serverruntime.ResetHTTP3Status()
	config.ServerTLSEnabled = true
	config.ServerHTTP3Enabled = true
	certFile, keyFile := writeServerTLSFiles(t, []string{"127.0.0.1", "localhost"})
	tlsConfig, err := config.BuildServerTLSConfig(certFile, keyFile, "tls1.2")
	if err != nil {
		t.Fatal(err)
	}

	// A full guard answers 503 for requests that pass both checks.
	guard := middleware.NewConcurrencyGuard(1, "proxy")
	if held := guard.AcquireContext(context.Background()); !held.Allowed {
		t.Fatal("could not fill the proxy concurrency guard")
	}
	defer guard.Release()
	publicHandler, err := buildPublicHandler(nil, guard, true)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	addr := pc.LocalAddr().String()
	srv, _, err := buildManagedServerHTTP3ServerForAddr(addr, tlsConfig, publicHandler)
	if err != nil {
		t.Fatal(err)
	}
	srv.MaxHeaderBytes = 1 << 20
	go func() {
		if err := srv.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatalf("DialAddr: %v", err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	control, err := conn.OpenUniStream()
	if err != nil {
		t.Fatalf("OpenUniStream: %v", err)
	}
	if _, err := control.Write([]byte{0, 4, 0}); err != nil {
		t.Fatalf("write SETTINGS: %v", err)
	}
	fieldsFor := func(host string, contentTypes ...string) [][2]string {
		fields := [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", host}, {":path", "/"}}
		for _, value := range contentTypes {
			fields = append(fields, [2]string{"content-type", value})
		}
		return fields
	}
	half := strings.Repeat("b", 2048)
	for _, tc := range []struct {
		name   string
		fields [][2]string
		want   int // zero for a stream reset
	}{
		{"at limits", fieldsFor(strings.Repeat("a", 261), half+half), 503},
		{"authority over limit", fieldsFor(strings.Repeat("a", 262)), 400},
		{"Host only over limit", [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {"host", strings.Repeat("a", 262)}}, 400},
		// quic-go resets the stream for characters that
		// httpguts.ValidHostHeader refuses; the proxy answers the
		// length and '%'.
		{"space", fieldsFor("a b"), 0},
		{"tab", fieldsFor("a\tb"), 0},
		{"slash", fieldsFor("a/b"), 0},
		{"question mark", fieldsFor("a?b"), 0},
		{"hash", fieldsFor("a#b"), 0},
		{"at sign", fieldsFor("a@b"), 0},
		{"at sign without scheme", [][2]string{{":method", "GET"}, {":authority", "a@b"}, {":path", "/"}}, 0},
		{"quote", fieldsFor("a\"b"), 0},
		{"percent", fieldsFor("a%b"), 400},
		{"escaped space", fieldsFor("app.example.%E3%80%80"), 400},
		{"Host only percent", [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {"host", "a%b"}}, 400},
		{"UTF-8", fieldsFor("日本.example"), 0},
		{"internationalized", fieldsFor("xn--wgv71a.example"), 503},
		{"IPv6", fieldsFor("[2001:db8::1]:443"), 503},
		{"Content-Type over limit", fieldsFor("app.example", half+half+"b"), 431},
		{"two lines at limit", fieldsFor("app.example", half, half), 503},
		{"two lines over limit", fieldsFor("app.example", half, half+"b"), 431},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatalf("OpenStreamSync: %v", err)
			}
			_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
			section := http3FieldSection(tc.fields)
			frame := append([]byte{1, 0x40 | byte(len(section)>>8), byte(len(section))}, section...)
			if _, err := stream.Write(frame); err != nil {
				t.Fatalf("write HEADERS: %v", err)
			}
			_ = stream.Close()
			raw, err := io.ReadAll(stream)
			if tc.want == 0 {
				var reset *quic.StreamError
				if !errors.As(err, &reset) || reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeMessageError) {
					t.Fatalf("read response: %v want HTTP/3 message error", err)
				}
				return
			}
			if err != nil || len(raw) == 0 || raw[0] != 1 {
				t.Fatalf("read HEADERS: %v response=%x", err, raw)
			}
			size, n, err := quicvarint.Parse(raw[1:])
			if err != nil || size > uint64(len(raw)-1-n) {
				t.Fatalf("invalid HEADERS length: %v", err)
			}
			decode := qpack.NewDecoder().Decode(raw[1+n : 1+n+int(size)])
			status, err := decode()
			if err != nil || status.Name != ":status" || status.Value != strconv.Itoa(tc.want) {
				t.Fatalf("status=%v err=%v want %d", status, err, tc.want)
			}
		})
	}
}

// quic-go keeps a Host field next to :authority in the request header. The
// request must reach an HTTP/2 upstream like the same request over HTTP/2.
func TestHTTP3RequestWithHostFieldReachesHTTP2Upstream(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()
	serverruntime.ResetHTTP3Status()

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstreamHost := make(chan string, 1)
	upstreamSrv := &http.Server{Handler: h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		upstreamHost <- r.Proto + " " + r.Host
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{})}
	go func() { _ = upstreamSrv.Serve(upstream) }()
	defer upstreamSrv.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{
  "upstreams": [{"name": "primary", "url": "http://`+upstream.Addr().String()+`", "weight": 1, "enabled": true, "http2_mode": "h2c_prior_knowledge"}],
  "default_route": {"name": "fallback", "action": {"upstream": "primary"}},
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := handler.InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	certFile, keyFile := writeServerTLSFiles(t, []string{"127.0.0.1", "localhost"})
	tlsConfig, err := config.BuildServerTLSConfig(certFile, keyFile, "tls1.2")
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}
	config.ServerTLSEnabled = true
	config.ServerHTTP3Enabled = true
	config.ServerHTTP3AltSvcMaxAgeSec = 86400
	config.ServerMaxHeaderBytes = 1 << 20
	config.ServerIdleTimeout = 30 * time.Second

	var addr string
	var http3Lifecycle *managedServerLifecycle
	for attempt := 1; ; attempt++ {
		addr = net.JoinHostPort("127.0.0.1", reserveLocalUDPPort(t))
		config.ListenAddr = addr
		http3Srv, _, err := buildManagedServerHTTP3ServerForAddr(addr, tlsConfig, http.HandlerFunc(handler.ServeProxyHTTP))
		if err != nil {
			t.Fatalf("buildManagedServerHTTP3ServerForAddr: %v", err)
		}
		http3Lifecycle = newManagedServerLifecycle(2 * time.Second)
		err = runHTTP3Server(http3Lifecycle, nil, http3Srv)
		if err == nil {
			break
		}
		if attempt >= 5 || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("runHTTP3Server: %v", err)
		}
	}
	defer func() { _ = http3Lifecycle.shutdown() }()

	// The http3 client does not send a Host field, so write the request frames.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatalf("DialAddr: %v", err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	control, err := conn.OpenUniStream()
	if err != nil {
		t.Fatalf("OpenUniStream: %v", err)
	}
	if _, err := control.Write([]byte{0, 4, 0}); err != nil { // control stream, empty SETTINGS
		t.Fatalf("write SETTINGS: %v", err)
	}
	for _, tc := range []struct {
		name   string
		fields [][2]string
	}{
		{"authority only", [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "app.example"}, {":path", "/"}}},
		{"authority and host", [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "app.example"}, {":path", "/"}, {"host", "app.example"}}},
		{"host only", [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {"host", "app.example"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatalf("OpenStreamSync: %v", err)
			}
			_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
			section := http3FieldSection(tc.fields)
			frame := append([]byte{1, 0x40 | byte(len(section)>>8), byte(len(section))}, section...)
			if _, err := stream.Write(frame); err != nil {
				t.Fatalf("write HEADERS: %v", err)
			}
			_ = stream.Close()
			if _, err := io.ReadAll(stream); err != nil {
				t.Fatalf("read response: %v", err)
			}
			select {
			case got := <-upstreamHost:
				if got != "HTTP/2.0 app.example" {
					t.Fatalf("upstream got %q want HTTP/2.0 app.example", got)
				}
			default:
				t.Fatal("the request did not reach the upstream")
			}
			_, _, _, health, _ := handler.ProxyRulesSnapshot()
			if len(health.Backends) != 1 || health.Backends[0].PassiveFailures != 0 || health.Backends[0].CircuitState == "open" {
				t.Fatalf("backend health=%+v want one backend without failures", health.Backends)
			}
		})
	}
}

type http3ReadDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *http3ReadDeadlineWriter) SetReadDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestHTTP3RequestReadDeadline(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()
	defer serverruntime.ResetHTTP3Status()
	config.ServerTLSEnabled, config.ServerHTTP3Enabled = true, true
	prev := config.ServerReadTimeout
	defer func() { config.ServerReadTimeout = prev }()
	for _, timeout := range []time.Duration{time.Second, 0} {
		config.ServerReadTimeout = timeout
		srv, _, err := buildManagedServerHTTP3ServerForAddr(":443", &tls.Config{}, http.NotFoundHandler())
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/3.0", 3, 0
			w := &http3ReadDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			start := time.Now()
			srv.Handler.ServeHTTP(w, req)
			if timeout == 0 {
				if !w.deadline.IsZero() {
					t.Fatalf("unexpected read deadline %v", w.deadline)
				}
			} else if w.deadline.Before(start.Add(timeout)) || w.deadline.After(time.Now().Add(timeout)) {
				t.Fatalf("read deadline %v, want %s from the start of the request", w.deadline, timeout)
			}
		}
	}
}
