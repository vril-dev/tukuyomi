package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"tukuyomi/internal/config"
	"tukuyomi/internal/handler"
)

func TestACMEHTTPRedirectServerPreservesChallengePath(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()

	config.ServerTLSEnabled = true
	configureServerACMEHTTP01ListenerForTest()
	tmp := t.TempDir()
	tlsPath := filepath.Join(tmp, "tls-bindings.json")
	raw := `{
  "bindings": [
    {
      "name": "proxy",
      "hosts": ["proxy.example.com"],
      "mode": "acme"
    }
  ]
}`
	if err := os.WriteFile(tlsPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile(tls-bindings): %v", err)
	}
	if err := handler.InitTLSBindingRuntime(tlsPath, 2); err != nil {
		t.Fatalf("InitTLSBindingRuntime: %v", err)
	}
	_, _, bindings, _, _ := handler.TLSBindingConfigSnapshot()
	profiles := handler.EffectiveServerTLSACMEProfilesForTLSBindings(bindings)
	if len(profiles) != 1 {
		t.Fatalf("profiles=%#v want one", profiles)
	}
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist("proxy.example.com"),
		Cache:      autocert.DirCache(t.TempDir()),
	}
	runtime := &managedServerTLSRuntime{}
	runtime.mu.Lock()
	runtime.acmeManagers = map[string]*autocert.Manager{profiles[0].Key: manager}
	runtime.mu.Unlock()
	srv := newDynamicHTTPRedirectServer(":8080", ":9443", runtime)

	challengeReq := httptest.NewRequest(http.MethodGet, "http://proxy.example.com/.well-known/acme-challenge/token", nil)
	challengeRes := httptest.NewRecorder()
	srv.Handler.ServeHTTP(challengeRes, challengeReq)
	if challengeRes.Code != http.StatusNotFound {
		t.Fatalf("challenge status=%d want 404 for a missing token", challengeRes.Code)
	}

	appReq := httptest.NewRequest(http.MethodGet, "http://proxy.example.com/app", nil)
	appRes := httptest.NewRecorder()
	srv.Handler.ServeHTTP(appRes, appReq)
	if appRes.Code != http.StatusPermanentRedirect {
		t.Fatalf("unexpected app redirect status: %d", appRes.Code)
	}
	if location := appRes.Header().Get("Location"); location != "https://proxy.example.com:9443/app" {
		t.Fatalf("unexpected redirect location: %q", location)
	}
}

func TestHTTPRedirectServerRejectsInvalidHostBeforeACME(t *testing.T) {
	var logs bytes.Buffer
	prevOutput := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prevOutput)

	srv := newDynamicHTTPRedirectServer(":8080", ":443", nil)
	for _, path := range []string{"/app", acmeHTTPChallengePathPrefix + "token"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = strings.Repeat("a", 261)
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://"+req.Host+path {
			t.Fatalf("at limit: status=%d location=%q", rec.Code, rec.Header().Get("Location"))
		}
		req.Host += "b"
		escaped := httptest.NewRequest(http.MethodGet, path, nil)
		escaped.Host = "app.example.%E3%80%80"
		for _, invalid := range []*http.Request{
			req,
			escaped,
			httptest.NewRequest(http.MethodGet, "http://a%25b"+path, nil),
			httptest.NewRequest(http.MethodGet, "http://%E6%97%A5.example"+path, nil),
		} {
			logs.Reset()
			rec := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rec, invalid)
			if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
				t.Fatalf("Host=%q path=%q: status=%d location=%q", invalid.Host, path, rec.Code, rec.Header().Get("Location"))
			}
			if logs.Len() != 0 {
				t.Fatalf("logged a rejected request: %s", logs.String())
			}
		}
	}
}

func TestHTTPRedirectServerIPv6Host(t *testing.T) {
	for _, tc := range []struct{ host, target, location string }{
		{"[2001:db8::1]:80", ":443", "https://[2001:db8::1]/app?q=1"},
		{"[2001:db8::1]", ":443", "https://[2001:db8::1]/app?q=1"},
		{"[2001:db8::1]:80", ":8443", "https://[2001:db8::1]:8443/app?q=1"},
		{"[2001:db8::1]", ":8443", "https://[2001:db8::1]:8443/app?q=1"},
		{"192.0.2.1:80", ":443", "https://192.0.2.1/app?q=1"},
		{"proxy.example.com:80", ":443", "https://proxy.example.com/app?q=1"},
	} {
		srv := newDynamicHTTPRedirectServer(":80", tc.target, nil)
		req := httptest.NewRequest(http.MethodGet, "/app?q=1", nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != tc.location {
			t.Fatalf("Host=%q target=%q: status=%d location=%q want 308 and %q", tc.host, tc.target, rec.Code, rec.Header().Get("Location"), tc.location)
		}
	}
}

func TestACMEHTTPServeHandlerPreservesChallengePath(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()

	config.ServerTLSEnabled = true
	configureServerACMEHTTP01ListenerForTest()
	tmp := t.TempDir()
	tlsPath := filepath.Join(tmp, "tls-bindings.json")
	raw := `{
  "bindings": [
    {
      "name": "proxy",
      "hosts": ["proxy.example.com"],
      "mode": "acme"
    }
  ]
}`
	if err := os.WriteFile(tlsPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile(tls-bindings): %v", err)
	}
	if err := handler.InitTLSBindingRuntime(tlsPath, 2); err != nil {
		t.Fatalf("InitTLSBindingRuntime: %v", err)
	}
	_, _, bindings, _, _ := handler.TLSBindingConfigSnapshot()
	profiles := handler.EffectiveServerTLSACMEProfilesForTLSBindings(bindings)
	if len(profiles) != 1 {
		t.Fatalf("profiles=%#v want one", profiles)
	}
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist("proxy.example.com"),
		Cache:      autocert.DirCache(t.TempDir()),
	}
	runtime := &managedServerTLSRuntime{}
	runtime.mu.Lock()
	runtime.acmeManagers = map[string]*autocert.Manager{profiles[0].Key: manager}
	runtime.mu.Unlock()
	handler := withACMEHTTPChallengeHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), runtime)

	challengeReq := httptest.NewRequest(http.MethodGet, "http://proxy.example.com/.well-known/acme-challenge/token", nil)
	challengeRes := httptest.NewRecorder()
	handler.ServeHTTP(challengeRes, challengeReq)
	if challengeRes.Code == http.StatusNoContent {
		t.Fatal("acme challenge path should not fall through to the application handler")
	}

	appReq := httptest.NewRequest(http.MethodGet, "http://proxy.example.com/app", nil)
	appRes := httptest.NewRecorder()
	handler.ServeHTTP(appRes, appReq)
	if appRes.Code != http.StatusNoContent {
		t.Fatalf("unexpected app status: %d", appRes.Code)
	}
}

func TestACMEHTTPChallengeHost(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()

	config.ServerTLSEnabled = true
	configureServerACMEHTTP01ListenerForTest()
	tlsPath := filepath.Join(t.TempDir(), "tls-bindings.json")
	raw := `{
  "bindings": [
    {
      "name": "proxy",
      "hosts": ["proxy.example.com"],
      "mode": "acme"
    }
  ]
}`
	if err := os.WriteFile(tlsPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile(tls-bindings): %v", err)
	}
	if err := handler.InitTLSBindingRuntime(tlsPath, 2); err != nil {
		t.Fatalf("InitTLSBindingRuntime: %v", err)
	}
	_, _, bindings, _, _ := handler.TLSBindingConfigSnapshot()
	profiles := handler.EffectiveServerTLSACMEProfilesForTLSBindings(bindings)
	if len(profiles) != 1 {
		t.Fatalf("profiles=%#v want one", profiles)
	}
	manager := buildACMEManager(profiles[0], autocert.DirCache(t.TempDir()))
	if err := manager.Cache.Put(context.Background(), "token+http-01", []byte("token-response")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	runtime := &managedServerTLSRuntime{}
	runtime.mu.Lock()
	runtime.acmeManagers = map[string]*autocert.Manager{profiles[0].Key: manager}
	runtime.mu.Unlock()
	var served *http.Request
	serve := withACMEHTTPChallengeHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = r
		w.WriteHeader(http.StatusNoContent)
	}), runtime)
	srv := newDynamicHTTPRedirectServer(":80", ":443", runtime)

	for name, h := range map[string]http.Handler{"serve": serve, "redirect": srv.Handler} {
		for _, host := range []string{"proxy.example.com", "PROXY.EXAMPLE.COM", "proxy.example.com:80", "proxy.example.com.", "PROXY.EXAMPLE.COM.:80"} {
			t.Run(name+"/"+host, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, acmeHTTPChallengePathPrefix+"token", nil)
				req.Host = host
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || rec.Body.String() != "token-response" {
					t.Fatalf("status=%d body=%q want 200 and token-response", rec.Code, rec.Body.String())
				}
				if req.Host != host {
					t.Fatalf("request Host changed to %q", req.Host)
				}
			})
		}
	}
	for _, tc := range []struct{ host, path string }{
		{"other.example.com", acmeHTTPChallengePathPrefix + "token"},
		{"PROXY.EXAMPLE.COM.", "/app"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		serve.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent || served != req || served.Host != tc.host {
			t.Fatalf("Host=%q path=%q: expected the original request at the application handler", tc.host, tc.path)
		}
		rec = httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://"+tc.host+tc.path {
			t.Fatalf("Host=%q path=%q: status=%d location=%q", tc.host, tc.path, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestBuildManagedServerTLSConfigPrefersTLSBindingCertificateForMatchingSNI(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()

	config.ServerTLSEnabled = true
	config.ServerTLSMinVersion = "tls1.2"

	legacyCertFile, legacyKeyFile := writeServerTLSFiles(t, []string{"legacy.example.com"})
	siteCertFile, siteKeyFile := writeServerTLSFiles(t, []string{"app.example.com"})
	config.ServerTLSCertFile = legacyCertFile
	config.ServerTLSKeyFile = legacyKeyFile

	tmp := t.TempDir()
	tlsPath := filepath.Join(tmp, "tls-bindings.json")
	raw := `{
  "bindings": [
    {
      "name": "app",
      "hosts": ["app.example.com"],
      "mode": "manual",
      "cert_file": ` + jsonStringForServerTLS(siteCertFile) + `,
      "key_file": ` + jsonStringForServerTLS(siteKeyFile) + `
    }
  ]
}`
	if err := os.WriteFile(tlsPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile(tls-bindings): %v", err)
	}
	if err := handler.InitTLSBindingRuntime(tlsPath, 2); err != nil {
		t.Fatalf("InitTLSBindingRuntime: %v", err)
	}

	tlsConfig, _, err := buildManagedServerTLSConfig()
	if err != nil {
		t.Fatalf("buildManagedServerTLSConfig: %v", err)
	}

	siteCert, err := tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "app.example.com"})
	if err != nil {
		t.Fatalf("GetCertificate(app): %v", err)
	}
	legacyCert, err := tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "legacy.example.com"})
	if err != nil {
		t.Fatalf("GetCertificate(legacy): %v", err)
	}

	siteLeaf, err := x509.ParseCertificate(siteCert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate(site): %v", err)
	}
	legacyLeaf, err := x509.ParseCertificate(legacyCert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate(legacy): %v", err)
	}

	if siteLeaf.Subject.CommonName != "app.example.com" {
		t.Fatalf("site CN=%q want=%q", siteLeaf.Subject.CommonName, "app.example.com")
	}
	if legacyLeaf.Subject.CommonName != "legacy.example.com" {
		t.Fatalf("legacy CN=%q want=%q", legacyLeaf.Subject.CommonName, "legacy.example.com")
	}
}

func TestBuildManagedServerTLSConfigEnablesTLSBindingACMEWithoutGlobalFlag(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()

	config.ServerTLSEnabled = true
	config.ServerTLSMinVersion = "tls1.2"
	config.ServerTLSACMEEnabled = false
	config.PersistentStorageBackend = config.PersistentStorageBackendLocal
	config.PersistentStorageLocalBaseDir = t.TempDir()
	configureServerACMEHTTP01ListenerForTest()

	tmp := t.TempDir()
	tlsPath := filepath.Join(tmp, "tls-bindings.json")
	raw := `{
  "bindings": [
    {
      "name": "app",
      "hosts": ["app.example.com"],
      "mode": "acme",
      "acme": {"environment": "staging"}
    }
  ]
}`
	if err := os.WriteFile(tlsPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile(tls-bindings): %v", err)
	}
	if err := handler.InitTLSBindingRuntime(tlsPath, 2); err != nil {
		t.Fatalf("InitTLSBindingRuntime: %v", err)
	}

	tlsConfig, _, err := buildManagedServerTLSConfig()
	if err != nil {
		t.Fatalf("buildManagedServerTLSConfig: %v", err)
	}
	if tlsConfig == nil || tlsConfig.GetCertificate == nil {
		t.Fatal("expected dynamic TLS config with GetCertificate")
	}
	if got := handler.ServerTLSRuntimeStatusSnapshot().Source; got != "acme" {
		t.Fatalf("server tls source=%q want acme", got)
	}
}

func TestBuildManagedServerTLSConfigRejectsS3ACMECacheWithoutCredentials(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")

	config.ServerTLSEnabled = true
	config.ServerTLSMinVersion = "tls1.2"
	config.PersistentStorageBackend = config.PersistentStorageBackendS3
	config.PersistentStorageS3Bucket = "runtime-bucket"
	config.PersistentStorageS3Endpoint = "http://127.0.0.1:9000"
	config.PersistentStorageS3ForcePathStyle = true
	configureServerACMEHTTP01ListenerForTest()

	tmp := t.TempDir()
	tlsPath := filepath.Join(tmp, "tls-bindings.json")
	raw := `{
  "bindings": [
    {
      "name": "app",
      "hosts": ["app.example.com"],
      "mode": "acme",
      "acme": {"environment": "staging"}
    }
  ]
}`
	if err := os.WriteFile(tlsPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile(tls-bindings): %v", err)
	}
	if err := handler.InitTLSBindingRuntime(tlsPath, 2); err != nil {
		t.Fatalf("InitTLSBindingRuntime: %v", err)
	}

	_, _, err := buildManagedServerTLSConfig()
	if err == nil {
		t.Fatal("expected missing S3 credentials error")
	}
	if !strings.Contains(err.Error(), "AWS_ACCESS_KEY_ID") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServerTLSACMEProfileCacheDirSeparatesEnvironmentAndAccount(t *testing.T) {
	prod := handler.ServerTLSACMEProfile{Environment: "production", Email: "ops@example.com"}
	staging := handler.ServerTLSACMEProfile{Environment: "staging", Email: "ops@example.com"}
	anonymous := handler.ServerTLSACMEProfile{Environment: "production"}

	prodDir := serverTLSACMEProfileCacheDir("data/persistent", prod)
	stagingDir := serverTLSACMEProfileCacheDir("data/persistent", staging)
	anonymousDir := serverTLSACMEProfileCacheDir("data/persistent", anonymous)

	if prodDir == stagingDir {
		t.Fatalf("production and staging cache dirs must differ: %q", prodDir)
	}
	if prodDir == anonymousDir {
		t.Fatalf("email and anonymous cache dirs must differ: %q", prodDir)
	}
	if !strings.Contains(prodDir, filepath.Join("data", "persistent", "acme", "production")) {
		t.Fatalf("cache dir should live under persistent acme namespace: %q", prodDir)
	}
	if strings.Contains(prodDir, "ops@example.com") {
		t.Fatalf("cache dir should not include raw email: %q", prodDir)
	}
}

func TestBuildManagedServerTLSRuntimeConfigAllowEmptyStartsHook(t *testing.T) {
	restore := setServerTLSGlobalsForTest(t)
	defer restore()

	config.ServerTLSEnabled = true
	config.ServerTLSMinVersion = "tls1.2"
	config.ServerTLSCertFile = ""
	config.ServerTLSKeyFile = ""
	tlsPath := filepath.Join(t.TempDir(), "tls-bindings.json")
	if err := os.WriteFile(tlsPath, []byte("{\"bindings\":[]}\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(tls-bindings): %v", err)
	}
	if err := handler.InitTLSBindingRuntime(tlsPath, 2); err != nil {
		t.Fatalf("InitTLSBindingRuntime: %v", err)
	}

	tlsConfig, runtime, err := buildManagedServerTLSRuntimeConfigAllowEmpty()
	if err != nil {
		t.Fatalf("buildManagedServerTLSRuntimeConfigAllowEmpty: %v", err)
	}
	if tlsConfig == nil || runtime == nil {
		t.Fatal("expected TLS config and runtime without an initial certificate source")
	}
	if _, err := tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.com"}); err == nil {
		t.Fatal("GetCertificate should fail until a certificate source is configured")
	}
	if err := handler.ReloadServerTLSRuntimeForTLSBindings(handler.TLSBindingConfigFile{}, nil); !errors.Is(err, errServerTLSNoCertificateSource) {
		t.Fatalf("reload hook error = %v, want no certificate source", err)
	}
}

func setServerTLSGlobalsForTest(t *testing.T) func() {
	t.Helper()

	prevEnabled := config.ServerTLSEnabled
	prevMinVersion := config.ServerTLSMinVersion
	prevCertFile := config.ServerTLSCertFile
	prevKeyFile := config.ServerTLSKeyFile
	prevACMEEnabled := config.ServerTLSACMEEnabled
	prevACMEEmail := config.ServerTLSACMEEmail
	prevACMEDomains := append([]string(nil), config.ServerTLSACMEDomains...)
	prevACMECacheDir := config.ServerTLSACMECacheDir
	prevACMEStaging := config.ServerTLSACMEStaging
	prevPublicListenersConfigured := config.ServerPublicListenersConfigured
	prevPublicListeners := append([]config.ServerPublicListener(nil), config.ServerPublicListeners...)
	prevPersistentStorageBackend := config.PersistentStorageBackend
	prevPersistentStorageLocalBaseDir := config.PersistentStorageLocalBaseDir
	prevPersistentStorageS3Bucket := config.PersistentStorageS3Bucket
	prevPersistentStorageS3Region := config.PersistentStorageS3Region
	prevPersistentStorageS3Endpoint := config.PersistentStorageS3Endpoint
	prevPersistentStorageS3Prefix := config.PersistentStorageS3Prefix
	prevPersistentStorageS3ForcePathStyle := config.PersistentStorageS3ForcePathStyle
	prevRedirect := config.ServerTLSRedirectHTTP
	prevRedirectAddr := config.ServerTLSHTTPRedirectAddr
	prevListenAddr := config.ListenAddr
	prevHTTP3Enabled := config.ServerHTTP3Enabled
	prevHTTP3AltSvcMaxAgeSec := config.ServerHTTP3AltSvcMaxAgeSec
	handler.SetServerTLSReloadHook(nil)

	return func() {
		config.ServerTLSEnabled = prevEnabled
		config.ServerTLSMinVersion = prevMinVersion
		config.ServerTLSCertFile = prevCertFile
		config.ServerTLSKeyFile = prevKeyFile
		config.ServerTLSACMEEnabled = prevACMEEnabled
		config.ServerTLSACMEEmail = prevACMEEmail
		config.ServerTLSACMEDomains = prevACMEDomains
		config.ServerTLSACMECacheDir = prevACMECacheDir
		config.ServerTLSACMEStaging = prevACMEStaging
		config.ServerPublicListenersConfigured = prevPublicListenersConfigured
		config.ServerPublicListeners = prevPublicListeners
		config.PersistentStorageBackend = prevPersistentStorageBackend
		config.PersistentStorageLocalBaseDir = prevPersistentStorageLocalBaseDir
		config.PersistentStorageS3Bucket = prevPersistentStorageS3Bucket
		config.PersistentStorageS3Region = prevPersistentStorageS3Region
		config.PersistentStorageS3Endpoint = prevPersistentStorageS3Endpoint
		config.PersistentStorageS3Prefix = prevPersistentStorageS3Prefix
		config.PersistentStorageS3ForcePathStyle = prevPersistentStorageS3ForcePathStyle
		config.ServerTLSRedirectHTTP = prevRedirect
		config.ServerTLSHTTPRedirectAddr = prevRedirectAddr
		config.ListenAddr = prevListenAddr
		config.ServerHTTP3Enabled = prevHTTP3Enabled
		config.ServerHTTP3AltSvcMaxAgeSec = prevHTTP3AltSvcMaxAgeSec
		handler.SetServerTLSReloadHook(nil)
	}
}

func configureServerACMEHTTP01ListenerForTest() {
	config.ServerPublicListenersConfigured = true
	config.ServerPublicListeners = []config.ServerPublicListener{
		{Name: "setup", ListenAddr: ":9090", Protocol: config.PublicListenerProtocolHTTP, HTTPBehavior: config.PublicListenerHTTPBehaviorServe, Enabled: true},
		{Name: "https", ListenAddr: ":443", Protocol: config.PublicListenerProtocolHTTPS, HTTPBehavior: config.PublicListenerHTTPBehaviorServe, Enabled: true},
		{Name: "http", ListenAddr: ":80", Protocol: config.PublicListenerProtocolHTTP, HTTPBehavior: config.PublicListenerHTTPBehaviorRedirect, RedirectTo: "https", Enabled: true},
	}
}

func writeServerTLSFiles(t *testing.T, dnsNames []string) (string, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	commonName := "localhost"
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), dnsNames...),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	return certFile, keyFile
}

func jsonStringForServerTLS(v string) string {
	return `"` + filepath.ToSlash(v) + `"`
}
