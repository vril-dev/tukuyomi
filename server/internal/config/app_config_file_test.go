package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testRemoteSSHCenterSigningPublicKey = "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestValidateAppAdminListenerConfig(t *testing.T) {
	t.Run("empty admin listen addr preserves single listener mode", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Admin.ListenAddr = ""

		if err := validateAppAdminListenerConfig(cfg); err != nil {
			t.Fatalf("validateAppAdminListenerConfig() error = %v", err)
		}
	})

	t.Run("rejects collision with public listener", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.ListenAddr = ":9090"
		cfg.Admin.ListenAddr = "127.0.0.1:9090"

		err := validateAppAdminListenerConfig(cfg)
		if err == nil {
			t.Fatal("expected collision error")
		}
		if got := err.Error(); got != "admin.listen_addr must be different from server.listen_addr" {
			t.Fatalf("error=%q want collision with server.listen_addr", got)
		}
	})

	t.Run("rejects collision with redirect listener", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.ListenAddr = ":443"
		cfg.Server.TLS.HTTPRedirectAddr = ":80"
		cfg.Admin.ListenAddr = "0.0.0.0:80"

		err := validateAppAdminListenerConfig(cfg)
		if err == nil {
			t.Fatal("expected collision error")
		}
		if got := err.Error(); got != "admin.listen_addr must be different from server.tls.http_redirect_addr" {
			t.Fatalf("error=%q want collision with server.tls.http_redirect_addr", got)
		}
	})

	t.Run("accepts distinct admin listener", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.ListenAddr = ":443"
		cfg.Server.TLS.HTTPRedirectAddr = ":80"
		cfg.Admin.ListenAddr = "127.0.0.1:9091"

		if err := validateAppAdminListenerConfig(cfg); err != nil {
			t.Fatalf("validateAppAdminListenerConfig() error = %v", err)
		}
	})

	t.Run("rejects invalid admin listener syntax", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Admin.ListenAddr = "bad::addr::value"

		err := validateAppAdminListenerConfig(cfg)
		if err == nil {
			t.Fatal("expected syntax error")
		}
		if got := err.Error(); !strings.HasPrefix(got, "admin.listen_addr invalid:") {
			t.Fatalf("error=%q want admin.listen_addr invalid prefix", got)
		}
	})
}

func TestValidateAppListenerProxyProtocolConfig(t *testing.T) {
	t.Run("rejects enabled server proxy protocol without trust list", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.ProxyProtocol.Enabled = true

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected server proxy protocol validation error")
		}
		if got := err.Error(); got != "server.proxy_protocol.trusted_cidrs is required when enabled=true" {
			t.Fatalf("error=%q want server proxy protocol trust-list error", got)
		}
	})

	t.Run("rejects admin proxy protocol without split admin listener", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Admin.ProxyProtocol.Enabled = true
		cfg.Admin.ProxyProtocol.TrustedCIDRs = []string{"127.0.0.1/32"}

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected admin proxy protocol listener error")
		}
		if got := err.Error(); got != "admin.proxy_protocol requires admin.listen_addr" {
			t.Fatalf("error=%q want admin proxy protocol split-listener error", got)
		}
	})

	t.Run("accepts public and split-admin proxy protocol trust lists", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.ProxyProtocol.Enabled = true
		cfg.Server.ProxyProtocol.TrustedCIDRs = []string{"10.0.0.0/8"}
		cfg.Admin.ListenAddr = ":9091"
		cfg.Admin.ProxyProtocol.Enabled = true
		cfg.Admin.ProxyProtocol.TrustedCIDRs = []string{"127.0.0.1/32"}

		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("validateAppConfigFile() error = %v", err)
		}
	})
}

func TestValidateAppEdgeDeviceStatusRefreshInterval(t *testing.T) {
	t.Run("accepts zero to disable polling", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Edge.DeviceAuth.StatusRefreshIntervalSec = 0

		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("validateAppConfigFile() error = %v", err)
		}
	})

	t.Run("rejects negative interval", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Edge.DeviceAuth.StatusRefreshIntervalSec = -1

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected edge device status refresh interval error")
		}
		if got := err.Error(); got != "edge.device_auth.status_refresh_interval_sec must be between 0 and 3600" {
			t.Fatalf("error=%q want edge status refresh interval error", got)
		}
	})

	t.Run("rejects excessive interval", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Edge.DeviceAuth.StatusRefreshIntervalSec = MaxEdgeDeviceStatusRefreshSec + 1

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected edge device status refresh interval error")
		}
		if got := err.Error(); got != "edge.device_auth.status_refresh_interval_sec must be between 0 and 3600" {
			t.Fatalf("error=%q want edge status refresh interval error", got)
		}
	})
}

func TestValidateAppRemoteSSHConfig(t *testing.T) {
	t.Run("defaults are disabled and valid", func(t *testing.T) {
		cfg := defaultAppConfigFile()

		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("validateAppConfigFile() error = %v", err)
		}
		if cfg.RemoteSSH.Center.Enabled || cfg.RemoteSSH.Gateway.Enabled || cfg.RemoteSSH.Gateway.EmbeddedServer.Enabled {
			t.Fatal("remote ssh defaults must be disabled")
		}
		if cfg.RemoteSSH.Center.MaxTTLSec != DefaultRemoteSSHMaxTTLSec {
			t.Fatalf("max ttl=%d want=%d", cfg.RemoteSSH.Center.MaxTTLSec, DefaultRemoteSSHMaxTTLSec)
		}
	})

	t.Run("rejects center enable without edge", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.RemoteSSH.Center.Enabled = true

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected remote ssh center edge dependency error")
		}
		if got := err.Error(); got != "remote_ssh.center.enabled requires edge.enabled=true" {
			t.Fatalf("error=%q want center edge dependency error", got)
		}
	})

	t.Run("accepts explicit center and gateway enable with edge", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Edge.Enabled = true
		cfg.RemoteSSH.Center.Enabled = true
		cfg.RemoteSSH.Gateway.Enabled = true
		cfg.RemoteSSH.Gateway.EmbeddedServer.Enabled = true
		cfg.RemoteSSH.Gateway.CenterSigningPublicKey = testRemoteSSHCenterSigningPublicKey
		cfg.RemoteSSH.Gateway.CenterTLSCABundleFile = " conf/center-ca.pem "
		cfg.RemoteSSH.Gateway.CenterTLSServerName = " center.example.local "
		normalizeAppConfigFile(&cfg)

		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("validateAppConfigFile() error = %v", err)
		}
		if cfg.RemoteSSH.Gateway.CenterTLSCABundleFile != "conf/center-ca.pem" || cfg.RemoteSSH.Gateway.CenterTLSServerName != "center.example.local" {
			t.Fatalf("remote ssh tls settings not normalized: %+v", cfg.RemoteSSH.Gateway)
		}
	})

	t.Run("rejects embedded gateway without pinned center signing key", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Edge.Enabled = true
		cfg.RemoteSSH.Gateway.Enabled = true
		cfg.RemoteSSH.Gateway.EmbeddedServer.Enabled = true

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected remote ssh center signing key error")
		}
		if got := err.Error(); got != "remote_ssh.gateway.center_signing_public_key is required when remote_ssh.gateway.embedded_server.enabled=true" {
			t.Fatalf("error=%q want center signing key error", got)
		}
	})

	t.Run("rejects embedded server without gateway", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Edge.Enabled = true
		cfg.RemoteSSH.Gateway.EmbeddedServer.Enabled = true

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected embedded server gateway dependency error")
		}
		if got := err.Error(); got != "remote_ssh.gateway.embedded_server.enabled requires remote_ssh.gateway.enabled=true" {
			t.Fatalf("error=%q want embedded server gateway dependency error", got)
		}
	})

	t.Run("rejects idle timeout beyond ttl", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.RemoteSSH.Center.MaxTTLSec = 120
		cfg.RemoteSSH.Center.IdleTimeoutSec = 121

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected remote ssh idle timeout error")
		}
		if got := err.Error(); got != "remote_ssh.center.idle_timeout_sec must be between 30 and min(3600, remote_ssh.center.max_ttl_sec)" {
			t.Fatalf("error=%q want idle timeout error", got)
		}
	})

	t.Run("rejects relative embedded shell", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.RemoteSSH.Gateway.EmbeddedServer.Shell = "sh"

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected remote ssh shell path error")
		}
		if got := err.Error(); got != "remote_ssh.gateway.embedded_server.shell must be an absolute path" {
			t.Fatalf("error=%q want shell path error", got)
		}
	})

	t.Run("rejects invalid center tls server name", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.RemoteSSH.Gateway.CenterTLSServerName = "https://center.example.local"

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected remote ssh center tls server name error")
		}
		if got := err.Error(); got != "remote_ssh.gateway.center_tls_server_name contains invalid characters" {
			t.Fatalf("error=%q want center tls server name error", got)
		}
	})
}

func TestValidateAppRuntimeProcessModel(t *testing.T) {
	t.Run("accepts supported models", func(t *testing.T) {
		for _, model := range []string{RuntimeProcessModelSingle, RuntimeProcessModelSupervised} {
			cfg := defaultAppConfigFile()
			cfg.Runtime.ProcessModel = model

			if err := validateAppConfigFile(cfg); err != nil {
				t.Fatalf("validateAppConfigFile(%s) error = %v", model, err)
			}
		}
	})

	t.Run("rejects unsupported model", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Runtime.ProcessModel = "forking"

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected runtime process model error")
		}
		if got := err.Error(); got != "runtime.process_model must be single or supervised" {
			t.Fatalf("error=%q want runtime process model error", got)
		}
	})
}

func TestListenAddrsCollide(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
		want bool
	}{
		{
			name: "wildcard collides with loopback on same port",
			a:    ":9090",
			b:    "127.0.0.1:9090",
			want: true,
		},
		{
			name: "different ports do not collide",
			a:    ":9090",
			b:    "127.0.0.1:9091",
			want: false,
		},
		{
			name: "different specific hosts on same port do not collide",
			a:    "127.0.0.1:9090",
			b:    "127.0.0.2:9090",
			want: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if got := listenAddrsCollide(tc.a, tc.b); got != tc.want {
				t.Fatalf("listenAddrsCollide(%q, %q)=%v want=%v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestValidateAppServerPublicListenersConfig(t *testing.T) {
	t.Run("accepts http setup and https production listeners", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.TLS.Enabled = true
		cfg.Server.PublicListeners = []appServerPublicListenerConfig{
			{Name: "setup", ListenAddr: ":9090", Protocol: "http", HTTPBehavior: "serve", Enabled: true},
			{Name: "https", ListenAddr: ":443", Protocol: "https", HTTPBehavior: "serve", Enabled: true},
			{Name: "http", ListenAddr: ":80", Protocol: "http", HTTPBehavior: "redirect", RedirectTo: "https", Enabled: true},
		}

		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("validateAppConfigFile() error = %v", err)
		}
	})

	t.Run("accepts http3 with https production listener", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.TLS.Enabled = true
		cfg.Server.HTTP3.Enabled = true
		cfg.Server.PublicListeners = []appServerPublicListenerConfig{
			{Name: "setup", ListenAddr: ":9090", Protocol: "http", HTTPBehavior: "serve", Enabled: true},
			{Name: "https", ListenAddr: ":443", Protocol: "https", HTTPBehavior: "serve", Enabled: true},
		}

		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("validateAppConfigFile() error = %v", err)
		}
	})

	t.Run("rejects http3 without enabled https production listener", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.TLS.Enabled = true
		cfg.Server.HTTP3.Enabled = true
		cfg.Server.PublicListeners = []appServerPublicListenerConfig{
			{Name: "setup", ListenAddr: ":9090", Protocol: "http", HTTPBehavior: "serve", Enabled: true},
			{Name: "https", ListenAddr: ":443", Protocol: "https", HTTPBehavior: "serve", Enabled: false},
		}

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected http3 https listener error")
		}
		if got := err.Error(); got != "server.http3.enabled requires at least one enabled https public listener" {
			t.Fatalf("error=%q want http3 https listener error", got)
		}
	})

	t.Run("rejects duplicate listener address", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.PublicListeners = []appServerPublicListenerConfig{
			{Name: "public", ListenAddr: ":9090", Protocol: "http", HTTPBehavior: "serve", Enabled: true},
			{Name: "copy", ListenAddr: "127.0.0.1:9090", Protocol: "http", HTTPBehavior: "serve", Enabled: true},
		}

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected duplicate address error")
		}
		if got := err.Error(); !strings.Contains(got, "listen_addr collides") {
			t.Fatalf("error=%q want listener collision", got)
		}
	})

	t.Run("rejects https listener without server tls", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.Server.PublicListeners = []appServerPublicListenerConfig{
			{Name: "https", ListenAddr: ":443", Protocol: "https", HTTPBehavior: "serve", Enabled: true},
		}

		err := validateAppConfigFile(cfg)
		if err == nil {
			t.Fatal("expected tls enabled error")
		}
		if got := err.Error(); got != "server.tls.enabled must be true when an https public listener is enabled" {
			t.Fatalf("error=%q want tls enabled error", got)
		}
	})
}

func TestValidateAppWAFRequestBodyConfig(t *testing.T) {
	t.Run("defaults inspect bodies", func(t *testing.T) {
		cfg := defaultAppConfigFile()

		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("validateAppConfigFile() error = %v", err)
		}
		if cfg.WAF.RequestBody.Mode != WAFRequestBodyModeEnforce || cfg.WAF.RequestBody.InspectLimitBytes != 16*1024 || cfg.WAF.RequestBody.OversizeAction != WAFRequestBodyOversizeInspectPrefix {
			t.Fatalf("defaults=%+v", cfg.WAF.RequestBody)
		}
	})

	t.Run("normalizes empty and mixed-case values", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		cfg.WAF.RequestBody = appWAFRequestBodyConfig{Mode: " DETECT ", OversizeAction: ""}

		normalizeAppConfigFile(&cfg)
		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("validateAppConfigFile() error = %v", err)
		}
		if cfg.WAF.RequestBody.Mode != WAFRequestBodyModeDetect || cfg.WAF.RequestBody.InspectLimitBytes != DefaultWAFRequestBodyInspectLimit || cfg.WAF.RequestBody.OversizeAction != DefaultWAFRequestBodyOversizeAction {
			t.Fatalf("normalized=%+v", cfg.WAF.RequestBody)
		}
	})

	cases := []struct {
		name   string
		mutate func(*appWAFRequestBodyConfig)
		want   string
	}{
		{"rejects unknown mode", func(c *appWAFRequestBodyConfig) { c.Mode = "block" }, "waf.request_body.mode must be one of: enforce, detect, off"},
		{"rejects limit below minimum", func(c *appWAFRequestBodyConfig) { c.InspectLimitBytes = MinWAFRequestBodyInspectLimit - 1 }, "waf.request_body.inspect_limit_bytes must be between 1024 and 1048576"},
		{"rejects limit above maximum", func(c *appWAFRequestBodyConfig) { c.InspectLimitBytes = MaxWAFRequestBodyInspectLimit + 1 }, "waf.request_body.inspect_limit_bytes must be between 1024 and 1048576"},
		{"rejects negative limit", func(c *appWAFRequestBodyConfig) { c.InspectLimitBytes = -1 }, "waf.request_body.inspect_limit_bytes must be between 1024 and 1048576"},
		{"rejects unknown oversize action", func(c *appWAFRequestBodyConfig) { c.OversizeAction = "drop" }, "waf.request_body.oversize_action must be one of: inspect_prefix, reject"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultAppConfigFile()
			tc.mutate(&cfg.WAF.RequestBody)

			err := validateAppConfigFile(cfg)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("error=%v want %q", err, tc.want)
			}
		})
	}
}

func TestAppForwardedClientIPConfig(t *testing.T) {
	t.Run("defaults to off with X-Forwarded-For", func(t *testing.T) {
		cfg := defaultAppConfigFile()
		if cfg.Server.ForwardedClientIP.Enabled || cfg.Server.ForwardedClientIP.Header != "X-Forwarded-For" || len(cfg.Server.ForwardedClientIP.TrustedCIDRs) != 0 {
			t.Fatalf("default forwarded_client_ip=%+v", cfg.Server.ForwardedClientIP)
		}
		if err := validateAppConfigFile(cfg); err != nil {
			t.Fatalf("default config: %v", err)
		}
	})

	t.Run("loads and applies the block", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		raw := `{"server":{"forwarded_client_ip":{"enabled":true,"header":" x-real-ip ","trusted_cidrs":[" 10.0.0.0/8 "]}}}`
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg, err := loadAppConfigFile(path)
		if err != nil {
			t.Fatalf("loadAppConfigFile: %v", err)
		}
		got := cfg.Server.ForwardedClientIP
		if !got.Enabled || got.Header != "X-Real-IP" || len(got.TrustedCIDRs) != 1 || got.TrustedCIDRs[0] != "10.0.0.0/8" {
			t.Fatalf("forwarded_client_ip=%+v", got)
		}
		prevEnabled, prevHeader, prevCIDRs := ServerForwardedClientIPEnabled, ServerForwardedClientIPHeader, ServerForwardedClientIPTrustedCIDRs
		defer func() {
			ServerForwardedClientIPEnabled, ServerForwardedClientIPHeader, ServerForwardedClientIPTrustedCIDRs = prevEnabled, prevHeader, prevCIDRs
		}()
		applyAppConfig(cfg)
		if !ServerForwardedClientIPEnabled || ServerForwardedClientIPHeader != "X-Real-IP" || len(ServerForwardedClientIPTrustedCIDRs) != 1 {
			t.Fatalf("runtime enabled=%v header=%q cidrs=%v", ServerForwardedClientIPEnabled, ServerForwardedClientIPHeader, ServerForwardedClientIPTrustedCIDRs)
		}
	})

	for _, tc := range []struct {
		name   string
		mutate func(*appForwardedClientIPConfig)
		want   string
	}{
		{name: "enabled without trust list", mutate: func(c *appForwardedClientIPConfig) { c.Enabled = true }, want: "server.forwarded_client_ip.trusted_cidrs is required when enabled=true"},
		{name: "invalid CIDR", mutate: func(c *appForwardedClientIPConfig) { c.TrustedCIDRs = []string{"10.0.0.0/33"} }, want: "server.forwarded_client_ip.trusted_cidrs[0] invalid CIDR"},
		{name: "unsupported header", mutate: func(c *appForwardedClientIPConfig) { c.Header = "Forwarded" }, want: "server.forwarded_client_ip.header must be one of: X-Forwarded-For, X-Real-IP"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			cfg := defaultAppConfigFile()
			tc.mutate(&cfg.Server.ForwardedClientIP)
			normalizeAppConfigFile(&cfg)
			err := validateAppConfigFile(cfg)
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("error=%v want prefix %q", err, tc.want)
			}
		})
	}
}

func TestRequestHeaderLimitsLoadAndApply(t *testing.T) {
	prevCount, prevBytes, prevPairs := ServerMaxHeaderCount, ServerMaxCookieBytes, ServerMaxCookiePairs
	defer func() {
		ServerMaxHeaderCount, ServerMaxCookieBytes, ServerMaxCookiePairs = prevCount, prevBytes, prevPairs
	}()

	for _, tc := range []struct {
		name                        string
		raw                         string
		wantCount, wantBytes, wantP int
	}{
		{name: "keys missing", raw: `{}`, wantCount: 100, wantBytes: 16384, wantP: 200},
		{name: "zero means default", raw: `{"server":{"max_header_count":0,"max_cookie_bytes":0,"max_cookie_pairs":0}}`, wantCount: 100, wantBytes: 16384, wantP: 200},
		{name: "explicit", raw: `{"server":{"max_header_count":50,"max_cookie_bytes":8192,"max_cookie_pairs":120}}`, wantCount: 50, wantBytes: 8192, wantP: 120},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := loadAppConfigFile(path)
			if err != nil {
				t.Fatalf("loadAppConfigFile: %v", err)
			}
			applyAppConfig(cfg)
			if ServerMaxHeaderCount != tc.wantCount || ServerMaxCookieBytes != tc.wantBytes || ServerMaxCookiePairs != tc.wantP {
				t.Fatalf("runtime max_header_count=%d max_cookie_bytes=%d max_cookie_pairs=%d want %d %d %d",
					ServerMaxHeaderCount, ServerMaxCookieBytes, ServerMaxCookiePairs, tc.wantCount, tc.wantBytes, tc.wantP)
			}
		})
	}

	for _, key := range []string{"max_header_count", "max_cookie_bytes", "max_cookie_pairs"} {
		t.Run("rejects negative "+key, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(`{"server":{"`+key+`":-1}}`), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := loadAppConfigFile(path); err == nil || !strings.Contains(err.Error(), "server resource limits must be >= 0") {
				t.Fatalf("loadAppConfigFile err=%v want the resource limit error", err)
			}
		})
	}
}

// A new installation gets these limits. A setting that an earlier version did
// not store gets them too, and 0 means the default.
func TestSendTimeoutAndHeaderSizeDefaults(t *testing.T) {
	prevSend, prevBytes := ServerSendTimeout, ServerMaxHeaderBytes
	t.Cleanup(func() { ServerSendTimeout, ServerMaxHeaderBytes = prevSend, prevBytes })
	for raw, want := range map[string]time.Duration{
		`{}`:                                  60 * time.Second,
		`{"server":{"send_timeout_sec":0}}`:   60 * time.Second,
		`{"server":{"send_timeout_sec":300}}`: 300 * time.Second,
	} {
		cfg, err := DecodeAppConfigRaw([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		applyAppConfig(cfg)
		if ServerSendTimeout != want || ServerMaxHeaderBytes != 64<<10 {
			t.Errorf("%s: send timeout=%v max header bytes=%d want %v 65536", raw, ServerSendTimeout, ServerMaxHeaderBytes, want)
		}
	}
	negative := defaultAppConfigFile()
	negative.Server.SendTimeoutSec = -1
	if _, err := NormalizeAndValidateAppConfigFile(negative); err == nil {
		t.Error("a negative send_timeout_sec was accepted")
	}
}
