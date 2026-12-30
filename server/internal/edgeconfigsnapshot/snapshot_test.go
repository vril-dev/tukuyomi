package edgeconfigsnapshot

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestRevisionIgnoresGeneratedFields(t *testing.T) {
	base := Payload{
		SchemaVersion:  SchemaVersion,
		ConfigRevision: "old",
		GeneratedAt:    "2026-04-30T00:00:00Z",
		DeviceID:       "edge-1",
		KeyID:          "default",
		Domains: map[string]Domain{
			"proxy": {ETag: "etag-a", Raw: json.RawMessage(`{"routes":[]}`)},
		},
	}
	rev1, err := Revision(base)
	if err != nil {
		t.Fatalf("revision 1: %v", err)
	}
	base.ConfigRevision = "new"
	base.GeneratedAt = "2026-04-30T00:01:00Z"
	rev2, err := Revision(base)
	if err != nil {
		t.Fatalf("revision 2: %v", err)
	}
	if rev1 != rev2 {
		t.Fatalf("revision changed for generated fields: %q != %q", rev1, rev2)
	}
	base.Domains["proxy"] = Domain{ETag: "etag-b", Raw: json.RawMessage(`{"routes":[{"id":"changed"}]}`)}
	rev3, err := Revision(base)
	if err != nil {
		t.Fatalf("revision 3: %v", err)
	}
	if rev3 == rev1 {
		t.Fatalf("revision did not change after config domain changed")
	}
}

func TestRedactAppConfigRaw(t *testing.T) {
	raw := `{
		"admin":{"session_secret":"secret"},
		"security_audit":{"encryption_key":"enc","hmac_key":"hmac"},
		"fp_tuner":{"api_key":"api"},
		"storage":{"db_dsn":"db"},
		"keep":"value"
	}`
	redacted, paths, err := RedactAppConfigRaw(raw)
	if err != nil {
		t.Fatalf("redact: %v", err)
	}
	for _, path := range []string{
		"app_config.admin.session_secret",
		"app_config.security_audit.encryption_key",
		"app_config.security_audit.hmac_key",
		"app_config.fp_tuner.api_key",
		"app_config.storage.db_dsn",
	} {
		if !slices.Contains(paths, path) {
			t.Fatalf("missing redacted path %q in %v", path, paths)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal(redacted, &decoded); err != nil {
		t.Fatalf("redacted JSON: %v", err)
	}
	admin := decoded["admin"].(map[string]any)
	if admin["session_secret"] != "[redacted]" {
		t.Fatalf("session_secret was not redacted: %#v", admin["session_secret"])
	}
	if decoded["keep"] != "value" {
		t.Fatalf("non-secret field changed: %#v", decoded["keep"])
	}
}

func TestRedactDomainRawRedactsSecretsOfEveryDomain(t *testing.T) {
	tests := []struct {
		domain string
		raw    string
		secret []string
		keep   []string
		paths  []string
	}{
		{
			domain: "sites",
			raw:    `{"sites":[{"name":"shop","hosts":["shop.example"],"default_upstream":"http://svc:SITE-PASS@10.0.0.1:8080"}]}`,
			secret: []string{"SITE-PASS", "svc"},
			keep:   []string{"shop.example", "http://[redacted]@10.0.0.1:8080"},
			paths:  []string{"sites.sites.*.default_upstream"},
		},
		{
			domain: "proxy",
			raw: `{
				"hash_key":"X-User","tls_client_key":"/keys/client.pem",
				"upstreams":[{"name":"a","url":"https://user:URL-PASS@up.example/base?token=URL-TOKEN","tls":{"client_key":"/keys/upstream.pem"}}],
				"error_redirect_url":"https://err.example/sorry?ticket=ERR-TICKET",
				"health_check_headers":{"Authorization":"Bearer HEALTH-TOKEN","Host":"health.example"},
				"routes":[{"name":"r","action":{
					"request_headers":{"set":{"X-Api-Key":"ROUTE-KEY","X-Env":"prod"},"add":{"Cookie":"ROUTE-COOKIE"}},
					"query_rewrite":{"set":{"access_token":"QUERY-TOKEN","page":"1"}}}}],
				"default_route":{"action":{"request_headers":{"set":{"Authorization":"DEFAULT-AUTH"}}}}
			}`,
			secret: []string{"ERR-TICKET", "URL-PASS", "URL-TOKEN", "HEALTH-TOKEN", "ROUTE-KEY", "ROUTE-COOKIE", "QUERY-TOKEN", "DEFAULT-AUTH"},
			keep:   []string{"health.example", "up.example/base", "err.example/sorry", `"hash_key":"X-User"`, "/keys/client.pem", "/keys/upstream.pem", `"X-Env":"prod"`, `"page":"1"`},
			paths:  []string{"proxy.upstreams.*.url", "proxy.health_check_headers", "proxy.routes.*.action.request_headers.set"},
		},
		{
			domain: "notification_rules",
			raw: `{"enabled":true,"sinks":[
				{"name":"hook","type":"webhook","webhook_url":"https://hooks.example/WEBHOOK-SECRET","headers":{"X-Anything":"HEADER-SECRET"}},
				{"name":"mail","type":"email","smtp_address":"smtp.example:587","smtp_username":"SMTP-USER","smtp_password":"SMTP-PASS","from":"a@example.com"}]}`,
			secret: []string{"WEBHOOK-SECRET", "HEADER-SECRET", "SMTP-USER", "SMTP-PASS"},
			keep:   []string{"smtp.example:587", "a@example.com", `"name":"hook"`},
			paths:  []string{"notification_rules.sinks.*.webhook_url", "notification_rules.sinks.*.headers.*", "notification_rules.sinks.*.smtp_password"},
		},
		{
			domain: "bot_defense_rules",
			raw:    `{"default":{"enabled":true,"challenge_secret":"DEFAULT-CHALLENGE"},"hosts":{"a.example":{"challenge_secret":"HOST-CHALLENGE","mode":"suspicious"}}}`,
			secret: []string{"DEFAULT-CHALLENGE", "HOST-CHALLENGE"},
			keep:   []string{`"mode":"suspicious"`},
			paths:  []string{"bot_defense_rules.default.challenge_secret", "bot_defense_rules.hosts.*.challenge_secret"},
		},
		{
			domain: "ip_reputation_rules",
			raw:    `{"default":{"feed_urls":["https://feed.example/list.txt?api_key=FEED-KEY","https://FEED-USER:FEED-PASS@feed2.example/l"]},"hosts":{"a.example":{"feed_urls":["https://feed3.example/l?k=HOST-FEED"]}}}`,
			secret: []string{"FEED-KEY", "FEED-USER", "FEED-PASS", "HOST-FEED"},
			keep:   []string{"https://feed.example/list.txt", "feed2.example/l", "feed3.example/l"},
			paths:  []string{"ip_reputation_rules.default.feed_urls.*", "ip_reputation_rules.hosts.*.feed_urls.*"},
		},
		{
			domain: "scheduled_tasks",
			raw:    `{"tasks":[{"name":"t","command":"run.sh","env":{"DB_PASSWORD":"TASK-ENV","MODE":"TASK-MODE"}}]}`,
			secret: []string{"TASK-ENV", "TASK-MODE", "run.sh"},
			keep:   []string{`"name":"t"`, `"DB_PASSWORD"`},
			paths:  []string{"scheduled_tasks.tasks.*.env.*", "scheduled_tasks.tasks.*.command"},
		},
		{
			domain: "vhosts",
			raw: `{"vhosts":[{"name":"v","env":{"APP_SECRET":"VHOST-ENV"},
				"basic_auth":{"users":[{"username":"u","password_hash":"HASH-ONE"}]},
				"access_rules":[{"path_pattern":"/a","basic_auth":{"users":[{"username":"w","password_hash":"HASH-TWO"}]}}]}]}`,
			secret: []string{"VHOST-ENV", "HASH-ONE", "HASH-TWO"},
			keep:   []string{`"username":"u"`, `"username":"w"`, `"path_pattern":"/a"`},
			paths:  []string{"vhosts.vhosts.*.env.*", "vhosts.vhosts.*.basic_auth.users.*.password_hash", "vhosts.vhosts.*.access_rules.*.basic_auth.users.*.password_hash"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.domain, func(t *testing.T) {
			redacted, paths, err := RedactDomainRaw(tc.domain, []byte(tc.raw))
			if err != nil {
				t.Fatalf("RedactDomainRaw: %v", err)
			}
			if !json.Valid(redacted) {
				t.Fatalf("redacted output is not JSON: %s", redacted)
			}
			for _, secret := range tc.secret {
				if strings.Contains(string(redacted), secret) {
					t.Errorf("secret %q is still in %s", secret, redacted)
				}
			}
			for _, keep := range tc.keep {
				if !strings.Contains(string(redacted), keep) {
					t.Errorf("%q was removed from %s", keep, redacted)
				}
			}
			for _, path := range tc.paths {
				if !slices.Contains(paths, path) {
					t.Errorf("path %q is not recorded in %v", path, paths)
				}
			}
			if path, found, err := RedactedMarker(tc.domain, []byte(tc.raw)); err != nil || found {
				t.Errorf("the input already holds a marker: %q %v %v", path, found, err)
			}
			if _, found, _ := RedactedMarker(tc.domain, redacted); !found {
				t.Errorf("RedactedMarker does not find the marker in %s", redacted)
			}
		})
	}
}

func TestRedactDomainRawKeepsNumbersAndMarkup(t *testing.T) {
	raw := `{"default":{"challenge_secret":"x","big":9007199254740993,"ratio":0.50,"pattern":"a<b&c>"}}`
	redacted, _, err := RedactDomainRaw("bot_defense_rules", []byte(raw))
	if err != nil {
		t.Fatalf("RedactDomainRaw: %v", err)
	}
	for _, want := range []string{`"big":9007199254740993`, `"ratio":0.50`, `"pattern":"a<b&c>"`} {
		if !strings.Contains(string(redacted), want) {
			t.Errorf("%s was changed: %s", want, redacted)
		}
	}
}

func TestRedactDomainRawLeavesEmptyAndMissingSecrets(t *testing.T) {
	raw := `{"sinks":[{"type":"webhook","webhook_url":"","smtp_password":null},{"type":"email"}]}`
	redacted, paths, err := RedactDomainRaw("notification_rules", []byte(raw))
	if err != nil {
		t.Fatalf("RedactDomainRaw: %v", err)
	}
	if len(paths) != 0 || strings.Contains(string(redacted), RedactedValue) {
		t.Fatalf("empty secrets must stay empty: %s %v", redacted, paths)
	}
}

func TestRedactDomainRawRejectsUnknownDomainAndBadJSON(t *testing.T) {
	if _, _, err := RedactDomainRaw("brand_new_domain", []byte(`{}`)); err == nil {
		t.Fatal("a domain without a redaction policy must be refused")
	}
	if _, _, err := RedactDomainRaw("proxy", []byte(`{"hash_key":`)); err == nil {
		t.Fatal("invalid JSON must be refused")
	}
	for _, raw := range []string{`{} {"hash_key":"x"}`, `{} }`, `{}x`} {
		if _, _, err := RedactDomainRaw("proxy", []byte(raw)); err == nil {
			t.Fatalf("trailing data in %s must be refused", raw)
		}
	}
}

func TestBuilderRefusesDomainWithoutRedactionPolicy(t *testing.T) {
	builder := New("device", "key", "v", "go")
	builder.AddRawDomain("brand_new_domain", "etag", []byte(`{"password":"leak"}`))
	build, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if strings.Contains(string(build.PayloadRaw), "leak") {
		t.Fatalf("payload carries the domain that is not listed: %s", build.PayloadRaw)
	}
	var payload Payload
	if err := json.Unmarshal(build.PayloadRaw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Domains["brand_new_domain"].Error == "" || len(payload.Domains["brand_new_domain"].Raw) != 0 {
		t.Fatalf("domain = %+v", payload.Domains["brand_new_domain"])
	}
}

func TestBuilderRecordsRedactedPaths(t *testing.T) {
	builder := New("device", "key", "v", "go")
	builder.AddRawDomain("bot_defense_rules", "etag", []byte(`{"default":{"challenge_secret":"s"}}`))
	build, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	var payload Payload
	if err := json.Unmarshal(build.PayloadRaw, &payload); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(payload.RedactedPaths, "bot_defense_rules.default.challenge_secret") {
		t.Fatalf("redacted paths = %v", payload.RedactedPaths)
	}
}

func TestRedactURLSecrets(t *testing.T) {
	for in, want := range map[string]string{
		"https://host.example/path":           "https://host.example/path",
		"https://host.example:8443/p%20q":     "https://host.example:8443/p%20q",
		"https://u:p@host.example/path":       "https://[redacted]@host.example/path",
		"https://host.example/path?token=abc": "https://host.example/path?[redacted]",
		"https://u@host.example/p?a=1&b=2":    "https://[redacted]@host.example/p?[redacted]",
		"static:///srv/www":                   "static:///srv/www",
		"http://%zz?x=1":                      RedactedValue,
		"collector:4317":                      "collector:4317",
		"otel.example:4318":                   "otel.example:4318",
		"HTTPS://u:p@h.example/;a=LEAK#frag":  "https://[redacted]@h.example/;[redacted]#[redacted]",
		"//u:p@h.example/x":                   "//[redacted]@h.example/x",
		"http:u:p@h.example":                  RedactedValue,
		"https://h.example:80/?":              "https://h.example:80/?[redacted]",
		"https://h.example/a b?x=1":           "https://h.example/a%20b?[redacted]",
		"https://h.example/a;x=1/b;y=2":       "https://h.example/a;[redacted]/b;[redacted]",
		"https://h.example/x#frag":            "https://h.example/x#[redacted]",
	} {
		if got := redactURLSecrets(in); got != want {
			t.Errorf("redactURLSecrets(%q) = %q want %q", in, got, want)
		}
	}
}

func TestCredentialName(t *testing.T) {
	for name, want := range map[string]bool{
		"Authorization": true, "Proxy-Authorization": true, "X-API-Key": true, "Cookie": true,
		"X-Amz-Security-Token": true, "access_token": true, "Host": false, "X-Env": false, "page": false,
	} {
		if got := credentialName(name); got != want {
			t.Errorf("credentialName(%q) = %v want %v", name, got, want)
		}
	}
}

func TestRedactedMarkerLooksOnlyAtFieldsOfTheRedactionTable(t *testing.T) {
	path, found, err := RedactedMarker("proxy", []byte(`{"routes":[{"action":{"request_headers":{"set":{"X-Api-Key":"[redacted]"}}}}]}`))
	if err != nil || !found || path != "routes[0].action.request_headers.set.X-Api-Key" {
		t.Fatalf("path=%q found=%v err=%v", path, found, err)
	}
	path, found, _ = RedactedMarker("proxy", []byte(`{"upstreams":[{"url":"https://[redacted]@h/?[redacted]"}]}`))
	if !found || path != "upstreams[0].url" {
		t.Fatalf("path=%q found=%v", path, found)
	}
	// The text is a legal value in these places: names, an expected body, a header
	// that is no credential, a response header, and a value that only contains it.
	for _, raw := range []string{
		`{"routes":[{"name":"keep [redacted] logs","action":{"upstream":"a"}}]}`,
		`{"health_check_expected_body":"[redacted]"}`,
		`{"routes":[{"action":{"request_headers":{"set":{"X-Env":"[redacted]"}}}}]}`,
		`{"default_route":{"action":{"response_headers":{"set":{"X-Audit":"[redacted]"}}}}}`,
		`{"routes":[{"action":{"request_headers":{"set":{"X-Api-Key":"a [redacted] b"}}}}]}`,
		`{"a":["b",{"c":1}]}`,
	} {
		if path, found, err := RedactedMarker("proxy", []byte(raw)); err != nil || found {
			t.Errorf("%s: path=%q found=%v err=%v, want no marker", raw, path, found, err)
		}
	}
	if _, _, err := RedactedMarker("proxy", []byte(`{`)); err == nil {
		t.Fatal("invalid JSON must be an error")
	}
}

func TestRedactDomainRawMatchesNamesWithoutRegardToCase(t *testing.T) {
	for _, tc := range []struct{ domain, raw string }{
		{"app_config", `{"Admin":{"Session_Secret":"LEAK-ONE"}}`},
		{"app_config", `{"admin":{"SESSION_SECRET":"LEAK-TWO"},"STORAGE":{"Db_Dsn":"LEAK-THREE"}}`},
		{"app_config", `{"storage":{"db_dsn":"LEAK-FOUR"},"Storage":{"DB_DSN":"LEAK-FIVE"}}`},
		{"proxy", `{"UPSTREAMS":[{"URL":"https://u:LEAK-SIX@h/?k=LEAK-SEVEN"}],"Health_Check_Headers":{"AUTHORIZATION":"LEAK-EIGHT"}}`},
		{"scheduled_tasks", `{"Tasks":[{"ENV":{"A":"LEAK-NINE"},"Command":"LEAK-TEN"}]}`},
	} {
		redacted, _, err := RedactDomainRaw(tc.domain, []byte(tc.raw))
		if err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if strings.Contains(string(redacted), "LEAK") {
			t.Errorf("%s: a secret is left: %s", tc.raw, redacted)
		}
	}
}

func TestRedactDomainRawRedactsMoreFields(t *testing.T) {
	tests := []struct {
		domain string
		raw    string
		secret []string
		keep   []string
	}{
		{
			domain: "app_config",
			raw: `{"fp_tuner":{"endpoint":"https://user:LEAK-FP@fp.example/v1?key=LEAK-FPKEY"},
				"observability":{"tracing":{"otlp_endpoint":"https://u:LEAK-OTLP@otel.example:4318/v1/traces"}},
				"persistent_storage":{"s3":{"endpoint":"https://AKIA:LEAK-S3@s3.example"},"azure_blob":{"endpoint":"https://acct.blob.example/?sv=LEAK-SAS&sig=LEAK-SIG"}}}`,
			secret: []string{"LEAK"},
			keep:   []string{"fp.example/v1", "otel.example:4318/v1/traces", "s3.example", "acct.blob.example/"},
		},
		{
			domain: "vhosts",
			raw: `{"vhosts":[{"name":"d","mode":"daemon","command":"/srv/app","args":["--token","LEAK-ARG"],
				"php_value":{"mysqli.default_pw":"LEAK-PHP","memory_limit":"LEAK-MEM"},"php_admin_value":{"auto_prepend_file":"LEAK-ADMIN"}}]}`,
			secret: []string{"LEAK"},
			keep:   []string{`"command":"/srv/app"`, `"mysqli.default_pw"`},
		},
		{
			domain: "scheduled_tasks",
			raw:    `{"tasks":[{"name":"t","command":"curl -H 'Authorization: LEAK-CMD' x","args":["LEAK-ARG"]}]}`,
			secret: []string{"LEAK"},
			keep:   []string{`"name":"t"`},
		},
	}
	for _, tc := range tests {
		redacted, _, err := RedactDomainRaw(tc.domain, []byte(tc.raw))
		if err != nil {
			t.Fatalf("%s: %v", tc.domain, err)
		}
		for _, secret := range tc.secret {
			if strings.Contains(string(redacted), secret) {
				t.Errorf("%s: a secret is left: %s", tc.domain, redacted)
			}
		}
		for _, keep := range tc.keep {
			if !strings.Contains(string(redacted), keep) {
				t.Errorf("%s: %q was removed: %s", tc.domain, keep, redacted)
			}
		}
	}
}

func TestCredentialNameParts(t *testing.T) {
	hdr := map[string]string{}
	names := []string{"X-Origin-Verify", "sig", "X-Sig", "pass", "pwd", "pw", "hmac", "private", "code", "otp", "sas", "X-Amz-Security-Token", "Authorization", "X-API-KEY", "PASSWORD"}
	for _, name := range names {
		hdr[name] = "LEAK-" + name
	}
	hdr["X-Env"] = "keep"
	hdr["Accept-Encoding"] = "keep"
	raw, err := json.Marshal(map[string]any{"health_check_headers": hdr})
	if err != nil {
		t.Fatal(err)
	}
	redacted, _, err := RedactDomainRaw("proxy", raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(redacted), "LEAK") {
		t.Errorf("a credential-like name is not masked: %s", redacted)
	}
	if !strings.Contains(string(redacted), `"X-Env":"keep"`) || !strings.Contains(string(redacted), `"Accept-Encoding":"keep"`) {
		t.Errorf("a name that is no credential was masked: %s", redacted)
	}
}

func TestDomainErrorDoesNotQuoteTheConfiguration(t *testing.T) {
	builder := New("device", "key", "v", "go")
	builder.AddDomainError("app_config", errors.New(`parse "postgres://u:LEAK-DSN@h:badport/db": invalid port`))
	builder.AddRawDomain("proxy", "etag", []byte(`{"hash_key": LEAK-JSON}`))
	builder.AddRawDomain("brand_new_domain", "etag", []byte(`{}`))
	build, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if strings.Contains(string(build.PayloadRaw), "LEAK") {
		t.Fatalf("the payload quotes the configuration: %s", build.PayloadRaw)
	}
	var payload Payload
	if err := json.Unmarshal(build.PayloadRaw, &payload); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app_config", "proxy", "brand_new_domain"} {
		if payload.Domains[name].Error == "" {
			t.Errorf("domain %s has no error text: %+v", name, payload.Domains[name])
		}
	}
}
