package edgeconfigsnapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// ErrNoRedactionPolicy is the error of a domain whose secrets are not listed.
var ErrNoRedactionPolicy = errors.New("config domain has no redaction policy")

// errInvalidDomainJSON stands for any decoding error: the text of those quotes
// the input.
var errInvalidDomainJSON = errors.New("config domain is not valid JSON")

// RedactedValue replaces a secret in a snapshot. Center must never send a
// configuration that still contains it back to a Gateway.
const RedactedValue = "[redacted]"

type redactKind int

const (
	// redactValue replaces the value of every matching member.
	redactValue redactKind = iota
	// redactURL keeps scheme, host and path and replaces user information and
	// query of a URL.
	redactURL
	// redactFeedURL is redactURL for a URL whose path can hold a key, as those of
	// some feed providers do. Only a response to a reader hides the path.
	redactFeedURL
	// redactNamedCredentials treats the matching node as a name/value map and
	// replaces the values whose name looks like a credential.
	redactNamedCredentials
)

type redaction struct {
	// path is dotted. "*" matches every array element or object member.
	path string
	kind redactKind
	// keepInExport leaves a value that only may hold a secret in the config
	// export of the Gateway, which is a seed for a restore.
	keepInExport bool
}

// credentialNameParts are matched in the lower-cased name of a header or a query
// parameter. A name that is masked without a secret behind it only costs a
// retyped value.
var credentialNameParts = []string{
	"auth", "token", "secret", "key", "pass", "pwd", "pw", "credential", "cookie", "session", "sig", "bearer", "jwt",
	"hmac", "code", "otp", "private", "sas", "verify",
}

// domainRedactions lists, for every configuration domain of a snapshot, the
// fields that hold a secret. The path of a key file and the header or cookie
// name in hash_key are no secrets. A domain with an empty list was checked and
// holds none. A domain that is not listed is not sent.
var domainRedactions = map[string][]redaction{
	"app_config": {
		{path: "admin.session_secret"},
		{path: "security_audit.encryption_key"},
		{path: "security_audit.hmac_key"},
		{path: "fp_tuner.api_key"},
		{path: "storage.db_dsn"},
		{path: "fp_tuner.endpoint", kind: redactURL},
		{path: "observability.tracing.otlp_endpoint", kind: redactURL},
		{path: "persistent_storage.s3.endpoint", kind: redactURL},
		{path: "persistent_storage.azure_blob.endpoint", kind: redactURL},
	},
	"proxy": {
		{path: "upstreams.*.url", kind: redactURL},
		{path: "error_redirect_url", kind: redactURL},
		{path: "health_check_headers", kind: redactNamedCredentials},
		{path: "routes.*.action.request_headers.set", kind: redactNamedCredentials},
		{path: "routes.*.action.request_headers.add", kind: redactNamedCredentials},
		{path: "routes.*.action.query_rewrite.set", kind: redactNamedCredentials},
		{path: "routes.*.action.query_rewrite.add", kind: redactNamedCredentials},
		{path: "default_route.action.request_headers.set", kind: redactNamedCredentials},
		{path: "default_route.action.request_headers.add", kind: redactNamedCredentials},
		{path: "default_route.action.query_rewrite.set", kind: redactNamedCredentials},
		{path: "default_route.action.query_rewrite.add", kind: redactNamedCredentials},
	},
	"notification_rules": {
		{path: "sinks.*.webhook_url"},
		{path: "sinks.*.headers.*"},
		{path: "sinks.*.smtp_username"},
		{path: "sinks.*.smtp_password"},
	},
	"bot_defense_rules": {
		{path: "default.challenge_secret"},
		{path: "hosts.*.challenge_secret"},
	},
	"ip_reputation_rules": {
		{path: "default.feed_urls.*", kind: redactFeedURL},
		{path: "hosts.*.feed_urls.*", kind: redactFeedURL},
	},
	"scheduled_tasks": {
		{path: "tasks.*.env.*"},
		{path: "tasks.*.command", keepInExport: true},
		{path: "tasks.*.args.*", keepInExport: true},
	},
	"vhosts": {
		{path: "vhosts.*.env.*"},
		{path: "vhosts.*.php_value.*", keepInExport: true},
		{path: "vhosts.*.php_admin_value.*", keepInExport: true},
		{path: "vhosts.*.args.*", keepInExport: true},
		{path: "vhosts.*.basic_auth.users.*.password_hash", keepInExport: true},
		{path: "vhosts.*.access_rules.*.basic_auth.users.*.password_hash", keepInExport: true},
	},
	"sites": {
		{path: "sites.*.default_upstream", kind: redactURL},
	},
	"tls_bindings":                 nil,
	"php_runtime_inventory":        nil,
	"psgi_runtime_inventory":       nil,
	"cache_store":                  nil,
	"upstream_runtime":             nil,
	"cache_rules":                  nil,
	"bypass_rules":                 nil,
	"country_block_rules":          nil,
	"rate_limit_rules":             nil,
	"semantic_rules":               nil,
	"crs_disabled_rules":           nil,
	"override_rules":               nil,
	"waf_rule_assets":              nil,
	"waf_exclusions":               nil,
	"request_country_geoip_config": nil,
	"request_country_mmdb_asset":   nil,
}

// DomainsWithSecrets returns the domains whose configuration may hold a secret.
func DomainsWithSecrets() []string {
	var domains []string
	for domain, rules := range domainRedactions {
		if len(rules) > 0 {
			domains = append(domains, domain)
		}
	}
	slices.Sort(domains)
	return domains
}

// HasRedactionPolicy reports whether the secrets of the domain are listed.
func HasRedactionPolicy(domain string) bool {
	_, ok := domainRedactions[domain]
	return ok
}

// RedactDomainRaw replaces the secrets of one configuration domain and returns
// the redacted JSON together with the matched paths, each prefixed by the
// domain name.
func RedactDomainRaw(domain string, raw []byte) ([]byte, []string, error) {
	rules, ok := domainRedactions[domain]
	if !ok {
		return nil, nil, ErrNoRedactionPolicy
	}
	return redactDomainRaw(domain, raw, rules)
}

// RedactDomainForExport replaces the secrets of one configuration domain in
// the config export of the Gateway.
func RedactDomainForExport(domain string, raw []byte) ([]byte, error) {
	rules, ok := domainRedactions[domain]
	if !ok {
		return nil, ErrNoRedactionPolicy
	}
	var exported []redaction
	for _, rule := range rules {
		if !rule.keepInExport {
			exported = append(exported, rule)
		}
	}
	redacted, _, err := redactDomainRaw(domain, raw, exported)
	return redacted, err
}

func redactDomainRaw(domain string, raw []byte, rules []redaction) ([]byte, []string, error) {
	if len(rules) == 0 {
		compacted, err := compactJSONRaw(raw)
		if err != nil {
			return nil, nil, errInvalidDomainJSON
		}
		return compacted, nil, nil
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil {
		return nil, nil, errInvalidDomainJSON
	}
	if int(decoder.InputOffset()) != len(raw) {
		return nil, nil, errInvalidDomainJSON
	}
	var paths []string
	for _, rule := range rules {
		if applyRedaction(root, rule) {
			paths = append(paths, domain+"."+rule.path)
		}
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(root); err != nil {
		return nil, nil, err
	}
	return bytes.TrimSpace(buf.Bytes()), paths, nil
}

// RedactedMarker returns the path of the first field that the redaction rules of
// the domain name and that still holds the marker. A configuration with such a
// field has been redacted: applying it to a Gateway would replace the real
// secret with the marker. Other fields may hold the text.
func RedactedMarker(domain string, raw []byte) (string, bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil {
		return "", false, errInvalidDomainJSON
	}
	for _, rule := range domainRedactions[domain] {
		found := ""
		walkRedactionPath(root, strings.Split(rule.path, "."), "", func(path string, value any, _ func(any)) {
			if found != "" {
				return
			}
			if rule.kind != redactNamedCredentials {
				if holdsMarker(rule.kind, value) {
					found = path
				}
				return
			}
			members, _ := value.(map[string]any)
			for name, member := range members {
				if credentialName(name) && holdsMarker(redactValue, member) {
					found = joinRedactedPath(path, name)
					return
				}
			}
		})
		if found != "" {
			return found, true, nil
		}
	}
	return "", false, nil
}

// holdsMarker reports whether a node holds what redactNode puts in its place.
func holdsMarker(kind redactKind, value any) bool {
	text, ok := value.(string)
	if !ok {
		return false
	}
	if kind == redactURL || kind == redactFeedURL {
		return strings.Contains(text, RedactedValue)
	}
	return text == RedactedValue
}

func joinRedactedPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// applyRedaction applies one rule below root and reports whether it changed a
// value.
func applyRedaction(root any, rule redaction) bool {
	changed := false
	walkRedactionPath(root, strings.Split(rule.path, "."), "", func(_ string, value any, set func(any)) {
		if rule.kind == redactNamedCredentials {
			members, ok := value.(map[string]any)
			if !ok {
				return
			}
			for name, member := range members {
				if !credentialName(name) {
					continue
				}
				if replaced, ok := redactNode(redactValue, member); ok {
					members[name] = replaced
					changed = true
				}
			}
			return
		}
		if replaced, ok := redactNode(rule.kind, value); ok {
			set(replaced)
			changed = true
		}
	})
	return changed
}

// walkRedactionPath calls fn for every node that parts leads to, with its path.
// Names are matched without regard to case, as the decoder of the configuration
// does. set replaces the node in its parent.
func walkRedactionPath(node any, parts []string, path string, fn func(path string, value any, set func(any))) {
	head, rest := parts[0], parts[1:]
	step := func(childPath string, value any, set func(any)) {
		if len(rest) == 0 {
			fn(childPath, value, set)
			return
		}
		walkRedactionPath(value, rest, childPath, fn)
	}
	switch n := node.(type) {
	case map[string]any:
		for name, value := range n {
			if head == "*" || strings.EqualFold(head, name) {
				name := name
				step(joinRedactedPath(path, name), value, func(v any) { n[name] = v })
			}
		}
	case []any:
		if head != "*" {
			return
		}
		for i, value := range n {
			i := i
			step(fmt.Sprintf("%s[%d]", path, i), value, func(v any) { n[i] = v })
		}
	}
}

func credentialName(name string) bool {
	name = strings.ToLower(name)
	for _, part := range credentialNameParts {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

func redactNode(kind redactKind, value any) (any, bool) {
	switch v := value.(type) {
	case nil:
		return nil, false
	case string:
		if v == "" {
			return nil, false
		}
		if kind == redactURL || kind == redactFeedURL {
			redacted := RedactURL(v)
			return redacted, redacted != v
		}
	}
	return RedactedValue, true
}

// redactURLSecrets replaces the user information, the query, the fragment and the
// parameters of the path segments of a URL, where credentials and tokens are put. A value
// that cannot be parsed, or has no authority, is replaced as a whole.
func redactURLSecrets(raw string) string {
	if !strings.ContainsAny(raw, "@?#;") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return RedactedValue
	}
	path := u.EscapedPath()
	if strings.Contains(path, ";") {
		segments := strings.Split(path, "/")
		for i, segment := range segments {
			if cut := strings.IndexByte(segment, ';'); cut >= 0 {
				segments[i] = segment[:cut+1] + RedactedValue
			}
		}
		path = strings.Join(segments, "/")
	}
	if u.User == nil && u.RawQuery == "" && !u.ForceQuery && path == u.EscapedPath() && u.Fragment == "" {
		return raw
	}
	var b strings.Builder
	if u.Scheme != "" {
		b.WriteString(u.Scheme)
		b.WriteString(":")
	}
	if u.Host != "" || u.User != nil {
		b.WriteString("//")
	}
	if u.User != nil {
		b.WriteString(RedactedValue)
		b.WriteString("@")
	}
	b.WriteString(u.Host)
	b.WriteString(path)
	if u.RawQuery != "" || u.ForceQuery {
		b.WriteString("?")
		b.WriteString(RedactedValue)
	}
	if u.Fragment != "" {
		b.WriteString("#")
		b.WriteString(RedactedValue)
	}
	return b.String()
}
