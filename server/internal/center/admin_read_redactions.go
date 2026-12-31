package center

import (
	"slices"

	"tukuyomi/internal/adminhttp"
	"tukuyomi/internal/edgeconfigsnapshot"
)

// configSnapshotRedactions covers the configuration that a device uploaded. The
// Gateway redacts it, but one of an earlier version leaves more in it, and the
// ETag of a domain is a hash of its secrets too.
func configSnapshotRedactions() []edgeconfigsnapshot.ResponseRedaction {
	rules := []edgeconfigsnapshot.ResponseRedaction{
		{Path: "domains.*.etag", Kind: edgeconfigsnapshot.ResponseBlank},
		// Its keys end in a hash of the upstream URL.
		{Path: "domains.upstream_runtime.raw"},
	}
	for _, domain := range edgeconfigsnapshot.DomainsWithSecrets() {
		rules = append(rules, edgeconfigsnapshot.ResponseRedaction{Path: "domains." + domain + ".raw", Domain: domain})
	}
	return rules
}

// proxyRuleBundleRedactions covers the record of a proxy rule bundle, of its
// assignment or of its state on the device below path.
func proxyRuleBundleRedactions(path string) []edgeconfigsnapshot.ResponseRedaction {
	return []edgeconfigsnapshot.ResponseRedaction{
		{Path: path + ".source_proxy_etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: path + ".base_proxy_etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: path + ".local_proxy_etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: path + ".payload_etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: path + ".payload_hash", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: path + ".apply_error", Kind: edgeconfigsnapshot.ResponseText},
	}
}

// appFileRefused keeps the files of an application, which often hold the password
// of its database, from whoever may only read.
var appFileRefused = []edgeconfigsnapshot.ResponseRedaction{{Kind: edgeconfigsnapshot.ResponseRefused}}

// centerReadRedactions covers the admin API of Center. Proxy rules that were
// written in Center hold their secrets, because the Gateway needs them.
var centerReadRedactions = adminhttp.ReadRedactions{
	"GET /":                                              nil,
	"GET /status":                                        nil,
	"GET /settings":                                      nil,
	"GET /auth/account":                                  nil,
	"GET /auth/api-tokens":                               nil,
	"GET /auth/mfa":                                      nil,
	"GET /devices":                                       nil,
	"GET /devices/enrollments":                           nil,
	"GET /enrollment-tokens":                             nil,
	"GET /openapi-rule-sets":                             nil,
	"GET /openapi-rule-sets/:rule_set_id":                nil,
	"GET /waf-exclusions":                                nil,
	"GET /devices/:device_id/waf-exclusions":             nil,
	"GET /devices/:device_id/waf-blocks":                 nil,
	"GET /devices/:device_id/fp-tuner":                   nil,
	"GET /devices/:device_id/config-snapshot":            configSnapshotRedactions(),
	"GET /devices/:device_id/config-snapshots":           nil,
	"GET /devices/:device_id/config-snapshots/:revision": configSnapshotRedactions(),
	"GET /devices/:device_id/runtime-deployment":         nil,
	"GET /devices/:device_id/proxy-rules": slices.Concat(
		[]edgeconfigsnapshot.ResponseRedaction{
			{Path: "current.raw", Domain: "proxy"},
			{Path: "current.proxy_etag", Kind: edgeconfigsnapshot.ResponseBlank},
		},
		proxyRuleBundleRedactions("bundles.*"),
		proxyRuleBundleRedactions("assignment"),
		proxyRuleBundleRedactions("apply_status"),
	),
	"GET /devices/:device_id/proxy-rules/bundles/:revision": slices.Concat(
		[]edgeconfigsnapshot.ResponseRedaction{{Path: "raw", Domain: "proxy"}},
		proxyRuleBundleRedactions("bundle"),
	),
	"GET /devices/:device_id/waf-rules":                            nil,
	"GET /devices/:device_id/waf-rules/bundles/:revision":          nil,
	"GET /devices/:device_id/waf-rules/bundles/:revision/download": nil,
	"GET /devices/:device_id/waf-rules/bundles/:revision/files":    nil,
	"GET /devices/:device_id/remote-ssh":                           nil,
	"GET /remote-ssh/signing-key":                                  nil,
	"GET /remote-ssh/web-terminals/:terminal_id/ws":                nil,
	"GET /devices/:device_id/app-deployments": {
		{Path: "request.pre_switch_script"},
		{Path: "request.post_switch_script"},
		{Path: "status.*.output_tail"},
		{Path: "history.*.output_tail"},
	},
	"GET /devices/:device_id/app-deployments/packages/:revision":             nil,
	"GET /devices/:device_id/app-deployments/packages/:revision/diff":        nil,
	"GET /devices/:device_id/app-deployments/packages/:revision/download":    appFileRefused,
	"GET /devices/:device_id/app-deployments/packages/:revision/files":       appFileRefused,
	"GET /devices/:device_id/app-deployments/daemon-logs/:revision/download": nil,
	"GET /runtime-builder/capabilities":                                      nil,
	"GET /devices/:device_id/runtime-builds":                                 nil,
	"GET /runtime-builds/:job_id":                                            nil,

	"PUT /auth/password":                       nil,
	"POST /auth/api-tokens/:token_id/revoke":   nil,
	"POST /auth/mfa/setup":                     nil,
	"POST /auth/mfa/enable":                    nil,
	"POST /auth/mfa/recovery-codes/regenerate": nil,
	"POST /auth/mfa/disable":                   nil,
}
