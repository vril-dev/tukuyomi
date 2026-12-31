package adminhttp

import (
	"slices"

	"tukuyomi/internal/edgeconfigsnapshot"
)

type responseRedactions = []edgeconfigsnapshot.ResponseRedaction

// upstreamStatusRedactions covers the status of the backends below path.
func upstreamStatusRedactions(path string) responseRedactions {
	return responseRedactions{
		// The key ends in a hash of the URL.
		{Path: path + ".*.key", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: path + ".*.url", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: path + ".*.endpoint", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: path + ".*.last_error", Kind: edgeconfigsnapshot.ResponseText},
		{Path: path + ".*.discovery_last_error", Kind: edgeconfigsnapshot.ResponseText},
	}
}

var proxyHealthRedactions = slices.Concat(responseRedactions{
	{Path: "health.endpoint", Kind: edgeconfigsnapshot.ResponseURL},
	{Path: "health.last_error", Kind: edgeconfigsnapshot.ResponseText},
	{Path: "health.health_check_headers.*"},
}, upstreamStatusRedactions("health.backends"))

// configAuditRedactions covers the history of a configuration domain.
func configAuditRedactions(domain string) responseRedactions {
	return responseRedactions{
		{Path: "entries.*.prev_etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "entries.*.next_etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "entries.*.restored_from.etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "entries.*.before_raw", Domain: domain},
		{Path: "entries.*.after_raw", Domain: domain},
	}
}

// GatewayReadRedactions covers the admin API of the Gateway.
var GatewayReadRedactions = ReadRedactions{
	"GET /": nil,
	"GET /status": slices.Concat(responseRedactions{
		{Path: "proxy_etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "proxy_upstreams.*.url", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "proxy_error_redirect_url", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "sites.*.default_upstream", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "upstream_health_endpoint", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "upstream_health_last_error", Kind: edgeconfigsnapshot.ResponseText},
		{Path: "ip_reputation_feed_urls.*", Kind: edgeconfigsnapshot.ResponseFeedURL},
		{Path: "ip_reputation_last_refresh_error", Kind: edgeconfigsnapshot.ResponseText},
		{Path: "psgi_runtime_materialized.*.env.*"},
	}, upstreamStatusRedactions("upstream_health_backends")),
	"GET /status/config-bundle": {
		{Path: "bootstrap.app_config", Domain: "app_config"},
		{Path: "domains.proxy", Domain: "proxy"},
		{Path: "domains.sites", Domain: "sites"},
		{Path: "domains.runtime_apps", Domain: "vhosts"},
		{Path: "domains.scheduled_tasks", Domain: "scheduled_tasks"},
		{Path: "domains.bot_defense", Domain: "bot_defense_rules"},
		{Path: "domains.notifications", Domain: "notification_rules"},
		{Path: "domains.ip_reputation", Domain: "ip_reputation_rules"},
	},
	"GET /metrics":                    nil,
	"GET /logs/read":                  nil,
	"GET /logs/security-audit":        nil,
	"GET /logs/security-audit/verify": nil,
	"GET /logs/security-audit/evidence/:capture_id/metadata": nil,
	"GET /logs/stats":             nil,
	"GET /logs/download":          nil,
	"GET /rules":                  nil,
	"GET /override-rules":         nil,
	"GET /crs-rule-sets":          nil,
	"GET /bypass-rules":           nil,
	"GET /proxy-backends":         upstreamStatusRedactions("backends"),
	"GET /cache-rules":            nil,
	"GET /cache-store":            nil,
	"GET /country-block-rules":    nil,
	"GET /request-country-db":     nil,
	"GET /request-country-update": nil,
	"GET /rate-limit-rules":       nil,
	"GET /notifications":          {{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank}},
	"GET /notifications/status":   nil,
	"GET /ip-reputation": {
		{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "raw", Domain: "ip_reputation_rules"},
		{Path: "config", Domain: "ip_reputation_rules"},
		{Path: "status.feed_urls.*", Kind: edgeconfigsnapshot.ResponseFeedURL},
		{Path: "status.last_refresh_error", Kind: edgeconfigsnapshot.ResponseText},
	},
	"GET /bot-defense-rules":     {{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank}},
	"GET /bot-defense-decisions": nil,
	"GET /semantic-rules":        nil,
	"GET /sites": {
		{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "raw", Domain: "sites"},
		{Path: "sites", Domain: "sites"},
		{Path: "site_statuses.*.default_upstream", Kind: edgeconfigsnapshot.ResponseURL},
	},
	"GET /sites/audit":                            configAuditRedactions("sites"),
	"GET /tls-bindings":                           nil,
	"GET /php-runtimes":                           nil,
	"GET /psgi-runtimes":                          {{Path: "materialized.*.env.*"}},
	"GET /daemon-processes/:runtime_app_name/log": nil,
	"GET /runtime-apps": {
		{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "raw", Domain: "vhosts"},
		{Path: "runtime_apps", Domain: "vhosts"},
		{Path: "psgi_materialized.*.env.*"},
		{Path: "daemon_processes.*.args.*"},
	},
	"GET /scheduled-tasks": {
		{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "raw", Domain: "scheduled_tasks"},
		{Path: "tasks", Domain: "scheduled_tasks"},
		{Path: "statuses.*.resolved_command"},
		{Path: "statuses.*.last_error"},
	},
	"GET /settings/listener-admin": {
		{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "config.fp_tuner.endpoint", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "config.persistent_storage.s3.endpoint", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "config.persistent_storage.azure_blob.endpoint", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "config.observability.tracing.otlp_endpoint", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "runtime.persistent_storage_s3_endpoint", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "runtime.tracing_otlp_endpoint", Kind: edgeconfigsnapshot.ResponseURL},
	},
	"GET /edge/device-auth": nil,
	"GET /auth/account":     nil,
	"GET /auth/mfa":         nil,
	"GET /auth/api-tokens":  nil,
	"GET /proxy-rules": slices.Concat(responseRedactions{
		{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "raw", Domain: "proxy"},
		{Path: "proxy", Domain: "proxy"},
	}, proxyHealthRedactions),
	"GET /proxy-rules/audit": configAuditRedactions("proxy"),
	"GET /proxy-rules/rollback-preview": {
		{Path: "etag", Kind: edgeconfigsnapshot.ResponseBlank},
		{Path: "raw", Domain: "proxy"},
	},
	"GET /verify-manifest":            nil,
	"GET /fp-tuner/recent-waf-blocks": nil,
	"GET /fp-tuner/exclusions":        nil,
	"GET /fp-tuner:audit":             nil,

	"POST /proxy-rules/dry-run": {
		{Path: "proxy", Domain: "proxy"},
		{Path: "dry_run.selected_upstream_url", Kind: edgeconfigsnapshot.ResponseURL},
		{Path: "dry_run.rewritten_query"},
		{Path: "dry_run.final_url", Kind: edgeconfigsnapshot.ResponseURL},
	},

	"PUT /auth/password":                       nil,
	"POST /auth/api-tokens/:token_id/revoke":   nil,
	"POST /auth/mfa/setup":                     nil,
	"POST /auth/mfa/enable":                    nil,
	"POST /auth/mfa/recovery-codes/regenerate": nil,
	"POST /auth/mfa/disable":                   nil,
}
