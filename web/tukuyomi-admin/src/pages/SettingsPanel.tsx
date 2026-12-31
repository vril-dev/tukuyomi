import { useCallback, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  apiGetBinary,
  apiGetJson,
  apiPostJson,
  apiPutJson,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useAdminRuntime } from "@/lib/adminRuntime";
import { ParsedTextArea, stringListEqual } from "@/components/EditorChrome";
import { useI18n } from "@/lib/i18n";
import { formatRevision } from "@/lib/revision";
import { computeSettingsRuntimeDrift } from "@/lib/settingsConfig";

type PublicListenerConfig = {
  name: string;
  listen_addr: string;
  protocol: "http" | "https";
  http_behavior?: "serve" | "redirect";
  redirect_to?: string;
  enabled: boolean;
};

type ListenerAdminConfig = {
  server: {
    listen_addr: string;
    public_listeners?: PublicListenerConfig[];
    read_timeout_sec: number;
    read_header_timeout_sec: number;
    write_timeout_sec: number;
    send_timeout_sec: number;
    idle_timeout_sec: number;
    graceful_shutdown_timeout_sec: number;
    max_header_bytes: number;
    max_header_count: number;
    max_cookie_bytes: number;
    max_cookie_pairs: number;
    forward_request_trailers: boolean;
    max_concurrent_requests: number;
    max_queued_requests: number;
    queued_request_timeout_ms: number;
    max_concurrent_proxy_requests: number;
    max_queued_proxy_requests: number;
    queued_proxy_request_timeout_ms: number;
    proxy_protocol: {
      enabled: boolean;
      trusted_cidrs: string[];
    };
    forwarded_client_ip: {
      enabled: boolean;
      header: string;
      trusted_cidrs: string[];
    };
    tls: {
      enabled: boolean;
      cert_file: string;
      key_file: string;
      min_version: string;
      redirect_http: boolean;
      http_redirect_addr: string;
      acme: {
        cache_dir: string;
      };
    };
    http2: {
      enabled: boolean;
    };
    http3: {
      enabled: boolean;
      alt_svc_max_age_sec: number;
    };
  };
  runtime: {
    gomaxprocs: number;
    memory_limit_mb: number;
  };
  request_metadata: {
    country: {
      mode: string;
    };
  };
  admin: {
    api_base_path: string;
    ui_base_path: string;
    listen_addr: string;
    external_mode: string;
    trusted_cidrs: string[];
    trust_forwarded_for: boolean;
    proxy_protocol: {
      enabled: boolean;
      trusted_cidrs: string[];
    };
    read_only: boolean;
    cors_allowed_origins: string[];
    rate_limit: {
      enabled: boolean;
      rps: number;
      burst: number;
      status_code: number;
      retry_after_seconds: number;
    };
  };
  storage: {
    db_driver: string;
    db_path: string;
    hot_log_retention_days: number;
    db_sync_interval_sec: number;
    file_rotate_bytes: number;
    file_max_bytes: number;
    file_retention_days: number;
  };
  persistent_storage: {
    backend: string;
    local: {
      base_dir: string;
    };
    s3: {
      bucket: string;
      region: string;
      endpoint: string;
      prefix: string;
      force_path_style: boolean;
    };
    azure_blob: {
      account_name: string;
      container: string;
      endpoint: string;
      prefix: string;
    };
    gcs: {
      bucket: string;
      prefix: string;
    };
  };
  paths: {
    proxy_config_file: string;
    site_config_file: string;
    tls_binding_config_file: string;
    php_runtime_inventory_file: string;
    psgi_runtime_inventory_file: string;
    vhost_config_file: string;
    scheduled_task_config_file: string;
    security_audit_file: string;
    security_audit_blob_dir: string;
    cache_rules_file: string;
    cache_store_file: string;
    rules_file: string;
    override_rules_dir: string;
    upstream_runtime_file: string;
    bypass_file: string;
    country_block_file: string;
    rate_limit_file: string;
    bot_defense_file: string;
    semantic_file: string;
    notification_file: string;
    ip_reputation_file: string;
    log_file: string;
    crs_setup_file: string;
    crs_rules_dir: string;
    crs_disabled_file: string;
  };
  proxy: {
    rollback_history_size: number;
    engine: {
      mode: string;
    };
  };
  waf: {
    engine: {
      mode: string;
    };
    request_body: {
      mode: string;
      inspect_limit_bytes: number;
      oversize_action: string;
    };
  };
  edge: {
    enabled: boolean;
    device_auth: {
      enabled: boolean;
    };
  };
  crs: {
    enable: boolean;
  };
  fp_tuner: {
    provider: string;
    endpoint: string;
    api_key: string;
    model: string;
    effort: string;
    timeout_sec: number;
    require_approval: boolean;
    approval_ttl_sec: number;
    audit_file: string;
    center_enabled: boolean;
  };
  observability: {
    request_log: {
      query_values: boolean;
      matched_values: boolean;
    };
    tracing: {
      enabled: boolean;
      service_name: string;
      otlp_endpoint: string;
      insecure: boolean;
      sample_ratio: number;
    };
  };
};

type ListenerAdminPathKey = keyof ListenerAdminConfig["paths"];

type ListenerAdminRuntime = {
  request_country_configured_mode?: string;
  request_country_effective_mode?: string;
  request_country_managed_path?: string;
  request_country_loaded?: boolean;
  request_country_db_size_bytes?: number;
  request_country_db_mod_time?: string;
  request_country_last_error?: string;
  listen_addr?: string;
  api_base_path?: string;
  ui_base_path?: string;
  admin_listen_addr?: string;
  server_tls_enabled?: boolean;
  server_tls_source?: string;
  server_tls_min_version?: string;
  server_tls_redirect_http?: boolean;
  server_tls_http_redirect_addr?: string;
  server_public_listeners_configured?: boolean;
  server_public_listeners?: PublicListenerConfig[];
  server_http2_enabled?: boolean;
  server_http2_advertised?: boolean;
  server_http3_enabled?: boolean;
  server_http3_advertised?: boolean;
  server_http3_alt_svc?: string;
  server_proxy_protocol_enabled?: boolean;
  server_proxy_protocol_trusted_cidrs?: string[];
  server_forwarded_client_ip_enabled?: boolean;
  server_forwarded_client_ip_header?: string;
  server_forwarded_client_ip_trusted_cidrs?: string[];
  admin_external_mode?: string;
  admin_trusted_cidrs?: string[];
  admin_trust_forwarded_for?: boolean;
  admin_proxy_protocol_enabled?: boolean;
  admin_proxy_protocol_trusted_cidrs?: string[];
  admin_read_only?: boolean;
  admin_rate_limit_enabled?: boolean;
  admin_rate_limit_rps?: number;
  admin_rate_limit_burst?: number;
  admin_rate_limit_status_code?: number;
  admin_rate_limit_retry_after_seconds?: number;
  runtime_gomaxprocs?: number;
  runtime_memory_limit_mb?: number;
  server_graceful_shutdown_timeout_sec?: number;
  server_max_concurrent_requests?: number;
  server_max_queued_requests?: number;
  server_queued_request_timeout_ms?: number;
  server_max_concurrent_proxy_requests?: number;
  server_max_queued_proxy_requests?: number;
  server_queued_proxy_request_timeout_ms?: number;
  proxy_engine_mode?: string;
  waf_engine_mode?: string;
  waf_engine_modes?: EngineCapability[];
  waf_request_body_mode?: string;
  waf_request_body_inspect_limit_bytes?: number;
  waf_request_body_oversize_action?: string;
  edge_enabled?: boolean;
  edge_device_auth_enabled?: boolean;
  storage_db_driver?: string;
  storage_db_path?: string;
  storage_hot_log_retention_days?: number;
  storage_db_sync_interval_sec?: number;
  storage_file_rotate_bytes?: number;
  storage_file_max_bytes?: number;
  storage_file_retention_days?: number;
  persistent_storage_backend?: string;
  persistent_storage_local_base_dir?: string;
  persistent_storage_s3_bucket?: string;
  persistent_storage_s3_region?: string;
  persistent_storage_s3_endpoint?: string;
  persistent_storage_s3_prefix?: string;
  persistent_storage_s3_force_path_style?: boolean;
  tracing_enabled?: boolean;
  tracing_service_name?: string;
  tracing_otlp_endpoint?: string;
  tracing_insecure?: boolean;
  tracing_sample_ratio?: number;
};

type EngineCapability = {
  mode: string;
  label?: string;
  available?: boolean;
  default?: boolean;
  runtime_switchable?: boolean;
  reason?: string;
};

type ListenerAdminResponse = {
  etag?: string;
  config_file?: string;
  restart_required?: boolean;
  config?: ListenerAdminConfig;
  secrets?: SecretStatus;
  runtime?: ListenerAdminRuntime;
};

type SecretStatus = {
  admin_session_secret_configured?: boolean;
  storage_db_dsn_configured?: boolean;
  security_audit_key_source?: string;
  security_audit_encryption_key_id?: string;
  security_audit_encryption_key_configured?: boolean;
  security_audit_hmac_key_id?: string;
  security_audit_hmac_key_configured?: boolean;
  fp_tuner_api_key_configured?: boolean;
};

function createEmptyListenerAdminConfig(): ListenerAdminConfig {
  return {
    server: {
      listen_addr: ":9090",
      public_listeners: [],
      read_timeout_sec: 30,
      read_header_timeout_sec: 5,
      write_timeout_sec: 0,
      send_timeout_sec: 60,
      idle_timeout_sec: 120,
      graceful_shutdown_timeout_sec: 30,
      max_header_bytes: 65536,
      max_header_count: 100,
      max_cookie_bytes: 16384,
      max_cookie_pairs: 200,
      forward_request_trailers: false,
      max_concurrent_requests: 0,
      max_queued_requests: 0,
      queued_request_timeout_ms: 0,
      max_concurrent_proxy_requests: 0,
      max_queued_proxy_requests: 32,
      queued_proxy_request_timeout_ms: 100,
      proxy_protocol: {
        enabled: false,
        trusted_cidrs: [],
      },
      forwarded_client_ip: {
        enabled: false,
        header: "X-Forwarded-For",
        trusted_cidrs: [],
      },
      tls: {
        enabled: false,
        cert_file: "",
        key_file: "",
        min_version: "tls1.2",
        redirect_http: false,
        http_redirect_addr: "",
        acme: {
          cache_dir: "",
        },
      },
      http3: {
        enabled: false,
        alt_svc_max_age_sec: 86400,
      },
      http2: {
        enabled: false,
      },
    },
    runtime: {
      gomaxprocs: 0,
      memory_limit_mb: 0,
    },
    request_metadata: {
      country: {
        mode: "header",
      },
    },
    admin: {
      api_base_path: "/tukuyomi-api",
      ui_base_path: "/tukuyomi-ui",
      listen_addr: "",
      external_mode: "api_only_external",
      trusted_cidrs: [],
      trust_forwarded_for: false,
      proxy_protocol: {
        enabled: false,
        trusted_cidrs: [],
      },
      read_only: false,
      cors_allowed_origins: [],
      rate_limit: {
        enabled: false,
        rps: 5,
        burst: 10,
        status_code: 429,
        retry_after_seconds: 1,
      },
    },
    storage: {
      db_driver: "sqlite",
      db_path: "db/tukuyomi.db",
      hot_log_retention_days: 30,
      db_sync_interval_sec: 0,
      file_rotate_bytes: 8 * 1024 * 1024,
      file_max_bytes: 256 * 1024 * 1024,
      file_retention_days: 7,
    },
    persistent_storage: {
      backend: "local",
      local: {
        base_dir: "data/persistent",
      },
      s3: {
        bucket: "",
        region: "",
        endpoint: "",
        prefix: "",
        force_path_style: false,
      },
      azure_blob: {
        account_name: "",
        container: "",
        endpoint: "",
        prefix: "",
      },
      gcs: {
        bucket: "",
        prefix: "",
      },
    },
    paths: {
      proxy_config_file: "conf/proxy.json",
      site_config_file: "conf/sites.json",
      tls_binding_config_file: "conf/tls-bindings.json",
      php_runtime_inventory_file: "data/php-fpm/inventory.json",
      psgi_runtime_inventory_file: "data/psgi/inventory.json",
      vhost_config_file: "data/php-fpm/vhosts.json",
      scheduled_task_config_file: "conf/scheduled-tasks.json",
      security_audit_file: "audit/security-audit.ndjson",
      security_audit_blob_dir: "audit/security-audit-blobs",
      cache_rules_file: "conf/cache-rules.json",
      cache_store_file: "conf/cache-store.json",
      rules_file: "tukuyomi.conf",
      override_rules_dir: "conf/rules",
      upstream_runtime_file: "conf/upstream-runtime.json",
      bypass_file: "conf/waf-bypass.json",
      country_block_file: "conf/country-block.json",
      rate_limit_file: "conf/rate-limit.json",
      bot_defense_file: "conf/bot-defense.json",
      semantic_file: "conf/semantic.json",
      notification_file: "conf/notifications.json",
      ip_reputation_file: "conf/ip-reputation.json",
      log_file: "",
      crs_setup_file: "rules/crs/crs-setup.conf",
      crs_rules_dir: "rules/crs/rules",
      crs_disabled_file: "conf/crs-disabled.conf",
    },
    proxy: {
      rollback_history_size: 8,
      engine: {
        mode: "tukuyomi_proxy",
      },
    },
    waf: {
      engine: {
        mode: "coraza",
      },
      request_body: {
        mode: "enforce",
        inspect_limit_bytes: 16384,
        oversize_action: "inspect_prefix",
      },
    },
    edge: {
      enabled: false,
      device_auth: {
        enabled: true,
      },
    },
    crs: {
      enable: true,
    },
    fp_tuner: {
      provider: "http",
      endpoint: "",
      api_key: "",
      model: "",
      effort: "",
      timeout_sec: 60,
      require_approval: true,
      approval_ttl_sec: 600,
      audit_file: "audit/fp-tuner-audit.ndjson",
      center_enabled: false,
    },
    observability: {
      request_log: {
        query_values: false,
        matched_values: true,
      },
      tracing: {
        enabled: false,
        service_name: "tukuyomi",
        otlp_endpoint: "",
        insecure: false,
        sample_ratio: 1,
      },
    },
  };
}

function cloneListenerAdminConfig(
  value: ListenerAdminConfig,
): ListenerAdminConfig {
  return JSON.parse(JSON.stringify(value)) as ListenerAdminConfig;
}

function normalizePublicListenerConfig(listener: Partial<PublicListenerConfig>): PublicListenerConfig {
  return {
    name: String(listener.name ?? ""),
    listen_addr: String(listener.listen_addr ?? ""),
    protocol: listener.protocol === "https" ? "https" : "http",
    http_behavior: listener.http_behavior === "redirect" ? "redirect" : "serve",
    redirect_to: String(listener.redirect_to ?? ""),
    enabled: listener.enabled !== false,
  };
}

function normalizeListenerAdminConfig(
  value: Partial<ListenerAdminConfig> | null | undefined,
): ListenerAdminConfig {
  const base = createEmptyListenerAdminConfig();
  if (!value) return base;
  const next = {
    ...base,
    ...value,
    server: {
      ...base.server,
      ...value.server,
      public_listeners: Array.isArray(value.server?.public_listeners)
        ? value.server.public_listeners.map((listener) => normalizePublicListenerConfig(listener))
        : [],
      proxy_protocol: {
        ...base.server.proxy_protocol,
        ...value.server?.proxy_protocol,
        trusted_cidrs: Array.isArray(
          value.server?.proxy_protocol?.trusted_cidrs,
        )
          ? [...value.server.proxy_protocol.trusted_cidrs]
          : [],
      },
      forwarded_client_ip: {
        ...base.server.forwarded_client_ip,
        ...value.server?.forwarded_client_ip,
        trusted_cidrs: Array.isArray(
          value.server?.forwarded_client_ip?.trusted_cidrs,
        )
          ? [...value.server.forwarded_client_ip.trusted_cidrs]
          : [],
      },
      tls: {
        ...base.server.tls,
        ...value.server?.tls,
        acme: {
          ...base.server.tls.acme,
          ...value.server?.tls?.acme,
        },
      },
      http3: {
        ...base.server.http3,
        ...value.server?.http3,
      },
      http2: {
        ...base.server.http2,
        ...value.server?.http2,
      },
    },
    runtime: {
      ...base.runtime,
      ...value.runtime,
    },
    request_metadata: {
      ...base.request_metadata,
      ...value.request_metadata,
      country: {
        ...base.request_metadata.country,
        ...value.request_metadata?.country,
      },
    },
    admin: {
      ...base.admin,
      ...value.admin,
      trusted_cidrs: Array.isArray(value.admin?.trusted_cidrs)
        ? [...value.admin.trusted_cidrs]
        : [],
      cors_allowed_origins: Array.isArray(value.admin?.cors_allowed_origins)
        ? [...value.admin.cors_allowed_origins]
        : [],
      proxy_protocol: {
        ...base.admin.proxy_protocol,
        ...value.admin?.proxy_protocol,
        trusted_cidrs: Array.isArray(value.admin?.proxy_protocol?.trusted_cidrs)
          ? [...value.admin.proxy_protocol.trusted_cidrs]
          : [],
      },
      rate_limit: {
        ...base.admin.rate_limit,
        ...value.admin?.rate_limit,
      },
    },
    storage: {
      ...base.storage,
      ...value.storage,
    },
    persistent_storage: {
      ...base.persistent_storage,
      ...value.persistent_storage,
      local: {
        ...base.persistent_storage.local,
        ...value.persistent_storage?.local,
      },
      s3: {
        ...base.persistent_storage.s3,
        ...value.persistent_storage?.s3,
      },
      azure_blob: {
        ...base.persistent_storage.azure_blob,
        ...value.persistent_storage?.azure_blob,
      },
      gcs: {
        ...base.persistent_storage.gcs,
        ...value.persistent_storage?.gcs,
      },
    },
    paths: {
      ...base.paths,
      ...value.paths,
    },
    proxy: {
      ...base.proxy,
      ...value.proxy,
      engine: {
        ...base.proxy.engine,
        ...value.proxy?.engine,
      },
    },
    waf: {
      ...base.waf,
      ...value.waf,
      engine: {
        ...base.waf.engine,
        ...value.waf?.engine,
      },
      request_body: {
        ...base.waf.request_body,
        ...value.waf?.request_body,
      },
    },
    edge: {
      ...base.edge,
      ...value.edge,
      device_auth: {
        ...base.edge.device_auth,
        ...value.edge?.device_auth,
      },
    },
    crs: {
      ...base.crs,
      ...value.crs,
    },
    fp_tuner: {
      ...base.fp_tuner,
      ...value.fp_tuner,
    },
    observability: {
      ...base.observability,
      ...value.observability,
      request_log: {
        ...base.observability.request_log,
        ...value.observability?.request_log,
      },
      tracing: {
        ...base.observability.tracing,
        ...value.observability?.tracing,
      },
    },
  };
  if (next.server.public_listeners.length === 0) {
    next.server.public_listeners = [
      {
        name: "setup",
        listen_addr: next.server.listen_addr || ":9090",
        protocol: "http",
        http_behavior: "serve",
        redirect_to: "",
        enabled: true,
      },
    ];
  }
  next.server.listen_addr =
    next.server.public_listeners.find((listener) => listener.enabled !== false)?.listen_addr ||
    next.server.public_listeners[0]?.listen_addr ||
    next.server.listen_addr;
  next.server.tls.redirect_http = false;
  return next;
}

function stringListToMultiline(values: string[] | null | undefined) {
  return Array.isArray(values) ? values.join("\n") : "";
}

function multilineToStringList(value: string) {
  return value
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function createEmptySecretStatus(): SecretStatus {
  return {
    admin_session_secret_configured: false,
    storage_db_dsn_configured: false,
    security_audit_key_source: "config",
    security_audit_encryption_key_id: "",
    security_audit_encryption_key_configured: false,
    security_audit_hmac_key_id: "",
    security_audit_hmac_key_configured: false,
    fp_tuner_api_key_configured: false,
  };
}

function normalizeWAFEngineCapabilities(
  runtime: ListenerAdminRuntime | null,
  configuredMode: string,
): EngineCapability[] {
  const modes = Array.isArray(runtime?.waf_engine_modes)
    ? runtime.waf_engine_modes.filter((item) => item && typeof item.mode === "string" && item.mode.trim())
    : [];
  const out = modes.length
    ? modes.map((item) => ({
        ...item,
        mode: item.mode.trim(),
        label: item.label?.trim() || item.mode.trim(),
        available: item.available === true,
      }))
    : [{ mode: "coraza", label: "Coraza", available: true, default: true, runtime_switchable: false }];
  const configured = (configuredMode || "coraza").trim();
  if (configured && !out.some((item) => item.mode === configured)) {
    out.unshift({ mode: configured, label: configured, available: false, reason: "Configured engine is not registered." });
  }
  return out;
}

export default function SettingsPanel() {
  const { tx } = useI18n();
  const [helperNotice, setHelperNotice] = useState("");
  const [helperError, setHelperError] = useState("");
  const [checking, setChecking] = useState(false);
  const [manifestDownloading, setManifestDownloading] = useState(false);
  const [configLoading, setConfigLoading] = useState(true);
  const [configSaving, setConfigSaving] = useState(false);
  const [etag, setETag] = useState("");
  const [configFile, setConfigFile] = useState("");
  const [restartRequired, setRestartRequired] = useState(true);
  const [listenerAdminConfig, setListenerAdminConfig] =
    useState<ListenerAdminConfig>(createEmptyListenerAdminConfig());
  const [serverConfig, setServerConfig] = useState<ListenerAdminConfig>(
    createEmptyListenerAdminConfig(),
  );
  const [secretStatus, setSecretStatus] = useState<SecretStatus>(
    createEmptySecretStatus(),
  );
  const [runtime, setRuntime] = useState<ListenerAdminRuntime | null>(null);
  const [configNotice, setConfigNotice] = useState("");
  const [configError, setConfigError] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const { session, refresh } = useAuth();
  const { readOnly } = useAdminRuntime();

  const dirty = useMemo(
    () => JSON.stringify(listenerAdminConfig) !== JSON.stringify(serverConfig),
    [listenerAdminConfig, serverConfig],
  );

  const driftItems = useMemo(() => {
    return computeSettingsRuntimeDrift(listenerAdminConfig, runtime, tx);
  }, [listenerAdminConfig, runtime, tx]);
  const wafEngineModes = useMemo(
    () => normalizeWAFEngineCapabilities(runtime, listenerAdminConfig.waf.engine.mode),
    [listenerAdminConfig.waf.engine.mode, runtime],
  );
  const selectedWAFEngine = useMemo(() => {
    const mode = listenerAdminConfig.waf.engine.mode || "coraza";
    return wafEngineModes.find((item) => item.mode === mode) ?? wafEngineModes[0];
  }, [listenerAdminConfig.waf.engine.mode, wafEngineModes]);

  const loadSettingsConfig = useCallback(async () => {
    setConfigLoading(true);
    setConfigError("");
    try {
      const data = await apiGetJson<ListenerAdminResponse>(
        "/settings/listener-admin",
      );
      const next = cloneListenerAdminConfig(
        normalizeListenerAdminConfig(data.config),
      );
      setListenerAdminConfig(next);
      setServerConfig(cloneListenerAdminConfig(next));
      setSecretStatus(data.secrets ?? createEmptySecretStatus());
      setETag(data.etag ?? "");
      setConfigFile(data.config_file ?? "");
      setRestartRequired(data.restart_required !== false);
      setRuntime(data.runtime ?? null);
      setConfigNotice("");
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setConfigError(message);
    } finally {
      setConfigLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSettingsConfig();
  }, [loadSettingsConfig]);

  async function onVerify() {
    setChecking(true);
    setHelperError("");
    setHelperNotice("");

    try {
      await apiGetJson("/status");
      await refresh();
      setHelperNotice(tx("Verified. Current admin session is valid."));
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setHelperError(tx("Verification failed: {message}", { message }));
    } finally {
      setChecking(false);
    }
  }

  async function onDownloadManifest() {
    setManifestDownloading(true);
    setHelperError("");
    setHelperNotice("");

    try {
      const { blob, filename } = await apiGetBinary("/verify-manifest");
      const objectUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objectUrl;
      a.download = filename || "tukuyomi-verify-manifest.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(objectUrl);
      setHelperNotice(tx("Verify manifest downloaded."));
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setHelperError(
        tx("Verify manifest download failed: {message}", { message }),
      );
    } finally {
      setManifestDownloading(false);
    }
  }

  async function onValidateConfig() {
    setConfigSaving(true);
    setConfigError("");
    setConfigNotice("");
    try {
      const submittedConfig = normalizeListenerAdminConfig(listenerAdminConfig);
      const data = await apiPostJson<ListenerAdminResponse>(
        "/settings/listener-admin/validate",
        {
          config: submittedConfig,
        },
      );
      const next = cloneListenerAdminConfig(
        normalizeListenerAdminConfig(data.config ?? submittedConfig),
      );
      // The response shows a key as [redacted]. A new one is not saved yet.
      next.fp_tuner.api_key = submittedConfig.fp_tuner.api_key;
      setListenerAdminConfig(next);
      setConfigNotice(
        tx(
          "Validation passed. Global config changes here still require restart after save.",
        ),
      );
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setConfigError(message);
    } finally {
      setConfigSaving(false);
    }
  }

  async function onSaveConfig() {
    setConfigSaving(true);
    setConfigError("");
    setConfigNotice("");
    try {
      const submittedConfig = normalizeListenerAdminConfig(listenerAdminConfig);
      const data = await apiPutJson<ListenerAdminResponse>(
        "/settings/listener-admin",
        { config: submittedConfig },
        { headers: { "If-Match": etag } },
      );
      const next = cloneListenerAdminConfig(
        normalizeListenerAdminConfig(data.config ?? submittedConfig),
      );
      setListenerAdminConfig(next);
      setServerConfig(cloneListenerAdminConfig(next));
      setSecretStatus(data.secrets ?? createEmptySecretStatus());
      setETag(data.etag ?? "");
      setRestartRequired(data.restart_required !== false);
      setRuntime(data.runtime ?? null);
      setConfigNotice(
        tx(
          "Saved to DB app_config. Restart tukuyomi to apply global config changes from this panel.",
        ),
      );
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setConfigError(message);
    } finally {
      setConfigSaving(false);
    }
  }

  function addPublicListener() {
    setListenerAdminConfig((current) => {
      const safeExisting = normalizeListenerAdminConfig(current).server.public_listeners ?? [];
      const hasHTTPS = safeExisting.some((listener) => listener.protocol === "https");
      const hasHTTPName = safeExisting.some((listener) => listener.name === "http");
      const nextListener = {
        name: hasHTTPS ? (hasHTTPName ? `http-${safeExisting.length + 1}` : "http") : "https",
        listen_addr: hasHTTPS ? ":80" : ":443",
        protocol: hasHTTPS ? "http" : "https",
        http_behavior: hasHTTPS ? "redirect" : "serve",
        redirect_to: hasHTTPS ? safeExisting.find((listener) => listener.protocol === "https")?.name ?? "" : "",
        enabled: true,
      } satisfies PublicListenerConfig;
      return {
        ...current,
        server: {
          ...current.server,
          tls: {
            ...current.server.tls,
            enabled: nextListener.protocol === "https" ? true : current.server.tls.enabled,
            redirect_http: false,
          },
          listen_addr: safeExisting[0]?.listen_addr || current.server.listen_addr,
          public_listeners: [...safeExisting, nextListener],
        },
      };
    });
  }

  function removePublicListener(index: number) {
    if (index === 0) return;
    setListenerAdminConfig((current) => ({
      ...current,
      server: {
        ...current.server,
        public_listeners: (current.server.public_listeners ?? []).filter((_, itemIndex) => itemIndex !== index),
      },
    }));
  }

  function updateVisiblePublicListener(index: number, patch: Partial<PublicListenerConfig>) {
    setListenerAdminConfig((current) => {
      const normalized = normalizeListenerAdminConfig(current);
      const listeners = (normalized.server.public_listeners ?? []).map((listener, itemIndex) => {
        if (itemIndex !== index) return listener;
        const next = { ...listener, ...patch };
        if (itemIndex === 0) {
          next.name = listener.name || "setup";
          next.protocol = "http";
          next.http_behavior = "serve";
          next.enabled = true;
          next.redirect_to = "";
        }
        return next;
      });
      if (!listeners.some((listener) => listener.enabled !== false)) {
        listeners[0] = { ...listeners[0], enabled: true };
      }
      return {
        ...normalized,
        server: {
          ...normalized.server,
          listen_addr: listeners[0]?.listen_addr || normalized.server.listen_addr,
          tls: {
            ...normalized.server.tls,
            enabled: listeners.some((listener) => listener.enabled !== false && listener.protocol === "https")
              ? true
              : normalized.server.tls.enabled,
            redirect_http: false,
          },
          public_listeners: listeners,
        },
      };
    });
  }

  function removeVisiblePublicListener(index: number) {
    removePublicListener(index);
  }

  function renderPathField(key: ListenerAdminPathKey, label: string) {
    return (
      <Field key={key} label={tx(label)}>
        <input
          value={listenerAdminConfig.paths[key]}
          onChange={(e) =>
            setListenerAdminConfig((current) => ({
              ...current,
              paths: { ...current.paths, [key]: e.target.value },
            }))
          }
          className="w-full rounded border border-neutral-200 bg-white"
        />
      </Field>
    );
  }

  const configuredPublicListeners = listenerAdminConfig.server.public_listeners ?? [];
  const publicListenerRows = configuredPublicListeners;

  return (
    <div className="w-full p-4 space-y-4">
      <header className="flex items-center justify-between gap-3">
        <h1 className="text-xl font-semibold">{tx("Settings")}</h1>
        <div className="flex items-center gap-2">
          <span
            className={`px-2 py-0.5 text-xs rounded ${session.authenticated ? "bg-green-100 text-green-800" : "bg-amber-100 text-amber-800"}`}
          >
            {tx("session")}{" "}
            {session.authenticated ? tx("active") : tx("missing")}
          </span>
        </div>
      </header>

      <section className="rounded-xl border border-neutral-200 bg-white p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-sm font-medium">
              {tx("Global Product Config")}
            </div>
            <p className="text-xs text-neutral-500">
              {tx(
                "Edit listener, runtime, storage policy, and observability settings stored in DB app_config. DB connection fields still come from the bootstrap config file.",
              )}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-neutral-500">
            <span className="rounded bg-neutral-100 px-2 py-1" title={etag || undefined}>
              {formatRevision(etag)}
            </span>
            <span className="rounded bg-neutral-100 px-2 py-1">
              {tx("Bootstrap Config")}: {configFile || "-"}
            </span>
            <span
              className={`rounded px-2 py-1 ${restartRequired ? "bg-amber-100 text-amber-900" : "bg-green-100 text-green-800"}`}
            >
              {restartRequired
                ? tx("Restart required")
                : tx("No restart required")}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadSettingsConfig()}
            disabled={configLoading || configSaving}
          >
            {tx("Load")}
          </button>
          <button
            type="button"
            onClick={() => void onValidateConfig()}
            disabled={configLoading || configSaving}
          >
            {configSaving ? tx("Working...") : tx("Validate")}
          </button>
          <button
            type="button"
            onClick={() => void onSaveConfig()}
            disabled={
              readOnly || configLoading || configSaving || !etag || !dirty
            }
          >
            {tx("Save config only")}
          </button>
        </div>

        {configNotice ? (
          <div className="rounded border border-green-300 bg-green-50 px-3 py-2 text-xs text-green-900">
            {configNotice}
          </div>
        ) : null}
        {configError ? (
          <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-900">
            {configError}
          </div>
        ) : null}

        <div className="rounded border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
          {tx(
            "Listener, runtime, storage policy, and observability settings here are restart-required startup config. Saving updates DB app_config; db_driver, db_path, and db_dsn stay bootstrap-only in config.json.",
          )}
        </div>

        {configLoading ? (
          <div className="text-xs text-neutral-500">
            {tx("Loading settings config...")}
          </div>
        ) : (
          <>
            <div className="grid gap-4 xl:grid-cols-2">
              <section className="rounded-xl border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                <div>
                  <div className="text-sm font-medium">
                    {tx("Listener & Network")}
                  </div>
                  <p className="text-xs text-neutral-500">
                    {tx(
                      "Public listener, TLS, HTTP redirect, HTTP/3, and overload controls for the main proxy listener.",
                    )}
                  </p>
                </div>

                <div className="space-y-2">
                  <div className="flex justify-start">
                    <button type="button" onClick={addPublicListener} disabled={readOnly}>
                      {tx("Add listener")}
                    </button>
                  </div>
                  <div className="space-y-2">
                      {publicListenerRows.map((listener, index) => (
                        <div key={`${listener.name}-${index}`} className="grid gap-2 rounded border border-neutral-200 bg-white p-2 xl:grid-cols-[1fr_1.2fr_.8fr_1fr_1fr_auto]">
                          <Field label={tx("Name")}>
                            <input
                              value={listener.name}
                              onChange={(e) => updateVisiblePublicListener(index, { name: e.target.value })}
                              className="w-full rounded border border-neutral-200 bg-white"
                              placeholder="https"
                              disabled={index === 0}
                            />
                          </Field>
                          <Field label={tx("Listen Address")}>
                            <input
                              value={listener.listen_addr}
                              onChange={(e) => updateVisiblePublicListener(index, { listen_addr: e.target.value })}
                              className="w-full rounded border border-neutral-200 bg-white"
                              placeholder=":443"
                            />
                          </Field>
                          <Field label={tx("Protocol")}>
                            <select
                              value={listener.protocol}
                              onChange={(e) => {
                                const protocol = e.target.value === "https" ? "https" : "http";
                                updateVisiblePublicListener(index, {
                                  protocol,
                                  http_behavior: protocol === "https" ? "serve" : listener.http_behavior ?? "serve",
                                });
                              }}
                              className="w-full rounded border border-neutral-200 bg-white"
                              disabled={index === 0}
                            >
                              <option value="http">http</option>
                              <option value="https">https</option>
                            </select>
                          </Field>
                          <Field label={tx("HTTP behavior")}>
                            <select
                              value={listener.http_behavior ?? "serve"}
                              onChange={(e) => updateVisiblePublicListener(index, { http_behavior: e.target.value === "redirect" ? "redirect" : "serve" })}
                              className="w-full rounded border border-neutral-200 bg-white"
                              disabled={listener.protocol === "https" || index === 0}
                            >
                              <option value="serve">{tx("serve")}</option>
                              <option value="redirect">{tx("redirect")}</option>
                            </select>
                          </Field>
                          <Field label={tx("Redirect to")}>
                            <input
                              value={listener.redirect_to ?? ""}
                              onChange={(e) => updateVisiblePublicListener(index, { redirect_to: e.target.value })}
                              className="w-full rounded border border-neutral-200 bg-white"
                              placeholder="https"
                              disabled={listener.protocol !== "http" || listener.http_behavior !== "redirect" || index === 0}
                            />
                          </Field>
                          <div className="flex items-end gap-2">
                            <label className="flex min-h-[34px] items-center gap-2 text-xs text-neutral-700">
                              <input
                                type="checkbox"
                                checked={listener.enabled !== false}
                                onChange={(e) => updateVisiblePublicListener(index, { enabled: e.target.checked })}
                                disabled={index === 0}
                              />
                              {tx("Enabled")}
                            </label>
                            <button type="button" className="border-red-200 bg-red-50 text-red-700" onClick={() => removeVisiblePublicListener(index)} disabled={readOnly || index === 0}>
                              {tx("Remove")}
                            </button>
                          </div>
                        </div>
                      ))}
                  </div>
                </div>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.server.proxy_protocol.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          proxy_protocol: {
                            ...current.server.proxy_protocol,
                            enabled: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Enable PROXY Protocol on the public listener")}
                </label>

                <Field label={tx("Trusted PROXY Peers CIDRs (one per line)")}>
                  <ParsedTextArea
                    value={listenerAdminConfig.server.proxy_protocol.trusted_cidrs}
                    onValueChange={(next) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          proxy_protocol: {
                            ...current.server.proxy_protocol,
                            trusted_cidrs: next,
                          },
                        },
                      }))
                    }
                    serialize={stringListToMultiline}
                    parse={multilineToStringList}
                    equals={stringListEqual}
                    className="w-full rounded border border-neutral-200 bg-white"
                    rows={4}
                  />
                  <div className="mt-1 text-xs text-neutral-500">
                    {tx(
                      "Trusted peers may supply HAProxy PROXY headers. The public HTTP redirect listener follows this same trust list.",
                    )}
                  </div>
                </Field>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.server.forwarded_client_ip.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          forwarded_client_ip: {
                            ...current.server.forwarded_client_ip,
                            enabled: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Use the client address from trusted proxies")}
                </label>

                <Field label={tx("Forwarded Client IP Header")}>
                  <select
                    value={listenerAdminConfig.server.forwarded_client_ip.header || "X-Forwarded-For"}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          forwarded_client_ip: {
                            ...current.server.forwarded_client_ip,
                            header: e.target.value === "X-Real-IP" ? "X-Real-IP" : "X-Forwarded-For",
                          },
                        },
                      }))
                    }
                    className="w-full rounded border border-neutral-200 bg-white"
                  >
                    <option value="X-Forwarded-For">X-Forwarded-For</option>
                    <option value="X-Real-IP">X-Real-IP</option>
                  </select>
                </Field>

                <Field label={tx("Trusted Proxy CIDRs (one per line)")}>
                  <ParsedTextArea
                    value={listenerAdminConfig.server.forwarded_client_ip.trusted_cidrs}
                    onValueChange={(next) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          forwarded_client_ip: {
                            ...current.server.forwarded_client_ip,
                            trusted_cidrs: next,
                          },
                        },
                      }))
                    }
                    serialize={stringListToMultiline}
                    parse={multilineToStringList}
                    equals={stringListEqual}
                    className="w-full rounded border border-neutral-200 bg-white"
                    rows={4}
                  />
                  <div className="mt-1 text-xs text-neutral-500">
                    {tx(
                      "Requests from these proxies name the client in the selected header, read from the right, and may set X-Country-Code. Headers from other peers are ignored. Route source access still uses the connection address.",
                    )}
                  </div>
                </Field>

                <div className="grid gap-3 sm:grid-cols-2">
                  <NumberField
                    label={tx("Read Timeout Seconds")}
                    value={listenerAdminConfig.server.read_timeout_sec}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: { ...current.server, read_timeout_sec: value },
                      }))
                    }
                    hint={tx(
                      "Total inbound read budget for the request line, headers, and request body. Use this to bound slow body uploads.",
                    )}
                  />
                  <NumberField
                    label={tx("Read Header Timeout Seconds")}
                    value={listenerAdminConfig.server.read_header_timeout_sec}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          read_header_timeout_sec: value,
                        },
                      }))
                    }
                    hint={tx(
                      "Header-only budget before the body starts. This does not replace the total read timeout above.",
                    )}
                  />
                  <NumberField
                    label={tx("Write Timeout Seconds")}
                    value={listenerAdminConfig.server.write_timeout_sec}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: { ...current.server, write_timeout_sec: value },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Send Timeout Seconds")}
                    value={listenerAdminConfig.server.send_timeout_sec}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: { ...current.server, send_timeout_sec: value },
                      }))
                    }
                    hint={tx(
                      "Closes the connection when the client accepts no response data for this long. Each write that makes progress starts it again, so long downloads and event streams keep working. 0 uses the default (60).",
                    )}
                  />
                  <NumberField
                    label={tx("Idle Timeout Seconds")}
                    value={listenerAdminConfig.server.idle_timeout_sec}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: { ...current.server, idle_timeout_sec: value },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Graceful Shutdown Timeout Seconds")}
                    value={
                      listenerAdminConfig.server.graceful_shutdown_timeout_sec
                    }
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          graceful_shutdown_timeout_sec: value,
                        },
                      }))
                    }
                    hint={tx(
                      "Maximum drain time for SIGTERM, SIGINT, SIGHUP, and socket-activated service replacement before force close.",
                    )}
                  />
                  <NumberField
                    label={tx("Max Header Bytes")}
                    value={listenerAdminConfig.server.max_header_bytes}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: { ...current.server, max_header_bytes: value },
                      }))
                    }
                    hint={tx(
                      "Maximum size of the request line and headers together. The WAF inspects all of it, so a large value lets one request use much CPU time. The default is 65536.",
                    )}
                  />
                  <NumberField
                    label={tx("Max Header Count")}
                    value={listenerAdminConfig.server.max_header_count}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: { ...current.server, max_header_count: value },
                      }))
                    }
                    hint={tx(
                      "Maximum number of header fields in a public request. Requests with more get 431 before the WAF. 0 uses the default (100).",
                    )}
                  />
                  <NumberField
                    label={tx("Max Cookie Bytes")}
                    value={listenerAdminConfig.server.max_cookie_bytes}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: { ...current.server, max_cookie_bytes: value },
                      }))
                    }
                    hint={tx(
                      "Maximum total size of the Cookie header values in a public request. Larger requests get 431 before the WAF. 0 uses the default (16384).",
                    )}
                  />
                  <NumberField
                    label={tx("Max Cookie Pairs")}
                    value={listenerAdminConfig.server.max_cookie_pairs}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: { ...current.server, max_cookie_pairs: value },
                      }))
                    }
                    hint={tx(
                      "Maximum number of cookies in a public request. Requests with more get 431 before the WAF. 0 uses the default (200).",
                    )}
                  />
                </div>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.server.forward_request_trailers}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          forward_request_trailers: e.target.checked,
                        },
                      }))
                    }
                  />
                  {tx("Forward HTTP/2 and HTTP/3 request trailers to upstreams (the WAF does not inspect them)")}
                </label>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.server.tls.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          tls: {
                            ...current.server.tls,
                            enabled: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Enable built-in TLS on the public listener")}
                </label>

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label={tx("TLS Certificate File")}>
                    <input
                      value={listenerAdminConfig.server.tls.cert_file}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          server: {
                            ...current.server,
                            tls: {
                              ...current.server.tls,
                              cert_file: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="/etc/tukuyomi/tls/fullchain.pem"
                    />
                  </Field>
                  <Field label={tx("TLS Key File")}>
                    <input
                      value={listenerAdminConfig.server.tls.key_file}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          server: {
                            ...current.server,
                            tls: {
                              ...current.server.tls,
                              key_file: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="/etc/tukuyomi/tls/privkey.pem"
                    />
                  </Field>
                  <Field label={tx("TLS Min Version")}>
                    <select
                      value={listenerAdminConfig.server.tls.min_version}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          server: {
                            ...current.server,
                            tls: {
                              ...current.server.tls,
                              min_version: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                    >
                      <option value="tls1.2">tls1.2</option>
                      <option value="tls1.3">tls1.3</option>
                    </select>
                  </Field>
                  <Field label={tx("HTTP Redirect Address")}>
                    <input
                      value={listenerAdminConfig.server.tls.http_redirect_addr}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          server: {
                            ...current.server,
                            tls: {
                              ...current.server.tls,
                              http_redirect_addr: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder=":80"
                    />
                  </Field>
                </div>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.server.tls.redirect_http}
                    disabled={(listenerAdminConfig.server.public_listeners ?? []).length > 0}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          tls: {
                            ...current.server.tls,
                            redirect_http: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Redirect plain HTTP to HTTPS")}
                </label>
                {(listenerAdminConfig.server.public_listeners ?? []).length > 0 ? (
                  <p className="text-xs text-neutral-500">
                    {tx("Public listener rows are active. Use an HTTP listener row with redirect behavior instead.")}
                  </p>
                ) : null}

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.server.http2.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          http2: {
                            ...current.server.http2,
                            enabled: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Enable HTTP/2 on HTTPS public listeners")}
                </label>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.server.http3.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          http3: {
                            ...current.server.http3,
                            enabled: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Enable HTTP/3 on the public listener")}
                </label>

                <NumberField
                  label={tx("HTTP/3 Alt-Svc Max Age Seconds")}
                  value={listenerAdminConfig.server.http3.alt_svc_max_age_sec}
                  onChange={(value) =>
                    setListenerAdminConfig((current) => ({
                      ...current,
                      server: {
                        ...current.server,
                        http3: {
                          ...current.server.http3,
                          alt_svc_max_age_sec: value,
                        },
                      },
                    }))
                  }
                />
              </section>

              <section className="rounded-xl border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                <div>
                  <div className="text-sm font-medium">{tx("Admin")}</div>
                  <p className="text-xs text-neutral-500">
                    {tx(
                      "Admin path layout, optional split listener address, external exposure policy, trusted CIDRs, read-only mode, and admin rate limits. Built-in admin TLS is not provided in this slice; use a trusted network or front-proxy TLS termination when admin.listen_addr is set.",
                    )}
                  </p>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label={tx("API Base Path")}>
                    <input
                      value={listenerAdminConfig.admin.api_base_path}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          admin: {
                            ...current.admin,
                            api_base_path: e.target.value,
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="/tukuyomi-api"
                    />
                  </Field>
                  <Field label={tx("UI Base Path")}>
                    <input
                      value={listenerAdminConfig.admin.ui_base_path}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          admin: {
                            ...current.admin,
                            ui_base_path: e.target.value,
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="/tukuyomi-ui"
                    />
                  </Field>
                  <Field label={tx("Admin Listen Address")}>
                    <input
                      value={listenerAdminConfig.admin.listen_addr}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          admin: {
                            ...current.admin,
                            listen_addr: e.target.value,
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder=":9091"
                    />
                    <div className="mt-1 text-xs text-neutral-500">
                      {tx(
                        "Leave empty to share the public listener. When set, admin UI/API move to a separate plain-HTTP listener and no longer ride on the public proxy listener.",
                      )}
                    </div>
                  </Field>
                </div>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.admin.proxy_protocol.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          proxy_protocol: {
                            ...current.admin.proxy_protocol,
                            enabled: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Enable PROXY Protocol on the admin listener")}
                </label>

                <Field
                  label={tx("Admin Trusted PROXY Peers CIDRs (one per line)")}
                >
                  <ParsedTextArea
                    value={listenerAdminConfig.admin.proxy_protocol.trusted_cidrs}
                    onValueChange={(next) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          proxy_protocol: {
                            ...current.admin.proxy_protocol,
                            trusted_cidrs: next,
                          },
                        },
                      }))
                    }
                    serialize={stringListToMultiline}
                    parse={multilineToStringList}
                    equals={stringListEqual}
                    className="w-full rounded border border-neutral-200 bg-white"
                    rows={4}
                  />
                  <div className="mt-1 text-xs text-neutral-500">
                    {tx(
                      "Only available when Admin Listen Address is set. Trusted peers may supply HAProxy PROXY headers to the split admin listener.",
                    )}
                  </div>
                </Field>

                <Field label={tx("External Mode")}>
                  <select
                    value={listenerAdminConfig.admin.external_mode}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          external_mode: e.target.value,
                        },
                      }))
                    }
                    className="w-full rounded border border-neutral-200 bg-white"
                  >
                    <option value="deny_external">deny_external</option>
                    <option value="api_only_external">api_only_external</option>
                    <option value="full_external">full_external</option>
                  </select>
                </Field>

                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="flex items-center gap-2 text-xs text-neutral-700">
                    <input
                      type="checkbox"
                      checked={listenerAdminConfig.admin.trust_forwarded_for}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          admin: {
                            ...current.admin,
                            trust_forwarded_for: e.target.checked,
                          },
                        }))
                      }
                    />
                    {tx("Trust Forwarded For")}
                  </label>
                  <label className="flex items-center gap-2 text-xs text-neutral-700">
                    <input
                      type="checkbox"
                      checked={listenerAdminConfig.admin.read_only}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          admin: {
                            ...current.admin,
                            read_only: e.target.checked,
                          },
                        }))
                      }
                    />
                    {tx("Admin read only")}
                  </label>
                </div>

                <Field label={tx("Trusted CIDRs (one per line)")}>
                  <ParsedTextArea
                    value={listenerAdminConfig.admin.trusted_cidrs}
                    onValueChange={(next) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          trusted_cidrs: next,
                        },
                      }))
                    }
                    serialize={stringListToMultiline}
                    parse={multilineToStringList}
                    equals={stringListEqual}
                    className="w-full rounded border border-neutral-200 bg-white"
                    rows={5}
                  />
                </Field>

                <Field label={tx("CORS Allowed Origins (one per line)")}>
                  <ParsedTextArea
                    value={listenerAdminConfig.admin.cors_allowed_origins}
                    onValueChange={(next) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          cors_allowed_origins: next,
                        },
                      }))
                    }
                    serialize={stringListToMultiline}
                    parse={multilineToStringList}
                    equals={stringListEqual}
                    className="w-full rounded border border-neutral-200 bg-white"
                    rows={4}
                  />
                </Field>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.admin.rate_limit.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          rate_limit: {
                            ...current.admin.rate_limit,
                            enabled: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Enable admin rate limit")}
                </label>

                <div className="grid gap-3 sm:grid-cols-2">
                  <NumberField
                    label={tx("Rate Limit RPS")}
                    value={listenerAdminConfig.admin.rate_limit.rps}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          rate_limit: {
                            ...current.admin.rate_limit,
                            rps: value,
                          },
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Rate Limit Burst")}
                    value={listenerAdminConfig.admin.rate_limit.burst}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          rate_limit: {
                            ...current.admin.rate_limit,
                            burst: value,
                          },
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Rate Limit Status Code")}
                    value={listenerAdminConfig.admin.rate_limit.status_code}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          rate_limit: {
                            ...current.admin.rate_limit,
                            status_code: value,
                          },
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Retry After Seconds")}
                    value={
                      listenerAdminConfig.admin.rate_limit.retry_after_seconds
                    }
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        admin: {
                          ...current.admin,
                          rate_limit: {
                            ...current.admin.rate_limit,
                            retry_after_seconds: value,
                          },
                        },
                      }))
                    }
                  />
                </div>
              </section>
            </div>

            <div className="grid gap-4 xl:grid-cols-2">
              <section className="rounded-xl border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                <div>
                  <div className="text-sm font-medium">{tx("Runtime")}</div>
                  <p className="text-xs text-neutral-500">
                    {tx(
                      "Process resource limits plus request queue and overload controls loaded at startup.",
                    )}
                  </p>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <NumberField
                    label={tx("GOMAXPROCS")}
                    value={listenerAdminConfig.runtime.gomaxprocs}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        runtime: { ...current.runtime, gomaxprocs: value },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Memory Limit MB")}
                    value={listenerAdminConfig.runtime.memory_limit_mb}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        runtime: { ...current.runtime, memory_limit_mb: value },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Max Concurrent Requests")}
                    value={listenerAdminConfig.server.max_concurrent_requests}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          max_concurrent_requests: value,
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Max Queued Requests")}
                    value={listenerAdminConfig.server.max_queued_requests}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          max_queued_requests: value,
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Queued Request Timeout MS")}
                    value={listenerAdminConfig.server.queued_request_timeout_ms}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          queued_request_timeout_ms: value,
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Max Concurrent Proxy Requests")}
                    value={
                      listenerAdminConfig.server.max_concurrent_proxy_requests
                    }
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          max_concurrent_proxy_requests: value,
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Max Queued Proxy Requests")}
                    value={listenerAdminConfig.server.max_queued_proxy_requests}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          max_queued_proxy_requests: value,
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("Queued Proxy Request Timeout MS")}
                    value={
                      listenerAdminConfig.server.queued_proxy_request_timeout_ms
                    }
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        server: {
                          ...current.server,
                          queued_proxy_request_timeout_ms: value,
                        },
                      }))
                    }
                  />
                </div>
              </section>

              <section className="rounded-xl border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                <div>
                  <div className="text-sm font-medium">{tx("Storage")}</div>
                  <p className="text-xs text-neutral-500">
                    {tx(
                      "Database storage policy and bootstrap connection status. Driver, path, and DSN are read from the bootstrap config file before DB is opened.",
                    )}
                  </p>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label={tx("DB Driver")}>
                    <select
                      value={listenerAdminConfig.storage.db_driver}
                      disabled
                      className="w-full rounded border border-neutral-200 bg-neutral-100 text-neutral-600"
                    >
                      <option value="sqlite">sqlite</option>
                      <option value="mysql">mysql</option>
                      <option value="pgsql">pgsql</option>
                    </select>
                  </Field>
                  <Field label={tx("DB Path")}>
                    <input
                      value={listenerAdminConfig.storage.db_path}
                      readOnly
                      className="w-full rounded border border-neutral-200 bg-neutral-100 text-neutral-600"
                      placeholder="db/tukuyomi.db"
                    />
                  </Field>
                  <NumberField
                    label={tx("Hot Log Retention Days")}
                    value={listenerAdminConfig.storage.hot_log_retention_days}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        storage: {
                          ...current.storage,
                          hot_log_retention_days: value,
                        },
                      }))
                    }
                  />
                  <NumberField
                    label={tx("DB Sync Interval Seconds")}
                    value={listenerAdminConfig.storage.db_sync_interval_sec}
                    onChange={(value) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        storage: {
                          ...current.storage,
                          db_sync_interval_sec: value,
                        },
                      }))
                    }
                  />
                </div>

                <div className="rounded border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                  {tx(
                    "DB connection is bootstrap-only. Current DSN status: {state}. Change db_driver, db_path, or db_dsn in the bootstrap config file, run migrations/import as needed, then restart.",
                    {
                      state: secretStatus.storage_db_dsn_configured
                        ? tx("configured")
                        : tx("not configured"),
                    },
                  )}
                </div>
              </section>

              <section className="rounded-xl border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                <div>
                  <div className="text-sm font-medium">
                    {tx("Persistent File Storage")}
                  </div>
                  <p className="text-xs text-neutral-500">
                    {tx(
                      "Durable runtime files such as ACME account keys and certificates. Provider credentials are read from environment or platform identity, not saved here.",
                    )}
                  </p>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label={tx("Backend")}>
                    <select
                      value={listenerAdminConfig.persistent_storage.backend}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            backend: e.target.value,
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                    >
                      <option value="local">{tx("Local")}</option>
                      <option value="s3">{tx("S3")}</option>
                      <option value="azure_blob">
                        {tx("Azure Blob Storage")}
                      </option>
                      <option value="gcs">{tx("Google Cloud Storage")}</option>
                    </select>
                  </Field>
                  <Field label={tx("Local Base Directory")}>
                    <input
                      value={
                        listenerAdminConfig.persistent_storage.local.base_dir
                      }
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            local: {
                              ...current.persistent_storage.local,
                              base_dir: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="data/persistent"
                    />
                  </Field>
                  <Field label={tx("S3 Bucket")}>
                    <input
                      value={listenerAdminConfig.persistent_storage.s3.bucket}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            s3: {
                              ...current.persistent_storage.s3,
                              bucket: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="tukuyomi-runtime"
                    />
                  </Field>
                  <Field label={tx("S3 Region")}>
                    <input
                      value={listenerAdminConfig.persistent_storage.s3.region}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            s3: {
                              ...current.persistent_storage.s3,
                              region: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="ap-northeast-1"
                    />
                  </Field>
                  <Field label={tx("S3 Endpoint")}>
                    <input
                      value={listenerAdminConfig.persistent_storage.s3.endpoint}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            s3: {
                              ...current.persistent_storage.s3,
                              endpoint: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="https://s3.example.com"
                    />
                  </Field>
                  <Field label={tx("S3 Prefix")}>
                    <input
                      value={listenerAdminConfig.persistent_storage.s3.prefix}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            s3: {
                              ...current.persistent_storage.s3,
                              prefix: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="prod"
                    />
                  </Field>
                  <Field label={tx("Azure Account Name")}>
                    <input
                      value={
                        listenerAdminConfig.persistent_storage.azure_blob
                          .account_name
                      }
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            azure_blob: {
                              ...current.persistent_storage.azure_blob,
                              account_name: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="tukuyomistorage"
                    />
                  </Field>
                  <Field label={tx("Azure Container")}>
                    <input
                      value={
                        listenerAdminConfig.persistent_storage.azure_blob
                          .container
                      }
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            azure_blob: {
                              ...current.persistent_storage.azure_blob,
                              container: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="runtime"
                    />
                  </Field>
                  <Field label={tx("Azure Endpoint")}>
                    <input
                      value={
                        listenerAdminConfig.persistent_storage.azure_blob
                          .endpoint
                      }
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            azure_blob: {
                              ...current.persistent_storage.azure_blob,
                              endpoint: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="https://account.blob.core.windows.net"
                    />
                  </Field>
                  <Field label={tx("Azure Prefix")}>
                    <input
                      value={
                        listenerAdminConfig.persistent_storage.azure_blob.prefix
                      }
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            azure_blob: {
                              ...current.persistent_storage.azure_blob,
                              prefix: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="prod"
                    />
                  </Field>
                  <Field label={tx("GCS Bucket")}>
                    <input
                      value={listenerAdminConfig.persistent_storage.gcs.bucket}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            gcs: {
                              ...current.persistent_storage.gcs,
                              bucket: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="tukuyomi-runtime"
                    />
                  </Field>
                  <Field label={tx("GCS Prefix")}>
                    <input
                      value={listenerAdminConfig.persistent_storage.gcs.prefix}
                      onChange={(e) =>
                        setListenerAdminConfig((current) => ({
                          ...current,
                          persistent_storage: {
                            ...current.persistent_storage,
                            gcs: {
                              ...current.persistent_storage.gcs,
                              prefix: e.target.value,
                            },
                          },
                        }))
                      }
                      className="w-full rounded border border-neutral-200 bg-white"
                      placeholder="prod"
                    />
                  </Field>
                </div>

                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={
                      listenerAdminConfig.persistent_storage.s3.force_path_style
                    }
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        persistent_storage: {
                          ...current.persistent_storage,
                          s3: {
                            ...current.persistent_storage.s3,
                            force_path_style: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Use S3 path-style addressing")}
                </label>
              </section>
            </div>

            <section className="rounded-xl border border-neutral-200 bg-neutral-50 p-4 space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="text-sm font-medium">{tx("IoT / Edge Mode")}</div>
                  <p className="text-xs text-neutral-500">
                    {tx("Enable this only for IoT deployments that need edge-only request controls such as device authentication. Web/VPS deployments should leave it off.")}
                  </p>
                </div>
                <span className={`rounded px-2 py-1 text-xs ${listenerAdminConfig.edge.enabled ? "bg-green-100 text-green-800" : "bg-neutral-100 text-neutral-700"}`}>
                  {listenerAdminConfig.edge.enabled ? tx("IoT ON") : tx("IoT OFF")}
                </span>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="flex items-center gap-2 rounded border border-neutral-200 bg-white px-3 py-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.edge.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        edge: {
                          ...current.edge,
                          enabled: e.target.checked,
                        },
                      }))
                    }
                    disabled={readOnly || configSaving}
                  />
                  {tx("Enable IoT / Edge mode")}
                </label>
                <label className="flex items-center gap-2 rounded border border-neutral-200 bg-white px-3 py-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.edge.device_auth.enabled}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        edge: {
                          ...current.edge,
                          device_auth: {
                            ...current.edge.device_auth,
                            enabled: e.target.checked,
                          },
                        },
                      }))
                    }
                    disabled={readOnly || configSaving}
                  />
                  {tx("Enable device authentication when IoT mode is on")}
                </label>
              </div>
              <p className="text-xs text-neutral-500">
                {tx("The left menu shows IoT ON only after the running process has loaded edge.enabled=true. Save and restart to apply this startup setting.")}
              </p>
            </section>

            <section className="rounded-xl border border-neutral-200 bg-neutral-50 p-4 space-y-3">
              <div>
                <div className="text-sm font-medium">{tx("Observability")}</div>
                <p className="text-xs text-neutral-500">
                  {tx(
                    "Tracing exporter settings loaded at startup. When tracing is enabled, service name and OTLP endpoint are required.",
                  )}
                </p>
              </div>

              <label className="flex items-center gap-2 text-xs text-neutral-700">
                <input
                  type="checkbox"
                  checked={listenerAdminConfig.observability.request_log.query_values}
                  onChange={(e) =>
                    setListenerAdminConfig((current) => ({
                      ...current,
                      observability: {
                        ...current.observability,
                        request_log: {
                          ...current.observability.request_log,
                          query_values: e.target.checked,
                        },
                      },
                    }))
                  }
                />
                {tx("Keep the values of query parameters in logs and events")}
              </label>
              <label className="flex items-center gap-2 text-xs text-neutral-700">
                <input
                  type="checkbox"
                  checked={listenerAdminConfig.observability.request_log.matched_values}
                  onChange={(e) =>
                    setListenerAdminConfig((current) => ({
                      ...current,
                      observability: {
                        ...current.observability,
                        request_log: {
                          ...current.observability.request_log,
                          matched_values: e.target.checked,
                        },
                      },
                    }))
                  }
                />
                {tx("Keep the text that a WAF rule matched in logs and events")}
              </label>
              <p className="text-xs text-neutral-500">
                {tx(
                  "Query values and matched text can hold passwords, tokens and personal data. Without query values the logs still show the parameter names. The false positive tuning uses the matched text.",
                )}
              </p>

              <label className="flex items-center gap-2 text-xs text-neutral-700">
                <input
                  type="checkbox"
                  checked={listenerAdminConfig.observability.tracing.enabled}
                  onChange={(e) =>
                    setListenerAdminConfig((current) => ({
                      ...current,
                      observability: {
                        ...current.observability,
                        tracing: {
                          ...current.observability.tracing,
                          enabled: e.target.checked,
                        },
                      },
                    }))
                  }
                />
                {tx("Enable tracing")}
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={tx("Tracing Service Name")}>
                  <input
                    value={
                      listenerAdminConfig.observability.tracing.service_name
                    }
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        observability: {
                          ...current.observability,
                          tracing: {
                            ...current.observability.tracing,
                            service_name: e.target.value,
                          },
                        },
                      }))
                    }
                    className="w-full rounded border border-neutral-200 bg-white"
                    placeholder="tukuyomi"
                  />
                </Field>
                <Field label={tx("OTLP Endpoint")}>
                  <input
                    value={
                      listenerAdminConfig.observability.tracing.otlp_endpoint
                    }
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        observability: {
                          ...current.observability,
                          tracing: {
                            ...current.observability.tracing,
                            otlp_endpoint: e.target.value,
                          },
                        },
                      }))
                    }
                    className="w-full rounded border border-neutral-200 bg-white"
                    placeholder="http://otel-collector:4318"
                  />
                </Field>
                <FloatField
                  label={tx("Tracing Sample Ratio")}
                  value={listenerAdminConfig.observability.tracing.sample_ratio}
                  onChange={(value) =>
                    setListenerAdminConfig((current) => ({
                      ...current,
                      observability: {
                        ...current.observability,
                        tracing: {
                          ...current.observability.tracing,
                          sample_ratio: value,
                        },
                      },
                    }))
                  }
                />
                <label className="flex items-center gap-2 text-xs text-neutral-700">
                  <input
                    type="checkbox"
                    checked={listenerAdminConfig.observability.tracing.insecure}
                    onChange={(e) =>
                      setListenerAdminConfig((current) => ({
                        ...current,
                        observability: {
                          ...current.observability,
                          tracing: {
                            ...current.observability.tracing,
                            insecure: e.target.checked,
                          },
                        },
                      }))
                    }
                  />
                  {tx("Use insecure OTLP transport")}
                </label>
              </div>
            </section>

            <section className="rounded-xl border border-neutral-200 bg-white p-4 space-y-3">
              <div>
                <div className="text-sm font-medium">
                  {tx("Secret-backed Values")}
                </div>
                <p className="text-xs text-neutral-500">
                  {tx(
                    "Sensitive fields are not exposed here as plain text. This panel shows whether they are configured and any safe key identifiers we can disclose.",
                  )}
                </p>
              </div>
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3 text-xs">
                <SecretMetric
                  label={tx("Admin Session Secret")}
                  configured={secretStatus.admin_session_secret_configured}
                />
                <SecretMetric
                  label={tx("Storage DB DSN")}
                  configured={secretStatus.storage_db_dsn_configured}
                />
                <SecretMetric
                  label={tx("FP Tuner API Key")}
                  configured={secretStatus.fp_tuner_api_key_configured}
                />
                <RuntimeMetric
                  label={tx("Security Audit Key Source")}
                  value={secretStatus.security_audit_key_source}
                />
                <RuntimeMetric
                  label={tx("Security Audit Encryption Key ID")}
                  value={secretStatus.security_audit_encryption_key_id}
                />
                <SecretMetric
                  label={tx("Security Audit Encryption Key")}
                  configured={
                    secretStatus.security_audit_encryption_key_configured
                  }
                />
                <RuntimeMetric
                  label={tx("Security Audit HMAC Key ID")}
                  value={secretStatus.security_audit_hmac_key_id}
                />
                <SecretMetric
                  label={tx("Security Audit HMAC Key")}
                  configured={secretStatus.security_audit_hmac_key_configured}
                />
              </div>
            </section>

            <section className="rounded-xl border border-neutral-200 bg-white p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-sm font-medium">
                    {tx("Advanced Config")}
                  </div>
                  <p className="text-xs text-neutral-500">
                    {tx(
                      "Paths, fp-tuner, rollback history, and CRS defaults are advanced operator settings. Expand only when you intend to edit dangerous product-wide values.",
                    )}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setShowAdvanced((current) => !current)}
                >
                  {showAdvanced
                    ? tx("Hide advanced config")
                    : tx("Show advanced config")}
                </button>
              </div>

              {showAdvanced ? (
                <div className="space-y-4">
                  <div className="rounded border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                    {tx(
                      "Advanced paths are grouped by runtime behavior. DB-backed runtime treats most JSON paths as seed/import inputs, not live file storage. Validate before save and restart after changes.",
                    )}
                  </div>

                  <div className="grid gap-4 xl:grid-cols-2">
                    <div className="space-y-4">
                      <section className="rounded border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                        <div>
                          <div className="text-sm font-medium">
                            {tx("Runtime File Outputs")}
                          </div>
                          <p className="text-xs text-neutral-500">
                            {tx(
                              "These paths still receive runtime file output after startup.",
                            )}
                          </p>
                        </div>
                        <div className="grid gap-3 sm:grid-cols-2">
                          {renderPathField(
                            "security_audit_file",
                            "Security Audit File",
                          )}
                          {renderPathField(
                            "security_audit_blob_dir",
                            "Security Audit Blob Dir",
                          )}
                        </div>
                      </section>

                      <section className="rounded border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                        <div>
                          <div className="text-sm font-medium">
                            {tx("DB Seed / Import Paths")}
                          </div>
                          <p className="text-xs text-neutral-500">
                            {tx(
                              "Used when bootstrap or import needs a filesystem seed. DB remains the live source after initialization.",
                            )}
                          </p>
                        </div>
                        <div className="grid gap-3 sm:grid-cols-2">
                          {renderPathField(
                            "proxy_config_file",
                            "Proxy Seed File",
                          )}
                          {renderPathField(
                            "site_config_file",
                            "Site Seed File",
                          )}
                          {renderPathField(
                            "tls_binding_config_file",
                            "TLS Binding Seed File",
                          )}
                          {renderPathField(
                            "php_runtime_inventory_file",
                            "PHP Runtime Inventory Seed File",
                          )}
                          {renderPathField(
                            "psgi_runtime_inventory_file",
                            "PSGI Runtime Inventory Seed File",
                          )}
                          {renderPathField(
                            "vhost_config_file",
                            "Runtime Apps Seed File",
                          )}
                          {renderPathField(
                            "scheduled_task_config_file",
                            "Scheduled Task Seed File",
                          )}
                          {renderPathField(
                            "cache_rules_file",
                            "Cache Rules Seed File",
                          )}
                          {renderPathField(
                            "cache_store_file",
                            "Cache Store Seed File",
                          )}
                          {renderPathField(
                            "upstream_runtime_file",
                            "Upstream Runtime Seed File",
                          )}
                          {renderPathField("bypass_file", "Bypass Seed File")}
                          {renderPathField(
                            "country_block_file",
                            "Country Block Seed File",
                          )}
                          {renderPathField(
                            "rate_limit_file",
                            "Rate Limit Seed File",
                          )}
                          {renderPathField(
                            "bot_defense_file",
                            "Bot Defense Seed File",
                          )}
                          {renderPathField(
                            "semantic_file",
                            "Semantic Seed File",
                          )}
                          {renderPathField(
                            "notification_file",
                            "Notification Seed File",
                          )}
                          {renderPathField(
                            "ip_reputation_file",
                            "IP Reputation Seed File",
                          )}
                          {renderPathField(
                            "crs_disabled_file",
                            "CRS Disabled Seed File",
                          )}
                        </div>
                      </section>

                      <section className="rounded border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                        <div>
                          <div className="text-sm font-medium">
                            {tx("WAF Asset References")}
                          </div>
                          <p className="text-xs text-neutral-500">
                            {tx(
                              "Logical references resolved against DB-backed WAF rule assets.",
                            )}
                          </p>
                        </div>
                        <div className="grid gap-3 sm:grid-cols-2">
                          {renderPathField("rules_file", "Base Rule Asset")}
                          {renderPathField(
                            "override_rules_dir",
                            "Bypass Extra Rule Reference Prefix",
                          )}
                          {renderPathField("crs_setup_file", "CRS Setup Asset")}
                          {renderPathField(
                            "crs_rules_dir",
                            "CRS Rules Asset Prefix",
                          )}
                        </div>
                      </section>
                    </div>

                    <div className="space-y-4">
                      <section className="rounded border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                        <div className="text-sm font-medium">
                          {tx("Request Body Inspection")}
                        </div>
                        <div className="grid gap-3 sm:grid-cols-2">
                          <Field label={tx("Mode")}>
                            <select
                              value={listenerAdminConfig.waf.request_body.mode}
                              onChange={(event) => {
                                const nextMode = event.target.value;
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  waf: {
                                    ...current.waf,
                                    request_body: {
                                      ...current.waf.request_body,
                                      mode: nextMode,
                                    },
                                  },
                                }));
                              }}
                              disabled={readOnly || configSaving}
                              className="w-full rounded border border-neutral-300 bg-white text-neutral-900 disabled:bg-neutral-100 disabled:text-neutral-500"
                            >
                              <option value="enforce">{tx("Inspect and block")}</option>
                              <option value="detect">{tx("Detect only")}</option>
                              <option value="off">{tx("Do not inspect")}</option>
                            </select>
                            <p className="mt-1 text-[11px] text-neutral-500">
                              {tx(
                                "Inspects form, multipart, JSON, and XML request bodies. Detect only logs body-based blocks without stopping requests; use it, a bypass entry, or rule exclusions for false positives before turning inspection off.",
                              )}
                            </p>
                            {listenerAdminConfig.waf.request_body.mode === "off" ? (
                              <p className="mt-1 text-[11px] text-amber-700">
                                {tx(
                                  "Request bodies are not inspected. Attacks in forms, JSON, XML, and uploads reach upstreams unchecked.",
                                )}
                              </p>
                            ) : null}
                          </Field>
                          <NumberField
                            label={tx("Body Inspection Limit (bytes)")}
                            value={
                              listenerAdminConfig.waf.request_body.inspect_limit_bytes
                            }
                            onChange={(value) =>
                              setListenerAdminConfig((current) => ({
                                ...current,
                                waf: {
                                  ...current.waf,
                                  request_body: {
                                    ...current.waf.request_body,
                                    inspect_limit_bytes: value,
                                  },
                                },
                              }))
                            }
                          />
                          <Field label={tx("Oversized Request Bodies")}>
                            <select
                              value={listenerAdminConfig.waf.request_body.oversize_action}
                              onChange={(event) => {
                                const nextAction = event.target.value;
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  waf: {
                                    ...current.waf,
                                    request_body: {
                                      ...current.waf.request_body,
                                      oversize_action: nextAction,
                                    },
                                  },
                                }));
                              }}
                              disabled={readOnly || configSaving}
                              className="w-full rounded border border-neutral-300 bg-white text-neutral-900 disabled:bg-neutral-100 disabled:text-neutral-500"
                            >
                              <option value="inspect_prefix">{tx("Inspect prefix, then pass")}</option>
                              <option value="reject">{tx("Reject (413)")}</option>
                            </select>
                            <p className="mt-1 text-[11px] text-neutral-500">
                              {tx(
                                "Bodies larger than the limit are inspected up to the limit. Rejecting them also stops large uploads.",
                              )}
                            </p>
                          </Field>
                        </div>
                      </section>

                      <section className="rounded border border-neutral-200 bg-neutral-50 p-4 space-y-3">
                        <div className="text-sm font-medium">
                          {tx("CRS, Rollback, and FP Tuner")}
                        </div>
                        <div className="grid gap-3 sm:grid-cols-2">
                          <Field label={tx("WAF Engine")}>
                            <select
                              value={
                                listenerAdminConfig.waf.engine.mode || "coraza"
                              }
                              onChange={(event) => {
                                const nextMode = event.target.value;
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  waf: {
                                    ...current.waf,
                                    engine: {
                                      ...current.waf.engine,
                                      mode: nextMode,
                                    },
                                  },
                                }));
                              }}
                              disabled={readOnly || configSaving}
                              className="w-full rounded border border-neutral-300 bg-white text-neutral-900 disabled:bg-neutral-100 disabled:text-neutral-500"
                            >
                              {wafEngineModes.map((engine) => (
                                <option key={engine.mode} value={engine.mode} disabled={!engine.available}>
                                  {engine.label || engine.mode}
                                  {engine.available ? "" : ` (${tx("unavailable")})`}
                                </option>
                              ))}
                            </select>
                            <p className="mt-1 text-[11px] text-neutral-500">
                              {tx(
                                "Select a registered WAF engine. Unavailable engines are shown for planning but cannot be saved in this build.",
                              )}
                            </p>
                            {!selectedWAFEngine?.available && selectedWAFEngine?.reason ? (
                              <p className="mt-1 text-[11px] text-amber-700">
                                {tx("Unavailable")}: {selectedWAFEngine.reason}
                              </p>
                            ) : null}
                          </Field>
                          <NumberField
                            label={tx("Proxy Rollback History Size")}
                            value={
                              listenerAdminConfig.proxy.rollback_history_size
                            }
                            onChange={(value) =>
                              setListenerAdminConfig((current) => ({
                                ...current,
                                proxy: {
                                  ...current.proxy,
                                  rollback_history_size: value,
                                },
                              }))
                            }
                          />
                          <label className="flex items-center gap-2 text-xs text-neutral-700">
                            <input
                              type="checkbox"
                              checked={listenerAdminConfig.crs.enable}
                              onChange={(e) =>
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  crs: {
                                    ...current.crs,
                                    enable: e.target.checked,
                                  },
                                }))
                              }
                            />
                            {tx("Enable CRS by default")}
                          </label>
                          <Field label={tx("FP Tuner Provider")}>
                            <select
                              value={listenerAdminConfig.fp_tuner.provider}
                              onChange={(e) => {
                                // These values belong to one provider. The saved
                                // one gets its own back.
                                const provider = e.target.value;
                                const saved = serverConfig.fp_tuner;
                                const values =
                                  provider === saved.provider
                                    ? saved
                                    : { endpoint: "", api_key: "", model: "", effort: "" };
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  fp_tuner: {
                                    ...current.fp_tuner,
                                    provider,
                                    endpoint: values.endpoint,
                                    api_key: values.api_key,
                                    model: values.model,
                                    effort: values.effort,
                                  },
                                }));
                              }}
                              className="w-full rounded border border-neutral-200 bg-white"
                            >
                              <option value="http">{tx("HTTP endpoint (bridge)")}</option>
                              <option value="openai">OpenAI</option>
                              <option value="claude">Claude</option>
                            </select>
                          </Field>
                          <Field
                            label={tx("FP Tuner API Key")}
                            hint={tx("Stored secrets are shown as [redacted]. Leave the value to keep the secret, or enter a new one.")}
                          >
                            <input
                              type="password"
                              autoComplete="new-password"
                              onFocus={(e) => e.currentTarget.select()}
                              value={listenerAdminConfig.fp_tuner.api_key}
                              onChange={(e) =>
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  fp_tuner: {
                                    ...current.fp_tuner,
                                    api_key: e.target.value,
                                  },
                                }))
                              }
                              className="w-full rounded border border-neutral-200 bg-white"
                            />
                          </Field>
                          <Field
                            label={tx("FP Tuner Endpoint")}
                            hint={
                              listenerAdminConfig.fp_tuner.provider === "http"
                                ? undefined
                                : tx("Leave blank for the official API. Set the full URL only for a compatible server.")
                            }
                          >
                            <input
                              value={listenerAdminConfig.fp_tuner.endpoint}
                              onChange={(e) =>
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  fp_tuner: {
                                    ...current.fp_tuner,
                                    endpoint: e.target.value,
                                  },
                                }))
                              }
                              className="w-full rounded border border-neutral-200 bg-white"
                            />
                          </Field>
                          <Field label={tx("FP Tuner Model")}>
                            <input
                              value={listenerAdminConfig.fp_tuner.model}
                              placeholder={
                                { openai: "gpt-6.2-sol", claude: "claude-sonnet-5-6" }[
                                  listenerAdminConfig.fp_tuner.provider
                                ] ?? ""
                              }
                              onChange={(e) =>
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  fp_tuner: {
                                    ...current.fp_tuner,
                                    model: e.target.value,
                                  },
                                }))
                              }
                              className="w-full rounded border border-neutral-200 bg-white"
                            />
                          </Field>
                          <Field
                            label={tx("FP Tuner Effort")}
                            hint={tx("How much the model reasons, such as low, medium or high. The levels differ by model. Leave blank for the default of the model.")}
                          >
                            <input
                              value={listenerAdminConfig.fp_tuner.effort}
                              onChange={(e) =>
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  fp_tuner: {
                                    ...current.fp_tuner,
                                    effort: e.target.value,
                                  },
                                }))
                              }
                              className="w-full rounded border border-neutral-200 bg-white"
                            />
                          </Field>
                          <NumberField
                            label={tx("FP Tuner Timeout Seconds")}
                            value={listenerAdminConfig.fp_tuner.timeout_sec}
                            onChange={(value) =>
                              setListenerAdminConfig((current) => ({
                                ...current,
                                fp_tuner: {
                                  ...current.fp_tuner,
                                  timeout_sec: value,
                                },
                              }))
                            }
                          />
                          <Field label={tx("FP Tuner Audit File")}>
                            <input
                              value={listenerAdminConfig.fp_tuner.audit_file}
                              onChange={(e) =>
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  fp_tuner: {
                                    ...current.fp_tuner,
                                    audit_file: e.target.value,
                                  },
                                }))
                              }
                              className="w-full rounded border border-neutral-200 bg-white"
                            />
                          </Field>
                          <NumberField
                            label={tx("FP Tuner Approval TTL Seconds")}
                            value={listenerAdminConfig.fp_tuner.approval_ttl_sec}
                            onChange={(value) =>
                              setListenerAdminConfig((current) => ({
                                ...current,
                                fp_tuner: {
                                  ...current.fp_tuner,
                                  approval_ttl_sec: value,
                                },
                              }))
                            }
                          />
                          <label className="flex items-center gap-2 text-xs text-neutral-700">
                            <input
                              type="checkbox"
                              checked={
                                listenerAdminConfig.fp_tuner.require_approval
                              }
                              onChange={(e) =>
                                setListenerAdminConfig((current) => ({
                                  ...current,
                                  fp_tuner: {
                                    ...current.fp_tuner,
                                    require_approval: e.target.checked,
                                  },
                                }))
                              }
                            />
                            {tx("Require FP Tuner approval")}
                          </label>
                          <div className="space-y-1">
                            <label className="flex items-center gap-2 text-xs text-neutral-700">
                              <input
                                type="checkbox"
                                aria-describedby="fp-tuner-center-hint"
                                checked={
                                  listenerAdminConfig.fp_tuner.center_enabled
                                }
                                onChange={(e) =>
                                  setListenerAdminConfig((current) => ({
                                    ...current,
                                    fp_tuner: {
                                      ...current.fp_tuner,
                                      center_enabled: e.target.checked,
                                    },
                                  }))
                                }
                              />
                              {tx("Send WAF blocks to Center")}
                            </label>
                            <div id="fp-tuner-center-hint" className="text-xs text-neutral-500">
                              {tx("Sends the recent blocks with host, path, method, rule, variable and an example value. Common forms of passwords, tokens, email and IP addresses, card and phone numbers are masked. Operators of Center can then also ask this Gateway for proposals and have it apply an exclusion that they approve. After you turn this off and restart the Gateway, it removes the blocks from Center.")}
                            </div>
                          </div>
                        </div>
                      </section>
                    </div>
                  </div>
                </div>
              ) : null}
            </section>

            {runtime ? (
              <section className="rounded-xl border border-neutral-200 bg-white p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-sm font-medium">
                    {tx("Current Runtime Snapshot")}
                  </div>
                  <span className="text-xs text-neutral-500">
                    {tx("Loaded by the running process before restart")}
                  </span>
                </div>
                {driftItems.length > 0 ? (
                  <div className="rounded border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                    {tx(
                      "Configured values differ from the current runtime until restart: {items}",
                      {
                        items: driftItems.join(", "),
                      },
                    )}
                  </div>
                ) : null}
                <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3 text-xs">
                  <RuntimeMetric
                    label={tx("Current Listen Address")}
                    value={runtime.listen_addr}
                  />
                  <RuntimeMetric
                    label={tx("Current API Base Path")}
                    value={runtime.api_base_path}
                  />
                  <RuntimeMetric
                    label={tx("Current UI Base Path")}
                    value={runtime.ui_base_path}
                  />
                  <RuntimeMetric
                    label={tx("Current Admin Listen Address")}
                    value={runtime.admin_listen_addr}
                  />
                  <RuntimeMetric
                    label={tx("Current Public PROXY Protocol")}
                    value={String(runtime.server_proxy_protocol_enabled ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current Forwarded Client IP")}
                    value={String(runtime.server_forwarded_client_ip_enabled ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current Admin PROXY Protocol")}
                    value={String(runtime.admin_proxy_protocol_enabled ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current TLS")}
                    value={String(runtime.server_tls_enabled ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current TLS Source")}
                    value={runtime.server_tls_source}
                  />
                  <RuntimeMetric
                    label={tx("Current HTTP/2 Advertised")}
                    value={String(runtime.server_http2_advertised ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current HTTP/3 Advertised")}
                    value={String(runtime.server_http3_advertised ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current GOMAXPROCS")}
                    value={runtime.runtime_gomaxprocs}
                  />
                  <RuntimeMetric
                    label={tx("Current Memory Limit MB")}
                    value={runtime.runtime_memory_limit_mb}
                  />
                  <RuntimeMetric
                    label={tx("Current Graceful Shutdown Timeout Seconds")}
                    value={runtime.server_graceful_shutdown_timeout_sec}
                  />
                  <RuntimeMetric
                    label={tx("Current Max Concurrent Requests")}
                    value={runtime.server_max_concurrent_requests}
                  />
                  <RuntimeMetric
                    label={tx("Current Max Queued Requests")}
                    value={runtime.server_max_queued_requests}
                  />
                  <RuntimeMetric
                    label={tx("Current Max Concurrent Proxy")}
                    value={runtime.server_max_concurrent_proxy_requests}
                  />
                  <RuntimeMetric
                    label={tx("Current Max Queued Proxy")}
                    value={runtime.server_max_queued_proxy_requests}
                  />
                  <RuntimeMetric
                    label={tx("Current WAF Engine")}
                    value={runtime.waf_engine_mode}
                  />
                  <RuntimeMetric
                    label={tx("Current Request Body Inspection")}
                    value={runtime.waf_request_body_mode}
                  />
                  <RuntimeMetric
                    label={tx("Current External Mode")}
                    value={runtime.admin_external_mode}
                  />
                  <RuntimeMetric
                    label={tx("Current Read Only")}
                    value={String(runtime.admin_read_only ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current Admin Rate Limit")}
                    value={String(runtime.admin_rate_limit_enabled ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current DB Driver")}
                    value={runtime.storage_db_driver}
                  />
                  <RuntimeMetric
                    label={tx("Current DB Path")}
                    value={runtime.storage_db_path}
                  />
                  <RuntimeMetric
                    label={tx("Current Tracing")}
                    value={String(runtime.tracing_enabled ?? "-")}
                  />
                  <RuntimeMetric
                    label={tx("Current Tracing Service")}
                    value={runtime.tracing_service_name}
                  />
                  <RuntimeMetric
                    label={tx("Current OTLP Endpoint")}
                    value={runtime.tracing_otlp_endpoint}
                  />
                </div>
              </section>
            ) : null}
          </>
        )}
      </section>

      <section className="rounded-xl border border-neutral-200 bg-white p-4 space-y-3">
        <div className="space-y-2">
          <div className="text-sm font-medium">
            {tx("Verification Manifest")}
          </div>
          <p className="text-xs text-neutral-600">
            {tx(
              "Export the current verify manifest scaffold for external WAF test runners before running browser and attack scenarios.",
            )}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onDownloadManifest}
              disabled={manifestDownloading}
            >
              {manifestDownloading
                ? tx("Downloading...")
                : tx("Download Verify Manifest")}
            </button>
          </div>
        </div>

        <hr className="border-neutral-200" />

        <p className="text-xs text-neutral-600">
          {tx(
            "Browser access now uses a signed admin session cookie. Sign in once on the login page, then use this panel to verify the current session. Audit records carry the name of the signed-in user.",
          )}
        </p>

        <button
          type="button"
          onClick={onVerify}
          disabled={checking || !session.authenticated}
        >
          {checking ? tx("Verifying...") : tx("Verify Session")}
        </button>

        {helperNotice ? (
          <div className="rounded border border-green-300 bg-green-50 px-3 py-2 text-xs text-green-900">
            {helperNotice}
          </div>
        ) : null}
        {helperError ? (
          <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-900">
            {helperError}
          </div>
        ) : null}
      </section>
    </div>
  );
}

function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <label className="block space-y-1">
      <span className="block text-xs text-neutral-600">{label}</span>
      {children}
      {hint ? <span className="block text-xs text-neutral-500">{hint}</span> : null}
    </label>
  );
}

function NumberField({
  label,
  value,
  onChange,
  hint,
}: {
  label: string;
  value: number;
  onChange: (value: number) => void;
  hint?: string;
}) {
  return (
    <Field label={label}>
      <input
        type="number"
        value={Number.isFinite(value) ? value : 0}
        onChange={(e) => onChange(Number(e.target.value || "0"))}
        className="w-full rounded border border-neutral-200 bg-white"
      />
      {hint ? (
        <div className="mt-1 text-xs text-neutral-500">{hint}</div>
      ) : null}
    </Field>
  );
}

function FloatField({
  label,
  value,
  onChange,
}: {
  label: string;
  value: number;
  onChange: (value: number) => void;
}) {
  return (
    <Field label={label}>
      <input
        type="number"
        step="0.1"
        min="0"
        max="1"
        value={Number.isFinite(value) ? value : 0}
        onChange={(e) => onChange(Number(e.target.value || "0"))}
        className="w-full rounded border border-neutral-200 bg-white"
      />
    </Field>
  );
}

function SecretMetric({
  label,
  configured,
}: {
  label: string;
  configured: boolean | undefined;
}) {
  return (
    <div className="rounded border border-neutral-200 bg-neutral-50 px-3 py-2">
      <div className="text-xs text-neutral-500">{label}</div>
      <div className="mt-1 font-mono text-xs">
        {configured ? "configured" : "not configured"}
      </div>
    </div>
  );
}

function RuntimeMetric({ label, value }: { label: string; value: unknown }) {
  return (
    <div className="rounded border border-neutral-200 bg-neutral-50 px-3 py-2">
      <div className="text-xs text-neutral-500">{label}</div>
      <div className="mt-1 font-mono text-xs">{String(value ?? "-")}</div>
    </div>
  );
}
