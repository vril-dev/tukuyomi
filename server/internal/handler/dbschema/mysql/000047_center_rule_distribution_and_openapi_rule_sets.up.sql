-- The proxy rule distribution, the WAF rule distribution and the OpenAPI rule
-- sets. SQLite and PostgreSQL create these tables in 000030-000032 and 000047;
-- a MySQL database that is already at 000046 only gets versions above it, so
-- all of them are created here. Every statement is idempotent so that a
-- database that already has some of the tables reaches the same schema.

CREATE TABLE IF NOT EXISTS center_proxy_rule_bundles (
    bundle_id BIGINT NOT NULL AUTO_INCREMENT,
    bundle_revision VARCHAR(64) NOT NULL,
    device_id VARCHAR(191) NOT NULL,
    source_config_revision VARCHAR(64) NOT NULL DEFAULT '',
    source_proxy_etag VARCHAR(256) NOT NULL DEFAULT '',
    payload_etag VARCHAR(256) NOT NULL DEFAULT '',
    payload_hash VARCHAR(64) NOT NULL,
    payload_json LONGTEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    created_by VARCHAR(191) NOT NULL DEFAULT '',
    created_at_unix BIGINT NOT NULL,
    created_at VARCHAR(64) NOT NULL,
    PRIMARY KEY (bundle_id),
    UNIQUE KEY uq_center_proxy_rule_bundles_revision (bundle_revision),
    KEY idx_center_proxy_rule_bundles_device_created (device_id, created_at_unix)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_device_proxy_rule_assignments (
    assignment_id BIGINT NOT NULL AUTO_INCREMENT,
    device_id VARCHAR(191) NOT NULL,
    bundle_revision VARCHAR(64) NOT NULL,
    base_proxy_etag VARCHAR(256) NOT NULL DEFAULT '',
    reason VARCHAR(1024) NOT NULL DEFAULT '',
    assigned_by VARCHAR(191) NOT NULL DEFAULT '',
    assigned_at_unix BIGINT NOT NULL,
    updated_at_unix BIGINT NOT NULL,
    dispatched_at_unix BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (assignment_id),
    UNIQUE KEY uq_center_device_proxy_rule_assignments_device (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_device_proxy_rule_apply_status (
    status_id BIGINT NOT NULL AUTO_INCREMENT,
    device_id VARCHAR(191) NOT NULL,
    desired_bundle_revision VARCHAR(64) NOT NULL DEFAULT '',
    local_proxy_etag VARCHAR(256) NOT NULL DEFAULT '',
    apply_state VARCHAR(32) NOT NULL DEFAULT '',
    apply_error VARCHAR(1024) NOT NULL DEFAULT '',
    last_attempt_at_unix BIGINT NOT NULL DEFAULT 0,
    updated_at_unix BIGINT NOT NULL,
    PRIMARY KEY (status_id),
    UNIQUE KEY uq_center_device_proxy_rule_apply_status_device (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_device_proxy_rule_apply_history (
    history_id BIGINT NOT NULL AUTO_INCREMENT,
    device_id VARCHAR(191) NOT NULL,
    bundle_revision VARCHAR(64) NOT NULL,
    local_proxy_etag VARCHAR(256) NOT NULL DEFAULT '',
    apply_state VARCHAR(32) NOT NULL DEFAULT '',
    apply_error VARCHAR(1024) NOT NULL DEFAULT '',
    last_attempt_at_unix BIGINT NOT NULL DEFAULT 0,
    applied_at_unix BIGINT NOT NULL DEFAULT 0,
    updated_at_unix BIGINT NOT NULL,
    PRIMARY KEY (history_id),
    UNIQUE KEY uq_center_device_proxy_rule_apply_history_device_revision (device_id, bundle_revision),
    KEY idx_center_device_proxy_rule_apply_history_device_updated (device_id, updated_at_unix)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_device_waf_rule_assignments (
    assignment_id BIGINT NOT NULL AUTO_INCREMENT,
    device_id VARCHAR(191) NOT NULL,
    bundle_revision VARCHAR(64) NOT NULL,
    base_bundle_revision VARCHAR(64) NOT NULL DEFAULT '',
    reason VARCHAR(1024) NOT NULL DEFAULT '',
    assigned_by VARCHAR(191) NOT NULL DEFAULT '',
    assigned_at_unix BIGINT NOT NULL,
    updated_at_unix BIGINT NOT NULL,
    dispatched_at_unix BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (assignment_id),
    UNIQUE KEY uq_center_device_waf_rule_assignments_device (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_device_waf_rule_apply_status (
    status_id BIGINT NOT NULL AUTO_INCREMENT,
    device_id VARCHAR(191) NOT NULL,
    desired_bundle_revision VARCHAR(64) NOT NULL DEFAULT '',
    local_bundle_revision VARCHAR(64) NOT NULL DEFAULT '',
    apply_state VARCHAR(32) NOT NULL DEFAULT '',
    apply_error VARCHAR(1024) NOT NULL DEFAULT '',
    last_attempt_at_unix BIGINT NOT NULL DEFAULT 0,
    updated_at_unix BIGINT NOT NULL,
    PRIMARY KEY (status_id),
    UNIQUE KEY uq_center_device_waf_rule_apply_status_device (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_device_waf_rule_apply_history (
    history_id BIGINT NOT NULL AUTO_INCREMENT,
    device_id VARCHAR(191) NOT NULL,
    bundle_revision VARCHAR(64) NOT NULL,
    local_bundle_revision VARCHAR(64) NOT NULL DEFAULT '',
    apply_state VARCHAR(32) NOT NULL DEFAULT '',
    apply_error VARCHAR(1024) NOT NULL DEFAULT '',
    last_attempt_at_unix BIGINT NOT NULL DEFAULT 0,
    applied_at_unix BIGINT NOT NULL DEFAULT 0,
    updated_at_unix BIGINT NOT NULL,
    PRIMARY KEY (history_id),
    UNIQUE KEY uq_center_device_waf_rule_apply_history_device_revision (device_id, bundle_revision),
    KEY idx_center_device_waf_rule_apply_history_device_updated (device_id, updated_at_unix)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_openapi_rule_sets (
    rule_set_id BIGINT NOT NULL AUTO_INCREMENT,
    name VARCHAR(64) NOT NULL,
    current_revision_id BIGINT NOT NULL DEFAULT 0,
    created_by VARCHAR(191) NOT NULL DEFAULT '',
    created_at_unix BIGINT NOT NULL,
    updated_at_unix BIGINT NOT NULL,
    PRIMARY KEY (rule_set_id),
    UNIQUE KEY uq_center_openapi_rule_sets_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_openapi_rule_set_revisions (
    revision_id BIGINT NOT NULL AUTO_INCREMENT,
    rule_set_id BIGINT NOT NULL,
    change_kind VARCHAR(32) NOT NULL DEFAULT '',
    source_sha256 VARCHAR(64) NOT NULL,
    main_file TEXT NOT NULL,
    source_files LONGBLOB NOT NULL,
    overrides_yaml LONGTEXT NOT NULL,
    mode VARCHAR(32) NOT NULL,
    generator_version VARCHAR(64) NOT NULL,
    ir_yaml LONGTEXT NOT NULL,
    conf_text LONGTEXT NOT NULL,
    schemas_json LONGTEXT NOT NULL,
    lock_yaml LONGTEXT NOT NULL,
    warnings_json LONGTEXT NOT NULL,
    rule_count INT NOT NULL DEFAULT 0,
    created_by VARCHAR(191) NOT NULL DEFAULT '',
    created_at_unix BIGINT NOT NULL,
    PRIMARY KEY (revision_id),
    KEY idx_center_openapi_rule_set_revisions_set (rule_set_id, revision_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS center_openapi_rule_set_deployments (
    deployment_id BIGINT NOT NULL AUTO_INCREMENT,
    rule_set_id BIGINT NOT NULL,
    device_id VARCHAR(191) NOT NULL,
    revision_id BIGINT NOT NULL,
    bundle_revision VARCHAR(64) NOT NULL,
    mode VARCHAR(32) NOT NULL,
    deployed_by VARCHAR(191) NOT NULL DEFAULT '',
    deployed_at_unix BIGINT NOT NULL,
    PRIMARY KEY (deployment_id),
    UNIQUE KEY uq_center_openapi_rule_set_deployments_set_device (rule_set_id, device_id),
    KEY idx_center_openapi_rule_set_deployments_device (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
