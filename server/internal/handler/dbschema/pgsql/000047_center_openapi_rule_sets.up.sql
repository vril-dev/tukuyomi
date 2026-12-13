CREATE TABLE IF NOT EXISTS center_openapi_rule_sets (
    rule_set_id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    current_revision_id BIGINT NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    created_at_unix BIGINT NOT NULL,
    updated_at_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS center_openapi_rule_set_revisions (
    revision_id BIGSERIAL PRIMARY KEY,
    rule_set_id BIGINT NOT NULL,
    change_kind TEXT NOT NULL DEFAULT '',
    source_sha256 TEXT NOT NULL,
    main_file TEXT NOT NULL,
    source_files BYTEA NOT NULL,
    overrides_yaml TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL,
    generator_version TEXT NOT NULL,
    ir_yaml TEXT NOT NULL,
    conf_text TEXT NOT NULL,
    schemas_json TEXT NOT NULL,
    lock_yaml TEXT NOT NULL,
    warnings_json TEXT NOT NULL,
    rule_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    created_at_unix BIGINT NOT NULL,
    FOREIGN KEY (rule_set_id) REFERENCES center_openapi_rule_sets(rule_set_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_center_openapi_rule_set_revisions_set
    ON center_openapi_rule_set_revisions(rule_set_id, revision_id);

CREATE TABLE IF NOT EXISTS center_openapi_rule_set_deployments (
    deployment_id BIGSERIAL PRIMARY KEY,
    rule_set_id BIGINT NOT NULL,
    device_id TEXT NOT NULL,
    revision_id BIGINT NOT NULL,
    bundle_revision TEXT NOT NULL,
    mode TEXT NOT NULL,
    deployed_by TEXT NOT NULL DEFAULT '',
    deployed_at_unix BIGINT NOT NULL,
    UNIQUE (rule_set_id, device_id),
    FOREIGN KEY (rule_set_id) REFERENCES center_openapi_rule_sets(rule_set_id) ON DELETE CASCADE,
    FOREIGN KEY (device_id) REFERENCES center_devices(device_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_center_openapi_rule_set_deployments_device
    ON center_openapi_rule_set_deployments(device_id);
