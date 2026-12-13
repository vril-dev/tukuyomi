import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { apiGetJson, apiPostForm, apiPostJson, apiPutJson } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

type DeviceRecord = {
  device_id: string;
  status: string;
};

type OpenAPIRuleSetDeployment = {
  rule_set_id: number;
  device_id: string;
  revision_id: number;
  bundle_revision: string;
  mode: string;
  deployed_by: string;
  deployed_at_unix: number;
  state: string;
  apply_error?: string;
};

type OpenAPIRuleSet = {
  rule_set_id: number;
  name: string;
  current_revision_id: number;
  mode: string;
  rule_count: number;
  warning_count: number;
  source_title: string;
  source_version: string;
  source_sha256: string;
  created_by: string;
  created_at_unix: number;
  updated_at_unix: number;
  deployments: OpenAPIRuleSetDeployment[];
};

type OpenAPIRuleSetFile = {
  path: string;
  size_bytes: number;
  body?: string;
};

type OpenAPIWarning = {
  at: string;
  code: string;
  applied?: number;
  message: string;
};

type OpenAPIRuleSetRevision = {
  revision_id: number;
  rule_set_id: number;
  change_kind: string;
  source_sha256: string;
  main_file: string;
  source_files: OpenAPIRuleSetFile[];
  overrides_yaml: string;
  mode: string;
  generator_version: string;
  ir_yaml: string;
  conf: string;
  schemas: OpenAPIRuleSetFile[];
  lock_yaml: string;
  warnings: OpenAPIWarning[] | null;
  rule_count: number;
  created_by: string;
  created_at_unix: number;
};

type OpenAPIRuleSetRevisionSummary = {
  revision_id: number;
  change_kind: string;
  source_sha256: string;
  mode: string;
  rule_count: number;
  warning_count: number;
  created_by: string;
  created_at_unix: number;
};

type OpenAPIRuleSetDetail = {
  rule_set: OpenAPIRuleSet;
  revision: OpenAPIRuleSetRevision;
  previous?: OpenAPIRuleSetRevisionSummary;
  conf_diff: string;
  revisions: OpenAPIRuleSetRevisionSummary[];
};

type DeployResult = {
  conf_path: string;
  conf_kind: string;
};

type PageMessage = { kind: "info" | "success" | "error"; text: string };

type PreviewTab = "rules" | "diff" | "ir" | "schemas" | "lock";

function formatUnix(value: number | undefined, locale: string) {
  if (!value) {
    return "-";
  }
  return new Date(value * 1000).toLocaleString(locale === "ja" ? "ja-JP" : "en-US");
}

function compactHash(value: string | undefined) {
  if (!value) {
    return "-";
  }
  return value.length > 14 ? `${value.slice(0, 12)}…` : value;
}

function diffLineClass(line: string) {
  if (line.startsWith("+++") || line.startsWith("---")) {
    return "openapi-diff-file";
  }
  if (line.startsWith("@@")) {
    return "openapi-diff-hunk";
  }
  if (line.startsWith("+")) {
    return "openapi-diff-add";
  }
  if (line.startsWith("-")) {
    return "openapi-diff-remove";
  }
  return "";
}

function changeLabel(kind: string, tx: (key: string) => string) {
  switch (kind) {
    case "import":
      return tx("Imported");
    case "overrides":
      return tx("Overrides changed");
    case "mode":
      return tx("Mode changed");
    default:
      return kind || "-";
  }
}

function deploymentStateClass(state: string) {
  switch (state) {
    case "applied":
      return "status-pill apply-applied";
    case "failed":
      return "status-pill apply-failed";
    case "pending":
      return "status-pill apply-applying";
    default:
      return "status-pill";
  }
}

function ruleSetPath(id: number) {
  return `/openapi-rules/${id}`;
}

function deviceWAFRulesPath(deviceID: string) {
  return `/device-approvals/devices/${encodeURIComponent(deviceID)}/waf-rules`;
}

export default function OpenAPIRulesPage() {
  const { ruleSetID = "" } = useParams();
  const navigate = useNavigate();
  const { locale, tx } = useI18n();
  const [ruleSets, setRuleSets] = useState<OpenAPIRuleSet[]>([]);
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [detail, setDetail] = useState<OpenAPIRuleSetDetail | null>(null);
  const [busy, setBusy] = useState("");
  const [listMessage, setListMessage] = useState<PageMessage | null>(null);
  const [importMessage, setImportMessage] = useState<PageMessage | null>(null);
  const [detailMessage, setDetailMessage] = useState<PageMessage | null>(null);
  const [overridesMessage, setOverridesMessage] = useState<PageMessage | null>(null);
  const [deployMessage, setDeployMessage] = useState<PageMessage | null>(null);
  const [importName, setImportName] = useState("");
  const [importMain, setImportMain] = useState("");
  const [importFiles, setImportFiles] = useState<File[]>([]);
  const [importInputKey, setImportInputKey] = useState(0);
  const [overrides, setOverrides] = useState("");
  const [previewTab, setPreviewTab] = useState<PreviewTab>("rules");
  const [selectedSchema, setSelectedSchema] = useState("");
  const [deployDeviceID, setDeployDeviceID] = useState("");
  const [deployReason, setDeployReason] = useState("");

  const selectedID = Number.parseInt(ruleSetID, 10) || 0;
  const revision = detail?.revision || null;
  const isCurrentRevision = Boolean(detail && revision && revision.revision_id === detail.rule_set.current_revision_id);
  // Switching the mode, deploying and removing reload the revision, which
  // would drop overrides that are typed but not saved.
  const overridesDirty = Boolean(isCurrentRevision && revision && overrides !== revision.overrides_yaml);
  const warnings = revision?.warnings || [];
  const approvedDevices = useMemo(() => devices.filter((device) => device.status === "approved"), [devices]);

  const loadList = useCallback(async () => {
    try {
      const data = await apiGetJson<{ rule_sets: OpenAPIRuleSet[] }>("/openapi-rule-sets");
      setRuleSets(data.rule_sets || []);
      setListMessage(null);
    } catch (err) {
      setListMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to load OpenAPI rule sets") });
    }
  }, [tx]);

  const loadDevices = useCallback(async () => {
    try {
      const data = await apiGetJson<{ devices: DeviceRecord[] }>("/devices");
      setDevices(data.devices || []);
    } catch {
      setDevices([]);
    }
  }, []);

  const loadDetail = useCallback(
    async (revisionID?: number) => {
      if (!selectedID) {
        setDetail(null);
        return;
      }
      try {
        const query = revisionID ? `?revision_id=${revisionID}` : "";
        const data = await apiGetJson<OpenAPIRuleSetDetail>(`/openapi-rule-sets/${selectedID}${query}`);
        setDetail(data);
        setOverrides(data.revision.overrides_yaml);
        setSelectedSchema(data.revision.schemas[0]?.path || "");
        setDetailMessage(null);
      } catch (err) {
        setDetail(null);
        setDetailMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to load the OpenAPI rule set") });
      }
    },
    [selectedID, tx],
  );

  useEffect(() => {
    void loadList();
    void loadDevices();
  }, [loadList, loadDevices]);

  useEffect(() => {
    setPreviewTab("rules");
    setOverridesMessage(null);
    setDeployMessage(null);
    void loadDetail();
  }, [loadDetail]);

  const showDetail = (data: OpenAPIRuleSetDetail) => {
    setDetail(data);
    setOverrides(data.revision.overrides_yaml);
    setSelectedSchema(data.revision.schemas[0]?.path || "");
  };

  const importSpec = async () => {
    if (importFiles.length === 0 || busy === "import") {
      return;
    }
    setBusy("import");
    setImportMessage(null);
    try {
      const form = new FormData();
      form.append("name", importName.trim());
      form.append("main_file", importMain.trim());
      for (const file of importFiles) {
        form.append("files", file);
        form.append("paths", file.webkitRelativePath || file.name);
      }
      const data = await apiPostForm<OpenAPIRuleSetDetail>("/openapi-rule-sets/import", form);
      setImportFiles([]);
      setImportInputKey((value) => value + 1);
      setImportMessage({
        kind: "success",
        text: tx("Imported. Revision {revision} has {rules} rules and {warnings} warnings.", {
          revision: data.revision.revision_id,
          rules: data.revision.rule_count,
          warnings: data.revision.warnings?.length || 0,
        }),
      });
      await loadList();
      if (data.rule_set.rule_set_id === selectedID) {
        showDetail(data);
      } else {
        navigate(ruleSetPath(data.rule_set.rule_set_id));
      }
    } catch (err) {
      setImportMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to import the OpenAPI description") });
    } finally {
      setBusy("");
    }
  };

  const saveOverrides = async () => {
    if (!detail || busy) {
      return;
    }
    setBusy("overrides");
    setOverridesMessage(null);
    try {
      const data = await apiPutJson<OpenAPIRuleSetDetail>(`/openapi-rule-sets/${detail.rule_set.rule_set_id}/overrides`, {
        overrides_yaml: overrides,
      });
      showDetail(data);
      await loadList();
      setOverridesMessage({ kind: "success", text: tx("Overrides saved. The rules were generated again.") });
    } catch (err) {
      setOverridesMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to save the overrides") });
    } finally {
      setBusy("");
    }
  };

  const switchMode = async (mode: "detect" | "enforce") => {
    if (!detail || busy) {
      return;
    }
    if (mode === "enforce" && !window.confirm(tx("Switch to enforce? Requests that break the description will be rejected once the rules are deployed again."))) {
      return;
    }
    setBusy("mode");
    setDeployMessage(null);
    try {
      const data = await apiPostJson<OpenAPIRuleSetDetail>(`/openapi-rule-sets/${detail.rule_set.rule_set_id}/mode`, { mode });
      showDetail(data);
      await loadList();
      setDeployMessage({
        kind: "success",
        text: tx("Mode set to {mode}. Deploy the new revision to apply it to the devices.", { mode }),
      });
    } catch (err) {
      setDeployMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to switch the mode") });
    } finally {
      setBusy("");
    }
  };

  const deploy = async () => {
    if (!detail || !revision || !deployDeviceID || busy) {
      return;
    }
    setBusy("deploy");
    setDeployMessage(null);
    try {
      const result = await apiPostJson<DeployResult>(`/openapi-rule-sets/${detail.rule_set.rule_set_id}/deployments`, {
        device_id: deployDeviceID,
        revision_id: revision.revision_id,
        reason: deployReason.trim(),
      });
      await loadDetail(isCurrentRevision ? undefined : revision.revision_id);
      await loadList();
      setDeployMessage({
        kind: "success",
        text: tx("WAF rule request queued for {device}. The rules go to {path}.", { device: deployDeviceID, path: result.conf_path }),
      });
    } catch (err) {
      setDeployMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to deploy the OpenAPI rules") });
    } finally {
      setBusy("");
    }
  };

  const removeFromDevice = async (deviceID: string) => {
    if (!detail || busy) {
      return;
    }
    if (!window.confirm(tx("Remove the OpenAPI rules from {device}?", { device: deviceID }))) {
      return;
    }
    setBusy(`remove:${deviceID}`);
    setDeployMessage(null);
    try {
      await apiPostJson(`/openapi-rule-sets/${detail.rule_set.rule_set_id}/deployments/remove`, { device_id: deviceID });
      await loadDetail(isCurrentRevision ? undefined : revision?.revision_id);
      await loadList();
      setDeployMessage({ kind: "success", text: tx("WAF rule request without the OpenAPI rules queued for {device}.", { device: deviceID }) });
    } catch (err) {
      setDeployMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to remove the OpenAPI rules") });
    } finally {
      setBusy("");
    }
  };

  const deleteRuleSet = async () => {
    if (!detail || busy) {
      return;
    }
    if (!window.confirm(tx("Delete the rule set {name} and all its revisions?", { name: detail.rule_set.name }))) {
      return;
    }
    setBusy("delete");
    setDetailMessage(null);
    try {
      await apiPostJson(`/openapi-rule-sets/${detail.rule_set.rule_set_id}/delete`, {});
      await loadList();
      navigate("/openapi-rules");
    } catch (err) {
      setDetailMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to delete the rule set") });
    } finally {
      setBusy("");
    }
  };

  const schemaBody = revision?.schemas.find((schema) => schema.path === selectedSchema)?.body || "";

  return (
    <div className="content-section rules-page openapi-rules-page">
      <div className="section-header">
        <div>
          <h2>{tx("OpenAPI Rules")}</h2>
          <p>{tx("Generate allow rules from an OpenAPI description and deploy them with the WAF rules.")}</p>
        </div>
      </div>

      <section className="device-detail-section">
        <h3>{tx("Import OpenAPI description")}</h3>
        <p className="section-subtitle">
          {tx("Upload the description in YAML or JSON (OpenAPI 3 or Swagger 2.0) with every file its $ref values point to. URLs are not fetched. Importing under an existing name adds a revision and keeps its overrides and rule IDs.")}
        </p>
        <div className="form-grid">
          <label>
            <span>{tx("Rule set name")}</span>
            <input value={importName} onChange={(event) => setImportName(event.target.value)} placeholder="device-api" />
          </label>
          <label>
            <span>{tx("Main file (when several files look like a description)")}</span>
            <input value={importMain} onChange={(event) => setImportMain(event.target.value)} placeholder="openapi.yaml" />
          </label>
        </div>
        <div className="waf-upload-row">
          <input
            key={importInputKey}
            type="file"
            multiple
            accept=".yaml,.yml,.json,application/json,application/yaml"
            onChange={(event) => setImportFiles(Array.from(event.currentTarget.files || []))}
          />
          <button
            type="button"
            className="secondary-btn"
            disabled={importFiles.length === 0 || !importName.trim() || busy === "import"}
            onClick={() => void importSpec()}
          >
            {busy === "import" ? tx("Importing...") : tx("Import")}
          </button>
        </div>
        {importMessage ? <p className={`form-message ${importMessage.kind}`}>{importMessage.text}</p> : null}
      </section>

      <section className="device-detail-section">
        <h3>{tx("Rule sets")}</h3>
        <div className="table-wrap openapi-set-table">
          <table>
            <thead>
              <tr>
                <th>{tx("Actions")}</th>
                <th>{tx("Name")}</th>
                <th>{tx("Description")}</th>
                <th>{tx("Mode")}</th>
                <th>{tx("Rules")}</th>
                <th>{tx("Warnings")}</th>
                <th>{tx("Devices")}</th>
                <th>{tx("Updated")}</th>
              </tr>
            </thead>
            <tbody>
              {ruleSets.length > 0 ? (
                ruleSets.map((set) => (
                  <tr key={set.rule_set_id}>
                    <td className="actions-cell">
                      <div className="inline-actions">
                        <Link className="button-link" to={ruleSetPath(set.rule_set_id)}>
                          {tx("Open")}
                        </Link>
                      </div>
                    </td>
                    <td>{set.name}</td>
                    <td>
                      {set.source_title || "-"}
                      {set.source_version ? <span className="table-subvalue">{set.source_version}</span> : null}
                    </td>
                    <td>{set.mode ? tx(set.mode) : "-"}</td>
                    <td>{set.rule_count}</td>
                    <td>{set.warning_count}</td>
                    <td>{set.deployments?.length || 0}</td>
                    <td>{formatUnix(set.updated_at_unix, locale)}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8}>{tx("No OpenAPI rule sets yet.")}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {listMessage ? <p className={`form-message ${listMessage.kind}`}>{listMessage.text}</p> : null}
      </section>

      {detailMessage ? <p className={`form-message ${detailMessage.kind}`}>{detailMessage.text}</p> : null}

      {detail && revision ? (
        <>
          <section className="device-detail-section">
            <div className="section-header">
              <div>
                <h3>{detail.rule_set.name}</h3>
                <p className="section-subtitle">
                  {isCurrentRevision
                    ? tx("Current revision {revision}", { revision: revision.revision_id })
                    : tx("Older revision {revision}; the current one is {current}", {
                        revision: revision.revision_id,
                        current: detail.rule_set.current_revision_id,
                      })}
                </p>
              </div>
              <div className="inline-actions">
                {!isCurrentRevision ? (
                  <button type="button" className="secondary-btn" onClick={() => void loadDetail()}>
                    {tx("Show current revision")}
                  </button>
                ) : null}
                <button
                  type="button"
                  className="danger"
                  disabled={(detail.rule_set.deployments?.length || 0) > 0 || busy === "delete"}
                  title={(detail.rule_set.deployments?.length || 0) > 0 ? tx("Remove the rules from every device first.") : ""}
                  onClick={() => void deleteRuleSet()}
                >
                  {tx("Delete rule set")}
                </button>
              </div>
            </div>
            <div className="summary-grid rules-summary-grid">
              <div>
                <span>{tx("Mode")}</span>
                <strong>{tx(revision.mode)}</strong>
              </div>
              <div>
                <span>{tx("Rules")}</span>
                <strong>{revision.rule_count}</strong>
              </div>
              <div>
                <span>{tx("Warnings")}</span>
                <strong>{warnings.length}</strong>
              </div>
              <div>
                <span>{tx("Source sha256")}</span>
                <strong title={revision.source_sha256}>{compactHash(revision.source_sha256)}</strong>
              </div>
              <div>
                <span>{tx("Main file")}</span>
                <strong>{revision.main_file}</strong>
              </div>
              <div>
                <span>{tx("Generator")}</span>
                <strong>{revision.generator_version}</strong>
              </div>
            </div>
          </section>

          <section className="device-detail-section">
            <h3>{tx("Inspection")}</h3>
            <p className="section-subtitle">
              {tx("Places where the description is too loose or cannot become a rule. Fix the description, or set limits in the overrides.")}
            </p>
            <div className="table-wrap openapi-warning-table">
              <table>
                <thead>
                  <tr>
                    <th>{tx("Location")}</th>
                    <th>{tx("Code")}</th>
                    <th>{tx("Applied")}</th>
                    <th>{tx("Message")}</th>
                  </tr>
                </thead>
                <tbody>
                  {warnings.length > 0 ? (
                    warnings.map((warning, index) => (
                      <tr key={`${warning.at}:${warning.code}:${index}`}>
                        <td>{warning.at}</td>
                        <td>{warning.code}</td>
                        <td>{warning.applied ?? "-"}</td>
                        <td>{warning.message}</td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={4}>{tx("No warnings.")}</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="device-detail-section">
            <h3>{tx("Preview")}</h3>
            <p className="section-subtitle">
              {detail.previous
                ? tx("{rules} rules. Changes are shown against revision {previous}.", {
                    rules: revision.rule_count,
                    previous: detail.previous.revision_id,
                  })
                : tx("{rules} rules. This is the first revision.", { rules: revision.rule_count })}
            </p>
            <div className="inline-actions openapi-preview-tabs">
              {(
                [
                  ["rules", tx("Rules")],
                  ["diff", tx("Changes")],
                  ["ir", tx("Intermediate representation")],
                  ["schemas", tx("Body schemas")],
                  ["lock", tx("Lock file")],
                ] as [PreviewTab, string][]
              ).map(([tab, label]) => (
                <button
                  key={tab}
                  type="button"
                  className="secondary-btn"
                  aria-pressed={previewTab === tab}
                  onClick={() => setPreviewTab(tab)}
                >
                  {label}
                </button>
              ))}
            </div>
            {previewTab === "rules" ? <textarea className="rules-json-editor rules-bundle-json" readOnly value={revision.conf} /> : null}
            {previewTab === "diff" ? (
              detail.conf_diff ? (
                <pre className="openapi-diff">
                  {detail.conf_diff.split("\n").map((line, index) => (
                    <span key={index} className={diffLineClass(line)}>
                      {line}
                      {"\n"}
                    </span>
                  ))}
                </pre>
              ) : (
                <p className="form-message info">{detail.previous ? tx("No changes in the rules.") : tx("There is no earlier revision.")}</p>
              )
            ) : null}
            {previewTab === "ir" ? <textarea className="rules-json-editor rules-bundle-json" readOnly value={revision.ir_yaml} /> : null}
            {previewTab === "schemas" ? (
              revision.schemas.length > 0 ? (
                <>
                  <label className="openapi-schema-select">
                    <span>{tx("Schema")}</span>
                    <select value={selectedSchema} onChange={(event) => setSelectedSchema(event.currentTarget.value)}>
                      {revision.schemas.map((schema) => (
                        <option key={schema.path} value={schema.path}>
                          {schema.path}
                        </option>
                      ))}
                    </select>
                  </label>
                  <textarea className="rules-json-editor rules-bundle-json" readOnly value={schemaBody} />
                </>
              ) : (
                <p className="form-message info">{tx("No JSON request bodies.")}</p>
              )
            ) : null}
            {previewTab === "lock" ? <textarea className="rules-json-editor rules-bundle-json" readOnly value={revision.lock_yaml} /> : null}
          </section>

          <section className="device-detail-section">
            <h3>{tx("Overrides")}</h3>
            <p className="section-subtitle">
              {tx("Changes layered on the description, kept across imports. Saving generates the rules again.")}
            </p>
            <textarea
              className="rules-json-editor"
              value={overrides}
              readOnly={!isCurrentRevision}
              onChange={(event) => setOverrides(event.target.value)}
              placeholder={"policy:\n  unknown_endpoint: log\noperations:\n  GET /users/{id}:\n    enforce: detect"}
            />
            <div className="inline-actions">
              <button
                type="button"
                className="secondary-btn"
                disabled={!overridesDirty || busy === "overrides"}
                onClick={() => void saveOverrides()}
              >
                {busy === "overrides" ? tx("Saving...") : tx("Save and generate")}
              </button>
            </div>
            {overridesMessage ? <p className={`form-message ${overridesMessage.kind}`}>{overridesMessage.text}</p> : null}
          </section>

          <section className="device-detail-section">
            <h3>{tx("Deploy")}</h3>
            <p className="section-subtitle">
              {tx("The rules are added to the device's current WAF rules and sent as a WAF rule request. Start in detect mode, watch the logs, then switch to enforce and deploy again. A device with a WAF rule request it has not applied yet takes no new one.")}
            </p>
            <div className="inline-actions">
              {revision.mode === "detect" ? (
                <button type="button" className="secondary-btn" disabled={!isCurrentRevision || overridesDirty || busy === "mode"} onClick={() => void switchMode("enforce")}>
                  {tx("Switch to enforce")}
                </button>
              ) : (
                <button type="button" className="secondary-btn" disabled={!isCurrentRevision || overridesDirty || busy === "mode"} onClick={() => void switchMode("detect")}>
                  {tx("Switch back to detect")}
                </button>
              )}
            </div>
            <div className="form-grid">
              <label>
                <span>{tx("Device")}</span>
                <select value={deployDeviceID} onChange={(event) => setDeployDeviceID(event.currentTarget.value)}>
                  <option value="">{tx("Select a device")}</option>
                  {approvedDevices.map((device) => (
                    <option key={device.device_id} value={device.device_id}>
                      {device.device_id}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>{tx("Reason")}</span>
                <input value={deployReason} onChange={(event) => setDeployReason(event.target.value)} placeholder={tx("optional")} />
              </label>
            </div>
            <div className="inline-actions">
              <button type="button" className="secondary-btn" disabled={!deployDeviceID || overridesDirty || busy === "deploy"} onClick={() => void deploy()}>
                {tx("Deploy revision {revision} ({mode})", { revision: revision.revision_id, mode: tx(revision.mode) })}
              </button>
            </div>
            {overridesDirty ? <p className="form-message info">{tx("Save the overrides first. They are not saved yet.")}</p> : null}
            {deployMessage ? <p className={`form-message ${deployMessage.kind}`}>{deployMessage.text}</p> : null}
            <div className="table-wrap openapi-deploy-table">
              <table>
                <thead>
                  <tr>
                    <th>{tx("Actions")}</th>
                    <th>{tx("Device")}</th>
                    <th>{tx("State")}</th>
                    <th>{tx("Revision")}</th>
                    <th>{tx("Mode")}</th>
                    <th>{tx("Deployed")}</th>
                  </tr>
                </thead>
                <tbody>
                  {(detail.rule_set.deployments || []).length > 0 ? (
                    detail.rule_set.deployments.map((deployment) => (
                      <tr key={deployment.device_id}>
                        <td className="actions-cell">
                          <div className="inline-actions">
                            <Link className="button-link" to={deviceWAFRulesPath(deployment.device_id)}>
                              {tx("WAF Rules")}
                            </Link>
                            <button
                              type="button"
                              className="secondary-btn"
                              disabled={overridesDirty || busy === `remove:${deployment.device_id}`}
                              onClick={() => void removeFromDevice(deployment.device_id)}
                            >
                              {tx("Remove from device")}
                            </button>
                          </div>
                        </td>
                        <td>{deployment.device_id}</td>
                        <td title={deployment.bundle_revision}>
                          <span className={deploymentStateClass(deployment.state)}>{tx(deployment.state === "replaced" ? "replaced by other rules" : deployment.state)}</span>
                          {deployment.apply_error ? <span className="table-subvalue">{deployment.apply_error}</span> : null}
                        </td>
                        <td>{deployment.revision_id}</td>
                        <td>{tx(deployment.mode)}</td>
                        <td>
                          {formatUnix(deployment.deployed_at_unix, locale)}
                          {deployment.deployed_by ? <span className="table-subvalue">{deployment.deployed_by}</span> : null}
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6}>{tx("Not deployed to any device.")}</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="device-detail-section">
            <h3>{tx("Revisions")}</h3>
            <p className="section-subtitle">{tx("Open an earlier revision to compare it or to deploy it again.")}</p>
            <div className="table-wrap openapi-revision-table">
              <table>
                <thead>
                  <tr>
                    <th>{tx("Actions")}</th>
                    <th>{tx("Revision")}</th>
                    <th>{tx("Change")}</th>
                    <th>{tx("Mode")}</th>
                    <th>{tx("Rules")}</th>
                    <th>{tx("Warnings")}</th>
                    <th>{tx("Created")}</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.revisions.map((item) => (
                    <tr key={item.revision_id}>
                      <td className="actions-cell">
                        <div className="inline-actions">
                          <button
                            type="button"
                            className="secondary-btn"
                            disabled={item.revision_id === revision.revision_id}
                            onClick={() => void loadDetail(item.revision_id === detail.rule_set.current_revision_id ? undefined : item.revision_id)}
                          >
                            {tx("Open")}
                          </button>
                        </div>
                      </td>
                      <td>{item.revision_id}</td>
                      <td>{changeLabel(item.change_kind, tx)}</td>
                      <td>{tx(item.mode)}</td>
                      <td>{item.rule_count}</td>
                      <td>{item.warning_count}</td>
                      <td>
                        {formatUnix(item.created_at_unix, locale)}
                        {item.created_by ? <span className="table-subvalue">{item.created_by}</span> : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : null}
    </div>
  );
}
