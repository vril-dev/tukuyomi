import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";

import { apiGetJson, apiPostJson } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

type WAFBlockGroup = {
  id: string;
  scheme?: string;
  host: string;
  path: string;
  method: string;
  rule_id: number;
  matched_variable?: string;
  matched_value?: string;
  value_withheld?: boolean;
  proposable: boolean;
  count: number;
  first_at?: string;
  last_at?: string;
};

type WAFBlocksView = {
  supported: boolean;
  enabled: boolean;
  records: number;
  groups: WAFBlockGroup[];
  omitted_groups?: number;
  received_at_unix: number;
  requested_at_unix: number;
};

type PageMessage = { kind: "info" | "success" | "error"; text: string };

function matchesFilter(group: WAFBlockGroup, filter: string) {
  const text = [group.scheme, group.host, group.path, group.method, group.rule_id, group.matched_variable, group.matched_value].join(" ").toLowerCase();
  return filter
    .toLowerCase()
    .split(/\s+/)
    .every((word) => text.includes(word));
}

export default function DeviceFPTunerPage() {
  const { deviceID = "" } = useParams();
  const navigate = useNavigate();
  const { locale, tx } = useI18n();
  const [view, setView] = useState<WAFBlocksView | null>(null);
  const [message, setMessage] = useState<PageMessage | null>(null);
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const requested = !!view?.requested_at_unix;
  const groups = useMemo(() => view?.groups ?? [], [view]);
  const shown = useMemo(() => groups.filter((group) => matchesFilter(group, filter)), [groups, filter]);

  const load = useCallback(async () => {
    if (!deviceID) {
      navigate("/device-approvals", { replace: true });
      return;
    }
    try {
      setView(await apiGetJson<WAFBlocksView>(`/devices/${encodeURIComponent(deviceID)}/waf-blocks`));
      setMessage(null);
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to load the WAF blocks") });
    }
  }, [deviceID, navigate, tx]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!requested) {
      return;
    }
    const timer = window.setInterval(() => void load(), 4000);
    return () => window.clearInterval(timer);
  }, [requested, load]);

  const requestBlocks = async () => {
    setBusy(true);
    try {
      await apiPostJson(`/devices/${encodeURIComponent(deviceID)}/waf-blocks/request`, {});
      await load();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : tx("Failed to ask the Gateway") });
    } finally {
      setBusy(false);
    }
  };

  const formatTime = (value: string | number | undefined) =>
    value ? new Date(typeof value === "number" ? value * 1000 : value).toLocaleString(locale === "ja" ? "ja-JP" : "en-US") : "-";

  function stateText(current: WAFBlocksView) {
    if (!current.supported) {
      return tx("This Gateway needs an update before it can send its blocks.");
    }
    if (!current.received_at_unix) {
      return tx("This Gateway has not sent its blocks yet.");
    }
    if (!current.enabled) {
      return tx('This Gateway is set to send no blocks. To see them here, turn on "Send WAF blocks to Center" in the FP Tuner settings of the Gateway and restart it.');
    }
    if (current.groups.length === 0) {
      return tx("No WAF block is in the log of this Gateway.");
    }
    return "";
  }

  if (!deviceID) {
    return null;
  }
  const state = view ? stateText(view) : "";

  return (
    <div className="content-section waf-blocks-page">
      <div className="section-header">
        <div>
          <h2>{tx("FP Tuner")}</h2>
          <p>{tx("Blocks of this Gateway, grouped by host, path, method, rule and variable. Common forms of secrets are masked.")}</p>
        </div>
      </div>

      {message ? (
        <p role={message.kind === "error" ? "alert" : "status"} className={`form-message ${message.kind}`}>
          {message.text}
        </p>
      ) : null}
      {requested ? (
        <p role="status" className="form-message info">
          {tx("Asked at {time}. The Gateway answers with its next status.", { time: formatTime(view?.requested_at_unix) })}
        </p>
      ) : null}

      <section className="device-detail-section">
        <h3>{tx("Recent WAF blocks")}</h3>
        {state ? <p className="section-subtitle">{state}</p> : null}
        <div className="inline-actions">
          <button type="button" className="secondary-btn" disabled={busy || requested || !view?.supported} onClick={() => void requestBlocks()}>
            {tx("Get the current blocks")}
          </button>
        </div>
        {view && groups.length > 0 ? (
          <>
            <p className="section-subtitle">
              {tx("From the latest {count} blocks. Received at {time}.", { count: view.records, time: formatTime(view.received_at_unix) })}
              {view.omitted_groups ? ` ${tx("{count} older groups are not shown.", { count: view.omitted_groups })}` : ""}
            </p>
            <input
              type="search"
              className="waf-block-filter"
              aria-label={tx("Filter blocks")}
              placeholder={tx("Filter blocks")}
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
            />
            {shown.length === 0 ? <p className="section-subtitle">{tx("No block matches the filter.")}</p> : null}
          </>
        ) : null}
        {shown.length > 0 ? (
          <div className="table-wrap waf-exclusion-table waf-block-table">
            <table>
              <thead>
                <tr>
                  <th>{tx("Host, method and path")}</th>
                  <th>{tx("Rule and variable")}</th>
                  <th>{tx("Example value")}</th>
                  <th>{tx("Count")}</th>
                  <th>{tx("Last block")}</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((group) => (
                  <tr key={group.id}>
                    <td>
                      {group.scheme ? `${group.scheme}://` : ""}
                      {group.host || "-"}
                      <span className="table-subvalue">
                        {group.method} {group.path}
                      </span>
                    </td>
                    <td>
                      {group.rule_id}
                      <span className="table-subvalue">{group.matched_variable || "-"}</span>
                    </td>
                    <td className="waf-block-value">{group.value_withheld ? <em>{tx("not sent, the name stands for a credential")}</em> : group.matched_value || "-"}</td>
                    <td>{group.count}</td>
                    <td>
                      {formatTime(group.last_at)}
                      {group.count > 1 && group.first_at ? <span className="table-subvalue">{tx("since {time}", { time: formatTime(group.first_at) })}</span> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
    </div>
  );
}
