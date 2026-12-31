import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Navigate, useParams } from "react-router-dom";

import FPTunerTaskPanel, { type Approval } from "@/components/FPTunerTaskPanel";
import { apiGetJson, apiPostJson } from "@/lib/api";
import { serverMessage, waitsForGateway, type FPTunerTask, type WAFBlockGroup, type WAFBlocksView } from "@/lib/fpTuner";
import { useI18n } from "@/lib/i18n";

const waitingRefreshMs = 4000;
const idleRefreshMs = 30000;

function matchesFilter(group: WAFBlockGroup, filter: string) {
  const text = [group.scheme, group.host, group.path, group.method, group.rule_id, group.matched_variable, group.matched_value].join(" ").toLowerCase();
  return filter
    .toLowerCase()
    .split(/\s+/)
    .every((word) => text.includes(word));
}

export default function DeviceFPTunerPage() {
  const { deviceID = "" } = useParams();
  // The key drops what belongs to the last device.
  return deviceID ? <DeviceFPTuner key={deviceID} deviceID={deviceID} /> : <Navigate to="/device-approvals" replace />;
}

function DeviceFPTuner({ deviceID }: { deviceID: string }) {
  const { locale, tx } = useI18n();
  const [view, setView] = useState<WAFBlocksView | null>(null);
  const [task, setTask] = useState<FPTunerTask | null>(null);
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const topRef = useRef<HTMLDivElement>(null);
  const loads = useRef(0);
  const lastView = useRef<WAFBlocksView | null>(null);
  const requested = !!view?.requested_at_unix;
  const waiting = requested || waitsForGateway(task);
  const readOnly = !view?.can_write;
  const groups = useMemo(() => view?.groups ?? [], [view]);
  const shown = useMemo(() => groups.filter((group) => matchesFilter(group, filter)), [groups, filter]);

  const load = useCallback(async () => {
    const path = `/devices/${encodeURIComponent(deviceID)}`;
    const current = ++loads.current;
    try {
      const [nextView, nextTask] = await Promise.all([
        apiGetJson<WAFBlocksView>(`${path}/waf-blocks`),
        apiGetJson<{ task: FPTunerTask | null }>(`${path}/fp-tuner`),
      ]);
      if (current !== loads.current) {
        return; // a later answer is on its way
      }
      const last = lastView.current;
      if (last?.requested_at_unix && !nextView.requested_at_unix && nextView.received_at_unix === last.received_at_unix) {
        setActionError(tx("The Gateway did not send its blocks in time. Check that it is online, and ask again."));
      }
      lastView.current = nextView;
      setView(nextView);
      setTask(nextTask.task);
      setLoadError("");
    } catch (err) {
      if (current === loads.current) {
        setLoadError(err instanceof Error ? err.message : tx("Failed to load the WAF blocks"));
      }
    }
  }, [deviceID, tx]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const timer = window.setInterval(
      () => {
        if (document.visibilityState === "visible") {
          void load();
        }
      },
      waiting ? waitingRefreshMs : idleRefreshMs,
    );
    return () => window.clearInterval(timer);
  }, [waiting, load]);

  const post = async (action: string, body: unknown) => {
    setBusy(true);
    setActionError("");
    try {
      await apiPostJson(`/devices/${encodeURIComponent(deviceID)}/${action}`, body);
    } catch (err) {
      setActionError(err instanceof Error ? serverMessage(err.message, tx) : tx("Failed to ask the Gateway"));
    } finally {
      // Another operator can have changed the task in the meantime.
      await load();
      setBusy(false);
      // The button can be far down in the list. The answer is at the top.
      topRef.current?.scrollIntoView({ block: "nearest" });
    }
  };

  const propose = async (group: WAFBlockGroup) => {
    if (task?.state === "proposed" && !window.confirm(tx("Drop the proposal that waits for your approval and ask for another one?"))) {
      return;
    }
    await post("fp-tuner/propose", { group_id: group.id });
    topRef.current?.focus();
  };

  const formatTime = (value: string | number | undefined) =>
    value ? new Date(typeof value === "number" ? value * 1000 : value).toLocaleString(locale === "ja" ? "ja-JP" : "en-US") : "-";

  function stateText(current: WAFBlocksView) {
    if (!current.supported) {
      return tx("This Gateway needs an update before it can send its blocks.");
    }
    if (!current.received_at_unix) {
      return tx("This Gateway has not sent its blocks yet. It sends them only when \"Send WAF blocks to Center\" is on in its FP Tuner settings.");
    }
    if (!current.enabled) {
      return tx('This Gateway is set to send no blocks. To see them here, turn on "Send WAF blocks to Center" in the FP Tuner settings of the Gateway and restart it.');
    }
    if (current.groups.length === 0) {
      return tx("No WAF block is in the log of this Gateway.");
    }
    return "";
  }

  const state = view ? stateText(view) : "";
  const error = actionError || loadError;

  return (
    <div className="content-section waf-blocks-page">
      <div className="section-header">
        <div>
          <h2>{tx("FP Tuner")}</h2>
          <p>{tx("What the WAF of this Gateway blocked lately. When a block is a false positive, ask the AI of the Gateway for an exclusion, check it, and approve it here.")}</p>
        </div>
      </div>

      <div ref={topRef} tabIndex={-1} className="waf-block-top">
        {error ? (
          <p role="alert" className="form-message error">
            {error}
          </p>
        ) : null}
        {view && readOnly ? <p className="form-message info">{tx("You can only look at this page. Asking and approving need write access to Center.")}</p> : null}
        {requested ? (
          <p role="status" className="form-message info">
            {tx("Asked for the current blocks at {time}. The Gateway answers with its next status.", { time: formatTime(view?.requested_at_unix) })}
          </p>
        ) : null}
        {task ? (
          <FPTunerTaskPanel
            key={task.id}
            task={task}
            disabled={busy || readOnly}
            formatTime={formatTime}
            onApprove={(approval: Approval) => void post("fp-tuner/approve", { task_id: task.id, ...approval })}
            onDismiss={() => void post("fp-tuner/dismiss", { task_id: task.id })}
          />
        ) : null}
      </div>

      <section className="device-detail-section">
        <h3>{tx("Recent WAF blocks")}</h3>
        {!view && !error ? <p className="section-subtitle">{tx("Loading...")}</p> : null}
        {state ? <p className="section-subtitle">{state}</p> : null}
        <div className="inline-actions">
          <button type="button" className="secondary-btn" disabled={busy || readOnly || requested || !view?.supported} onClick={() => void post("waf-blocks/request", {})}>
            {tx("Get the current blocks")}
          </button>
        </div>
        {view && groups.length > 0 ? (
          <>
            <p className="section-subtitle">
              {tx("From the latest {count} blocks. Received at {time}.", { count: view.records, time: formatTime(view.received_at_unix) })}
              {view.omitted_groups ? ` ${tx("{count} older groups are not shown.", { count: view.omitted_groups })}` : ""}{" "}
              {tx("Common forms of secrets are masked.")}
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
                  <th>{tx("Actions")}</th>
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
                    <td className="actions-cell">
                      {group.proposable ? (
                        <button
                          type="button"
                          className="secondary-btn"
                          aria-label={tx("Ask for a proposal: rule {rule}, {host}{path}", { rule: group.rule_id, host: group.host, path: group.path })}
                          disabled={busy || readOnly || waitsForGateway(task)}
                          onClick={() => void propose(group)}
                        >
                          {tx("Ask for a proposal")}
                        </button>
                      ) : (
                        <span className="table-subvalue">{tx("no exclusion is possible")}</span>
                      )}
                    </td>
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
                    <td className="waf-block-value">
                      {group.value_withheld ? <em>{tx("not sent: a cookie, or a name that stands for a credential")}</em> : group.matched_value || "-"}
                    </td>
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
