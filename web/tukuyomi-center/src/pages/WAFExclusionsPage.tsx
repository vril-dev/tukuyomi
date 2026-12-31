import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { apiGetJson, apiPostJson, apiPutJson } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import {
  draftFromExclusion,
  draftPayload,
  emptyDraft,
  formatTargets,
  maxExclusionTargets,
  type ExclusionDraft,
  type PathMatch,
  type WAFExclusion,
  type WAFExclusionDevice,
  type WAFExclusionsView,
} from "@/lib/wafExclusions";

type PageMessage = { kind: "info" | "success" | "error"; text: string };

type ReportedExclusions = { deviceID: string; exclusions: WAFExclusion[]; omitted: boolean };

const stateLabels: Record<WAFExclusionDevice["state"], string> = {
  unsupported: "needs an update",
  pending: "pending",
  applied: "applied",
  failed: "failed",
};

function errorText(error: unknown, fallback: string) {
  return error instanceof Error && error.message ? error.message : fallback;
}

export default function WAFExclusionsPage() {
  const { locale, tx } = useI18n();
  const [view, setView] = useState<WAFExclusionsView | null>(null);
  const [message, setMessage] = useState<PageMessage | null>(null);
  const [draft, setDraft] = useState<ExclusionDraft | null>(null);
  const [formMessage, setFormMessage] = useState<PageMessage | null>(null);
  const [reported, setReported] = useState<ReportedExclusions | null>(null);
  const [busy, setBusy] = useState(false);
  const formRef = useRef<HTMLElement>(null);

  const exclusions = useMemo(() => view?.exclusions ?? [], [view]);
  const devices = useMemo(() => view?.devices ?? [], [view]);

  const load = useCallback(async () => {
    try {
      const next = await apiGetJson<WAFExclusionsView>("/waf-exclusions");
      setView(next);
      return next;
    } catch (error: unknown) {
      setMessage({ kind: "error", text: errorText(error, tx("Failed to load the WAF exclusions")) });
      return null;
    }
  }, [tx]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (draft) {
      formRef.current?.scrollIntoView({ block: "nearest" });
    }
    // Only when the form opens, not with every key.
  }, [draft === null, draft?.centerID]);

  const formatTime = (value?: string | number) => {
    if (!value) {
      return "-";
    }
    return new Date(typeof value === "number" ? value * 1000 : value).toLocaleString(locale === "ja" ? "ja-JP" : "en-US");
  };

  const formatScope = (exclusion: WAFExclusion) => {
    switch (exclusion.path_match) {
      case "exact":
        return tx("This path only");
      case "subtree":
        return tx("This path and below");
      default:
        return tx("Every path that begins with it");
    }
  };

  // What the exclusion of Center covers and the old one of the Gateway does not.
  const takeOverNote = (exclusion: WAFExclusion): PageMessage | null => {
    const notes: string[] = [];
    if (exclusion.path_match === "prefix") {
      notes.push(tx("The old exclusion covers every path that begins with {path}. Center cannot send that scope, so choose one below.", { path: exclusion.path }));
    }
    if (exclusion.loaded_last) {
      notes.push(tx("The old exclusion has no effect on rules of the request header phase (phase:1). The one that Center sends has."));
    }
    return notes.length > 0 ? { kind: "info", text: notes.join(" ") } : null;
  };

  const failureText = (error: unknown) => {
    const text = errorText(error, tx("Failed to save the exclusion"));
    return text === "conflict" ? tx("The list was changed in the meantime and has been loaded again. Check it and try once more.") : text;
  };

  function openForm(next: ExclusionDraft, note: PageMessage | null = null) {
    setFormMessage(note);
    setMessage(null);
    setDraft(next);
  }

  // After a conflict, the form of an existing exclusion shows what it is now. The input for
  // a new one stays.
  function refreshDraft(current: ExclusionDraft, next: WAFExclusionsView): ExclusionDraft | null {
    if (!current.centerID) {
      return { ...current, etag: next.etag };
    }
    const exclusion = next.exclusions?.find((item) => item.center_id === current.centerID);
    return exclusion ? draftFromExclusion(exclusion, false, next.etag) : null;
  }

  async function save() {
    if (!draft) {
      return;
    }
    // An input that is filled in halfway has no value, and that would mean no expiry.
    if (formRef.current?.querySelector("input[type=datetime-local]:invalid")) {
      setFormMessage({ kind: "error", text: tx("Enter the date and the time of the expiry, or clear the field for no expiry.") });
      return;
    }
    setBusy(true);
    setFormMessage(null);
    const headers = draft.etag ? { "If-Match": draft.etag } : undefined;
    try {
      if (draft.centerID) {
        const original = exclusions.find((exclusion) => exclusion.center_id === draft.centerID);
        await apiPutJson(`/waf-exclusions/${draft.centerID}`, draftPayload(draft, original), { headers });
      } else {
        await apiPostJson("/waf-exclusions", draftPayload(draft), { headers });
      }
      setDraft(null);
      setMessage({ kind: "success", text: tx("Saved. The Gateways apply it with their next status.") });
      await load();
    } catch (error: unknown) {
      const failure: PageMessage = { kind: "error", text: failureText(error) };
      const next = await load();
      if (errorText(error, "") === "conflict" && next) {
        const refreshed = refreshDraft(draft, next);
        setDraft(refreshed);
        if (!refreshed) {
          setMessage(failure);
        }
      }
      setFormMessage(failure);
    } finally {
      setBusy(false);
    }
  }

  async function remove(exclusion: WAFExclusion) {
    const what = `${exclusion.host} ${exclusion.path}\n${formatTargets(exclusion.targets)}`;
    const note = tx("Remove this exclusion from every device? A Gateway that is offline keeps it until it is back.");
    if (!window.confirm(`${note}\n\n${what}`)) {
      return;
    }
    setBusy(true);
    setMessage(null);
    const headers = view?.etag ? { "If-Match": view.etag } : undefined;
    try {
      await apiPostJson(`/waf-exclusions/${exclusion.center_id}/delete`, {}, { headers });
      setDraft((current) => (current?.centerID === exclusion.center_id ? null : current));
      setMessage({ kind: "success", text: tx("Removed. The Gateways apply it with their next status.") });
    } catch (error: unknown) {
      setMessage({ kind: "error", text: failureText(error) });
    } finally {
      await load();
      setBusy(false);
    }
  }

  async function showReported(deviceID: string) {
    setMessage(null);
    try {
      const res = await apiGetJson<{ exclusions?: WAFExclusion[]; omitted?: boolean }>(
        `/devices/${encodeURIComponent(deviceID)}/waf-exclusions`,
      );
      setReported({ deviceID, exclusions: (res.exclusions ?? []).filter((exclusion) => exclusion.origin === "local"), omitted: !!res.omitted });
    } catch (error: unknown) {
      setReported(null);
      setMessage({ kind: "error", text: errorText(error, tx("Failed to load the WAF exclusions")) });
    }
  }

  return (
    <div className="content-section rules-page waf-exclusions-page">
      <div className="section-header">
        <div>
          <h2>{tx("WAF Exclusions")}</h2>
          <p>{tx("Send the same exclusions for false positives to several Gateways.")}</p>
        </div>
        <div className="inline-actions">
          <button type="button" className="secondary-btn" disabled={busy} onClick={() => void load()}>
            {tx("Refresh")}
          </button>
          <button type="button" disabled={busy} onClick={() => openForm(emptyDraft(view?.etag))}>
            {tx("Add exclusion")}
          </button>
        </div>
      </div>

      {message ? (
        <p role={message.kind === "error" ? "alert" : "status"} className={`form-message ${message.kind}`}>
          {message.text}
        </p>
      ) : null}

      {draft ? (
        <section className="device-detail-section" ref={formRef}>
          <h3>{draft.centerID ? tx("Change exclusion {id}", { id: draft.centerID }) : tx("New exclusion")}</h3>
          <ExclusionForm draft={draft} devices={devices} onChange={setDraft} />
          {formMessage ? (
            <p role="alert" className={`form-message ${formMessage.kind}`}>
              {formMessage.text}
            </p>
          ) : null}
          <div className="inline-actions">
            <button type="button" disabled={busy} onClick={() => void save()}>
              {tx("Save")}
            </button>
            <button type="button" className="secondary-btn" disabled={busy} onClick={() => setDraft(null)}>
              {tx("Cancel")}
            </button>
          </div>
        </section>
      ) : null}

      <section className="device-detail-section">
        <h3>
          {tx("Exclusions")}
          {view ? ` (${exclusions.length} / ${view.max_exclusions ?? "-"})` : ""}
        </h3>
        <div className="table-wrap waf-exclusion-table">
          <table>
            <thead>
              <tr>
                <th>{tx("Actions")}</th>
                <th>{tx("Host and path")}</th>
                <th>{tx("Excluded rules")}</th>
                <th>{tx("Expiry")}</th>
                <th>{tx("Devices")}</th>
                <th>{tx("Changed")}</th>
                <th>{tx("Reason")}</th>
              </tr>
            </thead>
            <tbody>
              {exclusions.length > 0 ? (
                exclusions.map((exclusion) => (
                  <tr key={exclusion.center_id}>
                    <td className="actions-cell">
                      <div className="inline-actions">
                        <button
                          type="button"
                          className="secondary-btn"
                          disabled={busy}
                          onClick={() => openForm(draftFromExclusion(exclusion, false, view?.etag))}
                        >
                          {tx("Change")}
                        </button>
                        <button type="button" className="danger" disabled={busy} onClick={() => void remove(exclusion)}>
                          {tx("Remove")}
                        </button>
                      </div>
                    </td>
                    <td>
                      {exclusion.host} {exclusion.path}
                      <span className="table-subvalue">{formatScope(exclusion)}</span>
                    </td>
                    <td>{formatTargets(exclusion.targets)}</td>
                    <td>
                      {exclusion.expires_at ? formatTime(exclusion.expires_at) : tx("No expiry")}
                      {exclusion.status === "expired" ? <span className="table-subvalue">{tx("expired")}</span> : null}
                    </td>
                    <td>{(exclusion.devices ?? []).join(", ") || tx("none")}</td>
                    <td>
                      {formatTime(exclusion.updated_at ?? exclusion.created_at)}
                      <span className="table-subvalue">{exclusion.updated_by ?? exclusion.created_by ?? ""}</span>
                    </td>
                    <td>{exclusion.reason || "-"}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7}>{view ? tx("No exclusions yet.") : tx("Loading...")}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="device-detail-section">
        <h3>{tx("Devices")}</h3>
        <p className="section-subtitle">
          {tx("A Gateway applies a change with its next status. One that is offline keeps its exclusions until it is back or they expire.")}
        </p>
        <div className="table-wrap waf-exclusion-table">
          <table>
            <thead>
              <tr>
                <th>{tx("Actions")}</th>
                <th>{tx("Device")}</th>
                <th>{tx("State")}</th>
                <th>{tx("From Center")}</th>
                <th>{tx("Applied on the Gateway")}</th>
                <th>{tx("Reported")}</th>
              </tr>
            </thead>
            <tbody>
              {devices.length > 0 ? (
                devices.map((device) => (
                  <tr key={device.device_id}>
                    <td className="actions-cell">
                      <button
                        type="button"
                        className="secondary-btn"
                        disabled={device.local_count === 0}
                        onClick={() => void showReported(device.device_id)}
                      >
                        {tx("Show its exclusions")}
                      </button>
                    </td>
                    <td>{device.device_id}</td>
                    <td>
                      {tx(stateLabels[device.state] ?? device.state)}
                      {device.error ? <span className="table-subvalue">{device.error}</span> : null}
                    </td>
                    <td>{device.desired_count}</td>
                    <td>{device.local_count}</td>
                    <td>{formatTime(device.reported_at_unix)}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6}>{view ? tx("No approved devices.") : tx("Loading...")}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {reported ? (
        <section className="device-detail-section">
          <h3>{tx("Exclusions applied on {device}", { device: reported.deviceID })}</h3>
          <p className="section-subtitle">
            {tx("Take one over to send it to other Gateways too. The one on this Gateway stays as it is.")}
          </p>
          {reported.omitted ? <p className="form-message info">{tx("The list is too long for the snapshot of the Gateway.")}</p> : null}
          <div className="table-wrap waf-exclusion-table">
            <table>
              <thead>
                <tr>
                  <th>{tx("Actions")}</th>
                  <th>{tx("Host and path")}</th>
                  <th>{tx("Excluded rules")}</th>
                  <th>{tx("Expiry")}</th>
                </tr>
              </thead>
              <tbody>
                {reported.exclusions.map((exclusion) => (
                  <tr key={exclusion.id}>
                    <td className="actions-cell">
                      <button
                        type="button"
                        className="secondary-btn"
                        disabled={busy}
                        onClick={() =>
                          openForm(draftFromExclusion(exclusion, true, view?.etag), takeOverNote(exclusion))
                        }
                      >
                        {tx("Take over")}
                      </button>
                    </td>
                    <td>
                      {exclusion.host} {exclusion.path}
                      <span className="table-subvalue">{formatScope(exclusion)}</span>
                    </td>
                    <td>{formatTargets(exclusion.targets)}</td>
                    <td>{exclusion.expires_at ? formatTime(exclusion.expires_at) : tx("No expiry")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </div>
  );
}

function ExclusionForm({
  draft,
  devices,
  onChange,
}: {
  draft: ExclusionDraft;
  devices: WAFExclusionDevice[];
  onChange: (draft: ExclusionDraft) => void;
}) {
  const { tx } = useI18n();
  const fixed = !!draft.centerID;
  const set = <K extends keyof ExclusionDraft>(key: K, value: ExclusionDraft[K]) => onChange({ ...draft, [key]: value });
  const selectable = devices.filter((device) => device.state !== "unsupported" || draft.devices.includes(device.device_id));
  // A device that was archived is no longer in the list, but the exclusion still names it.
  const gone = draft.devices.filter((deviceID) => !devices.some((device) => device.device_id === deviceID));
  const toggle = (deviceID: string, on: boolean) =>
    set("devices", on ? [...draft.devices, deviceID] : draft.devices.filter((id) => id !== deviceID));

  return (
    <>
      <div className="form-grid">
        <label>
          <span>{tx("Host")}</span>
          <input value={draft.host} disabled={fixed} placeholder="shop.example.com" onChange={(event) => set("host", event.target.value)} />
        </label>
        <label>
          <span>{tx("Scheme")}</span>
          <select value={draft.scheme} disabled={fixed} onChange={(event) => set("scheme", event.target.value)}>
            <option value="https">https</option>
            <option value="http">http</option>
            <option value="">{tx("any, with exactly this Host header")}</option>
          </select>
        </label>
        <label>
          <span>{tx("Path")}</span>
          <input value={draft.path} disabled={fixed} placeholder="/search" onChange={(event) => set("path", event.target.value)} />
        </label>
        <label>
          <span>{tx("Path scope")}</span>
          <select value={draft.pathMatch} onChange={(event) => set("pathMatch", event.target.value as PathMatch)}>
            <option value="exact">{tx("This path only")}</option>
            <option value="subtree">{tx("This path and below")}</option>
          </select>
        </label>
        {draft.targets.map((target, index) => (
          <div key={index} className="waf-exclusion-target">
            <label>
              <span>{tx("Rule ID")}</span>
              <input
                inputMode="numeric"
                value={target.ruleID}
                disabled={fixed}
                placeholder="942100"
                onChange={(event) => set("targets", draft.targets.map((item, i) => (i === index ? { ...item, ruleID: event.target.value } : item)))}
              />
            </label>
            <label>
              <span>{tx("Variable")}</span>
              <input
                value={target.variable}
                disabled={fixed}
                placeholder="ARGS:q"
                onChange={(event) => set("targets", draft.targets.map((item, i) => (i === index ? { ...item, variable: event.target.value } : item)))}
              />
            </label>
            {!fixed && draft.targets.length > 1 ? (
              <button type="button" className="secondary-btn" onClick={() => set("targets", draft.targets.filter((_, i) => i !== index))}>
                {tx("Remove rule")}
              </button>
            ) : null}
          </div>
        ))}
        {!fixed && draft.targets.length < maxExclusionTargets ? (
          <div className="waf-exclusion-target">
            <button type="button" className="secondary-btn" onClick={() => set("targets", [...draft.targets, { ruleID: "", variable: "" }])}>
              {tx("Add rule")}
            </button>
          </div>
        ) : null}
        <label>
          <span>{tx("Expiry (empty: none)")}</span>
          <input type="datetime-local" max="9999-12-31T23:59" value={draft.expiresAt} onChange={(event) => set("expiresAt", event.target.value)} />
        </label>
        <label>
          <span>{tx("Reason")}</span>
          <input value={draft.reason} onChange={(event) => set("reason", event.target.value)} />
        </label>
      </div>
      <fieldset className="waf-exclusion-devices">
        <legend>{tx("Devices")}</legend>
        {selectable.length === 0 && gone.length === 0 ? <p className="section-subtitle">{tx("No Gateway can take exclusions yet. Update the Gateways first.")}</p> : null}
        {selectable.length > 1 ? (
          <div className="inline-actions">
            <button type="button" className="secondary-btn" onClick={() => set("devices", [...gone, ...selectable.map((device) => device.device_id)])}>
              {tx("Select all")}
            </button>
            <button type="button" className="secondary-btn" onClick={() => set("devices", [])}>
              {tx("Select none")}
            </button>
          </div>
        ) : null}
        {[...selectable.map((device) => device.device_id), ...gone].map((deviceID) => (
          <label key={deviceID} className="checkbox-line">
            <input type="checkbox" checked={draft.devices.includes(deviceID)} onChange={(event) => toggle(deviceID, event.target.checked)} />
            <span>
              {deviceID}
              {gone.includes(deviceID) ? ` (${tx("not approved")})` : ""}
            </span>
          </label>
        ))}
      </fieldset>
    </>
  );
}
