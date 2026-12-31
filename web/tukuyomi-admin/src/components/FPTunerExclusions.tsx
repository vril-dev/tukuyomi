import { useMemo, useState } from "react";
import { apiDeleteJson, apiPostJson, apiPutJson } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import {
  expiryChoices,
  expiryTime,
  formatExclusionScope,
  formatExclusionTargets,
  formatExpiryChoice,
  matchesExclusionFilter,
  narrowerPathMatches,
  type ExpiryChoice,
  type FPTunerExclusion,
  type FPTunerExclusionsResponse,
  type PathMatch,
} from "@/lib/fPTunerExclusions";
import { useI18n } from "@/lib/i18n";

const buttonClass = "border rounded px-2 py-0.5 text-xs bg-white disabled:opacity-50";

export function ExpiryFields({
  choice,
  date,
  onChange,
}: {
  choice: ExpiryChoice;
  date: string;
  onChange: (choice: ExpiryChoice, date: string) => void;
}) {
  const { tx } = useI18n();
  return (
    <div className="flex flex-wrap items-end gap-2">
      <label className="text-xs text-neutral-600">
        {tx("Expiry")}
        <select
          className="ml-1 border rounded px-1 py-0.5 bg-white"
          value={choice}
          onChange={(e) => onChange(e.target.value as ExpiryChoice, date)}
        >
          {expiryChoices.map((option) => (
            <option key={option} value={option}>
              {formatExpiryChoice(option)}
            </option>
          ))}
        </select>
      </label>
      {choice === "date" && (
        <input
          type="date"
          aria-label={tx("Expiry date")}
          className="border rounded px-1 py-0.5 text-xs"
          value={date}
          onChange={(e) => onChange(choice, e.target.value)}
        />
      )}
    </div>
  );
}

export function FPTunerExclusions({
  data,
  loading,
  loadError,
  readOnly,
  onReload,
}: {
  data: FPTunerExclusionsResponse | null;
  loading: boolean;
  loadError: string | null;
  readOnly: boolean;
  onReload: () => Promise<void>;
}) {
  const { locale, tx } = useI18n();
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<number | null>(null);
  const [expiryChoice, setExpiryChoice] = useState<ExpiryChoice>("none");
  const [expiryDate, setExpiryDate] = useState("");
  const [pathMatch, setPathMatch] = useState<PathMatch>("exact");

  const exclusions = useMemo(() => data?.exclusions ?? [], [data]);
  const inRuleFiles = data?.in_rule_files ?? [];
  const unmovable = data?.unmovable_in_rule_files ?? [];
  const shown = useMemo(() => exclusions.filter((exclusion) => matchesExclusionFilter(exclusion, filter)), [exclusions, filter]);
  const headers = data?.etag ? { "If-Match": data.etag } : undefined;

  async function change(request: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await request();
      setEditing(null);
    } catch (error: unknown) {
      const message = getErrorMessage(error, tx("Failed to change the exclusion"));
      setError(message === "conflict" ? tx("The list was changed in the meantime and has been loaded again. Check it and try once more.") : message);
    } finally {
      // After a conflict, the list shows what the other operator changed.
      await onReload();
      setBusy(false);
    }
  }

  function startEditing(exclusion: FPTunerExclusion) {
    setEditing(exclusion.id ?? null);
    setExpiryChoice("none");
    setExpiryDate("");
    setPathMatch(exclusion.path_match);
    setError(null);
  }

  function formatTime(value?: string) {
    return value ? new Date(value).toLocaleString(locale === "ja" ? "ja-JP" : "en-US") : "";
  }

  function remove(exclusion: FPTunerExclusion) {
    const message = tx("Remove this exclusion? The rules inspect the variable again.");
    const what = `${exclusion.host} ${exclusion.path}\n${formatExclusionTargets(exclusion.targets)}`;
    if (window.confirm(`${message}\n\n${what}`)) {
      void change(() => apiDeleteJson(`/fp-tuner/exclusions/${exclusion.id}`, { headers }));
    }
  }

  function save(exclusion: FPTunerExclusion, withExpiry: boolean) {
    const body: Record<string, unknown> = {};
    if (withExpiry) {
      const time = expiryTime(expiryChoice, expiryDate, new Date());
      if (time === undefined) {
        setError(tx("Choose today or a later date."));
        return;
      }
      body.expires_at = time;
    } else {
      body.path_match = pathMatch;
    }
    void change(() => apiPutJson(`/fp-tuner/exclusions/${exclusion.id}`, body, { headers }));
  }

  return (
    <section className="rounded-xl border bg-white p-3 space-y-3" aria-busy={loading || busy}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-xs font-semibold">
          {tx("Applied exclusions")}
          {data && ` (${exclusions.length} / ${data.max_exclusions ?? "-"})`}
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            aria-label={tx("Filter exclusions")}
            placeholder={tx("Filter exclusions")}
            className="border rounded px-2 py-0.5 text-xs w-40"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <button type="button" className={buttonClass} onClick={() => void onReload()} disabled={loading || busy}>
            {loading ? tx("Loading...") : tx("Reload")}
          </button>
        </div>
      </div>

      {(error || loadError) && (
        <div role="alert" className="rounded border border-red-300 bg-red-50 p-2 text-xs text-red-900 break-words">
          {error || loadError}
        </div>
      )}

      {inRuleFiles.length > 0 && (
        <div className="rounded border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 space-y-2">
          <div className="font-medium">
            {tx("{count} exclusions of an earlier version are in a rule file. An import of the rules moves them to this list, with the scope that they have.", {
              count: inRuleFiles.length,
            })}
          </div>
          <ul className="space-y-1">
            {inRuleFiles.map((exclusion, index) => (
              <li key={`${exclusion.file}-${index}`} className="break-words">
                {exclusion.file}: {formatExclusionScope(exclusion.host, exclusion.path, exclusion.path_match)} /{" "}
                {formatExclusionTargets(exclusion.targets)}
              </li>
            ))}
          </ul>
          <button
            type="button"
            className={buttonClass}
            disabled={readOnly || busy}
            onClick={() => void change(() => apiPostJson("/fp-tuner/exclusions:adopt", {}, { headers }))}
          >
            {tx("Move to this list")}
          </button>
        </div>
      )}

      {unmovable.length > 0 && (
        <div className="rounded border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 space-y-1">
          <div className="font-medium">
            {tx("These exclusions in a rule file cannot be moved to this list. An import of the rules removes them.")}
          </div>
          {unmovable.map((warning) => (
            <div key={warning} className="break-words">
              {warning}
            </div>
          ))}
        </div>
      )}

      {data && exclusions.length === 0 && <div className="text-xs text-neutral-500">{tx("No exclusion is applied.")}</div>}
      {exclusions.length > 0 && shown.length === 0 && (
        <div className="text-xs text-neutral-500">{tx("No exclusion matches the filter.")}</div>
      )}

      <ul className="space-y-2">
        {shown.map((exclusion) => {
          const fromCenter = exclusion.origin === "center";
          const locked = fromCenter && !!data?.center_exclusions_locked;
          const narrower = narrowerPathMatches(exclusion.path_match);
          const expired = exclusion.status === "expired";
          return (
            <li key={exclusion.id} className="rounded-xl border bg-neutral-50 p-3 text-xs space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium break-all">
                  {exclusion.host} {exclusion.path}
                </span>
                <span className={`px-2 py-0.5 rounded ${expired ? "bg-amber-100 text-amber-800" : "bg-green-100 text-green-800"}`}>
                  {expired ? tx("expired") : tx("in effect")}
                </span>
                {fromCenter && <span className="px-2 py-0.5 rounded bg-neutral-200 text-neutral-700">{tx("managed by Center")}</span>}
                <span className="text-neutral-500">ID {exclusion.id}</span>
              </div>
              <div className="break-words">{formatExclusionScope(exclusion.host, exclusion.path, exclusion.path_match)}</div>
              <div className="break-words">
                {tx("Excluded rules")}: {formatExclusionTargets(exclusion.targets)}
              </div>
              {exclusion.loaded_last && (
                <div className="text-amber-800 break-words">
                  {tx("Moved from a rule file: it has no effect on rules of the request header phase (phase:1). To exclude one, propose again from its block.")}
                </div>
              )}
              <div>
                {tx("Expiry")}: {exclusion.expires_at ? formatTime(exclusion.expires_at) : tx("No expiry")}
              </div>
              {(exclusion.created_at || exclusion.created_by) && (
                <div className="text-neutral-600">
                  {tx("Applied")}: {[formatTime(exclusion.created_at), exclusion.created_by, exclusion.model || exclusion.provider].filter(Boolean).join(" / ")}
                </div>
              )}
              {exclusion.reason && <div className="text-neutral-600 break-words">{tx("Reason")}: {exclusion.reason}</div>}

              {locked ? (
                <div className="text-neutral-500">{tx("Change or remove it in Center.")}</div>
              ) : (
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    className={buttonClass}
                    disabled={readOnly || busy}
                    aria-expanded={editing === exclusion.id}
                    onClick={() => (editing === exclusion.id ? setEditing(null) : startEditing(exclusion))}
                  >
                    {editing === exclusion.id ? tx("Cancel") : tx("Change")}
                  </button>
                  <button type="button" className={buttonClass} disabled={readOnly || busy} onClick={() => remove(exclusion)}>
                    {tx("Remove")}
                  </button>
                </div>
              )}

              {editing === exclusion.id && !locked && (
                <div className="rounded border bg-white p-2 space-y-2">
                  <div className="flex flex-wrap items-end gap-2">
                    <ExpiryFields
                      choice={expiryChoice}
                      date={expiryDate}
                      onChange={(choice, date) => {
                        setExpiryChoice(choice);
                        setExpiryDate(date);
                      }}
                    />
                    <button type="button" className={buttonClass} disabled={busy} onClick={() => save(exclusion, true)}>
                      {tx("Set expiry")}
                    </button>
                  </div>
                  {narrower.length > 0 && (
                    <div className="flex flex-wrap items-end gap-2">
                      <label className="text-xs text-neutral-600">
                        {tx("Path scope")}
                        <select
                          className="ml-1 max-w-full border rounded px-1 py-0.5 bg-white"
                          value={pathMatch}
                          onChange={(e) => setPathMatch(e.target.value as PathMatch)}
                        >
                          {[exclusion.path_match, ...narrower].map((match) => (
                            <option key={match} value={match}>
                              {formatPathMatch(match, tx)}
                            </option>
                          ))}
                        </select>
                      </label>
                      <button
                        type="button"
                        className={buttonClass}
                        disabled={busy || pathMatch === exclusion.path_match}
                        onClick={() => save(exclusion, false)}
                      >
                        {tx("Narrow the scope")}
                      </button>
                    </div>
                  )}
                </div>
              )}

              {exclusion.rule_line && (
                <details>
                  <summary className="cursor-pointer text-neutral-500">{tx("Rule text")}</summary>
                  <div className="app-code-shell mt-1">
                    <pre className="app-code-block">{exclusion.rule_line}</pre>
                  </div>
                </details>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function formatPathMatch(match: PathMatch, tx: (key: string) => string): string {
  switch (match) {
    case "exact":
      return tx("This path only");
    case "subtree":
      return tx("This path and below");
    default:
      return tx("Every path that begins with it");
  }
}
