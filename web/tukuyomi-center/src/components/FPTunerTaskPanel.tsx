import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import { serverMessage, waitsForGateway, type ExclusionCheck, type FPTunerTask } from "@/lib/fpTuner";
import { useI18n } from "@/lib/i18n";
import { formatTargets } from "@/lib/wafExclusions";

type PathMatch = "exact" | "subtree";

export type Approval = { path_match: PathMatch; expires_at: string | null };

export default function FPTunerTaskPanel({
  task,
  disabled,
  formatTime,
  onApprove,
  onDismiss,
}: {
  task: FPTunerTask;
  disabled: boolean;
  formatTime: (value: string | number | undefined) => string;
  onApprove: (approval: Approval) => void;
  onDismiss: () => void;
}) {
  const { tx } = useI18n();
  const [pathMatch, setPathMatch] = useState<PathMatch>("exact");
  const [expiresAt, setExpiresAt] = useState("");
  const [expiryError, setExpiryError] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const expiryRef = useRef<HTMLInputElement>(null);
  const { proposal, exclusion, group } = task;
  const tooLate = task.state === "proposed" && !!proposal?.kept_until && now >= Date.parse(proposal.kept_until);
  const text = stateText();
  const ruleText = pathMatch === "subtree" ? proposal?.rule_line_subtree : proposal?.rule_line;

  useEffect(() => {
    if (task.state !== "proposed") {
      return;
    }
    const timer = window.setInterval(() => setNow(Date.now()), 5000);
    return () => window.clearInterval(timer);
  }, [task.state]);

  function approve() {
    // An input that is filled in halfway has no value, and that would mean no expiry.
    if (expiryRef.current && !expiryRef.current.checkValidity()) {
      setExpiryError(true);
      return;
    }
    setExpiryError(false);
    onApprove({ path_match: pathMatch, expires_at: expiresAt ? new Date(expiresAt).toISOString() : null });
  }

  function stateText(): { kind: "info" | "success" | "error"; text: string } {
    switch (task.state) {
      case "proposing":
        return task.overdue
          ? { kind: "error", text: tx("The Gateway did not answer in time. Check that it is online, and ask again.") }
          : { kind: "info", text: tx("Asked for a proposal at {time}. The Gateway gets this with its next status and then asks the AI. It can take a minute or two.", { time: formatTime(task.requested_at_unix) }) };
      case "no_proposal":
        return { kind: "info", text: tx("The AI proposes no exclusion for this block.") };
      case "proposed":
        return tooLate
          ? { kind: "error", text: tx("The time for this proposal is over. Dismiss it and ask for a new one.") }
          : { kind: "info", text: tx("The AI proposes an exclusion. You can approve it until {time}.", { time: formatTime(proposal?.kept_until) }) };
      case "applying":
        return task.overdue
          ? { kind: "error", text: tx("The Gateway did not confirm in time. Look at its exclusions on WAF Exclusions before you ask again.") }
          : { kind: "info", text: tx("Approved. The Gateway applies it with its next status.") };
      case "applied":
        return task.duplicate
          ? { kind: "success", text: tx("The Gateway had this exclusion already, with the ID {id}.", { id: task.exclusion_id ?? "-" }) }
          : { kind: "success", text: tx("The Gateway applied the exclusion with the ID {id}.", { id: task.exclusion_id ?? "-" }) };
      default:
        return { kind: "error", text: tx("The Gateway could not do this: {error}", { error: serverMessage(task.error ?? "-", tx) }) };
    }
  }

  return (
    <section className="device-detail-section">
      <h3>{tx("Proposal")}</h3>
      <p role="status" className={`form-message ${text.kind}`}>
        {text.text}
      </p>
      <p className="section-subtitle waf-block-wrap">
        {tx("Block")}: {group.host} {group.method} {exclusion?.path ?? group.path} / {group.rule_id} ({group.matched_variable})
      </p>
      {proposal?.title ? <p className="section-subtitle waf-block-wrap">{proposal.title}</p> : null}
      {proposal?.reason ? (
        <p className="section-subtitle waf-block-wrap">
          {tx("Reason")}: {proposal.reason}
          {proposal.model || proposal.provider ? ` (${proposal.model || proposal.provider})` : ""}
        </p>
      ) : null}
      {proposal?.check && task.state === "proposed" ? <CheckResult check={proposal.check} /> : null}

      {task.state === "proposed" ? (
        <>
          <div className="form-grid">
            <label>
              <span>{tx("Path scope")}</span>
              <select value={pathMatch} onChange={(event) => setPathMatch(event.target.value as PathMatch)}>
                <option value="exact">{tx("This path only")}</option>
                {proposal?.rule_line_subtree ? <option value="subtree">{tx("This path and below")}</option> : null}
              </select>
            </label>
            <label>
              <span>{tx("Expiry (empty: none)")}</span>
              <input ref={expiryRef} type="datetime-local" max="9999-12-31T23:59" value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} />
            </label>
          </div>
          {expiryError ? (
            <p role="alert" className="form-message error">
              {tx("Enter the date and the time of the expiry, or clear the field for no expiry.")}
            </p>
          ) : null}
          {pathMatch === "subtree" ? <p className="section-subtitle">{tx("The check above is for this path only. The exclusion then also covers every path below it.")}</p> : null}
          <pre className="waf-block-rule" tabIndex={0} aria-label={tx("Rule text")}>
            {ruleText}
          </pre>
          <div className="inline-actions">
            <button type="button" disabled={disabled || tooLate} onClick={approve}>
              {tx("Approve and apply")}
            </button>
            <button type="button" className="secondary-btn" disabled={disabled} onClick={onDismiss}>
              {tx("Dismiss")}
            </button>
          </div>
        </>
      ) : (
        <>
          {task.approval ? (
            <p className="section-subtitle">
              {tx("Approved by {user} at {time}", { user: task.approval.approved_by, time: formatTime(task.approval.approved_at_unix) })}
              {" / "}
              {task.approval.path_match === "subtree" ? tx("This path and below") : tx("This path only")}
              {" / "}
              {tx("Expiry")}: {task.approval.expires_at ? formatTime(task.approval.expires_at) : tx("No expiry")}
            </p>
          ) : null}
          {task.state === "applied" ? (
            <p className="section-subtitle">
              <Link to="/waf-exclusions">{tx("To send it to other Gateways too, take it over on WAF Exclusions.")}</Link>
            </p>
          ) : null}
          {task.state === "applying" && waitsForGateway(task) ? null : (
            <div className="inline-actions">
              <button type="button" className="secondary-btn" disabled={disabled} onClick={onDismiss}>
                {task.state === "proposing" ? tx("Cancel") : tx("Close")}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function CheckResult({ check }: { check: ExclusionCheck }) {
  const { tx } = useI18n();
  const texts: string[] = [];
  const attacks = check.newly_allowed_attacks ?? [];
  switch (check.status) {
    case "passes":
      texts.push(tx("With this exclusion, the observed value passes."));
      break;
    case "still_blocked":
      texts.push(
        tx("With this exclusion, rule {rule} still blocks the observed value. After you apply it, wait for the next block of this request and ask again.", {
          rule: check.blocked_by ? formatTargets([check.blocked_by]) : "-",
        }),
      );
      break;
    case "not_reproduced":
      texts.push(tx("The observed value alone was not blocked, so the effect of the exclusion is unknown. The log may hold a shortened or hidden value."));
      break;
    default:
      texts.push(tx("The effect of the exclusion could not be checked for this block."));
  }
  texts.push(`${tx("Excluded rules")}: ${formatTargets(check.excluded ?? [])}`);
  if (!check.attacks_tried && (check.status === "passes" || check.status === "still_blocked")) {
    texts.push(tx("No sample attacks were tried, because this variable holds the whole path or query."));
  }
  return (
    <div className={check.status === "passes" && attacks.length === 0 ? "waf-block-check passes" : "waf-block-check"}>
      <strong>{tx("Check on the current rules")}</strong>
      {texts.map((text) => (
        <div key={text}>{text}</div>
      ))}
      {attacks.length > 0 ? (
        <strong>{tx("With this exclusion, these sample attacks are no longer blocked in this variable: {attacks}", { attacks: attacks.map((name) => tx(name)).join(", ") })}</strong>
      ) : null}
    </div>
  );
}
