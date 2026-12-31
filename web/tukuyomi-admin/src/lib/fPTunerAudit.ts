import { formatExclusionTargets, type ExclusionTarget } from "./fPTunerExclusions.js";
import { translateCurrent } from "./i18n.js";

export type FPTunerAuditEntry = {
  ts?: string;
  service?: string;
  event?: string;
  actor?: string;
  ip?: string;
  proposal_id?: string;
  proposal_hash?: string;
  target_path?: string;
  mode?: string;
  source?: string;
  count?: number;
  simulate?: boolean;
  approval_required?: boolean;
  approval_token?: unknown;
  approval_error?: string;
  hot_reloaded?: boolean;
  exclusion_id?: number;
  host?: string;
  path?: string;
  path_match?: string;
  targets?: ExclusionTarget[];
  expires_at?: string;
  provider?: string;
  model?: string;
  reason?: string;
  check?: string;
  decisions?: { event_id?: string; rule_id?: number; decision?: string; reason?: string }[];
  center_revision?: string;
  error?: string;
};

export type FPTunerAuditDetail = {
  label: string;
  value: string;
};

export function formatFPTunerAuditAction(event: string | undefined): string {
  switch (String(event ?? "").trim()) {
    case "fp_tuner_propose":
    case "fp_tuner_propose_error":
      return translateCurrent("propose");
    case "fp_tuner_apply_simulate":
    case "fp_tuner_apply_success":
    case "fp_tuner_apply_duplicate":
    case "fp_tuner_apply_denied":
    case "fp_tuner_apply_error":
      return translateCurrent("apply");
    case "fp_tuner_exclusion_update":
    case "fp_tuner_exclusion_update_error":
      return translateCurrent("change an exclusion");
    case "fp_tuner_exclusion_delete":
    case "fp_tuner_exclusion_delete_error":
      return translateCurrent("remove an exclusion");
    case "fp_tuner_exclusion_adopt":
    case "fp_tuner_exclusion_adopt_error":
      return translateCurrent("move exclusions from rule files");
    case "fp_tuner_center_exclusions":
    case "fp_tuner_center_exclusions_error":
      return translateCurrent("exclusions of Center");
    default:
      return translateCurrent("action");
  }
}

export function formatFPTunerAuditStatus(event: string | undefined): string {
  switch (String(event ?? "").trim()) {
    case "fp_tuner_propose":
      return translateCurrent("proposed");
    case "fp_tuner_apply_simulate":
      return translateCurrent("simulated");
    case "fp_tuner_apply_success":
    case "fp_tuner_center_exclusions":
      return translateCurrent("applied");
    case "fp_tuner_exclusion_update":
      return translateCurrent("changed");
    case "fp_tuner_exclusion_delete":
      return translateCurrent("removed");
    case "fp_tuner_exclusion_adopt":
      return translateCurrent("moved");
    case "fp_tuner_apply_duplicate":
      return translateCurrent("duplicate");
    case "fp_tuner_apply_denied":
      return translateCurrent("denied");
    case "fp_tuner_propose_error":
    case "fp_tuner_apply_error":
    case "fp_tuner_exclusion_update_error":
    case "fp_tuner_exclusion_delete_error":
    case "fp_tuner_exclusion_adopt_error":
    case "fp_tuner_center_exclusions_error":
      return translateCurrent("error");
    default:
      return translateCurrent("unknown");
  }
}

export function formatFPTunerProposalSummary(entry: FPTunerAuditEntry): string {
  const proposalID = String(entry.proposal_id ?? "").trim();
  const proposalHash = String(entry.proposal_hash ?? "").trim();
  if (proposalID && proposalHash) {
    return `${proposalID} (${proposalHash.slice(0, 8)})`;
  }
  if (proposalID) {
    return proposalID;
  }
  if (proposalHash) {
    return proposalHash.slice(0, 8);
  }
  return "-";
}

export function buildFPTunerAuditDetails(entry: FPTunerAuditEntry): FPTunerAuditDetail[] {
  const details: FPTunerAuditDetail[] = [];
  pushDetail(details, translateCurrent("Time"), entry.ts);
  pushDetail(details, translateCurrent("Event"), entry.event);
  pushDetail(details, translateCurrent("Actor"), entry.actor);
  pushDetail(details, translateCurrent("IP"), entry.ip);
  pushDetail(details, translateCurrent("Target Path"), entry.target_path);
  pushDetail(details, translateCurrent("Proposal"), formatFPTunerProposalSummary(entry), formatFPTunerProposalSummary(entry) !== "-");
  pushDetail(details, translateCurrent("Exclusion ID"), entry.exclusion_id ? String(entry.exclusion_id) : "");
  pushDetail(details, translateCurrent("Host"), entry.host);
  pushDetail(details, translateCurrent("Path"), entry.path);
  pushDetail(details, translateCurrent("Path scope"), entry.path_match);
  pushDetail(details, translateCurrent("Excluded rules"), Array.isArray(entry.targets) ? formatExclusionTargets(entry.targets) : "");
  pushDetail(details, translateCurrent("Expiry"), entry.expires_at);
  pushDetail(details, translateCurrent("Reason"), entry.reason);
  pushDetail(details, translateCurrent("Provider"), entry.provider);
  pushDetail(details, translateCurrent("Model"), entry.model);
  pushDetail(details, translateCurrent("Check on the current rules"), entry.check);
  for (const decision of entry.decisions ?? []) {
    pushDetail(
      details,
      translateCurrent("Decision"),
      [decision.event_id, decision.rule_id, decision.decision, decision.reason].filter(Boolean).join(" / "),
    );
  }
  pushDetail(details, translateCurrent("Mode"), entry.mode);
  pushDetail(details, translateCurrent("Source"), entry.source);
  pushDetail(details, translateCurrent("Count"), typeof entry.count === "number" ? String(entry.count) : "");
  pushDetail(details, translateCurrent("Simulate"), typeof entry.simulate === "boolean" ? String(entry.simulate) : "");
  pushDetail(details, translateCurrent("Approval Required"), typeof entry.approval_required === "boolean" ? String(entry.approval_required) : "");
  pushDetail(details, translateCurrent("Approval Token"), stringifyUnknown(entry.approval_token));
  pushDetail(details, translateCurrent("Approval Error"), entry.approval_error);
  pushDetail(details, translateCurrent("Hot Reloaded"), typeof entry.hot_reloaded === "boolean" ? String(entry.hot_reloaded) : "");
  pushDetail(details, translateCurrent("Error"), entry.error);
  return details;
}

function pushDetail(details: FPTunerAuditDetail[], label: string, value: string | undefined, include = true) {
  const normalized = String(value ?? "").trim();
  if (!include || normalized === "") {
    return;
  }
  details.push({ label, value: normalized });
}

function stringifyUnknown(value: unknown): string {
  if (value == null) {
    return "";
  }
  if (typeof value === "string") {
    return value.trim();
  }
  return JSON.stringify(value);
}
