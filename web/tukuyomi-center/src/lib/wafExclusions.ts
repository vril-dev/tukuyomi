export type PathMatch = "exact" | "subtree" | "prefix";

export type ExclusionTarget = {
  rule_id: number;
  matched_variable: string;
};

export type WAFExclusion = {
  id?: number;
  center_id?: number;
  origin: "local" | "center";
  host: string;
  scheme?: string;
  path: string;
  path_match: PathMatch;
  targets: ExclusionTarget[];
  // It came from a rule file of the Gateway and does not reach rules of phase 1.
  loaded_last?: boolean;
  expires_at?: string;
  created_at?: string;
  created_by?: string;
  updated_at?: string;
  updated_by?: string;
  reason?: string;
  devices?: string[];
  status?: "active" | "expired";
  rule_line?: string;
};

export type WAFExclusionDevice = {
  device_id: string;
  state: "unsupported" | "pending" | "applied" | "failed";
  error?: string;
  desired_count: number;
  local_count: number;
  reported_at_unix?: number;
};

export type WAFExclusionsView = {
  etag?: string;
  exclusions?: WAFExclusion[];
  max_exclusions?: number;
  devices?: WAFExclusionDevice[];
};

export type ExclusionDraft = {
  // ETag of the list that the draft was made from. A later one would hide what another
  // operator has changed since.
  etag?: string;
  // Set for an exclusion that exists. Its host, path and rules stay as they are.
  centerID?: number;
  host: string;
  scheme: string;
  path: string;
  pathMatch: PathMatch;
  targets: { ruleID: string; variable: string }[];
  // Local date and time as in <input type="datetime-local">, or "" for no expiry.
  expiresAt: string;
  reason: string;
  devices: string[];
};

export const maxExclusionTargets = 5;

export function emptyDraft(etag?: string): ExclusionDraft {
  return {
    etag,
    host: "",
    scheme: "https",
    path: "",
    pathMatch: "exact",
    targets: [{ ruleID: "", variable: "" }],
    expiresAt: "",
    reason: "",
    devices: [],
  };
}

function toLocalInput(value: string | undefined): string {
  if (!value) {
    return "";
  }
  const time = new Date(value);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${time.getFullYear()}-${pad(time.getMonth() + 1)}-${pad(time.getDate())}T${pad(time.getHours())}:${pad(time.getMinutes())}`;
}

export function draftFromExclusion(exclusion: WAFExclusion, takeOver: boolean, etag?: string): ExclusionDraft {
  return {
    etag,
    centerID: takeOver ? undefined : exclusion.center_id,
    host: exclusion.host,
    scheme: exclusion.scheme ?? "",
    path: exclusion.path,
    // Center does not send the scope of old exclusions.
    pathMatch: exclusion.path_match === "prefix" ? "exact" : exclusion.path_match,
    targets: exclusion.targets.map((target) => ({ ruleID: String(target.rule_id), variable: target.matched_variable })),
    expiresAt: toLocalInput(exclusion.expires_at),
    reason: exclusion.reason ?? "",
    devices: takeOver ? [] : (exclusion.devices ?? []),
  };
}

// draftPayload returns the body of the request. The Center checks it.
export function draftPayload(draft: ExclusionDraft, original?: WAFExclusion): Record<string, unknown> {
  const changed: Record<string, unknown> = {
    path_match: draft.pathMatch,
    reason: draft.reason,
    devices: draft.devices,
  };
  // The input holds no seconds. An expiry that was not touched must not move.
  if (!original || draft.expiresAt !== toLocalInput(original.expires_at)) {
    changed.expires_at = draft.expiresAt ? new Date(draft.expiresAt).toISOString() : null;
  }
  if (draft.centerID) {
    return changed;
  }
  return {
    ...changed,
    host: draft.host.trim(),
    scheme: draft.scheme,
    path: draft.path.trim(),
    targets: draft.targets
      .filter((target) => target.ruleID.trim() || target.variable.trim())
      .map((target) => ({ rule_id: Number(target.ruleID) || 0, matched_variable: target.variable.trim() })),
  };
}

export function formatTargets(targets: ExclusionTarget[]): string {
  return targets.map((target) => `${target.rule_id} (${target.matched_variable})`).join(", ");
}
