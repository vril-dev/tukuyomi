import { translateCurrent } from "./i18n.js";

export type PathMatch = "exact" | "subtree" | "prefix";

export type ExclusionTarget = {
  rule_id: number;
  matched_variable: string;
};

export type FPTunerExclusion = {
  id?: number;
  origin: "local" | "center";
  center_id?: number;
  host: string;
  scheme?: string;
  path: string;
  path_match: PathMatch;
  targets: ExclusionTarget[];
  // It came from a rule file and does not reach rules of phase 1.
  loaded_last?: boolean;
  expires_at?: string;
  created_at?: string;
  created_by?: string;
  proposal_id?: string;
  provider?: string;
  model?: string;
  reason?: string;
  status?: "active" | "expired";
  rule_line?: string;
  file?: string;
};

export type FPTunerExclusionsResponse = {
  etag?: string;
  exclusions?: FPTunerExclusion[];
  max_exclusions?: number;
  in_rule_files?: FPTunerExclusion[];
  unmovable_in_rule_files?: string[];
  center_exclusions_locked?: boolean;
};

export type ExpiryChoice = "none" | "7" | "30" | "90" | "date";

export const expiryChoices: ExpiryChoice[] = ["none", "7", "30", "90", "date"];

export function formatExpiryChoice(choice: ExpiryChoice): string {
  switch (choice) {
    case "none":
      return translateCurrent("No expiry");
    case "date":
      return translateCurrent("Until a date");
    default:
      return translateCurrent("{days} days", { days: choice });
  }
}

// expiryTime returns null for no expiry, and undefined while no valid date is chosen. A
// date counts until its end in the time zone of the operator.
export function expiryTime(choice: ExpiryChoice, date: string, now: Date): string | null | undefined {
  if (choice === "none") {
    return null;
  }
  if (choice !== "date") {
    return new Date(now.getTime() + Number(choice) * 24 * 60 * 60 * 1000).toISOString();
  }
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!match) {
    return undefined;
  }
  const end = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]), 23, 59, 59);
  return end.getTime() > now.getTime() ? end.toISOString() : undefined;
}

export function formatExclusionScope(host: string, path: string, match: PathMatch): string {
  if (match === "exact") {
    return translateCurrent("Scope: only {path} on {host}", { host, path });
  }
  if (path === "/") {
    return translateCurrent("Scope: every path of {host}", { host });
  }
  if (match === "subtree") {
    return translateCurrent("Scope: {path} on {host} and every path below it", { host, path });
  }
  return translateCurrent("Scope: every path of {host} that begins with {path}", { host, path });
}

export function formatExclusionTargets(targets: ExclusionTarget[]): string {
  return targets
    .map((target) => (target.matched_variable ? `${target.rule_id} (${target.matched_variable})` : String(target.rule_id)))
    .join(", ");
}

// narrowerPathMatches lists what the scope can become without a new approval.
export function narrowerPathMatches(current: PathMatch): PathMatch[] {
  const order: PathMatch[] = ["prefix", "subtree", "exact"];
  return order.slice(order.indexOf(current) + 1);
}

export function countInEffect(exclusions: FPTunerExclusion[] | undefined): number {
  return (exclusions ?? []).filter((exclusion) => exclusion.status !== "expired").length;
}

export function matchesExclusionFilter(exclusion: FPTunerExclusion, filter: string): boolean {
  const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
  const text = [
    exclusion.id,
    exclusion.host,
    exclusion.path,
    formatExclusionTargets(exclusion.targets),
    exclusion.created_by,
    exclusion.reason,
    exclusion.file,
  ]
    .join(" ")
    .toLowerCase();
  return words.every((word) => text.includes(word));
}
