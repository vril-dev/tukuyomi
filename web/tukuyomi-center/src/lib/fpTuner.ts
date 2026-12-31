import type { ExclusionTarget, WAFExclusion } from "@/lib/wafExclusions";

export type WAFBlockGroup = {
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

export type WAFBlocksView = {
  // False for a user who can only read.
  can_write: boolean;
  supported: boolean;
  enabled: boolean;
  records: number;
  groups: WAFBlockGroup[];
  omitted_groups?: number;
  received_at_unix: number;
  requested_at_unix: number;
};

export type ExclusionCheck = {
  status: "passes" | "still_blocked" | "not_reproduced" | "unavailable";
  excluded: ExclusionTarget[] | null;
  blocked_by?: ExclusionTarget;
  newly_allowed_attacks?: string[];
  attacks_tried: boolean;
};

export type FPTunerProposal = {
  title?: string;
  summary?: string;
  reason?: string;
  confidence?: number;
  provider?: string;
  model?: string;
  check?: ExclusionCheck;
  rule_line?: string;
  rule_line_subtree?: string;
  kept_until?: string;
};

export type FPTunerTask = {
  id: string;
  state: "proposing" | "proposed" | "no_proposal" | "applying" | "applied" | "failed";
  group: WAFBlockGroup;
  requested_by: string;
  requested_at_unix: number;
  proposal?: FPTunerProposal;
  approval?: { path_match: "exact" | "subtree"; expires_at?: string; approved_by: string; approved_at_unix: number };
  exclusion?: WAFExclusion;
  exclusion_id?: number;
  duplicate?: boolean;
  error?: string;
  overdue: boolean;
};

// serverMessage translates what Center or a Gateway answered. The text of an error that is
// not in the dictionary stays as it is.
export function serverMessage(message: string, tx: (key: string) => string): string {
  return tx(message.replace(/^(invalid FP Tuner request|invalid WAF blocks|the FP Tuner task of the device has changed): /, ""));
}

// waitsForGateway is true while Center still asks the Gateway to work on the task.
export function waitsForGateway(task: FPTunerTask | null): boolean {
  return !!task && !task.overdue && (task.state === "proposing" || task.state === "applying");
}
