import assert from "node:assert/strict";
import test from "node:test";
import {
  buildFPTunerAuditDetails,
  formatFPTunerAuditAction,
  formatFPTunerAuditStatus,
  formatFPTunerProposalSummary,
} from "./fPTunerAudit.js";

test("formatFPTunerAuditAction and status map representative events", () => {
  assert.equal(formatFPTunerAuditAction("fp_tuner_propose"), "propose");
  assert.equal(formatFPTunerAuditAction("fp_tuner_apply_success"), "apply");
  assert.equal(formatFPTunerAuditStatus("fp_tuner_propose"), "proposed");
  assert.equal(formatFPTunerAuditStatus("fp_tuner_apply_simulate"), "simulated");
  assert.equal(formatFPTunerAuditStatus("fp_tuner_apply_error"), "error");
});

test("formatFPTunerProposalSummary compacts proposal metadata", () => {
  assert.equal(
    formatFPTunerProposalSummary({
      proposal_id: "fp-2026-001",
      proposal_hash: "abcdef1234567890",
    }),
    "fp-2026-001 (abcdef12)"
  );
  assert.equal(formatFPTunerProposalSummary({ proposal_hash: "1234567890" }), "12345678");
  assert.equal(formatFPTunerProposalSummary({}), "-");
});

test("audit entries of the exclusions show scope, expiry and reason", () => {
  assert.equal(formatFPTunerAuditAction("fp_tuner_exclusion_delete"), "remove an exclusion");
  assert.equal(formatFPTunerAuditStatus("fp_tuner_exclusion_delete"), "removed");
  assert.equal(formatFPTunerAuditStatus("fp_tuner_exclusion_adopt_error"), "error");
  assert.equal(formatFPTunerAuditStatus("fp_tuner_center_exclusions"), "applied");
  const details = buildFPTunerAuditDetails({
    event: "fp_tuner_apply_success",
    exclusion_id: 199000001,
    host: "shop.example.com",
    path: "/search",
    path_match: "exact",
    targets: [{ rule_id: 942100, matched_variable: "ARGS:q" }],
    expires_at: "2027-03-31T00:00:00Z",
    model: "a-model",
    reason: "ordinary text",
    decisions: [{ event_id: "e1", rule_id: 942100, decision: "proposal", reason: "ordinary text" }],
  });
  for (const [label, value] of [
    ["Exclusion ID", "199000001"],
    ["Excluded rules", "942100 (ARGS:q)"],
    ["Expiry", "2027-03-31T00:00:00Z"],
    ["Model", "a-model"],
    ["Decision", "e1 / 942100 / proposal / ordinary text"],
  ]) {
    assert.ok(details.some((detail) => detail.label === label && detail.value === value), label);
  }
});

test("buildFPTunerAuditDetails returns representative detail fields", () => {
  const details = buildFPTunerAuditDetails({
    ts: "2026-04-01T00:00:00Z",
    event: "fp_tuner_apply_denied",
    actor: "alice@example.com",
    ip: "203.0.113.10",
    proposal_id: "fp-2026-001",
    proposal_hash: "abcdef1234567890",
    target_path: "tukuyomi.conf",
    simulate: false,
    approval_required: true,
    approval_error: "approval token expired",
  });

  assert.deepEqual(details.slice(0, 5), [
    { label: "Time", value: "2026-04-01T00:00:00Z" },
    { label: "Event", value: "fp_tuner_apply_denied" },
    { label: "Actor", value: "alice@example.com" },
    { label: "IP", value: "203.0.113.10" },
    { label: "Target Path", value: "tukuyomi.conf" },
  ]);
  assert.ok(details.some((detail) => detail.label === "Proposal" && detail.value === "fp-2026-001 (abcdef12)"));
  assert.ok(details.some((detail) => detail.label === "Approval Error" && detail.value === "approval token expired"));
});
