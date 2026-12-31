import assert from "node:assert/strict";
import test from "node:test";
import {
  countInEffect,
  expiryTime,
  formatExclusionScope,
  formatExclusionTargets,
  matchesExclusionFilter,
  narrowerPathMatches,
  type FPTunerExclusion,
} from "./fPTunerExclusions.js";

const now = new Date(2026, 11, 31, 12, 0, 0);

test("expiryTime covers no expiry, days and the end of a date", () => {
  assert.equal(expiryTime("none", "", now), null);
  assert.equal(expiryTime("7", "", now), new Date(2027, 0, 7, 12, 0, 0).toISOString());
  assert.equal(expiryTime("date", "2027-01-02", now), new Date(2027, 0, 2, 23, 59, 59).toISOString());
  assert.equal(expiryTime("date", "2026-12-31", now), new Date(2026, 11, 31, 23, 59, 59).toISOString());
  for (const date of ["", "2026-12-30", "tomorrow"]) {
    assert.equal(expiryTime("date", date, now), undefined, date);
  }
});

test("formatExclusionScope names what the exclusion covers", () => {
  assert.equal(formatExclusionScope("a.example", "/search", "exact"), "Scope: only /search on a.example");
  assert.equal(formatExclusionScope("a.example", "/search", "subtree"), "Scope: /search on a.example and every path below it");
  assert.equal(formatExclusionScope("a.example", "/search", "prefix"), "Scope: every path of a.example that begins with /search");
  assert.equal(formatExclusionScope("a.example", "/", "subtree"), "Scope: every path of a.example");
  assert.equal(formatExclusionScope("a.example", "/", "exact"), "Scope: only / on a.example");
});

test("narrowerPathMatches offers no wider scope", () => {
  assert.deepEqual(narrowerPathMatches("prefix"), ["subtree", "exact"]);
  assert.deepEqual(narrowerPathMatches("subtree"), ["exact"]);
  assert.deepEqual(narrowerPathMatches("exact"), []);
});

test("countInEffect leaves out what has expired", () => {
  const exclusion: FPTunerExclusion = { origin: "local", host: "a.example", path: "/", path_match: "exact", targets: [] };
  assert.equal(countInEffect([{ ...exclusion, status: "active" }, { ...exclusion, status: "expired" }]), 1);
  assert.equal(countInEffect(undefined), 0);
});

test("matchesExclusionFilter looks for every word", () => {
  const exclusion: FPTunerExclusion = {
    id: 199000001,
    origin: "local",
    host: "shop.example.com",
    path: "/search",
    path_match: "exact",
    targets: [{ rule_id: 942100, matched_variable: "ARGS:q" }],
    created_by: "admin",
  };
  assert.equal(formatExclusionTargets(exclusion.targets), "942100 (ARGS:q)");
  for (const filter of ["", "shop", "SEARCH 942100", "args:q admin", "199000001"]) {
    assert.equal(matchesExclusionFilter(exclusion, filter), true, filter);
  }
  assert.equal(matchesExclusionFilter(exclusion, "shop login"), false);
});
