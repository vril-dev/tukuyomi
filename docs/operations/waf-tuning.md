[English](waf-tuning.md) | [日本語](waf-tuning.ja.md)

# WAF False Positive Tuning Procedure

This document describes practical operating steps to safely reduce false positives with tukuyomi + Coraza + CRS.

## 1. Collect Evidence First

1. Retrieve logs through the admin API and identify the `rule_id` and `path`. With CRS, the `rule_id` of a `waf_block` event is `949110`, the rule that evaluates the anomaly score. The rule to mitigate is `matched_rule_id`, the one that detected the request.
2. Trace the same `req_id` through `/tukuyomi-api/logs/read?src=waf&req_id=<id>` and narrow the client conditions (IP/UA/query).
3. Always keep a reproducible HTTP request (curl or E2E).

## 2. Narrow the Impact Scope

1. Confirm whether it happens only on a single endpoint.
2. Confirm whether it is limited to a specific parameter or specific method.
3. Keep evidence that justifies the conclusion that it is not actually an attack pattern (specification, screen behavior, backend implementation).

## 3. Mitigate Narrowly

Recommended order:

1. Write a rule with `ctl:ruleRemoveById` in a base rule file on the `Rules` screen (under `Base WAF rules`, for example `tukuyomi.conf`) to remove a single rule id, narrowed to the affected path.
2. If that is not enough, set an `extra_rule` only on the affected path in `Bypass Rules`. The path is then inspected only by the rules of that snippet, not by the base rule set.
3. Use a broader path bypass only as a last resort (time-boxed, and roll it back later).

`extra_rule` is a Coraza-backed tuning hook. On a path that has an `extra_rule`, the WAF uses only the rules in that snippet instead of the base rule set (CRS and `tukuyomi.conf`), so the CRS does not inspect that path. Write every rule the path needs in the snippet. A snippet under `Rules` > Advanced > `Bypass snippets` is loaded only for the paths that name it, so a `ctl:ruleRemoveById` rule placed there cannot remove a rule of the base rule set. When a non-Coraza WAF engine is active,
use full bypass entries or engine-native tuning instead of Coraza snippets.

Bypass Rules JSON example:

```json
{
  "default": {
    "entries": []
  },
  "hosts": {
    "example.com": {
      "entries": [
        { "path": "/search", "extra_rule": "orders-preview.conf" }
      ]
    }
  }
}
```

Host scope precedence is exact `host:port`, then bare `host`, then `default`. A host-specific scope replaces the default scope; it does not merge with it.

`orders-preview.conf` managed from `Rules`:

```conf
SecRuleEngine On

SecRule ARGS:q "@rx (?i)(<script|union([[:space:]]+all)?[[:space:]]+select|benchmark\s*\(|sleep\s*\()" \
  "id:100001,phase:2,deny,status:403,log,msg:'suspicious search query'"
```

### Request Body False Positives

Since 1.6.0, form, multipart, JSON and XML request bodies are inspected (`waf.request_body`). When a block comes from a body argument, the event's `matched_variable` points at it (for example `ARGS_POST:comment` or a `json.` key), and events decided by the body policy carry `request_body_reason`.

1. Tune the rule for that argument first, with `ctl:ruleRemoveTargetById` in a base rule file. `extra_rule` is not suited to this, because it replaces the base rules on that path.
2. For a path whose body must not be inspected, such as a large upload endpoint, add a bypass entry with `"request_body": "skip"`. The WAF keeps checking the URL, headers and cookies of that path.
3. While investigating, `waf.request_body.mode = detect` records body-caused blocks as `waf_block_dry_run` events without stopping requests. It applies to every host, so give it an expiry.
4. `waf.request_body.mode = off` stops the inspection of request bodies and is the last resort.

## 4. Review CRS Settings

1. Check the Paranoia Level through the DB-backed CRS setup asset imported from `rules/crs/crs-setup.conf`.
2. Start from `PL1` during initial rollout and raise it gradually.
3. Confirm that the anomaly threshold has not been lowered too aggressively.

## 5. Validate the Change

1. Add the reproducer request that used to false-positive to CI/automated tests.
2. Confirm that representative attack payloads (XSS/SQLi) are still blocked.
3. Monitor logs for over-blocking and misses during the first 24 hours after the change.

## 6. Change Management

1. Review tuning changes through a PR.
2. Record the reason, target path, target Rule ID, and expiry in the PR description.
3. If you add a temporary workaround, create an Issue for its removal deadline.
