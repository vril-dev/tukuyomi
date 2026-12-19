[English](waf-tuning.md) | [日本語](waf-tuning.ja.md)

# WAF False Positive Tuning Procedure

This document describes practical operating steps to safely reduce false positives with tukuyomi + Coraza + CRS.

## 1. Collect Evidence First

1. Retrieve logs through the admin API and identify the `rule_id` and `path`.
2. Trace the same `req_id` through `/tukuyomi-api/logs/read?src=waf&req_id=<id>` and narrow the client conditions (IP/UA/query).
3. Always keep a reproducible HTTP request (curl or E2E).

## 2. Narrow the Impact Scope

1. Confirm whether it happens only on a single endpoint.
2. Confirm whether it is limited to a specific parameter or specific method.
3. Keep evidence that justifies the conclusion that it is not actually an attack pattern (specification, screen behavior, backend implementation).

## 3. Mitigate Narrowly

Recommended order:

1. Set an `extra_rule` only on the affected path in `Bypass Rules`.
2. If needed, create a dedicated `*.conf` asset from `Rules` > Advanced > `Bypass snippets` and disable the target rule narrowly with `ctl:ruleRemoveById`.
3. Use a broader path bypass only as a last resort (time-boxed, and roll it back later).

`extra_rule` is a Coraza-backed tuning hook. When a non-Coraza WAF engine is active,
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

1. Tune the rule for that argument first, with `extra_rule` or `ctl:ruleRemoveTargetById`.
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
