[English](fp-tuner-api.md) | [日本語](fp-tuner-api.ja.md)

# FP Tuner API Contract (v1)

This document defines the current API contract for Coraza false-positive exclusion tuning over the HTTP provider path.

## Endpoints

- `POST /tukuyomi-api/fp-tuner/propose`
- `POST /tukuyomi-api/fp-tuner/apply`

## 1) Propose

### Request

```json
{
  "target_path": "tukuyomi.conf",
  "event": {
    "event_id": "manual-test-001",
    "method": "GET",
    "scheme": "https",
    "host": "search.example.com",
    "path": "/search",
    "query": "q=select+*+from+users",
    "rule_id": 100004,
    "status": 403,
    "matched_variable": "ARGS:q",
    "matched_value": "select * from users"
  }
}
```

Notes:
- `event` is optional. If omitted, server tries the latest `waf_block` event from DB `waf_events`.
- Unknown fields are rejected.
- The exclusion is for the rule that detected the request. With CRS, the `rule_id` of a `waf_block` event is `949110`, the rule that evaluates the anomaly score. When `event` is omitted, or picked on the `FP Tuner` screen, `matched_rule_id` is used instead. When you write the `event` yourself, set `rule_id` to the value of `matched_rule_id`.
- `rule_phase` is optional. It takes the value of `matched_rule_phase` of the event.
- When several rules added to the score, one proposal excludes one rule. If the request is still blocked after apply, propose again from the new event.
- An exclusion that would have no effect is not proposed. The answer is `422` in these cases:
  - `rule_id` is a rule that evaluates the anomaly score, such as `949110`. Events recorded by v1.8.1 or earlier have no `matched_rule_id`, so blocks by CRS in them fall under this case.
  - The rule runs in the request header phase (`phase:1`). The CRS rules of this phase run before an exclusion in `tukuyomi.conf`.
  - The name in `matched_variable` has characters that a rule cannot carry. Letters, digits and `_ . : ! - [ ]` are allowed.
- The provider is expected to either return one safe scoped Coraza exclusion proposal or an explicit `no_proposal`.

### Response

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "mode": "http",
  "source": "request",
  "approval": {
    "required": true,
    "token": "6f9d...token..."
  },
  "input": {
    "event_id": "manual-test-001",
    "method": "GET",
    "scheme": "https",
    "host": "search.example.com",
    "path": "/search",
    "query": "q=select+*+from+users",
    "rule_id": 100004,
    "status": 403,
    "matched_variable": "ARGS:q",
    "matched_value": "select * from users"
  },
  "proposal": {
    "id": "fp-http-001",
    "title": "Scoped false-positive tuning suggestion",
    "summary": "Scoped false-positive tuning suggestion.",
    "reason": "Provider-generated response for HTTP FP tuner flow.",
    "confidence": 0.84,
    "target_path": "tukuyomi.conf",
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  }
}
```

Notes:
- `approval.required=true` means non-simulated apply requires `approval_token`.

### Response (`no_proposal`)

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "mode": "http",
  "source": "request",
  "approval": {
    "required": false
  },
  "input": {
    "event_id": "manual-test-001",
    "method": "GET",
    "scheme": "https",
    "host": "search.example.com",
    "path": "/search",
    "query": "q=select+*+from+users",
    "rule_id": 100004,
    "status": 403,
    "matched_variable": "ARGS:q",
    "matched_value": "select * from users"
  },
  "no_proposal": {
    "decision": "no_proposal",
    "reason": "The evidence does not justify a safe Coraza scoped exclusion for this event.",
    "confidence": 0.12
  }
}
```

## 2) Apply

### Request

```json
{
  "proposal": {
    "id": "fp-http-001",
    "target_path": "tukuyomi.conf",
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123,phase:1,pass,nolog,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  },
  "simulate": true,
  "approval_token": "6f9d...token..."
}
```

Notes:
- `simulate` defaults to `true`.
- `rule_line` is validated against a strict allowlist pattern.
- When `fp_tuner.require_approval=true` and `simulate=false`, `approval_token` is required.

### Response (simulate)

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "simulated": true,
  "hot_reloaded": false,
  "reloaded_file": "tukuyomi.conf",
  "preview_etag": "W/\"sha256:...\""
}
```

### Response (real apply)

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "etag": "W/\"sha256:...\"",
  "hot_reloaded": true,
  "reloaded_file": "tukuyomi.conf"
}
```

## Security Behavior

- Provider request payload is sanitized before external send.
- Provider is instructed to reason about Coraza / ModSecurity-compatible host-aware scoped exclusions only.
- Provider may return `no_proposal` when the event is not a credible false positive or evidence is insufficient. It takes precedence over an exclusion rule in the same response. A response whose `decision` is neither `proposal` nor `no_proposal` is an error.
- Safe proposal scope is bound to observed `scheme + host[:default-port] + path + rule_id + matched_variable`.
- For `http:80` and `https:443`, host scope may use a narrow optional-default-port regex such as `^example\.com(:80)?$` or `^example\.com(:443)?$`.
- Masked categories include bearer/jwt-like tokens, email, IPv4, and common secret query keys. The path is masked segment by segment (separated by `/`), and the other segments are sent as they are. When a part of the path is masked, the returned exclusion rule is still for the observed path.
- Only scoped exclusion format is accepted for apply.
- Propose/apply actions are appended to `fp_tuner.audit_file` (default `audit/fp-tuner-audit.ndjson`).
- Ensure the audit path is writable by the runtime UID/GID (`PUID`/`GUID`).

## Related Settings

These settings are in the `fp_tuner` block of DB `app_config`:

- `fp_tuner.endpoint`: the provider URL. It is empty by default, and propose returns `502` while it is empty. Set it on the `Settings` screen (`FP Tuner Endpoint`), save, and restart the Gateway.
- `fp_tuner.api_key`: sent to the provider as a Bearer token when the provider needs authentication
- `fp_tuner.model`: the model name
- `fp_tuner.timeout_sec`: the timeout toward the provider (default `60`, 1 to 300). An environment that has been in use since v1.8.1 or earlier has the former default of `15` stored, which can be too short for an LLM. Change it to `60`.
- `fp_tuner.require_approval` (`true` by default)
- `fp_tuner.approval_ttl_sec` (default `600`, 10 to 86400)
- `fp_tuner.audit_file` (default `audit/fp-tuner-audit.ndjson`)

## End-to-End Check

`make fp-tuner-smoke` starts a Gateway with a DB of its own and checks the whole flow: CRS blocks a request, an exclusion is proposed, approved and applied, and the request passes. It also checks that an attack gets no exclusion and stays blocked. A mock answers for the LLM, so no API key is needed.

To check with a real LLM, set `FP_TUNER_SMOKE_LIVE=1` and the environment variables of the providers below. `FP_TUNER_SMOKE_PROVIDERS` limits the check to `claude` or `openai`. Only made-up requests are sent.

```bash
FP_TUNER_SMOKE_LIVE=1 FP_TUNER_SMOKE_PROVIDERS=claude make fp-tuner-smoke
```

## Command Providers

The bridge passes the request of the Gateway to the standard input of a command and returns the JSON on its standard output to the Gateway.

- Bridge server: `scripts/fp_tuner_provider_bridge.py`
- Example command provider: `scripts/fp_tuner_provider_cmd_example.sh`
- `FP_TUNER_BRIDGE_MODE=command`: run the command. Without it, the bridge returns a fixed answer
- `FP_TUNER_BRIDGE_COMMAND`: the command to run
- `FP_TUNER_BRIDGE_COMMAND_TIMEOUT_SEC`: the timeout of the command (default `50`)

Keep the timeouts in this order, from short to long: the provider script (default `45`), the bridge (`50`), and `fp_tuner.timeout_sec` of the Gateway (`60`). Otherwise the reason for a failure does not reach the Gateway.

The next two scripts ask the LLM only whether an exclusion is justified and why. The bridge builds the exclusion rule from the observed event.

### OpenAI-Compatible Command Provider

- Script: `scripts/fp_tuner_provider_openai.sh`
- Required envs:
  - `FP_TUNER_OPENAI_API_KEY` (or `OPENAI_API_KEY`)
  - `FP_TUNER_OPENAI_MODEL` (or `OPENAI_MODEL`, or provider request `model`)
- Optional envs:
  - `FP_TUNER_OPENAI_EFFORT` (how much the model reasons, such as `low`, `medium` or `high`; the levels differ by model; when it is not set, it is not sent and the default of the model applies)
  - `FP_TUNER_OPENAI_API_TYPE` (`responses` default, or `chat`)
  - `FP_TUNER_OPENAI_BASE_URL` (default `https://api.openai.com/v1`)
  - `FP_TUNER_OPENAI_ENDPOINT` (override full endpoint URL)
  - `FP_TUNER_OPENAI_TIMEOUT_SEC` (default `45`)

### Claude Messages Command Provider

- Script: `scripts/fp_tuner_provider_claude.sh`
- Required envs:
  - `FP_TUNER_CLAUDE_API_KEY` (or `ANTHROPIC_API_KEY`)
- Optional envs:
  - `FP_TUNER_CLAUDE_MODEL` (or `ANTHROPIC_MODEL`, or provider request `model`; without any of them, `claude-sonnet-5-6` is used)
  - `FP_TUNER_CLAUDE_EFFORT` (how much the model reasons, such as `low`, `medium` or `high`; the levels differ by model; when it is not set, it is not sent and the default of the model applies)
  - `FP_TUNER_CLAUDE_BASE_URL` (default `https://api.anthropic.com`)
  - `FP_TUNER_CLAUDE_ENDPOINT` (override full endpoint URL, default `/v1/messages`)
  - `FP_TUNER_CLAUDE_API_VERSION` (default `2023-06-01`)
  - `FP_TUNER_CLAUDE_BETA` (optional `anthropic-beta` header value)
  - `FP_TUNER_CLAUDE_TIMEOUT_SEC` (default `45`)
  - `FP_TUNER_CLAUDE_MAX_TOKENS` (default `4096`; it includes the thinking of models that think before they answer)
