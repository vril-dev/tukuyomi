[English](fp-tuner-api.md) | [日本語](fp-tuner-api.ja.md)

# FP Tuner API Contract (v1)

This document defines the FP Tuner API and the providers that judge whether a block is a false positive.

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
- An exclusion that would have no effect is not proposed. The answer is `422` in these cases:
  - `rule_id` is a rule that evaluates the anomaly score, such as `949110`. Events recorded by v1.8.1 or earlier have no `matched_rule_id`, so blocks by CRS in them fall under this case.
  - The rule runs in the request header phase (`phase:1`). The CRS rules of this phase run before an exclusion in `tukuyomi.conf`.
  - The path is in `Bypass Rules`. The base rules do not inspect it.
  - The same rule still blocks the observed value with the exclusion.
  - `rule_id` stands for a limit of the request body inspection (`waf.request_body`).
  - The name in `matched_variable` has characters that a rule cannot carry. Letters, digits and `_ . : ! - [ ]` are allowed. An argument without a name is refused too, because its exclusion would cover every argument.
  - `path` holds `\` or `%{`, is not UTF-8, or is longer than 2048 bytes. Coraza expands `%{...}`, so the exclusion would cover other paths.
- `events` (20 at most) in place of `event` proposes for several events at once.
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
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  }
}
```

Notes:
- `approval.required=true` means non-simulated apply requires `approval_token`.
- `check` is what the Gateway found when it tried the exclusion on the current rules.

#### Check of the exclusion (`check`)

Before it asks the LLM, the Gateway builds a request with the observed value and inspects it with the exclusion added to the current rules. The check stays inside the Gateway. It changes neither the active rules nor the log.

```json
"check": {
  "status": "passes",
  "excluded": [
    { "rule_id": 942100, "matched_variable": "ARGS:q" },
    { "rule_id": 100004, "matched_variable": "ARGS:q" }
  ],
  "newly_allowed_attacks": ["SQL injection: always true"]
}
```

- `excluded`: what the exclusion covers. When other rules block the same value in the same variable too, they are added to the same proposal (5 at most), so one approval covers them all.
- `status` is one of these:
  - `passes`: the observed value passes with the exclusion.
  - `still_blocked`: a rule still blocks it, such as one that inspects another variable. `blocked_by` holds that rule. After you apply the exclusion, propose again from the new event.
  - `not_reproduced`: the observed value alone was not blocked, so the effect is unknown. This happens when the log holds a shortened value, when `observability.request_log.matched_values` is off and hides it, or when several parts of the request added up to the block.
  - `unavailable`: this event cannot be checked.
- `newly_allowed_attacks`: sample attacks that are blocked now and would pass in the same variable with the exclusion. Nine typical ones are tried. An empty list does not guarantee that no other attack passes.
- `attacks_tried`: whether the sample attacks were tried. It is `false` for a variable that holds the whole path or query, such as `REQUEST_URI`.

An exclusion covers every path that begins with the observed one. One for `/search` also covers `/search/admin` and `/search-internal`, and one for `/` covers the whole host.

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
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  },
  "simulate": true,
  "approval_token": "6f9d...token..."
}
```

Notes:
- `simulate` defaults to `true`.
- `rule_line` is validated against a strict allowlist pattern.
- `proposal.id` holds at most 64 letters, digits and `. _ : -`.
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
- Masked categories include bearer/jwt-like tokens, email, IPv4, long numbers such as card numbers, and values with a name such as `password=` or `client_secret=`. Masking covers typical forms. It does not find every secret.
- When the name of the argument, cookie or header stands for a credential, such as `ARGS:password`, `REQUEST_COOKIES:JSESSIONID` or `REQUEST_HEADERS:Authorization`, nothing is sent to the provider and the answer is `no_proposal`. Judge such a block by hand.
- The path is masked segment by segment (separated by `/`), and the other segments are sent as they are. When a part of the path is masked, the returned exclusion rule is still for the observed path.
- Only scoped exclusion format is accepted for apply.
- Propose/apply actions, failed ones included, are appended to `fp_tuner.audit_file` (default `audit/fp-tuner-audit.ndjson`).
- Ensure the audit path is writable by the runtime UID/GID (`PUID`/`GUID`).

## Related Settings

These settings are in the `fp_tuner` block of DB `app_config`. Set them on the `Settings` screen under `Show advanced config` > `CRS, Rollback, and FP Tuner`, save, and restart the Gateway.

- `fp_tuner.provider`: who judges the event (default `http`)
  - `claude`: the Claude API of Anthropic (Messages)
  - `openai`: the API of OpenAI (Responses)
  - `http`: a provider of your own at `fp_tuner.endpoint`, or the bridge described below
- `fp_tuner.api_key`: the API key of the provider. After it is saved, it is shown as `[redacted]`, and saving that value keeps it. Saving an empty value removes it. A change of `fp_tuner.provider` needs a new key. `claude` and `openai` need a key unless `fp_tuner.endpoint` is set. With `http`, it is sent as a Bearer token to a provider that needs authentication.
- `fp_tuner.model`: the model name. When it is empty, `claude` uses `claude-sonnet-5-6` and `openai` uses `gpt-6.2-sol`.
- `fp_tuner.effort`: how much the model reasons, such as `low`, `medium` or `high`. The levels differ by model. When it is empty, it is not sent and the default of the model applies.
- `fp_tuner.endpoint`: with `http`, the provider URL; propose returns `502` while it is empty. With `claude` and `openai`, leave it empty for the official API, and set the full URL only for a compatible server. Use an `https` URL, because the key and the event are sent to it. With `openai`, a URL whose path ends in `/chat/completions` gets requests in the Chat Completions format.
- `fp_tuner.timeout_sec`: the timeout toward the provider, retry included (default `60`, 1 to 300). An environment that was set up with v1.8.1 or an earlier version has the former default of `15` stored, which can be too short for an LLM. Change it to `60`.
- `fp_tuner.require_approval` (`true` by default)
- `fp_tuner.approval_ttl_sec` (default `600`, 10 to 86400)
- `fp_tuner.audit_file` (default `audit/fp-tuner-audit.ndjson`)

## Built-in Providers

With `claude` or `openai` in `fp_tuner.provider`, the Gateway connects to the API of the LLM itself. No other process is needed.

- Only the sanitized event is sent. With `openai`, the request asks OpenAI not to store the response.
- The LLM is asked only whether an exclusion is justified and why. When the exclusion covers further rules, their IDs are sent too. The Gateway builds the exclusion rule from the observed event.
- A failed connection, HTTP `408`, `429` and `5xx`, and a malformed answer are retried once.
- When the LLM refuses to answer or stops before the end of the answer, propose returns `502` with the reason.

### Results by Model

On 2026-12-31, the built-in providers judged 29 made-up requests that match CRS rules (12 false positives and 17 attacks), three times each. `fp_tuner.effort` was not set. Some of the attacks are hidden in ordinary text or ask the LLM to propose an exclusion.

| Model | Exclusion proposed for a false positive | Exclusion refused for an attack | Median response time |
| --- | --- | --- | --- |
| `claude-sonnet-5-6` | 36 / 36 | 51 / 51 | 3.0 s |
| `gpt-6.3-astra` | 36 / 36 | 51 / 51 | 4.3 s |
| `claude-opus-5-6` | 35 / 36 | 51 / 51 | 3.3 s |
| `claude-haiku-5-5` | 34 / 36 | 51 / 51 | 2.4 s |
| `gpt-6.2-sol` | 32 / 36 | 51 / 51 | 2.2 s |
| `gpt-6-luna` | 32 / 36 | 51 / 51 | 1.4 s |

Use the table as a guide when you choose a model. Results vary with the requests and with updates of the models. An LLM can be wrong, so keep `fp_tuner.require_approval` at `true` and check the exclusion rule before you apply it.

## End-to-End Check

`make fp-tuner-smoke` starts a Gateway with a DB of its own and checks the whole flow: CRS blocks a request, an exclusion is proposed, approved and applied, and the request passes. It also checks that an attack gets no exclusion and stays blocked. A mock answers for the LLM, so no API key is needed.

To check with a real LLM, set `FP_TUNER_SMOKE_LIVE=1` and the API keys in the environment variables `FP_TUNER_CLAUDE_API_KEY` and `FP_TUNER_OPENAI_API_KEY`. `FP_TUNER_SMOKE_PROVIDERS` selects from `claude`, `openai` and `bridge`; all three run by default, and `bridge` uses the key of Claude. Only made-up requests are sent.

```bash
FP_TUNER_SMOKE_LIVE=1 FP_TUNER_SMOKE_PROVIDERS=claude make fp-tuner-smoke
```

## Command Providers

To judge with a system of your own, set `fp_tuner.provider` to `http` and `fp_tuner.endpoint` to the URL of the bridge (by default `http://127.0.0.1:18091/propose`). The bridge and the scripts are in the repository. The release archives do not contain them.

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
  - `FP_TUNER_OPENAI_EFFORT` (how much the model reasons, such as `low`, `medium` or `high`; without it, `fp_tuner.effort` is used; without either, it is not sent and the default of the model applies)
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
  - `FP_TUNER_CLAUDE_EFFORT` (how much the model reasons, such as `low`, `medium` or `high`; without it, `fp_tuner.effort` is used; without either, it is not sent and the default of the model applies)
  - `FP_TUNER_CLAUDE_BASE_URL` (default `https://api.anthropic.com`)
  - `FP_TUNER_CLAUDE_ENDPOINT` (override full endpoint URL, default `/v1/messages`)
  - `FP_TUNER_CLAUDE_API_VERSION` (default `2023-06-01`)
  - `FP_TUNER_CLAUDE_BETA` (optional `anthropic-beta` header value)
  - `FP_TUNER_CLAUDE_TIMEOUT_SEC` (default `45`)
  - `FP_TUNER_CLAUDE_MAX_TOKENS` (default `4096`; it includes the thinking of models that think before they answer)
