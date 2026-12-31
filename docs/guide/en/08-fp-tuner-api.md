# Chapter 8. FP Tuner API and AI integration

Chapter 7 covered the **manual** false-positive workflow. This chapter
covers tukuyomi's **FP Tuner (False-Positive Tuner)**. FP Tuner asks an
AI provider whether an observed WAF block is a false positive, builds a
**safe, scoped Coraza exclusion rule** in the Gateway, and applies it under
operator approval.

![FP Tuner screen](../../images/ui-samples/10-fp-tuner.png)

The contract here is v1 of the Coraza false-positive exclusion tuning flow.
We cover the Propose and Apply endpoints, the approval token, the audit trail,
the settings that connect to OpenAI and Claude, and the command providers for a
system of your own.

## 8.1 Why FP Tuner exists

Walking through Chapter 7 honestly takes real effort per false
positive — capture evidence, scope the impact, draft a narrow rule,
validate it. Most false positives, however, follow a simple shape:
"a specific host / path / parameter triggers a specific rule_id". That
makes **writing every rule from scratch each time** disproportionate to
the actual decision being made.

FP Tuner compresses the flow into three steps:

- Pass an observed block event as input.
- The AI provider judges whether it is a false positive. The Gateway builds
  the **scoped exclusion rule** and checks its effect.
- After **operator approval**, apply it. The applied exclusions are in a list,
  where you can give them an expiry or remove them.

The AI never writes or changes a rule, and **an unapproved apply
cannot reach production** — that is the foundational contract.

## 8.2 Endpoints

The two endpoints at the center of FP Tuner v1:

- `POST /tukuyomi-api/fp-tuner/propose`
- `POST /tukuyomi-api/fp-tuner/apply`

`propose` makes a proposal from the judgment of the AI provider; `apply`
puts it into the live environment. `/tukuyomi-api/fp-tuner/exclusions` lists,
changes and removes the applied exclusions (section 8.5).

## 8.3 Propose

### 8.3.1 Request

```json
{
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

- `event` is **optional**. When omitted, the server looks up the most
  recent `waf_block` event from DB `waf_events`.
- **Unknown fields are rejected.**
- The exclusion is for the rule that **detected** the request. With CRS, the
  `rule_id` of the event is `949110`, the rule that evaluates the anomaly
  score. When `event` is omitted, or picked on the `FP Tuner` screen,
  `matched_rule_id` is used. When you write the `event` yourself, set
  `rule_id` to the value of `matched_rule_id`.
- **A proposal that would have no effect is not made; the answer is
  `422`.** This applies to a rule that evaluates the anomaly score and to a
  variable whose name has characters that a rule cannot carry.
  `docs/operations/fp-tuner-api.md` has the details.
- The provider is expected to return either a single safe scoped Coraza
  exclusion proposal, or an explicit `no_proposal`.

### 8.3.2 Response (with a proposal)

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
    "reason": "Provider-generated response from the HTTP FP tuner flow.",
    "confidence": 0.84,
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@streq /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\"",
    "rule_line_subtree": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190654321,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@rx ^/search(?:/|$)\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  }
}
```

Key points:

- When `approval.required=true`, **a non-simulate apply requires an
  `approval_token`**.
- `proposal.rule_line` is a `SecRule` chain. It narrows the host with
  a regex, narrows the path with `@streq /search`, and uses
  `ctl:ruleRemoveTargetById` to **remove only the targeted variable on
  the targeted rule**.
- `proposal.rule_line` covers the observed path **alone**, and
  `proposal.rule_line_subtree` the path and **everything below it**. On the
  screen, you choose one before you approve. Neither covers a path with a
  similar name, such as `/search-internal`.
- `confidence` is a subjective score from the provider. It alone never
  triggers an automatic apply (it is a piece of supporting evidence).

**You can see the effect before you approve.** Before it asks the LLM, the
Gateway builds a request with the observed value, inspects it with the
exclusion added to the rules, and puts the result in `check`. The `FP Tuner`
screen shows it above the proposal.

- It says whether the value **passes or is still blocked** with the exclusion.
- When other rules block the same value too, they join the same proposal, so
  **one approval** covers them all.
- It shows the **scope**. An exclusion for `/` and everything below it covers
  the whole host.
- It names **sample attacks that would newly pass**. If it shows "SQL
  injection: always true", for example, make sure that the application handles
  the parameter safely before you approve.

`docs/operations/fp-tuner-api.md` describes the fields.

### 8.3.3 Response (`no_proposal`)

If the provider judges that "no safe exclusion is justified", it
returns `no_proposal` instead of a proposal:

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "mode": "http",
  "source": "request",
  "approval": { "required": false },
  "input": { /* same as above */ },
  "no_proposal": {
    "decision": "no_proposal",
    "reason": "Insufficient evidence to justify a safe Coraza scoped exclusion for this event.",
    "confidence": 0.12
  }
}
```

This applies when the block looks legitimate, when the request might
plausibly be an attack, or when the scope cannot be carved cleanly.
**FP Tuner does not invent an exclusion when there is no good
justification** — that is the safe-side default.

## 8.4 Apply

### 8.4.1 Request

```json
{
  "proposal": {
    "id": "fp-http-001",
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@streq /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  },
  "simulate": true,
  "approval_token": "6f9d...token..."
}
```

Notes:

- **`simulate` defaults to `true`.** The change does not reach
  production unless you set it to `false` explicitly.
- `rule_line` is validated against a **strict allowlist pattern**;
  only scoped exclusion shapes are permitted. You cannot inject
  arbitrary `SecRule`s through this endpoint.
- When `fp_tuner.require_approval=true` and `simulate=false`, an
  **`approval_token` is required**.

### 8.4.2 Response (simulate)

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

Simulation stores nothing. `preview_etag` is a weak etag used to identify
what an apply would store. It is not the `etag` that the real apply returns, so
do not send it in `If-Match`.

### 8.4.3 Response (real apply)

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "etag": "waf_exclusions:3:...",
  "exclusion_id": 199000003,
  "hot_reloaded": true,
  "reloaded_file": "tukuyomi.conf"
}
```

`hot_reloaded=true` means that the WAF has loaded the exclusion.
`exclusion_id` is its ID. `target_path` and `reloaded_file` remain for clients
of v1.9.0 and earlier, and have no influence on where the exclusion is stored.

## 8.5 Managing the applied exclusions

Applied exclusions are stored in the DB as **a list of their own**, not in a
rule file. `Applied exclusions` on the `FP Tuner` screen shows the scope, the
rules, the expiry, who applied each one and when, and the reason that the AI
provider gave.

- **They stay after `make install` and after an update of CRS**, and also when
  Center assigns rules.
- You can **change the expiry and remove** an exclusion. Its path scope can
  only become narrower. For a wider one, start again with a proposal.
- The WAF loads the exclusions before CRS, so they also reach the rules of the
  request header phase (`phase:1`). Those that moved here from v1.9.0 or an
  earlier version do not, also after you narrowed their scope.
- An expired exclusion has no effect from that time on. No restart and no reload
  is needed.

Exclusions that v1.9.0 or an earlier version applied are in `tukuyomi.conf`.
When you run `make install` for the update, they move to this list **with the
scope that they have**. An old exclusion for `/search` also covers
`/search-internal`, so we recommend that you narrow it on the screen afterwards.

If you go back to v1.9.0, it does not load this list, and the false positives are
blocked again. `docs/operations/fp-tuner-api.md` describes what to do in that case.

### 8.5.1 Sending exclusions to several Gateways from Center

When several Gateways publish the same application, `WAF Exclusions` in Center
sends the same exclusion to all of them. We recommend that you propose and apply
it on one Gateway, check its effect, and then **take it over** in Center for the
others.

- Center manages the exclusions that it sent. They cannot be changed or removed
  on the screen of a Gateway.
- A Gateway applies a change with its next status. **A Gateway that is offline
  keeps its exclusions until it is back.** Set an expiry for an exclusion that has
  to end at a certain time.
- A Gateway of v1.9.0 or an earlier version cannot take them. Update it first.

### 8.5.2 Looking at the blocks of the Gateways in Center

Center can also show what each Gateway blocked lately, grouped by host, path,
method, rule and variable. Open `FP Tuner` in the menu of the device.

**This is off by default**, because the records leave the Gateway. Turn on
`fp_tuner.center_enabled` on the Gateway and restart it. Path and value are
masked as they are for the AI provider, and query, client address and request
ID are not sent. Masking covers typical forms, not every secret, so decide first
whether the operators of Center may see such records.

When you turn the setting off, the records disappear from Center once the
Gateway has connected again.

### 8.5.3 Proposing and approving in Center

From the same page, you can go through the whole cycle without signing in to the
Gateway:

1. Press `Ask for a proposal` next to a block. The Gateway asks its own AI provider and tries
   the exclusion on its current rules.
2. Read the reason, the check and the rule. Choose the path scope and an expiry, and
   press `Approve and apply`, or dismiss the proposal.
3. The Gateway applies the exclusion and reports its ID.

The Gateway gets each step with its next status, so the cycle takes a few minutes. The
API key and the unmasked value of the block **stay on the Gateway**, and it applies **only the
rule that it proposed itself**. Its audit log names the user of Center who approved.

The exclusion belongs to that one Gateway. When it has proved itself there, take it
over on `WAF Exclusions` for the others (§8.5.1).

## 8.6 Security behavior

Safe-side behaviors of FP Tuner:

- **The request payload sent to the provider is sanitized first.**
- The provider is told to consider only **Coraza /
  ModSecurity-compatible host-aware scoped exclusions**.
- When the provider judges the event is not a credible false positive
  or the basis is insufficient, **`no_proposal` is the expected
  response**.
- Safe proposal scope is bound to the observed `scheme +
  host[:default-port] + path + rule_id + matched_variable`.
- For `http:80` / `https:443`, a host scope may use a **narrow
  optional-default-port regex** like `^example\.com(:80)?$` /
  `^example\.com(:443)?$`.
- Mask categories include bearer / JWT-like tokens, Basic credentials,
  the user part of a URL, email addresses, IP addresses, card and phone
  numbers, and values with a name such as `password=` or `"password":`.
  Masking covers typical forms. It does not find every secret.
- When the name stands for a credential, such as `ARGS:password` or
  `REQUEST_HEADERS:Authorization`, **nothing is sent to the provider** and
  the answer is `no_proposal`. Judge such a block by hand.
- The path is masked
  segment by segment, and the other segments are sent as they are. When a
  part of the path is masked, the returned rule is still for the observed
  path.
- **Apply only accepts the scoped exclusion form.** Arbitrary rule
  insertion is impossible.
- Propose / apply actions, changes and removals of exclusions, and
  exclusions from Center are **appended to `fp_tuner.audit_file`**
  (default `audit/fp-tuner-audit.ndjson`), with the reason that the
  provider gave.
- The audit path must be writable by the runtime UID / GID
  (`PUID` / `GUID`).

## 8.7 Related settings

To use propose, set the AI that judges the event on the `Settings` screen. Open
`Show advanced config`, fill in the following values under `CRS, Rollback, and
FP Tuner`, save, and restart the Gateway.

| Setting | Default | Purpose |
|---|---|---|
| `fp_tuner.provider` | `http` | `claude` (Claude API), `openai` (OpenAI API) or `http` (a provider of your own) |
| `fp_tuner.api_key` | empty | API key of the provider. `claude` and `openai` need it unless the endpoint is set. It is shown as `[redacted]` after it is saved, and saving that value keeps it |
| `fp_tuner.model` | empty | Model name. When empty, `claude` uses `claude-sonnet-5-6` and `openai` uses `gpt-6.2-sol` |
| `fp_tuner.effort` | empty | How much the model reasons, such as `low`, `medium` or `high`. When empty, the default of the model applies |
| `fp_tuner.endpoint` | empty | With `http`, the provider URL (required). With `claude` and `openai`, the full URL of a compatible server only |
| `fp_tuner.timeout_sec` | `60` | Timeout toward the provider, retry included (seconds, 1 to 300) |

With `claude` or `openai`, the Gateway connects to the API of the LLM itself.
No other process is needed. Only the sanitized event is sent, and the LLM is
asked only whether an exclusion is justified and why. **The Gateway builds the
rule from the event**, so a rule written by an LLM is never applied.

Start with the default model. In a test on 2026-12-31 with 29 made-up requests,
judged three times each, all six models of OpenAI and Claude refused every
exclusion for an attack. They proposed an exclusion for 89 to 100% of the false
positives, depending on the model. `docs/operations/fp-tuner-api.md` has the
results by model. An LLM can be wrong, so **check the rule before you approve
it**, as before.

An environment that was set up with v1.8.1 or an earlier version has the former
default of 15 seconds stored in `fp_tuner.timeout_sec`, which can be too short
for an LLM. Change it to 60 seconds.

To judge with a system of your own, choose `http` and set the URL of the bridge
in §8.8, or of your own provider, as the endpoint.

The settings for approval, audit and Center are the following four, in the
`fp_tuner` block of DB `app_config`:

| Setting | Default | Purpose |
|---|---|---|
| `fp_tuner.require_approval` | `true` | Whether apply requires an approval token |
| `fp_tuner.approval_ttl_sec` | `600` | Lifetime of an approval token (seconds, 10 to 86400) |
| `fp_tuner.audit_file` | `audit/fp-tuner-audit.ndjson` | Audit log destination |
| `fp_tuner.center_enabled` | `false` | Whether the recent WAF blocks are sent to Center, masked, and proposals can be started and approved there |

Disabling the approval token would let an operator apply changes
without explicit approval. Production keeps it at `true` as the
**safe-side default**.

## 8.8 End-to-end check

`make fp-tuner-smoke` starts a Gateway with a DB of its own and checks the
whole flow: CRS blocks a request, an exclusion is proposed, approved and
applied, and the request passes. It also checks that an attack gets no
proposal and stays blocked, that the exclusions stay after another import of
the rules, and that a removed one has no effect any more. A mock answers for
the LLM, so no API key is needed.

```bash
make fp-tuner-smoke
```

To check with a real LLM, set `FP_TUNER_SMOKE_LIVE=1` and the environment
variables `FP_TUNER_CLAUDE_API_KEY` and `FP_TUNER_OPENAI_API_KEY`.
`FP_TUNER_SMOKE_PROVIDERS` limits the check, as in the example. Only made-up requests are sent.

```bash
FP_TUNER_SMOKE_LIVE=1 FP_TUNER_SMOKE_PROVIDERS=claude make fp-tuner-smoke
```

## 8.9 Command providers

With `fp_tuner.provider` set to `http`, a system of your own can be wired in
as a **command-based provider**. The minimal contract is "start a single
shell command, send the request on stdin, read the response on stdout".

Start the bridge with `FP_TUNER_BRIDGE_MODE=command` and
`FP_TUNER_BRIDGE_COMMAND`, and set its URL (by default
`http://127.0.0.1:18091/propose`) as the endpoint. The bridge and the scripts
are in the repository. The release archives do not contain them.

Components:

- Bridge server: `scripts/fp_tuner_provider_bridge.py`
- Example command provider: `scripts/fp_tuner_provider_cmd_example.sh`
- `FP_TUNER_BRIDGE_COMMAND` is the provider command (with
  `FP_TUNER_BRIDGE_MODE=command`).
- `FP_TUNER_BRIDGE_COMMAND_TIMEOUT_SEC` is the timeout of the command
  (default `50`).

Keep the timeouts in this order, from short to long: the provider script
(default 45 seconds), the bridge (50 seconds), and `fp_tuner.timeout_sec`
of the Gateway (60 seconds). Otherwise the reason for a failure does not
reach the Gateway.

This lets you plug in any heuristic or AI system you have in-house as
an FP Tuner provider.

The next two scripts ask the LLM only whether an exclusion is justified
and why. The bridge builds the exclusion rule from the observed event.

### 8.9.1 OpenAI-compatible command provider

A provider that calls an OpenAI-compatible API (OpenAI, Azure OpenAI,
or any compatible LLM gateway) is shipped:

- Script: `scripts/fp_tuner_provider_openai.sh`
- Required env:
  - `FP_TUNER_OPENAI_API_KEY` (or `OPENAI_API_KEY`)
  - `FP_TUNER_OPENAI_MODEL` (or `OPENAI_MODEL`, or the request's
    `model`)
- Optional env:
  - `FP_TUNER_OPENAI_EFFORT` (how much the model reasons, such as `low`,
    `medium` or `high`; without it, `fp_tuner.effort` is used)
  - `FP_TUNER_OPENAI_API_TYPE` (default `responses`, or `chat`)
  - `FP_TUNER_OPENAI_BASE_URL` (default `https://api.openai.com/v1`)
  - `FP_TUNER_OPENAI_ENDPOINT` (override the full endpoint URL)
  - `FP_TUNER_OPENAI_TIMEOUT_SEC` (default `45`)

### 8.9.2 Claude Messages command provider

A provider that calls the Anthropic Claude Messages API is also
shipped:

- Script: `scripts/fp_tuner_provider_claude.sh`
- Required env:
  - `FP_TUNER_CLAUDE_API_KEY` (or `ANTHROPIC_API_KEY`)
- Optional env:
  - `FP_TUNER_CLAUDE_MODEL` (or `ANTHROPIC_MODEL`, or the request's
    `model`; without any of them, `claude-sonnet-5-6` is used)
  - `FP_TUNER_CLAUDE_EFFORT` (how much the model reasons, such as `low`,
    `medium` or `high`; without it, `fp_tuner.effort` is used)
  - `FP_TUNER_CLAUDE_BASE_URL` (default `https://api.anthropic.com`)
  - `FP_TUNER_CLAUDE_ENDPOINT` (override the full endpoint URL;
    default `/v1/messages`)
  - `FP_TUNER_CLAUDE_API_VERSION` (default `2023-06-01`)
  - `FP_TUNER_CLAUDE_BETA` (optional `anthropic-beta` header value)
  - `FP_TUNER_CLAUDE_TIMEOUT_SEC` (default `45`)
  - `FP_TUNER_CLAUDE_MAX_TOKENS` (default `4096`; it includes the
    thinking of models that think before they answer)

In both cases, the `proposal.rule_line` emitted by the provider obeys
the contracts we already covered (scoped exclusion shape, strict
allowlist, approval token). **The safety boundary of FP Tuner is the
same regardless of provider type** — that is the design point of this
chapter.

## 8.10 Recap

- FP Tuner is the flow where **the AI judges the block, the Gateway builds
  and tries the exclusion, and the operator approves it**.
- The propose / apply pair is hardened by **a strict allowlist, an
  approval token, and an audit log**.
- The Gateway connects to OpenAI and Claude itself, and a provider of your
  own can take their place.
- Applied exclusions stay in a list of their own, with an expiry and
  removal. Center sends them to several Gateways.
- The safe-side defaults are `simulate=true` and
  `fp_tuner.require_approval=true`.

## 8.11 Bridge to the next chapter

Chapters 7 and 8 dealt with post-hoc handling of the Coraza WAF's
inspection result. Chapter 9 covers the separate axis tukuyomi
provides for **request-time security plugins** — the interface, the
`SecurityEvent` contract, ordering, registration, and a minimal example.
