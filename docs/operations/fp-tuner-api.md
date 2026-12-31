[English](fp-tuner-api.md) | [日本語](fp-tuner-api.ja.md)

# FP Tuner API Contract (v1)

This document defines the FP Tuner API and the providers that judge whether a block is a false positive.

## Endpoints

- `POST /tukuyomi-api/fp-tuner/propose`
- `POST /tukuyomi-api/fp-tuner/apply`
- `GET /tukuyomi-api/fp-tuner/exclusions`: the applied exclusions
- `PUT /tukuyomi-api/fp-tuner/exclusions/{id}`: change the expiry, or narrow the path
- `DELETE /tukuyomi-api/fp-tuner/exclusions/{id}`: remove an exclusion
- `POST /tukuyomi-api/fp-tuner/exclusions:adopt`: move the exclusions that an earlier version left in a rule file

## 1) Propose

### Request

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
- `event` is optional. If omitted, server tries the latest `waf_block` event from DB `waf_events`.
- Unknown fields are rejected.
- The exclusion is for the rule that detected the request. With CRS, the `rule_id` of a `waf_block` event is `949110`, the rule that evaluates the anomaly score. When `event` is omitted, or picked on the `FP Tuner` screen, `matched_rule_id` is used instead. When you write the `event` yourself, set `rule_id` to the value of `matched_rule_id`.
- `rule_phase` is optional. It takes the value of `matched_rule_phase` of the event.
- `target_path` is accepted for clients of v1.9.0 and earlier. It has no effect, but a value that is not a configured rule file is answered with `400`. Leave it out.
- An exclusion that would have no effect is not proposed. The answer is `422` in these cases:
  - `rule_id` is a rule that evaluates the anomaly score, such as `949110`. Events recorded by v1.8.1 or earlier have no `matched_rule_id`, so blocks by CRS in them fall under this case.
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
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@streq /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\"",
    "rule_line_subtree": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190654321,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@rx ^/search(?:/|$)\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  }
}
```

Notes:
- `approval.required=true` means non-simulated apply requires `approval_token`.
- `check` is what the Gateway found when it tried the exclusion on the current rules.
- `proposal.rule_line` covers the observed path alone, and `proposal.rule_line_subtree` the path and everything below it. The approval token is valid for either one, once.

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

#### Paths that an exclusion covers

| Text | Covers, for `/search` | Does not cover |
| --- | --- | --- |
| `rule_line` (`exact`) | `/search` | `/search/`, `/search/list`, `/search-internal` |
| `rule_line_subtree` (`subtree`) | `/search`, `/search/`, `/search/list` | `/search-internal` |

For a path with an ID in it, such as `/orders/123`, enter `/orders/` as the `path` of the event and apply `rule_line_subtree`. `rule_line_subtree` of `/` covers the whole host.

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
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@streq /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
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
- Send the text to apply in `proposal.rule_line`: that of `rule_line` or of `rule_line_subtree`. The form of v1.9.0, `REQUEST_URI "@beginsWith ..."`, is accepted too when no approval is required. It covers every path that begins with the text, and it does not reach rules of the request header phase (`phase:1`).
- `expires_at` is optional: a time as in RFC 3339, at most 10 years ahead. The exclusion has no effect from then on. No reload is needed.
- An exclusion with the same scope and the same rules is not applied twice. The answer holds `"duplicate": true` and its `exclusion_id`, and its expiry stays. If the one in the list has expired, or came from a rule file (`loaded_last`), the new one takes its place under a new ID.
- `etag` and `If-Match` stand for the list of the exclusions. At most 500 exclusions are possible.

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

`preview_etag` stands for the content of the list as this request would store it. It is not the `etag` that the real apply returns, so do not send it in `If-Match`. In v1.9.0 both were the same.

### Response (real apply)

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

## 3) Applied Exclusions

Applied exclusions are a list of their own in the DB. An import of the WAF rules (`make install`, `make crs-install`) and a rule assignment from Center leave it alone. The WAF loads the exclusions before CRS, so that they also reach the rules of the request header phase (`phase:1`). Those that came from a rule file are the exception; see `loaded_last`.

`GET /tukuyomi-api/fp-tuner/exclusions` answers:

```json
{
  "etag": "waf_exclusions:3:...",
  "max_exclusions": 500,
  "exclusions": [
    {
      "id": 199000003,
      "origin": "local",
      "host": "search.example.com",
      "scheme": "https",
      "path": "/search",
      "path_match": "exact",
      "targets": [{ "rule_id": 100004, "matched_variable": "ARGS:q" }],
      "expires_at": "2027-03-31T14:59:59Z",
      "created_at": "2026-12-31T04:58:21Z",
      "created_by": "admin",
      "provider": "claude",
      "reason": "Ordinary search text.",
      "status": "active",
      "rule_line": "SecRule ..."
    }
  ],
  "in_rule_files": [],
  "unmovable_in_rule_files": [],
  "center_exclusions_locked": false
}
```

- `id` is the ID of the rule in the WAF. It is not used again after the exclusion was removed.
- `status` is `active` or `expired`. An expired exclusion stays in the list until you remove it or change its expiry.
- `loaded_last` is `true` for an exclusion that came from a rule file. It stays behind the other rules, where it was, and does not reach the rules of the request header phase (`phase:1`), also after you narrowed its scope. To exclude such a rule, propose from the event again and apply that exclusion.
- `origin` is `center` for an exclusion that Center manages. While `center_exclusions_locked` is `true`, change it in Center; the answer to a change here is `409`.
- `PUT .../exclusions/{id}` takes `expires_at` (`null` for no expiry) and `path_match`. `path_match` can only become narrower: `prefix`, `subtree`, `exact`. A wider scope needs a new proposal.
- `PUT`, `DELETE` and `:adopt` compare `If-Match` with `etag` and answer `409` when the list was changed in the meantime.
- When several Gateways share one DB, only the Gateway that you used loads the change at once. The others show it in the list, and load it when they load the WAF rules again, at the latest with a restart.

### Exclusions of v1.9.0 and Earlier

v1.9.0 and earlier versions wrote the exclusions into the rule file `tukuyomi.conf`. The import of the WAF rules moves them to the list before it replaces the file, and `make install` runs that import. They keep the scope that they have: every path that begins with the text (`path_match` is `prefix`).

- Without an import (`INSTALL_REFRESH_WAF_ASSETS=0`), they stay in the rule file and in effect. `in_rule_files` holds them, and `Move to this list` on the `FP Tuner` screen, or `:adopt`, moves them.
- An exclusion that the list cannot hold is not moved. `unmovable_in_rule_files` holds its file, line and the reason. The import removes it, as it does with every edit of a rule file. That is an exclusion that was edited by hand, or one that v1.8.1 or an earlier version wrote for `949110`, which had no effect.
- When the list has the same exclusion already, it stays as it is there, with its expiry. The text in the rule file is removed. An exclusion that has expired does not come back in this way.

### Going Back to v1.9.0

v1.9.0 starts on the same DB, but it does not know the list. The exclusions then have no effect, and the false positives are blocked again. To keep one, copy its `rule_line` before you go back and add it to the end of `tukuyomi.conf` on the `Rules` screen of v1.9.0. An expiry does not apply there, and rules of the request header phase cannot be excluded. The next import of the newer version removes the text again. The exclusion in the list is then in effect as before.

### Exclusions from Center

On `WAF Exclusions` in Center, you can send the same exclusion to several Gateways. Enter host, path, rules and variables, or take over an exclusion that was applied on one Gateway, and select the devices.

- A Gateway applies the change with its next status (`edge.device_auth.status_refresh_interval_sec`, 30 seconds by default). `Devices` shows whether it did.
- A Gateway that is offline keeps its exclusions until it is back. Set an expiry for an exclusion that has to end at a certain time: it ends without Center.
- The exclusions that were applied on the Gateway itself stay as they are. Together, 500 are possible.
- A Gateway of v1.9.0 or an earlier version cannot take exclusions. It is shown as `needs an update`.
- When the approval of a device is revoked, its exclusions from Center stay in effect until they expire. You can then remove them on the Gateway.
- Center sends its whole list each time it changes. When you restore an older DB of Center, or set up a new Center under the same address, the Gateways get what that list holds, and other exclusions from Center are removed.
- Center does not try an exclusion on the rules of a Gateway before you save it. Check it with a request, or propose and apply it on one Gateway first and then take it over.

### WAF Blocks in Center

Center can show what the WAF of each Gateway blocked lately. This is off by default, because the records leave the Gateway. Turn on `fp_tuner.center_enabled` on the Gateway, under `CRS, Rollback, and FP Tuner` on its `Settings` screen, and restart it. Then open `Device Approvals` > `Registered devices` > `Manage` > `FP Tuner` in Center.

- The Gateway looks at its latest 1000 blocks and groups them by scheme, host, path, method, rule and variable. It sends at most 100 groups and 256 KiB, the newest first. Each has the number of blocks, the first and last time, and the value of the newest one.
- Path and value are masked as for the provider (see `Security Behavior`). Masking covers typical forms and does not find every secret. The value is left out for a cookie, and when the name of the variable stands for a credential. Query, client address, other headers and request ID are not sent.
- The Gateway sends the groups when they have changed, at most every 5 minutes. `Get the current blocks` asks for them at once; the Gateway answers with its next status. A request that is not answered within 15 minutes expires.
- Center keeps only the last report of each device. Turn the setting off and restart the Gateway to remove it from Center, or archive the device. A Gateway that never connects again after that leaves its last report in Center until the device is archived.
- Users who can only read see the blocks too, but cannot ask for new ones.
- A Gateway of v1.9.0 or an earlier version sends no blocks, and a newer one sends none to a Center of v1.9.0 or earlier.

### Proposing and Approving in Center

With `fp_tuner.center_enabled`, you can also start a proposal in Center and approve it there. Press `Ask for a proposal` next to a block on the same page.

1. The Gateway gets the request with its next status (`edge.device_auth.status_refresh_interval_sec`, 30 seconds by default). It takes the newest block of the group from its own log, asks the AI provider that is set on the Gateway, and tries the exclusion on its current rules.
2. Center shows the answer: the reason, the result of the check and the rule. Choose the path alone or the path and below, set an expiry if you want one, and press `Approve and apply`.
3. The Gateway applies the exclusion with its next status, and Center shows its ID. It is an exclusion of that Gateway (`origin` is `local`). To send it to other Gateways too, take it over on `WAF Exclusions`.

- The API key, the address of the provider and the unmasked value of the block stay on the Gateway. The rule in the proposal holds the path as it was observed, because you have to see what you approve. When a block in the list has a masked path, the proposal is for the path of the newest block of the group.
- An approval names the rule that the Gateway proposed, and the Gateway applies only its own text. An approval is needed here also with `fp_tuner.require_approval=false`.
- You can approve a proposal for `fp_tuner.approval_ttl_sec` after the Gateway made it. A restart of the Gateway loses it. Ask for a new one then.
- A device works on one request at a time. When the Gateway does not answer within 15 minutes, Center stops asking, and an approval that was not picked up by then does not take effect.
- The audit log of the Gateway has the user of Center as `center:<user>`, for the proposal and for the approval, and the ID of the request as `center_task`.

## Security Behavior

- Provider request payload is sanitized before external send.
- Provider is instructed to reason about Coraza / ModSecurity-compatible host-aware scoped exclusions only.
- Provider may return `no_proposal` when the event is not a credible false positive or evidence is insufficient. It takes precedence over an exclusion rule in the same response. A response whose `decision` is neither `proposal` nor `no_proposal` is an error.
- Safe proposal scope is bound to observed `scheme + host[:default-port] + path + rule_id + matched_variable`.
- For `http:80` and `https:443`, host scope may use a narrow optional-default-port regex such as `^example\.com(:80)?$` or `^example\.com(:443)?$`.
- Masked categories include bearer/jwt-like tokens, Basic credentials, the user part of a URL, email, IP addresses, card and phone numbers, and values with a name such as `password=`, `"client_secret":`, `api_key:` or `<password>`. Masking covers typical forms. It does not find every secret.
- When the name of the argument, cookie or header stands for a credential, such as `ARGS:password`, `REQUEST_COOKIES:JSESSIONID` or `REQUEST_HEADERS:Authorization`, nothing is sent to the provider and the answer is `no_proposal`. Judge such a block by hand.
- The path is masked segment by segment (separated by `/`), and the other segments are sent as they are. When a part of the path is masked, the returned exclusion rule is still for the observed path.
- Only scoped exclusion format is accepted for apply.
- Propose and apply, changes and removals of exclusions, and exclusions from Center are appended to `fp_tuner.audit_file` (default `audit/fp-tuner-audit.ndjson`). So are failures to propose, to store or to load, and an apply without a valid approval. An apply, a change or a removal that is refused for its content, an unknown ID or an old `If-Match` changes nothing and is not recorded.
- Ensure the audit path is writable by the runtime UID/GID (`PUID`/`GUID`).
- The audit log holds the reason that the provider gave, and for an applied exclusion also its ID, scope, rules, expiry, provider and model. With an approval token, they come from the proposal that the Gateway kept, not from the request.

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
- `fp_tuner.center_enabled` (`false` by default): sends the recent WAF blocks to Center, masked, and lets operators of Center start and approve proposals. See `WAF Blocks in Center` and `Proposing and Approving in Center`.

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

`make fp-tuner-smoke` starts a Gateway with a DB of its own and checks the whole flow: CRS blocks a request, an exclusion is proposed, approved and applied, and the request passes. It also checks that an attack gets no exclusion and stays blocked, that the exclusions stay after another import of the rules, and that a removed exclusion has no effect any more. A mock answers for the LLM, so no API key is needed.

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
