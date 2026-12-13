# OpenAPI Allow Rules

Center can turn an OpenAPI description into allow-list WAF rules: requests
to a declared path and method must carry declared parameters of the
declared types, and requests to undeclared endpoints under the API's base
path are rejected. The rules are generated in Center and travel to Gateways
inside the existing WAF rule bundles, so a Gateway needs no OpenAPI parser
and no change.

The rules run before the OWASP CRS. They never use `allow`, so every request
that passes them is still inspected by the CRS. Only parameters whose values
are proven to be of a closed type, such as integers or UUIDs, are taken out
of the CRS inspection.

## Workflow

Open **OpenAPI Rules** in the Center navigation.

1. **Import.** Give the rule set a name and upload the description in YAML or
   JSON, together with every file its `$ref` values point to. Swagger 2.0 is
   converted to OpenAPI 3. References to URLs are not fetched. Importing again
   under the same name adds a revision that keeps the rule set's overrides and
   rule IDs.
2. **Inspect.** The warning list shows where the description is too loose or
   cannot become a rule: strings without `maxLength`, bodies without a size
   limit, objects that accept unlisted properties, patterns that Go's RE2
   engine cannot run, unsupported parameter styles, and similar. Fix the
   description or set limits in the overrides.
3. **Preview.** Review the generated rule file in full, the change from the
   previous revision, the intermediate representation (IR), the JSON Schemas
   for request bodies and the lock file. The number of rules is shown with
   each revision.
4. **Deploy in detect mode.** Choose a device and deploy. Center adds the rule
   file and the schemas to the device's current WAF rule bundle and queues a
   WAF rule request, as the device's **WAF Rules** page does. In detect mode
   every check logs and passes. The deployment list shows whether the device
   runs the deployed rules (`applied`), still waits for the request
   (`pending`), could not apply it (`failed`), or runs other rules since
   (`replaced by other rules`). A device that has not applied a request yet
   takes no new one, because the new request would be built without the
   earlier one; wait, or cancel the request on the device's **WAF Rules**
   page.
5. **Watch.** Violations appear in the WAF logs with the tag
   `tukuyomi/openapi`, a message starting with `OpenAPI:` and the rule ID.
   Fix the description or the overrides for false positives.
6. **Switch to enforce.** **Switch to enforce** sets `policy.mode: enforce`
   in the overrides and generates a new revision. Deploy it to apply it.
   Single operations can stay in detect mode through the overrides.

Every change makes a new revision. Open an earlier revision to compare it or
to deploy it again. **Remove from device** sends the device's current bundle
without the rule set's files. A rule set can be deleted once no device
carries it.

Deployment needs the device's current WAF rule bundle in Center. A freshly
approved device uploads it on its next status refresh; until then Center
answers that the device's rules have not arrived yet.

## What the rules check

The rules are written for phase 2 and nest as path, then method, then
checks. A request that matches a path and a method, and passes the checks,
skips the remaining paths and continues to the CRS.

| OpenAPI | Rule | Rejection |
| --- | --- | --- |
| path in `paths` | `REQUEST_FILENAME` with `t:normalisePath` and `@restpath`, anchored with `\A` and `\z` | none; paths with more fixed segments are tried first, then paths with more fixed text, so `/files/{name}:cancel` comes before `/files/{name}` |
| method | `REQUEST_METHOD` with `@streq` (or `@rx` when HEAD is accepted for GET) | `405` when the path matches but no method does |
| path outside every declared path, under the scope prefix | `REQUEST_FILENAME` with `@rx` | `404` |
| `integer`, `number`, `boolean`, `enum`, known `format` | `@rx` on the value | `400` |
| `pattern` | `@rx` with the pattern | `400` |
| integer `minimum` / `maximum` | `@lt` / `@gt` | `400` |
| string `maxLength` / `minLength` | `t:length`, then a character count with `@rx` | `400` |
| required query, header and cookie parameters | `&ARGS_GET:x`, `&REQUEST_HEADERS:x`, `&REQUEST_COOKIES:x` with `@eq 0` | `400` |
| undeclared query parameters | `ARGS_GET_NAMES` with `@rx` | `400` |
| a scalar query parameter given twice | `&ARGS_GET:x` with `@gt 1` | `400` |
| array query parameters (`form`, exploded) | each value checked; `maxItems` on the count | `400` |
| `requestBody.required` | `Content-Length` is `0`, or an HTTP/1 request has neither `Content-Length` nor `Transfer-Encoding` | `400` |
| request body media types | `REQUEST_HEADERS:Content-Type` with `@rx`, and a body sent without `Content-Type` | `415` |
| request body size | `REQUEST_HEADERS:Content-Length`, `REQUEST_BODY_LENGTH`, `FILES_COMBINED_SIZE` for multipart, and the length of `TX:json_request_body` | `413` |
| a JSON request body that cannot be parsed | `REQBODY_ERROR` | `400` |
| JSON request body schema | `TX:json_request_body` with `@validateSchema` | `400` |
| `application/x-www-form-urlencoded` fields | `ARGS_POST:x` with the same checks as query parameters | `400` |
| `security` with `apiKey` or `http` schemes | presence of the header, query parameter or cookie | `400` |

The application still validates credentials; the rules only check that they
are present. Header parameters named `Accept`, `Content-Type` and
`Authorization` are ignored, as OpenAPI specifies. Undeclared headers are not
rejected, because proxies and clients add their own.

Strings without `maxLength` get `policy.default_max_length` (1000), and
request bodies get `policy.default_max_body_bytes` (8192) because OpenAPI has
no field for a body size. Both are reported as warnings.

The scope prefix comes from the path of the first server URL (or the Swagger
2.0 `basePath`). Paths outside it, such as static files and health checks,
are not touched. Paths are compared after `t:normalisePath`, so `//`, `/./`
and `/../` cannot move a request out of the scope or past a path, and they
are compared case-sensitively, as OpenAPI defines them. The scope is a path
only: on a Gateway that serves several virtual hosts, requests to the same
prefix on every host are checked.

## Where the files go

The rule file must run before the CRS so that its rejections come first and
its CRS exclusions reach the CRS rules. A Gateway loads its CRS rules before
its base rule files, so Center places the rule file in the device's CRS rules
directory, next to `REQUEST-901-INITIALIZATION.conf`, as
`REQUEST-900-TUKUYOMI-OPENAPI-<name>.conf`. The CRS reserves the 900 position
for exclusions that run before it. On a device whose bundle has no CRS rules,
the file goes to `rules/tukuyomi-openapi/<name>.conf` as a base rule file.

The body schemas go to `rules/tukuyomi-openapi/<name>/schemas/`, and the
rules refer to them by that path, because `@validateSchema` reads the WAF
rule asset tree with relative paths only.

A device with CRS rules present but CRS disabled in its settings does not load
files in the CRS rules directory, so the OpenAPI rules do not run there.

## Detect and enforce

Detect mode writes the same rules as enforce mode with `deny,status:NNN`
replaced by `pass,log`, so switching modes does not change what matches.
Every check also sets the transaction variable `tx.tky_oas<base>_violation`.

- Checks that read the body (schema, form fields, parse errors and the
  measured size) reject only when the WAF request body mode
  (`waf.request_body.mode`) is `enforce`, the default. With `detect`, tukuyomi
  records them as a dry run, as it does for every rule that looks at the
  body. Bodies are inspected up to `inspect_limit_bytes`; set `max_bytes` for
  an operation within that limit.
- Checks that read only headers (`Content-Type`, the size in
  `Content-Length`, and a required body that is missing) reject in every
  request body mode.
- A JSON body that cannot be parsed is rejected with `400`, and so is a body
  that tukuyomi cut at `inspect_limit_bytes`, because neither can be checked
  against its schema or its size. Keep `max_bytes` within the inspection
  limit, or valid bodies above it are rejected.

## CRS exclusions

After the checks of an operation pass, values proven to be of a closed type
are removed from the CRS rules with `ctl:ruleRemoveTargetByTag`. Closed types
are `integer`, `number`, `boolean`, `enum`, and strings with the format
`uuid`, `date`, `date-time`, `ipv4` or `ipv6`. Free strings stay inspected by
the CRS. The tags come from `policy.crs_exclusion_tags` (default
`OWASP_CRS`, which every CRS rule carries).

`ARGS:name` covers the query, the path and form fields of that name, so the
exclusion is written only when nothing else can arrive under the name
unchecked:

- unknown query parameters are checked for the operation;
- the operation accepts no form, multipart or other non-JSON body;
- every parameter of that name in the operation is of a closed type;
- the request carries no form field of that name, and no check of the
  operation failed. In detect mode a failed check does not reject the
  request, so this keeps the CRS inspecting it.

## Overrides

Overrides are a YAML file kept with the rule set. They change the IR, not the
description, so a new version of the description does not erase them.
Unknown fields are errors. Overrides that name an operation or a parameter
the description no longer has are reported as warnings.

```yaml
policy:
  mode: enforce               # detect | enforce
  unknown_endpoint: deny      # deny (404) | log | pass
  unknown_method: deny        # deny (405) | log | pass
  unknown_query_param: deny   # deny (400) | log | pass
  default_max_length: 1000
  default_max_body_bytes: 8192
  trailing_slash: strict      # strict | ignore
  allow_head_for_get: true
  rule_id_base: 60000
  crs_exclusion_tags: [OWASP_CRS]
scope_prefix: /api/v1         # replaces the prefix taken from servers
operations:
  GET /users/{id}:            # METHOD and the path as written in the description
    enforce: detect           # inherit | detect | enforce
    params:
      - in: query             # path | query | header | cookie | form
        name: fields
        max_length: 128
        pattern: "^[a-z,]+$"
      - in: query
        name: debug
        skip: true            # a known name, but no checks
  POST /users:
    body:
      max_bytes: 16384
      required: true
      validate_schema: false  # drop the JSON Schema check
```

Parameter overrides also accept `required`, `format`, `enum`, `min_length`,
`min` and `max`. For array parameters, the value settings apply to the items.

## Rule IDs and the lock file

A rule set uses 10000 rule IDs starting at `policy.rule_id_base` (default
60000, so 60000 to 69999). tukuyomi's own rules use 100000 to 199999 and
1090000 and above, and the CRS uses 900000 and above; the base is refused if
its range reaches any of them. Rule sets on the same device need separate
ranges, and Center refuses a deployment whose range overlaps another rule set
on the device.

| IDs | Use |
| --- | --- |
| base+1 | no path matched (404) |
| base+100·k | the path rule of the k-th path, k = 1 to 89 |
| path+10·j | the method rule of an operation, j = 1 to 8; its checks at +1 to +8 and the CRS exclusion at +9 |
| path+98, path+99 | method not allowed (405), and the jump past the other paths |
| base+9000 to base+9999 | overflow when a block is full |

The lock file maps every check to its ID, for example
`op GET /users/{id} | query:limit | value: 60114`. Keys are never removed: a
check that disappears keeps its ID, so the ID is not given to another check,
and the check gets it back if it returns. Changing `rule_id_base` starts a
new lock and is reported as `LOCK_RESET`.

When the overflow range is full, IDs that the blocks left unused are taken,
so the whole range is used before generation fails. An operation takes about
13 rules, so roughly 700 operations fit in one rule set, fewer after many
changes because retired IDs stay reserved. A larger description needs
several rule sets with separate ranges.

## Reproducibility

The same description, overrides and lock file always produce the same bytes.
The rule file, the IR, the lock file and every schema start with the sha256
of the description, the generator version (`tukuyomi-openapi-rules/1`) and
the mode. For a single uploaded file the sha256 is that of the file, as
`sha256sum` prints it. For several files it covers each file in path order:
its name, its length and its contents.

Center checks that the generated rules load in Coraza before it stores a
revision.

## Coraza 3.8.1 behaviour the rules work around

| Behaviour | How the rules handle it |
| --- | --- |
| `@restpath` builds an unanchored expression, so `/users/{id}` also matches `/x/users/1/y` | the argument starts with `\A` and ends with `\z` |
| `@restpath` fills `ARGS_PATH` with the placeholder values | used for path parameter checks |
| a placeholder such as `{device-id}` is not a valid group name and fails to compile | such parameters are renamed (`device_id`) and reported as `PATH_PARAM_RENAMED` |
| a rule file is read only up to a line longer than 65536 bytes, without an error | generation fails instead of writing such a rule |
| `setvar` on the first rule of a chain runs even when the rest of the chain does not match | the last rule of the chain sets the violation variable |
| `@restpath` does not escape fixed text | dots and other metacharacters in paths are escaped |
| `@rx` adds `(?sm)`, so `^` and `$` match at every line break | value checks use `\A` and `\z`; patterns from the description run with `(?-sm)` |
| `t:length` counts bytes, while `maxLength` counts characters | the byte length is checked first and only a longer value has its characters counted with `@rx`; above 1000 characters, the RE2 limit, the check counts bytes against four times the limit (`LENGTH_IN_BYTES`) |
| `REQUEST_BODY_LENGTH` stays `0` under the JSON body processor | the size check also reads `Content-Length` and the length of `TX:json_request_body` |
| `@validateSchema` reads the body from `TX:json_request_body` and returns true for a violation; a body that cannot be parsed leaves it silent | the rule matches on a violation, and a separate rule on `REQBODY_ERROR` rejects a body that cannot be parsed |
| `REQUEST_FILENAME` keeps `//` and `/./` | path rules apply `t:normalisePath` |
| `ctl:ruleRemoveTargetByTag` with `ARGS:id` also removes `ARGS:ID` | the guard that keeps form fields in the CRS ignores case |
| `@validateSchema` treats `format` as an annotation | known formats are added to the schema as `pattern` |
| `@validateSchema` reads schema files from the rule asset tree with relative paths only | the rules use `rules/tukuyomi-openapi/<name>/schemas/...` |

Tests in `server/internal/openapirules/coraza_behavior_test.go` pin this
behaviour, so a Coraza upgrade that changes it fails the tests.

## Limitations

- Multipart, XML and other non-JSON bodies are checked for content type and
  size only (`BODY_NOT_VALIDATED`).
- A body without `Content-Length` (chunked, or on HTTP/2 and HTTP/3) is
  measured only when it is JSON, a form or multipart. The WAF does not measure
  other types, so `max_bytes` does not limit them then.
- On HTTP/2 and HTTP/3, a request that has neither `Content-Length` nor
  `Content-Type` is not rejected when the body is optional, and a missing
  required body is noticed only when `Content-Length` is `0`.
- A body sent to an operation that declares no `requestBody` is not rejected
  by these rules. The CRS handles it as it does for any other request.
- The CRS keeps its own list of accepted content types and rejects others with
  `403`. If an operation accepts a type outside it, such as
  `application/octet-stream`, add the type to
  `tx.allowed_request_content_type` in `crs-setup.conf`.
- One rule can be at most 65536 bytes long, the longest line Coraza reads. A
  parameter with a longer `enum` or `pattern` fails the generation with an
  error that names the operation.
- `oauth2`, `openIdConnect` and `mutualTLS` security schemes, and
  alternatives that need several credentials together, are not checked
  (`SECURITY_NOT_CHECKED`).
- `deepObject` and exploded object query parameters cannot be listed, so the
  operation does not check unknown query parameters.
- Header, path and cookie arrays, and query arrays other than exploded
  `form`, are checked as one string.
- The range of a `number` with a fraction is not checked, because Coraza's
  `@lt` and `@gt` compare integers.
- `servers` on a path or an operation are ignored.
- Center keeps rule sets in its database. Like the rest of Center WAF rule
  distribution, this works with SQLite and PostgreSQL.

## Warning codes

| Code | Meaning |
| --- | --- |
| `SPEC_INVALID` | the description does not validate; rules were still generated |
| `NO_MAX_LENGTH` | a string has no `maxLength`; the default was applied |
| `NO_MAX_BODY_BYTES` | the default body size was applied |
| `LENGTH_IN_BYTES` | a length above 1000 is checked in bytes |
| `PATTERN_NOT_RE2` | the pattern cannot run on RE2 and is not checked |
| `UNKNOWN_FORMAT` | the format is not checked |
| `UNTYPED_PARAM` | the parameter has no single type; it is checked as a string |
| `OPEN_OBJECT` | an object accepts properties that are not listed |
| `NUMBER_RANGE_NOT_ENFORCED` | the range of a fractional number is not checked |
| `UNSUPPORTED_PARAM_STYLE` | the parameter style is checked as a string or not at all |
| `UNSUPPORTED_PARAM_NAME` | the name has characters the rules do not support |
| `UNSUPPORTED_PATH` | the path or method cannot become a rule and is left out |
| `BODY_NOT_VALIDATED` | the body type is checked for type and size only |
| `SECURITY_NOT_CHECKED` | the security requirement is not checked |
| `MULTIPLE_SERVER_PATHS` | servers use different paths; the first is the scope |
| `SERVER_VARIABLE` | a server URL used the default values of its variables |
| `SERVERS_IGNORED` | servers on a path or operation are ignored |
| `SCOPE_IS_ROOT` | the scope is the whole site |
| `PATH_PARAM_RENAMED` | a path parameter is renamed inside the rules |
| `OVERRIDE_UNMATCHED` | an override names something the description does not have |
| `RULE_ID_OVERFLOW` | some IDs come from the overflow range |
| `LOCK_RESET` | `rule_id_base` changed and every rule got a new ID |

## Appendix: without Center

A Gateway that runs without Center can use the same rules. Generate them with
`tukuyomi openapi-rules`, then import them together with the other WAF rule
assets.

1. Generate the files. The command needs only the `tukuyomi` binary, so it
   can run on any host:

   ```bash
   tukuyomi openapi-rules -name device-api -out openapi-out \
     [-overrides overrides.yaml] \
     [-lock openapi-out/device-api.lock.yaml] \
     openapi.yaml [referenced files ...]
   ```

   ```text
   openapi-out/
     rules/crs/rules/REQUEST-900-TUKUYOMI-OPENAPI-device-api.conf
     rules/crs/tukuyomi-openapi/device-api/schemas/*.json
     device-api.lock.yaml
     device-api.ir.yaml
   ```

   - The first file named is the description; give every file its `$ref`
     values point to after it, or set `-main`.
   - Warnings go to standard error, and `device-api.ir.yaml` is the IR to
     review.
   - The rules start in detect mode. Set `policy.mode: enforce` in the
     overrides file to switch.
   - Keep the lock file with the overrides and pass it with `-lock` on every
     later run, so the rule IDs stay the same. The command refuses to write
     over a lock file in the output directory unless `-lock` is given.
   - If the Gateway's `paths.crs_rules_dir` is not `rules/crs/rules`, pass it
     with `-crs-rules-dir`.
2. Import. Follow "Without local rule edits" under "Updating the OWASP CRS"
   in [binary-deployment.md](../build/binary-deployment.md). Right after the
   `stage_waf_rule_assets.sh` line, add a line that copies the output's
   `rules` directory into the staging directory, joined with `&&` like the
   others:

   ```bash
   sudo cp -R <output directory>/rules "$STAGE"/ &&
   ```

   Then import and restart as described there. The import replaces every WAF
   rule asset, including rules edited on the `Rules` screen; see "With local
   rule edits" in the same section to keep them.
3. Check that the log lists
   `rules/crs/rules/REQUEST-900-TUKUYOMI-OPENAPI-device-api.conf` before
   `REQUEST-901-INITIALIZATION.conf`, and that violations appear in the WAF
   logs with the tag `tukuyomi/openapi`.

To change the rules, generate them again with `-lock` and import again. To
remove them, import without the copied files. A Gateway whose WAF rules
Center assigns takes the rules from Center instead, as above.
