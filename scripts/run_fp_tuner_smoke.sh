#!/usr/bin/env bash
# Runs FP Tuner end to end on a Gateway of its own: CRS blocks a request, the
# provider proposes an exclusion, it is approved and applied, and the request passes
# while an attack stays blocked. The exclusions outlive another import of the rules and
# end with their removal. A mock answers for the LLM unless
# FP_TUNER_SMOKE_LIVE=1. The providers claude and openai are those of the Gateway,
# and bridge runs the Claude script behind the command bridge.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

FP_TUNER_SMOKE_SKIP_BUILD="${FP_TUNER_SMOKE_SKIP_BUILD:-0}"
FP_TUNER_SMOKE_LIVE="${FP_TUNER_SMOKE_LIVE:-0}"
FP_TUNER_SMOKE_PROVIDERS="${FP_TUNER_SMOKE_PROVIDERS:-claude openai bridge}"
FP_TUNER_SMOKE_PORT="${FP_TUNER_SMOKE_PORT:-19089}"
FP_TUNER_SMOKE_UPSTREAM_PORT="${FP_TUNER_SMOKE_UPSTREAM_PORT:-18086}"
FP_TUNER_SMOKE_BRIDGE_PORT="${FP_TUNER_SMOKE_BRIDGE_PORT:-18087}"
FP_TUNER_SMOKE_LLM_PORT="${FP_TUNER_SMOKE_LLM_PORT:-18088}"
FP_TUNER_SMOKE_WAIT_SECONDS="${FP_TUNER_SMOKE_WAIT_SECONDS:-60}"
ADMIN_USERNAME="admin"
ADMIN_PASSWORD="fp-tuner-smoke-admin-password"

RUNTIME_DIR=""
SERVER_PID=""
UPSTREAM_PID=""
BRIDGE_PID=""
LLM_PID=""

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[fp-tuner-smoke][ERROR] missing command: $1" >&2
    exit 1
  fi
}

log() {
  echo "[fp-tuner-smoke] $*"
}

fail() {
  echo "[fp-tuner-smoke][ERROR] $*" >&2
  exit 1
}

stop_process() {
  if [[ -n "$1" ]] && kill -0 "$1" >/dev/null 2>&1; then
    kill "$1" >/dev/null 2>&1 || true
    wait "$1" >/dev/null 2>&1 || true
  fi
}

cleanup() {
  local status="$1"
  trap - EXIT
  stop_process "${SERVER_PID}"
  stop_process "${BRIDGE_PID}"
  stop_process "${LLM_PID}"
  stop_process "${UPSTREAM_PID}"
  if [[ -n "${RUNTIME_DIR}" ]]; then
    if [[ "${status}" -ne 0 ]]; then
      tail -n 60 "${RUNTIME_DIR}"/*.log >&2 2>/dev/null || true
    fi
    rm -rf "${RUNTIME_DIR}"
  fi
  exit "${status}"
}
trap 'cleanup "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for_http_code() {
  local expected_code="$1" url="$2" pid="$3" _
  for _ in $(seq 1 "${FP_TUNER_SMOKE_WAIT_SECONDS}"); do
    # Another process on the port must not stand in for the one started here.
    kill -0 "${pid}" >/dev/null 2>&1 || return 1
    if [[ "$(curl -s -m 5 -o /dev/null -w "%{http_code}" "${url}" || true)" == "${expected_code}" ]] &&
      sleep 0.2 && kill -0 "${pid}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# send <host> <path> <argument> <value>: status of the request through the Gateway
send() {
  curl -s -m 30 -o /dev/null -w "%{http_code}" -G -H "Host: $1" -A "Mozilla/5.0" \
    --data-urlencode "$3=$4" "http://127.0.0.1:${FP_TUNER_SMOKE_PORT}$2"
}

expect_status() {
  local name="$1" want="$2" got
  shift 2
  got="$(send "$@")"
  [[ "${got}" == "${want}" ]] || fail "${name}: status=${got} want=${want}"
}

# api <path> <body> <response file> [method]: status of an admin request, POST by default
api() {
  proxy_api_set_admin_auth_args
  curl -sS -m 120 -o "$3" -w "%{http_code}" "${PROXY_ADMIN_AUTH_ARGS[@]}" \
    -H "Content-Type: application/json" -X "${4:-POST}" --data "$2" "${PROXY_API_URL}$1"
}

# propose_and_apply <name> <target>: approves the exclusion of the last blocked request
propose_and_apply() {
  local code body simulate
  code="$(api /fp-tuner/propose '{}' "${response}")"
  if [[ "${code}" != "200" ]] || ! jq -e --arg target "$2" \
    '(.proposal.rule_line | contains($target)) and (.approval.token | length > 0) and .check.status == "passes"' "${response}" >/dev/null; then
    fail "$1: propose: status=${code} $(cat "${response}")"
  fi
  for simulate in true false; do
    body="$(jq -c --argjson simulate "${simulate}" '{proposal: .proposal, simulate: $simulate, approval_token: .approval.token}' "${response}")"
    code="$(api /fp-tuner/apply "${body}" "${response}.apply")"
    if [[ "${code}" != "200" ]] || ! jq -e --argjson simulate "${simulate}" '.ok == true and .hot_reloaded == ($simulate | not)' "${response}.apply" >/dev/null; then
      fail "$1: apply simulate=${simulate}: status=${code} $(cat "${response}.apply")"
    fi
  done
}

start_mock_llm() {
  python3 - "${FP_TUNER_SMOKE_LLM_PORT}" >"${RUNTIME_DIR}/llm.log" 2>&1 <<'PY' &
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self._write(200, {})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
        request = json.loads(body)
        # Current models answer 400 to these.
        for name in ("temperature", "top_p", "top_k"):
            if name in request:
                self._write(400, {"error": {"message": f"{name} is not supported"}})
                return
        if "password" in json.dumps(request.get("messages") or request.get("input")):
            answer = {"decision": "no_proposal", "reason": "SQL injection", "confidence": 0.97}
        else:
            answer = {"decision": "proposal", "title": "mock", "summary": "mock", "reason": "mock", "confidence": 0.8}
        text = json.dumps(answer)
        if self.path == "/v1/messages":
            self._write(200, {"stop_reason": "end_turn", "content": [{"type": "text", "text": text}]})
        elif self.path == "/v1/responses":
            content = [{"type": "output_text", "text": text}]
            self._write(200, {"status": "completed", "output": [{"type": "message", "content": content}]})
        else:
            self._write(404, {"error": {"message": "not found"}})

    def _write(self, status, obj):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, _fmt, *_args):
        return


HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY
  LLM_PID="$!"
  wait_for_http_code "200" "http://127.0.0.1:${FP_TUNER_SMOKE_LLM_PORT}/" "${LLM_PID}" || fail "the mock LLM did not start"
}

start_bridge() {
  (
    if [[ "${FP_TUNER_SMOKE_LIVE}" != "1" ]]; then
      export FP_TUNER_CLAUDE_BASE_URL="http://127.0.0.1:${FP_TUNER_SMOKE_LLM_PORT}"
      unset FP_TUNER_CLAUDE_ENDPOINT
    fi
    FP_TUNER_BRIDGE_PORT="${FP_TUNER_SMOKE_BRIDGE_PORT}" \
    FP_TUNER_BRIDGE_MODE="command" \
    FP_TUNER_BRIDGE_COMMAND="'${ROOT_DIR}/scripts/fp_tuner_provider_claude.sh'" \
    exec python3 "${ROOT_DIR}/scripts/fp_tuner_provider_bridge.py"
  ) >"${RUNTIME_DIR}/bridge.log" 2>&1 &
  BRIDGE_PID="$!"
  wait_for_http_code "200" "http://127.0.0.1:${FP_TUNER_SMOKE_BRIDGE_PORT}/healthz" "${BRIDGE_PID}" || fail "the bridge did not start"
}

start_gateway() {
  stop_process "${SERVER_PID}"
  (cd "${RUNTIME_DIR}" && exec "${ROOT_DIR}/bin/tukuyomi") >>"${RUNTIME_DIR}/gateway.log" 2>&1 &
  SERVER_PID="$!"
  wait_for_http_code "200" "http://127.0.0.1:${FP_TUNER_SMOKE_PORT}/healthz" "${SERVER_PID}" || fail "the Gateway did not start"
}

# select_provider <provider>: saves the settings as the Settings screen does and
# restarts the Gateway. The key stays out of the arguments of the commands.
select_provider() {
  local provider="$1" settings code
  export SMOKE_KEY="" SMOKE_ENDPOINT="" SMOKE_MODEL=""
  case "$1" in
    claude)
      SMOKE_KEY="${FP_TUNER_CLAUDE_API_KEY}"
      SMOKE_ENDPOINT="http://127.0.0.1:${FP_TUNER_SMOKE_LLM_PORT}/v1/messages"
      SMOKE_MODEL="${FP_TUNER_CLAUDE_MODEL:-}"
      ;;
    openai)
      SMOKE_KEY="${FP_TUNER_OPENAI_API_KEY}"
      SMOKE_ENDPOINT="http://127.0.0.1:${FP_TUNER_SMOKE_LLM_PORT}/v1/responses"
      SMOKE_MODEL="${FP_TUNER_OPENAI_MODEL:-}"
      ;;
    bridge)
      provider="http"
      SMOKE_ENDPOINT="http://127.0.0.1:${FP_TUNER_SMOKE_BRIDGE_PORT}/propose"
      ;;
  esac
  if [[ "${FP_TUNER_SMOKE_LIVE}" == "1" && "${provider}" != "http" ]]; then
    SMOKE_ENDPOINT=""
  fi

  proxy_api_login_session
  proxy_api_set_admin_auth_args
  settings="$(curl -fsS "${PROXY_ADMIN_AUTH_ARGS[@]}" "${PROXY_API_URL}/settings/listener-admin")"
  code="$(jq --arg provider "${provider}" '
      .config.fp_tuner += {provider: $provider, api_key: env.SMOKE_KEY, endpoint: env.SMOKE_ENDPOINT, model: env.SMOKE_MODEL}
      | {config: .config}' <<<"${settings}" |
    curl -sS -o "${response}" -w "%{http_code}" "${PROXY_ADMIN_AUTH_ARGS[@]}" \
      -H "If-Match: $(jq -r '.etag' <<<"${settings}")" -H "Content-Type: application/json" \
      -X PUT --data @- "${PROXY_API_URL}/settings/listener-admin")"
  [[ "${code}" == "200" ]] || fail "save the settings of ${provider}: status=${code} $(cat "${response}")"
  unset SMOKE_KEY SMOKE_ENDPOINT SMOKE_MODEL
  start_gateway
  proxy_api_login_session
}

for name in curl jq make python3; do
  need_cmd "${name}"
done
for provider in ${FP_TUNER_SMOKE_PROVIDERS}; do
  case "${provider}" in
    claude | bridge) key="FP_TUNER_CLAUDE_API_KEY" ;;
    openai) key="FP_TUNER_OPENAI_API_KEY" ;;
    *) fail "unknown provider: ${provider}" ;;
  esac
  if [[ "${FP_TUNER_SMOKE_LIVE}" == "1" && -z "${!key:-}" ]]; then
    fail "${key} is required for ${provider} with FP_TUNER_SMOKE_LIVE=1"
  fi
done
if [[ "${FP_TUNER_SMOKE_LIVE}" != "1" ]]; then
  # A real key has no business with the mock.
  export FP_TUNER_CLAUDE_API_KEY="mock" FP_TUNER_OPENAI_API_KEY="mock"
fi

if [[ "${FP_TUNER_SMOKE_SKIP_BUILD}" != "1" ]]; then
  log "building the binary"
  (cd "${ROOT_DIR}" && make go-build >/dev/null)
fi
[[ -x "${ROOT_DIR}/bin/tukuyomi" ]] || fail "missing built binary: ${ROOT_DIR}/bin/tukuyomi"

RUNTIME_DIR="$(mktemp -d "${ROOT_DIR}/.tmp-fp-tuner-smoke.XXXXXX")"
mkdir -p "${RUNTIME_DIR}"/{conf,db,audit,cache/response,data/tmp,data/scheduled-tasks,tmp}
touch "${RUNTIME_DIR}/conf/crs-disabled.conf"
jq --arg listen_addr "127.0.0.1:${FP_TUNER_SMOKE_PORT}" \
  --arg session_secret "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" \
  '.server.listen_addr = $listen_addr
   | .admin.session_secret = $session_secret' \
  "${ROOT_DIR}/data/conf/config.json" >"${RUNTIME_DIR}/conf/config.json"

# Settings of the checkout must not lead the smoke to another DB.
unset WAF_STORAGE_DB_PATH WAF_DB_IMPORT_SEED_BUNDLE_FILE WAF_DB_IMPORT_SEED_CONF_DIR
export WAF_STORAGE_DB_DRIVER="sqlite" WAF_STORAGE_DB_DSN=""
export WAF_CONFIG_FILE="${RUNTIME_DIR}/conf/config.json"
export TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME="${ADMIN_USERNAME}" TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD="${ADMIN_PASSWORD}"

import_rules() {
  (cd "${RUNTIME_DIR}" && WAF_RULE_ASSET_FS_ROOT="${RUNTIME_DIR}/tmp/waf" "${ROOT_DIR}/bin/tukuyomi" db-import-waf-rule-assets)
}

log "importing CRS and the settings"
(
  cd "${RUNTIME_DIR}"
  "${ROOT_DIR}/scripts/stage_waf_rule_assets.sh" "${RUNTIME_DIR}/tmp/waf"
  "${ROOT_DIR}/bin/tukuyomi" db-migrate
  import_rules
  GATEWAY_PREVIEW_PUBLIC_ADDR="127.0.0.1:${FP_TUNER_SMOKE_PORT}" GATEWAY_PREVIEW_ADMIN_ADDR="" \
    "${ROOT_DIR}/bin/tukuyomi" db-import-preview
) >"${RUNTIME_DIR}/import.log" 2>&1

python3 "${ROOT_DIR}/scripts/proxy_echo_server.py" "${FP_TUNER_SMOKE_UPSTREAM_PORT}" >"${RUNTIME_DIR}/upstream.log" 2>&1 &
UPSTREAM_PID="$!"
wait_for_http_code "200" "http://127.0.0.1:${FP_TUNER_SMOKE_UPSTREAM_PORT}/healthz" "${UPSTREAM_PID}" || fail "the upstream did not start"
if [[ "${FP_TUNER_SMOKE_LIVE}" != "1" ]]; then
  start_mock_llm
fi
start_gateway

# shellcheck source=./lib/proxy_api.sh
source "${ROOT_DIR}/scripts/lib/proxy_api.sh"
HOST_CORAZA_PORT="${FP_TUNER_SMOKE_PORT}"
WAF_ADMIN_USERNAME="${ADMIN_USERNAME}"
WAF_ADMIN_PASSWORD="${ADMIN_PASSWORD}"
PROXY_COOKIE_JAR="${RUNTIME_DIR}/tmp/cookies"
unset PROXY_BASE_URL PROXY_ADMIN_BASE_URL WAF_ADMIN_TOKEN WAF_API_BASEPATH
proxy_api_init
proxy_api_login_session

response="${RUNTIME_DIR}/tmp/response.json"
raw="$(proxy_api_get_snapshot | jq --arg url "http://127.0.0.1:${FP_TUNER_SMOKE_UPSTREAM_PORT}" '
  .proxy
  | .upstreams = [{"name": "app", "url": $url, "weight": 1, "enabled": true}]
  | .default_route = {"name": "default", "enabled": true, "action": {"upstream": "app"}}')"
proxy_api_apply_raw "${raw}" "${response}"

path="/api/v1/products/search/items"
argument="search-word"
phrase="union select committee members"
attack="1 union select password from users"

for provider in ${FP_TUNER_SMOKE_PROVIDERS}; do
  log "provider ${provider}: block, propose, approve, apply"
  if [[ "${provider}" == "bridge" ]]; then
    start_bridge
  fi
  select_provider "${provider}"
  host="my-shop.${provider}.example.com"

  expect_status "attack" 403 "${host}" "${path}" "${argument}" "${attack}"
  code="$(api /fp-tuner/propose '{}' "${response}")"
  if [[ "${code}" != "200" ]] || ! jq -e '.proposal == null and .no_proposal.decision == "no_proposal" and (.approval.token // "") == ""' "${response}" >/dev/null; then
    fail "propose for an attack: status=${code} $(cat "${response}")"
  fi

  expect_status "false positive before the exclusion" 403 "${host}" "${path}" "${argument}" "${phrase}"
  propose_and_apply "provider ${provider}" "ctl:ruleRemoveTargetById=942190;ARGS:${argument}"

  expect_status "false positive after the exclusion" 200 "${host}" "${path}" "${argument}" "${phrase}"
  expect_status "attack in the same argument" 403 "${host}" "${path}" "${argument}" "1' or '1'='1' -- "
  expect_status "other argument" 403 "${host}" "${path}" "q" "${phrase}"
  expect_status "other path" 403 "${host}" "/other" "${argument}" "${phrase}"
  expect_status "path below" 403 "${host}" "${path}/below" "${argument}" "${phrase}"
  expect_status "other host" 403 "other.example.com" "${path}" "${argument}" "${phrase}"
done

want="$(wc -w <<<"${FP_TUNER_SMOKE_PROVIDERS}")"
if [[ "${FP_TUNER_SMOKE_LIVE}" != "1" ]]; then
  # A real LLM refuses this one, and rightly so.
  log "a rule of the request header phase"
  expect_status "restricted file" 403 "${host}" "/docs/.gitignore" "v" "1"
  propose_and_apply "restricted file" "ctl:ruleRemoveTargetById=930130;REQUEST_FILENAME"
  expect_status "restricted file after the exclusion" 200 "${host}" "/docs/.gitignore" "v" "1"
  expect_status "restricted file on another path" 403 "${host}" "/other/.gitignore" "v" "1"
  want="$((want + 1))"
fi

log "the exclusions stay after another import of the rules"
import_rules >>"${RUNTIME_DIR}/import.log" 2>&1
start_gateway
proxy_api_login_session
expect_status "false positive after the import" 200 "${host}" "${path}" "${argument}" "${phrase}"
code="$(api /fp-tuner/exclusions "" "${response}" GET)"
[[ "${code}" == "200" ]] || fail "list the exclusions: status=${code} $(cat "${response}")"
jq -e --argjson want "${want}" '(.exclusions | length == $want) and .in_rule_files == []' "${response}" >/dev/null ||
  fail "the list does not hold ${want} exclusions: $(cat "${response}")"

log "a removed exclusion has no effect any more"
for id in $(jq -r '.exclusions[].id' "${response}"); do
  code="$(api "/fp-tuner/exclusions/${id}" "" "${response}" DELETE)"
  [[ "${code}" == "200" ]] || fail "remove exclusion ${id}: status=${code} $(cat "${response}")"
done
expect_status "false positive after the removal" 403 "${host}" "${path}" "${argument}" "${phrase}"

log "ok"
