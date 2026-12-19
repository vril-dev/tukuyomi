#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=./lib/proxy_api.sh
source "${SCRIPT_DIR}/lib/proxy_api.sh"

proxy_api_need_cmd curl
proxy_api_need_cmd jq
proxy_api_need_cmd docker
proxy_api_need_cmd make

cd "${ROOT_DIR}"

VER="${VER:-8.3}"
CORAZA_PORT="${CORAZA_PORT:-9090}"
WAF_LISTEN_PORT="${WAF_LISTEN_PORT:-9090}"
WAF_ADMIN_USERNAME="${WAF_ADMIN_USERNAME:-${TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME:-admin}}"
WAF_ADMIN_PASSWORD="${WAF_ADMIN_PASSWORD:-${TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD:-dev-only-change-this-password-please}}"
PUID="${PUID:-$(id -u)}"
GUID="${GUID:-$(id -g)}"
runtime_id="php${VER/./}"

# The runtime config and DB live under data/tmp, as in the benchmark runtime, so
# that the DB of the normal Compose stack is not touched.
SMOKE_ID="php-fpm-smoke-$$"
SMOKE_DIR="data/tmp/php-fpm-smoke"
SMOKE_CONFIG="${SMOKE_DIR}/${SMOKE_ID}.config.json"
SMOKE_DB_DATA_REF="tmp/php-fpm-smoke/${SMOKE_ID}.db"
SMOKE_DB_CONTAINER_REF="data/${SMOKE_DB_DATA_REF}"
SMOKE_SEED_BUNDLE="${SMOKE_DIR}/${SMOKE_ID}.config-bundle.json"
SMOKE_SITE_ROOT="data/runtime-sites/php-fpm-smoke"
SMOKE_SITE_DIR="${ROOT_DIR}/${SMOKE_SITE_ROOT}/public"
SMOKE_HOST="php.smoke.test"
SMOKE_UPSTREAM="smoke-php-direct"
SMOKE_LISTEN_ENDPOINT="127.0.0.1:9183"
# phpRuntimeRestartDelay in the supervisor; the check allows a little less.
MIN_RESTART_SECONDS="1.5"

php_runtime_resp="$(mktemp)"
php_body="$(mktemp)"
smoke_log="$(mktemp)"

cleanup() {
  docker compose down --remove-orphans >/dev/null 2>&1 || true
  rm -f "${php_runtime_resp}" "${php_body}" "${smoke_log}"
  rm -f "${ROOT_DIR}/${SMOKE_CONFIG}" "${ROOT_DIR}/${SMOKE_SEED_BUNDLE}" \
    "${ROOT_DIR}/data/${SMOKE_DB_DATA_REF}" "${ROOT_DIR}/data/${SMOKE_DB_DATA_REF}-shm" "${ROOT_DIR}/data/${SMOKE_DB_DATA_REF}-wal"
  rmdir "${ROOT_DIR}/${SMOKE_DIR}" >/dev/null 2>&1 || true
  rm -rf "${ROOT_DIR}/${SMOKE_SITE_ROOT}"
  proxy_api_cleanup
}
trap cleanup EXIT

fail() {
  echo "[php-fpm-smoke][ERROR] $*" >&2
  exit 1
}

VER="${VER}" "${SCRIPT_DIR}/php_fpm_runtime_build.sh" >/dev/null

mkdir -p "${SMOKE_SITE_DIR}" "${ROOT_DIR}/${SMOKE_DIR}"
cat >"${SMOKE_SITE_DIR}/index.php" <<'PHP'
<?php echo "php-fpm smoke\nrequest_uri=" . $_SERVER['REQUEST_URI'] . "\nscript_name=" . $_SERVER['SCRIPT_NAME'] . "\n";
PHP
cat >"${SMOKE_SITE_DIR}/up.php" <<'PHP'
<?php
header('Content-Type: application/json');
echo json_encode(['status' => 'ok', 'service' => 'php-sample', 'request_uri' => $_SERVER['REQUEST_URI']]);
PHP

# Runtime config with a session secret of its own, and a DB without the
# development administrators, so that the administrator comes from the
# environment variables (see run_dual_listener_smoke.sh).
secret="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
jq --arg session_secret "${secret}" '
  .admin = (.admin // {})
  | .admin.session_secret = $session_secret
  | .admin.api_auth_disable = false
  | .admin.read_only = false
' "${ROOT_DIR}/data/conf/config.json" >"${ROOT_DIR}/${SMOKE_CONFIG}"
jq '.domains.admin_users = {users: []}' "${ROOT_DIR}/seeds/conf/config-bundle.json" >"${ROOT_DIR}/${SMOKE_SEED_BUNDLE}"
if ! WAF_CONFIG_FILE="${SMOKE_CONFIG}" \
  WAF_STORAGE_DB_PATH="${SMOKE_DB_DATA_REF}" \
  WAF_DB_IMPORT_SEED_BUNDLE_FILE="${ROOT_DIR}/${SMOKE_SEED_BUNDLE}" \
  make crs-install db-import >"${smoke_log}" 2>&1; then
  cat "${smoke_log}" >&2
  fail "importing the isolated runtime DB failed"
fi

export PUID GUID CORAZA_PORT WAF_LISTEN_PORT HOST_CORAZA_PORT="${CORAZA_PORT}" WAF_ADMIN_USERNAME WAF_ADMIN_PASSWORD
WAF_CONFIG_FILE="${SMOKE_CONFIG}" \
WAF_STORAGE_DB_PATH="${SMOKE_DB_CONTAINER_REF}" \
TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME="${WAF_ADMIN_USERNAME}" \
TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD="${WAF_ADMIN_PASSWORD}" \
docker compose up -d --build coraza >/dev/null

proxy_api_init
proxy_api_wait_health 90 1
proxy_api_set_admin_auth_args

# A Runtime App is defined in /runtime-apps. Traffic reaches it through a
# direct upstream whose fcgi:// URL is the listen endpoint of the app;
# linked_upstream_name ties the two together.
runtime_apps_snapshot="$(curl -fsS "${PROXY_ADMIN_AUTH_ARGS[@]}" "${PROXY_API_URL}/runtime-apps")"
runtime_apps_etag="$(jq -r '.etag // empty' <<<"${runtime_apps_snapshot}")"
[[ -n "${runtime_apps_etag}" ]] || fail "runtime-apps response has no etag"
runtime_apps_raw="$(jq -n \
  --arg runtime_id "${runtime_id}" --arg root "${SMOKE_SITE_ROOT}/public" --arg upstream "${SMOKE_UPSTREAM}" '
  {vhosts: [{
    name: "smoke-php",
    mode: "php-fpm",
    hostname: "127.0.0.1",
    listen_port: 9183,
    document_root: $root,
    runtime_id: $runtime_id,
    generated_target: "smoke-php",
    linked_upstream_name: $upstream,
    try_files: ["$uri", "$uri/", "/index.php?$query_string"]
  }]}')"
proxy_api_set_admin_auth_args
code="$(curl -sS -o "${php_body}" -w "%{http_code}" "${PROXY_ADMIN_AUTH_ARGS[@]}" \
  -H "If-Match: ${runtime_apps_etag}" -H "Content-Type: application/json" \
  -X PUT --data "$(jq -n --arg raw "${runtime_apps_raw}" '{raw: $raw}')" "${PROXY_API_URL}/runtime-apps")"
if [[ "${code}" != "200" ]]; then
  cat "${php_body}" >&2
  fail "saving the Runtime App failed: ${code}"
fi

proxy_raw="$(jq -n --arg upstream "${SMOKE_UPSTREAM}" --arg host "${SMOKE_HOST}" --arg endpoint "${SMOKE_LISTEN_ENDPOINT}" '
  {
    upstreams: [{name: $upstream, url: ("fcgi://" + $endpoint), weight: 1, enabled: true}],
    routes: [{
      name: "smoke-php",
      enabled: true,
      priority: 10,
      match: {hosts: [$host]},
      action: {upstream: $upstream}
    }],
    response_header_sanitize: {mode: "auto"}
  }')"
proxy_api_apply_raw "${proxy_raw}" "${php_body}" || { cat "${php_body}" >&2; fail "saving the proxy rules failed"; }

php_runtime_pid() {
  proxy_api_set_admin_auth_args
  curl -fsS "${PROXY_ADMIN_AUTH_ARGS[@]}" "${PROXY_API_URL}/php-runtimes" >"${php_runtime_resp}"
  jq -r --arg runtime_id "${runtime_id}" '.processes[] | select(.runtime_id == $runtime_id and .running == true) | .pid' "${php_runtime_resp}"
}

for _ in $(seq 1 30); do
  [[ -n "$(php_runtime_pid)" ]] && break
  sleep 1
done
if ! jq -e --arg runtime_id "${runtime_id}" '
  any(.runtimes.runtimes[]; .runtime_id == $runtime_id and .available == true) and
  any(.materialized[]; .runtime_id == $runtime_id and any(.generated_targets[]; . == "smoke-php")) and
  any(.processes[]; .runtime_id == $runtime_id and .running == true)
' "${php_runtime_resp}" >/dev/null; then
  echo "[php-fpm-smoke][ERROR] php runtime snapshot assertion failed" >&2
  cat "${php_runtime_resp}" >&2
  exit 1
fi

php_get() {
  curl -sS -o "${php_body}" -w "%{http_code}" -H "Host: ${SMOKE_HOST}" "${PROXY_BASE_URL}$1" || true
}

# REQUEST_URI is the target as received. try_files does not change it.
uri="/up.php?x=1&y=%20z"
if [[ "$(php_get "${uri}")" != "200" ]] || ! jq -e --arg uri "${uri}" \
  '.status == "ok" and .service == "php-sample" and .request_uri == $uri' "${php_body}" >/dev/null; then
  echo "[php-fpm-smoke][ERROR] php sample assertion failed" >&2
  cat "${php_body}" >&2 || true
  exit 1
fi
for uri in "/missing/path?a=b" "/missing%2Fpath%3Fx?a=b"; do
  if [[ "$(php_get "${uri}")" != "200" ]] || ! grep -qxF "request_uri=${uri}" "${php_body}" || ! grep -qxF "script_name=/index.php" "${php_body}"; then
    echo "[php-fpm-smoke][ERROR] try_files assertion failed for ${uri}" >&2
    cat "${php_body}" >&2 || true
    exit 1
  fi
done

# A crashed runtime is started again by the supervisor, after a delay. The
# master and its workers are killed together: a worker that outlives the master
# keeps the listen port and no start can succeed.
old_pid="$(php_runtime_pid)"
started="$(date +%s.%N)"
docker compose exec -T coraza sh -c 'kill -9 $(ps -o pid,args | awk "/php-fpm\/binaries/ && !/awk/ { print \$1 }")'
new_pid=""
for _ in $(seq 1 300); do
  new_pid="$(php_runtime_pid)"
  if [[ -n "${new_pid}" && "${new_pid}" != "${old_pid}" && "$(php_get "/up.php")" == "200" ]]; then
    break
  fi
  new_pid=""
  sleep 0.1
done
elapsed="$(awk -v a="${started}" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }')"
[[ -n "${new_pid}" ]] || fail "php-fpm was not started again within 30 seconds after it was killed"
if ! awk -v e="${elapsed}" -v m="${MIN_RESTART_SECONDS}" 'BEGIN { exit !(e >= m) }'; then
  fail "php-fpm was started again after ${elapsed}s; the supervisor must wait before it restarts a crashed runtime"
fi
echo "[php-fpm-smoke] restarted ${old_pid} -> ${new_pid} after ${elapsed}s"

echo "[php-fpm-smoke] ok"
