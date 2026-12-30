#!/usr/bin/env bash
# Runs a command in a copy of the checkout that has a DB and a Compose project of
# its own, so that a test neither stops the stack of the checkout nor changes its
# settings.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LABEL="${1:?usage: scripts/run_in_test_workspace.sh <label> <command> [args...]}"
shift
# Directory below the checkout that the command writes its reports to.
TEST_WORKSPACE_REPORTS="${TEST_WORKSPACE_REPORTS:-}"
WORKSPACE=""

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[test-workspace][ERROR] missing command: $1" >&2
    exit 1
  fi
}

cleanup() {
  local status="$1"
  trap - EXIT
  [[ -n "${WORKSPACE}" ]] || exit "${status}"
  if [[ -n "${TEST_WORKSPACE_REPORTS}" && -d "${WORKSPACE}/${TEST_WORKSPACE_REPORTS}" ]]; then
    mkdir -p "${ROOT_DIR}/${TEST_WORKSPACE_REPORTS}"
    rsync -a "${WORKSPACE}/${TEST_WORKSPACE_REPORTS}/" "${ROOT_DIR}/${TEST_WORKSPACE_REPORTS}/" || status=1
  fi
  (
    cd "${WORKSPACE}"
    docker compose --profile waf-test down --remove-orphans --rmi local >/dev/null 2>&1 || true
  )
  rm -rf "${WORKSPACE}"
  exit "${status}"
}

need_cmd docker
need_cmd jq
need_cmd rsync

WORKSPACE="$(mktemp -d "${ROOT_DIR}/.tmp-${LABEL}.XXXXXX")"
trap 'cleanup "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

rsync -a \
  --exclude '/.git' --exclude '/.env' --exclude '/.tmp-*' --exclude '/bin' --exclude '/dist' --exclude '/data' \
  --exclude 'node_modules' \
  "${ROOT_DIR}/" "${WORKSPACE}/"
cp "${ROOT_DIR}/.env.example" "${WORKSPACE}/.env"
# The bind mounts of the stack: Docker would create a missing one as root.
mkdir -p "${WORKSPACE}/data"/{conf,db,audit,logs,tmp,cache/response,persistent,php-fpm,psgi,runtime-sites,scheduled-tasks}
jq --arg secret "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" '.admin = (.admin // {}) | .admin.session_secret = $secret' \
  "${ROOT_DIR}/data/conf/config.json" > "${WORKSPACE}/data/conf/config.json"

# Settings of the checkout must not lead the test to another DB.
unset WAF_CONFIG_FILE WAF_STORAGE_DB_PATH WAF_DB_IMPORT_SEED_BUNDLE_FILE WAF_DB_IMPORT_SEED_CONF_DIR
export WAF_STORAGE_DB_DRIVER="sqlite" WAF_STORAGE_DB_DSN=""
export COMPOSE_PROJECT_NAME="tukuyomi-${LABEL}-$$"
PUID="${PUID:-$(id -u)}"
GUID="${GUID:-$(id -g)}"
export PUID GUID
export TUKUYOMI_TEST_WORKSPACE="1"

cd "${WORKSPACE}"
"$@"
