#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

TARGET="${TARGET:-${INSTALL_TARGET:-linux-systemd}}"
PREFIX="${PREFIX:-${INSTALL_PREFIX:-/opt/tukuyomi}}"
DESTDIR="${DESTDIR:-}"
INSTALL_ROLE="${INSTALL_ROLE:-gateway}"
INSTALL_PROCESS_MODEL="${INSTALL_PROCESS_MODEL:-}"
INSTALL_USER="${INSTALL_USER:-}"
INSTALL_GROUP="${INSTALL_GROUP:-}"
INSTALL_ENV_DIR="${INSTALL_ENV_DIR:-/etc/tukuyomi}"
INSTALL_SYSTEMD_DIR="${INSTALL_SYSTEMD_DIR:-/etc/systemd/system}"
INSTALL_SKIP_BUILD="${INSTALL_SKIP_BUILD:-0}"
INSTALL_CREATE_USER="${INSTALL_CREATE_USER:-auto}"
INSTALL_OVERWRITE_CONFIG="${INSTALL_OVERWRITE_CONFIG:-0}"
INSTALL_OVERWRITE_ENV="${INSTALL_OVERWRITE_ENV:-0}"
INSTALL_ENABLE_SYSTEMD="${INSTALL_ENABLE_SYSTEMD:-1}"
INSTALL_ENABLE_BOOT="${INSTALL_ENABLE_BOOT:-1}"
INSTALL_START="${INSTALL_START:-1}"
INSTALL_ENABLE_SCHEDULED_TASKS="${INSTALL_ENABLE_SCHEDULED_TASKS:-1}"
INSTALL_BOOTSTRAP_SCHEDULED_TASK_DEFAULTS="${INSTALL_BOOTSTRAP_SCHEDULED_TASK_DEFAULTS:-1}"
INSTALL_REFRESH_WAF_ASSETS="${INSTALL_REFRESH_WAF_ASSETS:-1}"
INSTALL_DB_SEED="${INSTALL_DB_SEED:-auto}"
INSTALL_DRY_RUN="${INSTALL_DRY_RUN:-0}"
CRS_VERSION="${CRS_VERSION:-v4.23.0}"
INSTALL_CENTER_LISTEN_ADDR_VALUE="${INSTALL_CENTER_LISTEN_ADDR:-127.0.0.1:9092}"
INSTALL_CENTER_API_BASE_PATH_VALUE="${INSTALL_CENTER_API_BASE_PATH:-/center-manage-api}"
INSTALL_CENTER_GATEWAY_API_BASE_PATH_VALUE="${INSTALL_CENTER_GATEWAY_API_BASE_PATH:-/center-api}"
INSTALL_CENTER_UI_BASE_PATH_VALUE="${INSTALL_CENTER_UI_BASE_PATH:-/center-ui}"
INSTALL_CENTER_UPSTREAM_URL_VALUE="${INSTALL_CENTER_UPSTREAM_URL:-http://127.0.0.1:9092}"
INSTALL_CENTER_CLIENT_ALLOW_CIDRS_VALUE="${INSTALL_CENTER_CLIENT_ALLOW_CIDRS:-}"
INSTALL_CENTER_MANAGE_API_ALLOW_CIDRS_VALUE="${INSTALL_CENTER_MANAGE_API_ALLOW_CIDRS:-127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7}"
INSTALL_CENTER_API_ALLOW_CIDRS_VALUE="${INSTALL_CENTER_API_ALLOW_CIDRS:-}"
INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE_VALUE="${INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE:-}"
INSTALL_DEV_BOOTSTRAP_PASSWORD="dev-only-change-this-password-please"

INSTALL_CONFIG_REL=""
INSTALL_ENV_BASENAME=""
INSTALL_DERIVED_PROCESS_MODEL=""
INSTALL_CENTER_CONFIG_REL="conf/config.center.json"
INSTALL_CENTER_ENV_BASENAME="tukuyomi-center.env"
INSTALL_CENTER_SERVICE_BASENAME="tukuyomi-center.service"
INSTALL_ADMIN_BOOTSTRAP_USERNAME_VALUE=""
INSTALL_ADMIN_BOOTSTRAP_PASSWORD_VALUE=""
INSTALL_ADMIN_BOOTSTRAP_EMAIL_VALUE=""
INSTALL_ADMIN_BOOTSTRAP_PASSWORD_GENERATED="0"
INSTALL_ADMIN_BOOTSTRAP_PASSWORD_REPORTED="0"
INSTALL_ADMIN_BOOTSTRAP_ATTEMPTED="0"
INSTALL_WAF_RULE_ASSET_STAGE_ROOT=""

log() {
  echo "[install] $*"
}

die() {
  echo "[install][ERROR] $*" >&2
  exit 1
}

is_enabled() {
  case "${1:-}" in
    1|true|TRUE|yes|YES|on|ON) return 0 ;;
    *) return 1 ;;
  esac
}

generate_admin_bootstrap_password() {
  python3 - <<'PY'
import secrets

print(secrets.token_urlsafe(24))
PY
}

resolve_admin_bootstrap_credentials() {
  local username password email
  username="${TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME:-${WAF_ADMIN_USERNAME:-admin}}"
  password="${TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD:-${WAF_ADMIN_PASSWORD:-}}"
  email="${TUKUYOMI_ADMIN_BOOTSTRAP_EMAIL:-}"

  username="$(printf '%s' "${username}" | tr -d '\r\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  [[ -n "${username}" ]] || username="admin"

  if [[ -z "${password}" || "${password}" == "${INSTALL_DEV_BOOTSTRAP_PASSWORD}" ]]; then
    password="$(generate_admin_bootstrap_password)"
    INSTALL_ADMIN_BOOTSTRAP_PASSWORD_GENERATED="1"
  fi
  [[ "${password}" != *$'\n'* && "${password}" != *$'\r'* ]] || die "admin bootstrap password must not contain newlines"
  [[ -n "${password}" ]] || die "admin bootstrap password is empty"
  [[ "${#password}" -le 1024 ]] || die "admin bootstrap password is too long"

  INSTALL_ADMIN_BOOTSTRAP_USERNAME_VALUE="${username}"
  INSTALL_ADMIN_BOOTSTRAP_PASSWORD_VALUE="${password}"
  INSTALL_ADMIN_BOOTSTRAP_EMAIL_VALUE="${email}"
}

use_service_account() {
  [[ -z "${DESTDIR}" && -n "${INSTALL_USER}" ]]
}

install_role_is_gateway() {
  [[ "${INSTALL_ROLE}" == "gateway" ]]
}

install_role_is_center() {
  [[ "${INSTALL_ROLE}" == "center" ]]
}

install_role_is_center_protected() {
  [[ "${INSTALL_ROLE}" == "center-protected" ]]
}

install_role_includes_gateway() {
  [[ "${INSTALL_ROLE}" == "gateway" || "${INSTALL_ROLE}" == "center-protected" ]]
}

install_role_includes_center() {
  [[ "${INSTALL_ROLE}" == "center" || "${INSTALL_ROLE}" == "center-protected" ]]
}

normalize_center_protected_gateway_admin_external_mode() {
  if ! install_role_is_center_protected; then
    INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE_VALUE=""
    return
  fi
  local mode
  mode="$(printf '%s' "${INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE_VALUE}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  if [[ -z "${mode}" ]]; then
    INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE_VALUE=""
    return
  fi
  case "${mode}" in
    deny_external|api_only_external|full_external)
      INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE_VALUE="${mode}"
      ;;
    *)
      die "INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE must be deny_external, api_only_external, or full_external"
      ;;
  esac
}

configure_install_role() {
  case "${INSTALL_ROLE}" in
    gateway)
      INSTALL_CONFIG_REL="conf/config.json"
      INSTALL_ENV_BASENAME="tukuyomi.env"
      ;;
    center)
      INSTALL_CONFIG_REL="conf/config.center.json"
      INSTALL_ENV_BASENAME="tukuyomi-center.env"
      ;;
    center-protected)
      INSTALL_CONFIG_REL="conf/config.json"
      INSTALL_ENV_BASENAME="tukuyomi.env"
      ;;
    *)
      die "INSTALL_ROLE must be gateway, center, or center-protected"
      ;;
  esac

  if [[ -n "${INSTALL_PROCESS_MODEL}" ]]; then
    die "INSTALL_PROCESS_MODEL is no longer supported; use INSTALL_ROLE=gateway, INSTALL_ROLE=center, or INSTALL_ROLE=center-protected"
  fi
  if install_role_includes_gateway; then
    INSTALL_DERIVED_PROCESS_MODEL="supervised"
  else
    INSTALL_DERIVED_PROCESS_MODEL="single"
  fi
  normalize_center_protected_gateway_admin_external_mode
}

use_login_user_home_install() {
  local owner owner_home
  owner="$(invoking_user)"
  owner_home="$(home_for_user "${owner}")"
  [[ "${INSTALL_USER}" == "${owner}" ]] && path_is_under "${PREFIX}" "${owner_home}"
}

create_service_account() {
  [[ -z "${DESTDIR}" ]] && is_enabled "${INSTALL_CREATE_USER}"
}

quote_words() {
  local out=()
  local item
  for item in "$@"; do
    out+=("$(printf '%q' "${item}")")
  done
  printf '%s' "${out[*]}"
}

run_cmd() {
  log "+ $(quote_words "$@")"
  if ! is_enabled "${INSTALL_DRY_RUN}"; then
    "$@"
  fi
}

run_priv() {
  if [[ -n "${DESTDIR}" || "${EUID}" -eq 0 ]]; then
    run_cmd "$@"
    return
  fi
  command -v sudo >/dev/null 2>&1 || die "sudo is required for host install; rerun as root or set DESTDIR for staged install"
  run_cmd sudo "$@"
}

cleanup() {
  if [[ -n "${INSTALL_WAF_RULE_ASSET_STAGE_ROOT}" ]]; then
    run_priv rm -rf "${INSTALL_WAF_RULE_ASSET_STAGE_ROOT}" || true
  fi
}
trap cleanup EXIT

join_dest() {
  local path="$1"
  if [[ -n "${DESTDIR}" ]]; then
    printf '%s%s\n' "${DESTDIR%/}" "${path}"
  else
    printf '%s\n' "${path}"
  fi
}

migrate_preserved_config() {
  local dst="$1"
  local mode="$2"
  local process_model="$3"
  local tmp
  local current
  local changed
  tmp="$(mktemp)"
  current="$(mktemp)"
  # A preserved config can already be root:<group> 0640, which the invoking
  # user may not read.
  if ! run_as_install_user cat "${dst}" > "${current}"; then
    rm -f "${tmp}" "${current}"
    return 1
  fi
  if ! changed="$(python3 - "$current" "$tmp" "$process_model" <<'PY'
import json
import sys

src, dst, process_model = sys.argv[1:4]
with open(src, encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict):
    raise SystemExit("config root must be a JSON object")

changes = []

runtime = data.setdefault("runtime", {})
if not isinstance(runtime, dict):
    runtime = {}
    data["runtime"] = runtime
if runtime.get("process_model") != process_model:
    runtime["process_model"] = process_model
    changes.append(f"runtime.process_model={process_model}")

storage = data.get("storage")
if storage is not None and not isinstance(storage, dict):
    raise SystemExit("storage must be a JSON object")
if isinstance(storage, dict) and "db_retention_days" in storage:
    old_value = storage["db_retention_days"]
    if "hot_log_retention_days" in storage and storage["hot_log_retention_days"] != old_value:
        raise SystemExit("storage.db_retention_days and storage.hot_log_retention_days differ; remove the old key or choose one value")
    storage["hot_log_retention_days"] = old_value
    del storage["db_retention_days"]
    changes.append("storage.hot_log_retention_days")

if not changes:
    raise SystemExit(0)

with open(dst, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
print(", ".join(changes))
PY
  )"; then
    rm -f "${tmp}" "${current}"
    return 1
  fi
  if [[ -n "${changed}" ]]; then
    log "update existing config ${changed}"
    run_priv install -m "${mode}" "${tmp}" "${dst}" || {
      rm -f "${tmp}" "${current}"
      return 1
    }
  fi
  rm -f "${tmp}" "${current}"
}

install_config_preserve() {
  local src="$1"
  local dst="$2"
  local mode="$3"
  local overwrite="$4"
  local role="$5"
  local process_model="$6"
  local tmp
  if [[ -e "${dst}" ]] && ! is_enabled "${overwrite}"; then
    log "preserve existing ${dst}"
    migrate_preserved_config "${dst}" "${mode}" "${process_model}"
    return
  fi
  tmp="$(mktemp)"
  if ! python3 - "$src" "$tmp" "$role" "$process_model" <<'PY'
import json
import secrets
import sys

src, dst, role, process_model = sys.argv[1:5]
with open(src, encoding="utf-8") as fh:
    data = json.load(fh)

admin = data.setdefault("admin", {})
if not str(admin.get("session_secret") or "").strip():
    admin["session_secret"] = secrets.token_urlsafe(48)

runtime = data.setdefault("runtime", {})
runtime["process_model"] = process_model

if role == "center":
    storage = data.setdefault("storage", {})
    storage["db_driver"] = "sqlite"
    storage["db_dsn"] = ""
    storage["db_path"] = "db/tukuyomi-center.db"

with open(dst, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
PY
  then
    rm -f "${tmp}"
    return 1
  fi
  run_priv install -m "${mode}" "${tmp}" "${dst}" || {
    rm -f "${tmp}"
    return 1
  }
  rm -f "${tmp}"
}

render_env_preserve() {
  local src="$1"
  local dst="$2"
  local overwrite="$3"
  local tmp
  if [[ -e "${dst}" ]] && ! is_enabled "${overwrite}"; then
    log "preserve existing ${dst}"
    return
  fi
  tmp="$(mktemp)"
  if ! python3 - "$src" "$tmp" "$PREFIX" <<'PY'
import sys

src, dst, prefix = sys.argv[1:4]
with open(src, encoding="utf-8") as fh:
    data = fh.read()
data = data.replace("/opt/tukuyomi", prefix)
with open(dst, "w", encoding="utf-8") as fh:
    fh.write(data)
PY
  then
    rm -f "${tmp}"
    return 1
  fi
  run_priv install -m 640 "${tmp}" "${dst}" || {
    rm -f "${tmp}"
    return 1
  }
  rm -f "${tmp}"
}

render_center_env_preserve() {
  local src="$1"
  local dst="$2"
  local overwrite="$3"
  local tmp
  if [[ -e "${dst}" ]] && ! is_enabled "${overwrite}"; then
    log "preserve existing ${dst}"
    return
  fi
  tmp="$(mktemp)"
  if ! python3 - "$src" "$tmp" "$PREFIX" "$INSTALL_CENTER_LISTEN_ADDR_VALUE" "$INSTALL_CENTER_API_BASE_PATH_VALUE" "$INSTALL_CENTER_GATEWAY_API_BASE_PATH_VALUE" "$INSTALL_CENTER_UI_BASE_PATH_VALUE" "$INSTALL_CENTER_CLIENT_ALLOW_CIDRS_VALUE" "$INSTALL_CENTER_MANAGE_API_ALLOW_CIDRS_VALUE" "$INSTALL_CENTER_API_ALLOW_CIDRS_VALUE" <<'PY'
import sys

src, dst, prefix, listen_addr, api_base_path, gateway_api_base_path, ui_base_path, client_allow_cidrs, manage_api_allow_cidrs, center_api_allow_cidrs = sys.argv[1:11]
with open(src, encoding="utf-8") as fh:
    lines = fh.read().replace("/opt/tukuyomi", prefix).splitlines()
replacements = {
    "TUKUYOMI_CENTER_LISTEN_ADDR": listen_addr,
    "TUKUYOMI_CENTER_API_BASE_PATH": api_base_path,
    "TUKUYOMI_CENTER_GATEWAY_API_BASE_PATH": gateway_api_base_path,
    "TUKUYOMI_CENTER_UI_BASE_PATH": ui_base_path,
    "TUKUYOMI_CENTER_CLIENT_ALLOW_CIDRS": client_allow_cidrs,
    "TUKUYOMI_CENTER_MANAGE_API_ALLOW_CIDRS": manage_api_allow_cidrs,
    "TUKUYOMI_CENTER_API_ALLOW_CIDRS": center_api_allow_cidrs,
}
seen = set()
out = []
for line in lines:
    key = line.split("=", 1)[0] if "=" in line else ""
    if key in replacements:
        out.append(f"{key}={replacements[key]}")
        seen.add(key)
    else:
        out.append(line)
for key, value in replacements.items():
    if key not in seen:
        out.append(f"{key}={value}")
with open(dst, "w", encoding="utf-8") as fh:
    fh.write("\n".join(out))
    fh.write("\n")
PY
  then
    rm -f "${tmp}"
    return 1
  fi
  run_priv install -m 640 "${tmp}" "${dst}" || {
    rm -f "${tmp}"
    return 1
  }
  rm -f "${tmp}"
}

render_systemd_unit() {
  local src="$1"
  local dst="$2"
  local env_basename="$3"
  local tmp
  tmp="$(mktemp)"
  if ! python3 - "$src" "$tmp" "$PREFIX" "$INSTALL_ENV_DIR" "$env_basename" "$INSTALL_USER" "$INSTALL_GROUP" <<'PY'
import sys

src, dst, prefix, env_dir, env_basename, user, group = sys.argv[1:8]
with open(src, encoding="utf-8") as fh:
    data = fh.read()

data = data.replace("User=tukuyomi", f"User={user}")
data = data.replace("Group=tukuyomi", f"Group={group}")
data = data.replace("WorkingDirectory=/opt/tukuyomi", f"WorkingDirectory={prefix}")
data = data.replace("EnvironmentFile=/etc/tukuyomi/tukuyomi.env", f"EnvironmentFile={env_dir}/{env_basename}")
data = data.replace("EnvironmentFile=/etc/tukuyomi/tukuyomi-center.env", f"EnvironmentFile={env_dir}/{env_basename}")
data = data.replace("ExecStart=/opt/tukuyomi/bin/tukuyomi", f"ExecStart={prefix}/bin/tukuyomi")

with open(dst, "w", encoding="utf-8") as fh:
    fh.write(data)
PY
  then
    rm -f "${tmp}"
    return 1
  fi
  run_priv install -m 644 "${tmp}" "${dst}" || {
    rm -f "${tmp}"
    return 1
  }
  rm -f "${tmp}"
}

invoking_user() {
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    printf '%s\n' "${SUDO_USER}"
    return
  fi
  id -un
}

primary_group_for_user() {
  local user="$1"
  id -gn "${user}" 2>/dev/null || printf '%s\n' "${user}"
}

home_for_user() {
  local user="$1"
  getent passwd "${user}" | awk -F: '{print $6}'
}

path_is_under() {
  local path="$1"
  local parent="$2"
  [[ -n "${parent}" ]] || return 1
  [[ "${path}" == "${parent}" || "${path}" == "${parent%/}/"* ]]
}

resolve_install_account() {
  local owner owner_home
  owner="$(invoking_user)"
  owner_home="$(home_for_user "${owner}")"

  case "${INSTALL_CREATE_USER}" in
    auto)
      if path_is_under "${PREFIX}" "${owner_home}"; then
        INSTALL_CREATE_USER=0
        if [[ -z "${INSTALL_USER}" ]]; then
          INSTALL_USER="${owner}"
        fi
      else
        INSTALL_CREATE_USER=1
        if [[ -z "${INSTALL_USER}" ]]; then
          INSTALL_USER="tukuyomi"
        fi
      fi
      ;;
    1|true|TRUE|yes|YES|on|ON)
      INSTALL_CREATE_USER=1
      if [[ -z "${INSTALL_USER}" ]]; then
        INSTALL_USER="tukuyomi"
      fi
      ;;
    0|false|FALSE|no|NO|off|OFF)
      INSTALL_CREATE_USER=0
      if [[ -z "${INSTALL_USER}" ]]; then
        INSTALL_USER="${owner}"
      fi
      ;;
    *)
      die "INSTALL_CREATE_USER must be auto, 1, or 0"
      ;;
  esac

  if [[ -z "${INSTALL_GROUP}" ]]; then
    INSTALL_GROUP="$(primary_group_for_user "${INSTALL_USER}")"
  fi
}

ensure_linux_systemd_target() {
  [[ "${TARGET}" == "linux-systemd" ]] || die "unsupported install TARGET=${TARGET}; use make deploy-render for cloud/container targets"
  [[ "${PREFIX}" == /* ]] || die "PREFIX must be absolute"
  [[ "${INSTALL_ENV_DIR}" == /* ]] || die "INSTALL_ENV_DIR must be absolute"
  [[ "${INSTALL_SYSTEMD_DIR}" == /* ]] || die "INSTALL_SYSTEMD_DIR must be absolute"
  [[ "${PREFIX}" != *[[:space:]]* ]] || die "PREFIX must not contain whitespace"
  [[ "${INSTALL_ENV_DIR}" != *[[:space:]]* ]] || die "INSTALL_ENV_DIR must not contain whitespace"
  [[ "${INSTALL_SYSTEMD_DIR}" != *[[:space:]]* ]] || die "INSTALL_SYSTEMD_DIR must not contain whitespace"
  [[ "${PREFIX}" != "/" ]] || die "PREFIX must not be /"
  [[ "${INSTALL_ENV_DIR}" != "/" ]] || die "INSTALL_ENV_DIR must not be /"
  [[ "${INSTALL_SYSTEMD_DIR}" != "/" ]] || die "INSTALL_SYSTEMD_DIR must not be /"
  [[ "${DESTDIR}" != "/" ]] || die "DESTDIR=/ is unsafe; leave DESTDIR empty for a host install"
  case "${INSTALL_DB_SEED}" in
    auto|always|never) ;;
    *) die "INSTALL_DB_SEED must be auto, always, or never" ;;
  esac
}

ensure_user_group() {
  if ! create_service_account; then
    if use_service_account || { [[ -z "${DESTDIR}" ]] && is_enabled "${INSTALL_ENABLE_SYSTEMD}"; }; then
      id -u "${INSTALL_USER}" >/dev/null 2>&1 || die "INSTALL_USER=${INSTALL_USER} does not exist; set INSTALL_CREATE_USER=1 or choose an existing user"
      getent group "${INSTALL_GROUP}" >/dev/null 2>&1 || die "INSTALL_GROUP=${INSTALL_GROUP} does not exist; set INSTALL_CREATE_USER=1 or choose an existing group"
    fi
    return
  fi
  if ! getent group "${INSTALL_GROUP}" >/dev/null 2>&1; then
    run_priv groupadd --system "${INSTALL_GROUP}"
  fi
  if ! id -u "${INSTALL_USER}" >/dev/null 2>&1; then
    run_priv useradd --system --home "${PREFIX}" --shell /usr/sbin/nologin --gid "${INSTALL_GROUP}" "${INSTALL_USER}"
  fi
}

set_runtime_permissions() {
  if ! use_service_account; then
    return
  fi
  local conf_file
  local -a config_files=()
  if install_role_includes_gateway; then
    config_files+=("${RUNTIME_DIR}/conf/config.json" "${RUNTIME_DIR}/conf/crs-disabled.conf")
  fi
  if install_role_includes_center; then
    config_files+=("${RUNTIME_DIR}/${INSTALL_CENTER_CONFIG_REL}")
  fi
  if use_login_user_home_install; then
    run_priv chown -R "${INSTALL_USER}:${INSTALL_GROUP}" "${RUNTIME_DIR}"
    run_priv chmod 755 "${RUNTIME_DIR}"
    run_priv chmod 750 "${RUNTIME_DIR}/conf"
    for conf_file in "${config_files[@]}"; do
      [[ -e "${conf_file}" ]] || continue
      if [[ -L "${conf_file}" ]]; then
        log "preserve symlink permissions for ${conf_file}"
        continue
      fi
      run_priv chmod 640 "${conf_file}"
    done
    return
  fi
  run_priv chown root:root "${RUNTIME_DIR}"
  run_priv chown -R root:root "${RUNTIME_DIR}/bin"
  if [[ -d "${RUNTIME_DIR}/scripts" ]]; then
    run_priv chown -R root:root "${RUNTIME_DIR}/scripts"
  fi
  # The file checks run as the invoking user, so they come before conf/
  # is closed to users outside the service group.
  for conf_file in "${config_files[@]}"; do
    [[ -e "${conf_file}" ]] || continue
    if [[ -L "${conf_file}" ]]; then
      log "preserve symlink permissions for ${conf_file}"
      continue
    fi
    run_priv chown root:"${INSTALL_GROUP}" "${conf_file}"
    run_priv chmod 640 "${conf_file}"
  done
  run_priv chown root:"${INSTALL_GROUP}" "${RUNTIME_DIR}/conf"
  run_priv chmod 750 "${RUNTIME_DIR}/conf"
  local writable_paths=("${RUNTIME_DIR}/db" "${RUNTIME_DIR}/audit" "${RUNTIME_DIR}/data")
  if [[ -d "${RUNTIME_DIR}/cache" ]]; then
    writable_paths+=("${RUNTIME_DIR}/cache")
  fi
  run_priv chown -R "${INSTALL_USER}:${INSTALL_GROUP}" "${writable_paths[@]}"
}

# Reads installed runtime files as the service account: the config files are
# root:<group> 0640 under a closed conf/, and the SQLite DB is owner-only, so
# an invoking user outside the service group cannot read them.
run_as_install_user() {
  if ! use_service_account || is_enabled "${INSTALL_DRY_RUN}"; then
    "$@"
    return
  fi
  if [[ "${EUID}" -eq 0 && -x /sbin/runuser ]]; then
    /sbin/runuser -u "${INSTALL_USER}" -- "$@"
    return
  fi
  if command -v runuser >/dev/null 2>&1 && [[ "${EUID}" -eq 0 ]]; then
    runuser -u "${INSTALL_USER}" -- "$@"
    return
  fi
  command -v sudo >/dev/null 2>&1 || die "sudo is required to read runtime files as ${INSTALL_USER}"
  sudo -H -u "${INSTALL_USER}" -- "$@"
}

assert_runtime_accessible() {
  if ! use_service_account || is_enabled "${INSTALL_DRY_RUN}"; then
    return
  fi
  local check_script
  check_script='runtime_dir="$1"; test -x "$runtime_dir" && test -w "$runtime_dir/db"'
  if install_role_includes_gateway; then
    check_script="${check_script}"' && test -r "$runtime_dir/conf/config.json"'
  fi
  if install_role_includes_center; then
    check_script="${check_script}"' && test -r "$runtime_dir/conf/config.center.json"'
  fi
  local -a cmd=(bash -c "${check_script}" bash "${RUNTIME_DIR}")
  if [[ "${EUID}" -eq 0 && -x /sbin/runuser ]]; then
    /sbin/runuser -u "${INSTALL_USER}" -- "${cmd[@]}" || die "runtime path is not accessible to ${INSTALL_USER}: ${RUNTIME_DIR}; choose INSTALL_USER=$(invoking_user) for a home-directory PREFIX or install under /opt/tukuyomi"
    return
  fi
  if command -v runuser >/dev/null 2>&1 && [[ "${EUID}" -eq 0 ]]; then
    runuser -u "${INSTALL_USER}" -- "${cmd[@]}" || die "runtime path is not accessible to ${INSTALL_USER}: ${RUNTIME_DIR}; choose INSTALL_USER=$(invoking_user) for a home-directory PREFIX or install under /opt/tukuyomi"
    return
  fi
  command -v sudo >/dev/null 2>&1 || die "sudo is required to validate runtime access for ${INSTALL_USER}"
  sudo -H -u "${INSTALL_USER}" -- "${cmd[@]}" || die "runtime path is not accessible to ${INSTALL_USER}: ${RUNTIME_DIR}; choose INSTALL_USER=$(invoking_user) for a home-directory PREFIX or install under /opt/tukuyomi"
}

run_runtime_with_config() {
  local config_rel="$1"
  shift
  local -a env_args=("WAF_CONFIG_FILE=${config_rel}")
  while [[ "$#" -gt 0 && "$1" == *=* ]]; do
    env_args+=("$1")
    shift
  done
  local -a cmd=(env "${env_args[@]}" ./bin/tukuyomi "$@")

  log "+ (cd ${RUNTIME_DIR} && $(quote_words "${cmd[@]}"))"
  if is_enabled "${INSTALL_DRY_RUN}"; then
    return
  fi

  if ! use_service_account; then
    (cd "${RUNTIME_DIR}" && "${cmd[@]}")
    return
  fi

  if [[ "${EUID}" -eq 0 && -x /sbin/runuser ]]; then
    /sbin/runuser -u "${INSTALL_USER}" -- bash -c 'cd "$1" && shift && "$@"' bash "${RUNTIME_DIR}" "${cmd[@]}"
    return
  fi
  if command -v runuser >/dev/null 2>&1 && [[ "${EUID}" -eq 0 ]]; then
    runuser -u "${INSTALL_USER}" -- bash -c 'cd "$1" && shift && "$@"' bash "${RUNTIME_DIR}" "${cmd[@]}"
    return
  fi
  command -v sudo >/dev/null 2>&1 || die "sudo is required to run DB commands as ${INSTALL_USER}"
  sudo -H -u "${INSTALL_USER}" -- bash -c 'cd "$1" && shift && "$@"' bash "${RUNTIME_DIR}" "${cmd[@]}"
}

run_runtime() {
  run_runtime_with_config "${INSTALL_CONFIG_REL}" "$@"
}

admin_user_count_for_config() {
  local config_rel="$1"
  local driver db_path db_file
  driver="$(read_storage_field "${config_rel}" db_driver | tr '[:upper:]' '[:lower:]')"
  [[ "${driver}" == "sqlite" ]] || return 2
  db_path="$(read_storage_field "${config_rel}" db_path)"
  db_path="${db_path%%\?*}"
  [[ -n "${db_path}" ]] || return 2
  if [[ "${db_path}" == /* ]]; then
    db_file="${db_path}"
  else
    db_file="${RUNTIME_DIR}/${db_path}"
  fi
  run_as_install_user test -f "${db_file}" || return 2
  run_as_install_user python3 - "${db_file}" <<'PY'
import sqlite3
import sys

try:
    conn = sqlite3.connect(sys.argv[1])
    cur = conn.execute("SELECT COUNT(*) FROM admin_users")
    print(cur.fetchone()[0])
except sqlite3.Error:
    sys.exit(2)
finally:
    try:
        conn.close()
    except Exception:
        pass
PY
}

report_admin_bootstrap_credentials() {
  [[ "${INSTALL_ADMIN_BOOTSTRAP_PASSWORD_REPORTED}" == "0" ]] || return 0
  INSTALL_ADMIN_BOOTSTRAP_PASSWORD_REPORTED="1"
  if [[ "${INSTALL_ADMIN_BOOTSTRAP_PASSWORD_GENERATED}" == "1" ]]; then
    log "generated initial admin bootstrap credentials for empty DBs"
    log "initial admin username: ${INSTALL_ADMIN_BOOTSTRAP_USERNAME_VALUE}"
    log "initial admin password: ${INSTALL_ADMIN_BOOTSTRAP_PASSWORD_VALUE}"
    log "save this password now, then change it from the User screen after first login"
    return
  fi
  log "using provided initial admin bootstrap username: ${INSTALL_ADMIN_BOOTSTRAP_USERNAME_VALUE}"
}

bootstrap_admin_owner_for_config() {
  local config_rel="$1"
  local label="$2"
  local count=""
  if count="$(admin_user_count_for_config "${config_rel}")"; then
    if [[ "${count}" -gt 0 ]]; then
      log "skip ${label} admin bootstrap; admin user already exists"
      return
    fi
  fi
  INSTALL_ADMIN_BOOTSTRAP_ATTEMPTED="1"
  log "bootstrap initial admin owner for ${label}"
  run_runtime_with_config "${config_rel}" \
    "TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME=${INSTALL_ADMIN_BOOTSTRAP_USERNAME_VALUE}" \
    "TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD=${INSTALL_ADMIN_BOOTSTRAP_PASSWORD_VALUE}" \
    "TUKUYOMI_ADMIN_BOOTSTRAP_EMAIL=${INSTALL_ADMIN_BOOTSTRAP_EMAIL_VALUE}" \
    admin-bootstrap
}

read_storage_field() {
  local config_rel="$1"
  local field="$2"
  run_as_install_user python3 - "$RUNTIME_DIR/${config_rel}" "$field" <<'PY'
import json
import sys

path, field = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as fh:
    data = json.load(fh)
value = data.get("storage", {}).get(field, "")
print(value if value is not None else "")
PY
}

sqlite_db_exists_before_migrate() {
  local config_rel="$1"
  local driver db_path db_file
  driver="$(read_storage_field "${config_rel}" db_driver | tr '[:upper:]' '[:lower:]')"
  [[ "${driver}" == "sqlite" ]] || return 2
  db_path="$(read_storage_field "${config_rel}" db_path)"
  db_path="${db_path%%\?*}"
  [[ -n "${db_path}" ]] || return 1
  if [[ "${db_path}" == /* ]]; then
    db_file="${db_path}"
  else
    db_file="${RUNTIME_DIR}/${db_path}"
  fi
  run_as_install_user test -f "${db_file}"
}

should_seed_db() {
  local config_rel="$1"
  case "${INSTALL_DB_SEED}" in
    always) return 0 ;;
    never) return 1 ;;
  esac

  local driver
  driver="$(read_storage_field "${config_rel}" db_driver | tr '[:upper:]' '[:lower:]')"
  if [[ "${driver}" != "sqlite" ]]; then
    log "INSTALL_DB_SEED=auto skips db-import for ${driver}; use INSTALL_DB_SEED=always for a known-empty external DB"
    return 1
  fi
  if sqlite_db_exists_before_migrate "${config_rel}"; then
    log "existing SQLite DB detected; skip db-import seed"
    return 1
  fi
  return 0
}

bootstrap_center_protected_enrollment() {
  install_role_is_center_protected || return 0
  local identity_rel="data/tmp/center-protected-device.json"
  local approved_rel="data/tmp/center-protected-approved-device.json"
  local center_url="${INSTALL_CENTER_UPSTREAM_URL_VALUE}"
  log "bootstrap center-protected Gateway enrollment"
  run_runtime bootstrap-center-protected-gateway \
    --center-url "${center_url}" \
    --gateway-api-base-path "${INSTALL_CENTER_GATEWAY_API_BASE_PATH_VALUE}" \
    --center-api-base-path "${INSTALL_CENTER_API_BASE_PATH_VALUE}" \
    --center-ui-base-path "${INSTALL_CENTER_UI_BASE_PATH_VALUE}" \
    --gateway-admin-external-mode "${INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE_VALUE}" \
    --out "${identity_rel}"
  run_runtime_with_config "${INSTALL_CENTER_CONFIG_REL}" bootstrap-center-protected-center --in "${identity_rel}" --out "${approved_rel}"
  run_runtime bootstrap-center-protected-gateway \
    --center-url "${center_url}" \
    --gateway-api-base-path "${INSTALL_CENTER_GATEWAY_API_BASE_PATH_VALUE}" \
    --center-api-base-path "${INSTALL_CENTER_API_BASE_PATH_VALUE}" \
    --center-ui-base-path "${INSTALL_CENTER_UI_BASE_PATH_VALUE}" \
    --gateway-admin-external-mode "${INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE_VALUE}" \
    --mark-approved \
    --out "${identity_rel}"
  run_priv rm -f "${RUNTIME_DIR}/${identity_rel}" || true
  run_priv rm -f "${RUNTIME_DIR}/${approved_rel}" || true
}

build_if_needed() {
  if is_enabled "${INSTALL_SKIP_BUILD}"; then
    log "skip build by request"
    return
  fi
  run_cmd make -C "${ROOT_DIR}" build
}

write_center_protected_seed_bundle() {
  local src="${ROOT_DIR}/seeds/conf/config-bundle.json"
  local dst="${RUNTIME_DIR}/seeds/conf/config-bundle.json"
  local tmp
  tmp="$(mktemp)"
  if ! python3 - "$src" "$tmp" "$INSTALL_CENTER_UPSTREAM_URL_VALUE" "$INSTALL_CENTER_GATEWAY_API_BASE_PATH_VALUE" "$INSTALL_CENTER_API_BASE_PATH_VALUE" "$INSTALL_CENTER_UI_BASE_PATH_VALUE" <<'PY'
import json
import posixpath
import sys

src, dst = sys.argv[1:3]
upstream_url = str(sys.argv[3]).strip()
if not upstream_url:
    raise SystemExit("center upstream URL is empty")

def normalize_base_path(label, raw, fallback):
    value = str(raw).strip() or fallback
    if not value.startswith("/"):
        value = "/" + value
    if any(part in (".", "..") for part in value.split("/")):
        raise SystemExit(f"{label} must not contain dot segments")
    value = posixpath.normpath(value)
    if value == "/" or "*" in value:
        raise SystemExit(f"{label} must be a non-root absolute path")
    return value

gateway_api_base = normalize_base_path("gateway API base path", sys.argv[4], "/center-api")
center_api_base = normalize_base_path("center API base path", sys.argv[5], "/center-manage-api")
center_ui_base = normalize_base_path("center UI base path", sys.argv[6], "/center-ui")
if gateway_api_base == center_ui_base or center_api_base == center_ui_base:
    raise SystemExit("center API paths and UI base path must differ")
with open(src, encoding="utf-8") as fh:
    bundle = json.load(fh)
if not isinstance(bundle, dict):
    raise SystemExit("config bundle root must be an object")
domains = bundle.setdefault("domains", {})
if not isinstance(domains, dict):
    raise SystemExit("config bundle domains must be an object")
proxy = domains.get("proxy")
if not isinstance(proxy, dict):
    proxy = {}
proxy["upstreams"] = [
    {
        "enabled": True,
        "name": "center",
        "url": upstream_url,
        "weight": 1,
    }
]
proxy["backend_pools"] = []
proxy["routes"] = [
    {
        "name": "center-api",
        "priority": 5,
        "match": {"path": {"type": "prefix", "value": gateway_api_base}},
        "action": {"upstream": "center", "path_rewrite": {"prefix": "/"}},
    },
    {
        "name": "center-manage-api",
        "priority": 10,
        "match": {"path": {"type": "prefix", "value": center_api_base}},
        "action": {"upstream": "center"},
    },
    {
        "name": "center-ui",
        "priority": 20,
        "match": {"path": {"type": "prefix", "value": center_ui_base}},
        "action": {"upstream": "center"},
    },
]
proxy["default_route"] = None
proxy["health_check_path"] = "/healthz"
domains["proxy"] = proxy
waf_bypass = domains.get("waf_bypass")
protected_bypass_paths = {gateway_api_base, center_api_base, center_ui_base}

def keep_bypass_entry(entry):
    if not isinstance(entry, dict):
        return True
    if str(entry.get("extra_rule", "")).strip():
        return True
    return str(entry.get("path", "")).strip().rstrip("/") not in protected_bypass_paths

if isinstance(waf_bypass, dict):
    scopes = []
    default_bypass = waf_bypass.get("default")
    if isinstance(default_bypass, dict):
        scopes.append(default_bypass)
    hosts = waf_bypass.get("hosts")
    if isinstance(hosts, dict):
        scopes.extend(scope for scope in hosts.values() if isinstance(scope, dict))
    for scope in scopes:
        entries = scope.get("entries")
        if isinstance(entries, list):
            scope["entries"] = [entry for entry in entries if keep_bypass_entry(entry)]
bundle["source"] = "center-protected-seed"
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(bundle, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
  then
    rm -f "${tmp}"
    return 1
  fi
  run_priv install -m 644 "${tmp}" "${dst}" || {
    rm -f "${tmp}"
    return 1
  }
  rm -f "${tmp}"
}

install_files() {
  local env_dir systemd_dir
  RUNTIME_DIR="$(join_dest "${PREFIX}")"
  env_dir="$(join_dest "${INSTALL_ENV_DIR}")"
  systemd_dir="$(join_dest "${INSTALL_SYSTEMD_DIR}")"

  run_priv install -d -m 755 \
    "${RUNTIME_DIR}/bin" \
    "${RUNTIME_DIR}/conf" \
    "${RUNTIME_DIR}/db" \
    "${RUNTIME_DIR}/audit" \
    "${RUNTIME_DIR}/cache/response" \
    "${RUNTIME_DIR}/data/persistent" \
    "${RUNTIME_DIR}/data/releases" \
    "${RUNTIME_DIR}/data/run" \
    "${RUNTIME_DIR}/data/tmp" \
    "${RUNTIME_DIR}/build" \
    "${RUNTIME_DIR}/seeds/conf" \
    "${RUNTIME_DIR}/scripts" \
    "${env_dir}"

  [[ -x "${ROOT_DIR}/bin/tukuyomi" ]] || die "missing built binary: ${ROOT_DIR}/bin/tukuyomi"
  [[ -f "${ROOT_DIR}/data/conf/config.json" ]] || die "missing bootstrap config: data/conf/config.json"
  if install_role_includes_gateway; then
    [[ -f "${ROOT_DIR}/seeds/conf/config-bundle.json" ]] || die "missing runtime seed bundle: seeds/conf/config-bundle.json"
  fi
  if install_role_includes_center; then
    [[ -x "${ROOT_DIR}/scripts/php_fpm_runtime_build.sh" ]] || die "missing PHP-FPM runtime builder script: scripts/php_fpm_runtime_build.sh"
    [[ -x "${ROOT_DIR}/scripts/psgi_runtime_build.sh" ]] || die "missing PSGI runtime builder script: scripts/psgi_runtime_build.sh"
    [[ -f "${ROOT_DIR}/build/Dockerfile.php-fpm-runtime" ]] || die "missing PHP-FPM runtime builder Dockerfile: build/Dockerfile.php-fpm-runtime"
    [[ -f "${ROOT_DIR}/build/Dockerfile.psgi-runtime" ]] || die "missing PSGI runtime builder Dockerfile: build/Dockerfile.psgi-runtime"
  fi

  run_priv install -m 755 "${ROOT_DIR}/bin/tukuyomi" "${RUNTIME_DIR}/bin/tukuyomi"
  if install_role_includes_center; then
    run_priv install -m 755 "${ROOT_DIR}/scripts/php_fpm_runtime_build.sh" "${RUNTIME_DIR}/scripts/php_fpm_runtime_build.sh"
    run_priv install -m 755 "${ROOT_DIR}/scripts/psgi_runtime_build.sh" "${RUNTIME_DIR}/scripts/psgi_runtime_build.sh"
    run_priv install -m 644 "${ROOT_DIR}/build/Dockerfile.php-fpm-runtime" "${RUNTIME_DIR}/build/Dockerfile.php-fpm-runtime"
    run_priv install -m 644 "${ROOT_DIR}/build/Dockerfile.psgi-runtime" "${RUNTIME_DIR}/build/Dockerfile.psgi-runtime"
  fi
  if install_role_includes_gateway; then
    run_priv install -m 755 "${ROOT_DIR}/scripts/update_country_db.sh" "${RUNTIME_DIR}/scripts/update_country_db.sh"
    run_priv cp -R "${ROOT_DIR}/seeds/conf/." "${RUNTIME_DIR}/seeds/conf/"
  fi
  if install_role_is_center_protected; then
    write_center_protected_seed_bundle
  fi
  if install_role_includes_gateway; then
    install_config_preserve "${ROOT_DIR}/data/conf/config.json" "${RUNTIME_DIR}/conf/config.json" 644 "${INSTALL_OVERWRITE_CONFIG}" "gateway" "supervised"
    render_env_preserve "${ROOT_DIR}/docs/build/tukuyomi.env.example" "${env_dir}/${INSTALL_ENV_BASENAME}" "${INSTALL_OVERWRITE_ENV}"
  fi
  if install_role_includes_center; then
    install_config_preserve "${ROOT_DIR}/data/conf/config.json" "${RUNTIME_DIR}/${INSTALL_CENTER_CONFIG_REL}" 644 "${INSTALL_OVERWRITE_CONFIG}" "center" "single"
    render_center_env_preserve "${ROOT_DIR}/docs/build/tukuyomi-center.env.example" "${env_dir}/${INSTALL_CENTER_ENV_BASENAME}" "${INSTALL_OVERWRITE_ENV}"
  fi

  if install_role_includes_gateway && [[ ! -e "${RUNTIME_DIR}/conf/crs-disabled.conf" ]]; then
    run_priv touch "${RUNTIME_DIR}/conf/crs-disabled.conf"
  fi

  set_runtime_permissions

  if is_enabled "${INSTALL_ENABLE_SYSTEMD}"; then
    run_priv install -d -m 755 "${systemd_dir}"
    if install_role_includes_gateway; then
      render_systemd_unit "${ROOT_DIR}/docs/build/tukuyomi.service.example" "${systemd_dir}/tukuyomi.service" "${INSTALL_ENV_BASENAME}"
      if is_enabled "${INSTALL_ENABLE_SCHEDULED_TASKS}"; then
        render_systemd_unit "${ROOT_DIR}/docs/build/tukuyomi-scheduled-tasks.service.example" "${systemd_dir}/tukuyomi-scheduled-tasks.service" "${INSTALL_ENV_BASENAME}"
        run_priv install -m 644 "${ROOT_DIR}/docs/build/tukuyomi-scheduled-tasks.timer.example" "${systemd_dir}/tukuyomi-scheduled-tasks.timer"
      fi
    fi
    if install_role_includes_center; then
      render_systemd_unit "${ROOT_DIR}/docs/build/tukuyomi-center.service.example" "${systemd_dir}/tukuyomi-center.service" "${INSTALL_CENTER_ENV_BASENAME}"
    fi
  fi
}

initialize_db() {
  if install_role_includes_center; then
    run_runtime_with_config "${INSTALL_CENTER_CONFIG_REL}" db-migrate
    bootstrap_admin_owner_for_config "${INSTALL_CENTER_CONFIG_REL}" "Center"
    if install_role_is_center; then
      log "center role skips WAF/CRS asset import and gateway DB seed"
      return
    fi
  fi

  local seed_db="0"
  if should_seed_db "${INSTALL_CONFIG_REL}"; then
    seed_db="1"
  fi

  run_runtime db-migrate
  bootstrap_admin_owner_for_config "${INSTALL_CONFIG_REL}" "Gateway"

  if is_enabled "${INSTALL_REFRESH_WAF_ASSETS}"; then
    local stage_root="${RUNTIME_DIR}/data/tmp/waf-rule-assets"
    run_priv rm -rf "${stage_root}"
    run_priv install -d -m 755 "${stage_root}"
    INSTALL_WAF_RULE_ASSET_STAGE_ROOT="${stage_root}"
    run_priv "${ROOT_DIR}/scripts/stage_waf_rule_assets.sh" "${stage_root}" "${CRS_VERSION}"
    if use_service_account; then
      run_priv chown -R "${INSTALL_USER}:${INSTALL_GROUP}" "${stage_root}"
    fi
    run_runtime "WAF_RULE_ASSET_FS_ROOT=data/tmp/waf-rule-assets" db-import-waf-rule-assets
    run_priv rm -rf "${stage_root}"
    INSTALL_WAF_RULE_ASSET_STAGE_ROOT=""
  fi

  if [[ "${seed_db}" == "1" ]]; then
    run_runtime db-import
  fi
  if install_role_includes_gateway && is_enabled "${INSTALL_ENABLE_SCHEDULED_TASKS}" && is_enabled "${INSTALL_BOOTSTRAP_SCHEDULED_TASK_DEFAULTS}"; then
    run_runtime bootstrap-scheduled-task-defaults
  fi
  bootstrap_center_protected_enrollment
}

activate_service() {
  local service="$1"
  if is_enabled "${INSTALL_ENABLE_BOOT}"; then
    run_priv systemctl enable "${service}"
  fi
  if is_enabled "${INSTALL_START}"; then
    if systemctl is-active --quiet "${service}"; then
      run_priv systemctl restart "${service}"
    else
      run_priv systemctl start "${service}"
    fi
  fi
}

activate_systemd() {
  if ! is_enabled "${INSTALL_ENABLE_SYSTEMD}" || [[ -n "${DESTDIR}" ]]; then
    return
  fi
  command -v systemctl >/dev/null 2>&1 || die "systemctl is required when INSTALL_ENABLE_SYSTEMD=1"
  run_priv systemctl daemon-reload

  if install_role_includes_center; then
    activate_service "${INSTALL_CENTER_SERVICE_BASENAME}"
  fi
  if install_role_includes_gateway; then
    activate_service "tukuyomi.service"
  fi

  if install_role_includes_gateway && is_enabled "${INSTALL_ENABLE_SCHEDULED_TASKS}"; then
    if is_enabled "${INSTALL_ENABLE_BOOT}"; then
      run_priv systemctl enable tukuyomi-scheduled-tasks.timer
    fi
    if is_enabled "${INSTALL_START}"; then
      run_priv systemctl start tukuyomi-scheduled-tasks.timer
    fi
  elif ! install_role_includes_gateway && is_enabled "${INSTALL_ENABLE_SCHEDULED_TASKS}"; then
    log "${INSTALL_ROLE} role does not install scheduled-task timer"
  fi
}

ensure_linux_systemd_target
configure_install_role
resolve_admin_bootstrap_credentials
resolve_install_account
build_if_needed
ensure_user_group
install_files
assert_runtime_accessible
initialize_db
activate_systemd

log "completed TARGET=${TARGET} INSTALL_ROLE=${INSTALL_ROLE} PROCESS_MODEL=${INSTALL_DERIVED_PROCESS_MODEL} PREFIX=${PREFIX} INSTALL_USER=${INSTALL_USER} INSTALL_CREATE_USER=${INSTALL_CREATE_USER}${DESTDIR:+ DESTDIR=${DESTDIR}}"
if [[ "${INSTALL_ADMIN_BOOTSTRAP_ATTEMPTED}" == "1" ]]; then
  report_admin_bootstrap_credentials
fi
