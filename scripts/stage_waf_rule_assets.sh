#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE_ROOT="${1:?usage: scripts/stage_waf_rule_assets.sh <stage-root> [crs-version]}"
CRS_VERSION="${2:-v4.25.3}"
SEED_DIR="${ROOT_DIR}/seeds/waf/rules"

mkdir -p "${STAGE_ROOT}"
cp "${SEED_DIR}/tukuyomi.conf" "${STAGE_ROOT}/tukuyomi.conf"

DEST_DIR="${STAGE_ROOT}/rules/crs" "${ROOT_DIR}/scripts/install_crs.sh" "${CRS_VERSION}"

cat >> "${STAGE_ROOT}/rules/crs/crs-setup.conf" <<'EOF'

# tukuyomi uses REST-style UI and control-plane APIs. Keep CRS method
# enforcement enabled, but include the verbs used by those APIs.
# Each verb is wrapped in pipes. CRS v4.31.0 and later require this form (a
# plain space-separated list makes rule 911100 match every request); earlier
# CRS versions accept it as well.
SecAction "id:1090100,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE|'"

# Next.js names the files of a dynamic route after the route, such as
# /_next/static/chunks/app/blog/[slug]/page-1a2b.js. CRS v4.25.0 and later read
# the brackets as a shell wildcard, so rule 932130 skips the path of these files,
# unless it holds a character that the other shell expressions of the rule need.
SecRule REQUEST_FILENAME "@rx ^(?:/[A-Za-z0-9._~-]+)*/_next/static/[^$<>]*$" "id:1090110,phase:1,pass,t:none,nolog,ctl:ruleRemoveTargetById=932130;REQUEST_FILENAME"
EOF

if [[ -n "${WAF_RULE_SEED_CRS_SETUP_OVERRIDE:-}" ]]; then
  {
    printf '\n'
    cat "${WAF_RULE_SEED_CRS_SETUP_OVERRIDE}"
  } >> "${STAGE_ROOT}/rules/crs/crs-setup.conf"
fi
