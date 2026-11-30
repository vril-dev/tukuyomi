#!/usr/bin/env bash
set -euo pipefail

# Checks the assets that make release-assets writes before they are attached
# to a GitHub Release. Run it after make release-assets with the same VERSION.
#
#   VERSION=v1.2.3 ./scripts/check_release_assets.sh
#   VERSION=v1.2.3 RELEASE_ASSETS_PREVIOUS_TAG=v1.2.2 ./scripts/check_release_assets.sh
#
# RELEASE_ASSETS_PREVIOUS_TAG downloads that release's tarballs with gh and
# prints the differences in packed files and Go module dependencies. The
# differences are for the release notes and never fail the check.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

VERSION="${VERSION:-}"
APP_NAME="${APP_NAME:-tukuyomi}"
RELEASE_DIR="${RELEASE_DIR:-dist/release}"
GUIDE_DIST_DIR="${GUIDE_DIST_DIR:-docs/dist}"
RELEASE_ASSETS_PREVIOUS_TAG="${RELEASE_ASSETS_PREVIOUS_TAG:-}"
RELEASE_ASSETS_REPO="${RELEASE_ASSETS_REPO:-vril-dev/tukuyomi}"

# The guides have about 135 pages each. A page or two means Chrome printed an
# error page instead of the book, which build-pdf.sh does not detect.
MIN_GUIDE_PDF_PAGES=100
ARCHES=(amd64 arm64)

WORK_DIR=""

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[release-assets-check][ERROR] missing command: $1" >&2
    exit 1
  fi
}

log() {
  echo "[release-assets-check] $*"
}

fail() {
  echo "[release-assets-check][ERROR] $*" >&2
  exit 1
}

detect_host_arch() {
  local machine
  machine="$(uname -m)"
  case "${machine}" in
    x86_64|amd64)
      printf 'amd64\n'
      ;;
    aarch64|arm64)
      printf 'arm64\n'
      ;;
    *)
      printf 'unknown\n'
      ;;
  esac
}

cleanup() {
  if [[ -n "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

need_cmd go
need_cmd pdffonts
need_cmd pdfinfo
need_cmd sha256sum
need_cmd tar
need_cmd unzip

if [[ ! "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+.][0-9A-Za-z.-]+)?$ ]]; then
  fail "VERSION must look like v1.2.3 (got '${VERSION}')"
fi
if [[ -n "${RELEASE_ASSETS_PREVIOUS_TAG}" && ! "${RELEASE_ASSETS_PREVIOUS_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  fail "RELEASE_ASSETS_PREVIOUS_TAG must look like v1.2.3 (got '${RELEASE_ASSETS_PREVIOUS_TAG}')"
fi

cd "${ROOT_DIR}"

GO_VERSION="go$(awk '$1 == "go" { print $2; exit }' server/go.mod)"
if [[ "${GO_VERSION}" == "go" ]]; then
  fail "no go line in server/go.mod"
fi
HOST_ARCH="$(detect_host_arch)"
WORK_DIR="$(mktemp -d "${ROOT_DIR}/.tmp-release-assets-check.XXXXXX")"

ASSETS=(
  "${RELEASE_DIR}/${APP_NAME}-linux-amd64.tar.gz"
  "${RELEASE_DIR}/${APP_NAME}-linux-arm64.tar.gz"
  "${RELEASE_DIR}/${APP_NAME}-SHA256SUMS"
  "${GUIDE_DIST_DIR}/${APP_NAME}-guide-en.pdf"
  "${GUIDE_DIST_DIR}/${APP_NAME}-guide-ja.pdf"
  "${GUIDE_DIST_DIR}/${APP_NAME}-guide-en.epub"
  "${GUIDE_DIST_DIR}/${APP_NAME}-guide-ja.epub"
)
for asset in "${ASSETS[@]}"; do
  [[ -s "${asset}" ]] || fail "missing or empty asset: ${asset}"
done
log "found the ${#ASSETS[@]} release assets"

# The SHA256SUMS file must list exactly the two stable tarball names, and the
# stable names must be byte copies of the versioned tarballs.
expected_sums="$(printf '%s\n' "${APP_NAME}-linux-amd64.tar.gz" "${APP_NAME}-linux-arm64.tar.gz")"
listed_sums="$(awk '{ print $2 }' "${RELEASE_DIR}/${APP_NAME}-SHA256SUMS" | sed 's/^\*//' | sort)"
if [[ "${listed_sums}" != "${expected_sums}" ]]; then
  fail "${APP_NAME}-SHA256SUMS must list exactly the two stable tarballs; it lists: ${listed_sums//$'\n'/ }"
fi
(cd "${RELEASE_DIR}" && sha256sum --quiet --strict -c "${APP_NAME}-SHA256SUMS") \
  || fail "checksum mismatch in ${APP_NAME}-SHA256SUMS"
for arch in "${ARCHES[@]}"; do
  versioned="${RELEASE_DIR}/${APP_NAME}_${VERSION}_linux_${arch}.tar.gz"
  [[ -f "${versioned}" ]] || fail "missing versioned tarball: ${versioned}"
  cmp -s "${versioned}" "${RELEASE_DIR}/${APP_NAME}-linux-${arch}.tar.gz" \
    || fail "${APP_NAME}-linux-${arch}.tar.gz differs from ${APP_NAME}_${VERSION}_linux_${arch}.tar.gz"
done
log "checksums match"

# Names that must never be packed. .env.example is the documented sample.
secret_name_pattern='(^|/)(\.env(\.[^/]*)?|\.dev\.vars|[^/]*\.pem|[^/]*\.key|id_[^/]*|auth\.json|credentials\.json)$'

for arch in "${ARCHES[@]}"; do
  tarball="${RELEASE_DIR}/${APP_NAME}-linux-${arch}.tar.gz"
  bundle="${APP_NAME}_${VERSION}_linux_${arch}"
  bundle_re="${bundle//./\\.}"
  extract_dir="${WORK_DIR}/${arch}"
  mkdir -p "${extract_dir}"

  tar -tzf "${tarball}" > "${WORK_DIR}/${arch}.list"
  outside="$(grep -v -E "^(\./)?${bundle_re}(/|$)" "${WORK_DIR}/${arch}.list" || true)"
  [[ -z "${outside}" ]] || fail "${tarball} has entries outside ${bundle}/: ${outside%%$'\n'*}"
  secrets="$(grep -E "${secret_name_pattern}" "${WORK_DIR}/${arch}.list" | grep -v -E '(^|/)\.env\.example$' || true)"
  [[ -z "${secrets}" ]] || fail "${tarball} packs a secret-looking file: ${secrets%%$'\n'*}"

  tar -xzf "${tarball}" -C "${extract_dir}"
  binary="${extract_dir}/${bundle}/${APP_NAME}"
  [[ -f "${binary}" && -x "${binary}" ]] || fail "${tarball} has no executable ${bundle}/${APP_NAME}"
  [[ -f "${extract_dir}/${bundle}/LICENSE" ]] || fail "${tarball} has no LICENSE"
  [[ -f "${extract_dir}/${bundle}/NOTICE" ]] || fail "${tarball} has no NOTICE"

  build_info="$(go version -m "${binary}")"
  built_with="$(head -n 1 <<<"${build_info}" | awk '{ print $2 }')"
  [[ "${built_with}" == "${GO_VERSION}" ]] || fail "${arch} binary was built with ${built_with}, server/go.mod says ${GO_VERSION}"
  for setting in "CGO_ENABLED=0" "GOOS=linux" "GOARCH=${arch}"; do
    grep -q -E "^[[:space:]]+build[[:space:]]+${setting}$" <<<"${build_info}" \
      || fail "${arch} binary is not built with ${setting}"
  done

  if [[ "${HOST_ARCH}" == "${arch}" ]]; then
    metadata="$("${binary}" release-metadata)" || fail "${arch} binary failed to print release-metadata"
    for field in "\"version\":\"${VERSION}\"" "\"goos\":\"linux\"" "\"goarch\":\"${arch}\"" "\"go_version\":\"${GO_VERSION}\""; do
      [[ "${metadata}" == *"${field}"* ]] || fail "${arch} release-metadata lacks ${field}: ${metadata}"
    done
    log "${arch}: ${built_with}, CGO_ENABLED=0, release-metadata reports ${VERSION}"
  else
    log "${arch}: ${built_with}, CGO_ENABLED=0 (release-metadata is run only on ${arch} hosts)"
  fi
done

for lang in en ja; do
  pdf="${GUIDE_DIST_DIR}/${APP_NAME}-guide-${lang}.pdf"
  pages="$(pdfinfo "${pdf}" 2>/dev/null | awk '$1 == "Pages:" { print $2 }')"
  [[ "${pages}" =~ ^[0-9]+$ ]] || fail "cannot read the page count of ${pdf}"
  (( pages >= MIN_GUIDE_PDF_PAGES )) || fail "${pdf} has ${pages} pages; expected at least ${MIN_GUIDE_PDF_PAGES}"

  # book.css asks for Noto Sans CJK JP and IPAexGothic. Without them Chrome
  # falls back to other fonts and still writes a PDF.
  fonts="$(pdffonts "${pdf}" 2>/dev/null | awk 'NR > 2')"
  grep -q 'NotoSansCJKjp' <<<"${fonts}" || fail "${pdf} does not use Noto Sans CJK JP"
  grep -q 'IPAexGothic' <<<"${fonts}" || fail "${pdf} does not use IPAexGothic"
  not_embedded="$(awk '$(NF-4) != "yes" { print $1 }' <<<"${fonts}")"
  [[ -z "${not_embedded}" ]] || fail "${pdf} has fonts that are not embedded: ${not_embedded//$'\n'/ }"

  epub="${GUIDE_DIST_DIR}/${APP_NAME}-guide-${lang}.epub"
  unzip -tqq "${epub}" >/dev/null || fail "${epub} is not a valid zip archive"
  # sed reads the whole listing, so unzip is not stopped by SIGPIPE.
  first_entry="$(unzip -Z1 "${epub}" | sed -n '1p')"
  [[ "${first_entry}" == "mimetype" ]] || fail "${epub} must start with the mimetype entry (got '${first_entry}')"
  [[ "$(unzip -p "${epub}" mimetype)" == "application/epub+zip" ]] || fail "${epub} has a wrong mimetype"
  log "guide ${lang}: ${pages} PDF pages with embedded CJK fonts; EPUB archive is valid"
done

if [[ -n "${RELEASE_ASSETS_PREVIOUS_TAG}" ]]; then
  need_cmd gh
  previous_dir="${WORK_DIR}/previous"
  mkdir -p "${previous_dir}"
  gh release download "${RELEASE_ASSETS_PREVIOUS_TAG}" --repo "${RELEASE_ASSETS_REPO}" \
    --pattern "${APP_NAME}-linux-amd64.tar.gz" --dir "${previous_dir}" \
    || fail "cannot download ${APP_NAME}-linux-amd64.tar.gz of ${RELEASE_ASSETS_PREVIOUS_TAG}"
  previous_bundle="${APP_NAME}_${RELEASE_ASSETS_PREVIOUS_TAG}_linux_amd64"
  tar -xzf "${previous_dir}/${APP_NAME}-linux-amd64.tar.gz" -C "${previous_dir}"
  [[ -x "${previous_dir}/${previous_bundle}/${APP_NAME}" ]] \
    || fail "${RELEASE_ASSETS_PREVIOUS_TAG} tarball has no ${previous_bundle}/${APP_NAME}"

  strip_bundle() {
    sed -E 's#^(\./)?[^/]+/?##' | grep -v '^$' | sort
  }
  strip_bundle < "${WORK_DIR}/amd64.list" > "${WORK_DIR}/files.new"
  tar -tzf "${previous_dir}/${APP_NAME}-linux-amd64.tar.gz" | strip_bundle > "${WORK_DIR}/files.old"
  log "packed files compared with ${RELEASE_ASSETS_PREVIOUS_TAG} (amd64, '<' only in ${RELEASE_ASSETS_PREVIOUS_TAG}, '>' only in ${VERSION}):"
  if diff "${WORK_DIR}/files.old" "${WORK_DIR}/files.new"; then
    log "  no differences"
  fi

  module_deps() {
    go version -m "$1" | awk '$1 == "dep" { print $2, $3 }'
  }
  module_deps "${previous_dir}/${previous_bundle}/${APP_NAME}" > "${WORK_DIR}/deps.old"
  module_deps "${WORK_DIR}/amd64/${APP_NAME}_${VERSION}_linux_amd64/${APP_NAME}" > "${WORK_DIR}/deps.new"
  log "Go module dependencies compared with ${RELEASE_ASSETS_PREVIOUS_TAG}:"
  if diff "${WORK_DIR}/deps.old" "${WORK_DIR}/deps.new"; then
    log "  no differences"
  fi
fi

log "OK release assets for ${VERSION} passed"
