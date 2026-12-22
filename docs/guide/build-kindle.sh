#!/usr/bin/env bash
# Build the Kindle edition of the operator guide for Kindle Direct
# Publishing (KDP): an EPUB 3 file and a separate cover JPEG.
#
# Usage:
#   VERSION=v1.6.10 docs/guide/build-kindle.sh ja|en
#
# VERSION must be a release tag (vMAJOR.MINOR.PATCH); when it is not given,
# it is detected from Git. Each language is a separate book on KDP.
#
# Differences from the release EPUB (build-epub.sh):
# - The title and subtitle name only the major series (for example v1.x),
#   because KDP does not allow them to change after publishing.
# - A colophon at the end gives the exact version, the date, the author, the
#   publisher, the project URL and the copyright line from LICENSE.
# - Appendix B (release notes excerpt) is left out.
# - The cover is written as a separate 1600 x 2560 JPEG for the KDP form.
#   KDP adds it to the book, so the EPUB itself has no cover.
#
# Pipeline: Chrome headless (cover image), pandoc (Markdown -> EPUB 3)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DOCS_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$DOCS_ROOT/.." && pwd)"
DIST="$DOCS_ROOT/dist/kindle"
TMP_BASE="$DOCS_ROOT/.tmp/build-kindle"
CSS="$SCRIPT_DIR/epub.css"
PROJECT_URL="https://github.com/vril-dev/tukuyomi"

# shellcheck source=./lib/guide_book.sh
source "$SCRIPT_DIR/lib/guide_book.sh"
# shellcheck source=./lib/guide_epub.sh
source "$SCRIPT_DIR/lib/guide_epub.sh"
# shellcheck source=./lib/guide_cover.sh
source "$SCRIPT_DIR/lib/guide_cover.sh"

usage() {
  echo "usage: $0 ja|en" >&2
}

if [[ $# -ne 1 || ( "$1" != "ja" && "$1" != "en" ) ]]; then
  usage
  exit 64
fi
lang="$1"

out="$DIST/tukuyomi-guide-${lang}.epub"
cover="$DIST/tukuyomi-guide-${lang}-cover.jpg"
tmp="$TMP_BASE-$lang"

mkdir -p "$DIST"
rm -f "$out" "$cover"
rm -rf "$tmp"
mkdir -p "$tmp"

# Keep the two outputs only when the whole build succeeds, so that a stale
# cover or EPUB is never uploaded with the other half of a new build.
build_ok=0
cleanup() {
  if [[ "$build_ok" -ne 1 ]]; then
    rm -f "$out" "$cover"
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

DOC_VERSION="${VERSION:-}"
if [[ -z "$DOC_VERSION" ]]; then
  DOC_VERSION="$("$REPO_ROOT/scripts/detect_version.sh")"
fi
TODAY="$(date +%Y-%m-%d)"

if ! guide_book_load_kindle "$lang" "$DOC_VERSION"; then
  echo "VERSION must be a release tag such as v1.6.10 (got: $DOC_VERSION)" >&2
  exit 64
fi

copyright="$(grep -m1 '^Copyright' "$REPO_ROOT/LICENSE" || true)"
if [[ -z "$copyright" ]]; then
  echo "no Copyright line in $REPO_ROOT/LICENSE" >&2
  exit 1
fi

files=()
for chapter in "${GUIDE_BOOK_CHAPTERS[@]}"; do
  if [[ "$chapter" == "B-release-notes.md" ]]; then
    continue
  fi
  path="$GUIDE_BOOK_DIR/$chapter"
  if [[ ! -f "$path" ]]; then
    echo "missing: $path" >&2
    exit 1
  fi
  files+=("$path")
done

issue_date="$(LC_ALL=C date -d "$TODAY" "+$GUIDE_KINDLE_DATE_FORMAT")"
colophon="$tmp/colophon.md"
cat > "$colophon" <<EOF
# ${GUIDE_KINDLE_COLOPHON_TITLE}

**${GUIDE_KINDLE_TITLE}**

${GUIDE_KINDLE_SUBTITLE}

- ${GUIDE_KINDLE_LABEL_VERSION}: tukuyomi ${DOC_VERSION}
- ${GUIDE_KINDLE_LABEL_DATE}: ${issue_date}
- ${GUIDE_KINDLE_LABEL_AUTHOR}: ${GUIDE_KINDLE_AUTHOR}
- ${GUIDE_KINDLE_LABEL_PUBLISHER}: ${GUIDE_KINDLE_PUBLISHER}
- ${GUIDE_KINDLE_LABEL_PROJECT}: <${PROJECT_URL}>

${copyright}
EOF
files+=("$colophon")

echo "[cover][kindle-$lang] Chrome headless: rendering the cover"
guide_cover_render "$cover" 1600 2560 1 "$GUIDE_KINDLE_EDITION" "$GUIDE_KINDLE_AUTHOR"

# Chapters reference images relative to the language directory
# (../../images/ui-samples/), so resolve resources from there.
guide_epub_build "kindle-$lang" "$out" "$CSS" "$GUIDE_BOOK_DIR" \
  "title=${GUIDE_KINDLE_TITLE}" \
  "subtitle=${GUIDE_KINDLE_SUBTITLE}" \
  "author=${GUIDE_KINDLE_AUTHOR}" \
  "rights=${copyright}" \
  "lang=${lang}" \
  "date=${TODAY}" \
  "toc-title=${GUIDE_BOOK_TOC_TITLE}" \
  -- "${files[@]}"

build_ok=1

echo "[3/3][kindle-$lang] done"
echo "  -> $out  ($(du -h "$out" | cut -f1))"
echo "  -> $cover  ($(du -h "$cover" | cut -f1))"
