#!/usr/bin/env bash
# Build tukuyomi operator guide EPUBs.
#
# Usage:
#   docs/guide/build-epub.sh all
#   docs/guide/build-epub.sh ja
#   docs/guide/build-epub.sh en
#
# Pipeline: Chrome headless (cover image), pandoc (Markdown -> EPUB 3)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DOCS_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$DOCS_ROOT/.." && pwd)"
DIST="$DOCS_ROOT/dist"
TMP_BASE="$DOCS_ROOT/.tmp/build-epub"
CSS="$SCRIPT_DIR/epub.css"

# shellcheck source=./lib/guide_book.sh
source "$SCRIPT_DIR/lib/guide_book.sh"
# shellcheck source=./lib/guide_epub.sh
source "$SCRIPT_DIR/lib/guide_epub.sh"
# shellcheck source=./lib/guide_cover.sh
source "$SCRIPT_DIR/lib/guide_cover.sh"

mkdir -p "$DIST"

DOC_VERSION="${VERSION:-}"
if [[ -z "$DOC_VERSION" ]]; then
  DOC_VERSION="$("$REPO_ROOT/scripts/detect_version.sh")"
fi
TODAY="$(date +%Y-%m-%d)"

usage() {
  echo "usage: $0 all|ja|en" >&2
}

build_one() {
  local lang="$1"
  local book out

  if ! guide_book_load "$lang" "$DOC_VERSION"; then
    usage
    exit 64
  fi
  book="$GUIDE_BOOK_DIR"
  out="$DIST/tukuyomi-guide-${lang}.epub"

  # Do not leave a previous build in place if this one fails.
  rm -f "$out"

  local tmp="$TMP_BASE-$lang"
  rm -rf "$tmp"
  mkdir -p "$tmp"

  local files=()
  local chapter
  for chapter in "${GUIDE_BOOK_CHAPTERS[@]}"; do
    local path="$book/$chapter"
    if [[ ! -f "$path" ]]; then
      echo "missing: $path" >&2
      exit 1
    fi
    files+=("$path")
  done

  echo "[cover][$lang] Chrome headless: rendering the cover"
  guide_cover_render "$tmp/cover.jpg" 1600 2560 1 "$GUIDE_BOOK_META_VERSION" "$TODAY"

  # Chapters reference images relative to the language directory
  # (../../images/ui-samples/), so resolve resources from there.
  guide_epub_build "$lang" "$out" "$CSS" "$book" \
    "title=${GUIDE_BOOK_TITLE}" \
    "subtitle=${GUIDE_BOOK_EDITION_SUBTITLE}" \
    "lang=${lang}" \
    "date=${TODAY}" \
    "toc-title=${GUIDE_BOOK_TOC_TITLE}" \
    "cover-image=$tmp/cover.jpg" \
    -- "${files[@]}"

  echo "[3/3][$lang] done"
  echo "  -> $out  ($(du -h "$out" | cut -f1))"
}

target="${1:-all}"
case "$target" in
  all)
    build_one ja
    build_one en
    ;;
  ja|en)
    build_one "$target"
    ;;
  *)
    usage
    exit 64
    ;;
esac
