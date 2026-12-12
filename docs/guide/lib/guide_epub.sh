#!/usr/bin/env bash
# EPUB 3 build step shared by the operator guide EPUB builders
# (build-epub.sh, build-kindle.sh). Source this file; it only defines
# functions.

# guide_epub_build LABEL OUT CSS RESOURCE_PATH KEY=VALUE... -- CHAPTER...
#
# Writes OUT from the CHAPTER Markdown files with pandoc. Each KEY=VALUE is
# passed to pandoc as --metadata, in the given order. Images are resolved
# from RESOURCE_PATH. Removes OUT first, and removes it again and returns 2
# when a referenced image is not embedded. Returns 64 on a usage error.
guide_epub_build() {
  if [[ $# -lt 6 ]]; then
    echo "usage: guide_epub_build LABEL OUT CSS RESOURCE_PATH KEY=VALUE... -- CHAPTER..." >&2
    return 64
  fi

  local label="$1"
  local out="$2"
  local css="$3"
  local resource_path="$4"
  shift 4

  local metadata=()
  while [[ $# -gt 0 && "$1" != "--" ]]; do
    metadata+=(--metadata "$1")
    shift
  done
  if [[ $# -lt 2 || "$1" != "--" ]]; then
    echo "guide_epub_build: expected -- followed by at least one chapter" >&2
    return 64
  fi
  shift
  local files=("$@")

  # east_asian_line_breaks drops the line breaks inside wrapped Japanese
  # paragraphs instead of turning them into spaces.
  local from="gfm+yaml_metadata_block+east_asian_line_breaks"

  # Do not leave a previous build in place if this one fails.
  rm -f "$out"

  echo "[1/3][$label] pandoc: building EPUB 3"

  pandoc \
    --from "$from" \
    --to epub3 \
    --toc \
    --toc-depth=3 \
    "${metadata[@]}" \
    --css="$css" \
    --resource-path="$resource_path" \
    -o "$out" \
    "${files[@]}"

  echo "[2/3][$label] checking embedded images"

  # pandoc only warns when an image cannot be found, so compare the distinct
  # image targets in the parsed Markdown with the media files in the EPUB.
  # A cover image (pandoc cover-image metadata) is not counted.
  if ! EPUB_PATH="$out" PANDOC_FROM="$from" python3 - "${files[@]}" <<'PY'
import json
import os
import posixpath
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile


def collect_images(node, found):
    if isinstance(node, dict):
        if node.get("t") == "Image":
            found.add(node["c"][2][0])
        for value in node.values():
            collect_images(value, found)
    elif isinstance(node, list):
        for value in node:
            collect_images(value, found)


ast = subprocess.run(
    ["pandoc", "--from", os.environ["PANDOC_FROM"], "--to", "json", *sys.argv[1:]],
    check=True,
    capture_output=True,
).stdout
refs = set()
collect_images(json.loads(ast), refs)

with zipfile.ZipFile(os.environ["EPUB_PATH"]) as epub:
    opf_name = "EPUB/content.opf"
    opf = ET.fromstring(epub.read(opf_name))
    ns = {"opf": "http://www.idpf.org/2007/opf"}
    covers = {
        posixpath.normpath(posixpath.join(posixpath.dirname(opf_name), item.get("href")))
        for item in opf.iterfind("opf:manifest/opf:item", ns)
        if "cover-image" in (item.get("properties") or "").split()
    }
    media = [
        name
        for name in epub.namelist()
        if name.startswith("EPUB/media/") and name not in covers
    ]

if len(media) != len(refs):
    print(f"images: {len(refs)} referenced, {len(media)} embedded", file=sys.stderr)
    sys.exit(1)
print(f"  images: {len(media)} embedded")
PY
  then
    rm -f "$out"
    echo "EPUB image check failed: $out" >&2
    return 2
  fi
}
