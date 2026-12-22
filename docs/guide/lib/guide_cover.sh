#!/usr/bin/env bash
# Cover image renderer shared by the operator guide builders
# (build-pdf.sh, build-epub.sh, build-kindle.sh). Source this file after
# lib/guide_book.sh; it only defines variables and functions.

GUIDE_COVER_BACKGROUND="$GUIDE_BOOK_ROOT/cover/background.jpg"

# guide_cover_escape TEXT
#
# Prints TEXT with the HTML special characters escaped. Runs in a subshell so
# that turning off patsub_replacement (bash 5.2 expands "&" in the
# replacement of ${var//pattern/replacement}) does not leak to the caller.
guide_cover_escape() (
  shopt -u patsub_replacement 2>/dev/null || true
  local text="$1"
  text="${text//&/&amp;}"
  text="${text//</&lt;}"
  text="${text//>/&gt;}"
  text="${text//\"/&quot;}"
  printf '%s' "$text"
)

# guide_cover_render OUT WIDTH HEIGHT TEXT_SCALE EDITION CORNER
#
# Renders the cover of the book loaded by guide_book_load to the JPEG file
# OUT, WIDTH x HEIGHT pixels, with headless Chrome. The background art is
# scaled to cover the page and anchored at the bottom; the text block sits in
# the empty sky at the upper left. TEXT_SCALE scales the text block (1 is the
# 1600 x 2560 layout). EDITION is the line under the subtitle, CORNER the line
# at the lower right. Removes OUT first, and removes it again and returns 2
# when Chrome writes no file or the file is not a WIDTH x HEIGHT colour JPEG.
# Returns 64 on a usage error. Runs in a subshell so that its EXIT trap, which
# removes the work directory, does not replace the trap of the caller.
guide_cover_render() (
  if [[ $# -ne 6 ]]; then
    echo "usage: guide_cover_render OUT WIDTH HEIGHT TEXT_SCALE EDITION CORNER" >&2
    return 64
  fi

  local out="$1"
  local width="$2"
  local height="$3"
  local scale="$4"
  local edition="$5"
  local corner="$6"

  if [[ ! "$width" =~ ^[1-9][0-9]{2,3}$ || ! "$height" =~ ^[1-9][0-9]{2,3}$ ]]; then
    echo "guide_cover_render: WIDTH and HEIGHT must be 100 to 9999 pixels" >&2
    return 64
  fi
  if [[ ! "$scale" =~ ^[0-9]\.[0-9]+$|^1$ ]]; then
    echo "guide_cover_render: TEXT_SCALE must be a decimal such as 0.86 or 1" >&2
    return 64
  fi
  if [[ ! -f "$GUIDE_COVER_BACKGROUND" ]]; then
    echo "missing: $GUIDE_COVER_BACKGROUND" >&2
    return 1
  fi

  rm -f "$out"

  local work
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT

  # Copy the art next to the page and refer to it by a relative URL, so that
  # no characters of the checkout path have to be escaped in the CSS.
  cp "$GUIDE_COVER_BACKGROUND" "$work/background.jpg"

  local lang_attr eyebrow tagline subtitle edition_html corner_html
  lang_attr="$(guide_cover_escape "$GUIDE_BOOK_LANG")"
  eyebrow="$(guide_cover_escape "$GUIDE_BOOK_COVER_EYEBROW")"
  tagline="$(guide_cover_escape "$GUIDE_BOOK_COVER_TAGLINE")"
  subtitle="$(guide_cover_escape "$GUIDE_BOOK_SUBTITLE")"
  edition_html="$(guide_cover_escape "$edition")"
  corner_html="$(guide_cover_escape "$corner")"

  cat > "$work/cover.html" <<EOF
<!doctype html>
<html lang="${lang_attr}">
<head>
<meta charset="utf-8">
<style>
:root { --s: ${scale}; }
html, body { margin: 0; padding: 0; width: ${width}px; height: ${height}px; background: #0c1626; }
.cover {
  position: relative; width: ${width}px; height: ${height}px; overflow: hidden;
  background: #0c1626 url("background.jpg") center bottom / cover no-repeat;
  font-family: "Noto Sans CJK JP", "IPAexGothic", sans-serif; color: #fff;
}
.shade {
  position: absolute; inset: 0;
  background: linear-gradient(160deg, rgba(8, 14, 26, .55) 0%, rgba(8, 14, 26, .2) 35%, rgba(8, 14, 26, 0) 50%);
}
.text {
  position: absolute; left: calc(120px * var(--s)); top: calc(120px * var(--s));
  max-width: calc(1400px * var(--s)); text-shadow: 0 4px 22px rgba(0, 0, 0, .6);
}
.eyebrow {
  display: inline-block; font-size: calc(52px * var(--s)); letter-spacing: .45em; color: #d6dde8;
  border: calc(4px * var(--s)) solid rgba(255, 255, 255, .5);
  padding: calc(16px * var(--s)) calc(40px * var(--s)) calc(16px * var(--s)) calc(60px * var(--s));
}
h1 { font-size: calc(250px * var(--s)); margin: calc(70px * var(--s)) 0 0 calc(-12px * var(--s)); font-weight: 800; line-height: 1; }
.tagline { font-size: calc(100px * var(--s)); font-weight: 500; margin-top: calc(24px * var(--s)); letter-spacing: .08em; }
.subtitle {
  font-size: calc(62px * var(--s)); color: #f0f3f8; margin-top: calc(56px * var(--s)); line-height: 1.45;
  text-shadow: 0 0 14px rgba(5, 10, 20, .95), 0 0 30px rgba(5, 10, 20, .85), 0 3px 8px rgba(0, 0, 0, .9);
}
/* Keep the subtitle on one line; English needs a smaller size to fit. */
.subtitle { white-space: nowrap; }
:lang(en) .subtitle { font-size: calc(54px * var(--s)); }
.edition { font-size: calc(54px * var(--s)); color: #c9d1de; margin-top: calc(116px * var(--s)); }
.corner {
  position: absolute; right: calc(110px * var(--s)); bottom: calc(90px * var(--s));
  font-size: calc(68px * var(--s)); color: #e3e9f2; text-shadow: 0 3px 16px rgba(0, 0, 0, .7);
}
</style>
</head>
<body><section class="cover"><div class="shade"></div>
<div class="text">
<div class="eyebrow">${eyebrow}</div>
<h1>tukuyomi</h1>
<div class="tagline">${tagline}</div>
<div class="subtitle">${subtitle}</div>
<div class="edition">${edition_html}</div>
</div>
<div class="corner">${corner_html}</div>
</section></body>
</html>
EOF

  google-chrome \
    --headless \
    --disable-gpu \
    --no-sandbox \
    --hide-scrollbars \
    --virtual-time-budget=10000 \
    --run-all-compositor-stages-before-draw \
    --window-size="${width},${height}" \
    --screenshot="$out" \
    "file://$work/cover.html" \
    2>&1 | grep -v -E "(DevTools listening|Fontconfig|bytes written to file|^$)" || true

  # Chrome picks the image format from the file extension, so check that the
  # result really is a colour JPEG of the requested size.
  if ! python3 - "$out" "$width" "$height" <<'PY'
import sys

path, width, height = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
try:
    with open(path, "rb") as f:
        data = f.read()
except OSError as err:
    sys.exit(f"cover: {err}")

if data[:2] != b"\xff\xd8":
    sys.exit(f"cover: {path} is not a JPEG file")

pos = 2
while pos + 4 <= len(data):
    if data[pos] != 0xFF:
        sys.exit(f"cover: broken JPEG marker in {path}")
    marker = data[pos + 1]
    if marker == 0xFF:
        pos += 1
        continue
    if marker == 0x01 or 0xD0 <= marker <= 0xD7:
        pos += 2
        continue
    length = int.from_bytes(data[pos + 2:pos + 4], "big")
    if length < 2 or pos + 2 + length > len(data):
        sys.exit(f"cover: truncated JPEG segment in {path}")
    if marker in (0xC0, 0xC1, 0xC2):
        if length < 8:
            sys.exit(f"cover: short JPEG frame header in {path}")
        got_height = int.from_bytes(data[pos + 5:pos + 7], "big")
        got_width = int.from_bytes(data[pos + 7:pos + 9], "big")
        components = data[pos + 9]
        if (got_width, got_height) != (width, height):
            sys.exit(f"cover: {path} is {got_width}x{got_height}, expected {width}x{height}")
        if components != 3:
            sys.exit(f"cover: {path} has {components} colour components, expected 3")
        print(f"  cover: {width}x{height} JPEG")
        sys.exit(0)
    if marker == 0xDA:
        break
    pos += 2 + length

sys.exit(f"cover: no frame header in {path}")
PY
  then
    rm -f "$out"
    echo "cover image check failed: $out" >&2
    return 2
  fi
)
