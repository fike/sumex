#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the static landing page (site/) and mdBook documentation portal (/docs/)
# into a standalone distribution bundle (.site-dist/ by default) with content-hashed assets.
# Usage: ./deploy/scripts/build-site.sh [out-dir]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RAW_OUT=""

usage() {
  cat <<'EOF'
Usage: build-site.sh [out-dir]

Builds the static landing page (site/) and mdBook documentation portal (/docs/)
into out-dir (.site-dist/ by default).

Options:
  -h, --help  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --*)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -n "$RAW_OUT" ]]; then
        echo "error: unexpected positional argument '$1'" >&2
        usage >&2
        exit 1
      fi
      RAW_OUT="$1"
      shift
      ;;
  esac
done

RAW_OUT="${RAW_OUT:-${ROOT_DIR}/.site-dist}"
if [[ "$RAW_OUT" == /* ]]; then
  OUT_DIR="$RAW_OUT"
else
  OUT_DIR="${PWD}/${RAW_OUT}"
fi

SITE_DIR="${ROOT_DIR}/site"
MDBOOK_DIR="${SITE_DIR}/mdbook"
RAW_BASE_URL="${SUMEX_SITE_BASE_URL:-/sumex/}"
SITE_BASE_URL="/${RAW_BASE_URL#/}"
if [[ "$SITE_BASE_URL" != */ ]]; then
  SITE_BASE_URL="${SITE_BASE_URL}/"
fi
if [[ "$SITE_BASE_URL" == "//" ]]; then
  SITE_BASE_URL="/"
fi

if ! command -v mdbook >/dev/null 2>&1; then
  echo "error: mdbook binary not found on PATH" >&2
  exit 1
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

for file_name in .nojekyll index.html 404.html; do
  cp "${SITE_DIR}/${file_name}" "${OUT_DIR}/${file_name}"
done

for dir_name in styles scripts assets .well-known; do
  if [[ -d "${SITE_DIR}/${dir_name}" ]]; then
    cp -a "${SITE_DIR}/${dir_name}" "${OUT_DIR}/${dir_name}"
  fi
done

mdbook build "$MDBOOK_DIR" -d "${OUT_DIR}/docs"

python3 - "$SITE_DIR" "$MDBOOK_DIR" "$OUT_DIR" "$SITE_BASE_URL" <<'PY'
import hashlib
import os
import re
import sys

site_dir, mdbook_dir, out_dir, site_base_url = sys.argv[1:5]

def short_sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:12]

def replace_tokens(path: str, replacements: list[tuple[str, str]]) -> None:
    with open(path, "r", encoding="utf-8") as fh:
        original = fh.read()
    updated = original
    for old, new in replacements:
        if old in updated:
            updated = updated.replace(old, new)
    if updated != original:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(updated)

def mark_decorative_svg(match: re.Match[str]) -> str:
    tag = match.group(0)
    if re.search(r'\b(?:aria-hidden|aria-label|aria-labelledby|role)\s*=', tag, re.I):
        return tag
    if tag.endswith("/>"):
        return tag[:-2].rstrip() + ' aria-hidden="true" focusable="false"/>'
    return tag[:-1] + ' aria-hidden="true" focusable="false">'

THEME_LIST_RE = re.compile(
    r'<ul id="mdbook-theme-list" class="theme-popup" aria-label="Themes" role="menu">.*?</ul>',
    re.S,
)
SUMEX_THEME_LIST = """<ul id="mdbook-theme-list" class="theme-popup" aria-label="Themes" role="menu">
                            <li role="none"><button role="menuitem" class="theme" id="mdbook-theme-default_theme">Auto</button></li>
                            <li role="none"><button role="menuitem" class="theme" id="mdbook-theme-light">Light</button></li>
                            <li role="none"><button role="menuitem" class="theme" id="mdbook-theme-navy">Dark</button></li>
                        </ul>"""
CONTENT_MAIN_RE = re.compile(r'(<div\s+id="(?:mdbook-)?content"[^>]*>\s*)<main>')
SVG_OPEN_TAG_RE = re.compile(r"<svg\b[^>]*>", re.I)

main_css_v = short_sha256(os.path.join(site_dir, "styles", "main.css"))
main_js_v = short_sha256(os.path.join(site_dir, "scripts", "main.js"))

replace_tokens(
    os.path.join(out_dir, "index.html"),
    [
        ('./styles/main.css"', f'./styles/main.css?v={main_css_v}"'),
        ('./scripts/main.js"', f'./scripts/main.js?v={main_js_v}"'),
    ],
)

not_found_path = os.path.join(out_dir, "404.html")
not_found_replacements = []
if site_base_url != "/sumex/":
    not_found_replacements.append(("/sumex/", site_base_url))
not_found_replacements.extend(
    [
        (f'{site_base_url}styles/main.css"', f'{site_base_url}styles/main.css?v={main_css_v}"'),
        (f'{site_base_url}scripts/main.js"', f'{site_base_url}scripts/main.js?v={main_js_v}"'),
    ]
)
replace_tokens(not_found_path, not_found_replacements)

book_css_v = short_sha256(os.path.join(mdbook_dir, "theme", "sumex-book.css"))
book_js_v = short_sha256(os.path.join(mdbook_dir, "theme", "sumex-book.js"))
book_replacements = [
    ('theme/sumex-book.css"', f'theme/sumex-book.css?v={book_css_v}"'),
    ('theme/sumex-book.js"', f'theme/sumex-book.js?v={book_js_v}"'),
    (
        '<h1 class="menu-title">Sumex Documentation</h1>',
        '<p class="menu-title"><span class="sumex-title-long">Sumex Documentation</span><span class="sumex-title-short">Sumex Docs</span></p>',
    ),
    (
        "https://github.com/fike/sumex/edit/main/docs/../../docs/",
        "https://github.com/fike/sumex/edit/main/docs/",
    ),
]
if site_base_url != "/sumex/":
    book_replacements.append(('<base href="/sumex/docs/">', f'<base href="{site_base_url}docs/">'))

docs_out = os.path.join(out_dir, "docs")
for dirpath, _, filenames in os.walk(docs_out):
    for name in filenames:
        if not name.endswith(".html"):
            continue
        html_path = os.path.join(dirpath, name)
        with open(html_path, "r", encoding="utf-8") as fh:
            original = fh.read()
        updated = original
        for old, new in book_replacements:
            if old in updated:
                updated = updated.replace(old, new)
        body_marker = '<div id="mdbook-body-container">'
        if body_marker in updated and 'class="sumex-skip-link"' not in updated:
            updated = updated.replace(
                body_marker,
                body_marker + '\n        <a class="sumex-skip-link" href="#main-content">Skip to main content</a>',
                1,
            )
        updated = CONTENT_MAIN_RE.sub(r'\1<main id="main-content" tabindex="-1">', updated, count=1)
        updated = THEME_LIST_RE.sub(SUMEX_THEME_LIST, updated, count=1)
        updated = SVG_OPEN_TAG_RE.sub(mark_decorative_svg, updated)
        if updated != original:
            with open(html_path, "w", encoding="utf-8") as fh:
                fh.write(updated)
PY

for required in \
  "${OUT_DIR}/.nojekyll" \
  "${OUT_DIR}/index.html" \
  "${OUT_DIR}/404.html" \
  "${OUT_DIR}/.well-known/security.txt" \
  "${OUT_DIR}/docs/index.html" \
  "${OUT_DIR}/docs/BENCHMARK-CHARLESCD.html" \
  "${OUT_DIR}/docs/assets/benchmark-sumex-vs-gha-direct.svg"
do
  if [[ ! -f "$required" ]]; then
    echo "error: site build incomplete, missing ${required}" >&2
    exit 1
  fi
done

echo "Built Sumex static landing site + mdBook docs into ${OUT_DIR}"
