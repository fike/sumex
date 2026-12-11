#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the static landing page (site/) and mdBook documentation portal (/docs/)
# into a standalone distribution bundle (.site-dist/ by default) with content-hashed assets.
# Usage: ./deploy/scripts/build-site.sh [out-dir]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RAW_OUT="${1:-${ROOT_DIR}/.site-dist}"
if [[ "$RAW_OUT" == /* ]]; then
  OUT_DIR="$RAW_OUT"
else
  OUT_DIR="${PWD}/${RAW_OUT}"
fi

SITE_DIR="${ROOT_DIR}/site"
MDBOOK_DIR="${SITE_DIR}/mdbook"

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

python3 - "$SITE_DIR" "$MDBOOK_DIR" "$OUT_DIR" <<'PY'
import hashlib
import os
import sys

site_dir, mdbook_dir, out_dir = sys.argv[1:4]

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

main_css_v = short_sha256(os.path.join(site_dir, "styles", "main.css"))
main_js_v = short_sha256(os.path.join(site_dir, "scripts", "main.js"))
root_replacements = [
    ('./styles/main.css"', f'./styles/main.css?v={main_css_v}"'),
    ('./scripts/main.js"', f'./scripts/main.js?v={main_js_v}"'),
]
for page in ("index.html", "404.html"):
    replace_tokens(os.path.join(out_dir, page), root_replacements)

book_css_v = short_sha256(os.path.join(mdbook_dir, "theme", "sumex-book.css"))
book_js_v = short_sha256(os.path.join(mdbook_dir, "theme", "sumex-book.js"))
book_replacements = [
    ('theme/sumex-book.css"', f'theme/sumex-book.css?v={book_css_v}"'),
    ('theme/sumex-book.js"', f'theme/sumex-book.js?v={book_js_v}"'),
]
docs_out = os.path.join(out_dir, "docs")
for dirpath, _, filenames in os.walk(docs_out):
    for name in filenames:
        if name.endswith(".html"):
            replace_tokens(os.path.join(dirpath, name), book_replacements)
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
