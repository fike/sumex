#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies static site bundling, cache-busted asset URLs, relative link integrity,
# DOM safety invariants, and idempotent orphan gh-pages publishing.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

DIST_DIR="${TMP_DIR}/dist"
BARE_REMOTE="${TMP_DIR}/pages-remote.git"

"${ROOT_DIR}/deploy/scripts/build-site.sh" "$DIST_DIR"

python3 - "$ROOT_DIR" "$DIST_DIR" <<'PY'
import glob
from html.parser import HTMLParser
import os
import re
import sys

root_dir, dist_dir = sys.argv[1:3]

class LinkCollector(HTMLParser):
    IGNORED_TEXT_TAGS = {"script", "style", "code", "pre"}

    def __init__(self):
        super().__init__()
        self.refs = []
        self.ignored_depth = 0
        self.raw_backticks = []

    def handle_starttag(self, tag, attrs):
        if tag in self.IGNORED_TEXT_TAGS:
            self.ignored_depth += 1
        for k, v in attrs:
            if k in ("href", "src") and v:
                self.refs.append((tag, k, v))

    def handle_startendtag(self, tag, attrs):
        for k, v in attrs:
            if k in ("href", "src") and v:
                self.refs.append((tag, k, v))

    def handle_endtag(self, tag):
        if tag in self.IGNORED_TEXT_TAGS and self.ignored_depth > 0:
            self.ignored_depth -= 1

    def handle_data(self, data):
        if self.ignored_depth == 0 and "`" in data:
            self.raw_backticks.append(data.strip())

for page in ("index.html", "404.html"):
    page_path = os.path.join(dist_dir, page)
    with open(page_path, "r", encoding="utf-8") as fh:
        html = fh.read()

    if not re.search(r'\./styles/main\.css\?v=[0-9a-f]{12}"', html):
        raise SystemExit(f"missing cache-busted main.css in {page}")
    if not re.search(r'\./scripts/main\.js\?v=[0-9a-f]{12}"', html):
        raise SystemExit(f"missing cache-busted main.js in {page}")

    parser = LinkCollector()
    parser.feed(html)
    if parser.raw_backticks:
        raise SystemExit(f"unrendered markdown backtick in {page}: {parser.raw_backticks[0]!r}")
    for tag, attr, ref in parser.refs:
        if ref.startswith(("#", "http://", "https://", "mailto:")):
            continue
        clean = ref.split("?", 1)[0].split("#", 1)[0]
        if clean == "" or clean == "./":
            target = os.path.join(dist_dir, "index.html")
        else:
            rel = clean[2:] if clean.startswith("./") else clean
            candidate = os.path.normpath(os.path.join(dist_dir, rel))
            if os.path.isdir(candidate):
                target = os.path.join(candidate, "index.html")
            else:
                target = candidate
        if not os.path.isfile(target):
            raise SystemExit(f"broken relative {tag}[{attr}]={ref!r} in {page} -> {target}")

docs_css_matches = sorted(glob.glob(os.path.join(dist_dir, "docs", "theme", "sumex-book*.css")))
if not docs_css_matches:
    raise SystemExit("missing compiled sumex-book*.css in docs/theme/")
docs_js_matches = sorted(glob.glob(os.path.join(dist_dir, "docs", "theme", "sumex-book*.js")))
if not docs_js_matches:
    raise SystemExit("missing compiled sumex-book*.js in docs/theme/")

docs_css = docs_css_matches[0]
with open(docs_css, "r", encoding="utf-8") as fh:
    css_text = fh.read()
for rel_font in re.findall(r'url\("([^"]+\.woff2)"\)', css_text):
    font_target = os.path.normpath(os.path.join(os.path.dirname(docs_css), rel_font))
    if not os.path.isfile(font_target):
        raise SystemExit(f"missing font referenced by sumex-book.css: {font_target}")

unsafe_js_patterns = [
    ".innerHTML",
    ".outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function(",
]
for rel_js in ("site/scripts/main.js", "site/mdbook/theme/sumex-book.js"):
    js_path = os.path.join(root_dir, rel_js)
    with open(js_path, "r", encoding="utf-8") as fh:
        js_src = fh.read()
    for pat in unsafe_js_patterns:
        if pat in js_src:
            raise SystemExit(f"forbidden DOM/eval sink {pat!r} found in {rel_js}")

print("Verified stamped assets, relative links, fonts, and JS safety across built bundle.")
PY

dry_out="$("${ROOT_DIR}/deploy/scripts/publish-gh-pages.sh" --dry-run)"
echo "$dry_out"
if [[ "$dry_out" != *"dry-run: built gh-pages tree "* ]]; then
  echo "error: unexpected --dry-run output: $dry_out" >&2
  exit 1
fi

git init -q --bare "$BARE_REMOTE"
SUMEX_PAGES_REMOTE="$BARE_REMOTE" \
  SUMEX_GIT_AUTHOR_NAME="Test Bot" \
  SUMEX_GIT_AUTHOR_EMAIL="12345+test[bot]@users.noreply.github.com" \
  "${ROOT_DIR}/deploy/scripts/publish-gh-pages.sh"

COMMIT_COUNT="$(git --git-dir="$BARE_REMOTE" rev-list --count refs/heads/gh-pages)"
if [[ "$COMMIT_COUNT" != "1" ]]; then
  echo "error: expected 1 orphan commit on gh-pages, got ${COMMIT_COUNT}" >&2
  exit 1
fi

COMMIT_AUTHOR="$(git --git-dir="$BARE_REMOTE" log -1 --format="%an <%ae>" refs/heads/gh-pages)"
if [[ "$COMMIT_AUTHOR" != "Test Bot <12345+test[bot]@users.noreply.github.com>" ]]; then
  echo "error: expected gh-pages author 'Test Bot <12345+test[bot]@users.noreply.github.com>', got '${COMMIT_AUTHOR}'" >&2
  exit 1
fi

PAGES_FILES="$(git --git-dir="$BARE_REMOTE" ls-tree -r --name-only refs/heads/gh-pages)"
grep -qx ".nojekyll" <<< "$PAGES_FILES"
grep -qx "index.html" <<< "$PAGES_FILES"
grep -qx "docs/index.html" <<< "$PAGES_FILES"

FIRST_SHA="$(git --git-dir="$BARE_REMOTE" rev-parse refs/heads/gh-pages)"
SECOND_OUT="$(SUMEX_PAGES_REMOTE="$BARE_REMOTE" SUMEX_GIT_AUTHOR_NAME="Test Bot" SUMEX_GIT_AUTHOR_EMAIL="12345+test[bot]@users.noreply.github.com" "${ROOT_DIR}/deploy/scripts/publish-gh-pages.sh")"
echo "$SECOND_OUT"
SECOND_SHA="$(git --git-dir="$BARE_REMOTE" rev-parse refs/heads/gh-pages)"

if [[ "$FIRST_SHA" != "$SECOND_SHA" ]]; then
  echo "error: expected idempotent gh-pages publish, SHA changed (${FIRST_SHA} -> ${SECOND_SHA})" >&2
  exit 1
fi

echo "All site build and idempotent gh-pages publisher checks passed."
