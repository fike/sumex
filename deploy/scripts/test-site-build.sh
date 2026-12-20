#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies static site bundling, cache-busted asset URLs, relative/404 link integrity,
# WCAG CSS contrast tokens, mdBook HTML invariants, optional/required headless Chromium
# UI/a11y checks, DOM safety invariants, and idempotent orphan gh-pages publishing.
set -euo pipefail

REQUIRE_BROWSER=false
if [[ "${SUMEX_REQUIRE_BROWSER:-0}" == "1" ]]; then
  REQUIRE_BROWSER=true
fi
for arg in "$@"; do
  case "$arg" in
    --require-browser) REQUIRE_BROWSER=true ;;
    *)
      echo "error: unknown option '$arg' (expected --require-browser)" >&2
      exit 2
      ;;
  esac
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

DIST_DIR="${TMP_DIR}/dist"
BARE_REMOTE="${TMP_DIR}/pages-remote.git"

"${ROOT_DIR}/deploy/scripts/build-site.sh" "$DIST_DIR"

RAW_BASE_URL="${SUMEX_SITE_BASE_URL:-/sumex/}"
SITE_BASE_URL="/${RAW_BASE_URL#/}"
if [[ "$SITE_BASE_URL" != */ ]]; then
  SITE_BASE_URL="${SITE_BASE_URL}/"
fi
if [[ "$SITE_BASE_URL" == "//" ]]; then
  SITE_BASE_URL="/"
fi

python3 - "$ROOT_DIR" "$DIST_DIR" "$SITE_BASE_URL" <<'PY'
import glob
from html.parser import HTMLParser
import os
import re
import sys

root_dir, dist_dir, site_base_url = sys.argv[1:4]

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

    if page == "index.html":
        if not re.search(r'\./styles/main\.css\?v=[0-9a-f]{12}"', html):
            raise SystemExit(f"missing cache-busted main.css in {page}")
        if not re.search(r'\./scripts/main\.js\?v=[0-9a-f]{12}"', html):
            raise SystemExit(f"missing cache-busted main.js in {page}")
    else:
        esc_base = re.escape(site_base_url)
        if not re.search(rf'{esc_base}styles/main\.css\?v=[0-9a-f]{{12}}"', html):
            raise SystemExit(f"missing root-absolute cache-busted main.css in {page}")
        if not re.search(rf'{esc_base}scripts/main\.js\?v=[0-9a-f]{{12}}"', html):
            raise SystemExit(f"missing root-absolute cache-busted main.js in {page}")
        for required_marker in ('class="skip-link"', 'id="main-content"', "<footer", 'name="description"'):
            if required_marker not in html:
                raise SystemExit(f"missing {required_marker!r} in {page}")

    parser = LinkCollector()
    parser.feed(html)
    if parser.raw_backticks:
        raise SystemExit(f"unrendered markdown backtick in {page}: {parser.raw_backticks[0]!r}")
    for tag, attr, ref in parser.refs:
        if ref.startswith(("#", "http://", "https://", "mailto:")):
            continue
        if page == "404.html" and ref.startswith("./"):
            raise SystemExit(f"relative link {tag}[{attr}]={ref!r} breaks nested routes in 404.html")
        clean = ref.split("?", 1)[0].split("#", 1)[0]
        if page == "404.html":
            if not clean.startswith(site_base_url):
                raise SystemExit(f"expected root-absolute {site_base_url} prefix for {tag}[{attr}]={ref!r} in 404.html")
            rel = clean[len(site_base_url):]
            target = os.path.join(dist_dir, "index.html") if rel == "" else os.path.normpath(os.path.join(dist_dir, rel))
            if os.path.isdir(target):
                target = os.path.join(target, "index.html")
        elif clean == "" or clean == "./":
            target = os.path.join(dist_dir, "index.html")
        else:
            rel = clean[2:] if clean.startswith("./") else clean
            candidate = os.path.normpath(os.path.join(dist_dir, rel))
            if os.path.isdir(candidate):
                target = os.path.join(candidate, "index.html")
            else:
                target = candidate
        if not os.path.isfile(target):
            raise SystemExit(f"broken {tag}[{attr}]={ref!r} in {page} -> {target}")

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

with open(os.path.join(dist_dir, "index.html"), "r", encoding="utf-8") as fh:
    idx_html = fh.read()
for marker in ('<link rel="canonical"', 'property="og:title"', 'aria-controls="panel-speculative"'):
    if marker not in idx_html:
        raise SystemExit(f"missing {marker!r} in index.html")
if len(re.findall(r"<h1\b", idx_html)) != 1:
    raise SystemExit("expected exactly one <h1> in index.html")
toggle_match = re.search(r'<button[^>]*id="theme-toggle"[^>]*>', idx_html)
if not toggle_match or "aria-pressed" in toggle_match.group(0):
    raise SystemExit("index.html #theme-toggle missing or has forbidden aria-pressed")
pre_tags = re.findall(r"<pre\b[^>]*>", idx_html)
if len(pre_tags) != 6 or any('tabindex="0"' not in t or 'role="region"' not in t for t in pre_tags):
    raise SystemExit(f"expected 6 keyboard-scrollable <pre> regions in index.html, got {pre_tags}")

for rel_doc in ("index.html", os.path.join("tutorials", "quickstart.html")):
    with open(os.path.join(dist_dir, "docs", rel_doc), "r", encoding="utf-8") as fh:
        doc_html = fh.read()
    if len(re.findall(r"<h1\b", doc_html)) != 1:
        raise SystemExit(f"expected exactly one <h1> in docs/{rel_doc}")
    for marker in ('class="sumex-skip-link"', 'id="main-content"'):
        if marker not in doc_html:
            raise SystemExit(f"missing {marker!r} in docs/{rel_doc}")
    if "edit/main/docs/../../docs/" in doc_html:
        raise SystemExit(f"unnormalized edit-url-template path in docs/{rel_doc}")
    theme_block = re.search(r'<ul id="mdbook-theme-list"[^>]*>(.*?)</ul>', doc_html, re.S)
    if not theme_block:
        raise SystemExit(f"missing #mdbook-theme-list in docs/{rel_doc}")
    theme_labels = re.findall(r"<button[^>]*>(.*?)</button>", theme_block.group(1), re.S)
    if theme_labels != ["Auto", "Light", "Dark"]:
        raise SystemExit(f"unexpected mdBook theme list in docs/{rel_doc}: {theme_labels}")
    for svg_tag in re.findall(r"<svg\b[^>]*>", doc_html, re.I):
        if not re.search(r'\b(?:aria-hidden|aria-label|aria-labelledby|role)\s*=', svg_tag, re.I):
            raise SystemExit(f"unlabeled non-hidden <svg> in docs/{rel_doc}: {svg_tag}")

with open(os.path.join(dist_dir, "docs", "404.html"), "r", encoding="utf-8") as fh:
    docs_404 = fh.read()
expected_base = f'<base href="{site_base_url}docs/">'
if expected_base not in docs_404:
    raise SystemExit(f"missing {expected_base!r} in docs/404.html")

def srgb_lin(c: int) -> float:
    v = c / 255.0
    return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4

def rel_lum(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    return 0.2126 * srgb_lin(int(h[0:2], 16)) + 0.7152 * srgb_lin(int(h[2:4], 16)) + 0.0722 * srgb_lin(int(h[4:6], 16))

def contrast(fg: str, bg: str) -> float:
    a, b = rel_lum(fg), rel_lum(bg)
    return (max(a, b) + 0.05) / (min(a, b) + 0.05)

def parse_vars(css_text_in: str) -> dict[str, str]:
    return dict(re.findall(r"(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\b", css_text_in))

with open(os.path.join(root_dir, "site", "styles", "main.css"), "r", encoding="utf-8") as fh:
    main_vars = parse_vars(fh.read())
for fg_k, bg_k, req in (
    ("--signal-light", "--surface-alt-light", 4.5),
    ("--signal-light", "--accent-tint-light", 4.5),
    ("--signal-light", "--signal-tint-light", 4.5),
    ("--scroll-thumb-light", "--scroll-track-light", 3.0),
    ("--scroll-thumb-dark", "--scroll-track-dark", 3.0),
    ("--accent-light", "--accent-tint-light", 4.5),
    ("--accent-dark", "--accent-tint-dark", 4.5),
):
    r = contrast(main_vars[fg_k], main_vars[bg_k])
    if r < req:
        raise SystemExit(f"WCAG contrast fail in main.css: {fg_k} ({main_vars[fg_k]}) on {bg_k} ({main_vars[bg_k]}) = {r:.2f}:1 (< {req}:1)")

with open(os.path.join(root_dir, "site", "mdbook", "theme", "sumex-book.css"), "r", encoding="utf-8") as fh:
    book_css = fh.read()
dark_block = re.search(r"html\.coal,\s*html\.navy,\s*html\.ayu\s*\{(.*?)\}", book_css, re.S)
light_block = re.search(r"html\.light,\s*html\.rust\s*\{(.*?)\}", book_css, re.S)
if not dark_block or not light_block:
    raise SystemExit("missing light/dark blocks in sumex-book.css")
dark_vars = parse_vars(dark_block.group(1))
light_vars = parse_vars(light_block.group(1))
for label, vmap, fg_k, bg_k, req in (
    ("dark", dark_vars, "--sidebar-non-existant", "--sidebar-bg", 4.5),
    ("dark", dark_vars, "--scrollbar", "--sidebar-bg", 3.0),
    ("light", light_vars, "--scrollbar", "--sidebar-bg", 3.0),
    ("light", light_vars, "--inline-code-color", "--sumex-code-bg", 4.5),
):
    r = contrast(vmap[fg_k], vmap[bg_k])
    if r < req:
        raise SystemExit(f"WCAG contrast fail in sumex-book.css ({label}): {fg_k} ({vmap[fg_k]}) on {bg_k} ({vmap[bg_k]}) = {r:.2f}:1 (< {req}:1)")

print("Verified stamped assets, 404/mdBook semantics, WCAG tokens, fonts, and JS safety across built bundle.")
PY

CHROME_BIN="${SUMEX_CHROME_BIN:-}"
if [[ -z "$CHROME_BIN" ]]; then
  for candidate in google-chrome chromium chromium-browser; do
    if command -v "$candidate" >/dev/null 2>&1; then
      CHROME_BIN="$candidate"
      break
    fi
  done
fi
if [[ -n "$CHROME_BIN" ]]; then
  SUMEX_CHROME_BIN="$CHROME_BIN" python3 "${ROOT_DIR}/deploy/scripts/verify-site-a11y.py" "$DIST_DIR" --base-url "$SITE_BASE_URL"
elif [[ "$REQUIRE_BROWSER" == "true" ]]; then
  echo "error: --require-browser set, but no Chrome/Chromium binary found on PATH" >&2
  exit 1
else
  echo "warning: Chrome/Chromium not found; skipping headless browser a11y gate (pass --require-browser to enforce)." >&2
fi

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
