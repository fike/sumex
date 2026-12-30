#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Tests deploy/scripts/verify-versions.sh against the real repository and drifted fixtures.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT_DIR}/deploy/scripts/verify-versions.sh"
TMP_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[1/11] Checking Bash syntax on verify-versions scripts..."
bash -n "$SCRIPT"
bash -n "${ROOT_DIR}/deploy/scripts/test-verify-versions.sh"

echo "[2/11] Verifying real repository manifests..."
"$SCRIPT"
REPO_VER="$(awk '
  /^\[workspace\.package\][[:space:]]*$/ { in_ws = 1; next }
  /^\[/ { in_ws = 0 }
  in_ws && /^version[[:space:]]*=/ {
    sub(/^version[[:space:]]*=[[:space:]]*"/, "", $0)
    sub(/".*$/, "", $0)
    print
    exit
  }
' "${ROOT_DIR}/Cargo.toml")"
"$SCRIPT" --tag "v${REPO_VER}"
if "$SCRIPT" --tag "v9.9.9" >/dev/null 2>&1; then
  echo "error: verify-versions.sh accepted mismatched --tag v9.9.9" >&2
  exit 1
fi

make_fixture() {
  local dest="$1"
  mkdir -p \
    "${dest}/sdks/typescript" \
    "${dest}/deploy/helm/sumex" \
    "${dest}/deploy/scripts" \
    "${dest}/site" \
    "${dest}/integrations/agent-pack/skills/sumex-pipeline-author"
  cp "${ROOT_DIR}/Cargo.toml" "${dest}/Cargo.toml"
  cp "${ROOT_DIR}/sdks/typescript/package.json" "${dest}/sdks/typescript/package.json"
  cp "${ROOT_DIR}/deploy/helm/sumex/Chart.yaml" "${dest}/deploy/helm/sumex/Chart.yaml"
  cp "${ROOT_DIR}/CHANGELOG.md" "${dest}/CHANGELOG.md"
  cp "${ROOT_DIR}/site/index.html" "${dest}/site/index.html"
  cp "${ROOT_DIR}/site/404.html" "${dest}/site/404.html"
  cp "${ROOT_DIR}/deploy/scripts/run-mutants.sh" "${dest}/deploy/scripts/run-mutants.sh"
  cp "${ROOT_DIR}/deploy/scripts/run-mutants-diff.sh" "${dest}/deploy/scripts/run-mutants-diff.sh"
  cp "${ROOT_DIR}/integrations/agent-pack/skills/sumex-pipeline-author/SKILL.md" "${dest}/integrations/agent-pack/skills/sumex-pipeline-author/SKILL.md"
}

assert_fails() {
  local label="$1"
  local dir="$2"
  if "$SCRIPT" --root "$dir" >/dev/null 2>&1; then
    echo "error: expected verify-versions.sh to fail for ${label}" >&2
    exit 1
  fi
}

echo "[3/11] Testing drifted sdks/typescript/package.json..."
F1="${TMP_DIR}/drift-sdk"
make_fixture "$F1"
sed -i.bak 's/"version": "'"${REPO_VER}"'"/"version": "9.9.9"/' "${F1}/sdks/typescript/package.json"
assert_fails "drifted package.json" "$F1"

echo "[4/11] Testing drifted Chart.yaml version..."
F2="${TMP_DIR}/drift-chart-ver"
make_fixture "$F2"
sed -i.bak 's/^version: '"${REPO_VER}"'$/version: 9.9.9/' "${F2}/deploy/helm/sumex/Chart.yaml"
assert_fails "drifted Chart.yaml version" "$F2"

echo "[5/11] Testing drifted Chart.yaml appVersion..."
F3="${TMP_DIR}/drift-chart-app"
make_fixture "$F3"
sed -i.bak 's/^appVersion: "'"${REPO_VER}"'"$/appVersion: "9.9.9"/' "${F3}/deploy/helm/sumex/Chart.yaml"
assert_fails "drifted Chart.yaml appVersion" "$F3"

echo "[6/11] Testing drifted CHANGELOG.md..."
F4="${TMP_DIR}/drift-changelog"
make_fixture "$F4"
sed -i.bak 's/^## \['"${REPO_VER}"'\]/## [9.9.9]/' "${F4}/CHANGELOG.md"
assert_fails "drifted CHANGELOG.md" "$F4"

echo "[7/11] Testing drifted site/index.html..."
F5="${TMP_DIR}/drift-site-index"
make_fixture "$F5"
sed -i.bak 's/logo-version">v'"${REPO_VER}"'/logo-version">v9.9.9/' "${F5}/site/index.html"
assert_fails "drifted site/index.html logo-version" "$F5"

F5B="${TMP_DIR}/drift-site-index-status"
make_fixture "$F5B"
sed -i.bak 's/plate-status">v'"${REPO_VER}"'/plate-status">v9.9.9/' "${F5B}/site/index.html"
assert_fails "drifted site/index.html plate-status" "$F5B"

F5C="${TMP_DIR}/drift-site-index-title"
make_fixture "$F5C"
sed -i.bak 's/DISTRIBUTION · v'"${REPO_VER}"'/DISTRIBUTION · v9.9.9/' "${F5C}/site/index.html"
assert_fails "drifted site/index.html plate-title" "$F5C"

F5D="${TMP_DIR}/drift-site-index-changelog"
make_fixture "$F5D"
sed -i.bak 's/CHANGELOG\.md">v'"${REPO_VER}"'/CHANGELOG.md">v9.9.9/' "${F5D}/site/index.html"
assert_fails "drifted site/index.html Changelog link" "$F5D"

echo "[8/11] Testing drifted site/404.html..."
F6="${TMP_DIR}/drift-site-404"
make_fixture "$F6"
sed -i.bak 's/logo-version">v'"${REPO_VER}"'/logo-version">v9.9.9/' "${F6}/site/404.html"
assert_fails "drifted site/404.html" "$F6"

echo "[9/11] Testing drifted deploy/scripts/run-mutants.sh..."
F7="${TMP_DIR}/drift-run-mutants"
make_fixture "$F7"
sed -i.bak 's/^SUMEX_MUTANTS_HELPER_VERSION="'"${REPO_VER}"'"/SUMEX_MUTANTS_HELPER_VERSION="9.9.9"/' "${F7}/deploy/scripts/run-mutants.sh"
assert_fails "drifted run-mutants.sh" "$F7"

echo "[10/11] Testing drifted deploy/scripts/run-mutants-diff.sh..."
F8="${TMP_DIR}/drift-run-mutants-diff"
make_fixture "$F8"
sed -i.bak 's/^SUMEX_MUTANTS_HELPER_VERSION="'"${REPO_VER}"'"/SUMEX_MUTANTS_HELPER_VERSION="9.9.9"/' "${F8}/deploy/scripts/run-mutants-diff.sh"
assert_fails "drifted run-mutants-diff.sh" "$F8"

echo "[11/13] Testing drifted Cargo.toml [workspace.dependencies] sumex-core..."
F9="${TMP_DIR}/drift-ws-dep"
make_fixture "$F9"
sed -i.bak 's/^sumex-core = { path = "crates\/sumex-core", version = "'"${REPO_VER}"'" }/sumex-core = { path = "crates\/sumex-core", version = "9.9.9" }/' "${F9}/Cargo.toml"
assert_fails "drifted workspace dependency sumex-core" "$F9"

echo "[12/13] Testing drifted SKILL.md sumex-mutants helper version..."
F10="${TMP_DIR}/drift-skill"
make_fixture "$F10"
# shellcheck disable=SC2016 # backticks are literal Markdown delimiters
sed -i.bak 's/(v`'"${REPO_VER}"'`/(v`9.9.9`/' "${F10}/integrations/agent-pack/skills/sumex-pipeline-author/SKILL.md"
assert_fails "drifted SKILL.md helper version" "$F10"

echo "[13/13] Testing missing manifest fail-closed behavior..."
for rel in \
  CHANGELOG.md \
  site/index.html \
  site/404.html \
  deploy/scripts/run-mutants.sh \
  deploy/scripts/run-mutants-diff.sh \
  integrations/agent-pack/skills/sumex-pipeline-author/SKILL.md; do
  FM="${TMP_DIR}/missing-$(echo "$rel" | tr '/' '_')"
  make_fixture "$FM"
  rm -f "${FM}/${rel}"
  assert_fails "missing ${rel}" "$FM"
done

echo "All verify-versions.sh checks passed."
