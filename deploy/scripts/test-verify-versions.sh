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

echo "[1/16] Checking Bash syntax on verify-versions scripts..."
bash -n "$SCRIPT"
bash -n "${ROOT_DIR}/deploy/scripts/test-verify-versions.sh"

echo "[2/16] Verifying real repository manifests..."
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
    "${dest}/fuzz" \
    "${dest}/sdks/typescript" \
    "${dest}/deploy/helm/sumex" \
    "${dest}/deploy/k8s" \
    "${dest}/deploy/scripts" \
    "${dest}/site"
  cp "${ROOT_DIR}/Cargo.toml" "${dest}/Cargo.toml"
  cp "${ROOT_DIR}/Cargo.lock" "${dest}/Cargo.lock"
  cp "${ROOT_DIR}/fuzz/Cargo.lock" "${dest}/fuzz/Cargo.lock"
  cp "${ROOT_DIR}/sdks/typescript/package.json" "${dest}/sdks/typescript/package.json"
  cp "${ROOT_DIR}/deploy/helm/sumex/Chart.yaml" "${dest}/deploy/helm/sumex/Chart.yaml"
  cp "${ROOT_DIR}/deploy/k8s/sumex-daemonset.yaml" "${dest}/deploy/k8s/sumex-daemonset.yaml"
  cp "${ROOT_DIR}/deploy/k8s/sumex-multi-tier.yaml" "${dest}/deploy/k8s/sumex-multi-tier.yaml"
  cp "${ROOT_DIR}/CHANGELOG.md" "${dest}/CHANGELOG.md"
  cp "${ROOT_DIR}/site/index.html" "${dest}/site/index.html"
  cp "${ROOT_DIR}/site/404.html" "${dest}/site/404.html"
  cp "${ROOT_DIR}/deploy/scripts/run-mutants.sh" "${dest}/deploy/scripts/run-mutants.sh"
  cp "${ROOT_DIR}/deploy/scripts/run-mutants-diff.sh" "${dest}/deploy/scripts/run-mutants-diff.sh"
}

assert_fails() {
  local label="$1"
  local dir="$2"
  if "$SCRIPT" --root "$dir" >/dev/null 2>&1; then
    echo "error: expected verify-versions.sh to fail for ${label}" >&2
    exit 1
  fi
}

echo "[3/16] Testing drifted sdks/typescript/package.json..."
F1="${TMP_DIR}/drift-sdk"
make_fixture "$F1"
sed -i.bak 's/"version": "'"${REPO_VER}"'"/"version": "9.9.9"/' "${F1}/sdks/typescript/package.json"
assert_fails "drifted package.json" "$F1"

echo "[4/16] Testing drifted Chart.yaml version..."
F2="${TMP_DIR}/drift-chart-ver"
make_fixture "$F2"
sed -i.bak 's/^version: '"${REPO_VER}"'$/version: 9.9.9/' "${F2}/deploy/helm/sumex/Chart.yaml"
assert_fails "drifted Chart.yaml version" "$F2"

echo "[5/16] Testing drifted Chart.yaml appVersion..."
F3="${TMP_DIR}/drift-chart-app"
make_fixture "$F3"
sed -i.bak 's/^appVersion: "'"${REPO_VER}"'"$/appVersion: "9.9.9"/' "${F3}/deploy/helm/sumex/Chart.yaml"
assert_fails "drifted Chart.yaml appVersion" "$F3"

echo "[6/16] Testing drifted CHANGELOG.md..."
F4="${TMP_DIR}/drift-changelog"
make_fixture "$F4"
sed -i.bak 's/^## \['"${REPO_VER}"'\]/## [9.9.9]/' "${F4}/CHANGELOG.md"
assert_fails "drifted CHANGELOG.md" "$F4"

echo "[7/16] Testing drifted site/index.html..."
F5="${TMP_DIR}/drift-site-index"
make_fixture "$F5"
sed -i.bak 's/logo-version">v'"${REPO_VER}"'/logo-version">v9.9.9/' "${F5}/site/index.html"
assert_fails "drifted site/index.html logo-version" "$F5"

F5B="${TMP_DIR}/drift-site-index-status-loop1"
make_fixture "$F5B"
awk -v ver="$REPO_VER" '
  !done && index($0, "data-release-badge=\"current\">v" ver) {
    sub("v" ver, "v9.9.9")
    done = 1
  }
  { print }
' "${F5B}/site/index.html" > "${F5B}/site/index.html.tmp"
mv "${F5B}/site/index.html.tmp" "${F5B}/site/index.html"
assert_fails "drifted site/index.html Loop 1 badge" "$F5B"

F5B2="${TMP_DIR}/drift-site-index-status-loop2"
make_fixture "$F5B2"
awk -v ver="$REPO_VER" '
  index($0, "data-release-badge=\"current\">v" ver) {
    seen++
    if (seen == 2) sub("v" ver, "v9.9.9")
  }
  { print }
' "${F5B2}/site/index.html" > "${F5B2}/site/index.html.tmp"
mv "${F5B2}/site/index.html.tmp" "${F5B2}/site/index.html"
assert_fails "drifted site/index.html Loop 2 badge" "$F5B2"

F5BM="${TMP_DIR}/missing-site-index-badge-attr"
make_fixture "$F5BM"
sed -i.bak 's/ data-release-badge="current"//g' "${F5BM}/site/index.html"
assert_fails "missing data-release-badge=current attributes" "$F5BM"

F5C="${TMP_DIR}/drift-site-index-title"
make_fixture "$F5C"
sed -i.bak 's/DISTRIBUTION · v'"${REPO_VER}"'/DISTRIBUTION · v9.9.9/' "${F5C}/site/index.html"
assert_fails "drifted site/index.html plate-title" "$F5C"

F5D="${TMP_DIR}/drift-site-index-changelog"
make_fixture "$F5D"
sed -i.bak 's/CHANGELOG\.md">v'"${REPO_VER}"'/CHANGELOG.md">v9.9.9/' "${F5D}/site/index.html"
assert_fails "drifted site/index.html Changelog link" "$F5D"

echo "[8/16] Testing drifted site/404.html..."
F6="${TMP_DIR}/drift-site-404"
make_fixture "$F6"
sed -i.bak 's/logo-version">v'"${REPO_VER}"'/logo-version">v9.9.9/' "${F6}/site/404.html"
assert_fails "drifted site/404.html" "$F6"

echo "[9/16] Testing drifted deploy/scripts/run-mutants.sh..."
F7="${TMP_DIR}/drift-run-mutants"
make_fixture "$F7"
sed -i.bak 's/^SUMEX_MUTANTS_HELPER_VERSION="'"${REPO_VER}"'"/SUMEX_MUTANTS_HELPER_VERSION="9.9.9"/' "${F7}/deploy/scripts/run-mutants.sh"
assert_fails "drifted run-mutants.sh" "$F7"

echo "[10/16] Testing drifted deploy/scripts/run-mutants-diff.sh..."
F8="${TMP_DIR}/drift-run-mutants-diff"
make_fixture "$F8"
sed -i.bak 's/^SUMEX_MUTANTS_HELPER_VERSION="'"${REPO_VER}"'"/SUMEX_MUTANTS_HELPER_VERSION="9.9.9"/' "${F8}/deploy/scripts/run-mutants-diff.sh"
assert_fails "drifted run-mutants-diff.sh" "$F8"

echo "[11/16] Testing drifted Cargo.toml [workspace.dependencies] sumex-core..."
F9="${TMP_DIR}/drift-ws-dep"
make_fixture "$F9"
sed -i.bak 's/^sumex-core = { path = "crates\/sumex-core", version = "'"${REPO_VER}"'" }/sumex-core = { path = "crates\/sumex-core", version = "9.9.9" }/' "${F9}/Cargo.toml"
assert_fails "drifted workspace dependency sumex-core" "$F9"

echo "[12/16] Testing drifted deploy/k8s/sumex-daemonset.yaml..."
F10="${TMP_DIR}/drift-k8s-ds"
make_fixture "$F10"
sed -i.bak 's/sumex-server:v'"${REPO_VER}"'/sumex-server:v9.9.9/' "${F10}/deploy/k8s/sumex-daemonset.yaml"
assert_fails "drifted sumex-daemonset.yaml image" "$F10"

echo "[13/16] Testing drifted deploy/k8s/sumex-multi-tier.yaml..."
F11="${TMP_DIR}/drift-k8s-mt"
make_fixture "$F11"
awk -v ver="$REPO_VER" '
  index($0, "sumex-worker:v" ver) {
    seen++
    if (seen == 2) sub("v" ver, "v9.9.9")
  }
  { print }
' "${F11}/deploy/k8s/sumex-multi-tier.yaml" > "${F11}/deploy/k8s/sumex-multi-tier.yaml.tmp"
mv "${F11}/deploy/k8s/sumex-multi-tier.yaml.tmp" "${F11}/deploy/k8s/sumex-multi-tier.yaml"
assert_fails "drifted sumex-multi-tier.yaml 3rd image" "$F11"

F11B="${TMP_DIR}/missing-k8s-mt-image"
make_fixture "$F11B"
sed -i.bak 's/sumex-server:v'"${REPO_VER}"'/sumex-server:latest/' "${F11B}/deploy/k8s/sumex-multi-tier.yaml"
assert_fails "non-semver sumex-multi-tier.yaml image tag" "$F11B"

echo "[14/16] Testing drifted Cargo.lock..."
F12="${TMP_DIR}/drift-cargo-lock"
make_fixture "$F12"
awk -v ver="$REPO_VER" '
  /^name = "sumex-core"$/ { hit = 1 }
  hit && /^version = / { sub("\"" ver "\"", "\"9.9.9\""); hit = 0 }
  { print }
' "${F12}/Cargo.lock" > "${F12}/Cargo.lock.tmp"
mv "${F12}/Cargo.lock.tmp" "${F12}/Cargo.lock"
assert_fails "drifted Cargo.lock sumex-core" "$F12"

echo "[15/16] Testing drifted fuzz/Cargo.lock and sumex-fuzz 0.0.0 exclusion..."
F13_OK="${TMP_DIR}/ok-fuzz-cargo-lock"
make_fixture "$F13_OK"
awk '
  /^name = "sumex-fuzz"$/ { hit = 1 }
  hit && /^version = / { ok = (index($0, "\"0.0.0\"") > 0); hit = 0 }
  END { exit ok ? 0 : 1 }
' "${F13_OK}/fuzz/Cargo.lock"
"$SCRIPT" --root "$F13_OK" >/dev/null

F13="${TMP_DIR}/drift-fuzz-cargo-lock"
make_fixture "$F13"
awk -v ver="$REPO_VER" '
  /^name = "sumex-core"$/ { hit = 1 }
  hit && /^version = / { sub("\"" ver "\"", "\"9.9.9\""); hit = 0 }
  { print }
' "${F13}/fuzz/Cargo.lock" > "${F13}/fuzz/Cargo.lock.tmp"
mv "${F13}/fuzz/Cargo.lock.tmp" "${F13}/fuzz/Cargo.lock"
assert_fails "drifted fuzz/Cargo.lock sumex-core" "$F13"

echo "[16/16] Testing missing manifest fail-closed behavior..."
for rel in \
  Cargo.lock \
  fuzz/Cargo.lock \
  deploy/k8s/sumex-daemonset.yaml \
  deploy/k8s/sumex-multi-tier.yaml \
  CHANGELOG.md \
  site/index.html \
  site/404.html \
  deploy/scripts/run-mutants.sh \
  deploy/scripts/run-mutants-diff.sh; do
  FM="${TMP_DIR}/missing-$(echo "$rel" | tr '/' '_')"
  make_fixture "$FM"
  rm -f "${FM}/${rel}"
  assert_fails "missing ${rel}" "$FM"
done

echo "All verify-versions.sh checks passed."
