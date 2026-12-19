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

echo "[1/7] Checking Bash syntax on verify-versions scripts..."
bash -n "$SCRIPT"
bash -n "${ROOT_DIR}/deploy/scripts/test-verify-versions.sh"

echo "[2/7] Verifying real repository manifests..."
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
  mkdir -p "${dest}/sdks/typescript" "${dest}/deploy/helm/sumex"
  cp "${ROOT_DIR}/Cargo.toml" "${dest}/Cargo.toml"
  cp "${ROOT_DIR}/sdks/typescript/package.json" "${dest}/sdks/typescript/package.json"
  cp "${ROOT_DIR}/deploy/helm/sumex/Chart.yaml" "${dest}/deploy/helm/sumex/Chart.yaml"
  cp "${ROOT_DIR}/CHANGELOG.md" "${dest}/CHANGELOG.md"
}

assert_fails() {
  local label="$1"
  local dir="$2"
  if "$SCRIPT" --root "$dir" >/dev/null 2>&1; then
    echo "error: expected verify-versions.sh to fail for ${label}" >&2
    exit 1
  fi
}

echo "[3/7] Testing drifted sdks/typescript/package.json..."
F1="${TMP_DIR}/drift-sdk"
make_fixture "$F1"
sed -i.bak 's/"version": "'"${REPO_VER}"'"/"version": "9.9.9"/' "${F1}/sdks/typescript/package.json"
assert_fails "drifted package.json" "$F1"

echo "[4/7] Testing drifted Chart.yaml version..."
F2="${TMP_DIR}/drift-chart-ver"
make_fixture "$F2"
sed -i.bak 's/^version: '"${REPO_VER}"'$/version: 9.9.9/' "${F2}/deploy/helm/sumex/Chart.yaml"
assert_fails "drifted Chart.yaml version" "$F2"

echo "[5/7] Testing drifted Chart.yaml appVersion..."
F3="${TMP_DIR}/drift-chart-app"
make_fixture "$F3"
sed -i.bak 's/^appVersion: "'"${REPO_VER}"'"$/appVersion: "9.9.9"/' "${F3}/deploy/helm/sumex/Chart.yaml"
assert_fails "drifted Chart.yaml appVersion" "$F3"

echo "[6/7] Testing drifted CHANGELOG.md..."
F4="${TMP_DIR}/drift-changelog"
make_fixture "$F4"
sed -i.bak 's/^## \['"${REPO_VER}"'\]/## [9.9.9]/' "${F4}/CHANGELOG.md"
assert_fails "drifted CHANGELOG.md" "$F4"

echo "[7/7] Testing missing manifest fail-closed behavior..."
F5="${TMP_DIR}/missing-file"
make_fixture "$F5"
rm -f "${F5}/CHANGELOG.md"
assert_fails "missing CHANGELOG.md" "$F5"

echo "All verify-versions.sh checks passed."
