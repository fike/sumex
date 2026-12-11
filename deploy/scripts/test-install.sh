#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end test suite for package-release.sh + install.sh verification guarantees.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR" "${ROOT_DIR}/dist"
}
trap cleanup EXIT

cd "$ROOT_DIR"

echo "[1/5] Packaging test release v0.1.0-e2e..."
./deploy/scripts/package-release.sh v0.1.0-e2e >/dev/null
test -s "${ROOT_DIR}/dist/SHA256SUMS"
(cd "${ROOT_DIR}/dist" && sha256sum -c SHA256SUMS >/dev/null)

echo "[2/5] Testing default CLI-only install via file:// mirror..."
./deploy/scripts/install.sh \
  --base-url "file://${ROOT_DIR}/dist" \
  --version 0.1.0-e2e \
  --components cli \
  --install-dir "${TMP_DIR}/bin-cli" >/dev/null
test -x "${TMP_DIR}/bin-cli/sumex"
"${TMP_DIR}/bin-cli/sumex" --help >/dev/null
if [[ -e "${TMP_DIR}/bin-cli/sumex-server" || -e "${TMP_DIR}/bin-cli/sumex-worker" ]]; then
  echo "error: CLI-only install unexpectedly installed server/worker binaries" >&2
  exit 1
fi

echo "[3/5] Testing full component install (cli + server + worker)..."
./deploy/scripts/install.sh \
  --base-url "file://${ROOT_DIR}/dist" \
  --version v0.1.0-e2e \
  --components all \
  --install-dir "${TMP_DIR}/bin-all" >/dev/null
for bin in sumex sumex-server sumex-worker; do
  test -x "${TMP_DIR}/bin-all/${bin}"
  "${TMP_DIR}/bin-all/${bin}" --help >/dev/null
done

echo "[4/5] Testing fail-closed rejection on SHA-256 mismatch..."
mkdir -p "${TMP_DIR}/tampered"
cp "${ROOT_DIR}/dist/sumex-v0.1.0-e2e-"*.tar.gz "${TMP_DIR}/tampered/"
ARCHIVE_NAME="$(basename "${TMP_DIR}/tampered/sumex-v0.1.0-e2e-"*.tar.gz)"
printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$ARCHIVE_NAME" > "${TMP_DIR}/tampered/SHA256SUMS"
if ./deploy/scripts/install.sh \
  --base-url "file://${TMP_DIR}/tampered" \
  --version v0.1.0-e2e \
  --install-dir "${TMP_DIR}/bin-tampered" >/dev/null 2>&1; then
  echo "error: install.sh succeeded despite corrupted SHA256SUMS" >&2
  exit 1
fi
if [[ -e "${TMP_DIR}/bin-tampered/sumex" ]]; then
  echo "error: install.sh extracted binary despite SHA-256 failure" >&2
  exit 1
fi

echo "[5/5] Testing rejection of insecure http:// base URL..."
if ./deploy/scripts/install.sh \
  --base-url "http://example.com/dist" \
  --version v0.1.0-e2e \
  --install-dir "${TMP_DIR}/bin-http" >/dev/null 2>&1; then
  echo "error: install.sh accepted insecure http:// URL" >&2
  exit 1
fi

echo "All release installer E2E checks passed."
