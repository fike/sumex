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

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    LC_ALL=C sha256sum "$@"
  elif command -v shasum >/dev/null 2>&1; then
    LC_ALL=C shasum -a 256 "$@"
  else
    echo "error: neither sha256sum nor shasum is installed" >&2
    exit 1
  fi
}

sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$@"
  else
    echo "error: neither sha256sum nor shasum is installed" >&2
    exit 1
  fi
}

BASH_BIN="${BASH:-bash}"

echo "[1/8] Checking release scripts for Bash 3.2 compatibility (no Bash 4+ builtins/syntax)..."
"$BASH_BIN" -n "${ROOT_DIR}/deploy/scripts/install.sh"
"$BASH_BIN" -n "${ROOT_DIR}/deploy/scripts/package-release.sh"
"$BASH_BIN" -n "${ROOT_DIR}/deploy/scripts/test-install.sh"
if grep -nE '(^|[^[:alnum:]_])(mapfile|readarray)([^[:alnum:]_]|$)|declare[[:space:]]+-A|\$\{[A-Za-z_][A-Za-z0-9_]*(\[[^]]+\])?(,,|\^\^)' \
  "${ROOT_DIR}/deploy/scripts/install.sh" \
  "${ROOT_DIR}/deploy/scripts/package-release.sh"; then
  echo "error: release scripts contain Bash 4+ syntax incompatible with macOS Bash 3.2" >&2
  exit 1
fi

echo "[2/8] Packaging test release v0.1.0-e2e..."
"$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-e2e >/dev/null
test -s "${ROOT_DIR}/dist/SHA256SUMS"
(cd "${ROOT_DIR}/dist" && sha256_check SHA256SUMS >/dev/null)
if command -v shasum >/dev/null 2>&1; then
  (cd "${ROOT_DIR}/dist" && shasum -a 256 -c SHA256SUMS >/dev/null)
fi

echo "[3/8] Testing default CLI-only install via file:// mirror..."
"$BASH_BIN" ./deploy/scripts/install.sh \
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

echo "[4/8] Testing comma-separated component selection and invalid component rejection..."
"$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${ROOT_DIR}/dist" \
  --version v0.1.0-e2e \
  --components "cli,worker,cli" \
  --install-dir "${TMP_DIR}/bin-multi" >/dev/null
test -x "${TMP_DIR}/bin-multi/sumex"
test -x "${TMP_DIR}/bin-multi/sumex-worker"
if [[ -e "${TMP_DIR}/bin-multi/sumex-server" ]]; then
  echo "error: cli,worker install unexpectedly installed sumex-server" >&2
  exit 1
fi
for bad_comp in "cli,bogus" ""; do
  if "$BASH_BIN" ./deploy/scripts/install.sh \
    --base-url "file://${ROOT_DIR}/dist" \
    --version v0.1.0-e2e \
    --components "$bad_comp" \
    --install-dir "${TMP_DIR}/bin-bad-comp" >/dev/null 2>&1; then
    echo "error: install.sh accepted invalid --components '${bad_comp}'" >&2
    exit 1
  fi
done

echo "[5/8] Testing full component install (cli + server + worker)..."
"$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${ROOT_DIR}/dist" \
  --version v0.1.0-e2e \
  --components all \
  --install-dir "${TMP_DIR}/bin-all" >/dev/null
for bin in sumex sumex-server sumex-worker; do
  test -x "${TMP_DIR}/bin-all/${bin}"
  "${TMP_DIR}/bin-all/${bin}" --help >/dev/null
done

echo "[6/8] Testing fail-closed rejection on SHA-256 mismatch..."
mkdir -p "${TMP_DIR}/tampered"
cp "${ROOT_DIR}/dist/sumex-v0.1.0-e2e-"*.tar.gz "${TMP_DIR}/tampered/"
ARCHIVE_NAME="$(basename "${TMP_DIR}/tampered/sumex-v0.1.0-e2e-"*.tar.gz)"
printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$ARCHIVE_NAME" > "${TMP_DIR}/tampered/SHA256SUMS"
if "$BASH_BIN" ./deploy/scripts/install.sh \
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

echo "[7/8] Testing rejection of insecure http:// base URL..."
if "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "http://example.com/dist" \
  --version v0.1.0-e2e \
  --install-dir "${TMP_DIR}/bin-http" >/dev/null 2>&1; then
  echo "error: install.sh accepted insecure http:// URL" >&2
  exit 1
fi

echo "[8/8] Testing rejection of unsafe --version and --target values..."
for bad_ver in "../v0.1.0" "v0.1.0/../../evil" "v0.1.0 evil" "v0.1..0" ""; do
  if "$BASH_BIN" ./deploy/scripts/install.sh \
    --base-url "file://${ROOT_DIR}/dist" \
    --version "$bad_ver" \
    --install-dir "${TMP_DIR}/bin-bad-ver" >/dev/null 2>&1; then
    echo "error: install.sh accepted unsafe --version '${bad_ver}'" >&2
    exit 1
  fi
done
for bad_target in "../x86_64-unknown-linux-gnu" "x86_64/evil" "x86_64 linux" "x86_64..gnu"; do
  if "$BASH_BIN" ./deploy/scripts/install.sh \
    --base-url "file://${ROOT_DIR}/dist" \
    --version v0.1.0-e2e \
    --target "$bad_target" \
    --install-dir "${TMP_DIR}/bin-bad-target" >/dev/null 2>&1; then
    echo "error: install.sh accepted unsafe --target '${bad_target}'" >&2
    exit 1
  fi
done
if SUMEX_VERSION="v0.1.0/evil" "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${ROOT_DIR}/dist" \
  --install-dir "${TMP_DIR}/bin-bad-env-ver" >/dev/null 2>&1; then
  echo "error: install.sh accepted unsafe SUMEX_VERSION" >&2
  exit 1
fi
if SUMEX_TARGET="x86_64..evil" "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${ROOT_DIR}/dist" \
  --version v0.1.0-e2e \
  --install-dir "${TMP_DIR}/bin-bad-env-target" >/dev/null 2>&1; then
  echo "error: install.sh accepted unsafe SUMEX_TARGET" >&2
  exit 1
fi
# Verify sha256_file produces identical manifest lines whether sha256sum or shasum is used
if command -v shasum >/dev/null 2>&1 && command -v sha256sum >/dev/null 2>&1; then
  sum_gnu="$(sha256_file "${ROOT_DIR}/dist/SHA256SUMS")"
  sum_shasum="$(LC_ALL=C shasum -a 256 "${ROOT_DIR}/dist/SHA256SUMS")"
  if [[ "$sum_gnu" != "$sum_shasum" ]]; then
    echo "error: sha256_file format mismatch between sha256sum and shasum" >&2
    exit 1
  fi
fi

echo "All release installer E2E checks passed."
