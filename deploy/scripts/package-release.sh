#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds and packages release binaries (`sumex`, `sumex-server`, `sumex-worker`) with SHA-256 checksums.
# Usage: ./deploy/scripts/package-release.sh [version] [target]
set -euo pipefail

RAW_VERSION="${1:-v0.1.0}"
TAG_VERSION="v${RAW_VERSION#v}"
HOST_TARGET="$(rustc -vV | awk '/^host:/ { print $2 }')"
TARGET="${2:-$HOST_TARGET}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGET_ROOT="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_NAME="sumex-${TAG_VERSION}-${TARGET}"
STAGE_DIR="${DIST_DIR}/${STAGE_NAME}"
TARBALL="${DIST_DIR}/${STAGE_NAME}.tar.gz"
SHA_FILE="${TARBALL}.sha256"
SUMS_FILE="${DIST_DIR}/SHA256SUMS"

cd "$ROOT_DIR"

echo "Building Sumex ${TAG_VERSION} (${TARGET}) with --locked..."
if [[ "$TARGET" == "$HOST_TARGET" ]]; then
  cargo build --release --locked -p sumex-cli -p sumex-server
  BIN_DIR="${TARGET_ROOT}/release"
else
  cargo build --release --locked --target "$TARGET" -p sumex-cli -p sumex-server
  BIN_DIR="${TARGET_ROOT}/${TARGET}/release"
fi

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

cp "${BIN_DIR}/sumex" "${STAGE_DIR}/sumex"
cp "${BIN_DIR}/sumex-server" "${STAGE_DIR}/sumex-server"
cp "${BIN_DIR}/sumex-worker" "${STAGE_DIR}/sumex-worker"
cp "${ROOT_DIR}/README.md" "${STAGE_DIR}/README.md"
cp "${ROOT_DIR}/LICENSE" "${STAGE_DIR}/LICENSE"
chmod 0755 "${STAGE_DIR}/sumex" "${STAGE_DIR}/sumex-server" "${STAGE_DIR}/sumex-worker"

# Smoke check packaged binaries when packaging for the host target
if [[ "$TARGET" == "$HOST_TARGET" ]]; then
  "${STAGE_DIR}/sumex" --help >/dev/null
  "${STAGE_DIR}/sumex-server" --help >/dev/null
  "${STAGE_DIR}/sumex-worker" --help >/dev/null
fi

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

tar -C "$DIST_DIR" -czf "$TARBALL" "$STAGE_NAME"
(
  cd "$DIST_DIR"
  sha256_file "${STAGE_NAME}.tar.gz" > "$(basename "$SHA_FILE")"
  shopt -s nullglob
  archives=("sumex-${TAG_VERSION}-"*.tar.gz)
  if [[ ${#archives[@]} -eq 0 ]]; then
    echo "error: no packaged archives found for ${TAG_VERSION}" >&2
    exit 1
  fi
  sha256_file "${archives[@]}" | LC_ALL=C sort -k2 > "$(basename "$SUMS_FILE")"
)
rm -rf "$STAGE_DIR"

echo "Created release archive:"
echo "  - $TARBALL"
echo "  - $SHA_FILE"
echo "  - $SUMS_FILE"
cat "$SUMS_FILE"
