#!/usr/bin/env bash
# Builds and packages release binaries (`sumex` + `sumex-server`) with SHA-256 checksums.
# Usage: ./deploy/scripts/package-release.sh [version] [target]
set -euo pipefail

VERSION="${1:-v0.1.0}"
TARGET="${2:-x86_64-unknown-linux-gnu}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_NAME="sumex-${VERSION}-${TARGET}"
STAGE_DIR="${DIST_DIR}/${STAGE_NAME}"
TARBALL="${DIST_DIR}/${STAGE_NAME}.tar.gz"
SHA_FILE="${TARBALL}.sha256"

cd "$ROOT_DIR"

echo "Building Sumex ${VERSION} (${TARGET}) with --locked..."
cargo build --release --locked -p sumex-cli -p sumex-server

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

cp "${ROOT_DIR}/target/release/sumex" "${STAGE_DIR}/sumex"
cp "${ROOT_DIR}/target/release/sumex-server" "${STAGE_DIR}/sumex-server"
cp "${ROOT_DIR}/target/release/sumex-worker" "${STAGE_DIR}/sumex-worker"
cp "${ROOT_DIR}/README.md" "${STAGE_DIR}/README.md"
cp "${ROOT_DIR}/LICENSE" "${STAGE_DIR}/LICENSE"
chmod +x "${STAGE_DIR}/sumex" "${STAGE_DIR}/sumex-server" "${STAGE_DIR}/sumex-worker"

# Smoke check packaged binaries
"${STAGE_DIR}/sumex" --help >/dev/null
"${STAGE_DIR}/sumex-server" --help >/dev/null
"${STAGE_DIR}/sumex-worker" --help >/dev/null

tar -C "$DIST_DIR" -czf "$TARBALL" "$STAGE_NAME"
(cd "$DIST_DIR" && sha256sum "${STAGE_NAME}.tar.gz" > "$(basename "$SHA_FILE")")
rm -rf "$STAGE_DIR"

echo "Created release archive:"
echo "  - $TARBALL"
echo "  - $SHA_FILE"
cat "$SHA_FILE"
