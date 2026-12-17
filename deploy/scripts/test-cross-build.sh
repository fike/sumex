#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verification tests for deploy/scripts/cross-build.sh covering target allowlisting,
# backend auto-detection (cargo-zigbuild, GNU cross-CC, osxcross, native Darwin),
# and fail-closed Darwin SDK validation.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CROSS_SCRIPT="${ROOT_DIR}/deploy/scripts/cross-build.sh"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[1/7] Checking Bash syntax on cross-build scripts..."
bash -n "$CROSS_SCRIPT"
bash -n "${BASH_SOURCE[0]}"

echo "[2/7] Checking reject-on-invalid targets, flags, and profiles..."
for bad_target in "" "../evil" "foo/bar" "mips-unknown-none" "x86_64-unknown-linux-gnu --flag"; do
  if "$CROSS_SCRIPT" --target "$bad_target" --dry-run >/dev/null 2>&1; then
    echo "error: cross-build.sh accepted invalid target '${bad_target}'" >&2
    exit 1
  fi
done

if "$CROSS_SCRIPT" --target aarch64-unknown-linux-gnu --profile fast --dry-run >/dev/null 2>&1; then
  echo "error: cross-build.sh accepted invalid --profile" >&2
  exit 1
fi

if "$CROSS_SCRIPT" --unknown-flag >/dev/null 2>&1; then
  echo "error: cross-build.sh accepted unknown flag" >&2
  exit 1
fi

echo "[3/7] Checking --check-env reporting..."
CHECK_OUT="$("$CROSS_SCRIPT" --check-env)"
grep -q "Sumex Cross-Build Environment" <<< "$CHECK_OUT"
grep -q "darwin-sdk:" <<< "$CHECK_OUT"

echo "[4/7] Testing mocked cargo-zigbuild backend for aarch64-unknown-linux-gnu..."
MOCK_ZIG_BIN="${TMP_DIR}/mock-zig-bin"
mkdir -p "$MOCK_ZIG_BIN"
printf '#!/bin/sh\nexit 0\n' > "${MOCK_ZIG_BIN}/cargo-zigbuild"
printf '#!/bin/sh\nexit 0\n' > "${MOCK_ZIG_BIN}/zig"
chmod 0755 "${MOCK_ZIG_BIN}/cargo-zigbuild" "${MOCK_ZIG_BIN}/zig"

ZIG_OUT="$(
  PATH="${MOCK_ZIG_BIN}:/usr/bin:/bin" \
  SUMEX_CROSS_HOST_OS=Linux \
  SUMEX_CROSS_HOST_ARCH=x86_64 \
  "$CROSS_SCRIPT" --target aarch64-unknown-linux-gnu --dry-run
)"
grep -q "backend=cargo-zigbuild" <<< "$ZIG_OUT"
grep -q "cmd: cargo zigbuild --locked --release -p sumex-cli --bin sumex --target aarch64-unknown-linux-gnu" <<< "$ZIG_OUT"

echo "[5/7] Testing GNU cross-CC fallback when cargo-zigbuild is absent..."
MOCK_GNU_BIN="${TMP_DIR}/mock-gnu-bin"
mkdir -p "$MOCK_GNU_BIN"
printf '#!/bin/sh\nexit 0\n' > "${MOCK_GNU_BIN}/aarch64-linux-gnu-gcc"
chmod 0755 "${MOCK_GNU_BIN}/aarch64-linux-gnu-gcc"

GNU_OUT="$(
  PATH="${MOCK_GNU_BIN}:/usr/bin:/bin" \
  SUMEX_CROSS_HOST_OS=Linux \
  SUMEX_CROSS_HOST_ARCH=x86_64 \
  "$CROSS_SCRIPT" --target aarch64-unknown-linux-gnu --profile debug --dry-run
)"
grep -q "backend=gnu-cc" <<< "$GNU_OUT"
grep -q "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc" <<< "$GNU_OUT"
grep -q "cmd: cargo build --locked -p sumex-cli --bin sumex --target aarch64-unknown-linux-gnu" <<< "$GNU_OUT"

echo "[6/7] Testing Darwin cross-build fail-closed without SDKROOT on Linux..."
ERR_LOG="${TMP_DIR}/darwin-nosdk.err"
if PATH="${MOCK_ZIG_BIN}:/usr/bin:/bin" \
  SUMEX_CROSS_HOST_OS=Linux \
  SUMEX_CROSS_HOST_ARCH=x86_64 \
  SDKROOT="" \
  OSX_SDK_ROOT="" \
  "$CROSS_SCRIPT" --target aarch64-apple-darwin --dry-run > /dev/null 2>"$ERR_LOG"; then
  echo "error: expected fail-closed Darwin cross-build without SDKROOT on Linux" >&2
  exit 1
fi
grep -q "SDKROOT" "$ERR_LOG"
grep -q "aws-lc-sys" "$ERR_LOG"

echo "[7/7] Testing Darwin cross-build with SDKROOT and native Darwin build..."
FAKE_SDK="${TMP_DIR}/MacOSX15.sdk"
mkdir -p "${FAKE_SDK}/usr/include"
printf '{"CanonicalName":"macosx15.0"}\n' > "${FAKE_SDK}/SDKSettings.json"

DARWIN_SDK_OUT="$(
  PATH="${MOCK_ZIG_BIN}:/usr/bin:/bin" \
  SUMEX_CROSS_HOST_OS=Linux \
  SUMEX_CROSS_HOST_ARCH=x86_64 \
  SDKROOT="$FAKE_SDK" \
  "$CROSS_SCRIPT" --target aarch64-apple-darwin --dry-run
)"
grep -q "backend=cargo-zigbuild-darwin" <<< "$DARWIN_SDK_OUT"
grep -q "SDKROOT=${FAKE_SDK}" <<< "$DARWIN_SDK_OUT"
grep -q "cmd: cargo zigbuild --locked --release -p sumex-cli --bin sumex --target aarch64-apple-darwin" <<< "$DARWIN_SDK_OUT"

DARWIN_NATIVE_OUT="$(
  PATH="/usr/bin:/bin" \
  SUMEX_CROSS_HOST_OS=Darwin \
  SUMEX_CROSS_HOST_ARCH=arm64 \
  SDKROOT="" \
  "$CROSS_SCRIPT" --target x86_64-apple-darwin --dry-run
)"
grep -q "backend=native-darwin" <<< "$DARWIN_NATIVE_OUT"
grep -q "cmd: cargo build --locked --release -p sumex-cli --bin sumex --target x86_64-apple-darwin" <<< "$DARWIN_NATIVE_OUT"

echo "All cross-build validation checks passed."
