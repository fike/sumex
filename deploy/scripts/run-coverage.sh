#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Wrapper around `cargo llvm-cov` that auto-enables `cargo-nextest`, `lld`
# linking on Linux, and `CARGO_PROFILE_TEST_DEBUG=0` when available without
# requiring them on developer hosts.
set -euo pipefail

TEST_TOOL="${SUMEX_COV_TEST_TOOL:-auto}"
USE_LLD="${SUMEX_COV_USE_LLD:-auto}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"

case "$TEST_TOOL" in
  auto|cargo|nextest)
    ;;
  *)
    echo "error: invalid SUMEX_COV_TEST_TOOL value '${TEST_TOOL}' (expected auto, cargo, or nextest)" >&2
    exit 1
    ;;
esac

if ! cargo llvm-cov --version >/dev/null 2>&1; then
  echo "error: cargo-llvm-cov is not installed" >&2
  exit 1
fi

has_nextest() {
  command -v cargo-nextest >/dev/null 2>&1 || cargo nextest --version >/dev/null 2>&1
}

EFFECTIVE_TOOL="$TEST_TOOL"
if [[ "$TEST_TOOL" == "auto" ]]; then
  if has_nextest; then
    EFFECTIVE_TOOL="nextest"
  else
    EFFECTIVE_TOOL="cargo"
  fi
elif [[ "$TEST_TOOL" == "nextest" ]] && ! has_nextest; then
  echo "error: SUMEX_COV_TEST_TOOL=nextest requested, but cargo-nextest is not installed on PATH" >&2
  exit 1
fi

LLD_STATUS="disabled"
if [[ "$USE_LLD" != "0" && "$(uname -s)" == "Linux" ]]; then
  if command -v ld.lld >/dev/null 2>&1 && command -v clang >/dev/null 2>&1; then
    case "$(uname -m)" in
      x86_64)
        export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-clang}"
        ;;
      aarch64|arm64)
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-clang}"
        ;;
      *)
        if [[ "$USE_LLD" == "1" ]]; then
          echo "error: SUMEX_COV_USE_LLD=1 unsupported architecture '$(uname -m)'" >&2
          exit 1
        fi
        ;;
    esac
    if [[ -z "${RUSTFLAGS:-}" ]]; then
      export RUSTFLAGS="-C link-arg=-fuse-ld=lld"
      LLD_STATUS="enabled"
    elif [[ "$RUSTFLAGS" != *"fuse-ld="* ]]; then
      export RUSTFLAGS="${RUSTFLAGS} -C link-arg=-fuse-ld=lld"
      LLD_STATUS="enabled"
    else
      LLD_STATUS="custom-rustflags"
    fi
  elif [[ "$USE_LLD" == "1" ]]; then
    echo "error: SUMEX_COV_USE_LLD=1 requires both clang and ld.lld on PATH" >&2
    exit 1
  fi
fi

echo "[coverage] test_tool=${EFFECTIVE_TOOL} lld=${LLD_STATUS} debug=${CARGO_PROFILE_TEST_DEBUG}"
if [[ "$EFFECTIVE_TOOL" == "nextest" ]]; then
  exec cargo llvm-cov nextest --workspace --summary-only --fail-under-lines 80 "$@"
fi
exec cargo llvm-cov --workspace --summary-only --fail-under-lines 80 "$@"
