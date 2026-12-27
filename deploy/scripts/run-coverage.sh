#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Wrapper around `cargo llvm-cov` that auto-enables `cargo-nextest`, `lld`
# linking on Linux, and `CARGO_PROFILE_TEST_DEBUG=0` when available without
# requiring them on developer hosts.
set -euo pipefail

TEST_TOOL="${SUMEX_COV_TEST_TOOL:-auto}"
USE_LLD="${SUMEX_COV_USE_LLD:-auto}"
LCOV_OUT="${SUMEX_COV_LCOV_OUT:-}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"

EXTRA_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --lcov-out)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: --lcov-out requires a non-empty path" >&2
        exit 1
      fi
      LCOV_OUT="$2"
      shift 2
      ;;
    --lcov-out=*)
      LCOV_OUT="${1#--lcov-out=}"
      if [[ -z "$LCOV_OUT" ]]; then
        echo "error: --lcov-out requires a non-empty path" >&2
        exit 1
      fi
      shift
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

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
COV_CMD=(cargo llvm-cov)
if [[ "$EFFECTIVE_TOOL" == "nextest" ]]; then
  COV_CMD+=(nextest)
fi
COV_CMD+=(--workspace --summary-only --fail-under-lines 80 "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}")
if [[ -z "$LCOV_OUT" ]]; then
  exec "${COV_CMD[@]}"
fi
"${COV_CMD[@]}"
mkdir -p "$(dirname "$LCOV_OUT")"
cargo llvm-cov report --lcov --output-path "$LCOV_OUT"
if [[ ! -s "$LCOV_OUT" ]]; then
  echo "error: generated LCOV report is missing or empty: ${LCOV_OUT}" >&2
  exit 1
fi
echo "[coverage] wrote LCOV report to ${LCOV_OUT}"
