#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Wrapper around `cargo mutants` that auto-enables `cargo-nextest` (fail-fast) and
# `lld` linking on Linux when available, without requiring them on developer hosts.
set -euo pipefail

TEST_TOOL="${SUMEX_MUTANTS_TEST_TOOL:-auto}"
USE_LLD="${SUMEX_MUTANTS_USE_LLD:-auto}"
FORWARD_ARGS=()
HAS_EXPLICIT_TEST_TOOL=0

require_arg() {
  if [[ "$2" -lt 2 ]]; then
    echo "error: ${1} requires an argument" >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --test-tool)
      require_arg "$1" "$#"
      TEST_TOOL="$2"
      shift 2
      ;;
    --test-tool=*)
      TEST_TOOL="${1#--test-tool=}"
      shift
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        if [[ "$1" == "--test-tool" || "$1" == --test-tool=* ]]; then
          HAS_EXPLICIT_TEST_TOOL=1
        fi
        FORWARD_ARGS+=("$1")
        shift
      done
      ;;
    *)
      FORWARD_ARGS+=("$1")
      shift
      ;;
  esac
done

case "$TEST_TOOL" in
  auto|cargo|nextest)
    ;;
  *)
    echo "error: invalid --test-tool / SUMEX_MUTANTS_TEST_TOOL value '${TEST_TOOL}' (expected auto, cargo, or nextest)" >&2
    exit 1
    ;;
esac

case "$USE_LLD" in
  auto|1|0)
    ;;
  *)
    echo "error: invalid SUMEX_MUTANTS_USE_LLD value '${USE_LLD}' (expected auto, 1, or 0)" >&2
    exit 1
    ;;
esac

command -v cargo-mutants >/dev/null 2>&1 || cargo mutants --version >/dev/null 2>&1 || {
  echo "error: cargo-mutants binary is not installed" >&2
  exit 1
}

has_nextest() {
  command -v cargo-nextest >/dev/null 2>&1 || cargo nextest --version >/dev/null 2>&1
}

EFFECTIVE_TOOL="$TEST_TOOL"
if [[ "$HAS_EXPLICIT_TEST_TOOL" -eq 0 ]]; then
  if [[ "$TEST_TOOL" == "auto" ]]; then
    if has_nextest; then
      EFFECTIVE_TOOL="nextest"
    else
      EFFECTIVE_TOOL="cargo"
    fi
  elif [[ "$TEST_TOOL" == "nextest" ]] && ! has_nextest; then
    echo "error: --test-tool nextest requested, but cargo-nextest is not installed on PATH" >&2
    exit 1
  fi
fi

LLD_STATUS="disabled"
if [[ "$USE_LLD" != "0" && "$(uname -s)" == "Linux" ]]; then
  if [[ -z "${RUSTFLAGS+x}" ]]; then
    if command -v ld.lld >/dev/null 2>&1 && command -v clang >/dev/null 2>&1; then
      case "$(uname -m)" in
        x86_64)
          export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-clang}"
          export RUSTFLAGS="-C link-arg=-fuse-ld=lld"
          LLD_STATUS="enabled"
          ;;
        aarch64|arm64)
          export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-clang}"
          export RUSTFLAGS="-C link-arg=-fuse-ld=lld"
          LLD_STATUS="enabled"
          ;;
        *)
          if [[ "$USE_LLD" == "1" ]]; then
            echo "error: SUMEX_MUTANTS_USE_LLD=1 unsupported architecture '$(uname -m)'" >&2
            exit 1
          fi
          ;;
      esac
    elif [[ "$USE_LLD" == "1" ]]; then
      echo "error: SUMEX_MUTANTS_USE_LLD=1 requires both clang and ld.lld on PATH" >&2
      exit 1
    fi
  else
    LLD_STATUS="custom-rustflags"
  fi
fi

CMD_ARGS=()
if [[ "$HAS_EXPLICIT_TEST_TOOL" -eq 0 ]]; then
  CMD_ARGS+=(--test-tool "$EFFECTIVE_TOOL")
fi
CMD_ARGS+=("${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"}")

echo "[mutants] test_tool=${EFFECTIVE_TOOL} lld=${LLD_STATUS}"
exec cargo mutants "${CMD_ARGS[@]}"
