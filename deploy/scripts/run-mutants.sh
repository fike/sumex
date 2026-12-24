#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Wrapper around `cargo mutants` that auto-enables `cargo-nextest` (fail-fast) and
# `lld` linking on Linux when available, without requiring them on developer hosts.
set -euo pipefail

SUMEX_MUTANTS_HELPER_VERSION="0.3.0"
TEST_TOOL="${SUMEX_MUTANTS_TEST_TOOL:-auto}"
USE_LLD="${SUMEX_MUTANTS_USE_LLD:-auto}"
SHARDING="${SUMEX_MUTANTS_SHARDING:-round-robin}"
ALLOW_SHARED_TARGET_JOBS="${SUMEX_MUTANTS_ALLOW_SHARED_TARGET_JOBS:-0}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"
FORWARD_ARGS=()
HAS_EXPLICIT_TEST_TOOL=0
HAS_SHARD=0
HAS_EXPLICIT_SHARDING=0
HAS_FORWARDED_SHARDING=0
EFFECTIVE_JOBS="1"
if [[ "${CARGO_MUTANTS_JOBS:-}" =~ ^[0-9]+$ && "${CARGO_MUTANTS_JOBS}" -gt 0 ]]; then
  EFFECTIVE_JOBS="${CARGO_MUTANTS_JOBS}"
fi

require_arg() {
  if [[ "$2" -lt 2 ]]; then
    echo "error: ${1} requires an argument" >&2
    exit 1
  fi
}

clamp_jobs_arg() {
  local raw="$1"
  if [[ -n "${CARGO_TARGET_DIR:-}" && "$ALLOW_SHARED_TARGET_JOBS" != "1" && "$raw" =~ ^[0-9]+$ && "$raw" -gt 1 ]]; then
    echo "[mutants] clamping jobs (${raw} -> 1) because CARGO_TARGET_DIR is set (use --shard across steps for multi-worker parallelism)"
    CLAMPED_JOBS="1"
    EFFECTIVE_JOBS="1"
    return
  fi
  CLAMPED_JOBS="$raw"
  if [[ "$CLAMPED_JOBS" =~ ^[0-9]+$ && "$CLAMPED_JOBS" -gt 0 ]]; then
    EFFECTIVE_JOBS="$CLAMPED_JOBS"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      echo "sumex-mutants ${SUMEX_MUTANTS_HELPER_VERSION}"
      exit 0
      ;;
    --test-tool)
      require_arg "$1" "$#"
      TEST_TOOL="$2"
      shift 2
      ;;
    --test-tool=*)
      TEST_TOOL="${1#--test-tool=}"
      shift
      ;;
    --sharding)
      require_arg "$1" "$#"
      SHARDING="$2"
      HAS_EXPLICIT_SHARDING=1
      shift 2
      ;;
    --sharding=*)
      SHARDING="${1#--sharding=}"
      HAS_EXPLICIT_SHARDING=1
      shift
      ;;
    --shard)
      require_arg "$1" "$#"
      HAS_SHARD=1
      FORWARD_ARGS+=("$1" "$2")
      shift 2
      ;;
    --shard=*)
      HAS_SHARD=1
      FORWARD_ARGS+=("$1")
      shift
      ;;
    -j|--jobs)
      require_arg "$1" "$#"
      clamp_jobs_arg "$2"
      FORWARD_ARGS+=("$1" "$CLAMPED_JOBS")
      shift 2
      ;;
    --jobs=*)
      clamp_jobs_arg "${1#--jobs=}"
      FORWARD_ARGS+=("--jobs=${CLAMPED_JOBS}")
      shift
      ;;
    -j[0-9]*)
      clamp_jobs_arg "${1#-j}"
      FORWARD_ARGS+=("-j${CLAMPED_JOBS}")
      shift
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --test-tool|--test-tool=*)
            HAS_EXPLICIT_TEST_TOOL=1
            FORWARD_ARGS+=("$1")
            shift
            ;;
          --shard|--shard=*)
            HAS_SHARD=1
            FORWARD_ARGS+=("$1")
            shift
            ;;
          --sharding|--sharding=*)
            HAS_FORWARDED_SHARDING=1
            FORWARD_ARGS+=("$1")
            shift
            ;;
          -j|--jobs)
            require_arg "$1" "$#"
            clamp_jobs_arg "$2"
            FORWARD_ARGS+=("$1" "$CLAMPED_JOBS")
            shift 2
            ;;
          --jobs=*)
            clamp_jobs_arg "${1#--jobs=}"
            FORWARD_ARGS+=("--jobs=${CLAMPED_JOBS}")
            shift
            ;;
          -j[0-9]*)
            clamp_jobs_arg "${1#-j}"
            FORWARD_ARGS+=("-j${CLAMPED_JOBS}")
            shift
            ;;
          *)
            FORWARD_ARGS+=("$1")
            shift
            ;;
        esac
      done
      ;;
    *)
      FORWARD_ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ -n "${CARGO_TARGET_DIR:-}" && "$ALLOW_SHARED_TARGET_JOBS" != "1" && "${CARGO_MUTANTS_JOBS:-}" =~ ^[0-9]+$ && "${CARGO_MUTANTS_JOBS}" -gt 1 ]]; then
  echo "[mutants] clamping jobs (${CARGO_MUTANTS_JOBS} -> 1) because CARGO_TARGET_DIR is set (use --shard across steps for multi-worker parallelism)"
  export CARGO_MUTANTS_JOBS=1
  EFFECTIVE_JOBS="1"
fi

detect_cpus() {
  if [[ -n "${SUMEX_MUTANTS_CPUS:-}" && "${SUMEX_MUTANTS_CPUS}" =~ ^[0-9]+$ && "${SUMEX_MUTANTS_CPUS}" -gt 0 ]]; then
    echo "${SUMEX_MUTANTS_CPUS}"
  elif command -v nproc >/dev/null 2>&1; then
    nproc
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.ncpu 2>/dev/null || echo 4
  else
    echo 4
  fi
}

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

case "$SHARDING" in
  round-robin|slice)
    ;;
  *)
    echo "error: invalid --sharding / SUMEX_MUTANTS_SHARDING value '${SHARDING}' (expected round-robin or slice)" >&2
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
  if [[ -z "${RUSTFLAGS:-}" ]]; then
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

if [[ -z "${CARGO_BUILD_JOBS:-}" && "$EFFECTIVE_JOBS" =~ ^[0-9]+$ && "$EFFECTIVE_JOBS" -gt 1 ]]; then
  HOST_CPUS="$(detect_cpus)"
  BUILD_JOBS_BUDGET=$(( HOST_CPUS / EFFECTIVE_JOBS ))
  if (( BUILD_JOBS_BUDGET < 1 )); then
    BUILD_JOBS_BUDGET=1
  fi
  export CARGO_BUILD_JOBS="$BUILD_JOBS_BUDGET"
fi

CMD_ARGS=()
if [[ "$HAS_EXPLICIT_TEST_TOOL" -eq 0 ]]; then
  CMD_ARGS+=(--test-tool "$EFFECTIVE_TOOL")
fi
SHARDING_LOG=""
if [[ "$HAS_FORWARDED_SHARDING" -eq 0 && ( "$HAS_SHARD" -eq 1 || "$HAS_EXPLICIT_SHARDING" -eq 1 ) ]]; then
  CMD_ARGS+=(--sharding "$SHARDING")
  SHARDING_LOG=" sharding=${SHARDING}"
fi
CMD_ARGS+=("${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"}")

echo "[mutants] test_tool=${EFFECTIVE_TOOL} lld=${LLD_STATUS} debug=${CARGO_PROFILE_TEST_DEBUG} build_jobs=${CARGO_BUILD_JOBS:-auto}${SHARDING_LOG}"
exec cargo mutants "${CMD_ARGS[@]}"
