#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Wrapper around `cargo mutants` that auto-enables `cargo-nextest` (fail-fast),
# `lld` linking on Linux, per-mutant CAS outcome caching (pure bash/awk/sha256sum),
# disjoint shard resolution before `--iterate`, and two-phase nextest pre-filtering.
set -euo pipefail

SUMEX_MUTANTS_HELPER_VERSION="0.3.0"
TEST_TOOL="${SUMEX_MUTANTS_TEST_TOOL:-auto}"
USE_LLD="${SUMEX_MUTANTS_USE_LLD:-auto}"
SHARDING="${SUMEX_MUTANTS_SHARDING:-round-robin}"
TWO_PHASE="${SUMEX_MUTANTS_TWO_PHASE:-auto}"
TWO_PHASE_MIN_FILE_MUTANTS="${SUMEX_MUTANTS_TWO_PHASE_MIN_FILE_MUTANTS:-6}"
TWO_PHASE_MAX_TEST_RATIO="${SUMEX_MUTANTS_TWO_PHASE_MAX_TEST_RATIO:-50}"
TWO_PHASE_MIN_TOTAL_TESTS="${SUMEX_MUTANTS_TWO_PHASE_MIN_TOTAL_TESTS:-20}"
MUTANT_CACHE_DIR="${SUMEX_MUTANT_CACHE_DIR:-}"
MUTANT_CACHE_SEED="${SUMEX_MUTANT_CACHE_SEED:-}"
MUTANT_CACHE_OUT="${SUMEX_MUTANT_CACHE_OUT:-}"
SKIP_MUTANTS_FILE=""
REPORT_OUTCOMES_DIR=""
ALLOW_SHARED_TARGET_JOBS="${SUMEX_MUTANTS_ALLOW_SHARED_TARGET_JOBS:-0}"
SYSTEMD_SCOPE_MODE="${SUMEX_MUTANTS_SYSTEMD_SCOPE:-auto}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"

FORWARD_ARGS=()
TARGET_ARGS=()
COMMON_TARGET_ARGS=()
FEATURE_ARGS_LIST=()
IN_DIFF_ARGS=()
EXEC_ARGS=()
CARGO_TEST_ARGS_LIST=()
EXTRA_TEST_ARGS=()

HAS_EXPLICIT_TEST_TOOL=0
HAS_SHARD=0
SHARD_ARG=""
HAS_EXPLICIT_SHARDING=0
HAS_FORWARDED_SHARDING=0
HAS_EXPLICIT_LIST=0
HAS_EXPLICIT_ITERATE=0
HAS_EXPLICIT_OUTPUT=0
HAS_EXPLICIT_GITIGNORE=0
LIST_UNCACHED=0
BASELINE_MODE=""
MANIFEST_PATH_ARG=""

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
    if [[ "$LIST_UNCACHED" -eq 0 ]]; then
      echo "[mutants] clamping jobs (${raw} -> 1) because CARGO_TARGET_DIR is set (use --shard across steps for multi-worker parallelism)"
    fi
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
    --two-phase)
      require_arg "$1" "$#"
      TWO_PHASE="$2"
      shift 2
      ;;
    --two-phase=*)
      TWO_PHASE="${1#--two-phase=}"
      shift
      ;;
    --mutant-cache-dir)
      require_arg "$1" "$#"
      MUTANT_CACHE_DIR="$2"
      shift 2
      ;;
    --mutant-cache-dir=*)
      MUTANT_CACHE_DIR="${1#--mutant-cache-dir=}"
      shift
      ;;
    --skip-mutants-file)
      require_arg "$1" "$#"
      SKIP_MUTANTS_FILE="$2"
      shift 2
      ;;
    --skip-mutants-file=*)
      SKIP_MUTANTS_FILE="${1#--skip-mutants-file=}"
      shift
      ;;
    --report-outcomes-dir)
      require_arg "$1" "$#"
      REPORT_OUTCOMES_DIR="$2"
      shift 2
      ;;
    --report-outcomes-dir=*)
      REPORT_OUTCOMES_DIR="${1#--report-outcomes-dir=}"
      shift
      ;;
    --list-uncached)
      LIST_UNCACHED=1
      shift
      ;;
    --shard)
      require_arg "$1" "$#"
      HAS_SHARD=1
      SHARD_ARG="$2"
      FORWARD_ARGS+=("$1" "$2")
      shift 2
      ;;
    --shard=*)
      HAS_SHARD=1
      SHARD_ARG="${1#--shard=}"
      FORWARD_ARGS+=("$1")
      shift
      ;;
    -j|--jobs)
      require_arg "$1" "$#"
      clamp_jobs_arg "$2"
      FORWARD_ARGS+=("$1" "$CLAMPED_JOBS")
      EXEC_ARGS+=("$1" "$CLAMPED_JOBS")
      shift 2
      ;;
    --jobs=*)
      clamp_jobs_arg "${1#--jobs=}"
      FORWARD_ARGS+=("--jobs=${CLAMPED_JOBS}")
      EXEC_ARGS+=("--jobs=${CLAMPED_JOBS}")
      shift
      ;;
    -j[0-9]*)
      clamp_jobs_arg "${1#-j}"
      FORWARD_ARGS+=("-j${CLAMPED_JOBS}")
      EXEC_ARGS+=("-j${CLAMPED_JOBS}")
      shift
      ;;
    --list|--list-files)
      HAS_EXPLICIT_LIST=1
      FORWARD_ARGS+=("$1")
      shift
      ;;
    --iterate)
      HAS_EXPLICIT_ITERATE=1
      FORWARD_ARGS+=("$1")
      shift
      ;;
    -o|--output)
      require_arg "$1" "$#"
      HAS_EXPLICIT_OUTPUT=1
      FORWARD_ARGS+=("$1" "$2")
      shift 2
      ;;
    --output=*)
      HAS_EXPLICIT_OUTPUT=1
      FORWARD_ARGS+=("$1")
      shift
      ;;
    --gitignore)
      require_arg "$1" "$#"
      HAS_EXPLICIT_GITIGNORE=1
      FORWARD_ARGS+=("$1" "$2")
      EXEC_ARGS+=("$1" "$2")
      shift 2
      ;;
    --gitignore=*)
      HAS_EXPLICIT_GITIGNORE=1
      FORWARD_ARGS+=("$1")
      EXEC_ARGS+=("$1")
      shift
      ;;
    --baseline)
      require_arg "$1" "$#"
      BASELINE_MODE="$2"
      FORWARD_ARGS+=("$1" "$2")
      EXEC_ARGS+=("$1" "$2")
      shift 2
      ;;
    --baseline=*)
      BASELINE_MODE="${1#--baseline=}"
      FORWARD_ARGS+=("$1")
      EXEC_ARGS+=("$1")
      shift
      ;;
    --manifest-path)
      require_arg "$1" "$#"
      MANIFEST_PATH_ARG="$2"
      FORWARD_ARGS+=("$1" "$2")
      TARGET_ARGS+=("$1" "$2")
      COMMON_TARGET_ARGS+=("$1" "$2")
      shift 2
      ;;
    --manifest-path=*)
      MANIFEST_PATH_ARG="${1#--manifest-path=}"
      FORWARD_ARGS+=("$1")
      TARGET_ARGS+=("$1")
      COMMON_TARGET_ARGS+=("$1")
      shift
      ;;
    --workspace|--in-place|--all-features|--no-default-features)
      FORWARD_ARGS+=("$1")
      TARGET_ARGS+=("$1")
      if [[ "$1" != "--workspace" ]]; then
        COMMON_TARGET_ARGS+=("$1")
      fi
      if [[ "$1" == "--all-features" || "$1" == "--no-default-features" ]]; then
        FEATURE_ARGS_LIST+=("$1")
      fi
      shift
      ;;
    -p|--package|-f|--file|--in-diff|-E|--examine-re|--exclude|--exclude-re|--features|-F)
      require_arg "$1" "$#"
      FORWARD_ARGS+=("$1" "$2")
      TARGET_ARGS+=("$1" "$2")
      if [[ "$1" == "--features" || "$1" == "-F" ]]; then
        COMMON_TARGET_ARGS+=("$1" "$2")
        FEATURE_ARGS_LIST+=("$1" "$2")
      elif [[ "$1" == "--in-diff" ]]; then
        IN_DIFF_ARGS+=("$1" "$2")
      fi
      shift 2
      ;;
    --package=*|--file=*|--in-diff=*|--examine-re=*|--exclude=*|--exclude-re=*|--features=*)
      FORWARD_ARGS+=("$1")
      TARGET_ARGS+=("$1")
      if [[ "$1" == --features=* ]]; then
        COMMON_TARGET_ARGS+=("$1")
        FEATURE_ARGS_LIST+=("$1")
      elif [[ "$1" == --in-diff=* ]]; then
        IN_DIFF_ARGS+=("$1")
      fi
      shift
      ;;
    --cargo-test-arg)
      require_arg "$1" "$#"
      FORWARD_ARGS+=("$1" "$2")
      EXEC_ARGS+=("$1" "$2")
      CARGO_TEST_ARGS_LIST+=("$2")
      shift 2
      ;;
    --cargo-test-arg=*)
      FORWARD_ARGS+=("$1")
      EXEC_ARGS+=("$1")
      CARGO_TEST_ARGS_LIST+=("${1#--cargo-test-arg=}")
      shift
      ;;
    --)
      shift
      FORWARD_ARGS+=(--)
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --test-tool|--test-tool=*)
            HAS_EXPLICIT_TEST_TOOL=1
            FORWARD_ARGS+=("$1")
            EXTRA_TEST_ARGS+=("$1")
            shift
            ;;
          --shard|--shard=*)
            HAS_SHARD=1
            FORWARD_ARGS+=("$1")
            EXTRA_TEST_ARGS+=("$1")
            shift
            ;;
          --sharding|--sharding=*)
            HAS_FORWARDED_SHARDING=1
            FORWARD_ARGS+=("$1")
            EXTRA_TEST_ARGS+=("$1")
            shift
            ;;
          -j|--jobs)
            require_arg "$1" "$#"
            clamp_jobs_arg "$2"
            FORWARD_ARGS+=("$1" "$CLAMPED_JOBS")
            EXTRA_TEST_ARGS+=("$1" "$CLAMPED_JOBS")
            shift 2
            ;;
          --jobs=*)
            clamp_jobs_arg "${1#--jobs=}"
            FORWARD_ARGS+=("--jobs=${CLAMPED_JOBS}")
            EXTRA_TEST_ARGS+=("--jobs=${CLAMPED_JOBS}")
            shift
            ;;
          -j[0-9]*)
            clamp_jobs_arg "${1#-j}"
            FORWARD_ARGS+=("-j${CLAMPED_JOBS}")
            EXTRA_TEST_ARGS+=("-j${CLAMPED_JOBS}")
            shift
            ;;
          *)
            FORWARD_ARGS+=("$1")
            EXTRA_TEST_ARGS+=("$1")
            shift
            ;;
        esac
      done
      ;;
    *)
      FORWARD_ARGS+=("$1")
      EXEC_ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ -n "${CARGO_TARGET_DIR:-}" && "$ALLOW_SHARED_TARGET_JOBS" != "1" && "${CARGO_MUTANTS_JOBS:-}" =~ ^[0-9]+$ && "${CARGO_MUTANTS_JOBS}" -gt 1 ]]; then
  if [[ "$LIST_UNCACHED" -eq 0 ]]; then
    echo "[mutants] clamping jobs (${CARGO_MUTANTS_JOBS} -> 1) because CARGO_TARGET_DIR is set (use --shard across steps for multi-worker parallelism)"
  fi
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

case "$TWO_PHASE" in
  auto|on|off)
    ;;
  *)
    echo "error: invalid --two-phase / SUMEX_MUTANTS_TWO_PHASE value '${TWO_PHASE}' (expected auto, on, or off)" >&2
    exit 1
    ;;
esac

case "$SYSTEMD_SCOPE_MODE" in
  auto|on|off)
    ;;
  *)
    echo "error: invalid SUMEX_MUTANTS_SYSTEMD_SCOPE value '${SYSTEMD_SCOPE_MODE}' (expected auto, on, or off)" >&2
    exit 1
    ;;
esac

for _tp_var in \
  "SUMEX_MUTANTS_TWO_PHASE_MIN_FILE_MUTANTS=${TWO_PHASE_MIN_FILE_MUTANTS}" \
  "SUMEX_MUTANTS_TWO_PHASE_MAX_TEST_RATIO=${TWO_PHASE_MAX_TEST_RATIO}" \
  "SUMEX_MUTANTS_TWO_PHASE_MIN_TOTAL_TESTS=${TWO_PHASE_MIN_TOTAL_TESTS}"; do
  _tp_name="${_tp_var%%=*}"
  _tp_val="${_tp_var#*=}"
  if [[ ! "$_tp_val" =~ ^[0-9]+$ ]]; then
    echo "error: invalid ${_tp_name} value '${_tp_val}' (expected non-negative integer)" >&2
    exit 1
  fi
done

if [[ -n "$SKIP_MUTANTS_FILE" ]]; then
  if [[ ! -e "$SKIP_MUTANTS_FILE" || -d "$SKIP_MUTANTS_FILE" ]]; then
    echo "error: invalid --skip-mutants-file path '${SKIP_MUTANTS_FILE}'" >&2
    exit 1
  fi
fi

if [[ -n "$REPORT_OUTCOMES_DIR" ]]; then
  if [[ ! -d "$REPORT_OUTCOMES_DIR" ]]; then
    echo "error: invalid --report-outcomes-dir path '${REPORT_OUTCOMES_DIR}' (must be an existing directory)" >&2
    exit 1
  fi
fi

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

if [[ -n "$MANIFEST_PATH_ARG" ]]; then
  AUTO_GITIGNORE_ROOT="$(dirname "$MANIFEST_PATH_ARG")"
else
  AUTO_GITIGNORE_ROOT="."
fi
if [[ "$HAS_EXPLICIT_GITIGNORE" -eq 0 && -f "${AUTO_GITIGNORE_ROOT}/.gitignore" ]]; then
  EXEC_ARGS+=(--gitignore true)
  if [[ "$HAS_EXPLICIT_LIST" -eq 0 ]]; then
    CMD_ARGS+=(--gitignore true)
  fi
fi

HAS_CACHE=0
if [[ -n "$MUTANT_CACHE_DIR" || -n "$MUTANT_CACHE_SEED" || -n "$MUTANT_CACHE_OUT" ]]; then
  HAS_CACHE=1
fi

TWO_PHASE_ACTIVE=0
if [[ "$TWO_PHASE" != "off" && "$EFFECTIVE_TOOL" == "nextest" && "${#EXTRA_TEST_ARGS[@]}" -eq 0 ]]; then
  TWO_PHASE_ACTIVE=1
fi

WORK_DIR=""
ACTIVE_MUTANTS_PID=""
ACTIVE_MUTANTS_SCOPE=""
SIGNAL_HANDLED=0
USE_SYSTEMD_SCOPE=0

# shellcheck disable=SC2329
get_own_pgid() {
  local line rest
  if [[ -r /proc/self/stat ]]; then
    IFS= read -r line < /proc/self/stat 2>/dev/null || true
    rest="${line##*)}"
    awk '{ print $3 }' <<< "$rest"
    return 0
  fi
  ps -o pgid= -p "$$" 2>/dev/null | tr -d '[:space:]' || true
}

# shellcheck disable=SC2329
collect_descendant_tree_linux() {
  local root_pid="$1"
  local own_pgid
  own_pgid="$(get_own_pgid)"
  [[ -n "$own_pgid" ]] || own_pgid="0"
  [[ -d /proc ]] || return 0
  {
    local stat_file line
    for stat_file in /proc/[0-9]*/stat; do
      [[ -r "$stat_file" && -O "$stat_file" ]] || continue
      IFS= read -r line < "$stat_file" 2>/dev/null || continue
      printf '%s\n' "$line"
    done
  } | awk -v root_pid="$root_pid" -v self_pid="$$" -v bash_pid="${BASHPID:-$$}" -v own_pgid="$own_pgid" '
    {
      lp = index($0, "(")
      rp = 0
      for (i = length($0); i >= 1; i--) {
        if (substr($0, i, 1) == ")") { rp = i; break }
      }
      if (lp <= 1 || rp <= lp) next
      pid = substr($0, 1, lp - 1)
      gsub(/[[:space:]]+/, "", pid)
      rest = substr($0, rp + 1)
      n = split(rest, f, /[[:space:]]+/)
      idx = (f[1] == "" ? 2 : 1)
      if (n < idx + 2) next
      state = f[idx]
      ppid = f[idx + 1]
      pgid = f[idx + 2]
      if (pid !~ /^[0-9]+$/ || ppid !~ /^[0-9]+$/ || pgid !~ /^[0-9]+$/) next
      if (pid + 0 <= 1) next
      p_ppid[pid] = ppid
      p_pgid[pid] = pgid
      p_state[pid] = state
      children[ppid] = children[ppid] " " pid
      if (state != "Z") total_pg[pgid]++
    }
    END {
      cur = self_pid
      steps = 0
      while (cur != "" && cur + 0 > 1 && !(cur in prot) && steps < 4096) {
        prot[cur] = 1
        cur = p_ppid[cur]
        steps++
      }
      cur = bash_pid
      steps = 0
      while (cur != "" && cur + 0 > 1 && !(cur in prot) && steps < 4096) {
        prot[cur] = 1
        cur = p_ppid[cur]
        steps++
      }
      if (root_pid + 0 <= 1 || (root_pid in prot)) exit 0
      head = 1
      tail = 0
      queue[++tail] = root_pid
      seen[root_pid] = 1
      order[++ord_n] = root_pid
      while (head <= tail) {
        node = queue[head++]
        nch = split(children[node], ch, /[[:space:]]+/)
        for (i = 1; i <= nch; i++) {
          c = ch[i]
          if (c == "" || (c in seen) || (c in prot) || c + 0 <= 1) continue
          seen[c] = 1
          queue[++tail] = c
          order[++ord_n] = c
        }
      }
      for (i = 1; i <= ord_n; i++) {
        p = order[i]
        if (p_state[p] != "Z") {
          desc_pg[p_pgid[p]]++
        }
      }
      for (i = ord_n; i >= 1; i--) {
        p = order[i]
        pg = p_pgid[p]
        if (pg + 0 > 1 && pg != own_pgid && !(pg in prot) && !(pg in emitted_pg)) {
          if ((pg in seen) || desc_pg[pg] == total_pg[pg]) {
            emitted_pg[pg] = 1
            print "PGID " pg
          }
        }
      }
      for (i = ord_n; i >= 1; i--) {
        p = order[i]
        if (p + 0 > 1 && !(p in prot) && p_state[p] != "Z") {
          print "PID " p
        }
      }
    }
  '
}

# shellcheck disable=SC2329
kill_descendant_tree_from_snapshot() {
  local snapshot="$1"
  local sig="$2"
  local own_pgid kind id
  [[ -n "$snapshot" ]] || return 0
  own_pgid="$(get_own_pgid)"
  while read -r kind id; do
    [[ "$id" =~ ^[0-9]+$ ]] || continue
    (( id > 1 )) || continue
    if [[ "$kind" == "PGID" ]]; then
      if [[ -n "$own_pgid" && "$id" == "$own_pgid" ]]; then
        continue
      fi
      kill -s "$sig" -- "-${id}" 2>/dev/null || true
    elif [[ "$kind" == "PID" ]]; then
      if [[ "$id" == "$$" || "$id" == "${BASHPID:-$$}" ]]; then
        continue
      fi
      kill -s "$sig" "$id" 2>/dev/null || true
    fi
  done <<< "$snapshot"
}

probe_systemd_user_scope() {
  if [[ "$SYSTEMD_SCOPE_MODE" == "off" ]]; then
    USE_SYSTEMD_SCOPE=0
    return 0
  fi
  if command -v systemd-run >/dev/null 2>&1 \
    && systemd-run --quiet --user --scope -- true >/dev/null 2>&1; then
    USE_SYSTEMD_SCOPE=1
    return 0
  fi
  if [[ "$SYSTEMD_SCOPE_MODE" == "on" ]]; then
    echo "error: SUMEX_MUTANTS_SYSTEMD_SCOPE=on requested, but systemd-run --user --scope is unavailable" >&2
    exit 1
  fi
  USE_SYSTEMD_SCOPE=0
}

# shellcheck disable=SC2329
terminate_active_mutants_child() {
  local pid="${ACTIVE_MUTANTS_PID:-}"
  local scope="${ACTIVE_MUTANTS_SCOPE:-}"
  local snap1="" snap2="" i
  if [[ -z "$pid" ]]; then
    if [[ -n "$scope" ]] && command -v systemctl >/dev/null 2>&1; then
      systemctl --user kill -s SIGKILL "$scope" >/dev/null 2>&1 || true
      systemctl --user stop "$scope" >/dev/null 2>&1 || true
      ACTIVE_MUTANTS_SCOPE=""
    fi
    return 0
  fi

  snap1="$(collect_descendant_tree_linux "$pid" || true)"
  kill -TERM "$pid" 2>/dev/null || true
  for ((i = 0; i < 20; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  snap2="$(collect_descendant_tree_linux "$pid" || true)"
  kill -KILL "$pid" 2>/dev/null || true
  kill_descendant_tree_from_snapshot "$snap1" KILL
  kill_descendant_tree_from_snapshot "$snap2" KILL
  if [[ -n "$scope" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl --user kill -s SIGKILL "$scope" >/dev/null 2>&1 || true
    systemctl --user stop "$scope" >/dev/null 2>&1 || true
  fi
  wait "$pid" 2>/dev/null || true
  ACTIVE_MUTANTS_PID=""
  ACTIVE_MUTANTS_SCOPE=""
}

run_cargo_mutants_managed() {
  local rc=0
  if [[ "$USE_SYSTEMD_SCOPE" -eq 1 ]]; then
    ACTIVE_MUTANTS_SCOPE="sumex-mutants-$$-${RANDOM}.scope"
    systemd-run --quiet --user --scope --unit="$ACTIVE_MUTANTS_SCOPE" -- "$@" &
  else
    ACTIVE_MUTANTS_SCOPE=""
    "$@" &
  fi
  ACTIVE_MUTANTS_PID=$!
  if wait "$ACTIVE_MUTANTS_PID"; then
    rc=0
  else
    rc=$?
  fi
  ACTIVE_MUTANTS_PID=""
  ACTIVE_MUTANTS_SCOPE=""
  return "$rc"
}

# shellcheck disable=SC2329
cleanup_sumex_stale_overlays() {
  local base_dir d marker owner_pid merged
  for base_dir in /tmp "${TMPDIR:-}"; do
    [[ -n "$base_dir" && -d "$base_dir" ]] || continue
    for d in "$base_dir"/sumex-ovl-*; do
      [[ -d "$d" && ! -L "$d" && -O "$d" ]] || continue
      marker="${d}/.sumex-owner-pid"
      [[ -f "$marker" && ! -L "$marker" ]] || continue
      owner_pid="$(awk -F= '$1 == "owner_pid" { gsub(/[^0-9]/, "", $2); print $2; exit }' "$marker" 2>/dev/null || true)"
      [[ -n "$owner_pid" ]] || continue
      if kill -0 "$owner_pid" 2>/dev/null; then
        continue
      fi
      merged="${d}/merged"
      if [[ -d "$merged" ]]; then
        if command -v mountpoint >/dev/null 2>&1; then
          if mountpoint -q "$merged" 2>/dev/null; then
            fusermount3 -u "$merged" 2>/dev/null \
              || fusermount -u "$merged" 2>/dev/null \
              || umount "$merged" 2>/dev/null \
              || fusermount3 -u -z "$merged" 2>/dev/null \
              || fusermount -u -z "$merged" 2>/dev/null \
              || umount -l "$merged" 2>/dev/null \
              || continue
          fi
        elif [[ -r /proc/self/mountinfo ]] && grep -qF " ${merged} " /proc/self/mountinfo 2>/dev/null; then
          fusermount3 -u "$merged" 2>/dev/null \
            || fusermount -u "$merged" 2>/dev/null \
            || umount "$merged" 2>/dev/null \
            || fusermount3 -u -z "$merged" 2>/dev/null \
            || fusermount -u -z "$merged" 2>/dev/null \
            || umount -l "$merged" 2>/dev/null \
            || continue
        elif [[ ! -r /proc/self/mountinfo ]]; then
          continue
        fi
      fi
      chmod -R u+w "$d" 2>/dev/null || true
      rm -rf "$d" 2>/dev/null || true
    done
  done
}

# shellcheck disable=SC2329
cleanup() {
  if [[ -n "${WORK_DIR:-}" && -d "${WORK_DIR:-}" ]]; then
    chmod -R u+w "${WORK_DIR}" 2>/dev/null || true
    rm -rf "${WORK_DIR}" 2>/dev/null || true
  fi
  cleanup_sumex_stale_overlays
}

# shellcheck disable=SC2329
handle_signal() {
  local exit_code="$1"
  if [[ "$SIGNAL_HANDLED" -eq 1 ]]; then
    return 0
  fi
  SIGNAL_HANDLED=1
  trap - INT TERM EXIT
  terminate_active_mutants_child
  cleanup
  exit "$exit_code"
}

trap cleanup EXIT
trap 'handle_signal 130' INT
trap 'handle_signal 143' TERM

# Preserve exact fast-path behavior when caller requests explicit --list/--iterate/-o,
# or when neither per-mutant caching nor two-phase nextest pre-filtering is active.
if [[ "$LIST_UNCACHED" -eq 0 ]]; then
  if [[ "$HAS_EXPLICIT_LIST" -eq 1 ]]; then
    echo "[mutants] test_tool=${EFFECTIVE_TOOL} lld=${LLD_STATUS} debug=${CARGO_PROFILE_TEST_DEBUG} build_jobs=${CARGO_BUILD_JOBS:-auto}${SHARDING_LOG}"
    exec cargo mutants "${CMD_ARGS[@]}"
  fi
  if [[ "$HAS_EXPLICIT_ITERATE" -eq 1 || "$HAS_EXPLICIT_OUTPUT" -eq 1 ]]; then
    probe_systemd_user_scope
    echo "[mutants] test_tool=${EFFECTIVE_TOOL} lld=${LLD_STATUS} debug=${CARGO_PROFILE_TEST_DEBUG} build_jobs=${CARGO_BUILD_JOBS:-auto}${SHARDING_LOG}"
    run_cargo_mutants_managed cargo mutants "${CMD_ARGS[@]}"
    exit $?
  fi
  if [[ "$HAS_CACHE" -eq 0 && "$TWO_PHASE_ACTIVE" -eq 0 && -z "$SKIP_MUTANTS_FILE" && -z "$REPORT_OUTCOMES_DIR" ]]; then
    probe_systemd_user_scope
    echo "[mutants] test_tool=${EFFECTIVE_TOOL} lld=${LLD_STATUS} debug=${CARGO_PROFILE_TEST_DEBUG} build_jobs=${CARGO_BUILD_JOBS:-auto}${SHARDING_LOG}"
    run_cargo_mutants_managed cargo mutants "${CMD_ARGS[@]}"
    exit $?
  fi
fi

if [[ "$LIST_UNCACHED" -eq 0 ]]; then
  probe_systemd_user_scope
fi

# --- Pure POSIX/bash + awk + sha256sum/shasum helpers (zero python3 / jq) ---

sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{ print $1 }'
  else
    echo "error: sha256sum or shasum is required for per-mutant caching" >&2
    exit 1
  fi
}

sha256_file() {
  local f="$1"
  if [[ ! -f "$f" ]]; then
    printf 'missing\n'
    return 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{ print $1 }'
  else
    shasum -a 256 "$f" | awk '{ print $1 }'
  fi
}

sanitize_key_id() {
  printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'
}

extract_package_name() {
  local toml="$1"
  awk '
    /^[[:space:]]*\[package\][[:space:]]*($|#)/ { in_pkg=1; next }
    /^[[:space:]]*\[/ { in_pkg=0 }
    in_pkg && /^[[:space:]]*name[[:space:]]*=/ {
      val = $0
      sub(/^[^=]*=[[:space:]]*"/, "", val)
      sub(/".*$/, "", val)
      print val
      exit
    }
  ' "$toml"
}

has_package_section() {
  awk '/^[[:space:]]*\[package\][[:space:]]*($|#)/ { found=1; exit } END { exit !found }' "$1"
}

normalize_rel_dir() {
  local raw="$1"
  if [[ -d "$raw" ]]; then
    (cd "$raw" && pwd)
  fi
}

# Print local dependency crate root directories referenced by pkg_toml (direct path= and workspace=true).
collect_local_dep_roots() {
  local pkg_root="$1"
  local ws_root="$2"
  local pkg_toml="${pkg_root}/Cargo.toml"
  local ws_toml="${ws_root}/Cargo.toml"
  [[ -f "$pkg_toml" ]] || return 0

  local raw_path abs_dep dep_name ws_path
  # 1. Direct path = "..." entries in pkg_root/Cargo.toml (outside comments).
  while IFS= read -r raw_path; do
    [[ -n "$raw_path" ]] || continue
    abs_dep="$(normalize_rel_dir "${pkg_root}/${raw_path}")"
    if [[ -n "$abs_dep" && -f "${abs_dep}/Cargo.toml" ]]; then
      printf '%s\n' "$abs_dep"
    fi
  done < <(awk '
    {
      line = $0
      sub(/#.*/, "", line)
      if (match(line, /path[[:space:]]*=[[:space:]]*"[^"]+"/)) {
        m = substr(line, RSTART, RLENGTH)
        sub(/^[^"]*"/, "", m)
        sub(/".*$/, "", m)
        print m
      }
    }
  ' "$pkg_toml")

  # 2. Workspace-inherited deps (<dep>.workspace = true) resolved via root [workspace.dependencies].
  if [[ -f "$ws_toml" ]]; then
    local ws_deps_file="${WORK_DIR}/meta/ws_deps.tsv"
    if [[ ! -f "$ws_deps_file" ]]; then
      awk '
        /^[[:space:]]*\[workspace\.dependencies\][[:space:]]*($|#)/ { in_wd=1; next }
        /^[[:space:]]*\[/ { in_wd=0 }
        in_wd {
          line = $0
          sub(/#.*/, "", line)
          if (match(line, /^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*=/) && match(line, /path[[:space:]]*=[[:space:]]*"[^"]+"/)) {
            name = line
            sub(/^[[:space:]]*/, "", name)
            sub(/[[:space:]]*=.*$/, "", name)
            p = substr(line, RSTART, RLENGTH)
            sub(/^[^"]*"/, "", p)
            sub(/".*$/, "", p)
            print name "\t" p
          }
        }
      ' "$ws_toml" > "$ws_deps_file"
    fi
    if [[ -s "$ws_deps_file" ]]; then
      while IFS= read -r dep_name; do
        [[ -n "$dep_name" ]] || continue
        ws_path="$(awk -F'\t' -v k="$dep_name" '$1 == k { print $2; exit }' "$ws_deps_file")"
        if [[ -n "$ws_path" ]]; then
          abs_dep="$(normalize_rel_dir "${ws_root}/${ws_path}")"
          if [[ -n "$abs_dep" && -f "${abs_dep}/Cargo.toml" ]]; then
            printf '%s\n' "$abs_dep"
          fi
        fi
      done < <(awk '
        /^[[:space:]]*\[([A-Za-z0-9_-]+\.)?(dev-|build-)?dependencies\][[:space:]]*($|#)/ { in_d=1; next }
        /^[[:space:]]*\[/ { in_d=0 }
        in_d {
          line = $0
          sub(/#.*/, "", line)
          if (line ~ /\.workspace[[:space:]]*=[[:space:]]*true/ || line ~ /workspace[[:space:]]*=[[:space:]]*true/) {
            name = line
            sub(/^[[:space:]]*/, "", name)
            sub(/(\.workspace|[[:space:]]*=).*$/, "", name)
            if (name ~ /^[A-Za-z0-9_-]+$/) print name
          }
        }
      ' "$pkg_toml")
    fi
  fi
}

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sumex-mutants-XXXXXX")"

append_unique_lines() {
  local dst="$1"
  local src="$2"
  local tmp="${dst}.merge.$$"
  awk 'FILENAME == ARGV[1] { seen[$0]=1; next } NF && !($0 in seen)' "$dst" "$src" > "$tmp"
  cat "$tmp" >> "$dst"
  rm -f "$tmp"
}

mkdir -p "${WORK_DIR}/meta" "${WORK_DIR}/seed_out/mutants.out" "${WORK_DIR}/exec_out/mutants.out"
: > "${WORK_DIR}/seed_out/mutants.out/caught.txt"
: > "${WORK_DIR}/seed_out/mutants.out/unviable.txt"
: > "${WORK_DIR}/exec_out/mutants.out/caught.txt"
: > "${WORK_DIR}/exec_out/mutants.out/unviable.txt"
: > "${WORK_DIR}/new_caught.txt"
: > "${WORK_DIR}/new_unviable.txt"
: > "${WORK_DIR}/cached_caught.txt"
: > "${WORK_DIR}/cached_unviable.txt"
: > "${WORK_DIR}/skipped_mutants.txt"
: > "${WORK_DIR}/active_mutants.txt"
: > "${WORK_DIR}/mutant_index.tsv"
: > "${WORK_DIR}/uncached.txt"

if [[ -n "$MANIFEST_PATH_ARG" ]]; then
  WS_ROOT="$(dirname "$MANIFEST_PATH_ARG")"
else
  WS_ROOT="."
fi
WS_ROOT_ABS="$(normalize_rel_dir "$WS_ROOT" || printf '.')"

lookup_pkg_meta() {
  local rel_file="$1"
  local file_path="$rel_file"
  if [[ ! -f "$file_path" && -f "${WS_ROOT_ABS}/${rel_file}" ]]; then
    file_path="${WS_ROOT_ABS}/${rel_file}"
  fi
  local start_dir
  start_dir="$(dirname "$file_path")"
  local cache_key
  cache_key="$(sanitize_key_id "$start_dir")"
  local cache_file="${WORK_DIR}/meta/pkg_${cache_key}"
  if [[ -f "$cache_file" ]]; then
    cat "$cache_file"
    return 0
  fi

  local cur="$start_dir"
  local found_root=""
  local found_name=""
  while [[ -n "$cur" && "$cur" != "/" ]]; do
    if [[ -f "${cur}/Cargo.toml" ]] && has_package_section "${cur}/Cargo.toml"; then
      found_root="$cur"
      found_name="$(extract_package_name "${cur}/Cargo.toml")"
      break
    fi
    local parent
    parent="$(dirname "$cur")"
    if [[ "$parent" == "$cur" ]]; then
      break
    fi
    cur="$parent"
  done
  if [[ -z "$found_root" ]]; then
    found_root="."
    found_name=""
  fi
  printf '%s\t%s\n' "$found_root" "$found_name" > "$cache_file"
  cat "$cache_file"
}

get_pkg_hashes() {
  local pkg_root="$1"
  local cache_key
  cache_key="$(sanitize_key_id "$pkg_root")"
  local cache_file="${WORK_DIR}/meta/hashes_${cache_key}"
  if [[ -f "$cache_file" ]]; then
    cat "$cache_file"
    return 0
  fi

  local roots=("$pkg_root")
  local seen_roots=()
  local pkg_root_abs
  pkg_root_abs="$(normalize_rel_dir "$pkg_root" || printf '%s' "$pkg_root")"
  seen_roots+=("$pkg_root_abs")
  local idx=0
  while (( idx < ${#roots[@]} )); do
    local cur_root="${roots[$idx]}"
    local cur_abs
    cur_abs="$(normalize_rel_dir "$cur_root" || printf '%s' "$cur_root")"
    local dep_abs
    while IFS= read -r dep_abs; do
      [[ -n "$dep_abs" ]] || continue
      local already=0
      local existing
      for existing in "${seen_roots[@]}"; do
        if [[ "$existing" == "$dep_abs" ]]; then
          already=1
          break
        fi
      done
      if [[ "$already" -eq 0 ]]; then
        seen_roots+=("$dep_abs")
        roots+=("$dep_abs")
      fi
    done < <(collect_local_dep_roots "$cur_abs" "$WS_ROOT_ABS" | LC_ALL=C sort -u)
    idx=$((idx + 1))
  done

  local manifest_sha
  manifest_sha="$({
    for m in "${WS_ROOT_ABS}/Cargo.toml" "${WS_ROOT_ABS}/Cargo.lock"; do
      if [[ -f "$m" ]]; then
        printf '%s\t%s\n' "$m" "$(sha256_file "$m")"
      fi
    done
    local r
    for r in "${roots[@]}"; do
      if [[ -f "${r}/Cargo.toml" ]]; then
        printf '%s\t%s\n' "${r}/Cargo.toml" "$(sha256_file "${r}/Cargo.toml")"
      fi
    done
  } | sha256_stdin)"

  local inputs_sha
  inputs_sha="$({
    local r f needs_proto=0 needs_integrations=0
    for r in "${roots[@]}"; do
      [[ -d "$r" ]] || continue
      if [[ -f "${r}/build.rs" ]]; then
        needs_proto=1
      fi
      if [[ "$needs_proto" -eq 0 ]] && grep -rqE --include='*.rs' 'proto/' "$r" 2>/dev/null; then
        needs_proto=1
      fi
      if [[ "$needs_integrations" -eq 0 ]] && grep -rqE --include='*.rs' 'integrations/' "$r" 2>/dev/null; then
        needs_integrations=1
      fi
      find "$r" \
        \( -name target -o -name .git -o -name 'mutants.out*' -o -name node_modules \) -prune \
        -o -type f \( \
          -name '*.rs' -o -name 'Cargo.toml' -o -name '*.scm' -o -name '*.proto' \
          -o -name '*.html' -o -name '*.css' -o -name '*.js' -o -name '*.json' \
          -o -name '*.ts' -o -name '*.sql' -o -name '*.md' \
        \) -print
    done
    if [[ "$needs_proto" -eq 1 && -d "${WS_ROOT_ABS}/proto" ]]; then
      find "${WS_ROOT_ABS}/proto" \
        \( -name .git -o -name node_modules \) -prune \
        -o -type f -name '*.proto' -print
    fi
    if [[ "$needs_integrations" -eq 1 && -d "${WS_ROOT_ABS}/integrations" ]]; then
      find "${WS_ROOT_ABS}/integrations" \
        \( -name .git -o -name node_modules \) -prune \
        -o -type f -print
    fi
  } | LC_ALL=C sort -u | while IFS= read -r f; do
      printf '%s\t%s\n' "$f" "$(sha256_file "$f")"
    done | sha256_stdin)"

  printf '%s\t%s\n' "$manifest_sha" "$inputs_sha" > "$cache_file"
  cat "$cache_file"
}

get_file_sha() {
  local rel_file="$1"
  local cache_key
  cache_key="$(sanitize_key_id "$rel_file")"
  local cache_file="${WORK_DIR}/meta/fsha_${cache_key}"
  if [[ -f "$cache_file" ]]; then
    cat "$cache_file"
    return 0
  fi
  local file_path="$rel_file"
  if [[ ! -f "$file_path" && -f "${WS_ROOT_ABS}/${rel_file}" ]]; then
    file_path="${WS_ROOT_ABS}/${rel_file}"
  fi
  local h
  h="$(sha256_file "$file_path")"
  printf '%s\n' "$h" > "$cache_file"
  printf '%s\n' "$h"
}

# List all mutants matched by target selection args (without --shard).
cargo mutants --no-shuffle --list "${TARGET_ARGS[@]+"${TARGET_ARGS[@]}"}" > "${WORK_DIR}/all_mutants.txt"
TOTAL_COUNT="$(awk 'NF { c++ } END { print c + 0 }' "${WORK_DIR}/all_mutants.txt")"
if (( TOTAL_COUNT == 0 )); then
  if [[ -n "$REPORT_OUTCOMES_DIR" ]]; then
    : > "${REPORT_OUTCOMES_DIR}/caught.txt"
    : > "${REPORT_OUTCOMES_DIR}/unviable.txt"
    : > "${REPORT_OUTCOMES_DIR}/missed.txt"
    : > "${REPORT_OUTCOMES_DIR}/timeout.txt"
  fi
  if [[ "$LIST_UNCACHED" -eq 0 ]]; then
    echo "[mutants] 0 mutants matched; skipping."
  fi
  exit 0
fi

# Partition out externally skipped mutants (e.g. uncovered diff lines) without touching cache outputs.
SKIPPED_COUNT=0
if [[ -n "$SKIP_MUTANTS_FILE" ]]; then
  awk -v skip_out="${WORK_DIR}/skipped_mutants.txt" -v active_out="${WORK_DIR}/active_mutants.txt" '
    FILENAME == ARGV[1] {
      if (NF) skip[$0] = 1
      next
    }
    NF {
      if ($0 in skip) {
        print $0 > skip_out
      } else {
        print $0 > active_out
      }
    }
  ' "$SKIP_MUTANTS_FILE" "${WORK_DIR}/all_mutants.txt"
  if [[ -s "${WORK_DIR}/skipped_mutants.txt" ]]; then
    cat "${WORK_DIR}/skipped_mutants.txt" >> "${WORK_DIR}/seed_out/mutants.out/caught.txt"
    SKIPPED_COUNT="$(awk 'NF { c++ } END { print c + 0 }' "${WORK_DIR}/skipped_mutants.txt")"
  fi
else
  cp "${WORK_DIR}/all_mutants.txt" "${WORK_DIR}/active_mutants.txt"
fi

# Build normalized seed lookup table from SUMEX_MUTANT_CACHE_SEED (strictly caught|unviable).
SEED_MAP="${WORK_DIR}/seed_outcomes.tsv"
: > "$SEED_MAP"
if [[ -n "$MUTANT_CACHE_SEED" && -f "$MUTANT_CACHE_SEED" ]]; then
  awk -F'\t' '
    NF >= 2 && $1 ~ /^[0-9a-f]{64}$/ && ($2 == "caught" || $2 == "unviable") {
      print $1 "\t" $2
    }
  ' "$MUTANT_CACHE_SEED" > "$SEED_MAP"
fi

TEST_ARGS_SIG="$({
  printf 'features:\n'
  for a in "${FEATURE_ARGS_LIST[@]+"${FEATURE_ARGS_LIST[@]}"}"; do
    printf '%s\n' "$a"
  done
  printf 'test_args:\n'
  for a in "${CARGO_TEST_ARGS_LIST[@]+"${CARGO_TEST_ARGS_LIST[@]}"}"; do
    printf '%s\n' "$a"
  done
  printf -- '--\n'
  for a in "${EXTRA_TEST_ARGS[@]+"${EXTRA_TEST_ARGS[@]}"}"; do
    printf '%s\n' "$a"
  done
} | sha256_stdin)"
CARGO_MUTANTS_VER="$(cargo mutants --version | head -n 1)"

HIT_COUNT=0
UNCACHED_COUNT=0
while IFS= read -r spec; do
  [[ -n "$spec" ]] || continue
  if [[ "$HAS_CACHE" -eq 1 ]]; then
    mut_file="$(printf '%s\n' "$spec" | awk -F: '{ print $1 }')"
    pkg_meta="$(lookup_pkg_meta "$mut_file")"
    pkg_root="$(printf '%s' "$pkg_meta" | awk -F'\t' '{ print $1 }')"
    pkg_name="$(printf '%s' "$pkg_meta" | awk -F'\t' '{ print $2 }')"
    pkg_hashes="$(get_pkg_hashes "$pkg_root")"
    pkg_manifest_sha="$(printf '%s' "$pkg_hashes" | awk -F'\t' '{ print $1 }')"
    crate_inputs_sha="$(printf '%s' "$pkg_hashes" | awk -F'\t' '{ print $2 }')"
    file_sha="$(get_file_sha "$mut_file")"
    mut_key="$(printf '%s\n%s\n%s\n%s\n%s\n%s\n' \
      "$pkg_manifest_sha" "$file_sha" "$spec" "$crate_inputs_sha" "$TEST_ARGS_SIG" "$CARGO_MUTANTS_VER" \
      | sha256_stdin)"
    san_spec="$(printf '%s' "$spec" | tr '\t\r\n' '   ')"
    printf '%s\t%s\t%s\t%s\n' "$mut_key" "$pkg_name" "$mut_file" "$san_spec" >> "${WORK_DIR}/mutant_index.tsv"

    cached_outcome=""
    if [[ -s "$SEED_MAP" ]]; then
      cached_outcome="$(awk -F'\t' -v k="$mut_key" '$1 == k { out=$2 } END { print out }' "$SEED_MAP")"
    fi
    if [[ -z "$cached_outcome" && -n "$MUTANT_CACHE_DIR" ]]; then
      prefix="${mut_key:0:2}"
      entry_path="${MUTANT_CACHE_DIR}/${prefix}/${mut_key}.outcome"
      if [[ -f "$entry_path" ]]; then
        val="$(tr -d '\r\n' < "$entry_path")"
        if [[ "$val" == "caught" || "$val" == "unviable" ]]; then
          cached_outcome="$val"
        fi
      fi
    fi

    if [[ "$cached_outcome" == "caught" ]]; then
      printf '%s\n' "$spec" >> "${WORK_DIR}/seed_out/mutants.out/caught.txt"
      printf '%s\n' "$spec" >> "${WORK_DIR}/cached_caught.txt"
      HIT_COUNT=$((HIT_COUNT + 1))
    elif [[ "$cached_outcome" == "unviable" ]]; then
      printf '%s\n' "$spec" >> "${WORK_DIR}/seed_out/mutants.out/unviable.txt"
      printf '%s\n' "$spec" >> "${WORK_DIR}/cached_unviable.txt"
      HIT_COUNT=$((HIT_COUNT + 1))
    else
      printf '%s\n' "$spec" >> "${WORK_DIR}/uncached.txt"
      UNCACHED_COUNT=$((UNCACHED_COUNT + 1))
    fi
  else
    printf '%s\n' "$spec" >> "${WORK_DIR}/uncached.txt"
    UNCACHED_COUNT=$((UNCACHED_COUNT + 1))
  fi
done < "${WORK_DIR}/active_mutants.txt"

if [[ "$LIST_UNCACHED" -eq 1 ]]; then
  cat "${WORK_DIR}/uncached.txt"
  exit 0
fi

ACTIVE_TOTAL=$((TOTAL_COUNT - SKIPPED_COUNT))
echo "[mutants] test_tool=${EFFECTIVE_TOOL} lld=${LLD_STATUS} debug=${CARGO_PROFILE_TEST_DEBUG} build_jobs=${CARGO_BUILD_JOBS:-auto}${SHARDING_LOG}"
if [[ "$HAS_CACHE" -eq 1 ]]; then
  echo "[mutants] cache: total=${ACTIVE_TOTAL} hit=${HIT_COUNT} uncached=${UNCACHED_COUNT}"
fi

write_outcome_reports() {
  [[ -n "$REPORT_OUTCOMES_DIR" ]] || return 0
  : > "${REPORT_OUTCOMES_DIR}/caught.txt"
  : > "${REPORT_OUTCOMES_DIR}/unviable.txt"
  : > "${REPORT_OUTCOMES_DIR}/missed.txt"
  : > "${REPORT_OUTCOMES_DIR}/timeout.txt"
  append_unique_lines "${REPORT_OUTCOMES_DIR}/caught.txt" "${WORK_DIR}/cached_caught.txt"
  append_unique_lines "${REPORT_OUTCOMES_DIR}/caught.txt" "${WORK_DIR}/new_caught.txt"
  append_unique_lines "${REPORT_OUTCOMES_DIR}/unviable.txt" "${WORK_DIR}/cached_unviable.txt"
  append_unique_lines "${REPORT_OUTCOMES_DIR}/unviable.txt" "${WORK_DIR}/new_unviable.txt"
  if [[ -s "${WORK_DIR}/exec_out/mutants.out/missed.txt" && -s "${WORK_DIR}/shard_uncached.txt" ]]; then
    awk 'FILENAME == ARGV[1] { target[$0]=1; next } NF && ($0 in target)' \
      "${WORK_DIR}/shard_uncached.txt" "${WORK_DIR}/exec_out/mutants.out/missed.txt" \
      > "${REPORT_OUTCOMES_DIR}/missed.txt"
  fi
  if [[ -s "${WORK_DIR}/exec_out/mutants.out/timeout.txt" && -s "${WORK_DIR}/shard_uncached.txt" ]]; then
    awk 'FILENAME == ARGV[1] { target[$0]=1; next } NF && ($0 in target)' \
      "${WORK_DIR}/shard_uncached.txt" "${WORK_DIR}/exec_out/mutants.out/timeout.txt" \
      > "${REPORT_OUTCOMES_DIR}/timeout.txt"
  fi
}

if (( UNCACHED_COUNT == 0 )); then
  write_outcome_reports
  if (( SKIPPED_COUNT > 0 )); then
    echo "[mutants] All ${TOTAL_COUNT} mutant(s) skipped/cached (skipped=${SKIPPED_COUNT}, hit=${HIT_COUNT}); skipping cargo mutants."
  else
    echo "[mutants] All ${TOTAL_COUNT} mutant(s) hit per-mutant CAS cache; skipping cargo mutants."
  fi
  exit 0
fi

# Resolve disjoint shard assignment ONCE before Phase 1 / Phase 2.
# Never mutate caught.txt and pass --shard afterwards!
if [[ "$HAS_SHARD" -eq 1 ]]; then
  cargo mutants --no-shuffle --list --iterate -o "${WORK_DIR}/seed_out" \
    --sharding "$SHARDING" --shard "$SHARD_ARG" \
    "${TARGET_ARGS[@]+"${TARGET_ARGS[@]}"}" > "${WORK_DIR}/shard_uncached.txt"
  SHARD_COUNT="$(awk 'NF { c++ } END { print c + 0 }' "${WORK_DIR}/shard_uncached.txt")"
  if (( SHARD_COUNT == 0 )); then
    echo "[mutants] Shard ${SHARD_ARG} has 0 uncached mutant(s); skipping."
    exit 0
  fi
else
  cp "${WORK_DIR}/uncached.txt" "${WORK_DIR}/shard_uncached.txt"
fi

# Pre-seed exec_out/mutants.out/caught.txt with ALL_MUTANTS \ shard_uncached.txt (exact match).
awk 'FILENAME == ARGV[1] { keep[$0]=1; next } NF && !($0 in keep)' \
  "${WORK_DIR}/shard_uncached.txt" "${WORK_DIR}/all_mutants.txt" \
  > "${WORK_DIR}/exec_out/mutants.out/caught.txt"

# Helper: derive nextest filterset expression for a mutated file inside <pkg_root>/src/.
derive_nextest_filter() {
  local pkg_root="$1"
  local mut_file="$2"
  local rel=""
  local src_prefix="${pkg_root}/src/"
  if [[ "$pkg_root" == "." ]]; then
    src_prefix="src/"
  fi
  if [[ "$mut_file" == "${src_prefix}"* ]]; then
    rel="${mut_file#"${src_prefix}"}"
  elif [[ "$mut_file" == */src/* ]]; then
    rel="${mut_file#*/src/}"
  else
    return 1
  fi
  if [[ "$rel" == "lib.rs" || "$rel" == "main.rs" || "$rel" != *.rs ]]; then
    return 1
  fi
  rel="${rel%.rs}"
  if [[ "$rel" == */mod ]]; then
    rel="${rel%/mod}"
  fi
  local top="${rel%%/*}"
  local leaf="${rel##*/}"
  if [[ ! "$top" =~ ^[A-Za-z0-9_]+$ || ! "$leaf" =~ ^[A-Za-z0-9_]+$ ]]; then
    return 1
  fi
  if [[ "$top" == "$leaf" || "$top" == "bin" ]]; then
    printf 'test(%s)\n' "$leaf"
  else
    printf 'test(%s) | test(%s)\n' "$top" "$leaf"
  fi
}

is_library_source_file() {
  local pkg_root="$1"
  local mut_file="$2"
  local rel=""
  local src_prefix="${pkg_root}/src/"
  if [[ "$pkg_root" == "." ]]; then
    src_prefix="src/"
  fi
  if [[ "$mut_file" == "${src_prefix}"* ]]; then
    rel="${mut_file#"${src_prefix}"}"
  elif [[ "$mut_file" == */src/* ]]; then
    rel="${mut_file#*/src/}"
  else
    return 1
  fi
  [[ "$rel" != "main.rs" && "$rel" != bin/* ]]
}

count_nextest_tests() {
  local test_scope="$1"
  local pkg="$2"
  shift 2
  local mp_args=()
  if [[ -n "$MANIFEST_PATH_ARG" ]]; then
    mp_args=(--manifest-path "$MANIFEST_PATH_ARG")
  fi
  local scope_args=()
  if [[ "$test_scope" == "lib" ]]; then
    scope_args=("${P1_LIB_ONLY_TEST_ARGS[@]+"${P1_LIB_ONLY_TEST_ARGS[@]}"}")
  else
    scope_args=("${CARGO_TEST_ARGS_LIST[@]+"${CARGO_TEST_ARGS_LIST[@]}"}")
  fi
  PAGER=cat NEXTEST_NO_PAGER=1 cargo nextest list -p "$pkg" \
    "${mp_args[@]+"${mp_args[@]}"}" \
    "${scope_args[@]+"${scope_args[@]}"}" \
    "$@" --message-format oneline 2>/dev/null | awk 'NF { c++ } END { print c + 0 }'
}

# --- Phase 1: Targeted module pre-filtering (nextest only) ---
if [[ "$TWO_PHASE_ACTIVE" -eq 1 ]]; then
  if [[ "$TWO_PHASE" == "on" ]]; then
    p1_min_file_mutants=1
    p1_max_test_ratio=80
    p1_min_total_tests=1
  else
    p1_min_file_mutants="$TWO_PHASE_MIN_FILE_MUTANTS"
    p1_max_test_ratio="$TWO_PHASE_MAX_TEST_RATIO"
    p1_min_total_tests="$TWO_PHASE_MIN_TOTAL_TESTS"
  fi

  HAS_LIB_TEST_ARG=0
  HAS_BINS_TEST_ARG=0
  P1_LIB_ONLY_TEST_ARGS=()
  for a in "${CARGO_TEST_ARGS_LIST[@]+"${CARGO_TEST_ARGS_LIST[@]}"}"; do
    if [[ "$a" == "--lib" ]]; then
      HAS_LIB_TEST_ARG=1
    elif [[ "$a" == "--bins" ]]; then
      HAS_BINS_TEST_ARG=1
      continue
    fi
    P1_LIB_ONLY_TEST_ARGS+=("$a")
  done
  HAS_BOTH_LIB_AND_BINS=0
  P1_LIB_ONLY_EXEC_ARGS=()
  if [[ "$HAS_LIB_TEST_ARG" -eq 1 && "$HAS_BINS_TEST_ARG" -eq 1 ]]; then
    HAS_BOTH_LIB_AND_BINS=1
    skip_next=0
    for ((i = 0; i < ${#EXEC_ARGS[@]}; i++)); do
      if [[ "$skip_next" -eq 1 ]]; then
        skip_next=0
        continue
      fi
      arg="${EXEC_ARGS[i]}"
      if [[ "$arg" == "--cargo-test-arg=--bins" ]]; then
        continue
      fi
      if [[ "$arg" == "--cargo-test-arg" && $((i + 1)) -lt ${#EXEC_ARGS[@]} && "${EXEC_ARGS[i + 1]}" == "--bins" ]]; then
        skip_next=1
        continue
      fi
      P1_LIB_ONLY_EXEC_ARGS+=("$arg")
    done
  fi

  awk -F: 'NF { print $1 }' "${WORK_DIR}/shard_uncached.txt" | LC_ALL=C sort -u > "${WORK_DIR}/shard_files.txt"
  while IFS= read -r mut_file; do
    [[ -n "$mut_file" ]] || continue
    file_mut_count="$(awk -F: -v f="$mut_file" '$1 == f { c++ } END { print c + 0 }' "${WORK_DIR}/shard_uncached.txt")"
    if (( file_mut_count < p1_min_file_mutants )); then
      continue
    fi

    pkg_meta="$(lookup_pkg_meta "$mut_file")"
    pkg_root="$(printf '%s' "$pkg_meta" | awk -F'\t' '{ print $1 }')"
    pkg_name="$(printf '%s' "$pkg_meta" | awk -F'\t' '{ print $2 }')"
    [[ -n "$pkg_name" ]] || continue

    expr="$(derive_nextest_filter "$pkg_root" "$mut_file" || true)"
    [[ -n "$expr" ]] || continue

    p1_scope="full"
    p1_cache_prefix="nxt"
    p1_exec_args=("${EXEC_ARGS[@]+"${EXEC_ARGS[@]}"}")
    if [[ "$HAS_BOTH_LIB_AND_BINS" -eq 1 ]] && is_library_source_file "$pkg_root" "$mut_file"; then
      p1_scope="lib"
      p1_cache_prefix="nxt_lib"
      p1_exec_args=("${P1_LIB_ONLY_EXEC_ARGS[@]+"${P1_LIB_ONLY_EXEC_ARGS[@]}"}")
    fi

    pkg_total_cache="${WORK_DIR}/meta/${p1_cache_prefix}_total_$(sanitize_key_id "$pkg_name")"
    if [[ -f "$pkg_total_cache" ]]; then
      total_tests="$(cat "$pkg_total_cache")"
    else
      total_tests="$(count_nextest_tests "$p1_scope" "$pkg_name")"
      printf '%s\n' "$total_tests" > "$pkg_total_cache"
    fi
    (( total_tests >= p1_min_total_tests )) || continue

    expr_cache="${WORK_DIR}/meta/${p1_cache_prefix}_expr_$(sanitize_key_id "${pkg_name}_${expr}")"
    if [[ -f "$expr_cache" ]]; then
      matched_tests="$(cat "$expr_cache")"
    else
      matched_tests="$(count_nextest_tests "$p1_scope" "$pkg_name" -E "$expr")"
      printf '%s\n' "$matched_tests" > "$expr_cache"
    fi

    # Only run Phase 1 when filter selects 1..(<p1_max_test_ratio%) of the crate's tests.
    if (( matched_tests < 1 || matched_tests * 100 >= total_tests * p1_max_test_ratio )); then
      continue
    fi

    p1_dir="$(mktemp -d "${WORK_DIR}/p1-XXXXXX")"
    mkdir -p "${p1_dir}/mutants.out"
    cp "${WORK_DIR}/exec_out/mutants.out/caught.txt" "${p1_dir}/mutants.out/caught.txt"
    cp "${WORK_DIR}/exec_out/mutants.out/unviable.txt" "${p1_dir}/mutants.out/unviable.txt"

    scope_note=""
    if [[ "$p1_scope" == "lib" ]]; then
      scope_note=" scope=lib-only"
    fi
    echo "[mutants] two-phase P1: pkg=${pkg_name} file=${mut_file} filter='${expr}' (${matched_tests}/${total_tests} tests)${scope_note}"
    p1_rc=0
    run_cargo_mutants_managed cargo mutants --test-tool nextest --iterate -o "$p1_dir" \
      -p "$pkg_name" -f "$mut_file" \
      "${IN_DIFF_ARGS[@]+"${IN_DIFF_ARGS[@]}"}" \
      "${COMMON_TARGET_ARGS[@]+"${COMMON_TARGET_ARGS[@]}"}" \
      "${p1_exec_args[@]+"${p1_exec_args[@]}"}" \
      -- -E "$expr" || p1_rc=$?

    # Harvest ONLY newly caught / unviable mutants (NEVER missed.txt or timeout.txt!).
    if [[ "$p1_rc" -eq 0 || "$p1_rc" -eq 2 || "$p1_rc" -eq 3 ]]; then
      if [[ -s "${p1_dir}/mutants.out/caught.txt" ]]; then
        awk 'FILENAME == ARGV[1] { target[$0]=1; next } NF && ($0 in target)' \
          "${WORK_DIR}/shard_uncached.txt" "${p1_dir}/mutants.out/caught.txt" \
          > "${WORK_DIR}/p1_new_c.txt"
        append_unique_lines "${WORK_DIR}/new_caught.txt" "${WORK_DIR}/p1_new_c.txt"
        append_unique_lines "${WORK_DIR}/exec_out/mutants.out/caught.txt" "${WORK_DIR}/p1_new_c.txt"
      fi
      if [[ -s "${p1_dir}/mutants.out/unviable.txt" ]]; then
        awk 'FILENAME == ARGV[1] { target[$0]=1; next } NF && ($0 in target)' \
          "${WORK_DIR}/shard_uncached.txt" "${p1_dir}/mutants.out/unviable.txt" \
          > "${WORK_DIR}/p1_new_u.txt"
        append_unique_lines "${WORK_DIR}/new_unviable.txt" "${WORK_DIR}/p1_new_u.txt"
        append_unique_lines "${WORK_DIR}/exec_out/mutants.out/unviable.txt" "${WORK_DIR}/p1_new_u.txt"
      fi
    fi
    rm -rf "$p1_dir"
  done < "${WORK_DIR}/shard_files.txt"

  cat "${WORK_DIR}/new_caught.txt" "${WORK_DIR}/new_unviable.txt" > "${WORK_DIR}/p1_done.txt"
  awk 'FILENAME == ARGV[1] { done_set[$0]=1; next } NF && !($0 in done_set)' \
    "${WORK_DIR}/p1_done.txt" "${WORK_DIR}/shard_uncached.txt" > "${WORK_DIR}/remaining.txt"
  P1_C="$(awk 'NF { c++ } END { print c + 0 }' "${WORK_DIR}/new_caught.txt")"
  P1_U="$(awk 'NF { c++ } END { print c + 0 }' "${WORK_DIR}/new_unviable.txt")"
  REM_COUNT="$(awk 'NF { c++ } END { print c + 0 }' "${WORK_DIR}/remaining.txt")"
  echo "[mutants] two-phase: phase1_caught=${P1_C} phase1_unviable=${P1_U} remaining_for_phase2=${REM_COUNT}"
else
  cp "${WORK_DIR}/shard_uncached.txt" "${WORK_DIR}/remaining.txt"
  REM_COUNT="$(awk 'NF { c++ } END { print c + 0 }' "${WORK_DIR}/remaining.txt")"
fi

# --- Phase 2: Full crate suite fallback on remaining survivors ---
FINAL_RC=0
if (( REM_COUNT > 0 )); then
  PHASE2_CMD=(
    cargo mutants
    --test-tool "$EFFECTIVE_TOOL"
    --iterate
    -o "${WORK_DIR}/exec_out"
    "${TARGET_ARGS[@]+"${TARGET_ARGS[@]}"}"
    "${EXEC_ARGS[@]+"${EXEC_ARGS[@]}"}"
  )
  if [[ "${#EXTRA_TEST_ARGS[@]}" -gt 0 ]]; then
    PHASE2_CMD+=(-- "${EXTRA_TEST_ARGS[@]+"${EXTRA_TEST_ARGS[@]}"}")
  fi
  run_cargo_mutants_managed "${PHASE2_CMD[@]}" || FINAL_RC=$?

  if [[ -s "${WORK_DIR}/exec_out/mutants.out/caught.txt" ]]; then
    awk 'FILENAME == ARGV[1] { target[$0]=1; next } NF && ($0 in target)' \
      "${WORK_DIR}/remaining.txt" "${WORK_DIR}/exec_out/mutants.out/caught.txt" \
      > "${WORK_DIR}/p2_new_c.txt"
    append_unique_lines "${WORK_DIR}/new_caught.txt" "${WORK_DIR}/p2_new_c.txt"
  fi
  if [[ -s "${WORK_DIR}/exec_out/mutants.out/unviable.txt" ]]; then
    awk 'FILENAME == ARGV[1] { target[$0]=1; next } NF && ($0 in target)' \
      "${WORK_DIR}/remaining.txt" "${WORK_DIR}/exec_out/mutants.out/unviable.txt" \
      > "${WORK_DIR}/p2_new_u.txt"
    append_unique_lines "${WORK_DIR}/new_unviable.txt" "${WORK_DIR}/p2_new_u.txt"
  fi
fi

# --- Emit newly caught / unviable outcomes (never missed / timeout) ---
emit_outcomes() {
  local outcome="$1"
  local list_file="$2"
  [[ -s "$list_file" ]] || return 0
  awk -F'\t' -v outcome="$outcome" '
    FILENAME == ARGV[1] {
      spec = $4
      key[spec] = $1
      pkg[spec] = $2
      file[spec] = $3
      next
    }
    NF && ($0 in key) {
      print key[$0] "\t" outcome "\t" pkg[$0] "\t" file[$0] "\t" $0
    }
  ' "${WORK_DIR}/mutant_index.tsv" "$list_file"
}

if [[ "$HAS_CACHE" -eq 1 ]]; then
  {
    emit_outcomes "caught" "${WORK_DIR}/new_caught.txt"
    emit_outcomes "unviable" "${WORK_DIR}/new_unviable.txt"
  } > "${WORK_DIR}/emit.tsv"

  if [[ "$BASELINE_MODE" != "skip" || "$FINAL_RC" -eq 0 ]]; then
    if [[ -n "$MUTANT_CACHE_OUT" && -s "${WORK_DIR}/emit.tsv" ]]; then
      cat "${WORK_DIR}/emit.tsv" >> "$MUTANT_CACHE_OUT"
    fi

    if [[ -n "$MUTANT_CACHE_DIR" && -s "${WORK_DIR}/emit.tsv" ]]; then
      while IFS=$'\t' read -r e_key e_out _rest; do
        [[ "$e_key" =~ ^[0-9a-f]{64}$ && ( "$e_out" == "caught" || "$e_out" == "unviable" ) ]] || continue
        subdir="${MUTANT_CACHE_DIR}/${e_key:0:2}"
        mkdir -p "$subdir"
        tmp_entry="$(mktemp "${subdir}/.tmp.XXXXXX")"
        printf '%s\n' "$e_out" > "$tmp_entry"
        mv -f "$tmp_entry" "${subdir}/${e_key}.outcome"
      done < "${WORK_DIR}/emit.tsv"
    fi
  fi
fi

write_outcome_reports

exit "$FINAL_RC"
