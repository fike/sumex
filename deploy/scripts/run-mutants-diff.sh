#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs incremental `cargo mutants --in-diff` over Rust changes in a diff or git working tree.
set -euo pipefail

SUMEX_MUTANTS_HELPER_VERSION="0.3.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIFF_FILE="${SUMEX_DIFF_FILE:-}"
BASE_REF="${SUMEX_DIFF_BASE:-}"
ALLOW_NO_GIT=0
JOBS="${SUMEX_MUTANTS_JOBS:-4}"
TIMEOUT="${SUMEX_MUTANTS_TIMEOUT:-30}"
TEST_TOOL="${SUMEX_MUTANTS_TEST_TOOL:-auto}"
SHARDING="${SUMEX_MUTANTS_SHARDING:-round-robin}"
TWO_PHASE="${SUMEX_MUTANTS_TWO_PHASE:-auto}"
MUTANT_CACHE_DIR="${SUMEX_MUTANT_CACHE_DIR:-}"
BASELINE=""
BUILD_TIMEOUT=""
MIN_MUTANTS_PER_SHARD=""
SHARD=""
PACKAGES=()
CARGO_TEST_ARGS=()
MANIFEST_PATH=""
LIST_ONLY=0
NO_WORKSPACE=0

usage() {
  cat <<'EOF'
Usage: run-mutants-diff.sh|sumex-mutants-diff [OPTIONS]

Runs workspace-wide incremental `cargo mutants --in-diff` against changed Rust files.

Options:
  --diff-file <PATH>      Use pre-generated unified diff file (overrides git diff)
  --base <REV>            Compare against explicit git base revision (default: origin/main, main, or HEAD~1)
  --allow-no-git          Exit 0 with a notice when .git metadata is absent (e.g. VirtualWorkspace)
  --jobs, -j <N>          Parallel cargo-mutants worker jobs (default: 4)
  --timeout <SECS>        Per-mutant timeout in seconds (default: 30)
  --test-tool <MODE>      Test runner mode: auto, cargo, or nextest (default: auto)
  --sharding <MODE>       Sharding strategy: round-robin or slice (default: round-robin)
  --two-phase <MODE>      Two-phase nextest pre-filter: auto, on, or off (default: auto)
  --mutant-cache-dir <DIR>
                          Local per-mutant CAS outcome cache directory (or SUMEX_MUTANT_CACHE_DIR)
  --baseline <MODE>       Baseline strategy passed to cargo mutants (run or skip)
  --build-timeout <SECS>  Per-mutant build timeout in seconds passed to cargo mutants
  --min-mutants-per-shard <N>
                          Collapse --shard K/N when total diff mutants is small (default: 8)
  --shard <K/N>           Run only shard K of N (passed through to cargo mutants)
  --package, -p <CRATE>   Limit mutation testing to specific package (repeatable)
  --cargo-test-arg <ARG>  Pass an extra argument to cargo test/nextest (repeatable)
  --manifest-path <PATH>  Path to Cargo.toml (implies no --workspace flag)
  --list-only             List mutants matched by the diff without running tests
  --version               Print helper version and exit
  -h, --help              Show this help message
EOF
}

require_arg() {
  if [[ "$2" -lt 2 ]]; then
    echo "error: ${1} requires an argument" >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --diff-file)
      require_arg "$1" "$#"
      DIFF_FILE="$2"
      shift 2
      ;;
    --diff-file=*)
      DIFF_FILE="${1#--diff-file=}"
      shift
      ;;
    --base)
      require_arg "$1" "$#"
      BASE_REF="$2"
      shift 2
      ;;
    --base=*)
      BASE_REF="${1#--base=}"
      shift
      ;;
    --allow-no-git)
      ALLOW_NO_GIT=1
      shift
      ;;
    --jobs|-j)
      require_arg "$1" "$#"
      JOBS="$2"
      shift 2
      ;;
    --jobs=*)
      JOBS="${1#--jobs=}"
      shift
      ;;
    -j[0-9]*)
      JOBS="${1#-j}"
      shift
      ;;
    --timeout)
      require_arg "$1" "$#"
      TIMEOUT="$2"
      shift 2
      ;;
    --timeout=*)
      TIMEOUT="${1#--timeout=}"
      shift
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
      shift 2
      ;;
    --sharding=*)
      SHARDING="${1#--sharding=}"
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
    --version)
      echo "sumex-mutants-diff ${SUMEX_MUTANTS_HELPER_VERSION}"
      exit 0
      ;;
    --baseline)
      require_arg "$1" "$#"
      BASELINE="$2"
      shift 2
      ;;
    --baseline=*)
      BASELINE="${1#--baseline=}"
      shift
      ;;
    --build-timeout)
      require_arg "$1" "$#"
      BUILD_TIMEOUT="$2"
      shift 2
      ;;
    --build-timeout=*)
      BUILD_TIMEOUT="${1#--build-timeout=}"
      shift
      ;;
    --min-mutants-per-shard)
      require_arg "$1" "$#"
      MIN_MUTANTS_PER_SHARD="$2"
      shift 2
      ;;
    --min-mutants-per-shard=*)
      MIN_MUTANTS_PER_SHARD="${1#--min-mutants-per-shard=}"
      shift
      ;;
    --shard)
      require_arg "$1" "$#"
      SHARD="$2"
      shift 2
      ;;
    --shard=*)
      SHARD="${1#--shard=}"
      shift
      ;;
    --package|-p)
      require_arg "$1" "$#"
      PACKAGES+=("$2")
      NO_WORKSPACE=1
      shift 2
      ;;
    --cargo-test-arg)
      require_arg "$1" "$#"
      CARGO_TEST_ARGS+=("$2")
      shift 2
      ;;
    --cargo-test-arg=*)
      CARGO_TEST_ARGS+=("${1#--cargo-test-arg=}")
      shift
      ;;
    --manifest-path)
      require_arg "$1" "$#"
      MANIFEST_PATH="$2"
      NO_WORKSPACE=1
      shift 2
      ;;
    --manifest-path=*)
      MANIFEST_PATH="${1#--manifest-path=}"
      NO_WORKSPACE=1
      shift
      ;;
    --list-only)
      LIST_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$SHARDING" != "round-robin" && "$SHARDING" != "slice" ]]; then
  echo "error: invalid --sharding value '${SHARDING}' (expected round-robin or slice)" >&2
  exit 1
fi

if [[ "$TWO_PHASE" != "auto" && "$TWO_PHASE" != "on" && "$TWO_PHASE" != "off" ]]; then
  echo "error: invalid --two-phase value '${TWO_PHASE}' (expected auto, on, or off)" >&2
  exit 1
fi

if [[ -n "$BASELINE" && "$BASELINE" != "run" && "$BASELINE" != "skip" ]]; then
  echo "error: invalid --baseline value '${BASELINE}' (expected run or skip)" >&2
  exit 1
fi

if [[ -n "$BUILD_TIMEOUT" && ! "$BUILD_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: invalid --build-timeout value '${BUILD_TIMEOUT}' (expected positive integer)" >&2
  exit 1
fi

EFFECTIVE_MIN_PER_SHARD="${MIN_MUTANTS_PER_SHARD:-${SUMEX_MUTANTS_MIN_PER_SHARD:-8}}"
if [[ ! "$EFFECTIVE_MIN_PER_SHARD" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: invalid --min-mutants-per-shard / SUMEX_MUTANTS_MIN_PER_SHARD value '${EFFECTIVE_MIN_PER_SHARD}' (expected positive integer)" >&2
  exit 1
fi

if [[ -n "$SHARD" ]]; then
  if [[ ! "$SHARD" =~ ^[0-9]+/[1-9][0-9]*$ ]]; then
    echo "error: invalid --shard value '${SHARD}' (expected K/N)" >&2
    exit 1
  fi
  SHARD_K=$((10#${SHARD%/*}))
  SHARD_N=$((10#${SHARD#*/}))
  if (( SHARD_K >= SHARD_N )); then
    echo "error: invalid --shard value '${SHARD}' (expected K < N)" >&2
    exit 1
  fi
fi

if [[ -n "$BASE_REF" && "$BASE_REF" == -* ]]; then
  echo "error: invalid --base value '${BASE_REF}' (must not start with '-')" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

DIFF_SOURCE="git"
if [[ -n "$DIFF_FILE" ]]; then
  if [[ ! -e "$DIFF_FILE" ]]; then
    echo "error: diff file not found: ${DIFF_FILE}" >&2
    exit 1
  fi
  if [[ -d "$DIFF_FILE" ]]; then
    echo "error: diff file is a directory: ${DIFF_FILE}" >&2
    exit 1
  fi
  if [[ -f "$DIFF_FILE" ]]; then
    EFFECTIVE_DIFF="$DIFF_FILE"
  else
    EFFECTIVE_DIFF="${TMP_DIR}/input.diff"
    cat "$DIFF_FILE" > "$EFFECTIVE_DIFF"
  fi
  DIFF_SOURCE="diff-file"
else
  if ! command -v git >/dev/null 2>&1 || ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    if [[ "$ALLOW_NO_GIT" -eq 1 ]]; then
      echo "[mutants-diff] No .git worktree and no --diff-file provided; skipping incremental mutation diff check."
      exit 0
    fi
    echo "error: not inside a git worktree and no --diff-file / SUMEX_DIFF_FILE provided" >&2
    exit 1
  fi

  EFFECTIVE_DIFF="${TMP_DIR}/changes.diff"
  if [[ -z "$BASE_REF" ]]; then
    if git rev-parse --verify origin/main >/dev/null 2>&1; then
      BASE_REF="origin/main"
    elif git rev-parse --verify main >/dev/null 2>&1 && [[ "$(git branch --show-current)" != "main" ]]; then
      BASE_REF="main"
    elif git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
      BASE_REF="HEAD~1"
    fi
  fi

  : > "$EFFECTIVE_DIFF"
  if [[ -n "$BASE_REF" ]] && git merge-base "$BASE_REF" HEAD >/dev/null 2>&1; then
    git diff --no-ext-diff --unified=3 "$(git merge-base "$BASE_REF" HEAD)" -- > "$EFFECTIVE_DIFF"
  elif [[ -n "$BASE_REF" ]]; then
    git diff --no-ext-diff --unified=3 "${BASE_REF}..HEAD" -- > "$EFFECTIVE_DIFF"
    git diff --no-ext-diff --unified=3 HEAD -- >> "$EFFECTIVE_DIFF"
  else
    git diff --no-ext-diff --unified=3 HEAD -- >> "$EFFECTIVE_DIFF"
  fi
fi

if [[ ! -s "$EFFECTIVE_DIFF" ]]; then
  echo "[mutants-diff] Empty diff; skipping cargo mutants --in-diff."
  exit 0
fi

if ! awk '{ sub(/\r$/, "") } /^\+\+\+ .+\.rs"?(\t|$)/ { found = 1; exit } END { exit !found }' "$EFFECTIVE_DIFF"; then
  echo "[mutants-diff] No Rust source changes in diff; skipping cargo mutants --in-diff."
  exit 0
fi

command -v cargo-mutants >/dev/null 2>&1 || cargo mutants --version >/dev/null 2>&1 || {
  echo "error: cargo-mutants binary is not installed" >&2
  exit 1
}

resolve_mutants_runner() {
  if [[ -x "${SCRIPT_DIR}/run-mutants.sh" ]]; then
    printf '%s\n' "${SCRIPT_DIR}/run-mutants.sh"
    return 0
  fi
  if [[ -x "${SCRIPT_DIR}/sumex-mutants" ]]; then
    printf '%s\n' "${SCRIPT_DIR}/sumex-mutants"
    return 0
  fi
  if command -v sumex-mutants >/dev/null 2>&1; then
    command -v sumex-mutants
    return 0
  fi
  echo "error: companion runner (run-mutants.sh or sumex-mutants) not found" >&2
  exit 1
}

MUTANTS_RUNNER="$(resolve_mutants_runner)"
EFFECTIVE_SHARD="$SHARD"
if [[ "$LIST_ONLY" -eq 0 ]]; then
  LIST_CMD=(mutants --no-shuffle --in-diff "$EFFECTIVE_DIFF" --list)
  if [[ -n "$MANIFEST_PATH" ]]; then
    LIST_CMD+=(--manifest-path "$MANIFEST_PATH")
  fi
  if [[ "$NO_WORKSPACE" -eq 0 ]]; then
    LIST_CMD+=(--workspace)
  else
    for pkg in "${PACKAGES[@]+"${PACKAGES[@]}"}"; do
      LIST_CMD+=(-p "$pkg")
    done
  fi
  LIST_OUTPUT="$(cargo "${LIST_CMD[@]}")"
  TOTAL_MUTANTS="$(printf '%s\n' "$LIST_OUTPUT" | awk 'NF { c++ } END { print c + 0 }')"
  if (( TOTAL_MUTANTS == 0 )); then
    echo "[mutants-diff] Diff matches 0 mutants; skipping cargo mutants."
    exit 0
  fi

  EFFECTIVE_MUTANTS="$TOTAL_MUTANTS"
  if [[ -n "${SUMEX_MUTANT_CACHE_SEED:-}" || -n "$MUTANT_CACHE_DIR" ]]; then
    UNCACHED_CMD=("$MUTANTS_RUNNER" --list-uncached --in-diff "$EFFECTIVE_DIFF")
    if [[ -n "$MANIFEST_PATH" ]]; then
      UNCACHED_CMD+=(--manifest-path "$MANIFEST_PATH")
    fi
    if [[ "$NO_WORKSPACE" -eq 0 ]]; then
      UNCACHED_CMD+=(--workspace)
    else
      for pkg in "${PACKAGES[@]+"${PACKAGES[@]}"}"; do
        UNCACHED_CMD+=(-p "$pkg")
      done
    fi
    for arg in "${CARGO_TEST_ARGS[@]+"${CARGO_TEST_ARGS[@]}"}"; do
      UNCACHED_CMD+=(--cargo-test-arg="$arg")
    done
    if [[ -n "$MUTANT_CACHE_DIR" ]]; then
      UNCACHED_CMD+=(--mutant-cache-dir "$MUTANT_CACHE_DIR")
    fi
    UNCACHED_OUTPUT="$("${UNCACHED_CMD[@]}")"
    EFFECTIVE_MUTANTS="$(printf '%s\n' "$UNCACHED_OUTPUT" | awk 'NF { c++ } END { print c + 0 }')"
    if (( EFFECTIVE_MUTANTS == 0 )); then
      echo "[mutants-diff] All ${TOTAL_MUTANTS} diff mutant(s) hit per-mutant CAS cache; skipping cargo mutants."
      exit 0
    fi
  fi

  if [[ -n "$SHARD" ]]; then
    SHARD_K=$((10#${SHARD%/*}))
    SHARD_N=$((10#${SHARD#*/}))
    ACTIVE_SHARDS=$(( (EFFECTIVE_MUTANTS + EFFECTIVE_MIN_PER_SHARD - 1) / EFFECTIVE_MIN_PER_SHARD ))
    if (( ACTIVE_SHARDS < 1 )); then
      ACTIVE_SHARDS=1
    fi
    if (( ACTIVE_SHARDS > SHARD_N )); then
      ACTIVE_SHARDS="$SHARD_N"
    fi
    if (( SHARD_K >= ACTIVE_SHARDS )); then
      echo "[mutants-diff] Collapsing ${EFFECTIVE_MUTANTS} mutant(s) into ${ACTIVE_SHARDS} active shard(s) (min=${EFFECTIVE_MIN_PER_SHARD}); shard ${SHARD} skipped."
      exit 0
    fi
    EFFECTIVE_SHARD="${SHARD_K}/${ACTIVE_SHARDS}"
    if [[ "$EFFECTIVE_SHARD" != "$SHARD" ]]; then
      echo "[mutants-diff] Collapsing ${EFFECTIVE_MUTANTS} mutant(s) into ${ACTIVE_SHARDS} active shard(s) (min=${EFFECTIVE_MIN_PER_SHARD}); remapping shard ${SHARD} -> ${EFFECTIVE_SHARD}."
    fi
  fi
fi

CMD=(
  "$MUTANTS_RUNNER"
  --test-tool "$TEST_TOOL"
  --two-phase "$TWO_PHASE"
  --no-shuffle
  -j "$JOBS"
  --timeout "$TIMEOUT"
  --in-diff "$EFFECTIVE_DIFF"
)

if [[ -n "$MUTANT_CACHE_DIR" ]]; then
  CMD+=(--mutant-cache-dir "$MUTANT_CACHE_DIR")
fi

if [[ -n "$BASELINE" ]]; then
  CMD+=(--baseline "$BASELINE")
fi

if [[ -n "$BUILD_TIMEOUT" ]]; then
  CMD+=(--build-timeout "$BUILD_TIMEOUT")
fi

if [[ -n "$MANIFEST_PATH" ]]; then
  CMD+=(--manifest-path "$MANIFEST_PATH")
fi

if [[ "$NO_WORKSPACE" -eq 0 ]]; then
  CMD+=(--workspace)
else
  for pkg in "${PACKAGES[@]+"${PACKAGES[@]}"}"; do
    CMD+=(-p "$pkg")
  done
fi

if [[ "$LIST_ONLY" -eq 1 ]]; then
  CMD+=(--list)
fi

if [[ -n "$EFFECTIVE_SHARD" ]]; then
  CMD+=(--sharding "$SHARDING" --shard "$EFFECTIVE_SHARD")
fi

for arg in "${CARGO_TEST_ARGS[@]+"${CARGO_TEST_ARGS[@]}"}"; do
  CMD+=(--cargo-test-arg="$arg")
done

echo "[mutants-diff] Running diff mutants (source=${DIFF_SOURCE})."
"${CMD[@]}"
