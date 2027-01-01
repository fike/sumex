#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs incremental `cargo mutants --in-diff` over Rust changes in a diff or git working tree.
set -euo pipefail

SUMEX_MUTANTS_HELPER_VERSION="0.2.0"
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
COVERAGE_FILE="${SUMEX_MUTANTS_COVERAGE:-}"
BASELINE_FILE="${SUMEX_MUTANTS_BASELINE_FILE:-}"
UPDATE_BASELINE=0
BASELINE=""
BUILD_TIMEOUT=""
MIN_MUTANTS_PER_SHARD=""
SHARD=""
PACKAGES=()
FILES=()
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
  --coverage <PATH>       Optional LCOV or llvm-cov JSON line-coverage report to skip uncovered diff lines (or SUMEX_MUTANTS_COVERAGE)
  --baseline-file <PATH>  Optional versioned JSON mutation baseline ratchet file (or SUMEX_MUTANTS_BASELINE_FILE)
  --update-baseline       Opt-in: atomically tighten/bootstrap --baseline-file on a passing run
  --baseline <MODE>       Baseline strategy passed to cargo mutants (run or skip)
  --build-timeout <SECS>  Per-mutant build timeout in seconds passed to cargo mutants
  --min-mutants-per-shard <N>
                          Collapse --shard K/N when total diff mutants is small (default: 8)
  --shard <K/N>           Run only shard K of N (passed through to cargo mutants)
  --package, -p <CRATE>   Limit mutation testing to specific package (repeatable)
  --file, -f <GLOB>       Limit mutation testing to matching file globs (repeatable)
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
    --coverage)
      require_arg "$1" "$#"
      COVERAGE_FILE="$2"
      shift 2
      ;;
    --coverage=*)
      COVERAGE_FILE="${1#--coverage=}"
      shift
      ;;
    --baseline-file)
      require_arg "$1" "$#"
      BASELINE_FILE="$2"
      shift 2
      ;;
    --baseline-file=*)
      BASELINE_FILE="${1#--baseline-file=}"
      shift
      ;;
    --update-baseline)
      UPDATE_BASELINE=1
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
    --file|-f)
      require_arg "$1" "$#"
      if [[ -z "$2" ]]; then
        echo "error: ${1} requires a non-empty glob" >&2
        exit 1
      fi
      FILES+=("$2")
      shift 2
      ;;
    --file=*)
      _fval="${1#--file=}"
      if [[ -z "$_fval" ]]; then
        echo "error: --file requires a non-empty glob" >&2
        exit 1
      fi
      FILES+=("$_fval")
      shift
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

if [[ "$UPDATE_BASELINE" -eq 1 && -z "$BASELINE_FILE" ]]; then
  echo "error: --update-baseline requires --baseline-file" >&2
  exit 1
fi

if [[ -n "$BASELINE_FILE" && -n "$SHARD" ]]; then
  echo "error: --baseline-file cannot be combined with --shard (baseline checks require unsharded or aggregated outcomes)" >&2
  exit 1
fi

if [[ "$UPDATE_BASELINE" -eq 1 && -n "$SHARD" ]]; then
  echo "error: --update-baseline cannot be combined with --shard" >&2
  exit 1
fi

if [[ -n "$BASELINE_FILE" ]]; then
  if [[ -d "$BASELINE_FILE" ]]; then
    echo "error: baseline file is a directory: ${BASELINE_FILE}" >&2
    exit 1
  fi
  if [[ ! -e "$BASELINE_FILE" && "$UPDATE_BASELINE" -eq 0 ]]; then
    echo "error: baseline file not found: ${BASELINE_FILE}" >&2
    exit 1
  fi
fi

if [[ -n "$COVERAGE_FILE" ]]; then
  if [[ ! -e "$COVERAGE_FILE" ]]; then
    echo "error: coverage file not found: ${COVERAGE_FILE}" >&2
    exit 1
  fi
  if [[ -d "$COVERAGE_FILE" ]]; then
    echo "error: coverage file is a directory: ${COVERAGE_FILE}" >&2
    exit 1
  fi
fi

TMP_DIR="$(mktemp -d)"
ACTIVE_RUNNER_PID=""
SIGNAL_HANDLED=0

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

# shellcheck disable=SC2329
terminate_active_runner() {
  local pid="${ACTIVE_RUNNER_PID:-}"
  local snap1="" snap2="" i
  [[ -n "$pid" ]] || return 0
  snap1="$(collect_descendant_tree_linux "$pid" || true)"
  kill -TERM "$pid" 2>/dev/null || true
  for ((i = 0; i < 30; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  snap2="$(collect_descendant_tree_linux "$pid" || true)"
  kill -KILL "$pid" 2>/dev/null || true
  kill_descendant_tree_from_snapshot "$snap1" KILL
  kill_descendant_tree_from_snapshot "$snap2" KILL
  wait "$pid" 2>/dev/null || true
  ACTIVE_RUNNER_PID=""
}

run_managed_runner() {
  local rc=0
  "$@" &
  ACTIVE_RUNNER_PID=$!
  if wait "$ACTIVE_RUNNER_PID"; then
    rc=0
  else
    rc=$?
  fi
  ACTIVE_RUNNER_PID=""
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
  if [[ -n "${TMP_DIR:-}" && -d "${TMP_DIR:-}" ]]; then
    chmod -R u+w "${TMP_DIR}" 2>/dev/null || true
    rm -rf "${TMP_DIR}" 2>/dev/null || true
  fi
  cleanup_sumex_stale_overlays
}
trap cleanup EXIT
# shellcheck disable=SC2329
handle_signal() {
  local exit_code="$1"
  if [[ "$SIGNAL_HANDLED" -eq 1 ]]; then
    return 0
  fi
  SIGNAL_HANDLED=1
  trap - INT TERM EXIT
  terminate_active_runner
  cleanup
  exit "$exit_code"
}
trap 'handle_signal 130' INT
trap 'handle_signal 143' TERM

EFFECTIVE_COVERAGE=""
if [[ -n "$COVERAGE_FILE" ]]; then
  if [[ -f "$COVERAGE_FILE" ]]; then
    EFFECTIVE_COVERAGE="$COVERAGE_FILE"
  else
    EFFECTIVE_COVERAGE="${TMP_DIR}/coverage.input"
    cat "$COVERAGE_FILE" > "$EFFECTIVE_COVERAGE"
  fi
  if [[ ! -s "$EFFECTIVE_COVERAGE" ]]; then
    echo "error: coverage file is empty: ${COVERAGE_FILE}" >&2
    exit 1
  fi
fi

# --- Pure POSIX awk helpers (gawk & mawk compatible; zero python3 / jq) ---

parse_and_validate_baseline_json() {
  local in_file="$1"
  local out_tsv="$2"
  awk -v out_tsv="$out_tsv" '
    function init_reader() {
      eof = 0
      line = ""
      pos = 1
      len = 0
      has_pb = 0
      pb = ""
    }
    function next_ch(   ch) {
      if (has_pb) {
        has_pb = 0
        return pb
      }
      while (pos > len) {
        if ((getline line) <= 0) {
          eof = 1
          return ""
        }
        pos = 1
        len = length(line)
        line = line "\n"
        len++
      }
      ch = substr(line, pos, 1)
      pos++
      return ch
    }
    function unread_ch(ch) {
      if (ch != "") {
        pb = ch
        has_pb = 1
      }
    }
    function fail(msg) {
      print "error: invalid baseline JSON: " msg > "/dev/stderr"
      exit 1
    }
    function read_str(   ch, esc, s, i, hx) {
      s = ""
      while (1) {
        ch = next_ch()
        if (eof) fail("unterminated string")
        if (ch == "\"") return s
        if (ch == "\\") {
          esc = next_ch()
          if (eof) fail("unterminated escape")
          if (esc == "\"" || esc == "\\" || esc == "/") s = s esc
          else if (esc == "t") s = s "\t"
          else if (esc == "n") s = s "\n"
          else if (esc == "r") s = s "\r"
          else if (esc == "b") s = s "\b"
          else if (esc == "f") s = s "\f"
          else if (esc == "u") {
            hx = ""
            for (i = 0; i < 4; i++) {
              ch = next_ch()
              if (eof || ch !~ /^[0-9A-Fa-f]$/) fail("invalid unicode escape")
              hx = hx ch
            }
            s = s "\\u" hx
          } else fail("unknown escape \\" esc)
        } else {
          if (ch == "\n" || ch == "\r") fail("unescaped newline in string")
          s = s ch
        }
      }
    }
    function next_tok(   ch, buf) {
      while (1) {
        ch = next_ch()
        if (eof) { tok_type = "EOF"; tok_val = ""; return }
        if (ch ~ /^[ \t\r\n]$/) continue
        if (ch == "{" || ch == "}" || ch == ":" || ch == ",") {
          tok_type = ch; tok_val = ch; return
        }
        if (ch == "\"") {
          tok_type = "STR"; tok_val = read_str(); return
        }
        if (ch ~ /^[-0-9]$/) {
          buf = ch
          while (1) {
            ch = next_ch()
            if (eof) break
            if (ch ~ /^[0-9.eE+-]$/) buf = buf ch
            else { unread_ch(ch); break }
          }
          if (buf !~ /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$/) {
            fail("invalid number " buf)
          }
          tok_type = "NUM"; tok_val = buf; return
        }
        fail("unexpected character " ch)
      }
    }
    function expect(t) {
      if (tok_type != t) fail("expected " t " got " tok_type)
    }
    function parse_section(kind,   key, ek, has_mm, has_ms, mm, ms, seen_entry, seen_ek, first_k, first_e) {
      expect("{")
      next_tok()
      if (tok_type == "}") { next_tok(); return }
      first_k = 1
      while (1) {
        if (!first_k) {
          expect(",")
          next_tok()
        }
        first_k = 0
        expect("STR")
        key = tok_val
        if (key == "" || index(key, "\t") > 0 || index(key, "\n") > 0 || index(key, "\r") > 0) {
          fail("invalid " kind " key")
        }
        if ((kind SUBSEP key) in seen_entry) {
          fail("duplicate " kind " key: " key)
        }
        seen_entry[kind SUBSEP key] = 1
        next_tok()
        expect(":")
        next_tok()
        expect("{")
        next_tok()
        has_mm = 0; has_ms = 0; mm = "-"; ms = "-"
        if (tok_type != "}") {
          first_e = 1
          while (1) {
            if (!first_e) {
              expect(",")
              next_tok()
            }
            first_e = 0
            expect("STR")
            ek = tok_val
            if ((kind SUBSEP key SUBSEP ek) in seen_ek) {
              fail("duplicate entry key " ek " for " key)
            }
            seen_ek[kind SUBSEP key SUBSEP ek] = 1
            next_tok()
            expect(":")
            next_tok()
            expect("NUM")
            if (ek == "max_missed") {
              if (tok_val !~ /^(0|[1-9][0-9]*)$/) {
                fail("max_missed must be a non-negative integer for " key)
              }
              has_mm = 1
              mm = tok_val + 0
            } else if (ek == "min_score") {
              if ((tok_val + 0) < 0 || (tok_val + 0) > 100) {
                fail("min_score must be within [0, 100] for " key)
              }
              has_ms = 1
              ms = tok_val
            } else {
              fail("unknown entry key: " ek)
            }
            next_tok()
            if (tok_type == "}") break
          }
        }
        if (!has_mm && !has_ms) {
          fail("entry for " key " must define max_missed and/or min_score")
        }
        print kind "\t" key "\t" mm "\t" ms > out_tsv
        next_tok()
        if (tok_type == "}") break
      }
      next_tok()
    }
    BEGIN {
      init_reader()
      next_tok()
      expect("{")
      next_tok()
      has_ver = 0
      if (tok_type != "}") {
        first_top = 1
        while (1) {
          if (!first_top) {
            expect(",")
            next_tok()
          }
          first_top = 0
          expect("STR")
          tk = tok_val
          if (tk in seen_top) fail("duplicate top-level key: " tk)
          seen_top[tk] = 1
          next_tok()
          expect(":")
          next_tok()
          if (tk == "version") {
            expect("NUM")
            if (tok_val != "1") fail("unsupported baseline version: " tok_val " (expected 1)")
            has_ver = 1
            next_tok()
          } else if (tk == "packages") {
            parse_section("pkg")
          } else if (tk == "files") {
            parse_section("file")
          } else {
            fail("unknown top-level key: " tk)
          }
          if (tok_type == "}") break
        }
      }
      if (!has_ver) fail("missing required version field")
      next_tok()
      if (tok_type != "EOF") fail("trailing content after JSON object")
      close(out_tsv)
    }
  ' < "$in_file"
}

parse_mutants_list_json() {
  local in_file="$1"
  local out_tsv="$2"
  awk -v out_tsv="$out_tsv" '
    function init_reader() {
      eof = 0
      line = ""
      pos = 1
      len = 0
      has_pb = 0
      pb = ""
    }
    function next_ch(   ch) {
      if (has_pb) {
        has_pb = 0
        return pb
      }
      while (pos > len) {
        if ((getline line) <= 0) {
          eof = 1
          return ""
        }
        pos = 1
        len = length(line)
        line = line "\n"
        len++
      }
      ch = substr(line, pos, 1)
      pos++
      return ch
    }
    function unread_ch(ch) {
      if (ch != "") {
        pb = ch
        has_pb = 1
      }
    }
    function fail(msg) {
      print "error: failed to parse cargo mutants --list --json: " msg > "/dev/stderr"
      exit 1
    }
    function read_str(   ch, esc, s, i, hx) {
      s = ""
      while (1) {
        ch = next_ch()
        if (eof) fail("unterminated string")
        if (ch == "\"") return s
        if (ch == "\\") {
          esc = next_ch()
          if (eof) fail("unterminated escape")
          if (esc == "\"" || esc == "\\" || esc == "/") s = s esc
          else if (esc == "t") s = s " "
          else if (esc == "n" || esc == "r") s = s " "
          else if (esc == "b" || esc == "f") s = s ""
          else if (esc == "u") {
            hx = ""
            for (i = 0; i < 4; i++) {
              ch = next_ch()
              if (eof) fail("truncated unicode escape")
              hx = hx ch
            }
            s = s "\\u" hx
          } else s = s esc
        } else {
          s = s ch
        }
      }
    }
    function next_tok(   ch, buf) {
      while (1) {
        ch = next_ch()
        if (eof) { tok_type = "EOF"; tok_val = ""; return }
        if (ch ~ /^[ \t\r\n]$/) continue
        if (ch == "{" || ch == "}" || ch == "[" || ch == "]" || ch == ":" || ch == ",") {
          tok_type = ch; tok_val = ch; return
        }
        if (ch == "\"") {
          tok_type = "STR"; tok_val = read_str(); return
        }
        if (ch ~ /^[-0-9]$/) {
          buf = ch
          while (1) {
            ch = next_ch()
            if (eof) break
            if (ch ~ /^[0-9.eE+-]$/) buf = buf ch
            else { unread_ch(ch); break }
          }
          tok_type = "NUM"; tok_val = buf; return
        }
        if (ch == "t" || ch == "f" || ch == "n") {
          buf = ch
          while (1) {
            ch = next_ch()
            if (eof) break
            if (ch ~ /^[a-z]$/) buf = buf ch
            else { unread_ch(ch); break }
          }
          tok_type = "LIT"; tok_val = buf; return
        }
        fail("unexpected character " ch)
      }
    }
    function skip_val(   depth) {
      if (tok_type == "{") {
        depth = 1
        while (depth > 0) {
          next_tok()
          if (eof) fail("unterminated object")
          if (tok_type == "{") depth++
          else if (tok_type == "}") depth--
        }
        next_tok()
      } else if (tok_type == "[") {
        depth = 1
        while (depth > 0) {
          next_tok()
          if (eof) fail("unterminated array")
          if (tok_type == "[") depth++
          else if (tok_type == "]") depth--
        }
        next_tok()
      } else if (tok_type == "STR" || tok_type == "NUM" || tok_type == "LIT") {
        next_tok()
      } else {
        fail("unexpected token " tok_type)
      }
    }
    function parse_line_obj(   k, ln) {
      if (tok_type != "{") fail("expected { for span endpoint")
      next_tok()
      ln = 0
      if (tok_type != "}") {
        while (1) {
          if (tok_type != "STR") fail("expected key in span endpoint")
          k = tok_val
          next_tok()
          if (tok_type != ":") fail("expected : in span endpoint")
          next_tok()
          if (k == "line") {
            if (tok_type != "NUM") fail("expected numeric line")
            ln = tok_val + 0
            next_tok()
          } else {
            skip_val()
          }
          if (tok_type == "}") break
          if (tok_type != ",") fail("expected , or } in span endpoint")
          next_tok()
        }
      }
      next_tok()
      return ln
    }
    function parse_span_obj(   k) {
      if (tok_type != "{") fail("expected { for span")
      next_tok()
      if (tok_type != "}") {
        while (1) {
          if (tok_type != "STR") fail("expected key in span")
          k = tok_val
          next_tok()
          if (tok_type != ":") fail("expected : in span")
          next_tok()
          if (k == "start") {
            m_start = parse_line_obj()
          } else if (k == "end") {
            m_end = parse_line_obj()
          } else {
            skip_val()
          }
          if (tok_type == "}") break
          if (tok_type != ",") fail("expected , or } in span")
          next_tok()
        }
      }
      next_tok()
    }
    function parse_mutant_obj(   k) {
      if (tok_type != "{") fail("expected { for mutant entry")
      next_tok()
      m_name = ""; m_pkg = ""; m_file = ""; m_start = 0; m_end = 0
      if (tok_type != "}") {
        while (1) {
          if (tok_type != "STR") fail("expected key in mutant entry")
          k = tok_val
          next_tok()
          if (tok_type != ":") fail("expected : in mutant entry")
          next_tok()
          if (k == "name") {
            if (tok_type != "STR") fail("expected string name")
            m_name = tok_val; next_tok()
          } else if (k == "package") {
            if (tok_type != "STR") fail("expected string package")
            m_pkg = tok_val; next_tok()
          } else if (k == "file") {
            if (tok_type != "STR") fail("expected string file")
            m_file = tok_val; next_tok()
          } else if (k == "span") {
            parse_span_obj()
          } else {
            skip_val()
          }
          if (tok_type == "}") break
          if (tok_type != ",") fail("expected , or } in mutant entry")
          next_tok()
        }
      }
      next_tok()
      if (m_name == "" || m_file == "" || m_start < 1) {
        fail("mutant entry missing name, file, or valid span.start.line")
      }
      if (m_end < m_start) m_end = m_start
      gsub(/\t/, " ", m_name)
      gsub(/\\/, "/", m_file)
      sub(/^\.\//, "", m_file)
      print m_name "\t" m_pkg "\t" m_file "\t" m_start "\t" m_end > out_tsv
    }
    BEGIN {
      init_reader()
      next_tok()
      if (tok_type != "[") fail("expected JSON array")
      next_tok()
      if (tok_type != "]") {
        while (1) {
          parse_mutant_obj()
          if (tok_type == "]") break
          if (tok_type != ",") fail("expected , or ] in mutant array")
          next_tok()
        }
      }
      next_tok()
      if (tok_type != "EOF") fail("trailing content after JSON array")
      close(out_tsv)
    }
  ' < "$in_file"
}

parse_coverage_report() {
  local in_file="$1"
  local out_lines="$2"
  local out_files="$3"
  local prefixes="$4"

  local first_char
  first_char="$(awk '{
    s = $0
    sub(/^[ \t\r]+/, "", s)
    if (length(s) > 0) {
      print substr(s, 1, 1)
      exit
    }
  }' "$in_file")"

  if [[ "$first_char" == "{" ]]; then
    COV_FORMAT="llvm-cov-json"
    awk -v out_lines="$out_lines" -v out_files="$out_files" -v prefixes="$prefixes" '
      function init_reader() {
        eof = 0
        line = ""
        pos = 1
        len = 0
        has_pb = 0
        pb = ""
      }
      function next_ch(   ch) {
        if (has_pb) {
          has_pb = 0
          return pb
        }
        while (pos > len) {
          if ((getline line) <= 0) {
            eof = 1
            return ""
          }
          pos = 1
          len = length(line)
          line = line "\n"
          len++
        }
        ch = substr(line, pos, 1)
        pos++
        return ch
      }
      function unread_ch(ch) {
        if (ch != "") {
          pb = ch
          has_pb = 1
        }
      }
      function fail(msg) {
        print "error: invalid llvm-cov JSON coverage report: " msg > "/dev/stderr"
        exit 1
      }
      function read_str(   ch, esc, s, i, hx) {
        s = ""
        while (1) {
          ch = next_ch()
          if (eof) fail("unterminated string")
          if (ch == "\"") return s
          if (ch == "\\") {
            esc = next_ch()
            if (eof) fail("unterminated escape")
            if (esc == "\"" || esc == "\\" || esc == "/") s = s esc
            else if (esc == "t") s = s "\t"
            else if (esc == "n") s = s "\n"
            else if (esc == "r") s = s "\r"
            else if (esc == "b") s = s "\b"
            else if (esc == "f") s = s "\f"
            else if (esc == "u") {
              hx = ""
              for (i = 0; i < 4; i++) {
                ch = next_ch()
                if (eof || ch !~ /^[0-9A-Fa-f]$/) fail("invalid unicode escape")
                hx = hx ch
              }
              s = s "\\u" hx
            } else fail("unknown escape \\" esc)
          } else {
            s = s ch
          }
        }
      }
      function next_tok(   ch, buf) {
        while (1) {
          ch = next_ch()
          if (eof) { tok_type = "EOF"; tok_val = ""; return }
          if (ch ~ /^[ \t\r\n]$/) continue
          if (ch == "{" || ch == "}" || ch == "[" || ch == "]" || ch == ":" || ch == ",") {
            tok_type = ch; tok_val = ch; return
          }
          if (ch == "\"") {
            tok_type = "STR"; tok_val = read_str(); return
          }
          if (ch ~ /^[-0-9]$/) {
            buf = ch
            while (1) {
              ch = next_ch()
              if (eof) break
              if (ch ~ /^[0-9.eE+-]$/) buf = buf ch
              else { unread_ch(ch); break }
            }
            if (buf !~ /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$/) {
              fail("invalid number " buf)
            }
            tok_type = "NUM"; tok_val = buf; return
          }
          if (ch == "t" || ch == "f" || ch == "n") {
            buf = ch
            while (1) {
              ch = next_ch()
              if (eof) break
              if (ch ~ /^[a-z]$/) buf = buf ch
              else { unread_ch(ch); break }
            }
            if (buf != "true" && buf != "false" && buf != "null") {
              fail("invalid literal " buf)
            }
            tok_type = "LIT"; tok_val = buf; return
          }
          fail("unexpected character " ch)
        }
      }
      function skip_val(   depth) {
        if (tok_type == "{") {
          depth = 1
          while (depth > 0) {
            next_tok()
            if (eof) fail("unterminated object")
            if (tok_type == "{") depth++
            else if (tok_type == "}") depth--
          }
          next_tok()
        } else if (tok_type == "[") {
          depth = 1
          while (depth > 0) {
            next_tok()
            if (eof) fail("unterminated array")
            if (tok_type == "[") depth++
            else if (tok_type == "]") depth--
          }
          next_tok()
        } else if (tok_type == "STR" || tok_type == "NUM" || tok_type == "LIT") {
          next_tok()
        } else {
          fail("unexpected token " tok_type)
        }
      }
      function norm_path(raw,   p, i, pref) {
        p = raw
        gsub(/\\/, "/", p)
        for (i = 1; i <= n_pref; i++) {
          pref = pref_list[i]
          if (pref != "" && index(p, pref "/") == 1) {
            p = substr(p, length(pref) + 2)
            break
          }
        }
        sub(/^\.\//, "", p)
        return p
      }
      function mark_line(file, ln,   k) {
        k = file SUBSEP ln
        if (!(k in seen_cov_line)) {
          seen_cov_line[k] = 1
          print file "\t" ln > out_lines
        }
      }
      function parse_segments(file,   idx, seg_line, seg_col, seg_count, seg_has, seg_gap, has_prev, prev_line, prev_count, prev_has, prev_gap, ln) {
        if (tok_type != "[") fail("expected [ for segments")
        next_tok()
        has_prev = 0; prev_line = 0; prev_count = 0; prev_has = 0; prev_gap = 0
        if (tok_type != "]") {
          while (1) {
            if (tok_type != "[") fail("expected [ for segment tuple")
            next_tok()
            idx = 0; seg_line = 0; seg_col = 0; seg_count = 0; seg_has = 0; seg_gap = 0
            while (tok_type != "]") {
              if (idx > 0) {
                if (tok_type != ",") fail("expected , in segment tuple")
                next_tok()
              }
              idx++
              if (idx == 1) {
                if (tok_type != "NUM" || tok_val !~ /^[1-9][0-9]*$/) fail("invalid segment line")
                seg_line = tok_val + 0
              } else if (idx == 2) {
                if (tok_type != "NUM" || tok_val !~ /^[1-9][0-9]*$/) fail("invalid segment col")
                seg_col = tok_val + 0
              } else if (idx == 3) {
                if (tok_type != "NUM" || tok_val !~ /^(0|[1-9][0-9]*)$/) fail("invalid segment count")
                seg_count = tok_val + 0
              } else if (idx == 4) {
                if (tok_type != "LIT" || (tok_val != "true" && tok_val != "false")) fail("invalid segment has_count")
                seg_has = (tok_val == "true")
              } else if (idx == 5) {
                if (tok_type != "LIT" || (tok_val != "true" && tok_val != "false")) fail("invalid segment is_entry")
              } else if (idx == 6) {
                if (tok_type != "LIT" || (tok_val != "true" && tok_val != "false")) fail("invalid segment is_gap")
                seg_gap = (tok_val == "true")
              }
              next_tok()
            }
            if (idx < 5) fail("segment tuple has fewer than 5 elements")
            next_tok()

            if (has_prev && prev_has && !prev_gap && prev_count > 0) {
              for (ln = prev_line + 1; ln < seg_line; ln++) {
                mark_line(file, ln)
              }
              if (seg_line > prev_line && seg_col > 1) {
                mark_line(file, seg_line)
              }
            }
            if (seg_has && !seg_gap && seg_count > 0) {
              mark_line(file, seg_line)
            }
            has_prev = 1
            prev_line = seg_line
            prev_count = seg_count
            prev_has = seg_has
            prev_gap = seg_gap

            if (tok_type == "]") break
            if (tok_type != ",") fail("expected , or ] in segments array")
            next_tok()
          }
        }
        next_tok()
      }
      function parse_file_obj(   k, fname, has_seg, tmp_file, raw_segs, s_idx, i, seg_n) {
        if (tok_type != "{") fail("expected { for file object")
        next_tok()
        fname = ""
        has_seg = 0
        tmp_segs_count = 0
        if (tok_type != "}") {
          while (1) {
            if (tok_type != "STR") fail("expected key in file object")
            k = tok_val
            next_tok()
            if (tok_type != ":") fail("expected : in file object")
            next_tok()
            if (k == "filename") {
              if (tok_type != "STR") fail("expected string filename")
              fname = norm_path(tok_val)
              next_tok()
            } else if (k == "segments") {
              has_seg = 1
              if (fname != "") {
                parse_segments(fname)
              } else {
                # Buffer segments if segments appeared before filename in JSON key order.
                if (tok_type != "[") fail("expected [ for segments")
                next_tok()
                if (tok_type != "]") {
                  while (1) {
                    if (tok_type != "[") fail("expected [ for segment tuple")
                    next_tok()
                    s_idx = 0
                    raw_segs = ""
                    while (tok_type != "]") {
                      if (s_idx > 0) {
                        if (tok_type != ",") fail("expected , in segment tuple")
                        next_tok()
                      }
                      s_idx++
                      if (s_idx <= 6) {
                        raw_segs = (s_idx == 1 ? tok_val : raw_segs "," tok_val)
                      }
                      next_tok()
                    }
                    if (s_idx < 5) fail("segment tuple has fewer than 5 elements")
                    tmp_segs_count++
                    buf_segs[tmp_segs_count] = raw_segs
                    next_tok()
                    if (tok_type == "]") break
                    if (tok_type != ",") fail("expected , or ] in segments array")
                    next_tok()
                  }
                }
                next_tok()
              }
            } else {
              skip_val()
            }
            if (tok_type == "}") break
            if (tok_type != ",") fail("expected , or } in file object")
            next_tok()
          }
        }
        next_tok()
        if (fname == "") fail("file object missing filename")
        if (!has_seg) fail("file object missing segments")
        if (tmp_segs_count > 0) {
          has_p = 0; p_ln = 0; p_cnt = 0; p_has = 0; p_gap = 0
          for (i = 1; i <= tmp_segs_count; i++) {
            seg_n = split(buf_segs[i], sp, ",")
            if (sp[1] !~ /^[1-9][0-9]*$/ || sp[2] !~ /^[1-9][0-9]*$/ || sp[3] !~ /^(0|[1-9][0-9]*)$/) {
              fail("invalid buffered segment numbers")
            }
            if ((sp[4] != "true" && sp[4] != "false") || (sp[5] != "true" && sp[5] != "false")) {
              fail("invalid buffered segment flags")
            }
            c_ln = sp[1] + 0; c_col = sp[2] + 0; c_cnt = sp[3] + 0
            c_has = (sp[4] == "true")
            c_gap = (seg_n >= 6 && sp[6] == "true")
            if (seg_n >= 6 && sp[6] != "true" && sp[6] != "false") {
              fail("invalid buffered segment is_gap")
            }
            if (has_p && p_has && !p_gap && p_cnt > 0) {
              for (ln = p_ln + 1; ln < c_ln; ln++) mark_line(fname, ln)
              if (c_ln > p_ln && c_col > 1) mark_line(fname, c_ln)
            }
            if (c_has && !c_gap && c_cnt > 0) mark_line(fname, c_ln)
            has_p = 1; p_ln = c_ln; p_cnt = c_cnt; p_has = c_has; p_gap = c_gap
          }
          delete buf_segs
        }
        if (!(fname in seen_file)) {
          seen_file[fname] = 1
          print fname > out_files
        }
        files_count++
      }
      function parse_data_entry(   k, saw_files) {
        if (tok_type != "{") fail("expected { for data entry")
        next_tok()
        saw_files = 0
        if (tok_type != "}") {
          while (1) {
            if (tok_type != "STR") fail("expected key in data entry")
            k = tok_val
            next_tok()
            if (tok_type != ":") fail("expected : in data entry")
            next_tok()
            if (k == "files") {
              saw_files = 1
              if (tok_type != "[") fail("expected [ for files")
              next_tok()
              if (tok_type != "]") {
                while (1) {
                  parse_file_obj()
                  if (tok_type == "]") break
                  if (tok_type != ",") fail("expected , or ] in files array")
                  next_tok()
                }
              }
              next_tok()
            } else {
              skip_val()
            }
            if (tok_type == "}") break
            if (tok_type != ",") fail("expected , or } in data entry")
            next_tok()
          }
        }
        next_tok()
        if (!saw_files) fail("data entry missing files array")
      }
      BEGIN {
        n_pref = split(prefixes, pref_list, "\n")
        for (i = 1; i <= n_pref; i++) {
          gsub(/\\/, "/", pref_list[i])
          sub(/\/+$/, "", pref_list[i])
        }
        init_reader()
        next_tok()
        if (tok_type != "{") fail("expected top-level JSON object")
        next_tok()
        saw_data = 0
        files_count = 0
        if (tok_type != "}") {
          while (1) {
            if (tok_type != "STR") fail("expected top-level key")
            tk = tok_val
            next_tok()
            if (tok_type != ":") fail("expected : after top-level key")
            next_tok()
            if (tk == "data") {
              saw_data = 1
              if (tok_type != "[") fail("expected [ for data")
              next_tok()
              if (tok_type != "]") {
                while (1) {
                  parse_data_entry()
                  if (tok_type == "]") break
                  if (tok_type != ",") fail("expected , or ] in data array")
                  next_tok()
                }
              }
              next_tok()
            } else {
              skip_val()
            }
            if (tok_type == "}") break
            if (tok_type != ",") fail("expected , or } in top-level object")
            next_tok()
          }
        }
        next_tok()
        if (!saw_data) fail("missing required data array")
        if (files_count < 1) fail("coverage report contains 0 file entries")
        if (tok_type != "EOF") fail("trailing content after JSON object")
        close(out_lines)
        close(out_files)
      }
    ' < "$in_file"
  elif awk '{ sub(/\r$/, "") } /^SF:.+/ { found = 1; exit } END { exit !found }' "$in_file"; then
    COV_FORMAT="lcov"
    awk -v out_lines="$out_lines" -v out_files="$out_files" -v prefixes="$prefixes" '
      function norm_path(raw,   p, i, pref) {
        p = raw
        gsub(/\\/, "/", p)
        for (i = 1; i <= n_pref; i++) {
          pref = pref_list[i]
          if (pref != "" && index(p, pref "/") == 1) {
            p = substr(p, length(pref) + 2)
            break
          }
        }
        sub(/^\.\//, "", p)
        return p
      }
      function fail(msg) {
        print "error: invalid LCOV coverage report (line " NR "): " msg > "/dev/stderr"
        exit 1
      }
      BEGIN {
        n_pref = split(prefixes, pref_list, "\n")
        for (i = 1; i <= n_pref; i++) {
          gsub(/\\/, "/", pref_list[i])
          sub(/\/+$/, "", pref_list[i])
        }
        cur_file = ""
        sf_count = 0
      }
      {
        sub(/\r$/, "")
        if ($0 ~ /^SF:/) {
          raw = substr($0, 4)
          if (raw == "") fail("empty SF path")
          cur_file = norm_path(raw)
          sf_count++
          if (!(cur_file in seen_file)) {
            seen_file[cur_file] = 1
            print cur_file > out_files
          }
        } else if ($0 ~ /^DA:/) {
          if (cur_file == "") fail("DA record before SF record")
          rest = substr($0, 4)
          n = split(rest, parts, ",")
          if (n < 2 || parts[1] !~ /^[1-9][0-9]*$/ || parts[2] !~ /^(0|[1-9][0-9]*)$/) {
            fail("malformed DA record: " $0)
          }
          ln = parts[1] + 0
          hits = parts[2] + 0
          if (hits > 0) {
            k = cur_file SUBSEP ln
            if (!(k in seen_line)) {
              seen_line[k] = 1
              print cur_file "\t" ln > out_lines
            }
          }
        } else if ($0 == "end_of_record") {
          cur_file = ""
        }
      }
      END {
        if (sf_count < 1) fail("coverage report contains 0 SF records")
        close(out_lines)
        close(out_files)
      }
    ' "$in_file"
  else
    echo "error: unrecognized or malformed coverage report: ${COVERAGE_FILE}" >&2
    exit 1
  fi
}

filter_mutants_by_coverage() {
  local mutants_tsv="$1"
  local cov_lines="$2"
  local cov_files="$3"
  local out_covered="$4"
  local out_skipped="$5"
  local out_skipped_spans="$6"

  awk -F'\t' \
    -v cov_lines="$cov_lines" \
    -v cov_files="$cov_files" \
    -v out_covered="$out_covered" \
    -v out_skipped="$out_skipped" \
    -v out_skipped_spans="$out_skipped_spans" '
    function resolve_cov_file(mfile,   i, cf, matches, found, suffix) {
      if (mfile in cov_file_set) return mfile
      suffix = "/" mfile
      matches = 0
      found = ""
      for (i = 1; i <= n_cf; i++) {
        cf = cf_list[i]
        if (length(cf) >= length(suffix) && substr(cf, length(cf) - length(suffix) + 1) == suffix) {
          matches++
          found = cf
        }
      }
      if (matches == 1) return found
      if (matches == 0) return "__UNMATCHED__"
      return "__AMBIGUOUS__:" matches
    }
    BEGIN {
      err_count = 0
      n_cf = 0
      while ((getline cf_line < cov_files) > 0) {
        if (cf_line != "" && !(cf_line in cov_file_set)) {
          cov_file_set[cf_line] = 1
          n_cf++
          cf_list[n_cf] = cf_line
        }
      }
      close(cov_files)
      while ((getline cl_line < cov_lines) > 0) {
        if (cl_line != "") {
          tab = index(cl_line, "\t")
          if (tab > 0) {
            f = substr(cl_line, 1, tab - 1)
            ln = substr(cl_line, tab + 1) + 0
            covered[f SUBSEP ln] = 1
          }
        }
      }
      close(cov_lines)
    }
    NF >= 5 {
      name = $1
      mfile = $3
      sline = $4 + 0
      eline = $5 + 0
      if (eline < sline) eline = sline
      matched = resolve_cov_file(mfile)
      if (matched == "__UNMATCHED__") {
        if (!(mfile in seen_err)) {
          seen_err[mfile] = 1
          err_count++
          print "error: coverage file has no matching entry for mutated file '\''" mfile "'\''" > "/dev/stderr"
        }
        next
      }
      if (substr(matched, 1, 14) == "__AMBIGUOUS__:") {
        if (!(mfile in seen_err)) {
          seen_err[mfile] = 1
          err_count++
          n_matches = substr(matched, 15)
          print "error: coverage file has ambiguous suffix matches (" n_matches ") for mutated file '\''" mfile "'\''" > "/dev/stderr"
        }
        next
      }
      is_cov = 0
      for (ln = sline; ln <= eline; ln++) {
        if ((matched SUBSEP ln) in covered) {
          is_cov = 1
          break
        }
      }
      if (is_cov) {
        print name > out_covered
      } else {
        print name > out_skipped
        for (ln = sline; ln <= eline; ln++) {
          sk = mfile ":" ln
          if (!(sk in seen_sk)) {
            seen_sk[sk] = 1
            print sk > out_skipped_spans
          }
        }
      }
    }
    END {
      close(out_covered)
      close(out_skipped)
      close(out_skipped_spans)
      if (err_count > 0) exit 1
    }
  ' "$mutants_tsv"
}

evaluate_baseline_ratchet() {
  local mutants_tsv="$1"
  local outcomes_dir="$2"
  local rules_tsv="$3"
  local bootstrap_mode="$4"
  local update_mode="$5"
  local out_summary="$6"
  local out_updated_rules="$7"

  awk -F'\t' \
    -v caught_file="${outcomes_dir}/caught.txt" \
    -v missed_file="${outcomes_dir}/missed.txt" \
    -v unviable_file="${outcomes_dir}/unviable.txt" \
    -v rules_tsv="$rules_tsv" \
    -v bootstrap_mode="$bootstrap_mode" \
    -v update_mode="$update_mode" \
    -v out_summary="$out_summary" \
    -v out_updated_rules="$out_updated_rules" '
    function floor_tenth(v) {
      return int(v * 10.0 + 0.000001) / 10.0
    }
    function fmt_score(v) {
      return sprintf("%.1f", floor_tenth(v))
    }
    BEGIN {
      while ((getline ln < caught_file) > 0) if (ln != "") caught_set[ln] = 1
      close(caught_file)
      while ((getline ln < missed_file) > 0) if (ln != "") missed_set[ln] = 1
      close(missed_file)
      while ((getline ln < unviable_file) > 0) if (ln != "") unviable_set[ln] = 1
      close(unviable_file)

      while ((getline ln < rules_tsv) > 0) {
        if (ln == "") continue
        split(ln, rf, "\t")
        rk = rf[1] SUBSEP rf[2]
        rule_exists[rk] = 1
        rule_kind[rk] = rf[1]
        rule_name[rk] = rf[2]
        rule_mm[rk] = rf[3]
        rule_ms[rk] = rf[4]
        if (!(rk in seen_rk)) {
          seen_rk[rk] = 1
          n_rules++
          rule_order[n_rules] = rk
        }
      }
      close(rules_tsv)
    }
    NF >= 5 {
      name = $1
      pkg = $2
      mfile = $3
      is_c = (name in caught_set)
      is_m = (name in missed_set)
      is_u = (name in unviable_set)
      if (!is_c && !is_m && !is_u) next

      if (!(mfile in seen_file)) {
        seen_file[mfile] = 1
        file_pkg[mfile] = pkg
        n_files++
        files[n_files] = mfile
      }
      if (!(pkg in seen_pkg)) {
        seen_pkg[pkg] = 1
        n_pkgs++
        pkgs[n_pkgs] = pkg
      }
      if (is_c) { f_caught[mfile]++; p_caught[pkg]++ }
      if (is_m) {
        f_missed[mfile]++
        p_missed[pkg]++
        n_surv++
        surv_list[n_surv] = name
      }
      if (is_u) { f_unviable[mfile]++; p_unviable[pkg]++ }
    }
    END {
      failed = 0
      tightened = 0
      tight_msg = ""
      fail_msg = ""

      # Track updated rule map starting with all existing rules untouched.
      for (i = 1; i <= n_rules; i++) {
        rk = rule_order[i]
        u_mm[rk] = rule_mm[rk]
        u_ms[rk] = rule_ms[rk]
      }

      if (bootstrap_mode == "1") {
        for (i = 1; i <= n_pkgs; i++) {
          p = pkgs[i]
          c = p_caught[p] + 0; m = p_missed[p] + 0
          t = c + m
          sc = (t > 0 ? (c * 100.0 / t) : 100.0)
          rk = "pkg" SUBSEP p
          rule_exists[rk] = 1
          u_mm[rk] = m
          u_ms[rk] = fmt_score(sc)
          if (!(rk in seen_rk)) { seen_rk[rk] = 1; n_rules++; rule_order[n_rules] = rk }
        }
        for (i = 1; i <= n_files; i++) {
          f = files[i]
          c = f_caught[f] + 0; m = f_missed[f] + 0
          t = c + m
          sc = (t > 0 ? (c * 100.0 / t) : 100.0)
          rk = "file" SUBSEP f
          rule_exists[rk] = 1
          u_mm[rk] = m
          u_ms[rk] = fmt_score(sc)
          if (!(rk in seen_rk)) { seen_rk[rk] = 1; n_rules++; rule_order[n_rules] = rk }
        }
        print "PASS\tbootstrap\tbootstrapped " n_pkgs " package(s) and " n_files " file(s)" > out_summary
      } else {
        # Check every evaluated file.
        for (i = 1; i <= n_files; i++) {
          f = files[i]
          p = file_pkg[f]
          c = f_caught[f] + 0; m = f_missed[f] + 0
          t = c + m
          sc = (t > 0 ? (c * 100.0 / t) : 100.0)
          frk = "file" SUBSEP f
          prk = "pkg" SUBSEP p
          if (frk in rule_exists) {
            mm = rule_mm[frk]
            ms = rule_ms[frk]
            if (mm != "-") {
              if (m > mm + 0) {
                failed = 1
                fail_msg = fail_msg "file " f " missed=" m " > max_missed=" mm "; "
              } else if (m < mm + 0) {
                tightened = 1
                tight_msg = tight_msg "file " f " max_missed " mm "->" m "; "
                u_mm[frk] = m
              }
            }
            if (ms != "-") {
              if (sc + 0.000001 < ms + 0) {
                failed = 1
                fail_msg = fail_msg "file " f " score=" fmt_score(sc) "% < min_score=" ms "%; "
              } else if (floor_tenth(sc) > (ms + 0) + 0.000001) {
                tightened = 1
                tight_msg = tight_msg "file " f " min_score " ms "%->" fmt_score(sc) "%; "
                u_ms[frk] = fmt_score(sc)
              }
            }
          } else if (!(prk in rule_exists)) {
            if (m > 0) {
              failed = 1
              fail_msg = fail_msg "file " f " (not in baseline) missed=" m " > 0; "
            }
          }
        }

        # Check every evaluated package that has a package rule.
        for (i = 1; i <= n_pkgs; i++) {
          p = pkgs[i]
          prk = "pkg" SUBSEP p
          if (!(prk in rule_exists)) continue
          c = p_caught[p] + 0; m = p_missed[p] + 0
          t = c + m
          sc = (t > 0 ? (c * 100.0 / t) : 100.0)
          mm = rule_mm[prk]
          ms = rule_ms[prk]
          if (mm != "-") {
            if (m > mm + 0) {
              failed = 1
              fail_msg = fail_msg "package " p " missed=" m " > max_missed=" mm "; "
            } else if (m < mm + 0) {
              tightened = 1
              tight_msg = tight_msg "package " p " max_missed " mm "->" m "; "
              u_mm[prk] = m
            }
          }
          if (ms != "-") {
            if (sc + 0.000001 < ms + 0) {
              failed = 1
              fail_msg = fail_msg "package " p " score=" fmt_score(sc) "% < min_score=" ms "%; "
            } else if (floor_tenth(sc) > (ms + 0) + 0.000001) {
              tightened = 1
              tight_msg = tight_msg "package " p " min_score " ms "%->" fmt_score(sc) "%; "
              u_ms[prk] = fmt_score(sc)
            }
          }
        }

        if (failed) {
          print "FAIL\tloosened\t" fail_msg > out_summary
          for (i = 1; i <= n_surv; i++) {
            print "SURVIVOR\t" surv_list[i] > out_summary
          }
        } else if (tightened) {
          print "PASS\ttightened\t" tight_msg > out_summary
        } else {
          print "PASS\twithin\tevaluated " n_pkgs " package(s) and " n_files " file(s) within baseline" > out_summary
        }
      }

      if (!failed && update_mode == "1") {
        for (i = 1; i <= n_rules; i++) {
          rk = rule_order[i]
          sep = index(rk, SUBSEP)
          kind = substr(rk, 1, sep - 1)
          name = substr(rk, sep + 1)
          print kind "\t" name "\t" u_mm[rk] "\t" u_ms[rk] > out_updated_rules
        }
      }
      close(out_summary)
      close(out_updated_rules)
    }
  ' "$mutants_tsv"
}

write_baseline_json_atomic() {
  local rules_tsv="$1"
  local dest="$2"
  local dest_dir
  dest_dir="$(dirname "$dest")"
  mkdir -p "$dest_dir"
  local tmp_out
  tmp_out="$(mktemp "${dest_dir}/.baseline-tmp.XXXXXX")"
  LC_ALL=C sort -t $'\t' -k1,1 -k2,2 "$rules_tsv" | awk -F'\t' '
    function jesc(s) {
      gsub(/\\/, "\\\\", s)
      gsub(/"/, "\\\"", s)
      gsub(/\t/, "\\t", s)
      gsub(/\r/, "\\r", s)
      gsub(/\n/, "\\n", s)
      return s
    }
    function emit_section(label, n, keys, mms, mss,   i, fields) {
      print "  \"" label "\": {"
      for (i = 1; i <= n; i++) {
        fields = ""
        if (mms[i] != "-") fields = "\"max_missed\": " mms[i]
        if (mss[i] != "-") {
          if (fields != "") fields = fields ", "
          fields = fields "\"min_score\": " mss[i]
        }
        printf "    \"%s\": { %s }%s\n", jesc(keys[i]), fields, (i < n ? "," : "")
      }
      printf "  }"
    }
    NF >= 4 {
      if ($1 == "pkg") {
        np++
        pk[np] = $2; pmm[np] = $3; pms[np] = $4
      } else if ($1 == "file") {
        nf++
        fk[nf] = $2; fmm[nf] = $3; fms[nf] = $4
      }
    }
    END {
      print "{"
      print "  \"version\": 1,"
      emit_section("packages", np, pk, pmm, pms)
      print ","
      emit_section("files", nf, fk, fmm, fms)
      print ""
      print "}"
    }
  ' > "$tmp_out"
  mv -f "$tmp_out" "$dest"
}

BASELINE_RULES_TSV="${TMP_DIR}/baseline_rules.tsv"
: > "$BASELINE_RULES_TSV"
BASELINE_BOOTSTRAP=0
if [[ -n "$BASELINE_FILE" ]]; then
  if [[ -f "$BASELINE_FILE" ]]; then
    parse_and_validate_baseline_json "$BASELINE_FILE" "$BASELINE_RULES_TSV"
  else
    BASELINE_BOOTSTRAP=1
  fi
fi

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
SKIP_MUTANTS_FILE=""
if [[ -n "$EFFECTIVE_COVERAGE" || -n "$BASELINE_FILE" ]]; then
  LIST_JSON_CMD=(mutants --no-shuffle --in-diff "$EFFECTIVE_DIFF" --list --json)
  if [[ -n "$MANIFEST_PATH" ]]; then
    LIST_JSON_CMD+=(--manifest-path "$MANIFEST_PATH")
  fi
  if [[ "$NO_WORKSPACE" -eq 0 ]]; then
    LIST_JSON_CMD+=(--workspace)
  else
    for pkg in "${PACKAGES[@]+"${PACKAGES[@]}"}"; do
      LIST_JSON_CMD+=(-p "$pkg")
    done
  fi
  for _fglob in "${FILES[@]+"${FILES[@]}"}"; do
    LIST_JSON_CMD+=(-f "$_fglob")
  done
  DIFF_MUTANTS_JSON="${TMP_DIR}/diff_mutants.json"
  DIFF_MUTANTS_TSV="${TMP_DIR}/diff_mutants.tsv"
  cargo "${LIST_JSON_CMD[@]}" > "$DIFF_MUTANTS_JSON"
  if [[ ! -s "$DIFF_MUTANTS_JSON" ]]; then
    echo "[mutants-diff] Diff matches 0 mutants; skipping cargo mutants."
    exit 0
  fi
  parse_mutants_list_json "$DIFF_MUTANTS_JSON" "$DIFF_MUTANTS_TSV"
  TOTAL_MUTANTS="$(awk 'NF { c++ } END { print c + 0 }' "$DIFF_MUTANTS_TSV")"
  if (( TOTAL_MUTANTS == 0 )); then
    echo "[mutants-diff] Diff matches 0 mutants; skipping cargo mutants."
    exit 0
  fi

  EFFECTIVE_MUTANTS="$TOTAL_MUTANTS"
  if [[ -n "$EFFECTIVE_COVERAGE" ]]; then
    COV_PREFIXES="$(pwd)"
    WS_PHYS="$(pwd -P)"
    if [[ "$WS_PHYS" != "$COV_PREFIXES" ]]; then
      COV_PREFIXES="${COV_PREFIXES}"$'\n'"${WS_PHYS}"
    fi
    if [[ -n "$MANIFEST_PATH" ]]; then
      MP_DIR="$(dirname "$MANIFEST_PATH")"
      if [[ -d "$MP_DIR" ]]; then
        MP_LOG="$(cd "$MP_DIR" && pwd)"
        MP_PHYS="$(cd "$MP_DIR" && pwd -P)"
        COV_PREFIXES="${COV_PREFIXES}"$'\n'"${MP_LOG}"$'\n'"${MP_PHYS}"
      fi
    fi
    COV_LINES_TSV="${TMP_DIR}/covered_lines.tsv"
    COV_FILES_TXT="${TMP_DIR}/coverage_files.txt"
    COVERED_MUTANTS_TXT="${TMP_DIR}/covered_mutants.txt"
    SKIPPED_MUTANTS_TXT="${TMP_DIR}/coverage_skipped_mutants.txt"
    SKIPPED_SPANS_TXT="${TMP_DIR}/coverage_skipped_spans.txt"
    : > "$COV_LINES_TSV"
    : > "$COV_FILES_TXT"
    : > "$COVERED_MUTANTS_TXT"
    : > "$SKIPPED_MUTANTS_TXT"
    : > "$SKIPPED_SPANS_TXT"
    COV_FORMAT=""
    parse_coverage_report "$EFFECTIVE_COVERAGE" "$COV_LINES_TSV" "$COV_FILES_TXT" "$COV_PREFIXES"
    filter_mutants_by_coverage \
      "$DIFF_MUTANTS_TSV" "$COV_LINES_TSV" "$COV_FILES_TXT" \
      "$COVERED_MUTANTS_TXT" "$SKIPPED_MUTANTS_TXT" "$SKIPPED_SPANS_TXT"
    COVERED_COUNT="$(awk 'NF { c++ } END { print c + 0 }' "$COVERED_MUTANTS_TXT")"
    SKIPPED_COUNT="$(awk 'NF { c++ } END { print c + 0 }' "$SKIPPED_MUTANTS_TXT")"
    SKIPPED_LINES="$(awk 'NF { c++ } END { print c + 0 }' "$SKIPPED_SPANS_TXT")"
    echo "[mutants-diff] coverage-filter (format=${COV_FORMAT}): total=${TOTAL_MUTANTS} covered=${COVERED_COUNT} skipped_uncovered=${SKIPPED_COUNT} skipped_lines=${SKIPPED_LINES}"
    if (( SKIPPED_LINES > 0 )); then
      PREVIEW_SPANS="$(LC_ALL=C sort -u "$SKIPPED_SPANS_TXT" | awk '
        NR <= 20 { out = (NR == 1 ? $0 : out ", " $0); next }
        { extra++ }
        END {
          if (extra > 0) print out " (+" extra " more)"
          else print out
        }
      ')"
      echo "[mutants-diff] skipped uncovered lines: ${PREVIEW_SPANS}"
    fi
    if [[ "$LIST_ONLY" -eq 1 ]]; then
      cat "$COVERED_MUTANTS_TXT"
      exit 0
    fi
    if [[ "$UPDATE_BASELINE" -eq 1 && "$LIST_ONLY" -eq 0 && -s "$SKIPPED_MUTANTS_TXT" ]]; then
      echo "error: --update-baseline cannot be combined with --coverage when uncovered mutants are skipped" >&2
      exit 1
    fi
    if (( COVERED_COUNT == 0 )); then
      echo "[mutants-diff] All ${TOTAL_MUTANTS} diff mutant(s) are on uncovered lines (skipped_lines=${SKIPPED_LINES}); skipping cargo mutants."
      exit 0
    fi
    SKIP_MUTANTS_FILE="$SKIPPED_MUTANTS_TXT"
    EFFECTIVE_MUTANTS="$COVERED_COUNT"
  fi

  if [[ "$UPDATE_BASELINE" -eq 1 && "$LIST_ONLY" -eq 0 ]]; then
    if [[ -n "$SKIP_MUTANTS_FILE" && -s "$SKIP_MUTANTS_FILE" ]]; then
      echo "error: --update-baseline cannot be combined with --coverage when uncovered mutants are skipped" >&2
      exit 1
    fi
    EVAL_PKGS=()
    while IFS= read -r _epkg; do
      [[ -n "$_epkg" ]] && EVAL_PKGS+=("$_epkg")
    done < <(awk -F'\t' 'NF >= 2 && !seen[$2]++ { print $2 }' "$DIFF_MUTANTS_TSV")
    FULL_LIST_CMD=(mutants --no-shuffle --list --json)
    if [[ -n "$MANIFEST_PATH" ]]; then
      FULL_LIST_CMD+=(--manifest-path "$MANIFEST_PATH")
    fi
    if [[ "${#EVAL_PKGS[@]}" -gt 0 ]]; then
      for _epkg in "${EVAL_PKGS[@]}"; do
        FULL_LIST_CMD+=(-p "$_epkg")
      done
    elif [[ "$NO_WORKSPACE" -eq 0 ]]; then
      FULL_LIST_CMD+=(--workspace)
    else
      for pkg in "${PACKAGES[@]+"${PACKAGES[@]}"}"; do
        FULL_LIST_CMD+=(-p "$pkg")
      done
    fi
    for _fglob in "${FILES[@]+"${FILES[@]}"}"; do
      FULL_LIST_CMD+=(-f "$_fglob")
    done
    FULL_MUTANTS_JSON="${TMP_DIR}/full_mutants.json"
    FULL_MUTANTS_TSV="${TMP_DIR}/full_mutants.tsv"
    cargo "${FULL_LIST_CMD[@]}" > "$FULL_MUTANTS_JSON"
    parse_mutants_list_json "$FULL_MUTANTS_JSON" "$FULL_MUTANTS_TSV"
    awk -F'\t' '
      FILENAME == ARGV[1] {
        if (NF >= 3) {
          df[$3]++
          dp[$2]++
          if (!seen_f[$3]++) { nf++; f_list[nf] = $3 }
          if (!seen_p[$2]++) { np++; p_list[np] = $2 }
        }
        next
      }
      NF >= 3 {
        ff[$3]++
        fp[$2]++
      }
      END {
        bad = 0
        for (i = 1; i <= nf; i++) {
          f = f_list[i]
          if (df[f] + 0 < ff[f] + 0) {
            print "error: --update-baseline refused: diff only evaluated " (df[f] + 0) "/" (ff[f] + 0) " mutants in file '\''" f "'\''; partial diffs cannot overwrite whole-file baseline rules" > "/dev/stderr"
            bad = 1
          }
        }
        for (i = 1; i <= np; i++) {
          p = p_list[i]
          if (dp[p] + 0 < fp[p] + 0) {
            print "error: --update-baseline refused: diff only evaluated " (dp[p] + 0) "/" (fp[p] + 0) " mutants in package '\''" p "'\''; partial diffs cannot overwrite whole-package baseline rules" > "/dev/stderr"
            bad = 1
          }
        }
        if (bad) exit 1
      }
    ' "$DIFF_MUTANTS_TSV" "$FULL_MUTANTS_TSV"
  fi
fi

if [[ "$LIST_ONLY" -eq 0 ]]; then
  if [[ -z "$EFFECTIVE_COVERAGE" && -z "$BASELINE_FILE" ]]; then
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
    for _fglob in "${FILES[@]+"${FILES[@]}"}"; do
      LIST_CMD+=(-f "$_fglob")
    done
    LIST_OUTPUT="$(cargo "${LIST_CMD[@]}")"
    TOTAL_MUTANTS="$(printf '%s\n' "$LIST_OUTPUT" | awk 'NF { c++ } END { print c + 0 }')"
    if (( TOTAL_MUTANTS == 0 )); then
      echo "[mutants-diff] Diff matches 0 mutants; skipping cargo mutants."
      exit 0
    fi
    EFFECTIVE_MUTANTS="$TOTAL_MUTANTS"
  fi

  if [[ -n "${SUMEX_MUTANT_CACHE_SEED:-}" || -n "$MUTANT_CACHE_DIR" ]]; then
    UNCACHED_CMD=("$MUTANTS_RUNNER" --list-uncached --in-diff "$EFFECTIVE_DIFF")
    if [[ -n "$SKIP_MUTANTS_FILE" ]]; then
      UNCACHED_CMD+=(--skip-mutants-file "$SKIP_MUTANTS_FILE")
    fi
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
    for _fglob in "${FILES[@]+"${FILES[@]}"}"; do
      UNCACHED_CMD+=(-f "$_fglob")
    done
    for arg in "${CARGO_TEST_ARGS[@]+"${CARGO_TEST_ARGS[@]}"}"; do
      UNCACHED_CMD+=(--cargo-test-arg="$arg")
    done
    if [[ -n "$MUTANT_CACHE_DIR" ]]; then
      UNCACHED_CMD+=(--mutant-cache-dir "$MUTANT_CACHE_DIR")
    fi
    UNCACHED_OUTPUT="$("${UNCACHED_CMD[@]}")"
    EFFECTIVE_MUTANTS="$(printf '%s\n' "$UNCACHED_OUTPUT" | awk 'NF { c++ } END { print c + 0 }')"
    if (( EFFECTIVE_MUTANTS == 0 )); then
      if [[ -n "$BASELINE_FILE" ]]; then
        OUTCOMES_DIR="${TMP_DIR}/outcomes"
        mkdir -p "$OUTCOMES_DIR"
        # Let runner populate outcome reports cleanly without running cargo mutants.
        :
      else
        echo "[mutants-diff] All ${TOTAL_MUTANTS} diff mutant(s) hit per-mutant CAS cache; skipping cargo mutants."
        exit 0
      fi
    fi
  fi

  if [[ -n "$SHARD" ]]; then
    if (( EFFECTIVE_MUTANTS == 0 )); then
      echo "[mutants-diff] All ${TOTAL_MUTANTS} diff mutant(s) hit per-mutant CAS cache; skipping cargo mutants."
      exit 0
    fi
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

if [[ -n "$SKIP_MUTANTS_FILE" ]]; then
  CMD+=(--skip-mutants-file "$SKIP_MUTANTS_FILE")
fi

OUTCOMES_DIR=""
if [[ -n "$BASELINE_FILE" && "$LIST_ONLY" -eq 0 ]]; then
  OUTCOMES_DIR="${TMP_DIR}/outcomes"
  mkdir -p "$OUTCOMES_DIR"
  CMD+=(--report-outcomes-dir "$OUTCOMES_DIR")
fi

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
for _fglob in "${FILES[@]+"${FILES[@]}"}"; do
  CMD+=(-f "$_fglob")
done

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
if [[ -z "$BASELINE_FILE" || "$LIST_ONLY" -eq 1 ]]; then
  run_managed_runner "${CMD[@]}"
  exit 0
fi

RUN_RC=0
run_managed_runner "${CMD[@]}" || RUN_RC=$?
if (( RUN_RC != 0 && RUN_RC != 2 )); then
  exit "$RUN_RC"
fi
if [[ -s "${OUTCOMES_DIR}/timeout.txt" ]]; then
  echo "[mutants-diff] baseline-ratchet: FAIL (timed-out mutants are not allowed by baseline)" >&2
  sed 's/^/  TIMEOUT: /' "${OUTCOMES_DIR}/timeout.txt" >&2
  exit 3
fi

RATCHET_SUMMARY="${TMP_DIR}/ratchet_summary.tsv"
UPDATED_RULES_TSV="${TMP_DIR}/updated_baseline_rules.tsv"
: > "$RATCHET_SUMMARY"
: > "$UPDATED_RULES_TSV"
evaluate_baseline_ratchet \
  "$DIFF_MUTANTS_TSV" "$OUTCOMES_DIR" "$BASELINE_RULES_TSV" \
  "$BASELINE_BOOTSTRAP" "$UPDATE_BASELINE" "$RATCHET_SUMMARY" "$UPDATED_RULES_TSV"

RATCHET_VERDICT="$(awk -F'\t' 'NR == 1 { print $1 }' "$RATCHET_SUMMARY")"
RATCHET_KIND="$(awk -F'\t' 'NR == 1 { print $2 }' "$RATCHET_SUMMARY")"
RATCHET_DETAIL="$(awk -F'\t' 'NR == 1 { print $3 }' "$RATCHET_SUMMARY")"

if [[ "$RATCHET_VERDICT" != "PASS" ]]; then
  echo "[mutants-diff] baseline-ratchet: FAIL (${RATCHET_DETAIL})" >&2
  awk -F'\t' '$1 == "SURVIVOR" { print "  SURVIVOR: " $2 }' "$RATCHET_SUMMARY" >&2
  exit 2
fi

if [[ "$RATCHET_KIND" == "tightened" ]]; then
  echo "[mutants-diff] baseline-ratchet: PASS (tightened: ${RATCHET_DETAIL})"
elif [[ "$RATCHET_KIND" == "bootstrap" ]]; then
  echo "[mutants-diff] baseline-ratchet: PASS (bootstrap: ${RATCHET_DETAIL})"
else
  echo "[mutants-diff] baseline-ratchet: PASS (within baseline; ${RATCHET_DETAIL})"
fi

if [[ "$UPDATE_BASELINE" -eq 1 ]]; then
  write_baseline_json_atomic "$UPDATED_RULES_TSV" "$BASELINE_FILE"
  echo "[mutants-diff] baseline-ratchet: updated baseline file ${BASELINE_FILE}"
elif [[ "$RATCHET_KIND" == "tightened" ]]; then
  echo "[mutants-diff] Run with --update-baseline to persist tightened baseline ceilings."
fi
exit 0
