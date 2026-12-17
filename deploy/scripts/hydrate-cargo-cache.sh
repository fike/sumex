#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Populates an offline CARGO_HOME dependency cache for a repository by hydrating
# both the root Cargo workspace and all secondary Cargo workspaces discovered via
# **/Cargo.lock (e.g. fuzz/Cargo.toml + fuzz/Cargo.lock) plus .sumex/pipeline.ts
# --manifest-path references.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: hydrate-cargo-cache.sh [OPTIONS]

Populate an offline CARGO_HOME cache for root and secondary Cargo workspaces.

Options:
  --repo-root <DIR>       Repository root to scan (default: .)
  --cargo-home <DIR>      Target CARGO_HOME cache directory
                          (default: $CARGO_HOME or <repo-root>/.cargo-offline)
  --manifest-path <PATH>  Additional Cargo.toml manifest to hydrate (repeatable)
  --pipeline <PATH>       Pipeline file to scan for --manifest-path refs
                          (default: <repo-root>/.sumex/pipeline.ts if present)
  --list-manifests        Print discovered Cargo.toml paths and exit
  --dry-run               Print cargo fetch and git commands without executing them
  --offline               Pass --offline to cargo fetch and require cached advisory-db
  --with-advisory-db      Clone or update RustSec advisory-db into <cargo-home>/advisory-db
  --advisory-db-url <URL> Git URL for RustSec advisory-db
                          (default: https://github.com/RustSec/advisory-db.git)
  -h, --help              Show this help message
EOF
}

DEFAULT_ADVISORY_DB_URL="https://github.com/RustSec/advisory-db.git"
REPO_ROOT="."
TARGET_CARGO_HOME="${CARGO_HOME:-}"
PIPELINE_FILE=""
PIPELINE_EXPLICIT=0
LIST_MANIFESTS=0
DRY_RUN=0
CARGO_OFFLINE=0
WITH_ADVISORY_DB=0
ADVISORY_DB_URL="$DEFAULT_ADVISORY_DB_URL"
EXTRA_MANIFESTS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-root)
      [[ $# -ge 2 ]] || { echo "error: --repo-root requires a value" >&2; exit 2; }
      REPO_ROOT="$2"
      shift 2
      ;;
    --cargo-home)
      [[ $# -ge 2 ]] || { echo "error: --cargo-home requires a value" >&2; exit 2; }
      TARGET_CARGO_HOME="$2"
      shift 2
      ;;
    --manifest-path)
      [[ $# -ge 2 ]] || { echo "error: --manifest-path requires a value" >&2; exit 2; }
      EXTRA_MANIFESTS+=("$2")
      shift 2
      ;;
    --pipeline)
      [[ $# -ge 2 ]] || { echo "error: --pipeline requires a value" >&2; exit 2; }
      PIPELINE_FILE="$2"
      PIPELINE_EXPLICIT=1
      shift 2
      ;;
    --list-manifests)
      LIST_MANIFESTS=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --offline)
      CARGO_OFFLINE=1
      shift
      ;;
    --with-advisory-db)
      WITH_ADVISORY_DB=1
      shift
      ;;
    --advisory-db-url)
      [[ $# -ge 2 ]] || { echo "error: --advisory-db-url requires a value" >&2; exit 2; }
      ADVISORY_DB_URL="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

validate_no_newlines() {
  local p="$1"
  if [[ "$p" == *$'\n'* || "$p" == *$'\r'* ]]; then
    echo "error: unsafe newline/CR in path" >&2
    exit 1
  fi
}

validate_no_newlines "$REPO_ROOT"
[[ -d "$REPO_ROOT" ]] || { echo "error: repo root does not exist: ${REPO_ROOT}" >&2; exit 1; }
REPO_ROOT_ABS="$(cd "$REPO_ROOT" && pwd -P)"
validate_no_newlines "$REPO_ROOT_ABS"

if [[ -z "$TARGET_CARGO_HOME" ]]; then
  TARGET_CARGO_HOME="${REPO_ROOT_ABS}/.cargo-offline"
fi
validate_no_newlines "$TARGET_CARGO_HOME"

validate_no_newlines "$ADVISORY_DB_URL"
if [[ -z "$ADVISORY_DB_URL" || "$ADVISORY_DB_URL" == -* ]]; then
  echo "error: --advisory-db-url must be a non-empty URL/path not starting with '-': ${ADVISORY_DB_URL}" >&2
  exit 2
fi

if [[ -z "$PIPELINE_FILE" ]]; then
  PIPELINE_FILE="${REPO_ROOT_ABS}/.sumex/pipeline.ts"
fi
validate_no_newlines "$PIPELINE_FILE"
if [[ "$PIPELINE_EXPLICIT" -eq 1 && ! -f "$PIPELINE_FILE" ]]; then
  echo "error: pipeline file not found: ${PIPELINE_FILE}" >&2
  exit 1
fi

MANIFESTS=()

add_manifest_if_new() {
  local raw="$1"
  validate_no_newlines "$raw"
  local candidate
  if [[ "$raw" == /* ]]; then
    candidate="$raw"
  else
    candidate="${REPO_ROOT_ABS}/${raw}"
  fi
  if [[ ! -f "$candidate" ]]; then
    return 1
  fi
  local dir_abs base_name canon
  dir_abs="$(cd "$(dirname "$candidate")" && pwd -P)"
  base_name="$(basename "$candidate")"
  canon="${dir_abs}/${base_name}"
  validate_no_newlines "$canon"

  local existing
  for existing in "${MANIFESTS[@]+"${MANIFESTS[@]}"}"; do
    if [[ "$existing" == "$canon" ]]; then
      return 0
    fi
  done
  MANIFESTS+=("$canon")
  return 0
}

# 1. Discover root and secondary Cargo workspaces via **/Cargo.lock + sibling Cargo.toml.
while IFS= read -r -d '' lockfile; do
  validate_no_newlines "$lockfile"
  manifest_candidate="$(dirname "$lockfile")/Cargo.toml"
  if [[ -f "$manifest_candidate" ]]; then
    add_manifest_if_new "$manifest_candidate" || true
  fi
done < <(
  find "$REPO_ROOT_ABS" \
    \( -name target -o -name .git -o -name node_modules -o -name .sumex-data -o -name '.sumex-data-*' -o -name .site-dist -o -name .cargo -o -name .cargo-offline -o -name 'mutants.out*' \) -prune \
    -o -type f -name Cargo.lock -print0 | LC_ALL=C sort -z
)

# 2. Extract --manifest-path references from .sumex/pipeline.ts if present.
if [[ -f "$PIPELINE_FILE" ]]; then
  while IFS= read -r ref_path; do
    validate_no_newlines "$ref_path"
    if [[ "$ref_path" == /* || "$ref_path" == *".."* ]]; then
      echo "error: pipeline --manifest-path must remain relative inside repo: ${ref_path}" >&2
      exit 1
    fi
    if ! add_manifest_if_new "$ref_path"; then
      echo "error: pipeline referenced missing manifest: ${ref_path}" >&2
      exit 1
    fi
  done < <(
    awk -v sq="'" '
      function emit_if_manifest(tok, prev_tok) {
        if (tok ~ /^--manifest-path=/) {
          print substr(tok, 17);
        } else if (prev_tok == "--manifest-path" && tok != "") {
          print tok;
        }
      }
      {
        line = $0;
        sub(/\r$/, "", line);
        n = length(line);
        tok = "";
        prev = "";
        quote = "";
        in_tok = 0;
        for (i = 1; i <= n; i++) {
          ch = substr(line, i, 1);
          if (quote != "") {
            if (ch == "\\" && i < n) {
              i++;
              tok = tok substr(line, i, 1);
            } else if (ch == quote) {
              quote = "";
            } else {
              tok = tok ch;
            }
          } else {
            if (ch == "\"" || ch == sq) {
              quote = ch;
              in_tok = 1;
            } else if (ch ~ /[[:space:],\[\]\(\)\{\};]/) {
              if (in_tok) {
                emit_if_manifest(tok, prev);
                prev = tok;
                tok = "";
                in_tok = 0;
              }
            } else {
              tok = tok ch;
              in_tok = 1;
            }
          }
        }
        if (in_tok) {
          emit_if_manifest(tok, prev);
        }
      }
    ' "$PIPELINE_FILE"
  )
fi

# 3. Append explicit CLI --manifest-path arguments.
for cli_manifest in "${EXTRA_MANIFESTS[@]+"${EXTRA_MANIFESTS[@]}"}"; do
  if ! add_manifest_if_new "$cli_manifest"; then
    echo "error: --manifest-path file not found: ${cli_manifest}" >&2
    exit 1
  fi
done

if [[ "${#MANIFESTS[@]}" -eq 0 ]]; then
  echo "error: no Cargo.toml manifests found under ${REPO_ROOT_ABS}" >&2
  exit 1
fi

# Order deterministically with root Cargo.toml first, then sorted secondary manifests.
ORDERED_MANIFESTS=()
ROOT_MANIFEST="${REPO_ROOT_ABS}/Cargo.toml"
SECONDARY_MANIFESTS=()
for m in "${MANIFESTS[@]}"; do
  if [[ "$m" == "$ROOT_MANIFEST" ]]; then
    ORDERED_MANIFESTS+=("$m")
  else
    SECONDARY_MANIFESTS+=("$m")
  fi
done
if [[ "${#SECONDARY_MANIFESTS[@]}" -gt 0 ]]; then
  while IFS= read -r -d '' sorted_m; do
    ORDERED_MANIFESTS+=("$sorted_m")
  done < <(printf '%s\0' "${SECONDARY_MANIFESTS[@]}" | LC_ALL=C sort -z)
fi

format_display_path() {
  local abs="$1"
  if [[ "$abs" == "${REPO_ROOT_ABS}/"* ]]; then
    printf '%s' "${abs#"${REPO_ROOT_ABS}/"}"
  else
    printf '%s' "$abs"
  fi
}

if [[ "$LIST_MANIFESTS" -eq 1 ]]; then
  for m in "${ORDERED_MANIFESTS[@]}"; do
    printf '%s\n' "$(format_display_path "$m")"
  done
  exit 0
fi

ADVISORY_DB_DIR="${TARGET_CARGO_HOME}/advisory-db"

if [[ "$DRY_RUN" -eq 0 ]]; then
  command -v cargo >/dev/null 2>&1 || { echo "error: cargo binary not found on PATH" >&2; exit 1; }
  if [[ "$WITH_ADVISORY_DB" -eq 1 ]]; then
    if [[ "$CARGO_OFFLINE" -eq 1 ]]; then
      if [[ ! -d "${ADVISORY_DB_DIR}/.git" ]]; then
        echo "error: offline mode requires an existing RustSec advisory-db git clone at ${ADVISORY_DB_DIR}; run without --offline first" >&2
        exit 1
      fi
    else
      command -v git >/dev/null 2>&1 || { echo "error: git binary not found on PATH" >&2; exit 1; }
    fi
  fi
  mkdir -p "$TARGET_CARGO_HOME"
fi

for m in "${ORDERED_MANIFESTS[@]}"; do
  cargo_args=(fetch --locked)
  if [[ "$CARGO_OFFLINE" -eq 1 ]]; then
    cargo_args+=(--offline)
  fi
  cargo_args+=(--manifest-path "$m")
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf 'CARGO_HOME=%q cargo' "$TARGET_CARGO_HOME"
    for arg in "${cargo_args[@]}"; do
      printf ' %q' "$arg"
    done
    printf '\n'
  else
    echo "Hydrating Cargo cache (${TARGET_CARGO_HOME}) for $(format_display_path "$m")..."
    CARGO_HOME="$TARGET_CARGO_HOME" cargo "${cargo_args[@]}"
  fi
done

if [[ "$WITH_ADVISORY_DB" -eq 1 ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    if [[ -d "${ADVISORY_DB_DIR}/.git" ]]; then
      if command -v git >/dev/null 2>&1; then
        current_origin="$(git -C "$ADVISORY_DB_DIR" remote get-url origin 2>/dev/null || true)"
        if [[ "$current_origin" != "$ADVISORY_DB_URL" ]]; then
          if [[ -n "$current_origin" ]]; then
            printf 'git -C %q remote set-url origin %q\n' "$ADVISORY_DB_DIR" "$ADVISORY_DB_URL"
          else
            printf 'git -C %q remote add origin %q\n' "$ADVISORY_DB_DIR" "$ADVISORY_DB_URL"
          fi
        fi
      fi
      printf 'git -C %q fetch --depth 1 -- origin\n' "$ADVISORY_DB_DIR"
      printf 'git -C %q reset --hard FETCH_HEAD\n' "$ADVISORY_DB_DIR"
    else
      printf 'git clone --depth 1 -- %q %q\n' "$ADVISORY_DB_URL" "$ADVISORY_DB_DIR"
    fi
  elif [[ "$CARGO_OFFLINE" -eq 1 ]]; then
    if [[ ! -d "${ADVISORY_DB_DIR}/.git" ]]; then
      echo "error: offline mode requires an existing RustSec advisory-db git clone at ${ADVISORY_DB_DIR}; run without --offline first" >&2
      exit 1
    fi
    echo "Verified existing RustSec advisory-db cache (${ADVISORY_DB_DIR}) in offline mode."
  else
    if [[ -d "${ADVISORY_DB_DIR}/.git" ]]; then
      current_origin="$(git -C "$ADVISORY_DB_DIR" remote get-url origin 2>/dev/null || true)"
      if [[ "$current_origin" != "$ADVISORY_DB_URL" ]]; then
        echo "Updating RustSec advisory-db origin URL (${ADVISORY_DB_URL})..."
        if [[ -n "$current_origin" ]]; then
          git -C "$ADVISORY_DB_DIR" remote set-url origin "$ADVISORY_DB_URL"
        else
          git -C "$ADVISORY_DB_DIR" remote add origin "$ADVISORY_DB_URL"
        fi
      fi
      echo "Updating RustSec advisory-db (${ADVISORY_DB_DIR})..."
      git -C "$ADVISORY_DB_DIR" fetch --depth 1 -- origin
      git -C "$ADVISORY_DB_DIR" reset --hard FETCH_HEAD
    else
      echo "Cloning RustSec advisory-db (${ADVISORY_DB_URL} -> ${ADVISORY_DB_DIR})..."
      git clone --depth 1 -- "$ADVISORY_DB_URL" "$ADVISORY_DB_DIR"
    fi
  fi
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  chmod -R a+rX "$TARGET_CARGO_HOME"
  echo "Hydrated ${#ORDERED_MANIFESTS[@]} Cargo manifest(s) into ${TARGET_CARGO_HOME}."
fi
