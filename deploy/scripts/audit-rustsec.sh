#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs `cargo audit` in online or fail-closed offline mode for Pool B Kata sandboxes
# and air-gapped developer environments.
set -euo pipefail

if [[ -n "${CARGO_HOME:-}" ]]; then
  CARGO_HOME_DIR="$CARGO_HOME"
elif [[ -n "${HOME:-}" ]]; then
  CARGO_HOME_DIR="${HOME}/.cargo"
else
  echo "error: neither CARGO_HOME nor HOME is set" >&2
  exit 1
fi

ADVISORY_DB="${SUMEX_ADVISORY_DB_DIR:-${CARGO_HOME_DIR}/advisory-db}"

OFFLINE_MODE=0
NO_YANKED=0
HAS_DENY_YANKED=0
HAS_FILE_ARG=0
PASS_ARGS=()
SEEN_DOUBLE_DASH=0
PREV_IS_DENY=0
PREV_IS_FILE=0

for arg in "$@"; do
  if [[ "$SEEN_DOUBLE_DASH" -eq 0 ]]; then
    if [[ "$PREV_IS_DENY" -eq 1 ]]; then
      [[ "$arg" == "yanked" ]] && HAS_DENY_YANKED=1
      PREV_IS_DENY=0
      PASS_ARGS+=("$arg")
      continue
    fi
    if [[ "$PREV_IS_FILE" -eq 1 ]]; then
      PREV_IS_FILE=0
      PASS_ARGS+=("$arg")
      continue
    fi
    case "$arg" in
      --)
        SEEN_DOUBLE_DASH=1
        PASS_ARGS+=("$arg")
        ;;
      --offline)
        OFFLINE_MODE=1
        ;;
      --no-yanked)
        NO_YANKED=1
        PASS_ARGS+=("$arg")
        ;;
      --deny|-D)
        PREV_IS_DENY=1
        PASS_ARGS+=("$arg")
        ;;
      --deny=yanked|-Dyanked)
        HAS_DENY_YANKED=1
        PASS_ARGS+=("$arg")
        ;;
      --file|-f)
        HAS_FILE_ARG=1
        PREV_IS_FILE=1
        PASS_ARGS+=("$arg")
        ;;
      --file=*|-f?*)
        HAS_FILE_ARG=1
        PASS_ARGS+=("$arg")
        ;;
      *)
        PASS_ARGS+=("$arg")
        ;;
    esac
  else
    PASS_ARGS+=("$arg")
  fi
done

case "${CARGO_NET_OFFLINE:-}" in
  [Tt][Rr][Uu][Ee]|1)
    OFFLINE_MODE=1
    ;;
esac

CONFIG_TOML="${CARGO_HOME_DIR}/config.toml"
if [[ "$OFFLINE_MODE" -eq 0 && -f "$CONFIG_TOML" ]]; then
  if awk '
    BEGIN { in_net = 0; seen_section = 0; offline = 0 }
    {
      line = $0
      sub(/\r$/, "", line)
      sub(/^[[:space:]]+/, "", line)
      if (line == "" || line ~ /^#/) next
      if (line ~ /^\[/) {
        seen_section = 1
        if (line ~ /^\[[[:space:]]*net[[:space:]]*\][[:space:]]*(#.*)?$/) {
          in_net = 1
        } else {
          in_net = 0
        }
        next
      }
      if (in_net) {
        if (line ~ /^offline[[:space:]]*=[[:space:]]*true[[:space:]]*(#.*)?$/) {
          offline = 1
        } else if (line ~ /^offline[[:space:]]*=[[:space:]]*false[[:space:]]*(#.*)?$/) {
          offline = 0
        }
      } else if (!seen_section) {
        if (line ~ /^net\.offline[[:space:]]*=[[:space:]]*true[[:space:]]*(#.*)?$/) {
          offline = 1
        } else if (line ~ /^net\.offline[[:space:]]*=[[:space:]]*false[[:space:]]*(#.*)?$/) {
          offline = 0
        }
      }
    }
    END { exit (offline ? 0 : 1) }
  ' "$CONFIG_TOML"; then
    OFFLINE_MODE=1
  fi
fi

YANKED_ARGS=()
if [[ "$NO_YANKED" -eq 0 && "$HAS_DENY_YANKED" -eq 0 ]]; then
  if [[ "$OFFLINE_MODE" -eq 1 ]]; then
    REGISTRY_INDEX_DIR="${CARGO_HOME_DIR}/registry/index"
    HAS_REGISTRY_INDEX=""
    if [[ -d "$REGISTRY_INDEX_DIR" ]]; then
      HAS_REGISTRY_INDEX="$(set +o pipefail; find "${REGISTRY_INDEX_DIR}/." -type f 2>/dev/null | head -n 1 || true)"
    fi
    if [[ -n "$HAS_REGISTRY_INDEX" ]]; then
      YANKED_ARGS=(--deny yanked)
    else
      echo "note: offline CARGO_HOME lacks populated '${REGISTRY_INDEX_DIR}'; skipping --deny yanked (hydrate with ./deploy/scripts/hydrate-cargo-cache.sh)" >&2
    fi
  else
    YANKED_ARGS=(--deny yanked)
  fi
fi

if [[ "$OFFLINE_MODE" -eq 1 ]]; then
  HAS_ADVISORY_FILES=""
  if [[ -d "$ADVISORY_DB" ]]; then
    HAS_ADVISORY_FILES="$(set +o pipefail; find "${ADVISORY_DB}/." -type f 2>/dev/null | head -n 1 || true)"
  fi
  if [[ -z "$HAS_ADVISORY_FILES" ]]; then
    echo "error: offline cargo audit requires a populated RustSec advisory-db at '${ADVISORY_DB}'; populate the offline cache with './deploy/scripts/hydrate-cargo-cache.sh --with-advisory-db' or set SUMEX_ADVISORY_DB_DIR" >&2
    exit 1
  fi
  command -v cargo >/dev/null 2>&1 || { echo "error: cargo binary not found on PATH" >&2; exit 1; }
  if [[ "$HAS_FILE_ARG" -eq 0 && -f "fuzz/Cargo.lock" ]]; then
    cargo audit --no-fetch --db "$ADVISORY_DB" ${YANKED_ARGS[@]+"${YANKED_ARGS[@]}"} ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
    exec cargo audit --no-fetch --db "$ADVISORY_DB" ${YANKED_ARGS[@]+"${YANKED_ARGS[@]}"} ${PASS_ARGS[@]+"${PASS_ARGS[@]}"} --file fuzz/Cargo.lock
  fi
  exec cargo audit --no-fetch --db "$ADVISORY_DB" ${YANKED_ARGS[@]+"${YANKED_ARGS[@]}"} ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
fi

command -v cargo >/dev/null 2>&1 || { echo "error: cargo binary not found on PATH" >&2; exit 1; }
if [[ "$HAS_FILE_ARG" -eq 0 && -f "fuzz/Cargo.lock" ]]; then
  cargo audit ${YANKED_ARGS[@]+"${YANKED_ARGS[@]}"} ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
  exec cargo audit ${YANKED_ARGS[@]+"${YANKED_ARGS[@]}"} ${PASS_ARGS[@]+"${PASS_ARGS[@]}"} --file fuzz/Cargo.lock
fi
exec cargo audit ${YANKED_ARGS[@]+"${YANKED_ARGS[@]}"} ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
