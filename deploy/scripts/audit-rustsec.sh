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
PASS_ARGS=()
SEEN_DOUBLE_DASH=0

for arg in "$@"; do
  if [[ "$SEEN_DOUBLE_DASH" -eq 0 && "$arg" == "--" ]]; then
    SEEN_DOUBLE_DASH=1
    PASS_ARGS+=("$arg")
  elif [[ "$SEEN_DOUBLE_DASH" -eq 0 && "$arg" == "--offline" ]]; then
    OFFLINE_MODE=1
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
  exec cargo audit --no-fetch --db "$ADVISORY_DB" ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
fi

command -v cargo >/dev/null 2>&1 || { echo "error: cargo binary not found on PATH" >&2; exit 1; }
exec cargo audit ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
