#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs `cargo deny check bans licenses sources` in online or offline mode.
# RustSec advisories and `deny.toml`'s `[advisories] yanked = "deny"` policy are
# enforced separately by `deploy/scripts/audit-rustsec.sh` (`cargo audit --deny yanked`
# when online or when `${CARGO_HOME}/registry/index` is hydrated offline) so
# offline Kata sandboxes can verify bans, licenses, and sources without network.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ -n "${CARGO_HOME:-}" ]]; then
  CARGO_HOME_DIR="$CARGO_HOME"
elif [[ -n "${HOME:-}" ]]; then
  CARGO_HOME_DIR="${HOME}/.cargo"
else
  CARGO_HOME_DIR=""
fi

OFFLINE_MODE=0
SHOW_STATS=0
HAS_MANIFEST_ARG=0
PREV_IS_MANIFEST=0
CHECK_ARGS=()

for arg in "$@"; do
  if [[ "$PREV_IS_MANIFEST" -eq 1 ]]; then
    PREV_IS_MANIFEST=0
    CHECK_ARGS+=("$arg")
    continue
  fi
  case "$arg" in
    --offline)
      OFFLINE_MODE=1
      ;;
    --show-stats|-s)
      SHOW_STATS=1
      ;;
    --manifest-path)
      HAS_MANIFEST_ARG=1
      PREV_IS_MANIFEST=1
      CHECK_ARGS+=("$arg")
      ;;
    --manifest-path=*)
      HAS_MANIFEST_ARG=1
      CHECK_ARGS+=("$arg")
      ;;
    --help|-h)
      cat <<'EOF'
Usage: check-cargo-deny.sh [--offline] [--show-stats] [bans|licenses|sources ...]

Runs `cargo deny check` across `bans`, `licenses`, and `sources` (offline-safe).
Advisories are audited separately by `deploy/scripts/audit-rustsec.sh`.
EOF
      exit 0
      ;;
    *)
      CHECK_ARGS+=("$arg")
      ;;
  esac
done

case "${CARGO_NET_OFFLINE:-}" in
  [Tt][Rr][Uu][Ee]|1)
    OFFLINE_MODE=1
    ;;
esac

CONFIG_TOML="${CARGO_HOME_DIR}/config.toml"
if [[ "$OFFLINE_MODE" -eq 0 && -n "$CARGO_HOME_DIR" && -f "$CONFIG_TOML" ]]; then
  if awk '
    BEGIN { in_net = 0; seen_section = 0; offline = 0 }
    {
      line = $0
      sub(/\r$/, "", line)
      sub(/^[[:space:]]+/, "", line)
      if (line == "" || line ~ /^#/) next
      if (line ~ /^\[/) {
        seen_section = 1
        in_net = (line ~ /^\[[[:space:]]*net[[:space:]]*\][[:space:]]*(#.*)?$/) ? 1 : 0
        next
      }
      if (in_net) {
        if (line ~ /^offline[[:space:]]*=[[:space:]]*true[[:space:]]*(#.*)?$/) offline = 1
        else if (line ~ /^offline[[:space:]]*=[[:space:]]*false[[:space:]]*(#.*)?$/) offline = 0
      } else if (!seen_section) {
        if (line ~ /^net\.offline[[:space:]]*=[[:space:]]*true[[:space:]]*(#.*)?$/) offline = 1
        else if (line ~ /^net\.offline[[:space:]]*=[[:space:]]*false[[:space:]]*(#.*)?$/) offline = 0
      }
    }
    END { exit (offline ? 0 : 1) }
  ' "$CONFIG_TOML"; then
    OFFLINE_MODE=1
  fi
fi

command -v cargo-deny >/dev/null 2>&1 || cargo deny --version >/dev/null 2>&1 || {
  echo "error: cargo-deny binary is not installed" >&2
  exit 1
}

if [[ "${#CHECK_ARGS[@]}" -eq 0 ]]; then
  CHECK_ARGS=(bans licenses sources)
fi

DENY_GLOBAL_ARGS=(--locked)
if [[ "$OFFLINE_MODE" -eq 1 ]]; then
  DENY_GLOBAL_ARGS+=(--offline)
fi

CHECK_FLAGS=()
if [[ "$SHOW_STATS" -eq 1 ]]; then
  CHECK_FLAGS+=(--show-stats)
fi

cd "$ROOT_DIR"
if [[ "$HAS_MANIFEST_ARG" -eq 0 && -f "${ROOT_DIR}/fuzz/Cargo.toml" ]]; then
  FUZZ_DENY_CONFIG="${ROOT_DIR}/deny.toml"
  if [[ -f "${ROOT_DIR}/fuzz/deny.toml" ]]; then
    FUZZ_DENY_CONFIG="${ROOT_DIR}/fuzz/deny.toml"
  fi
  cargo deny "${DENY_GLOBAL_ARGS[@]}" check ${CHECK_FLAGS[@]+"${CHECK_FLAGS[@]}"} "${CHECK_ARGS[@]}"
  exec cargo deny "${DENY_GLOBAL_ARGS[@]}" --manifest-path "${ROOT_DIR}/fuzz/Cargo.toml" --config "$FUZZ_DENY_CONFIG" check ${CHECK_FLAGS[@]+"${CHECK_FLAGS[@]}"} "${CHECK_ARGS[@]}"
fi
exec cargo deny "${DENY_GLOBAL_ARGS[@]}" check ${CHECK_FLAGS[@]+"${CHECK_FLAGS[@]}"} "${CHECK_ARGS[@]}"
