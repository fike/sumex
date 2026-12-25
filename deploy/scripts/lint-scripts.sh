#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs shellcheck -x across deploy/scripts/*.sh and python3 -m py_compile (plus
# ruff check when installed) across deploy/scripts/*.py and deploy/scripts/lib/*.py
# (default), or actionlint across .github/workflows/*.{yml,yaml} (--actions)
# without shell globbing or .git lookup.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="shell"

case "${1:-}" in
  "")
    ;;
  --shell)
    MODE="shell"
    ;;
  --actions)
    MODE="actions"
    ;;
  -h|--help)
    cat <<'EOF'
Usage: lint-scripts.sh [--shell | --actions]

Options:
  --shell    Run shellcheck -x across deploy/scripts/*.sh and py_compile/ruff across deploy/scripts/{,lib/}*.py (default)
  --actions  Run actionlint explicitly over .github/workflows/*.{yml,yaml}
  -h, --help Show this help message
EOF
    exit 0
    ;;
  *)
    echo "error: unknown option '$1'" >&2
    exit 1
    ;;
esac

shopt -s nullglob

if [[ "$MODE" == "actions" ]]; then
  command -v actionlint >/dev/null 2>&1 || {
    echo "error: actionlint binary not found on PATH" >&2
    exit 1
  }
  WORKFLOWS=("${ROOT_DIR}"/.github/workflows/*.yml "${ROOT_DIR}"/.github/workflows/*.yaml)
  if [[ "${#WORKFLOWS[@]}" -eq 0 ]]; then
    echo "error: no workflow files found in ${ROOT_DIR}/.github/workflows" >&2
    exit 1
  fi
  exec actionlint "${WORKFLOWS[@]}"
fi

command -v shellcheck >/dev/null 2>&1 || {
  echo "error: shellcheck binary not found on PATH" >&2
  exit 1
}

SCRIPTS=("${ROOT_DIR}"/deploy/scripts/*.sh "${ROOT_DIR}"/deploy/scripts/lib/*.sh)
if [[ "${#SCRIPTS[@]}" -eq 0 ]]; then
  echo "error: no shell scripts found in ${ROOT_DIR}/deploy/scripts" >&2
  exit 1
fi

shellcheck -x "${SCRIPTS[@]}"

PY_SCRIPTS=("${ROOT_DIR}"/deploy/scripts/*.py "${ROOT_DIR}"/deploy/scripts/lib/*.py)
if [[ "${#PY_SCRIPTS[@]}" -gt 0 ]]; then
  command -v python3 >/dev/null 2>&1 || {
    echo "error: python3 binary not found on PATH" >&2
    exit 1
  }
  PYCACHE_TMP="$(mktemp -d)"
  trap 'rm -rf "$PYCACHE_TMP"' EXIT
  PYTHONPYCACHEPREFIX="$PYCACHE_TMP" python3 -m py_compile "${PY_SCRIPTS[@]}"
  if command -v ruff >/dev/null 2>&1; then
    ruff check "${PY_SCRIPTS[@]}"
  fi
fi
