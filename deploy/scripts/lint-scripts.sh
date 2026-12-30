#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs shellcheck -x across deploy/scripts/*.sh and python3 -m py_compile (plus
# ruff check when installed) across deploy/scripts/*.py and deploy/scripts/lib/*.py
# (default), or actionlint across .github/workflows/*.{yml,yaml} (--actions)
# without shell globbing or .git lookup.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_SHELL=0
RUN_ACTIONS=0

usage() {
  cat <<'EOF'
Usage: lint-scripts.sh [--shell] [--actions]

Options:
  --shell    Run shellcheck -x across deploy/scripts/*.sh and py_compile/ruff across deploy/scripts/{,lib/}*.py (default when no mode flag is given)
  --actions  Run actionlint explicitly over .github/workflows/*.{yml,yaml}
  -h, --help Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --shell)
      RUN_SHELL=1
      shift
      ;;
    --actions)
      RUN_ACTIONS=1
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

if [[ "$RUN_SHELL" -eq 0 && "$RUN_ACTIONS" -eq 0 ]]; then
  RUN_SHELL=1
fi

shopt -s nullglob

if [[ "$RUN_SHELL" -eq 1 ]]; then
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
fi

if [[ "$RUN_ACTIONS" -eq 1 ]]; then
  command -v actionlint >/dev/null 2>&1 || {
    echo "error: actionlint binary not found on PATH" >&2
    exit 1
  }
  WORKFLOWS=("${ROOT_DIR}"/.github/workflows/*.yml "${ROOT_DIR}"/.github/workflows/*.yaml)
  if [[ "${#WORKFLOWS[@]}" -eq 0 ]]; then
    echo "error: no workflow files found in ${ROOT_DIR}/.github/workflows" >&2
    exit 1
  fi
  actionlint "${WORKFLOWS[@]}"
fi
