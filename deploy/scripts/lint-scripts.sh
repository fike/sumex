#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs shellcheck -x across all shell scripts in deploy/scripts without shell globbing in pipeline.ts.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

command -v shellcheck >/dev/null 2>&1 || {
  echo "error: shellcheck binary not found on PATH" >&2
  exit 1
}

shopt -s nullglob
SCRIPTS=("${ROOT_DIR}"/deploy/scripts/*.sh)
if [[ "${#SCRIPTS[@]}" -eq 0 ]]; then
  echo "error: no shell scripts found in ${ROOT_DIR}/deploy/scripts" >&2
  exit 1
fi

exec shellcheck -x "${SCRIPTS[@]}"
