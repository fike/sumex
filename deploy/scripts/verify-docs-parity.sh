#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies documentation parity against live Rust/TypeScript/Helm/fuzz sources
# (--mode parity, blocking) and checks prose/table scannability density
# (--mode style, advisory).
# Usage: ./deploy/scripts/verify-docs-parity.sh [--root <dir>] [--mode <parity|style|all>] [--max-words <N>]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MODE="parity"
MAX_WORDS="85"

usage() {
  cat <<'EOF'
Usage: verify-docs-parity.sh [--root <dir>] [--mode <parity|style|all>] [--max-words <N>]

Options:
  --root <dir>              Repository root to inspect (default: script repo root)
  --mode <parity|style|all> Check mode to run (default: parity)
  --max-words <N>           Word threshold for --mode style (default: 85)
  -h, --help                Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "error: --root requires a directory path" >&2
        exit 1
      fi
      ROOT_DIR="$2"
      shift 2
      ;;
    --mode)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "error: --mode requires one of: parity, style, all" >&2
        exit 1
      fi
      MODE="$2"
      shift 2
      ;;
    --max-words)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "error: --max-words requires a positive integer" >&2
        exit 1
      fi
      MAX_WORDS="$2"
      shift 2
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

case "$MODE" in
  parity|style|all)
    ;;
  *)
    echo "error: invalid --mode '${MODE}' (expected parity, style, or all)" >&2
    exit 1
    ;;
esac

if ! [[ "$MAX_WORDS" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: --max-words must be a positive integer, got '${MAX_WORDS}'" >&2
  exit 1
fi

command -v python3 >/dev/null 2>&1 || {
  echo "error: python3 binary not found on PATH" >&2
  exit 1
}

exec python3 "${SCRIPT_DIR}/lib/verify_docs_parity.py" \
  --root "$ROOT_DIR" \
  --mode "$MODE" \
  --max-words "$MAX_WORDS"
