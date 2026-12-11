#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs OpenSSF Scorecard locally against a clean snapshot of the repository
# and enforces 10/10 on core supply-chain checks (Binary-Artifacts,
# Dependency-Update-Tool, License, Pinned-Dependencies, Security-Policy, Vulnerabilities).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCORECARD_IMAGE="ghcr.io/ossf/scorecard@sha256:70b14bcf41b0a1dda48742257a95bf284f81a6dca866e5c96e3f533bb102666f"
TMP_DIR="$(mktemp -d)"
SNAP_DIR="${TMP_DIR}/repo"
OUT_JSON="${TMP_DIR}/scorecard.json"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cd "$ROOT_DIR"

mkdir -p "$SNAP_DIR"
if [[ -e "${ROOT_DIR}/.git" ]]; then
  git ls-files -z --cached --others --exclude-standard | xargs -0 cp --parents -t "$SNAP_DIR"
else
  tar \
    --exclude='./target' \
    --exclude='./dist' \
    --exclude='./node_modules' \
    --exclude='./.sumex-data*' \
    --exclude='./mutants.out*' \
    -cf - . | tar -xf - -C "$SNAP_DIR"
fi
chmod 0755 "$TMP_DIR"
chmod -R a+rX "$SNAP_DIR"

echo "Running OpenSSF Scorecard (${SCORECARD_IMAGE})..."
docker run --rm -v "${SNAP_DIR}:/repo:ro" "$SCORECARD_IMAGE" \
  --local=/repo \
  --format=json > "$OUT_JSON" || true

if [[ ! -s "$OUT_JSON" ]]; then
  echo "error: Scorecard did not produce ${OUT_JSON}" >&2
  exit 1
fi

python3 - "$OUT_JSON" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)

required_mins = {
    "Binary-Artifacts": 10,
    "Dependency-Update-Tool": 10,
    "License": 9,  # Local mode max is 9/10; 10/10 adds GitHub API license classification.
    "Pinned-Dependencies": 10,
    "Security-Policy": 10,
    "Vulnerabilities": 10,
}

scores = {}
print(f"OpenSSF Scorecard Aggregate: {data.get('score', '?')}/10")
for chk in data.get("checks", []):
    name = chk.get("name", "")
    score = chk.get("score", -1)
    reason = chk.get("reason", "")
    scores[name] = score
    print(f"  - {name:<24} {score:>2}/10 | {reason}")
    for d in chk.get("details") or []:
        if "Warn:" in d:
            print(f"      {d}")

failed = [
    f"{name} ({scores.get(name, -1)} < {minimum})"
    for name, minimum in sorted(required_mins.items())
    if scores.get(name, -1) < minimum
]
if failed:
    print(f"\nerror: required Scorecard checks below threshold: {', '.join(failed)}", file=sys.stderr)
    sys.exit(1)

print("\nAll 6 required local OpenSSF Scorecard checks met their target scores.")
PY
