#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies that all container images in `deploy/docker/Dockerfile*` are pinned
# by immutable `@sha256:` digests and stay synchronized with helper scripts.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOOLS_DOCKERFILE="${ROOT_DIR}/deploy/docker/Dockerfile.tools"
SCORECARD_SCRIPT="${ROOT_DIR}/deploy/scripts/run-scorecard.sh"
HELM_SCRIPT="${ROOT_DIR}/deploy/scripts/test-helm-sdk.sh"

# 1. Every external FROM (not referencing a local build stage) must pin @sha256:...
python3 - "${ROOT_DIR}/deploy/docker" <<'PY'
import glob, os, re, sys

docker_dir = sys.argv[1]
stage_re = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([A-Za-z0-9._-]+))?\s*$", re.IGNORECASE)
digest_re = re.compile(r"@sha256:[0-9a-f]{64}$")

for path in sorted(glob.glob(os.path.join(docker_dir, "Dockerfile*"))):
    stages = set()
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = stage_re.match(line)
            if not m:
                continue
            image, alias = m.group(1), m.group(2)
            if image not in stages and not digest_re.search(image):
                raise SystemExit(
                    f"error: {os.path.relpath(path)}:{lineno} external FROM '{image}' must be pinned with @sha256:<64-hex>"
                )
            if alias:
                stages.add(alias)
PY

# 2. Verify script-pinned container digests match Dependabot-tracked Dockerfile.tools.
python3 - "$TOOLS_DOCKERFILE" "$SCORECARD_SCRIPT" "$HELM_SCRIPT" <<'PY'
import re, sys

tools_path, scorecard_path, helm_path = sys.argv[1:4]
stage_images = {}
with open(tools_path, "r", encoding="utf-8") as fh:
    for line in fh:
        m = re.match(r"^\s*FROM\s+(\S+)\s+AS\s+([A-Za-z0-9_-]+)\s*$", line, re.IGNORECASE)
        if m:
            stage_images[m.group(2)] = m.group(1)

if "scorecard" not in stage_images or "helm" not in stage_images:
    raise SystemExit(f"error: {tools_path} must define 'scorecard' and 'helm' stages")

def extract_script_image(path: str, var_name: str) -> str:
    pat = re.compile(rf'{var_name}="(?:\$\{{{var_name}:-)?([^"}}]+)\}}?"')
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            m = pat.search(line)
            if m:
                return m.group(1)
    raise SystemExit(f"error: could not find {var_name} default assignment in {path}")

sc_img = extract_script_image(scorecard_path, "SCORECARD_IMAGE")
hm_img = extract_script_image(helm_path, "HELM_IMAGE")

if sc_img != stage_images["scorecard"]:
    raise SystemExit(
        f"error: SCORECARD_IMAGE mismatch:\n  script: {sc_img}\n  tools : {stage_images['scorecard']}"
    )
if hm_img != stage_images["helm"]:
    raise SystemExit(
        f"error: HELM_IMAGE mismatch:\n  script: {hm_img}\n  tools : {stage_images['helm']}"
    )

print(f"Verified image digests in sync: scorecard={sc_img} helm={hm_img}")
PY
