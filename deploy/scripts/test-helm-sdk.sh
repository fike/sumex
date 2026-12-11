#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end verification for @sumex/sdk packaging/ESM+CJS consumers and deploy/helm/sumex Helm chart.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SDK_DIR="${ROOT_DIR}/sdks/typescript"
CHART_REL="deploy/helm/sumex"
HELM_IMAGE="alpine/helm@sha256:7a67b35df96f2ebc295072d4748a82853224c8ea70eed5aaddc107482d0589ba"
TMP_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

run_helm() {
  if command -v helm >/dev/null 2>&1; then
    helm "$@"
  else
    docker run --rm -v "${ROOT_DIR}:/work:ro" -w /work "$HELM_IMAGE" "$@"
  fi
}

cd "$ROOT_DIR"

echo "[1/5] Building and running @sumex/sdk unit tests..."
npm --prefix "$SDK_DIR" test

echo "[2/5] Packing @sumex/sdk tarball and verifying isolated ESM + CJS consumer..."
TGZ_NAME="$(cd "$SDK_DIR" && npm pack --pack-destination "$TMP_DIR" --silent | tail -n 1)"
mkdir -p "${TMP_DIR}/consumer/node_modules/@sumex/sdk"
printf '{"name":"sumex-sdk-consumer","version":"0.0.0","private":true}\n' > "${TMP_DIR}/consumer/package.json"
tar -xzf "${TMP_DIR}/${TGZ_NAME}" --strip-components=1 -C "${TMP_DIR}/consumer/node_modules/@sumex/sdk"

node --input-type=module -e '
  import assert from "node:assert/strict";
  import { createRequire } from "node:module";
  const req = createRequire("'"${TMP_DIR}/consumer/package.json"'");
  const cjs = req("@sumex/sdk");
  const esm = await import("'"${TMP_DIR}/consumer/node_modules/@sumex/sdk/dist/index.mjs"'");
  for (const mod of [esm, cjs]) {
    const p = mod.definePipeline({
      name: "consumer-test",
      steps: mod.parallel([mod.step("s1", { command: ["echo", "ok"] })]),
      evals: [mod.evalStep("e1", { depends_on: ["s1"], rubric: "ok" })],
    });
    assert.equal(p.schema_version, "1.0");
    assert.equal(p.steps[0].id, "s1");
    assert.equal(p.evals[0].id, "e1");
  }
'
test -s "${TMP_DIR}/consumer/node_modules/@sumex/sdk/dist/index.d.ts"
test -s "${TMP_DIR}/consumer/node_modules/@sumex/sdk/dist/index.d.cts"

echo "[3/5] Linting Helm chart (${CHART_REL})..."
run_helm lint --strict "$CHART_REL"

echo "[4/5] Rendering and verifying Helm deployment topologies..."
DEFAULT_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system)"
printf '%s\n' "$DEFAULT_YAML" | grep -q "kind: PersistentVolumeClaim"
printf '%s\n' "$DEFAULT_YAML" | grep -q "sumex-worker-warm"
printf '%s\n' "$DEFAULT_YAML" | grep -q "\-\-runner=hybrid"

FULL_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.runner=cluster \
  --set kataPool.enabled=true \
  --set workerPool.autoscaling.keda.enabled=true \
  --set networkPolicy.enabled=true \
  --set controlPlane.ingress.enabled=true)"
for expected in \
  "kind: SandboxTemplate" \
  "kind: SandboxWarmPool" \
  "kind: ScaledObject" \
  "kind: Role" \
  "kind: NetworkPolicy" \
  "kind: Ingress"; do
  if ! printf '%s\n' "$FULL_YAML" | grep -q "$expected"; then
    echo "error: expected '${expected}' in multi-tier Helm template output" >&2
    exit 1
  fi
done

EPHEMERAL_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set workerPool.enabled=false \
  --set controlPlane.persistence.enabled=false \
  --set controlPlane.runner=local)"
if printf '%s\n' "$EPHEMERAL_YAML" | grep -qE "kind: PersistentVolumeClaim|worker-warm"; then
  echo "error: ephemeral single-node profile rendered PVC or worker deployment" >&2
  exit 1
fi

echo "[5/5] Testing values.schema.json rejection on invalid runner mode..."
if run_helm template sumex "$CHART_REL" --set controlPlane.runner=invalid-mode >/dev/null 2>&1; then
  echo "error: Helm accepted invalid controlPlane.runner value" >&2
  exit 1
fi

echo "All @sumex/sdk and Helm chart verification checks passed."
