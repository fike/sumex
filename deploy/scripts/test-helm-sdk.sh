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

resolve_yaml_python() {
  local cand
  for cand in "${PYTHON_BIN:-}" python3 /usr/bin/python3 /usr/local/bin/python3; do
    [[ -n "$cand" ]] || continue
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import yaml" >/dev/null 2>&1; then
      command -v "$cand"
      return 0
    fi
  done
  command -v python3
}

PYTHON_YAML="$(resolve_yaml_python)"

YAML_HELPER_DIR="${ROOT_DIR}/deploy/scripts/lib"
export PYTHONDONTWRITEBYTECODE=1
FULL_YAML=""

render_full_yaml() {
  if [[ -z "$FULL_YAML" ]]; then
    FULL_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
      --set controlPlane.runner=cluster \
      --set controlPlane.clusterPool=gpu-warm \
      --set controlPlane.clusterNoWorkerTimeoutSecs=900 \
      --set controlPlane.clusterQueueTimeoutSecs=3600 \
      --set controlPlane.gc.intervalSecs=1200000 \
      --set controlPlane.gc.maxAgeSecs=6048000 \
      --set 'controlPlane.github.repos[0]=org/repo' \
      --set controlPlane.github.pollSecs=1200000 \
      --set controlPlane.github.existingSecret=gh-secret \
      --set controlPlane.github.appId=1234567 \
      --set controlPlane.github.appInstallationId=45123456 \
      --set kataPool.enabled=true \
      --set kataPool.claimTimeoutSecs=180 \
      --set workerPool.autoscaling.keda.enabled=true \
      --set networkPolicy.enabled=true \
      --set networkPolicy.controlPlane.egressEnabled=true \
      --set controlPlane.ingress.enabled=true \
      --set controlPlane.auth.existingSecret=my-auth \
      --set kataPool.auth.existingSecret=my-kata-auth \
      --set workerPool.pdb.enabled=true)"
  fi
}

suite_sdk_pack_and_consumer() {
echo "[1/6] Building, testing, packing @sumex/sdk and verifying isolated ESM + CJS consumer..."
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
}

suite_helm_lint_and_topologies() {
echo "[2/6] Linting Helm chart (${CHART_REL}) and verifying deployment topologies..."
run_helm lint --strict "$CHART_REL"

echo "[4/5] Rendering and verifying Helm deployment topologies..."
DEFAULT_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system)"
grep -q "kind: PersistentVolumeClaim" <<< "$DEFAULT_YAML"
grep -q "sumex-worker-warm" <<< "$DEFAULT_YAML"
grep -q -- "--runner=cluster" <<< "$DEFAULT_YAML"
grep -q -- "--kernel-isolation=best-effort" <<< "$DEFAULT_YAML"
grep -q -- "--hybrid-local-backend=overlay" <<< "$DEFAULT_YAML"
grep -q -- "--cluster-no-worker-timeout-secs=600" <<< "$DEFAULT_YAML"
grep -q -- "--cluster-queue-timeout-secs=1800" <<< "$DEFAULT_YAML"

render_full_yaml
for expected in \
  "kind: SandboxTemplate" \
  "kind: SandboxWarmPool" \
  "kind: ScaledObject" \
  "kind: TriggerAuthentication" \
  "kind: PodDisruptionBudget" \
  "kind: Role" \
  "kind: NetworkPolicy" \
  "kind: Ingress"; do
  if ! grep -q "$expected" <<< "$FULL_YAML"; then
    echo "error: expected '${expected}' in multi-tier Helm template output" >&2
    exit 1
  fi
done

CUSTOM_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set workerPool.autoscaling.keda.enabled=true \
  --set networkPolicy.enabled=true \
  --set networkPolicy.workerEgress.allowPublicEgress=true \
  --set workerPool.pdb.enabled=true \
  --set workerPool.pdb.maxUnavailable=1 \
  --set 'workerPool.extraEnv[0].name=CUSTOM_ENV' \
  --set 'workerPool.extraEnv[0].value=yes' \
  --set 'workerPool.extraVolumes[0].name=extra-vol' \
  --set 'workerPool.extraVolumes[0].emptyDir.sizeLimit=64Mi' \
  --set 'workerPool.extraVolumeMounts[0].name=extra-vol' \
  --set 'workerPool.extraVolumeMounts[0].mountPath=/extra')"

SUMEX_YAML_HELPER_DIR="$YAML_HELPER_DIR" "$PYTHON_YAML" - "$DEFAULT_YAML" "$FULL_YAML" "$CUSTOM_YAML" <<'PY'
import os
import sys

sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml

default_docs = [d for d in yaml.safe_load_all(sys.argv[1]) if d]
full_docs = [d for d in yaml.safe_load_all(sys.argv[2]) if d]
custom_docs = [d for d in yaml.safe_load_all(sys.argv[3]) if d]

def find_doc(docs, kind, name):
    for d in docs:
        if d.get("kind") == kind and d.get("metadata", {}).get("name") == name:
            return d
    raise AssertionError(f"missing {kind}/{name}")

def env_map(container):
    return {item["name"]: item for item in container.get("env", [])}

def assert_tmp_mount(pod_spec, container, label):
    assert container.get("securityContext", {}).get("readOnlyRootFilesystem") is True, (
        f"{label}: expected readOnlyRootFilesystem: true"
    )
    envs = env_map(container)
    assert envs.get("TMPDIR", {}).get("value") == "/tmp", f"{label}: missing TMPDIR=/tmp"
    mounts = {m["name"]: m for m in container.get("volumeMounts", [])}
    assert mounts.get("tmp", {}).get("mountPath") == "/tmp", f"{label}: missing /tmp volumeMount"
    vols = {v["name"]: v for v in pod_spec.get("volumes", [])}
    tmp_vol = vols.get("tmp", {})
    assert tmp_vol.get("emptyDir", {}).get("sizeLimit"), f"{label}: missing bounded emptyDir.sizeLimit on tmp"

# Default profile checks
assert not any(d.get("kind") == "PodDisruptionBudget" for d in default_docs), "PDB should be disabled by default"
assert not any(d.get("kind") == "NetworkPolicy" for d in default_docs), "NetworkPolicy should be disabled by default"
default_cp = find_doc(default_docs, "Deployment", "sumex-control-plane")
assert default_cp["spec"].get("strategy", {}).get("type") == "Recreate", (
    "control-plane with persistence.enabled=true must use Recreate strategy to avoid RWO Multi-Attach deadlock"
)
assert default_cp["spec"]["template"]["spec"].get("automountServiceAccountToken") is False, (
    "control-plane without kataPool must set automountServiceAccountToken: false"
)
assert_tmp_mount(default_cp["spec"]["template"]["spec"], default_cp["spec"]["template"]["spec"]["containers"][0], "default control-plane")
default_worker = find_doc(default_docs, "Deployment", "sumex-worker-warm")
assert default_worker["spec"]["template"]["spec"].get("automountServiceAccountToken") is False, "default worker automountServiceAccountToken must be false"
assert_tmp_mount(default_worker["spec"]["template"]["spec"], default_worker["spec"]["template"]["spec"]["containers"][0], "default worker")

# Full hardened profile checks
cp = find_doc(full_docs, "Deployment", "sumex-control-plane")
cp_pod = cp["spec"]["template"]["spec"]
cp_ctr = cp_pod["containers"][0]
assert_tmp_mount(cp_pod, cp_ctr, "full control-plane")
cp_args = cp_ctr.get("args", [])
assert "--cluster-pool=gpu-warm" in cp_args, f"expected controlPlane.clusterPool wired in args: {cp_args}"
assert "--cluster-no-worker-timeout-secs=900" in cp_args, f"expected controlPlane.clusterNoWorkerTimeoutSecs wired in args: {cp_args}"
assert "--cluster-queue-timeout-secs=3600" in cp_args, f"expected controlPlane.clusterQueueTimeoutSecs wired in args: {cp_args}"
assert "--k8s-claim-timeout-secs=180" in cp_args, f"expected kataPool.claimTimeoutSecs wired in args: {cp_args}"
assert "--k8s-max-concurrent-claims=2" in cp_args, f"expected default kataPool.maxConcurrentClaims=warmReplicas(2) in args: {cp_args}"
assert "--k8s-max-claims-per-run=1" in cp_args, f"expected default kataPool.maxClaimsPerRun=1 in args: {cp_args}"
assert "--k8s-run-scoped-leases=true" in cp_args, f"expected default kataPool.runScopedLeases=true in args: {cp_args}"
assert "--gc-interval-secs=1200000" in cp_args, f"gc.intervalSecs rendered unexpectedly (scientific notation?): {cp_args}"
assert "--gc-max-age-secs=6048000" in cp_args, f"gc.maxAgeSecs rendered unexpectedly (scientific notation?): {cp_args}"
assert "--github-poll-secs=1200000" in cp_args, f"github.pollSecs rendered unexpectedly: {cp_args}"
assert "--github-app-id=1234567" in cp_args, f"github.appId rendered unexpectedly: {cp_args}"
assert "--github-app-installation-id=45123456" in cp_args, f"github.appInstallationId rendered unexpectedly: {cp_args}"
assert not any("e+" in a.lower() for a in cp_args if a.startswith("--")), f"scientific notation detected in args: {cp_args}"
cp_vols = {v["name"]: v for v in cp_pod.get("volumes", [])}
gh_vol = cp_vols.get("github-app-key", {}).get("secret", {})
assert gh_vol.get("defaultMode") == 0o440, f"github-app-key defaultMode must be 0440 (288), got: {gh_vol}"
assert env_map(cp_ctr)["SUMEX_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"] == {
    "name": "my-auth",
    "key": "auth-token",
}, "control-plane SUMEX_AUTH_TOKEN secretKeyRef mismatch"

role = find_doc(full_docs, "Role", "sumex-control-plane")
role_resources = sorted(r for rule in role.get("rules", []) for r in rule.get("resources", []))
assert role_resources == ["pods", "sandboxclaims"], f"RBAC role must strictly allow pods and sandboxclaims, got: {role_resources}"

worker = find_doc(full_docs, "Deployment", "sumex-worker-warm")
worker_pod = worker["spec"]["template"]["spec"]
worker_ctr = worker_pod["containers"][0]
assert worker_pod.get("automountServiceAccountToken") is False, "worker automountServiceAccountToken must be false"
assert_tmp_mount(worker_pod, worker_ctr, "full worker")
for probe in ("startupProbe", "livenessProbe", "readinessProbe"):
    assert worker_ctr.get(probe, {}).get("tcpSocket", {}).get("port") == "worker-grpc", (
        f"worker missing {probe} tcpSocket on worker-grpc"
    )
worker_auth = env_map(worker_ctr).get("SUMEX_AUTH_TOKEN", {}).get("valueFrom", {}).get("secretKeyRef", {})
assert worker_auth.get("name") == "my-auth" and worker_auth.get("key") == "auth-token", (
    f"worker SUMEX_AUTH_TOKEN mismatch: {worker_auth}"
)

kata = find_doc(full_docs, "SandboxTemplate", "sumex-kata-template")
kata_egress_ports = {
    (p.get("protocol"), p.get("port"))
    for rule in kata["spec"]["networkPolicy"].get("egress", [])
    for p in rule.get("ports", [])
}
assert ("UDP", 53) in kata_egress_ports and ("TCP", 53) in kata_egress_ports, (
    f"Kata SandboxTemplate networkPolicy.egress missing DNS port 53: {kata_egress_ports}"
)
kata_pod = kata["spec"]["podTemplate"]["spec"]
kata_ctr = kata_pod["containers"][0]
assert kata_pod.get("automountServiceAccountToken") is False, "kata automountServiceAccountToken must be false"
assert "--max-slots=1" in kata_ctr.get("args", []), f"expected default kataPool.maxSlots=1 in args: {kata_ctr.get('args', [])}"
assert "--share-cargo-target" in kata_ctr.get("args", []), f"expected default kataPool.shareCargoTarget=true in args: {kata_ctr.get('args', [])}"
assert_tmp_mount(kata_pod, kata_ctr, "full kata")
assert "SUMEX_AUTH_TOKEN" not in env_map(kata_ctr), "kata must not mount admin SUMEX_AUTH_TOKEN"
assert env_map(kata_ctr)["SUMEX_WORKER_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"] == {
    "name": "my-kata-auth",
    "key": "kata-worker-auth-token",
    "optional": False,
}, "kata SUMEX_WORKER_AUTH_TOKEN secretKeyRef mismatch"

trig_auth = find_doc(full_docs, "TriggerAuthentication", "sumex-worker-keda-auth")
assert trig_auth["apiVersion"] == "keda.sh/v1alpha1"
assert trig_auth["spec"]["secretTargetRef"] == [
    {"parameter": "bearerToken", "name": "my-auth", "key": "auth-token"}
], f"unexpected TriggerAuthentication secretTargetRef: {trig_auth['spec']}"

scaled_obj = find_doc(full_docs, "ScaledObject", "sumex-worker-warm")
trigger = scaled_obj["spec"]["triggers"][0]
assert trigger["type"] == "metrics-api"
assert trigger["metadata"].get("authMode") == "bearer", "KEDA metrics-api trigger missing authMode: bearer"
assert trigger.get("authenticationRef", {}).get("name") == "sumex-worker-keda-auth", (
    "KEDA trigger missing authenticationRef"
)

pdb = find_doc(full_docs, "PodDisruptionBudget", "sumex-worker-warm")
assert pdb["apiVersion"] == "policy/v1"
assert pdb["spec"].get("minAvailable") == 1
assert "maxUnavailable" not in pdb["spec"]

cp_np = find_doc(full_docs, "NetworkPolicy", "sumex-control-plane")
assert "Ingress" in cp_np.get("spec", {}).get("policyTypes", [])
cp_ingress_ports = {
    p["port"]
    for rule in cp_np["spec"].get("ingress", [])
    for p in rule.get("ports", [])
}
assert {50051, 8080}.issubset(cp_ingress_ports), f"control-plane NetworkPolicy missing ports: {cp_ingress_ports}"
http_rules = [
    rule for rule in cp_np["spec"].get("ingress", [])
    if any(p.get("port") == 8080 for p in rule.get("ports", []))
]
assert http_rules and http_rules[0].get("from") == [{"podSelector": {}}], (
    f"control-plane HTTP NetworkPolicy must default to same-namespace podSelector: {http_rules}"
)
grpc_sources = cp_np["spec"]["ingress"][0].get("from", [])
grpc_components = {
    src.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")
    for src in grpc_sources
}
assert {"worker-pool", "kata-pool"}.issubset(grpc_components), (
    f"control-plane gRPC ingress must allow worker-pool and kata-pool: {grpc_components}"
)
assert "Egress" in cp_np.get("spec", {}).get("policyTypes", []), "expected Egress in control-plane NetworkPolicy"
cp_egress_ports = {
    (p.get("protocol"), p.get("port"))
    for rule in cp_np["spec"].get("egress", [])
    for p in rule.get("ports", [])
}
assert ("UDP", 53) in cp_egress_ports and ("TCP", 53) in cp_egress_ports, cp_egress_ports
cp_egress_components = {
    peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")
    for rule in cp_np["spec"].get("egress", [])
    for peer in rule.get("to", [])
}
assert {"worker-pool", "kata-pool"}.issubset(cp_egress_components), (
    f"control-plane egress must allow worker-pool and kata-pool: {cp_egress_components}"
)
assert ("TCP", 50052) in cp_egress_ports, cp_egress_ports

worker_np = find_doc(full_docs, "NetworkPolicy", "sumex-worker-isolation")
assert set(worker_np.get("spec", {}).get("policyTypes", [])) == {"Ingress", "Egress"}
egress_rules = worker_np["spec"].get("egress", [])
dns_ports = {
    (p.get("protocol"), p.get("port"))
    for rule in egress_rules
    for p in rule.get("ports", [])
}
assert ("UDP", 53) in dns_ports and ("TCP", 53) in dns_ports, f"worker egress missing DNS 53: {dns_ports}"
assert ("TCP", 50051) in dns_ports, f"worker egress missing control-plane 50051: {dns_ports}"
assert not any(
    "ipBlock" in peer
    for rule in egress_rules
    for peer in rule.get("to", [])
), "worker default egress should not allow arbitrary CIDRs"

# Custom overrides checks
custom_pdb = find_doc(custom_docs, "PodDisruptionBudget", "sumex-worker-warm")
assert custom_pdb["spec"].get("maxUnavailable") == 1
assert "minAvailable" not in custom_pdb["spec"]

custom_worker = find_doc(custom_docs, "Deployment", "sumex-worker-warm")
custom_w_pod = custom_worker["spec"]["template"]["spec"]
custom_w_ctr = custom_w_pod["containers"][0]
assert env_map(custom_w_ctr)["CUSTOM_ENV"]["value"] == "yes"
assert any(v["name"] == "extra-vol" for v in custom_w_pod["volumes"])
assert any(m["name"] == "extra-vol" and m["mountPath"] == "/extra" for m in custom_w_ctr["volumeMounts"])

custom_worker_np = find_doc(custom_docs, "NetworkPolicy", "sumex-worker-isolation")
public_ip_blocks = [
    peer["ipBlock"]
    for rule in custom_worker_np["spec"].get("egress", [])
    for peer in rule.get("to", [])
    if "ipBlock" in peer
]
assert any("169.254.169.254/32" in blk.get("except", []) for blk in public_ip_blocks), (
    f"expected 169.254.169.254/32 in except when allowPublicEgress=true: {public_ip_blocks}"
)
assert not any(d.get("kind") == "TriggerAuthentication" for d in custom_docs), (
    "TriggerAuthentication must not render when controlPlane auth is disabled"
)
custom_keda = find_doc(custom_docs, "ScaledObject", "sumex-worker-warm")["spec"]["triggers"][0]
assert "authMode" not in custom_keda["metadata"]
assert "authenticationRef" not in custom_keda
PY

EPHEMERAL_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set workerPool.enabled=false \
  --set controlPlane.persistence.enabled=false \
  --set controlPlane.runner=local)"
if grep -qE "kind: PersistentVolumeClaim|worker-warm" <<< "$EPHEMERAL_YAML"; then
  echo "error: ephemeral single-node profile rendered PVC or worker deployment" >&2
  exit 1
fi

OVERLAY_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.runner=overlay \
  --set controlPlane.hybrid.localBackend=overlay \
  --set workerPool.runner=overlay)"
grep -q -- "--runner=overlay" <<< "$OVERLAY_YAML"
grep -q -- "--hybrid-local-backend=overlay" <<< "$OVERLAY_YAML"

K8S_SANDBOX_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.runner=k8s-sandbox \
  --set kataPool.enabled=true)"
grep -q -- "--runner=k8s-sandbox" <<< "$K8S_SANDBOX_YAML"

for bad_timeout in \
  "controlPlane.clusterNoWorkerTimeoutSecs=0" \
  "controlPlane.clusterQueueTimeoutSecs=0" \
  "kataPool.claimTimeoutSecs=0" \
  "kataPool.maxConcurrentClaims=0" \
  "kataPool.maxClaimsPerRun=0" \
  "kataPool.maxSlots=0"; do
  if run_helm template sumex "$CHART_REL" --namespace sumex-system --set "$bad_timeout" >/dev/null 2>&1; then
    echo "error: expected Helm validation failure for ${bad_timeout}" >&2
    exit 1
  fi
done

KATA_CLAIMS_WARM4_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set kataPool.enabled=true \
  --set kataPool.warmReplicas=4)"
grep -q -- "--k8s-max-concurrent-claims=4" <<< "$KATA_CLAIMS_WARM4_YAML"

KATA_CLAIMS_WARM0_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set kataPool.enabled=true \
  --set kataPool.warmReplicas=0)"
grep -q -- "--k8s-max-concurrent-claims=1" <<< "$KATA_CLAIMS_WARM0_YAML"

KATA_CLAIMS_OVERRIDE_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set kataPool.enabled=true \
  --set kataPool.warmReplicas=2 \
  --set kataPool.maxConcurrentClaims=5 \
  --set kataPool.maxClaimsPerRun=2 \
  --set kataPool.maxSlots=2)"
grep -q -- "--k8s-max-concurrent-claims=5" <<< "$KATA_CLAIMS_OVERRIDE_YAML"
grep -q -- "--k8s-max-claims-per-run=2" <<< "$KATA_CLAIMS_OVERRIDE_YAML"
grep -q -- "--max-slots=2" <<< "$KATA_CLAIMS_OVERRIDE_YAML"

# Issue #89: Portable Pool B Kata offlineCache (PVC existingClaim & OCI imageVolume) + extension hooks
KATA_PVC_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.runner=cluster \
  --set kataPool.enabled=true \
  --set kataPool.offlineCache.enabled=true \
  --set kataPool.offlineCache.existingClaim=sumex-cargo-cache-rwx \
  --set 'kataPool.networkPolicy.extraEgress[0].to[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=crate-mirror' \
  --set 'kataPool.networkPolicy.extraEgress[0].ports[0].protocol=TCP' \
  --set 'kataPool.networkPolicy.extraEgress[0].ports[0].port=8443' \
  --set 'kataPool.extraInitContainers[0].name=custom-stage' \
  --set 'kataPool.extraInitContainers[0].image=ghcr.io/fike/sumex-worker:v0.1.0' \
  --set 'kataPool.extraVolumes[0].name=extra-kata-vol' \
  --set 'kataPool.extraVolumes[0].emptyDir.sizeLimit=32Mi' \
  --set 'kataPool.extraVolumeMounts[0].name=extra-kata-vol' \
  --set 'kataPool.extraVolumeMounts[0].mountPath=/extra-kata')"

KATA_IMG_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.runner=cluster \
  --set kataPool.enabled=true \
  --set kataPool.offlineCache.enabled=true \
  --set kataPool.offlineCache.imageVolume.image=ghcr.io/fike/cargo-offline-cache:v1.0.0)"

SUMEX_YAML_HELPER_DIR="$YAML_HELPER_DIR" "$PYTHON_YAML" - "$KATA_PVC_YAML" "$KATA_IMG_YAML" <<'PY'
import os, sys

sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml

pvc_docs = [d for d in yaml.safe_load_all(sys.argv[1]) if d]
img_docs = [d for d in yaml.safe_load_all(sys.argv[2]) if d]

def get_kata(docs):
    return next(d for d in docs if d.get("kind") == "SandboxTemplate")

kata_pvc = get_kata(pvc_docs)
assert "hostPath" not in yaml.safe_dump(kata_pvc), "Kata chart must remain portable with zero hostPath"
egress = kata_pvc["spec"]["networkPolicy"]["egress"]
assert any(
    any(p.get("port") == 8443 for p in rule.get("ports", []))
    for rule in egress
), f"kataPool.networkPolicy.extraEgress missing from egress: {egress}"

pvc_pod = kata_pvc["spec"]["podTemplate"]["spec"]
inits = pvc_pod.get("initContainers", [])
assert len(inits) == 2 and inits[0]["name"] == "stage-offline-cache" and inits[1]["name"] == "custom-stage", (
    f"unexpected Kata initContainers: {[c.get('name') for c in inits]}"
)
stage = inits[0]
stage_sc = stage.get("securityContext", {})
assert stage_sc.get("runAsUser") == 10001 and stage_sc.get("runAsNonRoot") is True, f"stage-offline-cache must run as UID 10001: {stage_sc}"
assert stage_sc.get("readOnlyRootFilesystem") is True
assert not any("secretKeyRef" in str(e) for e in stage.get("env", [])), "stage-offline-cache must have zero credentials"
stage_script = " ".join(stage.get("command", []))
assert "registry/${sub}" in stage_script or "registry/" in stage_script
assert "git/db" in stage_script
assert "advisory-db" in stage_script
assert "offline = true" in stage_script
stage_env = {e["name"]: e["value"] for e in stage.get("env", [])}
assert stage_env.get("CARGO_HOME") == "/var/lib/sumex-worker/.cargo"

worker_ctr = pvc_pod["containers"][0]
worker_env = {e["name"]: e.get("value") for e in worker_ctr.get("env", [])}
assert worker_env.get("CARGO_HOME") == "/var/lib/sumex-worker/.cargo", f"sumex-worker missing CARGO_HOME env: {worker_env}"
worker_mounts = {m["name"]: m for m in worker_ctr.get("volumeMounts", [])}
assert worker_mounts.get("offline-cache", {}).get("readOnly") is True
assert worker_mounts.get("extra-kata-vol", {}).get("mountPath") == "/extra-kata"
pvc_vols = {v["name"]: v for v in pvc_pod.get("volumes", [])}
assert pvc_vols["offline-cache"]["persistentVolumeClaim"]["claimName"] == "sumex-cargo-cache-rwx"
assert pvc_vols["offline-cache"]["persistentVolumeClaim"]["readOnly"] is True
assert "extra-kata-vol" in pvc_vols

kata_img = get_kata(img_docs)
img_vols = {v["name"]: v for v in kata_img["spec"]["podTemplate"]["spec"]["volumes"]}
assert img_vols["offline-cache"]["image"] == {
    "reference": "ghcr.io/fike/cargo-offline-cache:v1.0.0",
    "pullPolicy": "IfNotPresent",
}, f"unexpected imageVolume spec: {img_vols['offline-cache']}"
PY

KATA_SUBPATH_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.runner=cluster \
  --set kataPool.enabled=true \
  --set kataPool.offlineCache.enabled=true \
  --set kataPool.offlineCache.existingClaim=shared-cache \
  --set kataPool.offlineCache.subPath=cargo \
  --set kataPool.offlineCache.cargoOffline=false)"
SUMEX_YAML_HELPER_DIR="$YAML_HELPER_DIR" "$PYTHON_YAML" - "$KATA_SUBPATH_YAML" "${TMP_DIR}" <<'PY'
import os, subprocess, sys

sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml

docs = [d for d in yaml.safe_load_all(sys.argv[1]) if d]
tmp_root = sys.argv[2]
kata = next(d for d in docs if d.get("kind") == "SandboxTemplate")
pod = kata["spec"]["podTemplate"]["spec"]
stage = pod["initContainers"][0]
mounts = {m["name"]: m for m in stage["volumeMounts"]}
assert mounts["offline-cache"].get("subPath") == "cargo"
worker_mounts = {m["name"]: m for m in pod["containers"][0]["volumeMounts"]}
assert worker_mounts["offline-cache"].get("subPath") == "cargo"
stage_env = {e["name"]: e["value"] for e in stage["env"]}
assert stage_env["SUMEX_CARGO_OFFLINE"] == "false"

# Execute the rendered stage-offline-cache sh script against simulated directories
sim_cache = os.path.join(tmp_root, "sim-ro-cache")
sim_cargo_home = os.path.join(tmp_root, "sim-empty-dir", ".cargo")
for rel in ("registry/index", "registry/cache", "git/db", "advisory-db"):
    os.makedirs(os.path.join(sim_cache, rel), exist_ok=True)
with open(os.path.join(sim_cache, "registry/cache/sample.crate"), "wb") as fh:
    fh.write(b"crate-bytes")
with open(os.path.join(sim_cache, "advisory-db/README.md"), "w", encoding="utf-8") as fh:
    fh.write("rustsec advisory-db fixture\n")
# Ensure pre-existing advisory-db directory/contents in CARGO_HOME are cleanly replaced by symlink
os.makedirs(os.path.join(sim_cargo_home, "advisory-db"), exist_ok=True)
with open(os.path.join(sim_cargo_home, "advisory-db/stale"), "w", encoding="utf-8") as fh:
    fh.write("stale\n")
script = stage["command"][2]
env = os.environ.copy()
env["CARGO_HOME"] = sim_cargo_home
env["SUMEX_OFFLINE_CACHE_DIR"] = sim_cache
env["SUMEX_CARGO_OFFLINE"] = "true"
subprocess.run(["/bin/sh", "-ceu", script], env=env, check=True)
assert os.path.islink(os.path.join(sim_cargo_home, "registry/index"))
assert os.path.islink(os.path.join(sim_cargo_home, "registry/cache"))
assert os.path.islink(os.path.join(sim_cargo_home, "git/db"))
assert os.path.islink(os.path.join(sim_cargo_home, "advisory-db"))
assert os.readlink(os.path.join(sim_cargo_home, "advisory-db")) == os.path.join(sim_cache, "advisory-db")
assert os.path.isdir(os.path.join(sim_cargo_home, "registry/src")) and not os.path.islink(os.path.join(sim_cargo_home, "registry/src"))
with open(os.path.join(sim_cargo_home, "config.toml"), "r", encoding="utf-8") as fh:
    cfg_txt = fh.read()
assert "[net]\noffline = true" in cfg_txt, f"unexpected config.toml: {cfg_txt!r}"

# Preserve [source.*] and [net] mirror settings when [net] already exists
with open(os.path.join(sim_cache, "config.toml"), "w", encoding="utf-8") as fh:
    fh.write(
        '[source.crates-io]\nreplace-with = "vendored-sources"\n'
        '[source.vendored-sources]\ndirectory = "/var/cache/sumex-offline/vendor"\n'
        '[net]\nretry = 2\noffline = false\n'
    )
subprocess.run(["/bin/sh", "-ceu", script], env=env, check=True)
with open(os.path.join(sim_cargo_home, "config.toml"), "r", encoding="utf-8") as fh:
    cfg_preserve = fh.read()
assert '[source.crates-io]' in cfg_preserve and 'replace-with = "vendored-sources"' in cfg_preserve, cfg_preserve
assert '[source.vendored-sources]' in cfg_preserve and 'retry = 2' in cfg_preserve, cfg_preserve
assert 'offline = true' in cfg_preserve and 'offline = false' not in cfg_preserve, cfg_preserve

# Insert offline = true into existing [net] section before next section when omitted
with open(os.path.join(sim_cache, "config.toml"), "w", encoding="utf-8") as fh:
    fh.write('[net]\nretry = 3\n\n[source.crates-io]\nreplace-with = "mirror"\n')
subprocess.run(["/bin/sh", "-ceu", script], env=env, check=True)
with open(os.path.join(sim_cargo_home, "config.toml"), "r", encoding="utf-8") as fh:
    cfg_insert = fh.read()
assert '[net]' in cfg_insert and 'retry = 3' in cfg_insert and 'offline = true' in cfg_insert, cfg_insert
assert '[source.crates-io]' in cfg_insert and 'replace-with = "mirror"' in cfg_insert, cfg_insert
try:
    import tomllib
    parsed = tomllib.loads(cfg_insert)
    assert parsed["net"]["offline"] is True and parsed["net"]["retry"] == 3, parsed
    assert parsed["source"]["crates-io"]["replace-with"] == "mirror", parsed
except ImportError:
    pass

# Append [net] when config.toml exists without [net]
with open(os.path.join(sim_cache, "config.toml"), "w", encoding="utf-8") as fh:
    fh.write('[source.crates-io]\nreplace-with = "mirror"\n')
subprocess.run(["/bin/sh", "-ceu", script], env=env, check=True)
with open(os.path.join(sim_cargo_home, "config.toml"), "r", encoding="utf-8") as fh:
    cfg_append = fh.read()
assert '[source.crates-io]' in cfg_append and '[net]\noffline = true' in cfg_append, cfg_append
PY
}

suite_helm_schema_rejection() {
echo "[3/6] Testing values.schema.json rejection on invalid values..."
if run_helm template sumex "$CHART_REL" --set controlPlane.runner=invalid-mode >/dev/null 2>&1; then
  echo "error: Helm accepted invalid controlPlane.runner value" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set workerPool.pdb.minAvailable=-1 >/dev/null 2>&1; then
  echo "error: Helm accepted invalid workerPool.pdb.minAvailable value" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set controlPlane.replicas=2 >/dev/null 2>&1; then
  echo "error: Helm accepted controlPlane.replicas=2 (must be max 1)" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set controlPlane.runner=k8s-sandbox --set kataPool.enabled=false >/dev/null 2>&1; then
  echo "error: Helm accepted controlPlane.runner=k8s-sandbox when kataPool.enabled=false" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set controlPlane.github.appId=12345 >/dev/null 2>&1; then
  echo "error: Helm accepted controlPlane.github.appId without controlPlane.github.existingSecret" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set workerPool.pool=INVALID_POOL >/dev/null 2>&1; then
  echo "error: Helm accepted non-DNS-1123 workerPool.pool" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set controlPlane.clusterPool=Bad.Pool >/dev/null 2>&1; then
  echo "error: Helm accepted non-DNS-1123 controlPlane.clusterPool" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set workerPool.runner=firecracker >/dev/null 2>&1; then
  echo "error: Helm accepted invalid workerPool.runner=firecracker" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set controlPlane.hybrid.localBackend=firecracker >/dev/null 2>&1; then
  echo "error: Helm accepted invalid controlPlane.hybrid.localBackend=firecracker" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set workerPool.drainTimeoutSecs=60 --set workerPool.terminationGracePeriodSeconds=30 >/dev/null 2>&1; then
  echo "error: Helm accepted terminationGracePeriodSeconds < drainTimeoutSecs" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set kataPool.enabled=true --set kataPool.offlineCache.enabled=true >/dev/null 2>&1; then
  echo "error: Helm accepted kataPool.offlineCache.enabled=true without existingClaim or imageVolume.image" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set kataPool.enabled=true --set kataPool.offlineCache.enabled=true --set kataPool.offlineCache.existingClaim=c1 --set kataPool.offlineCache.imageVolume.image=img:v1 >/dev/null 2>&1; then
  echo "error: Helm accepted both kataPool.offlineCache.existingClaim and imageVolume.image simultaneously" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set kataPool.enabled=true --set kataPool.offlineCache.enabled=true --set kataPool.offlineCache.existingClaim=c1 --set kataPool.offlineCache.cargoHome=/tmp/outside >/dev/null 2>&1; then
  echo "error: Helm accepted kataPool.offlineCache.cargoHome outside /var/lib/sumex-worker" >&2
  exit 1
fi
SEED_YAML="$(run_helm template sumex "$CHART_REL" \
  --set kataPool.enabled=true \
  --set kataPool.shareCargoTarget=true \
  --set kataPool.compileCacheSeed.enabled=true \
  --set kataPool.compileCacheSeed.existingClaim=seed-pvc \
  --set kataPool.compileCacheSeed.mode=overlay \
  --set kataPool.compileCacheSeed.maxCopyMb=1024)"
grep -q -- "--cargo-target-seed-dir=/var/cache/sumex-target-seed" <<< "$SEED_YAML"
grep -q -- "--cargo-target-seed-mode=overlay" <<< "$SEED_YAML"
grep -q -- "--cargo-target-seed-max-copy-mb=1024" <<< "$SEED_YAML"
grep -q "readOnly: true" <<< "$SEED_YAML"
if run_helm template sumex "$CHART_REL" --set kataPool.enabled=true --set kataPool.shareCargoTarget=false --set kataPool.compileCacheSeed.enabled=true --set kataPool.compileCacheSeed.existingClaim=seed-pvc >/dev/null 2>&1; then
  echo "error: Helm accepted kataPool.compileCacheSeed.enabled=true when shareCargoTarget=false" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set kataPool.enabled=true --set kataPool.compileCacheSeed.enabled=true >/dev/null 2>&1; then
  echo "error: Helm accepted kataPool.compileCacheSeed.enabled=true without existingClaim or imageVolume.image" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set kataPool.enabled=true --set kataPool.compileCacheSeed.enabled=true --set kataPool.compileCacheSeed.existingClaim=c1 --set kataPool.compileCacheSeed.imageVolume.image=img:v1 >/dev/null 2>&1; then
  echo "error: Helm accepted both kataPool.compileCacheSeed.existingClaim and imageVolume.image simultaneously" >&2
  exit 1
fi
SCCACHE_POOL_YAML="$(run_helm template sumex "$CHART_REL" \
  --set workerPool.shareCargoTarget=true \
  --set workerPool.compilerCache.enabled=true \
  --set workerPool.compilerCache.existingClaim=sccache-pvc \
  --set workerPool.compilerCache.maxSize=20G \
  --set workerPool.cargoTargetSeedPublish.enabled=true \
  --set workerPool.cargoTargetSeedPublish.existingClaim=seed-pvc \
  --set workerPool.cargoTargetSeedPublish.minIntervalSecs=180 \
  --set kataPool.enabled=true \
  --set kataPool.compilerCache.enabled=true \
  --set kataPool.compilerCache.existingClaim=sccache-pvc)"
grep -q -- "--sccache-dir=/var/cache/sumex-sccache" <<< "$SCCACHE_POOL_YAML"
grep -q -- "--sccache-max-size=20G" <<< "$SCCACHE_POOL_YAML"
grep -q -- "--sccache-read-only" <<< "$SCCACHE_POOL_YAML"
grep -q -- "--cargo-target-seed-publish-dir=/var/cache/sumex-target-seed" <<< "$SCCACHE_POOL_YAML"
grep -q -- "--cargo-target-seed-publish-min-interval-secs=180" <<< "$SCCACHE_POOL_YAML"
grep -q "type: Recreate" <<< "$SCCACHE_POOL_YAML"
if run_helm template sumex "$CHART_REL" --set workerPool.shareCargoTarget=false --set workerPool.cargoTargetSeedPublish.enabled=true --set workerPool.cargoTargetSeedPublish.existingClaim=seed-pvc >/dev/null 2>&1; then
  echo "error: Helm accepted workerPool.cargoTargetSeedPublish.enabled=true when shareCargoTarget=false" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set workerPool.shareCargoTarget=true --set workerPool.cargoTargetSeedPublish.enabled=true >/dev/null 2>&1; then
  echo "error: Helm accepted workerPool.cargoTargetSeedPublish.enabled=true without existingClaim" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set workerPool.compilerCache.enabled=true --set workerPool.compilerCache.readOnly=true >/dev/null 2>&1; then
  echo "error: Helm accepted read-only workerPool.compilerCache without existingClaim" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set kataPool.enabled=true --set kataPool.compilerCache.enabled=true >/dev/null 2>&1; then
  echo "error: Helm accepted kataPool.compilerCache.enabled=true without existingClaim or imageVolume.image" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set kataPool.enabled=true --set kataPool.compilerCache.enabled=true --set kataPool.compilerCache.existingClaim=c1 --set kataPool.compilerCache.imageVolume.image=img:v1 >/dev/null 2>&1; then
  echo "error: Helm accepted both kataPool.compilerCache.existingClaim and imageVolume.image simultaneously" >&2
  exit 1
fi
}

suite_hydrate_and_audit_scripts() {
echo "[4/6] Testing deploy/scripts/hydrate-cargo-cache.sh and audit-rustsec.sh..."
HYDRATE_SCRIPT="${ROOT_DIR}/deploy/scripts/hydrate-cargo-cache.sh"
test -x "$HYDRATE_SCRIPT"

FIXTURE_REPO="${TMP_DIR}/cargo-repo"
mkdir -p "${FIXTURE_REPO}/src" "${FIXTURE_REPO}/fuzz/src" "${FIXTURE_REPO}/sub/pkg/src" "${FIXTURE_REPO}/sub/single/src" "${FIXTURE_REPO}/target/debug" "${FIXTURE_REPO}/.sumex-data-123/tmp" "${FIXTURE_REPO}/.cargo-offline/cache" "${FIXTURE_REPO}/mutants.out.old" "${FIXTURE_REPO}/unpaired" "${FIXTURE_REPO}/space dir/sub/src" "${FIXTURE_REPO}/.sumex"

cat > "${FIXTURE_REPO}/Cargo.toml" <<'EOF'
[package]
name = "fixture-root"
version = "0.1.0"
edition = "2021"
EOF
printf 'pub fn root() {}\n' > "${FIXTURE_REPO}/src/lib.rs"
cat > "${FIXTURE_REPO}/Cargo.lock" <<'EOF'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "fixture-root"
version = "0.1.0"
EOF

cat > "${FIXTURE_REPO}/fuzz/Cargo.toml" <<'EOF'
[package]
name = "fixture-fuzz"
version = "0.1.0"
edition = "2021"
EOF
printf 'fn main() {}\n' > "${FIXTURE_REPO}/fuzz/src/main.rs"
cat > "${FIXTURE_REPO}/fuzz/Cargo.lock" <<'EOF'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "fixture-fuzz"
version = "0.1.0"
EOF

cat > "${FIXTURE_REPO}/space dir/sub/Cargo.toml" <<'EOF'
[package]
name = "fixture-space"
version = "0.1.0"
edition = "2021"
EOF
printf 'pub fn space() {}\n' > "${FIXTURE_REPO}/space dir/sub/src/lib.rs"
cat > "${FIXTURE_REPO}/space dir/sub/Cargo.lock" <<'EOF'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "fixture-space"
version = "0.1.0"
EOF

cat > "${FIXTURE_REPO}/sub/pkg/Cargo.toml" <<'EOF'
[package]
name = "fixture-sub-pkg"
version = "0.1.0"
edition = "2021"
EOF
printf 'pub fn sub() {}\n' > "${FIXTURE_REPO}/sub/pkg/src/lib.rs"
cat > "${FIXTURE_REPO}/sub/pkg/Cargo.lock" <<'EOF'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "fixture-sub-pkg"
version = "0.1.0"
EOF

cat > "${FIXTURE_REPO}/sub/single/Cargo.toml" <<'EOF'
[package]
name = "fixture-single-quote"
version = "0.1.0"
edition = "2021"
EOF
printf 'pub fn single_q() {}\n' > "${FIXTURE_REPO}/sub/single/src/lib.rs"

# Must be ignored (inside target/, .sumex-data-*, .cargo-offline/, mutants.out*, or unpaired without Cargo.lock or pipeline reference)
cat > "${FIXTURE_REPO}/target/debug/Cargo.toml" <<'EOF'
[package]
name = "ignored-target"
version = "0.1.0"
EOF
printf 'version = 3\n' > "${FIXTURE_REPO}/target/debug/Cargo.lock"
for pruned_dir in ".sumex-data-123/tmp" ".cargo-offline/cache" "mutants.out.old"; do
  printf '[package]\nname = "ignored-pruned"\nversion = "0.1.0"\n' > "${FIXTURE_REPO}/${pruned_dir}/Cargo.toml"
  printf 'version = 3\n' > "${FIXTURE_REPO}/${pruned_dir}/Cargo.lock"
done
cat > "${FIXTURE_REPO}/unpaired/Cargo.toml" <<'EOF'
[package]
name = "ignored-unpaired"
version = "0.1.0"
EOF

cat > "${FIXTURE_REPO}/.sumex/pipeline.ts" <<'EOF'
import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "hydrate-fixture",
  steps: [
    step("fuzz-check", { command: ["cargo", "check", "--manifest-path", "fuzz/Cargo.toml"] }),
    step("sub-pkg", { command: ["cargo", "test", "--manifest-path=sub/pkg/Cargo.toml"] }),
  ],
});
EOF

cat > "${TMP_DIR}/pipeline-single-quote.ts" <<'EOF'
import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "hydrate-single-quote",
  steps: [
    step("sub-single", { command: ['cargo', 'check', '--manifest-path', 'sub/single/Cargo.toml'] }),
  ],
});
EOF

MANIFEST_LIST="$("$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --list-manifests)"
grep -qx "Cargo.toml" <<< "$MANIFEST_LIST"
grep -qx "fuzz/Cargo.toml" <<< "$MANIFEST_LIST"
grep -qx "sub/pkg/Cargo.toml" <<< "$MANIFEST_LIST"
grep -qx "space dir/sub/Cargo.toml" <<< "$MANIFEST_LIST"
if grep -qE "target/|unpaired/|sub/single/|\.sumex-data-|\.cargo-offline/|mutants\.out" <<< "$MANIFEST_LIST"; then
  echo "error: hydrate-cargo-cache.sh included pruned or unpaired Cargo.toml: $MANIFEST_LIST" >&2
  exit 1
fi

SINGLE_QUOTE_LIST="$("$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --pipeline "${TMP_DIR}/pipeline-single-quote.ts" --list-manifests)"
grep -qx "sub/single/Cargo.toml" <<< "$SINGLE_QUOTE_LIST"

DRY_OUT="$("$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "${TMP_DIR}/dry-cargo" --offline --dry-run)"
grep -q "cargo fetch --locked --offline --manifest-path" <<< "$DRY_OUT"
grep -q "fuzz/Cargo.toml" <<< "$DRY_OUT"

# Execute real offline hydration on zero-dep workspaces + secondary fuzz workspace
"$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "${TMP_DIR}/real-cargo" --offline
test -d "${TMP_DIR}/real-cargo"

# Issue #155: RustSec advisory-db hydration (--with-advisory-db / --advisory-db-url) and offline audit-rustsec.sh
for bad_url in "-bad" "--upload-pack=/bin/true" ""; do
  if "$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "${TMP_DIR}/bad-url-cargo" --with-advisory-db --advisory-db-url "$bad_url" --dry-run >/dev/null 2>&1; then
    echo "error: hydrate-cargo-cache.sh accepted unsafe --advisory-db-url '${bad_url}'" >&2
    exit 1
  fi
done
if "$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "${TMP_DIR}/bad-url-cargo" --with-advisory-db --advisory-db-url $'https://example.invalid/a\nb' --dry-run >/dev/null 2>&1; then
  echo "error: hydrate-cargo-cache.sh accepted newline in --advisory-db-url" >&2
  exit 1
fi

ADV_DRY_OUT="$("$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "${TMP_DIR}/dry-adv-cargo" --with-advisory-db --advisory-db-url "https://example.invalid/advisory-db.git" --dry-run)"
grep -q "git clone --depth 1 -- https://example.invalid/advisory-db.git" <<< "$ADV_DRY_OUT"
test ! -e "${TMP_DIR}/dry-adv-cargo/advisory-db"

if "$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "${TMP_DIR}/missing-adv-cargo" --with-advisory-db --offline >/dev/null 2>&1; then
  echo "error: hydrate-cargo-cache.sh --with-advisory-db --offline should fail closed when advisory-db is missing" >&2
  exit 1
fi

ADV_BARE_REPO="${TMP_DIR}/advisory-remote.git"
ADV_WORK_REPO="${TMP_DIR}/advisory-work"
git init -q --bare "$ADV_BARE_REPO"
git -C "$ADV_BARE_REPO" symbolic-ref HEAD refs/heads/main
git init -q "$ADV_WORK_REPO"
git -C "$ADV_WORK_REPO" checkout -q -b main
mkdir -p "${ADV_WORK_REPO}/crates/example"
printf 'advisory-v1\n' > "${ADV_WORK_REPO}/crates/example/RUSTSEC-0000-0001.md"
git -C "$ADV_WORK_REPO" add .
git -C "$ADV_WORK_REPO" -c user.name="Sumex Test" -c user.email="test@example.com" -c commit.gpgsign=false commit -q -m "v1"
git -C "$ADV_WORK_REPO" push -q "$ADV_BARE_REPO" main
ADV_V1_SHA="$(git -C "$ADV_WORK_REPO" rev-parse HEAD)"

ADV_CARGO_HOME="${TMP_DIR}/adv-cargo"
"$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "$ADV_CARGO_HOME" --with-advisory-db --advisory-db-url "file://${ADV_BARE_REPO}"
test -d "${ADV_CARGO_HOME}/advisory-db/.git"
test "$(git -C "${ADV_CARGO_HOME}/advisory-db" rev-parse HEAD)" = "$ADV_V1_SHA"

printf 'advisory-v2\n' > "${ADV_WORK_REPO}/crates/example/RUSTSEC-0000-0002.md"
git -C "$ADV_WORK_REPO" add .
git -C "$ADV_WORK_REPO" -c user.name="Sumex Test" -c user.email="test@example.com" -c commit.gpgsign=false commit -q -m "v2"
git -C "$ADV_WORK_REPO" push -q "$ADV_BARE_REPO" main
ADV_V2_SHA="$(git -C "$ADV_WORK_REPO" rev-parse HEAD)"

ADV_UPDATE_DRY_OUT="$("$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "$ADV_CARGO_HOME" --with-advisory-db --dry-run)"
grep -q "fetch --depth 1 -- origin" <<< "$ADV_UPDATE_DRY_OUT"
grep -q "reset --hard FETCH_HEAD" <<< "$ADV_UPDATE_DRY_OUT"
test "$(git -C "${ADV_CARGO_HOME}/advisory-db" rev-parse HEAD)" = "$ADV_V1_SHA"

"$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "$ADV_CARGO_HOME" --with-advisory-db --advisory-db-url "file://${ADV_BARE_REPO}"
test "$(git -C "${ADV_CARGO_HOME}/advisory-db" rev-parse HEAD)" = "$ADV_V2_SHA"
test -f "${ADV_CARGO_HOME}/advisory-db/crates/example/RUSTSEC-0000-0002.md"

"$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "$ADV_CARGO_HOME" --with-advisory-db --offline --advisory-db-url "file:///nonexistent/advisory-db.git"

# Verify origin remote URL update when --advisory-db-url changes
ADV_ALT_BARE_REPO="${TMP_DIR}/advisory-alt-remote.git"
git clone -q --bare "$ADV_BARE_REPO" "$ADV_ALT_BARE_REPO"
"$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "$ADV_CARGO_HOME" --with-advisory-db --advisory-db-url "file://${ADV_ALT_BARE_REPO}"
test "$(git -C "${ADV_CARGO_HOME}/advisory-db" remote get-url origin)" = "file://${ADV_ALT_BARE_REPO}"
"$HYDRATE_SCRIPT" --repo-root "$FIXTURE_REPO" --cargo-home "$ADV_CARGO_HOME" --with-advisory-db --advisory-db-url "file://${ADV_BARE_REPO}"
test "$(git -C "${ADV_CARGO_HOME}/advisory-db" remote get-url origin)" = "file://${ADV_BARE_REPO}"

AUDIT_SCRIPT="${ROOT_DIR}/deploy/scripts/audit-rustsec.sh"
test -x "$AUDIT_SCRIPT"

MOCK_BIN="${TMP_DIR}/mock-bin"
MOCK_LOG="${TMP_DIR}/mock-cargo.args"
ERR_LOG="${TMP_DIR}/audit-rustsec.err"
mkdir -p "$MOCK_BIN"
cat > "${MOCK_BIN}/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "${MOCK_CARGO_LOG:?}"
EOF
chmod 0755 "${MOCK_BIN}/cargo"

assert_mock_cargo_args() {
  local expected
  expected="$(printf '%s\n' "$@")"
  local actual
  actual="$(cat "$MOCK_LOG")"
  if [[ "$actual" != "$expected" ]]; then
    echo "error: unexpected cargo audit args:" >&2
    printf 'expected:\n%s\nactual:\n%s\n' "$expected" "$actual" >&2
    exit 1
  fi
}

EMPTY_AUDIT_CWD="${TMP_DIR}/audit-empty-cwd"
mkdir -p "$EMPTY_AUDIT_CWD"
run_mock_audit() {
  local cargo_home="$1"
  local offline_env="$2"
  shift 2
  rm -f "$MOCK_LOG"
  (
    cd "$EMPTY_AUDIT_CWD"
    PATH="${MOCK_BIN}:${PATH}" \
      CARGO_HOME="$cargo_home" \
      CARGO_NET_OFFLINE="$offline_env" \
      SUMEX_ADVISORY_DB_DIR="" \
      MOCK_CARGO_LOG="$MOCK_LOG" \
      "$AUDIT_SCRIPT" "$@"
  )
}

# 1. Online passthrough (automatically enforces --deny yanked unless --no-yanked is passed)
AUDIT_ONLINE_HOME="${TMP_DIR}/audit-online-home"
mkdir -p "$AUDIT_ONLINE_HOME"
run_mock_audit "$AUDIT_ONLINE_HOME" ""
assert_mock_cargo_args "audit" "--deny" "yanked"
run_mock_audit "$AUDIT_ONLINE_HOME" "" --deny warnings --json
assert_mock_cargo_args "audit" "--deny" "yanked" "--deny" "warnings" "--json"
run_mock_audit "$AUDIT_ONLINE_HOME" "" --no-yanked --json
assert_mock_cargo_args "audit" "--no-yanked" "--json"
run_mock_audit "$AUDIT_ONLINE_HOME" "" --deny yanked --json
assert_mock_cargo_args "audit" "--deny" "yanked" "--json"

# 2. Offline via CARGO_NET_OFFLINE (true, TRUE, 1) without registry/index skips --deny yanked with note
for offline_val in "true" "TRUE" "1"; do
  run_mock_audit "$ADV_CARGO_HOME" "$offline_val" --deny warnings 2>"$ERR_LOG"
  assert_mock_cargo_args "audit" "--no-fetch" "--db" "${ADV_CARGO_HOME}/advisory-db" "--deny" "warnings"
  grep -q "skipping --deny yanked" "$ERR_LOG"
done

# 3. Offline via CARGO_HOME/config.toml [net] offline = true
AUDIT_TOML_HOME="${TMP_DIR}/audit-toml-home"
mkdir -p "${AUDIT_TOML_HOME}/advisory-db/crates/demo"
printf 'advisory\n' > "${AUDIT_TOML_HOME}/advisory-db/crates/demo/RUSTSEC-0000-0003.md"
cat > "${AUDIT_TOML_HOME}/config.toml" <<'EOF'
[build]
jobs = 2

[net] # air-gapped Pool B
offline = true
EOF
run_mock_audit "$AUDIT_TOML_HOME" "" --quiet 2>"$ERR_LOG"
assert_mock_cargo_args "audit" "--no-fetch" "--db" "${AUDIT_TOML_HOME}/advisory-db" "--quiet"

# 4. Negative TOML checks: offline = true only in another section, or overridden by [net] offline = false
AUDIT_OTHER_TOML_HOME="${TMP_DIR}/audit-other-toml-home"
mkdir -p "$AUDIT_OTHER_TOML_HOME"
cat > "${AUDIT_OTHER_TOML_HOME}/config.toml" <<'EOF'
[custom]
offline = true
EOF
run_mock_audit "$AUDIT_OTHER_TOML_HOME" "" --json
assert_mock_cargo_args "audit" "--deny" "yanked" "--json"

AUDIT_NET_FALSE_HOME="${TMP_DIR}/audit-net-false-home"
mkdir -p "$AUDIT_NET_FALSE_HOME"
cat > "${AUDIT_NET_FALSE_HOME}/config.toml" <<'EOF'
[custom]
offline = true

[net]
offline = false
EOF
run_mock_audit "$AUDIT_NET_FALSE_HOME" "" --json
assert_mock_cargo_args "audit" "--deny" "yanked" "--json"

# 5. Explicit --offline flag is stripped while preserving all other arguments
run_mock_audit "$ADV_CARGO_HOME" "" --offline --deny warnings --format json 2>"$ERR_LOG"
assert_mock_cargo_args "audit" "--no-fetch" "--db" "${ADV_CARGO_HOME}/advisory-db" "--deny" "warnings" "--format" "json"

# 6. Symlinked advisory-db (matching stage-offline-cache in Kata Pods)
AUDIT_SYMLINK_HOME="${TMP_DIR}/audit-symlink-home"
mkdir -p "$AUDIT_SYMLINK_HOME"
ln -s "${ADV_CARGO_HOME}/advisory-db" "${AUDIT_SYMLINK_HOME}/advisory-db"
printf '[net]\noffline = true\n' > "${AUDIT_SYMLINK_HOME}/config.toml"
run_mock_audit "$AUDIT_SYMLINK_HOME" "" --deny warnings 2>"$ERR_LOG"
assert_mock_cargo_args "audit" "--no-fetch" "--db" "${AUDIT_SYMLINK_HOME}/advisory-db" "--deny" "warnings"

# 7. Offline WITH populated registry/index (including symlinked index) enforces --deny yanked unless --no-yanked
AUDIT_IDX_HOME="${TMP_DIR}/audit-idx-home"
mkdir -p "${AUDIT_IDX_HOME}/advisory-db/crates/demo" "${AUDIT_IDX_HOME}/registry/index/index.crates.io-demo"
printf 'advisory\n' > "${AUDIT_IDX_HOME}/advisory-db/crates/demo/RUSTSEC-0000-0004.md"
printf '{}\n' > "${AUDIT_IDX_HOME}/registry/index/index.crates.io-demo/config.json"
run_mock_audit "$AUDIT_IDX_HOME" "true" --json
assert_mock_cargo_args "audit" "--no-fetch" "--db" "${AUDIT_IDX_HOME}/advisory-db" "--deny" "yanked" "--json"
run_mock_audit "$AUDIT_IDX_HOME" "true" --no-yanked --json
assert_mock_cargo_args "audit" "--no-fetch" "--db" "${AUDIT_IDX_HOME}/advisory-db" "--no-yanked" "--json"

AUDIT_IDX_SYMLINK_HOME="${TMP_DIR}/audit-idx-symlink-home"
mkdir -p "${AUDIT_IDX_SYMLINK_HOME}/registry"
ln -s "${AUDIT_IDX_HOME}/advisory-db" "${AUDIT_IDX_SYMLINK_HOME}/advisory-db"
ln -s "${AUDIT_IDX_HOME}/registry/index" "${AUDIT_IDX_SYMLINK_HOME}/registry/index"
run_mock_audit "$AUDIT_IDX_SYMLINK_HOME" "true"
assert_mock_cargo_args "audit" "--no-fetch" "--db" "${AUDIT_IDX_SYMLINK_HOME}/advisory-db" "--deny" "yanked"

# 8. Fail-closed in offline mode when advisory-db is missing or empty (no files)
AUDIT_MISSING_HOME="${TMP_DIR}/audit-missing-home"
mkdir -p "$AUDIT_MISSING_HOME"
rm -f "$MOCK_LOG"
if PATH="${MOCK_BIN}:${PATH}" CARGO_HOME="$AUDIT_MISSING_HOME" CARGO_NET_OFFLINE="" SUMEX_ADVISORY_DB_DIR="" MOCK_CARGO_LOG="$MOCK_LOG" "$AUDIT_SCRIPT" --offline 2>"$ERR_LOG"; then
  echo "error: audit-rustsec.sh should fail closed when advisory-db is missing in offline mode" >&2
  exit 1
fi
test ! -e "$MOCK_LOG"
grep -q "hydrate-cargo-cache.sh --with-advisory-db" "$ERR_LOG"

AUDIT_EMPTY_HOME="${TMP_DIR}/audit-empty-home"
mkdir -p "${AUDIT_EMPTY_HOME}/advisory-db/empty-subdir"
rm -f "$MOCK_LOG"
if PATH="${MOCK_BIN}:${PATH}" CARGO_HOME="$AUDIT_EMPTY_HOME" CARGO_NET_OFFLINE="true" SUMEX_ADVISORY_DB_DIR="" MOCK_CARGO_LOG="$MOCK_LOG" "$AUDIT_SCRIPT" 2>"$ERR_LOG"; then
  echo "error: audit-rustsec.sh should fail closed when advisory-db has no files in offline mode" >&2
  exit 1
fi
test ! -e "$MOCK_LOG"
grep -q "hydrate-cargo-cache.sh --with-advisory-db" "$ERR_LOG"

# 9. Issue #206: auto-audit fuzz/Cargo.lock when present and no explicit --file is passed
FUZZ_AUDIT_CWD="${TMP_DIR}/audit-fuzz-cwd"
mkdir -p "${FUZZ_AUDIT_CWD}/fuzz"
printf 'version = 4\n' > "${FUZZ_AUDIT_CWD}/Cargo.lock"
printf 'version = 4\n' > "${FUZZ_AUDIT_CWD}/fuzz/Cargo.lock"
MOCK_MULTI_BIN="${TMP_DIR}/mock-multi-bin"
MOCK_MULTI_LOG="${TMP_DIR}/mock-cargo-multi.args"
mkdir -p "$MOCK_MULTI_BIN"
cat > "${MOCK_MULTI_BIN}/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'CALL:%s\n' "$*" >> "${MOCK_CARGO_LOG:?}"
EOF
chmod 0755 "${MOCK_MULTI_BIN}/cargo"
rm -f "$MOCK_MULTI_LOG"
(
  cd "$FUZZ_AUDIT_CWD"
  PATH="${MOCK_MULTI_BIN}:${PATH}" \
    CARGO_HOME="$AUDIT_ONLINE_HOME" \
    CARGO_NET_OFFLINE="" \
    SUMEX_ADVISORY_DB_DIR="" \
    MOCK_CARGO_LOG="$MOCK_MULTI_LOG" \
    "$AUDIT_SCRIPT"
)
test "$(wc -l < "$MOCK_MULTI_LOG")" -eq 2
grep -qx "CALL:audit --deny yanked" "$MOCK_MULTI_LOG"
grep -qx "CALL:audit --deny yanked --file fuzz/Cargo.lock" "$MOCK_MULTI_LOG"

rm -f "$MOCK_MULTI_LOG"
(
  cd "$FUZZ_AUDIT_CWD"
  PATH="${MOCK_MULTI_BIN}:${PATH}" \
    CARGO_HOME="$AUDIT_ONLINE_HOME" \
    CARGO_NET_OFFLINE="" \
    SUMEX_ADVISORY_DB_DIR="" \
    MOCK_CARGO_LOG="$MOCK_MULTI_LOG" \
    "$AUDIT_SCRIPT" --file custom.lock
)
test "$(wc -l < "$MOCK_MULTI_LOG")" -eq 1
grep -qx "CALL:audit --deny yanked --file custom.lock" "$MOCK_MULTI_LOG"
}

suite_raw_k8s_manifests() {
echo "[5/6] Verifying raw K8s manifests parity..."
# Verify raw K8s manifests parity (#112)
SUMEX_YAML_HELPER_DIR="$YAML_HELPER_DIR" "$PYTHON_YAML" - "${ROOT_DIR}/deploy/k8s/sumex-daemonset.yaml" "${ROOT_DIR}/deploy/k8s/sumex-multi-tier.yaml" <<'PY'
import os, sys

sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    ds = yaml.safe_load(fh)
ds_pod = ds["spec"]["template"]["spec"]
assert ds_pod.get("automountServiceAccountToken") is False, "DaemonSet automountServiceAccountToken must be false"
assert ds_pod.get("securityContext", {}).get("fsGroup") == 10001, "DaemonSet fsGroup must be 10001"
ds_vols = {v["name"]: v for v in ds_pod.get("volumes", [])}
cas_vol = ds_vols.get("sumex-cas", {})
assert "emptyDir" in cas_vol or cas_vol.get("hostPath", {}).get("type") != "DirectoryOrCreate", (
    f"DaemonSet sumex-cas must avoid root-owned DirectoryOrCreate hostPath under runAsUser 10001: {cas_vol}"
)
ds_ctr = ds_pod["containers"][0]
assert ds_ctr.get("securityContext", {}).get("runAsUser") == 10001
assert ds_ctr.get("securityContext", {}).get("runAsNonRoot") is True
assert any(a.startswith("--runner=") for a in ds_ctr.get("args", [])), (
    f"DaemonSet must pass explicit --runner flag: {ds_ctr.get('args')}"
)
assert "dev-kvm" not in ds_vols, f"overlay DaemonSet must not define unused dev-kvm volume: {ds_vols}"
assert not any(m.get("name") == "dev-kvm" for m in ds_ctr.get("volumeMounts", [])), (
    "overlay DaemonSet must not mount unused /dev/kvm"
)
assert ds_ctr.get("resources", {}).get("requests") and ds_ctr.get("resources", {}).get("limits"), (
    f"DaemonSet container missing resources: {ds_ctr.get('resources')}"
)
assert ds_ctr.get("livenessProbe", {}).get("httpGet", {}).get("path") == "/healthz"
assert ds_ctr.get("readinessProbe", {}).get("httpGet", {}).get("path") == "/healthz"

with open(sys.argv[2], "r", encoding="utf-8") as fh:
    mt_docs = [d for d in yaml.safe_load_all(fh) if d]
mt_role = next(d for d in mt_docs if d.get("kind") == "Role")
mt_res = sorted(r for rule in mt_role.get("rules", []) for r in rule.get("resources", []))
assert mt_res == ["pods", "sandboxclaims"], f"multi-tier Role must allow only pods & sandboxclaims: {mt_res}"
mt_cp = next(d for d in mt_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "sumex-control-plane")
assert mt_cp["spec"].get("strategy", {}).get("type") == "Recreate", "multi-tier control-plane must use Recreate strategy"
mt_kata = next(d for d in mt_docs if d.get("kind") == "SandboxTemplate")
mt_ports = {
    (p.get("protocol"), p.get("port"))
    for rule in mt_kata["spec"]["networkPolicy"].get("egress", [])
    for p in rule.get("ports", [])
}
assert ("UDP", 53) in mt_ports and ("TCP", 53) in mt_ports, (
    f"multi-tier Kata networkPolicy.egress missing DNS 53: {mt_ports}"
)
for dep_name in ("sumex-worker-warm",):
    w = next(d for d in mt_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == dep_name)
    assert w["spec"]["template"]["spec"].get("automountServiceAccountToken") is False
    w_env = {item["name"]: item for item in w["spec"]["template"]["spec"]["containers"][0].get("env", [])}
    assert "SUMEX_AUTH_TOKEN" not in w_env
    assert w_env["SUMEX_WORKER_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "sumex-worker-auth"
assert mt_kata["spec"]["podTemplate"]["spec"].get("automountServiceAccountToken") is False
mt_cp_args = mt_cp["spec"]["template"]["spec"]["containers"][0].get("args", [])
assert any(a.startswith("--allowed-worker-hosts=") for a in mt_cp_args), f"missing --allowed-worker-hosts: {mt_cp_args}"
mt_cp_env = {item["name"]: item for item in mt_cp["spec"]["template"]["spec"]["containers"][0].get("env", [])}
assert mt_cp_env["SUMEX_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "sumex-auth"
assert mt_cp_env["SUMEX_WORKER_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "sumex-worker-auth"
assert mt_cp_env["SUMEX_KATA_WORKER_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "sumex-kata-auth"
mt_kata_env = {item["name"]: item for item in mt_kata["spec"]["podTemplate"]["spec"]["containers"][0].get("env", [])}
assert "SUMEX_AUTH_TOKEN" not in mt_kata_env
assert mt_kata_env["SUMEX_WORKER_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "sumex-kata-auth"
PY
}

suite_mtls_ops_and_digests() {
echo "[6/6] Verifying gRPC TLS/mTLS, ServiceMonitor, backup CronJob, extraInitContainers, and image digests..."
render_full_yaml
"${ROOT_DIR}/deploy/scripts/check-image-digests.sh"

MTLS_OPS_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.auth.existingSecret=my-auth \
  --set controlPlane.grpcTls.enabled=true \
  --set controlPlane.grpcTls.certManager.enabled=true \
  --set controlPlane.grpcTls.certManager.issuerRef.name=sumex-internal-ca \
  --set controlPlane.metrics.serviceMonitor.enabled=true \
  --set controlPlane.backup.enabled=true \
  --set controlPlane.backup.destinationClaim=sumex-backups \
  --set workerPool.grpcTls.enabled=true \
  --set workerPool.grpcTls.existingSecret=worker-grpc-tls \
  --set 'workerPool.extraInitContainers[0].name=prepare-toolchains' \
  --set 'workerPool.extraInitContainers[0].image=ghcr.io/fike/sumex-worker:v0.2.0-rust')"

SUMEX_YAML_HELPER_DIR="$YAML_HELPER_DIR" "$PYTHON_YAML" - "$MTLS_OPS_YAML" "$TMP_DIR" <<'PY'
import os, subprocess, sys, time

sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml

docs = [d for d in yaml.safe_load_all(sys.argv[1]) if d]
tmp_root = sys.argv[2]

def find_doc(kind, name):
    for d in docs:
        if d.get("kind") == kind and d.get("metadata", {}).get("name") == name:
            return d
    raise AssertionError(f"missing {kind}/{name}")

cp = find_doc("Deployment", "sumex-control-plane")
cp_pod = cp["spec"]["template"]["spec"]
cp_ctr = cp_pod["containers"][0]
cp_args = cp_ctr.get("args", [])
assert "--control-plane-advertise-url=https://sumex-control-plane.sumex-system.svc.cluster.local:50051" in cp_args, cp_args
assert "--grpc-tls-cert=/etc/sumex/tls/tls.crt" in cp_args, cp_args
assert "--grpc-tls-key=/etc/sumex/tls/tls.key" in cp_args, cp_args
assert "--grpc-ca-cert=/etc/sumex/tls/ca.crt" in cp_args, cp_args
cp_vols = {v["name"]: v for v in cp_pod.get("volumes", [])}
assert cp_vols["grpc-tls"]["secret"]["defaultMode"] == 0o440
assert cp_vols["grpc-tls"]["secret"]["secretName"] == "sumex-cp-grpc-tls"

worker = find_doc("Deployment", "sumex-worker-warm")
w_pod = worker["spec"]["template"]["spec"]
w_ctr = w_pod["containers"][0]
w_args = w_ctr.get("args", [])
assert "--control-plane-url=https://sumex-control-plane.sumex-system.svc.cluster.local:50051" in w_args, w_args
assert "--grpc-tls-cert=/etc/sumex/tls/tls.crt" in w_args, w_args
assert "--grpc-ca-cert=/etc/sumex/tls/ca.crt" in w_args, w_args
assert w_pod["initContainers"][0]["name"] == "prepare-toolchains"
w_vols = {v["name"]: v for v in w_pod.get("volumes", [])}
assert w_vols["grpc-tls"]["secret"]["defaultMode"] == 0o440
assert w_vols["grpc-tls"]["secret"]["secretName"] == "worker-grpc-tls"

cert = find_doc("Certificate", "sumex-cp-grpc-tls")
assert cert["apiVersion"] == "cert-manager.io/v1"
assert cert["spec"]["secretName"] == "sumex-cp-grpc-tls"
assert cert["spec"]["issuerRef"]["name"] == "sumex-internal-ca"

sm = find_doc("ServiceMonitor", "sumex-control-plane")
assert sm["apiVersion"] == "monitoring.coreos.com/v1"
cp_svc = find_doc("Service", "sumex-control-plane")
for k, v in sm["spec"]["selector"]["matchLabels"].items():
    assert cp_svc["metadata"]["labels"].get(k) == v, (
        f"ServiceMonitor selector {k}={v} missing from Service labels: {cp_svc['metadata']['labels']}"
    )
ep = sm["spec"]["endpoints"][0]
assert ep["port"] == "http-mcp" and ep["path"] == "/metrics"
assert ep["bearerTokenSecret"] == {"name": "my-auth", "key": "auth-token"}

cj = find_doc("CronJob", "sumex-backup")
assert cj["apiVersion"] == "batch/v1"
cj_pod = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
assert cj_pod.get("automountServiceAccountToken") is False
assert cj_pod["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]["labelSelector"]["matchLabels"]["app.kubernetes.io/component"] == "control-plane"
cj_ctr = cj_pod["containers"][0]
assert cj_ctr["securityContext"]["readOnlyRootFilesystem"] is True
script = cj_ctr["command"][2]
assert "sqlite3" in script and ".backup" in script and "audit.jsonl" in script

# Execute backup script against simulated data and backup dirs to verify stale *.tmp pruning
sim_data = os.path.join(tmp_root, "sim-backup-data")
sim_dest = os.path.join(tmp_root, "sim-backup-dest")
os.makedirs(sim_data, exist_ok=True)
os.makedirs(sim_dest, exist_ok=True)
with open(os.path.join(sim_data, "audit.jsonl"), "w", encoding="utf-8") as fh:
    fh.write('{"event":"test"}\n')
stale_tmp = os.path.join(sim_dest, "sumex-20260101T000000Z.tmp")
fresh_tmp = os.path.join(sim_dest, "sumex-20990101T000000Z.tmp")
os.makedirs(stale_tmp, exist_ok=True)
os.makedirs(fresh_tmp, exist_ok=True)
old_ts = time.time() - 7200
os.utime(stale_tmp, (old_ts, old_ts))
b_env = os.environ.copy()
b_env["SUMEX_DATA_DIR"] = sim_data
b_env["BACKUP_DEST"] = sim_dest
b_env["BACKUP_RETENTION"] = "2"
subprocess.run(["/bin/sh", "-ceu", script], env=b_env, check=True)
assert not os.path.exists(stale_tmp), "stale orphaned *.tmp backup dir must be pruned"
assert os.path.exists(fresh_tmp), "fresh concurrent *.tmp backup dir must be preserved"
PY

grep -qE '^HEALTHCHECK ' "${ROOT_DIR}/deploy/docker/Dockerfile.worker"

# Verify fail-fast template guards reject insecure partial configs.
if run_helm template sumex "$CHART_REL" --namespace sumex-system --set controlPlane.grpcTls.enabled=true >/dev/null 2>&1; then
  echo "error: expected controlPlane.grpcTls.enabled without secret/certManager to fail" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --namespace sumex-system --set controlPlane.grpcTls.enabled=true --set controlPlane.grpcTls.existingSecret=cp-tls >/dev/null 2>&1; then
  echo "error: expected mismatched controlPlane/workerPool grpcTls to fail" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --namespace sumex-system --set controlPlane.grpcTls.enabled=true --set controlPlane.grpcTls.existingSecret=cp-tls --set workerPool.grpcTls.enabled=true --set workerPool.grpcTls.existingSecret=wp-tls --set kataPool.enabled=true >/dev/null 2>&1; then
  echo "error: expected mismatched controlPlane/kataPool grpcTls to fail" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --namespace sumex-system --set controlPlane.backup.enabled=true >/dev/null 2>&1; then
  echo "error: expected controlPlane.backup.enabled without destinationClaim to fail" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --namespace sumex-system --set controlPlane.backup.enabled=true --set controlPlane.backup.destinationClaim=sumex-backups --set 'controlPlane.persistence.accessModes[0]=ReadWriteOncePod' >/dev/null 2>&1; then
  echo "error: expected controlPlane.backup.enabled with ReadWriteOncePod to fail" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --namespace sumex-system --set workerPool.pdb.enabled=true --set workerPool.pdb.minAvailable=null >/dev/null 2>&1; then
  echo "error: expected empty workerPool.pdb (both minAvailable and maxUnavailable null) to fail" >&2
  exit 1
fi

KATA_MTLS_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set kataPool.enabled=true \
  --set controlPlane.grpcTls.enabled=true \
  --set controlPlane.grpcTls.certManager.enabled=true \
  --set controlPlane.grpcTls.certManager.issuerRef.name=sumex-internal-ca \
  --set workerPool.grpcTls.enabled=true \
  --set workerPool.grpcTls.certManager.enabled=true \
  --set workerPool.grpcTls.certManager.issuerRef.name=sumex-internal-ca \
  --set kataPool.grpcTls.enabled=true \
  --set kataPool.grpcTls.certManager.enabled=true \
  --set kataPool.grpcTls.certManager.issuerRef.name=sumex-internal-ca)"

SERVER_ONLY_TLS_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.grpcTls.enabled=true \
  --set controlPlane.grpcTls.existingSecret=cp-tls \
  --set controlPlane.grpcTls.caFile="" \
  --set workerPool.grpcTls.enabled=true \
  --set workerPool.grpcTls.existingSecret=wp-tls \
  --set workerPool.grpcTls.caFile="")"

SUMEX_YAML_HELPER_DIR="$YAML_HELPER_DIR" "$PYTHON_YAML" - "$KATA_MTLS_YAML" "$SERVER_ONLY_TLS_YAML" <<'PY'
import os, sys

sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml

kata_docs = [d for d in yaml.safe_load_all(sys.argv[1]) if d]
srv_docs = [d for d in yaml.safe_load_all(sys.argv[2]) if d]

def find_doc(docs, kind, name):
    for d in docs:
        if d.get("kind") == kind and d.get("metadata", {}).get("name") == name:
            return d
    raise AssertionError(f"missing {kind}/{name}")

cp_args = find_doc(kata_docs, "Deployment", "sumex-control-plane")["spec"]["template"]["spec"]["containers"][0]["args"]
assert "--grpc-tls-domain=sumex-worker.sumex-system.pod.cluster.local" in cp_args, cp_args

w_cert = find_doc(kata_docs, "Certificate", "sumex-worker-grpc-tls")
assert "*.sumex-system.pod.cluster.local" in w_cert["spec"]["dnsNames"]
assert "sumex-worker-warm.sumex-system.svc.cluster.local" in w_cert["spec"]["dnsNames"]

k_cert = find_doc(kata_docs, "Certificate", "sumex-kata-grpc-tls")
assert "*.sumex-system.pod.cluster.local" in k_cert["spec"]["dnsNames"]
assert "sumex-kata-pool.sumex-system.svc.cluster.local" in k_cert["spec"]["dnsNames"]

kata_pod = find_doc(kata_docs, "SandboxTemplate", "sumex-kata-template")["spec"]["podTemplate"]["spec"]
kata_args = kata_pod["containers"][0]["args"]
assert "--grpc-tls-cert=/etc/sumex/tls/tls.crt" in kata_args, kata_args
assert "--grpc-tls-key=/etc/sumex/tls/tls.key" in kata_args, kata_args
assert "--grpc-ca-cert=/etc/sumex/tls/ca.crt" in kata_args, kata_args
kata_vols = {v["name"]: v for v in kata_pod["volumes"]}
assert kata_vols["grpc-tls"]["secret"] == {"secretName": "sumex-kata-grpc-tls", "defaultMode": 0o440}

srv_cp_args = find_doc(srv_docs, "Deployment", "sumex-control-plane")["spec"]["template"]["spec"]["containers"][0]["args"]
assert not any(a.startswith("--grpc-ca-cert=") for a in srv_cp_args), srv_cp_args
srv_w_args = find_doc(srv_docs, "Deployment", "sumex-worker-warm")["spec"]["template"]["spec"]["containers"][0]["args"]
assert not any(a.startswith("--grpc-ca-cert=") for a in srv_w_args), srv_w_args
PY

if command -v kubeconform >/dev/null 2>&1; then
  TMP_KUBECONFORM="${TMP_DIR}/rendered.yaml"
  printf '%s\n---\n%s\n' "$FULL_YAML" "$MTLS_OPS_YAML" > "$TMP_KUBECONFORM"
  SCHEMA_DIR="${KUBECONFORM_SCHEMA_DIR:-/usr/local/share/kubeconform-schemas}"
  if [[ ! -d "${SCHEMA_DIR}/master-standalone-strict" && -d "${HOME:-}/.local/share/kubeconform-schemas/master-standalone-strict" ]]; then
    SCHEMA_DIR="${HOME}/.local/share/kubeconform-schemas"
  fi

  if [[ -d "${SCHEMA_DIR}/master-standalone-strict" ]]; then
    kubeconform -strict -ignore-missing-schemas -summary \
      -schema-location "${SCHEMA_DIR}/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json" \
      "$TMP_KUBECONFORM"
  else
    IS_OFFLINE=0
    case "${CARGO_NET_OFFLINE:-}" in
      [Tt][Rr][Uu][Ee]|1) IS_OFFLINE=1 ;;
    esac
    CFG_FILE="${CARGO_HOME:-${HOME:-}/.cargo}/config.toml"
    if [[ "$IS_OFFLINE" -eq 0 && -f "$CFG_FILE" ]]; then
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
      ' "$CFG_FILE"; then
        IS_OFFLINE=1
      fi
    fi
    if [[ "$IS_OFFLINE" -eq 1 && "${SUMEX_REQUIRE_KUBECONFORM:-0}" != "1" ]]; then
      echo "note: offline environment without local KUBECONFORM_SCHEMA_DIR; skipping remote kubeconform lookup"
    elif ! kubeconform -strict -ignore-missing-schemas -summary "$TMP_KUBECONFORM"; then
      if [[ "${SUMEX_REQUIRE_KUBECONFORM:-0}" == "1" ]]; then
        exit 1
      fi
      echo "warning: kubeconform failed (skipping; set SUMEX_REQUIRE_KUBECONFORM=1 to require schema network checks)" >&2
    fi
  fi
fi
}

usage() {
  cat <<'EOF'
Usage: test-helm-sdk.sh [--suite <all|sdk|helm|schema|scripts|k8s|mtls>] [--list]

Options:
  --suite <NAME>  Run a single named suite or 'all' (default: all)
  --list          Print available suite names and exit
  -h, --help      Show this help message
EOF
}

list_suites() {
  printf '%s\n' sdk helm schema scripts k8s mtls
}

main() {
  local suite="all"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --suite)
        if [[ $# -lt 2 ]]; then
          echo "error: --suite requires an argument" >&2
          exit 1
        fi
        suite="$2"
        shift 2
        ;;
      --suite=*)
        suite="${1#--suite=}"
        shift
        ;;
      --list)
        list_suites
        exit 0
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

  case "$suite" in
    all)
      suite_sdk_pack_and_consumer
      suite_helm_lint_and_topologies
      suite_helm_schema_rejection
      suite_hydrate_and_audit_scripts
      suite_raw_k8s_manifests
      suite_mtls_ops_and_digests
      ;;
    sdk) suite_sdk_pack_and_consumer ;;
    helm) suite_helm_lint_and_topologies ;;
    schema) suite_helm_schema_rejection ;;
    scripts) suite_hydrate_and_audit_scripts ;;
    k8s) suite_raw_k8s_manifests ;;
    mtls) suite_mtls_ops_and_digests ;;
    *)
      echo "error: unknown suite '${suite}'" >&2
      usage >&2
      exit 1
      ;;
  esac

  echo "All @sumex/sdk and Helm chart verification checks passed."
}

main "$@"
