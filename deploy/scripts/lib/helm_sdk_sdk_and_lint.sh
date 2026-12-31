#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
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
assert "SUMEX_AUTH_TOKEN" not in env_map(worker_ctr), "worker must not mount admin SUMEX_AUTH_TOKEN"
worker_auth = env_map(worker_ctr).get("SUMEX_WORKER_AUTH_TOKEN", {}).get("valueFrom", {}).get("secretKeyRef", {})
assert worker_auth.get("name") == "my-worker-auth" and worker_auth.get("key") == "worker-auth-token", (
    f"worker SUMEX_WORKER_AUTH_TOKEN mismatch: {worker_auth}"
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
for probe in ("startupProbe", "livenessProbe", "readinessProbe"):
    assert kata_ctr.get(probe, {}).get("tcpSocket", {}).get("port") == "worker-grpc", (
        f"kata worker missing {probe} tcpSocket on worker-grpc"
    )
assert kata_ctr.get("resources", {}).get("limits", {}).get("memory") == "8Gi", (
    f"expected default kataPool.resources.limits.memory=8Gi, got: {kata_ctr.get('resources')}"
)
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
expected_http_from = [{
    "podSelector": {
        "matchExpressions": [{
            "key": "app.kubernetes.io/component",
            "operator": "NotIn",
            "values": ["kata-pool"],
        }]
    }
}]
assert http_rules and http_rules[0].get("from") == expected_http_from, (
    f"control-plane HTTP NetworkPolicy must exclude kata-pool by default: {http_rules}"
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
assert any(
    blk.get("cidr") == "0.0.0.0/0" and "169.254.0.0/16" in blk.get("except", [])
    for blk in public_ip_blocks
), (
    f"expected 169.254.0.0/16 in IPv4 except when allowPublicEgress=true: {public_ip_blocks}"
)
assert any(
    blk.get("cidr") == "::/0" and "fd00:ec2::254/128" in blk.get("except", [])
    for blk in public_ip_blocks
), (
    f"expected fd00:ec2::254/128 in IPv6 except when allowPublicEgress=true: {public_ip_blocks}"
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

KATA_MEM_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set kataPool.enabled=true \
  --set kataPool.cacheMedium=Memory \
  --set kataPool.tmpMedium=Memory \
  --set kataPool.cacheSizeLimit=8Gi \
  --set kataPool.tmpSizeLimit=1Gi \
  --set kataPool.memoryEmptyDirOverheadMi=1024 \
  --set kataPool.resources.limits.memory=12Gi)"
SUMEX_YAML_HELPER_DIR="$YAML_HELPER_DIR" "$PYTHON_YAML" - "$KATA_MEM_YAML" <<'PY'
import os, sys
sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml
docs = [d for d in yaml.safe_load_all(sys.argv[1]) if d]
kata = next(d for d in docs if d.get("kind") == "SandboxTemplate")
vols = {v["name"]: v for v in kata["spec"]["podTemplate"]["spec"]["volumes"]}
assert vols["l1-cas"]["emptyDir"].get("medium") == "Memory", vols["l1-cas"]
assert vols["tmp"]["emptyDir"].get("medium") == "Memory", vols["tmp"]
PY

if run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set kataPool.enabled=true \
  --set kataPool.cacheMedium=Memory \
  --set kataPool.cacheSizeLimit=8Gi \
  --set kataPool.resources.limits.memory=8Gi >/dev/null 2>&1; then
  echo "error: expected Helm render to fail closed when kataPool.resources.limits.memory <= cacheSizeLimit + overhead" >&2
  exit 1
fi
}

