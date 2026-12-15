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
grep -q "kind: PersistentVolumeClaim" <<< "$DEFAULT_YAML"
grep -q "sumex-worker-warm" <<< "$DEFAULT_YAML"
grep -q -- "--runner=hybrid" <<< "$DEFAULT_YAML"

FULL_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.runner=cluster \
  --set controlPlane.clusterPool=gpu-warm \
  --set controlPlane.gc.intervalSecs=1200000 \
  --set controlPlane.gc.maxAgeSecs=6048000 \
  --set 'controlPlane.github.repos[0]=org/repo' \
  --set controlPlane.github.pollSecs=1200000 \
  --set controlPlane.github.existingSecret=gh-secret \
  --set controlPlane.github.appId=1234567 \
  --set controlPlane.github.appInstallationId=45123456 \
  --set kataPool.enabled=true \
  --set workerPool.autoscaling.keda.enabled=true \
  --set networkPolicy.enabled=true \
  --set controlPlane.ingress.enabled=true \
  --set controlPlane.auth.existingSecret=my-auth \
  --set workerPool.pdb.enabled=true)"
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

python3 - "$DEFAULT_YAML" "$FULL_YAML" "$CUSTOM_YAML" <<'PY'
import sys

try:
    import yaml
except ImportError as exc:
    raise SystemExit(f"PyYAML is required for Helm manifest assertions: {exc}")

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
assert_tmp_mount(kata_pod, kata_ctr, "full kata")
assert env_map(kata_ctr)["SUMEX_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"] == {
    "name": "my-auth",
    "key": "auth-token",
    "optional": False,
}, "kata SUMEX_AUTH_TOKEN secretKeyRef mismatch"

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
grpc_sources = cp_np["spec"]["ingress"][0].get("from", [])
grpc_components = {
    src.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")
    for src in grpc_sources
}
assert {"worker-pool", "kata-pool"}.issubset(grpc_components), (
    f"control-plane gRPC ingress must allow worker-pool and kata-pool: {grpc_components}"
)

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

echo "[5/5] Testing values.schema.json rejection on invalid values and raw K8s manifests..."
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

# Verify raw K8s manifests parity (#112)
python3 - "${ROOT_DIR}/deploy/k8s/sumex-daemonset.yaml" "${ROOT_DIR}/deploy/k8s/sumex-multi-tier.yaml" <<'PY'
import sys, yaml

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
assert mt_kata["spec"]["podTemplate"]["spec"].get("automountServiceAccountToken") is False
PY

echo "All @sumex/sdk and Helm chart verification checks passed."
