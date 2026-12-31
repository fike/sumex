#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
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
mt_kata_ctr = mt_kata["spec"]["podTemplate"]["spec"]["containers"][0]
mt_kata_env = {item["name"]: item for item in mt_kata_ctr.get("env", [])}
assert "SUMEX_AUTH_TOKEN" not in mt_kata_env
assert mt_kata_env["SUMEX_WORKER_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "sumex-kata-auth"
for probe in ("startupProbe", "livenessProbe", "readinessProbe"):
    assert mt_kata_ctr.get(probe, {}).get("tcpSocket", {}).get("port") == 50052, (
        f"multi-tier kata worker missing {probe} tcpSocket on port 50052"
    )
assert mt_kata_ctr.get("resources", {}).get("limits", {}).get("memory") == "8Gi", (
    f"expected multi-tier kata worker limits.memory=8Gi, got: {mt_kata_ctr.get('resources')}"
)
PY
}

suite_mtls_ops_and_digests() {
echo "[6/6] Verifying gRPC TLS/mTLS, ServiceMonitor, backup CronJob, extraInitContainers, and image digests..."
render_full_yaml
"${ROOT_DIR}/deploy/scripts/check-image-digests.sh"

MTLS_OPS_YAML="$(run_helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.auth.existingSecret=my-auth \
  --set controlPlane.auth.workerExistingSecret=my-worker-auth \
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

