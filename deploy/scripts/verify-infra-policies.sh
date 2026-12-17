#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies Helm unit tests, pinned image digests, Kubernetes schemas (kubeconform),
# OPA/Rego policy bundles (conftest), Trivy config scanning, and Hadolint checks.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHART_REL="deploy/helm/sumex"
TMP_DIR="$(mktemp -d)"
RENDERED_DIR="${TMP_DIR}/rendered"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

mkdir -p "$RENDERED_DIR"
cd "$ROOT_DIR"

if [[ -z "${HELM_PLUGINS:-}" && -d /usr/local/share/helm/plugins/helm-unittest ]]; then
  export HELM_PLUGINS=/usr/local/share/helm/plugins
fi

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required tool '$1' is not installed on PATH" >&2
    exit 1
  fi
}

for cmd in helm kubeconform conftest trivy hadolint; do
  require_cmd "$cmd"
done

echo "[1/7] Checking pinned container image digests..."
"${ROOT_DIR}/deploy/scripts/check-image-digests.sh"

echo "[2/7] Running helm-unittest suites (${CHART_REL})..."
helm unittest "$CHART_REL"

echo "[3/7] Rendering Helm chart profiles..."
helm template sumex "$CHART_REL" --namespace sumex-system > "${RENDERED_DIR}/helm-default.yaml"
helm template sumex "$CHART_REL" --namespace sumex-system \
  --set controlPlane.runner=cluster \
  --set kataPool.enabled=true \
  --set kataPool.offlineCache.enabled=true \
  --set kataPool.offlineCache.existingClaim=cargo-cache \
  --set workerPool.autoscaling.keda.enabled=true \
  --set networkPolicy.enabled=true \
  --set networkPolicy.controlPlane.egressEnabled=true \
  --set controlPlane.ingress.enabled=true \
  --set controlPlane.auth.existingSecret=my-auth \
  --set workerPool.pdb.enabled=true \
  --set controlPlane.backup.enabled=true \
  --set controlPlane.backup.destinationClaim=sumex-backups \
  --set controlPlane.grpcTls.enabled=true \
  --set controlPlane.grpcTls.certManager.enabled=true \
  --set controlPlane.grpcTls.certManager.issuerRef.name=internal-ca \
  --set controlPlane.metrics.serviceMonitor.enabled=true \
  --set workerPool.grpcTls.enabled=true \
  --set workerPool.grpcTls.existingSecret=worker-grpc-tls \
  --set kataPool.grpcTls.enabled=true \
  --set kataPool.grpcTls.certManager.enabled=true \
  --set kataPool.grpcTls.certManager.issuerRef.name=internal-ca > "${RENDERED_DIR}/helm-full.yaml"

echo "[4/7] Validating Kubernetes schemas with kubeconform..."
SCHEMA_DIR="${KUBECONFORM_SCHEMA_DIR:-/usr/local/share/kubeconform-schemas}"
if [[ ! -d "${SCHEMA_DIR}/master-standalone-strict" && -d "${HOME:-}/.local/share/kubeconform-schemas/master-standalone-strict" ]]; then
  SCHEMA_DIR="${HOME}/.local/share/kubeconform-schemas"
fi

KUBECONFORM_ARGS=(-strict -ignore-missing-schemas -summary)
if [[ -d "${SCHEMA_DIR}/master-standalone-strict" ]]; then
  KUBECONFORM_ARGS+=(-schema-location "${SCHEMA_DIR}/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json")
else
  IS_OFFLINE=0
  case "${CARGO_NET_OFFLINE:-}" in
    [Tt][Rr][Uu][Ee]|1) IS_OFFLINE=1 ;;
  esac
  CFG_TOML="${CARGO_HOME:-${HOME:-}/.cargo}/config.toml"
  if [[ "$IS_OFFLINE" -eq 0 && -f "$CFG_TOML" ]]; then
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
    ' "$CFG_TOML"; then
      IS_OFFLINE=1
    fi
  fi
  if [[ "$IS_OFFLINE" -eq 1 ]]; then
    echo "error: offline kubeconform requires local schemas at KUBECONFORM_SCHEMA_DIR (${SCHEMA_DIR}/master-standalone-strict)" >&2
    exit 1
  fi
fi

kubeconform "${KUBECONFORM_ARGS[@]}" \
  "${RENDERED_DIR}/helm-default.yaml" \
  "${RENDERED_DIR}/helm-full.yaml" \
  deploy/k8s/sumex-multi-tier.yaml \
  deploy/k8s/sumex-daemonset.yaml

echo "[5/7] Verifying and enforcing OPA/Rego policies with conftest..."
conftest verify -p deploy/policies/k8s
conftest verify -p deploy/policies/container
conftest test -p deploy/policies/k8s \
  "${RENDERED_DIR}/helm-default.yaml" \
  "${RENDERED_DIR}/helm-full.yaml" \
  deploy/k8s/sumex-multi-tier.yaml \
  deploy/k8s/sumex-daemonset.yaml
conftest test -p deploy/policies/container deploy/docker-compose.yml
conftest test --parser dockerfile -p deploy/policies/container \
  deploy/docker/Dockerfile.server \
  deploy/docker/Dockerfile.worker

echo "[6/7] Scanning infrastructure and Dockerfiles with Trivy config..."
TRIVY_CACHE="${TRIVY_CACHE_DIR:-}"
if [[ -z "$TRIVY_CACHE" && -d /usr/local/share/trivy-cache ]]; then
  TRIVY_CACHE="/usr/local/share/trivy-cache"
fi
TRIVY_ARGS=(config --skip-check-update --skip-version-check --disable-telemetry --severity "HIGH,CRITICAL" --exit-code 1)
if [[ -n "$TRIVY_CACHE" ]]; then
  TRIVY_ARGS+=(--cache-dir "$TRIVY_CACHE")
fi
trivy "${TRIVY_ARGS[@]}" --skip-files deploy/docker/Dockerfile.tools deploy
trivy "${TRIVY_ARGS[@]}" "$RENDERED_DIR"

echo "[7/7] Linting Dockerfiles with hadolint..."
hadolint deploy/docker/Dockerfile.server deploy/docker/Dockerfile.worker

echo "All infrastructure, Helm, OPA/Rego, Trivy, and Hadolint gates passed."
