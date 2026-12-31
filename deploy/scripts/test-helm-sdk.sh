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
      --set controlPlane.auth.workerExistingSecret=my-worker-auth \
      --set kataPool.auth.existingSecret=my-kata-auth \
      --set workerPool.pdb.enabled=true)"
  fi
}

# shellcheck source=deploy/scripts/lib/helm_sdk_sdk_and_lint.sh
source "${ROOT_DIR}/deploy/scripts/lib/helm_sdk_sdk_and_lint.sh"
# shellcheck source=deploy/scripts/lib/helm_sdk_schema_and_cache.sh
source "${ROOT_DIR}/deploy/scripts/lib/helm_sdk_schema_and_cache.sh"
# shellcheck source=deploy/scripts/lib/helm_sdk_k8s_parity.sh
source "${ROOT_DIR}/deploy/scripts/lib/helm_sdk_k8s_parity.sh"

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
