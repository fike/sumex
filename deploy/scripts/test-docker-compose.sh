#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end verification of Dockerfile.server, Dockerfile.worker, and distributed Docker Compose.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/deploy/docker-compose.yml"
PROJECT_NAME="sumex-e2e-test"
HTTP_PORT="${SUMEX_E2E_HTTP_PORT:-18088}"
GRPC_PORT="${SUMEX_E2E_GRPC_PORT:-55051}"
TMP_DIR="$(mktemp -d)"
TMP_REPO="${TMP_DIR}/repo"

cleanup() {
  SUMEX_HOST_REPO_ROOT="$TMP_REPO" \
  SUMEX_HTTP_PORT="$HTTP_PORT" \
  SUMEX_GRPC_PORT="$GRPC_PORT" \
    docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" --profile distributed down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cd "$ROOT_DIR"

echo "[1/6] Creating isolated temporary repository fixture..."
mkdir -p "${TMP_REPO}/.sumex" "${TMP_REPO}/src"
cat > "${TMP_REPO}/.sumex/pipeline.ts" <<'EOF'
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "docker-compose-e2e",
  steps: [
    step("check-readme", {
      command: ["/bin/sh", "-c", "grep -q sumex-docker-e2e README.md"],
    }),
    step("check-app", {
      command: ["/bin/sh", "-c", "grep -q updated-value src/app.txt"],
    }),
  ],
});
EOF
printf 'sumex-docker-e2e\n' > "${TMP_REPO}/README.md"
printf 'initial-value\n' > "${TMP_REPO}/src/app.txt"
git -C "$TMP_REPO" init -q
git -C "$TMP_REPO" config user.email "ci@sumex.local"
git -C "$TMP_REPO" config user.name "Sumex E2E"
git -C "$TMP_REPO" add .
git -C "$TMP_REPO" commit -q -m "initial commit"
printf 'updated-value\n' > "${TMP_REPO}/src/app.txt"
chmod 0755 "$TMP_DIR"
chmod -R a+rX "$TMP_REPO"

echo "[2/6] Validating Docker Compose manifest..."
compose_cfg="$(docker compose -f "$COMPOSE_FILE" --profile distributed config)"
python3 - "$compose_cfg" <<'PY'
import sys

try:
    import yaml
except ImportError as exc:
    raise SystemExit(f"PyYAML is required for Docker Compose config validation: {exc}")

cfg = yaml.safe_load(sys.argv[1])
services = cfg.get("services", {})
server = services["sumex-server"]
worker = services["sumex-worker"]

ports = server.get("ports", [])
assert len(ports) >= 2, f"expected >=2 published ports on sumex-server: {ports}"
for p in ports:
    assert p.get("host_ip") == "127.0.0.1", f"expected 127.0.0.1 localhost binding, got: {p}"

assert "sumex-worker-data" in cfg.get("volumes", {}), "missing top-level sumex-worker-data volume"
worker_vols = worker.get("volumes", [])
assert any(
    v.get("type") == "volume"
    and v.get("source") == "sumex-worker-data"
    and v.get("target") == "/var/lib/sumex-worker"
    for v in worker_vols
), f"sumex-worker must mount named volume sumex-worker-data: {worker_vols}"

assert worker.get("entrypoint", [])[:2] == ["/usr/bin/tini", "--"], (
    f"sumex-worker entrypoint must keep /usr/bin/tini as PID 1: {worker.get('entrypoint')}"
)
assert "SUMEX_AUTH_TOKEN" in worker.get("environment", {}), (
    "sumex-worker must forward SUMEX_AUTH_TOKEN"
)
hc_test = " ".join(worker.get("healthcheck", {}).get("test", []))
assert "127.0.0.1/50052" in hc_test, f"sumex-worker missing port 50052 healthcheck: {hc_test}"
PY

echo "[3/6] Building sumex-server and sumex-worker images..."
SUMEX_HOST_REPO_ROOT="$TMP_REPO" \
SUMEX_HTTP_PORT="$HTTP_PORT" \
SUMEX_GRPC_PORT="$GRPC_PORT" \
  docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" --profile distributed build

server_uid="$(docker run --rm --entrypoint id sumex-server:local -u)"
worker_uid="$(docker run --rm --entrypoint id sumex-worker:local -u)"
if [[ "$server_uid" != "10001" || "$worker_uid" != "10001" ]]; then
  echo "error: expected non-root UID 10001 (got server=${server_uid}, worker=${worker_uid})" >&2
  exit 1
fi

echo "[4/6] Starting distributed Compose cluster (1 server + 2 workers)..."
SUMEX_HOST_REPO_ROOT="$TMP_REPO" \
SUMEX_RUNNER="cluster" \
SUMEX_HTTP_PORT="$HTTP_PORT" \
SUMEX_GRPC_PORT="$GRPC_PORT" \
  docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" --profile distributed up -d --scale sumex-worker=2

echo "[5/6] Waiting for control plane health and 2 registered workers..."
health_body="$(curl --retry 15 --retry-delay 1 --retry-connrefused -fsS "http://127.0.0.1:${HTTP_PORT}/healthz")"
grep -q '"status":"ok"' <<< "$health_body"
audit_body="$(curl -fsS "http://127.0.0.1:${HTTP_PORT}/audit/verify")"
grep -q '"valid":true' <<< "$audit_body"

registered=0
for _ in $(seq 1 20); do
  registered="$(
    SUMEX_HOST_REPO_ROOT="$TMP_REPO" \
    SUMEX_HTTP_PORT="$HTTP_PORT" \
    SUMEX_GRPC_PORT="$GRPC_PORT" \
      docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" --profile distributed logs --no-color sumex-server 2>/dev/null \
      | grep -c "registered remote worker" || true
  )"
  if [[ "$registered" -ge 2 ]]; then
    break
  fi
  sleep 1
done
if [[ "$registered" -lt 2 ]]; then
  echo "error: expected 2 registered remote workers, saw ${registered}" >&2
  SUMEX_HOST_REPO_ROOT="$TMP_REPO" docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" --profile distributed logs >&2 || true
  exit 1
fi

echo "[6/6] Running speculative pipeline across containerized workers..."
run_output="$(
  SUMEX_HOST_REPO_ROOT="$TMP_REPO" \
  SUMEX_HTTP_PORT="$HTTP_PORT" \
  SUMEX_GRPC_PORT="$GRPC_PORT" \
    docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" exec -T -w /workspace sumex-server \
    sumex --server http://127.0.0.1:50051 run
)"
printf '%s\n' "$run_output"
if ! grep -qi "passed" <<< "$run_output"; then
  echo "error: expected PASSED state in sumex run output" >&2
  exit 1
fi

echo "All Docker & Compose E2E checks passed."
