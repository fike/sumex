#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end verification of Dockerfile.server, Dockerfile.worker, and distributed Docker Compose.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/deploy/docker-compose.yml"
PROJECT_NAME="sumex-e2e-test"
HTTP_PORT="${SUMEX_E2E_HTTP_PORT:-18088}"
GRPC_PORT="${SUMEX_E2E_GRPC_PORT:-55051}"
STATIC_ONLY=0
TMP_DIR="$(mktemp -d)"
TMP_REPO="${TMP_DIR}/repo"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --static-only)
      STATIC_ONLY=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: test-docker-compose.sh [--static-only]

Options:
  --static-only  Validate docker-compose.yml, Dockerfiles, and image digests without Docker daemon
  -h, --help     Show this help message
EOF
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      exit 1
      ;;
  esac
done

cleanup() {
  if [[ "$STATIC_ONLY" -eq 0 ]] && command -v docker >/dev/null 2>&1; then
    SUMEX_HOST_REPO_ROOT="$TMP_REPO" \
    SUMEX_HTTP_PORT="$HTTP_PORT" \
    SUMEX_GRPC_PORT="$GRPC_PORT" \
      docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" --profile distributed down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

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

cat > "${TMP_DIR}/sumex_yaml.py" <<'PY'
import json
import os
import shutil
import subprocess

_FORCE_CLI = os.environ.get("SUMEX_YAML_FORCE_CLI") == "1"
_PYYAML = None
if not _FORCE_CLI:
    try:
        import yaml as _PYYAML
    except ImportError:
        _PYYAML = None


def _read_text(stream_or_str):
    if hasattr(stream_or_str, "read"):
        return stream_or_str.read()
    return stream_or_str


def _parse_via_cli(text):
    conftest = shutil.which("conftest")
    if conftest:
        proc = subprocess.run(
            [conftest, "parse", "-", "--parser", "yaml"],
            input=text,
            text=True,
            capture_output=True,
            check=True,
        )
        return json.loads(proc.stdout)
    yq = shutil.which("yq")
    if yq:
        proc = subprocess.run(
            [yq, "eval-all", "-o=json", "."],
            input=text,
            text=True,
            capture_output=True,
            check=True,
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            dec = json.JSONDecoder()
            docs = []
            idx = 0
            while idx < len(raw):
                while idx < len(raw) and raw[idx].isspace():
                    idx += 1
                if idx >= len(raw):
                    break
                obj, idx = dec.raw_decode(raw, idx)
                docs.append(obj)
            return docs
    raise SystemExit(
        "PyYAML, conftest, or yq is required for YAML validation"
    )


def safe_load(stream_or_str):
    if _PYYAML is not None:
        return _PYYAML.safe_load(stream_or_str)
    data = _parse_via_cli(_read_text(stream_or_str))
    if isinstance(data, list):
        non_empty = [d for d in data if d is not None]
        if len(non_empty) == 1:
            return non_empty[0]
        if not non_empty:
            return None
        raise ValueError("expected single YAML document, got multiple")
    return data


def safe_load_all(stream_or_str):
    if _PYYAML is not None:
        return list(_PYYAML.safe_load_all(stream_or_str))
    data = _parse_via_cli(_read_text(stream_or_str))
    if data is None:
        return []
    if isinstance(data, list):
        return data
    return [data]


def safe_dump(obj):
    if _PYYAML is not None:
        return _PYYAML.safe_dump(obj)
    return json.dumps(obj)
PY

if [[ "$STATIC_ONLY" -eq 1 ]]; then
  echo "[1/4] Validating Docker Compose manifest (static mode)..."
  SUMEX_YAML_HELPER_DIR="$TMP_DIR" "$PYTHON_YAML" - "$COMPOSE_FILE" <<'PY'
import os
import sys

sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    cfg = yaml.safe_load(fh)

services = cfg.get("services", {})
server = services["sumex-server"]
worker = services["sumex-worker"]

for name, svc in (("sumex-server", server), ("sumex-worker", worker)):
    assert svc.get("init") is True, f"{name} must set init: true"
    sec_opts = svc.get("security_opt") or []
    assert "no-new-privileges:true" in sec_opts, f"{name} missing no-new-privileges:true: {sec_opts}"

ports = server.get("ports", [])
assert len(ports) >= 2, f"expected >=2 published ports on sumex-server: {ports}"
for p in ports:
    p_str = str(p)
    assert "127.0.0.1" in p_str, f"expected 127.0.0.1 localhost binding default, got: {p_str}"

assert "distributed" in (worker.get("profiles") or []), "sumex-worker must belong to distributed profile"
assert "sumex-worker-data" in cfg.get("volumes", {}), "missing top-level sumex-worker-data volume"
worker_vols = worker.get("volumes", [])
assert any("sumex-worker-data:/var/lib/sumex-worker" in str(v) for v in worker_vols), (
    f"sumex-worker must mount sumex-worker-data:/var/lib/sumex-worker: {worker_vols}"
)
assert (worker.get("entrypoint") or [])[:2] == ["/usr/bin/tini", "--"], (
    f"sumex-worker entrypoint must keep /usr/bin/tini as PID 1: {worker.get('entrypoint')}"
)
assert "SUMEX_AUTH_TOKEN" in (worker.get("environment") or {}), "sumex-worker must forward SUMEX_AUTH_TOKEN"
hc_test = " ".join((worker.get("healthcheck") or {}).get("test", []))
assert "127.0.0.1/50052" in hc_test, f"sumex-worker missing port 50052 healthcheck: {hc_test}"
PY

  echo "[2/4] Checking Dockerfile runtime non-root user, tini PID 1, and healthcheck..."
  grep -qE '^USER 10001:10001$' "${ROOT_DIR}/deploy/docker/Dockerfile.server"
  grep -qE '^ENTRYPOINT \["/usr/bin/tini", "--", "/usr/local/bin/sumex-server"\]$' "${ROOT_DIR}/deploy/docker/Dockerfile.server"
  grep -qE '^HEALTHCHECK ' "${ROOT_DIR}/deploy/docker/Dockerfile.server"
  grep -qE '^USER 10001:10001$' "${ROOT_DIR}/deploy/docker/Dockerfile.worker"
  grep -qE '^ENTRYPOINT \["/usr/bin/tini", "--", "/usr/local/bin/sumex-worker"\]$' "${ROOT_DIR}/deploy/docker/Dockerfile.worker"

  echo "[3/4] Checking Dockerfile COPY sources against .dockerignore..."
  python3 - "$ROOT_DIR" <<'PY'
import fnmatch
import json
import os
import posixpath
import re
import sys

root = sys.argv[1]
dockerignore_path = os.path.join(root, ".dockerignore")
with open(dockerignore_path, "r", encoding="utf-8") as fh:
    raw_rules = [line.strip() for line in fh if line.strip() and not line.strip().startswith("#")]

def rule_matches(pat: str, rel_path: str) -> bool:
    pat = pat.lstrip("./")
    if pat.startswith("/"):
        pat = pat[1:]
    pat = pat.rstrip("/")
    if not pat:
        return False
    norm = posixpath.normpath(rel_path)
    # Exact or wildcard match on full relative path
    if fnmatch.fnmatchcase(norm, pat):
        return True
    # Match any parent directory prefix against pattern (excluding directory contents rule)
    parts = norm.split("/")
    for i in range(1, len(parts)):
        prefix = "/".join(parts[:i])
        if fnmatch.fnmatchcase(prefix, pat):
            return True
    # Handle basename-only patterns like *.db or .env
    if "/" not in pat:
        if any(fnmatch.fnmatchcase(part, pat) for part in parts):
            return True
    return False

def is_ignored(rel_path: str) -> bool:
    ignored = False
    for raw in raw_rules:
        negated = raw.startswith("!")
        pat = raw[1:].strip() if negated else raw
        if not pat:
            continue
        if rule_matches(pat, rel_path):
            ignored = not negated
    return ignored

def iter_copy_sources(dockerfile_path: str):
    with open(dockerfile_path, "r", encoding="utf-8") as fh:
        lines = fh.readlines()
    buf = ""
    for line in lines:
        stripped = line.rstrip("\n")
        if stripped.lstrip().startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        full = (buf + stripped).strip()
        buf = ""
        m = re.match(r"^COPY\s+(.+)$", full, flags=re.IGNORECASE)
        if not m:
            continue
        rest = m.group(1).strip()
        flags = []
        while rest.startswith("--"):
            parts = rest.split(None, 1)
            flags.append(parts[0])
            rest = parts[1] if len(parts) > 1 else ""
        if any(f.startswith("--from=") for f in flags):
            continue
        if rest.startswith("["):
            items = json.loads(rest)
            srcs = items[:-1]
        else:
            tokens = rest.split()
            srcs = tokens[:-1]
        for src in srcs:
            if src.startswith(("http://", "https://")) or "$" in src:
                continue
            yield src.lstrip("./")

for df_name in ("Dockerfile.server", "Dockerfile.worker", "Dockerfile.tools"):
    df_path = os.path.join(root, "deploy", "docker", df_name)
    for src in iter_copy_sources(df_path):
        if any(ch in src for ch in "*?[]"):
            continue
        full_src = os.path.join(root, src)
        if not os.path.exists(full_src):
            raise SystemExit(f"error: {df_name} COPY source does not exist: {src}")
        if is_ignored(src):
            raise SystemExit(f"error: {df_name} COPY source is excluded by .dockerignore: {src}")
print("All Dockerfile COPY sources are reachable through .dockerignore.")
PY

  echo "[4/4] Checking pinned Dockerfile image digests..."
  "${ROOT_DIR}/deploy/scripts/check-image-digests.sh"
  echo "All static Docker & Compose checks passed."
  exit 0
fi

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
SUMEX_YAML_HELPER_DIR="$TMP_DIR" "$PYTHON_YAML" - "$compose_cfg" <<'PY'
import os
import sys

sys.path.insert(0, os.environ["SUMEX_YAML_HELPER_DIR"])
import sumex_yaml as yaml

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
E2E_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
SUMEX_HOST_REPO_ROOT="$TMP_REPO" \
SUMEX_RUNNER="cluster" \
SUMEX_AUTH_TOKEN="$E2E_AUTH_TOKEN" \
SUMEX_HTTP_PORT="$HTTP_PORT" \
SUMEX_GRPC_PORT="$GRPC_PORT" \
  docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" --profile distributed up -d --scale sumex-worker=2

echo "[5/6] Waiting for control plane health and 2 registered workers..."
health_body="$(curl --retry 15 --retry-delay 1 --retry-connrefused -fsS "http://127.0.0.1:${HTTP_PORT}/healthz")"
grep -q '"status":"ok"' <<< "$health_body"
audit_body="$(curl -fsS -H "Authorization: Bearer ${E2E_AUTH_TOKEN}" "http://127.0.0.1:${HTTP_PORT}/audit/verify")"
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
    docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" exec -T -e "SUMEX_AUTH_TOKEN=${E2E_AUTH_TOKEN}" -w /workspace sumex-server \
    sumex --server http://127.0.0.1:50051 run
)"
printf '%s\n' "$run_output"
if ! grep -qi "passed" <<< "$run_output"; then
  echo "error: expected PASSED state in sumex run output" >&2
  exit 1
fi

echo "All Docker & Compose E2E checks passed."
