#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Offline test suite for deploy/scripts/run-scorecard.sh (local gates,
# License 9/10 vs 10/10 allowed variance, divergence detection, API-only
# governance thresholds, and >14-day publication staleness checks).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUNNER="${ROOT_DIR}/deploy/scripts/run-scorecard.sh"
TMP_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

if [[ ! -x "$RUNNER" ]]; then
  echo "error: missing executable ${RUNNER}" >&2
  exit 1
fi

write_fixtures() {
  python3 - "$TMP_DIR" <<'PY'
import json
import os
import sys

out_dir = sys.argv[1]


def make_doc(
    date_str: str,
    score: float,
    checks: dict[str, int],
    reasons: dict[str, str] | None = None,
) -> dict:
    reasons = reasons or {}
    return {
        "date": date_str,
        "repo": {"name": "github.com/fike/sumex", "commit": "0dfb709"},
        "score": score,
        "checks": [
            {
                "name": name,
                "score": val,
                "reason": reasons.get(name, f"fixture {name}={val}"),
            }
            for name, val in checks.items()
        ],
    }


base_local = {
    "Binary-Artifacts": 10,
    "Dangerous-Workflow": 10,
    "Dependency-Update-Tool": 10,
    "License": 10,
    "Pinned-Dependencies": 10,
    "Security-Policy": 10,
    "Token-Permissions": 10,
    "Vulnerabilities": 10,
}

base_api = {
    **base_local,
    "Branch-Protection": 8,
    "CI-Tests": 10,
    "CII-Best-Practices": 5,
    "Code-Review": 7,
    "Maintained": 10,
    "Signed-Releases": 8,
}

files = {
    "local_exact.json": make_doc("2026-12-15T14:35:00Z", 9.8, base_local),
    "local_license9.json": make_doc("2026-12-15T14:35:00Z", 9.6, {**base_local, "License": 9}),
    "local_packaging10.json": make_doc(
        "2026-12-15T14:35:00Z",
        9.7,
        {**base_local, "License": 9, "Packaging": 10},
    ),
    "local_packaging9.json": make_doc(
        "2026-12-15T14:35:00Z",
        9.5,
        {**base_local, "License": 9, "Packaging": 9},
    ),
    "local_sast10.json": make_doc(
        "2026-12-15T14:35:00Z",
        9.7,
        {**base_local, "License": 9, "SAST": 10},
    ),
    "local_sast9.json": make_doc(
        "2026-12-15T14:35:00Z",
        9.5,
        {**base_local, "License": 9, "SAST": 9},
    ),
    "local_offline7.json": make_doc(
        "2026-12-15T14:35:00Z",
        9.9,
        {k: v for k, v in {**base_local, "License": 9}.items() if k != "Vulnerabilities"},
    ),
    "local_bad_dw.json": make_doc("2026-12-15T14:35:00Z", 8.5, {**base_local, "Dangerous-Workflow": 5}),
    "local_bad_tp.json": make_doc("2026-12-15T14:35:00Z", 8.0, {**base_local, "Token-Permissions": 0}),
    "api_fresh.json": make_doc("2026-12-14T14:15:30.123456789Z", 9.2, base_api),
    "api_boundary_14d.json": make_doc("2026-12-01T14:15:00Z", 9.2, base_api),
    "api_stale_15d.json": make_doc("2026-11-30T14:15:00Z", 9.2, base_api),
    "api_diverged.json": make_doc("2026-12-14T14:15:30Z", 8.4, {**base_api, "Pinned-Dependencies": 7}),
    "api_license_drop.json": make_doc("2026-12-14T14:15:30Z", 8.8, {**base_api, "License": 8}),
    "api_missing_check.json": make_doc(
        "2026-12-14T14:15:30Z",
        8.5,
        {k: v for k, v in base_api.items() if k != "Pinned-Dependencies"},
    ),
    "api_warn_only.json": make_doc(
        "2026-12-14T14:15:30Z",
        7.9,
        {**base_api, "CII-Best-Practices": 0, "Signed-Releases": 0, "Code-Review": 0},
    ),
    "api_unmaintained.json": make_doc(
        "2026-12-14T14:15:30Z",
        7.5,
        {**base_api, "Maintained": 0},
    ),
    "api_new_repo_lt90d.json": make_doc(
        "2026-12-14T14:15:30Z",
        7.8,
        {**base_api, "Maintained": 0},
        reasons={
            "Maintained": "project was created within the last 90 days. Please review its contents carefully",
        },
    ),
    "api_packaging_prepublish.json": make_doc(
        "2026-12-14T14:15:30Z",
        8.6,
        {**base_api, "Packaging": -1},
        reasons={"Packaging": "packaging workflow not detected"},
    ),
    "api_packaging_other_reason.json": make_doc(
        "2026-12-14T14:15:30Z",
        8.6,
        {**base_api, "Packaging": -1},
        reasons={"Packaging": "internal error analyzing workflow"},
    ),
    "api_packaging_zero.json": make_doc(
        "2026-12-14T14:15:30Z",
        8.6,
        {**base_api, "Packaging": 0},
        reasons={"Packaging": "packaging workflow not detected"},
    ),
    "api_sast_lag9.json": make_doc(
        "2026-12-14T14:15:30Z",
        9.1,
        {**base_api, "SAST": 9},
        reasons={"SAST": "SAST tool detected but not run on all commits: 29/30"},
    ),
    "api_sast_lag7.json": make_doc(
        "2026-12-14T14:15:30Z",
        8.9,
        {**base_api, "SAST": 7},
        reasons={"SAST": "SAST tool detected but not run on all commits: 21/30"},
    ),
    "api_sast_lag6.json": make_doc(
        "2026-12-14T14:15:30Z",
        8.7,
        {**base_api, "SAST": 6},
        reasons={"SAST": "SAST tool detected but not run on all commits: 18/30"},
    ),
    "api_sast_other_reason.json": make_doc(
        "2026-12-14T14:15:30Z",
        8.8,
        {**base_api, "SAST": 9},
        reasons={"SAST": "unexpected analyzer error"},
    ),
    "api_missing_date.json": {
        "repo": {"name": "github.com/fike/sumex"},
        "score": 9.0,
        "checks": [{"name": k, "score": v, "reason": "ok"} for k, v in base_api.items()],
    },
}

for fname, payload in files.items():
    with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
PY
}

assert_fails() {
  local desc="$1"
  shift
  local err_file="${TMP_DIR}/last_err.log"
  if "$@" >/dev/null 2>"$err_file"; then
    echo "error: expected failure for '${desc}', but command exited 0" >&2
    exit 1
  fi
  if [[ ! -s "$err_file" ]]; then
    echo "error: expected diagnostic stderr for '${desc}'" >&2
    exit 1
  fi
}

write_fixtures

echo "[1/12] Testing matching local + API Scorecard JSONs (CLI flag and env toggle)..."
out1="$("$RUNNER" \
  --compare-api \
  --local-json "${TMP_DIR}/local_exact.json" \
  --api-json "${TMP_DIR}/api_fresh.json" \
  --now-iso "2026-12-15T14:35:00Z")"
grep -q "All 8 required local OpenSSF Scorecard checks met their target scores." <<< "$out1"
grep -q "API Scorecard comparison passed" <<< "$out1"

SCORECARD_COMPARE_API=1 "$RUNNER" \
  --local-json "${TMP_DIR}/local_exact.json" \
  --api-json "${TMP_DIR}/api_fresh.json" \
  --now-iso "2026-12-15T14:35:00Z" >/dev/null

echo "[2/12] Testing allowed License 9/10 (local) vs 10/10 (API) variance..."
out2="$("$RUNNER" \
  --compare-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_fresh.json" \
  --now-iso "2026-12-15T14:35:00Z")"
grep -q "\[allowed\].*License" <<< "$out2"

echo "[3/12] Testing unexpected check divergence and missing API check rejection..."
assert_fails "Pinned-Dependencies 10 vs 7 divergence" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_exact.json" \
  --api-json "${TMP_DIR}/api_diverged.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "License 9 vs 8 drop" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_license_drop.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "missing required check in API JSON" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_exact.json" \
  --api-json "${TMP_DIR}/api_missing_check.json" \
  --now-iso "2026-12-15T14:35:00Z"

echo "[4/12] Testing below-minimum Dangerous-Workflow and Token-Permissions rejection..."
assert_fails "Dangerous-Workflow 5 < 10" \
  "$RUNNER" --local-json "${TMP_DIR}/local_bad_dw.json"

assert_fails "Token-Permissions 0 < 10" \
  "$RUNNER" --local-json "${TMP_DIR}/local_bad_tp.json"

echo "[5/12] Testing 14-day freshness boundary and >14-day staleness failure..."
"$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_boundary_14d.json" \
  --now-iso "2026-12-15T14:15:00Z" >/dev/null

assert_fails "stale API publication (> 14 days)" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_stale_15d.json" \
  --now-iso "2026-12-15T14:35:00Z"

echo "[6/12] Testing API-only governance baseline warning vs strict/hard failures..."
out6="$("$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_warn_only.json" \
  --now-iso "2026-12-15T14:35:00Z")"
grep -q "\[WARN\] CII-Best-Practices" <<< "$out6"

assert_fails "--strict-api rejects API-only checks below target" \
  "$RUNNER" --compare-api --strict-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_warn_only.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "Maintained=0 violates hard floor even without --strict-api" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_unmaintained.json" \
  --now-iso "2026-12-15T14:35:00Z"

echo "[7/12] Testing <90d Maintained=0 and pre-publish Packaging 10 vs -1 handling..."
out_lt90="$("$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_new_repo_lt90d.json" \
  --now-iso "2026-12-15T14:35:00Z")"
grep -q "\[WARN\] Maintained" <<< "$out_lt90"
grep -q "API Scorecard comparison passed" <<< "$out_lt90"

assert_fails "--strict-api still rejects <90d Maintained=0 (< target 8/10)" \
  "$RUNNER" --compare-api --strict-api \
  --local-json "${TMP_DIR}/local_license9.json" \
  --api-json "${TMP_DIR}/api_new_repo_lt90d.json" \
  --now-iso "2026-12-15T14:35:00Z"

out_pkg="$("$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_packaging10.json" \
  --api-json "${TMP_DIR}/api_packaging_prepublish.json" \
  --now-iso "2026-12-15T14:35:00Z")"
grep -q "\[WARN\].*Packaging.*local=10/10.*api=-1/10" <<< "$out_pkg"
grep -q "API Scorecard comparison passed" <<< "$out_pkg"

assert_fails "Packaging 10 vs -1 with non-prepublish reason fails" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_packaging10.json" \
  --api-json "${TMP_DIR}/api_packaging_other_reason.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "Packaging 10 vs 0 fails even with pre-publish wording" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_packaging10.json" \
  --api-json "${TMP_DIR}/api_packaging_zero.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "Packaging 9 vs -1 fails (only local 10/10 vs api -1/10 allowed)" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_packaging9.json" \
  --api-json "${TMP_DIR}/api_packaging_prepublish.json" \
  --now-iso "2026-12-15T14:35:00Z"

echo "[8/12] Testing structural SAST lag warning vs strict/threshold/reason failures..."
out_sast9="$("$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_sast10.json" \
  --api-json "${TMP_DIR}/api_sast_lag9.json" \
  --now-iso "2026-12-15T14:35:00Z")"
grep -q "\[WARN\].*SAST.*local=10/10.*api= 9/10" <<< "$out_sast9"
grep -q "API Scorecard comparison passed" <<< "$out_sast9"

out_sast7="$("$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_sast10.json" \
  --api-json "${TMP_DIR}/api_sast_lag7.json" \
  --now-iso "2026-12-15T14:35:00Z")"
grep -q "\[WARN\].*SAST.*local=10/10.*api= 7/10" <<< "$out_sast7"
grep -q "API Scorecard comparison passed" <<< "$out_sast7"

assert_fails "SAST lag fails under --strict-api" \
  "$RUNNER" --compare-api --strict-api \
  --local-json "${TMP_DIR}/local_sast10.json" \
  --api-json "${TMP_DIR}/api_sast_lag9.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "SAST lag fails when api < 7" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_sast10.json" \
  --api-json "${TMP_DIR}/api_sast_lag6.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "SAST lag fails when local < 10" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_sast9.json" \
  --api-json "${TMP_DIR}/api_sast_lag7.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "SAST lag fails with unexpected reason" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_sast10.json" \
  --api-json "${TMP_DIR}/api_sast_other_reason.json" \
  --now-iso "2026-12-15T14:35:00Z"

echo "[9/12] Testing malformed inputs, missing date, and insecure API URL rejection..."
assert_fails "missing API date" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_exact.json" \
  --api-json "${TMP_DIR}/api_missing_date.json" \
  --now-iso "2026-12-15T14:35:00Z"

assert_fails "insecure http:// --api-url" \
  "$RUNNER" --compare-api \
  --local-json "${TMP_DIR}/local_exact.json" \
  --api-url "http://example.com/scorecard.json"

assert_fails "--repo-mode without GITHUB_AUTH_TOKEN" \
  env -u GITHUB_AUTH_TOKEN "$RUNNER" --repo-mode

echo "[10/12] Testing --help output and shell syntax..."
"$RUNNER" --help >/dev/null
bash -n "$RUNNER"

echo "[11/12] Testing native scorecard binary dispatch & offline mode without Docker..."
MOCK_BIN="${TMP_DIR}/mock-bin"
mkdir -p "$MOCK_BIN"
for tool in awk bash git tar xargs cp chmod mkdir mktemp rm cat grep env dirname; do
  if tool_path="$(command -v "$tool" 2>/dev/null)" && [[ "$tool_path" == /* ]]; then
    ln -sf "$tool_path" "${MOCK_BIN}/${tool}"
  fi
done
if [[ -x /usr/bin/python3 ]]; then
  ln -sf /usr/bin/python3 "${MOCK_BIN}/python3"
elif tool_path="$(command -v python3 2>/dev/null)"; then
  ln -sf "$tool_path" "${MOCK_BIN}/python3"
fi
cat > "${MOCK_BIN}/scorecard" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case " \$* " in
  *"--checks=Binary-Artifacts,Dangerous-Workflow,Dependency-Update-Tool,License,Pinned-Dependencies,Security-Policy,Token-Permissions"*) ;;
  *)
    echo "expected offline --checks filter, got: \$*" >&2
    exit 2
    ;;
esac
cat "${TMP_DIR}/local_offline7.json"
EOF
chmod +x "${MOCK_BIN}/scorecard"

out9="$(PATH="$MOCK_BIN" "$RUNNER" --local-only --offline)"
grep -q "native scorecard" <<< "$out9"
grep -q "All 7 required local OpenSSF Scorecard checks met their target scores." <<< "$out9"

cat > "${MOCK_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
echo "error: docker must not be invoked when native scorecard is present" >&2
exit 99
EOF
chmod +x "${MOCK_BIN}/docker"
PATH="${MOCK_BIN}:${PATH}" "$RUNNER" --local-only --offline >/dev/null
rm -f "${MOCK_BIN}/docker"

cat > "${MOCK_BIN}/scorecard" <<EOF
#!/usr/bin/env bash
cat "${TMP_DIR}/local_bad_dw.json"
EOF
chmod +x "${MOCK_BIN}/scorecard"
assert_fails "native offline rejects Dangerous-Workflow 5 < 10" \
  env PATH="$MOCK_BIN" "$RUNNER" --local-only --offline

echo "[12/12] Testing section-aware [net] offline config detection and unstaged deletion snapshot..."
SNAP_REPO="${TMP_DIR}/snap-repo"
mkdir -p "${SNAP_REPO}/deploy/scripts"
cp "$RUNNER" "${SNAP_REPO}/deploy/scripts/run-scorecard.sh"
chmod +x "${SNAP_REPO}/deploy/scripts/run-scorecard.sh"
printf 'keep\n' > "${SNAP_REPO}/keep.txt"
printf 'delete me\n' > "${SNAP_REPO}/deleted.txt"
(
  cd "$SNAP_REPO"
  GIT_CONFIG_GLOBAL=/dev/null git init -q -b main
  GIT_CONFIG_GLOBAL=/dev/null git config user.email "ci@sumex.local"
  GIT_CONFIG_GLOBAL=/dev/null git config user.name "Sumex CI"
  GIT_CONFIG_GLOBAL=/dev/null git add .
  GIT_CONFIG_GLOBAL=/dev/null git commit -q -m "init"
)
rm -f "${SNAP_REPO}/deleted.txt"

cat > "${MOCK_BIN}/scorecard" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case " \$* " in
  *"--checks="*)
    echo "unexpected --checks flag in online mode: \$*" >&2
    exit 2
    ;;
esac
cat "${TMP_DIR}/local_exact.json"
EOF
chmod +x "${MOCK_BIN}/scorecard"

FAKE_CARGO_HOME="${TMP_DIR}/fake-cargo-home"
mkdir -p "$FAKE_CARGO_HOME"
cat > "${FAKE_CARGO_HOME}/config.toml" <<'EOF'
# [net]
# offline = true

[custom]
offline = true
EOF
PATH="$MOCK_BIN" CARGO_HOME="$FAKE_CARGO_HOME" CARGO_NET_OFFLINE="" \
  "${SNAP_REPO}/deploy/scripts/run-scorecard.sh" --local-only >/dev/null

cat > "${MOCK_BIN}/scorecard" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case " \$* " in
  *"--checks=Binary-Artifacts,Dangerous-Workflow,Dependency-Update-Tool,License,Pinned-Dependencies,Security-Policy,Token-Permissions"*) ;;
  *)
    echo "expected offline --checks filter from [net] offline = true, got: \$*" >&2
    exit 2
    ;;
esac
cat "${TMP_DIR}/local_offline7.json"
EOF
chmod +x "${MOCK_BIN}/scorecard"
cat > "${FAKE_CARGO_HOME}/config.toml" <<'EOF'
[net]
offline = true
EOF
PATH="$MOCK_BIN" CARGO_HOME="$FAKE_CARGO_HOME" CARGO_NET_OFFLINE="" \
  "${SNAP_REPO}/deploy/scripts/run-scorecard.sh" --local-only >/dev/null

echo "All OpenSSF Scorecard comparison and threshold checks passed."