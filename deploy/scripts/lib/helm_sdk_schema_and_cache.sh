#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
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
CFG_YAML="$(run_helm template sumex "$CHART_REL" \
  --set controlPlane.config.enabled=true \
  --set-string 'controlPlane.config.content=version = 1' \
  --set workerPool.config.enabled=true \
  --set workerPool.config.existingConfigMap=ext-worker-cfg)"
grep -q -- "--config=/etc/sumex/config/server.toml" <<< "$CFG_YAML"
grep -q -- "--config=/etc/sumex/config/worker.toml" <<< "$CFG_YAML"
grep -q "checksum/config:" <<< "$CFG_YAML"
grep -qE "defaultMode: (0440|288)" <<< "$CFG_YAML"
if run_helm template sumex "$CHART_REL" --set controlPlane.config.enabled=true >/dev/null 2>&1; then
  echo "error: Helm accepted controlPlane.config.enabled=true without existingConfigMap or content" >&2
  exit 1
fi
if run_helm template sumex "$CHART_REL" --set workerPool.config.enabled=true --set workerPool.config.existingConfigMap=c1 --set-string 'workerPool.config.content=version = 1' >/dev/null 2>&1; then
  echo "error: Helm accepted both workerPool.config.existingConfigMap and content simultaneously" >&2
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
  cd "$FUZZ_AUDIT_CWD" || exit 1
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
  cd "$FUZZ_AUDIT_CWD" || exit 1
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

