#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Tests deploy/scripts/verify-docs-parity.sh against the real repository and drifted fixtures.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT_DIR}/deploy/scripts/verify-docs-parity.sh"
PY_CHECKER="${ROOT_DIR}/deploy/scripts/lib/verify_docs_parity.py"
TMP_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[1/15] Checking Bash and Python syntax..."
bash -n "$SCRIPT"
bash -n "${ROOT_DIR}/deploy/scripts/test-verify-docs-parity.sh"
PYTHONPYCACHEPREFIX="${TMP_DIR}/pycache" python3 -m py_compile "$PY_CHECKER"

echo "[2/15] Verifying real repository (--mode parity, --mode style, --mode all)..."
"$SCRIPT" --mode parity
"$SCRIPT" --mode style
"$SCRIPT" --mode all

make_fixture() {
  local dest="$1"
  mkdir -p \
    "${dest}/crates/sumex-cli/src" \
    "${dest}/crates/sumex-server/src/bin" \
    "${dest}/crates/sumex-server/src/mcp" \
    "${dest}/crates/sumex-runner/src" \
    "${dest}/sdks/typescript/src" \
    "${dest}/deploy/helm/sumex" \
    "${dest}/fuzz" \
    "${dest}/site" \
    "${dest}/integrations"
  for md in README.md ROADMAP.md CONTRIBUTING.md SECURITY.md GOVERNANCE.md CHANGELOG.md CODE_OF_CONDUCT.md AGENTS.md LICENSE; do
    cp "${ROOT_DIR}/${md}" "${dest}/${md}"
  done
  cp -R "${ROOT_DIR}/docs" "${dest}/docs"
  cp -R "${ROOT_DIR}/integrations/agent-pack" "${dest}/integrations/agent-pack"
  cp "${ROOT_DIR}/site/index.html" "${dest}/site/index.html"
  cp "${ROOT_DIR}/sdks/typescript/src/index.ts" "${dest}/sdks/typescript/src/index.ts"
  cp "${ROOT_DIR}/sdks/typescript/README.md" "${dest}/sdks/typescript/README.md"
  cp "${ROOT_DIR}/crates/sumex-cli/src/main.rs" "${dest}/crates/sumex-cli/src/main.rs"
  cp "${ROOT_DIR}/crates/sumex-server/src/main.rs" "${dest}/crates/sumex-server/src/main.rs"
  cp "${ROOT_DIR}/crates/sumex-server/src/bin/sumex_worker.rs" "${dest}/crates/sumex-server/src/bin/sumex_worker.rs"
  cp "${ROOT_DIR}/crates/sumex-server/src/mcp.rs" "${dest}/crates/sumex-server/src/mcp.rs"
  cp "${ROOT_DIR}/crates/sumex-server/src/mcp/tools.rs" "${dest}/crates/sumex-server/src/mcp/tools.rs"
  cp "${ROOT_DIR}/crates/sumex-runner/src/env.rs" "${dest}/crates/sumex-runner/src/env.rs"
  cp "${ROOT_DIR}/deploy/helm/sumex/Chart.yaml" "${dest}/deploy/helm/sumex/Chart.yaml"
  cp "${ROOT_DIR}/fuzz/Cargo.toml" "${dest}/fuzz/Cargo.toml"
}

assert_fails() {
  local label="$1"
  local mode="$2"
  local expected="$3"
  local dir="$4"
  local slug
  slug="$(printf '%s' "$label" | tr ' /:' '___')"
  local err_file="${TMP_DIR}/err-${slug}.log"
  if "$SCRIPT" --root "$dir" --mode "$mode" >/dev/null 2>"$err_file"; then
    echo "error: expected verify-docs-parity.sh (--mode ${mode}) to fail for ${label}" >&2
    exit 1
  fi
  if ! grep -Fq -- "$expected" "$err_file"; then
    echo "error: ${label} failed without expected substring '${expected}':" >&2
    cat "$err_file" >&2
    exit 1
  fi
}

echo "[3/15] T1: Missing sumex-server flag in cli-server-api.md..."
F1="${TMP_DIR}/t1-server-flag"
make_fixture "$F1"
python3 - "${F1}/crates/sumex-server/src/main.rs" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
target = '    #[arg(long, env = "SUMEX_GRPC_ADDR", default_value = "127.0.0.1:50051")]'
ins = '    #[arg(long, env = "SUMEX_TEST_UNDOCUMENTED_FLAG")]\n    test_undocumented_flag: bool,\n' + target
assert target in txt
open(p, "w", encoding="utf-8").write(txt.replace(target, ins, 1))
PY
assert_fails "T1 server flag" parity "--test-undocumented-flag" "$F1"

echo "[4/15] T2: Wrong sumex-server --speculative-queue regression..."
F2="${TMP_DIR}/t2-speculative-queue"
make_fixture "$F2"
# shellcheck disable=SC2016
printf '\nExample: `sumex-server --speculative-queue`\n' >> "${F2}/docs/how-to/github-dogfood-agents.md"
assert_fails "T2 wrong server flag" parity "flag-regression" "$F2"

echo "[5/15] T3: Missing MCP tool in integrations/agent-pack/..."
F3="${TMP_DIR}/t3-mcp-tool"
make_fixture "$F3"
python3 - "${F3}/crates/sumex-server/src/mcp/tools.rs" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
target = '"name": "get_step_logs",'
ins = '"name": "fake_mcp_tool",\n' + target
assert target in txt
open(p, "w", encoding="utf-8").write(txt.replace(target, ins, 1))
PY
assert_fails "T3 mcp tool" parity "fake_mcp_tool" "$F3"

echo "[6/15] T4: Missing HTTP route in cli-server-api.md..."
F4="${TMP_DIR}/t4-http-route"
make_fixture "$F4"
python3 - "${F4}/crates/sumex-server/src/mcp.rs" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
target = '.route("/healthz", get(healthz))'
ins = '.route("/fake/route", get(healthz))\n        ' + target
assert target in txt
open(p, "w", encoding="utf-8").write(txt.replace(target, ins, 1))
PY
assert_fails "T4 http route" parity "/fake/route" "$F4"

echo "[7/15] T5: Missing @sumex/sdk field in pipeline-sdk.md..."
F5="${TMP_DIR}/t5-sdk-field"
make_fixture "$F5"
python3 - "${F5}/sdks/typescript/src/index.ts" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
target = 'export interface StepBaseInput {\n'
ins = target + '  fake_field?: boolean;\n'
assert target in txt
open(p, "w", encoding="utf-8").write(txt.replace(target, ins, 1))
PY
assert_fails "T5 sdk field" parity "StepBaseInput.fake_field" "$F5"

echo "[8/15] T6: Denied SSH_AUTH_SOCK in TypeScript env_allowlist doc example..."
F6="${TMP_DIR}/t6-denied-env"
make_fixture "$F6"
cat >> "${F6}/docs/explanation/policy-and-security.md" <<'EOF'

```ts
step("bad-env", {
  env_allowlist: ["SSH_AUTH_SOCK"],
  command: ["true"],
});
```
EOF
assert_fails "T6 denied env" parity "SSH_AUTH_SOCK" "$F6"

echo "[9/15] T7: Broken relative link and #fragment anchor in docs/README.md..."
F7="${TMP_DIR}/t7-link-anchor"
make_fixture "$F7"
printf '\n- [Missing](./does-not-exist.md)\n- [BadAnchor](./reference/glossary.md#nonexistent-anchor)\n' >> "${F7}/docs/README.md"
assert_fails "T7 broken link" parity "does-not-exist.md" "$F7"
assert_fails "T7 broken anchor" parity "nonexistent-anchor" "$F7"

echo "[10/15] T8: Broken site/index.html doc anchor..."
F8="${TMP_DIR}/t8-site-anchor"
make_fixture "$F8"
printf '<a href="./docs/reference/glossary.html#bad-site-anchor">Broken</a>\n' >> "${F8}/site/index.html"
assert_fails "T8 site anchor" parity "bad-site-anchor" "$F8"

echo "[11/15] T9: Orphan doc missing from SUMMARY.md and docs/README.md..."
F9="${TMP_DIR}/t9-orphan"
make_fixture "$F9"
printf '# Orphan\n\nShort doc.\n' > "${F9}/docs/explanation/orphan-doc.md"
assert_fails "T9 orphan doc" parity "docs/explanation/orphan-doc.md" "$F9"

echo "[12/15] T10: RFC missing from root README.md..."
F10="${TMP_DIR}/t10-rfc"
make_fixture "$F10"
printf '# RFC-999\n\nTest RFC.\n' > "${F10}/docs/RFC-999-TEST.md"
printf '\n- [RFC-999](./RFC-999-TEST.md)\n' >> "${F10}/docs/SUMMARY.md"
printf '\n- [RFC-999](./RFC-999-TEST.md)\n' >> "${F10}/docs/README.md"
assert_fails "T10 rfc discovery" parity "docs/RFC-999-TEST.md" "$F10"

echo "[13/15] T11: Drifted Helm Chart.yaml kubeVersion..."
F11="${TMP_DIR}/t11-kubeversion"
make_fixture "$F11"
sed -i.bak 's/^kubeVersion: ">=1\.26\.0-0"$/kubeVersion: ">=1.99.0-0"/' "${F11}/deploy/helm/sumex/Chart.yaml"
assert_fails "T11 kubeVersion" parity "1.99" "$F11"

echo "[14/15] T12: Drifted fuzz/Cargo.toml target count..."
F12="${TMP_DIR}/t12-fuzz-count"
make_fixture "$F12"
cat >> "${F12}/fuzz/Cargo.toml" <<'EOF'

[[bin]]
name = "fuzz_extra_target"
path = "fuzz_targets/fuzz_extra_target.rs"
test = false
doc = false
bench = false
EOF
assert_fails "T12 fuzz count" parity "defines 8" "$F12"

echo "[15/15] T13: Advisory style gate flags dense docs/README.md but skips CHANGELOG.md and RFCs..."
F13A="${TMP_DIR}/t13-style-excluded"
make_fixture "$F13A"
LONG_PARA="$(python3 -c 'print(" ".join(["word"] * 95))')"
printf '\n%s\n' "$LONG_PARA" >> "${F13A}/CHANGELOG.md"
printf '\n%s\n' "$LONG_PARA" >> "${F13A}/docs/RFC-001.md"
"$SCRIPT" --root "$F13A" --mode style

F13B="${TMP_DIR}/t13-style-dense"
make_fixture "$F13B"
printf '\n%s\n' "$LONG_PARA" >> "${F13B}/docs/README.md"
assert_fails "T13 dense paragraph" style "docs/README.md" "$F13B"

echo "All verify-docs-parity.sh regression tests passed."
