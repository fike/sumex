#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end test suite for package-release.sh + install.sh verification guarantees.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FAST_MODE=0

usage() {
  cat <<'EOF'
Usage: test-install.sh [--fast]

Options:
  --fast     Verify Bash 3.2 syntax and all install.sh checks using lightweight mock archives (no cargo --release build)
  -h, --help Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fast)
      FAST_MODE=1
      shift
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

TMP_DIR="$(mktemp -d)"
if [[ "$FAST_MODE" -eq 1 ]]; then
  DIST_DIR="${TMP_DIR}/fast-dist"
else
  DIST_DIR="${ROOT_DIR}/dist"
fi
cleanup() {
  if [[ "$FAST_MODE" -eq 1 ]]; then
    rm -rf "$TMP_DIR"
  else
    rm -rf "$TMP_DIR" "${ROOT_DIR}/dist"
  fi
}
trap cleanup EXIT

cd "$ROOT_DIR"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    LC_ALL=C sha256sum "$@"
  elif command -v shasum >/dev/null 2>&1; then
    LC_ALL=C shasum -a 256 "$@"
  else
    echo "error: neither sha256sum nor shasum is installed" >&2
    exit 1
  fi
}

sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$@"
  else
    echo "error: neither sha256sum nor shasum is installed" >&2
    exit 1
  fi
}

BASH_BIN="${BASH:-bash}"

# Pin a single SOURCE_DATE_EPOCH across all package-release.sh invocations so
# Cargo/cc-rs does not invalidate and rebuild the entire --release graph
# multiple times inside ephemeral sandboxes.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"

echo "[1/10] Checking release scripts for Bash 3.2 compatibility (no Bash 4+ builtins/syntax)..."
"$BASH_BIN" -n "${ROOT_DIR}/deploy/scripts/install.sh"
"$BASH_BIN" -n "${ROOT_DIR}/deploy/scripts/package-release.sh"
"$BASH_BIN" -n "${ROOT_DIR}/deploy/scripts/test-install.sh"
if grep -nE '(^|[^[:alnum:]_])(mapfile|readarray)([^[:alnum:]_]|$)|declare[[:space:]]+-A|\$\{[A-Za-z_][A-Za-z0-9_]*(\[[^]]+\])?(,,|\^\^)' \
  "${ROOT_DIR}/deploy/scripts/install.sh" \
  "${ROOT_DIR}/deploy/scripts/package-release.sh"; then
  echo "error: release scripts contain Bash 4+ syntax incompatible with macOS Bash 3.2" >&2
  exit 1
fi

build_mock_release_bundle() {
  local version="$1"
  local with_sig="$2"
  local host_target
  host_target="$(rustc -vV 2>/dev/null | awk '/^host:/ { print $2 }' || true)"
  if [[ -z "$host_target" ]]; then
    local os_name arch_name
    arch_name="$(uname -m)"
    os_name="$(uname -s)"
    case "$arch_name" in
      x86_64|amd64) arch_name="x86_64" ;;
      arm64|aarch64) arch_name="aarch64" ;;
    esac
    case "$os_name" in
      Linux) host_target="${arch_name}-unknown-linux-gnu" ;;
      Darwin) host_target="${arch_name}-apple-darwin" ;;
      *)
        echo "error: unsupported OS '${os_name}' for mock release archive" >&2
        exit 1
        ;;
    esac
  fi

  local stage_name="sumex-${version}-${host_target}"
  local stage_dir="${TMP_DIR}/mock-stage-${version}/${stage_name}"
  mkdir -p "$DIST_DIR" "$stage_dir"
  for bin in sumex sumex-server sumex-worker; do
    printf '#!/bin/sh\nexit 0\n' > "${stage_dir}/${bin}"
    chmod 0755 "${stage_dir}/${bin}"
  done
  printf 'mock readme\n' > "${stage_dir}/README.md"
  printf 'Apache-2.0\n' > "${stage_dir}/LICENSE"
  tar -C "${TMP_DIR}/mock-stage-${version}" -czf "${DIST_DIR}/${stage_name}.tar.gz" "$stage_name"
  if [[ "$with_sig" -eq 1 ]]; then
    printf '{"mock":true}\n' > "${DIST_DIR}/${stage_name}.tar.gz.sigstore.json"
  fi
  (
    cd "$DIST_DIR"
    set -- "sumex-${version}-"*.tar.gz
    if [[ "$with_sig" -eq 1 ]]; then
      set -- "$@" "sumex-${version}-"*.tar.gz.sigstore.json
    fi
    sha256_file "$@" | LC_ALL=C sort -k2 > SHA256SUMS
  )
}

if [[ "$FAST_MODE" -eq 1 ]]; then
  echo "[2/11] Building lightweight mock release archive v0.1.0-e2e (--fast)..."
  build_mock_release_bundle "v0.1.0-e2e" 0
else
  echo "[2/11] Packaging test release v0.1.0-e2e..."
  "$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-e2e >/dev/null
fi
test -s "${DIST_DIR}/SHA256SUMS"
(cd "${DIST_DIR}" && sha256_check SHA256SUMS >/dev/null)
if command -v shasum >/dev/null 2>&1; then
  (cd "${DIST_DIR}" && shasum -a 256 -c SHA256SUMS >/dev/null)
fi

echo "[3/11] Testing default CLI-only install via file:// mirror..."
"$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${DIST_DIR}" \
  --version 0.1.0-e2e \
  --components cli \
  --install-dir "${TMP_DIR}/bin-cli" >/dev/null
test -x "${TMP_DIR}/bin-cli/sumex"
"${TMP_DIR}/bin-cli/sumex" --help >/dev/null
if [[ -e "${TMP_DIR}/bin-cli/sumex-server" || -e "${TMP_DIR}/bin-cli/sumex-worker" ]]; then
  echo "error: CLI-only install unexpectedly installed server/worker binaries" >&2
  exit 1
fi

echo "[4/11] Testing comma-separated component selection and invalid component rejection..."
"$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${DIST_DIR}" \
  --version v0.1.0-e2e \
  --components "cli,worker,cli" \
  --install-dir "${TMP_DIR}/bin-multi" >/dev/null
test -x "${TMP_DIR}/bin-multi/sumex"
test -x "${TMP_DIR}/bin-multi/sumex-worker"
if [[ -e "${TMP_DIR}/bin-multi/sumex-server" ]]; then
  echo "error: cli,worker install unexpectedly installed sumex-server" >&2
  exit 1
fi
for bad_comp in "cli,bogus" ""; do
  if "$BASH_BIN" ./deploy/scripts/install.sh \
    --base-url "file://${DIST_DIR}" \
    --version v0.1.0-e2e \
    --components "$bad_comp" \
    --install-dir "${TMP_DIR}/bin-bad-comp" >/dev/null 2>&1; then
    echo "error: install.sh accepted invalid --components '${bad_comp}'" >&2
    exit 1
  fi
done

echo "[5/11] Testing full component install (cli + server + worker)..."
"$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${DIST_DIR}" \
  --version v0.1.0-e2e \
  --components all \
  --install-dir "${TMP_DIR}/bin-all" >/dev/null
for bin in sumex sumex-server sumex-worker; do
  test -x "${TMP_DIR}/bin-all/${bin}"
  "${TMP_DIR}/bin-all/${bin}" --help >/dev/null
done

echo "[6/11] Testing fail-closed rejection on SHA-256 mismatch..."
mkdir -p "${TMP_DIR}/tampered"
cp "${DIST_DIR}/sumex-v0.1.0-e2e-"*.tar.gz "${TMP_DIR}/tampered/"
ARCHIVE_NAME="$(basename "${TMP_DIR}/tampered/sumex-v0.1.0-e2e-"*.tar.gz)"
printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$ARCHIVE_NAME" > "${TMP_DIR}/tampered/SHA256SUMS"
if "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${TMP_DIR}/tampered" \
  --version v0.1.0-e2e \
  --install-dir "${TMP_DIR}/bin-tampered" >/dev/null 2>&1; then
  echo "error: install.sh succeeded despite corrupted SHA256SUMS" >&2
  exit 1
fi
if [[ -e "${TMP_DIR}/bin-tampered/sumex" ]]; then
  echo "error: install.sh extracted binary despite SHA-256 failure" >&2
  exit 1
fi

echo "[7/11] Testing rejection of insecure http:// base URL..."
if "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "http://example.com/dist" \
  --version v0.1.0-e2e \
  --install-dir "${TMP_DIR}/bin-http" >/dev/null 2>&1; then
  echo "error: install.sh accepted insecure http:// URL" >&2
  exit 1
fi

echo "[8/11] Testing rejection of unsafe --version and --target values..."
for bad_ver in "../v0.1.0" "v0.1.0/../../evil" "v0.1.0 evil" "v0.1..0" ""; do
  if "$BASH_BIN" ./deploy/scripts/install.sh \
    --base-url "file://${DIST_DIR}" \
    --version "$bad_ver" \
    --install-dir "${TMP_DIR}/bin-bad-ver" >/dev/null 2>&1; then
    echo "error: install.sh accepted unsafe --version '${bad_ver}'" >&2
    exit 1
  fi
done
for bad_target in "../x86_64-unknown-linux-gnu" "x86_64/evil" "x86_64 linux" "x86_64..gnu"; do
  if "$BASH_BIN" ./deploy/scripts/install.sh \
    --base-url "file://${DIST_DIR}" \
    --version v0.1.0-e2e \
    --target "$bad_target" \
    --install-dir "${TMP_DIR}/bin-bad-target" >/dev/null 2>&1; then
    echo "error: install.sh accepted unsafe --target '${bad_target}'" >&2
    exit 1
  fi
done
if SUMEX_VERSION="v0.1.0/evil" "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${DIST_DIR}" \
  --install-dir "${TMP_DIR}/bin-bad-env-ver" >/dev/null 2>&1; then
  echo "error: install.sh accepted unsafe SUMEX_VERSION" >&2
  exit 1
fi
if SUMEX_TARGET="x86_64..evil" "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${DIST_DIR}" \
  --version v0.1.0-e2e \
  --install-dir "${TMP_DIR}/bin-bad-env-target" >/dev/null 2>&1; then
  echo "error: install.sh accepted unsafe SUMEX_TARGET" >&2
  exit 1
fi
# Verify sha256_file produces identical manifest lines whether sha256sum or shasum is used
if command -v shasum >/dev/null 2>&1 && command -v sha256sum >/dev/null 2>&1; then
  sum_gnu="$(sha256_file "${DIST_DIR}/SHA256SUMS")"
  sum_shasum="$(LC_ALL=C shasum -a 256 "${DIST_DIR}/SHA256SUMS")"
  if [[ "$sum_gnu" != "$sum_shasum" ]]; then
    echo "error: sha256_file format mismatch between sha256sum and shasum" >&2
    exit 1
  fi
fi

if [[ "$FAST_MODE" -eq 1 ]]; then
  echo "[9/11] Skipping reproducible full release build in --fast mode (covered by verify-install-full)..."
  echo "[10/11] Preparing mock signed release bundle v0.1.0-signed (--fast)..."
  rm -f "${DIST_DIR}/sumex-v0.1.0-e2e-"* "${DIST_DIR}/SHA256SUMS"
  build_mock_release_bundle "v0.1.0-signed" 1
else
  echo "[9/11] Testing reproducible tarballs, CycloneDX 1.5 SBOM, and SLSA v1.0 provenance..."
  mkdir -p "${TMP_DIR}/repro-1" "${TMP_DIR}/repro-2"
  rm -f "${DIST_DIR}/sumex-v0.1.0-repro-"*
  SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" "$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-repro >/dev/null
  cp "${DIST_DIR}/sumex-v0.1.0-repro-"* "${TMP_DIR}/repro-1/"
  rm -f "${DIST_DIR}/sumex-v0.1.0-repro-"*
  sleep 1
  SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" "$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-repro >/dev/null
  cp "${DIST_DIR}/sumex-v0.1.0-repro-"* "${TMP_DIR}/repro-2/"

  for ext in tar.gz cdx.json slsa.json; do
    f1="$(echo "${TMP_DIR}/repro-1/sumex-v0.1.0-repro-"*".${ext}")"
    f2="$(echo "${TMP_DIR}/repro-2/sumex-v0.1.0-repro-"*".${ext}")"
    h1="$(sha256_file "$f1" | awk '{ print $1 }')"
    h2="$(sha256_file "$f2" | awk '{ print $1 }')"
    if [[ "$h1" != "$h2" ]]; then
      echo "error: non-reproducible .${ext} output (${h1} vs ${h2})" >&2
      exit 1
    fi
  done

  python3 - "${TMP_DIR}/repro-1" <<'PY'
import glob, json, os, sys
d = sys.argv[1]
sbom_path = glob.glob(os.path.join(d, "*.cdx.json"))[0]
slsa_path = glob.glob(os.path.join(d, "*.slsa.json"))[0]
with open(sbom_path, "r", encoding="utf-8") as fh:
    sbom = json.load(fh)
assert sbom["bomFormat"] == "CycloneDX"
assert sbom["specVersion"] == "1.5"
assert len(sbom["components"]) > 0
with open(slsa_path, "r", encoding="utf-8") as fh:
    slsa = json.load(fh)
assert slsa["_type"] == "https://in-toto.io/Statement/v1"
assert slsa["predicateType"] == "https://slsa.dev/provenance/v1"
assert len(slsa["subject"]) == 2
PY

  echo "[10/11] Testing optional Cosign signing and Rekor -> RFC 3161 TSA failover..."
  MOCK_COSIGN="${TMP_DIR}/mock-cosign"
  cat > "$MOCK_COSIGN" <<'EOF'
#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
bundle = args[args.index("--bundle") + 1]
if os.environ.get("MOCK_FAIL_REKOR") == "1" and "--tlog-upload=false" not in args:
    sys.stderr.write("error: Rekor returned 503 Service Unavailable\n")
    sys.exit(1)
with open(bundle, "w", encoding="utf-8") as fh:
    json.dump({"mock": True, "args": args}, fh)
EOF
  chmod 0755 "$MOCK_COSIGN"

  MOCK_COSIGN_V3="${TMP_DIR}/mock-cosign-v3"
  cat > "$MOCK_COSIGN_V3" <<'EOF'
#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if "--help" in args:
    print("  --use-signing-config  Use signing config (default true)")
    sys.exit(0)
bundle = args[args.index("--bundle") + 1]
uses_custom_url = any(
    flag in args for flag in ("--timestamp-server-url", "--rekor-url", "--tlog-upload=false")
)
if uses_custom_url and "--use-signing-config=false" not in args:
    sys.stderr.write("error during command execution: cannot specify service URLs and use signing config\n")
    sys.exit(1)
if os.environ.get("MOCK_FAIL_REKOR") == "1" and "--tlog-upload=false" not in args:
    sys.stderr.write("error: Rekor returned 503 Service Unavailable\n")
    sys.exit(1)
with open(bundle, "w", encoding="utf-8") as fh:
    json.dump({"mock": "v3", "args": args}, fh)
EOF
  chmod 0755 "$MOCK_COSIGN_V3"

  # Cosign v3 Case 1: default keyless (no --tsa-url) relies on built-in signing config.
  "$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-signed-v3 \
    --sign --cosign-bin "$MOCK_COSIGN_V3" >/dev/null
  python3 - "${DIST_DIR}" <<'PY'
import glob, json, os, sys
bundles = glob.glob(os.path.join(sys.argv[1], "sumex-v0.1.0-signed-v3-*.sigstore.json"))
assert len(bundles) == 3, f"expected 3 v3 default bundles, got {bundles}"
for b in bundles:
    with open(b, "r", encoding="utf-8") as fh:
        args = json.load(fh)["args"]
    assert "--timestamp-server-url" not in args, f"unexpected --timestamp-server-url in {b}: {args}"
    assert "--rekor-url" not in args, f"unexpected --rekor-url in {b}: {args}"
PY

  # Cosign v3 Case 2: explicit --tsa-url disables signing config cleanly.
  "$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-signed-v3 \
    --sign --cosign-bin "$MOCK_COSIGN_V3" \
    --tsa-url "https://timestamp.sigstore.dev/api/v1/timestamp" >/dev/null
  python3 - "${DIST_DIR}" <<'PY'
import glob, json, os, sys
bundles = glob.glob(os.path.join(sys.argv[1], "sumex-v0.1.0-signed-v3-*.sigstore.json"))
assert len(bundles) == 3, f"expected 3 v3 explicit-tsa bundles, got {bundles}"
for b in bundles:
    with open(b, "r", encoding="utf-8") as fh:
        args = json.load(fh)["args"]
    assert "--timestamp-server-url" in args, f"missing --timestamp-server-url in {b}: {args}"
    assert "--use-signing-config=false" in args, f"missing --use-signing-config=false in {b}: {args}"
PY

  # Cosign v3 Case 3: Rekor -> RFC 3161 TSA failover with default TSA URL passes --use-signing-config=false.
  MOCK_FAIL_REKOR=1 "$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-signed-v3 \
    --sign --cosign-bin "$MOCK_COSIGN_V3" >/dev/null
  python3 - "${DIST_DIR}" <<'PY'
import glob, json, os, sys
bundles = glob.glob(os.path.join(sys.argv[1], "sumex-v0.1.0-signed-v3-*.sigstore.json"))
assert len(bundles) == 3, f"expected 3 v3 failover bundles, got {bundles}"
for b in bundles:
    with open(b, "r", encoding="utf-8") as fh:
        args = json.load(fh)["args"]
    assert "--tlog-upload=false" in args, f"missing --tlog-upload=false in {b}: {args}"
    assert "--timestamp-server-url" in args, f"missing --timestamp-server-url in {b}: {args}"
    assert "--use-signing-config=false" in args, f"missing --use-signing-config=false in {b}: {args}"
PY
  rm -f "${DIST_DIR}/sumex-v0.1.0-signed-v3-"*

  "$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-signed \
    --sign --cosign-bin "$MOCK_COSIGN" \
    --tsa-url "https://timestamp.sigstore.dev/api/v1/timestamp" >/dev/null
  (cd "${DIST_DIR}" && sha256_check SHA256SUMS >/dev/null)
  grep -q '\.tar\.gz\.sigstore\.json$' "${DIST_DIR}/SHA256SUMS"
  grep -q '\.cdx\.json\.sigstore\.json$' "${DIST_DIR}/SHA256SUMS"
  grep -q '\.slsa\.json\.sigstore\.json$' "${DIST_DIR}/SHA256SUMS"

  MOCK_FAIL_REKOR=1 "$BASH_BIN" ./deploy/scripts/package-release.sh v0.1.0-signed \
    --sign --cosign-bin "$MOCK_COSIGN" \
    --tsa-url "https://timestamp.sigstore.dev/api/v1/timestamp" >/dev/null
  (cd "${DIST_DIR}" && sha256_check SHA256SUMS >/dev/null)
  python3 - "${DIST_DIR}" <<'PY'
import glob, json, os, sys
bundles = glob.glob(os.path.join(sys.argv[1], "sumex-v0.1.0-signed-*.sigstore.json"))
assert len(bundles) == 3, f"expected 3 bundles, got {bundles}"
for b in bundles:
    with open(b, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    assert "--tlog-upload=false" in data["args"], f"missing failover flag in {b}"
    assert "--timestamp-server-url" in data["args"], f"missing TSA flag in {b}"
PY
fi

echo "[11/11] Testing install.sh --verify-signature (keyless OIDC, --cosign-key, and fail-closed)..."
VERIFY_LOG="${TMP_DIR}/cosign-verify.log"
MOCK_VERIFY_COSIGN="${TMP_DIR}/mock-verify-cosign"
cat > "$MOCK_VERIFY_COSIGN" <<'EOF'
#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
log_path = os.environ.get("MOCK_VERIFY_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(args) + "\n")
if os.environ.get("MOCK_VERIFY_FAIL") == "1":
    sys.stderr.write("error: invalid signature\n")
    sys.exit(1)
EOF
chmod 0755 "$MOCK_VERIFY_COSIGN"

# Keyless OIDC verification succeeds.
MOCK_VERIFY_LOG="$VERIFY_LOG" "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${DIST_DIR}" \
  --version v0.1.0-signed \
  --verify-signature \
  --cosign-bin "$MOCK_VERIFY_COSIGN" \
  --install-dir "${TMP_DIR}/bin-sig-oidc" >/dev/null
test -x "${TMP_DIR}/bin-sig-oidc/sumex"
python3 - "$VERIFY_LOG" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    args = json.loads(fh.readline())
assert args[0] == "verify-blob", args
assert "--bundle" in args, args
assert "--certificate-identity-regexp" in args, args
assert "--certificate-oidc-issuer" in args, args
idx = args.index("--certificate-identity-regexp")
assert "fike/sumex" in args[idx + 1] and "release-binaries" in args[idx + 1], args
PY

# Key-based verification succeeds.
: > "$VERIFY_LOG"
MOCK_VERIFY_LOG="$VERIFY_LOG" "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${DIST_DIR}" \
  --version v0.1.0-signed \
  --verify-signature \
  --cosign-bin "$MOCK_VERIFY_COSIGN" \
  --cosign-key "${TMP_DIR}/pub.key" \
  --install-dir "${TMP_DIR}/bin-sig-key" >/dev/null
test -x "${TMP_DIR}/bin-sig-key/sumex"
python3 - "$VERIFY_LOG" "${TMP_DIR}/pub.key" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    args = json.loads(fh.readline())
assert "--key" in args and args[args.index("--key") + 1] == sys.argv[2], args
assert "--certificate-identity-regexp" not in args, args
PY

# Fail closed when Cosign returns non-zero (must NOT extract binary).
if MOCK_VERIFY_FAIL=1 "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${DIST_DIR}" \
  --version v0.1.0-signed \
  --verify-signature \
  --cosign-bin "$MOCK_VERIFY_COSIGN" \
  --install-dir "${TMP_DIR}/bin-sig-fail" >/dev/null 2>&1; then
  echo "error: install.sh succeeded despite Cosign verification failure" >&2
  exit 1
fi
if [[ -e "${TMP_DIR}/bin-sig-fail/sumex" ]]; then
  echo "error: install.sh extracted binary despite Cosign verification failure" >&2
  exit 1
fi

# Fail closed when .sigstore.json bundle is missing.
mkdir -p "${TMP_DIR}/no-bundle"
cp "${DIST_DIR}/sumex-v0.1.0-signed-"*.tar.gz "${DIST_DIR}/SHA256SUMS" "${TMP_DIR}/no-bundle/"
if "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${TMP_DIR}/no-bundle" \
  --version v0.1.0-signed \
  --verify-signature \
  --cosign-bin "$MOCK_VERIFY_COSIGN" \
  --install-dir "${TMP_DIR}/bin-no-bundle" >/dev/null 2>&1; then
  echo "error: install.sh succeeded despite missing .sigstore.json bundle" >&2
  exit 1
fi

# Fail closed when .sigstore.json bundle SHA-256 disagrees with SHA256SUMS.
mkdir -p "${TMP_DIR}/bad-bundle"
cp "${DIST_DIR}/sumex-v0.1.0-signed-"*.tar.gz "${DIST_DIR}/sumex-v0.1.0-signed-"*.tar.gz.sigstore.json "${DIST_DIR}/SHA256SUMS" "${TMP_DIR}/bad-bundle/"
printf '{"tampered":true}\n' > "${TMP_DIR}/bad-bundle/"*.tar.gz.sigstore.json
if "$BASH_BIN" ./deploy/scripts/install.sh \
  --base-url "file://${TMP_DIR}/bad-bundle" \
  --version v0.1.0-signed \
  --verify-signature \
  --cosign-bin "$MOCK_VERIFY_COSIGN" \
  --install-dir "${TMP_DIR}/bin-bad-bundle" >/dev/null 2>&1; then
  echo "error: install.sh succeeded despite tampered .sigstore.json bundle" >&2
  exit 1
fi

if [[ "$FAST_MODE" -eq 1 ]]; then
  echo "All fast release installer checks passed."
else
  echo "All release installer E2E checks passed."
fi
