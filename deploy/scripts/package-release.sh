#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds and packages reproducible release binaries (`sumex`, `sumex-server`, `sumex-worker`)
# with CycloneDX 1.5 JSON SBOM, SLSA v1.0 release provenance, SHA-256 checksums,
# and optional Cosign signing with Rekor v2 -> RFC 3161 TSA failover.
# Usage: ./deploy/scripts/package-release.sh [version|--verify] [target] [options]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEFAULT_TSA_URL="https://timestamp.sigstore.dev/api/v1/timestamp"

read_workspace_version() {
  awk '
    /^\[workspace\.package\][[:space:]]*$/ { in_ws = 1; next }
    /^\[/ { in_ws = 0 }
    in_ws && /^version[[:space:]]*=/ {
      sub(/^version[[:space:]]*=[[:space:]]*"/, "", $0)
      sub(/".*$/, "", $0)
      print
      exit
    }
  ' "${ROOT_DIR}/Cargo.toml"
}

WORKSPACE_VERSION="$(read_workspace_version)"
if [ -z "$WORKSPACE_VERSION" ]; then
  echo "error: failed to read [workspace.package].version from ${ROOT_DIR}/Cargo.toml" >&2
  exit 1
fi

SIGN_RELEASE="${SUMEX_SIGN_RELEASE:-0}"
NO_SBOM="${SUMEX_NO_SBOM:-0}"
COSIGN_BIN="${SUMEX_COSIGN_BIN:-cosign}"
COSIGN_KEY="${SUMEX_COSIGN_KEY:-}"
EXPLICIT_TSA_URL="0"
if [ -n "${SUMEX_TSA_URL:-}" ]; then
  EXPLICIT_TSA_URL="1"
fi
TSA_URL="${SUMEX_TSA_URL:-$DEFAULT_TSA_URL}"
REKOR_URL="${SUMEX_REKOR_URL:-}"
ARG_VERSION=""
ARG_TARGET=""

require_opt_value() {
  local opt="$1"
  local val="${2:-}"
  if [ -z "$val" ]; then
    echo "error: option ${opt} requires a value" >&2
    exit 1
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --verify)
      ARG_VERSION="--verify"
      shift
      ;;
    --sign)
      SIGN_RELEASE="1"
      shift
      ;;
    --no-sbom)
      NO_SBOM="1"
      shift
      ;;
    --cosign-bin)
      require_opt_value "$1" "${2:-}"
      COSIGN_BIN="$2"
      shift 2
      ;;
    --cosign-key)
      require_opt_value "$1" "${2:-}"
      COSIGN_KEY="$2"
      shift 2
      ;;
    --tsa-url)
      require_opt_value "$1" "${2:-}"
      TSA_URL="$2"
      EXPLICIT_TSA_URL="1"
      shift 2
      ;;
    --rekor-url)
      require_opt_value "$1" "${2:-}"
      REKOR_URL="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: package-release.sh [version|--verify] [target] [options]

Options:
  --verify             Package workspace version with `-verify` suffix
  --sign               Sign archive, SBOM, and SLSA provenance with Cosign (SUMEX_SIGN_RELEASE=1)
  --no-sbom            Skip CycloneDX 1.5 JSON SBOM generation (SUMEX_NO_SBOM=1)
  --cosign-bin <PATH>  Cosign executable path (SUMEX_COSIGN_BIN, default: cosign)
  --cosign-key <PATH>  Cosign private key for key-based signing (SUMEX_COSIGN_KEY)
  --tsa-url <URL>      RFC 3161 TSA URL for Rekor failover (SUMEX_TSA_URL)
  --rekor-url <URL>    Optional Rekor transparency log URL override (SUMEX_REKOR_URL)
  -h, --help           Show this help message
EOF
      exit 0
      ;;
    --*)
      echo "error: unknown option '$1'" >&2
      exit 1
      ;;
    *)
      if [ -z "$ARG_VERSION" ]; then
        ARG_VERSION="$1"
      elif [ -z "$ARG_TARGET" ]; then
        ARG_TARGET="$1"
      else
        echo "error: unexpected positional argument '$1'" >&2
        exit 1
      fi
      shift
      ;;
  esac
done

if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
  if [[ ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
    echo "error: SOURCE_DATE_EPOCH must be a non-negative integer, got '${SOURCE_DATE_EPOCH}'" >&2
    exit 1
  fi
else
  if SOURCE_DATE_EPOCH="$(git -C "$ROOT_DIR" log -1 --format=%ct HEAD 2>/dev/null)" && [[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
    :
  else
    SOURCE_DATE_EPOCH="0"
  fi
fi
export SOURCE_DATE_EPOCH

if [ "$ARG_VERSION" = "--verify" ]; then
  RAW_VERSION="v${WORKSPACE_VERSION}-verify"
elif [ -z "$ARG_VERSION" ]; then
  RAW_VERSION="v${WORKSPACE_VERSION}"
else
  RAW_VERSION="$ARG_VERSION"
fi
TAG_VERSION="v${RAW_VERSION#v}"
PLAIN_VERSION="${TAG_VERSION#v}"
HOST_TARGET="$(rustc -vV | awk '/^host:/ { print $2 }')"
TARGET="${ARG_TARGET:-$HOST_TARGET}"
if [[ ! "$TAG_VERSION" =~ ^v[0-9A-Za-z._+-]+$ ]] || [[ "$TAG_VERSION" == *".."* ]] || [[ "$TAG_VERSION" == *"/"* ]]; then
  echo "error: invalid release version '${TAG_VERSION}'" >&2
  exit 1
fi
if [[ ! "$TARGET" =~ ^[a-z0-9_]+-[a-z0-9_]+(-[a-z0-9_]+){1,2}$ ]]; then
  echo "error: invalid target triple '${TARGET}'" >&2
  exit 1
fi
TARGET_ROOT="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_NAME="sumex-${TAG_VERSION}-${TARGET}"
STAGE_DIR="${DIST_DIR}/${STAGE_NAME}"
TARBALL="${DIST_DIR}/${STAGE_NAME}.tar.gz"
SHA_FILE="${TARBALL}.sha256"
SBOM_FILE="${DIST_DIR}/${STAGE_NAME}.cdx.json"
SLSA_FILE="${DIST_DIR}/${STAGE_NAME}.slsa.json"
SUMS_FILE="${DIST_DIR}/SHA256SUMS"

command -v python3 >/dev/null 2>&1 || {
  echo "error: python3 is required for deterministic timestamps, SBOM, and SLSA generation" >&2
  exit 1
}

cd "$ROOT_DIR"

echo "Building Sumex ${TAG_VERSION} (${TARGET}) with --locked (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})..."
if [[ "$TARGET" == "$HOST_TARGET" ]]; then
  cargo build --release --locked -p sumex-cli -p sumex-server
  BIN_DIR="${TARGET_ROOT}/release"
else
  cargo build --release --locked --target "$TARGET" -p sumex-cli -p sumex-server
  BIN_DIR="${TARGET_ROOT}/${TARGET}/release"
fi

rm -rf "$STAGE_DIR" "$TARBALL" "$SHA_FILE" "$SBOM_FILE" "$SLSA_FILE" \
  "${TARBALL}.sigstore.json" "${SBOM_FILE}.sigstore.json" "${SLSA_FILE}.sigstore.json"
mkdir -p "$STAGE_DIR"

cp "${BIN_DIR}/sumex" "${STAGE_DIR}/sumex"
cp "${BIN_DIR}/sumex-server" "${STAGE_DIR}/sumex-server"
cp "${BIN_DIR}/sumex-worker" "${STAGE_DIR}/sumex-worker"
cp "${ROOT_DIR}/README.md" "${STAGE_DIR}/README.md"
cp "${ROOT_DIR}/LICENSE" "${STAGE_DIR}/LICENSE"
chmod 0755 "${STAGE_DIR}/sumex" "${STAGE_DIR}/sumex-server" "${STAGE_DIR}/sumex-worker"
chmod 0644 "${STAGE_DIR}/README.md" "${STAGE_DIR}/LICENSE"

# Smoke check packaged binaries when packaging for the host target
if [[ "$TARGET" == "$HOST_TARGET" ]]; then
  "${STAGE_DIR}/sumex" --help >/dev/null
  "${STAGE_DIR}/sumex-server" --help >/dev/null
  "${STAGE_DIR}/sumex-worker" --help >/dev/null
fi

# Normalize mtimes deterministically on both Linux and macOS.
python3 - "$STAGE_DIR" "$SOURCE_DATE_EPOCH" <<'PY'
import os
import sys

root = sys.argv[1]
epoch = int(sys.argv[2])
for dirpath, dirnames, filenames in os.walk(root):
    for name in filenames:
        full = os.path.join(dirpath, name)
        if not os.path.islink(full):
            os.utime(full, (epoch, epoch))
    for name in dirnames:
        full = os.path.join(dirpath, name)
        if not os.path.islink(full):
            os.utime(full, (epoch, epoch))
os.utime(root, (epoch, epoch))
PY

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

TAR_VERSION="$(tar --version 2>/dev/null || true)"
case "$TAR_VERSION" in
  *"GNU tar"*|*"gnu tar"*)
    LC_ALL=C tar -C "$DIST_DIR" \
      --sort=name \
      --mtime="@${SOURCE_DATE_EPOCH}" \
      --owner=0 --group=0 --numeric-owner \
      -cf - "$STAGE_NAME" | gzip -n -9 > "$TARBALL"
    ;;
  *)
    (
      cd "$DIST_DIR"
      LC_ALL=C find "$STAGE_NAME" -print | LC_ALL=C sort
    ) | COPYFILE_DISABLE=1 tar -C "$DIST_DIR" \
      --no-recursion \
      --uid 0 --gid 0 --uname "" --gname "" \
      -T - -cf - | gzip -n -9 > "$TARBALL"
    ;;
esac

if [ "$NO_SBOM" != "1" ]; then
  python3 - "${ROOT_DIR}/Cargo.lock" "$SBOM_FILE" "$PLAIN_VERSION" "$SOURCE_DATE_EPOCH" <<'PY'
import datetime
import json
import sys

lock_path, out_path, pkg_version, epoch_raw = sys.argv[1:5]
epoch = int(epoch_raw)
timestamp = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

packages = []
try:
    import tomllib
    with open(lock_path, "rb") as fh:
        data = tomllib.load(fh)
    for pkg in data.get("package", []):
        packages.append({
            "name": str(pkg.get("name", "")),
            "version": str(pkg.get("version", "")),
            "source": str(pkg.get("source", "")),
            "checksum": str(pkg.get("checksum", "")),
        })
except ImportError:
    current = None
    with open(lock_path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if line == "[[package]]":
                if current is not None:
                    packages.append(current)
                current = {"name": "", "version": "", "source": "", "checksum": ""}
            elif current is not None and "=" in line:
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"')
                if k in current:
                    current[k] = v
    if current is not None:
        packages.append(current)

packages.sort(key=lambda p: (p["name"], p["version"], p["source"]))
components = []
for pkg in packages:
    if not pkg["name"] or not pkg["version"]:
        continue
    comp = {
        "name": pkg["name"],
        "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
        "type": "library",
        "version": pkg["version"],
    }
    if pkg["checksum"]:
        comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"].lower()}]
    components.append(comp)

sbom = {
    "bomFormat": "CycloneDX",
    "components": components,
    "metadata": {
        "component": {
            "name": "sumex",
            "type": "application",
            "version": pkg_version,
        },
        "timestamp": timestamp,
    },
    "specVersion": "1.5",
    "version": 1,
}

with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(sbom, fh, sort_keys=True, indent=2)
    fh.write("\n")
PY
fi

GIT_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || true)"
SBOM_ARG=""
if [ "$NO_SBOM" != "1" ]; then
  SBOM_ARG="$SBOM_FILE"
fi

python3 - "$SLSA_FILE" "$TAG_VERSION" "$TARGET" "$SOURCE_DATE_EPOCH" "$GIT_COMMIT" "$TARBALL" "$SBOM_ARG" <<'PY'
import datetime
import hashlib
import json
import os
import re
import sys

out_path, tag_version, target, epoch_raw, git_commit, tarball, sbom_file = sys.argv[1:8]
epoch = int(epoch_raw)
finished_on = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
plain_version = tag_version.lstrip("v")

def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

subjects = [{
    "digest": {"sha256": sha256_of(tarball)},
    "name": os.path.basename(tarball),
}]
if sbom_file and os.path.isfile(sbom_file):
    subjects.append({
        "digest": {"sha256": sha256_of(sbom_file)},
        "name": os.path.basename(sbom_file),
    })
subjects.sort(key=lambda s: s["name"])

resolved_deps = []
if re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", git_commit):
    resolved_deps.append({
        "digest": {"gitCommit": git_commit.lower()},
        "uri": f"git+https://github.com/fike/sumex@{git_commit.lower()}",
    })

statement = {
    "_type": "https://in-toto.io/Statement/v1",
    "predicate": {
        "buildDefinition": {
            "buildType": "https://sumex.dev/ReleasePackaging/v1",
            "externalParameters": {
                "source_date_epoch": epoch,
                "target": target,
                "version": tag_version,
            },
            "resolvedDependencies": resolved_deps,
        },
        "runDetails": {
            "builder": {
                "id": "https://sumex.dev/builders/package-release/v1",
                "version": {"sumex-release": plain_version},
            },
            "metadata": {
                "finishedOn": finished_on,
            },
        },
    },
    "predicateType": "https://slsa.dev/provenance/v1",
    "subject": subjects,
}

with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(statement, fh, sort_keys=True, indent=2)
    fh.write("\n")
PY

COSIGN_HAS_USE_SIGNING_CONFIG="0"
detect_cosign_signing_config_flag() {
  local help_out
  help_out="$("$COSIGN_BIN" sign-blob --help 2>&1 || true)"
  if grep -q -- "--use-signing-config" <<< "$help_out"; then
    COSIGN_HAS_USE_SIGNING_CONFIG="1"
  else
    COSIGN_HAS_USE_SIGNING_CONFIG="0"
  fi
}

sign_asset() {
  local asset="$1"
  local bundle="${asset}.sigstore.json"
  local err_file
  err_file="$(mktemp)"
  local has_custom_urls="0"
  local -a args=("sign-blob" "--yes" "--bundle" "$bundle")
  if [ -z "$COSIGN_KEY" ]; then
    args+=("--new-bundle-format")
  fi
  if [ -n "$REKOR_URL" ]; then
    args+=("--rekor-url" "$REKOR_URL")
    has_custom_urls="1"
  fi
  if [ "$EXPLICIT_TSA_URL" = "1" ] && [ -n "$TSA_URL" ]; then
    args+=("--timestamp-server-url" "$TSA_URL")
    has_custom_urls="1"
  fi
  if [ "$has_custom_urls" = "1" ] && [ "$COSIGN_HAS_USE_SIGNING_CONFIG" = "1" ]; then
    args+=("--use-signing-config=false")
  fi
  if [ -n "$COSIGN_KEY" ]; then
    args+=("--key" "$COSIGN_KEY")
  fi
  args+=("$asset")

  if "$COSIGN_BIN" "${args[@]}" 2>"$err_file"; then
    rm -f "$err_file"
    return 0
  fi

  if [ -n "$TSA_URL" ] && grep -Eiq 'rekor|tlog|transparency|502|503|504|timeout|connection refused|connection reset' "$err_file"; then
    echo "warning: Rekor signing failed for $(basename "$asset"); retrying with RFC 3161 TSA failover (${TSA_URL})" >&2
    rm -f "$bundle" "$err_file"
    local -a retry_args=("sign-blob" "--yes" "--bundle" "$bundle" "--tlog-upload=false" "--timestamp-server-url" "$TSA_URL")
    if [ "$COSIGN_HAS_USE_SIGNING_CONFIG" = "1" ]; then
      retry_args+=("--use-signing-config=false")
    fi
    if [ -n "$COSIGN_KEY" ]; then
      retry_args+=("--key" "$COSIGN_KEY")
    fi
    retry_args+=("$asset")
    "$COSIGN_BIN" "${retry_args[@]}"
    return 0
  fi

  cat "$err_file" >&2
  rm -f "$err_file"
  exit 1
}

if [ "$SIGN_RELEASE" = "1" ]; then
  if [ ! -x "$COSIGN_BIN" ] && ! command -v "$COSIGN_BIN" >/dev/null 2>&1; then
    echo "error: cosign binary '${COSIGN_BIN}' not found or not executable" >&2
    exit 1
  fi
  detect_cosign_signing_config_flag
  sign_asset "$TARBALL"
  sign_asset "$SLSA_FILE"
  if [ "$NO_SBOM" != "1" ]; then
    sign_asset "$SBOM_FILE"
  fi
fi

(
  cd "$DIST_DIR"
  sha256_file "${STAGE_NAME}.tar.gz" > "$(basename "$SHA_FILE")"
  shopt -s nullglob
  assets=(
    "sumex-${TAG_VERSION}-"*.tar.gz
    "sumex-${TAG_VERSION}-"*.cdx.json
    "sumex-${TAG_VERSION}-"*.slsa.json
    "sumex-${TAG_VERSION}-"*.sigstore.json
  )
  if [[ ${#assets[@]} -eq 0 ]]; then
    echo "error: no packaged assets found for ${TAG_VERSION}" >&2
    exit 1
  fi
  sha256_file "${assets[@]}" | LC_ALL=C sort -k2 > "$(basename "$SUMS_FILE")"
)
rm -rf "$STAGE_DIR"

echo "Created release assets:"
echo "  - $TARBALL"
echo "  - $SHA_FILE"
if [ "$NO_SBOM" != "1" ]; then
  echo "  - $SBOM_FILE"
fi
echo "  - $SLSA_FILE"
if [ "$SIGN_RELEASE" = "1" ]; then
  echo "  - ${TARBALL}.sigstore.json"
  echo "  - ${SLSA_FILE}.sigstore.json"
  if [ "$NO_SBOM" != "1" ]; then
    echo "  - ${SBOM_FILE}.sigstore.json"
  fi
fi
echo "  - $SUMS_FILE"
cat "$SUMS_FILE"
