#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verified installer for Sumex release archives (`sumex`, `sumex-server`, `sumex-worker`).
set -euo pipefail

VERSION="${SUMEX_VERSION:-latest}"
COMPONENTS="${SUMEX_COMPONENTS:-cli}"
INSTALL_DIR="${SUMEX_INSTALL_DIR:-}"
TARGET="${SUMEX_TARGET:-}"
REPO="${SUMEX_REPO:-fike/sumex}"
BASE_URL="${SUMEX_RELEASE_BASE_URL:-}"
VERIFY_SIGNATURE="${SUMEX_VERIFY_SIGNATURE:-0}"
COSIGN_BIN="${SUMEX_COSIGN_BIN:-cosign}"
COSIGN_KEY="${SUMEX_COSIGN_KEY:-}"
COSIGN_IDENTITY_REGEXP="${SUMEX_COSIGN_IDENTITY_REGEXP:-}"
COSIGN_OIDC_ISSUER="${SUMEX_COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"

usage() {
  cat <<'EOF'
Sumex Release Installer

Usage:
  install.sh [options]

Options:
  --version <vX.Y.Z|latest>       Release tag to install (default: latest; env: SUMEX_VERSION)
  --components <list>             Comma-separated components: cli, server, worker, all (default: cli; env: SUMEX_COMPONENTS)
  --install-dir <dir>             Destination directory (default: /usr/local/bin if root, else ~/.local/bin; env: SUMEX_INSTALL_DIR)
  --target <triple>               Target triple override (env: SUMEX_TARGET)
  --repo <owner/repo>             GitHub repository (default: fike/sumex; env: SUMEX_REPO)
  --base-url <https://...|file://...>
                                  Override release asset base URL; requires explicit --version (env: SUMEX_RELEASE_BASE_URL)
  --verify-signature              Verify Cosign `.sigstore.json` bundle before extracting (env: SUMEX_VERIFY_SIGNATURE=1)
  --cosign-bin <path>             Cosign executable path (default: cosign; env: SUMEX_COSIGN_BIN)
  --cosign-key <path>             Cosign public key path for key-based verification (env: SUMEX_COSIGN_KEY)
  --certificate-identity-regexp <regex>
                                  Keyless OIDC certificate identity regexp (env: SUMEX_COSIGN_IDENTITY_REGEXP)
  --certificate-oidc-issuer <url> Keyless OIDC issuer URL (default: https://token.actions.githubusercontent.com; env: SUMEX_COSIGN_OIDC_ISSUER)
  -h, --help                      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires an argument" >&2; exit 1; }
      VERSION="$2"
      shift 2
      ;;
    --components)
      [[ $# -ge 2 ]] || { echo "error: --components requires an argument" >&2; exit 1; }
      COMPONENTS="$2"
      shift 2
      ;;
    --install-dir)
      [[ $# -ge 2 ]] || { echo "error: --install-dir requires an argument" >&2; exit 1; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --target)
      [[ $# -ge 2 ]] || { echo "error: --target requires an argument" >&2; exit 1; }
      TARGET="$2"
      shift 2
      ;;
    --repo)
      [[ $# -ge 2 ]] || { echo "error: --repo requires an argument" >&2; exit 1; }
      REPO="$2"
      shift 2
      ;;
    --base-url)
      [[ $# -ge 2 ]] || { echo "error: --base-url requires an argument" >&2; exit 1; }
      BASE_URL="$2"
      shift 2
      ;;
    --verify-signature)
      VERIFY_SIGNATURE="1"
      shift
      ;;
    --cosign-bin)
      [[ $# -ge 2 ]] || { echo "error: --cosign-bin requires an argument" >&2; exit 1; }
      COSIGN_BIN="$2"
      shift 2
      ;;
    --cosign-key)
      [[ $# -ge 2 ]] || { echo "error: --cosign-key requires an argument" >&2; exit 1; }
      COSIGN_KEY="$2"
      shift 2
      ;;
    --certificate-identity-regexp)
      [[ $# -ge 2 ]] || { echo "error: --certificate-identity-regexp requires an argument" >&2; exit 1; }
      COSIGN_IDENTITY_REGEXP="$2"
      shift 2
      ;;
    --certificate-oidc-issuer)
      [[ $# -ge 2 ]] || { echo "error: --certificate-oidc-issuer requires an argument" >&2; exit 1; }
      COSIGN_OIDC_ISSUER="$2"
      shift 2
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

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    Linux:x86_64|Linux:amd64)
      echo "x86_64-unknown-linux-gnu"
      ;;
    Linux:aarch64|Linux:arm64)
      echo "aarch64-unknown-linux-gnu"
      ;;
    Darwin:x86_64|Darwin:amd64)
      echo "x86_64-apple-darwin"
      ;;
    Darwin:arm64|Darwin:aarch64)
      echo "aarch64-apple-darwin"
      ;;
    *)
      echo "error: unsupported platform ${os}/${arch}; specify --target explicitly" >&2
      exit 1
      ;;
  esac
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{ print tolower($1) }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{ print tolower($1) }'
  else
    echo "error: neither sha256sum nor shasum is installed for mandatory SHA-256 verification" >&2
    exit 1
  fi
}

validate_url() {
  local url="$1"
  case "$url" in
    https://*|file://*)
      return 0
      ;;
    http://*)
      echo "error: refusing insecure http:// URL '$url'; use https:// or file://" >&2
      exit 1
      ;;
    *)
      echo "error: unsupported URL scheme in '$url'; use https:// or file://" >&2
      exit 1
      ;;
  esac
}

fetch_asset() {
  local url="$1"
  local dest="$2"
  validate_url "$url"
  case "$url" in
    file://*)
      local local_path="${url#file://}"
      if [[ ! -f "$local_path" ]]; then
        return 1
      fi
      cp -f "$local_path" "$dest"
      ;;
    https://*)
      if ! command -v curl >/dev/null 2>&1; then
        echo "error: curl is required to download release assets" >&2
        exit 1
      fi
      curl -fsSL --proto '=https' --tlsv1.2 -o "$dest" "$url"
      ;;
  esac
}

resolve_binaries() {
  local raw="$1"
  local -a bins=()
  local item
  if [[ -z "$raw" ]]; then
    echo "error: no valid components requested" >&2
    exit 1
  fi
  IFS=',' read -r -a parts <<< "$raw"
  for item in "${parts[@]+"${parts[@]}"}"; do
    item="${item//[[:space:]]/}"
    case "$item" in
      cli)
        bins+=("sumex")
        ;;
      server)
        bins+=("sumex-server")
        ;;
      worker)
        bins+=("sumex-worker")
        ;;
      all)
        bins+=("sumex" "sumex-server" "sumex-worker")
        ;;
      "")
        ;;
      *)
        echo "error: unknown component '$item' (expected cli, server, worker, or all)" >&2
        exit 1
        ;;
    esac
  done
  if [[ ${#bins[@]} -eq 0 ]]; then
    echo "error: no valid components requested" >&2
    exit 1
  fi
  printf '%s\n' "${bins[@]}" | awk '!seen[$0]++'
}

validate_identifier() {
  local label="$1"
  local value="$2"
  if [[ -z "$value" || "$value" == *"/"* || "$value" == *".."* || "$value" =~ [[:space:]] || ! "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]]; then
    echo "error: invalid ${label} '${value}' (must not contain '/', '..', whitespace, or unsafe characters)" >&2
    exit 1
  fi
}

if [[ ! "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "error: invalid --repo '$REPO' (expected owner/repo)" >&2
  exit 1
fi

if [[ -z "$COSIGN_IDENTITY_REGEXP" ]]; then
  REPO_RE="${REPO//./\\.}"
  COSIGN_IDENTITY_REGEXP="^https://github\\.com/${REPO_RE}/\\.github/workflows/release-binaries\\.yml@refs/tags/"
fi

if [[ "$VERIFY_SIGNATURE" == "1" ]]; then
  if [[ ! -x "$COSIGN_BIN" ]] && ! command -v "$COSIGN_BIN" >/dev/null 2>&1; then
    echo "error: cosign binary '${COSIGN_BIN}' is required when --verify-signature is set" >&2
    exit 1
  fi
fi

HOST_TARGET="$(detect_target)"
if [[ -z "$TARGET" ]]; then
  TARGET="$HOST_TARGET"
fi
validate_identifier "--target" "$TARGET"

if [[ -z "$INSTALL_DIR" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

# Require sha256 tooling upfront
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  echo "error: sha256sum or shasum is required to verify release checksums" >&2
  exit 1
fi

BINARIES=()
while IFS= read -r bin; do
  [[ -n "$bin" ]] && BINARIES+=("$bin")
done < <(resolve_binaries "$COMPONENTS")
if [[ ${#BINARIES[@]} -eq 0 ]]; then
  exit 1
fi

validate_identifier "--version" "$VERSION"
if [[ -n "$BASE_URL" ]]; then
  validate_url "$BASE_URL"
  if [[ "$VERSION" == "latest" ]]; then
    echo "error: --base-url requires an explicit --version (cannot resolve 'latest' from custom base URL)" >&2
    exit 1
  fi
  VERSION="v${VERSION#v}"
  validate_identifier "--version" "$VERSION"
  EFFECTIVE_BASE_URL="${BASE_URL%/}"
else
  if [[ "$VERSION" == "latest" ]]; then
    if ! command -v curl >/dev/null 2>&1; then
      echo "error: curl is required to resolve the latest Sumex release" >&2
      exit 1
    fi
    LATEST_JSON="$(curl -fsSL --proto '=https' --tlsv1.2 "https://api.github.com/repos/${REPO}/releases/latest")"
    VERSION="$(awk '
      !found && match($0, /"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"/) {
        tag = substr($0, RSTART, RLENGTH)
        sub(/^"tag_name"[[:space:]]*:[[:space:]]*"/, "", tag)
        sub(/"$/, "", tag)
        found = 1
      }
      END { if (found) print tag }
    ' <<< "$LATEST_JSON")"
    if [[ -z "$VERSION" ]]; then
      echo "error: could not determine latest release tag from GitHub API for ${REPO}" >&2
      exit 1
    fi
    validate_identifier "resolved release tag" "$VERSION"
  else
    VERSION="v${VERSION#v}"
    validate_identifier "--version" "$VERSION"
  fi
  EFFECTIVE_BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

ARCHIVE="sumex-${VERSION}-${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS"

echo "Downloading ${ARCHIVE} from ${EFFECTIVE_BASE_URL}..."
if ! fetch_asset "${EFFECTIVE_BASE_URL}/${ARCHIVE}" "$ARCHIVE_PATH"; then
  echo "error: failed to fetch release archive ${EFFECTIVE_BASE_URL}/${ARCHIVE}" >&2
  exit 1
fi

if ! fetch_asset "${EFFECTIVE_BASE_URL}/SHA256SUMS" "$SUMS_PATH"; then
  if ! fetch_asset "${EFFECTIVE_BASE_URL}/${ARCHIVE}.sha256" "$SUMS_PATH"; then
    echo "error: failed to fetch checksum manifest (SHA256SUMS or ${ARCHIVE}.sha256) from ${EFFECTIVE_BASE_URL}" >&2
    exit 1
  fi
fi

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '($2 == f || $2 == ("*" f) || $2 == ("./" f)) { print tolower($1); exit }' "$SUMS_PATH")"
if [[ ! "$EXPECTED_SHA" =~ ^[0-9a-f]{64}$ ]]; then
  echo "error: could not find valid SHA-256 digest for '${ARCHIVE}' in checksum manifest" >&2
  exit 1
fi

ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_PATH")"
if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "error: SHA-256 verification failed for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})" >&2
  exit 1
fi
echo "Verified SHA-256 checksum: ${ACTUAL_SHA}"

if [[ "$VERIFY_SIGNATURE" == "1" ]]; then
  BUNDLE_NAME="${ARCHIVE}.sigstore.json"
  BUNDLE_PATH="${TMP_DIR}/${BUNDLE_NAME}"
  if ! fetch_asset "${EFFECTIVE_BASE_URL}/${BUNDLE_NAME}" "$BUNDLE_PATH"; then
    echo "error: failed to fetch Cosign signature bundle ${EFFECTIVE_BASE_URL}/${BUNDLE_NAME}" >&2
    exit 1
  fi
  EXPECTED_BUNDLE_SHA="$(awk -v f="$BUNDLE_NAME" '($2 == f || $2 == ("*" f) || $2 == ("./" f)) { print tolower($1); exit }' "$SUMS_PATH")"
  if [[ -n "$EXPECTED_BUNDLE_SHA" ]]; then
    if [[ ! "$EXPECTED_BUNDLE_SHA" =~ ^[0-9a-f]{64}$ ]]; then
      echo "error: invalid SHA-256 digest for '${BUNDLE_NAME}' in checksum manifest" >&2
      exit 1
    fi
    ACTUAL_BUNDLE_SHA="$(compute_sha256 "$BUNDLE_PATH")"
    if [[ "$ACTUAL_BUNDLE_SHA" != "$EXPECTED_BUNDLE_SHA" ]]; then
      echo "error: SHA-256 verification failed for ${BUNDLE_NAME} (expected ${EXPECTED_BUNDLE_SHA}, got ${ACTUAL_BUNDLE_SHA})" >&2
      exit 1
    fi
  fi
  VERIFY_ARGS=("verify-blob" "--bundle" "$BUNDLE_PATH")
  if [[ -n "$COSIGN_KEY" ]]; then
    VERIFY_ARGS+=("--key" "$COSIGN_KEY")
  else
    VERIFY_ARGS+=("--certificate-identity-regexp" "$COSIGN_IDENTITY_REGEXP" "--certificate-oidc-issuer" "$COSIGN_OIDC_ISSUER")
  fi
  VERIFY_ARGS+=("$ARCHIVE_PATH")
  if ! "$COSIGN_BIN" "${VERIFY_ARGS[@]}" >/dev/null; then
    echo "error: Cosign signature verification failed for ${ARCHIVE}" >&2
    exit 1
  fi
  echo "Verified Cosign signature bundle: ${BUNDLE_NAME}"
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

STAGE_DIR="${EXTRACT_DIR}/sumex-${VERSION}-${TARGET}"
if [[ ! -d "$STAGE_DIR" ]]; then
  STAGE_DIR="$EXTRACT_DIR"
fi

mkdir -p "$INSTALL_DIR"
for bin in "${BINARIES[@]}"; do
  if [[ ! -f "${STAGE_DIR}/${bin}" ]]; then
    echo "error: binary '${bin}' not found in ${ARCHIVE}" >&2
    exit 1
  fi
  install -m 0755 "${STAGE_DIR}/${bin}" "${INSTALL_DIR}/${bin}"
  if [[ "$TARGET" == "$HOST_TARGET" ]]; then
    "${INSTALL_DIR}/${bin}" --help >/dev/null
  fi
  echo "Installed ${bin} -> ${INSTALL_DIR}/${bin}"
done

if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
  echo ""
  echo "Note: ${INSTALL_DIR} is not on your PATH. Add it with:"
  echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
fi
