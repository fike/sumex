#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies version alignment across Cargo.toml, @sumex/sdk, Helm Chart.yaml,
# CHANGELOG.md, and an optional Git tag argument.
# Usage: ./deploy/scripts/verify-versions.sh [--root <dir>] [--tag <vX.Y.Z>]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EXPECTED_TAG=""

usage() {
  cat <<'EOF'
Usage: verify-versions.sh [--root <dir>] [--tag <vX.Y.Z>]

Checks that workspace version matches across:
  - Cargo.toml ([workspace.package].version)
  - sdks/typescript/package.json (version)
  - deploy/helm/sumex/Chart.yaml (version & appVersion)
  - CHANGELOG.md (latest released `## [X.Y.Z]` heading)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "error: --root requires a directory path" >&2
        exit 1
      fi
      ROOT_DIR="$2"
      shift 2
      ;;
    --tag)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "error: --tag requires a version tag" >&2
        exit 1
      fi
      EXPECTED_TAG="$2"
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

CARGO_TOML="${ROOT_DIR}/Cargo.toml"
SDK_PKG="${ROOT_DIR}/sdks/typescript/package.json"
CHART_YAML="${ROOT_DIR}/deploy/helm/sumex/Chart.yaml"
CHANGELOG_MD="${ROOT_DIR}/CHANGELOG.md"

for f in "$CARGO_TOML" "$SDK_PKG" "$CHART_YAML" "$CHANGELOG_MD"; do
  if [ ! -f "$f" ]; then
    echo "error: required version manifest not found: $f" >&2
    exit 1
  fi
done

is_semver() {
  grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$' <<< "$1"
}

CARGO_VER="$(awk '
  /^\[workspace\.package\][[:space:]]*$/ { in_ws = 1; next }
  /^\[/ { in_ws = 0 }
  in_ws && /^version[[:space:]]*=/ {
    sub(/^version[[:space:]]*=[[:space:]]*"/, "", $0)
    sub(/".*$/, "", $0)
    print
    exit
  }
' "$CARGO_TOML")"

SDK_VER="$(awk '
  /"version"[[:space:]]*:/ {
    sub(/^.*"version"[[:space:]]*:[[:space:]]*"/, "", $0)
    sub(/".*$/, "", $0)
    print
    exit
  }
' "$SDK_PKG")"

CHART_VER="$(awk '
  /^version:[[:space:]]*/ {
    val = $0
    sub(/^version:[[:space:]]*/, "", val)
    gsub(/["'\''[:space:]]/, "", val)
    print val
    exit
  }
' "$CHART_YAML")"

CHART_APP_VER="$(awk '
  /^appVersion:[[:space:]]*/ {
    val = $0
    sub(/^appVersion:[[:space:]]*/, "", val)
    gsub(/["'\''[:space:]]/, "", val)
    print val
    exit
  }
' "$CHART_YAML")"

CHANGELOG_VER="$(awk '
  /^## \[[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?\]/ {
    val = $0
    sub(/^## \[/, "", val)
    sub(/\].*$/, "", val)
    print val
    exit
  }
' "$CHANGELOG_MD")"

ERRORS=0
check_field() {
  label="$1"
  val="$2"
  if [ -z "$val" ]; then
    echo "error: missing ${label}" >&2
    ERRORS=1
    return
  fi
  if ! is_semver "$val"; then
    echo "error: invalid semver for ${label}: '${val}'" >&2
    ERRORS=1
    return
  fi
  if [ -n "$CARGO_VER" ] && [ "$val" != "$CARGO_VER" ]; then
    echo "error: version mismatch: ${label}='${val}' != Cargo.toml='${CARGO_VER}'" >&2
    ERRORS=1
  fi
}

if [ -z "$CARGO_VER" ] || ! is_semver "$CARGO_VER"; then
  echo "error: missing or invalid [workspace.package].version in ${CARGO_TOML}: '${CARGO_VER}'" >&2
  ERRORS=1
fi

check_field "sdks/typescript/package.json (version)" "$SDK_VER"
check_field "deploy/helm/sumex/Chart.yaml (version)" "$CHART_VER"
check_field "deploy/helm/sumex/Chart.yaml (appVersion)" "$CHART_APP_VER"
check_field "CHANGELOG.md (latest released heading)" "$CHANGELOG_VER"

if [ -n "$EXPECTED_TAG" ]; then
  NORM_TAG="${EXPECTED_TAG#v}"
  check_field "--tag" "$NORM_TAG"
fi

if [ "$ERRORS" -ne 0 ]; then
  exit 1
fi

echo "Verified versions in sync: ${CARGO_VER} (Cargo.toml, @sumex/sdk, Chart.yaml version/appVersion, CHANGELOG.md${EXPECTED_TAG:+, tag=${EXPECTED_TAG}})"
