#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies version alignment across Cargo.toml, Cargo.lock, fuzz/Cargo.lock,
# @sumex/sdk, Helm Chart.yaml, Kubernetes manifests, CHANGELOG.md, static site
# pages, mutation helper scripts, and an optional Git tag argument.
# Usage: ./deploy/scripts/verify-versions.sh [--root <dir>] [--tag <vX.Y.Z>]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EXPECTED_TAG=""

usage() {
  cat <<'EOF'
Usage: verify-versions.sh [--root <dir>] [--tag <vX.Y.Z>]

Checks that workspace version matches across:
  - Cargo.toml ([workspace.package].version & internal [workspace.dependencies] sumex-*)
  - Cargo.lock (8 workspace sumex-* packages)
  - fuzz/Cargo.lock (7 internal sumex-* packages; excludes sumex-fuzz 0.0.0)
  - sdks/typescript/package.json (version)
  - deploy/helm/sumex/Chart.yaml (version & appVersion)
  - deploy/k8s/sumex-daemonset.yaml (1 sumex-server image tag)
  - deploy/k8s/sumex-multi-tier.yaml (3 sumex-server/sumex-worker image tags)
  - CHANGELOG.md (latest released `## [X.Y.Z]` heading)
  - site/index.html (logo-version, all data-release-badge="current" spans, plate-title, Changelog link)
  - site/404.html (logo-version)
  - deploy/scripts/run-mutants.sh (SUMEX_MUTANTS_HELPER_VERSION)
  - deploy/scripts/run-mutants-diff.sh (SUMEX_MUTANTS_HELPER_VERSION)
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
CARGO_LOCK="${ROOT_DIR}/Cargo.lock"
FUZZ_CARGO_LOCK="${ROOT_DIR}/fuzz/Cargo.lock"
SDK_PKG="${ROOT_DIR}/sdks/typescript/package.json"
CHART_YAML="${ROOT_DIR}/deploy/helm/sumex/Chart.yaml"
K8S_DAEMONSET="${ROOT_DIR}/deploy/k8s/sumex-daemonset.yaml"
K8S_MULTI_TIER="${ROOT_DIR}/deploy/k8s/sumex-multi-tier.yaml"
CHANGELOG_MD="${ROOT_DIR}/CHANGELOG.md"
SITE_INDEX="${ROOT_DIR}/site/index.html"
SITE_404="${ROOT_DIR}/site/404.html"
RUN_MUTANTS="${ROOT_DIR}/deploy/scripts/run-mutants.sh"
RUN_MUTANTS_DIFF="${ROOT_DIR}/deploy/scripts/run-mutants-diff.sh"

for f in \
  "$CARGO_TOML" "$CARGO_LOCK" "$FUZZ_CARGO_LOCK" "$SDK_PKG" "$CHART_YAML" \
  "$K8S_DAEMONSET" "$K8S_MULTI_TIER" "$CHANGELOG_MD" "$SITE_INDEX" \
  "$SITE_404" "$RUN_MUTANTS" "$RUN_MUTANTS_DIFF"; do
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

extract_match() {
  local file="$1"
  local pattern="$2"
  sed -nE "s/${pattern}/\\1/p" "$file" | head -n 1
}

SITE_INDEX_LOGO="$(extract_match "$SITE_INDEX" '.*<span class="logo-version">v([^<]+)<\/span>.*')"
SITE_INDEX_TITLE="$(extract_match "$SITE_INDEX" '.*<span class="plate-title">DISTRIBUTION[^v]+v([^<]+)<\/span>.*')"
SITE_INDEX_CHANGELOG="$(extract_match "$SITE_INDEX" '.*CHANGELOG\.md">v([^[:space:]<]+)[[:space:]]+Changelog<\/a>.*')"
SITE_404_LOGO="$(extract_match "$SITE_404" '.*<span class="logo-version">v([^<]+)<\/span>.*')"
RUN_MUTANTS_VER="$(extract_match "$RUN_MUTANTS" '^SUMEX_MUTANTS_HELPER_VERSION="([^"]+)"$')"
RUN_MUTANTS_DIFF_VER="$(extract_match "$RUN_MUTANTS_DIFF" '^SUMEX_MUTANTS_HELPER_VERSION="([^"]+)"$')"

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

check_k8s_images() {
  local file="$1"
  local label="$2"
  local expected_count="$3"
  local count=0
  local ver
  while IFS= read -r ver; do
    count=$((count + 1))
    check_field "${label} (#${count})" "$ver"
  done < <(sed -nE 's/^[[:space:]]*image:[[:space:]]*["'\'']?ghcr\.io\/fike\/sumex-(server|worker):v([^[:space:]"'\''@]+)["'\'']?.*$/\2/p' "$file")
  if [ "$count" -ne "$expected_count" ]; then
    echo "error: expected ${expected_count} sumex-(server|worker) image tag(s) in ${label}, found ${count}" >&2
    ERRORS=1
  fi
}

check_cargo_lock() {
  local file="$1"
  local label="$2"
  local expected_count="$3"
  local skip_pkg="${4:-}"
  local count=0
  local pkg_name pkg_ver
  while IFS='|' read -r pkg_name pkg_ver; do
    [ -z "$pkg_name" ] && continue
    count=$((count + 1))
    check_field "${label} (${pkg_name})" "$pkg_ver"
  done < <(awk -v skip="$skip_pkg" '
    function flush() {
      if (in_pkg && name ~ /^sumex-/ && (skip == "" || name != skip)) {
        print name "|" ver
      }
    }
    /^\[\[package\]\][[:space:]]*$/ {
      flush()
      in_pkg = 1
      name = ""
      ver = ""
      next
    }
    /^\[/ {
      flush()
      in_pkg = 0
      next
    }
    in_pkg && /^name[[:space:]]*=/ {
      val = $0
      sub(/^name[[:space:]]*=[[:space:]]*"/, "", val)
      sub(/".*$/, "", val)
      name = val
    }
    in_pkg && /^version[[:space:]]*=/ {
      val = $0
      sub(/^version[[:space:]]*=[[:space:]]*"/, "", val)
      sub(/".*$/, "", val)
      ver = val
    }
    END { flush() }
  ' "$file")
  if [ "$count" -ne "$expected_count" ]; then
    echo "error: expected ${expected_count} internal sumex-* package(s) in ${label}, found ${count}" >&2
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
check_field "site/index.html (logo-version)" "$SITE_INDEX_LOGO"
SITE_BADGE_COUNT=0
while IFS= read -r badge_ver; do
  SITE_BADGE_COUNT=$((SITE_BADGE_COUNT + 1))
  check_field "site/index.html (data-release-badge=\"current\" #${SITE_BADGE_COUNT})" "$badge_ver"
done < <(sed -nE 's/.*<span class="plate-status" data-release-badge="current">v([^[:space:]<]+)[[:space:]]+SHIPPED<\/span>.*/\1/p' "$SITE_INDEX")
if [ "$SITE_BADGE_COUNT" -eq 0 ]; then
  echo "error: missing site/index.html (data-release-badge=\"current\")" >&2
  ERRORS=1
fi
check_field "site/index.html (plate-title)" "$SITE_INDEX_TITLE"
check_field "site/index.html (Changelog link)" "$SITE_INDEX_CHANGELOG"
check_field "site/404.html (logo-version)" "$SITE_404_LOGO"
check_field "deploy/scripts/run-mutants.sh (SUMEX_MUTANTS_HELPER_VERSION)" "$RUN_MUTANTS_VER"
check_field "deploy/scripts/run-mutants-diff.sh (SUMEX_MUTANTS_HELPER_VERSION)" "$RUN_MUTANTS_DIFF_VER"
check_k8s_images "$K8S_DAEMONSET" "deploy/k8s/sumex-daemonset.yaml" 1
check_k8s_images "$K8S_MULTI_TIER" "deploy/k8s/sumex-multi-tier.yaml" 3
check_cargo_lock "$CARGO_LOCK" "Cargo.lock" 8
check_cargo_lock "$FUZZ_CARGO_LOCK" "fuzz/Cargo.lock" 7 "sumex-fuzz"

WS_DEP_COUNT=0
while IFS='|' read -r dep_name dep_ver; do
  [ -z "$dep_name" ] && continue
  WS_DEP_COUNT=$((WS_DEP_COUNT + 1))
  check_field "Cargo.toml [workspace.dependencies].${dep_name}" "$dep_ver"
done < <(awk '
  /^\[workspace\.dependencies\][[:space:]]*$/ { in_deps = 1; next }
  /^\[/ { in_deps = 0 }
  in_deps && /^sumex-[A-Za-z0-9_-]+[[:space:]]*=/ && /path[[:space:]]*=/ && /version[[:space:]]*=/ {
    name = $0
    sub(/[[:space:]]*=.*$/, "", name)
    ver = $0
    sub(/.*version[[:space:]]*=[[:space:]]*"/, "", ver)
    sub(/".*$/, "", ver)
    print name "|" ver
  }
' "$CARGO_TOML")
if [ "$WS_DEP_COUNT" -eq 0 ]; then
  echo "error: missing internal sumex-* entries under [workspace.dependencies] in ${CARGO_TOML}" >&2
  ERRORS=1
fi

if [ -n "$EXPECTED_TAG" ]; then
  NORM_TAG="${EXPECTED_TAG#v}"
  check_field "--tag" "$NORM_TAG"
fi

if [ "$ERRORS" -ne 0 ]; then
  exit 1
fi

echo "Verified versions in sync: ${CARGO_VER} (Cargo.toml, Cargo.lock, fuzz/Cargo.lock, @sumex/sdk, Chart.yaml, deploy/k8s/, CHANGELOG.md, site/, run-mutants*.sh${EXPECTED_TAG:+, tag=${EXPECTED_TAG}})"
