#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Cross-compiles Sumex Rust binaries (default: sumex-cli / sumex) with strict
# target allowlisting, automatic backend selection (cargo-zigbuild / GNU/musl
# cross-CC / osxcross / native cargo), and fail-closed Darwin SDK validation.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

TARGET=""
PACKAGE="sumex-cli"
BIN_NAME="sumex"
PROFILE="release"
DRY_RUN=0
CHECK_ENV=0

usage() {
  cat <<'EOF'
Usage: cross-build.sh [OPTIONS]

Cross-compiles Sumex Rust targets with fail-closed target and SDK validation.

Options:
  --target <TRIPLE>     Target triple (required unless --check-env):
                          x86_64-unknown-linux-gnu
                          aarch64-unknown-linux-gnu
                          x86_64-unknown-linux-musl
                          aarch64-unknown-linux-musl
                          aarch64-apple-darwin
                          x86_64-apple-darwin
  --package, -p <PKG>   Cargo package name (default: sumex-cli)
  --bin <NAME>          Cargo binary name (default: sumex)
  --profile <PROF>      Build profile: release or debug (default: release)
  --check-env           Report detected host OS/arch and cross-build toolchains
  --dry-run             Resolve toolchain, exports, and cargo command without running
  -h, --help            Show this help message
EOF
}

require_arg() {
  if [[ "$2" -lt 2 ]]; then
    echo "error: ${1} requires an argument" >&2
    exit 1
  fi
}

validate_ident() {
  local label="$1"
  local val="$2"
  if [[ -z "$val" ]] || ! [[ "$val" =~ ^[A-Za-z0-9_-]+$ ]]; then
    echo "error: invalid ${label} '${val}' (allowed: [A-Za-z0-9_-]+)" >&2
    exit 1
  fi
}

validate_target() {
  local t="$1"
  case "$t" in
    x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu|x86_64-unknown-linux-musl|aarch64-unknown-linux-musl|aarch64-apple-darwin|x86_64-apple-darwin)
      return 0
      ;;
    *)
      echo "error: unsupported or unsafe target '${t}'" >&2
      return 1
      ;;
  esac
}

detect_host_triple() {
  local host_os="${SUMEX_CROSS_HOST_OS:-$(uname -s)}"
  local host_arch="${SUMEX_CROSS_HOST_ARCH:-$(uname -m)}"
  case "${host_os}:${host_arch}" in
    Linux:x86_64|Linux:amd64)
      printf 'x86_64-unknown-linux-gnu\n'
      ;;
    Linux:aarch64|Linux:arm64)
      printf 'aarch64-unknown-linux-gnu\n'
      ;;
    Darwin:arm64|Darwin:aarch64)
      printf 'aarch64-apple-darwin\n'
      ;;
    Darwin:x86_64|Darwin:amd64)
      printf 'x86_64-apple-darwin\n'
      ;;
    *)
      printf 'unknown-%s-%s\n' "$host_os" "$host_arch"
      ;;
  esac
}

resolve_sdk_dir() {
  local candidate="${SDKROOT:-${OSX_SDK_ROOT:-}}"
  printf '%s' "$candidate"
}

check_env_report() {
  local host_os="${SUMEX_CROSS_HOST_OS:-$(uname -s)}"
  local host_arch="${SUMEX_CROSS_HOST_ARCH:-$(uname -m)}"
  local host_triple
  host_triple="$(detect_host_triple)"
  local sdk_dir
  sdk_dir="$(resolve_sdk_dir)"
  local sdk_status="missing"
  if [[ -n "$sdk_dir" && -d "${sdk_dir}/usr/include" && -f "${sdk_dir}/SDKSettings.json" ]]; then
    sdk_status="ready (${sdk_dir})"
  elif [[ -n "$sdk_dir" ]]; then
    sdk_status="incomplete (${sdk_dir})"
  fi

  local installed_targets="(rustup not found)"
  if command -v rustup >/dev/null 2>&1; then
    installed_targets="$(rustup target list --installed 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')"
    if [[ -z "$installed_targets" ]]; then
      installed_targets="(none)"
    fi
  fi

  echo "Sumex Cross-Build Environment"
  echo "  host:          ${host_os}/${host_arch} (${host_triple})"
  echo "  rustup:        ${installed_targets}"
  echo "  cargo-zigbuild: $(command -v cargo-zigbuild >/dev/null 2>&1 && echo "available" || echo "missing")"
  echo "  zig:           $(command -v zig >/dev/null 2>&1 && echo "available" || echo "missing")"
  echo "  aarch64-gcc:   $(command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 && echo "available" || echo "missing")"
  echo "  x86_64-gcc:    $(command -v x86_64-linux-gnu-gcc >/dev/null 2>&1 && echo "available" || echo "missing")"
  echo "  osxcross:      $(command -v oa64-clang >/dev/null 2>&1 || command -v o64-clang >/dev/null 2>&1 && echo "available" || echo "missing")"
  echo "  darwin-sdk:    ${sdk_status}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      require_arg "$1" "$#"
      TARGET="$2"
      shift 2
      ;;
    --target=*)
      TARGET="${1#--target=}"
      shift
      ;;
    --package|-p)
      require_arg "$1" "$#"
      PACKAGE="$2"
      shift 2
      ;;
    --package=*)
      PACKAGE="${1#--package=}"
      shift
      ;;
    --bin)
      require_arg "$1" "$#"
      BIN_NAME="$2"
      shift 2
      ;;
    --bin=*)
      BIN_NAME="${1#--bin=}"
      shift
      ;;
    --profile)
      require_arg "$1" "$#"
      PROFILE="$2"
      shift 2
      ;;
    --profile=*)
      PROFILE="${1#--profile=}"
      shift
      ;;
    --check-env)
      CHECK_ENV=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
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

if [[ "$CHECK_ENV" -eq 1 && -z "$TARGET" ]]; then
  check_env_report
  exit 0
fi

if [[ -z "$TARGET" ]]; then
  echo "error: --target is required (use --check-env to inspect available toolchains)" >&2
  exit 1
fi

validate_target "$TARGET"
validate_ident "package" "$PACKAGE"
validate_ident "binary" "$BIN_NAME"

case "$PROFILE" in
  release|debug)
    ;;
  *)
    echo "error: invalid --profile '${PROFILE}' (expected release or debug)" >&2
    exit 1
    ;;
esac

if [[ "$CHECK_ENV" -eq 1 ]]; then
  check_env_report
fi

HOST_OS="${SUMEX_CROSS_HOST_OS:-$(uname -s)}"
HOST_TRIPLE="$(detect_host_triple)"

BACKEND=""
ENV_ARGS=()
CARGO_ARGS=()

if [[ "$TARGET" == "$HOST_TRIPLE" ]]; then
  BACKEND="native-cargo"
elif [[ "$TARGET" == *-apple-darwin ]]; then
  if [[ "$HOST_OS" == "Darwin" ]]; then
    BACKEND="native-darwin"
  else
    SDK_DIR="$(resolve_sdk_dir)"
    if [[ -z "$SDK_DIR" ]] || [[ "$SDK_DIR" == *".."* ]] || [[ ! -d "${SDK_DIR}/usr/include" ]] || [[ ! -f "${SDK_DIR}/SDKSettings.json" ]]; then
      echo "error: cross-building '${TARGET}' on ${HOST_OS} requires a macOS SDK directory (set SDKROOT or OSX_SDK_ROOT containing usr/include and SDKSettings.json); sumex-cli links aws-lc-sys which requires Apple SDK headers not redistributed in public OSS images." >&2
      exit 1
    fi
    ENV_ARGS+=("SDKROOT=${SDK_DIR}")
    if [[ "$TARGET" == "aarch64-apple-darwin" ]] && command -v oa64-clang >/dev/null 2>&1; then
      BACKEND="osxcross"
      ENV_ARGS+=(
        "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=oa64-clang"
        "CC_aarch64_apple_darwin=oa64-clang"
        "CXX_aarch64_apple_darwin=oa64-clang++"
      )
    elif [[ "$TARGET" == "x86_64-apple-darwin" ]] && command -v o64-clang >/dev/null 2>&1; then
      BACKEND="osxcross"
      ENV_ARGS+=(
        "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER=o64-clang"
        "CC_x86_64_apple_darwin=o64-clang"
        "CXX_x86_64_apple_darwin=o64-clang++"
      )
    elif command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1; then
      BACKEND="cargo-zigbuild-darwin"
    else
      echo "error: SDKROOT is set (${SDK_DIR}) but neither osxcross nor cargo-zigbuild+zig is installed for '${TARGET}'" >&2
      exit 1
    fi
  fi
else
  # Linux cross-target on Linux (or non-matching host)
  if command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1; then
    BACKEND="cargo-zigbuild"
  else
    case "$TARGET" in
      aarch64-unknown-linux-gnu)
        if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
          BACKEND="gnu-cc"
          ENV_ARGS+=(
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc"
            "CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc"
          )
        fi
        ;;
      x86_64-unknown-linux-gnu)
        if command -v x86_64-linux-gnu-gcc >/dev/null 2>&1; then
          BACKEND="gnu-cc"
          ENV_ARGS+=(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc"
            "CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc"
          )
        fi
        ;;
      x86_64-unknown-linux-musl)
        if command -v musl-gcc >/dev/null 2>&1; then
          BACKEND="musl-gcc"
          ENV_ARGS+=(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc"
            "CC_x86_64_unknown_linux_musl=musl-gcc"
          )
        fi
        ;;
      aarch64-unknown-linux-musl)
        if command -v aarch64-linux-musl-gcc >/dev/null 2>&1; then
          BACKEND="musl-gcc"
          ENV_ARGS+=(
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc"
            "CC_aarch64_unknown_linux_musl=aarch64-linux-musl-gcc"
          )
        fi
        ;;
    esac
    if [[ -z "$BACKEND" ]]; then
      echo "error: no cross-compiler backend found for '${TARGET}' (install cargo-zigbuild + zig or a matching GNU/musl cross-toolchain)" >&2
      exit 1
    fi
  fi
fi

if [[ "$BACKEND" == "cargo-zigbuild" || "$BACKEND" == "cargo-zigbuild-darwin" ]]; then
  CARGO_ARGS=(cargo zigbuild --locked)
else
  CARGO_ARGS=(cargo build --locked)
fi

if [[ "$PROFILE" == "release" ]]; then
  CARGO_ARGS+=(--release)
fi

CARGO_ARGS+=(-p "$PACKAGE" --bin "$BIN_NAME" --target "$TARGET")

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "target=${TARGET} backend=${BACKEND} profile=${PROFILE}"
  if [[ "${#ENV_ARGS[@]}" -gt 0 ]]; then
    echo "env: ${ENV_ARGS[*]}"
  fi
  echo "cmd: ${CARGO_ARGS[*]}"
  exit 0
fi

if command -v rustup >/dev/null 2>&1; then
  INSTALLED_TARGETS="$(rustup target list --installed)"
  if ! grep -Fxq "$TARGET" <<< "$INSTALLED_TARGETS"; then
    echo "error: rustup target '${TARGET}' is not installed (run: rustup target add ${TARGET})" >&2
    exit 1
  fi
fi

cd "$ROOT_DIR"
if [[ "${#ENV_ARGS[@]}" -gt 0 ]]; then
  exec env "${ENV_ARGS[@]}" "${CARGO_ARGS[@]}"
else
  exec "${CARGO_ARGS[@]}"
fi
