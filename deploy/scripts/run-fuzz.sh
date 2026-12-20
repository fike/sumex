#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs fuzz corpus smoke checks (--smoke) or extended libFuzzer/proptest campaigns (--scheduled).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="smoke"

usage() {
  cat <<'EOF'
Usage: run-fuzz.sh [--smoke | --scheduled] [--require-libfuzzer]

Options:
  --smoke              Replay checked-in fuzz corpora + deterministic mutations (stable Rust)
  --scheduled          Run cargo +nightly fuzz (if installed) or fallback to corpus smoke + 512 proptest cases
  --require-libfuzzer  Fail closed in --scheduled mode if cargo-fuzz or nightly toolchain is unavailable
  -h, --help           Show this help message
EOF
}

REQUIRE_LIBFUZZER=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --smoke)
      MODE="smoke"
      shift
      ;;
    --scheduled)
      MODE="scheduled"
      shift
      ;;
    --require-libfuzzer)
      REQUIRE_LIBFUZZER=1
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

cd "$ROOT_DIR"

TARGETS=(
  fuzz_dsl_eval
  fuzz_policy_diff
  fuzz_ast_hash
  fuzz_distill
  fuzz_gha_yaml
  fuzz_patch_apply
  fuzz_firecracker_frame
)

run_smoke() {
  echo "[fuzz] Replaying checked-in seed corpora across all ${#TARGETS[@]} fuzz targets..."
  cargo test --locked -p sumex-server --test fuzz_corpus_smoke
}

if [[ "$MODE" == "smoke" ]]; then
  run_smoke
  exit 0
fi

HAS_CARGO_FUZZ=0
if command -v cargo-fuzz >/dev/null 2>&1 || cargo fuzz --version >/dev/null 2>&1; then
  HAS_CARGO_FUZZ=1
fi

HAS_NIGHTLY=0
if command -v rustup >/dev/null 2>&1; then
  RUSTUP_TOOLCHAINS="$(rustup toolchain list 2>/dev/null || true)"
  if grep -q 'nightly' <<< "$RUSTUP_TOOLCHAINS"; then
    HAS_NIGHTLY=1
  fi
fi

if [[ "$HAS_CARGO_FUZZ" -eq 1 && "$HAS_NIGHTLY" -eq 1 ]]; then
  FUZZ_SECS="${SUMEX_FUZZ_SECONDS:-15}"
  echo "[fuzz] Verifying fuzz/Cargo.lock and running cargo +nightly fuzz (${FUZZ_SECS}s per target)..."
  cargo +nightly check --locked --manifest-path fuzz/Cargo.toml --target-dir "${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
  for target in "${TARGETS[@]}"; do
    echo "  -> $target"
    cargo +nightly fuzz run "$target" -- -max_total_time="$FUZZ_SECS"
  done
else
  if [[ "$REQUIRE_LIBFUZZER" -eq 1 ]]; then
    echo "error: --require-libfuzzer set, but cargo-fuzz or nightly toolchain is unavailable" >&2
    exit 1
  fi
  echo "[fuzz] cargo-fuzz or nightly toolchain unavailable; running smoke + expanded proptest suite..."
  run_smoke
  PROPTEST_CASES="${SUMEX_PROPTEST_CASES:-512}"
  export PROPTEST_CASES
  cargo test --locked -p sumex-policy --test proptest_policy
  cargo test --locked -p sumex-core --test proptest_core
  cargo test --locked -p sumex-distill --test proptest_distill
  cargo test --locked -p sumex-server --test proptest_scheduler
  cargo test --locked -p sumex-cli --lib proptest_import_gha
fi
