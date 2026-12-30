# SPDX-License-Identifier: Apache-2.0
# Canonical local task runner mirroring AGENTS.md and .sumex/pipeline.ts gates.

set shell := ["bash", "-euo", "pipefail", "-c"]

# List available recipes.
default:
    @just --list

# Format all Rust crates in place.
fmt:
    cargo fmt --all

# Check formatting without modifying files.
fmt-check:
    cargo fmt --all -- --check

# Run strict clippy across all workspace targets.
clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# Run formatting check and clippy.
lint: fmt-check clippy

# Run workspace unit tests (lib + bins).
test-unit:
    cargo test --workspace --lib --bins

# Run workspace doc tests.
test-doc:
    cargo test --workspace --doc --locked

# Run workspace integration and E2E tests.
test-e2e:
    cargo test --workspace --tests

# Run cache and AST early-cutoff performance regression gate.
verify-perf-cache-gate:
    cargo test --locked -p sumex-core --test perf_regression

# Run full workspace unit, binary, and integration test suites.
test: test-unit test-e2e

# Run mutation testing on sumex-policy (0 surviving mutants required).
mutants-policy:
    ./deploy/scripts/run-mutants.sh -p sumex-policy --no-shuffle -j 4 --timeout 30

# Run a single mutation testing shard (0..5) on sumex-core lib tests.
mutants-core shard="0":
    ./deploy/scripts/run-mutants.sh -p sumex-core --no-shuffle --shard {{shard}}/6 -j 4 --timeout 30 --cargo-test-arg=--lib

# Run incremental mutation testing over the current diff.
mutants-diff:
    ./deploy/scripts/run-mutants-diff.sh

# Run offline regression tests for run-mutants-diff.sh.
verify-mutants-diff:
    ./deploy/scripts/test-mutants-diff.sh

# Enforce >= 80% workspace line coverage.
cov:
    cargo llvm-cov --workspace --summary-only --fail-under-lines 80

# Build and verify static website, mdBook docs, WCAG/a11y checks, and idempotent gh-pages dry-run.
site-test:
    ./deploy/scripts/test-site-build.sh

# Regenerate multi-agent harness adapters from AGENTS.md and .agents/.
sync-agents:
    ./deploy/scripts/sync-agents.sh

# Verify zero drift in generated multi-agent harness adapters.
test-sync-agents:
    ./deploy/scripts/test-sync-agents.sh

# Run SAST, RustSec advisory audit, and cargo-deny checks.
security:
    uirapia scan .
    ./deploy/scripts/audit-rustsec.sh
    ./deploy/scripts/check-cargo-deny.sh

# Replay all fuzz corpora in smoke mode.
fuzz-smoke:
    ./deploy/scripts/run-fuzz.sh --smoke

# Verify Helm, kubeconform, OPA/Rego, Uirapia infra, and Hadolint policies.
infra-policies:
    ./deploy/scripts/verify-infra-policies.sh

# Lint shell scripts with shellcheck -x.
lint-scripts:
    ./deploy/scripts/lint-scripts.sh

# Lint GitHub Actions workflows with actionlint.
lint-actions:
    ./deploy/scripts/lint-scripts.sh --actions

# Verify cross-compilation helper script.
cross-build:
    ./deploy/scripts/test-cross-build.sh

# Run local offline OpenSSF Scorecard checks.
scorecard:
    ./deploy/scripts/run-scorecard.sh --local-only --offline

# Verify version alignment across manifests, site, helper scripts, and docs.
verify-versions:
    ./deploy/scripts/verify-versions.sh
    ./deploy/scripts/test-verify-versions.sh

# Verify documentation parity against live sources and tests.
verify-docs-parity:
    ./deploy/scripts/verify-docs-parity.sh
    ./deploy/scripts/test-verify-docs-parity.sh

# Verify documentation scannability density (advisory style check).
verify-docs-style:
    ./deploy/scripts/verify-docs-parity.sh --mode style

# Run reproducible release packaging and Cosign installer verification tests.
test-install:
    ./deploy/scripts/test-install.sh

# Run fast mock-archive installer verification checks (no cargo --release build).
test-install-fast:
    ./deploy/scripts/test-install.sh --fast

# Verify Docker Compose configuration statically.
verify-docker-compose-static:
    ./deploy/scripts/test-docker-compose.sh --static-only

# Verify @sumex/sdk packaging and Helm deployment profiles.
test-helm-sdk:
    ./deploy/scripts/test-helm-sdk.sh

# Run standard pre-PR gate bundle (mirrors AGENTS.md fast/local checks).
pre-pr: lint test test-sync-agents lint-scripts lint-actions verify-versions verify-docs-parity verify-docs-style verify-docker-compose-static test-helm-sdk infra-policies site-test security scorecard
