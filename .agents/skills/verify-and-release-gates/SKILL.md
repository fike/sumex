---
name: verify-and-release-gates
description: "Runs Sumex pre-PR verification gates (fmt, clippy, unit/E2E tests, cargo-mutants, coverage, site build, multi-agent sync, uirapia SAST, RustSec/cargo-deny, fuzz, infra policies, cross-build, and OpenSSF Scorecard) and release packaging checks."
license: Apache-2.0
---

# Verify Sumex Quality & Release Gates

Use this procedure before opening or updating any pull request on `sumex` so local results match `.sumex/pipeline.ts` 1-to-1.

## 1. Fast Speculative Check (When `sumex-server` Is Running)

If a local or dogfood `sumex-server` is active (`127.0.0.1:50051` / `127.0.0.1:8080/mcp`), validate your uncommitted `git diff HEAD` speculatively first:

1. Prefer MCP `submit_patch` (or `sumex run` in the terminal) to leverage `EXACT_CAS` and `AST_EARLY_CUTOFF`.
2. On failure, call MCP `get_distilled_diagnostics` (or `sumex status <run_id>`) to read structured compiler/test errors without raw log noise.

## 2. Mandatory Pre-PR Gate Sequence

Run the gates relevant to your touched paths (or the full matrix before opening a PR):

1. **Formatting & Lints:**
   `cargo fmt --all -- --check`
   `cargo clippy --workspace --all-targets -- -D warnings`
2. **Unit & Binary Integration Tests:**
   `cargo test --workspace --lib`
   `cargo test --workspace --tests`
3. **Mutation Testing (`0` surviving mutants required when touching `sumex-policy` or `sumex-core`):**
   `cargo mutants -p sumex-policy --no-shuffle -j 4 --timeout 30`
   `cargo mutants -p sumex-core --no-shuffle --shard 0/6 -j 4 --timeout 30 --cargo-test-arg=--lib` *(all 6 shards `0/6`..`5/6`)*
   `./deploy/scripts/run-mutants-diff.sh && ./deploy/scripts/test-mutants-diff.sh`
4. **Line Coverage (`>= 80%` workspace floor):**
   `cargo llvm-cov --workspace --summary-only --fail-under-lines 80`
5. **Multi-Agent Harness Sync (`0` drift):**
   `./deploy/scripts/test-sync-agents.sh`
6. **Static Website, `mdBook` & Idempotent `gh-pages` Dry-Run:**
   `./deploy/scripts/test-site-build.sh`
7. **SAST, Secrets, RustSec/Cargo-Deny, Fuzz & Shell/Workflow Lints:**
   `uirapia scan .`
   `./deploy/scripts/audit-rustsec.sh && ./deploy/scripts/check-cargo-deny.sh`
   `./deploy/scripts/run-fuzz.sh --smoke`
   `./deploy/scripts/lint-scripts.sh && ./deploy/scripts/lint-scripts.sh --actions`
8. **Infra Policies, Cross-Build & OpenSSF Scorecard:**
   `./deploy/scripts/verify-infra-policies.sh && ./deploy/scripts/test-docker-compose.sh --static-only`
   `./deploy/scripts/test-cross-build.sh && ./deploy/scripts/test-scorecard-compare.sh`
   `./deploy/scripts/verify-versions.sh && ./deploy/scripts/check-image-digests.sh`
   `./deploy/scripts/run-scorecard.sh --local-only --offline` *(scheduled / release audit: `--compare-api`)*

## 3. Release Packaging Verification (When Touching `deploy/` or Release Artifacts)

1. Run `./deploy/scripts/package-release.sh vX.Y.Z-verify` and `./deploy/scripts/test-install.sh`.
2. When `deploy/docker` or `deploy/helm` or `sdks/typescript` are modified, also run `./deploy/scripts/test-helm-sdk.sh`.
