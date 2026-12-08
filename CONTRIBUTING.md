# Contributing to Sumex (TDD Workflow)

Sumex follows a strict **Test-Driven Development (TDD)** loop — optimized for both human developers (`sumex watch`) and autonomous AI agents (MCP `submit_patch`).

## Red -> Green -> Refactor Loop
1. **RED:** Write a failing unit or integration test describing the desired behavior first. Run `cargo test --workspace --locked` (or `sumex run` / MCP `submit_patch`) and confirm it fails for the right reason.
2. **GREEN:** Write the minimal production code required to make the test pass.
3. **REFACTOR:** Clean up while keeping all tests green.

## Mandatory Quality Gates (enforced in `.sumex/pipeline.ts`)
Every Pull Request must pass all automated Sumex CI checks:
- `fmt`: `cargo fmt --all -- --check`
- `check`: `cargo check --workspace --message-format=json` (with AST Early Cutoff)
- `clippy`: `cargo clippy --workspace --all-targets -- -D warnings`
- `test-unit`: `cargo test --workspace --lib`
- `test-e2e`: `cargo test -p sumex-server --test e2e`
- `test-mutation`: `cargo mutants -p sumex-policy --no-shuffle -j 8 --timeout 30` (0 surviving mutants)
- `test-mutation-core`: `cargo mutants -p sumex-core --no-shuffle -j 8 --timeout 30` (0 surviving mutants)
- `test-coverage`: `cargo llvm-cov --workspace --summary-only --fail-under-lines 80`
- `sast-uirapia`: `uirapia scan .` (0 findings `>= high`, zero hardcoded secrets/keys)

## Policy Guardrails (`sumex-policy`)
- **Secret Leak Hard Block:** Diffs containing credential patterns (AWS keys, GitHub PATs, PEM headers, API tokens) are blocked pre-execution (`BLOCKED_BY_POLICY`). Construct dummy test tokens dynamically (e.g. via `format!`) rather than embedding literals.
- **Test Integrity Delta:** Removing assertions (`assert*`, `expect`) or adding lint/test suppressions (`#[allow(...)]`, `#[ignore]`) escalates the PR to `HUMAN_REVIEW_REQUIRED`.
- **TDD Gate (`require_tests_on_src_change`):** Production code changes under `src/` without accompanying tests are flagged with `MISSING_TESTS_FOR_CODE_CHANGE`.
- **Trust Separation:** Edits to `.sumex/pipeline.ts` by AI agents always require human review.
