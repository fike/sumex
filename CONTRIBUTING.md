# Contributing to Sumex (TDD Workflow)

Sumex follows a strict **Test-Driven Development (TDD)** loop — optimized for both human developers (`sumex watch`) and autonomous AI agents (MCP `submit_patch`).

## Red -> Green -> Refactor Loop
1. **RED:** Write a failing unit or integration test describing the desired behavior first. Run `cargo test --workspace` (or `sumex run` / MCP `submit_patch`) and confirm it fails for the right reason.
2. **GREEN:** Write the minimal production code required to make the test pass.
3. **REFACTOR:** Clean up while keeping all tests green.

## Mandatory Quality Gates (enforced in CI & PRs)
Every Pull Request must pass:
- `cargo fmt --all -- --check`
- `cargo check --workspace --all-targets`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `uirapia scan .` (0 findings `>= high`)

## Policy Guardrails (`sumex-policy`)
- **Test Integrity Delta:** Removing assertions (`assert*`, `expect`) or adding lint/test suppressions (`#[allow(...)]`, `#[ignore]`) escalates the PR to `HUMAN_REVIEW_REQUIRED`.
- **TDD Gate (`require_tests_on_src_change`):** Production code changes under `src/` without accompanying tests are flagged with `MISSING_TESTS_FOR_CODE_CHANGE`.
- **Trust Separation:** Edits to `.sumex/pipeline.ts` by AI agents always require human review.
