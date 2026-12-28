---
name: sumex-triage-diagnostics
description: "Triages failed Sumex runs using token-compressed sumex-distill JSON diagnostics (get_distilled_diagnostics) and resolves PolicyEngine verdicts (secrets, Test Integrity Delta, trust separation)."
license: Apache-2.0
---

# Triage Sumex Distilled Diagnostics & Policy Verdicts

Use this procedure whenever a Sumex run (`submit_patch`, `sumex run`, or a GitHub `Sumex CI / <step>` Check Run) fails or escalates a policy decision.

## 1. Fetch Token-Optimized Diagnostics First

Never dump thousands of lines of raw compiler output into context when `sumex-distill` diagnostics are available:

1. Call MCP **`get_distilled_diagnostics`** with `{"run_id": "<run_id>", "step_id": "<failed_step>", "max_diagnostics": 10, "max_tokens": 1000}` (optional `max_tokens` enforces an approximate 4-byte/token budget; `sumex-server` stores up to `50` diagnostics per step, or run `sumex status <run_id>`).
2. Read each `DistilledDiagnostic` entry:
   - `file`, `line`, `column`, `severity`, `code`, `message`, and `ast_context` (`{ enclosing_symbol, snippet }`, extracted via `tree-sitter` `.scm` queries across Rust, TypeScript/JS, TSX/JSX, Python, Go, and Java for `cargo`/`rustc`/`cargo test`, `tsc`, `jest`/`vitest`, `pytest`/`ruff`/`mypy`, `go`, `junit`/`maven`/`gradle`/`javac`, `sarif`, and `generic` outputs);
   - Check `flakiness` telemetry (`reexecutions`, `flaky_detected`) to distinguish transient test failures from deterministic regressions.
3. When `truncated_count > 0` or a non-compiler runtime panic occurred outside structured output, call MCP **`get_step_logs`** (with `run_id`, `step_id`, and optional `tail_lines` / `max_tokens`) or run **`sumex logs <run_id> --step <step_id>`** before falling back to raw CAS blobs.

## 2. Remediate `PolicyEngine` Verdicts Safely

Inspect `policy.decision`, `policy.violations`, `policy.blast_radius_contributors`, and `eval_verdicts` on the run status (`get_run_status` / `sumex status`):

1. **`PolicyDecision::BLOCK` (`SECRET_LEAK_*`):**
   - Stage 1 hard-blocks diffs adding AWS keys, GitHub tokens, OpenAI-style API keys, or private key PEM blocks before any step executes.
   - Remove the secret immediately and load credentials from environment variables or `--secrets-file` (`SUMEX_SECRET_<NAME>`). For unit tests, construct synthetic dummy strings dynamically at runtime (e.g. `format!("{}_{}", "ghp", "a".repeat(36))`).
2. **`HUMAN_REVIEW_REQUIRED` (`TEST_ASSERTIONS_REMOVED` / `LINT_OR_TEST_SUPPRESSION_ADDED`):**
   - Triggered by polyglot AST *Test Integrity Delta* anti-reward-hacking rules (Rust, TypeScript/JS, TSX/JSX, Python, Go, Java, with masked regex fallback for non-AST/unparseable hunks; reported independently on GitHub via the decoupled `Sumex Policy` Check Run so governance never deadlocks `Sumex CI`). Note that Rust `.expect()` on `.rs` files is ignored; never silence a failing check by deleting assertions, swapping in tautologies, or adding `#[allow(...)]`, `#[expect(...)]`, `#[ignore]`, `eslint-disable`, `@ts-ignore`, `# noqa`, `# pylint: disable`, `pytest.skip()`, `t.Skip()`, `// nolint`, `@Disabled`, `@Ignore`, or `@SuppressWarnings`—fix the underlying bug instead.
3. **`HUMAN_REVIEW_REQUIRED` (`PIPELINE_MODIFIED_BY_AGENT` / `PIPELINE_MODIFIED`):**
   - Expected unconditionally whenever `.sumex/pipeline.ts` changes regardless of `actor.kind` (trust separation). Keep the pipeline diff minimal and document the rationale clearly in the PR description.
4. **`MISSING_TESTS_FOR_CODE_CHANGE` (when opt-in TDD gate is enabled):**
   - Pair every production change under `src/` with unit or integration tests in the same patch before re-running `submit_patch`.
