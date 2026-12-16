# Guardrails, Trust Separation, SecretVault & SLSA Provenance

<!-- SPDX-License-Identifier: Apache-2.0 -->

Autonomous AI coding agents submit patches faster—and introduce failure modes that human-only CI rarely needs to defend against: leaking credentials into diffs, modifying pipeline definitions to bypass checks, or deleting failing assertions so a suite reports green. Sumex pairs deterministic pipeline evaluation (`sumex-dsl`) with pre-execution and post-execution governance in `sumex-policy` (`crates/sumex-policy`).

---

## 1. Hermetic Pipeline Config Sandbox (`sumex-dsl`)

Evaluating `.sumex/pipeline.ts` must never execute arbitrary untrusted code from a pull request against the Control Plane host:

- **Zero External JS Runtime:** `sumex-dsl` transpiles TypeScript to JavaScript in memory with `oxc` and evaluates it inside an embedded `rquickjs` sandbox. No Node.js, Bun, or Deno binary exists on `sumex-server` or `sumex-worker`.
- **Resource & Determinism Caps:** Execution is strictly bounded to a `16 MiB` memory heap, `512 KiB` max stack size, and `200 ms` wall-clock timeout, with non-deterministic globals stubbed (`Math.random() -> 0`, `Date.now() -> 0`) and zero host filesystem, environment, or network APIs exposed.
- **Direct Argv Execution:** Each `StepSpec.command` is executed as an explicit argument array without shell interpolation, eliminating shell-injection vectors in step parameters.

---

## 2. Pre-Execution `PolicyEngine` (`evaluate_patch`)

Before Sumex dispatches any step to a sandbox runner, `PolicyEngine::evaluate_patch` evaluates the incoming `actor`, normalized `touched_paths`, `unified_diff`, and `extra_files` (`PolicyFileDelta`) across two stages:

### Stage 1 — Hard Blocks & Integrity Guardrails

1. **Secret Leak Hard Block (`PolicyDecision::Block`):** Scans added diff lines (`+`) and upserted `extra_files` contents for credential signatures (cloud access keys, GitHub personal access tokens, PEM private key headers, and API token prefixes). Matching patches are rejected immediately (`BLOCKED_BY_POLICY`) with zero runner execution.
2. **`.sumex/` Agent Trust Separation (`CODEOWNERS` Equivalent):** When an AI agent (`actor.kind == "AGENT"`, including MCP submissions and GitHub PRs opened by `type=Bot`, `*[bot]`, or configured `--github-bot-actor` accounts) modifies `.sumex/` or `.sumex/pipeline.ts`, `PolicyEngine` raises `PIPELINE_MODIFIED_BY_AGENT`, elevates risk to `RiskLevel::High`, and enforces `PolicyDecision::HumanReviewRequired`. Just like protecting `.github/workflows/*.yml` from untrusted PRs, agents can propose pipeline edits, but cannot self-approve weakening their own CI gates.
3. **Test Integrity Delta (Anti-Reward-Hacking):** Flags patches that delete test assertions or test attributes (`TEST_ASSERTIONS_REMOVED` -> `High` risk, `HumanReviewRequired`—including `unified_diff` `-` lines, `extra_files` overwrites relative to `base_commit` preimages, and deleted test files) or introduce compiler/linter suppression directives, JavaScript/Python ignore comments, or skipped-test attributes (`LINT_OR_TEST_SUPPRESSION_ADDED` -> at least `Medium` risk, `HumanReviewRequired`).
4. **Opt-in TDD Gate (`--require-tests-on-src-change`):** Configurable via CLI/env (`SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE`, disabled by default) and `PolicyEngine`, flagging patches touching production source files under `src/` without accompanying test updates (`MISSING_TESTS_FOR_CODE_CHANGE`). In Sumex's own CI, this is complemented by `>= 80%` line coverage and `cargo-mutants` mutation gates.

### Stage 2 — Pre-Run Blast Radius Scoring & Tiered Isolation

Even when Stage 1 finds no explicit violation, `PolicyEngine` scores **Blast Radius** before execution based on total touched paths and sensitive path prefixes (`.sumex/`, `auth/`, `security/`, `deploy/`, `Cargo.toml`):

- Routine `Low` / `Medium` patches qualify for `PolicyDecision::AutoMerge` and stay on fast execution backends (**local `OverlayIsolatedRunner` or warm Pool A Pods**).
- Patches hitting `RiskLevel::High` (as well as `Stage::Release` steps or explicit `isolation: "ephemeral_vm"`) are routed automatically by `TieredClusterRunner` to **Pool B zero-trust single-use Kata microVMs** (`SandboxWarmPool`) and require `HumanReviewRequired`.

### GitHub Check Separation (`Sumex CI` vs `Sumex Policy`)

In GitHub PR and branch-push feedback (`crates/sumex-server/src/github.rs`), technical/hard-block checks and governance review verdicts are reported separately so requiring `Sumex CI` in branch protection never deadlocks human review:

- **`Sumex CI` (`Sumex CI (Checks API)` / `Sumex CI/CD (Checks API)` Check Run + `Sumex CI` Commit Status):** Reports `success` whenever `state == "PASSED"` without a `PolicyDecision::Block` (noting `Human review required` in the title, summary, and status description when applicable), and `failure` on step failures, runner errors, or `PolicyDecision::Block`.
- **`Sumex Policy` (completed Check Run, with Commit Status fallback):** Reports the governance verdict independently—`success` for `Allow` / `AutoMerge`, `action_required` (`pending` in Commit Status fallback when the Checks API is unavailable) for `HumanReviewRequired`, and `failure` for `Block`. Repositories enforcing mandatory governance gates can require `Sumex Policy` alongside `Sumex CI` in branch rulesets.

### `PolicyEngine` Scope & Parity Notes ([`#64`](https://github.com/fike/sumex/issues/64), [`#68`](https://github.com/fike/sumex/issues/68))

- **GitHub PR Poll & MCP `extra_files` Parity ([`#64`](https://github.com/fike/sumex/issues/64) — Resolved):** Outbound GitHub PR polling (`crates/sumex-server/src/github.rs`) now computes `git diff <base_sha>...<head_sha>` and classifies bot/agent actors (`type=Bot`, `*[bot]`, or `--github-bot-actor`), while `PolicyEngine::evaluate_patch` scans `extra_files` contents and `base_commit` preimages alongside `unified_diff` so neither MCP `submit_patch` nor GitHub PRs can bypass secret blocking, `.sumex/` trust separation, Test Integrity Delta, Blast Radius scoring, or risk-tiered Pool B routing.
- **Regex & Prefix Scope ([`#68`](https://github.com/fike/sumex/issues/68)):** Secret matching evaluates 4 built-in regex signatures (`AKIA...`, `ghp_...`, `-----BEGIN ... PRIVATE KEY-----`, `sk-...`); Test Integrity Delta uses line-based regex matching (`assert!`, `assert_eq!`, `assert_ne!`, `expect(`, `#[test]` removed; `#[allow(`, `eslint-disable`, `@ts-ignore`, `# noqa`, `#[ignore]` added); and `sensitive_path_prefixes` defaults to `[".sumex/", "auth/", "security/", "deploy/", "Cargo.toml"]` (overridable via `--policy-sensitive-path-prefix`). AST-level net assertion deltas across polyglot languages are tracked in `#68`.

---

## 3. Post-Execution Scrubbing, Provenance & Audit Ledger

Once DAG execution completes, `sumex-server` enforces three supply-chain hygiene invariants:

1. **`SecretVault` Output Redaction:** Control Plane secrets loaded from `--secrets-file` (JSON `{"NAME": "VALUE"}`) and host environment variables prefixed with `SUMEX_SECRET_<NAME>` never enter repository files. `SecretVault` scrubs all registered secret values—plus common token formats—with `[REDACTED_BY_SUMEX]` *before* raw stdout/stderr enters CAS, `sumex-distill` diagnostics, GitHub Check Runs, or PR comments.
2. **Content-Addressed in-toto / SLSA v1.0 Provenance:** Builds a JSON **in-toto Statement v1** (`https://in-toto.io/Statement/v1`) carrying a **SLSA Provenance v1.0** predicate (`https://slsa.dev/provenance/v1`) binding `repo_id@virtual_tree`, `base_commit`, `actor`, `runner_backend`, `invocationId`, and step log SHA-256 digests, and stores it in CAS (`provenance_cas_hash`). *(Transparency note: `v0.1.0` produces unsigned content-addressed JSON provenance statements rather than external OIDC/Sigstore cryptographic signatures; optional DSSE / Cosign signing and async PR review synthesis are tracked in [`#70`](https://github.com/fike/sumex/issues/70).)*
3. **Hash-Chained Audit Ledger (`audit.jsonl`):** Appends an immutable record linking each entry via `prev_entry_sha256` -> `entry_sha256` inside `--data-dir/audit.jsonl`. Operators can verify end-to-end chain integrity at any time with `GET /audit/verify`.

---

## 4. Observability & Run Persistence (`v0.1.0` Status — [`#65`](https://github.com/fike/sumex/issues/65))

- **OpenTelemetry No-Op Meter Status:** `SumexEngine` (`crates/sumex-server/src/engine.rs:127-156`) defines three OpenTelemetry histograms (`sumex.patch_to_feedback_ms`, `sumex.distillation_compression_ratio`, `sumex.agent_convergence_loops`) using the `opentelemetry` API crate (`Cargo.toml`). However, `sumex-server` (`crates/sumex-server/src/main.rs`) does **not** initialize `opentelemetry_sdk` or an OTLP/Prometheus exporter in `v0.1.0`, so histogram recordings drop silently into a no-op meter.
- **In-Memory Session Counter & SQLite `runs` Scope:** `session_attempts` is currently held in memory (lost on restart and recorded only on `!any_failed`), and the SQLite `runs` table (`crates/sumex-core/src/cas.rs`) does not persist `provenance_cas_hash` or `eval_verdicts` yet—meaning `submit_patch` returns both fields inline while `GET /runs/{run_id}` (`crates/sumex-server/src/engine.rs:237-258`) returns empty values for those two fields in `v0.1.0`.
- **Upcoming Remediation ([`#65`](https://github.com/fike/sumex/issues/65)):** Wiring `opentelemetry_sdk` + `--otlp-endpoint`, exposing Prometheus `/metrics`, migrating SQLite `runs`, and adding `GET /finops` are tracked in [`#65`](https://github.com/fike/sumex/issues/65) and the [Project Roadmap](./roadmap.md).
