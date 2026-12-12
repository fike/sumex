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

Before Sumex dispatches any step to a sandbox runner, `PolicyEngine::evaluate_patch` evaluates the incoming `actor`, `touched_paths`, and `unified_diff` across two stages:

### Stage 1 — Hard Blocks & Integrity Guardrails

1. **Secret Leak Hard Block (`PolicyDecision::Block`):** Scans added diff lines (`+`) for credential signatures (cloud access keys, GitHub personal access tokens, PEM private key headers, and API token prefixes). Matching patches are rejected immediately (`BLOCKED_BY_POLICY`) with zero runner execution.
2. **`.sumex/` Agent Trust Separation (`CODEOWNERS` Equivalent):** When an AI agent (`actor.kind == "AGENT"`) modifies `.sumex/` or `.sumex/pipeline.ts`, `PolicyEngine` raises `PIPELINE_MODIFIED_BY_AGENT`, elevates risk to `RiskLevel::High`, and enforces `PolicyDecision::HumanReviewRequired`. Just like protecting `.github/workflows/*.yml` from untrusted PRs, agents can propose pipeline edits, but cannot self-approve weakening their own CI gates.
3. **Test Integrity Delta (Anti-Reward-Hacking):** Flags diffs that delete test assertions or test attributes (`TEST_ASSERTIONS_REMOVED` -> `High` risk, `HumanReviewRequired`) or introduce compiler/linter suppression directives, JavaScript/Python ignore comments, or skipped-test attributes (`LINT_OR_TEST_SUPPRESSION_ADDED` -> at least `Medium` risk, `HumanReviewRequired`).
4. **Opt-in TDD Gate (`require_tests_on_src_change`):** Library-configurable on `PolicyEngine` (disabled by default in `sumex-server` `v0.1.0`), flagging diffs touching production source files under `src/` without accompanying test updates (`MISSING_TESTS_FOR_CODE_CHANGE`). In Sumex's own CI, this is complemented by `>= 80%` line coverage and `cargo-mutants` mutation gates.

### Stage 2 — Pre-Run Blast Radius Scoring & Tiered Isolation

Even when Stage 1 finds no explicit violation, `PolicyEngine` scores **Blast Radius** before execution based on total touched paths and sensitive path prefixes (`.sumex/`, `auth/`, `security/`, `deploy/`, `Cargo.toml`):

- Routine `Low` / `Medium` patches qualify for `PolicyDecision::AutoMerge` and stay on fast execution backends (**local `OverlayIsolatedRunner` or warm Pool A Pods**).
- Patches hitting `RiskLevel::High` (as well as `Stage::Release` steps or explicit `isolation: "ephemeral_vm"`) are routed automatically by `TieredClusterRunner` to **Pool B zero-trust single-use Kata microVMs** (`SandboxWarmPool`) and require `HumanReviewRequired`.

---

## 3. Post-Execution Scrubbing, Provenance & Audit Ledger

Once DAG execution completes, `sumex-server` enforces three supply-chain hygiene invariants:

1. **`SecretVault` Output Redaction:** Control Plane secrets loaded from `--secrets-file` (JSON `{"NAME": "VALUE"}`) and host environment variables prefixed with `SUMEX_SECRET_<NAME>` never enter repository files. `SecretVault` scrubs all registered secret values—plus common token formats—with `[REDACTED_BY_SUMEX]` *before* raw stdout/stderr enters CAS, `sumex-distill` diagnostics, GitHub Check Runs, or PR comments.
2. **Content-Addressed in-toto / SLSA v1.0 Provenance:** Builds a JSON **in-toto Statement v1** (`https://in-toto.io/Statement/v1`) carrying a **SLSA Provenance v1.0** predicate (`https://slsa.dev/provenance/v1`) binding `repo_id@virtual_tree`, `base_commit`, `actor`, `runner_backend`, `invocationId`, and step log SHA-256 digests, and stores it in CAS (`provenance_cas_hash`). *(Transparency note: `v0.1.0` produces unsigned content-addressed provenance statements rather than external OIDC/Sigstore cryptographic signatures.)*
3. **Hash-Chained Audit Ledger (`audit.jsonl`):** Appends an immutable record linking each entry via `prev_entry_sha256` -> `entry_sha256` inside `--data-dir/audit.jsonl`. Operators can verify end-to-end chain integrity at any time with `GET /audit/verify`.
