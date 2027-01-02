# Guardrails, Trust Separation, SecretVault & SLSA Provenance

<!-- SPDX-License-Identifier: Apache-2.0 -->

Autonomous AI coding agents submit patches faster—and introduce failure modes that human-only CI rarely needs to defend against: leaking credentials into diffs, modifying pipeline definitions to bypass checks, or deleting failing assertions so a suite reports green. Sumex pairs deterministic pipeline evaluation (`sumex-dsl`) with pre-execution and post-execution governance (see [Core Concepts](./from-ci-to-sumex.md) and the [Glossary](../reference/glossary.md)).

---

## 1. Hermetic Pipeline Config Sandbox (`sumex-dsl`)

Evaluating `.sumex/pipeline.ts` must never execute arbitrary untrusted code from a pull request against the Control Plane host:

- **Zero External JS Runtime:** `sumex-dsl` transpiles TypeScript to JavaScript in memory with `oxc` and evaluates it inside an embedded `rquickjs` sandbox. No Node.js, Bun, or Deno binary exists on `sumex-server` or `sumex-worker`.
- **Resource & Determinism Caps:** Execution is strictly bounded to a `16 MiB` memory heap, `512 KiB` max stack size, and `200 ms` wall-clock timeout, with non-deterministic globals stubbed (`Math.random() -> 0`, `Date.now() -> 0`, UTC-pinned `Date` getters/`Date.parse`, named default exports) and zero host filesystem, environment, or network APIs exposed.
- **Direct Argv Execution:** `command`/`commands` vectors run directly as explicit argument arrays with sanitized `step.env` and `env_allowlist`—no `sh -c` interpolation on `LocalIsolatedRunner`, `OverlayIsolatedRunner`, or remote workers. *(Boundaries: `FirecrackerRunner` sends single-quote-escaped argv over `AF_VSOCK` to guest `/bin/sh`; `sumex import-gha` emits direct arrays + declarative `env` for simple `run:` steps, falling back to `sh -ec` / `bash -eo pipefail -c` only for shell syntax or dynamic `env`.)*

---

## 2. Pre-Execution `PolicyEngine`

![Two-Stage PolicyEngine, Trust Boundaries, Redaction-Only SecretVault, and Provenance](../assets/diagram-policy-governance-provenance.svg)

Before Sumex dispatches any step to a sandbox runner, `PolicyEngine` evaluates the incoming `actor`, normalized touched paths, `unified_diff`, and untracked/deleted `extra_files` across two stages:

### Stage 1 — Hard Blocks & Integrity Guardrails

1. **Secret Leak Hard Block (`"BLOCK"`):** Scans added diff lines (`+`) and upserted `extra_files` contents for credential signatures (cloud access keys, GitHub personal access tokens, PEM private key headers, and API token prefixes). Matching patches are rejected immediately (`BLOCKED_BY_POLICY`) with zero runner execution.
2. **`.sumex/` Trust Separation (`CODEOWNERS` Equivalent):** Any edit touching `.sumex/` or `.sumex/pipeline.ts` escalates **unconditionally** regardless of `actor.kind`—raising `PIPELINE_MODIFIED_BY_AGENT` for AI agents/bots (`type=Bot`, `*[bot]`, `--github-bot-actor`, MCP) or `PIPELINE_MODIFIED` for humans—elevating risk to `"HIGH"` and enforcing `"HUMAN_REVIEW_REQUIRED"`. Just like protecting `.github/workflows/*.yml`, pipeline edits always require explicit human review.
3. **Test Integrity Delta (Anti-Reward-Hacking):** *In AI-assisted coding, reward hacking happens when an agent makes CI pass by deleting failing test assertions or adding suppression annotations instead of fixing the underlying bug.* Sumex flags patches that delete test assertions or test attributes (`TEST_ASSERTIONS_REMOVED` -> `"HIGH"` risk, `"HUMAN_REVIEW_REQUIRED"`—including `unified_diff` `-` lines, `extra_files` overwrites relative to `base_commit`, and deleted test files) or introduce compiler/linter suppression directives, JavaScript/Python ignore comments, or skipped-test attributes (`LINT_OR_TEST_SUPPRESSION_ADDED` -> at least `"MEDIUM"` risk, `"HUMAN_REVIEW_REQUIRED"`).
4. **Opt-in TDD Gate (`--require-tests-on-src-change`):** Disabled by default (`SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE`). Flags patches modifying any recognized production source file (`.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.pyi`, `.go`, `.java`) or non-test path under `src/`/`/src/` without accompanying test updates (`MISSING_TESTS_FOR_CODE_CHANGE`). In Sumex's own CI, this pairs with `>= 80%` line coverage and `cargo-mutants` gates.

### Stage 2 — Pre-Run Blast Radius Scoring & Tiered Isolation

Even when Stage 1 finds no explicit violation, `PolicyEngine` scores **Blast Radius** before execution using deduplicated touched paths (`n`) and **21** default sensitive prefixes (including nested path-segment matches such as `services/auth/...` or `crates/foo/Cargo.toml` and trailing `*` stems like `Dockerfile.*`). Formula: `min(n / 20, 0.6) + (0.50 + (sensitive_hits - 1) * 0.15).min(0.80)` when `sensitive_hits > 0`, clamped to `1.0`. Even **1** hit scores `>= 0.55` and escalates to `"MEDIUM / HUMAN_REVIEW_REQUIRED"`.

- Routine `"LOW"` patches below `0.5` stay `"LOW"` risk with policy verdict **`"AUTO_MERGE"`**—meaning "low-risk eligibility; no human governance escalation required"—and stay on fast execution backends (**local OverlayFS or warm Pool A Pods**). *(Note: `"AUTO_MERGE"` is a governance verdict exposed on `Sumex Policy`, MCP, and gRPC; automatic merging is **opt-in via `--auto-merge-mode`** (`disabled` by default, or `git-ff` / `github`, shipped in `v0.2.0`). Similarly, `"ALLOW"` is used only as a pre-evaluation queued placeholder rather than emitted by `PolicyEngine::evaluate_patch`.)*
- Once Blast Radius reaches `>= 0.5` (any sensitive path match, or `>= 10` non-sensitive files), Sumex elevates `"AUTO_MERGE"` patches to `"MEDIUM"` risk and `"HUMAN_REVIEW_REQUIRED"`.
- Patches hitting `"HIGH"` risk (Stage 1 rules, `stage: "release"`, untrusted fork PRs, or `isolation: "ephemeral_vm"`) route to **Pool B Kata microVMs** when `--k8s-api-url` + `--k8s-warm-pool` are configured. **Explicit `isolation: "ephemeral_vm"` and untrusted fork PRs fail closed (`RunnerError::Remote`) without Pool B**; only trusted `HIGH`-risk diffs and `isolation: "auto"` + `stage: "release"` fall back to Pool A/Tier 0 ([Execution Tiers](./isolation-and-execution-tiers.md)).

### GitHub Check Separation (`Sumex CI` vs. `Sumex Policy`)

In GitHub PR and branch-push feedback, technical/hard-block checks and governance review verdicts are reported separately so requiring `Sumex CI` in branch rulesets never deadlocks human review:

- **`Sumex CI` (`Sumex CI (Checks API)` Check Run + `Sumex CI` Commit Status):** Reports `success` whenever all steps pass without `"BLOCK"` (noting `Human review required` in the summary when applicable), and `failure` on step failures, runner errors, or `"BLOCK"`.
- **`Sumex Policy` (completed Check Run, with Commit Status fallback):** Reports the governance verdict independently—`success` for `"ALLOW"` / `"AUTO_MERGE"`, `action_required` (`pending` in Commit Status fallback when Checks API is unavailable) for `"HUMAN_REVIEW_REQUIRED"`, and `failure` for `"BLOCK"`. *(See [Self-Hosted GitHub App CI/CD](../how-to/github-dogfood-agents.md#github-branch-rulesets--human-review-workflow) for Branch Ruleset configuration and unblocking `action_required`.)*

### Rule Coverage & Parity Notes

- **GitHub PR Poll & MCP `extra_files` Parity:** Outbound GitHub PR polling computes `git diff <base_sha>...<head_sha>` and classifies bot/agent actors (`type=Bot`, `*[bot]`, or `--github-bot-actor`), while `PolicyEngine` scans `extra_files` contents and `base_commit` preimages (original file contents before the patch) alongside `unified_diff` so neither MCP `submit_patch` nor GitHub PRs can bypass secret blocking, `.sumex/` trust separation, Test Integrity Delta, Blast Radius scoring, or risk-tiered Pool B routing.
- **Secret & Binary Patch Scope:** Scans added diff lines (`+`) and upserted `extra_files` for AWS access keys, GitHub PATs (`gh[pousr]_`, `github_pat_`), PEM/PGP private keys, and API tokens (`sk-`, Slack `xox*`, Google `AIza*`, GitLab `glpat-*`, npm `npm_*`), and blocks `GIT binary patch` payloads from bypassing inspection.
- **`.sumex/` Trust Separation:** Any edit inside `.sumex/` escalates unconditionally to `HUMAN_REVIEW_REQUIRED`, regardless of caller-asserted `actor.kind`.
- **Polyglot AST Test Integrity Delta (`#68`, hardened in `v0.3.0`):** Computes **per-function** Tree-sitter AST checks (`.scm` packs across Rust, TS/JS, TSX/JSX, Python, Go, Java) so cross-hunk pooling cannot hide removed assertions. Also blocks pure-rename test disabling, `__tests__/` renames, tautologies, dead branches, post-return code, and polyglot suppressions (`#[cfg(not(test))]`, `#[cfg(false|any())]`, `.only`, `xdescribe`/`fdescribe`/`fit`, `@pytest.mark.xfail`, JUnit `Assume`/`Assumptions`).

  | Language / Scope | Suppression & Exemption Notes |
  | :--- | :--- |
  | **Rust** (`.rs`) | `.expect(` calls exempted; checks suppression attributes and ignored tests |
  | **TypeScript / JS / TSX / JSX** | Checks `eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck` |
  | **Python** (`.py`, `.pyi`) | Checks `# noqa`, `# ruff: noqa`, `# type: ignore`, `# pylint: disable` |
  | **Go** (`.go`) | Checks `// nolint` and test/assertion AST counts |
  | **Java** (`.java`) | Declarative `.scm` AST test/assertion and skip checks |
  | **Non-AST / unparseable** | Falls back conservatively to the masked regex engine |

- **HTTP, Compiler Cache & GitHub Trust Boundaries (`v0.3.0`):** `/cache/sccache` rejects admin `--auth-token`, validates `Host`, and uses a dedicated rate limiter. `/ui` uses partitioned rate limits and concurrency caps so browsers cannot starve dispatch. Helm `NetworkPolicy` blocks `kata-pool` on port `8080` and IPv4/IPv6 IMDS (`169.254.0.0/16`, `fd00:ec2::254/128`), while sticky PR comments verify authorship fail-closed and neutralize Markdown links/`@mentions`.
- **Sensitive Prefixes & Contributors:** `sensitive_path_prefixes` has **21** defaults: `.sumex/`, `auth/`, `security/`, `deploy/`, `Cargo.toml`, `package.json`, `go.mod`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `pyproject.toml`, `Dockerfile`, `.github/workflows/`, `Dockerfile.*`, `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `go.sum`, `poetry.lock`, and `uv.lock`. Matching works on root prefixes, nested path segments, and trailing `*` stems (`--policy-sensitive-path-prefix` overrides). Hits contribute `>= 0.50` to `blast_radius_score` and surface in `blast_radius_contributors`.

---

## 3. Post-Execution Scrubbing, Provenance & Audit Ledger

Once DAG execution completes, `sumex-server` enforces three supply-chain hygiene invariants:

1. **Redaction-Only `SecretVault` (Output Scrubbing—Not a Secret Injector):** Unlike HashiCorp Vault or GitHub Actions `${{ secrets.* }}`, `SecretVault` **never** injects secret values into step processes, files, or containers. Control Plane secrets loaded from `--secrets-file` (JSON `{"NAME": "VALUE"}`) and host environment variables prefixed with `SUMEX_SECRET_<NAME>` (plus configured server auth/GitHub/eval/K8s tokens) exist solely so `SecretVault` can scrub those exact values—and common token formats—with `[REDACTED_BY_SUMEX]` *before* raw stdout/stderr enters CAS, `sumex-distill` diagnostics, GitHub Check Runs, or PR comments.
   - **Runtime Credentials for `post_merge` / `release` Steps:** Because `SecretVault` is redaction-only and `env_allowlist` / `step.env` silently strip common credential and agent-socket variables (`GITHUB_TOKEN`, `AWS_*`, `OPENAI_API_KEY`, `SUMEX_SECRET_*`, `SSH_AUTH_SOCK`, `LD_*`/`DYLD_*`—full list in [Pipeline DSL Reference](../reference/pipeline-sdk.md#isolated-step-environment-secret-denylist--toolchaincachelayout)), trusted internal deploy steps (never Pool B untrusted sandboxes) authenticate using custom non-denied environment variables or operator-mounted credentials outside `env_allowlist`, paired with `cache_policy: "disabled"`:

     ```ts
     step("publish-gh-pages", {
       stage: "post_merge",
       cache_policy: "disabled",
       env_allowlist: [
         "SUMEX_PAGES_REMOTE",
         "SUMEX_PAGES_BRANCH",
         "SUMEX_GIT_AUTHOR_NAME",
         "SUMEX_GIT_AUTHOR_EMAIL",
       ],
       command: ["./deploy/scripts/publish-gh-pages.sh"],
     });
     ```
   - **Scoped Ephemeral Release Tokens (`--github-release-token-injection` + `--k8s-release-warm-pool`):** `SecretVault` remains redaction-only and ambient host `GH_TOKEN` / `GH_*` variables remain denied in `env_allowlist` / `step.env`.
     - When enabled (with GitHub App auth), `sumex-server` mints a single-repo `contents: write` token (`GH_TOKEN`) plus `GH_REPO` only for authoritative release-tag steps with `stage: "release"`, `isolation: "ephemeral_vm"`, `cache_policy: "disabled"`, and `"GH_TOKEN"` in `env_allowlist`.
     - Steps run on `--k8s-release-warm-pool` (keeping `--k8s-warm-pool` air-gapped); minted tokens enter `runtime_secrets` for dual worker + Control Plane scrubbing and are revoked via `DELETE /installation/token` on exit.

2. **Content-Addressed in-toto / SLSA v1.0 Provenance, DSSE & Optional Cosign/TSA Signing:**
   - **in-toto / SLSA v1.0 & DSSE:** Emits an **in-toto Statement v1** carrying a **SLSA Provenance v1.0** predicate into L2 CAS (`provenance_cas_hash`), binding `repo_id@virtual_tree`, sorted step outputs (`step/<id>/<path>`), `.sumex/pipeline.ts` SHA-256, policy summary, `stages`, `gitCommit`, `actor`, `runner_backend`, `invocationId`, and log hashes. `sumex-policy` also provides DSSE v1 / PAE helpers (`dsse_pae`, `wrap_statement_in_dsse`, `decode_dsse_statement`).
   - **Authoritative-only Cosign & Rekor v2 -> TSA (`#368`):** With `--provenance-signing` (`cosign-keyless` or `cosign-key`), Cosign runs **only** on authoritative default-branch pushes and `v*` tags (`preapplied_diff && extra_files.is_empty()`, `!force_high_risk_isolation`, decision outside `HUMAN_REVIEW_REQUIRED`/`BLOCK`, immutable SHA)—never local `sumex run` or MCP. Invokes `cosign sign-blob` with Rekor v2 -> RFC 3161 TSA failover, storing the bundle at `provenance_bundle_cas_hash` (honoring `--provenance-sign-fail-closed`).
   - **Async Human PR Review Synthesis (`#70`, `v0.2.0`):** `Sumex Policy` Check Runs and sticky PR evidence comments summarize Semantic AST Diffs, capped `eval_verdicts`, aggregated SARIF/SSVC findings, and `Blast Radius Contributors`.
3. **Hash-Chained Audit Ledger (`audit.jsonl`):** Appends an immutable record linking each entry via `prev_hash` -> `entry_hash` inside `--data-dir/audit.jsonl`. Verify integrity anytime with `GET /audit/verify`.
   - **Crash vs. tampering semantics (`--audit-recover-truncated-tail`):** Power loss or `SIGKILL` mid-write can leave a single unterminated trailing line. Opting into one-shot `--audit-recover-truncated-tail` truncates only that incomplete final line; any newline-terminated corruption or broken historical hash link **always fails closed**.

---

## 4. Observability & Persistent Run / FinOps Telemetry

- **OpenTelemetry & Prometheus Metrics:** `sumex-server` initializes OpenTelemetry metrics at startup (exporting over OTLP HTTP/protobuf to `<endpoint>/v1/metrics` when `--otlp-endpoint` is set) alongside Prometheus text exposition on `GET /metrics` (`sumex.patch_to_feedback_ms`, `sumex.distillation_compression_ratio`, `sumex.agent_convergence_loops`, cache hit ratios, compute `vCPU-ms`, and FinOps gauges).
- **Persistent SQLite Runs & Agentic FinOps (`GET /finops`):** SQLite WAL persists runs, `provenance_cas_hash`, `eval_verdicts`, and agentic convergence/abandonment sessions across restarts so `GET /runs/{run_id}`, `GET /finops`, and MCP `get_finops` return durable telemetry after control plane restarts. *(See [AI Coding Agents, MCP, Distillation & FinOps](./agent-workflows-distillation-finops.md#4-agentic-finops--telemetry-get-finops-metrics-otel) for exact `compute_vcpu_ms`, `tokens_saved`, and `abandoned_sessions` calculation details.)*

**Continue the architecture spine:**
- Previous: [AI Coding Agents, MCP, Distillation & FinOps](./agent-workflows-distillation-finops.md)
- Next: [TypeScript Pipeline DSL & `@sumex/sdk`](../reference/pipeline-sdk.md)
