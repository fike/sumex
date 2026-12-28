# Guardrails, Trust Separation, SecretVault & SLSA Provenance

<!-- SPDX-License-Identifier: Apache-2.0 -->

Autonomous AI coding agents submit patches faster—and introduce failure modes that human-only CI rarely needs to defend against: leaking credentials into diffs, modifying pipeline definitions to bypass checks, or deleting failing assertions so a suite reports green. Sumex pairs deterministic pipeline evaluation (`sumex-dsl`) with pre-execution and post-execution governance (see [Core Concepts](./from-ci-to-sumex.md) and the [Glossary](../reference/glossary.md)).

---

## 1. Hermetic Pipeline Config Sandbox (`sumex-dsl`)

Evaluating `.sumex/pipeline.ts` must never execute arbitrary untrusted code from a pull request against the Control Plane host:

- **Zero External JS Runtime:** `sumex-dsl` transpiles TypeScript to JavaScript in memory with `oxc` and evaluates it inside an embedded `rquickjs` sandbox. No Node.js, Bun, or Deno binary exists on `sumex-server` or `sumex-worker`.
- **Resource & Determinism Caps:** Execution is strictly bounded to a `16 MiB` memory heap, `512 KiB` max stack size, and `200 ms` wall-clock timeout, with non-deterministic globals stubbed (`Math.random() -> 0`, `Date.now() -> 0`) and zero host filesystem, environment, or network APIs exposed.
- **Direct Argv Execution:** Each `command` (or multi-step `commands`) vector executes directly as an explicit argument array with sanitized static `step.env` and `env_allowlist` without `sh -c` shell interpolation on `LocalIsolatedRunner`, `OverlayIsolatedRunner`, and remote workers—eliminating shell-injection vectors in step parameters. *(Implementation boundaries: inside `FirecrackerRunner` KVM microVMs, single-quote-escaped argv commands are sent over `AF_VSOCK` to guest `/bin/sh`; and `sumex import-gha` wraps imported YAML `run:` shell scripts in `sh -ec` / `bash -eo pipefail -c` until refactored to direct `command`/`commands` arrays.)*

---

## 2. Pre-Execution `PolicyEngine`

![Two-Stage PolicyEngine, Trust Boundaries, Redaction-Only SecretVault, and Provenance](../assets/diagram-policy-governance-provenance.svg)

Before Sumex dispatches any step to a sandbox runner, `PolicyEngine` evaluates the incoming `actor`, normalized touched paths, `unified_diff`, and untracked/deleted `extra_files` across two stages:

### Stage 1 — Hard Blocks & Integrity Guardrails

1. **Secret Leak Hard Block (`"BLOCK"`):** Scans added diff lines (`+`) and upserted `extra_files` contents for credential signatures (cloud access keys, GitHub personal access tokens, PEM private key headers, and API token prefixes). Matching patches are rejected immediately (`BLOCKED_BY_POLICY`) with zero runner execution.
2. **`.sumex/` Trust Separation (`CODEOWNERS` Equivalent):** Any edit touching `.sumex/` or `.sumex/pipeline.ts` escalates **unconditionally** regardless of `actor.kind`—raising `PIPELINE_MODIFIED_BY_AGENT` for AI agents/bots (`type=Bot`, `*[bot]`, `--github-bot-actor`, MCP) or `PIPELINE_MODIFIED` for humans—elevating risk to `"HIGH"` and enforcing `"HUMAN_REVIEW_REQUIRED"`. Just like protecting `.github/workflows/*.yml`, pipeline edits always require explicit human review.
3. **Test Integrity Delta (Anti-Reward-Hacking):** *In AI-assisted coding, reward hacking happens when an agent makes CI pass by deleting failing test assertions or adding suppression annotations instead of fixing the underlying bug.* Sumex flags patches that delete test assertions or test attributes (`TEST_ASSERTIONS_REMOVED` -> `"HIGH"` risk, `"HUMAN_REVIEW_REQUIRED"`—including `unified_diff` `-` lines, `extra_files` overwrites relative to `base_commit`, and deleted test files) or introduce compiler/linter suppression directives, JavaScript/Python ignore comments, or skipped-test attributes (`LINT_OR_TEST_SUPPRESSION_ADDED` -> at least `"MEDIUM"` risk, `"HUMAN_REVIEW_REQUIRED"`).
4. **Opt-in TDD Gate (`--require-tests-on-src-change`):** Configurable via CLI/env (`SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE`, disabled by default), flagging patches touching production source files under `src/` without accompanying test updates (`MISSING_TESTS_FOR_CODE_CHANGE`). In Sumex's own CI, this is complemented by `>= 80%` line coverage and `cargo-mutants` mutation gates.

### Stage 2 — Pre-Run Blast Radius Scoring & Tiered Isolation

Even when Stage 1 finds no explicit violation, `PolicyEngine` scores **Blast Radius** (how wide and sensitive a patch's impact is) before execution based on total touched paths (`n`) and sensitive path prefixes (`.sumex/`, `auth/`, `security/`, `deploy/`, `Cargo.toml`, `package.json`, `go.mod`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `pyproject.toml`, `Dockerfile`): `min(n / 20, 0.6) + (0.50 + (sensitive_hits - 1) * 0.15).min(0.80)` when `sensitive_hits > 0` (else `0.0`), clamped to `1.0`. Even **1** sensitive hit scores `>= 0.55` and escalates to `"MEDIUM / HUMAN_REVIEW_REQUIRED"`.

- Routine `"LOW"` patches below `0.5` stay `"LOW"` risk with policy verdict **`"AUTO_MERGE"`**—meaning "low-risk eligibility; no human governance escalation required"—and stay on fast execution backends (**local OverlayFS or warm Pool A Pods**). *(Note: `"AUTO_MERGE"` is a governance verdict exposed on `Sumex Policy`, MCP, and gRPC; automatic merging is **opt-in via `--auto-merge-mode`** (`disabled` by default, or `git-ff` / `github`, shipped in `v0.2.0`). Similarly, `"ALLOW"` is used only as a pre-evaluation queued placeholder rather than emitted by `PolicyEngine::evaluate_patch`.)*
- Once Blast Radius reaches `>= 0.5` (any single sensitive path match, or `>= 10` non-sensitive files), Sumex elevates `"AUTO_MERGE"` patches to `"MEDIUM"` risk and `"HUMAN_REVIEW_REQUIRED"`. Patches hitting `"HIGH"` risk via Stage 1 rules (as well as `stage: "release"` steps, untrusted fork PRs, or explicit `isolation: "ephemeral_vm"`) route automatically to **Pool B single-use Kata microVMs** when Pool B (`--k8s-api-url` + `--k8s-warm-pool`) is configured, and require `"HUMAN_REVIEW_REQUIRED"`. **Explicit `isolation: "ephemeral_vm"` and untrusted fork PRs fail closed (`RunnerError::Remote`) when Pool B is unconfigured**; only trusted `HIGH`-risk diffs and `isolation: "auto"` + `stage: "release"` fall back to Pool A/Tier 0. *(See [Execution Tiers, Worker Pools & MicroVM Isolation](./isolation-and-execution-tiers.md).)*

### GitHub Check Separation (`Sumex CI` vs. `Sumex Policy`)

In GitHub PR and branch-push feedback, technical/hard-block checks and governance review verdicts are reported separately so requiring `Sumex CI` in branch rulesets never deadlocks human review:

- **`Sumex CI` (`Sumex CI (Checks API)` Check Run + `Sumex CI` Commit Status):** Reports `success` whenever all steps pass without `"BLOCK"` (noting `Human review required` in the summary when applicable), and `failure` on step failures, runner errors, or `"BLOCK"`.
- **`Sumex Policy` (completed Check Run, with Commit Status fallback):** Reports the governance verdict independently—`success` for `"ALLOW"` / `"AUTO_MERGE"`, `action_required` (`pending` in Commit Status fallback when Checks API is unavailable) for `"HUMAN_REVIEW_REQUIRED"`, and `failure` for `"BLOCK"`. *(See [Self-Hosted GitHub App CI/CD](../how-to/github-dogfood-agents.md#github-branch-rulesets--human-review-workflow) for Branch Ruleset configuration and unblocking `action_required`.)*

### Rule Coverage & Parity Notes

- **GitHub PR Poll & MCP `extra_files` Parity:** Outbound GitHub PR polling computes `git diff <base_sha>...<head_sha>` and classifies bot/agent actors (`type=Bot`, `*[bot]`, or `--github-bot-actor`), while `PolicyEngine` scans `extra_files` contents and `base_commit` preimages (original file contents before the patch) alongside `unified_diff` so neither MCP `submit_patch` nor GitHub PRs can bypass secret blocking, `.sumex/` trust separation, Test Integrity Delta, Blast Radius scoring, or risk-tiered Pool B routing.
- **AST Test Integrity Delta, Trust Separation & Prefix Scope:** Secret matching scans added diff lines (`+`) and upserted `extra_files` for AWS access key prefixes, GitHub PATs (`gh[pousr]_` and `github_pat_`), PEM private key headers, and API token prefixes (`sk-`), while blocking `GIT binary patch` payloads from bypassing text inspection. Edits inside `.sumex/` always escalate to `HUMAN_REVIEW_REQUIRED` regardless of caller-asserted `actor.kind`. Test Integrity Delta skips documentation/non-code paths, evaluates **per-file Tree-sitter AST net-deltas** using declarative `.scm` packs across Rust, TypeScript/JS, TSX/JSX, Python, Go, and Java (counting test functions, total vs. trivial assertions, and suppression attributes/decorators/calls so cross-hunk same-file refactors produce zero false positives while cross-file or net removals escalate), checks cross-language comment suppressions (`eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`, `# noqa`, `# ruff: noqa`, `# type: ignore`, `# pylint: disable`, `// nolint`), exempts `.expect(` calls on Rust `.rs` files, and falls back conservatively to the masked regex engine on non-AST languages or unparseable/unframed hunks. `sensitive_path_prefixes` defaults to `[".sumex/", "auth/", "security/", "deploy/", "Cargo.toml", "package.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "pyproject.toml", "Dockerfile"]` (overridable via `--policy-sensitive-path-prefix` or `PolicyEngine::with_sensitive_path_prefixes` / `with_extra_sensitive_path_prefixes`); any matching sensitive prefix contributes `>= 0.50` to `blast_radius_score` and is surfaced in `blast_radius_contributors` across Check Runs, sticky comments, gRPC, MCP, CLI, and TUI. Polyglot `.scm` AST packs, AST Test Integrity Delta, and `sumex-distill` parser/token-budget upgrades from [`#68`](https://github.com/fike/sumex/issues/68) shipped in `v0.2.0`.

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

2. **Content-Addressed in-toto / SLSA v1.0 Provenance, DSSE & Optional Cosign/TSA Signing:** Builds a tamper-evident **in-toto Statement v1** (`https://in-toto.io/Statement/v1`) carrying a **SLSA Provenance v1.0** predicate (`https://slsa.dev/provenance/v1`) binding `repo_id@virtual_tree`, sorted declared step output digests (`step/<id>/<path>`), `.sumex/pipeline.ts` SHA-256, `PolicyEngine` decision/risk summary, executed `stages`, immutable `gitCommit`, `actor`, `runner_backend`, `invocationId`, and step log SHA-256 digests, and stores it in local L2 CAS (`provenance_cas_hash`). `sumex-policy` also provides canonical DSSE v1 envelope/PAE helpers (`dsse_pae`, `wrap_statement_in_dsse`, `decode_dsse_statement`). When `--provenance-signing` is enabled (`cosign-keyless` or `cosign-key`), Cosign signing runs **only on authoritative runs** (`#368`: default-branch pushes and `v*` release tags via `GitHubPoller` with `preapplied_diff && extra_files.is_empty()`, `!force_high_risk_isolation`, policy decision outside `HUMAN_REVIEW_REQUIRED`/`BLOCK`, and an immutable resolved Git SHA—local `sumex run --stage release` and MCP `submit_patch` **never** invoke Cosign). Signed runs invoke `cosign sign-blob` with automatic Rekor v2 -> RFC 3161 TSA failover (`--tlog-upload=false --timestamp-server-url`), persist the Sigstore bundle in CAS (`provenance_bundle_cas_hash`, GC-rooted alongside `provenance_cas_hash`), and honor `--provenance-sign-fail-closed`. Asynchronous human PR review synthesis (Semantic AST Diff, capped `eval_verdicts`, aggregated SARIF/SSVC summaries, and `Blast Radius Contributors`) is rendered in `Sumex Policy` Check Runs and sticky PR evidence comments ([`#70`](https://github.com/fike/sumex/issues/70), shipped in `v0.2.0`).
3. **Hash-Chained Audit Ledger (`audit.jsonl`):** Appends an immutable record linking each entry via `prev_hash` -> `entry_hash` inside `--data-dir/audit.jsonl`. Operators can verify end-to-end chain integrity at any time with `GET /audit/verify`.

---

## 4. Observability & Persistent Run / FinOps Telemetry

- **OpenTelemetry & Prometheus Metrics:** `sumex-server` initializes OpenTelemetry metrics at startup (exporting over OTLP HTTP/protobuf to `<endpoint>/v1/metrics` when `--otlp-endpoint` is set) alongside Prometheus text exposition on `GET /metrics` (`sumex.patch_to_feedback_ms`, `sumex.distillation_compression_ratio`, `sumex.agent_convergence_loops`, cache hit ratios, compute `vCPU-ms`, and FinOps gauges).
- **Persistent SQLite Runs & Agentic FinOps (`GET /finops`):** SQLite WAL persists runs, `provenance_cas_hash`, `eval_verdicts`, and agentic convergence/abandonment sessions across restarts so `GET /runs/{run_id}`, `GET /finops`, and MCP `get_finops` return durable telemetry after control plane restarts. *(See [AI Coding Agents, MCP, Distillation & FinOps](./agent-workflows-distillation-finops.md#4-agentic-finops--telemetry-get-finops-metrics-otel) for exact `compute_vcpu_ms`, `tokens_saved`, and `abandoned_sessions` calculation details.)*

**Continue the architecture spine:**
- Previous: [AI Coding Agents, MCP, Distillation & FinOps](./agent-workflows-distillation-finops.md)
- Next: [TypeScript Pipeline DSL & `@sumex/sdk`](../reference/pipeline-sdk.md)
