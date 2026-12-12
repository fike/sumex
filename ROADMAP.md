# Sumex Project Roadmap (`ROADMAP.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex publishes a transparent **12-month+ roadmap** alongside explicit architectural non-goals and upgrade policies. All upcoming features, soundness fixes, and RFC deliverables are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For the full Diátaxis roadmap explanation and current `v0.1.0` implementation boundaries, see [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md), [`docs/explanation/speculative-engine.md`](./docs/explanation/speculative-engine.md), [`docs/explanation/policy-and-security.md`](./docs/explanation/policy-and-security.md), [`docs/RFC-001.md`](./docs/RFC-001.md), and [`docs/RFC-002-DISTRIBUTED-K8S.md`](./docs/RFC-002-DISTRIBUTED-K8S.md).

## Timeline Overview (`2026 Q4 – 2027 Q4`)

| Horizon | Focus Areas | Tracking |
| :--- | :--- | :--- |
| **`v0.1.0` (`2026-12-11` — Released)** | Speculative `VirtualWorkspace`, L2 CAS + SQLite Action Cache, `oxc` + `rquickjs` TypeScript DSL, `LocalIsolatedRunner` / `OverlayIsolatedRunner` / `FirecrackerRunner` / Pool A `L1CasStore` + Pool B Kata `SandboxWarmPool`, Phase 1 `sumex-distill` + `evalStep`, `PolicyEngine` + `SecretVault` + unsigned SLSA v1.0 JSON + `audit.jsonl`, CLI/TUI, `/mcp`, outbound GitHub App ETag `304` poller, Helm & Docker Compose | [`CHANGELOG.md`](./CHANGELOG.md) |
| **Short-Term (`v0.2.0` — `2027 Q1`)** | Sound upstream-interface `AST_EARLY_CUTOFF` + Rust/TSX extraction fixes ([`#63`](https://github.com/fike/sumex/issues/63)), `PolicyEngine` GitHub PR diff & `extra_files` parity + `sumex watch` SHA-256 hashing ([`#64`](https://github.com/fike/sumex/issues/64)), `opentelemetry_sdk` + `/metrics` + `/finops` SQLite persistence ([`#65`](https://github.com/fike/sumex/issues/65)), worker `step.inputs` manifest filtering + reflink/hardlink materialization ([`#66`](https://github.com/fike/sumex/issues/66)), and P0 shell-free `@sumex/sdk` multi-command & static `env`, Bun/Python/Playwright `ToolchainCacheLayout`, & `evals.rs` UTF-8/`model_profile` fixes ([`#73`](https://github.com/fike/sumex/issues/73), coordinated with [`fike/uirapia#58`](https://github.com/fike/uirapia/issues/58)) | [`#63`](https://github.com/fike/sumex/issues/63)–[`#66`](https://github.com/fike/sumex/issues/66), [`#73`](https://github.com/fike/sumex/issues/73) |
| **Medium-Term (`v0.3.0` — `2027 Q2`)** | Parallel `SpeculativeMergeQueue` batch composition & out-of-order promotion ([`#67`](https://github.com/fike/sumex/issues/67)), polyglot `.scm` `tree-sitter` queries + AST Test Integrity Delta + universal `DiagnosticParser` distillers ([`#68`](https://github.com/fike/sumex/issues/68)), Linux namespaces/Landlock/seccomp/`cgroups v2` + declarative step `services` (`molock` + CoW DBs) ([`#69`](https://github.com/fike/sumex/issues/69)), and async human review synthesis + signed SLSA bundles ([`#70`](https://github.com/fike/sumex/issues/70)) | [`#67`](https://github.com/fike/sumex/issues/67)–[`#70`](https://github.com/fike/sumex/issues/70) |
| **Long-Term (`v0.4.0+` — `2027 Q3–Q4`)** | **Granular Test Impact Analysis (TIA)**, **Warm Browser Pool + DOM/A11y E2E Distiller**, and **Lazy VFS / Sparse Materialization** for mega-monorepos | Architectural Horizon |

---

## Short-Term / P0 (`#63`–`#66`, `#73` — Soundness, Security Parity, Observability, Delta Performance & Shell-Free Ergonomics)

- **Sound `AST_EARLY_CUTOFF` & Rust/TSX Extraction Fixes ([`#63`](https://github.com/fike/sumex/issues/63)):**
  Separate a step's own inputs (which must continue hashing exact bytes on compile/unit-test steps) from upstream `depends_on` public interfaces so broken internal bodies never receive a false `0 ms` green cache hit; switch `.tsx` parsing from `LANGUAGE_TYPESCRIPT` to `LANGUAGE_TSX`; fix TypeScript class public methods, exported arrow-function initializers, and `export default` / `export ... from` re-exports; and include Rust `impl Trait for Type`, `pub use`, `pub static`, `pub union`, and exported macros.
- **Close `PolicyEngine` Bypass & Fix `sumex watch` Change Detection ([`#64`](https://github.com/fike/sumex/issues/64)):**
  Compute the actual `git diff <base_sha>...<head_sha>` and configurable bot/agent actor detection in `github.rs` PR polling; scan `extra_files` contents alongside `unified_diff` in `PolicyEngine::evaluate_patch` and expose `--require-tests-on-src-change`; replace `sumex watch` diff-length detection with SHA-256 hashing and include `.gitignore`-aware untracked files in `sumex run` and `sumex watch`.
- **OpenTelemetry SDK Exporters & Persistent Agentic FinOps (`#65`):**
  Wire `opentelemetry_sdk`, `--otlp-endpoint`, and Prometheus `/metrics` so `sumex.patch_to_feedback_ms`, `sumex.distillation_compression_ratio`, and `sumex.agent_convergence_loops` export live telemetry rather than dropping into a no-op meter ([`#65`](https://github.com/fike/sumex/issues/65)); migrate SQLite `runs` to persist actor/session metadata, `provenance_cas_hash`, `eval_verdicts`, `tokens_saved`, and `compute_vcpu_ms` (so `GET /runs/{run_id}` returns full provenance and eval verdicts); and add `GET /finops`.
- **Worker Manifest `step.inputs` Filtering & Hardlink/Reflink Materialization ([`#66`](https://github.com/fike/sumex/issues/66)):**
  Filter remote worker manifests by `step.inputs` (plus required lockfiles/manifests and step `workdir`) before `ExecuteRemoteStep`; materialize immutable `L1CasStore` blobs on workers via reflink/hardlink (with `fs::copy` cross-device fallback); and cache immutable `base_commit` trees and `WorkspaceFileIndex` entries on the Control Plane to hash only touched paths incrementally (`WorkspaceProvider` groundwork).
- **Shell-Free `@sumex/sdk` Multi-Command & Static `env`, Bun/Python/Playwright `ToolchainCacheLayout`, and `evals.rs` Fixes ([`#73`](https://github.com/fike/sumex/issues/73), coordinated with [`fike/uirapia#58`](https://github.com/fike/uirapia/issues/58)):**
  Extend `@sumex/sdk` (`StepInput` / `StepSpec`), `sumex-core`, and `sumex-runner` with ordered shell-free multi-command execution (`commands: string[][]` or equivalent multi-argv step execution) and declarative static `env: Record<string, string>` (alongside `env_allowlist`) without shell interpolation—unblocking `UIRAPIA-SUMEX-001` in `fike/uirapia#58` so pipelines can eliminate `["sh", "-c", ...]` wrappers; add Bun (`BUN_INSTALL_CACHE_DIR`), Python (`UV_CACHE_DIR` / `PIP_CACHE_DIR`), and Playwright (`PLAYWRIGHT_BROWSERS_PATH`) support to `ToolchainCacheLayout` without host-specific hardcoded paths; and fix `crates/sumex-distill/src/evals.rs` (`EvalClient`) to truncate `unified_diff` on UTF-8 char boundaries (`floor_char_boundary` / safe char slicing instead of raw byte slicing at `8000`) and honor `spec.model_profile` (falling back to the server `--eval-model` default).

## Medium-Term (`#67`–`#70` — Parallel OCC, Polyglot `.scm`/Distillers, Kernel Isolation & Review Synthesis)

- **`SpeculativeMergeQueue` Batch Composition & Out-of-Order Promotion ([`#67`](https://github.com/fike/sumex/issues/67)):**
  Wire `SpeculativeMergeQueue::plan_speculative_batches` to execute concurrent stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack`; add `PassedWaitingHead` state for out-of-order promotion, automatic downstream re-speculation upon mid-queue ejection, and an opt-in Git/GitHub merge executor for approved `AutoMerge` items.
- **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Universal Distillers ([`#68`](https://github.com/fike/sumex/issues/68)):**
  Replace imperative Rust/TS AST visitors with declarative `tree_sitter::Query` (`.scm`) language packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`) and on-demand CAS-cached WASM grammars covering Rust, TypeScript/TSX, Python, Go, and Java without static binary bloat; compute AST net assertion/suppression deltas in `PolicyEngine` with configurable polyglot `sensitive_path_prefixes`; and refactor `sumex-distill` to a `DiagnosticParser` registry adding native `cargo test` panic parsing, Jest/Vitest, JUnit XML/Maven/Gradle, SARIF 2.1.0, real `tree-sitter` `AstContext`, honored MCP `max_diagnostics`, and an explicit `max_tokens` budget.
- **Linux Kernel Isolation for Local/Overlay Runners & Declarative Step `services` ([`#69`](https://github.com/fike/sumex/issues/69)):**
  Enforce Linux user/PID/mount/optional net namespaces, Landlock filesystem confinement, `seccomp-bpf` baseline filtering, and `cgroups v2` `vcpus`/`memory_mb` caps inside `OverlayIsolatedRunner` (with graceful documented degradation on restricted kernels); add declarative `services: [...]` to `@sumex/sdk` and `StepSpec` for ephemeral `molock` HTTP/SSE fault-injection sidecars and `< 50 ms` Copy-on-Write ephemeral databases (PostgreSQL/Redis via local reflink/Btrfs/ZFS clones or external Neon/Kubernetes `VolumeSnapshot` hooks).
- **Asynchronous Human Review Synthesis ([`#70`](https://github.com/fike/sumex/issues/70)):**
  Render Semantic AST Diffs (public API surface additions/modifications/breaks vs. internal body changes), numeric `blast_radius_score`, `eval_verdicts`, and ingested Uirapia SARIF/SSVC security summaries in GitHub Check Runs and PR evidence comments; add optional DSSE / keyless Sigstore Cosign signing (Rekor v2 + TSA failover) for SLSA v1.0 provenance bundles on `post_merge` and `release` runs.

## Long-Term (`v0.4.0+` — Sub-Test Precision, Frontend E2E & Mega-Monorepo Scale)

- **Granular Test Impact Analysis (TIA):** Map symbol/file coverage edges across test targets so incremental diffs execute only the impacted test cases rather than entire package or workspace suites.
- **Warm Browser Pool + DOM/A11y E2E Distiller:** Provision pre-warmed headless browser pools for Playwright/WebDriver E2E suites paired with a structured DOM, console, network, and accessibility (`a11y`) failure distiller for AI agents and GitHub Check Runs.
- **Lazy VFS / Sparse Materialization:** Extend `WorkspaceProvider` with `git sparse-checkout` and on-demand FUSE/VFS file projection so `>100k`-file monorepos avoid full `git archive` extraction and full-tree SHA-256 walks.

---

## Explicit Non-Goals (What Sumex Will Not Do)

1. **No Third-Party JavaScript GitHub Marketplace Actions (`uses: ...`):** Sumex will not embed a Node.js or Docker GitHub Actions compatibility runtime to execute arbitrary Marketplace `actions/*` steps. `sumex import-gha` intentionally translates `run:` commands, `needs:`, `working-directory`, and `schedule.cron` while skipping GHA-specific `uses:` steps in favor of native `VirtualWorkspace`, `EXACT_CAS`, and `ToolchainCacheLayout`.
2. **No Node.js, Bun, Deno, or JVM Requirement on the Control Plane:** `.sumex/pipeline.ts` configuration evaluation remains strictly confined to in-memory `oxc` transpilation and the deterministic `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout).
3. **No Mandatory Public Inbound Webhooks:** GitHub CI/CD integration stays outbound-only via conditional `If-None-Match` ETag `304` polling so private VPCs and self-hosted runners never require exposed webhook ingress.
4. **No Shared `ReadWriteMany` (RWX) Cluster Filesystems:** Distributed worker synchronization remains content-addressed over gRPC (`FetchBlobs` -> isolated per-worker `L1CasStore`).
5. **No Proprietary Feature Gating or Copyleft Dependencies:** All Sumex crates, runners, SDKs, Helm charts, and agent integrations remain 100% open source under **Apache-2.0** (`deny.toml` enforced).

---

## Version Maintenance & Upgrade Policy

- **Supported Releases:** The latest minor release series (`0.1.x` / `main`) receives active bugfixes, security patches, and documentation updates (`SECURITY.md` CVD SLA).
- **In-Place Upgrade:** Re-run `install.sh --version <vX.Y.Z>` or `cargo binstall sumex-cli sumex-server` to upgrade cleanly.
- **Additive Schema Evolution:** `.sumex/pipeline.ts` (`schema_version: "1.0"`), distilled diagnostic JSON (`schema_version: "1.0"`), and MCP/HTTP response structures prefer backward-compatible additive evolution; any breaking CLI, config, or schema changes are documented in [`CHANGELOG.md`](./CHANGELOG.md).
