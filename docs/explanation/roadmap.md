# Project Roadmap & Maintenance Policy (`2026–2027`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This page mirrors Sumex's canonical root [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md) inside the Diátaxis documentation portal, outlining short-, medium-, and long-term milestones, explicit architectural non-goals, and upgrade policies. All upcoming features and soundness fixes are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For current `v0.1.0` boundaries and architectural background, see [Speculative Execution, AST Early Cutoff & Isolation Tiers](./speculative-engine.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](./policy-and-security.md), [RFC-001](../RFC-001.md), and [RFC-002](../RFC-002-DISTRIBUTED-K8S.md).

---

## 1. Release Baseline (`v0.1.0` — `2026-12-11`)

- **Core Speculative Engine & Caching:** `VirtualWorkspace` materialization, L2 SQLite WAL + SHA-256 CAS, `AST_EARLY_CUTOFF` prototype (`rust`, `typescript`), and `SpeculativeMergeQueue` state tracking (`GET /queue`).
- **Hermetic TypeScript DSL:** In-memory `oxc` transpilation + deterministic `rquickjs` evaluation (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout) and `@sumex/sdk`.
- **Multi-Tier Execution:** `LocalIsolatedRunner`, `OverlayIsolatedRunner`, `FirecrackerRunner` (`AF_VSOCK`), distributed Pool A `sumex-worker` (`L1CasStore` + `ConsistentHashRing`), and Pool B Kata `SandboxWarmPool`.
- **Diagnostics, Governance & Integrations:** Phase 1 `sumex-distill` + `evalStep`, two-stage `PolicyEngine` + `SecretVault` + unsigned SLSA v1.0 JSON + `audit.jsonl`, `sumex` CLI/TUI, Streamable HTTP MCP (`/mcp`), outbound GitHub App ETag `304` poller, Helm chart, and Docker Compose stack. See [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).

---

## 2. Short-Term / P0 (`#63`–`#66`, `#73` — Soundness, Security Parity, Observability, Delta Performance & Shell-Free Ergonomics)

1. **Sound `AST_EARLY_CUTOFF` & Rust/TSX Extraction Fixes ([`#63`](https://github.com/fike/sumex/issues/63)):**
   Separate a step's own inputs (exact byte hashing on compile/unit-test steps) from upstream `depends_on` public interfaces so broken internal bodies never hit a `0 ms` green cache; parse `.tsx` with `LANGUAGE_TSX`; fix TypeScript class public methods, arrow-function initializers, and `export default` / re-exports; and include Rust `impl Trait for Type`, `pub use`, `pub static`, `pub union`, and exported macros.
2. **Close `PolicyEngine` Bypass & Fix `sumex watch` Change Detection ([`#64`](https://github.com/fike/sumex/issues/64)):**
   Compute actual base-vs-head PR diffs and bot/agent actor detection in `github.rs` PR polling; scan `extra_files` contents alongside `unified_diff` in `PolicyEngine::evaluate_patch` and expose `--require-tests-on-src-change`; replace `sumex watch` diff-length detection with SHA-256 hashing and include `.gitignore`-aware untracked files in `sumex run` / `sumex watch`.
3. **OpenTelemetry SDK Exporters & Persistent Agentic FinOps ([`#65`](https://github.com/fike/sumex/issues/65)):**
   Wire `opentelemetry_sdk`, `--otlp-endpoint`, and Prometheus `/metrics` so `sumex.patch_to_feedback_ms`, `sumex.distillation_compression_ratio`, and `sumex.agent_convergence_loops` export live metrics instead of dropping into a no-op meter; extend SQLite `runs` to persist actor/session metadata, `provenance_cas_hash`, `eval_verdicts`, `tokens_saved`, and `compute_vcpu_ms`; and expose `GET /finops`.
4. **Worker Manifest `step.inputs` Filtering & Hardlink/Reflink Materialization ([`#66`](https://github.com/fike/sumex/issues/66)):**
   Filter remote worker manifests by `step.inputs` (plus required lockfiles/manifests and step `workdir`) before `ExecuteRemoteStep`; materialize immutable `L1CasStore` blobs on workers via reflink/hardlink (with `fs::copy` cross-device fallback); and cache immutable `base_commit` trees and `WorkspaceFileIndex` entries on the Control Plane (`WorkspaceProvider` groundwork).
5. **Shell-Free `@sumex/sdk` Multi-Command & Static `env`, Bun/Python/Playwright `ToolchainCacheLayout`, and `evals.rs` Fixes ([`#73`](https://github.com/fike/sumex/issues/73), coordinated with [`fike/uirapia#58`](https://github.com/fike/uirapia/issues/58)):**
   Extend `@sumex/sdk` (`StepInput` / `StepSpec`), `sumex-core`, and `sumex-runner` with ordered shell-free multi-command execution (`commands: string[][]` or equivalent multi-argv step execution) and declarative static `env: Record<string, string>` (alongside `env_allowlist`) without shell interpolation—unblocking `UIRAPIA-SUMEX-001` in `fike/uirapia#58` so pipelines can remove `["sh", "-c", ...]` wrappers; add Bun (`BUN_INSTALL_CACHE_DIR`), Python (`UV_CACHE_DIR` / `PIP_CACHE_DIR`), and Playwright (`PLAYWRIGHT_BROWSERS_PATH`) directories to `ToolchainCacheLayout` without host-specific hardcoded paths; and fix `crates/sumex-distill/src/evals.rs` (`EvalClient`) to truncate `unified_diff` on UTF-8 char boundaries (`floor_char_boundary` / safe char slicing instead of raw byte slicing at `8000`) and honor `spec.model_profile` (falling back to the server `--eval-model` default).

---

## 3. Medium-Term (`#67`–`#70` — Parallel OCC, Polyglot `.scm`/Distillers, Kernel Isolation & Review Synthesis)

1. **`SpeculativeMergeQueue` Batch Composition & Out-of-Order Promotion ([`#67`](https://github.com/fike/sumex/issues/67)):**
   Wire `SpeculativeMergeQueue::plan_speculative_batches` to execute concurrent stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack`; track `PassedWaitingHead` for out-of-order promotions, re-speculate downstream patches on mid-queue ejection, and provide an opt-in Git/GitHub merge executor for approved `AutoMerge` items.
2. **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Universal Distillers ([`#68`](https://github.com/fike/sumex/issues/68)):**
   Replace static Rust/TS AST visitors with declarative `tree_sitter::Query` (`.scm`) language packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`) and on-demand CAS-cached WASM grammars covering Rust, TypeScript/TSX, Python, Go, and Java; compute AST net assertion/suppression deltas in `PolicyEngine` with configurable polyglot `sensitive_path_prefixes`; and refactor `sumex-distill` to a `DiagnosticParser` registry adding native `cargo test` panics, Jest/Vitest, JUnit XML/Maven/Gradle, SARIF 2.1.0, real `tree-sitter` `AstContext`, honored MCP `max_diagnostics`, and an explicit `max_tokens` budget.
3. **Linux Kernel Isolation for Local/Overlay Runners & Declarative Step `services` ([`#69`](https://github.com/fike/sumex/issues/69)):**
   Enforce Linux user/PID/mount/optional net namespaces, Landlock FS confinement, `seccomp-bpf` baseline filtering, and `cgroups v2` `vcpus`/`memory_mb` caps inside `OverlayIsolatedRunner` (with graceful documented degradation on restricted kernels); add declarative `services: [...]` to `@sumex/sdk` and `StepSpec` for ephemeral `molock` HTTP/SSE fault-injection sidecars and `< 50 ms` CoW ephemeral PostgreSQL/Redis databases (local reflink/Btrfs/ZFS clones or external Neon/Kubernetes `VolumeSnapshot` hooks).
4. **Asynchronous Human Review Synthesis ([`#70`](https://github.com/fike/sumex/issues/70)):**
   Publish Semantic AST Diffs (public API changes vs. internal body edits), numeric `blast_radius_score`, `eval_verdicts`, and Uirapia SARIF/SSVC AppSec summaries in GitHub Check Runs and PR evidence comments; add optional DSSE / keyless Sigstore Cosign signing (Rekor v2 + TSA failover) for SLSA v1.0 provenance on `post_merge` and `release` runs.

---

## 4. Long-Term (`v0.4.0+` — Sub-Test Precision, Frontend E2E & Mega-Monorepo Scale)

- **Granular Test Impact Analysis (TIA):** Map symbol/file coverage edges across test suites so incremental patches run only impacted test cases rather than full package commands.
- **Warm Browser Pool + DOM/A11y E2E Distiller:** Provision pre-warmed headless browser pools for frontend/E2E tests paired with structured DOM, console, network, and accessibility (`a11y`) failure distillation.
- **Lazy VFS / Sparse Materialization:** Extend `WorkspaceProvider` with `git sparse-checkout` and on-demand FUSE/VFS projection so `>100k`-file monorepos skip full archive extraction and full-tree walks.

---

## 5. Explicit Non-Goals

1. **No Third-Party JavaScript GitHub Marketplace Actions (`uses: ...`):** Sumex will not ship a Node.js or Docker compatibility runtime for arbitrary Marketplace `actions/*` steps. `sumex import-gha` intentionally converts `run:`, `needs:`, `working-directory`, and `schedule.cron` while skipping GHA-specific `uses:` steps in favor of native `VirtualWorkspace`, `EXACT_CAS`, and `ToolchainCacheLayout`.
2. **No Node.js, Bun, Deno, or JVM Requirement on Control Plane/Workers:** Pipeline configs in `.sumex/pipeline.ts` remain confined to in-memory `oxc` transpilation and sandboxed `rquickjs` evaluation (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout).
3. **No Mandatory Public Inbound Webhooks:** GitHub integration remains strictly outbound via conditional `If-None-Match` ETag `304` polling.
4. **No Shared `ReadWriteMany` (RWX) Cluster Storage:** Remote workers stay shared-nothing over gRPC `FetchBlobs` into isolated per-worker `L1CasStore` caches.
5. **No Proprietary Feature Gating or Copyleft Dependencies:** All Sumex crates, runners, SDKs, Helm charts, and agent packs remain 100% **Apache-2.0** (`deny.toml` enforced).

---

## 6. Version Maintenance & Upgrade Policy

- **Supported Releases:** The latest minor release series (`0.1.x` / `main`) receives active bugfixes, security patches, and documentation updates (`SECURITY.md`).
- **In-Place Upgrade:** Re-run `install.sh --version <vX.Y.Z>` or `cargo binstall sumex-cli sumex-server` to upgrade cleanly.
- **Additive Schema Evolution:** `.sumex/pipeline.ts` (`schema_version: "1.0"`), distilled diagnostics (`schema_version: "1.0"`), and MCP/HTTP response structures favor backward-compatible additive evolution; breaking changes are documented in [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).
