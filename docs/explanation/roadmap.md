# Project Roadmap & Maintenance Policy (`2026–2027`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This page mirrors Sumex's canonical root [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md) inside the Diátaxis documentation portal, outlining short-, medium-, and long-term milestones, explicit architectural non-goals, and upgrade policies. All upcoming features and soundness fixes are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For current `v0.2.0` boundaries and architectural background, see [Speculative Execution, AST Early Cutoff & Isolation Tiers](./speculative-engine.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](./policy-and-security.md), [RFC-001](../RFC-001.md), and [RFC-002](../RFC-002-DISTRIBUTED-K8S.md).

---

## 1. Release History (`v0.1.0` & `v0.2.0`)

- **`v0.2.0` (`2026-12-17`):** Sound upstream-interface `AST_EARLY_CUTOFF` + Rust/TSX extraction (`#63`), PR diff & `extra_files` policy parity + decoupled `Sumex Policy` Check Run + binary-patch/symlink containment (`#64`, `#161`, `#164`), `opentelemetry_sdk` + `/metrics` + persistent SQLite `/finops` & MCP `get_finops` (`#65`, `#149`), worker `step.inputs` filtering + reflink/hardlink materialization + gRPC TLS/mTLS + Pool B offline caches (`#66`, `#123`, `#158`), shell-free `commands`/`env` (`#73`), `sarif` distiller (`#145`), honored MCP `max_diagnostics` (`#165`), 5 fuzz targets (`#162`), OPA/Trivy/RustSec/Cargo-Deny (`#121`), and CLI cross-build verification (`#179`).
- **`v0.1.0` (`2026-12-11`):** Speculative `VirtualWorkspace` materialization, L2 SQLite WAL + SHA-256 CAS, `AST_EARLY_CUTOFF` prototype, `SpeculativeMergeQueue` state tracking (`GET /queue`), in-memory `oxc` + `rquickjs` pipeline DSL (`@sumex/sdk`), `LocalIsolatedRunner`, `OverlayIsolatedRunner`, `FirecrackerRunner` (`AF_VSOCK`), distributed Pool A `sumex-worker` (`L1CasStore` + `ConsistentHashRing`), Pool B Kata `SandboxWarmPool`, Phase 1 `sumex-distill` + `evalStep`, two-stage `PolicyEngine` + `SecretVault` + unsigned SLSA v1.0 JSON + `audit.jsonl`, `sumex` CLI/TUI, Streamable HTTP MCP (`/mcp`), outbound GitHub App ETag `304` poller, Helm chart, and Docker Compose stack. See [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).

---

## 2. Delivered in `v0.2.0` (`#63`–`#66`, `#73` — Soundness, Security Parity, Observability, Delta Performance & Shell-Free Ergonomics)

1. **Sound `AST_EARLY_CUTOFF` & Rust/TSX Extraction (`#63` — Delivered):**
   Separated a step's own inputs (always exact-byte hashed) from upstream `depends_on` / `interface_inputs` public signatures, switched `.tsx` parsing to `LANGUAGE_TSX`, and expanded TypeScript and Rust public-interface extraction.
2. **Policy Parity, Check Separation & Path Containment (`#64`, `#153`, `#161`, `#164` — Delivered):**
   Enabled real PR diffs and configurable `--github-bot-actor` detection, full `extra_files` + preimage scanning in `PolicyEngine::evaluate_patch`, decoupled `Sumex Policy` Check Run feedback, `--require-tests-on-src-change`, `cap-std` workspace confinement, `GIT binary patch` and symlink blocking, and SHA-256 + `.gitignore`-aware untracked tracking in `sumex run` / `sumex watch`.
3. **OpenTelemetry SDK Exporters & Persistent Agentic FinOps (`#65`, `#149` — Delivered):**
   Wired `opentelemetry_sdk`, `--otlp-endpoint`, Prometheus `/metrics`, persistent SQLite `runs` (`provenance_cas_hash`, `eval_verdicts`, sessions, tokens, compute vCPU-ms), `GET /finops`, and MCP `get_finops`.
4. **Worker Manifest Filtering, Hardlink/Reflink Materialization & mTLS/Offline Caches (`#66`, `#123`, `#158` — Delivered):**
   Filtered remote worker manifests by `step.inputs` + lockfiles + `workdir`, materialized `L1CasStore` blobs via reflink/hardlink, added `WorkspaceProvider`, gRPC TLS/mTLS + worker Bearer auth, and Pool B offline dependency caches.
5. **Shell-Free `commands` & `env`, SARIF Distiller, Fuzzing & Cross-Build Gates (`#73`, `#121`, `#145`, `#162`, `#165`, `#168`, `#179` — Delivered):**
   Added shell-free `commands: string[][]` and static `step.env`, Bun/`uv`/pip/Playwright `ToolchainCacheLayout` dirs, `sarif` distiller, honored MCP `max_diagnostics`, optional `evalStep.depends_on`, UTF-8-safe + SSRF-hardened `EvalClient`, 5 `cargo-fuzz` targets, OPA/Trivy/RustSec/Cargo-Deny CI gates, and Linux CLI cross-build verification (`cross-build.sh`).

---

## 3. Medium-Term (`#67`–`#70` — Parallel OCC, Polyglot `.scm`/Distillers, Kernel Isolation & Review Synthesis)

1. **`SpeculativeMergeQueue` Batch Composition & Out-of-Order Promotion ([`#67`](https://github.com/fike/sumex/issues/67)):**
   Wire `SpeculativeMergeQueue::plan_speculative_batches` to execute concurrent stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack`; track `PassedWaitingHead` for out-of-order promotions, re-speculate downstream patches on mid-queue ejection, and provide an opt-in Git/GitHub merge executor for approved `AutoMerge` items.
2. **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Remaining Distillers ([`#68`](https://github.com/fike/sumex/issues/68)):**
   Replace static Rust/TS AST visitors with declarative `tree_sitter::Query` (`.scm`) language packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`) and on-demand CAS-cached WASM grammars covering Rust, TypeScript/TSX, Python, Go, and Java; compute AST net assertion/suppression deltas in `PolicyEngine`; and extend `DiagnosticParser` with native `cargo test` panics, Jest/Vitest, JUnit XML/Maven/Gradle, real `tree-sitter` `AstContext`, and an explicit `max_tokens` budget *(SARIF 2.1.0, honored `max_diagnostics`, and `--policy-sensitive-path-prefix` shipped in `v0.2.0`)*.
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

- **Supported Releases:** The latest minor release series (`0.2.x` / `main`) receives active bugfixes, security patches, and documentation updates (`SECURITY.md`).
- **In-Place Upgrade:** Re-run `install.sh --version <vX.Y.Z>` or `cargo binstall sumex-cli sumex-server` to upgrade cleanly.
- **Additive Schema Evolution:** `.sumex/pipeline.ts` (`schema_version: "1.0"`), distilled diagnostics (`schema_version: "1.0"`), and MCP/HTTP response structures favor backward-compatible additive evolution; breaking changes are documented in [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).
