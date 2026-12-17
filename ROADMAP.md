# Sumex Project Roadmap (`ROADMAP.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex publishes a transparent **12-month+ roadmap** alongside explicit architectural non-goals and upgrade policies. All upcoming features, soundness fixes, and RFC deliverables are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For the full Diátaxis roadmap explanation and current `v0.2.0` implementation boundaries, see [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md), [`docs/explanation/speculative-engine.md`](./docs/explanation/speculative-engine.md), [`docs/explanation/policy-and-security.md`](./docs/explanation/policy-and-security.md), [`docs/RFC-001.md`](./docs/RFC-001.md), and [`docs/RFC-002-DISTRIBUTED-K8S.md`](./docs/RFC-002-DISTRIBUTED-K8S.md).

## Timeline Overview (`2026 Q4 – 2027 Q4`)

| Horizon | Focus Areas | Tracking |
| :--- | :--- | :--- |
| **`v0.1.0` (`2026-12-11` — Released)** | Speculative `VirtualWorkspace`, L2 CAS + SQLite Action Cache, `oxc` + `rquickjs` TypeScript DSL, `LocalIsolatedRunner` / `OverlayIsolatedRunner` / `FirecrackerRunner` / Pool A `L1CasStore` + Pool B Kata `SandboxWarmPool`, Phase 1 `sumex-distill` + `evalStep`, `PolicyEngine` + `SecretVault` + unsigned SLSA v1.0 JSON + `audit.jsonl`, CLI/TUI, `/mcp`, outbound GitHub App ETag `304` poller, Helm & Docker Compose | [`CHANGELOG.md`](./CHANGELOG.md) |
| **`v0.2.0` (`2026-12-17` — Released)** | Sound upstream-interface `AST_EARLY_CUTOFF` + Rust/TSX extraction ([`#63`](https://github.com/fike/sumex/issues/63)), `PolicyEngine` GitHub PR diff / `extra_files` parity / decoupled `Sumex Policy` Check Run / binary-patch & symlink containment ([`#64`](https://github.com/fike/sumex/issues/64), [`#161`](https://github.com/fike/sumex/issues/161), [`#164`](https://github.com/fike/sumex/issues/164)), `opentelemetry_sdk` + `/metrics` + persistent SQLite `/finops` (`get_finops`) ([`#65`](https://github.com/fike/sumex/issues/65), [`#149`](https://github.com/fike/sumex/issues/149)), worker `step.inputs` filtering + reflink/hardlink materialization + gRPC TLS/mTLS + Pool B offline cache ([`#66`](https://github.com/fike/sumex/issues/66), [`#123`](https://github.com/fike/sumex/issues/123), [`#158`](https://github.com/fike/sumex/issues/158)), shell-free `commands` / static `step.env` + `SARIF` distiller + honored `max_diagnostics` + optional `evalStep.depends_on` + 5 fuzz targets + OPA/Trivy/RustSec/Cargo-Deny + cross-build gates ([`#73`](https://github.com/fike/sumex/issues/73), [`#121`](https://github.com/fike/sumex/issues/121), [`#145`](https://github.com/fike/sumex/issues/145), [`#162`](https://github.com/fike/sumex/issues/162), [`#165`](https://github.com/fike/sumex/issues/165), [`#168`](https://github.com/fike/sumex/issues/168), [`#179`](https://github.com/fike/sumex/issues/179)) | [`CHANGELOG.md`](./CHANGELOG.md), [`#63`](https://github.com/fike/sumex/issues/63)–[`#66`](https://github.com/fike/sumex/issues/66), [`#73`](https://github.com/fike/sumex/issues/73), [`#170`](https://github.com/fike/sumex/issues/170) |
| **Medium-Term (`v0.3.0` — `2027 Q1–Q2`)** | Parallel `SpeculativeMergeQueue` batch composition & out-of-order promotion ([`#67`](https://github.com/fike/sumex/issues/67)), polyglot `.scm` `tree-sitter` queries + AST Test Integrity Delta + remaining `DiagnosticParser` distillers & `max_tokens` ([`#68`](https://github.com/fike/sumex/issues/68)), Linux namespaces/Landlock/seccomp/`cgroups v2` + declarative step `services` (`molock` + CoW DBs) ([`#69`](https://github.com/fike/sumex/issues/69)), and async human review synthesis + signed SLSA bundles ([`#70`](https://github.com/fike/sumex/issues/70)) | [`#67`](https://github.com/fike/sumex/issues/67)–[`#70`](https://github.com/fike/sumex/issues/70) |
| **Long-Term (`v0.4.0+` — `2027 Q3–Q4`)** | **Granular Test Impact Analysis (TIA)**, **Warm Browser Pool + DOM/A11y E2E Distiller**, and **Lazy VFS / Sparse Materialization** for mega-monorepos | Architectural Horizon |

---

## Delivered in `v0.2.0` (`#63`–`#66`, `#73`, Security & Infra Hardening)

- **Sound `AST_EARLY_CUTOFF` & Rust/TSX Extraction ([`#63`](https://github.com/fike/sumex/issues/63) — Delivered):**
  Separated a step's own inputs (which always hash exact bytes) from upstream `depends_on` / `interface_inputs` public signatures, switched `.tsx` parsing to `LANGUAGE_TSX`, and expanded TypeScript (`class` public methods, exported arrow initializers, `export default` / re-exports) and Rust (`impl Trait for Type`, `pub use`, `pub static`, `pub union`, exported macros) extraction.
- **Policy Parity, Check Separation & Containment ([`#64`](https://github.com/fike/sumex/issues/64), [`#137`](https://github.com/fike/sumex/issues/137), [`#153`](https://github.com/fike/sumex/issues/153), [`#156`](https://github.com/fike/sumex/issues/156), [`#161`](https://github.com/fike/sumex/issues/161), [`#164`](https://github.com/fike/sumex/issues/164) — Delivered):**
  Added real `git diff <base_sha>...<head_sha>` PR diffs and configurable `--github-bot-actor` detection, full `PolicyEngine` scanning of `extra_files` and preimages, decoupled `Sumex Policy` Check Run reporting, `--require-tests-on-src-change`, `cap-std` workspace confinement, `GIT binary patch` and symlink-escape blocking, Rust `.expect()` exemption in Test Integrity Delta, and SHA-256 + `.gitignore`-aware untracked file tracking in `sumex run` / `sumex watch`.
- **OpenTelemetry SDK Exporters & Persistent Agentic FinOps ([`#65`](https://github.com/fike/sumex/issues/65), [`#149`](https://github.com/fike/sumex/issues/149) — Delivered):**
  Wired `opentelemetry_sdk` + `--otlp-endpoint`, Prometheus `GET /metrics`, persistent SQLite `runs` (`provenance_cas_hash`, `eval_verdicts`, sessions, tokens, compute vCPU-ms), `GET /finops`, and MCP `get_finops`.
- **Worker Manifest Filtering, Hardlink/Reflink Materialization & mTLS/Offline Caches ([`#66`](https://github.com/fike/sumex/issues/66), [`#123`](https://github.com/fike/sumex/issues/123), [`#124`](https://github.com/fike/sumex/issues/124), [`#152`](https://github.com/fike/sumex/issues/152), [`#158`](https://github.com/fike/sumex/issues/158) — Delivered):**
  Filtered remote worker manifests by `step.inputs` + lockfiles + `workdir`, materialized `L1CasStore` blobs via reflink/hardlink, cached immutable `base_commit` trees (`WorkspaceProvider`), added gRPC TLS/mTLS and worker Bearer auth, hardened Kubernetes timeouts/claims, and added Pool B offline dependency caches + `hydrate-cargo-cache.sh`.
- **Shell-Free `commands` & `env`, SARIF Distiller, Fuzzing & Release Engineering ([`#73`](https://github.com/fike/sumex/issues/73), [`#121`](https://github.com/fike/sumex/issues/121), [`#145`](https://github.com/fike/sumex/issues/145), [`#162`](https://github.com/fike/sumex/issues/162), [`#165`](https://github.com/fike/sumex/issues/165), [`#168`](https://github.com/fike/sumex/issues/168), [`#179`](https://github.com/fike/sumex/issues/179) — Delivered):**
  Added shell-free `commands: string[][]` and static `step.env` (blocking secret/`LD_*`/`DYLD_*` vars), Bun/`uv`/pip/Playwright `ToolchainCacheLayout` dirs, `sarif` distiller, honored MCP `max_diagnostics` clamping, optional `evalStep.depends_on`, UTF-8-safe + SSRF-hardened `EvalClient`, 5 `cargo-fuzz` targets, OPA/Rego Conftest + Hadolint + Trivy + RustSec + `cargo-deny` CI gates, and Linux CLI cross-build verification (`cross-build.sh`).

## Medium-Term (`#67`–`#70` — Parallel OCC, Polyglot `.scm`/Distillers, Kernel Isolation & Review Synthesis)

- **`SpeculativeMergeQueue` Batch Composition & Out-of-Order Promotion ([`#67`](https://github.com/fike/sumex/issues/67)):**
  Wire `SpeculativeMergeQueue::plan_speculative_batches` to execute concurrent stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack`; add `PassedWaitingHead` state for out-of-order promotion, automatic downstream re-speculation upon mid-queue ejection, and an opt-in Git/GitHub merge executor for approved `AutoMerge` items.
- **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Remaining Distillers ([`#68`](https://github.com/fike/sumex/issues/68)):**
  Replace imperative Rust/TS AST visitors with declarative `tree_sitter::Query` (`.scm`) language packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`) and on-demand CAS-cached WASM grammars covering Rust, TypeScript/TSX, Python, Go, and Java without static binary bloat; compute AST net assertion/suppression deltas in `PolicyEngine`; and extend `DiagnosticParser` with native `cargo test` panic parsing, Jest/Vitest, JUnit XML/Maven/Gradle, real `tree-sitter` `AstContext`, and an explicit `max_tokens` budget *(SARIF 2.1.0, honored `max_diagnostics`, and `--policy-sensitive-path-prefix` already shipped in `v0.2.0`)*.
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

- **Supported Releases:** The latest minor release series (`0.2.x` / `main`) receives active bugfixes, security patches, and documentation updates (`SECURITY.md` CVD SLA).
- **In-Place Upgrade:** Re-run `install.sh --version <vX.Y.Z>` or `cargo binstall sumex-cli sumex-server` to upgrade cleanly.
- **Additive Schema Evolution:** `.sumex/pipeline.ts` (`schema_version: "1.0"`), distilled diagnostic JSON (`schema_version: "1.0"`), and MCP/HTTP response structures prefer backward-compatible additive evolution; any breaking CLI, config, or schema changes are documented in [`CHANGELOG.md`](./CHANGELOG.md).
