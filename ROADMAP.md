# Sumex Project Roadmap (`ROADMAP.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex publishes a transparent **roadmap to `v1.0.0`** alongside explicit architectural non-goals and upgrade policies. All upcoming features, soundness fixes, and RFC deliverables are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For the full Diátaxis roadmap explanation and current `v0.2.0` implementation boundaries, see [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md), [`docs/explanation/speculative-engine.md`](./docs/explanation/speculative-engine.md), [`docs/explanation/caching-and-ast-cutoff.md`](./docs/explanation/caching-and-ast-cutoff.md), [`docs/explanation/isolation-and-execution-tiers.md`](./docs/explanation/isolation-and-execution-tiers.md), [`docs/explanation/agent-workflows-distillation-finops.md`](./docs/explanation/agent-workflows-distillation-finops.md), [`docs/explanation/policy-and-security.md`](./docs/explanation/policy-and-security.md), [`docs/RFC-001.md`](./docs/RFC-001.md), and [`docs/RFC-002-DISTRIBUTED-K8S.md`](./docs/RFC-002-DISTRIBUTED-K8S.md).

## Milestone Overview (`v0.1.0` -> `v1.0.0`)

| Release | Status | Focus Areas | Tracking |
| :--- | :--- | :--- | :--- |
| **`v0.1.0`** | Released (`2026-12-11`) | Speculative `VirtualWorkspace`, L2 CAS + SQLite Action Cache, `oxc` + `rquickjs` TypeScript DSL, `LocalIsolatedRunner` / `OverlayIsolatedRunner` / `FirecrackerRunner` / Pool A `L1CasStore` + Pool B Kata `SandboxWarmPool`, Phase 1 `sumex-distill` + `evalStep`, `PolicyEngine` + `SecretVault` + unsigned SLSA v1.0 JSON + `audit.jsonl`, CLI/TUI, `/mcp`, outbound GitHub App ETag `304` poller, Helm & Docker Compose | [`CHANGELOG.md`](./CHANGELOG.md) |
| **`v0.2.0`** | Current (`2026-12-17`) | Sound upstream-interface `AST_EARLY_CUTOFF` + Rust/TSX extraction ([`#63`](https://github.com/fike/sumex/issues/63)), `PolicyEngine` GitHub PR diff / `extra_files` parity / decoupled `Sumex Policy` Check Run / binary-patch & symlink containment ([`#64`](https://github.com/fike/sumex/issues/64), [`#161`](https://github.com/fike/sumex/issues/161), [`#164`](https://github.com/fike/sumex/issues/164)), `opentelemetry_sdk` + `/metrics` + persistent SQLite `/finops` (`get_finops`) ([`#65`](https://github.com/fike/sumex/issues/65), [`#149`](https://github.com/fike/sumex/issues/149)), worker `step.inputs` filtering + reflink/hardlink materialization + gRPC TLS/mTLS + Pool B offline cache ([`#66`](https://github.com/fike/sumex/issues/66), [`#123`](https://github.com/fike/sumex/issues/123), [`#158`](https://github.com/fike/sumex/issues/158)), shell-free `commands` / static `step.env` + `SARIF` distiller + honored `max_diagnostics` + optional `evalStep.depends_on` + 5 fuzz targets + OPA/Trivy/RustSec/`cargo-deny` + cross-build gates ([`#73`](https://github.com/fike/sumex/issues/73), [`#121`](https://github.com/fike/sumex/issues/121), [`#145`](https://github.com/fike/sumex/issues/145), [`#162`](https://github.com/fike/sumex/issues/162), [`#165`](https://github.com/fike/sumex/issues/165), [`#168`](https://github.com/fike/sumex/issues/168), [`#179`](https://github.com/fike/sumex/issues/179)) | [`CHANGELOG.md`](./CHANGELOG.md), [`#63`](https://github.com/fike/sumex/issues/63)–[`#66`](https://github.com/fike/sumex/issues/66), [`#73`](https://github.com/fike/sumex/issues/73), [`#170`](https://github.com/fike/sumex/issues/170) |
| **`v0.3.0`** | **Next (`#67`–`#70` implemented on `main`, awaiting release cut)** | Parallel `SpeculativeMergeQueue` batch composition & out-of-order promotion ([`#67`](https://github.com/fike/sumex/issues/67)), polyglot `.scm` `tree-sitter` queries + AST Test Integrity Delta + remaining `DiagnosticParser` distillers & `max_tokens` ([`#68`](https://github.com/fike/sumex/issues/68)), Linux kernel confinement + declarative step `services` (`molock` + CoW DBs) ([`#69`](https://github.com/fike/sumex/issues/69)), and async human review synthesis + signed SLSA bundles ([`#70`](https://github.com/fike/sumex/issues/70)) | [`#67`](https://github.com/fike/sumex/issues/67)–[`#70`](https://github.com/fike/sumex/issues/70), [`#259`](https://github.com/fike/sumex/issues/259) |
| **`v0.4.0`** | Planned | **Cedar Runtime PEP (`cedar-policy` 4.x, Apache-2.0)** in `sumex-policy` (`sumex.cedarschema`, `default-deny.cedar`, `--policy-dir`, `ValidationMode::Strict`), RBAC/ABAC & SPIFFE/mTLS control-plane identity, **async MCP tasks / progress notifications & `cancel_run`**, `sumex policy check\|eval` CLI + fuzz target, and optional consolidation of CI IaC checks (`deploy/policies/*.rego`) into native `uirapia` rules | [`#188`](https://github.com/fike/sumex/issues/188) |
| **`v0.5.0`** | Planned | **Pluggable S3/OCI L2 CAS object storage**, **Granular Test Impact Analysis (TIA)**, **Warm Browser Pool + DOM/A11y E2E Distiller**, **Lazy VFS / Sparse Materialization** (`>100k`-file monorepos), and experimental **`--runner ibitus`** integration (`IbitusOS` `ocad`/`quatiara` sharing SPIFFE + Cedar contracts) | Monorepo Scale, E2E & Ecosystem |
| **`v1.0.0`** | **GA** | SemVer & contract freeze (`.sumex/pipeline.ts` v1, `@sumex/sdk`, `proto/sumex/v1/*`, `sumex-distill` JSON, `sumex.cedarschema`, MCP/HTTP), pluggable **HA Control Plane metadata & coordination** (PostgreSQL for `replicas > 1`, building on `v0.5.0` S3/OCI L2 CAS while keeping SQLite default), pluggable **`ForgeProvider`** (GitLab / Forgejo / Gitea outbound polling), and reproducible builds (`SOURCE_DATE_EPOCH`) + signed SLSA L3 / CycloneDX SBOM / OpenVEX + 24h soak + OpenSSF Gold | Production GA & Stability Freeze |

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

---

## Next: `v0.3.0` — Parallel Execution, Polyglot Intelligence & Hermetic Sandboxing (`#67`–`#70`, Implemented on `main`)

- **`SpeculativeMergeQueue` Batch Composition & Re-Speculation Executor ([`#67`](https://github.com/fike/sumex/issues/67) — Implemented on `main` for gRPC/MCP; Poller stacking in [`#303`](https://github.com/fike/sumex/issues/303)):**
  Wires `SpeculativeMergeQueue::plan_speculative_batches` to execute concurrent stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack`, with `PassedWaitingHead` out-of-order promotions, automatic downstream re-speculation upon mid-queue ejection, and an opt-in Git/GitHub merge executor (`--auto-merge-mode`) re-evaluating combined `PolicyEngine` rules.
- **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Remaining Distillers ([`#68`](https://github.com/fike/sumex/issues/68) — Implemented on `main`):**
  Adds declarative `tree_sitter::Query` (`.scm`) language packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`; retaining `RustCollector`/`TsCollector` alongside `.scm` queries for `public_api`) and library-level CAS-cached WASM grammars (`CasGrammarCache` under `wasm-grammars`) covering Rust, TypeScript/TSX, Python, Go, and Java without static binary bloat; upgrades hunk net-delta checks to full AST Test Integrity Delta; and extends `DiagnosticParser` with the registry pipeline, native `cargo test` panic parsing, Jest/Vitest, JUnit XML/Maven/Gradle/`javac`, real `tree-sitter` `AstContext`, `50`/step stored diagnostics, and an explicit `max_tokens` budget *(SARIF 2.1.0, honored `max_diagnostics`, `--policy-sensitive-path-prefix`, hunk net-delta with string/comment masking & Rust `.expect()` exemption, and UTF-8-safe `EvalClient` already shipped in `v0.2.0`)*.
- **Linux Kernel Isolation for Local/Overlay Runners & Declarative Step `services` ([`#69`](https://github.com/fike/sumex/issues/69) — Implemented on `main`):**
  Enforces Linux user/PID/mount/optional net namespaces, Landlock filesystem confinement, `seccomp-bpf` baseline filtering (including x32 ABI blocking), and `cgroups v2` `vcpus`/`memory_mb` caps inside `LocalIsolatedRunner`/`OverlayIsolatedRunner` (with graceful documented degradation in `best-effort` mode and fail-closed `strict` mode); adds declarative `services: [...]` to `@sumex/sdk` and `StepSpec` for ephemeral `molock` HTTP/SSE fault-injection sidecars and `< 50 ms` Copy-on-Write ephemeral databases (PostgreSQL/Redis via local reflink clones or external Neon/Kubernetes `VolumeSnapshot` hooks).
- **Asynchronous Human Review Synthesis & Signed SLSA Provenance ([`#70`](https://github.com/fike/sumex/issues/70) — Implemented on `main`):**
  Renders Semantic AST Diffs (public API surface additions/modifications/breaks vs. internal body changes), capped `eval_verdicts`, `Blast Radius Contributors`, and aggregated Uirapia SARIF/SSVC security summaries in GitHub Check Runs and PR evidence comments; adds optional DSSE / Cosign signing (Rekor v2 + TSA failover) for SLSA v1.0 provenance bundles on `post_merge` and `release` runs *(numeric `blast_radius_score` on `Sumex Policy` Check Runs and `SarifSecurityMetadata` already shipped in `v0.2.0`)*.

---

## Planned: `v0.4.0` — Cedar Runtime PEP, Identity & Policy-as-Code ([`#188`](https://github.com/fike/sumex/issues/188))

- **Embedded Cedar Runtime PEP (`sumex-policy`):**
  Adopt `cedar-policy` 4.x (pure Rust, Apache-2.0, zero `sumex-cli` binary bloat since `sumex-cli` does not depend on `sumex-policy`), following the default-deny, strict-schema PEP architecture shared with `IbitusOS` (`quatiara`). Keep Rust signal extractors (`sumex-policy` / `sumex-core`) emitting typed facts (`has_secret_leak`, `touches_sumex_dir`, `assertions_removed`, `blast_radius_milli: Long`, `public_api_breaking`, `sarif_critical_count`) into a statically validated `sumex.cedarschema`, embedded `default-deny.cedar`, and operator `--policy-dir` (`ValidationMode::Strict`), recording determining `policy_id`s in `audit.jsonl` and `Sumex Policy` Check Runs.
- **Control Plane Identity & RBAC/ABAC:**
  Evolve beyond a single static `--auth-token` to scoped tokens and mTLS / SPIFFE X.509-SVID principals governing `/mcp`, `/admin/gc`, `/finops`, `release` stages, Pool A vs. Pool B routing, and `SpeculativeMergeQueue` auto-merge.
- **Async MCP Tasks, Progress Streaming & Cancellation:**
  Add non-blocking patch submission (`wait_for_completion: false` / MCP progress notifications) and `cancel_run` over `/mcp`—reusing existing SSE `/runs/{run_id}/events` and gRPC cancellation so long cold builds, mutation suites, and E2E runs never trigger MCP client timeouts.
- **Policy Tooling & Fuzzing:**
  Add `sumex policy check` and `sumex policy eval` CLI subcommands to validate and dry-run `.cedar` policies against sample diffs before deployment, plus a dedicated `cargo-fuzz` target for Cedar schema/policy evaluation.
- **CI IaC Gate Consolidation (Optional):**
  Evaluate migrating static K8s/Helm/Dockerfile checks from `deploy/policies/*.rego` (`conftest`, following the Trivy-to-Uirapia migration) to native `uirapia` rules to remove external Go/OPA tooling from CI without changing runtime architecture.

---

## Planned: `v0.5.0` — Monorepo Scale, Frontend E2E & Sovereign Runtime Ecosystem

- **Pluggable S3/OCI L2 CAS Object Storage:** Offload content-addressed blobs from single-node local PVCs to S3-compatible or OCI object storage ahead of full HA Control Plane clustering.
- **Granular Test Impact Analysis (TIA):** Map symbol/file coverage edges across test targets so incremental diffs execute only the impacted test cases rather than entire package or workspace suites.
- **Warm Browser Pool + DOM/A11y E2E Distiller:** Provision pre-warmed headless browser pools for Playwright/WebDriver E2E suites paired with a structured DOM, console, network, and accessibility (`a11y`) failure distiller for AI agents and GitHub Check Runs.
- **Lazy VFS / Sparse Materialization:** Extend `WorkspaceProvider` with `git sparse-checkout` and on-demand FUSE/VFS file projection so `>100k`-file monorepos avoid full `git archive` extraction and full-tree SHA-256 walks.
- **Experimental IbitusOS Runner (`--runner ibitus`):** Optional backend targeting `IbitusOS` (`quatiara` / `ocad` isolated Cotes) sharing SPIFFE identity and Cedar authorization contracts between the OS and Sumex CI/CD.

---

## Target: `v1.0.0` — Production GA, HA Control Plane & Schema Freeze

- **SemVer & Contract Freeze:** Freeze `.sumex/pipeline.ts` (`schema_version: "1.0"`), `@sumex/sdk`, `proto/sumex/v1/*`, `sumex-distill` JSON, `sumex.cedarschema`, and MCP/HTTP response contracts.
- **HA Control Plane Metadata & Coordination (PostgreSQL):** Add optional PostgreSQL metadata + distributed poller/scheduler locking on top of `v0.5.0` S3/OCI L2 CAS to enable multi-replica HA deployments (`replicas > 1`), while keeping zero-ops SQLite WAL as the default.
- **Multi-Forge Outbound Polling (`ForgeProvider`):** Abstract outbound ETag polling beyond GitHub Apps to support GitLab, Forgejo, and Gitea without inbound webhooks.
- **GA Release & Supply-Chain Assurance:** Bit-for-bit reproducible release archives (`SOURCE_DATE_EPOCH`), signed SLSA Level 3 provenance + CycloneDX SBOM + OpenVEX, 24-hour multi-PR cluster soak tests, and OpenSSF Best Practices Gold alignment.

---

## Explicit Non-Goals (What Sumex Will Not Do)

1. **No Third-Party JavaScript GitHub Marketplace Actions (`uses: ...`):** Sumex will not embed a Node.js or Docker GitHub Actions compatibility runtime to execute arbitrary Marketplace `actions/*` steps. `sumex import-gha` intentionally translates `run:` commands, `needs:`, `working-directory`, and `schedule.cron` while skipping GHA-specific `uses:` steps in favor of native `VirtualWorkspace`, `EXACT_CAS`, and `ToolchainCacheLayout`.
2. **No Node.js, Bun, Deno, or JVM Requirement on the Control Plane:** `.sumex/pipeline.ts` configuration evaluation remains strictly confined to in-memory `oxc` transpilation and the deterministic `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout).
3. **No Mandatory Public Inbound Webhooks:** GitHub/Forge CI/CD integration stays outbound-only via conditional `If-None-Match` ETag `304` polling so private VPCs and self-hosted runners never require exposed webhook ingress.
4. **No Shared `ReadWriteMany` (RWX) Cluster Filesystems:** Distributed worker synchronization remains content-addressed over gRPC (`FetchBlobs` -> isolated per-worker `L1CasStore`).
5. **No Proprietary Feature Gating or Copyleft Dependencies:** All Sumex crates, runners, SDKs, Helm charts, and agent integrations remain 100% open source under **Apache-2.0** (`deny.toml` enforced).
6. **No Runtime OPA/Rego Daemon or External Policy VM:** Runtime policy evaluation remains embedded in pure Rust (`sumex-policy` signal extractors + statically schema-checked Cedar PEP starting in `v0.4.0`). OPA/Rego (`conftest`) is strictly limited to offline CI infrastructure linting (`deploy/policies/`) and is never embedded in Sumex binaries.

---

## Version Maintenance & Upgrade Policy

- **Supported Releases:** The latest minor release series (`0.2.x` / `main`) receives active bugfixes, security patches, and documentation updates (`SECURITY.md` CVD SLA).
- **In-Place Upgrade:** Re-run `install.sh --version <vX.Y.Z>` or `cargo binstall sumex-cli sumex-server` to upgrade cleanly.
- **Additive Schema Evolution:** `.sumex/pipeline.ts` (`schema_version: "1.0"`), distilled diagnostic JSON (`schema_version: "1.0"`), and MCP/HTTP response structures prefer backward-compatible additive evolution; any breaking CLI, config, or schema changes are documented in [`CHANGELOG.md`](./CHANGELOG.md).
