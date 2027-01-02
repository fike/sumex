# Sumex Project Roadmap (`ROADMAP.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex publishes a transparent **roadmap to `v1.0.0`** alongside explicit architectural non-goals and upgrade policies. All upcoming features, soundness fixes, and RFC deliverables are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For the full Diátaxis roadmap explanation and current `v0.3.0` implementation boundaries, see [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md), [`docs/explanation/speculative-engine.md`](./docs/explanation/speculative-engine.md), [`docs/explanation/caching-and-ast-cutoff.md`](./docs/explanation/caching-and-ast-cutoff.md), [`docs/explanation/isolation-and-execution-tiers.md`](./docs/explanation/isolation-and-execution-tiers.md), [`docs/explanation/agent-workflows-distillation-finops.md`](./docs/explanation/agent-workflows-distillation-finops.md), [`docs/explanation/policy-and-security.md`](./docs/explanation/policy-and-security.md), [`docs/RFC-001.md`](./docs/RFC-001.md), [`docs/RFC-002-DISTRIBUTED-K8S.md`](./docs/RFC-002-DISTRIBUTED-K8S.md), and [`docs/RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md`](./docs/RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md).

## Milestone Overview (`v0.1.0` -> `v1.0.0`)

| Release | Status | Focus Areas | Tracking |
| :--- | :--- | :--- | :--- |
| **`v0.1.0`** | Released (`2026-12-11`) | Speculative `VirtualWorkspace`, L2 CAS + SQLite Action Cache, `oxc` + `rquickjs` TypeScript DSL, `LocalIsolatedRunner` / `OverlayIsolatedRunner` / `FirecrackerRunner` / Pool A `L1CasStore` + Pool B Kata `SandboxWarmPool`, Phase 1 `sumex-distill` + `evalStep`, `PolicyEngine` + `SecretVault` + unsigned SLSA v1.0 JSON + `audit.jsonl`, CLI/TUI, `/mcp`, outbound GitHub App ETag `304` poller, Helm & Docker Compose | [`CHANGELOG.md`](./CHANGELOG.md) |
| **`v0.2.0`** | Released (`2026-12-27`) | Sound upstream `AST_EARLY_CUTOFF`, polyglot `.scm` packs & distillers ([`#63`](https://github.com/fike/sumex/issues/63), [`#68`](https://github.com/fike/sumex/issues/68)); stacked `SpeculativeMergeQueue` & auto-merge ([`#67`](https://github.com/fike/sumex/issues/67), [`#303`](https://github.com/fike/sumex/issues/303)); Linux kernel confinement & `services` ([`#69`](https://github.com/fike/sumex/issues/69)); signed SLSA/DSSE & review synthesis ([`#70`](https://github.com/fike/sumex/issues/70)); async MCP, `/ui`, remote `sccache`, ready-queue, schedules/on-demand/advisory steps, mutant cache/ratchet & hardening ([`#200`](https://github.com/fike/sumex/issues/200)–[`#378`](https://github.com/fike/sumex/pull/378)). | [`CHANGELOG.md`](./CHANGELOG.md), [`#63`](https://github.com/fike/sumex/issues/63)–[`#70`](https://github.com/fike/sumex/issues/70), [`#259`](https://github.com/fike/sumex/issues/259) |
| **`v0.3.0`** | Released (`2027-01-02`) | Declarative TOML `--config` ([`#412`](https://github.com/fike/sumex/issues/412)); `/ui` & WCAG 2.1 AA polish ([`#407`](https://github.com/fike/sumex/issues/407)–[`#408`](https://github.com/fike/sumex/issues/408), [`#428`](https://github.com/fike/sumex/issues/428)); CLI/TUI, `import-gha` & distill fixes ([`#410`](https://github.com/fike/sumex/issues/410), [`#422`](https://github.com/fike/sumex/issues/422)–[`#424`](https://github.com/fike/sumex/issues/424)); L2 CAS/Pool B resilience & quotas ([`#405`](https://github.com/fike/sumex/issues/405)–[`#406`](https://github.com/fike/sumex/issues/406), [`#418`](https://github.com/fike/sumex/issues/418)–[`#421`](https://github.com/fike/sumex/issues/421)); security/AST *Test Integrity* ([`#402`](https://github.com/fike/sumex/issues/402)–[`#404`](https://github.com/fike/sumex/issues/404), [`#425`](https://github.com/fike/sumex/issues/425), [`#427`](https://github.com/fike/sumex/issues/427)); Kata release warm pool ([`#482`](https://github.com/fike/sumex/issues/482)) & pre-release hardening ([`#451`](https://github.com/fike/sumex/issues/451)–[`#459`](https://github.com/fike/sumex/issues/459), [`#481`](https://github.com/fike/sumex/issues/481), [`#485`](https://github.com/fike/sumex/issues/485)). | [Milestone `v0.3.0`](https://github.com/fike/sumex/milestone/2), [`CHANGELOG.md`](./CHANGELOG.md) |
| **`v0.4.0`** | **Next** | **Cedar Runtime PEP** (`cedar-policy` 4.x), RBAC/ABAC & SPIFFE/mTLS, `sumex policy check\|eval`, **Air-Gapped Pool B Pre-Fetching**, **S3/OCI L2 CAS**, **HA Multi-Replica Control Plane (PostgreSQL)**, and **multi-node K8s / `/cache/sccache` listener**. | [Milestone `v0.4.0`](https://github.com/fike/sumex/milestone/3), [`#188`](https://github.com/fike/sumex/issues/188), [`#349`](https://github.com/fike/sumex/issues/349), [`#460`](https://github.com/fike/sumex/issues/460)–[`#462`](https://github.com/fike/sumex/issues/462) |
| **`v0.5.0`** | Planned | **Granular Test Impact Analysis (TIA)**, **Warm Browser Pool + DOM/A11y E2E Distiller**, **Lazy VFS / Sparse Materialization** (`>100k`-file monorepos), and experimental **`--runner ibitus`** (`IbitusOS` `ocad`/`quatiara`). | [Milestone `v0.5.0`](https://github.com/fike/sumex/milestone/4) |
| **`v1.0.0`** | **GA** | SemVer & contract freeze (`.sumex/pipeline.ts` v1, `@sumex/sdk`, `proto/sumex/v1/*`, `sumex-distill` JSON, `sumex.cedarschema`, MCP/HTTP), **`ForgeProvider`** (GitLab / Forgejo / Gitea), and reproducible SLSA L3 / SBOM / OpenVEX + 24h soak + OpenSSF Gold. | [Milestone `v1.0.0`](https://github.com/fike/sumex/milestone/5) |

---

## Delivered in `v0.2.0` (`#63`–`#70`, `#73`, `#259`, `#301`–`#378`)

- **Sound `AST_EARLY_CUTOFF` & Rust/TSX Extraction ([`#63`](https://github.com/fike/sumex/issues/63) — Delivered):**
  Separated a step's own inputs (which always hash exact bytes) from upstream `depends_on` / `interface_inputs` public signatures, switched `.tsx` parsing to `LANGUAGE_TSX`, and expanded TypeScript (`class` public methods, exported arrow initializers, `export default` / re-exports) and Rust (`impl Trait for Type`, `pub use`, `pub static`, `pub union`, exported macros) extraction.
- **Policy Parity, Check Separation & Containment ([`#64`](https://github.com/fike/sumex/issues/64), [`#137`](https://github.com/fike/sumex/issues/137), [`#153`](https://github.com/fike/sumex/issues/153), [`#156`](https://github.com/fike/sumex/issues/156), [`#161`](https://github.com/fike/sumex/issues/161), [`#164`](https://github.com/fike/sumex/issues/164) — Delivered):**
  Added real `git diff <base_sha>...<head_sha>` PR diffs and configurable `--github-bot-actor` detection, full `PolicyEngine` scanning of `extra_files` and preimages, decoupled `Sumex Policy` Check Run reporting, `--require-tests-on-src-change`, `cap-std` workspace confinement, `GIT binary patch` and symlink-escape blocking, Rust `.expect()` exemption in Test Integrity Delta, and SHA-256 + `.gitignore`-aware untracked file tracking in `sumex run` / `sumex watch`.
- **OpenTelemetry SDK Exporters & Persistent Agentic FinOps ([`#65`](https://github.com/fike/sumex/issues/65), [`#149`](https://github.com/fike/sumex/issues/149) — Delivered):**
  Wired `opentelemetry_sdk` + `--otlp-endpoint`, Prometheus `GET /metrics`, persistent SQLite `runs` (`provenance_cas_hash`, `eval_verdicts`, sessions, tokens, compute vCPU-ms), `GET /finops`, and MCP `get_finops`.
- **Worker Manifest Filtering, Hardlink/Reflink Materialization & mTLS/Offline Caches ([`#66`](https://github.com/fike/sumex/issues/66), [`#123`](https://github.com/fike/sumex/issues/123), [`#124`](https://github.com/fike/sumex/issues/124), [`#152`](https://github.com/fike/sumex/issues/152), [`#158`](https://github.com/fike/sumex/issues/158) — Delivered):**
  Filtered remote worker manifests by `step.inputs` + lockfiles + `workdir`, materialized `L1CasStore` blobs via reflink/hardlink, cached immutable `base_commit` trees (`WorkspaceProvider`), added gRPC TLS/mTLS and worker Bearer auth, hardened Kubernetes timeouts/claims, and added Pool B offline dependency caches + `hydrate-cargo-cache.sh`.
- **Shell-Free `commands` & `env`, SARIF Distiller, Fuzzing & Release Engineering ([`#73`](https://github.com/fike/sumex/issues/73), [`#121`](https://github.com/fike/sumex/issues/121), [`#145`](https://github.com/fike/sumex/issues/145), [`#162`](https://github.com/fike/sumex/issues/162), [`#165`](https://github.com/fike/sumex/issues/165), [`#168`](https://github.com/fike/sumex/issues/168), [`#179`](https://github.com/fike/sumex/issues/179) — Delivered):**
  Added shell-free `commands: string[][]` and static `step.env` (blocking secret/`LD_*`/`DYLD_*` vars), Bun/`uv`/pip/Playwright `ToolchainCacheLayout` dirs, `sarif` distiller, honored MCP `max_diagnostics` clamping, optional `evalStep.depends_on`, UTF-8-safe + SSRF-hardened `EvalClient`, 7 `cargo-fuzz` targets, OPA/Rego Conftest + Hadolint + Uirapia (`#292`/`#293`) + RustSec + `cargo-deny` CI gates, and Linux CLI cross-build verification (`cross-build.sh`).
- **`SpeculativeMergeQueue` Batch Composition, Poller Stacking & Auto-Merge ([`#67`](https://github.com/fike/sumex/issues/67), [`#303`](https://github.com/fike/sumex/issues/303)/[`#323`](https://github.com/fike/sumex/pull/323) — Delivered):**
  Wires `SpeculativeMergeQueue::plan_speculative_batches` to execute concurrent stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack` for both gRPC/MCP `speculative_queue: true` and outbound `GitHubPoller` PR lane stacking (`--github-speculative-queue`), with `PassedWaitingHead` out-of-order promotions, automatic downstream re-speculation upon mid-queue ejection, and an opt-in Git/GitHub merge executor (`--auto-merge-mode`) re-evaluating combined `PolicyEngine` rules.
- **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Remaining Distillers ([`#68`](https://github.com/fike/sumex/issues/68) — Delivered):**
  - Declarative `tree_sitter::Query` (`.scm`) packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`, retaining `RustCollector`/`TsCollector`) and library-level `CasGrammarCache` WASM grammars (`wasm-grammars`) across Rust, TypeScript/TSX, Python, Go, and Java.
  - Full AST Test Integrity Delta plus `DiagnosticParser` registry (native `cargo test` panics, Jest/Vitest, JUnit XML/Maven/Gradle/`javac`, `tree-sitter` `AstContext`, `50`/step cap, `max_tokens`).
- **Linux Kernel Isolation for Local/Overlay Runners & Declarative Step `services` ([`#69`](https://github.com/fike/sumex/issues/69) — Delivered):**
  Enforces Linux user/PID/mount/optional net namespaces, Landlock filesystem confinement (with per-child `/proc` isolation, `#367`), `seccomp-bpf` baseline filtering (including x32 ABI blocking), and `cgroups v2` `vcpus`/`memory_mb` caps inside `LocalIsolatedRunner`/`OverlayIsolatedRunner` (with graceful degradation in `best-effort` mode and fail-closed `strict` mode); adds declarative `services: [...]` to `@sumex/sdk` and `StepSpec` for ephemeral `molock` HTTP/SSE fault-injection sidecars and `< 50 ms` Copy-on-Write ephemeral databases.
- **Asynchronous Human Review Synthesis & Signed SLSA Provenance ([`#70`](https://github.com/fike/sumex/issues/70), [`#325`](https://github.com/fike/sumex/pull/325) — Delivered):**
  Renders Semantic AST Diffs, capped `eval_verdicts`, `Blast Radius Contributors`, and aggregated Uirapia SARIF/SSVC security summaries in GitHub Check Runs and PR evidence comments; adds optional DSSE / Cosign signing (Rekor v2 + TSA failover, gated to authoritative runs per `#368`) for SLSA v1.0 provenance bundles on `post_merge` and `release` runs, plus signed GitHub Release automation and Cosign `install.sh` verification.
- **Async MCP Tasks, Web Run Inspector, Remote `sccache`, Ready-Queue & Step Modes ([`#259`](https://github.com/fike/sumex/issues/259), [`#301`](https://github.com/fike/sumex/issues/301)/[`#322`](https://github.com/fike/sumex/pull/322), [`#309`](https://github.com/fike/sumex/issues/309)/[`#321`](https://github.com/fike/sumex/pull/321), [`#320`](https://github.com/fike/sumex/pull/320), [`#324`](https://github.com/fike/sumex/pull/324), [`#333`](https://github.com/fike/sumex/issues/333), [`#334`](https://github.com/fike/sumex/issues/334), [`#337`](https://github.com/fike/sumex/issues/337), [`#342`](https://github.com/fike/sumex/pull/342), [`#344`](https://github.com/fike/sumex/pull/344) — Delivered):**
  - Async MCP `submit_patch` (progress streaming), `cancel_run`, and `get_step_logs`; embedded read-only Web Run Inspector `/ui` + `logs`/`runs`/`finops`/`validate` CLI; remote WebDAV `sccache` with decoupled RW/RO tokens (`#367`).
  - Ready-queue DAG scheduling; per-step schedules, on-demand `/test`, and advisory steps; per-mutant CAS cache, coverage-guided filtering, and baseline ratchet; Helm `httpAllowedHosts`/`httpAllowedOrigins` parity; security/resilience hardening (`#365`–`#378`).

---

## Delivered in `v0.3.0` (`#384`–`#486`)

- **Configuration, `/ui` & CLI/TUI Polish (`#407`, `#408`, `#410`, `#412`, `#422`–`#424`, `#428`, `#429`):**
  Ships declarative TOML `--config` for `sumex-server`/`sumex-worker`, WCAG 2.1 AA `/ui` accessibility and full operator telemetry views (Poller, Scheduler, on-demand Audit), CLI/TUI parity, zero-shell `import-gha`, hardened polyglot distillers, and `sumex-dsl` Date/export fixes.
- **Security, Resilience, Quotas & Modularization (`#402`–`#406`, `#411`, `#413`, `#418`–`#421`, `#425`–`#427`):**
  Hardens host `sccache` proxy, AST *Test Integrity Delta*, diff parsing, Firecracker `0600` script staging & `--fc-guest-uid`, L2 CAS LRU byte quotas, Pool B OOM diagnostics & memory guards, SQLite/L1 concurrency, hotspot modularization, and `>= 80%` line coverage.
- **Pre-Release Hardening & Kata Release Warm Pool (`#451`–`#459`, `#481`–`#486`):**
  Closes merge-queue/Pool A/B livelocks, CAS watermark GC and SQLite WAL races, process/PGID cleanup and timeout diagnostics, `/cache/sccache` auth/Host guards and `/ui` rate limits, AST/comment security hardening, release attestation/version gates, and opt-in Kata release warm pool with ephemeral `GH_TOKEN` injection.

---

## Next: `v0.4.0` — Cedar PEP, Identity, Air-Gapped Pool B, S3/OCI CAS & HA ([`#188`](https://github.com/fike/sumex/issues/188), [`#349`](https://github.com/fike/sumex/issues/349), [`#460`](https://github.com/fike/sumex/issues/460)–[`#462`](https://github.com/fike/sumex/issues/462))

- **Embedded Cedar Runtime PEP (`sumex-policy`):**
  Adopt `cedar-policy` 4.x (pure Rust, Apache-2.0) with typed Rust diff signals, `sumex.cedarschema`, embedded `default-deny.cedar`, and `--policy-dir` (`ValidationMode::Strict`), recording determining `policy_id`s in `audit.jsonl` and `Sumex Policy` Check Runs.
- **Control Plane Identity & RBAC/ABAC:**
  Evolve beyond a single static `--auth-token` to scoped tokens and mTLS / SPIFFE X.509-SVID principals governing `/mcp`, `/admin/gc`, `/finops`, `release` stages, Pool A vs. Pool B routing, and `SpeculativeMergeQueue` auto-merge.
- **Policy Tooling & Fuzzing:**
  Add `sumex policy check` and `sumex policy eval` CLI subcommands to validate and dry-run `.cedar` policies before deployment, plus a dedicated `cargo-fuzz` target for Cedar schema/policy evaluation.
- **Air-Gapped Pool B Locked Dependency Pre-Fetching ([`#349`](https://github.com/fike/sumex/issues/349)):**
  Pre-fetch and verify locked dependency archives outside ephemeral Pool B Kata microVMs so air-gapped sandboxes build deterministically with zero runtime internet egress.
- **Pluggable S3/OCI L2 CAS Object Storage ([`#460`](https://github.com/fike/sumex/issues/460)):**
  Offload content-addressed blobs from single-node local PVCs to S3-compatible or OCI object storage to decouple Control Plane storage from local disks.
- **HA Multi-Replica Control Plane with PostgreSQL ([`#461`](https://github.com/fike/sumex/issues/461)):**
  Add optional PostgreSQL metadata and distributed poller/scheduler locking on top of S3/OCI L2 CAS for `replicas > 1`, keeping zero-ops SQLite WAL as the default.
- **Multi-Node Kubernetes Ergonomics & Dedicated `/cache/sccache` Listener ([`#462`](https://github.com/fike/sumex/issues/462)):**
  Harden multi-node worker deployment ergonomics and isolate `/cache/sccache` onto a dedicated listener with tightened network policies.
- **CI IaC Gate Consolidation (Optional):**
  Evaluate migrating static K8s/Helm/Dockerfile checks from `deploy/policies/*.rego` (`conftest`) to native `uirapia` rules to remove external Go/OPA tooling from CI.

---

## Planned: `v0.5.0` — Monorepo Scale, Frontend E2E & Sovereign Runtime Ecosystem

- **Granular Test Impact Analysis (TIA):** Map symbol/file coverage edges across test targets so incremental diffs execute only the impacted test cases rather than entire package or workspace suites.
- **Warm Browser Pool + DOM/A11y E2E Distiller:** Provision pre-warmed headless browser pools for Playwright/WebDriver E2E suites paired with a structured DOM, console, network, and accessibility (`a11y`) failure distiller for AI agents and GitHub Check Runs.
- **Lazy VFS / Sparse Materialization:** Extend `WorkspaceProvider` with `git sparse-checkout` and on-demand FUSE/VFS projection so `>100k`-file monorepos avoid full `git archive` extraction and full-tree SHA-256 walks.
- **Experimental IbitusOS Runner (`--runner ibitus`):** Optional backend targeting `IbitusOS` (`quatiara` / `ocad` isolated Cotes) sharing SPIFFE identity and Cedar authorization contracts between the OS and Sumex CI/CD.

---

## Target: `v1.0.0` — Production GA, Multi-Forge & Schema Freeze

- **SemVer & Contract Freeze:** Freeze `.sumex/pipeline.ts` (`schema_version: "1.0"`), `@sumex/sdk`, `proto/sumex/v1/*`, `sumex-distill` JSON, `sumex.cedarschema`, and MCP/HTTP response contracts.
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

- **Supported Releases:** The latest minor release series (`0.3.x` / `main`) receives active bugfixes, security patches, and documentation updates (`SECURITY.md` CVD SLA).
- **In-Place Upgrade:** Re-run `install.sh --version <vX.Y.Z>` or `cargo binstall --git https://github.com/fike/sumex sumex-cli sumex-server` to upgrade cleanly.
- **Additive Schema Evolution:** `.sumex/pipeline.ts` (`schema_version: "1.0"`), distilled diagnostic JSON (`schema_version: "1.0"`), and MCP/HTTP response structures prefer backward-compatible additive evolution; any breaking CLI, config, or schema changes are documented in [`CHANGELOG.md`](./CHANGELOG.md).
