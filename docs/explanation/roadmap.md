# Project Roadmap to `v1.0.0` & Maintenance Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

This page mirrors Sumex's canonical root [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md) inside the Diátaxis documentation portal, outlining Sumex's milestone roadmap through `v1.0.0`, explicit architectural non-goals, and upgrade policies. All upcoming features and soundness fixes are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For current `v0.3.0` capabilities and boundaries, see [Speculative Engine, Virtual Workspaces & Hermetic DSL](./speculative-engine.md), [Caching, AST Early Cutoff & Shared-Nothing Sync](./caching-and-ast-cutoff.md), [Execution Tiers, Worker Pools & MicroVM Isolation](./isolation-and-execution-tiers.md), [AI Coding Agents, MCP, Distillation & FinOps](./agent-workflows-distillation-finops.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](./policy-and-security.md), [RFC-001](../RFC-001.md), [RFC-002](../RFC-002-DISTRIBUTED-K8S.md), and the [Glossary](../reference/glossary.md). For full historical release notes (`v0.1.0`, `v0.2.0`, and `v0.3.0`), see [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).

---

## 1. Horizon Overview (`v0.2.0` -> `v1.0.0`)

| Stage | Focus | Status / Tracking |
| :--- | :--- | :--- |
| **Shipped (`v0.2.0`)** | Sound upstream `AST_EARLY_CUTOFF`, polyglot `.scm` packs & distillers; stacked `SpeculativeMergeQueue` & auto-merge (`#67`, `#303`); Linux kernel confinement & `services`; signed SLSA/DSSE & review synthesis; async MCP (`#301`), `/ui` (`#324`), remote `sccache` (`#309`), ready-queue (`#342`), schedules/`/test`/advisory (`#333`–`#337`), mutant cache/ratchet (`#320`, `#344`), OTel, mTLS, offline caches & hardening (`#200`–`#378`). | [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md) |
| **Shipped (`v0.3.0`)** | Declarative TOML `--config` (`#412`), `/ui` WCAG 2.1 AA & operator views (`#407`–`#408`, `#428`), CLI/TUI & `import-gha`/distill polish (`#410`, `#422`–`#424`), L2 CAS/Pool B resilience & quotas (`#405`–`#406`, `#418`–`#421`), security/AST *Test Integrity* (`#402`–`#404`, `#425`, `#427`), Kata release warm pool (`#482`), and pre-release hardening (`#451`–`#459`, `#481`, `#485`). | [Milestone `v0.3.0`](https://github.com/fike/sumex/milestone/2), [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md) |
| **Next (`v0.4.0`)** | Cedar PEP (`cedar-policy` 4.x), RBAC/ABAC & SPIFFE/mTLS, `sumex policy check\|eval`, air-gapped Pool B pre-fetching, **S3/OCI L2 CAS**, **HA Control Plane (PostgreSQL)**, and **multi-node K8s / `/cache/sccache` listener**. | [Milestone `v0.4.0`](https://github.com/fike/sumex/milestone/3), [`#188`](https://github.com/fike/sumex/issues/188), [`#349`](https://github.com/fike/sumex/issues/349), [`#460`](https://github.com/fike/sumex/issues/460)–[`#462`](https://github.com/fike/sumex/issues/462) |
| **Planned (`v0.5.0`)** | Granular Test Impact Analysis (TIA), warm headless browser pool + DOM/A11y E2E distiller, lazy VFS sparse materialization (`>100k`-file monorepos), and experimental `--runner ibitus` (`IbitusOS` integration). | [Milestone `v0.5.0`](https://github.com/fike/sumex/milestone/4) |
| **Target (`v1.0.0` — GA)** | SemVer & schema freeze, pluggable `ForgeProvider` (GitLab / Forgejo / Gitea), reproducible SLSA L3 + SBOM/OpenVEX, 24h soak & OpenSSF Gold. | [Milestone `v1.0.0`](https://github.com/fike/sumex/milestone/5) |

---

## 2. Delivered in `v0.2.0` — Parallel Execution, Polyglot Intelligence, Sandboxing & Operational Resilience

1. **`SpeculativeMergeQueue` Batch Composition, Poller Stacking & Out-of-Order Promotion ([`#67`](https://github.com/fike/sumex/issues/67), [`#303`](https://github.com/fike/sumex/issues/303)/[`#323`](https://github.com/fike/sumex/pull/323) — Shipped):**
   Wires stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack` for both gRPC/MCP `speculative_queue: true` and outbound `GitHubPoller` PR lane stacking (`--github-speculative-queue`), with `PassedWaitingHead` out-of-order promotions, automatic downstream re-speculation on mid-queue ejection, and an opt-in Git/GitHub merge executor (`--auto-merge-mode`) re-evaluating combined `PolicyEngine` rules.
2. **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Remaining Distillers ([`#68`](https://github.com/fike/sumex/issues/68) — Shipped):**
   Adds declarative `tree_sitter::Query` (`.scm`) language packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`; retaining `RustCollector`/`TsCollector` alongside `.scm` queries for `public_api`) and library-level CAS-cached WASM grammars (`CasGrammarCache` under `wasm-grammars`) covering Rust, TypeScript/TSX, Python, Go, and Java; upgrades hunk net-delta checks to full AST Test Integrity Delta; and extends `sumex-distill` with the `DiagnosticParser` registry, native `cargo test` panics, Jest/Vitest, JUnit XML/Maven/Gradle/`javac`, `tree-sitter` enclosing symbols, `50`/step stored diagnostics, and an explicit `max_tokens` budget.
3. **Linux Kernel Isolation for Local/Overlay Runners & Declarative Step `services` ([`#69`](https://github.com/fike/sumex/issues/69) — Shipped):**
   Enforces Linux user/PID/mount/optional net namespaces, Landlock FS confinement (with per-child `/proc` isolation, `#367`), `seccomp-bpf` filtering (including x32 ABI blocking), and `cgroups v2` `vcpus`/`memory_mb` caps inside `LocalIsolatedRunner`/`OverlayIsolatedRunner` (with graceful degradation in `best-effort` mode and fail-closed `strict` mode); adds declarative `services: [...]` to `@sumex/sdk` and `StepSpec` for ephemeral `molock` mock HTTP/SSE fault-injection sidecars and `< 50 ms` Copy-on-Write ephemeral PostgreSQL/Redis databases.
4. **Asynchronous Human Review Synthesis & Signed SLSA Provenance ([`#70`](https://github.com/fike/sumex/issues/70), [`#325`](https://github.com/fike/sumex/pull/325) — Shipped):**
   Publishes Semantic AST Diffs, capped `eval_verdicts`, `Blast Radius Contributors`, and aggregated Uirapia SARIF/SSVC AppSec summaries in GitHub Check Runs and PR evidence comments; adds optional DSSE / Cosign signing (Rekor v2 + TSA failover, gated to authoritative runs per `#368`) for SLSA v1.0 provenance on `post_merge` and `release` runs, plus signed GitHub Release automation and Cosign `install.sh` verification.
5. **Async MCP Tasks, Web Run Inspector, Remote `sccache`, Ready-Queue & Step Modes ([`#259`](https://github.com/fike/sumex/issues/259), [`#301`](https://github.com/fike/sumex/issues/301)/[`#322`](https://github.com/fike/sumex/pull/322), [`#309`](https://github.com/fike/sumex/issues/309)/[`#321`](https://github.com/fike/sumex/pull/321), [`#320`](https://github.com/fike/sumex/pull/320), [`#324`](https://github.com/fike/sumex/pull/324), [`#333`](https://github.com/fike/sumex/issues/333), [`#334`](https://github.com/fike/sumex/issues/334), [`#337`](https://github.com/fike/sumex/issues/337), [`#342`](https://github.com/fike/sumex/pull/342), [`#344`](https://github.com/fike/sumex/pull/344) — Shipped):**
   - Async MCP `submit_patch` (progress streaming), `cancel_run`, and `get_step_logs`; embedded read-only Web Run Inspector `/ui` + `logs`/`runs`/`finops`/`validate` CLI; remote WebDAV `sccache` with decoupled RW/RO tokens.
   - Ready-queue DAG scheduling; per-step schedules, on-demand `/test`, and advisory steps; per-mutant CAS cache, coverage-guided filtering, and baseline ratchet; Helm `httpAllowedHosts`/`httpAllowedOrigins` parity; hardening (`#365`–`#378`).

---

## 3. Delivered in `v0.3.0` (`#384`–`#486`)

- **Configuration, `/ui` & CLI/TUI Polish (`#407`, `#408`, `#410`, `#412`, `#422`–`#424`, `#428`, `#429`):**
  Adds declarative TOML `--config`, WCAG 2.1 AA `/ui` accessibility and operator telemetry views (Poller, Scheduler, on-demand Audit), CLI/TUI parity, zero-shell `import-gha`, hardened polyglot distillers, and `sumex-dsl` Date/export fixes.
- **Security, Resilience, Quotas & Modularization (`#402`–`#406`, `#411`, `#413`, `#418`–`#421`, `#425`–`#427`):**
  Hardens host `sccache` proxy, AST *Test Integrity Delta*, diff parsing, Firecracker `0600` script staging & `--fc-guest-uid`, L2 CAS LRU byte quotas, Pool B OOM diagnostics & memory guards, SQLite/L1 concurrency, hotspot modularization, and `>= 80%` line coverage.
- **Pre-Release Hardening & Kata Release Warm Pool (`#451`–`#459`, `#481`–`#486`):**
  Closes merge-queue/Pool A/B livelocks, CAS watermark GC and SQLite WAL races, process/PGID cleanup and timeout diagnostics, `/cache/sccache` auth/Host guards and `/ui` rate limits, AST/comment security hardening, release attestation/version gates, and opt-in Kata release warm pool with ephemeral `GH_TOKEN` injection.

---

## 4. Next: `v0.4.0` — Cedar PEP, Identity, Air-Gapped Pool B, S3/OCI CAS & HA ([`#188`](https://github.com/fike/sumex/issues/188), [`#349`](https://github.com/fike/sumex/issues/349), [`#460`](https://github.com/fike/sumex/issues/460)–[`#462`](https://github.com/fike/sumex/issues/462))

- **Embedded Cedar Runtime PEP (`sumex-policy`):**
  Adopt `cedar-policy` 4.x (pure Rust, Apache-2.0) with typed Rust diff signals, `sumex.cedarschema`, embedded `default-deny.cedar`, and `--policy-dir` (`ValidationMode::Strict`), logging determining `policy_id`s to `audit.jsonl` and `Sumex Policy` Check Runs.
- **Control Plane Identity & RBAC/ABAC:**
  Evolve beyond a single static `--auth-token` to scoped tokens and mTLS / SPIFFE X.509-SVID principals authorizing `/mcp`, `/admin/gc`, `/finops`, `release` pipelines, Pool A vs. Pool B selection, and `SpeculativeMergeQueue` auto-merges.
- **Policy Tooling & Fuzzing:**
  Add `sumex policy check` and `sumex policy eval` CLI subcommands to validate and dry-run `.cedar` bundles before deployment, paired with a dedicated `cargo-fuzz` target for schema/policy evaluation.
- **Air-Gapped Pool B Locked Dependency Pre-Fetching ([`#349`](https://github.com/fike/sumex/issues/349)):**
  Pre-fetch and verify locked dependency archives outside ephemeral Pool B Kata microVMs so air-gapped sandboxes build deterministically with zero runtime internet egress.
- **Pluggable S3/OCI L2 CAS Object Storage ([`#460`](https://github.com/fike/sumex/issues/460)):**
  Offload content-addressed blobs from single-node local PVCs to S3-compatible or OCI object storage to decouple Control Plane storage from local disks.
- **HA Multi-Replica Control Plane with PostgreSQL ([`#461`](https://github.com/fike/sumex/issues/461)):**
  Introduce optional PostgreSQL metadata and distributed poller/scheduler locking on top of S3/OCI L2 CAS for `replicas > 1`, keeping zero-ops SQLite WAL as default.
- **Multi-Node Kubernetes Ergonomics & Dedicated `/cache/sccache` Listener ([`#462`](https://github.com/fike/sumex/issues/462)):**
  Harden multi-node worker deployment ergonomics and isolate `/cache/sccache` onto a dedicated listener with tightened network policies.
- **CI IaC Gate Consolidation (Optional):**
  Evaluate migrating static Kubernetes/Helm/Dockerfile checks from `deploy/policies/*.rego` (`conftest`) into native `uirapia` rules to eliminate external Go/OPA tooling from CI.

---

## 5. Planned: `v0.5.0` — Monorepo Scale, Frontend E2E & Sovereign Runtime Ecosystem

- **Granular Test Impact Analysis (TIA):** Map symbol/file coverage edges across test suites so incremental patches run only impacted test cases rather than full package commands.
- **Warm Browser Pool + DOM/A11y E2E Distiller:** Provision pre-warmed headless browser pools for Playwright/WebDriver E2E tests paired with structured DOM, console, network, and accessibility (`a11y`) failure distillation.
- **Lazy VFS / Sparse Materialization:** Extend `WorkspaceProvider` with `git sparse-checkout` and on-demand FUSE/VFS projection so `>100k`-file monorepos skip full archive extraction and full-tree walks.
- **Experimental IbitusOS Runner (`--runner ibitus`):** Optional backend targeting `IbitusOS` (`quatiara` / `ocad` isolated Cotes) sharing SPIFFE identity and Cedar authorization contracts across OS and CI/CD boundaries.

---

## 6. Target: `v1.0.0` — Production GA, Multi-Forge & Schema Freeze

- **SemVer & Contract Freeze:** Lock `.sumex/pipeline.ts` (`schema_version: "1.0"`), `@sumex/sdk`, `proto/sumex/v1/*`, `sumex-distill` JSON, `sumex.cedarschema`, and MCP/HTTP response contracts under SemVer guarantees.
- **Multi-Forge Outbound Polling (`ForgeProvider`):** Generalize outbound conditional ETag polling beyond GitHub Apps to support GitLab, Forgejo, and Gitea with zero inbound webhooks.
- **GA Release & Supply-Chain Assurance:** Bit-for-bit reproducible release builds (`SOURCE_DATE_EPOCH`), signed SLSA Level 3 provenance + CycloneDX SBOM + OpenVEX, 24-hour multi-PR cluster soak tests, and OpenSSF Best Practices Gold alignment.

---

## 7. Explicit Non-Goals

1. **No Third-Party JavaScript GitHub Marketplace Actions (`uses: ...`):** Sumex will not ship a Node.js or Docker compatibility runtime for arbitrary Marketplace `actions/*` steps. `sumex import-gha` intentionally converts `run:`, `needs:`, `working-directory`, and `schedule.cron` while skipping GHA-specific `uses:` steps in favor of native `VirtualWorkspace`, `EXACT_CAS`, and `ToolchainCacheLayout`.
2. **No Node.js, Bun, Deno, or JVM Requirement on Control Plane/Workers:** Pipeline configs in `.sumex/pipeline.ts` remain confined to in-memory `oxc` transpilation and sandboxed `rquickjs` evaluation (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout).
3. **No Mandatory Public Inbound Webhooks:** GitHub/Forge integration remains strictly outbound via conditional `If-None-Match` ETag `304` polling.
4. **No Shared `ReadWriteMany` (RWX) Cluster Storage:** Remote workers stay shared-nothing over gRPC `FetchBlobs` into isolated per-worker `L1CasStore` caches.
5. **No Proprietary Feature Gating or Copyleft Dependencies:** All Sumex crates, runners, SDKs, Helm charts, and agent packs remain 100% **Apache-2.0** (`deny.toml` enforced).
6. **No Runtime OPA/Rego Daemon or External Policy VM:** Runtime policy evaluation stays embedded in pure Rust (`sumex-policy` signal extractors + statically schema-checked Cedar PEP starting in `v0.4.0`). OPA/Rego (`conftest`) is strictly limited to offline CI infrastructure linting (`deploy/policies/`) and is never embedded in Sumex binaries.

---

## 8. Version Maintenance & Upgrade Policy

- **Supported Releases:** The latest minor release series (`0.3.x` / `main`) receives active bugfixes, security patches, and documentation updates (`SECURITY.md`).
- **In-Place Upgrade:** Re-run `install.sh --version <vX.Y.Z>` or `cargo binstall --git https://github.com/fike/sumex sumex-cli sumex-server` to upgrade cleanly.
- **Additive Schema Evolution:** `.sumex/pipeline.ts` (`schema_version: "1.0"`), distilled diagnostics (`schema_version: "1.0"`), and MCP/HTTP response structures favor backward-compatible additive evolution; breaking changes are documented in [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).
