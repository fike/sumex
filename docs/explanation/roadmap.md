# Project Roadmap to `v1.0.0` & Maintenance Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

This page mirrors Sumex's canonical root [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md) inside the Diátaxis documentation portal, outlining Sumex's milestone roadmap through `v1.0.0`, explicit architectural non-goals, and upgrade policies. All upcoming features and soundness fixes are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For current `v0.2.0` capabilities and boundaries, see [Speculative Engine, Virtual Workspaces & Hermetic DSL](./speculative-engine.md), [Caching, AST Early Cutoff & Shared-Nothing Sync](./caching-and-ast-cutoff.md), [Execution Tiers, Worker Pools & MicroVM Isolation](./isolation-and-execution-tiers.md), [AI Coding Agents, MCP, Distillation & FinOps](./agent-workflows-distillation-finops.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](./policy-and-security.md), [RFC-001](../RFC-001.md), [RFC-002](../RFC-002-DISTRIBUTED-K8S.md), and the [Glossary](../reference/glossary.md). For full historical release notes (`v0.1.0` and `v0.2.0`), see [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).

---

## 1. Horizon Overview (`v0.2.0` -> `v1.0.0`)

| Stage | Focus | Status / Tracking |
| :--- | :--- | :--- |
| **Shipped (`v0.2.0` — Current)** | Sound upstream `AST_EARLY_CUTOFF` (`interface_inputs`), `PolicyEngine` + `Sumex Policy` check separation, OTel / Prometheus `/metrics` / persistent SQLite `/finops`, gRPC mTLS, `sarif` distiller, shell-free `commands` + static `env`, Pool B offline caches, 5 fuzz targets | [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md) |
| **Next (`v0.3.0`)** | Parallel stacked `SpeculativeMergeQueue` batch execution, polyglot `.scm` `tree-sitter` queries + AST Test Integrity Delta + remaining distillers & `max_tokens`, Linux kernel confinement + step `services` (`molock` + CoW DBs), signed SLSA provenance & async review synthesis *(implemented on `main`, awaiting release cut)* | [`#67`](https://github.com/fike/sumex/issues/67)–[`#70`](https://github.com/fike/sumex/issues/70), [`#259`](https://github.com/fike/sumex/issues/259) |
| **Planned (`v0.4.0`)** | Embedded **Cedar Runtime PEP (`cedar-policy` 4.x)** in `sumex-policy` (`sumex.cedarschema`, `default-deny.cedar`, `--policy-dir`), RBAC/ABAC & SPIFFE/mTLS control-plane identity, **async MCP tasks / progress notifications & `cancel_run`**, `sumex policy check\|eval` CLI + fuzz target, and optional CI IaC consolidation into `uirapia` | [`#188`](https://github.com/fike/sumex/issues/188) |
| **Planned (`v0.5.0`)** | **Pluggable S3/OCI L2 CAS object storage**, Granular Test Impact Analysis (TIA), warm headless browser pool + DOM/A11y E2E distiller, lazy VFS sparse workspace materialization (`>100k`-file monorepos), and experimental `--runner ibitus` (`IbitusOS` integration) | Monorepo Scale, E2E & Ecosystem |
| **Target (`v1.0.0` — GA)** | SemVer & schema freeze, pluggable **HA Control Plane metadata & coordination** (PostgreSQL for `replicas > 1`, building on `v0.5.0` S3/OCI L2 CAS while keeping SQLite default), pluggable `ForgeProvider` (GitLab / Forgejo / Gitea), reproducible builds (`SOURCE_DATE_EPOCH`), signed SLSA L3 + SBOM/VEX, 24h soak & OpenSSF Gold | Production GA & Stability Freeze |

---

## 2. Next: `v0.3.0` — Parallel Execution, Polyglot Intelligence & Hermetic Sandboxing (`#67`–`#70`, Implemented on `main`)

1. **`SpeculativeMergeQueue` Batch Composition & Out-of-Order Promotion ([`#67`](https://github.com/fike/sumex/issues/67) — Implemented on `main` for gRPC/MCP; Poller stacking in [`#303`](https://github.com/fike/sumex/issues/303)):**
   Wires stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack` so compatible patches validate concurrently, with `PassedWaitingHead` out-of-order promotions, automatic downstream re-speculation on mid-queue ejection, and an opt-in Git/GitHub merge executor (`--auto-merge-mode`) re-evaluating combined `PolicyEngine` rules.
2. **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Remaining Distillers ([`#68`](https://github.com/fike/sumex/issues/68) — Implemented on `main`):**
   Adds declarative `tree_sitter::Query` (`.scm`) language packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`; retaining `RustCollector`/`TsCollector` alongside `.scm` queries for `public_api`) and library-level CAS-cached WASM grammars (`CasGrammarCache` under `wasm-grammars`) covering Rust, TypeScript/TSX, Python, Go, and Java; upgrades hunk net-delta checks to full AST Test Integrity Delta; and extends `sumex-distill` with the `DiagnosticParser` registry, native `cargo test` panics, Jest/Vitest, JUnit XML/Maven/Gradle/`javac`, `tree-sitter` enclosing symbols, `50`/step stored diagnostics, and an explicit `max_tokens` budget *(SARIF 2.1.0, honored `max_diagnostics`, `--policy-sensitive-path-prefix`, hunk net-delta with string/comment masking & Rust `.expect()` exemption, and UTF-8-safe `EvalClient` shipped in `v0.2.0`)*.
3. **Linux Kernel Isolation for Local/Overlay Runners & Declarative Step `services` ([`#69`](https://github.com/fike/sumex/issues/69) — Implemented on `main`):**
   Enforces Linux user/PID/mount/optional net namespaces, Landlock FS confinement, `seccomp-bpf` filtering (including x32 ABI blocking), and `cgroups v2` `vcpus`/`memory_mb` caps inside `LocalIsolatedRunner`/`OverlayIsolatedRunner` (with graceful degradation in `best-effort` mode and fail-closed `strict` mode); adds declarative `services: [...]` to `@sumex/sdk` and `StepSpec` for ephemeral `molock` mock HTTP/SSE fault-injection sidecars and `< 50 ms` Copy-on-Write ephemeral PostgreSQL/Redis databases.
4. **Asynchronous Human Review Synthesis & Signed SLSA Provenance ([`#70`](https://github.com/fike/sumex/issues/70) — Implemented on `main`):**
   Publishes Semantic AST Diffs (public API changes vs. internal body edits), capped `eval_verdicts`, `Blast Radius Contributors`, and aggregated Uirapia SARIF/SSVC (Stakeholder-Specific Vulnerability Categorization) AppSec summaries in GitHub Check Runs and PR evidence comments; adds optional DSSE / Cosign signing (Rekor v2 + TSA failover) for SLSA v1.0 provenance on `post_merge` and `release` runs *(numeric `blast_radius_score` on `Sumex Policy` Check Runs and `SarifSecurityMetadata` shipped in `v0.2.0`)*.

---

## 3. Planned: `v0.4.0` — Cedar Runtime PEP, Identity & Policy-as-Code ([`#188`](https://github.com/fike/sumex/issues/188))

- **Embedded Cedar Runtime PEP (`sumex-policy`):**
  Adopt `cedar-policy` 4.x (pure Rust, Apache-2.0, zero `sumex-cli` binary bloat since `sumex-cli` does not depend on `sumex-policy`), sharing the default-deny, strict-schema PEP architecture proven in `IbitusOS` (`quatiara`). Rust signal extractors (`sumex-policy` / `sumex-core`) continue computing deterministic diff signals (`has_secret_leak`, `touches_sumex_dir`, `assertions_removed`, `blast_radius_milli: Long`, `public_api_breaking`, `sarif_critical_count`), while `sumex.cedarschema`, embedded `default-deny.cedar`, and operator `--policy-dir` rules (`ValidationMode::Strict`) drive allow/review/deny decisions and log exact determining `policy_id`s to `audit.jsonl` and `Sumex Policy` Check Runs.
- **Control Plane Identity & RBAC/ABAC:**
  Evolve beyond a single static `--auth-token` to scoped tokens and mTLS / SPIFFE X.509-SVID principals authorizing `/mcp`, `/admin/gc`, `/finops`, `release` pipelines, Pool A vs. Pool B selection, and `SpeculativeMergeQueue` auto-merges.
- **Async MCP Tasks, Progress Streaming & Cancellation:**
  Add non-blocking patch submission (`wait_for_completion: false` / MCP progress notifications) and `cancel_run` over `/mcp`—reusing existing SSE `/runs/{run_id}/events` and gRPC cancellation so long cold builds, mutation suites, and E2E runs never trigger MCP client timeouts.
- **Policy Tooling & Fuzzing:**
  Add `sumex policy check` and `sumex policy eval` CLI subcommands to validate and dry-run `.cedar` bundles against sample patches before deployment, paired with a dedicated `cargo-fuzz` target for schema/policy evaluation.
- **CI IaC Gate Consolidation (Optional):**
  Evaluate migrating static Kubernetes/Helm/Dockerfile checks from `deploy/policies/*.rego` (`conftest`, following the Trivy-to-Uirapia migration) into native `uirapia` rules to eliminate external Go/OPA tooling from CI without altering runtime boundaries.

---

## 4. Planned: `v0.5.0` — Monorepo Scale, Frontend E2E & Sovereign Runtime Ecosystem

- **Pluggable S3/OCI L2 CAS Object Storage:** Offload content-addressed blobs from single-node local PVCs to S3-compatible or OCI object storage ahead of full HA Control Plane clustering.
- **Granular Test Impact Analysis (TIA):** Map symbol/file coverage edges across test suites so incremental patches run only impacted test cases rather than full package commands.
- **Warm Browser Pool + DOM/A11y E2E Distiller:** Provision pre-warmed headless browser pools for Playwright/WebDriver E2E tests paired with structured DOM, console, network, and accessibility (`a11y`) failure distillation.
- **Lazy VFS / Sparse Materialization:** Extend `WorkspaceProvider` with `git sparse-checkout` and on-demand FUSE/VFS projection so `>100k`-file monorepos skip full archive extraction and full-tree walks.
- **Experimental IbitusOS Runner (`--runner ibitus`):** Optional backend targeting `IbitusOS` (`quatiara` / `ocad` isolated Cotes) sharing SPIFFE identity and Cedar authorization contracts across OS and CI/CD boundaries.

---

## 5. Target: `v1.0.0` — Production GA, HA Control Plane & Schema Freeze

- **SemVer & Contract Freeze:** Lock `.sumex/pipeline.ts` (`schema_version: "1.0"`), `@sumex/sdk`, `proto/sumex/v1/*`, `sumex-distill` JSON, `sumex.cedarschema`, and MCP/HTTP response contracts under SemVer guarantees.
- **HA Control Plane Metadata & Coordination (PostgreSQL):** Introduce optional PostgreSQL metadata + distributed poller/scheduler locking on top of `v0.5.0` S3/OCI L2 CAS to enable multi-replica Control Plane deployments (`replicas > 1`), while preserving zero-ops SQLite WAL as default.
- **Multi-Forge Outbound Polling (`ForgeProvider`):** Generalize outbound conditional ETag polling beyond GitHub Apps to support GitLab, Forgejo, and Gitea with zero inbound webhooks.
- **GA Release & Supply-Chain Assurance:** Bit-for-bit reproducible release builds (`SOURCE_DATE_EPOCH`), signed SLSA Level 3 provenance + CycloneDX SBOM + OpenVEX, 24-hour multi-PR cluster soak tests, and OpenSSF Best Practices Gold alignment.

---

## 6. Explicit Non-Goals

1. **No Third-Party JavaScript GitHub Marketplace Actions (`uses: ...`):** Sumex will not ship a Node.js or Docker compatibility runtime for arbitrary Marketplace `actions/*` steps. `sumex import-gha` intentionally converts `run:`, `needs:`, `working-directory`, and `schedule.cron` while skipping GHA-specific `uses:` steps in favor of native `VirtualWorkspace`, `EXACT_CAS`, and `ToolchainCacheLayout`.
2. **No Node.js, Bun, Deno, or JVM Requirement on Control Plane/Workers:** Pipeline configs in `.sumex/pipeline.ts` remain confined to in-memory `oxc` transpilation and sandboxed `rquickjs` evaluation (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout).
3. **No Mandatory Public Inbound Webhooks:** GitHub/Forge integration remains strictly outbound via conditional `If-None-Match` ETag `304` polling.
4. **No Shared `ReadWriteMany` (RWX) Cluster Storage:** Remote workers stay shared-nothing over gRPC `FetchBlobs` into isolated per-worker `L1CasStore` caches.
5. **No Proprietary Feature Gating or Copyleft Dependencies:** All Sumex crates, runners, SDKs, Helm charts, and agent packs remain 100% **Apache-2.0** (`deny.toml` enforced).
6. **No Runtime OPA/Rego Daemon or External Policy VM:** Runtime policy evaluation stays embedded in pure Rust (`sumex-policy` signal extractors + statically schema-checked Cedar PEP starting in `v0.4.0`). OPA/Rego (`conftest`) is strictly limited to offline CI infrastructure linting (`deploy/policies/`) and is never embedded in Sumex binaries.

---

## 7. Version Maintenance & Upgrade Policy

- **Supported Releases:** The latest minor release series (`0.2.x` / `main`) receives active bugfixes, security patches, and documentation updates (`SECURITY.md`).
- **In-Place Upgrade:** Re-run `install.sh --version <vX.Y.Z>` or `cargo binstall sumex-cli sumex-server` to upgrade cleanly.
- **Additive Schema Evolution:** `.sumex/pipeline.ts` (`schema_version: "1.0"`), distilled diagnostics (`schema_version: "1.0"`), and MCP/HTTP response structures favor backward-compatible additive evolution; breaking changes are documented in [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).
