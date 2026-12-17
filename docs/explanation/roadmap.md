# Project Roadmap & Maintenance Policy (`2026–2027`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This page mirrors Sumex's canonical root [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md) inside the Diátaxis documentation portal, outlining short-, medium-, and long-term milestones, explicit architectural non-goals, and upgrade policies. All upcoming features and soundness fixes are tracked in English [GitHub Issues](https://github.com/fike/sumex/issues) and [Milestones](https://github.com/fike/sumex/milestones).

For current `v0.2.0` capabilities and boundaries, see [Speculative Execution, AST Early Cutoff & Isolation Tiers](./speculative-engine.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](./policy-and-security.md), and the [Glossary](../reference/glossary.md). For full historical release notes (`v0.1.0` and `v0.2.0`), see [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).

---

## 1. Horizon Overview (`Now / Next / Later`)

| Stage | Focus | Status / Tracking |
| :--- | :--- | :--- |
| **Shipped (`v0.2.0` — Current)** | Sound upstream `AST_EARLY_CUTOFF` (`interface_inputs`), `PolicyEngine` + `Sumex Policy` check separation, OTel / Prometheus `/metrics` / persistent SQLite `/finops`, gRPC mTLS, `sarif` distiller, shell-free `commands` + static `env`, Pool B offline caches, 5 fuzz targets | [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md) |
| **Next (`v0.3.0`)** | Parallel stacked `SpeculativeMergeQueue` batch execution, polyglot `.scm` `tree-sitter` queries + additional test distillers + `max_tokens`, Linux kernel confinement + step `services`, signed SLSA provenance & review synthesis | [`#67`](https://github.com/fike/sumex/issues/67)–[`#70`](https://github.com/fike/sumex/issues/70) |
| **Later (`v0.4.0+`)** | Granular Test Impact Analysis, warm headless browser E2E pool + DOM/A11y distiller, lazy VFS sparse workspace materialization | Architectural Horizon |

---

## 2. Next Milestone (`v0.3.0` — Parallel OCC, Polyglot `.scm`/Distillers, Kernel Isolation & Review Synthesis)

1. **`SpeculativeMergeQueue` Batch Composition & Out-of-Order Promotion ([`#67`](https://github.com/fike/sumex/issues/67)):**
   Wire stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) so compatible PRs validate concurrently; add `PassedWaitingHead` out-of-order promotions, automatic downstream re-speculation on mid-queue ejection, and an opt-in Git/GitHub merge executor for approved `AUTO_MERGE` items.
2. **Polyglot `.scm` `tree-sitter` Query Engine, AST Test Integrity Delta & Remaining Distillers ([`#68`](https://github.com/fike/sumex/issues/68)):**
   Replace static Rust/TS AST visitors with declarative `tree_sitter::Query` (`.scm`) language packs (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`) and on-demand CAS-cached WASM grammars covering Rust, TypeScript/TSX, Python, Go, and Java; compute AST net assertion/suppression deltas in `PolicyEngine`; and extend `sumex-distill` with native `cargo test` panics, Jest/Vitest, JUnit XML/Maven/Gradle, `tree-sitter` enclosing symbols, and an explicit `max_tokens` budget *(SARIF 2.1.0, honored `max_diagnostics`, and `--policy-sensitive-path-prefix` shipped in `v0.2.0`)*.
3. **Linux Kernel Isolation for Local/Overlay Runners & Declarative Step `services` ([`#69`](https://github.com/fike/sumex/issues/69)):**
   Enforce Linux user/PID/mount/net namespaces, Landlock FS confinement, `seccomp-bpf` filtering, and `cgroups v2` `vcpus`/`memory_mb` caps inside `OverlayIsolatedRunner` (with graceful degradation on restricted kernels); add declarative `services: [...]` to `@sumex/sdk` for ephemeral HTTP/SSE fault-injection sidecars and `< 50 ms` Copy-on-Write ephemeral PostgreSQL/Redis databases.
4. **Asynchronous Human Review Synthesis ([`#70`](https://github.com/fike/sumex/issues/70)):**
   Publish Semantic AST Diffs (public API changes vs. internal body edits), numeric `blast_radius_score`, `eval_verdicts`, and Uirapia SARIF/SSVC AppSec summaries in GitHub Check Runs and PR evidence comments; add optional DSSE / keyless Sigstore Cosign signing for SLSA v1.0 provenance on `post_merge` and `release` runs.

---

## 3. Later Horizon (`v0.4.0+` — Sub-Test Precision, Frontend E2E & Mega-Monorepo Scale)

- **Granular Test Impact Analysis (TIA):** Map symbol/file coverage edges across test suites so incremental patches run only impacted test cases rather than full package commands.
- **Warm Browser Pool + DOM/A11y E2E Distiller:** Provision pre-warmed headless browser pools for frontend/E2E tests paired with structured DOM, console, network, and accessibility (`a11y`) failure distillation.
- **Lazy VFS / Sparse Materialization:** Extend workspace caching with `git sparse-checkout` and on-demand FUSE/VFS projection so `>100k`-file monorepos skip full archive extraction and full-tree walks.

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
