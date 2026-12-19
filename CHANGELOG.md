# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to Sumex are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Breaking Change — Secure-by-Default Listeners (`sumex-server`, `sumex-worker`):** Default bind addresses changed from `0.0.0.0` to `127.0.0.1` (`127.0.0.1:50051`, `127.0.0.1:8080`, `127.0.0.1:50052`). Non-loopback binds now fail closed at startup unless `--auth-token` / `SUMEX_AUTH_TOKEN` (or gRPC mTLS for gRPC-only listeners) is configured, or `--allow-unauthenticated` / `SUMEX_ALLOW_UNAUTHENTICATED=true` is explicitly passed for development. Startup also warns when secret flags are passed via CLI argv (`#200`).

## [0.2.0] - 2026-12-17

### Added

- **Sound AST Early Cutoff & Polyglot Interface Extraction (`sumex-core`, `@sumex/sdk`):** Strictly separated self-step `inputs` (always SHA-256 exact-byte hashed) from upstream `depends_on` / `interface_inputs` public API signatures, switched `.tsx` parsing to `LANGUAGE_TSX`, and expanded Rust (`impl Trait for Type`, `pub use`, `pub static`, `pub union`, exported macros) and TypeScript (`class` methods/properties, exported arrows, `export default`/re-exports) extraction (`#63`, `#129`, `#177`).
- **OpenTelemetry SDK & Persistent Agentic FinOps (`sumex-server`, `sumex-core`):** Wired `opentelemetry_sdk::metrics::SdkMeterProvider` with `--otlp-endpoint`, Prometheus text endpoint `GET /metrics`, persistent SQLite `runs` columns (`provenance_cas_hash`, `eval_verdicts`, session convergence/abandonment, tokens saved, compute vCPU-ms), HTTP `GET /finops`, and MCP tool `get_finops` (`#65`, `#149`).
- **Shell-Free Multi-Command & Static `env` + Expanded Toolchain Caches (`sumex-dsl`, `sumex-core`, `sumex-runner`, `@sumex/sdk`):** Added sequential `commands: string[][]` execution and declarative static `env: Record<string, string>` blocking secret/`LD_*`/`DYLD_*` variables, plus Bun (`BUN_INSTALL_CACHE_DIR`), `uv` (`UV_CACHE_DIR`), pip (`PIP_CACHE_DIR`), and Playwright (`PLAYWRIGHT_BROWSERS_PATH`) directories in `ToolchainCacheLayout` (`#73`, `#148`).
- **SARIF 2.1.0 Distiller & Inline Annotation Alignment (`sumex-distill`, `sumex-server`, `@sumex/sdk`):** Added `DistillerKind::Sarif`, exit-`0` compiler warning distillation, and `step.workdir` prefixing on inline GitHub Checks annotations (`#145`).
- **gRPC TLS/mTLS, Multi-Flavor Images & Helm Monitoring/Backups (`sumex-server`, `sumex-cli`, `deploy/`):** Added `--grpc-tls-cert`/`--grpc-tls-key`/`--grpc-ca-cert`/`--grpc-tls-domain`, cached multi-flavor Dockerfiles (`runtime-rust`, `runtime-polyglot`), Helm `ServiceMonitor`, SQLite/`audit.jsonl` backup `CronJob`, and multi-arch OCI release publishing (`.github/workflows/release-containers.yml`) (`#123`, `#150`).
- **Pool B Offline Caches & RustSec Hydration (`deploy/`):** Added `kataPool.offlineCache` (`existingClaim` / OCI `imageVolume`), multi-workspace Cargo hydration (`deploy/scripts/hydrate-cargo-cache.sh --with-advisory-db`), and offline RustSec verification (`./deploy/scripts/audit-rustsec.sh`) (`#143`, `#158`).
- **Infrastructure Policies, Fuzzing & Security Test Matrices (`crates/`, `fuzz/`, `deploy/policies/`):** Added OPA/Rego Conftest, Hadolint, Trivy, and Helm unit test gates (`#121`, `#163`); 5 `cargo-fuzz` targets plus auth, protocol, resilience, and `proptest` suites (`#162`); `cap-std` workspace confinement and workspace Clippy deny lints (`#153`).
- **Governance, Scorecard Divergence & Agent Harness (`AGENTS.md`, `integrations/agent-pack`, `deploy/`):** Added distributable `sumex init --agents` Agent Pack & deterministic `sync-agents.sh` (`#59`, `#60`), OpenSSF Gold governance & Scorecard `--compare-api` divergence validation (`#83`, `#146`, `#169`), and Linux CLI cross-build verification (`deploy/scripts/cross-build.sh`, `test-cross-build.sh`, `#179`/`#180`).

### Changed

- **Decoupled GitHub Governance Check:** Separated `Sumex Policy` Check Run (with Commit Status fallback) from technical `Sumex CI` execution checks so branch protection never deadlocks human review (`#161`).
- **Remote Worker Materialization & Cluster Scheduling:** Added `StepManifestFilter` (`step.inputs`, lockfiles, `workdir`), hardlink/reflink `L1CasStore` materialization, `base_commit` index caching (`WorkspaceProvider`), FIFO queue waiting when Pool A slots are busy, and configurable queue/no-worker/claim timeouts (`#66`, `#133`, `#147`, `#152`, `#159`).
- **Pipeline & Workflow Optimization:** Scoped mutation test `interface_inputs` (scoped `EXACT_CAS` inheritance), 3-way sharded `sumex-core` mutation testing, added `run-mutants-diff.sh`, made `evalStep.depends_on` optional across SDK and server, and scoped `.github/workflows/macos-smoke.yml` to `v*` tags and `workflow_dispatch` (`#127`, `#168`/`#177`, `#180`).
- **Release & Documentation Zero-Drift (`v0.2.0`):** Removed unpinned external CDN script loading in `site/scripts/main.js`, aligned landing page, Diátaxis docs, canonical `AGENTS.md`/`agent-pack` harness, Helm/K8s manifests, SDK, and workspace crates to `0.2.0` (`#170`).

### Fixed

- **Policy Parity, `watch` & MCP Protocol Compliance:** Closed GitHub PR diff and `extra_files` policy bypasses, exempted Rust `.expect()` in `RUST_ASSERT_RE`, masked strings/comments in Test Integrity Delta, added SHA-256 + `.gitignore`-aware untracked tracking in `sumex watch`/`run`, enforced MCP `2025-03-26` + `FileDelta.mode` + `max_diagnostics`, and switched `/healthz` and `serverInfo.version` to `CARGO_PKG_VERSION` (`#64`, `#134`, `#137`, `#144`, `#156`, `#165`/`#172`).
- **Engine Cache Soundness, GitHub Poller & Runners:** Prevented failed steps from poisoning `EXACT_CAS`, restored `step.outputs` cleanly, preserved relative Git symlinks (`120000`) on workers, added `tini` zombie reaping and `cgroups`/PGID/timeout hardening, advanced Git mirror `HEAD` and handled GitHub 422/Link pagination/previews, and fixed `EvalClient` UTF-8 truncation + SSRF redirect guards (`#85`, `#87`, `#99`, `#128`, `#130`, `#138`, `#140`, `#141`, `#142`, `#167`/`#175`, `#168`/`#177`).
- **Release Workflows & Dependencies:** Fixed GHCR lowercase `v`-tags, Cosign registry login, `ServiceMonitor` label matching, Kata/Pool-A mTLS & `NetworkPolicy` egress, macOS shell portability, and updated `rcgen` `0.14` plus workspace dependencies (`#166`/`#171`, `#169`/`#174`, `#178`).

### Security

- **Authentication & Secret Containment:** Required Bearer `--auth-token` across all non-`/healthz` HTTP routes and all 3 gRPC services (`ControlPlane`, `WorkerRegistryService`, `WorkerNodeService`), verified `CasStore::get_blob` SHA-256 digests (`#124`), isolated untrusted fork PRs with `GIT_ASKPASS`, and blocked secret/`LD_*`/`DYLD_*` env injections (`#135`).
- **Binary-Patch & Symlink Escape Defense:** Enforced strict workspace containment across `core`, `distill`, `runner`, `server`, and `cli`, rejecting `GIT binary patch` payloads and symlink escapes (`#125`, `#164`/`#173`, `#176`).

## [0.1.0] - 2026-12-11

Initial public open-source release of Sumex — a speculative, AST-aware CI/CD engine and distributed execution control plane.

### Added

- **Core Speculative Engine (`sumex-core`)**: Content-addressable storage (CAS), speculative optimistic concurrency control (OCC) merge queue, DAG scheduler with early cutoff, and virtual workspace materialization with clean unified-diff handling.
- **TypeScript Pipeline DSL & SDK (`sumex-dsl`, `@sumex/sdk`)**: Zero-Node runtime evaluation via embedded `oxc` + `rquickjs` and publish-ready dual ESM/CJS `@sumex/sdk` (`definePipeline`, `step`, `evalStep`, `parallel`) with prelude parity.
- **AST Early Cutoff & Distillation (`sumex-core`, `sumex-distill`)**: `tree-sitter`-based Rust and TypeScript public-signature hashing in `sumex-core` to skip unaffected downstream pipeline stages, paired with structured diagnostic distillation (`cargo`, `tsc`, `pytest`, `go`, generic) and OpenAI-compatible LLM evals in `sumex-distill`.
- **Multi-Tier Execution & Runners (`sumex-runner`, `sumex-server`)**:
  - Tier 0 local fast-path execution and distributed `--runner cluster` / `--runner hybrid` spillover.
  - Pool A warm workers with L1 CAS delta sync, consistent hashing, and autoscaling readiness.
  - Pool B zero-trust isolation with Kata / Cloud Hypervisor `SandboxWarmPool` integration.
  - Live per-step GitHub Check Runs (`queued` -> `in_progress` -> `completed` / `skipped` / `cancelled`) with ANSI-cleaned, secret-redacted logs from CAS.
- **Control Plane, MCP & CLI (`sumex-cli`, `sumex-server`)**: GitHub App RS256 JWT authentication with outbound `ETag` polling (PRs, default-branch CI/CD pushes, release tags), inline diff annotations, CLI (`init`, `run`, `watch`, `status`, `import-gha`), and MCP server capabilities.
- **Security, Provenance & Supply Chain (`sumex-policy`)**: Deterministic policy guardrails, SLSA v1.0 provenance generation, hash-chained audit logs, `deny.toml` supply-chain rules, `rustsec` auditing, SAST integration, and OpenSSF Scorecard gating.
- **Distribution & Deployment (`deploy/`)**:
  - Verified release installer (`deploy/scripts/install.sh`) with mandatory fail-closed SHA-256 checksums (`SHA256SUMS`) and `cargo-binstall` metadata for `sumex-cli` and `sumex-server`.
  - Hardened non-root multi-stage container builds (`Dockerfile.server`), `.env.example`, and single-node + `--profile distributed` Compose stack.
  - Production Helm chart (`deploy/helm/sumex`) supporting single-node, hybrid spillover, Pool A HPA + KEDA autoscaling, Pool B Kata `SandboxWarmPool` + RBAC, PVC persistence, Ingress, NetworkPolicy, and values JSON Schema validation.
- **Project Governance & Licensing**: Canonical Apache-2.0 `LICENSE`, `NOTICE`, `SECURITY.md`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, and `CONTRIBUTING.md` (atomic DCO-signed commit guidelines).

[Unreleased]: https://github.com/fike/sumex/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/fike/sumex/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/fike/sumex/releases/tag/v0.1.0
