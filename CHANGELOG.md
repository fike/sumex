# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to Sumex are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- _No unreleased changes yet._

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

[Unreleased]: https://github.com/fike/sumex/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/fike/sumex/releases/tag/v0.1.0
