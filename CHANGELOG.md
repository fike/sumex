# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to Sumex are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Production Helm chart ([deploy/helm/sumex](deploy/helm/sumex)) supporting single-node, hybrid spillover, Pool A warm workers (HPA + KEDA `/cluster/status` autoscaling), Pool B zero-trust Kata `SandboxWarmPool` + RBAC, PVC persistence, Ingress, NetworkPolicy, and JSON Schema validation; plus publish-ready dual ESM/CJS `@sumex/sdk` (`parallel`, `evalStep`, `step`, `definePipeline`) with `sumex-dsl` `evalStep` prelude parity.
- Containerized server & Compose distribution: SHA-pinned multi-stage [deploy/docker/Dockerfile.server](deploy/docker/Dockerfile.server), `.dockerignore`, hardened non-root UID `10001` worker/server images, [deploy/.env.example](deploy/.env.example), and single-node + `--profile distributed` [deploy/docker-compose.yml](deploy/docker-compose.yml) verified by `deploy/scripts/test-docker-compose.sh`.
- Verified release installer ([deploy/scripts/install.sh](deploy/scripts/install.sh)) with mandatory fail-closed SHA-256 verification, consolidated `dist/SHA256SUMS` generation in `package-release.sh`, complete workspace crate metadata, and `cargo-binstall` support for `sumex-cli` and `sumex-server`.
- Multi-tier Kubernetes execution (`--runner cluster` and `--runner hybrid`) with Tier 0 local fast-path, Pool A L1 CAS delta sync + consistent hashing spillover, and Pool B zero-trust Kata Cloud Hypervisor `SandboxWarmPool` integration.
- Live per-step GitHub Check Runs (`queued` -> `in_progress` -> `completed` / `skipped` / `cancelled`) with ANSI-cleaned, secret-redacted expandable console logs from CAS.
- Dogfooded OpenSSF Scorecard gate (`deploy/scripts/run-scorecard.sh`) and RustSec `cargo-audit` step in `.sumex/pipeline.ts` (replacing GitHub Actions workflows), alongside Dependabot ecosystem coverage, `deny.toml` supply-chain policy, SHA-pinned container digests, and governance docs (`SECURITY.md`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `NOTICE`).

### Fixed
- Preserved/normalized trailing newlines in `VirtualWorkspace::materialize` and `sumex run`/`watch` so `unified_diff` patches without a trailing `\n` apply cleanly with `git apply`.
- Migrated YAML workflow import parsing from unmaintained `serde_yaml` to `serde-saphyr` and upgraded `sqlx` to `0.9` to resolve RustSec advisories (`RUSTSEC-2026-0459`, `RUSTSEC-2024-0449`).

### Changed
- Extracted host-specific operational Ansible playbooks into a separate repository (`sumex-ops`) and standardized all GitHub outputs, documentation, and benchmark SVG assets in English.

## [0.1.0] - 2026-12-08

### Added
- Core speculative CI/CD engine (`sumex-core`, `sumex-dsl`, `sumex-runner`, `sumex-distill`, `sumex-policy`, `sumex-server`, `sumex-cli`, and `@sumex/sdk`).
- Embedded `oxc` + `rquickjs` TypeScript pipeline evaluation, SHA-256 CAS + `tree-sitter` Rust/TypeScript AST Early Cutoff, speculative OCC merge queue, and SLSA v1.0 provenance + hash-chained audit logs.
- GitHub App RS256 JWT + outbound `ETag` poller supporting PRs, default-branch CI/CD pushes, release tags, and Checks API inline diff annotations.
