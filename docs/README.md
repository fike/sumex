# Sumex Documentation Hub

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Sumex** is an agent-native speculative CI/CD engine and distributed execution control plane written in Rust (Apache-2.0). Documentation follows the four **Diátaxis** quadrants alongside conceptual onboarding guides, architectural RFCs, and reproducible benchmarks.

## Start Here

- **[From GitHub Actions to Sumex: Core Concepts](./explanation/from-ci-to-sumex.md)** — Maps familiar CI/CD triggers, caches, YAML pipelines, and runners to Sumex's diff-first control plane, `EXACT_CAS`, `AST_EARLY_CUTOFF`, and zero-webhook GitHub polling.
- **[Quickstart: Install, Control Plane & Speculative TUI](./tutorials/quickstart.md)** — Hands-on 4-step walkthrough: install binaries, start `sumex-server`, run an uncommitted diff cold, and observe `0 ms` CAS and AST cache hits live.

## How-To Guides

- **[Dogfood GitHub App CI/CD & AI Agent MCP Setup](./how-to/github-dogfood-agents.md)** — Run self-hosted GitHub CI behind a firewall with zero inbound webhooks via outbound ETag polling, wire MCP clients (`/mcp`), and migrate YAML workflows with `sumex import-gha`.
- **[Docker Compose, Multi-Tier Kubernetes & Helm](./how-to/distributed-kubernetes.md)** — Scale across Docker Compose `--profile distributed` or deploy Helm with Tier 0 local spillover, warm Pool A `L1CasStore` workers, zero-trust Pool B Kata microVMs, and KEDA autoscaling.
- **[Pool B Offline Dependency Caches & Cargo Workspace Hydration](./how-to/kata-offline-cache.md)** — Configure portable `RWX`/`ROX` PVCs, OCI `ImageVolume`s, or internal mirror proxies for air-gapped Pool B Kata sandboxes, plus secondary Cargo workspace hydration (`hydrate-cargo-cache.sh`).
- **[Pre-Release Verification Gate, Scorecard & OpenSSF Checklist](./how-to/release-checklist.md)** — Follow the `v0.2.0` release verification gate, troubleshoot parallel OpenSSF Scorecard API divergence (`run-scorecard.sh --compare-api`), inspect the tag/dispatch macOS smoke workflow, and verify OpenSSF Best Practices (`bestpractices.dev`) criteria.

## Reference

- **[TypeScript Pipeline DSL & `@sumex/sdk`](./reference/pipeline-sdk.md)** — Full schema reference for `PipelineInput`, `StepInput`, `EvalInput`, `ScheduleSpec`, `rquickjs` sandbox bounds, stages, and caching policies.
- **[CLI, Control Plane, Worker & Policy Reference](./reference/cli-server-api.md)** — Exact flags and environment variables for `install.sh`, `sumex`, `sumex-server`, and `sumex-worker`, HTTP/MCP/gRPC endpoints, and `PolicyEngine` rules.
- **[Glossary of Sumex Terms](./reference/glossary.md)** — Alphabetical definitions for Sumex cache tiers, worker pools, sandboxes, and governance guardrails anchored to CI/CD analogies.

## Explanation, Benchmarks & RFCs

- **[Speculative Execution, AST Early Cutoff & Isolation Tiers](./explanation/speculative-engine.md)** — Deep dive into `VirtualWorkspace`, L2 vs. L1 CAS, `tree-sitter` signature pruning, `SpeculativeMergeQueue`, `sumex-distill`, and all six `--runner` backends.
- **[Guardrails, Trust Separation, SecretVault & SLSA Provenance](./explanation/policy-and-security.md)** — How Sumex isolates untrusted diffs and AI coding agent patches through `sumex-dsl`, two-stage `PolicyEngine`, `SecretVault`, SLSA v1.0 JSON provenance, and `audit.jsonl`.
- **[Project Roadmap & Maintenance Policy](./explanation/roadmap.md)** — Short-, medium-, and long-term milestones (`#63`–`#70`, `#73`, TIA, Browser Pool, Lazy VFS), explicit non-goals, and upgrade policy (mirrors root [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md)).
- **[Polyglot Benchmark: Sumex vs GitHub Actions (CharlesCD)](./BENCHMARK-CHARLESCD.md)** — Empirical A/B measurements across 7 parallel jobs (`Go`, `Node/TS`, `Java`, `Kotlin`, and SAST) comparing GitHub Actions against local, hybrid, and Kubernetes Sumex topologies.
- **[RFC-001: Agent-Native Speculative CI/CD Engine](./RFC-001.md)** — Foundational single-host hypotheses, protocols, and initial microVM prototype measurements.
- **[RFC-002: Distributed Workers & Multi-Tier Kubernetes](./RFC-002-DISTRIBUTED-K8S.md)** — Shared-nothing gRPC blob sync, Consistent Hashing with singleflight coalescing, Pool A/B routing, and multi-PR concurrency telemetry.

## Security & Governance

- **[Sumex Threat Model (STRIDE)](./security/threat-model.md)** — Spoofing, tampering, repudiation, information disclosure, denial-of-service, and sandbox-escape vectors mapped to enforced architectural mitigations.
- **[Security Assurance Case & Requirements](./security/assurance-case.md)** — Explicit security guarantees, Tier-0/Pool A vs. Firecracker/Pool B scope boundaries, trust boundaries (`B1–B4`), and `CWE` mitigation evidence.
