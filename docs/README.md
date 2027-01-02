# Sumex Documentation Hub

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Sumex** is an agent-native speculative CI/CD engine and distributed execution control plane written in Rust (Apache-2.0). Documentation follows the four **Diátaxis** quadrants alongside a progressive **5-chapter architectural spine**, reproducible benchmarks, and historical RFCs.

> [!TIP]
> **New to Sumex? Suggested Reading Order:** Start with [From GitHub Actions to Sumex (~5 min)](./explanation/from-ci-to-sumex.md) -> [Why Speculative CI/CD, DAGs, TypeScript, CAS, ASTs & MicroVMs (~7 min)](./explanation/why-these-technologies.md) -> [Quickstart Tutorial (~10 min)](./tutorials/quickstart.md), then dive into any chapter of the 5-part Architecture Spine or How-To Guides.

## What Is Speculative CI/CD?

Traditional CI is **reactive**: checks run only *after* `git commit` and `push`, forcing `10–22 s` cloud VM boots, noisy `"fixup"` commits, bloated logs, and serialized `O(N * T)` merge queues. Inspired by CPU speculative execution and **Optimistic Concurrency Control (OCC)**, Sumex executes your pipeline against a disposable **hypothetical state** (*"what if this uncommitted diff or stacked PR batch were already merged?"*)—keeping verified results and cache entries if it passes, or discarding the temporary tree with zero Git side effects if it fails—across two loops:

1. **Loop 1 — Pre-Commit & AI Agent Speculation (`v0.2.0`):** `sumex run`, `sumex watch`, and MCP `submit_patch` validate uncommitted diffs and untracked files in an isolated copy of the repo—with **zero Git commits or working-tree mutations**.
2. **Loop 2 — Parallel Merge Queue (`v0.2.0`, opt-in):** Opt-in `--github-speculative-queue` or MCP `speculative_queue: true` tests non-conflicting stacked batches (`[P1]`, `[P1+P2]`, ...) concurrently and supports opt-in `--auto-merge-mode`. *(Internals and trust rules: [Speculative Engine](./explanation/speculative-engine.md).)*

![Why Speculative CI/CD: Pre-Commit Patch Speculation and OCC Merge Queue](./assets/diagram-speculative-cicd.svg)

Read the full first-principles breakdown in [Why Speculative CI/CD and How Sumex Implements It](./explanation/why-these-technologies.md#1-why-speculative-cicd-and-how-sumex-implements-it).

## What Sumex Ships in `v0.3.0` (Conceptual Overview)

`v0.3.0` evolves Sumex from a fast speculative engine into a hardened, operable CI/CD control plane ready for continuous self-hosted use. Five pillars unify its security, resilience, and day-2 ergonomics:

| Pillar | Why It Matters in Practice | Where to Read More |
| :--- | :--- | :--- |
| **Anti-Reward-Hacking & Trust Boundaries** | Per-function AST *Test Integrity Delta* stops cross-hunk pooling and pure-rename test disabling; `/cache/sccache`, `/ui`, Helm `NetworkPolicy`, and sticky comments fail closed. | [Guardrails & Provenance](./explanation/policy-and-security.md) |
| **Dual MicroVM Pools (PR vs. Release)** | Untrusted PR microVMs (`sumex-kata-pool`) stay air-gapped and credential-free; authoritative releases opt into `--k8s-release-warm-pool` with ephemeral single-repo `GH_TOKEN`s. | [Execution Tiers](./explanation/isolation-and-execution-tiers.md) |
| **Resilience & Honest Diagnostics** | Nested-PGID teardown, partial timeout output plus redacted `/proc` snapshots, explicit `OOMKilled` reporting, bounded Pool A failover, and honest breaker counts prevent silent hangs. | [Execution Tiers](./explanation/isolation-and-execution-tiers.md) |
| **Bounded Storage & Fast Scans** | Separate `compiler_cache` and L2 CAS LRU byte quotas, debounced 95% watermark GC, conditional eviction, and SQLite `journal_size_limit` keep disks bounded under bursts. | [Caching & AST Cutoff](./explanation/caching-and-ast-cutoff.md) |
| **Day-2 Operability & Zero-Shell DX** | Versioned `--config` TOML (no plaintext secrets), the WCAG 2.1 AA 8-tab `/ui` Run Inspector, and zero-shell `sumex import-gha` streamline daily operations. | [Agents, MCP & `/ui`](./explanation/agent-workflows-distillation-finops.md) · [CLI & API Reference](./reference/cli-server-api.md) |

## Choose Your Path

| I want to... | Start With |
| :--- | :--- |
| Speed up local pre-commit tests across any language | [Core Concepts](./explanation/from-ci-to-sumex.md) -> [Quickstart Tutorial](./tutorials/quickstart.md) |
| Understand *why* Sumex uses Speculative CI/CD, DAGs, TypeScript, CAS, ASTs & MicroVMs | [Why These Technologies](./explanation/why-these-technologies.md) |
| Skip unchanged steps in `0 ms` and avoid `git clone` on remote workers (`EXACT_CAS`, AST, `L1 CAS`) | [Caching, AST Early Cutoff & Shared-Nothing Sync](./explanation/caching-and-ast-cutoff.md) |
| Pick the right sandbox: laptop, containers, or hardware MicroVMs (`local`, `overlay`, `firecracker`, Pool A/B) | [Execution Tiers, Worker Pools & MicroVM Isolation](./explanation/isolation-and-execution-tiers.md) |
| Connect AI coding agents, shrink failure logs, and track compute/token savings (`MCP`, `sumex-distill`, `evalStep`, FinOps) | [AI Coding Agents, MCP, Distillation & FinOps](./explanation/agent-workflows-distillation-finops.md) |
| Wire Claude Code, Cursor, VS Code, or Copilot to verify agent patches over MCP | [AI Agent MCP & GitHub App Setup](./how-to/github-dogfood-agents.md) · [Agent Pack README](https://github.com/fike/sumex/blob/main/integrations/agent-pack/README.md) |
| Replace GitHub Actions on PRs with zero inbound firewall ports or webhooks | [Self-Hosted GitHub App CI/CD](./how-to/github-dogfood-agents.md) · [Pipeline DSL & `@sumex/sdk`](./reference/pipeline-sdk.md) |
| Deploy warm worker pools or air-gapped Kata MicroVMs on Docker or Kubernetes | [Docker Compose, Multi-Tier Kubernetes & Helm](./how-to/distributed-kubernetes.md) -> [Pool B Offline Caches](./how-to/kata-offline-cache.md) |

## Start Here

- **[From GitHub Actions to Sumex: Core Concepts](./explanation/from-ci-to-sumex.md)** *(Explanation, ~5 min)* — Plain-English decoder mapping GitHub Actions, GitLab CI, and Tekton concepts to Sumex triggers, caching layers, runners, and terminology.
- **[Why Speculative CI/CD, DAGs, TypeScript, CAS, ASTs & MicroVMs](./explanation/why-these-technologies.md)** *(Explanation, ~7 min)* — First-principles guide explaining *why* and *how* Sumex implements Speculative CI/CD (`v0.2.0`: Loop 1 + Loop 2 `#67`/`#303`), DAG waves, sandboxed TypeScript (`oxc` + `rquickjs`), Content-Addressed Storage (`CAS`), `tree-sitter` AST caching, risk-tiered microVMs, and lesser-known systems primitives.
- **[Quickstart: Install, Control Plane & Speculative TUI](./tutorials/quickstart.md)** *(Tutorial, ~10 min)* — Hands-on 4-step walkthrough: install binaries, start `sumex-server`, run an uncommitted diff cold, and observe `0 ms` CAS and AST cache hits live.

## Core Concepts & Architecture (5-Chapter Spine)

1. **[Speculative Engine, Virtual Workspaces & Hermetic DSL](./explanation/speculative-engine.md)** — How Sumex extracts `VirtualWorkspace` snapshots, evaluates TypeScript DAGs inside `oxc` + `rquickjs`, and tracks `SpeculativeMergeQueue` state.
2. **[Caching, AST Early Cutoff & Shared-Nothing Sync](./explanation/caching-and-ast-cutoff.md)** — Deep dive into `EXACT_CAS`, sound `tree-sitter` `AST_EARLY_CUTOFF` (`inputs` vs. `interface_inputs`), `L1CasStore` delta sync, and `ToolchainCacheLayout`.
3. **[Execution Tiers, Worker Pools & MicroVM Isolation](./explanation/isolation-and-execution-tiers.md)** — Decodes `Tier 0`, `Pool A`, `Pool B`, and `Model C`; covers `local`, `overlay`, `firecracker`, `ConsistentHashRing`, `SandboxWarmPool` Kata microVMs, and silent-fallback boundaries.
4. **[AI Coding Agents, MCP, Diagnostic Distillation & FinOps](./explanation/agent-workflows-distillation-finops.md)** — Streamable HTTP/SSE `/mcp` workflow, per-language `sumex-distill` parsers, `evalStep` LLM-as-a-Judge gates, and `/finops` / `/metrics` telemetry.
5. **[Guardrails, Trust Separation, SecretVault & SLSA Provenance](./explanation/policy-and-security.md)** — Two-stage `PolicyEngine`, unconditional `.sumex/` trust separation, *Test Integrity Delta*, Blast Radius, redaction-only `SecretVault`, SLSA v1.0 / DSSE / Cosign provenance, and `audit.jsonl`.

## How-To Guides

- **[Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](./how-to/github-dogfood-agents.md)** — Run self-hosted GitHub CI behind a firewall with zero inbound webhooks via outbound ETag polling, wire MCP clients (`/mcp`), and migrate YAML workflows with `sumex import-gha`.
- **[Docker Compose, Multi-Tier Kubernetes & Helm](./how-to/distributed-kubernetes.md)** — Scale across Docker Compose `--profile distributed` or deploy Helm with Tier 0 local spillover, warm Pool A workers (`L1 CAS`), zero-trust Pool B Kata microVMs, and KEDA autoscaling.
- **[Pool B Offline Dependency Caches & Cargo Workspace Hydration](./how-to/kata-offline-cache.md)** — Configure portable `RWX`/`ROX` PVCs, OCI `ImageVolume`s (`KEP-4639`), or internal mirror proxies for air-gapped Pool B Kata sandboxes, plus secondary Cargo workspace hydration (`hydrate-cargo-cache.sh`).
- **[Sumex Agent Pack (`integrations/agent-pack`)](https://github.com/fike/sumex/blob/main/integrations/agent-pack/README.md)** — Install bundled AI agent skills, subagent, and MCP client configs via `sumex init --agents`.

## Reference

- **[TypeScript Pipeline DSL & `@sumex/sdk`](./reference/pipeline-sdk.md)** — Full schema reference for `PipelineInput`, `StepInput`, `EvalInput`, `ScheduleSpec`, `rquickjs` sandbox bounds, stages, and caching policies.
- **[CLI, Control Plane, Worker & Policy Reference](./reference/cli-server-api.md)** — Exact flags and environment variables for `install.sh`, `sumex`, `sumex-server`, and `sumex-worker`, HTTP/MCP/gRPC endpoints, and `PolicyEngine` rules.
- **[Glossary of Sumex Terms](./reference/glossary.md)** — Thematic concept map and plain-English definitions for Sumex workspaces, cache tiers, worker pools, sandboxes, and governance guardrails.

## Benchmarks, Roadmap & RFCs

- **[Polyglot Benchmark: Sumex vs GitHub Actions (CharlesCD)](./BENCHMARK-CHARLESCD.md)** — Empirical A/B measurements across 8 parallel jobs (`Go`, `Node/TS core->tests`, `Java`, `Kotlin`, and SAST) comparing GitHub Actions against local, hybrid, and Kubernetes Sumex topologies, plus `v0.1.0 -> v0.2.0+` analysis and Suite E capabilities.
- **[Project Roadmap & Maintenance Policy](./explanation/roadmap.md)** — Roadmap from `v0.3.0` (shipped) through `v0.4.0` (Cedar PEP, SPIFFE/mTLS, Pool B pre-fetch, S3/OCI CAS, HA PostgreSQL & K8s `/cache/sccache`), `v0.5.0` (TIA, warm browsers, lazy VFS & `IbitusOS`), and `v1.0.0` (multi-forge & SemVer freeze) (mirrors [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md)).
- **[RFC-001: Agent-Native Speculative CI/CD Engine](./RFC-001.md)** — Foundational single-host hypotheses, protocols, and initial microVM prototype measurements.
- **[RFC-002: Distributed Workers & Multi-Tier Kubernetes](./RFC-002-DISTRIBUTED-K8S.md)** — Shared-nothing gRPC blob sync, Consistent Hashing with `fetch_lock` coalescing, Pool A/B routing, and multi-PR concurrency telemetry.
- **[RFC-003: Read-Only Base Compilation Cache Seeding for Pool B](./RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md)** — Threat model, design comparison (`CoW` read-only `target/` seed vs. `sccache`/CAS wrapper), layout determinism, and security invariants for speeding up step 1 inside ephemeral Kata microVMs.

## Security & Maintainer Operations

- **[Sumex Threat Model (STRIDE)](./security/threat-model.md)** — Spoofing, tampering, repudiation, information disclosure, denial-of-service, and sandbox-escape vectors mapped to enforced architectural mitigations.
- **[Security Assurance Case & Requirements](./security/assurance-case.md)** — Explicit security guarantees, Tier-0/Pool A vs. Firecracker/Pool B scope boundaries, trust boundaries (`B1–B4`), and `CWE` mitigation evidence.
- **[Pre-Release Verification Gate, Scorecard & OpenSSF Checklist](./how-to/release-checklist.md)** — Maintainer runbook for Sumex release gates, version-bump manifest checks, OpenSSF Scorecard divergence checks (`--compare-api`), macOS smoke triggers, and Best Practices Badge criteria.
