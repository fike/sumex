# Sumex Documentation Hub

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Sumex** is an agent-native speculative CI/CD engine and distributed execution control plane written in Rust (Apache-2.0). Documentation follows **Diátaxis** alongside a 5-chapter architecture spine, reproducible benchmarks, and RFCs.

> [!TIP]
> **Two ways to start:**
> - **Try it in 5 minutes:** [Quickstart Tutorial](./tutorials/quickstart.md) (`sumex-server` -> `sumex init` -> `sumex run --tui` + `/ui`).
> - **Learn the concepts first:** [From GitHub Actions to Sumex (~5 min)](./explanation/from-ci-to-sumex.md) -> [Why These Technologies (~7 min)](./explanation/why-these-technologies.md).

## Choose Your Path

| I want to... | Start With |
| :--- | :--- |
| Speed up local pre-commit checks in any language | [Quickstart Tutorial](./tutorials/quickstart.md) -> [Core Concepts](./explanation/from-ci-to-sumex.md) |
| Understand *why* Sumex uses DAGs, TypeScript, CAS, ASTs & MicroVMs | [Why These Technologies](./explanation/why-these-technologies.md) |
| Skip unchanged steps (`0 ms`) and sync worker deltas fast | [Caching & AST Early Cutoff](./explanation/caching-and-ast-cutoff.md) |
| Pick a sandbox: laptop, containers, Firecracker, or Kata | [Execution Tiers & MicroVMs](./explanation/isolation-and-execution-tiers.md) |
| Connect AI agents, shrink logs, and view `/ui` FinOps | [AI Agents, MCP, Distillation & FinOps](./explanation/agent-workflows-distillation-finops.md) |
| Configure Claude Code, Cursor, VS Code, or Copilot MCP | [AI Agent MCP & GitHub App Setup](./how-to/github-dogfood-agents.md) · [Agent Pack](https://github.com/fike/sumex/blob/main/integrations/agent-pack/README.md) |
| Replace GitHub Actions on PRs with zero inbound webhooks | [Self-Hosted GitHub App CI/CD](./how-to/github-dogfood-agents.md) · [Pipeline DSL](./reference/pipeline-sdk.md) |
| Deploy warm workers or air-gapped Kata MicroVMs on K8s | [Day-0 Planning](./how-to/production-planning-day0.md) -> [Day-1 Deployment](./how-to/production-deploy-day1.md) -> [Day-2 Runbooks](./how-to/operations-and-runbooks-day2.md) |
| Contribute code, docs, distillers, AST packs, or flags | [Contributing Guide](./how-to/contributing.md) |

## Start Here

- **[Quickstart: Install, Control Plane & Speculative TUI](./tutorials/quickstart.md)** *(Tutorial, ~10 min)*: Install binaries, run an uncommitted diff cold, watch `0 ms` CAS and AST hits, and inspect `/ui`.
- **[From GitHub Actions to Sumex: Core Concepts](./explanation/from-ci-to-sumex.md)** *(Explanation, ~5 min)*: Plain-English map linking GitHub Actions, GitLab CI, and Tekton concepts to Sumex.
- **[Why Speculative CI/CD, DAGs, TypeScript, CAS, ASTs & MicroVMs](./explanation/why-these-technologies.md)** *(Explanation, ~7 min)*: First-principles walkthrough of Sumex's two speculative loops and core systems choices.

![Why Speculative CI/CD: Pre-Commit Patch Speculation and OCC Merge Queue](./assets/diagram-speculative-cicd.svg)

## Architecture, Guides & Reference

### Core Concepts & Architecture (5-Chapter Spine)

1. **[Speculative Engine & Hermetic DSL](./explanation/speculative-engine.md)**: `VirtualWorkspace` snapshots, `oxc` + `rquickjs` evaluation, and parallel merge queueing.
2. **[Caching & AST Early Cutoff](./explanation/caching-and-ast-cutoff.md)**: `EXACT_CAS`, sound `tree-sitter` `AST_EARLY_CUTOFF`, L1/L2 blob sync, and compiler caches.
3. **[Execution Tiers & MicroVM Isolation](./explanation/isolation-and-execution-tiers.md)**: `Tier 0`, `Pool A`, `Pool B`, `Model C`, `overlay`, `firecracker`, and Kata isolation guarantees.
4. **[AI Agents, MCP, Distillation & FinOps](./explanation/agent-workflows-distillation-finops.md)**: `/mcp` feedback loop, `sumex-distill` parsers, `evalStep`, `/ui`, and `/finops` telemetry.
5. **[Guardrails, Trust Separation & Provenance](./explanation/policy-and-security.md)**: Two-stage `PolicyEngine`, `.sumex/` trust separation, *Test Integrity Delta*, `SecretVault`, SLSA v1.0, and `audit.jsonl`.

### How-To Guides

- **[Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](./how-to/github-dogfood-agents.md)**: Zero-webhook outbound ETag polling, MCP clients, and `sumex import-gha`.
- **[Docker Compose, Multi-Tier Kubernetes & Helm](./how-to/distributed-kubernetes.md)**: Hybrid spillover, Pool A warm workers, Pool B Kata microVMs, and KEDA autoscaling.
- **[Pool B Offline Dependency Caches & Hydration](./how-to/kata-offline-cache.md)**: `RWX`/`ROX` PVCs, OCI `ImageVolume`s, mirror proxies, and secondary Cargo workspace hydration.
- **[Day-0: Architecture Selection, Sizing & Prerequisites](./how-to/production-planning-day0.md)**: Topology selection, CP/Pool A/Pool B sizing, RPO/RTO, port/firewall/IMDS matrix, and cluster prerequisites.
- **[Day-1: Production Deployment, Config, Secrets, TLS & Go-Live](./how-to/production-deploy-day1.md)**: Validated TOML `--config`, Helm precedence caveat, 6–8 Secret blueprint, `cert-manager`/mTLS, Dual Pool B release pool, `systemd`, and Go-Live checklist.
- **[Day-2: Observability, Maintenance, Backup/Restore & Runbooks](./how-to/operations-and-runbooks-day2.md)**: `/ui` guide, `PrometheusRule` alerts, GC/`ENOSPC`, Backup & Restore, crash recovery, upgrades/Kata recycling, rotation matrix, and incident triage.
- **[Sumex Agent Pack (`integrations/agent-pack`)](https://github.com/fike/sumex/blob/main/integrations/agent-pack/README.md)**: Bundled skills, subagent, and MCP configs installed by `sumex init --agents`.

### Reference

- **[TypeScript Pipeline DSL & `@sumex/sdk`](./reference/pipeline-sdk.md)**: `PipelineInput`, `StepInput`, `EvalInput`, `ScheduleSpec`, sandbox bounds, and stages.
- **[CLI, Control Plane, Worker & Policy Reference](./reference/cli-server-api.md)**: Complete flag, env, HTTP, MCP, gRPC, and `PolicyEngine` tables.
- **[Glossary of Sumex Terms](./reference/glossary.md)**: Plain-English definitions for workspaces, caches, worker pools, sandboxes, and governance.

## Benchmarks, Security & Operations

- **[Polyglot Benchmark: CharlesCD](./BENCHMARK-CHARLESCD.md)**: Controlled 8-job A/B measurements comparing GitHub Actions against local, hybrid, and K8s topologies.
- **[Project Roadmap & Maintenance Policy](./explanation/roadmap.md)**: Current capabilities through planned HA, Cedar PEP, SPIFFE/mTLS, and `v1.0.0` (mirrors [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md)).
- **[RFC-001](./RFC-001.md)** (single-host engine) · **[RFC-002](./RFC-002-DISTRIBUTED-K8S.md)** (multi-tier K8s) · **[RFC-003](./RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md)** (Pool B base compile cache seeding).
- **[Threat Model (STRIDE)](./security/threat-model.md)** · **[Security Assurance Case](./security/assurance-case.md)** · **[Pre-Release Verification Checklist](./how-to/release-checklist.md)** · **[Contributing Guide](./how-to/contributing.md)**.

### Key Platform Capabilities

| Pillar | What You Get | Learn More |
| :--- | :--- | :--- |
| **Hardened Trust Boundaries** | Per-function AST *Test Integrity Delta*, fail-closed `/cache/sccache` and `/ui`, Helm `NetworkPolicy`, and verified sticky PR comments. | [Policy & Provenance](./explanation/policy-and-security.md) |
| **Dual MicroVM Pools** | Air-gapped PR microVMs (`sumex-kata-pool`) separated from opt-in release pools with ephemeral single-repo `GH_TOKEN`s. | [Execution Tiers](./explanation/isolation-and-execution-tiers.md) |
| **Resilience & Honest Diagnostics** | Full process-tree teardown, partial timeout output, explicit `OOMKilled` reporting, bounded Pool A failover, and accurate breaker counts. | [Execution Tiers](./explanation/isolation-and-execution-tiers.md) |
| **Bounded Storage** | Separate compiler-cache and L2 CAS LRU byte quotas, debounced 95% watermark GC, and SQLite journal limits. | [Caching & AST Cutoff](./explanation/caching-and-ast-cutoff.md) |
| **Day-2 Operability** | Secret-free `--config` TOML, WCAG 2.1 AA 8-tab `/ui` Run Inspector, and zero-shell `sumex import-gha`. | [Agents, MCP & `/ui`](./explanation/agent-workflows-distillation-finops.md) · [CLI & API](./reference/cli-server-api.md) |
