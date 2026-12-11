# Sumex Documentation Hub

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Sumex** is an agent-native speculative CI/CD engine and distributed execution control plane written in Rust (Apache-2.0). Documentation follows the four **Diátaxis** quadrants alongside architectural RFCs and reproducible benchmarks.

## 1. Tutorials

- **[Quickstart: Install, Control Plane & Speculative TUI](./tutorials/quickstart.md)** — Install verified release binaries, initialize `.sumex/pipeline.ts`, start `sumex-server`, and run your first local speculative validation loop.

## 2. How-To Guides

- **[Dogfood GitHub App CI/CD & AI Agent MCP Setup](./how-to/github-dogfood-agents.md)** — Connect Sumex to GitHub using zero inbound webhooks via outbound ETag polling, wire MCP clients (`/mcp`), and migrate legacy workflows with `sumex import-gha`.
- **[Docker Compose, Multi-Tier Kubernetes & Helm](./how-to/distributed-kubernetes.md)** — Run hardened non-root containers with Docker Compose or deploy the Helm chart across Pool A warm workers, Pool B Kata microVMs, and KEDA autoscaling.

## 3. Reference

- **[TypeScript Pipeline DSL & `@sumex/sdk`](./reference/pipeline-sdk.md)** — Authoring pipelines via `definePipeline`, `step`, `parallel`, and `evalStep`, stages, caching policies, AST early cutoff, and resource limits.
- **[CLI, Control Plane API & Policy Guardrails](./reference/cli-server-api.md)** — Exact CLI flags, `SUMEX_*` environment variables, HTTP/REST and gRPC endpoints, and two-stage `PolicyEngine` rules.

## 4. Explanation, Benchmarks & RFCs

- **[Speculative Execution, AST Early Cutoff & Isolation Tiers](./explanation/speculative-engine.md)** — How Sumex eliminates VM cold-start tax with CAS, `tree-sitter` AST early cutoff, OCC merge queues, diagnostic distillation, and Firecracker/Kata isolation.
- **[Polyglot Benchmark: Sumex vs GitHub Actions (CharlesCD)](./BENCHMARK-CHARLESCD.md)** — Empirical A/B measurements across 7 parallel jobs (`Go`, `Node/TS`, `Java`, `Kotlin`, and SAST) comparing GitHub Actions against local, hybrid, and Kubernetes Sumex topologies.
- **[RFC-001: Agent-Native Speculative CI/CD Engine](./RFC-001.md)** — Core hypotheses, client-server topology, and microVM latency rationale.
- **[RFC-002: Distributed Workers & Multi-Tier Kubernetes](./RFC-002-DISTRIBUTED-K8S.md)** — Shared-nothing gRPC blob sync, Consistent Hashing with singleflight coalescing, Pool A/B routing, and multi-PR concurrency telemetry.
