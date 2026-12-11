# Speculative Execution, AST Early Cutoff & Isolation Tiers

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex replaces slow commit-push-boot cycles with stateful, content-addressed speculative execution designed for both human TDD workflows and autonomous AI agent loops.

## Why Ephemeral VM CI Stalls Small Patches

In controlled benchmarks on the polyglot CharlesCD monorepo, even warm `actions/cache` workflows on ephemeral cloud runners spent **87%–96%** of wall-clock latency on Go microservices waiting for VM provisioning, Git checkout, toolchain setup, and cache serialization rather than compiling or testing code.

Instead of rebuilding clean environments from scratch on every patch iteration, Sumex persists a content-addressed execution graph and dispatches only the exact affected DAG waves.

## Core Engine Mechanics

### 1. Virtual Workspaces & Exact CAS Action Keys

Each patch (`unified_diff` + `extra_files`) materializes in memory-backed/ephemeral storage via `VirtualWorkspace` over a base commit mirror. `WorkspaceFileIndex` hashes regular workspace files (`sha256`) and computes an exact action cache key `(step_id, workdir, command, matching input digests)`. Unchanged waves resolve in memory via `EXACT_CAS` (`0 ms` execution time).

### 2. Tree-sitter AST Early Cutoff

When `ast_early_cutoff` is enabled for `rust` or `typescript`, `sumex-distill` / `sumex-core` parses modified source files with `tree-sitter` to strip comments, whitespace, and non-exported internal implementation details that leave public signatures intact. If the normalized AST signature matches a previous successful build, Sumex serves `AST_EARLY_CUTOFF` without re-running expensive downstream test suites (for example skipping Node/Jest execution after comment edits in TypeScript).

| Layer | Cache Scope | Typical Latency | What Happens on Hit / Sync |
| :--- | :--- | ---: | :--- |
| **`EXACT_CAS`** | Control Plane L2 Action Cache | **0 ms** | Inputs, command, and workdir match an exact SHA-256 key; step is skipped cleanly |
| **`AST_EARLY_CUTOFF`** | `tree-sitter` AST (`rust`, `typescript`) | **0 ms** | Bytes changed, but normalized public AST signatures match; downstream suites skip |
| **Pool A `L1 CAS Delta Sync`** | Remote K8s Pod (`emptyDir` NVMe) | **4.4 ms** | On action cache miss, `sumex-worker` fetches only missing delta blobs via gRPC (`99.97%` L1 hit rate) |

### 3. Optimistic Speculative Merge Queue (OCC)

Concurrent patches evaluate speculatively across parallel virtual workspace trees in `SpeculativeMergeQueue`, shifting merge validation throughput from sequential `O(N * T)` toward `O(T + log N)`.

### 4. Structured Diagnostic Distillation

Rather than streaming thousands of raw build log lines back into an LLM context window, `sumex-distill` parses compiler JSON and test runner output (`cargo`, `tsc`, `pytest`, `go`, `generic`) into compact JSON diagnostics with file/line AST context, reducing diagnostic payload sizes by **>80%–98%** while preserving raw sanitized logs in CAS.

### 5. Tiered Execution & Sandbox Isolation

Sumex matches isolation strength to blast radius and pipeline stage:

| Isolation Backend | Typical Latency | Primary Use Case |
| :--- | ---: | :--- |
| **Pool A Remote Worker + L1 CAS (`emptyDir`)** | **4.4 ms** E2E (`0 ms` boot) | Warm incremental runs with Consistent Hash affinity and delta `FetchBlobs` sync |
| **`OverlayIsolatedRunner` (`fuse-overlayfs`)** | **8.4–9.4 ms** E2E | Rootless Copy-on-Write local fast path (`copy_fallback` when FUSE is unavailable) |
| **`FirecrackerRunner` (`AF_VSOCK` snapshot)** | **52.6 ms** E2E (`4.4 ms` restore) | Hardware KVM microVM isolation on bare-metal Linux control planes |
| **Pool B Kata Cloud Hypervisor (`SandboxWarmPool`)** | **53.6–71.0 ms** E2E | Single-use zero-trust ephemeral microVM Pods for `High` risk diffs and `release` stages |

> [!NOTE]
> Review the full empirical telemetry in [Polyglot Benchmark: Sumex vs GitHub Actions (CharlesCD)](../BENCHMARK-CHARLESCD.md) and consistent-hash / least-loaded scheduling measurements in [RFC-002: Distributed Workers & Multi-Tier Kubernetes](../RFC-002-DISTRIBUTED-K8S.md).
