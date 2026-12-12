# Speculative Execution, AST Early Cutoff & Isolation Tiers

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex replaces slow commit-push-boot cycles with stateful, content-addressed speculative execution designed for both human TDD workflows and autonomous AI agent loops. For an introduction mapping familiar GitHub Actions, GitLab CI, and Tekton concepts to Sumex, start with [From GitHub Actions to Sumex: Core Concepts](./from-ci-to-sumex.md).

## Why Ephemeral VM CI Stalls Small Patches

In controlled benchmarks on the polyglot CharlesCD monorepo, even warm `actions/cache` workflows on ephemeral cloud runners spent **87%–96%** of wall-clock latency on Go microservices waiting for VM provisioning, Git checkout, toolchain setup, and cache serialization rather than compiling or testing code.

Instead of rebuilding clean environments from scratch on every patch iteration, Sumex persists a content-addressed execution graph and dispatches only the exact affected DAG waves.

---

## Core Engine Mechanics

### 1. Virtual Workspaces (`VirtualWorkspace`)

For every submitted patch (`unified_diff` + `extra_files` over `base_commit`), `VirtualWorkspace::materialize` extracts a clean snapshot via `git archive` into an isolated OS temporary directory (`tempfile::TempDir`), applies the diff via `git apply` (carrying over uncommitted `.sumex/pipeline.ts` updates when needed), and skips untracked build artifacts (`.git`, `target`, `node_modules`, `.sumex-data`). `WorkspaceFileIndex` hashes regular workspace files (`sha256`) into an in-memory map (`BTreeMap<String, String>`) to compute exact cache keys without mutating the caller's working tree.

### 2. Two-Level Caching (`L2` vs. `L1`) & Exact CAS Action Keys

Sumex separates global Control Plane cache state from worker-local blob storage:

- **L2 Control Plane CAS & Action Cache (`--data-dir`):** Stores SHA-256 workspace blobs, scrubbed logs, and `ActionCacheEntry` records indexed by `(step_id, workdir, command, matching input digests)` in SQLite WAL. When an action cache key matches (`EXACT_CAS`), Sumex skips spawning the step completely (`0 ms`) and replays exit status, scrubbed logs, and distilled JSON diagnostics. *(Note: `EXACT_CAS` and `AST_EARLY_CUTOFF` skip step execution without restoring generated binary trees; warm workers preserve incremental compiler caches via `ToolchainCacheLayout`.)*
- **L1 Worker Blob Cache (`L1CasStore`):** Used when an uncached step runs on a remote `sumex-worker` Pod. Rather than `git clone` or shared `ReadWriteMany` NFS/EFS volumes, each worker checks its isolated `emptyDir` / NVMe `L1CasStore` and calls gRPC `FetchBlobs` (coalesced by per-worker `fetch_lock`) to pull only missing SHA-256 delta blobs (`4.4 ms` E2E, `99.97%` L1 hit rate on warm incremental runs).

### 3. Tree-sitter AST Early Cutoff (`sumex-core`)

When `ast_early_cutoff` is enabled for `rust` or `typescript`, **`sumex-core`** (`crates/sumex-core/src/ast.rs`) parses modified `.rs` and `.ts` / `.tsx` source files with `tree-sitter` to extract and sort only public API signatures (`pub` items in Rust; `export` declarations in TypeScript), ignoring comments, whitespace, and private implementation bodies. If the normalized public AST signature matches a previous **passing** (`exit_code == 0`) build, Sumex serves `AST_EARLY_CUTOFF` in `0 ms` without re-running expensive downstream test suites (for example skipping `52 s` of Node/Jest execution after comment edits in TypeScript).

| Layer | Cache Scope | Typical Latency | What Happens on Hit / Sync |
| :--- | :--- | ---: | :--- |
| **`EXACT_CAS`** | Control Plane L2 Action Cache | **0 ms** | Inputs, command, and `workdir` match an exact SHA-256 key; step is skipped cleanly |
| **`AST_EARLY_CUTOFF`** | `sumex-core` `tree-sitter` (`rust`, `typescript`) | **0 ms** | Bytes changed, but sorted public `pub`/`export` signatures match a passing run; downstream suites skip |
| **Pool A `L1 CAS Delta Sync`** | Remote K8s Pod (`emptyDir` NVMe) | **4.4 ms** | On action cache miss, `sumex-worker` fetches only missing delta blobs via gRPC (`99.97%` L1 hit rate) |

### 4. Two Speculative Modes: Pre-Commit Patching & `SpeculativeMergeQueue` (OCC)

Sumex distinguishes pre-commit patch evaluation from parallel merge-queue speculation:

- **Pre-Commit Patch Speculation (default):** Validates local `sumex run` / `sumex watch` diffs or MCP `submit_patch` calls against `VirtualWorkspace` before creating any commit.
- **Optimistic Concurrency Control Merge Queue (`SpeculativeMergeQueue`, opt-in via `speculative_queue: true`):** When concurrent patches enqueue (exposed at `GET /queue`), `SpeculativeMergeQueue` plans parallel prefix batches `[P1]`, `[P1+P2]`, `[P1+P2+P3]` with touched-path conflict detection—shifting merge throughput from `O(N * T)` toward `O(T + log N)`. If a mid-queue patch fails, it is ejected cleanly and downstream speculative items reset to `Pending`.

### 5. Structured Diagnostic Distillation (`sumex-distill`)

Full secret-scrubbed stdout and stderr are always saved in CAS and published to GitHub Check Runs. Additionally, `sumex-distill` parses compiler and test output (`cargo`, `tsc`, `pytest`, `go`, and generic `file:line` fallback) into compact JSON diagnostics with source context snippets, reducing payload sizes returned over MCP and TUI by **>80%–98%**.

### 6. Tiered Execution & Sandbox Isolation (`--runner` Modes)

Sumex maps risk, blast radius, and pipeline stage to six explicit `--runner` modes on `sumex-server`:

| Execution Mode / Tier | CLI / Flag Mapping | Typical Latency | Primary Use Case |
| :--- | :--- | ---: | :--- |
| **`LocalIsolatedRunner`** | `--runner local` | Minimal overhead | Zero-dependency isolated host process execution (containerized Control Plane / fallback) |
| **`OverlayIsolatedRunner`** | `--runner overlay` | **8.4–9.4 ms** E2E | Rootless `fuse-overlayfs` Copy-on-Write local fast path (`copy_fallback` when FUSE is unavailable) |
| **`FirecrackerRunner`** | `--runner firecracker` | **52.6 ms** E2E (`4.4 ms` restore) | Hardware KVM microVM snapshot slot pool (`AF_VSOCK`) on bare-metal Linux |
| **Hybrid Spillover ("Tier 0" + Pool A)** | `--runner hybrid` | Local fast path + Pool A spillover | Uses `--local-slots` / `--local-vcpus` on host first, spilling overflow waves to remote **Pool A** workers |
| **Pool A — Warm Remote Workers** | `--runner cluster` (with `sumex-worker`) | **4.4 ms** L1 sync (`0 ms` boot) | Long-lived Pods with `ConsistentHashRing` repo affinity, least-loaded spillover, `ToolchainCacheLayout`, and HPA/KEDA (`Model C`) |
| **Pool B — Kata MicroVMs (`SandboxWarmPool`)** | `--runner k8s-sandbox` (or `hybrid` / `cluster` on `RiskLevel::High` / `release`) | **53.6–71.0 ms** E2E (`23.6 ms` claim) | Single-use zero-trust ephemeral Cloud Hypervisor microVM Pods via `kubernetes-sigs/agent-sandbox` |

> [!NOTE]
> Review the full empirical telemetry in [Polyglot Benchmark: Sumex vs GitHub Actions (CharlesCD)](../BENCHMARK-CHARLESCD.md) and consistent-hash / least-loaded scheduling measurements in [RFC-002: Distributed Workers & Multi-Tier Kubernetes](../RFC-002-DISTRIBUTED-K8S.md).

## Control Plane Topology & Workspace Crates

```text
  Human / Agent (IDE, MCP Client, CLI/TUI, GitHub PR)
         │
         ├── MCP Streamable HTTP/SSE (/mcp)
         ├── gRPC ControlPlane & WorkerRegistryService (:50051)
         └── GitHub Outbound ETag Poller (zero inbound ports)
                   │
                   ▼
           ┌───────────────┐
           │  sumex-server │  + remote sumex-worker (:50052, Pool A / Pool B Kata)
           ├───────────────┤
           │ sumex-policy  │  Secrets hard-block, `.sumex/` trust separation,
           │               │  Test Integrity Delta, SecretVault, SLSA v1.0 JSON, Audit Chain
           │ sumex-dsl     │  `oxc` TS->JS + `rquickjs` sandbox (16 MiB, 512 KiB stack, 200ms)
           │ sumex-core    │  DAG planner, L2 CAS (SQLite WAL + SHA-256), `tree-sitter`
           │               │  AST Early Cutoff, VirtualWorkspace, OCC Speculative Merge Queue
           │ sumex-runner  │  `local` | `overlay` | `firecracker` | `cluster` | `hybrid` | `k8s-sandbox`
           │ sumex-distill │  `cargo` / `tsc` / `pytest` / `go` / generic compression + LLM Evals
           └───────────────┘
```

| Crate / Path | Role |
| :--- | :--- |
| `crates/sumex-core` | Multi-stage DAG wave planner, SQLite WAL + SHA-256 L2 CAS + GC, `VirtualWorkspace`, `tree-sitter` Rust/TS AST Early Cutoff, OCC `SpeculativeMergeQueue` |
| `crates/sumex-dsl` | Zero-Node TypeScript pipeline evaluator (`oxc` transpiler + deterministic `rquickjs` sandbox) |
| `crates/sumex-runner` | Isolation backends: `LocalIsolatedRunner`, `OverlayIsolatedRunner` (`fuse-overlayfs` rootless CoW + copy fallback), concurrent `FirecrackerRunner` (`AF_VSOCK`), and `ToolchainCacheLayout` |
| `crates/sumex-distill` | Compact structured diagnostics (`cargo`, `tsc`, `pytest`, `go`, generic fallback) and OpenAI-compatible LLM-as-a-Judge `EvalClient` |
| `crates/sumex-policy` | Secret leak blocker, `.sumex/` trust boundary, Test Integrity Delta, opt-in TDD gate, `SecretVault` log redaction, hash-chained `audit.jsonl`, in-toto SLSA Provenance v1.0 |
| `crates/sumex-server` | Axum HTTP/MCP server, Tonic gRPC server, `sumex-worker` binary + `L1CasStore`, Pool A/B cluster scheduler (`TieredClusterRunner`), and outbound GitHub App ETag poller |
| `crates/sumex-cli` | `sumex` CLI & Ratatui TUI (`init [--agents] [--force]`, `run`, `watch`, `status`, `import-gha`) |
| `proto/sumex/v1` | Canonical gRPC Protobuf contracts (`control_plane.proto` and `worker_plane.proto`) |
| `integrations/agent-pack` | Distributable Apache-2.0 CI/CD skills & `sumex-ci-architect` subagent embedded in `sumex init --agents` |
| `sdks/typescript` | `@sumex/sdk` TypeScript types & helpers for `.sumex/pipeline.ts` |
