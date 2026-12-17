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

When `ast_early_cutoff` is enabled for `rust` or `typescript` on a downstream step (`depends_on`), **`sumex-core`** (`crates/sumex-core/src/ast.rs`, `crates/sumex-core/src/patch.rs`) enforces a strict boundary between **self-step inputs** and **upstream dependency interfaces**:

- **Self-step `inputs` (always exact bytes):** Every file matching the executing step's own `inputs` globs is always hashed by exact SHA-256 bytes in both `EXACT_CAS` and `AST_EARLY_CUTOFF` keys (even if the same path also matches `interface_inputs` or an upstream step's `inputs`). Root steps with no `depends_on` or steps whose transitive dependencies did not pass in the current run never receive an `AST_EARLY_CUTOFF` key, so breaking an internal function body in a step's own inputs can never trigger a `0 ms` passing hit.
- **Upstream interface inputs (eligible for `AST_EARLY_CUTOFF`):** Files matched exclusively by `interface_inputs` (or by transitive `depends_on` steps' `inputs` when `interface_inputs` is omitted) are parsed with `tree-sitter` to extract and sort public API signatures:
  - **Rust (`.rs`):** `pub fn`, `pub struct` / `enum` / `trait` / `type` / `const` / `static` / `union`, `pub use` re-exports, `pub mod` (recursing into inline modules), `#[macro_export] macro_rules!`, inherent `impl` `pub` methods/consts/types, and `impl Trait for Type` implementations (stripping function bodies and comments).
  - **TypeScript & TSX (`.ts` via `LANGUAGE_TYPESCRIPT`, `.tsx` via `LANGUAGE_TSX`):** `export` / `export default` functions, classes/abstract classes (retaining public/protected method and property signatures while stripping method/arrow bodies and skipping `private` / `#private` members), arrow-function and function-expression initializers, `export { ... } from ...` / `export * from ...` / `export * as ns from ...` re-exports, interfaces, type aliases, enums, and namespaces.
- **Verification before skip:** If all transitive `depends_on` ancestors pass in earlier DAG waves, self-step `inputs` match exact bytes, and the upstream `ast_v2` action key matches a previous **passing** (`exit_code == 0`) run, Sumex serves `AST_EARLY_CUTOFF` in `0 ms` without spawning the downstream step.

| Layer | Cache Scope | Typical Latency | What Happens on Hit / Sync |
| :--- | :--- | ---: | :--- |
| **`EXACT_CAS`** | Control Plane L2 Action Cache | **0 ms** | Self inputs, upstream interface inputs, command, and `workdir` match exact SHA-256 digests; step skips |
| **`AST_EARLY_CUTOFF`** | `sumex-core` `tree-sitter` (`rust`, `typescript`) | **0 ms** | Self inputs match exact bytes, upstream dependencies passed, and sorted upstream public `pub`/`export` signatures match a passing run; downstream step skips |
| **Pool A `L1 CAS Delta Sync`** | Remote K8s Pod (`emptyDir` NVMe) | **4.4 ms** | On action cache miss, `sumex-worker` fetches only missing delta blobs via gRPC (`99.97%` L1 hit rate) |

> [!NOTE]
> **AST Language Scope ([`#68`](https://github.com/fike/sumex/issues/68)):** Sound upstream-interface `AST_EARLY_CUTOFF` and full Rust/TypeScript/TSX extraction are active for `.rs`, `.ts`, and `.tsx` (`#63`). Other languages (Python, Go, Java, Kotlin) fall back to exact SHA-256 byte hashing until polyglot `.scm` query packs ship in [`#68`](https://github.com/fike/sumex/issues/68).

### 4. Two Speculative Modes: Pre-Commit Patching & `SpeculativeMergeQueue` (OCC)

Sumex distinguishes pre-commit patch evaluation from merge-queue speculation:

- **Pre-Commit Patch Speculation (default):** Validates local `sumex run` / `sumex watch` diffs or MCP `submit_patch` calls against `VirtualWorkspace` before creating any commit.
- **Optimistic Concurrency Control Merge Queue (`SpeculativeMergeQueue`, opt-in via `speculative_queue: true`):** `SpeculativeMergeQueue` (`crates/sumex-core/src/merge_queue.rs`) implements the OCC queue state machine (`enqueue`, `plan_speculative_batches` for `[P1]`, `[P1+P2]`, `[P1+P2+P3]` with touched-path conflict flags, `report_outcome`, and `snapshot` exposed at `GET /queue`).
  - **`v0.2.0` Runtime Boundary ([`#67`](https://github.com/fike/sumex/issues/67)):** In `crates/sumex-server/src/engine.rs`, `SumexEngine` enqueues patches and updates `GET /queue` state only—it discards the return value of `mq.plan_speculative_batches(4)`, runs each submitted patch individually against its own `base_commit` without composing stacked `[P1+P2]` virtual trees or executing Git/GitHub merges, and promotes only queue-head passes (`pop_front_if`). Parallel stacked batch execution, `PassedWaitingHead` out-of-order promotion, and automatic mid-queue re-speculation are tracked in [`#67`](https://github.com/fike/sumex/issues/67).

### 5. Structured Diagnostic Distillation (`sumex-distill`)

Full secret-scrubbed stdout and stderr are always saved in CAS and published to GitHub Check Runs. Additionally, `sumex-distill` (`crates/sumex-distill/src/lib.rs`) parses compiler and test output (`cargo` JSON / `rustc` text, `tsc`, `pytest`, `go`, `sarif`, and generic `file:line` fallback, plus an 8-line non-empty tail fallback) into compact JSON diagnostics (default cap `10`, enforced via MCP `max_diagnostics`), reducing payload sizes returned over MCP and TUI by **>80%–98%**.

> [!NOTE]
> **`v0.2.0` Context Heuristic ([`#68`](https://github.com/fike/sumex/issues/68)):** `extract_snippet` (`crates/sumex-distill/src/lib.rs`) attaches a 4-line workspace-contained source window (`line - 2 ..= line + 1`) and populates `AstContext.enclosing_symbol` via a **Phase 1 line-prefix heuristic** (`pub fn `, `fn `, `pub async fn `, `function `, `export function `, `def `, `async def `, `class `, `func `) rather than `tree-sitter` AST resolution. Native `cargo test` panic parsing, Jest/Vitest, JUnit/Maven/Gradle, real `tree-sitter` `AstContext`, and explicit `max_tokens` budgets are tracked in [`#68`](https://github.com/fike/sumex/issues/68).

### 6. Tiered Execution & Sandbox Isolation (`--runner` Modes)

Sumex maps risk, blast radius, and pipeline stage to six explicit `--runner` modes on `sumex-server`:

| Execution Mode / Tier | CLI / Flag Mapping | Typical Latency | Primary Use Case |
| :--- | :--- | ---: | :--- |
| **`LocalIsolatedRunner`** | `--runner local` | Minimal overhead | Sanitized env, process-group teardown, and `timeout_ms` inside materialized `VirtualWorkspace` (containerized Control Plane / fallback) |
| **`OverlayIsolatedRunner`** | `--runner overlay` | **8.4–9.4 ms** E2E | Rootless `fuse-overlayfs` / kernel `overlay` Copy-on-Write workspace layer (`copy_fallback` when FUSE is unavailable) |
| **`FirecrackerRunner`** | `--runner firecracker` | **52.6 ms** E2E (`4.4 ms` restore) | Hardware KVM microVM snapshot slot pool (`AF_VSOCK`) on bare-metal Linux |
| **Hybrid Spillover ("Tier 0" + Pool A)** | `--runner hybrid` | Local fast path + Pool A spillover | Uses `--local-slots` / `--local-vcpus` on host first, spilling overflow waves to remote **Pool A** workers |
| **Pool A — Warm Remote Workers** | `--runner cluster` (with `sumex-worker`) | **4.4 ms** L1 sync (`0 ms` boot) | Long-lived Pods with `ConsistentHashRing` repo affinity, least-loaded spillover, `ToolchainCacheLayout`, and HPA/KEDA (`Model C`) |
| **Pool B — Kata MicroVMs (`SandboxWarmPool`)** | `--runner k8s-sandbox` (or `hybrid` / `cluster` on `RiskLevel::High` / `release`) | **53.6–71.0 ms** E2E (`23.6 ms` claim) | Single-use zero-trust ephemeral Cloud Hypervisor microVM Pods via `kubernetes-sigs/agent-sandbox` |

> [!IMPORTANT]
> **`LocalIsolatedRunner` & `OverlayIsolatedRunner` Isolation Boundaries ([`#69`](https://github.com/fike/sumex/issues/69)):** In `v0.2.0`, `--runner local` and `--runner overlay` enforce `Command::env_clear()` (exposing only `PATH`, `HOME`, `USER`, `CARGO_HOME`, `RUSTUP_HOME`, `TMPDIR`, `ToolchainCacheLayout` overrides, non-denied static `step.env`, and `step.env_allowlist`), `process_group(0)` + `SIGKILL` process-group cleanup, `tokio::time::timeout(step.resources.timeout_ms)`, `cap-std` workspace confinement, and—for `overlay`—workspace filesystem Copy-on-Write isolation (`commands: string[][]` vectors supported without shells). They run directly on the host/worker OS **without** Linux kernel namespaces (PID/net/mount), Landlock filesystem confinement, `seccomp-bpf`, or `cgroups v2` CPU/memory enforcement (`step.resources.vcpus` and `memory_mb` are not enforced locally). Untrusted workloads requiring kernel or VM boundaries must use `FirecrackerRunner` (`--runner firecracker`) or Kata **Pool B** (`--runner k8s-sandbox`, or `RiskLevel::High` / `release` routing in `TieredClusterRunner`). Linux kernel sandboxing for `OverlayIsolatedRunner` and declarative step `services` are tracked in [`#69`](https://github.com/fike/sumex/issues/69).

> [!NOTE]
> Review the full empirical telemetry in [Polyglot Benchmark: Sumex vs GitHub Actions (CharlesCD)](../BENCHMARK-CHARLESCD.md), consistent-hash / least-loaded scheduling measurements in [RFC-002: Distributed Workers & Multi-Tier Kubernetes](../RFC-002-DISTRIBUTED-K8S.md), and upcoming milestones in [Project Roadmap & Maintenance Policy](./roadmap.md).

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
           │ sumex-distill │  `cargo` / `tsc` / `pytest` / `go` / `sarif` / generic compression + LLM Evals
           └───────────────┘
```

| Crate / Path | Role |
| :--- | :--- |
| `crates/sumex-core` | Multi-stage DAG wave planner, SQLite WAL + SHA-256 L2 CAS + GC, `VirtualWorkspace`, `tree-sitter` Rust/TS AST Early Cutoff, `SpeculativeMergeQueue` state machine |
| `crates/sumex-dsl` | Zero-Node TypeScript pipeline evaluator (`oxc` transpiler + deterministic `rquickjs` sandbox) |
| `crates/sumex-runner` | Isolation backends: `LocalIsolatedRunner` (env + process group), `OverlayIsolatedRunner` (`fuse-overlayfs` workspace FS CoW + copy fallback), concurrent `FirecrackerRunner` (`AF_VSOCK`), and `ToolchainCacheLayout` |
| `crates/sumex-distill` | Compact structured diagnostics (`cargo`, `tsc`, `pytest`, `go`, `sarif`, generic fallback; Phase 1 line-prefix context heuristic) and OpenAI-compatible LLM-as-a-Judge `EvalClient` |
| `crates/sumex-policy` | Secret leak blocker, `.sumex/` trust boundary, Test Integrity Delta, opt-in TDD gate, `SecretVault` log redaction, hash-chained `audit.jsonl`, in-toto SLSA Provenance v1.0 |
| `crates/sumex-server` | Axum HTTP/MCP server, Tonic gRPC server, `sumex-worker` binary + `L1CasStore`, Pool A/B cluster scheduler (`TieredClusterRunner`), and outbound GitHub App ETag poller |
| `crates/sumex-cli` | `sumex` CLI & Ratatui TUI (`init [--agents] [--force]`, `run`, `watch`, `status`, `import-gha`) |
| `proto/sumex/v1` | Canonical gRPC Protobuf contracts (`control_plane.proto` and `worker_plane.proto`) |
| `integrations/agent-pack` | Distributable Apache-2.0 CI/CD skills & `sumex-ci-architect` subagent embedded in `sumex init --agents` |
| `sdks/typescript` | `@sumex/sdk` TypeScript types & helpers for `.sumex/pipeline.ts` |
