# Speculative Execution, AST Early Cutoff & Isolation Tiers

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex replaces slow commit-push-boot cycles with stateful, content-addressed speculative execution designed for both human TDD workflows and autonomous AI agent loops. For an introduction mapping familiar GitHub Actions, GitLab CI, and Tekton concepts to Sumex, start with [From GitHub Actions to Sumex: Core Concepts](./from-ci-to-sumex.md).

## Why Ephemeral VM CI Stalls Small Patches

In controlled benchmarks on the polyglot CharlesCD monorepo, even warm `actions/cache` workflows on ephemeral cloud runners spent **87%–96%** of wall-clock latency on Go microservices waiting for VM provisioning, Git checkout, toolchain setup, and cache serialization rather than compiling or testing code.

Instead of rebuilding clean environments from scratch on every patch iteration, Sumex persists a content-addressed execution graph and dispatches only the exact affected DAG waves.

---

## Core Engine Mechanics

### 1. Virtual Workspaces (`VirtualWorkspace`)

For every submitted patch (`unified_diff` + `extra_files` over `base_commit`), Sumex extracts a clean snapshot via `git archive` into an isolated OS temporary directory, applies the diff (carrying over uncommitted `.sumex/pipeline.ts` updates when needed), and skips untracked build artifacts (`.git`, `target`, `node_modules`, `.sumex-data`). A single-pass index (`WorkspaceFileIndex`) computes SHA-256 digests of regular files in memory once per run without mutating the caller's working tree.

### 2. Four Storage & Cache Layers (`L2 CAS`, `L1 CAS`, `ToolchainCacheLayout`, `kataPool.offlineCache`)

Sumex separates step-output replay (`0 ms` action caches) from warm compiler caches:

- **L2 Control Plane CAS & Action Cache (`--data-dir`):** Stores SHA-256 workspace blobs, scrubbed logs, declared `step.outputs` artifacts, and SQLite WAL action keys `(repo_id, step_id, workdir, command, env, matching digests)`. When an action cache key matches (`EXACT_CAS`), Sumex skips spawning the step (`0 ms`) and replays exit status, scrubbed logs, distilled diagnostics, and any declared `step.outputs` artifacts (falling back to live execution if an output blob was evicted by GC).
- **L1 Worker Blob Cache (`L1CasStore`):** Used when an uncached step runs on a remote **Pool A** `sumex-worker` Pod. Rather than `git clone` or shared `ReadWriteMany` NFS/EFS volumes, each worker checks its isolated Pod `emptyDir`/NVMe store and fetches only missing SHA-256 delta blobs over gRPC (`FetchBlobs` with singleflight coalescing, achieving `4.4 ms` E2E and `99.97%` L1 hit rate on warm incremental runs).
- **Compiler Caches (`ToolchainCacheLayout` & `kataPool.offlineCache`):** Undeclared incremental compiler directories (`GOCACHE`, `GOMODCACHE`, `MAVEN_OPTS`, `npm_config_cache`, `BUN_INSTALL_CACHE_DIR`, `UV_CACHE_DIR`, `PIP_CACHE_DIR`, `PLAYWRIGHT_BROWSERS_PATH`, and opt-in `--share-cargo-target`) live outside action caches on warm workers, while air-gapped Pool B Kata sandboxes mount read-only dependency caches via `kataPool.offlineCache`.

| Storage Layer | Owner & Disk Location | Shared Across Runs? | Cleaned by `/admin/gc`? | Isolation Model |
| :--- | :--- | :---: | :---: | :--- |
| **L2 CAS & Action Cache** | `sumex-server` (`--data-dir`) | Yes (by SHA-256) | Yes (`--gc-max-age-secs`) | Immutable blobs + SQLite WAL |
| **L1 CAS** | Remote `sumex-worker` (`--data-dir`) | Yes (per worker Pod) | No (worker Pod lifecycle) | SHA-256 verified on write + isolated workspace CoW/hardlink |
| **`ToolchainCacheLayout`** | `sumex-worker` (`--toolchains-dir`) | Yes (Go/Maven/npm/Bun/`uv`/pip/Playwright default; Cargo opt-in) | No | Per-worker cache dirs; step working tree isolated |
| **`kataPool.offlineCache`** | Kubernetes Pool B PVC / OCI `ImageVolume` | Read-only shared | No | Read-only mount into single-use microVMs |

### 3. Tree-sitter AST Early Cutoff

When `ast_early_cutoff` is enabled for `rust` or `typescript` on a downstream step (`depends_on`), Sumex enforces a strict soundness boundary between **self-step inputs** and **upstream dependency interfaces**:

- **Self-step `inputs` (always exact bytes):** Every file matching the executing step's own `inputs` globs is always hashed by exact SHA-256 bytes in both `EXACT_CAS` and `AST_EARLY_CUTOFF` keys (even if the same path also matches `interface_inputs` or an upstream step's `inputs`). Root steps with no `depends_on` or steps whose transitive dependencies did not pass in the current run never receive an `AST_EARLY_CUTOFF` key, so breaking an internal function body in a step's own inputs can never trigger a `0 ms` passing hit.
- **Upstream `interface_inputs` (eligible for `AST_EARLY_CUTOFF`):** Files matched exclusively by `interface_inputs` (or by transitive `depends_on` steps' `inputs` when `interface_inputs` is omitted) are parsed with `tree-sitter` to extract and sort public API signatures:
  - **Rust (`.rs`):** `pub fn`, `pub struct` / `enum` / `trait` / `type` / `const` / `static` / `union`, `pub use` re-exports, `pub mod` (recursing into inline modules), `#[macro_export] macro_rules!`, inherent `impl` `pub` methods/consts/types, and `impl Trait for Type` implementations (stripping function bodies and comments).
  - **TypeScript & TSX (`.ts` & `.tsx` grammars):** `export` / `export default` functions, classes/abstract classes (retaining public/protected method and property signatures while stripping method/arrow bodies and skipping `private` / `#private` members), arrow-function and function-expression initializers, `export { ... } from ...` / `export * from ...` / `export * as ns from ...` re-exports, interfaces, type aliases, enums, and namespaces.
- **Verification before skip:** If all transitive `depends_on` ancestors pass in earlier DAG waves, self-step `inputs` match exact bytes, and the sorted upstream AST signature key matches a previous passing run, Sumex serves `AST_EARLY_CUTOFF` in `0 ms` and restores any declared `step.outputs`. *(See the concrete 2-step example in [TypeScript Pipeline DSL & `@sumex/sdk`](../reference/pipeline-sdk.md#complete-example-inputs-vs-interface_inputs--ast_early_cutoff).)*

| Layer | Cache Scope | Typical Latency | What Happens on Hit / Sync |
| :--- | :--- | ---: | :--- |
| **`EXACT_CAS`** | Control Plane L2 Action Cache | **0 ms** | Self inputs, upstream interface inputs, `workdir`, `command`, and `env` match SHA-256 digests; step skips and restores `outputs` |
| **`AST_EARLY_CUTOFF`** | `tree-sitter` (`rust`, `typescript`) | **0 ms** | Self inputs match exact bytes, upstream dependencies passed, and sorted upstream `pub`/`export` signatures match a passing run; downstream step skips |
| **Pool A `L1 CAS Delta Sync`** | Remote K8s Pod (`emptyDir` NVMe) | **4.4 ms** | On action cache miss, `sumex-worker` fetches only missing delta blobs via gRPC (`99.97%` L1 hit rate) |

> [!NOTE]
> **AST Language Scope:** Sound upstream-interface `AST_EARLY_CUTOFF` and full Rust/TypeScript/TSX extraction are active for `.rs`, `.ts`, and `.tsx`. Other languages (Python, Go, Java, Kotlin) fall back to exact SHA-256 byte hashing until polyglot `.scm` query packs ship (tracked on the [Roadmap](./roadmap.md)).

### 4. Two Speculative Modes: Pre-Commit Patching & `SpeculativeMergeQueue` (OCC)

Sumex distinguishes pre-commit patch evaluation from merge-queue speculation:

- **Pre-Commit Patch Speculation (default):** Validates local `sumex run` / `sumex watch` diffs or MCP `submit_patch` calls against a virtual workspace before creating any commit.
- **Optimistic Concurrency Control Merge Queue (`SpeculativeMergeQueue`, opt-in via `speculative_queue: true`):** Tracks concurrent queued patches (`enqueue`, conflict planning for `[P1]`, `[P1+P2]`, `[P1+P2+P3]`, and snapshot state exposed at `GET /queue`).
  - **`v0.2.0` Runtime Boundary:** In `v0.2.0`, Sumex records queue state on `GET /queue` and promotes queue-head passes while executing each submitted patch individually against its own `base_commit` without composing stacked `[P1+P2]` virtual trees or executing Git/GitHub merges. Parallel stacked batch execution and out-of-order promotion are tracked on the [Roadmap](./roadmap.md).

### 5. Structured Diagnostic Distillation (`sumex-distill`)

Full secret-scrubbed stdout and stderr are always saved in CAS and published to GitHub Check Runs. Additionally, `sumex-distill` parses compiler and test output (`cargo` JSON / `rustc` text, `tsc`, `pytest`, `go`, `sarif`, and generic `file:line` fallback, plus an 8-line non-empty tail fallback) into compact JSON diagnostics (capped at `10` per step by default and bounded by MCP `max_diagnostics`), reducing payload sizes returned over MCP and TUI by **>80%–98%**.

> [!NOTE]
> **`v0.2.0` Context Heuristic:** Failure snippets attach a 4-line workspace-contained source window (`line - 2 ..= line + 1`) and populate `enclosing_symbol` via a **line-prefix heuristic** (`pub fn `, `fn `, `pub async fn `, `function `, `export function `, `def `, `async def `, `class `, `func `) rather than `tree-sitter` AST resolution. Native `cargo test` panic parsing, Jest/Vitest, JUnit/Maven/Gradle, `tree-sitter` symbol context, and explicit token budgets are tracked on the [Roadmap](./roadmap.md).

### 6. Tiered Execution & Runner Selection (`--runner` Modes)

Sumex maps risk, blast radius, and pipeline stage to six explicit `--runner` modes on `sumex-server`:

| Execution Mode / Tier | CLI / Flag Mapping | Typical Latency | Primary Use Case |
| :--- | :--- | ---: | :--- |
| **`LocalIsolatedRunner`** | `--runner local` | Minimal overhead | Sanitized env, process-group teardown, and `timeout_ms` inside materialized workspace (containerized Control Plane / fallback) |
| **`OverlayIsolatedRunner`** | `--runner overlay` | **8.4–9.4 ms** E2E | Rootless `fuse-overlayfs` / kernel `overlay` Copy-on-Write workspace layer (filtered-copy fallback on macOS/no-FUSE) |
| **`FirecrackerRunner`** | `--runner firecracker` | **52.6 ms** E2E (`4.4 ms` restore) | Hardware KVM microVM snapshot slot pool (`AF_VSOCK`) on bare-metal Linux |
| **Hybrid Spillover ("Tier 0" + Pool A)** | `--runner hybrid` | Local fast path + Pool A spillover | Uses `--local-slots` / `--local-vcpus` on host first, spilling overflow waves to remote **Pool A** workers |
| **Pool A — Warm Remote Workers** | `--runner cluster` (with `sumex-worker`) | **4.4 ms** L1 sync (`0 ms` boot) | Long-lived Pods with `ConsistentHashRing` repo affinity, least-loaded spillover, `ToolchainCacheLayout`, and HPA/KEDA (`Model C`) |
| **Pool B — Kata MicroVMs (`SandboxWarmPool`)** | `--runner k8s-sandbox` (or `hybrid` / `cluster` with `--k8s-warm-pool`) | **53.6–71.0 ms** E2E (`23.6 ms` claim) | Single-use zero-trust ephemeral Cloud Hypervisor microVM Pods via `kubernetes-sigs/agent-sandbox` |

#### Choosing a `--runner` Topology

| Environment & Threat Model | Server `--runner` | Worker `--runner` | Pool B Kata? |
| :--- | :--- | :--- | :--- |
| macOS / Windows WSL developer laptop | `overlay` (auto copy fallback) or `local` | — | No |
| Linux developer laptop / single trusted CI VM | `overlay` | — | No |
| Single Linux VM running untrusted PRs | `firecracker` (`/dev/kvm`) | — | No (uses Firecracker VMs) |
| Bursty local dev host + Kubernetes workers | `hybrid` | `overlay` or `local` | Optional (`--k8s-api-url` + `--k8s-warm-pool`) |
| Kubernetes trusted cluster | `cluster` | `local` | Optional |
| Kubernetes untrusted multi-tenant / PRs | `cluster` | `local` | **Yes (`--k8s-api-url` + `--k8s-warm-pool`)** |
| Dedicated ephemeral Kata-only Kubernetes cluster | `k8s-sandbox` | Passive Pool B (`local`) | **Required** |

> [!IMPORTANT]
> **`Local`, `Overlay`, and Pool B Fallback Boundaries:** In `v0.2.0`, `--runner local` and `--runner overlay` enforce empty-base environment scrubbing (exposing only minimal defaults, `ToolchainCacheLayout` dirs, non-denied static `step.env`, and `step.env_allowlist`), process-group `SIGKILL` cleanup, per-step `timeout_ms`, workspace path containment, and (for `overlay`) workspace Copy-on-Write isolation. They run directly on the host/worker OS **without** Linux namespaces, Landlock, `seccomp-bpf`, or `cgroups v2` CPU/memory enforcement (`step.resources.vcpus` and `memory_mb` are not enforced locally). Untrusted workloads requiring kernel or hypervisor isolation must use `FirecrackerRunner` (`--runner firecracker`) or Kata **Pool B** (`--k8s-sandbox`, or `cluster`/`hybrid` with `--k8s-api-url` and `--k8s-warm-pool` verified in startup logs—when Pool B is **not** configured, `ephemeral_vm`, `release`, and `"HIGH"`-risk steps silently fall back to Pool A/Tier 0). See [Security Assurance Case](../security/assurance-case.md) and the [Glossary](../reference/glossary.md).

> [!NOTE]
> Review full empirical telemetry in [Polyglot Benchmark: Sumex vs GitHub Actions (CharlesCD)](../BENCHMARK-CHARLESCD.md), cluster scheduling telemetry in [RFC-002: Distributed Workers & Multi-Tier Kubernetes](../RFC-002-DISTRIBUTED-K8S.md), and upcoming milestones on the [Roadmap](./roadmap.md).

## Control Plane Topology & Subsystems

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
           │               │  Test Integrity Delta, SecretVault (redaction), SLSA v1.0, Audit Chain
           │ sumex-dsl     │  `oxc` TS->JS + `rquickjs` sandbox (16 MiB, 512 KiB stack, 200ms)
           │ sumex-core    │  DAG planner, L2 CAS (SQLite WAL + SHA-256), `tree-sitter`
           │               │  AST Early Cutoff, VirtualWorkspace, OCC Merge Queue state
           │ sumex-runner  │  `local` | `overlay` | `firecracker` | `cluster` | `hybrid` | `k8s-sandbox`
           │ sumex-distill │  `cargo` / `tsc` / `pytest` / `go` / `sarif` / generic + LLM Evals
           └───────────────┘
```

*(Contributor crate map and development rules live in [`crates/AGENTS.md`](https://github.com/fike/sumex/blob/main/crates/AGENTS.md).)*
