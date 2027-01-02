# Glossary of Sumex Terms

<!-- SPDX-License-Identifier: Apache-2.0 -->

Plain-English definitions for Sumex's concepts, storage layers, Kubernetes/microVM isolation terms, and AI-agent guardrails—organized by subsystem and anchored to familiar CI/CD tools. See [From GitHub Actions to Sumex: Core Concepts](../explanation/from-ci-to-sumex.md) and [Why Sumex Uses These Technologies](../explanation/why-these-technologies.md) for introductory context.

---

## Concept Map (How the Pieces Fit Together)

![Sumex Concept Map: Triggers, Policy Gate, Cache Check, Isolation Tiers, and Outputs](../assets/diagram-patch-lifecycle.svg)

---

## 1. Core Execution, Workspaces & Pipeline DSL

### Active Run Drain (`ActiveRunTracker`) & Crash-Orphan Guards
`ActiveRunTracker` coordinates graceful `SIGTERM` shutdown across sync gRPC/MCP requests, async runs, the scheduler, the GitHub poller, and pending Pool B claim cleanups. On Linux hosts, `TrackedChildGuard` and `TrackedTempDirGuard` record child PIDs/start-times and temp paths so startup sweeps remove crash orphans safely without risking PID reuse.

### Control Plane (`sumex-server`)
Persistent Rust daemon listening on gRPC (`:50051`) and HTTP/MCP (`:8080`). Holds L2 CAS blobs, the SQLite WAL Action Cache, bare repository mirrors, `PolicyEngine`, the cron scheduler, the outbound GitHub ETag poller, and distributed worker scheduling. Think of it as a stateful CI coordinator that stays warm between runs.

### DAG (Directed Acyclic Graph)
A dependency graph of pipeline steps (`nodes`) connected by `depends_on` requirements (`directed edges`) with no circular loops (`acyclic`). Modeling CI as a DAG lets Sumex run independent steps concurrently in topological waves, short-circuit downstream waves immediately on upstream failure, and slice execution cleanly by `--stage` or `--step` ([Why a DAG?](../explanation/why-these-technologies.md#2-why-a-dag-in-cicd--and-what-you-gain)).

### DAG Wave & Ready-Queue (`DagReadyQueue`)
Topological depth level computed from `depends_on` dependencies (analogous to GitHub Actions `jobs.<id>.needs`). At runtime (`v0.2.0` `#342`), `DagReadyQueue` replaces global wave barriers: each step dispatches **as soon as all of its own `depends_on` predecessors pass**, ordered Longest-Processing-Time-First (LPT) from historical durations. When a blocking step fails, new ready steps stop dispatching and siblings with `cancel_on_wave_failure: true` cancel immediately while normal siblings finish reporting diagnostics.

### `DRR` (Deficit Round Robin) & `StepConcurrencyQueue`
Fair multi-tenant admission scheduler enforcing `concurrency_group` limits across concurrent runs and repositories so one bursty repo cannot starve others. Operates separately from per-step `resources.timeout_ms`.

### `extra_files` (`upsert` / `delete`)
Array of structured file deltas accompanying `unified_diff` in `sumex run`, `sumex watch`, and MCP `submit_patch`. Carries untracked text files, deletions, or POSIX executable `mode` flags (e.g., `0o100755`) so brand-new local files are validated without running `git add`.

### Fast-Lane Scheduling, `SJF` & `priority`
Scheduling controls (`#396`) reducing compile contention while keeping fast checks responsive across concurrent runs:
- **`priority` & `concurrency`:** Steps set `priority` (`high`/`light`/`fast`, `normal`, or `low`/`heavy`/`background`) and optional `concurrency: { group, max_parallel }` (effective cap = `min` of step `max_parallel`, `pipeline.concurrency_limits`, and server `--concurrency-group-limit`).
- **SJF & backfill:** **Shortest-Job-First (`SJF`)** fast-lane fairness reserves only the least-loaded worker for an oversized head waiter while faster steps backfill onto remaining workers (bounded bypass anti-starvation cap: `2`).

### `gRPC`
High-speed binary Remote Procedure Call protocol built over HTTP/2 and strongly typed Protobuf schemas (`proto/sumex/v1/*.proto`). Powers CLI-to-server submissions (`:50051`) and remote worker CAS transfers (`FetchBlobs`, `:50052`).

### `molock` (Ephemeral HTTP/SSE Mock Sidecar)
Declarative step sidecar (`services: [{ type: "molock", ... }]`) serving deterministic HTTP/SSE responses and fault injection (`reset`, latency, status codes) from a committed JSON spec (e.g., `.sumex/mocks/*.json`) with zero external network calls.

### `OCC` (Optimistic Concurrency Control)
Concurrency strategy that validates parallel batches optimistically assuming conflicts between changes are rare, pruning and retrying only when a real conflict or test failure occurs ([`SpeculativeMergeQueue`](#speculativemergequeue-occ)).

### On-Demand Step (`on_demand: true` & `/test`)
Opt-in step excluded from routine `pre_pr` runs and executed only when triggered via a trusted PR comment (`/test <step-id>`) or CLI/API `target_steps`. Automatically pulls transitive `depends_on` prerequisites with CAS cache reuse.

### `oxc` & `rquickjs`
The two embedded Rust libraries powering `sumex-dsl`: **`oxc`** strips TypeScript types and rewrites imports in memory, and **`rquickjs`** embeds the lightweight QuickJS JavaScript engine inside `sumex-server` (`16 MiB` heap, `200 ms` timeout, zero host FS/network/env) so `.sumex/pipeline.ts` evaluates deterministically without Node.js, Bun, or Deno.

### Speculative Execution
Running your CI/CD pipeline ahead of time against a disposable **hypothetical state** (*"what if this uncommitted diff or stacked PR batch were already merged?"*)—keeping verified results and cache entries if it passes, or discarding the temporary tree with zero Git side effects if it fails—across two loops ([Why Speculative CI/CD & Implementation](../explanation/why-these-technologies.md#1-why-speculative-cicd-and-how-sumex-implements-it)):
- **Loop 1 — Pre-Commit / MCP patch speculation:** `sumex run`, `sumex watch`, and MCP `submit_patch` materialize uncommitted `unified_diff` + `extra_files` inside `VirtualWorkspace`, run `PolicyEngine` + `.sumex/pipeline.ts`, and return distilled verdicts + SLSA v1.0 JSON (optionally Cosign-signed on `post_merge`/`release`) without mutating Git.
- **Loop 2 — OCC merge-queue validation (`SpeculativeMergeQueue`):** Opt-in (`speculative_queue: true` on gRPC `SubmitPatchRequest` / MCP `submit_patch`, or `--github-speculative-queue` for outbound `GitHubPoller` PR lane stacking) executing stacked non-conflicting PR batches with opt-in `--auto-merge-mode` (`#67` and `#303`/`#323` shipped in `v0.2.0`).

### `SpeculativeMergeQueue` (OCC)
Opt-in (`speculative_queue: true` parameter on gRPC `SubmitPatchRequest` / MCP `submit_patch`, or `--github-speculative-queue` on `sumex-server`) Optimistic Concurrency Control merge-queue engine (`crates/sumex-core/src/merge_queue.rs`, wired into `SumexEngine` and `GitHubPoller`) executing stacked combinations (`[P1]`, `[P1+P2]`, ...) via `VirtualWorkspace::materialize_stack` with conflict detection (`GET /queue`), out-of-order `PassedWaitingHead` cascade promotion, and opt-in `--auto-merge-mode` (`disabled` | `git-ff` | `github`) after combined `PolicyEngine` re-evaluation (`#67` and `#303`/`#323` shipped in `v0.2.0`).

### Stage
Pipeline lifecycle selector (`"pre_pr"` default, `"post_merge"` / `"post_pr"` alias, `"release"`, `"scheduled"`, `"eval"`). Maps GitHub Actions triggers (`pull_request`, default-branch `push`, `v*` release tags, `schedule`) inside a single `.sumex/pipeline.ts`.

### Advisory Step (`blocking: false` & `ADVISORY_FAILED`)
Non-blocking step mode whose failures emit `ADVISORY_FAILED` (recording logs, diagnostics, and FinOps) without failing the run or cancelling siblings. Renders as `neutral` / `warning` in GitHub Checks and under `Findings (Non-Blocking)` in PR comments; blocking steps cannot depend on advisory steps.

### `AstContext` & `SnippetCache`
Enclosing-symbol metadata extracted by `sumex-distill` alongside a 4-line source window around compiler/test errors (`2 MiB` file cap, `256 KiB` AST parse cap). Uses `sumex-core`'s declarative `.scm` queries across Rust, TS/JS, TSX/JSX, Python, Go, and Java so agents see the failing function signature without opening entire files.

### Declarative TOML `--config` (`SUMEX_CONFIG`)
Versioned (`version = 1`) non-secret configuration file for `sumex-server` and `sumex-worker`, loaded once at startup with strict `CLI > env > config > default` precedence (`1 MiB` cap, symlink-safe for Kubernetes ConfigMaps). Rejects unknown keys, unsupported versions, and plaintext secret keys (`auth_token`, `worker_auth_token`, `sccache_remote_token`, etc.).

### Multi-Cadence Schedules (`ScheduleSpec`)
Single-file cron/interval scheduling using a pipeline-level default `schedule` plus optional per-step `schedule` overrides (up to `16` independent groups). Each group tracks its own scheduler watermark under `--data-dir/scheduler_state.json`, replacing separate GitHub Actions `schedule:` workflow files.

### `NDJSON` (`sumex watch --json`)
Newline-delimited JSON event stream emitted by `sumex watch --json`—one self-contained JSON verdict object per speculative run—so editors, scripts, and automation wrappers can react immediately to file-save feedback without buffering full stdout.

### `ServiceSpec` (Declarative Step Services)
Ephemeral per-step sidecar definitions (`services: [...]`) replacing heavyweight Compose services: `molock` HTTP/SSE fault mocks, `< 50 ms` `FICLONE` CoW `postgres`/`redis` snapshots, and external `branch_hook` providers (Neon or K8s `VolumeSnapshot`). Incompatible with `--sandbox-isolate-network` (fails closed).

### `StepManifestFilter`
Per-step input filter sent to remote workers so `L1CasStore` fetches only the SHA-256 blobs matching that step's `inputs`, `interface_inputs`, and transitive outputs rather than the whole repository tree (`3.2×` fewer cold blobs on CharlesCD, zero shared `RWX` NFS).

### `sumex-dsl`
In-memory TypeScript pipeline evaluator pairing `oxc` transpilation with a deterministic `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout, `Math.random() -> 0`, `Date.now() -> 0`, UTC-pinned `Date` getters/`Date.parse`, named default exports, zero host filesystem/network/env APIs). Delivers Starlark-class determinism without Node.js, Bun, or Deno.

### Zero-Shell `sumex import-gha`
GitHub Actions YAML translator emitting direct shell-free `command`/`commands` arrays with declarative `env` for simple `run:` steps (falling back to `sh -ec` / `bash -eo pipefail -c` only for shell syntax or dynamic `env`). Clamps/hashes step IDs (`<= 128 B`), strips denied secrets from `env_allowlist`, and auto-bounds Jest `--maxWorkers`.

### TUI (Terminal User Interface)
Interactive terminal UI powered by `ratatui` and launched via `sumex run --tui` so developers can watch DAG waves, cache hits, and compact distilled errors live in the terminal.

### `VirtualWorkspace` & `WorkspaceFileIndex`
Ephemeral isolated working tree created per patch by extracting `git archive <base_commit>` via `CachedWorkspaceProvider` (falling back to filtered directory copy outside Git), applying `unified_diff` + `extra_files` under `cap-std` confinement (blocking `GIT binary patch` and symlink escapes), and indexing regular files by SHA-256 (`WorkspaceFileIndex`).
- **Scan behavior:** Performs an initial `64 KiB` streaming SHA-256 scan (pruning `.git`, `.sumex-data`, build `target`, and nested `package.json`-scoped `node_modules` with `Arc`-shared maps), updates deltas via `refresh_paths`, and re-scans after waves that run live or restore `step.outputs`. See [Speculative Engine](../explanation/speculative-engine.md#2-virtual-workspaces-virtualworkspace--workspacefileindex).

### Web Run Inspector (`/ui`)
Embedded, zero-dependency, read-only WCAG 2.1 AA browser UI served by `sumex-server` at `/ui` and `/ui/runs/{run_id}` (content-negotiated at `/runs/{run_id}` with `Accept: text/html`). Uses a static data-free HTML shell (zero SQLite lookup pre-auth), CSP/Trusted Types/CORP/COOP, and 8 tabs (`Runs`, `Run Detail`, `FinOps`, `Cluster`, `Queue`, `Poller`, `Scheduler`, `Audit`) with live SSE logs, search/wrap/copy/download, `#408` FinOps/actor fields, and partitioned rate limits.

---

## 2. Caching, AST Cutoff & Storage Tiers

### Action Cache (`ActionCacheEntry`)
Control Plane SQLite WAL table (`action_cache`) mapping `(repo_id, step_id, workdir, command, env, inputs/upstream digests)` to a prior passing result (`exit_code`, secret-scrubbed logs, distilled diagnostics, and declared `step.outputs` blob digests). Exact runs store a `sha256:...` row; AST-eligible runs store a second `ast_sha256:...` row. Unlike `actions/cache` tarballs, an Action Cache hit skips spawning the step completely (`0 ms`).

### AST (Abstract Syntax Tree) & `tree-sitter`
An **AST** is the structured tree representation a parser builds from source code—distinguishing public declarations (`pub fn`, `export interface`, parameter/return types) from comments, formatting, and private bodies. **`tree-sitter`** is a fast, multi-language incremental parser that builds ASTs in sub-milliseconds without running `rustc` or `tsc`, enabling `AST_EARLY_CUTOFF` ([What Is an AST?](../explanation/why-these-technologies.md#5-what-is-an-ast--and-why-use-ast-caching)).

### AST Early Cutoff (`AST_EARLY_CUTOFF`)
Semantic cache optimization computed via `tree-sitter` declarative `.scm` queries across **Rust** (`.rs`), **TypeScript/TSX** (`.ts`, `.tsx`), **Python** (`.py`, `.pyi`), **Go** (`.go`), and **Java** (`.java`)—enabled on downstream steps (`depends_on`) via `ast_early_cutoff: { enabled: true }` and optional `interface_inputs`.
- **Self-step vs. upstream boundary:** Self-step `inputs` **always** hash exact bytes. When transitive upstream steps pass and only upstream comments/formatting/private bodies changed while public signatures match an `ast_sha256:...` row, the downstream step skips in `0 ms` (ambiguous patterns fall back to exact bytes).
- **Collectors & WASM grammars:** `RustCollector`/`TsCollector` coexist alongside `.scm` queries for `public_api`, plus optional library-level `CasGrammarCache` WASM grammars (`wasm-grammars`; [Caching & AST Early Cutoff](../explanation/caching-and-ast-cutoff.md#2-tree-sitter-ast-early-cutoff)).

### CAS (Content-Addressed Storage)
Storage architecture (the same core principle behind Git objects, Bazel/REAPI, and pnpm) where immutable files, build outputs, logs, and provenance statements are stored and retrieved strictly by the SHA-256 hash of their byte contents (`cas/objects/<2-hex>/<64-hex>`), paired with a SQLite WAL Action Cache (`sumex.db`) mapping action fingerprints to passing results. Provides automatic deduplication, integrity verification (`get_blob` / `put_verified`), and immutable `0 ms` cache replay ([What Is CAS?](../explanation/why-these-technologies.md#4-what-is-content-addressed-storage-cas--and-why-build-ci-on-it)).

### Exact CAS (`EXACT_CAS`)
Control Plane L2 Action Cache hit where every file matching the step's `inputs` (plus inherited upstream `interface_inputs` or transitive `depends_on` `inputs`), `workdir`, `command`/`commands`, `outputs` globs, and static/allowlisted `env` matches a prior passing `sha256:...` key—skipping execution in `0 ms` and restoring declared `step.outputs` from L2 CAS.

### `FICLONE` (Copy-on-Write Reflink)
Linux `ioctl` operation that clones files instantaneously on supported filesystems (`XFS`, `Btrfs`) by sharing underlying disk extents until modified. Used to accelerate ephemeral workspaces and compiler cache staging.

### `interface_inputs`
Optional `StepInput` glob list scoping which upstream dependency files are eligible for `AST_EARLY_CUTOFF` (requires `depends_on`). When omitted on a downstream step, Sumex inherits all transitive `depends_on` step `inputs` and `interface_inputs` into the downstream cache key (even when `ast_early_cutoff` is disabled). Always pair `interface_inputs` with narrowed self-step `inputs` (otherwise default `["**/*"]` exact-hashes everything and disables AST cutoff).

### Kubernetes PVC Access Modes (`RWO`, `ROX`, `RWX`)
Standard PersistentVolumeClaim sharing modes referenced in Helm deployment guides: **`RWO`** (*ReadWriteOnce*, single node), **`ROX`** (*ReadOnlyMany*, shared read-only across nodes), and **`RWX`** (*ReadWriteMany*, shared read-write across nodes). Air-gapped Pool B caches use `ROX`/`RWX` PVCs (or OCI `ImageVolume`), while Pool A avoids `RWX` via L1 CAS.

### `L1 CAS` (`L1CasStore`) vs. `L2 CAS`
Sumex's two-level content-addressed blob storage, analogous to CPU L1/L2 caches:
- **L2 CAS (`CasStore`):** Global store inside `sumex-server --data-dir` holding workspace file blobs, declared `step.outputs`, SLSA JSON statements, and raw/scrubbed logs by SHA-256 (pruned by periodic GC and `POST /admin/gc`).
- **L1 CAS (`L1CasStore`):** Isolated Pod-local blob cache on each remote `sumex-worker` (`emptyDir` / NVMe). Workers fetch only missing SHA-256 blobs over gRPC `FetchBlobs` (`99.84%` L1 hit rate on warm NestJS edits, `5.6 ms` sync).

### OCI `ImageVolume` (`KEP-4639`)
Kubernetes `>= 1.31` volume source (`1.33+` beta) that mounts a container image or OCI artifact read-only directly into a Pod without creating an `RWX` PersistentVolumeClaim. Used by `kataPool.offlineCache.imageVolume` to distribute pre-hydrated Cargo dependency trees to node-local caches for air-gapped Pool B Kata microVMs ([Pool B Offline Caches](../how-to/kata-offline-cache.md)).

### `CasGrammarCache` & `WasmGrammarManifest`
Optional library-level WASM grammar cache (`--features wasm-grammars`) storing SHA-256-verified `tree-sitter` language packs in CAS for `AST_EARLY_CUTOFF` and snippet symbol resolution without recompiling Rust crates.

### L2 CAS LRU Quotas & 95% Watermark GC
Bounded disk retention pairing separate deduplicated `--compiler-cache-max-bytes` and total `--gc-max-bytes` LRU caps with debounced 95% watermark async GC wakeups. Uses read-snapshot conditional `rowid` deletes and a `64 MiB` per-connection SQLite `journal_size_limit` so bursty CI stays bounded without racing live writes.

### Per-Mutant CAS Cache (`mutant_cache`), Two-Phase `nextest` & Baseline Ratchet
Rust mutation-testing accelerators in `sumex-mutants` / `sumex-mutants-diff`: `mutant_cache` (via `SUMEX_MUTANT_CACHE_SEED`/`OUT`) caches passing `caught`/`unviable` mutant outcomes separately from step `EXACT_CAS`; two-phase `nextest` runs targeted `-E` module tests first; `--coverage` skips uncovered diff lines; and `--baseline-file` enforces a versioned mutation ratchet (`0` survivors remains default).

### Remote `sccache` WebDAV (`/cache/sccache`) & `SccacheWebDavProxy`
Zero-PVC distributed Rust compiler cache backed by L2 `CasStore`. Workers route `sccache` through a host-side nonce-authenticated loopback `SccacheWebDavProxy` (isolating keys per `repo_id`, keeping `SCCACHE_WEBDAV_TOKEN` out of sandboxed environments, and propagating per-step Landlock `TMPDIR`). Control Plane rejects admin `--auth-token` and enforces dedicated `--compiler-cache-{rw,ro}-token` (Pool B read-only `403`).

### `SUMEX_DIFF_FILE`
Read-only path injected into materialized `VirtualWorkspace` steps carrying the active `unified_diff` so tools like `sumex-mutants-diff` can execute `--in-diff` checks without requiring a `.git` directory inside the sandbox.

### `ToolchainCacheLayout`
Worker-side (plus standalone `sumex-server --runner overlay` and `--runner hybrid` Tier 0) persistent incremental compiler cache injection under `--toolchains-dir` (`GOCACHE`, `GOMODCACHE`, `MAVEN_OPTS` `-Dmaven.repo.local=... -Daether.syncContext.named.factory=file-lock -Daether.syncContext.named.nameMapper=file-gav`, `npm_config_cache`, `BUN_INSTALL_CACHE_DIR`, `UV_CACHE_DIR`, `PIP_CACHE_DIR`, `PLAYWRIGHT_BROWSERS_PATH`, and opt-in per-slot `CARGO_TARGET_DIR`). Eliminates cold dependency re-downloads while isolating each step's workspace. Not active on standalone `sumex-server --runner local` or inside Firecracker guests.

### `SQLite WAL` (Write-Ahead Logging)
Embedded single-file SQLite database mode allowing concurrent reads without locking readers out during writes (and zero external database process). Powers Sumex's Control Plane `action_cache`, persisted runs, and `/finops` metrics under `--data-dir`.

---

## 3. Execution Tiers, Workers & Kubernetes Isolation

### `AF_VSOCK`
Linux kernel virtio socket family allowing a host hypervisor (`FirecrackerRunner`) and guest VM to exchange byte streams directly without configuring virtual Ethernet NICs, IP routing, or TCP firewalls. Inside Sumex's Firecracker rootfs (`deploy/scripts/build-rootfs.sh`), guest `/init` listens on `VSOCK` port `5000` via `socat ... EXEC:'/bin/sh'`.

### Circuit Breakers (PR `RUNNER_ERROR`, Pool B & `retries_suppressed`)
Sumex maintains two circuit breakers plus honest retry tracking:
- **PR `RUNNER_ERROR` (`3/3`):** Stops re-running repeated runner failures on the same commit until a new push or manual re-run (`/recheck`, Check Suite Re-run, `POST /admin/github/rerun`).
- **Pool B availability (`--k8s-circuit-breaker-threshold`):** Opens after consecutive Kata claim failures (default `3`) for `--k8s-circuit-breaker-backoff-secs`.
- **`retries_suppressed`:** Tracks non-retryable timeouts/`OOMKilled` outcomes separately so reports never claim `3/3` retries were exhausted when retries were suppressed.

### Pool A Peer Failover (`DeadlineExceeded`)
Bounded retry policy for `pre_pr` steps with `timeout_ms <= 300000`: when a Pool A worker returns `DeadlineExceeded`, `sumex-server` retries once on a distinct healthy Pool A peer without penalizing worker transport health.

### Kata Release Warm Pool (`--k8s-release-warm-pool`) & Ephemeral Release Token Injection
Dual-Pool B split keeping untrusted PR microVMs (`--k8s-warm-pool`) air-gapped and credential-free. Authoritative `stage: "release"` + `isolation: "ephemeral_vm"` steps with `--github-release-token-injection` claim a separate TCP-`443`-egress release pool, receive a single-repo `contents: write` `GH_TOKEN`/`GH_REPO` scrubbed via `runtime_secrets`, and revoke it on exit (`DELETE /installation/token`).

### Pool B `OOMKilled`, `sandbox_cgroup_only` & Memory-Budget Guard
Under Kata `sandbox_cgroup_only = true`, guest RAM, `cloud-hypervisor`, `virtiofsd`, and any `medium: Memory` `emptyDir` (`cacheMedium`/`tmpMedium`) share one Pod cgroup (`limits.memory + RuntimeClass.overhead.podFixed.memory`). `sumex-server` inspects Pod termination state to report `OOMKilled` directly instead of generic HTTP/2 errors, while Helm fails closed unless `limits.memory > sum(memory emptyDirs) + kataPool.memoryEmptyDirOverheadMi`.

### Warm Trunk Routing
Policy routing rule permitting explicit `isolation: "warm"` steps on authoritative, clean default-branch pushes (`preapplied_diff`, no `extra_files`, no `.sumex/` or test-removal violations) to stay on Pool A while keeping `RiskLevel::High` intact (`isolation: "auto"` still uses Pool B when configured).

### `ConsistentHashRing` & `fetch_lock` Coalescing
Pool A cluster scheduling and transfer strategy: a 64-virtual-node SHA-256 consistent hash ring keyed by `repo_id` routes repeat runs back to warm affinity Pods (paired with least-loaded spillover `(oversized_penalty, load_milli, ring_rank)`), while a per-worker `fetch_lock` mutex serializes `L1CasStore` checks and `FetchBlobs` RPCs so overlapping cold workspace blobs download once (`1x` instead of `Nx`; disjoint fetches on the same worker wait behind the lock).

### Copy-on-Write (`CoW`) & `fuse-overlayfs`
Filesystem layering technique where reads come from a shared base workspace and writes go into a thin private scratch layer without duplicating unchanged files upfront. `fuse-overlayfs` lets unprivileged processes mount overlay layers in user space (`--runner overlay`, `~24.8 ms` `ki=off`, `~97.4 ms` default Linux kernel isolation).

### `FirecrackerRunner` (`--runner firecracker`)
Hardware-virtualized Linux KVM microVM isolation backend restoring pre-warmed memory snapshot slots and executing commands over `AF_VSOCK` (`~61.2 ms` E2E, `~4.8 ms` VM restore). Requires `/dev/kvm`, `vmlinux`, and an ext4 `rootfs.ext4` (mounted read-only while workspaces run in `/tmp` tmpfs). Uses fixed `1 vCPU` / `128 MiB` snapshot settings, sends base64-packed workspaces to guest `/bin/sh`, and does not forward `step.env_allowlist`, `ToolchainCacheLayout`, or declarative `services`.

### Hybrid Spillover (`--runner hybrid` / "Tier 0")
Execution mode combining fast local slots inside `sumex-server` (**Tier 0**, controlled by `--local-slots`, `--local-vcpus`, and `--hybrid-local-backend`, tracking slots and `vcpus` rather than `memory_mb`) with automatic overflow to remote Kubernetes/Docker **Pool A** `sumex-worker` nodes when local capacity is saturated.

### Kata Containers & `kata-clh-runtime-rs`
Open-source Kubernetes container runtime (`RuntimeClass`) that runs each Pod inside a lightweight **Cloud Hypervisor** hardware virtual machine instead of sharing the host Linux kernel—providing VM-level isolation inside standard Kubernetes Pod specs for **Pool B**.

### KEDA (Kubernetes Event-Driven Autoscaling)
Kubernetes autoscaling controller (`ScaledObject`) that scales worker Deployments off external queue metrics rather than reactive Pod CPU usage. Sumex's Helm chart uses KEDA to poll `GET /cluster/status` (`cluster.queued_steps`) for **Model C** burst scaling.

### Linux Kernel Isolation (`Landlock`, `seccomp-bpf`, `cgroups v2` & Namespaces)
Four defense-in-depth Linux confinement layers enabled in `best-effort` mode by default on `--runner overlay` (opt-in on `local`, fail-closed in `strict`):
- **`Landlock`:** Restricts filesystem paths per step (RW workspace/caches/private `TMPDIR`, RO `$CARGO_HOME` and curated `/etc`/`/proc`).
- **`seccomp-bpf` & `cgroups v2`:** Blocks high-risk syscalls (plus x32 ABI) and caps CPU/memory/PIDs; namespaces isolate mount/UTS/IPC (plus optional network via `--sandbox-isolate-network`).

### `LocalIsolatedRunner` (`--runner local`)
Default single-host runner executing direct argv `command`/`commands` with empty-base env scrubbing, nested-PGID `/proc` descendant teardown (`kill_process_tree`), partial timeout output plus redacted `/proc` snapshots, and `timeout_ms` enforcement. Defaults to `--kernel-isolation off` (opt-in `best-effort` | `strict` adds cgroups v2, Landlock with RO `$CARGO_HOME`, `seccomp-bpf` with x32 ABI block, and namespaces).

### MicroVM (`Firecracker` & `Cloud Hypervisor`)
A lightweight hardware-virtualized Linux KVM virtual machine running its own dedicated guest kernel without legacy PC emulation (no BIOS, PCI, or USB bloat). Delivers VM kernel isolation with `~4.8 ms` snapshot restore (`Firecracker`) or `~28 ms` pre-warmed Pod claim (`Kata` / `Cloud Hypervisor`) instead of `10–22 s` traditional VM boot ([What Is a MicroVM?](../explanation/why-these-technologies.md#6-why-risk-tiered-isolation-and-what-is-a-microvm)).

### Model C (Queue-Driven Horizontal Autoscaling)
Autoscaling pattern in [RFC-002](../RFC-002-DISTRIBUTED-K8S.md) using `GET /cluster/status` (`cluster.queued_steps`, `total_workers`, `total_slots`, `in_flight_slots`) to drive a KEDA `ScaledObject` so Pool A scales immediately on queued CI steps rather than waiting for reactive Pod CPU saturation.

### `mTLS` (Mutual TLS) & `SAN`
**`mTLS`** (*Mutual TLS*) authenticates both sides of a gRPC connection: `sumex-server` and `sumex-worker` verify each other's PEM certificates against `--grpc-ca-cert`. **`SAN`** (*Subject Alternative Name*) lists valid hostnames/IPs inside a TLS certificate (overridable via `--grpc-tls-domain`).

### `OverlayIsolatedRunner` (`--runner overlay`)
Rootless fast-path runner combining `LocalIsolatedRunner`'s env/process isolation with `fuse-overlayfs` (or kernel overlay) Copy-on-Write workspace layering (`~24.8 ms` `ki=off`, `~97.4 ms` default `best-effort`) and automatic filtered-copy fallback on macOS or containers without FUSE. Defaults on Linux to `--kernel-isolation best-effort` (cgroups v2, Landlock with RO `$CARGO_HOME`, `seccomp-bpf` with x32 ABI block, and namespaces with graceful degradation).

### Pool A (Warm Long-Lived Workers)
Plain-English role: **Persistent worker Pods/containers** registered via gRPC (`--runner cluster` or `hybrid`). Uses `ConsistentHashRing` repo affinity, L1 CAS delta sync, and `ToolchainCacheLayout` compiler caches for fast trusted or routine pre-PR builds.

### Pool B (Zero-Trust Ephemeral MicroVMs)
Plain-English role: **Single-use Kata microVM Pods** claimed per step over HTTP/TLS (`~28 ms` warm claim, `114.4 ms` E2E; `0 ms` claim on steps 2..N via run-scoped leases) via `kubernetes-sigs/agent-sandbox` for `HIGH`-risk diffs, untrusted fork PRs, `stage: "release"` builds, `isolation: "ephemeral_vm"` steps, or `--runner k8s-sandbox`, then immediately destroyed (or run-scoped via `--k8s-run-scoped-leases` for non-release `HIGH`-risk steps).
- **Fail-closed vs. fallback:** Requires `--k8s-api-url` + `--k8s-warm-pool`. Explicit `isolation: "ephemeral_vm"` and untrusted PRs (`require_ephemeral_vm`) **fail closed** (`RunnerError::Remote`) when Pool B is unconfigured, even under `cluster`/`hybrid` (and `--runner k8s-sandbox` fails closed at startup). Only trusted `HIGH`-risk diffs and `isolation: "auto"` + `stage: "release"` fall back to Pool A (or Tier 0 local).

### `PSI` (Pressure Stall Information)
Linux kernel telemetry (`/proc/pressure/{cpu,io}`) reported by `sumex-worker` alongside memory and disk usage so `sumex-server` dynamically throttles `effective_slots` before a node saturates.

### Run-Scoped Leases (`--k8s-run-scoped-leases`)
Default Pool B optimization reusing up to `--k8s-max-claims-per-run` ephemeral Kata microVM `SandboxClaim`s across non-release `HIGH`-risk steps within the **same `run_id`** (sharing disposable `emptyDir` `CARGO_TARGET_DIR` + L1 CAS) and destroying them unconditionally when the run ends. `release` and `isolation: "ephemeral_vm"` always use 1 VM per step.

### `SandboxTemplate`, `SandboxWarmPool` & `SandboxClaim` (`kubernetes-sigs/agent-sandbox`)
Kubernetes Custom Resources (`extensions.agents.x-k8s.io/v1beta1`) that eliminate cold `4–7 s` Kata Pod boot times: `SandboxTemplate` defines the hardened Kata worker Pod + `Managed` `NetworkPolicy`; `SandboxWarmPool` keeps pre-booted idle microVM Pods ready; and `sumex-server` allocates one atomically per step via `SandboxClaim` and deletes it immediately after completion.

### `UDS` (Unix Domain Socket)
Local kernel-mediated IPC socket on the filesystem (no TCP port). Used by `sumex-worker` for persistent `sccache` daemons (`sxsc-ro-` vs. `sxsc-rw-` sockets) and local sidecar coordination.

---

## 4. AI Agents, MCP, Distillation & FinOps

### Agentic FinOps (`GET /finops` / `get_finops`)
Persistent SQLite WAL and Prometheus telemetry tracking autonomous coding-agent convergence loops (`avg_convergence_loops`), `converged_sessions`, `abandoned_sessions`, `patch_to_feedback_ms`, cache hits (`EXACT_CAS` / `AST_EARLY_CUTOFF` / misses), `tokens_saved`, and `compute_vcpu_ms`.
- **Accounting notes:** `compute_vcpu_ms` multiplies `duration_ms` by declared DSL `resources.vcpus`; `tokens_saved` uses a 4-byte/token estimate; `abandoned_sessions` counts `session_id`s with no passing run yet (and GitHub PR/branch/cron runs also synthesize `session_id`s—see [AI Agents, Distillation & FinOps](../explanation/agent-workflows-distillation-finops.md#4-agentic-finops--telemetry-get-finops-metrics-otel)).

### Diagnostic Distillation (`sumex-distill`)
Log-compression pipeline (`DiagnosticParserRegistry`) stripping ANSI escapes and parsing compiler/test output (`cargo` JSON / `rustc` / native `cargo test` panics, `tsc`, `jest`/`vitest`, `pytest`/`ruff`/`mypy`, `go`, `junit`/`maven`/`gradle`/`javac` XXE-safe XML & build logs, OASIS `sarif`, `generic`, plus 8-line tail fallback) into compact JSON diagnostics (`75%–96%` smaller than raw logs while leaving full scrubbed logs in L2 CAS). Source snippets use a 4-line window with `tree-sitter` `.scm` `enclosing_symbol` context (`256 KiB` AST parse cap), `50`/step storage cap, and optional MCP `max_tokens` budget.

### `evalStep` (LLM-as-a-Judge)
Optional post-DAG semantic evaluation gate (`evals: [evalStep(...)]`) calling an OpenAI-compatible `--eval-endpoint` (`/chat/completions`, `temperature: 0.0`, `https://` required for non-loopback hosts with `--eval-api-key`) with randomized anti-injection delimiters, `--eval-allowed-model` enforcement, rubric redaction, `step_summary_json` (`16 KiB` cap), and `unified_diff` (`8000` B cap with explicit `[TRUNCATED: ...]` notice; `extra_files` omitted). Fails closed with `SKIPPED (unconfigured)` for `blocking: true` when `--eval-endpoint` is unset.

### MCP (`submit_patch`, `get_run_status`, `get_distilled_diagnostics`, `get_finops`, `cancel_run`, `get_step_logs`)
Model Context Protocol Streamable HTTP/SSE interface (`POST /mcp`, `GET /mcp`, protocol `2025-03-26`) letting AI coding agents validate diffs synchronously, asynchronously (`wait_for_completion: false`), or with `notifications/progress` SSE streaming, cancel active runs, inspect secret-redacted raw step logs, poll run status, read compact failure diagnostics, and query convergence FinOps without host shell access or Git branch commits.

### `OTLP` (OpenTelemetry Protocol)
Standard HTTP/protobuf telemetry export protocol enabled via `--otlp-endpoint` to push OpenTelemetry metrics (`<endpoint>/v1/metrics`) alongside Prometheus `GET /metrics`.

### Semantic AST Diff
Compact PR review summary rendered in `Sumex Policy` Check Runs and sticky PR comments (`+added`, `~modified`, `-removed/breaking` public API symbols vs. internal-only files), computed via `tree-sitter` so reviewers spot breaking interface changes quickly.

### Sumex Agent Pack
Distributable Apache-2.0 bundle of 5 CI/CD skills (`sumex-precommit-verify`, `sumex-pipeline-author`, `sumex-migrate-gha`, `sumex-triage-diagnostics`, `sumex-ops-and-runners`), the `sumex-ci-architect` subagent, and MCP client configs installed by `sumex init --agents`.

---

## 5. Policy, Governance, Secrets & Supply Chain

### Audit Ledger (`audit.jsonl`, `GET /audit/verify` & `--audit-recover-truncated-tail`)
Append-only SHA-256 hash-chained ledger under `--data-dir/audit.jsonl` recording verdicts, actors, and run outcomes (`prev_hash` -> `entry_hash` from `GENESIS_HASH`). Verify integrity with `GET /audit/verify`. Opt-in one-shot `--audit-recover-truncated-tail` trims only an unterminated trailing line after a hard crash; newline-terminated or mid-file corruption always fails closed.

### Partitioned HTTP Rate Limits
Three independent token-bucket limiters preventing browser or cache bursts from starving CI RPCs: general API (`120/s`, burst `240`, conc `128`), `/cache/sccache` (`600/s`, burst `1200`), and `/ui` (`30/s`, burst `60`, conc `32`), plus `64` concurrent SSE streams (`300 s` idle timeout).

### Blast Radius
Pre-execution risk heuristic scored from deduplicated touched file count and **21** default sensitive prefixes (including `.sumex/`, `auth/`, `security/`, `deploy/`, `.github/workflows/`, `Dockerfile`/`Dockerfile.*`, manifests, and lockfiles), matching root prefixes, nested path segments, and trailing `*` stems. Formula: `min(files / 20, 0.6) + (0.50 + (sensitive_hits - 1) * 0.15).min(0.80)` when `sensitive_hits > 0`, clamped to `1.0`. Even 1 hit scores `>= 0.55` (`MEDIUM / HUMAN_REVIEW_REQUIRED`); Stage 1 rules escalate to `HIGH`.

### Browser Security Headers (`CSP`, `Trusted Types`, `CORP`, `COOP`)
Hardening headers applied to the embedded `/ui` Web Run Inspector: **`CSP`** (*Content Security Policy*) and **Trusted Types** block DOM script injection; **`CORP`** (*Cross-Origin-Resource-Policy*) and **`COOP`** (*Cross-Origin-Opener-Policy*) restrict `/ui` to `same-origin`.

### `cap-std` (Capability-Based Filesystem Confinement)
Rust filesystem library enforcing directory-handle confinement so operations cannot traverse outside a workspace root via `..`, Windows drive prefixes, or symlink escapes—used across `VirtualWorkspace`, `sumex-runner`, `sumex-worker`, and `sumex-distill`.

### `DSSE`, `PAE`, `Rekor v2` & `RFC 3161 TSA`
Cryptographic provenance signing primitives: **DSSE** (*Dead Simple Signing Envelope*) wraps in-toto/SLSA statements using canonical **PAE** (*Pre-Authentication Encoding*). Optional Cosign signing records transparency proofs in **Rekor v2** and automatically fails over to an **RFC 3161 TSA** (*Time Stamping Authority*) when Rekor is unreachable.

### Future Governance Terms (`PEP`, `SPIFFE`, `OpenVEX`)
Roadmap governance standards (`v0.4.0`–`v1.0.0`): **`PEP`** (*Policy Enforcement Point*, planned Cedar runtime evaluator), **`SPIFFE`** (*Secure Production Identity Framework for Everyone*, cryptographic X.509-SVID workload identity), and **`OpenVEX`** (*Vulnerability Exploitability eXchange*, machine-readable exploitability statements paired with SBOMs).

### `OPA` & `Rego` (Offline IaC Policies)
*Open Policy Agent* and its declarative policy language (`Rego`), used strictly offline via `conftest` (`deploy/policies/`) in CI to enforce Helm, Kubernetes, and Docker security invariants—never embedded in runtime binaries.

### Opt-in TDD Gate (`--require-tests-on-src-change`)
Optional policy check (`SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE=true`, disabled by default) flagging patches that modify any recognized production source file (`.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.pyi`, `.go`, `.java`) or non-test path under `src/`/`/src/` without adding or updating tests (`MISSING_TESTS_FOR_CODE_CHANGE`).

### `PolicyEngine`, `PolicyDecision` & `RiskLevel`
Two-stage pre-execution guardrail evaluator grading patches across Stage 1 rules (leaked secrets, `GIT binary patch`, `.sumex/` agent trust separation, *Test Integrity Delta*, opt-in TDD gate) and Stage 2 *Blast Radius*:
- **`RiskLevel`:** `"LOW"`, `"MEDIUM"`, or `"HIGH"` (Stage 1 rules reach `"HIGH"`; Blast Radius alone caps at `"MEDIUM"`).
- **`PolicyDecision`:** `"AUTO_MERGE"` (eligibility verdict meaning low-risk/no human governance gate needed; automatic merging is opt-in via `--auto-merge-mode`, default `disabled`), `"HUMAN_REVIEW_REQUIRED"`, or `"BLOCK"` (`BLOCKED_BY_POLICY` rejects pre-dispatch). `"ALLOW"` is used only as a pre-evaluation queued placeholder.

### `PolicyEngine` Violation Codes & Audit States

| Code | Origin | Risk | Decision | Plain-English Trigger |
| :--- | :--- | :--- | :--- | :--- |
| `SECRET_LEAK_AWS_KEY` | PolicyEngine Stage 1 | `HIGH` | `BLOCK` | Added diff or `extra_files` matches an AWS access key pattern |
| `SECRET_LEAK_GITHUB_TOKEN` | PolicyEngine Stage 1 | `HIGH` | `BLOCK` | Added diff or `extra_files` matches a GitHub personal access token pattern |
| `SECRET_LEAK_PRIVATE_KEY` | PolicyEngine Stage 1 | `HIGH` | `BLOCK` | Added diff or `extra_files` contains a PEM or PGP private key header |
| `SECRET_LEAK_API_KEY` | PolicyEngine Stage 1 | `HIGH` | `BLOCK` | Added diff or `extra_files` matches a provider API key pattern (OpenAI, Anthropic, Slack, Google, GitLab, npm) |
| `BINARY_PATCH_BLOCKED` | PolicyEngine Stage 1 | `HIGH` | `BLOCK` | `GIT binary patch` submitted while secret blocking is enabled (default) |
| `BINARY_PATCH_REQUIRES_REVIEW` | PolicyEngine Stage 1 | `HIGH` | `HUMAN_REVIEW_REQUIRED` | `GIT binary patch` submitted when secret blocking is disabled |
| `PIPELINE_MODIFIED_BY_AGENT` | PolicyEngine Stage 1 | `HIGH` | `HUMAN_REVIEW_REQUIRED` | AI agent or bot patch modifies `.sumex/` |
| `PIPELINE_MODIFIED` | PolicyEngine Stage 1 | `HIGH` | `HUMAN_REVIEW_REQUIRED` | Human patch modifies `.sumex/` (unconditional trust separation) |
| `TEST_ASSERTIONS_REMOVED` | PolicyEngine Stage 1 | `HIGH` | `HUMAN_REVIEW_REQUIRED` | Net removal of test functions/assertions, tautological replacement, or deleted test file |
| `LINT_OR_TEST_SUPPRESSION_ADDED` | PolicyEngine Stage 1 | `>= MEDIUM` | `HUMAN_REVIEW_REQUIRED` | Added compiler/linter suppression or ignored/skipped-test directive |
| `MISSING_TESTS_FOR_CODE_CHANGE` | PolicyEngine Stage 1 (opt-in) | `>= MEDIUM` | `HUMAN_REVIEW_REQUIRED` | Production source edit without accompanying test update (`--require-tests-on-src-change`) |
| `UNTRUSTED_PR_REQUIRES_REVIEW` | Control Plane (`SumexEngine`) | `HIGH` | `HUMAN_REVIEW_REQUIRED` | Cross-repo/fork PR or author outside `OWNER`/`MEMBER`/`COLLABORATOR` |
| `UNTRUSTED_FORK_PR_PIPELINE_PINNED` | Control Plane (`SumexEngine`) | `HIGH` | `HUMAN_REVIEW_REQUIRED` | Untrusted fork PR modified `.sumex/pipeline.ts`; Control Plane pinned base-branch pipeline (`#365`) |
| `BRANCH_DIFF_TRUNCATED_SPAN` | GitHub Poller (`git_mirror`) | `HIGH` | `HUMAN_REVIEW_REQUIRED` | Branch-push commit span exceeded diff inspection cap; escalated conservatively |
| `BRANCH_DIFF_TRUNCATED_NON_ANCESTOR` | GitHub Poller (`git_mirror`) | `HIGH` | `HUMAN_REVIEW_REQUIRED` | Non-ancestor / force-pushed branch diff could not be inspected cleanly |
| `BRANCH_DIFF_UNAVAILABLE` | GitHub Poller (`git_mirror`) | `HIGH` | `HUMAN_REVIEW_REQUIRED` | Branch-push diff could not be computed from mirror; escalated conservatively |

> [!NOTE]
> **`ON_DEMAND_COMMAND_REJECTED`** is recorded as an `audit.jsonl` `run_state` (with `policy_decision: "BLOCK"`)—not a `PolicyEngine` patch violation—whenever a `/test` PR comment fails collaborator write-permission checks or command validation.

### Reward Hacking
Failure mode in AI-assisted coding where an autonomous agent optimizes for a green CI check by deleting failing test assertions or adding suppression/ignore directives (`#[allow]`, `@ts-ignore`) rather than fixing the underlying defect. Blocked by `PolicyEngine`'s [`Test Integrity Delta`](#test-integrity-delta).

### `SecretVault`
**Redaction-only** Control Plane scrubber reading `--secrets-file` JSON and `SUMEX_SECRET_<NAME>` env vars (plus server auth/GitHub/eval/K8s tokens) to mask registered secret values and common token patterns (`[REDACTED_BY_SUMEX]`) before logs enter CAS, diagnostics, or GitHub Check Runs. Unlike HashiCorp Vault or GitHub Actions Secrets, `SecretVault` **never** injects variables into step processes.

### `SARIF 2.1.0`
OASIS Static Analysis Results Interchange Format—the standard JSON output produced by CodeQL, Semgrep, Trivy, and Uirapia. Parsed natively by `sumex-distill` (`distiller: "sarif"`) with rule templates, CWE/CVSS/EPSS/KEV metadata, and `codeFlows` stack traces.

### SLSA v1.0 Provenance
Content-addressed **in-toto v1 / SLSA Provenance v1.0** JSON statement stored in local L2 CAS (`provenance_cas_hash`) linking virtual workspace digests, `base_commit`, actor metadata, runner backend, and step log SHA-256 hashes. Supports canonical DSSE v1 envelopes and optional Cosign signing (`--provenance-signing`, Rekor v2 -> RFC 3161 TSA failover, stored at `provenance_bundle_cas_hash`, `#70`).

### `SSRF`, `XXE` & `TOCTOU`
Web/security flaw classes mitigated by Sumex: **`SSRF`** (*Server-Side Request Forgery*, blocked on `evalStep` URLs/redirects), **`XXE`** (*XML External Entity* injection, blocked by ignoring `DOCTYPE`/`ENTITY` in the `junit` distiller), and **`TOCTOU`** (*Time-of-Check to Time-of-Use*, prevented on `/merge` via SHA pinning and timestamp checks).

### `SSVC` (`ACT` / `ATTEND` / `TRACK*` / `TRACK`), `KEV`, `EPSS`, `CVSS` & `CWE`
Vulnerability triage taxonomy surfaced in SARIF/Uirapia PR review summaries:
- **`SSVC`** (*Stakeholder-Specific Vulnerability Categorization*): Maps findings into `ACT` (immediate), `ATTEND` (urgent), `TRACK*` (closely monitor), or `TRACK` (routine).
- **Inputs:** **KEV** (CISA Known Exploited Vulnerabilities), **EPSS** (Exploit Prediction Scoring System probability), **CVSS** (severity score), and **CWE** (Common Weakness Enumeration ID).

### `Sumex CI` vs. `Sumex Policy`
Decoupled GitHub Check Runs published per PR/push: `Sumex CI` reports execution outcomes and hard security blocks (`success` or `failure`), while `Sumex Policy` reports governance review requirements independently (`success`, `action_required`, or `failure`) so requiring `Sumex CI` in branch rulesets never deadlocks human review.

### `Test Integrity Delta`
Pre-execution anti-reward-hacking check using **per-function** `tree-sitter` AST checks across Rust, TypeScript/JS, TSX/JSX, Python, Go, and Java (stopping cross-hunk assertion pooling, pure-rename disabling, dead branches, and post-return assertions; regex fallback for unparseable hunks, Rust `.expect()` exempt). Escalates removed assertions/tests (`TEST_ASSERTIONS_REMOVED` -> `"HIGH"`) or added suppressions/skips (`LINT_OR_TEST_SUPPRESSION_ADDED` -> `>= "MEDIUM"`) to `"HUMAN_REVIEW_REQUIRED"`.

### Trust Separation
`PolicyEngine` rule analogous to `CODEOWNERS` protection on `.github/workflows/`: **any** edit touching `.sumex/` (regardless of `actor.kind`) unconditionally elevates risk to `"HIGH"` and sets `"HUMAN_REVIEW_REQUIRED"` (`PIPELINE_MODIFIED_BY_AGENT` for agents/bots, `PIPELINE_MODIFIED` for humans).

---

## 6. GitHub Integration & External Tools

### Outbound ETag Poller & Sticky PR Evidence Comment
GitHub integration polling PRs, default-branch pushes, and `v*` tags outbound using `If-None-Match` ETags (`304 Not Modified` responses avoid rate-limit spend) and RS256 App JWTs—zero inbound webhooks. Maintains one sticky PR evidence comment summarizing Semantic AST Diff, Blast Radius, eval/SARIF counts, merge queue status, and `/recheck`, `/test`, `/merge` triggers (neutralizing Markdown links/`@mentions`).

### Release Attestations (`.intoto.jsonl`) & npm Trusted Publishing (OIDC)
GitHub Releases attach SHA-256 checksums, keyless Cosign signatures, GitHub Artifact Attestations (`.intoto.jsonl`), and the attested `sumex-sdk-*.tgz` tarball. Publishing `@sumex/sdk` to `npmjs.com` uses keyless Node.js 24 OIDC Trusted Publishing gated behind `NPM_TRUSTED_PUBLISHING_ENABLED=true`.

### Two-Plane Hybrid CI/CD
Sumex's operational pattern for combining fast self-hosted CI (`sumex-server` executing PRs, `post_merge` docs deploys, `release` verification, and `scheduled` scans via `.sumex/pipeline.ts`) with minimal GitHub-hosted OIDC workflows in `.github/workflows/` (such as CodeQL, OpenSSF Scorecard result publishing, multi-arch container signing, and `macos-15` smoke tests).

### Uirapia
**Optional external** open-source Rust application-security CLI (`uirapia scan .`) used in Sumex's own CI gates and evaluated as the `sast-uirapia` job in the [CharlesCD benchmark](../BENCHMARK-CHARLESCD.md) for sub-second SAST, secret scanning, reachable SCA, and container/Helm/IaC checks. Not bundled into or required by `sumex-server`.
