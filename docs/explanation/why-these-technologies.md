# Why Sumex Uses Speculative CI/CD, DAGs, TypeScript, CAS, ASTs, Risk-Tiered Isolation & MicroVMs

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex adopts several tools and systems-engineering patterns that rarely appear together in conventional CI/CD platforms. Instead of inventing complexity for its own sake, each design choice solves a specific bottleneck in sub-second local feedback, autonomous AI-agent verification, and zero-trust pull-request isolation.

This guide answers **why each technology is here**, **what it actually means in plain English**, and **what concrete gain you get** compared to traditional YAML pipelines and ephemeral cloud VMs.

---

## 1. Why Speculative CI/CD and How Sumex Implements It

Traditional CI is **reactive**: checks start only *after* `git commit` and `git push`. That loop creates three concrete bottlenecks—especially when AI coding agents iterate autonomously:

- **Noisy Git history & slow human/agent feedback:** Developers and coding agents either commit unverified edits ("fix typo", "retry lint") or wait minutes per push while full cloud VMs boot (`10–22 s` tax per job) and dump megabytes of raw logs back into the LLM context window.
- **No pre-commit guardrails:** Secrets, missing tests, or unsafe edits to `.sumex/pipeline.ts` are discovered late instead of before a commit is even recorded.
- **Serialized merge bottlenecks (`O(N * T)`):** When concurrent PRs target `main`, traditional merge queues re-test one PR at a time after each merge lands.

Inspired by CPU speculative execution and database **Optimistic Concurrency Control (OCC)**, Sumex executes your pipeline against a disposable **hypothetical state** (*"what if this uncommitted diff or stacked PR batch were already merged?"*)—keeping verified results and cache entries if it passes, or discarding the temporary tree with zero Git side effects if it fails—shifting verification **left of `git commit` and ahead of serial merges** across two complementary loops:

![Why Speculative CI/CD: Pre-Commit Patch Speculation and OCC Merge Queue](../assets/diagram-speculative-cicd.svg)

### Loop 1: Pre-Commit & MCP Patch Speculation

1. **In-memory diff capture (zero Git mutation):** `sumex run` and `sumex watch` collect `git diff HEAD` plus `.gitignore`-aware untracked `extra_files` (enforcing `1 MiB` per file and `2 MiB` total payload caps, with SHA-256 change tracking in `watch`). AI agents send uncommitted `unified_diff` + `extra_files` directly via MCP `POST /mcp` (`submit_patch`). Nothing is committed, branched, or pushed.
2. **Hermetic `VirtualWorkspace` materialization (`sumex-core`):** On `sumex-server`, `VirtualWorkspace` builds a clean, isolated copy of your repository at `<base_commit>` without modifying your working tree: `CachedWorkspaceProvider` (LRU capacity `4`) extracts `<base_commit>^{tree}` via `git archive --format=tar` + `tar -xf -` (with filtered directory copy fallback outside Git), applies `unified_diff` using `git apply --whitespace=nowarn`, and writes `extra_files` through confined `cap-std` directory handles (rejecting `GIT binary patch`, `..` traversal, and symlink escapes).
3. **Policy gating, DAG execution & distilled verdict:** `sumex-dsl` evaluates `.sumex/pipeline.ts` inside `oxc` + `rquickjs`; `PolicyEngine` enforces secret blocking and workspace guardrails; `SumexEngine` skips cache-valid work in `0 ms` (`EXACT_CAS` / `AST_EARLY_CUTOFF`) or runs live steps in isolation tiers; `SecretVault` scrubs logs (`[REDACTED_BY_SUMEX]`); and `sumex-distill` emits token-compressed JSON plus `SLSA v1.0` JSON (`provenance_cas_hash`, optionally Cosign-signed at `provenance_bundle_cas_hash`) and `audit.jsonl`.

### Loop 2: Optimistic Concurrency Merge Queue (`SpeculativeMergeQueue`)

When `speculative_queue: true` is passed on gRPC `SubmitPatchRequest` or MCP `submit_patch` (not a `.sumex/pipeline.ts` field), multiple patches targeting the same `(repo_id, base_commit)` lane enter a speculative FIFO queue instead of waiting serially:

- **Why OCC scales (`O(T + log N)`):** Using touched-path conflict detection (`has_path_conflict`), an OCC queue schedules cumulative batches (`[P1]`, `[P1+P2]`, `[P1+P2+P3]`) concurrently. If `P2` fails, clean neighbor batches (`P1`, or rebuilt `P1+P3`) do not throw away clean work, while out-of-order passes wait cleanly in `PassedWaitingHead` cascade order.

| Capability | Status | Implemented vs. Remaining Boundary |
| :--- | :--- | :--- |
| **Loop 1: Pre-Commit / MCP Speculation** | **Shipped (`v0.2.0`)** | Full CLI (`run`/`watch`) & MCP `submit_patch`, `VirtualWorkspace`, DAG planning, `PolicyEngine`, `AST_EARLY_CUTOFF`, and distilled verdict |
| **Loop 2a: Engine Stacked Batch Execution & Auto-Merge** | **Shipped (`v0.2.0`, [`#67`](https://github.com/fike/sumex/issues/67))** | `merge_queue.rs` + `SumexEngine` execute concurrent stacked `[P1+P2]` virtual trees via `VirtualWorkspace::materialize_stack`, cascade `PassedWaitingHead` promotions, re-speculate after mid-queue ejection, and support opt-in `--auto-merge-mode` (`git-ff` / `github`) |
| **Loop 2b: GitHub Poller PR Stacking** | **Shipped (`v0.2.0`, [`#303`](https://github.com/fike/sumex/issues/303)/[`#323`](https://github.com/fike/sumex/pull/323))** | Outbound `GitHubPoller` supports `--github-speculative-queue` PR lane stacking into `SpeculativeMergeQueue` with GitHub App auto-merge |

*(See [Speculative Engine, Virtual Workspaces & Hermetic DSL](./speculative-engine.md#4-two-speculative-modes-pre-commit-patching--speculativemergequeue-occ) for state-machine details.)*

---

## 2. Why a DAG in CI/CD — and What You Gain

A **DAG (Directed Acyclic Graph)** models your CI pipeline as a graph of individual **steps (nodes)** connected by explicit **`depends_on` arrows (directed edges)** with **zero circular loops** (`DagSpec` rejects cycles statically before running anything).

If you currently put `cargo fmt && cargo check && cargo clippy && cargo test` inside a single shell script—or wire coarse job matrices in YAML—switching to a fine-grained step DAG delivers four measurable gains:

1. **Dependency-Driven Ready-Queue Parallelism:** Independent steps start concurrently in topological order, and each downstream step dispatches **as soon as its own `depends_on` predecessors pass** (`DagReadyQueue` with Longest-Processing-Time-First / LPT ordering, replacing rigid global wave barriers). Your wait time approaches the **critical path** (the longest dependency chain) rather than the sum of every job.
2. **Fail-Fast Short-Circuiting:** If a blocking step fails, Sumex stops dispatching downstream dependents immediately; in-flight siblings opting into `cancel_on_wave_failure: true` cancel right away to free worker slots, while normal siblings finish reporting diagnostics.
3. **Granular `0 ms` Cache & Blast-Radius Boundaries:** When each step declares narrow `inputs` globs, editing `docs/` skips Rust compilation (`0 ms` `EXACT_CAS`), and editing a private function body inside a core library can skip downstream consumer suites (`0 ms` `AST_EARLY_CUTOFF`). A monolithic `ci.sh` script invalidates the *entire* pipeline on any one-line edit.
4. **One Graph Sliced by Lifecycle or Target (`--stage`, `--step`):** The same `.sumex/pipeline.ts` DAG drives local `pre_pr` runs, `post_merge` site builds, `release` packaging, `scheduled` security audits, and targeted single-step loops (`sumex run --step clippy`) without maintaining separate pipeline files.

![Why a DAG and What Is AST Caching: Parallel Waves and Syntax Tree Cutoff](../assets/diagram-why-dag-and-ast.svg)

---

## 3. Why Sandboxed TypeScript Instead of YAML?

YAML was designed for static data serialization, not programmable CI logic. Once teams scale past three steps, YAML pipelines force engineers into "YAML programming":

- **Silent typos and late failures:** Broken indentation, misspelled keys, or subtle string-interpolation bugs often surface only *after* `git commit && git push` when GitHub Actions rejects the workflow.
- **No safe abstraction:** Sharing patterns across five microservices means copy-pasting blocks or relying on complex third-party Marketplace `uses:` actions.
- **Shell injection via `${{ ... }}`:** Mixing YAML template expressions inside `run:` shell strings is one of the top sources of CI/CD supply-chain vulnerabilities (`Dangerous-Workflow`).

At the same time, running an unrestricted `node pipeline.js` or `bash` script on a CI Control Plane is dangerous: an untrusted PR modifying `.sumex/pipeline.ts` could read host credentials, inspect files outside the workspace, or call external URLs during config parsing.

**Sumex takes a third path—hermetic, sandboxed TypeScript (`oxc` + `rquickjs`):**

| Dimension | Traditional YAML (`.github/workflows`) | Unconfined Node.js / Shell Config | Sumex Sandboxed TypeScript (`sumex-dsl`) |
| :--- | :--- | :--- | :--- |
| **Authoring & Refactoring** | No IDE type-checking; copy-paste heavy | Full IDE types, functions, loops | Full TypeScript autocomplete & helpers via optional `@sumex/sdk` |
| **Runtime Dependencies** | GitHub YAML parser + Marketplace actions | Requires Node.js/Bun/Deno on every host | **Zero Node.js/Bun/Deno runtime** (`oxc` + embedded `rquickjs` in Rust) |
| **Determinism** | Dynamic workflow expressions | Unbounded ambient clock, RNG, env, disk | **Starlark-class determinism** (`Math.random() -> 0`, `Date.now() -> 0`, UTC-pinned `Date` getters/`Date.parse`) |
| **Untrusted PR Safety** | `${{ ... }}` shell injection risks | Full host FS/network/env access | **`16 MiB` heap, `512 KiB` stack, `200 ms` cap**, zero host FS/net/env, `@sumex/sdk` imports only |
| **Step Execution** | Often wrapped in `sh -c` | Often spawns `child_process` shells | Explicit argument arrays (`command: string[]` / `commands: string[][]`, no `sh -c`) |

*(See [Speculative Engine, Virtual Workspaces & Hermetic DSL](./speculative-engine.md#3-hermetic-typescript-pipelines-sumex-dsl-oxc--rquickjs) and [Pipeline DSL & `@sumex/sdk`](../reference/pipeline-sdk.md) for the complete schema.)*

---

## 4. What Is Content-Addressed Storage (CAS) — and Why Build CI on It?

Most filesystems and CI caches are **location-addressed**: you look up data by *where* it lives or *what* you named it (for example `target/debug/app`, or a GitHub Actions cache key like `cargo-Linux-${{ hashFiles('Cargo.lock') }}`). If the file at that path is overwritten, corrupted, or drifts across branches, the path alone cannot tell you whether the contents still match.

**Content-Addressed Storage (CAS)** flips that model: **an object's address is the cryptographic hash (SHA-256) of its exact bytes.**

```text
Location-addressed:   "Give me whatever is currently at dist/bundle.js"
Content-addressed:    "Give me the exact bytes whose SHA-256 is 9f86d081..."
```

If two files anywhere in your repository, across ten branches, or across fifty PR runs contain the exact same bytes, they produce the exact same SHA-256 digest and collapse into a **single immutable object** on disk. If a single byte changes, the digest changes completely and points to a brand-new object.

![How Content-Addressed Storage (CAS) Works in Sumex: Blob Store vs. Action Cache](../assets/diagram-cas-blob-vs-action-cache.svg)

### You Already Use CAS in Everyday Open-Source Tools

CAS is not a Sumex invention—it is a proven systems pattern powering tools most engineers rely on daily:

| Open-Source Project | How It Uses CAS | Direct Parallel in Sumex |
| :--- | :--- | :--- |
| **Git** (*Pro Git: Git Objects*) | Stores file blobs, directory trees, and commits in `.git/objects/<2-hex>/...` addressed by content hash | `CasStore` stores immutable workspace blobs, logs, outputs, and SLSA JSON under `cas/objects/<2-hex>/<64-hex>` |
| **Bazel & Remote Execution API** (*REAPI*, **NativeLink**, **Buildbarn**) | Separates a **CAS** (immutable file blobs) from an **Action Cache** (maps `hash(command + env + input digests)` to cached results) | `cas/objects/` (L2 Blob Store) paired with SQLite WAL `action_cache` (`EXACT_CAS` and `AST_EARLY_CUTOFF` keys) |
| **pnpm** | Keeps one global content-addressable store and projects files into multiple workspaces via zero-copy **hard links** | `L1CasStore` stores read-only (`0o444`) blobs per worker Pod and stages step workspaces via hard links / OverlayFS |
| **Docker / OCI Images** | Identifies image layers by `sha256:...` digests; `docker pull` skips layers that `Already exist` locally | Shared-nothing `L2 -> L1` delta sync over gRPC `FetchBlobs` (`99.84%` warm L1 hit rate, `3.2×` fewer cold blobs, zero `RWX` NFS) |
| **Turborepo / Nx** | Fingerprints each task from its command, env vars, input files, and upstream dependencies to skip unchanged tasks | `EXACT_CAS` action keys skip passing steps in `0 ms` and replay logs, diagnostics, and declared `outputs` |
| **Nix** (*Content-Addressed Store*) & **Restic** | Verifies downloaded objects against their content hash without blind trust, and reclaims unreferenced blobs via mark-and-sweep GC | `CasStore::get_blob` / `L1CasStore::put_verified` recompute SHA-256 on read/write; `/admin/gc` sweeps unreferenced blobs safely |

### The Two Halves of Sumex's CAS: Blob Store + Action Cache

Just like Bazel's Remote Execution API, Sumex splits storage into two distinct layers inside `--data-dir`:

1. **The Blob Store (`cas/objects/<2-hex>/<64-hex>`):** Holds **immutable raw bytes**—workspace source files, secret-scrubbed logs, declared `step.outputs`, and SLSA v1.0 JSON statements / optional Cosign bundles—keyed strictly by their SHA-256 digest.
2. **The Action Cache (`sumex.db` SQLite WAL `action_cache` table):** Holds **step execution outcomes**—mapping an action fingerprint (`sha256:...` for `EXACT_CAS`, or `ast_sha256:...` for `AST_EARLY_CUTOFF`) to exit status, distilled JSON diagnostics, log blob digest, and output blob digests.

### Four Concrete Gains Over Traditional CI Directory Caches

1. **`0 ms` Safe Step Skipping (Memoization):** Unlike `actions/cache`, which still boots a VM and re-runs tests after unpacking tarballs, an Action Cache hit proves the exact inputs, command, environment, and platform already passed—replaying logs and restoring `step.outputs` in `0 ms`.
2. **Automatic Deduplication Across PRs & Agent Loops:** When an AI agent iterates 6 times on a single 20-line file in a 3,300-file repository, the other 3,299 blobs already exist once in CAS.
3. **Self-Verifying Integrity:** Because every blob's path *is* its SHA-256 hash, silent disk corruption or truncated network transfers are caught immediately when Sumex verifies the digest on read (`get_blob`) or worker ingest (`put_verified`).
4. **Millisecond Worker Sync Without Shared Storage (`RWX` NFS):** Remote `sumex-worker` Pods only fetch missing `sha256:...` digests from `sumex-server` into their local `L1CasStore`—cutting warm workspace sync to **`5.6 ms`** in the [CharlesCD benchmark](../BENCHMARK-CHARLESCD.md).

*(See [Caching, AST Early Cutoff & Shared-Nothing Sync](./caching-and-ast-cutoff.md) for the exact action key layout, on-disk sharding, `L1CasStore` delta sync, and concurrent garbage collection.)*

---

## 5. What Is an AST — and Why Use AST Caching?

An **AST (Abstract Syntax Tree)** is the structured tree representation a parser or compiler builds when reading source code. Instead of treating a `.rs` or `.ts` file as an opaque sequence of raw text bytes, an AST separates:

- **External API structure:** `pub fn`, `export interface`, parameter types, return types, struct fields, and traits;
- **Internal implementation details:** code comments, formatting, whitespace, and private function bodies `{ ... }`.

**What is `tree-sitter`?** `tree-sitter` is an ultra-fast, multi-language incremental parser written in C/Rust (the same engine powering syntax highlighting and code navigation in GitHub, Zed, and Neovim). It builds an accurate syntax tree across **Rust** (`.rs`), **TypeScript/TSX** (`.ts`, `.tsx`), **Python** (`.py`, `.pyi`), **Go** (`.go`), and **Java** (`.java`) in sub-milliseconds *without invoking `rustc`, `tsc`, `javac`, or language compilers*.

### Why Byte Hashing Isn't Enough (`EXACT_CAS` vs. `AST_EARLY_CUTOFF`)

Standard file caches (`EXACT_CAS`) compute a SHA-256 hash over **exact file bytes**. If you add one comment or refactor a private variable inside `core-lib`:

1. Raw SHA-256 changes (`8f2a...` -> `3c41...`), so `core-test` **must re-run** to verify your internal logic still passes.
2. Under byte-only caching, every downstream service (`app-test`, `api-test`) that `depends_on: ["core-test"]` *also* invalidates and re-runs its full test suite—even though no public function signature changed.

With **`AST_EARLY_CUTOFF`**, once `core-test` passes, `sumex-core` parses `interface_inputs` (`core-lib`) with `tree-sitter`, strips comments and private bodies, sorts normalized public signatures, and hashes them (`ast_sha256:...`). When `app-test`'s own `inputs` match exact bytes and the upstream signature matches, `app-test` skips in **`0 ms`**—so in CharlesCD, `butler-core` rebuilds honestly (`~7.9 s`) while `65` Jest tests (`59 s` on GHA / `15.5 s` cold) skip in `0 ms`, and untouched edits skip all `8/8` jobs in `0.09–0.34 s`.

And when static local inspection cannot prove safety (e.g., top-level Rust macros, `pub const fn`, or TypeScript exports missing explicit return types), `sumex-core` automatically falls back to exact whole-file SHA-256 hashing (`needs_exact`). See [Caching, AST Early Cutoff & Shared-Nothing Sync](./caching-and-ast-cutoff.md#2-tree-sitter-ast-early-cutoff).

---

## 6. Why Risk-Tiered Isolation (and What Is a MicroVM)?

Every CI platform wrestles with the **Isolation Trilemma**:

1. **Speed (`< 10 ms` overhead):** Local processes and Copy-on-Write directories return feedback instantaneously.
2. **Warm Incremental Caches:** Long-lived Pods preserve `L1 CAS` blobs, Go/Maven/npm caches, and `CARGO_TARGET_DIR`.
3. **Zero-Trust Kernel Isolation:** Untrusted fork PRs or release builds must never share a Linux kernel with host secrets or other tenants.

Running every keystroke inside a heavy cloud VM wastes `10–22 s` per job (`87%–96%` of total wall time on warm Go microservices in Sumex's benchmark), while running untrusted code on a shared host risks kernel escapes. **Risk-Tiered Isolation** resolves the trade-off dynamically per patch and step:

- **Low-risk inner loops** (`pre_pr` with `LOW`/`MEDIUM` risk) run in **`5.6–25 ms`** via warm **Pool A** container Pods or rootless `overlay` Copy-on-Write (`~97 ms` with default Linux kernel sandbox).
- **High-risk or sensitive work** (`HIGH` risk from `PolicyEngine`, `stage: "release"`, or `isolation: "ephemeral_vm"`) routes automatically to single-use hardware **MicroVMs** (**`Firecracker`** on bare-metal Linux or **Kata Containers Pool B** on Kubernetes).

![Why Risk-Tiered Isolation: Processes, Containers, MicroVMs, and Cloud VMs](../assets/diagram-containers-vs-microvms.svg)

### What Is a MicroVM (vs. Containers and Traditional VMs)?

- **Container (`Docker` / standard Kubernetes Pod):** Isolates processes with Linux **namespaces** and **cgroups**, but **every container on a node shares the same Linux kernel**. One kernel exploit compromises the host.
- **Traditional Cloud VM (`ubuntu-latest`):** Hardware-virtualized with its own Linux kernel, but emulates legacy PC hardware (BIOS, PCI/USB controllers, full guest OS services), taking `10–22 s` to boot and check out code.
- **MicroVM (`Firecracker` / `Kata Cloud Hypervisor`):** Uses Linux **KVM** hardware virtualization and a **dedicated guest Linux kernel** without legacy PC emulation. Memory snapshot restore (`Firecracker`: `4.8 ms` restore / `61.2 ms` E2E) or pre-booted Pod pools (**Kata `SandboxWarmPool`**: `28 ms` claim / `114.4 ms` single-use E2E; `0 ms` claim on steps 2..N via run-scoped leases) give untrusted steps a disposable VM.

*(See [Execution Tiers, Worker Pools & MicroVM Isolation](./isolation-and-execution-tiers.md) for all six `--runner` backends and Pool B fallback boundaries.)*

---

## 7. Lesser-Known Building Blocks Used in Sumex (Plain-English Primer)

If you encounter an unfamiliar Rust crate, Linux primitive, or Kubernetes CRD anywhere in the docs, use this quick reference:

| Term / Tool | What It Is (Plain English) | Why Sumex Uses It |
| :--- | :--- | :--- |
| **Content-Addressed Storage (`CAS`)** | Storing files and outputs by the SHA-256 hash of their contents (the same core idea behind Git's object database; see [Section 4](#4-what-is-content-addressed-storage-cas--and-why-build-ci-on-it)) | Guarantees automatic deduplication, tamper verification (`put_verified`), and `0 ms` action replay across L2 (`sumex-server`) and L1 (`sumex-worker`) |
| **`gRPC`** | High-speed binary Remote Procedure Call protocol over HTTP/2 using typed Protobuf schemas | Powers low-latency streaming between `sumex` CLI -> `sumex-server` (`:50051`) and remote worker blob transfers (`FetchBlobs`, `:50052`) |
| **`OCC` (Optimistic Concurrency Control)** | Concurrency pattern that validates concurrent changes in parallel assuming conflicts are rare, rolling back only on real conflicts | Allows `SpeculativeMergeQueue` to batch compatible PRs instead of validating one PR at a time |
| **`SQLite WAL`** | Embedded single-file database configured in Write-Ahead Logging mode for fast concurrent reads with zero external DB server | Stores `action_cache`, persisted runs, and `/finops` metrics inside `--data-dir` |
| **Copy-on-Write (`OverlayFS` & `fuse-overlayfs`)** | Filesystem layering where reads come from a shared base tree and writes go to a thin private scratch layer without copying every file upfront | Isolates workspace edits in `~25 ms` (`~97 ms` with default Linux kernel isolation) without root privileges |
| **`oxc` & `rquickjs`** | `oxc` is a high-speed Rust JavaScript/TypeScript parser/transpiler; `rquickjs` embeds the lightweight QuickJS engine into Rust | Evaluates `.sumex/pipeline.ts` safely in `16 MiB` / `200 ms` with zero Node.js installation |
| **`AF_VSOCK`** | A Linux kernel socket family connecting a host hypervisor directly to a guest VM by `(CID, port)` without virtual NICs or TCP/IP | Lets `FirecrackerRunner` send steps and receive logs from a Firecracker microVM without configuring guest networking |
| **Kata Containers & `agent-sandbox`** | Kata runs Kubernetes Pods inside Cloud Hypervisor microVMs; `kubernetes-sigs/agent-sandbox` adds `SandboxWarmPool` and `SandboxClaim` CRDs | Keeps idle Kata microVM Pods pre-booted so claiming a sterile VM takes `28 ms` instead of `4–7 s` (and `0 ms` on steps 2..N via run-scoped leases) |
| **KEDA** | Kubernetes Event-Driven Autoscaling controller that scales Deployments from external metrics rather than CPU alone | Scales Pool A `sumex-worker` Pods from `0..N` directly off `GET /cluster/status` (`cluster.queued_steps`) |
| **OCI `ImageVolume` (`KEP-4639`)** | Kubernetes `>= 1.31` (`1.33+` beta) feature mounting an immutable OCI container image read-only into a Pod | Distributes pre-hydrated Cargo dependencies to air-gapped Pool B Kata Pods without `ReadWriteMany` (`RWX`) storage |
| **`cap-std`** | Rust standard-library replacement enforcing **capability-based** path access confined inside a specific directory handle | Prevents path traversal (`..`) and symlink escapes across `VirtualWorkspace`, workers, and diagnostic snippets |
| **HTTP `ETag` / `304 Not Modified`** | Conditional HTTP polling header (`If-None-Match`) returning empty `304` when nothing changed | Lets `sumex-server` watch GitHub PRs and branches behind firewalls with zero inbound webhooks and zero idle rate-limit burn |
| **`MCP` (Model Context Protocol)** | Open JSON-RPC protocol connecting AI coding tools (Claude Code, Cursor, Antigravity, Copilot) to structured external tools | Exposes `submit_patch`, `get_run_status`, `get_distilled_diagnostics`, `get_finops`, `cancel_run`, and `get_step_logs` over `/mcp` without shell access |
| **`SARIF 2.1.0`** | OASIS standard JSON format emitted by static security scanners (CodeQL, Semgrep, Trivy, Uirapia) | Parsed natively by `sumex-distill` (preserving CWE, reachability, EPSS, KEV, CVSS, and `codeFlows` stack traces) |
| **`in-toto` / `SLSA v1.0`** | Supply-chain metadata format linking built artifacts to source commits, builders, and inputs | Recorded locally in L2 CAS (`provenance_cas_hash`) with optional DSSE/Cosign signing & TSA failover (`provenance_bundle_cas_hash`, `#70`) |
| **`cargo-mutants` & `Uirapia`** | `cargo-mutants` injects deliberate bugs into Rust code to test if unit tests catch them; `Uirapia` is an external Rust AppSec scanner | Used in Sumex's own CI gates (`0` surviving mutants on `sumex-policy` / `sumex-core`) and the CharlesCD SAST benchmark (`Uirapia` is optional and external) |

**Continue exploring:**
- [From GitHub Actions to Sumex: Core Concepts](./from-ci-to-sumex.md) — Side-by-side mental-model map
- [Quickstart: Install, Control Plane & Speculative TUI](../tutorials/quickstart.md) — Try `0 ms` CAS and AST hits locally in 10 minutes
- [Glossary of Sumex Terms](../reference/glossary.md) — Complete thematic reference of all Sumex concepts
