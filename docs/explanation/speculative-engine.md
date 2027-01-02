# Speculative Engine, Virtual Workspaces & Hermetic DSL

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex replaces slow commit-push-boot cycles with stateful, content-addressed speculative execution designed for both human TDD workflows and autonomous AI agent loops. This is Chapter 1 of the **Core Concepts & Architecture** spine—if you are coming from GitHub Actions, GitLab CI, or Tekton, start with [From GitHub Actions to Sumex: Core Concepts](./from-ci-to-sumex.md).

---

## 1. Why Ephemeral VM CI Stalls Small Patches

In controlled benchmarks on the polyglot CharlesCD monorepo, even warm `actions/cache` workflows on ephemeral cloud runners spent **87%–96%** of wall-clock latency on Go microservices waiting for VM provisioning, Git checkout, toolchain setup, and cache serialization rather than compiling or testing code.

Instead of rebuilding clean environments from scratch on every patch iteration, Sumex materializes a clean virtual snapshot over your base commit, evaluates `.sumex/pipeline.ts` deterministically inside a host-isolated JavaScript sandbox, and dispatches only affected DAG waves across content-addressed caches and tiered sandboxes.

![VirtualWorkspace Materialization and Hermetic sumex-dsl Sandbox](../assets/diagram-virtual-workspace-dsl.svg)

---

## 2. Virtual Workspaces (`VirtualWorkspace` & `WorkspaceFileIndex`)

`VirtualWorkspace` solves a simple problem: how to run CI on your uncommitted diff inside a clean, isolated tree without touching a single file in your working directory. Every speculative submission—from `sumex run`, `sumex watch`, MCP `submit_patch`, or the GitHub PR poller—carries a `base_commit`, a `unified_diff`, and optional untracked/deleted `extra_files`.

### Snapshot Materialization

1. **Cached `git archive` extraction (`CachedWorkspaceProvider`):** Sumex maintains a process-global LRU (Least Recently Used) cache (default capacity `4`) keyed by `(canonical_repo, commit_oid)` (`commit_oid` is the Git commit SHA). On a miss, it resolves `<commit>^{tree}`, extracts `git archive --format=tar` via `tar -xf -` into a cached temporary tree, builds an initial `WorkspaceFileIndex`, and copies files into a fresh per-run `VirtualWorkspace` directory. On a cache hit, it clones both the cached tree and index directly.
   - *Fallback outside Git:* If `base_commit` is empty, the repository is not a Git repository, or `git rev-parse <commit>^{commit}` fails, Sumex falls back to `copy_tree` of the working directory while pruning depth-1 `.git`, `target`, `node_modules`, and `.sumex-data`.
2. **Diff & `extra_files` application under `cap-std`:** Sumex rejects `GIT binary patch` payloads, applies `unified_diff` with `git apply --whitespace=nowarn`, applies `extra_files` (`upsert` with POSIX mode masked to `0o777`, or `delete`) through `cap-std` confined handles while capturing preimages for `PolicyEngine`'s *Test Integrity Delta*, carries over uncommitted `.sumex/pipeline.ts` if absent from the archive/diff, and rejects absolute symlinks, `..` traversal, `.sumex/pipeline.ts` symlinks, or symlink chains exceeding 40 hops.

### How `WorkspaceFileIndex` Hashing Works

- **Initial scan + incremental delta refresh:** `WorkspaceFileIndex` computes regular-file SHA-256 digests and executable mode bits, pruning depth-1 `.git`, `.sumex-data`, `target`, and `node_modules` plus nested build `target` (when paired with `Cargo.toml`/`pom.xml` or `target/CACHEDIR.TAG`, preserving `src/target/mod.rs`) and nested `package.json`-scoped `node_modules`. After applying diffs and `extra_files`, `refresh_paths` updates only changed paths unless diff headers are incomplete (triggering a full rescan).
- **Post-wave re-scan when outputs/steps run:** Whenever a DAG wave executes at least one step live or restores declared `step.outputs` artifacts from CAS, `SumexEngine` runs a fresh `WorkspaceFileIndex::scan` before evaluating downstream waves so downstream cache keys see newly materialized artifacts cleanly. *(When all waves hit cache without restoring outputs, no re-scan occurs.)*
- **Memory & streaming note:** Indexing hashes regular files via a `64 KiB` streaming `BufReader` (`Arc`-shared maps), avoiding full-file allocations during scans. Declared `step.outputs` collection still uses `std::fs::read` (lazy VFS/sparse materialization for `>100k`-file monorepos is tracked on the [Roadmap](./roadmap.md)).

---

## 3. Hermetic TypeScript Pipelines (`sumex-dsl`: `oxc` + `rquickjs`)

Sumex lets teams write typed, refactoring-friendly DAGs in `.sumex/pipeline.ts` **without installing Node.js, Bun, or Deno** on the Control Plane or workers.

- **In-memory transpilation + QuickJS sandbox:** `sumex-dsl` parses and strips TypeScript types in memory using **`oxc`**, rewrites only `@sumex/sdk` imports to an aligned embedded SDK prelude (rejecting external imports, dynamic `import()`, `import.meta`, and re-exports), and evaluates the module inside **`rquickjs`**.
- **Hard determinism & resource caps:** Evaluation is capped at a **`16 MiB` heap**, **`512 KiB` max stack**, and **`200 ms` wall-clock timeout**. Non-deterministic APIs are stubbed (`Math.random() -> 0`, `Date.now() -> 0`, UTC-pinned `Date` getters/`Date.parse`, named default exports), with zero host filesystem, network, process, or environment APIs—delivering Starlark-class determinism in TypeScript.
- **DAG planning & ready-queue scheduling (`depends_on` & `parallel(...)`):** `DagSpec` validates the DAG and computes topological levels. At runtime, `DagReadyQueue` (`#342`) replaces global wave barriers—dispatching each step **as soon as all its `depends_on` predecessors pass**, ordered Longest-Processing-Time-First (LPT) from historical durations.
  - **Failure & cancellation:** When a blocking step fails, new ready steps stop dispatching. Siblings with `cancel_on_wave_failure: true` cancel immediately to free queue slots, while normal siblings finish reporting diagnostics.
  - **`parallel(...)` helper:** Returns its array unchanged for readability—spread it as `...parallel([...])` inside `steps: [...]`.
- **Zero-shell `sumex import-gha` rationale:** Translates simple `run:` steps into direct `command`/`commands` arrays with declarative `env`, clamps/hashes step IDs (`<= 128 B`), strips runner-denied secrets from `env_allowlist`, and auto-bounds Jest `--maxWorkers`, falling back to `sh -ec` / `bash -eo pipefail -c` only for shell syntax or dynamic `env`.

### Cross-Run Scheduling, Lifecycle Modes & Declarative Services

Beyond single-DAG `depends_on` ordering, `SumexEngine` coordinates shared capacity and step lifecycles:

- **DRR `concurrency_group`, fast-lane `SJF` & backfill:** `StepConcurrencyQueue` applies Deficit Round Robin fairness across concurrent runs and repos (separate from `timeout_ms`), while `priority` lanes let fast checks backfill around oversized waiters on `>= 2` healthy workers (bounded bypass cap: `2`).
- **Advisory, on-demand & multi-cadence steps:** `blocking: false` records `ADVISORY_FAILED` (`neutral` check) without failing runs (blocking steps cannot depend on advisory/on-demand steps). `on_demand: true` runs via trusted `/test <step>` comments, and per-step `schedule` overrides support up to `16` independent cron groups in one file.
- **Declarative `services`:** Spawns ephemeral loopback `molock` HTTP/SSE fault mocks, `< 50 ms` `FICLONE` CoW `postgres`/`redis` DBs, or external `branch_hook`s (Neon/K8s `VolumeSnapshot`) per step—failing closed if combined with `--sandbox-isolate-network`.

Full DSL schema details live in [TypeScript Pipeline DSL & `@sumex/sdk`](../reference/pipeline-sdk.md).

> [!NOTE]
> **Why Sandboxed TypeScript & Why a DAG?**
> - **Why TypeScript instead of YAML:** YAML encourages copy-paste sprawl, lacks static IDE type-checking, and breeds shell-injection bugs via stringly-typed `${{ ... }}` interpolation. Running `sumex-dsl` inside `oxc` + `rquickjs` keeps TypeScript authoring ergonomics while guaranteeing Starlark-class determinism and hermetic security with **zero Node.js runtime**.
> - **Why a DAG instead of a linear script:** Grouping steps into topological waves via `depends_on` reduces wait time from the *sum* of all jobs to the *critical path*, fails fast when upstream waves break, and lets `EXACT_CAS` / `AST_EARLY_CUTOFF` prune unaffected subgraphs in `0 ms`.
>
> See [Why Sumex Uses Speculative CI/CD, DAGs, TypeScript, CAS, ASTs, Risk-Tiered Isolation & MicroVMs](./why-these-technologies.md) for concrete comparisons.

---

## 4. Two Speculative Modes: Pre-Commit Patching & `SpeculativeMergeQueue` (OCC)

*(New to speculative execution in CI/CD? See [Why Speculative CI/CD and How Sumex Implements It](./why-these-technologies.md#1-why-speculative-cicd-and-how-sumex-implements-it).)*

Sumex uses "speculative" in two complementary loops:

![Why Speculative CI/CD: Pre-Commit Patch Speculation and OCC Merge Queue](../assets/diagram-speculative-cicd.svg)

1. **Pre-Commit Patch Speculation (active by default):** `sumex run`, `sumex watch`, and MCP `submit_patch` evaluate *what would happen if a diff were merged* inside an isolated `VirtualWorkspace` without creating any Git commit, branch, or push.
2. **Optimistic Concurrency Control Merge Queue (`SpeculativeMergeQueue`, opt-in via gRPC/MCP `speculative_queue: true` or `--github-speculative-queue`):**
   - *Design & runtime:* Traditional merge queues validate queued PRs serially (`O(N * T)`). `SpeculativeMergeQueue` (`crates/sumex-core/src/merge_queue.rs`, shipped in `v0.2.0` via [`#67`](https://github.com/fike/sumex/issues/67) and [`#303`](https://github.com/fike/sumex/issues/303)/[`#323`](https://github.com/fike/sumex/pull/323)) composes stacked virtual trees (`[P1]`, `[P1+P2]`, `[P1..Pk]`) via `VirtualWorkspace::materialize_stack` on `(repo_id, base_commit)` lanes, integrates outbound `GitHubPoller` PR lane stacking (`--github-speculative-queue`), cascades out-of-order `PassedWaitingHead` promotions, re-speculates downstream items on mid-queue ejection, and supports opt-in `--auto-merge-mode` (`disabled` | `git-ff` | `github`) after combined `PolicyEngine` re-evaluation.
   - *Trust boundaries (`#365`):* Untrusted fork PRs (`force_high_risk_isolation`) and diffs touching `.sumex/` **bypass shared speculative lanes** automatically (`should_bypass_speculative_queue`) so untrusted code never shares a speculative tree with trusted PRs. Untrusted PRs are also unconditionally downgraded from `AUTO_MERGE` to `HUMAN_REVIEW_REQUIRED` (`UNTRUSTED_PR_REQUIRES_REVIEW`; pipeline edits also trigger `UNTRUSTED_FORK_PR_PIPELINE_PINNED`). Lane promotion barriers (`promoting_lanes`) prevent speculative runs against an unmerged lane head during merge execution.

| Loop / Component | Current Status (`v0.3.0`) |
| :--- | :--- |
| **Loop 1: Pre-Commit & MCP** | `sumex run` / `watch` (incl. `--json` NDJSON) + MCP `submit_patch` -> `VirtualWorkspace` -> DAG + `PolicyEngine` + `AST_EARLY_CUTOFF` + SLSA JSON |
| **Loop 2: `SpeculativeMergeQueue`, Engine & Poller** | FIFO lanes, deduplication, `VirtualWorkspace::materialize_stack`, `PassedWaitingHead` cascade, re-speculation, outbound `GitHubPoller` PR stacking (`--github-speculative-queue`), opt-in `--auto-merge-mode`, `GET /queue` |

---

## 5. Control Plane Architecture & Companion Chapters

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
           │               │  Test Integrity Delta, SecretVault (redaction), SLSA v1.0 JSON, Audit Chain
           │ sumex-dsl     │  `oxc` TS->JS + `rquickjs` sandbox (16 MiB, 512 KiB stack, 200ms)
           │ sumex-core    │  DAG planner, L2 CAS (SQLite WAL + SHA-256), `tree-sitter`
           │               │  AST Early Cutoff, VirtualWorkspace, OCC Merge Queue state
           │ sumex-runner  │  `local` | `overlay` | `firecracker` | `cluster` | `hybrid` | `k8s-sandbox`
           │ sumex-distill │  `cargo` / `tsc` / `jest` / `pytest` / `go` / `junit` / `sarif` + Evals
           └───────────────┘
```

Read the remaining chapters of the **Core Concepts & Architecture** spine to understand each subsystem in detail:

| Chapter | What It Explains |
| :--- | :--- |
| **[Caching, AST Early Cutoff & Shared-Nothing Sync](./caching-and-ast-cutoff.md)** | `EXACT_CAS`, `tree-sitter` `AST_EARLY_CUTOFF` soundness & fallbacks, `L1CasStore` + `fetch_lock`, and `ToolchainCacheLayout` |
| **[Execution Tiers, Worker Pools & MicroVM Isolation](./isolation-and-execution-tiers.md)** | Decoding `Tier 0`, `Pool A`, `Pool B`, `Model C`; `local`/`overlay`/`firecracker`/`cluster`/`hybrid`/`k8s-sandbox` & fallback boundaries |
| **[AI Coding Agents, MCP, Distillation & FinOps](./agent-workflows-distillation-finops.md)** | `/mcp` tools, `sumex-distill` parsers & heuristics, `evalStep`, and persistent `/finops` / `/metrics` accounting |
| **[Guardrails, Trust Separation, SecretVault & SLSA Provenance](./policy-and-security.md)** | Two-stage `PolicyEngine`, Blast Radius, redaction-only `SecretVault`, SLSA v1.0 / DSSE / Cosign provenance, and `audit.jsonl` |

*(Contributor crate map and development rules live in [`crates/AGENTS.md`](https://github.com/fike/sumex/blob/main/crates/AGENTS.md).)*

**Continue the architecture spine:**
- Next: [Caching, AST Early Cutoff & Shared-Nothing Sync](./caching-and-ast-cutoff.md)
