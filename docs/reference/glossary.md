# Glossary of Sumex Terms

<!-- SPDX-License-Identifier: Apache-2.0 -->

Quick reference for Sumex terminology and how each concept maps to conventional CI/CD tools. See [From GitHub Actions to Sumex](../explanation/from-ci-to-sumex.md) for the broader narrative.

---

### Action Cache (`ActionCacheEntry`)
Control Plane SQLite WAL table mapping `(step_id, workdir, command, input_digest)` to a cached execution result (`exit_code`, secret-scrubbed logs, distilled diagnostics, and optional AST signature). Unlike GitHub `actions/cache` directory tarballs, an Action Cache hit skips spawning the step completely (`0 ms`).

### AST Early Cutoff (`AST_EARLY_CUTOFF`)
Semantic cache optimization computed in `sumex-core` via `tree-sitter` for Rust (`.rs`) and TypeScript (`.ts` / `.tsx`). Enabled on downstream steps (`depends_on`) with `ast_early_cutoff: { enabled: true }` (and optional `interface_inputs`). Self-step `inputs` always hash exact file bytes; when upstream dependencies pass and only upstream comments, formatting, or private implementation bodies change while sorted upstream public `pub` / `export` signatures match a prior passing run, Sumex skips re-running the downstream step in `0 ms`.

### Blast Radius
Pre-execution risk heuristic scored by `PolicyEngine` from the number of touched files and whether diffs touch sensitive paths (`.sumex/`, `auth/`, `security/`, `deploy/`, `Cargo.toml`). Scores `>= 0.5` elevate `AutoMerge` patches to `RiskLevel::Medium` and `HumanReviewRequired`, while Stage 1 violations (`RiskLevel::High`) route to single-use Pool B microVM isolation.

### Control Plane (`sumex-server`)
Persistent Rust daemon listening on gRPC (`:50051`) and HTTP/MCP (`:8080`). Holds L2 CAS blobs, the SQLite WAL Action Cache, repository mirrors, `PolicyEngine`, the cron scheduler, the outbound GitHub ETag poller, and distributed worker scheduling.

### DAG Wave
A parallel batch of pipeline steps grouped topologically by `depends_on` dependencies. Steps in wave $k$ run concurrently; downstream wave $k+1$ starts only if wave $k$ passes.

### Diagnostic Distillation (`sumex-distill`)
Log-compression pipeline that parses compiler/test output (`cargo`, `tsc`, `pytest`, `go`, `sarif`, generic fallback) into structured JSON diagnostics with file/line context snippets—shrinking payloads returned over MCP or TUI by `>80%–98%` while leaving full scrubbed raw logs intact in CAS.

### `evalStep` (LLM-as-a-Judge)
Optional pipeline verification gate (`evals: [evalStep(...)]`) evaluated after all DAG waves finish by calling an OpenAI-compatible `--eval-endpoint` with the patch diff, step summaries, and a natural-language rubric.

### Exact CAS (`EXACT_CAS`)
Control Plane L2 Action Cache hit where every file matching the step's `inputs` globs (plus `workdir` and `command`) has the exact same SHA-256 digest as a prior run, resulting in a `0 ms` skip.

### Hybrid Spillover (`--runner hybrid` / "Tier 0")
Execution mode combining fast local slots on `sumex-server` (**Tier 0**, controlled by `--local-slots`, `--local-vcpus`, and `--hybrid-local-backend`) with automatic overflow to remote Kubernetes/Docker **Pool A** `sumex-worker` nodes when local capacity is saturated.

### `L1 CAS` (`L1CasStore`) vs. `L2 CAS`
Sumex's two-level content-addressed blob storage:
- **L2 CAS (`CasStore`):** Global store inside `sumex-server --data-dir` holding workspace file blobs and raw/scrubbed logs by SHA-256.
- **L1 CAS (`L1CasStore`):** Isolated local blob cache on each remote `sumex-worker` (typically Pod `emptyDir` or NVMe). Workers fetch only missing SHA-256 blobs over gRPC `FetchBlobs` (`99.97%` L1 hit rate on warm incremental runs).

### MCP (`submit_patch`)
Model Context Protocol Streamable HTTP/SSE interface (`POST /mcp`, `GET /mcp`) exposing `submit_patch`, `get_run_status`, `get_distilled_diagnostics`, and `get_finops` so AI coding agents can validate diffs and inspect convergence telemetry speculatively without shell access or Git branch commits.

### Model C (Queue-Driven Horizontal Autoscaling)
`RFC-002` autoscaling pattern powered by `GET /cluster/status`, which exposes live `queued_steps`, `total_workers`, `total_slots`, and `in_flight_slots` for Kubernetes HPA or KEDA `ScaledObject` scaling of Pool A workers.

### Outbound ETag Poller
GitHub integration inside `sumex-server` that polls PRs, default-branch pushes, and `v*` release tags strictly outbound using `If-None-Match` ETags (`304 Not Modified` uses zero GitHub API rate-limit quota) and GitHub App RS256 JWTs—eliminating public inbound webhook endpoints.

### `OverlayIsolatedRunner` (`--runner overlay`)
Rootless fast-path runner using `fuse-overlayfs` Copy-on-Write mounts (`~8.4–9.4 ms` overhead) with automatic filtered-copy fallback when FUSE is unavailable (`--runner overlay`, and the default local fast-path backend under `--hybrid-local-backend`; `sumex-server --runner` itself defaults to `local`).

### Pool A (Warm Long-Lived Workers)
Persistent `sumex-worker` nodes/Pods registered via gRPC `WorkerRegistryService` (`--runner cluster` or `hybrid`). Uses a 64-virtual-node `ConsistentHashRing` per `repo_id` combined with least-loaded spillover and per-worker `fetch_lock` singleflight blob coalescing.

### Pool B (Zero-Trust Ephemeral MicroVMs)
Single-use `SandboxWarmPool` Pods (`kubernetes-sigs/agent-sandbox` with `RuntimeClass: kata-clh-runtime-rs`), claimed over HTTPS/TLS (`~23.6 ms` claim, `53.6–71.0 ms` E2E) for `HIGH`-risk diffs, `release` stages, `isolation: "ephemeral_vm"` steps, or `--runner k8s-sandbox`, then immediately deleted.

### `SecretVault`
Control Plane store reading `--secrets-file` JSON and `SUMEX_SECRET_<NAME>` env vars to scrub registered secrets and credential patterns (`[REDACTED_BY_SUMEX]`) before logs enter CAS, diagnostics, or GitHub Check Runs.

### SLSA v1.0 Provenance
Unsigned content-addressed **in-toto v1 / SLSA Provenance v1.0** JSON statement stored in CAS (`provenance_cas_hash`) linking virtual workspace digests, `base_commit`, actor metadata, runner backend, and step log SHA-256 hashes.

### Speculative Execution
Used in Sumex for two complementary loops: (1) validating uncommitted human diffs or in-memory AI patches via `VirtualWorkspace` before creating commits/pushes, and (2) parallel merge-queue validation (`SpeculativeMergeQueue`).

### `SpeculativeMergeQueue` (OCC)
Opt-in (`speculative_queue: true`) Optimistic Concurrency Control merge queue inspecting concurrent patches (`[P1]`, `[P1+P2]`, ...) in parallel virtual trees, flagging touched-path conflicts, and ejecting failing mid-queue patches without stalling independent work (`GET /queue`).

### Stage
Pipeline lifecycle selector (`"pre_pr"` default, `"post_merge"` / `"post_pr"` alias, `"release"`, `"scheduled"`, `"eval"`). Mirrors GitHub Actions triggers (`pull_request`, default-branch `push`, `v*` release tags, `schedule`) inside a single `.sumex/pipeline.ts`.

### `Test Integrity Delta`
Pre-execution `PolicyEngine` anti-reward-hacking check that escalates diffs removing test assertions/attributes or adding compiler/linter suppression or test-skip annotations to `HumanReviewRequired`.

### `ToolchainCacheLayout`
Worker-side persistent compiler cache injection (`GOCACHE`, `GOMODCACHE`, `MAVEN_OPTS` `-Dmaven.repo.local=...`, `npm_config_cache`, `BUN_INSTALL_CACHE_DIR`, `UV_CACHE_DIR`, `PIP_CACHE_DIR`, `PLAYWRIGHT_BROWSERS_PATH`, and opt-in `CARGO_TARGET_DIR`) preventing cold container dependency re-downloads while isolating each step's workspace.

### Trust Separation
`PolicyEngine` rule analogous to `CODEOWNERS` protection on CI configs: any AI agent patch touching `.sumex/` automatically elevates risk to `High` and sets `HumanReviewRequired`.

### `VirtualWorkspace`
Ephemeral isolated working tree created per patch by extracting `git archive <base_commit>` into an OS temporary directory, applying `unified_diff` + `extra_files`, excluding `.git`/`target`/`node_modules`, and indexing regular files by SHA-256 (`WorkspaceFileIndex`).
