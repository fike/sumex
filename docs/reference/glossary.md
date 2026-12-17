# Glossary of Sumex Terms

<!-- SPDX-License-Identifier: Apache-2.0 -->

Quick reference for Sumex terminology and how each concept maps to conventional CI/CD tools. See [From GitHub Actions to Sumex](../explanation/from-ci-to-sumex.md) for the broader narrative.

---

## A–E

### Action Cache (`ActionCacheEntry`)
Control Plane SQLite WAL table mapping `(repo_id, step_id, workdir, command, env, matching input/upstream digests)` to a cached execution result (`exit_code`, secret-scrubbed logs, distilled diagnostics, optional AST signature, and declared `step.outputs` blob digests). Unlike GitHub `actions/cache` directory tarballs, an Action Cache hit skips spawning the step completely (`0 ms`) and restores declared `step.outputs` files from L2 CAS.

### Agentic FinOps (`GET /finops` / `get_finops`)
Persistent SQLite and Prometheus telemetry tracking autonomous coding-agent convergence loops (`agent_convergence_loops`), session abandonment rate, `patch_to_feedback_ms`, compute `vCPU-ms`, cache hits (`EXACT_CAS` / `AST_EARLY_CUTOFF` / misses), and diagnostic tokens saved—queried via `GET /finops`, `GET /metrics`, or MCP `get_finops`.

### AST Early Cutoff (`AST_EARLY_CUTOFF`)
Semantic cache optimization computed via `tree-sitter` for Rust (`.rs`) and TypeScript (`.ts` / `.tsx`). Enabled on downstream steps (`depends_on`) with `ast_early_cutoff: { enabled: true }` (and optional `interface_inputs`). Self-step `inputs` always hash exact file bytes; when upstream dependencies pass and only upstream comments, formatting, or private implementation bodies change while sorted upstream public `pub` / `export` signatures match a prior passing run, Sumex skips re-running the downstream step in `0 ms` (and restores any cached `step.outputs`).

### Audit Ledger (`audit.jsonl` & `GET /audit/verify`)
Append-only SHA-256 hash-chained ledger under `--data-dir/audit.jsonl` recording policy verdicts, run outcomes, actors, and merge-queue promotions (`prev_entry_sha256` -> `entry_sha256`). Verify end-to-end chain integrity at any time with `GET /audit/verify`.

### Blast Radius
Pre-execution risk heuristic scored before step dispatch from touched file count and sensitive prefixes (`.sumex/`, `auth/`, `security/`, `deploy/`, `Cargo.toml`): `min(files / 20, 0.6) + min(sensitive_hits * 0.25, 0.4)`. Scores `>= 0.5` elevate `"AUTO_MERGE"` patches to `"MEDIUM"` risk and `"HUMAN_REVIEW_REQUIRED"`, while Stage 1 violations (`"HIGH"` risk) route to single-use Pool B microVMs when configured.

### ConsistentHashRing & Singleflight Coalescing
Cluster scheduling strategy for Pool A `sumex-worker` Pods: a 64-virtual-node consistent hash ring per `repo_id` routes repeat runs back to warm affinity workers (paired with least-loaded spillover across free Pods), while per-worker singleflight coalescing ensures concurrent steps on a cold Pod download shared missing CAS blobs only once (`1x` instead of `Nx`).

### Control Plane (`sumex-server`)
Persistent Rust daemon listening on gRPC (`:50051`) and HTTP/MCP (`:8080`). Holds L2 CAS blobs, the SQLite WAL Action Cache, repository mirrors, `PolicyEngine`, the cron scheduler, the outbound GitHub ETag poller, and distributed worker scheduling.

### DAG Wave
A parallel batch of pipeline steps grouped topologically by `depends_on` dependencies. Steps in wave $k$ run concurrently; downstream wave $k+1$ starts only if wave $k$ passes.

### Diagnostic Distillation (`sumex-distill`)
Log-compression pipeline that parses compiler/test output (`cargo`, `tsc`, `pytest`, `go`, `sarif`, generic fallback) into structured JSON diagnostics with file/line context snippets—shrinking payloads returned over MCP or TUI by `>80%–98%` while leaving full scrubbed raw logs intact in CAS.

### `evalStep` (LLM-as-a-Judge)
Optional pipeline verification gate (`evals: [evalStep(...)]`) evaluated after all DAG waves finish by calling an OpenAI-compatible `--eval-endpoint` with the patch diff, step summaries, and a natural-language rubric.

### Exact CAS (`EXACT_CAS`)
Control Plane L2 Action Cache hit where every file matching the step's `inputs` (and inherited upstream inputs if applicable), `workdir`, `command`, and allowlisted/static `env` has the exact same SHA-256 digest as a prior passing run, skipping execution in `0 ms` and restoring declared `step.outputs` files.

### `extra_files` (`upsert` / `delete`)
Array of structured file deltas accompanying `unified_diff` in `sumex run` / `sumex watch` and MCP `submit_patch`. Carries untracked, binary-exempt text files, deleted files, or executable file `mode` flags (e.g. `0o100755`) so brand-new local files are validated without `git add`.

---

## F–O

### `FirecrackerRunner` (`--runner firecracker`)
Hardware-virtualized Linux KVM microVM isolation backend restoring pre-warmed snapshot slots and executing commands over `AF_VSOCK` (`~52.6 ms` E2E, `4.4 ms` VM restore). Requires bare-metal or nested KVM (`/dev/kvm`), `vmlinux`, and `rootfs.ext4`.

### Hybrid Spillover (`--runner hybrid` / "Tier 0")
Execution mode combining fast local slots on `sumex-server` (**Tier 0**, controlled by `--local-slots`, `--local-vcpus`, and `--hybrid-local-backend`) with automatic overflow to remote Kubernetes/Docker **Pool A** `sumex-worker` nodes when local capacity is saturated.

### `interface_inputs`
Optional `StepInput` glob list scoping which upstream dependency files are eligible for `AST_EARLY_CUTOFF` (requires `depends_on`). When omitted on a downstream step, Sumex inherits all transitive `depends_on` step `inputs` into the downstream cache key; declaring `interface_inputs` isolates AST pruning cleanly to public API packages/crates.

### `L1 CAS` (`L1CasStore`) vs. `L2 CAS`
Sumex's two-level content-addressed blob storage:
- **L2 CAS (`CasStore`):** Global store inside `sumex-server --data-dir` holding workspace file blobs, declared `step.outputs`, and raw/scrubbed logs by SHA-256 (pruned by periodic GC and `POST /admin/gc`).
- **L1 CAS (`L1CasStore`):** Isolated local blob cache on each remote `sumex-worker` (typically Pod `emptyDir` or NVMe). Workers fetch only missing SHA-256 blobs over gRPC `FetchBlobs` (`99.97%` L1 hit rate on warm incremental runs).

### `LocalIsolatedRunner` (`--runner local`)
Default single-host runner executing steps directly inside an isolated materialized workspace with cleared host environment variables, process-group cleanup, and `timeout_ms` enforcement (no FUSE mount or KVM required; does not apply Linux namespaces or `cgroups v2` locally).

### MCP (`submit_patch`, `get_run_status`, `get_distilled_diagnostics`, `get_finops`)
Model Context Protocol Streamable HTTP/SSE interface (`POST /mcp`, `GET /mcp`) letting AI coding agents validate diffs, poll run status, read compact failure diagnostics, and query convergence FinOps speculatively without shell access or Git branch commits.

### Model C (Queue-Driven Horizontal Autoscaling)
Autoscaling pattern in [RFC-002](../RFC-002-DISTRIBUTED-K8S.md) powered by `GET /cluster/status`, which exposes live `queued_steps`, `total_workers`, `total_slots`, and `in_flight_slots` for Kubernetes HPA or KEDA `ScaledObject` scaling of Pool A workers.

### Opt-in TDD Gate (`--require-tests-on-src-change`)
Optional policy check (`SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE=true`, disabled by default) flagging patches that modify production code under `src/` without adding or updating tests (`MISSING_TESTS_FOR_CODE_CHANGE`).

### Outbound ETag Poller
GitHub integration inside `sumex-server` that polls PRs, default-branch pushes, and `v*` release tags strictly outbound using `If-None-Match` ETags (`304 Not Modified` uses zero GitHub API rate-limit quota) and GitHub App RS256 JWTs—eliminating public inbound webhook endpoints.

### `OverlayIsolatedRunner` (`--runner overlay`)
Rootless fast-path runner using `fuse-overlayfs` Copy-on-Write mounts (`~8.4–9.4 ms` overhead) with automatic filtered-copy fallback when FUSE is unavailable (for example on macOS). Default Tier 0 backend under `--hybrid-local-backend`, while `sumex-server --runner` itself defaults to `local`.

---

## P–W

### `PolicyEngine`, `PolicyDecision` & `RiskLevel`
Two-stage pre-execution guardrail evaluator grading patches across Stage 1 hard blocks/integrity rules (leaked secrets, `.sumex/` agent edits, *Test Integrity Delta*, opt-in TDD gate) and Stage 2 *Blast Radius*:
- **`RiskLevel`:** `"LOW"`, `"MEDIUM"`, or `"HIGH"` (Stage 1 rules reach `"HIGH"`; Blast Radius alone caps at `"MEDIUM"`).
- **`PolicyDecision`:** `"AUTO_MERGE"`, `"ALLOW"`, `"HUMAN_REVIEW_REQUIRED"`, or `"BLOCK"` (`BLOCKED_BY_POLICY` rejects before running any step).

### Pool A (Warm Long-Lived Workers)
Persistent `sumex-worker` nodes/Pods registered via gRPC (`--runner cluster` or `hybrid`). Uses a 64-virtual-node `ConsistentHashRing` per `repo_id` combined with least-loaded spillover and singleflight blob coalescing.

### Pool B (Zero-Trust Ephemeral MicroVMs)
Single-use `SandboxWarmPool` Pods (`kubernetes-sigs/agent-sandbox` with Kata Cloud Hypervisor runtime), claimed over HTTPS/TLS (`~23.6 ms` warm claim, `53.6–71.0 ms` E2E) for `HIGH`-risk diffs, `release` stages, `isolation: "ephemeral_vm"` steps, or `--runner k8s-sandbox`, then immediately deleted. *(Requires `--k8s-api-url` + `--k8s-warm-pool`; otherwise `cluster`/`hybrid` falls back to Pool A.)*

### `SandboxWarmPool` & `SandboxClaim` (`kubernetes-sigs/agent-sandbox`)
Kubernetes Custom Resources managing a pool of pre-booted, idle Kata microVM Pods (`SandboxWarmPool`) that `sumex-server` allocates atomically via a per-step `SandboxClaim` and deletes immediately after execution.

### `SecretVault`
**Redaction-only** Control Plane store reading `--secrets-file` JSON and `SUMEX_SECRET_<NAME>` env vars to scrub registered secrets and credential patterns (`[REDACTED_BY_SUMEX]`) before logs enter CAS, diagnostics, or GitHub Check Runs. `SecretVault` never injects variables into step processes.

### SLSA v1.0 Provenance
Unsigned content-addressed **in-toto v1 / SLSA Provenance v1.0** JSON statement stored in CAS (`provenance_cas_hash`) linking virtual workspace digests, `base_commit`, actor metadata, runner backend, and step log SHA-256 hashes.

### Speculative Execution
Used in Sumex for two complementary loops: (1) validating uncommitted human diffs or in-memory AI patches via `VirtualWorkspace` before creating commits/pushes, and (2) optimistic merge-queue validation (`SpeculativeMergeQueue`).

### `SpeculativeMergeQueue` (OCC)
Opt-in (`speculative_queue: true`) Optimistic Concurrency Control merge queue state machine designed to inspect concurrent patches (`[P1]`, `[P1+P2]`, ...) in parallel virtual trees and flag touched-path conflicts (`GET /queue`). *(In `v0.2.0`, `sumex-server` tracks queue state and promotes queue-head passes while executing each submitted patch individually against its `base_commit`; stacked batch composition is on the [Roadmap](../explanation/roadmap.md).)*

### Stage
Pipeline lifecycle selector (`"pre_pr"` default, `"post_merge"` / `"post_pr"` alias, `"release"`, `"scheduled"`, `"eval"`). Mirrors GitHub Actions triggers (`pull_request`, default-branch `push`, `v*` release tags, `schedule`) inside a single `.sumex/pipeline.ts`.

### Sumex Agent Pack
Distributable Apache-2.0 bundle of 5 CI/CD skills (`sumex-precommit-verify`, `sumex-pipeline-author`, `sumex-migrate-gha`, `sumex-triage-diagnostics`, `sumex-ops-and-runners`), the `sumex-ci-architect` subagent, and MCP client configs installed by `sumex init --agents`.

### `Sumex CI` vs. `Sumex Policy`
Decoupled GitHub Check Runs published per PR/push: `Sumex CI` reports execution outcomes and hard security blocks (`success` or `failure`), while `Sumex Policy` reports governance review requirements independently (`success`, `action_required`, or `failure`) so requiring `Sumex CI` never deadlocks human review.

### `sumex-dsl`
In-memory TypeScript pipeline evaluator pairing `oxc` transpilation with a deterministic, host-isolated `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout, zero filesystem/network/env APIs).

### `Test Integrity Delta`
Pre-execution anti-reward-hacking check that escalates diffs removing test assertions/attributes or adding compiler/linter suppression or test-skip annotations to `"HUMAN_REVIEW_REQUIRED"` (masking strings/comments and exempting Rust `.expect()` calls).

### `ToolchainCacheLayout`
Worker-side persistent compiler cache injection (`GOCACHE`, `GOMODCACHE`, `MAVEN_OPTS` `-Dmaven.repo.local=...`, `npm_config_cache`, `BUN_INSTALL_CACHE_DIR`, `UV_CACHE_DIR`, `PIP_CACHE_DIR`, `PLAYWRIGHT_BROWSERS_PATH`, and opt-in `CARGO_TARGET_DIR`) preventing cold container dependency re-downloads while isolating each step's workspace.

### Trust Separation
`PolicyEngine` rule analogous to `CODEOWNERS` protection on CI configs: any AI agent patch touching `.sumex/` automatically elevates risk to `"HIGH"` and sets `"HUMAN_REVIEW_REQUIRED"`.

### Uirapia
External open-source Rust application-security CLI (`uirapia scan .`) integrated into Sumex's own CI and benchmarks for sub-second SAST, secret scanning, reachable SCA, and container/Helm/IaC security checks.

### `VirtualWorkspace` & `WorkspaceFileIndex`
Ephemeral isolated working tree created per patch by extracting `git archive <base_commit>` into an OS temporary directory, applying `unified_diff` + `extra_files`, excluding `.git`/`target`/`node_modules`, and indexing regular files in a single pass by SHA-256 (`WorkspaceFileIndex`) for `EXACT_CAS` and `AST_EARLY_CUTOFF` keys.
