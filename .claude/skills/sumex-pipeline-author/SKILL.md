---
name: sumex-pipeline-author
description: "Authors, optimizes, and security-hardens .sumex/pipeline.ts DAGs with @sumex/sdk (command/commands, static env, inputs for EXACT_CAS and AST_EARLY_CUTOFF, stages, env_allowlist, resources, isolation, and evalStep)."
license: Apache-2.0
---

# Author & Harden `.sumex/pipeline.ts` Pipelines

Use this guide when creating or modifying `.sumex/pipeline.ts` with `@sumex/sdk` (`definePipeline`, `step`, `parallel`, `evalStep`).

## 1. Deterministic `rquickjs` Sandbox Constraints

`.sumex/pipeline.ts` is transpiled in memory by `oxc` and evaluated inside a deterministic `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout, `Math.random() -> 0`, `Date.now() -> 0`, zero filesystem/network/env access):

1. Import only from `"@sumex/sdk"` (`import { definePipeline, step, parallel, evalStep } from "@sumex/sdk";`).
2. Keep pipeline generation pure and declarative—never attempt `fs`, `process.env`, `fetch`, or Node/Bun built-ins inside `pipeline.ts`.
3. Note that any edit to `.sumex/` triggers unconditional `PolicyEngine` trust separation (`PIPELINE_MODIFIED_BY_AGENT` for agents/bots or `PIPELINE_MODIFIED` for humans -> `HIGH / HUMAN_REVIEW_REQUIRED`); always explain pipeline edits in the PR summary.

## 2. Step Authoring & Security Best Practices

1. **Zero Shell Interpolation (`command` / `commands`):** Always pass explicit executable + argument arrays (`command: ["cargo", "test", "--workspace"]`, or ordered multi-command vectors `commands: [["cmd1", ...], ["cmd2", ...]]` stopping on first non-zero exit), never `["sh", "-c", "..."]` or `["bash", "-c", "..."]`.
2. **Tight `inputs` Globs for `0 ms` Cache Hits:** Replace default `["**/*"]` with narrow globs per step (e.g. `["Cargo.toml", "Cargo.lock", "crates/**/*.rs"]` for Rust, `["site/**/*", "docs/**/*"]` for docs) so docs edits never invalidate Rust compilation.
3. **`ast_early_cutoff` (Upstream Interface Boundary):** Enable `ast_early_cutoff: { enabled: true, languages: ["rust"] }` (supports `"rust"`, `"typescript"`, `"tsx"`, `"python"`, `"go"`, and `"java"`) on downstream consumer steps (`depends_on`, with optional `interface_inputs`) so upstream comment or private-body edits short-circuit downstream waves once upstream checks pass, while keeping self-step `inputs` exact-hashed.
4. **Least-Privilege `env` / `env_allowlist` & Side-Effect `cache_policy`:**
   - Runners scrub host environment variables by default; declare fixed variables cleanly in static `env: { KEY: "value" }` (secret and `LD_*`/`DYLD_*` variables are rejected and values are included in `EXACT_CAS` keys) and list only required host variables in `env_allowlist` (e.g. `["CARGO_TARGET_DIR"]`).
   - Set `cache_policy: "disabled"` on `stage: "post_merge"` or `stage: "release"` deployment/publishing steps that perform external side effects.
5. **Explicit `resources`, `distiller` & `isolation`:**
   - Set `resources: { vcpus, memory_mb, timeout_ms }` on every step so cluster scheduling and watchdogs remain predictable. On Jest steps under Linux `cgroups v2`, pass `--maxWorkers=<vcpus>` (or `--runInBand`) so Jest does not spawn host-CPU-count workers inside a bounded cgroup (`sumex validate` emits `UNBOUNDED_JEST_WORKERS`).
   - Cap heavy steps with `concurrency: { group: "mutation", max_parallel: 2 }` (mutually exclusive with `concurrency_group`; effective limit is the `min` of step `max_parallel`, `pipeline.concurrency_limits[group]`, and server `--concurrency-group-limit`).
   - Set `priority` (`"high"`/`"light"`/`"fast"`, `"normal"`, or `"low"`/`"heavy"`/`"background"`) for fast-lane Shortest-Job-First (SJF) scheduling with multi-worker backfill and bounded anti-starvation bypass.
   - Set `distiller` (`"cargo"`, `"tsc"`, `"jest"`/`"vitest"`, `"pytest"`, `"go"`, `"junit"`/`"maven"`/`"gradle"`/`"javac"`, `"sarif"`, `"generic"`, or `"auto"`) for token-compressed failure diagnostics.
   - Use `isolation: "ephemeral_vm"` for untrusted code or kernel-boundary workloads (Firecracker / Pool B Kata microVMs; fails closed with `RunnerError::Remote` when Pool B is unconfigured, as do untrusted fork PRs) and `"warm"` / `"auto"` for trusted fast-path compilation.
   - Set `blocking: false` for advisory non-blocking checks (`ADVISORY_FAILED`; blocking steps/evals cannot depend on advisory steps), `on_demand: true` for PR comment-triggered optional steps (`/test <step-id>`), per-step `schedule` on `stage: "scheduled"` steps for multi-cadence runs, `cancel_on_wave_failure: true` to release queued slots quickly on sibling failure, and declarative `services: [...]` (`molock`, `postgres`, `redis`) for ephemeral loopback sidecars.

## 3. Rust Mutation Testing, Coverage & Pool A/B Sizing

1. **Use Built-In Worker Helpers (`sumex-mutants-diff` / `sumex-mutants`):** Images `sumex-worker:*-rust` and `*-polyglot` ship `/usr/local/bin/sumex-mutants-diff` and `/usr/local/bin/sumex-mutants` (v`0.2.0`, plus `cargo-mutants` `27.1.0` on `amd64`), eliminating repo-local wrapper scripts. Both automatically enable `cargo-nextest`, `lld`, `CARGO_PROFILE_*_DEBUG=0`, `-j > 1 -> 1` clamping when `CARGO_TARGET_DIR` is set, `--sharding round-robin` balance across crates, and `--list` pre-checks that exit `0` without compiling an unmutated baseline on `0`-mutant diffs or collapsed shards (`--min-mutants-per-shard`, default `8`).
2. **Stage Split (`pre_pr` vs. `post_merge` / `scheduled`):**
   - Run **diff-scoped** mutation gates in `pre_pr` with `sumex-mutants-diff` (`env_allowlist: ["CARGO_TARGET_DIR", "SUMEX_DIFF_FILE", "SUMEX_MUTANT_CACHE_SEED", "SUMEX_MUTANT_CACHE_OUT"]`, `--allow-no-git`, `--baseline skip`, `--build-timeout 600`, `--timeout 120`, `--min-mutants-per-shard 8`, optional `--coverage .sumex-coverage/lcov.info` and `--baseline-file <path>` ratchet).
   - Move **full-crate** sweeps (`sumex-mutants -p <crate> -j 1 --timeout 60 --baseline skip --build-timeout 600`) to `stage: "post_merge"` (`isolation: "warm"`, `cache_policy: "disabled"`) or `stage: "scheduled"` so PR latency stays bounded.
3. **Serialized Coverage (`cargo llvm-cov`):** Put `cargo llvm-cov` under `concurrency: { group: "coverage", max_parallel: 1 }` and `priority: "low"` (or `concurrency_group: "coverage"` + `concurrency_limits: { coverage: 1 }`), set `CARGO_PROFILE_TEST_DEBUG: "0"`, and allowlist `CARGO_TARGET_DIR` so parallel coverage runs never contend on shared `llvm-cov-target` outputs.
4. **Size Timeouts for Pool B Kata (Never Only Pool A):** Never ship `240s`-only timeouts sized solely for 8-vCPU warm Pool A workers when `HIGH`-risk diffs execute on cold 4-vCPU Pool B Kata microVMs:

| Workload | Pool A (8 vCPU warm) | Recommended `timeout_ms` (Pool A + B safe) | `concurrency_group` |
| :--- | :---: | :---: | :--- |
| `cargo check` / `clippy` | `~10–30s` | `300000` (`5m`) | — |
| `cargo test` (`--lib`/`--bins`/`--test`) | `~20–90s` | `600000` (`10m`) | — |
| `cargo llvm-cov` | `~60–180s` | `600000` (`10m`) | `"coverage"` (`1`) |
| `sumex-mutants-diff` (`pre_pr` shard) | `~60–600s` | `1200000–1800000` (`20–30m`) | `"mutation"` (`2–3`) |
| `sumex-mutants` (`post_merge` full crate) | `~180–1200s` | `1800000` (`30m`) | `"mutation"` (`2–3`) |

## 4. Validation

1. Run `sumex validate` offline first to catch DAG, cross-stage, broad `ast_early_cutoff` input, and short timeout warnings without contacting the server.
2. Run `sumex run` (or MCP `submit_patch`) to confirm `sumex-dsl` evaluates `.sumex/pipeline.ts` cleanly within `200 ms` and executes the intended DAG waves.
