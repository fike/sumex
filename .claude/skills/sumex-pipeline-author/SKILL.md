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
3. Note that edits to `.sumex/` trigger `PolicyEngine` trust separation (`PIPELINE_MODIFIED_BY_AGENT` -> `HUMAN_REVIEW_REQUIRED`); always explain pipeline edits in the PR summary.

## 2. Step Authoring & Security Best Practices

1. **Zero Shell Interpolation (`command` / `commands`):** Always pass explicit executable + argument arrays (`command: ["cargo", "test", "--workspace"]`, or ordered multi-command vectors `commands: [["cmd1", ...], ["cmd2", ...]]` stopping on first non-zero exit), never `["sh", "-c", "..."]` or `["bash", "-c", "..."]`.
2. **Tight `inputs` Globs for `0 ms` Cache Hits:** Replace default `["**/*"]` with narrow globs per step (e.g. `["Cargo.toml", "Cargo.lock", "crates/**/*.rs"]` for Rust, `["site/**/*", "docs/**/*"]` for docs) so docs edits never invalidate Rust compilation.
3. **`ast_early_cutoff` (Upstream Interface Boundary):** Enable `ast_early_cutoff: { enabled: true, languages: ["rust"] }` (supports `"rust"`, `"typescript"`, `"tsx"`, `"python"`, `"go"`, and `"java"`) on downstream consumer steps (`depends_on`, with optional `interface_inputs`) so upstream comment or private-body edits short-circuit downstream waves once upstream checks pass, while keeping self-step `inputs` exact-hashed.
4. **Least-Privilege `env` / `env_allowlist` & Side-Effect `cache_policy`:**
   - Runners scrub host environment variables by default; declare fixed variables cleanly in static `env: { KEY: "value" }` (secret and `LD_*`/`DYLD_*` variables are rejected and values are included in `EXACT_CAS` keys) and list only required host variables in `env_allowlist` (e.g. `["CARGO_TARGET_DIR"]`).
   - Set `cache_policy: "disabled"` on `stage: "post_merge"` or `stage: "release"` deployment/publishing steps that perform external side effects.
5. **Explicit `resources`, `distiller` & `isolation`:**
   - Set `resources: { vcpus, memory_mb, timeout_ms }` on every step so cluster scheduling and watchdogs remain predictable.
   - Assign `concurrency_group: "mutation"` (and optional `concurrency_limits: { mutation: 2 }` on `definePipeline`) to heavy workload classes so simultaneous steps stay cleanly `queued` under DRR fairness instead of saturating worker CPUs. Server policy (`--concurrency-group-limit`) always caps pipeline limits via `min`.
   - Set `distiller` (`"cargo"`, `"tsc"`, `"jest"`/`"vitest"`, `"pytest"`, `"go"`, `"junit"`/`"maven"`/`"gradle"`/`"javac"`, `"sarif"`, `"generic"`, or `"auto"`) for token-compressed failure diagnostics.
   - Use `isolation: "ephemeral_vm"` for untrusted code or kernel-boundary workloads (Firecracker / Pool B Kata microVMs) and `"warm"` / `"auto"` for trusted fast-path compilation.

## 3. Validation

1. Run `sumex run` (or MCP `submit_patch`) to confirm `sumex-dsl` evaluates `.sumex/pipeline.ts` cleanly within `200 ms` and executes the intended DAG waves.
