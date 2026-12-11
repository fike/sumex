# TypeScript Pipeline DSL & `@sumex/sdk`

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex pipelines live in `.sumex/pipeline.ts` and are evaluated deterministically by `sumex-dsl` using an embedded `oxc` TypeScript-to-JavaScript transpiler and an isolated `rquickjs` QuickJS sandbox (16 MiB memory limit, 200 ms evaluation budget). No Node.js, Bun, or Deno runtime is required on the control plane.

## SDK Helpers

Install `@sumex/sdk` (`npm install -D @sumex/sdk`) for dual ESM/CJS runtime helpers and TypeScript IntelliSense:

- **`definePipeline(config)`**: Produces a `schema_version: "1.0"` `PipelineSpec` with `name`, `steps`, optional `evals`, and optional `schedule`.
- **`step(id, config)`**: Declares an individual DAG node with command arguments, inputs, dependencies, caching, AST early cutoff, and resource bounds.
- **`parallel(steps)`**: Groups step definitions explicitly for parallel DAG wave execution.
- **`evalStep(id, config)`**: Declares an LLM-as-a-Judge evaluation gate (`depends_on`, optional `model_profile`, `rubric`, `blocking`).

## `StepInput` Reference

| Field | Type / Values | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `name` | `string` | `undefined` | Human-readable display label for Check Runs |
| `stage` | `"pre_pr" \| "post_merge" \| "release" \| "scheduled" \| "eval"` | `"pre_pr"` | Lifecycle filter selecting when the step runs (`post_pr` aliases `post_merge`) |
| `command` | `string[]` | *Required* | Executable and argument array (executed directly without shell interpolation) |
| `workdir` | `string` | `"."` | Relative working directory inside the materialized workspace |
| `depends_on` | `string[]` | `[]` | Upstream step IDs forming DAG execution waves |
| `inputs` | `string[]` | `["**/*"]` | Input glob patterns hashed into exact CAS and AST action keys |
| `outputs` | `string[]` | `[]` | Declared output paths produced by the step |
| `env_allowlist` | `string[]` | `[]` | Additional environment variable names permitted inside the isolated step environment |
| `cache_policy` | `"read_write" \| "read_only" \| "disabled"` | `"read_write"` | Content-addressed action cache behavior |
| `ast_early_cutoff` | `{ enabled: boolean; languages?: ("rust" \| "typescript")[] }` | `{ enabled: false }` | Enables `tree-sitter` structural hashing to skip unaffected downstream waves |
| `flakiness` | `{ retry_on_fail: boolean; max_retries?: number }` | `{ retry_on_fail: false, max_retries: 2 }` | Automatic bounded re-execution for flaky failures |
| `resources` | `{ vcpus?: number; memory_mb?: number; timeout_ms?: number }` | `{ vcpus: 1, memory_mb: 512, timeout_ms: 60000 }` | Compute budget and per-step execution timeout |
| `distiller` | `"auto" \| "cargo" \| "tsc" \| "pytest" \| "go" \| "generic"` | `"auto"` | Output parser preset for structured JSON diagnostics |
| `isolation` | `"auto" \| "warm" \| "ephemeral_vm"` | `"auto"` | Execution tier selector across Pool A warm workers and Pool B microVMs |

## `ScheduleSpec`

Attach a `schedule` block to `definePipeline` to trigger `stage: "scheduled"` steps on a recurring cadence:

```ts
schedule: {
  cron: "20 14 * * 0", // Standard cron expression or optional interval_secs
}
```
