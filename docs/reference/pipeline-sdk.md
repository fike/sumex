# TypeScript Pipeline DSL & `@sumex/sdk`

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex pipelines live in `.sumex/pipeline.ts` and are evaluated deterministically by `sumex-dsl` using an embedded `oxc` TypeScript-to-JavaScript transpiler and an isolated `rquickjs` QuickJS sandbox (`16 MiB` heap limit, `512 KiB` max stack, `200 ms` evaluation timeout, deterministic `Math.random() -> 0` and `Date.now() -> 0`, zero host filesystem or network APIs). No Node.js, Bun, or Deno runtime is required on the control plane or workers.

## SDK Helpers

Install `@sumex/sdk` (`npm install -D @sumex/sdk`) for dual ESM/CJS runtime helpers and TypeScript IntelliSense:

- **`definePipeline(config)`**: Produces a `schema_version: "1.0"` `PipelineSpec` from `PipelineInput` (`name`, `steps`, optional `evals`, and optional `schedule`).
- **`step(id, config)`**: Declares an individual DAG node with command arguments, inputs, dependencies, caching, AST early cutoff, and resource bounds.
- **`parallel(steps)`**: Groups step definitions explicitly for parallel DAG wave execution.
- **`evalStep(id, config)`**: Declares an LLM-as-a-Judge evaluation gate (`depends_on`, optional `model_profile`, `rubric`, `blocking`).

## `PipelineInput` Reference

| Field | Type | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `name` | `string` | *Required* | Logical pipeline identifier emitted in status and Check Run summaries |
| `steps` | `StepSpec[]` | *Required* | Ordered or DAG-linked list of executable steps |
| `evals` | `EvalSpec[]` | `[]` | Optional post-DAG LLM-as-a-Judge evaluation gates (`evalStep(...)`) |
| `schedule` | `ScheduleSpec` | `undefined` | Optional cron or interval schedule for triggering `stage: "scheduled"` steps |

## `StepInput` Reference

| Field | Type / Values | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `name` | `string` | `undefined` | Human-readable display label for Check Runs |
| `stage` | `"pre_pr" \| "post_merge" \| "post_pr" \| "release" \| "scheduled" \| "eval"` | `"pre_pr"` | Lifecycle filter selecting when the step runs (`post_pr` aliases `post_merge`) |
| `command` | `string[]` | *Required* | Executable and argument array (executed directly without shell interpolation) |
| `workdir` | `string` | `"."` | Relative working directory inside the materialized workspace |
| `depends_on` | `string[]` | `[]` | Upstream step IDs forming DAG execution waves |
| `inputs` | `string[]` | `["**/*"]` | Input glob patterns hashed into exact CAS and AST action keys |
| `outputs` | `string[]` | `[]` | Output glob patterns synced back from remote workers on live execution (`EXACT_CAS` and `AST_EARLY_CUTOFF` cache hits skip execution in `0 ms` and replay status, logs, and diagnostics without restoring build binaries) |
| `env_allowlist` | `string[]` | `[]` | Additional environment variable names permitted inside the isolated step environment |
| `cache_policy` | `"read_write" \| "read_only" \| "disabled"` | `"read_write"` | Content-addressed action cache behavior |
| `ast_early_cutoff` | `{ enabled: boolean; languages?: ("rust" \| "typescript")[] }` | `{ enabled: false }` | Enables `tree-sitter` structural hashing to skip unaffected downstream waves |
| `flakiness` | `{ retry_on_fail: boolean; max_retries?: number }` | `{ retry_on_fail: false, max_retries: 2 }` | Automatic bounded re-execution for flaky failures |
| `resources` | `{ vcpus?: number; memory_mb?: number; timeout_ms?: number }` | `{ vcpus: 1, memory_mb: 512, timeout_ms: 60000 }` | Compute budget and per-step execution timeout |
| `distiller` | `"auto" \| "cargo" \| "tsc" \| "pytest" \| "go" \| "generic"` | `"auto"` | Output parser preset for structured JSON diagnostics |
| `isolation` | `"auto" \| "warm" \| "ephemeral_vm"` | `"auto"` | Execution tier selector across Pool A warm workers and Pool B microVMs |

## `EvalInput` Reference

Evaluation gates defined via `evalStep(id, config)` execute after all DAG waves finish whenever `sumex-server` is started with `--eval-endpoint` (`SUMEX_EVAL_ENDPOINT`):

| Field | Type | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `depends_on` | `string[]` | *Required in TS* | Documented upstream step IDs (optional in Rust deserialization; evals currently run post-DAG) |
| `model_profile` | `string` | `"default-judge"` | Named judge profile metadata (in `v0.1.0`, `EvalClient` sends the server's `--eval-model` setting) |
| `rubric` | `string` | *Required* | Natural-language evaluation prompt judged over the patch diff and step summary |
| `blocking` | `boolean` | `false` | When `true`, failed eval verdicts fail the overall run |

## `ScheduleSpec` Reference

Attach a `schedule` block to `definePipeline` to trigger `stage: "scheduled"` steps on a recurring cadence:

| Field | Type | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `cron` | `string` | `undefined` | Standard 5-field UTC cron expression (e.g. `"20 14 * * 0"`) |
| `interval_secs` | `number` | `undefined` | Fixed polling/execution interval in seconds when `cron` is omitted |

```ts
schedule: {
  cron: "20 14 * * 0", // 5-field UTC cron, or interval_secs: 3600
}
```
