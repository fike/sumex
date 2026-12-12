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
| `ast_early_cutoff` | `{ enabled: boolean; languages?: ("rust" \| "typescript")[] }` | `{ enabled: false }` | Enables `tree-sitter` structural hashing to skip matching steps *(see `v0.1.0` soundness warning below)* |
| `flakiness` | `{ retry_on_fail: boolean; max_retries?: number }` | `{ retry_on_fail: false, max_retries: 2 }` | Automatic bounded re-execution for flaky failures |
| `resources` | `{ vcpus?: number; memory_mb?: number; timeout_ms?: number }` | `{ vcpus: 1, memory_mb: 512, timeout_ms: 60000 }` | Compute reservation hints and enforced per-step execution timeout (`timeout_ms`) |
| `distiller` | `"auto" \| "cargo" \| "tsc" \| "pytest" \| "go" \| "generic"` | `"auto"` | Output parser preset for structured JSON diagnostics *(Phase 1 line-prefix `AstContext`)* |
| `isolation` | `"auto" \| "warm" \| "ephemeral_vm"` | `"auto"` | Execution tier selector across Pool A warm workers and Pool B microVMs (`cluster` / `hybrid` modes) |

> [!WARNING]
> **`v0.1.0` `StepInput` Scope & Caveats ([`#63`](https://github.com/fike/sumex/issues/63), [`#68`](https://github.com/fike/sumex/issues/68), [`#69`](https://github.com/fike/sumex/issues/69)):**
> - **`ast_early_cutoff` Soundness ([`#63`](https://github.com/fike/sumex/issues/63)):** In `v0.1.0` (`crates/sumex-server/src/engine.rs:392-418`), `ast_action_key` hashes the executing step's **own `inputs`** rather than separating self inputs from upstream `depends_on` public interfaces. If enabled directly on a compile or unit-test step, editing a private function body without altering public signatures triggers a `0 ms` `AST_EARLY_CUTOFF` green cache hit and skips re-testing that body edit. In addition, `crates/sumex-core/src/ast.rs` currently parses `.tsx` with `LANGUAGE_TYPESCRIPT` instead of `LANGUAGE_TSX`, strips TypeScript `class_body`, misses exported arrow-function initializers and `export default`/re-exports, and omits Rust `impl Trait for Type`, `pub use`, `pub static`, `pub union`, and exported macros (`#63`); non-Rust/TS languages fall back to byte-level hashing until [`#68`](https://github.com/fike/sumex/issues/68).
> - **`resources` & `isolation` Boundaries ([`#69`](https://github.com/fike/sumex/issues/69)):** `timeout_ms` is actively enforced across all runners (`LocalIsolatedRunner`, `OverlayIsolatedRunner`, `FirecrackerRunner`, and remote workers). In `v0.1.0`, `vcpus` and `memory_mb` govern cluster/hybrid scheduling reservations (`StepDemand`) and are **not** enforced via Linux `cgroups v2` on `--runner local` or `--runner overlay` (nor do `local` and `overlay` apply Linux namespaces, Landlock, or `seccomp-bpf`—only env sanitization, process-group cleanup, and workspace FS CoW). `FirecrackerRunner` uses `FirecrackerConfig` (`vcpu_count`, `mem_size_mib`) for its snapshot VM. Kernel confinement for `OverlayIsolatedRunner` and declarative step `services` are tracked in [`#69`](https://github.com/fike/sumex/issues/69).
> - **`distiller` Parsers ([`#68`](https://github.com/fike/sumex/issues/68)):** `v0.1.0` parses `cargo` JSON / `rustc` text, `tsc`, `pytest`, `go`, and generic `file:line` patterns (capped at `10` diagnostics per step in `SumexEngine`) with a Phase 1 line-prefix heuristic for `AstContext.enclosing_symbol`. Native `cargo test` panic blocks, Jest/Vitest, JUnit/Maven/Gradle, SARIF 2.1.0, and `tree-sitter` `AstContext` are tracked in [`#68`](https://github.com/fike/sumex/issues/68).

## `EvalInput` Reference

Evaluation gates defined via `evalStep(id, config)` execute after all DAG waves finish whenever `sumex-server` is started with `--eval-endpoint` (`SUMEX_EVAL_ENDPOINT`):

| Field | Type | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `depends_on` | `string[]` | *Required in TS* | Documented upstream step IDs (optional in Rust deserialization; evals currently run post-DAG) |
| `model_profile` | `string` | `"default-judge"` | Named judge profile metadata (in `v0.1.0`, `EvalClient` sends the server's `--eval-model` setting; tracked in [`#73`](https://github.com/fike/sumex/issues/73)) |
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
