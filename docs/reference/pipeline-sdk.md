# TypeScript Pipeline DSL & `@sumex/sdk`

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex pipelines live in `.sumex/pipeline.ts` and are evaluated deterministically by `sumex-dsl` using an embedded `oxc` TypeScript-to-JavaScript transpiler and an isolated `rquickjs` QuickJS sandbox (`16 MiB` heap limit, `512 KiB` max stack, `200 ms` evaluation timeout, deterministic `Math.random() -> 0` and `Date.now() -> 0`, zero host filesystem or network APIs). No Node.js, Bun, or Deno runtime is required on the control plane or workers.

## SDK Helpers

Install `@sumex/sdk` (`npm install -D @sumex/sdk`) for dual ESM/CJS runtime helpers and TypeScript IntelliSense:

- **`definePipeline(config)`**: Produces a `schema_version: "1.0"` `PipelineSpec` from `PipelineInput` (`name`, `steps`, optional `evals`, and optional `schedule`).
- **`step(id, config)`**: Declares an individual DAG node with shell-free command vectors (`command` or `commands`), static `env`, inputs, dependencies, caching, AST early cutoff, and resource bounds.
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
| `command` | `string[]` | `undefined` (*Either `command` or `commands` required*) | Single executable and argument array (executed directly without shell interpolation; mutually exclusive with `commands`) |
| `commands` | `string[][]` | `undefined` (*Either `command` or `commands` required*) | Ordered multi-command argv arrays executed sequentially without shell interpolation, stopping on the first non-zero exit code under a shared `timeout_ms` budget |
| `workdir` | `string` | `"."` | Relative working directory inside the materialized workspace |
| `depends_on` | `string[]` | `[]` | Upstream step IDs forming DAG execution waves |
| `inputs` | `string[]` | `["**/*"]` | Self-step input glob patterns (always hashed by exact SHA-256 file bytes) |
| `interface_inputs` | `string[]` | `[]` | Optional upstream dependency interface globs eligible for `AST_EARLY_CUTOFF` (requires `depends_on`; when omitted and `ast_early_cutoff.enabled` is `true`, defaults to transitive `depends_on` step `inputs`) |
| `outputs` | `string[]` | `[]` | Output glob patterns synced back from remote workers on live execution (`EXACT_CAS` and `AST_EARLY_CUTOFF` cache hits skip execution in `0 ms` and replay status, logs, and diagnostics without restoring build binaries) |
| `env_allowlist` | `string[]` | `[]` | Additional host environment variable names permitted inside the isolated step environment |
| `env` | `Record<string, string>` | `{}` | Static declarative environment variables merged into the isolated step environment and hashed into `EXACT_CAS` (secret and `LD_*` / `DYLD_*` dynamic-linker variables are blocked; runner-managed `CARGO_TARGET_DIR` slots cannot be overwritten) |
| `cache_policy` | `"read_write" \| "read_only" \| "disabled"` | `"read_write"` | Content-addressed action cache behavior |
| `ast_early_cutoff` | `{ enabled: boolean; languages?: ("rust" \| "typescript")[] }` | `{ enabled: false }` | Enables sound `tree-sitter` structural hashing over upstream dependency interfaces (`depends_on` / `interface_inputs`) once all transitive dependencies pass |
| `flakiness` | `{ retry_on_fail: boolean; max_retries?: number }` | `{ retry_on_fail: false, max_retries: 2 }` | Automatic bounded re-execution for flaky failures |
| `resources` | `{ vcpus?: number; memory_mb?: number; timeout_ms?: number }` | `{ vcpus: 1, memory_mb: 512, timeout_ms: 60000 }` | Compute reservation hints and enforced per-step execution timeout (`timeout_ms`) |
| `distiller` | `"auto" \| "cargo" \| "tsc" \| "pytest" \| "go" \| "sarif" \| "generic"` | `"auto"` | Output parser preset for structured JSON diagnostics *(Phase 1 line-prefix `AstContext`)* |
| `isolation` | `"auto" \| "warm" \| "ephemeral_vm"` | `"auto"` | Execution tier selector across Pool A warm workers and Pool B microVMs (`cluster` / `hybrid` modes) |

> [!WARNING]
> **Current `StepInput` Scope & Caveats ([`#68`](https://github.com/fike/sumex/issues/68), [`#69`](https://github.com/fike/sumex/issues/69)):**
> - **`ast_early_cutoff` Boundary & Language Coverage ([`#63`](https://github.com/fike/sumex/issues/63), [`#68`](https://github.com/fike/sumex/issues/68)):** `AST_EARLY_CUTOFF` strictly separates self-step `inputs` (always exact-byte SHA-256 hashed so breaking a private body inside a step's own inputs never returns a `0 ms` green hit) from upstream dependency interfaces (`interface_inputs`, or transitive `depends_on` `inputs` outside `self_inputs`) once all transitive dependencies pass in the current run. Rust (`.rs`) and TypeScript/TSX (`.ts` via `LANGUAGE_TYPESCRIPT`, `.tsx` via `LANGUAGE_TSX`) are supported; non-Rust/TS languages fall back to exact byte hashing until polyglot `.scm` query packs land in [`#68`](https://github.com/fike/sumex/issues/68). Note that declaring `interface_inputs` without `depends_on` is rejected at DAG validation time.
> - **`resources` & `isolation` Boundaries ([`#69`](https://github.com/fike/sumex/issues/69)):** `timeout_ms` is actively enforced across all runners (`LocalIsolatedRunner`, `OverlayIsolatedRunner`, `FirecrackerRunner`, and remote workers). In `v0.2.0`, `vcpus` and `memory_mb` govern cluster/hybrid scheduling reservations (`StepDemand`) and are **not** enforced via Linux `cgroups v2` on `--runner local` or `--runner overlay` (nor do `local` and `overlay` apply Linux namespaces, Landlock, or `seccomp-bpf`—only env sanitization, `cap-std` workspace containment, process-group cleanup, and workspace FS CoW). `FirecrackerRunner` uses `FirecrackerConfig` (`vcpu_count`, `mem_size_mib`) for its snapshot VM. Kernel confinement for `OverlayIsolatedRunner` and declarative step `services` are tracked in [`#69`](https://github.com/fike/sumex/issues/69).
> - **`distiller` Parsers ([`#68`](https://github.com/fike/sumex/issues/68)):** `v0.2.0` parses `cargo` JSON / `rustc` text, `tsc`, `pytest`, `go`, `sarif` (SARIF 2.1.0), and generic `file:line` patterns (capped by `SumexEngine` and filtered/capped by MCP `max_diagnostics`, default `10`) with a Phase 1 line-prefix heuristic for `AstContext.enclosing_symbol`. Native `cargo test` panic blocks, Jest/Vitest, JUnit/Maven/Gradle, `tree-sitter` `AstContext`, and explicit `max_tokens` budgets are tracked in [`#68`](https://github.com/fike/sumex/issues/68).

## `EvalInput` Reference

Evaluation gates defined via `evalStep(id, config)` execute after all DAG waves finish whenever `sumex-server` is started with `--eval-endpoint` (`SUMEX_EVAL_ENDPOINT`):

| Field | Type | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `depends_on` | `string[]` | `undefined` | Optional upstream step IDs evaluated before the gate; evals execute post-DAG |
| `model_profile` | `string` | `"default-judge"` | Model identifier forwarded to the OpenAI-compatible eval endpoint (`EvalClient::run_eval`); when blank or `"default-judge"`, falls back to the server `--eval-model` setting |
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

## Isolated Step Environment & `ToolchainCacheLayout`

Each step executes inside an environment cleared via `env_clear()` (`PATH`, `HOME`, `USER`, `CARGO_HOME`, `RUSTUP_HOME`, `TMPDIR`), merged with `ToolchainCacheLayout` persistent worker directories (unless overridden by pre-set environment variables or runner-managed isolation slots), non-denied static `step.env`, and `step.env_allowlist`. See [from-ci-to-sumex.md](../explanation/from-ci-to-sumex.md) and [glossary.md](./glossary.md) for conceptual background.

| Environment Variable | Subdirectory under `--toolchains-dir` | Toolchain |
| :--- | :--- | :--- |
| `GOCACHE` | `go-build` | Go compiler build cache |
| `GOMODCACHE` | `go-mod` | Go module cache |
| `CARGO_TARGET_DIR` | `cargo-target` | Rust Cargo target directory *(per-repo/slot isolated when shared)* |
| `MAVEN_OPTS` | `m2-repository` | Maven repository + `file-lock` syncContext |
| `npm_config_cache` | `npm-cache` | npm package cache |
| `BUN_INSTALL_CACHE_DIR` | `bun-cache` | Bun install cache |
| `UV_CACHE_DIR` | `uv-cache` | Python `uv` cache |
| `PIP_CACHE_DIR` | `pip-cache` | Python `pip` cache |
| `PLAYWRIGHT_BROWSERS_PATH` | `playwright-browsers` | Playwright browser binaries cache |
