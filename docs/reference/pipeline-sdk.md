# TypeScript Pipeline DSL & `@sumex/sdk`

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex pipelines live in `.sumex/pipeline.ts` and are evaluated deterministically by `sumex-dsl` via an embedded `oxc` transpiler and isolated `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout, `Math.random() -> 0`, `Date.now() -> 0`, UTC-pinned `Date` methods/`Date.parse`, zero host I/O or network). No Node.js, Bun, or Deno runtime is needed. *(See [Speculative Engine](../explanation/speculative-engine.md), [Caching & AST Early Cutoff](../explanation/caching-and-ast-cutoff.md), [Execution Tiers & MicroVMs](../explanation/isolation-and-execution-tiers.md), and [AI Agents, Distillation & FinOps](../explanation/agent-workflows-distillation-finops.md).)*

## SDK Helpers

Install `@sumex/sdk` for dual ESM/CJS helpers and TypeScript IntelliSense. Every GitHub Release attaches an attested `sumex-sdk-<version>.tgz` tarball (`npm install -D <release-tgz-url>`); `npmjs.com` registry publishing (`npm install -D @sumex/sdk`) is opt-in via npm Trusted Publishing (OIDC).

- **`definePipeline(config)`**: Produces a `schema_version: "1.0"` `PipelineSpec` from `PipelineInput` (`name`, `steps`, optional `evals`, optional `schedule`, and optional `concurrency_limits`).
- **`step(id, config)`**: Declares an individual DAG node with shell-free command vectors (`command` or `commands`), static `env`, inputs, dependencies, caching, AST early cutoff, and resource bounds.
- **`parallel(steps)`**: Readability grouping helper returning `steps` unchanged (`return steps;`); spread it into `steps` (`...parallel([...])`) since actual DAG wave parallelism is computed strictly from `depends_on`.
- **`evalStep(id, config)`**: Declares an LLM-as-a-Judge evaluation gate (`depends_on`, optional `model_profile`, `rubric`, `blocking`).

## Minimal Starter Pipeline

If this is your first `.sumex/pipeline.ts`, read this minimal example before diving into the full schema tables. Each `step` runs a direct **argv** command array (executable plus arguments with no shell parsing) whenever files matching its **glob patterns** (wildcard path filters such as `"src/**/*.ts"`) change:

```ts
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "my-ci",
  steps: [
    step("lint", {
      command: ["npm", "run", "lint"],
      inputs: ["package.json", "src/**/*.ts"],
    }),
    step("test", {
      depends_on: ["lint"], // Runs in wave 2 only if lint passes
      command: ["npm", "test"],
      inputs: ["package.json", "package-lock.json", "src/**/*.ts", "tests/**/*.ts"],
    }),
  ],
});
```

## `PipelineInput` Reference

| Field | Type | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `name` | `string` | *Required* | Logical pipeline identifier emitted in status and Check Run summaries |
| `steps` | `StepSpec[]` | *Required* | Ordered or DAG-linked list of executable steps |
| `evals` | `EvalSpec[]` | `[]` | Optional post-DAG LLM-as-a-Judge evaluation gates (`evalStep(...)`) |
| `schedule` | `ScheduleSpec` | `undefined` | Optional cron or interval schedule for triggering `stage: "scheduled"` steps |
| `concurrency_limits` | `Record<string, number>` | `{}` | Optional per-group concurrency caps (integers `1..=64`; server `--concurrency-group-limit` always caps via `min`) |

## `StepInput` Reference

| Field | Type / Values | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `name` | `string` | `undefined` | Human-readable display label for Check Runs |
| `stage` | `"pre_pr" \| "post_merge" \| "post_pr" \| "release" \| "scheduled" \| "eval"` | `"pre_pr"` | Lifecycle filter (`pre_pr` = local/PR checks, `post_merge` / alias `post_pr` = post-merge deploys, `release` = `v*` tags, `scheduled` = cron, `eval` = manual eval runs) |
| `command` | `string[]` | `undefined` (*Either `command` or `commands` required*) | Single executable and argument array (executed directly without shell interpolation; mutually exclusive with `commands`) |
| `commands` | `string[][]` | `undefined` (*Either `command` or `commands` required*) | Ordered multi-command argv arrays executed sequentially without shell interpolation, stopping on the first non-zero exit code under a shared `timeout_ms` budget |
| `workdir` | `string` | `"."` | Relative working directory inside the materialized workspace |
| `depends_on` | `string[]` | `[]` | Upstream step IDs forming DAG execution waves |
| `inputs` | `string[]` | `["**/*"]` | Self-step input glob patterns (always hashed by exact SHA-256 file bytes) |
| `interface_inputs` | `string[]` | `[]` | Optional upstream dependency interface globs eligible for `AST_EARLY_CUTOFF` (requires `depends_on`; when omitted, Sumex inherits all transitive `depends_on` step `inputs` and `interface_inputs` into `EXACT_CAS` and `AST_EARLY_CUTOFF` keys regardless of whether AST cutoff is enabled) |
| `outputs` | `string[]` | `[]` | Declared build artifacts or output globs archived into L2 CAS and restored into the virtual workspace on `EXACT_CAS` and `AST_EARLY_CUTOFF` cache hits (re-running live on cache miss if evicted by GC) |
| `env_allowlist` | `string[]` | `[]` | Additional host environment variable names forwarded to the step and hashed on the Control Plane into `EXACT_CAS` keys (blocked for secrets and dynamic-linker vars; see denylist below) |
| `env` | `Record<string, string>` | `{}` | Static declarative environment variables merged into the isolated step environment and hashed into `EXACT_CAS` (same secret and `LD_*` / `DYLD_*` denylist applies; runner-managed `CARGO_TARGET_DIR` slots cannot be overwritten) |
| `cache_policy` | `"read_write" \| "read_only" \| "disabled"` | `"read_write"` | Content-addressed action cache behavior (use `"disabled"` for external deploys/publishing steps) |
| `ast_early_cutoff` | `{ enabled: boolean; languages?: ("rust" \| "typescript" \| "tsx" \| "python" \| "go" \| "java")[] }` | `{ enabled: false }` | Enables `tree-sitter` structural hashing over upstream dependency interfaces (`depends_on` / `interface_inputs`) once all transitive dependencies pass |
| `flakiness` | `{ retry_on_fail: boolean; max_retries?: number }` | `{ retry_on_fail: false, max_retries: 2 }` | Automatic bounded re-execution for flaky failures |
| `resources` | `{ vcpus?: number; memory_mb?: number; timeout_ms?: number }` | `{ vcpus: 1, memory_mb: 512, timeout_ms: 60000 }` | Compute reservation hints and enforced per-step execution timeout (`timeout_ms`: up to `86_400_000 ms` / 24h locally, `3_600_000 ms` / 1h max on remote Pool A/B gRPC runners) |
| `distiller` | `"auto" \| "cargo" \| "tsc" \| "jest" \| "vitest" \| "pytest" \| "go" \| "junit" \| "maven" \| "gradle" \| "javac" \| "sarif" \| "generic"` | `"auto"` | Output parser preset for structured JSON diagnostics *(tree-sitter `AstContext` enclosing symbols)* |
| `isolation` | `"auto" \| "warm" \| "ephemeral_vm"` | `"auto"` | Execution tier selector across Pool A warm workers and Pool B Kata microVMs (`cluster` / `hybrid` modes; explicit `"ephemeral_vm"` and untrusted fork PRs fail closed when Pool B is unconfigured, while only trusted `HIGH`-risk diffs and `"auto"` + `stage: "release"` fall back to Pool A) |
| `concurrency_group` | `string` | `undefined` | Optional scheduling group (`[A-Za-z0-9._-]`, `1..=64` chars, excluding `.`/`..`) enforcing bounded DRR-fair admission across concurrent runs and repos via `StepConcurrencyQueue` (separate from `resources.timeout_ms`; not hashed into `EXACT_CAS` keys; mutually exclusive with `concurrency`) |
| `concurrency` | `{ group: string; max_parallel?: number }` | `undefined` | Structured cross-run concurrency cap (`group` uses `[A-Za-z0-9._-]`, `1..=64` chars, excluding `.`/`..`; optional `max_parallel` integer `1..=64`). Mutually exclusive with `concurrency_group`; effective limit is the `min` of step `max_parallel`, `pipeline.concurrency_limits[group]`, and server `--concurrency-group-limit` (not hashed into `EXACT_CAS` keys) |
| `priority` | `"high" \| "light" \| "fast" \| "normal" \| "low" \| "heavy" \| "background"` | `"normal"` | Optional scheduling lane (`"light"`/`"fast"` alias `"high"`; `"heavy"`/`"background"` alias `"low"`) governing DAG wave ordering and Pool A / Pool B fast-lane Shortest-Job-First (SJF) fairness with bounded bypass anti-starvation and multi-worker backfill (not hashed into `EXACT_CAS` keys) |
| `cancel_on_wave_failure` | `boolean` | `false` | Optional scheduling hint: cancel this step immediately if a sibling step in the same DAG wave fails, releasing its `StepConcurrencyQueue` slot while letting normal siblings finish reporting diagnostics (not hashed into `EXACT_CAS` keys; cancelled steps render neutrally as `CANCELLED` in GitHub checks and sticky comments) |
| `blocking` | `boolean` | `true` | When `false`, failures emit `ADVISORY_FAILED` (recording logs, diagnostics, and FinOps) without failing the run or cancelling siblings; renders as `neutral` / `warning` in GitHub Checks and `Findings (Non-Blocking)` in PR comments. Not hashed into `EXACT_CAS`; `blocking: true` cannot depend on `blocking: false`. |
| `on_demand` | `boolean` | `false` | Opt-in trigger mode: when `true`, excluded from routine `pre_pr` runs and executed only when explicitly triggered via a trusted PR comment (`/test <step-id>` / `/sumex test <step-id>`) or CLI/API `target_steps` selection, automatically pulling transitive `depends_on` prerequisites with CAS cache reuse (not hashed into `EXACT_CAS` keys; non-on-demand steps cannot depend on `on_demand: true` steps) |
| `schedule` | `ScheduleSpec` | `undefined` | Optional per-step cadence override (allowed only when `stage: "scheduled"`; inherits top-level `schedule` when omitted) |
| `services` | `ServiceSpec[]` | `[]` | Optional ephemeral sidecar services (`molock`, `postgres`, `redis`) started before the step, verified on exit `0` when requested, and torn down unconditionally (hashed into `EXACT_CAS` keys only when non-empty) |

### `StepInput` Scope & Runtime Caveats

**`ast_early_cutoff` & default `inputs` trap:**
- **Strict soundness boundary:** Self-step `inputs` always hash exact bytes so internal breaks never return a `0 ms` hit. Always narrow `inputs` when enabling `interface_inputs` + `ast_early_cutoff`—omitting it defaults to `["**/*"]` and silently disables `AST_EARLY_CUTOFF`. Root steps with `ast_early_cutoff` are no-ops; `interface_inputs` without `depends_on` fails validation.
- **Language coverage:** Built-in `.scm` packs cover Rust (`.rs`), TypeScript/TSX (`.ts`, `.tsx`), Python (`.py`, `.pyi`), Go (`.go`), and Java (`.java`). Extra grammars load via `--features sumex-core/wasm-grammars` ([Caching & AST Early Cutoff](../explanation/caching-and-ast-cutoff.md), [Roadmap](../explanation/roadmap.md)).

**`resources`, kernel isolation & Pool B boundaries:**
- **Host & Firecracker limits:** `timeout_ms` is enforced on all runners (up to `86_400_000 ms` / 24h on local, `overlay`, and `firecracker`; remote Pool A/B gRPC runners fail fast above `3_600_000 ms` / 1h to stay within `MAX_EXECUTE_RPC_TIMEOUT`). On Linux, `overlay` defaults to `--kernel-isolation best-effort` (`cgroups v2`, Landlock with RO `$CARGO_HOME` and private `TMPDIR`, `seccomp-bpf` with x32 blocking, namespaces), while `local` defaults to `off`. `FirecrackerRunner` uses fixed `1 vCPU`/`128 MiB` snapshots and lacks `services`.
- **Pool B fail-closed vs. fallback:** Without `--k8s-api-url` + `--k8s-warm-pool` in `cluster`/`hybrid` modes, `isolation: "ephemeral_vm"` and untrusted PRs (`require_ephemeral_vm`) **fail closed** (`RunnerError::Remote`). Only trusted `HIGH`-risk diffs and `isolation: "auto"` + `stage: "release"` fall back to Pool A or Tier 0 ([Execution Tiers](../explanation/isolation-and-execution-tiers.md)).

**`distiller` parsers & limits:**
- Built-in presets cover `cargo` (JSON/`rustc`/panics), `tsc`, `jest`/`vitest`, `pytest`/`ruff`/`mypy`, `go`, `junit`/`maven`/`gradle`/`javac` (XML External Entity (XXE)-safe XML), `sarif` (`2.1.0`), and `generic` (8-line tail fallback), with `tree-sitter` `AstContext` symbols across all 5 languages. Storage caps at `50`/step; MCP defaults to `max_diagnostics: 10` plus optional `max_tokens`.

**`evalStep`, `schedule` & `import-gha` caveats:**
- **`evalStep`:** Without `--eval-endpoint`, `blocking: true` evals fail closed as `SKIPPED (unconfigured)`; advisory evals emit `SKIPPED (unconfigured)` without failing. `model_profile` allows only `--eval-model` and `--eval-allowed-model`.
- **`schedule`:** `cron` (5 fields) and `interval_secs` (`60..=31536000`) are mutually exclusive and validated eagerly by `@sumex/sdk`, `sumex-dsl`, and `DagSpec::validate_and_plan`.
- **`import-gha`:** Emits direct `command`/`commands` and declarative `env` for simple `run:` steps; shell fallback defaults omitted `shell:` to `bash -eo pipefail -c` (explicit `sh`/`dash`/`ash` uses `sh -ec`). Deterministically hashes long step IDs to `<= 128` bytes, maps schedule-only workflows to `stage: "scheduled"` and tag-only `on.push.tags` to `stage: "release"`, maps leaf `continue-on-error: true` to `blocking: false`, auto-bounds Jest `--maxWorkers`, and escapes unsupported `${{ ... }}` with `// TODO(import-gha)`. Runner-stripped secret tokens (`GITHUB_TOKEN`, `NPM_TOKEN`, `GH_*`, `AWS_*`) are omitted from `env_allowlist` with warnings.

## DAG Dependency & Stage Validation Rules

`DagSpec::validate_and_plan` enforces these structural invariants before any step executes (and `sumex validate` checks them offline):

| Rule (`DagError`) | Constraint |
| :--- | :--- |
| **`CrossStageDependencyInversion`** | `pre_pr` → `pre_pr` only; `post_merge` → `pre_pr \| post_merge`; `release` → `pre_pr \| post_merge \| release`; `scheduled` → `pre_pr \| post_merge \| scheduled`; `eval` → `pre_pr \| post_merge \| eval` |
| **`BlockingDependsOnAdvisory`** | Neither a `blocking: true` step nor a `blocking: true` `evalStep` may depend on a `blocking: false` advisory step |
| **`RequiredDependsOnOnDemand`** | Non-`on_demand` steps cannot depend on `on_demand: true` steps |
| **`ScheduleOnNonScheduledStep`** | Per-step `schedule` is valid only when `stage: "scheduled"` |
| **`InterfaceInputsWithoutDependency`** | Setting `interface_inputs` requires a non-empty `depends_on` list |

### Minimal Advisory (`blocking: false`) & On-Demand (`on_demand: true`) Example

```ts
step("audit-advisory", {
  command: ["cargo", "clippy", "--workspace", "--", "-W", "clippy::pedantic"],
  blocking: false, // Failures emit ADVISORY_FAILED (neutral Check Run, never blocks merge)
}),
step("full-mutation-sweep", {
  stage: "pre_pr",
  on_demand: true, // Skipped on routine PR runs; triggered via `/test full-mutation-sweep` or `--step`
  depends_on: ["test-unit"],
  command: ["sumex-mutants", "-p", "my-core", "--baseline", "skip"],
}),
```

## Complete Example: `inputs` vs. `interface_inputs` & `ast_early_cutoff`

```ts
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "service-ci",
  steps: [
    step("core-test", {
      command: ["cargo", "test", "-p", "my-core"],
      inputs: ["Cargo.toml", "Cargo.lock", "crates/my-core/**/*.rs"],
      distiller: "cargo",
    }),
    step("app-test", {
      depends_on: ["core-test"],
      command: ["cargo", "test", "-p", "my-app"],
      // 1. Own inputs ALWAYS hash exact SHA-256 bytes:
      inputs: ["Cargo.toml", "Cargo.lock", "crates/my-app/**/*.rs"],
      // 2. Upstream dependency interfaces eligible for AST_EARLY_CUTOFF:
      //    (If omitted, Sumex inherits all transitive `depends_on` inputs!)
      interface_inputs: ["crates/my-core/**/*.rs"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] },
      outputs: ["target/release/app-report.json"],
      distiller: "cargo",
    }),
  ],
});
```

| Change in Workspace | `core-test` | `app-test` | Why |
| :--- | :--- | :--- | :--- |
| Edit comment or private function body in `crates/my-core/` | Runs live | **`AST_EARLY_CUTOFF` (`0 ms`)** | `core-test` passed and `my-core` `pub` signatures are unchanged |
| Add/change a `pub fn` signature in `crates/my-core/` | Runs live | Runs live | Upstream `interface_inputs` AST signature changed |
| Edit private body or comment in `crates/my-app/` | **`EXACT_CAS` (`0 ms`)** | Runs live | Files matching `app-test.inputs` always hash exact bytes |

*(Note: when `depends_on` connects a broad upstream step such as `fmt` with `inputs: ["**/*.rs"]`, explicitly set `interface_inputs` on downstream steps; otherwise `EXACT_CAS` inherits all transitive upstream `inputs`.)*

## `EvalInput` Reference

Evaluation gates defined via `evalStep(id, config)` execute after all DAG waves finish whenever `sumex-server` is started with `--eval-endpoint` (`SUMEX_EVAL_ENDPOINT`):

| Field | Type | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `depends_on` | `string[]` | `undefined` | Optional upstream step IDs evaluated before the gate; evals execute post-DAG (`blocking: true` evals cannot depend on `blocking: false` advisory steps) |
| `model_profile` | `string` | `"default-judge"` | Model identifier forwarded to the OpenAI-compatible eval endpoint; blank or `"default-judge"` falls back to `--eval-model`, and any other value must appear in `--eval-allowed-model` |
| `rubric` | `string` | *Required* | Natural-language evaluation prompt judged over the patch diff and step summary |
| `blocking` | `boolean` | `false` | When `true`, failed eval verdicts fail the overall run |

## `ScheduleSpec` Reference

Attach a top-level `schedule` block to `definePipeline` as the default cadence for `stage: "scheduled"` steps, and optionally override `schedule` on individual `stage: "scheduled"` steps for multi-cadence pipelines (for example, nightly mutation sweeps alongside weekly fuzzing and Scorecard checks). Per-step `schedule` fields attached to non-`scheduled` stages fail closed at DSL/DAG validation time.

| Field | Type | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `cron` | `string` | `undefined` | Standard 5-field UTC cron expression (e.g. `"20 14 * * 0"`) |
| `interval_secs` | `number` | `undefined` | Fixed polling/execution interval in seconds (`60..=31536000`) when `cron` is omitted (up to `16` schedule groups per pipeline) |

```ts
definePipeline({
  name: "multi-cadence",
  schedule: { cron: "35 14 * * 0" }, // Default weekly cadence for scheduled steps
  steps: [
    step("fuzz-scheduled", { stage: "scheduled", command: ["./deploy/scripts/run-fuzz.sh", "--scheduled"] }),
    step("mutants-nightly", {
      stage: "scheduled",
      schedule: { cron: "0 3 * * *" }, // Independent nightly cadence (tracks its own scheduler watermark)
      depends_on: ["test-unit"],
      command: ["./deploy/scripts/run-mutants.sh", "-p", "sumex-core", "--no-shuffle", "-j", "1"],
    }),
  ],
});
```

## Declarative Step Services (`ServiceSpec`)

Attach up to `8` ephemeral services per step (`services: [...]`) to provision deterministic `molock`-compatible HTTP/SSE/fault-injection sidecars, CoW `FICLONE` reflink (or copy-fallback) PostgreSQL/Redis snapshots, and pluggable external database/storage branching hooks. Services start before the step executes, verify `molock` expectations on exit code `0`, and are torn down unconditionally on success, failure, timeout, or cancellation.

| Field | Type / Values | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `name` | `string` | *Required* | Unique service identifier within the step (`[A-Za-z0-9._:-]`, `1..=128` chars, at least one ASCII alphanumeric char, no leading `-`/`.`) |
| `kind` | `"molock" \| "postgres" \| "redis"` | *Required* | Service runtime type; `"molock"` runs an embedded loopback HTTP/SSE/fault server unless `command` is supplied |
| `command` | `string[]` | `[]` | Optional custom argv array supporting `{port}`, `{host}`, `{data_dir}`, `{config_path}`, and `{session}` placeholders (no shell interpolation) |
| `config_path` | `string` | `undefined` | Workspace-relative JSON route config for `molock` (`routes[]` with `method`, `path`, `status`, `body`, `headers`, `delay_ms` capped at `30000`, `fault: "reset"`, `sse_events`, `expect_calls`) |
| `snapshot_dir` | `string` | `undefined` | Workspace-relative snapshot directory cloned via Linux `FICLONE` CoW reflink (with recursive copy fallback; symlinks rejected) into an ephemeral tempdir |
| `readiness_path` | `string` | `undefined` | Loopback HTTP readiness GET path starting with `/` (defaults to `/__molock/health` for embedded `molock`; TCP connect check otherwise) |
| `startup_timeout_ms` | `number` | `15000` | Readiness wait deadline (`100..=120000` ms) |
| `env` | `Record<string, string>` | `{}` | Static environment variables passed to custom service subprocesses (filtered through the runner credential/linker denylist) |
| `session_isolation` | `boolean` | `false` | `molock` only: enforces a random per-step `X-Molock-Session` token (returns `403` when missing/invalid) |
| `verify_requests` | `boolean` | `false` | `molock` only: calls `GET /__molock/requests/verify` after exit `0` and fails with `ServiceVerificationFailed` if any `expect_calls` count differs |
| `branch_hook` | `NeonBranchHook \| K8sVolumeSnapshotHook` | `undefined` | External branching hook: `{ provider: "neon", project_id, parent_branch_id?, api_base_url? }` (`https://` or loopback `http://` without userinfo; in-process API calls support loopback `http://` with optional `SUMEX_NEON_API_KEY`) or `{ provider: "k8s_volume_snapshot", snapshot_class, source_snapshot, namespace?, storage_size? }` (RFC 1123 DNS labels; emits PVC JSON manifest) |

**Injected Environment Variables:** For each service, `<PREFIX>` is `name` uppercased with non-alphanumeric runs collapsed to `_`:
- Common: `SUMEX_SVC_<PREFIX>_HOST`, `SUMEX_SVC_<PREFIX>_PORT`, `SUMEX_SVC_<PREFIX>_URL`
- `molock`: `MOLOCK_URL`, plus `MOLOCK_SESSION` and `SUMEX_SVC_<PREFIX>_SESSION` when `session_isolation: true`
- `postgres`: `PGHOST`, `PGPORT`, `DATABASE_URL` *(service-provisioned directly into step env; host `DATABASE_URL` remains denied in `env`/`env_allowlist`)*
- `redis`: `REDIS_HOST`, `REDIS_PORT`, `REDIS_URL`
- Branch hooks: `SUMEX_SVC_<PREFIX>_BRANCH_ID`, `SUMEX_SVC_<PREFIX>_BRANCH_PROVIDER` (`neon`), and `SUMEX_SVC_<PREFIX>_PVC_MANIFEST` (`k8s_volume_snapshot`)

> [!NOTE]
> **Network Isolation & Backend Behavior:** Combining `services` with `--sandbox-isolate-network` **fails closed** (`RunnerError::ServiceFailed`) in **both** `best-effort` and `strict` modes so steps never silently drop network isolation or lose access to loopback sidecars. `FirecrackerRunner` rejects non-empty `services` explicitly. Empty `services: []` leaves `EXACT_CAS` action keys bit-for-bit unchanged.

```ts
step("integration", {
  command: ["cargo", "test", "--test", "payments_it"],
  services: [
    {
      name: "stripe-mock",
      kind: "molock",
      config_path: ".sumex/mocks/stripe.json",
      session_isolation: true,
      verify_requests: true,
    },
    {
      name: "pg",
      kind: "postgres",
      snapshot_dir: "fixtures/pg-seed",
    },
  ],
})
```

Minimal `.sumex/mocks/stripe.json` (`MolockConfig` route table; `64 KiB` max HTTP request/response cap, `delay_ms` capped at `30000`, `session_isolation` enforces `X-Molock-Session`):

```json
{
  "routes": [
    {
      "method": "POST",
      "path": "/v1/charges",
      "status": 200,
      "content_type": "application/json",
      "headers": { "x-mock-id": "chg_test" },
      "body": "{\"id\":\"ch_123\",\"paid\":true}",
      "delay_ms": 0,
      "expect_calls": 1
    },
    {
      "method": "GET",
      "path": "/v1/events",
      "sse_events": ["data: {\"type\":\"charge.succeeded\"}\n\n"]
    },
    {
      "method": "GET",
      "path": "/v1/flaky",
      "fault": "reset"
    }
  ]
}
```

## Isolated Step Environment, Secret Denylist & `ToolchainCacheLayout`

Each step executes inside an environment cleared to minimal system defaults (`PATH`, `HOME`, `USER`, `CARGO_HOME`, `RUSTUP_HOME`, `TMPDIR`), merged with persistent `ToolchainCacheLayout` directories (unless overridden by host/worker config), non-denied static `step.env`, and `step.env_allowlist` (evaluated on the Control Plane host and hashed into `EXACT_CAS` keys).

- **Blocked & Runner-Protected Environment Variables (Silently Stripped):** `sumex-runner` (`crates/sumex-runner/src/env.rs`) **silently strips** every variable below from `step.env` and `step.env_allowlist`—no error is raised at DSL evaluation time. Note that `SecretVault` (`--secrets-file`, `SUMEX_SECRET_*`) is **redaction-only** and never injects secrets into step processes. See [Runtime Credentials vs. `SecretVault` Redaction](../explanation/policy-and-security.md#3-post-execution-scrubbing-provenance--audit-ledger) for safe `post_merge` deployment credentials, [Core Concepts](../explanation/from-ci-to-sumex.md), [Speculative Engine](../explanation/speculative-engine.md), and the [Glossary](./glossary.md).

| Category | Stripped / Protected Names & Prefixes |
| :--- | :--- |
| **Credentials & API tokens** | `GITHUB_TOKEN`, `GH_TOKEN`, `GH_*`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `AWS_*`, `AZURE_*` (`AZURE_CLIENT_SECRET`), `GCP_*` (`GCP_SERVICE_ACCOUNT_KEY`), `GOOGLE_*` (`GOOGLE_APPLICATION_CREDENTIALS`), `KUBECONFIG`, `NPM_TOKEN`, `NODE_AUTH_TOKEN`, `CARGO_REGISTRY_TOKEN`, `PYPI_TOKEN`, `TWINE_PASSWORD`, `NUGET_API_KEY`, `DOCKER_AUTH_CONFIG`, `DOCKER_PASSWORD`, `VAULT_TOKEN`, `DATABASE_URL`, `PGPASSWORD`, `REDIS_PASSWORD`, `GITLAB_TOKEN`, `CI_JOB_TOKEN`, `NEON_API_KEY`, `ACTIONS_ID_TOKEN_*`, `SUMEX_AUTH_TOKEN`, `SUMEX_WORKER_AUTH_TOKEN`, `SUMEX_KATA_WORKER_AUTH_TOKEN`, `SUMEX_WORKER_SCCACHE_REMOTE_TOKEN`, `SUMEX_COMPILER_CACHE_*`, `SUMEX_CONFIG`, `SUMEX_SECRETS_FILE`, `SUMEX_SECRET_*`, `SUMEX_GITHUB_*`, `SUMEX_K8S_*`, `SUMEX_EVAL_*`, `SUMEX_GRPC_*`, `SUMEX_NEON_*`, `SUMEX_PROVENANCE_*` |
| **Network proxies & SSH sockets** | `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `SSH_AUTH_SOCK`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_ASKPASS`, `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`, `GIT_PROXY_COMMAND`, `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_PAGER`, `GIT_EXTERNAL_DIFF`, `GIT_CONFIG_*` |
| **Dynamic linker, shell & runtime hijack** | `LD_*` (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`), `DYLD_*`, `BASH_ENV`, `ENV`, `BASH_FUNC_*`, `SHELLOPTS`, `BASHOPTS`, `IFS`, `CDPATH`, `ZDOTDIR`, `GCONV_PATH`, `GLIBC_TUNABLES`, `HOSTALIASES`, `LOCPATH`, `NLSPATH`, `RES_OPTIONS`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONUSERBASE`, `PERL5OPT`, `PERL5LIB`, `PERLLIB`, `RUBYOPT`, `RUBYLIB`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `JVM_OPTS`, `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC*`, `CARGO_REGISTRIES_*`, `COSIGN_*`, `SIGSTORE_*`, `OTEL_EXPORTER_OTLP_*`, `SCCACHE_*`, `KUBERNETES_*` |
| **Runner-protected (cannot be overwritten)** | `PATH`, `HOME`, `USER`, `CARGO_HOME`, `RUSTUP_HOME`, `TMPDIR`, `CARGO_TARGET_DIR`, `SUMEX_DIFF_FILE`, `SUMEX_MUTANT_CACHE_SEED`, `SUMEX_MUTANT_CACHE_OUT`, `RUSTC_WRAPPER`, `SCCACHE_*`, `GOCACHE`, `GOMODCACHE`, `NPM_CONFIG_CACHE`, `BUN_INSTALL_CACHE_DIR`, `UV_CACHE_DIR`, `PIP_CACHE_DIR`, `PLAYWRIGHT_BROWSERS_PATH` |

| Environment Variable | Subdirectory under `--toolchains-dir` | Toolchain |
| :--- | :--- | :--- |
| `GOCACHE` | `go-build` | Go compiler build cache |
| `GOMODCACHE` | `go-mod` | Go module cache |
| `CARGO_TARGET_DIR` | `cargo-target` | Rust Cargo target directory *(per-repo/slot isolated when shared)* |
| `MAVEN_OPTS` | `m2-repository` | Maven repository + `file-lock` syncContext + `file-gav` nameMapper |
| `npm_config_cache` | `npm-cache` | npm package cache |
| `BUN_INSTALL_CACHE_DIR` | `bun-cache` | Bun install cache |
| `UV_CACHE_DIR` | `uv-cache` | Python `uv` cache |
| `PIP_CACHE_DIR` | `pip-cache` | Python `pip` cache |
| `PLAYWRIGHT_BROWSERS_PATH` | `playwright-browsers` | Playwright browser binaries cache |

## Rust Mutation Testing (`sumex-mutants-diff` / `sumex-mutants`), Coverage & Pool A/B Sizing

> [!NOTE]
> **Audience: Rust CI Authors & Cluster Operators.** Skip this section if your repository does not run Rust mutation testing (`cargo-mutants`).

Worker images `sumex-worker:*-rust` and `sumex-worker:*-polyglot` ship two versioned built-in helpers—`/usr/local/bin/sumex-mutants` and `/usr/local/bin/sumex-mutants-diff` (`0.3.0`)—alongside `cargo-nextest` (`0.9.154`), `sccache` (`0.23.0`), `lld`, and `cargo-mutants` (`27.1.0` on `linux/amd64`; on `arm64`, install `cargo-mutants` in a derived image or custom layer). Rust repositories can call them directly in `.sumex/pipeline.ts` with zero repo-local wrapper scripts.

### Built-In Helper Defaults & Key Flags

| Flag / Env | Default | Behavior |
| :--- | :--- | :--- |
| `--test-tool <auto\|cargo\|nextest>` (`SUMEX_MUTANTS_TEST_TOOL`) | `auto` | Prefers `cargo-nextest` fail-fast execution when installed, falling back to `cargo` |
| `--sharding <round-robin\|slice>` (`SUMEX_MUTANTS_SHARDING`) | `round-robin` | Applied automatically whenever `--shard K/N` is passed to balance heavy/light crates evenly |
| `--two-phase <auto\|on\|off>` (`SUMEX_MUTANTS_TWO_PHASE`) | `auto` | With `cargo-nextest`, runs targeted `-E` module tests first (`auto`: `>= 6` file mutants, `>= 20` crate tests, `< 50%` match; `on`: `>= 1` mutant, `< 80%`; tunable via `SUMEX_MUTANTS_TWO_PHASE_*`). With `--lib --bins`, lib files try `--lib`-only before falling back to full suite; shards resolve once pre-Phase 1. |
| `--mutant-cache-dir <DIR>` (`SUMEX_MUTANT_CACHE_DIR`) | *(unset)* | Local content-addressed per-mutant outcome cache (`<2-hex>/<64-hex>.outcome`); stores only `caught`/`unviable` outcomes and skips writes under `--baseline skip` unless the full run exits `0` |
| `--coverage <PATH>` (`SUMEX_MUTANTS_COVERAGE`) | *(unset)* | Optional LCOV or `llvm-cov` JSON line-coverage report used by `sumex-mutants-diff` to skip diff mutants on uncovered lines (explicitly logs skipped mutant and `file:line` counts without writing skipped mutants to CAS cache) |
| `--baseline-file <PATH>` (`SUMEX_MUTANTS_BASELINE_FILE`) / `--update-baseline` | *(unset)* | Optional versioned JSON (`version: 1`) baseline mutation ratchet for `sumex-mutants-diff` with per-package/per-file `max_missed` and `min_score` ceilings (fails on loosening or timeouts; reports tightening delta; atomically tightens/bootstraps only with `--update-baseline`; strict `0` surviving mutants remains default) |
| `SUMEX_MUTANT_CACHE_SEED` / `SUMEX_MUTANT_CACHE_OUT` | *(unset)* | Opt-in Control Plane `env_allowlist` TSV bridge feeding L2 `mutant_cache` hits read-only into steps and collecting new `caught`/`unviable` rows committed only when the entire wave passes (`!any_failed && !force_high_risk_isolation`) |
| `--min-mutants-per-shard <N>` (`SUMEX_MUTANTS_MIN_PER_SHARD`) | `8` | Runs `--list` (and `--list-uncached` when caching is enabled) before compiling any unmutated baseline: exits `0` on `0` uncached mutants and collapses small diffs into fewer active shards |
| `--baseline <run\|skip>` | *(cargo-mutants default)* | Pass `skip` in CI when `test-unit` already ran in an upstream `depends_on` wave |
| `--build-timeout <SECS>` | *(unset)* | Bounds per-mutant compile time (recommended: `600`) |
| `-j, --jobs <N>` (`SUMEX_MUTANTS_JOBS`) | `4` (`sumex-mutants-diff`) | Automatically clamped to `1` whenever `CARGO_TARGET_DIR` is set to avoid Cargo target lock contention; budgets `CARGO_BUILD_JOBS = cpus / jobs` when `jobs > 1` |
| `--diff-file <PATH>` (`SUMEX_DIFF_FILE`) / `--allow-no-git` | `SUMEX_DIFF_FILE` / off | Executes `--in-diff` against materialized `VirtualWorkspace` diffs without requiring `.git` |
| `--file, -f <GLOB>` | *(unset)* | Repeatable file-glob filter passed to `cargo mutants` while keeping `--workspace` active (for security-first `pre_pr` scoping) |
| `--version` | — | Prints `sumex-mutants 0.3.0` or `sumex-mutants-diff 0.3.0` and exits `0` |

Both helpers also export `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0` and enable `clang` + `ld.lld` linking on Linux when `RUSTFLAGS` is unset.

### Pool A vs. Pool B Timeout & Concurrency Sizing

Always size `resources.timeout_ms` for cold 4-vCPU **Pool B** Kata microVMs—not only warm 8-vCPU **Pool A** workers—so `HIGH`-risk PR diffs never fail with `Timeout expired` at `240s`:

| Workload | Typical Pool A (8 vCPU warm) | Pool A + B Safe `timeout_ms` | Recommended `concurrency_group` |
| :--- | :---: | :---: | :--- |
| `cargo check` / `clippy` | `10–30s` | `300000` (`5m`) | — |
| `cargo test` (`--lib`/`--bins`/`--test`) | `20–90s` | `600000` (`10m`) | — |
| `cargo llvm-cov` | `60–180s` | `600000` (`10m`) | `"coverage"` (`concurrency_limits.coverage = 1`) |
| `sumex-mutants-diff` (`pre_pr` shard) | `60–600s` | `1200000–1800000` (`20–30m`) | `"mutation"` (`concurrency_limits.mutation = 2–3`) |
| `sumex-mutants` (nightly `scheduled` / `post_merge` full crate) | `180–1200s` | `1800000` (`30m`) | `"mutation"` (`concurrency_limits.mutation = 2–3`) |

### Copy-Pasteable Rust Pipeline Pattern (`pre_pr` + `post_merge` + Coverage)

```ts
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "rust-ci",
  concurrency_limits: { mutation: 3, coverage: 1 },
  steps: [
    step("check", {
      command: ["cargo", "check", "--workspace", "--message-format=json"],
      inputs: ["Cargo.toml", "**/Cargo.toml", "Cargo.lock", "**/*.rs"],
      env: { CARGO_PROFILE_DEV_DEBUG: "0", CARGO_PROFILE_TEST_DEBUG: "0" },
      env_allowlist: ["CARGO_TARGET_DIR"],
      priority: "high",
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 300000 },
    }),
    step("test-unit", {
      depends_on: ["check"],
      command: ["cargo", "test", "--workspace", "--lib", "--bins"],
      inputs: ["Cargo.toml", "**/Cargo.toml", "Cargo.lock", "**/*.rs"],
      env: { CARGO_PROFILE_DEV_DEBUG: "0", CARGO_PROFILE_TEST_DEBUG: "0" },
      env_allowlist: ["CARGO_TARGET_DIR"],
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 600000 },
    }),
    step("test-coverage", {
      depends_on: ["check"],
      concurrency: { group: "coverage", max_parallel: 1 },
      priority: "low",
      command: ["cargo", "llvm-cov", "--workspace", "--summary-only", "--fail-under-lines", "80"],
      inputs: ["Cargo.toml", "**/Cargo.toml", "Cargo.lock", "**/*.rs"],
      env: { CARGO_PROFILE_TEST_DEBUG: "0" },
      env_allowlist: ["CARGO_TARGET_DIR"],
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 600000 },
    }),
    step("test-mutation-diff-0", {
      depends_on: ["check"],
      cancel_on_wave_failure: true,
      concurrency: { group: "mutation", max_parallel: 3 },
      priority: "low",
      command: [
        "sumex-mutants-diff",
        "--allow-no-git",
        "--shard", "0/3",
        "-j", "1",
        "--timeout", "120",
        "--baseline", "skip",
        "--build-timeout", "600",
        "--min-mutants-per-shard", "8",
        "--cargo-test-arg=--lib",
        "--cargo-test-arg=--bins",
      ],
      inputs: ["Cargo.toml", "**/Cargo.toml", "Cargo.lock", "**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR", "SUMEX_DIFF_FILE", "SUMEX_MUTANT_CACHE_SEED", "SUMEX_MUTANT_CACHE_OUT"],
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 1800000 },
    }),
    step("test-mutation-full", {
      stage: "post_merge",
      isolation: "warm",
      cache_policy: "disabled",
      concurrency_group: "mutation",
      command: [
        "sumex-mutants",
        "-p", "my-core",
        "--no-shuffle",
        "-j", "1",
        "--timeout", "60",
        "--baseline", "skip",
        "--build-timeout", "600",
      ],
      inputs: ["Cargo.toml", "**/Cargo.toml", "Cargo.lock", "crates/my-core/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR", "SUMEX_MUTANT_CACHE_SEED", "SUMEX_MUTANT_CACHE_OUT"],
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 1800000 },
    }),
  ],
});
```
