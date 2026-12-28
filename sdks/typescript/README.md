# `@sumex/sdk`

TypeScript types and runtime-parity helpers for authoring deterministic [Sumex](https://github.com/fike/sumex) CI/CD pipelines in `.sumex/pipeline.ts` (no Node.js required on CI workers).

Sumex transpiles `.sumex/pipeline.ts` in memory via `oxc` and evaluates it inside an isolated `rquickjs` sandbox (no Node.js, Bun, or Deno runtime exists on `sumex-server` or `sumex-worker`). Installing `@sumex/sdk` locally gives IDEs and type checkers full autocompletion and schema safety.

## Installation

```bash
npm install -D @sumex/sdk
```

## Helpers

| Helper | Purpose |
| :--- | :--- |
| `definePipeline(config)` | Returns a schema `1.0` pipeline DAG (`name`, `steps`, optional `evals`, `schedule`, and `concurrency_limits` integers `1..=64`) |
| `step(id, config)` | Defines a DAG node (`command` or multi-step `commands`, static `env`, `inputs`, `interface_inputs`, `blocking` advisory mode, `on_demand` `/test` trigger, per-step `schedule`, `cancel_on_wave_failure`, `concurrency_group`, `services`, polyglot `distiller`: `auto`/`cargo`/`tsc`/`jest`/`vitest`/`pytest`/`go`/`junit`/`maven`/`gradle`/`javac`/`sarif`/`generic`) |
| `parallel(steps)` | Readability grouping helper returning `steps` unchanged (spread via `...parallel([...])`; actual DAG parallelism is computed strictly from `depends_on`) |
| `evalStep(id, config)` | Defines an optional post-DAG LLM-as-a-Judge gate (executes when `sumex-server --eval-endpoint` is set) |

## Example `.sumex/pipeline.ts`

```ts
import { definePipeline, evalStep, parallel, step } from "@sumex/sdk";

export default definePipeline({
  name: "web-service-ci",
  // Optional per-group concurrency caps (server policy enforces the minimum)
  concurrency_limits: { integration: 2 },
  steps: [
    ...parallel([
      step("typecheck", {
        // Explicit argv vectors run without shell interpolation
        command: ["npx", "tsc", "--noEmit"],
        inputs: ["package.json", "tsconfig.json", "src/**/*.ts"],
        distiller: "tsc",
      }),
      step("core-build", {
        commands: [
          ["npm", "run", "build", "--workspace=packages/core"],
          ["npm", "test", "--workspace=packages/core"],
        ],
        env: { NODE_ENV: "test" },
        inputs: ["package.json", "packages/core/**/*.ts"],
        outputs: ["packages/core/dist/**"],
        concurrency_group: "integration",
        distiller: "tsc",
      }),
    ]),
    step("app-test", {
      depends_on: ["core-build"],
      command: ["npm", "test", "--workspace=packages/app"],
      // Self inputs hash exact bytes; upstream interface_inputs use TypeScript AST Early Cutoff
      inputs: ["package.json", "packages/app/**/*.ts"],
      interface_inputs: ["packages/core/**/*.ts"],
      ast_early_cutoff: { enabled: true, languages: ["typescript"] },
      flakiness: { retry_on_fail: true, max_retries: 2 },
      distiller: "jest",
    }),
  ],
  // Optional LLM-as-a-Judge check (runs only when sumex-server --eval-endpoint is configured)
  evals: [
    evalStep("diff-safety", {
      depends_on: ["app-test"],
      rubric: "Verify no unintended permission bypasses or secret leaks.",
      blocking: false,
    }),
  ],
});
```

## Documentation & Getting Started

- **Quickstart (install Control Plane & run locally):** https://fike.github.io/sumex/docs/tutorials/quickstart.html
- **From GitHub Actions to Sumex:** https://fike.github.io/sumex/docs/explanation/from-ci-to-sumex.html
- **Full Pipeline DSL & SDK Reference:** https://fike.github.io/sumex/docs/reference/pipeline-sdk.html

## License

Licensed under the [Apache License 2.0](https://github.com/fike/sumex/blob/main/LICENSE).
