# `@sumex/sdk`

Zero-runtime TypeScript types and pure helpers for authoring deterministic [Sumex](https://github.com/fike/sumex) CI/CD pipelines in `.sumex/pipeline.ts`.

Sumex transpiles `.sumex/pipeline.ts` in memory via `oxc` and evaluates it inside an isolated `rquickjs` sandbox (no Node.js, Bun, or Deno runtime required on CI workers). Installing `@sumex/sdk` locally gives IDEs and type checkers full autocompletion and schema safety.

## Installation

```bash
npm install -D @sumex/sdk
```

## Example `.sumex/pipeline.ts`

```ts
import { definePipeline, evalStep, parallel, step } from "@sumex/sdk";

export default definePipeline({
  name: "service-ci",
  schedule: { cron: "0 4 * * *" },
  steps: [
    ...parallel([
      step("fmt", {
        command: ["cargo", "fmt", "--all", "--", "--check"],
        inputs: ["Cargo.toml", "crates/**/*.rs"],
      }),
      step("core-check", {
        command: ["cargo", "check", "-p", "my-core", "--message-format=json"],
        inputs: ["Cargo.toml", "Cargo.lock", "crates/my-core/**/*.rs"],
        distiller: "cargo",
      }),
    ]),
    step("app-test", {
      depends_on: ["core-check"],
      command: ["cargo", "test", "-p", "my-app", "--lib"],
      inputs: ["Cargo.toml", "Cargo.lock", "crates/my-app/**/*.rs"],
      interface_inputs: ["crates/my-core/**/*.rs"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] },
      flakiness: { retry_on_fail: true, max_retries: 2 },
      distiller: "cargo",
    }),
  ],
  evals: [
    evalStep("diff-safety", {
      depends_on: ["test-unit"],
      rubric: "Verify no unintended permission bypasses or secret leaks.",
      blocking: false,
    }),
  ],
});
```

## License

Licensed under the [Apache License 2.0](../../LICENSE).
