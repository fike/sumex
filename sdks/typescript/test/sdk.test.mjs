// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { definePipeline, evalStep, parallel, step } from "../dist/index.mjs";

const require = createRequire(import.meta.url);
const cjsSdk = require("../dist/index.cjs");

const testDir = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(testDir, "..");

test("ESM exports build a valid v1.0 pipeline DAG", () => {
  const s1 = step("lint", { command: ["cargo", "fmt", "--check"] });
  const s2 = step("test", {
    depends_on: ["lint"],
    command: ["cargo", "test", "--lib"],
    distiller: "sarif",
    inputs: ["crates/app/**/*.rs"],
    interface_inputs: ["crates/core/**/*.rs"],
    ast_early_cutoff: { enabled: true, languages: ["rust"] },
  });
  const e1 = evalStep("judge", {
    depends_on: ["lint", "test"],
    rubric: "Verify policy invariants",
    blocking: true,
  });

  const pipeline = definePipeline({
    name: "sdk-esm-test",
    steps: [...parallel([s1, s2])],
    evals: [e1],
  });

  assert.equal(pipeline.schema_version, "1.0");
  assert.equal(pipeline.name, "sdk-esm-test");
  assert.equal(pipeline.steps.length, 2);
  assert.deepEqual(
    pipeline.steps.map((s) => s.id),
    ["lint", "test"],
  );
  assert.deepEqual(pipeline.steps[1].interface_inputs, ["crates/core/**/*.rs"]);
  assert.equal(pipeline.steps[1].distiller, "sarif");
  assert.equal(pipeline.evals?.length, 1);
  assert.equal(pipeline.evals?.[0].id, "judge");
  assert.equal(pipeline.evals?.[0].blocking, true);
});

test("CommonJS exports match ESM behavior", () => {
  const pipeline = cjsSdk.definePipeline({
    name: "sdk-cjs-test",
    steps: cjsSdk.parallel([
      cjsSdk.step("check", { command: ["cargo", "check"] }),
    ]),
    evals: [
      cjsSdk.evalStep("safety", {
        depends_on: ["check"],
        rubric: "Check diff safety",
      }),
    ],
  });

  assert.equal(pipeline.schema_version, "1.0");
  assert.equal(pipeline.steps[0].id, "check");
  assert.equal(pipeline.evals[0].id, "safety");
});

test("generated TypeScript declaration files export all SDK symbols", () => {
  for (const rel of ["src/index.ts", "dist/index.d.ts", "dist/index.d.cts"]) {
    const content = readFileSync(join(pkgRoot, rel), "utf8");
    for (const sym of [
      "Stage",
      "CachePolicy",
      "DistillerKind",
      "\"sarif\"",
      "IsolationTier",
      "StepInput",
      "interface_inputs",
      "StepSpec",
      "EvalInput",
      "EvalSpec",
      "PipelineSpec",
      "PipelineInput",
      "step(",
      "parallel(",
      "evalStep(",
      "definePipeline(",
    ]) {
      assert.ok(content.includes(sym), `${rel} missing symbol ${sym}`);
    }
  }
});
