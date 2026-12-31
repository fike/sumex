// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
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
  const s3 = step("jest-test", { command: ["bun", "test"], distiller: "jest" });
  const s4 = step("junit-test", { command: ["mvn", "test"], distiller: "junit" });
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
  assert.equal(s3.distiller, "jest");
  assert.equal(s4.distiller, "junit");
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
      "concurrency_group?: string",
      "StepConcurrencySpec",
      "StepPriority",
      "concurrency?: StepConcurrencySpec",
      "priority?: StepPriority",
      "concurrency_limits?: Record<string, number>",
      "\"jest\"",
      "\"vitest\"",
      "\"junit\"",
      "\"maven\"",
      "\"gradle\"",
      "\"javac\"",
      "\"sarif\"",
      "IsolationTier",
      "ServiceKind",
      "NeonBranchHook",
      "K8sVolumeSnapshotHook",
      "ServiceBranchHook",
      "ServiceSpec",
      "services?: ServiceSpec[]",
      "StepBaseInput",
      "StepCommandInput",
      "StepInput",
      "command: string[]",
      "commands?: never",
      "command?: never",
      "commands: string[][]",
      "env?: Record<string, string>",
      "interface_inputs",
      "StepSpec",
      "EvalInput",
      "EvalSpec",
      "PipelineSpec",
      "PipelineInput",
      "/** Execution lifecycle stage",
      "/** Optional per-group concurrency limits",
      "/** Defines an individual DAG execution step. */",
      "step(",
      "parallel(",
      "evalStep(",
      "definePipeline(",
    ]) {
      assert.ok(content.includes(sym), `${rel} missing symbol ${sym}`);
    }
    assert.match(
      content,
      /export interface EvalInput \{\s*depends_on\?: string\[\];/,
      `${rel} must declare EvalInput.depends_on as optional`,
    );
  }
});

test("evalStep() allows omitting depends_on across ESM and CJS", () => {
  for (const sdk of [{ evalStep, definePipeline, step }, cjsSdk]) {
    const ev = sdk.evalStep("standalone-judge", {
      rubric: "Check diff safety",
    });
    assert.equal(ev.id, "standalone-judge");
    assert.equal(ev.depends_on, undefined);
    const pipeline = sdk.definePipeline({
      name: "eval-no-deps",
      steps: [sdk.step("check", { command: ["cargo", "check"] })],
      evals: [ev],
    });
    assert.equal(pipeline.evals?.length, 1);
    assert.equal(pipeline.evals?.[0].id, "standalone-judge");
  }
});

test("step() supports commands and static env and validates invalid inputs across ESM and CJS", () => {
  for (const sdk of [{ step, definePipeline }, cjsSdk]) {
    const legacy = sdk.step("legacy", { command: ["echo", "ok"] });
    assert.deepEqual(Object.keys(legacy).sort(), ["command", "id"]);

    const multi = sdk.step("multi", {
      commands: [
        ["bun", "install", "--frozen-lockfile"],
        ["bun", "test"],
      ],
      env: { CI: "true", NODE_ENV: "test" },
    });
    assert.equal(multi.id, "multi");
    assert.deepEqual(multi.commands, [
      ["bun", "install", "--frozen-lockfile"],
      ["bun", "test"],
    ]);
    assert.deepEqual(multi.env, { CI: "true", NODE_ENV: "test" });
    assert.equal("command" in multi, false);

    const pipeline = sdk.definePipeline({ name: "multi-sdk", steps: [multi] });
    assert.equal(pipeline.schema_version, "1.0");
    assert.equal(pipeline.steps[0].id, "multi");

    // Reject both empty, both set, blank/empty inner command, invalid env keys/values.
    assert.throws(() => sdk.step("none", {}), /command/);
    assert.throws(
      () => sdk.step("both", { command: ["a"], commands: [["b"]] }),
      /cannot specify both/,
    );
    assert.throws(
      () => sdk.step("empty-inner", { commands: [["echo", "ok"], []] }),
      /empty/,
    );
    assert.throws(
      () => sdk.step("blank-prog", { commands: [["   "]] }),
      /blank program/,
    );
    assert.throws(
      () => sdk.step("nul-arg", { commands: [["echo", "bad\0arg"]] }),
      /NUL/,
    );
    assert.throws(
      () => sdk.step("bad-env-eq", { command: ["true"], env: { "A=B": "1" } }),
      /invalid env key/,
    );
    assert.throws(
      () => sdk.step("bad-env-empty", { command: ["true"], env: { "": "1" } }),
      /invalid env key/,
    );
    assert.throws(
      () => sdk.step("bad-env-ws", { command: ["true"], env: { "A B": "1" } }),
      /invalid env key/,
    );
    assert.throws(
      () => sdk.step("bad-env-nul-k", { command: ["true"], env: { "A\0B": "1" } }),
      /invalid env key/,
    );
    assert.throws(
      () => sdk.step("bad-env-val", { command: ["true"], env: { OK: 42 } }),
      /invalid env value/,
    );
    assert.throws(
      () => sdk.step("bad-env-nul-v", { command: ["true"], env: { OK: "bad\0val" } }),
      /invalid env value/,
    );
  }
});

test("step() and definePipeline() validate concurrency_group and concurrency_limits across ESM and CJS", () => {
  const len64 = "g".repeat(64);
  const len65 = "g".repeat(65);
  for (const sdk of [{ step, definePipeline }, cjsSdk]) {
    const s = sdk.step("mut", { command: ["true"], concurrency_group: "mutation" });
    assert.equal(s.concurrency_group, "mutation");
    const p = sdk.definePipeline({
      name: "cg-ok",
      concurrency_limits: { mutation: 2, [len64]: 64, fuzz: 1 },
      steps: [s],
    });
    assert.deepEqual(p.concurrency_limits, { mutation: 2, [len64]: 64, fuzz: 1 });

    for (const bad of ["", "   ", ".", "..", "a/b", "a b", len65, 123]) {
      assert.throws(() => sdk.step("bad", { command: ["true"], concurrency_group: bad }));
    }
    for (const badLimits of [
      null,
      [],
      "bad",
      { mutation: 0 },
      { mutation: 65 },
      { mutation: 1.5 },
      { mutation: "2" },
      { "../x": 2 },
    ]) {
      assert.throws(() =>
        sdk.definePipeline({ name: "cg-bad", concurrency_limits: badLimits, steps: [s] }),
      );
    }
  }
});

test("step() validates declarative services across ESM and CJS", () => {
  for (const sdk of [{ step }, cjsSdk]) {
    const valid = sdk.step("it", {
      command: ["cargo", "test"],
      services: [
        {
          name: "api-mock",
          kind: "molock",
          config_path: ".sumex/mocks/api.json",
          readiness_path: "/__molock/health",
          startup_timeout_ms: 5000,
          env: { MODE: "strict" },
          session_isolation: true,
          verify_requests: true,
        },
        {
          name: "pg-neon",
          kind: "postgres",
          snapshot_dir: "fixtures/pg",
          branch_hook: {
            provider: "neon",
            project_id: "proj_1",
            api_base_url: "http://127.0.0.1:9000/api/v2",
          },
        },
        {
          name: "pg-k8s",
          kind: "postgres",
          branch_hook: {
            provider: "k8s_volume_snapshot",
            snapshot_class: "csi-snap",
            source_snapshot: "seed-1",
            namespace: "ci",
            storage_size: "2Gi",
          },
        },
      ],
    });
    assert.equal(valid.services.length, 3);

    const nine = Array.from({ length: 9 }, (_, i) => ({ name: `s${i}`, kind: "redis" }));
    assert.throws(() => sdk.step("too-many", { command: ["true"], services: nine }), /exceeding maximum 8/);
    assert.throws(
      () => sdk.step("dup", { command: ["true"], services: [{ name: "a", kind: "redis" }, { name: "a", kind: "molock" }] }),
      /duplicate/,
    );
    assert.throws(
      () => sdk.step("bad-kind", { command: ["true"], services: [{ name: "a", kind: "mysql" }] }),
      /invalid kind/,
    );
    assert.throws(
      () => sdk.step("molock-only", { command: ["true"], services: [{ name: "pg", kind: "postgres", verify_requests: true }] }),
      /only supported for molock/,
    );
    assert.throws(
      () => sdk.step("bad-path", { command: ["true"], services: [{ name: "a", kind: "molock", config_path: "../x" }] }),
      /safe workspace-relative/,
    );
    assert.throws(
      () => sdk.step("bad-url", {
        command: ["true"],
        services: [{ name: "pg", kind: "postgres", branch_hook: { provider: "neon", project_id: "p", api_base_url: "http://evil.example" } }],
      }),
      /api_base_url/,
    );
    assert.throws(
      () => sdk.step("bad-k8s", {
        command: ["true"],
        services: [{ name: "pg", kind: "postgres", branch_hook: { provider: "k8s_volume_snapshot", snapshot_class: "BAD", source_snapshot: "s" } }],
      }),
      /RFC 1123/,
    );
    assert.throws(
      () => sdk.step("bad-timeout", { command: ["true"], services: [{ name: "r", kind: "redis", startup_timeout_ms: 50 }] }),
      /100 and 120000/,
    );
    assert.throws(
      () => sdk.step("bad-rp", { command: ["true"], services: [{ name: "m", kind: "molock", readiness_path: "health" }] }),
      /readiness_path/,
    );
    assert.throws(
      () => sdk.step("bad-name", { command: ["true"], services: [{ name: "___", kind: "redis" }] }),
      /invalid service name/,
    );
  }
});

test("step() supports and validates cancel_on_wave_failure across ESM and CJS", () => {
  for (const sdk of [{ step }, cjsSdk]) {
    const enabled = sdk.step("mut", { command: ["true"], cancel_on_wave_failure: true });
    assert.equal(enabled.cancel_on_wave_failure, true);
    const disabled = sdk.step("unit", { command: ["true"], cancel_on_wave_failure: false });
    assert.equal(disabled.cancel_on_wave_failure, false);
    for (const bad of ["yes", 1, null, {}]) {
      assert.throws(
        () => sdk.step("bad", { command: ["true"], cancel_on_wave_failure: bad }),
        /cancel_on_wave_failure must be a boolean/,
      );
    }
  }
});

test("step() and definePipeline() validate multi-cadence schedules across ESM and CJS", () => {
  for (const sdk of [{ step, definePipeline }, cjsSdk]) {
    const nightly = sdk.step("mut-nightly", {
      stage: "scheduled",
      schedule: { cron: "0 3 * * *" },
      command: ["true"],
    });
    assert.deepEqual(nightly.schedule, { cron: "0 3 * * *" });
    const p = sdk.definePipeline({
      name: "multi-cadence",
      schedule: { cron: "35 14 * * 0" },
      steps: [nightly],
    });
    assert.deepEqual(p.schedule, { cron: "35 14 * * 0" });

    assert.throws(
      () => sdk.step("bad-stage", { command: ["true"], schedule: { cron: "0 3 * * *" } }),
      /only allowed when stage is 'scheduled'/,
    );
    assert.throws(
      () => sdk.step("bad-stage-pm", { stage: "post_merge", command: ["true"], schedule: { interval_secs: 60 } }),
      /only allowed when stage is 'scheduled'/,
    );
    for (const badSched of [
      null,
      {},
      { cron: "" },
      { cron: "0 3 *" },
      { interval_secs: 0 },
      { interval_secs: 59 },
      { interval_secs: 31536001 },
      { interval_secs: 1.5 },
    ]) {
      assert.throws(() =>
        sdk.step("bad-sched", { stage: "scheduled", command: ["true"], schedule: badSched }),
      );
      assert.throws(() =>
        sdk.definePipeline({ name: "bad-top", schedule: badSched, steps: [nightly] }),
      );
    }
  }
});

test("step() supports and validates blocking across ESM and CJS", () => {
  for (const sdk of [{ step }, cjsSdk]) {
    const omitted = sdk.step("default-step", { command: ["true"] });
    assert.equal(omitted.blocking, undefined);
    const blockingTrue = sdk.step("req", { command: ["true"], blocking: true });
    assert.equal(blockingTrue.blocking, true);
    const blockingFalse = sdk.step("adv", { command: ["true"], blocking: false });
    assert.equal(blockingFalse.blocking, false);
    for (const bad of ["false", 0, null, {}]) {
      assert.throws(
        () => sdk.step("bad", { command: ["true"], blocking: bad }),
        /blocking must be a boolean/,
      );
    }
  }
});

test("step() supports and validates on_demand across ESM and CJS", () => {
  for (const sdk of [{ step }, cjsSdk]) {
    const omitted = sdk.step("default-step", { command: ["true"] });
    assert.equal(omitted.on_demand, undefined);
    const enabled = sdk.step("fuzz", { command: ["true"], on_demand: true });
    assert.equal(enabled.on_demand, true);
    const disabled = sdk.step("unit", { command: ["true"], on_demand: false });
    assert.equal(disabled.on_demand, false);
    for (const bad of ["true", 1, null, {}]) {
      assert.throws(
        () => sdk.step("bad", { command: ["true"], on_demand: bad }),
        /on_demand must be a boolean/,
      );
    }
  }
});

test("step() supports and validates concurrency and priority across ESM and CJS", () => {
  for (const sdk of [{ step }, cjsSdk]) {
    const cov = sdk.step("cov", {
      command: ["cargo", "llvm-cov"],
      concurrency: { group: "cargo-llvm-cov", max_parallel: 1 },
      priority: "heavy",
    });
    assert.deepEqual(cov.concurrency, { group: "cargo-llvm-cov", max_parallel: 1 });
    assert.equal(cov.priority, "heavy");

    const fast = sdk.step("fmt", {
      command: ["cargo", "fmt", "--check"],
      concurrency: { group: "lint" },
      priority: "light",
    });
    assert.deepEqual(fast.concurrency, { group: "lint" });
    assert.equal(fast.priority, "light");

    for (const prio of ["high", "normal", "low", "light", "fast", "heavy", "background"]) {
      assert.equal(sdk.step("p", { command: ["true"], priority: prio }).priority, prio);
    }

    assert.throws(
      () =>
        sdk.step("conflict", {
          command: ["true"],
          concurrency_group: "g1",
          concurrency: { group: "g1", max_parallel: 1 },
        }),
      /cannot specify both/,
    );
    for (const badConc of [
      null,
      [],
      "g",
      { group: "" },
      { group: "../bad" },
      { group: "ok", max_parallel: 0 },
      { group: "ok", max_parallel: 65 },
      { group: "ok", max_parallel: 1.5 },
      { group: "ok", max_parallel: "1" },
    ]) {
      assert.throws(() => sdk.step("bad-c", { command: ["true"], concurrency: badConc }));
    }
    for (const badPrio of ["urgent", "", 1, null, {}]) {
      assert.throws(
        () => sdk.step("bad-p", { command: ["true"], priority: badPrio }),
        /priority must be one of/,
      );
    }
  }
});

test("step(), evalStep(), and definePipeline() enforce identifier, resource, flakiness, schedule, and object parity", () => {
  const len129 = "a".repeat(129);
  for (const sdk of [{ step, evalStep, definePipeline }, cjsSdk]) {
    const valid = sdk.definePipeline({
      name: "parity-424",
      steps: [
        sdk.step("ok:step_1.0", {
          command: ["true"],
          resources: { vcpus: 1, memory_mb: 16, timeout_ms: 1 },
          flakiness: { retry_on_fail: false, max_retries: 0 },
        }),
        sdk.step("ok-max", {
          command: ["true"],
          resources: { vcpus: 128, memory_mb: 524288, timeout_ms: 86400000 },
          flakiness: { retry_on_fail: true, max_retries: 10 },
        }),
      ],
      evals: [
        sdk.evalStep("judge:1", {
          depends_on: ["ok:step_1.0"],
          model_profile: "",
          rubric: "Check invariants",
          blocking: false,
        }),
      ],
    });
    assert.equal(valid.schema_version, "1.0");
    assert.equal(valid.evals.length, 1);

    for (const badId of ["", "   ", "-bad", ".bad", "bad id", len129, 42]) {
      assert.throws(() => sdk.step(badId, { command: ["true"] }), /step id/);
      assert.throws(() => sdk.evalStep(badId, { rubric: "ok" }), /eval id/);
    }
    for (const badRes of [
      null,
      [],
      { vcpus: 0 },
      { vcpus: 129 },
      { vcpus: 1.5 },
      { memory_mb: 15 },
      { memory_mb: 524289 },
      { timeout_ms: 0 },
      { timeout_ms: 86400001 },
    ]) {
      assert.throws(
        () => sdk.step("r", { command: ["true"], resources: badRes }),
        /resources/,
      );
    }
    for (const badFlake of [
      null,
      [],
      { retry_on_fail: "yes" },
      { retry_on_fail: true, max_retries: -1 },
      { retry_on_fail: true, max_retries: 11 },
      { retry_on_fail: true, max_retries: 1.5 },
    ]) {
      assert.throws(
        () => sdk.step("f", { command: ["true"], flakiness: badFlake }),
        /flakiness/,
      );
    }
    assert.throws(
      () =>
        sdk.definePipeline({
          name: "both-sched",
          schedule: { cron: "0 3 * * *", interval_secs: 60 },
          steps: [],
        }),
      /cannot specify both 'cron' and 'interval_secs'/,
    );
    assert.throws(
      () =>
        sdk.step("both-sched", {
          stage: "scheduled",
          schedule: { cron: "0 3 * * *", interval_secs: 60 },
          command: ["true"],
        }),
      /cannot specify both 'cron' and 'interval_secs'/,
    );
    for (const badEvalCfg of [
      null,
      [],
      { rubric: "" },
      { rubric: "   " },
      { rubric: "ok", depends_on: "s1" },
      { rubric: "ok", depends_on: [""] },
      { rubric: "ok", model_profile: 1 },
      { rubric: "ok", blocking: "no" },
    ]) {
      assert.throws(() => sdk.evalStep("e", badEvalCfg));
    }
    for (const badPipeline of [null, [], "bad", 42]) {
      assert.throws(
        () => sdk.definePipeline(badPipeline),
        /pipeline config must be an object/,
      );
    }
  }
});

test("build.mjs derives dist artifacts idempotently from src/index.ts", () => {
  const files = ["index.mjs", "index.cjs", "index.d.ts", "index.d.cts"];
  const before = Object.fromEntries(
    files.map((f) => [f, readFileSync(join(pkgRoot, "dist", f), "utf8")]),
  );
  execFileSync(process.execPath, [join(pkgRoot, "scripts", "build.mjs")]);
  const after = Object.fromEntries(
    files.map((f) => [f, readFileSync(join(pkgRoot, "dist", f), "utf8")]),
  );
  assert.deepEqual(after, before);
});
