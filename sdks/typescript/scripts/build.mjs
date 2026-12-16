// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(scriptDir, "..");
const srcPath = join(pkgRoot, "src", "index.ts");
const distDir = join(pkgRoot, "dist");

mkdirSync(distDir, { recursive: true });

// Keep declaration generation grounded in src/index.ts.
const srcSource = readFileSync(srcPath, "utf8");
if (!srcSource.includes("export function definePipeline")) {
  throw new Error("src/index.ts missing definePipeline export");
}

const esmJs = `// SPDX-License-Identifier: Apache-2.0
export function step(id, config) {
  return { id, ...config };
}

export function parallel(steps) {
  return steps;
}

export function evalStep(id, config) {
  return { id, ...config };
}

export function definePipeline(config) {
  return {
    schema_version: "1.0",
    ...config,
  };
}
`;

const cjsJs = `// SPDX-License-Identifier: Apache-2.0
"use strict";

function step(id, config) {
  return Object.assign({ id }, config);
}

function parallel(steps) {
  return steps;
}

function evalStep(id, config) {
  return Object.assign({ id }, config);
}

function definePipeline(config) {
  return Object.assign({ schema_version: "1.0" }, config);
}

module.exports = {
  step,
  parallel,
  evalStep,
  definePipeline,
};
`;

const dtsSource = `// SPDX-License-Identifier: Apache-2.0
export type Stage = "pre_pr" | "post_merge" | "post_pr" | "release" | "scheduled" | "eval";
export type CachePolicy = "read_write" | "read_only" | "disabled";
export type DistillerKind = "auto" | "cargo" | "tsc" | "pytest" | "go" | "sarif" | "generic";
export type IsolationTier = "auto" | "warm" | "ephemeral_vm";

export interface ScheduleSpec {
  cron?: string;
  interval_secs?: number;
}

export interface AstEarlyCutoffConfig {
  enabled: boolean;
  languages?: Array<"rust" | "typescript">;
}

export interface FlakinessConfig {
  retry_on_fail: boolean;
  max_retries?: number;
}

export interface ResourceLimits {
  vcpus?: number;
  memory_mb?: number;
  timeout_ms?: number;
}

export interface StepInput {
  name?: string;
  stage?: Stage;
  command: string[];
  workdir?: string;
  depends_on?: string[];
  inputs?: string[];
  interface_inputs?: string[];
  outputs?: string[];
  env_allowlist?: string[];
  cache_policy?: CachePolicy;
  ast_early_cutoff?: AstEarlyCutoffConfig;
  flakiness?: FlakinessConfig;
  resources?: ResourceLimits;
  distiller?: DistillerKind;
  isolation?: IsolationTier;
}

export interface StepSpec extends StepInput {
  id: string;
}

export interface EvalInput {
  depends_on: string[];
  model_profile?: string;
  rubric: string;
  blocking?: boolean;
}

export interface EvalSpec extends EvalInput {
  id: string;
}

export interface PipelineSpec {
  schema_version: "1.0";
  name: string;
  steps: StepSpec[];
  evals?: EvalSpec[];
  schedule?: ScheduleSpec;
}

export type PipelineInput = Omit<PipelineSpec, "schema_version">;

export declare function step(id: string, config: StepInput): StepSpec;
export declare function parallel(steps: StepSpec[]): StepSpec[];
export declare function evalStep(id: string, config: EvalInput): EvalSpec;
export declare function definePipeline(config: PipelineInput): PipelineSpec;
`;

writeFileSync(join(distDir, "index.mjs"), esmJs, "utf8");
writeFileSync(join(distDir, "index.cjs"), cjsJs, "utf8");
writeFileSync(join(distDir, "index.d.ts"), dtsSource, "utf8");
writeFileSync(join(distDir, "index.d.cts"), dtsSource, "utf8");
