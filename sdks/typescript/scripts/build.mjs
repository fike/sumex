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

const validationJs = `function validateArgv(stepId, argv, label) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new Error("step '" + stepId + "' has empty " + label);
  }
  for (const arg of argv) {
    if (typeof arg !== "string") {
      throw new Error("step '" + stepId + "' " + label + " entries must be strings");
    }
    if (arg.includes("\\0")) {
      throw new Error("step '" + stepId + "' " + label + " argument contains NUL byte");
    }
  }
  if (argv[0].trim().length === 0) {
    throw new Error("step '" + stepId + "' has blank program in " + label);
  }
}

function validateStaticEnv(stepId, env) {
  if (env === undefined) {
    return;
  }
  if (env === null || typeof env !== "object" || Array.isArray(env)) {
    throw new Error("step '" + stepId + "' env must be a plain string record");
  }
  for (const [key, value] of Object.entries(env)) {
    if (key.length === 0 || /\\s/.test(key) || key.includes("=") || key.includes("\\0")) {
      throw new Error("step '" + stepId + "' has invalid env key '" + key + "'");
    }
    if (typeof value !== "string" || value.includes("\\0")) {
      throw new Error("step '" + stepId + "' has invalid env value for '" + key + "'");
    }
  }
}

function validateConcurrencyGroupName(label, group) {
  if (typeof group !== "string" || group.trim().length === 0) {
    throw new Error(label + " must be a non-empty string");
  }
  if (group.length > 64) {
    throw new Error(label + " exceeds maximum length of 64 bytes");
  }
  if (group === "." || group === "..") {
    throw new Error(label + " must not be '.' or '..'");
  }
  if (!/^[A-Za-z0-9._-]+$/.test(group)) {
    throw new Error(label + " must contain only ASCII letters, digits, '.', '_', or '-'");
  }
}

function validateConcurrencyLimits(limits) {
  if (limits === undefined) {
    return;
  }
  if (limits === null || typeof limits !== "object" || Array.isArray(limits)) {
    throw new Error("concurrency_limits must be a plain number record");
  }
  for (const [group, limit] of Object.entries(limits)) {
    validateConcurrencyGroupName("concurrency_limits['" + group + "']", group);
    if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 64) {
      throw new Error("concurrency_limits['" + group + "'] must be an integer between 1 and 64");
    }
  }
}

function validateStepConfig(stepId, config) {
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error("step '" + stepId + "' config must be an object");
  }
  if (config.command !== undefined && !Array.isArray(config.command)) {
    throw new Error("step '" + stepId + "' command must be an array of strings");
  }
  if (config.commands !== undefined && !Array.isArray(config.commands)) {
    throw new Error("step '" + stepId + "' commands must be an array of string arrays");
  }
  const hasCommand = Array.isArray(config.command) && config.command.length > 0;
  const hasCommands = Array.isArray(config.commands) && config.commands.length > 0;
  if (hasCommand && hasCommands) {
    throw new Error("step '" + stepId + "' cannot specify both 'command' and 'commands'");
  }
  if (!hasCommand && !hasCommands) {
    throw new Error("step '" + stepId + "' must specify either 'command' or 'commands'");
  }
  if (hasCommand) {
    validateArgv(stepId, config.command, "command");
  }
  if (hasCommands) {
    for (const subcmd of config.commands) {
      validateArgv(stepId, subcmd, "commands entry");
    }
  }
  validateStaticEnv(stepId, config.env);
  if (config.concurrency_group !== undefined) {
    validateConcurrencyGroupName("step '" + stepId + "' concurrency_group", config.concurrency_group);
  }
}
`;

const esmJs = `// SPDX-License-Identifier: Apache-2.0
${validationJs}
export function step(id, config) {
  validateStepConfig(id, config);
  return { ...config, id };
}

export function parallel(steps) {
  return steps;
}

export function evalStep(id, config) {
  return { ...config, id };
}

export function definePipeline(config) {
  if (config !== null && typeof config === "object" && !Array.isArray(config)) {
    validateConcurrencyLimits(config.concurrency_limits);
  }
  return {
    ...config,
    schema_version: "1.0",
  };
}
`;

const cjsJs = `// SPDX-License-Identifier: Apache-2.0
"use strict";

${validationJs}
function step(id, config) {
  validateStepConfig(id, config);
  return Object.assign({}, config, { id });
}

function parallel(steps) {
  return steps;
}

function evalStep(id, config) {
  return Object.assign({}, config, { id });
}

function definePipeline(config) {
  if (config !== null && typeof config === "object" && !Array.isArray(config)) {
    validateConcurrencyLimits(config.concurrency_limits);
  }
  return Object.assign({}, config, { schema_version: "1.0" });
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
export type DistillerKind = "auto" | "cargo" | "tsc" | "jest" | "vitest" | "pytest" | "go" | "junit" | "maven" | "gradle" | "javac" | "sarif" | "generic";
export type IsolationTier = "auto" | "warm" | "ephemeral_vm";

export interface ScheduleSpec {
  cron?: string;
  interval_secs?: number;
}

export interface AstEarlyCutoffConfig {
  enabled: boolean;
  languages?: Array<"rust" | "typescript" | "tsx" | "python" | "go" | "java">;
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
  command?: string[];
  commands?: string[][];
  workdir?: string;
  depends_on?: string[];
  inputs?: string[];
  interface_inputs?: string[];
  outputs?: string[];
  env_allowlist?: string[];
  env?: Record<string, string>;
  cache_policy?: CachePolicy;
  ast_early_cutoff?: AstEarlyCutoffConfig;
  flakiness?: FlakinessConfig;
  resources?: ResourceLimits;
  distiller?: DistillerKind;
  isolation?: IsolationTier;
  concurrency_group?: string;
}

export interface StepSpec extends StepInput {
  id: string;
}

export interface EvalInput {
  depends_on?: string[];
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
  concurrency_limits?: Record<string, number>;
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
