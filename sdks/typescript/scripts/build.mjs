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

function isSafeRelPath(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.includes("\\0")) {
    return false;
  }
  if (raw.startsWith("/") || raw.startsWith("\\\\") || /^[A-Za-z]:/.test(raw)) {
    return false;
  }
  return !raw.split(/[/\\\\]/).some((seg) => seg === "..");
}

function isValidNeonApiUrl(raw) {
  if (/[\\s\\u0000-\\u001f\\u007f]/.test(raw)) {
    return false;
  }
  let isHttps = false;
  let rest = "";
  if (raw.startsWith("https://")) {
    isHttps = true;
    rest = raw.slice(8);
  } else if (raw.startsWith("http://")) {
    rest = raw.slice(7);
  } else {
    return false;
  }
  const authority = rest.split(/[/?#]/, 1)[0] || "";
  if (authority.length === 0 || authority.includes("@")) {
    return false;
  }
  let host = "";
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx === -1) {
      return false;
    }
    const tail = authority.slice(closeIdx + 1);
    if (tail.length > 0 && !tail.startsWith(":")) {
      return false;
    }
    host = authority.slice(1, closeIdx);
  } else {
    host = authority.split(":", 1)[0] || "";
  }
  if (isHttps) {
    return host.length > 0;
  }
  return host === "127.0.0.1" || host === "localhost" || host === "::1";
}

function isValidRfc1123Label(raw) {
  return (
    typeof raw === "string" &&
    raw.length >= 1 &&
    raw.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(raw)
  );
}

function isValidK8sStorageSize(raw) {
  const m = /^([0-9]+)(Ki|Mi|Gi|Ti|K|M|G|T)?$/.exec(raw);
  return m !== null && /[1-9]/.test(m[1]);
}

function validateServiceBranchHook(stepId, name, hook) {
  if (hook === null || typeof hook !== "object" || Array.isArray(hook)) {
    throw new Error("step '" + stepId + "' service '" + name + "' branch_hook must be an object");
  }
  if (hook.provider === "neon") {
    if (typeof hook.project_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(hook.project_id)) {
      throw new Error("step '" + stepId + "' service '" + name + "' neon project_id is invalid");
    }
    if (
      hook.parent_branch_id !== undefined &&
      (typeof hook.parent_branch_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(hook.parent_branch_id))
    ) {
      throw new Error("step '" + stepId + "' service '" + name + "' neon parent_branch_id is invalid");
    }
    if (
      hook.api_base_url !== undefined &&
      (typeof hook.api_base_url !== "string" || !isValidNeonApiUrl(hook.api_base_url))
    ) {
      throw new Error("step '" + stepId + "' service '" + name + "' neon api_base_url must be https:// or loopback http:// without userinfo");
    }
    return;
  }
  if (hook.provider === "k8s_volume_snapshot") {
    if (!isValidRfc1123Label(hook.snapshot_class)) {
      throw new Error("step '" + stepId + "' service '" + name + "' snapshot_class must be a valid RFC 1123 DNS label");
    }
    if (!isValidRfc1123Label(hook.source_snapshot)) {
      throw new Error("step '" + stepId + "' service '" + name + "' source_snapshot must be a valid RFC 1123 DNS label");
    }
    if (hook.namespace !== undefined && !isValidRfc1123Label(hook.namespace)) {
      throw new Error("step '" + stepId + "' service '" + name + "' namespace must be a valid RFC 1123 DNS label");
    }
    if (
      hook.storage_size !== undefined &&
      (typeof hook.storage_size !== "string" || !isValidK8sStorageSize(hook.storage_size))
    ) {
      throw new Error("step '" + stepId + "' service '" + name + "' storage_size must be a positive Kubernetes quantity");
    }
    return;
  }
  throw new Error("step '" + stepId + "' service '" + name + "' has unknown branch_hook provider");
}

function validateServices(stepId, services) {
  if (services === undefined) {
    return;
  }
  if (!Array.isArray(services)) {
    throw new Error("step '" + stepId + "' services must be an array");
  }
  if (services.length > 8) {
    throw new Error("step '" + stepId + "' defines " + services.length + " services, exceeding maximum 8");
  }
  const seen = new Set();
  for (const svc of services) {
    if (svc === null || typeof svc !== "object" || Array.isArray(svc)) {
      throw new Error("step '" + stepId + "' service entry must be an object");
    }
    const name = svc.name;
    if (
      typeof name !== "string" ||
      name.trim().length === 0 ||
      name.length > 128 ||
      name.startsWith("-") ||
      name.startsWith(".") ||
      !/^[A-Za-z0-9._:-]+$/.test(name) ||
      !/[A-Za-z0-9]/.test(name)
    ) {
      throw new Error("step '" + stepId + "' has invalid service name");
    }
    if (seen.has(name)) {
      throw new Error("step '" + stepId + "' defines duplicate service name '" + name + "'");
    }
    seen.add(name);
    if (svc.kind !== "molock" && svc.kind !== "postgres" && svc.kind !== "redis") {
      throw new Error("step '" + stepId + "' service '" + name + "' has invalid kind");
    }
    if (svc.command !== undefined) {
      if (!Array.isArray(svc.command)) {
        throw new Error("step '" + stepId + "' service '" + name + "' command must be an array of strings");
      }
      if (svc.command.length > 0) {
        validateArgv(stepId, svc.command, "service '" + name + "' command");
      }
    }
    if (svc.config_path !== undefined && !isSafeRelPath(svc.config_path)) {
      throw new Error("step '" + stepId + "' service '" + name + "' config_path must be a safe workspace-relative path");
    }
    if (svc.snapshot_dir !== undefined && !isSafeRelPath(svc.snapshot_dir)) {
      throw new Error("step '" + stepId + "' service '" + name + "' snapshot_dir must be a safe workspace-relative path");
    }
    if (svc.readiness_path !== undefined) {
      const rp = svc.readiness_path;
      if (
        typeof rp !== "string" ||
        !rp.startsWith("/") ||
        /[\\s\\u0000-\\u001f\\u007f\\\\]/.test(rp) ||
        rp.split("/").some((seg) => seg === "..")
      ) {
        throw new Error("step '" + stepId + "' service '" + name + "' has invalid readiness_path");
      }
    }
    if (svc.startup_timeout_ms !== undefined) {
      const t = svc.startup_timeout_ms;
      if (typeof t !== "number" || !Number.isInteger(t) || t < 100 || t > 120000) {
        throw new Error("step '" + stepId + "' service '" + name + "' startup_timeout_ms must be between 100 and 120000");
      }
    }
    validateStaticEnv(stepId, svc.env);
    if (svc.session_isolation !== undefined && typeof svc.session_isolation !== "boolean") {
      throw new Error("step '" + stepId + "' service '" + name + "' session_isolation must be a boolean");
    }
    if (svc.verify_requests !== undefined && typeof svc.verify_requests !== "boolean") {
      throw new Error("step '" + stepId + "' service '" + name + "' verify_requests must be a boolean");
    }
    if (svc.kind !== "molock" && (svc.session_isolation === true || svc.verify_requests === true)) {
      throw new Error("step '" + stepId + "' service '" + name + "' session_isolation and verify_requests are only supported for molock services");
    }
    if (svc.branch_hook !== undefined) {
      validateServiceBranchHook(stepId, name, svc.branch_hook);
    }
  }
}

function validateScheduleSpec(label, sched) {
  if (sched === null || typeof sched !== "object" || Array.isArray(sched)) {
    throw new Error(label + " must be an object");
  }
  if (sched.cron === undefined && sched.interval_secs === undefined) {
    throw new Error(label + " must specify 'cron' or 'interval_secs'");
  }
  if (sched.cron !== undefined) {
    if (typeof sched.cron !== "string" || sched.cron.trim().length === 0) {
      throw new Error(label + " cron expression must be a non-empty string");
    }
    if (sched.cron.trim().split(/\\s+/).length !== 5) {
      throw new Error(label + " cron expression must have 5 fields");
    }
  }
  if (sched.interval_secs !== undefined) {
    if (
      typeof sched.interval_secs !== "number" ||
      !Number.isInteger(sched.interval_secs) ||
      sched.interval_secs < 1 ||
      sched.interval_secs > 31536000
    ) {
      throw new Error(label + " interval_secs must be an integer between 1 and 31536000");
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
  if (config.cancel_on_wave_failure !== undefined && typeof config.cancel_on_wave_failure !== "boolean") {
    throw new Error("step '" + stepId + "' cancel_on_wave_failure must be a boolean");
  }
  if (config.blocking !== undefined && typeof config.blocking !== "boolean") {
    throw new Error("step '" + stepId + "' blocking must be a boolean");
  }
  if (config.on_demand !== undefined && typeof config.on_demand !== "boolean") {
    throw new Error("step '" + stepId + "' on_demand must be a boolean");
  }
  if (config.schedule !== undefined) {
    if (config.stage !== "scheduled") {
      throw new Error("step '" + stepId + "' schedule is only allowed when stage is 'scheduled'");
    }
    validateScheduleSpec("step '" + stepId + "' schedule", config.schedule);
  }
  validateServices(stepId, config.services);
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
    if (config.schedule !== undefined) {
      validateScheduleSpec("pipeline schedule", config.schedule);
    }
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
    if (config.schedule !== undefined) {
      validateScheduleSpec("pipeline schedule", config.schedule);
    }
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

/** Execution lifecycle stage of a pipeline step. */
export type Stage = "pre_pr" | "post_merge" | "post_pr" | "release" | "scheduled" | "eval";

/** Content-addressed build cache policy for a step. */
export type CachePolicy = "read_write" | "read_only" | "disabled";

/** Built-in output distiller preset for compact LLM/human diagnostics. */
export type DistillerKind = "auto" | "cargo" | "tsc" | "jest" | "vitest" | "pytest" | "go" | "junit" | "maven" | "gradle" | "javac" | "sarif" | "generic";

/** Execution isolation tier when running on hybrid or distributed workers. */
export type IsolationTier = "auto" | "warm" | "ephemeral_vm";

/** Ephemeral step service backend kind. */
export type ServiceKind = "molock" | "postgres" | "redis";

/** External Neon database branching hook for ephemeral step services. */
export interface NeonBranchHook {
  provider: "neon";
  project_id: string;
  parent_branch_id?: string;
  api_base_url?: string;
}

/** Kubernetes CSI VolumeSnapshot branching hook for ephemeral step services. */
export interface K8sVolumeSnapshotHook {
  provider: "k8s_volume_snapshot";
  snapshot_class: string;
  source_snapshot: string;
  namespace?: string;
  storage_size?: string;
}

/** Optional external database/volume branching hook for a step service. */
export type ServiceBranchHook = NeonBranchHook | K8sVolumeSnapshotHook;

/** Declarative ephemeral sidecar service attached to a step lifecycle. */
export interface ServiceSpec {
  name: string;
  kind: ServiceKind;
  command?: string[];
  config_path?: string;
  snapshot_dir?: string;
  readiness_path?: string;
  startup_timeout_ms?: number;
  env?: Record<string, string>;
  session_isolation?: boolean;
  verify_requests?: boolean;
  branch_hook?: ServiceBranchHook;
}

/** Optional periodic or cron trigger schedule for a pipeline. */
export interface ScheduleSpec {
  cron?: string;
  interval_secs?: number;
}

/** Sound upstream-interface AST early cutoff configuration (\`depends_on\` / \`interface_inputs\`). */
export interface AstEarlyCutoffConfig {
  enabled: boolean;
  languages?: Array<"rust" | "typescript" | "tsx" | "python" | "go" | "java">;
}

/** Deterministic flake detection and retry policy. */
export interface FlakinessConfig {
  retry_on_fail: boolean;
  max_retries?: number;
}

/** Compute budget and execution timeout for a step. */
export interface ResourceLimits {
  vcpus?: number;
  memory_mb?: number;
  timeout_ms?: number;
}

/** Shared configuration accepted by {@link step}, excluding mutually exclusive command fields. */
export interface StepBaseInput {
  name?: string;
  stage?: Stage;
  workdir?: string;
  depends_on?: string[];
  /** Self-step input globs (always hashed by exact file bytes). */
  inputs?: string[];
  /** Optional upstream dependency interface globs eligible for \`AST_EARLY_CUTOFF\` (requires \`depends_on\`). */
  interface_inputs?: string[];
  outputs?: string[];
  env_allowlist?: string[];
  /** Static declarative environment variables merged into the isolated step environment. */
  env?: Record<string, string>;
  cache_policy?: CachePolicy;
  ast_early_cutoff?: AstEarlyCutoffConfig;
  flakiness?: FlakinessConfig;
  resources?: ResourceLimits;
  distiller?: DistillerKind;
  isolation?: IsolationTier;
  /** Optional scheduling concurrency group limiting parallel execution of heavy steps. */
  concurrency_group?: string;
  /** Optional scheduling hint: cancel this step immediately if a sibling step in the same wave fails. */
  cancel_on_wave_failure?: boolean;
  /** Optional execution mode: when \`false\`, step failures emit advisory warnings without failing the enclosing run (defaults to \`true\`). */
  blocking?: boolean;
  /** Optional opt-in trigger mode: when \`true\`, excluded from routine \`pre_pr\` runs and executed only when explicitly triggered via \`/test <step-id>\` or CLI/API step selection (defaults to \`false\`). */
  on_demand?: boolean;
  /** Optional per-step schedule override (allowed only when \`stage\` is \`"scheduled"\`). */
  schedule?: ScheduleSpec;
  /** Optional ephemeral sidecar services started before the step and torn down afterwards. */
  services?: ServiceSpec[];
}

/** Mutually exclusive command specification for a step (either \`command\` or \`commands\`). */
export type StepCommandInput =
  | {
      /** Single executable and argument array (mutually exclusive with \`commands\`). */
      command: string[];
      commands?: never;
    }
  | {
      command?: never;
      /** Ordered multi-command argv arrays executed sequentially without shell interpolation. */
      commands: string[][];
    };

/** Configuration accepted by {@link step}. */
export type StepInput = StepBaseInput & StepCommandInput;

/** Fully identified pipeline step specification. */
export type StepSpec = StepInput & {
  id: string;
};

/** Configuration accepted by {@link evalStep}. */
export interface EvalInput {
  depends_on?: string[];
  model_profile?: string;
  rubric: string;
  blocking?: boolean;
}

/** Fully identified LLM-as-a-Judge evaluation specification. */
export interface EvalSpec extends EvalInput {
  id: string;
}

/** Full pipeline specification produced by {@link definePipeline}. */
export interface PipelineSpec {
  schema_version: "1.0";
  name: string;
  steps: StepSpec[];
  evals?: EvalSpec[];
  schedule?: ScheduleSpec;
  /** Optional per-group concurrency limits (integers \`1..=64\`; server policy takes the minimum). */
  concurrency_limits?: Record<string, number>;
}

/** Configuration accepted by {@link definePipeline}. */
export type PipelineInput = Omit<PipelineSpec, "schema_version">;

/** Defines an individual DAG execution step. */
export declare function step(id: string, config: StepInput): StepSpec;

/** Groups steps explicitly for parallel DAG execution. */
export declare function parallel(steps: StepSpec[]): StepSpec[];

/** Defines an LLM-as-a-Judge evaluation gate in the pipeline DAG. */
export declare function evalStep(id: string, config: EvalInput): EvalSpec;

/** Defines a versioned Sumex pipeline configuration. */
export declare function definePipeline(config: PipelineInput): PipelineSpec;
`;

writeFileSync(join(distDir, "index.mjs"), esmJs, "utf8");
writeFileSync(join(distDir, "index.cjs"), cjsJs, "utf8");
writeFileSync(join(distDir, "index.d.ts"), dtsSource, "utf8");
writeFileSync(join(distDir, "index.d.cts"), dtsSource, "utf8");
