// SPDX-License-Identifier: Apache-2.0

/** Execution lifecycle stage of a pipeline step. */
export type Stage = "pre_pr" | "post_merge" | "post_pr" | "release" | "scheduled" | "eval";

/** Content-addressed build cache policy for a step. */
export type CachePolicy = "read_write" | "read_only" | "disabled";

/** Built-in output distiller preset for compact LLM/human diagnostics. */
export type DistillerKind = "auto" | "cargo" | "tsc" | "pytest" | "go" | "sarif" | "generic";

/** Execution isolation tier when running on hybrid or distributed workers. */
export type IsolationTier = "auto" | "warm" | "ephemeral_vm";

/** Optional periodic or cron trigger schedule for a pipeline. */
export interface ScheduleSpec {
  cron?: string;
  interval_secs?: number;
}

/** Sound upstream-interface AST early cutoff configuration (`depends_on` / `interface_inputs`). */
export interface AstEarlyCutoffConfig {
  enabled: boolean;
  languages?: Array<"rust" | "typescript">;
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

/** Configuration accepted by {@link step}. */
export interface StepInput {
  name?: string;
  stage?: Stage;
  command: string[];
  workdir?: string;
  depends_on?: string[];
  /** Self-step input globs (always hashed by exact file bytes). */
  inputs?: string[];
  /** Optional upstream dependency interface globs eligible for `AST_EARLY_CUTOFF` (requires `depends_on`). */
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

/** Fully identified pipeline step specification. */
export interface StepSpec extends StepInput {
  id: string;
}

/** Configuration accepted by {@link evalStep}. */
export interface EvalInput {
  depends_on: string[];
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
}

/** Configuration accepted by {@link definePipeline}. */
export type PipelineInput = Omit<PipelineSpec, "schema_version">;

/** Defines an individual DAG execution step. */
export function step(id: string, config: StepInput): StepSpec {
  return { ...config, id };
}

/** Groups steps explicitly for parallel DAG execution. */
export function parallel(steps: StepSpec[]): StepSpec[] {
  return steps;
}

/** Defines an LLM-as-a-Judge evaluation gate in the pipeline DAG. */
export function evalStep(id: string, config: EvalInput): EvalSpec {
  return { ...config, id };
}

/** Defines a versioned Sumex pipeline configuration. */
export function definePipeline(config: PipelineInput): PipelineSpec {
  return {
    ...config,
    schema_version: "1.0",
  };
}
