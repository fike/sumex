export type Stage = "pre_pr" | "post_merge" | "post_pr" | "release" | "scheduled" | "eval";
export type CachePolicy = "read_write" | "read_only" | "disabled";
export type DistillerKind = "auto" | "cargo" | "tsc" | "pytest" | "go" | "generic";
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

export interface EvalSpec {
  id: string;
  depends_on: string[];
  model_profile?: string;
  rubric: string;
  blocking?: boolean;
}

export interface PipelineSpec {
  schema_version: "1.0";
  name: string;
  steps: StepSpec[];
  evals?: EvalSpec[];
  schedule?: ScheduleSpec;
}

export function step(id: string, config: StepInput): StepSpec {
  return { id, ...config };
}

export function definePipeline(config: Omit<PipelineSpec, "schema_version">): PipelineSpec {
  return {
    schema_version: "1.0",
    ...config,
  };
}
