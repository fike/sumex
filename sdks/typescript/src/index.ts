// SPDX-License-Identifier: Apache-2.0

/** Execution lifecycle stage of a pipeline step. */
export type Stage = "pre_pr" | "post_merge" | "post_pr" | "release" | "scheduled" | "eval";

/** Content-addressed build cache policy for a step. */
export type CachePolicy = "read_write" | "read_only" | "disabled";

/** Built-in output distiller preset for compact LLM/human diagnostics. */
export type DistillerKind =
  | "auto"
  | "cargo"
  | "tsc"
  | "jest"
  | "vitest"
  | "pytest"
  | "go"
  | "junit"
  | "maven"
  | "gradle"
  | "javac"
  | "sarif"
  | "generic";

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

/** Sound upstream-interface AST early cutoff configuration (`depends_on` / `interface_inputs`). */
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
  /** Per-step timeout in ms (max `86_400_000` / 24h locally; remote Pool A/B gRPC runners cap at `3_600_000` / 1h). */
  timeout_ms?: number;
}

/** Per-step cross-run concurrency group and optional `max_parallel` cap (`1..=64`). */
export interface StepConcurrencySpec {
  group: string;
  max_parallel?: number;
}

/** Step scheduling lane priority (`"high"` / `"light"` / `"fast"` bypass heavy jobs with bounded anti-starvation). */
export type StepPriority = "high" | "normal" | "low" | "light" | "fast" | "heavy" | "background";

/** Shared configuration accepted by {@link step}, excluding mutually exclusive command fields. */
export interface StepBaseInput {
  name?: string;
  stage?: Stage;
  workdir?: string;
  depends_on?: string[];
  /** Self-step input globs (always hashed by exact file bytes). */
  inputs?: string[];
  /** Optional upstream dependency interface globs eligible for `AST_EARLY_CUTOFF` (requires `depends_on`). */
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
  /** Optional cross-run concurrency group and per-step `max_parallel` cap (`1..=64`; mutually exclusive with `concurrency_group`). */
  concurrency?: StepConcurrencySpec;
  /** Optional scheduling priority lane (`"high"`/`"light"`/`"fast"`, `"normal"`, or `"low"`/`"heavy"`/`"background"`). */
  priority?: StepPriority;
  /** Optional scheduling hint: cancel this step immediately if a sibling step in the same wave fails. */
  cancel_on_wave_failure?: boolean;
  /** Optional execution mode: when `false`, step failures emit advisory warnings without failing the enclosing run (defaults to `true`). */
  blocking?: boolean;
  /** Optional opt-in trigger mode: when `true`, excluded from routine `pre_pr` runs and executed only when explicitly triggered via `/test <step-id>` or CLI/API step selection (defaults to `false`). */
  on_demand?: boolean;
  /** Optional per-step schedule override (allowed only when `stage` is `"scheduled"`). */
  schedule?: ScheduleSpec;
  /** Optional ephemeral sidecar services started before the step and torn down afterwards. */
  services?: ServiceSpec[];
}

/** Mutually exclusive command specification for a step (either `command` or `commands`). */
export type StepCommandInput =
  | {
      /** Single executable and argument array (mutually exclusive with `commands`). */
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
  /** Optional per-group concurrency limits (integers `1..=64`; server policy takes the minimum). */
  concurrency_limits?: Record<string, number>;
}

/** Configuration accepted by {@link definePipeline}. */
export type PipelineInput = Omit<PipelineSpec, "schema_version">;

// --- Runtime validation & helpers ---

function validateIdentifier(label: string, id: unknown): void {
  if (typeof id !== "string" || id.trim().length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }
  if (id.length > 128) {
    throw new Error(`${label} '${id}' exceeds maximum length of 128 bytes`);
  }
  if (id.startsWith("-") || id.startsWith(".")) {
    throw new Error(`${label} '${id}' must not start with '-' or '.'`);
  }
  if (!/^[A-Za-z0-9._:-]+$/.test(id)) {
    throw new Error(`${label} '${id}' contains invalid characters`);
  }
}

function validateResources(stepId: string, resources: unknown): void {
  if (resources === undefined) {
    return;
  }
  if (resources === null || typeof resources !== "object" || Array.isArray(resources)) {
    throw new Error(`step '${stepId}' resources must be an object`);
  }
  const r = resources as Record<string, unknown>;
  if (r.vcpus !== undefined) {
    if (typeof r.vcpus !== "number" || !Number.isInteger(r.vcpus) || r.vcpus < 1 || r.vcpus > 128) {
      throw new Error(`step '${stepId}' resources.vcpus must be an integer between 1 and 128`);
    }
  }
  if (r.memory_mb !== undefined) {
    if (
      typeof r.memory_mb !== "number" ||
      !Number.isInteger(r.memory_mb) ||
      r.memory_mb < 16 ||
      r.memory_mb > 524288
    ) {
      throw new Error(`step '${stepId}' resources.memory_mb must be an integer between 16 and 524288`);
    }
  }
  if (r.timeout_ms !== undefined) {
    if (
      typeof r.timeout_ms !== "number" ||
      !Number.isInteger(r.timeout_ms) ||
      r.timeout_ms < 1 ||
      r.timeout_ms > 86400000
    ) {
      throw new Error(`step '${stepId}' resources.timeout_ms must be an integer between 1 and 86400000`);
    }
  }
}

function validateFlakiness(stepId: string, flakiness: unknown): void {
  if (flakiness === undefined) {
    return;
  }
  if (flakiness === null || typeof flakiness !== "object" || Array.isArray(flakiness)) {
    throw new Error(`step '${stepId}' flakiness must be an object`);
  }
  const f = flakiness as Record<string, unknown>;
  if (f.retry_on_fail !== undefined && typeof f.retry_on_fail !== "boolean") {
    throw new Error(`step '${stepId}' flakiness.retry_on_fail must be a boolean`);
  }
  if (f.max_retries !== undefined) {
    if (
      typeof f.max_retries !== "number" ||
      !Number.isInteger(f.max_retries) ||
      f.max_retries < 0 ||
      f.max_retries > 10
    ) {
      throw new Error(`step '${stepId}' flakiness.max_retries must be an integer between 0 and 10`);
    }
  }
}

function validateEvalConfig(evalId: string, config: unknown): void {
  validateIdentifier("eval id", evalId);
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error(`eval '${evalId}' config must be an object`);
  }
  const c = config as Record<string, unknown>;
  if (typeof c.rubric !== "string" || c.rubric.trim().length === 0) {
    throw new Error(`eval '${evalId}' rubric must be a non-empty string`);
  }
  if (c.depends_on !== undefined) {
    if (!Array.isArray(c.depends_on)) {
      throw new Error(`eval '${evalId}' depends_on must be an array of strings`);
    }
    for (const dep of c.depends_on) {
      if (typeof dep !== "string" || dep.trim().length === 0) {
        throw new Error(`eval '${evalId}' depends_on entries must be non-empty strings`);
      }
    }
  }
  if (c.model_profile !== undefined && typeof c.model_profile !== "string") {
    throw new Error(`eval '${evalId}' model_profile must be a string`);
  }
  if (c.blocking !== undefined && typeof c.blocking !== "boolean") {
    throw new Error(`eval '${evalId}' blocking must be a boolean`);
  }
}

function validateArgv(stepId: string, argv: unknown, label: string): void {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new Error(`step '${stepId}' has empty ${label}`);
  }
  for (const arg of argv) {
    if (typeof arg !== "string") {
      throw new Error(`step '${stepId}' ${label} entries must be strings`);
    }
    if (arg.includes("\0")) {
      throw new Error(`step '${stepId}' ${label} argument contains NUL byte`);
    }
  }
  if (argv[0].trim().length === 0) {
    throw new Error(`step '${stepId}' has blank program in ${label}`);
  }
}

function validateStaticEnv(stepId: string, env: unknown): void {
  if (env === undefined) {
    return;
  }
  if (env === null || typeof env !== "object" || Array.isArray(env)) {
    throw new Error(`step '${stepId}' env must be a plain string record`);
  }
  for (const [key, value] of Object.entries(env as Record<string, unknown>)) {
    if (key.length === 0 || /\s/.test(key) || key.includes("=") || key.includes("\0")) {
      throw new Error(`step '${stepId}' has invalid env key '${key}'`);
    }
    if (typeof value !== "string" || value.includes("\0")) {
      throw new Error(`step '${stepId}' has invalid env value for '${key}'`);
    }
  }
}

function validateConcurrencyGroupName(label: string, group: unknown): void {
  if (typeof group !== "string" || group.trim().length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }
  if (group.length > 64) {
    throw new Error(`${label} exceeds maximum length of 64 bytes`);
  }
  if (group === "." || group === "..") {
    throw new Error(`${label} must not be '.' or '..'`);
  }
  if (!/^[A-Za-z0-9._-]+$/.test(group)) {
    throw new Error(`${label} must contain only ASCII letters, digits, '.', '_', or '-'`);
  }
}

function validateConcurrencyLimits(limits: unknown): void {
  if (limits === undefined) {
    return;
  }
  if (limits === null || typeof limits !== "object" || Array.isArray(limits)) {
    throw new Error("concurrency_limits must be a plain number record");
  }
  for (const [group, limit] of Object.entries(limits as Record<string, unknown>)) {
    validateConcurrencyGroupName(`concurrency_limits['${group}']`, group);
    if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 64) {
      throw new Error(`concurrency_limits['${group}'] must be an integer between 1 and 64`);
    }
  }
}

function validateStepConcurrency(
  stepId: string,
  concurrency: unknown,
  concurrencyGroup: unknown,
): void {
  if (concurrency === undefined) {
    return;
  }
  if (concurrencyGroup !== undefined) {
    throw new Error(`step '${stepId}' cannot specify both 'concurrency_group' and 'concurrency'`);
  }
  if (concurrency === null || typeof concurrency !== "object" || Array.isArray(concurrency)) {
    throw new Error(`step '${stepId}' concurrency must be an object`);
  }
  const c = concurrency as Record<string, unknown>;
  validateConcurrencyGroupName(`step '${stepId}' concurrency.group`, c.group);
  if (c.max_parallel !== undefined) {
    const max = c.max_parallel;
    if (typeof max !== "number" || !Number.isInteger(max) || max < 1 || max > 64) {
      throw new Error(`step '${stepId}' concurrency.max_parallel must be an integer between 1 and 64`);
    }
  }
}

function validateStepPriority(stepId: string, priority: unknown): void {
  if (priority === undefined) {
    return;
  }
  if (
    priority !== "high" &&
    priority !== "normal" &&
    priority !== "low" &&
    priority !== "light" &&
    priority !== "fast" &&
    priority !== "heavy" &&
    priority !== "background"
  ) {
    throw new Error(
      `step '${stepId}' priority must be one of 'high', 'normal', 'low', 'light', 'fast', 'heavy', or 'background'`,
    );
  }
}

function isSafeRelPath(raw: unknown): boolean {
  if (typeof raw !== "string" || raw.length === 0 || raw.includes("\0")) {
    return false;
  }
  if (raw.startsWith("/") || raw.startsWith("\\") || /^[A-Za-z]:/.test(raw)) {
    return false;
  }
  return !raw.split(/[/\\]/).some((seg) => seg === "..");
}

function isValidNeonApiUrl(raw: string): boolean {
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) {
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
  const authority = rest.split(/[/?#]/, 1)[0] ?? "";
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
    host = authority.split(":", 1)[0] ?? "";
  }
  if (isHttps) {
    return host.length > 0;
  }
  return host === "127.0.0.1" || host === "localhost" || host === "::1";
}

function isValidRfc1123Label(raw: unknown): boolean {
  return (
    typeof raw === "string" &&
    raw.length >= 1 &&
    raw.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(raw)
  );
}

function isValidK8sStorageSize(raw: string): boolean {
  const m = /^([0-9]+)(Ki|Mi|Gi|Ti|K|M|G|T)?$/.exec(raw);
  return m !== null && /[1-9]/.test(m[1]);
}

function validateServiceBranchHook(stepId: string, name: string, hook: unknown): void {
  if (hook === null || typeof hook !== "object" || Array.isArray(hook)) {
    throw new Error(`step '${stepId}' service '${name}' branch_hook must be an object`);
  }
  const h = hook as Record<string, unknown>;
  if (h.provider === "neon") {
    if (typeof h.project_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(h.project_id)) {
      throw new Error(`step '${stepId}' service '${name}' neon project_id is invalid`);
    }
    if (
      h.parent_branch_id !== undefined &&
      (typeof h.parent_branch_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(h.parent_branch_id))
    ) {
      throw new Error(`step '${stepId}' service '${name}' neon parent_branch_id is invalid`);
    }
    if (
      h.api_base_url !== undefined &&
      (typeof h.api_base_url !== "string" || !isValidNeonApiUrl(h.api_base_url))
    ) {
      throw new Error(
        `step '${stepId}' service '${name}' neon api_base_url must be https:// or loopback http:// without userinfo`,
      );
    }
    return;
  }
  if (h.provider === "k8s_volume_snapshot") {
    if (!isValidRfc1123Label(h.snapshot_class)) {
      throw new Error(`step '${stepId}' service '${name}' snapshot_class must be a valid RFC 1123 DNS label`);
    }
    if (!isValidRfc1123Label(h.source_snapshot)) {
      throw new Error(`step '${stepId}' service '${name}' source_snapshot must be a valid RFC 1123 DNS label`);
    }
    if (h.namespace !== undefined && !isValidRfc1123Label(h.namespace)) {
      throw new Error(`step '${stepId}' service '${name}' namespace must be a valid RFC 1123 DNS label`);
    }
    if (
      h.storage_size !== undefined &&
      (typeof h.storage_size !== "string" || !isValidK8sStorageSize(h.storage_size))
    ) {
      throw new Error(`step '${stepId}' service '${name}' storage_size must be a positive Kubernetes quantity`);
    }
    return;
  }
  throw new Error(`step '${stepId}' service '${name}' has unknown branch_hook provider`);
}

function validateServices(stepId: string, services: unknown): void {
  if (services === undefined) {
    return;
  }
  if (!Array.isArray(services)) {
    throw new Error(`step '${stepId}' services must be an array`);
  }
  if (services.length > 8) {
    throw new Error(`step '${stepId}' defines ${services.length} services, exceeding maximum 8`);
  }
  const seen = new Set<string>();
  for (const raw of services) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error(`step '${stepId}' service entry must be an object`);
    }
    const svc = raw as Record<string, unknown>;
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
      throw new Error(`step '${stepId}' has invalid service name`);
    }
    if (seen.has(name)) {
      throw new Error(`step '${stepId}' defines duplicate service name '${name}'`);
    }
    seen.add(name);
    if (svc.kind !== "molock" && svc.kind !== "postgres" && svc.kind !== "redis") {
      throw new Error(`step '${stepId}' service '${name}' has invalid kind`);
    }
    if (svc.command !== undefined) {
      if (!Array.isArray(svc.command)) {
        throw new Error(`step '${stepId}' service '${name}' command must be an array of strings`);
      }
      if (svc.command.length > 0) {
        validateArgv(stepId, svc.command, `service '${name}' command`);
      }
    }
    if (svc.config_path !== undefined && !isSafeRelPath(svc.config_path)) {
      throw new Error(`step '${stepId}' service '${name}' config_path must be a safe workspace-relative path`);
    }
    if (svc.snapshot_dir !== undefined && !isSafeRelPath(svc.snapshot_dir)) {
      throw new Error(`step '${stepId}' service '${name}' snapshot_dir must be a safe workspace-relative path`);
    }
    if (svc.readiness_path !== undefined) {
      const rp = svc.readiness_path;
      if (
        typeof rp !== "string" ||
        !rp.startsWith("/") ||
        /[\s\u0000-\u001f\u007f\\]/.test(rp) ||
        rp.split("/").some((seg) => seg === "..")
      ) {
        throw new Error(`step '${stepId}' service '${name}' has invalid readiness_path`);
      }
    }
    if (svc.startup_timeout_ms !== undefined) {
      const t = svc.startup_timeout_ms;
      if (typeof t !== "number" || !Number.isInteger(t) || t < 100 || t > 120000) {
        throw new Error(`step '${stepId}' service '${name}' startup_timeout_ms must be between 100 and 120000`);
      }
    }
    validateStaticEnv(stepId, svc.env);
    if (svc.session_isolation !== undefined && typeof svc.session_isolation !== "boolean") {
      throw new Error(`step '${stepId}' service '${name}' session_isolation must be a boolean`);
    }
    if (svc.verify_requests !== undefined && typeof svc.verify_requests !== "boolean") {
      throw new Error(`step '${stepId}' service '${name}' verify_requests must be a boolean`);
    }
    if (svc.kind !== "molock" && (svc.session_isolation === true || svc.verify_requests === true)) {
      throw new Error(
        `step '${stepId}' service '${name}' session_isolation and verify_requests are only supported for molock services`,
      );
    }
    if (svc.branch_hook !== undefined) {
      validateServiceBranchHook(stepId, name, svc.branch_hook);
    }
  }
}

function validateScheduleSpec(label: string, sched: unknown): void {
  if (sched === null || typeof sched !== "object" || Array.isArray(sched)) {
    throw new Error(`${label} must be an object`);
  }
  const s = sched as Record<string, unknown>;
  if (s.cron === undefined && s.interval_secs === undefined) {
    throw new Error(`${label} must specify 'cron' or 'interval_secs'`);
  }
  if (s.cron !== undefined && s.interval_secs !== undefined) {
    throw new Error(`${label} cannot specify both 'cron' and 'interval_secs'`);
  }
  if (s.cron !== undefined) {
    if (typeof s.cron !== "string" || s.cron.trim().length === 0) {
      throw new Error(`${label} cron expression must be a non-empty string`);
    }
    if (s.cron.trim().split(/\s+/).length !== 5) {
      throw new Error(`${label} cron expression must have 5 fields`);
    }
  }
  if (s.interval_secs !== undefined) {
    if (
      typeof s.interval_secs !== "number" ||
      !Number.isInteger(s.interval_secs) ||
      s.interval_secs < 60 ||
      s.interval_secs > 31_536_000
    ) {
      throw new Error(`${label} interval_secs must be an integer between 60 and 31536000`);
    }
  }
}

function validateStepConfig(stepId: string, config: StepInput): void {
  validateIdentifier("step id", stepId);
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error(`step '${stepId}' config must be an object`);
  }
  const raw = config as Record<string, unknown>;
  if (raw.command !== undefined && !Array.isArray(raw.command)) {
    throw new Error(`step '${stepId}' command must be an array of strings`);
  }
  if (raw.commands !== undefined && !Array.isArray(raw.commands)) {
    throw new Error(`step '${stepId}' commands must be an array of string arrays`);
  }
  const hasCommand = Array.isArray(raw.command) && raw.command.length > 0;
  const hasCommands = Array.isArray(raw.commands) && raw.commands.length > 0;
  if (hasCommand && hasCommands) {
    throw new Error(`step '${stepId}' cannot specify both 'command' and 'commands'`);
  }
  if (!hasCommand && !hasCommands) {
    throw new Error(`step '${stepId}' must specify either 'command' or 'commands'`);
  }
  if (hasCommand) {
    validateArgv(stepId, raw.command, "command");
  }
  if (hasCommands) {
    for (const subcmd of raw.commands as unknown[]) {
      validateArgv(stepId, subcmd, "commands entry");
    }
  }
  validateStaticEnv(stepId, raw.env);
  validateResources(stepId, raw.resources);
  validateFlakiness(stepId, raw.flakiness);
  if (raw.concurrency_group !== undefined) {
    validateConcurrencyGroupName(`step '${stepId}' concurrency_group`, raw.concurrency_group);
  }
  validateStepConcurrency(stepId, raw.concurrency, raw.concurrency_group);
  validateStepPriority(stepId, raw.priority);
  if (
    raw.cancel_on_wave_failure !== undefined &&
    typeof raw.cancel_on_wave_failure !== "boolean"
  ) {
    throw new Error(`step '${stepId}' cancel_on_wave_failure must be a boolean`);
  }
  if (raw.blocking !== undefined && typeof raw.blocking !== "boolean") {
    throw new Error(`step '${stepId}' blocking must be a boolean`);
  }
  if (raw.on_demand !== undefined && typeof raw.on_demand !== "boolean") {
    throw new Error(`step '${stepId}' on_demand must be a boolean`);
  }
  if (raw.schedule !== undefined) {
    if (raw.stage !== "scheduled") {
      throw new Error(`step '${stepId}' schedule is only allowed when stage is 'scheduled'`);
    }
    validateScheduleSpec(`step '${stepId}' schedule`, raw.schedule);
  }
  validateServices(stepId, raw.services);
}

/** Defines an individual DAG execution step. */
export function step(id: string, config: StepInput): StepSpec {
  validateStepConfig(id, config);
  return { ...config, id };
}

/** Groups steps explicitly for parallel DAG execution. */
export function parallel(steps: StepSpec[]): StepSpec[] {
  return steps;
}

/** Defines an LLM-as-a-Judge evaluation gate in the pipeline DAG. */
export function evalStep(id: string, config: EvalInput): EvalSpec {
  validateEvalConfig(id, config);
  return { ...config, id };
}

/** Defines a versioned Sumex pipeline configuration. */
export function definePipeline(config: PipelineInput): PipelineSpec {
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error("pipeline config must be an object");
  }
  validateConcurrencyLimits(config.concurrency_limits);
  if (config.schedule !== undefined) {
    validateScheduleSpec("pipeline schedule", config.schedule);
  }
  return {
    ...config,
    schema_version: "1.0",
  };
}
