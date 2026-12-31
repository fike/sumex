// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use oxc_allocator::Allocator;
use oxc_codegen::Codegen;
use oxc_parser::{ParseOptions, Parser};
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType};
use oxc_transformer::{TransformOptions, Transformer};
use rquickjs::{Coerced, Context, Exception, Runtime};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicU8, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use sumex_core::DagSpec;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DslError {
    #[error("TypeScript parse errors: {0}")]
    ParseError(String),
    #[error("TypeScript transform errors: {0}")]
    TransformError(String),
    #[error("JS sandbox execution error: {0}")]
    SandboxError(String),
    #[error("invalid DAG JSON produced by pipeline: {0}")]
    InvalidDagJson(String),
    #[error("DAG validation failed: {0}")]
    DagValidation(#[from] sumex_core::DagError),
}

const SDK_PRELUDE: &str = r#"
// Deterministic sandbox overrides
Object.defineProperty(Math, "random", {
  value: () => 0.0,
  writable: false,
  configurable: false,
});
(function() {
  const OriginalDate = globalThis.Date;
  const isoDateTimeNoTzRe = /^[+-]?\d{4,6}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;
  const isoDateOnlyRe = /^[+-]?\d{4,6}(?:-\d{2}(?:-\d{2})?)?$/;
  const explicitTzSuffixRe = /(?:GMT|UTC|Z|[+-]\d{2}:?\d{2})\s*$/i;
  function deterministicParse(raw) {
    const s = String(raw).trim();
    if (isoDateTimeNoTzRe.test(s)) {
      return OriginalDate.parse(s.replace(" ", "T") + "Z");
    }
    if (isoDateOnlyRe.test(s) || explicitTzSuffixRe.test(s)) {
      return OriginalDate.parse(s);
    }
    return OriginalDate.parse(s + " GMT");
  }
  const proto = OriginalDate.prototype;
  proto.getTimezoneOffset = () => 0;
  for (const name of [
    "FullYear",
    "Month",
    "Date",
    "Day",
    "Hours",
    "Minutes",
    "Seconds",
    "Milliseconds",
  ]) {
    const utcGetter = proto["getUTC" + name];
    if (typeof utcGetter === "function") {
      proto["get" + name] = utcGetter;
    }
    const utcSetter = proto["setUTC" + name];
    if (typeof utcSetter === "function") {
      proto["set" + name] = utcSetter;
    }
  }
  proto.getYear = function() {
    if (Number.isNaN(this.getTime())) {
      return NaN;
    }
    return this.getUTCFullYear() - 1900;
  };
  proto.setYear = function(year) {
    const n = Number(year);
    if (Number.isNaN(n)) {
      return this.setTime(NaN);
    }
    const t = Math.trunc(n);
    const full = t >= 0 && t <= 99 ? 1900 + t : t;
    if (Number.isNaN(this.getTime())) {
      this.setTime(0);
    }
    return this.setUTCFullYear(full);
  };
  const utcToString = function() {
    return Number.isNaN(this.getTime()) ? "Invalid Date" : this.toUTCString();
  };
  const utcToDateString = function() {
    return Number.isNaN(this.getTime()) ? "Invalid Date" : this.toUTCString().slice(0, 16);
  };
  const utcToTimeString = function() {
    return Number.isNaN(this.getTime())
      ? "Invalid Date"
      : this.toUTCString().slice(17, 25) + " GMT+0000 (Coordinated Universal Time)";
  };
  proto.toString = utcToString;
  proto.toDateString = utcToDateString;
  proto.toTimeString = utcToTimeString;
  proto.toLocaleString = utcToString;
  proto.toLocaleDateString = utcToDateString;
  proto.toLocaleTimeString = utcToTimeString;
  function DeterministicDate(...args) {
    if (!new.target) {
      return new OriginalDate(0).toUTCString();
    }
    if (args.length === 0) {
      return new OriginalDate(0);
    }
    if (args.length === 1) {
      if (typeof args[0] === "string") {
        return new OriginalDate(deterministicParse(args[0]));
      }
      return new OriginalDate(args[0]);
    }
    return new OriginalDate(OriginalDate.UTC(...args));
  }
  DeterministicDate.prototype = proto;
  Object.defineProperty(proto, "constructor", {
    value: DeterministicDate,
    writable: true,
    configurable: true,
  });
  DeterministicDate.now = () => 0;
  DeterministicDate.parse = deterministicParse;
  DeterministicDate.UTC = OriginalDate.UTC;
  Object.defineProperty(globalThis, "Date", {
    value: DeterministicDate,
    writable: false,
    configurable: false,
  });
})();
Object.defineProperty(globalThis, "performance", {
  value: Object.freeze({
    timeOrigin: 0,
    now: () => 0,
  }),
  writable: false,
  configurable: false,
});

function __validateArgv(stepId, argv, label) {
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

function __validateStaticEnv(stepId, env) {
  if (env === undefined) {
    return;
  }
  if (env === null || typeof env !== "object" || Array.isArray(env)) {
    throw new Error(`step '${stepId}' env must be a plain string record`);
  }
  for (const [key, value] of Object.entries(env)) {
    if (key.length === 0 || /\s/.test(key) || key.includes("=") || key.includes("\0")) {
      throw new Error(`step '${stepId}' has invalid env key '${key}'`);
    }
    if (typeof value !== "string" || value.includes("\0")) {
      throw new Error(`step '${stepId}' has invalid env value for '${key}'`);
    }
  }
}

function __validateConcurrencyGroupName(label, group) {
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

function __validateConcurrencyLimits(limits) {
  if (limits === undefined) {
    return;
  }
  if (limits === null || typeof limits !== "object" || Array.isArray(limits)) {
    throw new Error("concurrency_limits must be a plain number record");
  }
  for (const [group, limit] of Object.entries(limits)) {
    __validateConcurrencyGroupName(`concurrency_limits['${group}']`, group);
    if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 64) {
      throw new Error(`concurrency_limits['${group}'] must be an integer between 1 and 64`);
    }
  }
}

function __validateStepConcurrency(id, concurrency, concurrencyGroup) {
  if (concurrency === undefined) {
    return;
  }
  if (concurrencyGroup !== undefined) {
    throw new Error(`step '${id}' cannot specify both 'concurrency_group' and 'concurrency'`);
  }
  if (concurrency === null || typeof concurrency !== "object" || Array.isArray(concurrency)) {
    throw new Error(`step '${id}' concurrency must be an object`);
  }
  __validateConcurrencyGroupName(`step '${id}' concurrency.group`, concurrency.group);
  if (concurrency.max_parallel !== undefined) {
    const max = concurrency.max_parallel;
    if (typeof max !== "number" || !Number.isInteger(max) || max < 1 || max > 64) {
      throw new Error(`step '${id}' concurrency.max_parallel must be an integer between 1 and 64`);
    }
  }
}

function __validateStepPriority(id, priority) {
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
      `step '${id}' priority must be one of 'high', 'normal', 'low', 'light', 'fast', 'heavy', or 'background'`,
    );
  }
}

function __isSafeRelPath(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.includes("\0")) {
    return false;
  }
  if (raw.startsWith("/") || raw.startsWith("\\") || /^[A-Za-z]:/.test(raw)) {
    return false;
  }
  return !raw.split(/[/\\]/).some((seg) => seg === "..");
}

function __isValidNeonApiUrl(raw) {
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

function __isValidRfc1123Label(raw) {
  return (
    typeof raw === "string" &&
    raw.length >= 1 &&
    raw.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(raw)
  );
}

function __isValidK8sStorageSize(raw) {
  const m = /^([0-9]+)(Ki|Mi|Gi|Ti|K|M|G|T)?$/.exec(raw);
  return m !== null && /[1-9]/.test(m[1]);
}

function __validateServiceBranchHook(stepId, name, hook) {
  if (hook === null || typeof hook !== "object" || Array.isArray(hook)) {
    throw new Error(`step '${stepId}' service '${name}' branch_hook must be an object`);
  }
  if (hook.provider === "neon") {
    if (typeof hook.project_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(hook.project_id)) {
      throw new Error(`step '${stepId}' service '${name}' neon project_id is invalid`);
    }
    if (
      hook.parent_branch_id !== undefined &&
      (typeof hook.parent_branch_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(hook.parent_branch_id))
    ) {
      throw new Error(`step '${stepId}' service '${name}' neon parent_branch_id is invalid`);
    }
    if (
      hook.api_base_url !== undefined &&
      (typeof hook.api_base_url !== "string" || !__isValidNeonApiUrl(hook.api_base_url))
    ) {
      throw new Error(
        `step '${stepId}' service '${name}' neon api_base_url must be https:// or loopback http:// without userinfo`,
      );
    }
    return;
  }
  if (hook.provider === "k8s_volume_snapshot") {
    if (!__isValidRfc1123Label(hook.snapshot_class)) {
      throw new Error(`step '${stepId}' service '${name}' snapshot_class must be a valid RFC 1123 DNS label`);
    }
    if (!__isValidRfc1123Label(hook.source_snapshot)) {
      throw new Error(`step '${stepId}' service '${name}' source_snapshot must be a valid RFC 1123 DNS label`);
    }
    if (hook.namespace !== undefined && !__isValidRfc1123Label(hook.namespace)) {
      throw new Error(`step '${stepId}' service '${name}' namespace must be a valid RFC 1123 DNS label`);
    }
    if (
      hook.storage_size !== undefined &&
      (typeof hook.storage_size !== "string" || !__isValidK8sStorageSize(hook.storage_size))
    ) {
      throw new Error(`step '${stepId}' service '${name}' storage_size must be a positive Kubernetes quantity`);
    }
    return;
  }
  throw new Error(`step '${stepId}' service '${name}' has unknown branch_hook provider`);
}

function __validateServices(stepId, services) {
  if (services === undefined) {
    return;
  }
  if (!Array.isArray(services)) {
    throw new Error(`step '${stepId}' services must be an array`);
  }
  if (services.length > 8) {
    throw new Error(`step '${stepId}' defines ${services.length} services, exceeding maximum 8`);
  }
  const seen = new Set();
  for (const svc of services) {
    if (svc === null || typeof svc !== "object" || Array.isArray(svc)) {
      throw new Error(`step '${stepId}' service entry must be an object`);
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
        __validateArgv(stepId, svc.command, `service '${name}' command`);
      }
    }
    if (svc.config_path !== undefined && !__isSafeRelPath(svc.config_path)) {
      throw new Error(`step '${stepId}' service '${name}' config_path must be a safe workspace-relative path`);
    }
    if (svc.snapshot_dir !== undefined && !__isSafeRelPath(svc.snapshot_dir)) {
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
    __validateStaticEnv(stepId, svc.env);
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
      __validateServiceBranchHook(stepId, name, svc.branch_hook);
    }
  }
}

function __validateIdentifier(label, id) {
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

function __validateResources(stepId, resources) {
  if (resources === undefined) {
    return;
  }
  if (resources === null || typeof resources !== "object" || Array.isArray(resources)) {
    throw new Error(`step '${stepId}' resources must be an object`);
  }
  if (resources.vcpus !== undefined) {
    if (
      typeof resources.vcpus !== "number" ||
      !Number.isInteger(resources.vcpus) ||
      resources.vcpus < 1 ||
      resources.vcpus > 128
    ) {
      throw new Error(`step '${stepId}' resources.vcpus must be an integer between 1 and 128`);
    }
  }
  if (resources.memory_mb !== undefined) {
    if (
      typeof resources.memory_mb !== "number" ||
      !Number.isInteger(resources.memory_mb) ||
      resources.memory_mb < 16 ||
      resources.memory_mb > 524288
    ) {
      throw new Error(`step '${stepId}' resources.memory_mb must be an integer between 16 and 524288`);
    }
  }
  if (resources.timeout_ms !== undefined) {
    if (
      typeof resources.timeout_ms !== "number" ||
      !Number.isInteger(resources.timeout_ms) ||
      resources.timeout_ms < 1 ||
      resources.timeout_ms > 86400000
    ) {
      throw new Error(`step '${stepId}' resources.timeout_ms must be an integer between 1 and 86400000`);
    }
  }
}

function __validateFlakiness(stepId, flakiness) {
  if (flakiness === undefined) {
    return;
  }
  if (flakiness === null || typeof flakiness !== "object" || Array.isArray(flakiness)) {
    throw new Error(`step '${stepId}' flakiness must be an object`);
  }
  if (flakiness.retry_on_fail !== undefined && typeof flakiness.retry_on_fail !== "boolean") {
    throw new Error(`step '${stepId}' flakiness.retry_on_fail must be a boolean`);
  }
  if (flakiness.max_retries !== undefined) {
    if (
      typeof flakiness.max_retries !== "number" ||
      !Number.isInteger(flakiness.max_retries) ||
      flakiness.max_retries < 0 ||
      flakiness.max_retries > 10
    ) {
      throw new Error(`step '${stepId}' flakiness.max_retries must be an integer between 0 and 10`);
    }
  }
}

function __validateScheduleSpec(label, sched) {
  if (sched === null || typeof sched !== "object" || Array.isArray(sched)) {
    throw new Error(`${label} must be an object`);
  }
  if (sched.cron === undefined && sched.interval_secs === undefined) {
    throw new Error(`${label} must specify 'cron' or 'interval_secs'`);
  }
  if (sched.cron !== undefined && sched.interval_secs !== undefined) {
    throw new Error(`${label} cannot specify both 'cron' and 'interval_secs'`);
  }
  if (sched.cron !== undefined) {
    if (typeof sched.cron !== "string" || sched.cron.trim().length === 0) {
      throw new Error(`${label} cron expression must be a non-empty string`);
    }
    if (sched.cron.trim().split(/\s+/).length !== 5) {
      throw new Error(`${label} cron expression must have 5 fields`);
    }
  }
  if (sched.interval_secs !== undefined) {
    if (
      typeof sched.interval_secs !== "number" ||
      !Number.isInteger(sched.interval_secs) ||
      sched.interval_secs < 60 ||
      sched.interval_secs > 31536000
    ) {
      throw new Error(`${label} interval_secs must be an integer between 60 and 31536000`);
    }
  }
}

function __serializePipelineExport(val) {
  if (val === null || typeof val !== "object" || Array.isArray(val)) {
    throw new Error("pipeline default export must be a plain object");
  }
  const encoded = JSON.stringify(val);
  if (typeof encoded !== "string") {
    throw new Error("pipeline default export must be JSON-serializable");
  }
  return encoded;
}

function step(id, config) {
  __validateIdentifier("step id", id);
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error(`step '${id}' config must be an object`);
  }
  if (config.command !== undefined && !Array.isArray(config.command)) {
    throw new Error(`step '${id}' command must be an array of strings`);
  }
  if (config.commands !== undefined && !Array.isArray(config.commands)) {
    throw new Error(`step '${id}' commands must be an array of string arrays`);
  }
  const hasCommand = Array.isArray(config.command) && config.command.length > 0;
  const hasCommands = Array.isArray(config.commands) && config.commands.length > 0;
  if (hasCommand && hasCommands) {
    throw new Error(`step '${id}' cannot specify both 'command' and 'commands'`);
  }
  if (!hasCommand && !hasCommands) {
    throw new Error(`step '${id}' must specify either 'command' or 'commands'`);
  }
  if (hasCommand) {
    __validateArgv(id, config.command, "command");
  }
  if (hasCommands) {
    for (const subcmd of config.commands) {
      __validateArgv(id, subcmd, "commands entry");
    }
  }
  __validateStaticEnv(id, config.env);
  __validateResources(id, config.resources);
  __validateFlakiness(id, config.flakiness);
  if (config.concurrency_group !== undefined) {
    __validateConcurrencyGroupName(`step '${id}' concurrency_group`, config.concurrency_group);
  }
  __validateStepConcurrency(id, config.concurrency, config.concurrency_group);
  __validateStepPriority(id, config.priority);
  if (config.cancel_on_wave_failure !== undefined && typeof config.cancel_on_wave_failure !== "boolean") {
    throw new Error(`step '${id}' cancel_on_wave_failure must be a boolean`);
  }
  if (config.blocking !== undefined && typeof config.blocking !== "boolean") {
    throw new Error(`step '${id}' blocking must be a boolean`);
  }
  if (config.on_demand !== undefined && typeof config.on_demand !== "boolean") {
    throw new Error(`step '${id}' on_demand must be a boolean`);
  }
  if (config.schedule !== undefined) {
    if (config.stage !== "scheduled") {
      throw new Error(`step '${id}' schedule is only allowed when stage is 'scheduled'`);
    }
    __validateScheduleSpec(`step '${id}' schedule`, config.schedule);
  }
  __validateServices(id, config.services);
  return Object.assign({}, config, { id: id });
}

function definePipeline(config) {
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error("pipeline config must be an object");
  }
  __validateConcurrencyLimits(config.concurrency_limits);
  if (config.schedule !== undefined) {
    __validateScheduleSpec("pipeline schedule", config.schedule);
  }
  return Object.assign({}, config, { schema_version: "1.0" });
}

function parallel(steps) {
  return steps;
}

function evalStep(id, config) {
  __validateIdentifier("eval id", id);
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error(`eval '${id}' config must be an object`);
  }
  if (typeof config.rubric !== "string" || config.rubric.trim().length === 0) {
    throw new Error(`eval '${id}' rubric must be a non-empty string`);
  }
  if (config.depends_on !== undefined) {
    if (!Array.isArray(config.depends_on)) {
      throw new Error(`eval '${id}' depends_on must be an array of strings`);
    }
    for (const dep of config.depends_on) {
      if (typeof dep !== "string" || dep.trim().length === 0) {
        throw new Error(`eval '${id}' depends_on entries must be non-empty strings`);
      }
    }
  }
  if (config.model_profile !== undefined && typeof config.model_profile !== "string") {
    throw new Error(`eval '${id}' model_profile must be a string`);
  }
  if (config.blocking !== undefined && typeof config.blocking !== "boolean") {
    throw new Error(`eval '${id}' blocking must be a boolean`);
  }
  return Object.assign({}, config, { id: id });
}

const __SUMEX_SDK__ = Object.freeze({
  step: step,
  definePipeline: definePipeline,
  parallel: parallel,
  evalStep: evalStep,
});
"#;

/// Maximum allowed UTF-8 byte length for `.sumex/pipeline.ts` input.
pub const MAX_PIPELINE_TS_BYTES: usize = 256 * 1024;
const SANDBOX_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const SANDBOX_STACK_SIZE_BYTES: usize = 512 * 1024;
const SANDBOX_MAX_INTERRUPT_TICKS: u64 = 4_000;

/// Transpiles `.sumex/pipeline.ts` in memory via `oxc` (zero external Node/Bun/Deno)
/// and evaluates it inside an isolated, deterministic `rquickjs` sandbox.
pub fn evaluate_pipeline_ts(ts_source: &str) -> Result<DagSpec, DslError> {
    let js = transpile_ts_to_js(ts_source)?;
    let wrapped = wrap_for_sandbox(&js)?;
    let json_str = eval_in_sandbox(&wrapped, Duration::from_millis(200))?;
    let dag: DagSpec =
        serde_json::from_str(&json_str).map_err(|e| DslError::InvalidDagJson(e.to_string()))?;
    dag.validate_and_plan()?;
    Ok(dag)
}

/// Transpiles TypeScript source to plain JavaScript using `oxc`.
pub fn transpile_ts_to_js(ts_source: &str) -> Result<String, DslError> {
    if ts_source.len() > MAX_PIPELINE_TS_BYTES {
        return Err(DslError::SandboxError(format!(
            "pipeline source ({} bytes) exceeds maximum allowed size ({MAX_PIPELINE_TS_BYTES} bytes)",
            ts_source.len()
        )));
    }
    let allocator = Allocator::default();
    let source_type = SourceType::ts();
    let parser_ret = Parser::new(&allocator, ts_source, source_type).parse();
    if !parser_ret.diagnostics.is_empty() {
        let msgs: Vec<String> = parser_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect();
        return Err(DslError::ParseError(msgs.join("; ")));
    }

    let mut program = parser_ret.program;
    let scoping = SemanticBuilder::new()
        .build(&program)
        .semantic
        .into_scoping();

    let transform_ret = Transformer::new(
        &allocator,
        Path::new("pipeline.ts"),
        &TransformOptions::default(),
    )
    .build_with_scoping(scoping, &mut program);

    if !transform_ret.diagnostics.is_empty() {
        let msgs: Vec<String> = transform_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect();
        return Err(DslError::TransformError(msgs.join("; ")));
    }

    Ok(Codegen::new().build(&program).code)
}

fn skip_ws_and_comments(js: &str, comment_spans: &[(usize, usize)], mut pos: usize) -> usize {
    while let Some(rest) = js.get(pos..) {
        pos = js.len().saturating_sub(rest.trim_start().len());
        if let Some(&(_, end)) = comment_spans
            .iter()
            .find(|&&(start, end)| (start..end).contains(&pos))
        {
            pos = end;
            continue;
        }
        break;
    }
    pos
}

fn mask_comments(src: &str, base_offset: usize, comment_spans: &[(usize, usize)]) -> String {
    let mut bytes = src.as_bytes().to_vec();
    let range_end = base_offset + bytes.len();
    for &(c_start, c_end) in comment_spans {
        if c_end <= base_offset || c_start >= range_end {
            continue;
        }
        let rel_start = c_start.saturating_sub(base_offset);
        let rel_end = c_end.min(range_end) - base_offset;
        if let Some(slice) = bytes.get_mut(rel_start..rel_end) {
            slice.fill(b' ');
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn find_unescaped_open_quote(inner: &str, quote: char) -> Option<usize> {
    for (idx, ch) in inner.char_indices().rev() {
        if ch != quote {
            continue;
        }
        let preceding_backslashes = inner
            .get(..idx)
            .unwrap_or_default()
            .bytes()
            .rev()
            .take_while(|&b| b == b'\\')
            .count();
        if preceding_backslashes % 2 == 0 {
            return Some(idx + ch.len_utf8());
        }
    }
    None
}

fn unescape_js_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                if chars.peek() == Some(&'{') {
                    let _ = chars.next();
                    let mut hex = String::new();
                    for hc in chars.by_ref() {
                        if hc == '}' {
                            break;
                        }
                        hex.push(hc);
                    }
                    if let Ok(code) = u32::from_str_radix(&hex, 16)
                        && let Some(decoded) = char::from_u32(code)
                    {
                        out.push(decoded);
                    }
                } else {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        if let Some(hc) = chars.next() {
                            hex.push(hc);
                        }
                    }
                    if hex.len() == 4
                        && let Ok(code) = u32::from_str_radix(&hex, 16)
                        && let Some(decoded) = char::from_u32(code)
                    {
                        out.push(decoded);
                    }
                }
            }
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

fn resolve_named_import_key(
    js: &str,
    stmt_start: usize,
    local_start: usize,
    local_name: &str,
    comment_spans: &[(usize, usize)],
) -> String {
    let clean = mask_comments(
        js.get(stmt_start..local_start).unwrap_or_default(),
        stmt_start,
        comment_spans,
    );
    let trimmed = clean.trim_end();
    let Some(before_as_raw) = trimmed.strip_suffix("as") else {
        return local_name.to_string();
    };
    let before_as = before_as_raw.trim_end();
    if let Some(quote) = before_as
        .chars()
        .next_back()
        .filter(|&c| c == '"' || c == '\'')
        && let Some(inner) = before_as.strip_suffix(quote)
        && let Some(open_end) = find_unescaped_open_quote(inner, quote)
        && let Some(quoted_key) = inner.get(open_end..)
    {
        return unescape_js_string(quoted_key);
    }
    let imported = before_as
        .rsplit_once(|ch: char| ch.is_whitespace() || ch == ',' || ch == '{')
        .map_or(before_as, |(_, name)| name)
        .trim();
    if imported.is_empty() {
        local_name.to_string()
    } else {
        imported.to_string()
    }
}

fn wrap_for_sandbox(js: &str) -> Result<String, DslError> {
    let allocator = Allocator::default();
    let parser_ret = Parser::new(&allocator, js, SourceType::mjs())
        .with_options(ParseOptions {
            build_module_record: true,
            ..ParseOptions::default()
        })
        .parse();
    if !parser_ret.diagnostics.is_empty() {
        let msgs: Vec<String> = parser_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect();
        return Err(DslError::ParseError(msgs.join("; ")));
    }

    let Some(module_record) = parser_ret.module_record.as_ref() else {
        return Err(DslError::ParseError(
            "parser did not produce module record".to_string(),
        ));
    };
    if !module_record.dynamic_imports.is_empty() {
        return Err(DslError::SandboxError(
            "dynamic import() is not permitted in pipeline".to_string(),
        ));
    }
    if !module_record.import_metas.is_empty() {
        return Err(DslError::SandboxError(
            "import.meta is not permitted in pipeline".to_string(),
        ));
    }
    for specifier in module_record.requested_modules.keys() {
        if specifier.as_str() != "@sumex/sdk" {
            return Err(DslError::SandboxError(format!(
                "unsupported module import '{}'; only '@sumex/sdk' is allowed",
                specifier.as_str()
            )));
        }
    }

    if module_record
        .indirect_export_entries
        .iter()
        .any(|e| !e.is_type && e.export_name.default_export_span().is_some())
    {
        return Err(DslError::SandboxError(
            "re-exports are not permitted in pipeline".to_string(),
        ));
    }

    let comment_spans: Vec<(usize, usize)> = parser_ret
        .program
        .comments
        .iter()
        .map(|c| (c.span.start as usize, c.span.end as usize))
        .collect();

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut has_direct_default_export = false;
    let mut named_default_local: Option<String> = None;
    for stmt in &parser_ret.program.body {
        if !stmt.is_module_declaration() {
            continue;
        }
        let mdecl = stmt.to_module_declaration();
        let stmt_span = stmt.span();
        let stmt_start = stmt_span.start as usize;
        let stmt_end = stmt_span.end as usize;

        if mdecl.is_import() {
            if mdecl.source().and_then(|s| s.value.as_str()) != Some("@sumex/sdk") {
                return Err(DslError::SandboxError(
                    "unsupported module import; only '@sumex/sdk' is allowed".to_string(),
                ));
            }
            let mut bindings = Vec::new();
            for entry in module_record
                .import_entries
                .iter()
                .filter(|e| e.statement_span == stmt_span && !e.is_type)
            {
                let local = entry.local_name.name.as_str();
                if entry.import_name.is_namespace_object() || entry.import_name.is_default() {
                    bindings.push(format!("const {local} = __SUMEX_SDK__;"));
                } else {
                    let imported = resolve_named_import_key(
                        js,
                        stmt_start,
                        entry.local_name.span.start as usize,
                        local,
                        &comment_spans,
                    );
                    if imported == "default" {
                        bindings.push(format!("const {local} = __SUMEX_SDK__;"));
                    } else {
                        let key_json = serde_json::to_string(&imported)
                            .map_err(|e| DslError::TransformError(e.to_string()))?;
                        bindings.push(format!("const {local} = __SUMEX_SDK__[{key_json}];"));
                    }
                }
            }
            edits.push((stmt_start, stmt_end, bindings.join(" ")));
            continue;
        }

        if mdecl.is_default_export() {
            let Some(entry) = module_record
                .local_export_entries
                .iter()
                .find(|e| e.export_name.is_default())
            else {
                return Err(DslError::TransformError(
                    "unable to locate default export declaration".to_string(),
                ));
            };
            let decl_start = entry.span.start as usize;
            let decl_end = entry.span.end as usize;
            edits.push((
                stmt_start,
                decl_start,
                "const __SUMEX_EXPORT__ = ".to_string(),
            ));
            if !js.get(decl_end..stmt_end).unwrap_or_default().contains(';') {
                edits.push((stmt_end, stmt_end, ";".to_string()));
            }
            has_direct_default_export = true;
            continue;
        }

        if mdecl.is_export() {
            if mdecl.source().is_some() {
                return Err(DslError::SandboxError(
                    "re-exports are not permitted in pipeline".to_string(),
                ));
            }
            if let Some(entry) = module_record.local_export_entries.iter().find(|e| {
                e.statement_span == stmt_span
                    && !e.is_type
                    && e.export_name.default_export_span().is_some()
            }) && let Some(local) = entry.local_name.name()
            {
                named_default_local = Some(local.as_str().to_string());
            }
            let after_export =
                skip_ws_and_comments(js, &comment_spans, stmt_start + "export".len());
            if js.as_bytes().get(after_export) == Some(&b'{') {
                edits.push((stmt_start, stmt_end, String::new()));
            } else {
                edits.push((stmt_start, after_export, String::new()));
            }
        }
    }

    edits.sort_by_key(|e| (e.0, e.1));
    let mut body = js.to_string();
    for (start, end, replacement) in edits.into_iter().rev() {
        body.replace_range(start..end, &replacement);
    }

    let footer = if has_direct_default_export {
        "return __serializePipelineExport(__SUMEX_EXPORT__);".to_string()
    } else if let Some(local) = named_default_local {
        format!("return __serializePipelineExport({local});")
    } else {
        "throw new Error(\"pipeline must export a default pipeline object via 'export default ...' or 'export { name as default }'\");".to_string()
    };

    Ok(format!(
        "{SDK_PRELUDE}\n(function() {{\n{body}\n{footer}\n}})()"
    ))
}

fn format_quickjs_exception(ctx: &rquickjs::Ctx<'_>) -> String {
    let exc = ctx.catch();
    if let Some(obj) = exc.as_object()
        && let Some(ex) = Exception::from_object(obj.clone())
    {
        let name = obj
            .get::<_, Option<String>>("name")
            .ok()
            .flatten()
            .unwrap_or_else(|| "Error".to_string());
        let msg = ex.message().unwrap_or_default();
        let stack = ex.stack().unwrap_or_default();
        if stack.trim().is_empty() {
            return format!("{name}: {msg}");
        }
        return format!("{name}: {msg}\n{stack}");
    }
    if let Ok(Coerced(text)) = exc.get::<Coerced<String>>() {
        return text;
    }
    format!("{exc:?}")
}

fn is_timed_out(elapsed: Duration, timeout: Duration) -> bool {
    elapsed >= timeout
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterruptReason {
    None,
    WallTimeout,
    FuelExhausted,
}

fn check_sandbox_interrupt(
    elapsed: Duration,
    timeout: Duration,
    ticks: u64,
    max_ticks: u64,
) -> InterruptReason {
    if ticks >= max_ticks {
        InterruptReason::FuelExhausted
    } else if is_timed_out(elapsed, timeout) {
        InterruptReason::WallTimeout
    } else {
        InterruptReason::None
    }
}

fn eval_in_sandbox(script: &str, timeout: Duration) -> Result<String, DslError> {
    eval_in_sandbox_with_limits(script, timeout, SANDBOX_MAX_INTERRUPT_TICKS)
}

fn eval_in_sandbox_with_limits(
    script: &str,
    timeout: Duration,
    max_ticks: u64,
) -> Result<String, DslError> {
    let runtime = Runtime::new().map_err(|e| DslError::SandboxError(e.to_string()))?;
    runtime.set_memory_limit(SANDBOX_MEMORY_LIMIT_BYTES);
    runtime.set_max_stack_size(SANDBOX_STACK_SIZE_BYTES);

    let ctx = Context::full(&runtime).map_err(|e| DslError::SandboxError(e.to_string()))?;

    let start = Instant::now();
    let ticks = Arc::new(AtomicU64::new(0));
    let reason = Arc::new(AtomicU8::new(0));
    let ticks_clone = Arc::clone(&ticks);
    let reason_clone = Arc::clone(&reason);
    runtime.set_interrupt_handler(Some(Box::new(move || {
        let tick = ticks_clone
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let code = match check_sandbox_interrupt(start.elapsed(), timeout, tick, max_ticks) {
            InterruptReason::None => 0u8,
            InterruptReason::WallTimeout => 1u8,
            InterruptReason::FuelExhausted => 2u8,
        };
        if code != 0 {
            let _ = reason_clone.compare_exchange(0, code, Ordering::Relaxed, Ordering::Relaxed);
            true
        } else {
            false
        }
    })));

    let result: Result<String, DslError> = ctx.with(|ctx| {
        ctx.eval::<String, _>(script).map_err(|e| {
            let stop_reason = reason.load(Ordering::Relaxed);
            if stop_reason == 1 {
                let _ = ctx.catch();
                DslError::SandboxError(format!("execution timed out after {:?}", timeout))
            } else if stop_reason == 2 {
                let _ = ctx.catch();
                DslError::SandboxError(format!(
                    "execution interrupted: fuel cap exceeded ({max_ticks} ticks)"
                ))
            } else if matches!(e, rquickjs::Error::Exception) {
                DslError::SandboxError(format_quickjs_exception(&ctx))
            } else {
                DslError::SandboxError(e.to_string())
            }
        })
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpiles_and_evaluates_typescript_pipeline() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            const targetCrate: string = "sumex-core";

            export default definePipeline({
                name: "demo-ci",
                steps: [
                    step("check", {
                        command: ["cargo", "check", "-p", targetCrate],
                        inputs: ["Cargo.toml", "crates/**/*.rs"],
                        resources: { vcpus: 2, memory_mb: 1024, timeout_ms: 30000 }
                    }),
                    step("test", {
                        depends_on: ["check"],
                        command: ["cargo", "test", "-p", targetCrate],
                    })
                ]
            });
        "#;

        let dag = evaluate_pipeline_ts(ts).expect("TS pipeline should evaluate");
        assert_eq!(dag.schema_version, "1.0");
        assert_eq!(dag.name, "demo-ci");
        assert_eq!(dag.steps.len(), 2);
        assert_eq!(
            dag.steps[0].command,
            vec!["cargo", "check", "-p", "sumex-core"]
        );
        assert_eq!(dag.steps[1].depends_on, vec!["check"]);
    }

    #[test]
    fn blocks_infinite_loop_via_timeout() {
        // Bounded high iteration count (> 200 ms without interrupt, < 30 s if mutated)
        // so normal runs verify timeout interruption and mutation runs finish as caught.
        let ts = r#"
            let n = 0;
            for (let i = 0; i < 20_000_000; i++) { n += i; }
            export default { name: String(n), steps: [] };
        "#;
        let err = evaluate_pipeline_ts(ts).unwrap_err();
        assert!(err.to_string().contains("timed out") || err.to_string().contains("interrupted"));
    }

    #[test]
    fn evaluates_parallel_and_eval_step_helpers() {
        let ts = r#"
            import { definePipeline, step, parallel, evalStep } from "@sumex/sdk";

            export default definePipeline({
                name: "eval-ci",
                steps: [
                    ...parallel([
                        step("a", { command: ["echo", "a"] }),
                        step("b", { command: ["echo", "b"] }),
                    ]),
                ],
                evals: [
                    evalStep("judge", {
                        depends_on: ["a", "b"],
                        rubric: "Check safety",
                        blocking: true,
                    }),
                ],
            });
        "#;

        let dag = evaluate_pipeline_ts(ts).expect("parallel and evalStep should evaluate");
        assert_eq!(dag.steps.len(), 2);
        assert_eq!(dag.steps[0].id, "a");
        assert_eq!(dag.steps[1].id, "b");
        assert_eq!(dag.evals.len(), 1);
        assert_eq!(dag.evals[0].id, "judge");
        assert!(dag.evals[0].blocking);
    }

    #[test]
    fn evaluates_interface_inputs_and_rejects_missing_depends_on() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            export default definePipeline({
                name: "interface-ci",
                steps: [
                    step("core", {
                        command: ["cargo", "test", "-p", "core"],
                        inputs: ["crates/core/**/*.rs"],
                    }),
                    step("app", {
                        depends_on: ["core"],
                        command: ["cargo", "test", "-p", "app"],
                        inputs: ["crates/app/**/*.rs"],
                        interface_inputs: ["crates/core/**/*.rs"],
                        ast_early_cutoff: { enabled: true, languages: ["rust"] },
                    }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("pipeline with interface_inputs should evaluate");
        assert_eq!(dag.steps[1].interface_inputs, vec!["crates/core/**/*.rs"]);
        assert_eq!(
            dag.upstream_interface_inputs("app"),
            vec!["crates/core/**/*.rs"]
        );

        let bad_ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "bad",
                steps: [
                    step("app", {
                        command: ["cargo", "test", "-p", "app"],
                        inputs: ["crates/app/**/*.rs"],
                        interface_inputs: ["crates/core/**/*.rs"],
                    }),
                ],
            });
        "#;
        assert!(evaluate_pipeline_ts(bad_ts).is_err());
    }

    #[test]
    fn date_is_deterministic_across_call_forms_while_preserving_explicit_timestamps() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            const dCall: string = Date();
            const dZero: number = new Date().getTime();
            const dNow: number = Date.now();
            const dExplicit: number = new Date(1700000000000).getTime();
            const dIso: string = new Date("2025-01-02T03:04:05.000Z").toISOString();
            const isDateInstance: boolean = new Date() instanceof Date;

            if (!isDateInstance) {
                throw new Error("new Date() must be instanceof Date");
            }
            if (dZero !== 0 || dNow !== 0) {
                throw new Error(`expected epoch 0, got dZero=${dZero}, dNow=${dNow}`);
            }
            if (Date.parse(dCall) !== 0) {
                throw new Error(`expected Date() to represent epoch 0, got ${dCall}`);
            }

            export default definePipeline({
                name: `${dZero}:${dNow}:${dExplicit}:${dIso}:${dCall}`,
                steps: [step("ok", { command: ["echo", "ok"] })],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("deterministic Date checks should pass");
        assert!(
            dag.name
                .starts_with("0:0:1700000000000:2025-01-02T03:04:05.000Z:")
        );
    }

    #[test]
    fn ast_esm_rewriting_handles_comments_aliases_namespaces_exports_and_templates() {
        let ts = r#"
            import * as ns from "@sumex/sdk"; // trailing comment on namespace import
            import { step as s, evalStep as es } from "@sumex/sdk"; /* block comment */

            export const sharedCmd: string[] = ["cargo", "test"];
            export function makeHelper(id: string) {
                return s(id, { command: sharedCmd });
            }
            const note = `
            import { evil } from "node:fs";
            export default { name: "template-fake", steps: [] };
            `;
            /*
            export default { name: "block-comment-fake", steps: [] };
            */
            const decoy = "not exported";
            export { decoy };

            export default ns.definePipeline({
                name: "ast-esm",
                steps: [makeHelper("unit")],
                evals: [
                    es("review", {
                        depends_on: ["unit"],
                        rubric: note,
                    }),
                ],
            });
        "#;

        let dag = evaluate_pipeline_ts(ts).expect("AST ESM transform should succeed");
        assert_eq!(dag.name, "ast-esm");
        assert_eq!(dag.steps.len(), 1);
        assert_eq!(dag.steps[0].id, "unit");
        assert_eq!(dag.steps[0].command, vec!["cargo", "test"]);
        assert_eq!(dag.evals.len(), 1);
        assert!(dag.evals[0].rubric.contains("export default"));

        // Direct JS test to guarantee `wrap_for_sandbox` itself handles trailing comments
        // and template literals even without `Codegen` normalization.
        let raw_js = concat!(
            "import { step as s } from \"@sumex/sdk\"; // trailing comment\n",
            "export const cmd = [\"echo\", \"hi\"];\n",
            "const tmpl = `\nexport default { bogus: true };\n`;\n",
            "/* export default { bogus2: true }; */\n",
            "export default definePipeline({ name: \"raw-js\", steps: [s(\"ok\", { command: cmd })] });\n",
        );
        let wrapped = wrap_for_sandbox(raw_js).expect("wrap_for_sandbox should succeed");
        let out = eval_in_sandbox(&wrapped, Duration::from_millis(200))
            .expect("wrapped JS should execute");
        let parsed: DagSpec = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.name, "raw-js");
        assert_eq!(parsed.steps[0].id, "ok");
    }

    #[test]
    fn rejects_non_sdk_imports_and_dynamic_imports() {
        let non_sdk = r#"
            import { readFileSync } from "node:fs";
            export default { name: "bad", steps: [] };
        "#;
        assert!(evaluate_pipeline_ts(non_sdk).is_err());

        let dyn_import = r#"
            const mod = import("./secret");
            export default { name: "bad", steps: [] };
        "#;
        assert!(evaluate_pipeline_ts(dyn_import).is_err());
    }

    #[test]
    fn surfaces_real_js_exception_messages_instead_of_generic_wrapper() {
        let ts_ref_err = r#"
            import { definePipeline } from "@sumex/sdk";
            const x = missingIdentifier + 1;
            export default definePipeline({ name: String(x), steps: [] });
        "#;
        let err = evaluate_pipeline_ts(ts_ref_err).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("missingIdentifier") && !msg.contains("Exception generated by"),
            "expected real JS exception message, got: {msg}"
        );

        let ts_thrown = r#"
            throw new Error("custom pipeline failure");
        "#;
        let err2 = evaluate_pipeline_ts(ts_thrown).unwrap_err();
        let msg2 = err2.to_string();
        assert!(
            msg2.contains("custom pipeline failure"),
            "expected thrown message, got: {msg2}"
        );
    }

    #[test]
    fn explicit_id_and_schema_version_cannot_be_overwritten_by_config_spread() {
        let ts = r#"
            import { definePipeline, step, evalStep } from "@sumex/sdk";

            const baseStep = step("base", { command: ["echo", "base"] });
            const baseEval = evalStep("base-eval", {
                depends_on: ["derived"],
                rubric: "Check quality",
            });
            const basePipe = { schema_version: "9.9", name: "override-attempt", steps: [] } as any;

            export default definePipeline({
                ...basePipe,
                name: "spread-safe",
                steps: [
                    step("derived", { ...baseStep, command: ["echo", "derived"] }),
                ],
                evals: [
                    evalStep("derived-eval", { ...baseEval }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("spread pipeline should evaluate");
        assert_eq!(dag.schema_version, "1.0");
        assert_eq!(dag.steps[0].id, "derived");
        assert_eq!(dag.evals[0].id, "derived-eval");
    }

    #[test]
    fn evaluates_repo_sumex_pipeline_and_parses_typescript_sdk() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let pipeline_ts = std::fs::read_to_string(manifest_dir.join("../../.sumex/pipeline.ts"))
            .expect("read repo .sumex/pipeline.ts");
        let dag = evaluate_pipeline_ts(&pipeline_ts)
            .expect("repo .sumex/pipeline.ts should transpile, evaluate, and validate");
        assert_eq!(dag.name, "sumex-self-ci");
        assert!(!dag.steps.is_empty());
        for step_id in [
            "test-e2e",
            "test-coverage",
            "fuzz-smoke",
            "test-mutation-diff",
            "test-mutation-diff-1",
            "test-mutation-diff-2",
        ] {
            let step = dag
                .steps
                .iter()
                .find(|s| s.id == step_id)
                .unwrap_or_else(|| panic!("expected step '{step_id}' in repo .sumex/pipeline.ts"));
            assert!(
                step.inputs.iter().any(|p| p == "fuzz/corpus/**/*"),
                "step '{step_id}' must include 'fuzz/corpus/**/*' in inputs for fuzz_corpus_smoke"
            );
        }
        let pages_step = dag
            .steps
            .iter()
            .find(|s| s.id == "publish-gh-pages")
            .expect("expected step 'publish-gh-pages' in repo .sumex/pipeline.ts");
        assert_eq!(pages_step.isolation, sumex_core::IsolationTier::Warm);

        let test_unit = dag
            .steps
            .iter()
            .find(|s| s.id == "test-unit")
            .expect("expected step 'test-unit' in repo .sumex/pipeline.ts");
        assert!(
            test_unit.inputs.iter().any(|p| p == ".sumex/pipeline.ts"),
            "test-unit must include '.sumex/pipeline.ts' in inputs"
        );
        assert!(
            !test_unit.flakiness.retry_on_fail,
            "test-unit must not silently mask flakes with retry_on_fail"
        );
        let wasm_grammars = dag
            .steps
            .iter()
            .find(|s| s.id == "check-wasm-grammars")
            .expect("expected step 'check-wasm-grammars' in repo .sumex/pipeline.ts");
        assert_eq!(wasm_grammars.stage, sumex_core::Stage::PrePr);
        assert_eq!(wasm_grammars.depends_on, vec!["check".to_string()]);
        assert!(
            wasm_grammars.command.iter().any(|a| a == "wasm-grammars"),
            "check-wasm-grammars must enable the wasm-grammars feature"
        );
        let verify_install = dag
            .steps
            .iter()
            .find(|s| s.id == "verify-install")
            .expect("expected step 'verify-install' in repo .sumex/pipeline.ts");
        assert_eq!(verify_install.stage, sumex_core::Stage::PrePr);
        assert!(
            verify_install.command.iter().any(|a| a == "--fast"),
            "verify-install must use --fast on pre_pr"
        );
        let verify_install_full = dag
            .steps
            .iter()
            .find(|s| s.id == "verify-install-full")
            .expect("expected step 'verify-install-full' in repo .sumex/pipeline.ts");
        assert_eq!(verify_install_full.stage, sumex_core::Stage::PostMerge);
        let dsl_mutants = dag
            .steps
            .iter()
            .find(|s| s.id == "test-mutation-dsl")
            .expect("expected step 'test-mutation-dsl' in repo .sumex/pipeline.ts");
        assert!(
            !dsl_mutants.inputs.iter().any(|p| p == ".sumex/pipeline.ts"),
            "test-mutation-dsl must not include '.sumex/pipeline.ts' in inputs"
        );
        assert!(
            !dsl_mutants
                .interface_inputs
                .iter()
                .any(|p| p == ".sumex/pipeline.ts"),
            "test-mutation-dsl must not include '.sumex/pipeline.ts' in interface_inputs"
        );
        let test_cov = dag
            .steps
            .iter()
            .find(|s| s.id == "test-coverage")
            .expect("expected step 'test-coverage' in repo .sumex/pipeline.ts");
        assert!(
            test_cov
                .outputs
                .iter()
                .any(|o| o == ".sumex-coverage/lcov.info"),
            "test-coverage must declare '.sumex-coverage/lcov.info' in outputs"
        );
        assert!(
            test_cov
                .command
                .windows(2)
                .any(|w| w[0] == "--lcov-out" && w[1] == ".sumex-coverage/lcov.info"),
            "test-coverage must pass '--lcov-out .sumex-coverage/lcov.info'"
        );
        let security_globs = [
            "crates/sumex-diff/src/**/*.rs",
            "crates/sumex-policy/src/**/*.rs",
            "crates/sumex-dsl/src/**/*.rs",
            "crates/sumex-runner/src/sandbox/**/*.rs",
            "crates/sumex-server/src/engine/auth.rs",
            "crates/sumex-server/src/config.rs",
            "crates/sumex-server/src/mcp.rs",
            "crates/sumex-server/src/mcp/compiler_cache.rs",
            "crates/sumex-server/src/tls.rs",
            "crates/sumex-server/src/provenance.rs",
            "crates/sumex-server/src/github/auth.rs",
            "crates/sumex-server/src/cluster/k8s_sandbox/token.rs",
            "crates/sumex-runner/src/env.rs",
            "crates/sumex-core/src/patch/**/*.rs",
        ];
        for (idx, diff_id) in [
            "test-mutation-diff",
            "test-mutation-diff-1",
            "test-mutation-diff-2",
        ]
        .iter()
        .enumerate()
        {
            let diff_step = dag
                .steps
                .iter()
                .find(|s| s.id == *diff_id)
                .unwrap_or_else(|| panic!("expected step '{diff_id}' in repo .sumex/pipeline.ts"));
            assert_eq!(diff_step.stage, sumex_core::Stage::PrePr);
            assert!(diff_step.blocking, "step '{diff_id}' must be blocking");
            assert!(
                !diff_step.on_demand,
                "step '{diff_id}' must run automatically on pre_pr"
            );
            assert_eq!(
                diff_step.depends_on,
                vec!["test-unit".to_string(), "test-coverage".to_string()],
                "step '{diff_id}' must depend on test-unit and test-coverage"
            );
            assert!(
                diff_step
                    .inputs
                    .iter()
                    .any(|p| p == ".sumex-coverage/lcov.info"),
                "step '{diff_id}' must include '.sumex-coverage/lcov.info' in inputs"
            );
            assert!(
                !diff_step.command.iter().any(|arg| arg == "-p"),
                "step '{diff_id}' must keep workspace mode without '-p' crate filters"
            );
            assert!(
                diff_step
                    .command
                    .windows(2)
                    .any(|w| w[0] == "--coverage" && w[1] == ".sumex-coverage/lcov.info"),
                "step '{diff_id}' must pass '--coverage .sumex-coverage/lcov.info'"
            );
            for glob in security_globs {
                assert!(
                    diff_step
                        .command
                        .windows(2)
                        .any(|w| w[0] == "--file" && w[1] == glob),
                    "step '{diff_id}' must pass '--file {glob}'"
                );
            }
            let expected_shard = format!("{idx}/3");
            assert!(
                diff_step
                    .command
                    .windows(2)
                    .any(|w| w[0] == "--shard" && w[1] == expected_shard),
                "step '{diff_id}' must pass '--shard {expected_shard}'"
            );
            assert!(
                diff_step
                    .command
                    .iter()
                    .any(|arg| arg == "--cargo-test-arg=--lib"),
                "step '{diff_id}' must pass '--cargo-test-arg=--lib'"
            );
            assert!(
                diff_step
                    .command
                    .iter()
                    .any(|arg| arg == "--cargo-test-arg=--bins"),
                "step '{diff_id}' must pass '--cargo-test-arg=--bins'"
            );
        }
        for removed_id in [
            "test-mutation-diff-3",
            "test-mutation-diff-4",
            "test-mutation-diff-5",
        ] {
            assert!(
                !dag.steps.iter().any(|s| s.id == removed_id),
                "routine pre_pr shard '{removed_id}' should be removed under 3-shard security-first gating"
            );
        }
        for (idx, full_id) in [
            "test-mutation-diff-full-0",
            "test-mutation-diff-full-1",
            "test-mutation-diff-full-2",
        ]
        .iter()
        .enumerate()
        {
            let full_step = dag
                .steps
                .iter()
                .find(|s| s.id == *full_id)
                .unwrap_or_else(|| panic!("expected step '{full_id}' in repo .sumex/pipeline.ts"));
            assert_eq!(full_step.stage, sumex_core::Stage::PrePr);
            assert!(full_step.on_demand, "step '{full_id}' must be on_demand");
            assert_eq!(
                full_step.depends_on,
                vec!["test-unit".to_string(), "test-coverage".to_string()]
            );
            assert!(
                full_step
                    .inputs
                    .iter()
                    .any(|p| p == ".sumex-coverage/lcov.info")
            );
            assert!(full_step.inputs.iter().any(|p| p == "fuzz/corpus/**/*"));
            assert!(
                !full_step
                    .command
                    .iter()
                    .any(|a| a == "-p" || a == "-f" || a == "--file"),
                "on-demand step '{full_id}' must cover the full workspace without '-p' or '--file' filters"
            );
            let expected_shard = format!("{idx}/3");
            assert!(
                full_step
                    .command
                    .windows(2)
                    .any(|w| w[0] == "--shard" && w[1] == expected_shard)
            );
        }
        let full_agg = dag
            .steps
            .iter()
            .find(|s| s.id == "test-mutation-diff-full")
            .expect("expected step 'test-mutation-diff-full'");
        assert_eq!(full_agg.stage, sumex_core::Stage::PrePr);
        assert!(full_agg.on_demand);
        assert_eq!(
            full_agg.depends_on,
            vec![
                "test-mutation-diff-full-0".to_string(),
                "test-mutation-diff-full-1".to_string(),
                "test-mutation-diff-full-2".to_string(),
            ]
        );
        for sweep_id in [
            "test-mutation-diff-crate",
            "test-mutation",
            "test-mutation-core-0",
            "test-mutation-core-3",
            "test-mutation-runner-sandbox",
            "test-mutation-runner-seed",
            "test-mutation-runner-exec",
            "test-mutation-server-github-0",
            "test-mutation-dsl",
            "test-mutation-runner-env",
            "test-mutation-policy-1",
            "test-mutation-core-1",
            "test-mutation-core-4",
            "test-mutation-distill-parsers",
            "test-mutation-distill-sarif",
            "test-mutation-server-github-1",
            "test-mutation-distill-core",
            "test-mutation-policy-2",
            "test-mutation-core-2",
            "test-mutation-core-5",
            "test-mutation-server-engine",
            "test-mutation-server-cluster",
            "test-mutation-server-github-2",
            "test-mutation-distill-polyglot",
            "test-mutation-cli-import-gha-0",
            "test-mutation-cli-import-gha-1",
            "test-mutation-runner-firecracker-0",
            "test-mutation-runner-firecracker-1",
            "test-mutation-runner-sccache-0",
            "test-mutation-runner-sccache-1",
            "test-mutation-server-runner-0",
            "test-mutation-server-runner-1",
            "test-mutation-server-k8s-sandbox-0",
            "test-mutation-server-k8s-sandbox-1",
        ] {
            let sweep_step = dag
                .steps
                .iter()
                .find(|s| s.id == sweep_id)
                .unwrap_or_else(|| panic!("expected step '{sweep_id}' in repo .sumex/pipeline.ts"));
            assert_eq!(sweep_step.stage, sumex_core::Stage::Scheduled);
            assert_eq!(
                sweep_step.schedule,
                Some(sumex_core::ScheduleSpec {
                    cron: Some("0 3 * * *".to_string()),
                    interval_secs: None,
                })
            );
            assert_eq!(sweep_step.cache_policy, sumex_core::CachePolicy::ReadWrite);
            assert_eq!(sweep_step.isolation, sumex_core::IsolationTier::Warm);
            assert_eq!(
                sweep_step.concurrency_group.as_deref(),
                Some("mutation"),
                "step '{sweep_id}' must share the mutation concurrency_group"
            );
            assert_eq!(
                sweep_step.depends_on,
                vec!["test-unit".to_string()],
                "step '{sweep_id}' must depend directly on test-unit for dynamic ready-queue scheduling"
            );
        }
        for (step_id, expected_files, expected_shard) in [
            (
                "test-mutation-runner-exec",
                vec![
                    "crates/sumex-runner/src/overlay.rs",
                    "crates/sumex-runner/src/process.rs",
                ],
                None,
            ),
            (
                "test-mutation-distill-sarif",
                vec!["crates/sumex-distill/src/sarif.rs"],
                None,
            ),
            (
                "test-mutation-server-cluster",
                vec!["crates/sumex-server/src/cluster/endpoint.rs"],
                None,
            ),
            (
                "test-mutation-server-github-0",
                vec!["crates/sumex-server/src/github/api.rs"],
                Some("0/3"),
            ),
            (
                "test-mutation-server-github-1",
                vec!["crates/sumex-server/src/github/api.rs"],
                Some("1/3"),
            ),
            (
                "test-mutation-server-github-2",
                vec!["crates/sumex-server/src/github/api.rs"],
                Some("2/3"),
            ),
            (
                "test-mutation-distill-polyglot",
                vec![
                    "crates/sumex-distill/src/jest.rs",
                    "crates/sumex-distill/src/pytest.rs",
                    "crates/sumex-distill/src/go.rs",
                ],
                None,
            ),
            (
                "test-mutation-cli-import-gha-0",
                vec!["crates/sumex-cli/src/import_gha.rs"],
                Some("0/2"),
            ),
            (
                "test-mutation-cli-import-gha-1",
                vec!["crates/sumex-cli/src/import_gha.rs"],
                Some("1/2"),
            ),
            (
                "test-mutation-runner-firecracker-0",
                vec![
                    "crates/sumex-runner/src/firecracker/api.rs",
                    "crates/sumex-runner/src/firecracker/framing.rs",
                    "crates/sumex-runner/src/firecracker/guards.rs",
                ],
                Some("0/2"),
            ),
            (
                "test-mutation-runner-firecracker-1",
                vec![
                    "crates/sumex-runner/src/firecracker/api.rs",
                    "crates/sumex-runner/src/firecracker/framing.rs",
                    "crates/sumex-runner/src/firecracker/guards.rs",
                ],
                Some("1/2"),
            ),
            (
                "test-mutation-runner-sccache-0",
                vec!["crates/sumex-runner/src/sccache.rs"],
                Some("0/2"),
            ),
            (
                "test-mutation-runner-sccache-1",
                vec!["crates/sumex-runner/src/sccache.rs"],
                Some("1/2"),
            ),
            (
                "test-mutation-server-runner-0",
                vec![
                    "crates/sumex-server/src/engine/runner/helpers.rs",
                    "crates/sumex-server/src/engine/runner/gate.rs",
                ],
                Some("0/2"),
            ),
            (
                "test-mutation-server-runner-1",
                vec![
                    "crates/sumex-server/src/engine/runner/helpers.rs",
                    "crates/sumex-server/src/engine/runner/gate.rs",
                ],
                Some("1/2"),
            ),
            (
                "test-mutation-server-k8s-sandbox-0",
                vec![
                    "crates/sumex-server/src/cluster/k8s_sandbox/diagnostics.rs",
                    "crates/sumex-server/src/cluster/k8s_sandbox/token.rs",
                    "crates/sumex-server/src/cluster/k8s_sandbox/claim_api.rs",
                ],
                Some("0/2"),
            ),
            (
                "test-mutation-server-k8s-sandbox-1",
                vec![
                    "crates/sumex-server/src/cluster/k8s_sandbox/diagnostics.rs",
                    "crates/sumex-server/src/cluster/k8s_sandbox/token.rs",
                    "crates/sumex-server/src/cluster/k8s_sandbox/claim_api.rs",
                ],
                Some("1/2"),
            ),
        ] {
            let sweep_step = dag
                .steps
                .iter()
                .find(|s| s.id == step_id)
                .unwrap_or_else(|| panic!("expected step '{step_id}' in repo .sumex/pipeline.ts"));
            let files: Vec<&str> = sweep_step
                .command
                .windows(2)
                .filter(|w| w[0] == "-f")
                .map(|w| w[1].as_str())
                .collect();
            assert_eq!(files, expected_files, "unexpected -f files for '{step_id}'");
            let shard = sweep_step
                .command
                .windows(2)
                .find(|w| w[0] == "--shard")
                .map(|w| w[1].as_str());
            assert_eq!(shard, expected_shard, "unexpected --shard for '{step_id}'");
        }

        let sdk_ts =
            std::fs::read_to_string(manifest_dir.join("../../sdks/typescript/src/index.ts"))
                .expect("read sdks/typescript/src/index.ts");
        let sdk_js = transpile_ts_to_js(&sdk_ts)
            .expect("sdks/typescript/src/index.ts should transpile cleanly with oxc");
        assert!(sdk_js.contains("definePipeline"));

        // Verify the transpiled `@sumex/sdk` TypeScript implementation itself prevents
        // spread overrides when evaluated in QuickJS.
        let sdk_check = format!(
            "{sdk_js}\nconst __b = step(\"old\", {{ command: [\"echo\", \"1\"] }});\n\
             const __d = step(\"new\", {{ ...__b, command: [\"echo\", \"2\"] }});\n\
             const __e = evalStep(\"e-new\", {{ ...evalStep(\"e-old\", {{ depends_on: [\"new\"], rubric: \"r\" }}) }});\n\
             export default definePipeline({{ schema_version: \"9.9\", name: \"sdk-check\", steps: parallel([__d]), evals: [__e] }});\n"
        );
        let wrapped = wrap_for_sandbox(&sdk_check).expect("SDK + check should wrap");
        let json_out = eval_in_sandbox(&wrapped, Duration::from_millis(200))
            .expect("SDK + check should evaluate");
        let sdk_dag: DagSpec = serde_json::from_str(&json_out).unwrap();
        assert_eq!(sdk_dag.schema_version, "1.0");
        assert_eq!(sdk_dag.steps[0].id, "new");
        assert_eq!(sdk_dag.evals[0].id, "e-new");
    }

    #[test]
    fn date_two_arg_constructor_and_string_throw_and_reexport_rejection() {
        let ts = r#"
            import "@sumex/sdk";
            import sdk, { evalStep as es } from "@sumex/sdk";
            const utcMillis = new Date(2025, 0, 2, 3, 4, 5).toISOString();
            if (utcMillis !== "2025-01-02T03:04:05.000Z") {
                throw "unexpected UTC date: " + utcMillis;
            }
            export default sdk.definePipeline({
                name: utcMillis,
                steps: [sdk.step("s1", { command: ["echo", "ok"] })],
                evals: [es("e1", { depends_on: ["s1"], rubric: "ok" })],
            });
        "#;
        let dag =
            evaluate_pipeline_ts(ts).expect("default + named import and Date UTC should pass");
        assert_eq!(dag.name, "2025-01-02T03:04:05.000Z");

        let throw_str = r#"throw "direct string failure";"#;
        let err = evaluate_pipeline_ts(throw_str).unwrap_err();
        assert!(err.to_string().contains("direct string failure"));

        let reexport = r#"export * from "@sumex/sdk";"#;
        assert!(evaluate_pipeline_ts(reexport).is_err());

        let import_meta = r#"
            const u = import.meta.url;
            export default { name: u, steps: [] };
        "#;
        assert!(evaluate_pipeline_ts(import_meta).is_err());
    }

    #[test]
    fn issue_73_parses_multi_command_and_static_env_and_rejects_invalid_configs() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            export default definePipeline({
                name: "multi-env-ci",
                steps: [
                    step("checks", {
                        commands: [
                            ["cargo", "fmt", "--all", "--", "--check"],
                            ["cargo", "test", "--lib"],
                        ],
                        env: {
                            RUST_BACKTRACE: "1",
                            CARGO_TERM_COLOR: "always",
                        },
                    }),
                    step("legacy", {
                        depends_on: ["checks"],
                        command: ["echo", "done"],
                    }),
                ],
            });
        "#;

        let dag =
            evaluate_pipeline_ts(ts).expect("multi-command & static env pipeline should pass");
        assert_eq!(dag.steps.len(), 2);
        assert!(dag.steps[0].command.is_empty());
        assert_eq!(
            dag.steps[0].commands,
            vec![
                vec!["cargo", "fmt", "--all", "--", "--check"],
                vec!["cargo", "test", "--lib"],
            ]
        );
        assert_eq!(
            dag.steps[0].env.get("RUST_BACKTRACE").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            dag.steps[0].env.get("CARGO_TERM_COLOR").map(String::as_str),
            Some("always")
        );
        assert!(dag.steps[1].commands.is_empty());
        assert!(dag.steps[1].env.is_empty());
        assert_eq!(dag.steps[1].command, vec!["echo", "done"]);

        for invalid_ts in [
            // Both command and commands set
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { command: ["true"], commands: [["false"]] })],
                });
            "#,
            // Neither command nor commands set
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", {})],
                });
            "#,
            // Empty inner subcommand
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { commands: [["true"], []] })],
                });
            "#,
            // Blank argv[0] in commands
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { commands: [["   "]] })],
                });
            "#,
            // Invalid env key containing '='
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { command: ["true"], env: { "A=B": "1" } })],
                });
            "#,
            // Non-string env value
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { command: ["true"], env: { PORT: 8080 as any } })],
                });
            "#,
        ] {
            assert!(
                evaluate_pipeline_ts(invalid_ts).is_err(),
                "expected DSL rejection for: {invalid_ts}"
            );
        }
    }

    #[test]
    fn issue_164_locks_date_constructor_stubs_performance_and_rejects_lone_surrogate_imports() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            const ctorNow = (new Date()).constructor.now();
            const DateCtor = (new Date()).constructor;
            const ctorInst = new DateCtor().getTime();
            const protoCtorMatch = Date.prototype.constructor === Date;
            const perfNow = performance.now();
            const perfOrigin = performance.timeOrigin;
            const perfFrozen = Object.isFrozen(performance);
            try {
                (performance as any).now = () => 999;
                (globalThis as any).performance = { now: () => 999, timeOrigin: 999 };
            } catch (_) {}
            const perfStillZero = performance.now() === 0 && performance.timeOrigin === 0;
            if (ctorNow !== 0 || ctorInst !== 0 || !protoCtorMatch) {
                throw new Error(`non-deterministic Date constructor: ${ctorNow}:${ctorInst}:${protoCtorMatch}`);
            }
            if (perfNow !== 0 || perfOrigin !== 0 || !perfFrozen || !perfStillZero) {
                throw new Error(`non-deterministic performance: now=${perfNow}, origin=${perfOrigin}`);
            }
            export default definePipeline({
                name: `${ctorNow}:${ctorInst}:${perfNow}:${perfOrigin}`,
                steps: [step("ok", { command: ["echo", "ok"] })],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("locked Date ctor & performance should pass");
        assert_eq!(dag.name, "0:0:0:0");

        for surrogate_import in [
            "import \"\\uD800\";\nexport default { name: \"bad\", steps: [] };\n",
            "import { step } from \"\\uD800\";\nexport default { name: \"bad\", steps: [step(\"s\", { command: [\"true\"] })] };\n",
            "import sdk from \"\\uDC00\";\nexport default sdk.definePipeline({ name: \"bad\", steps: [] });\n",
        ] {
            let err_js = wrap_for_sandbox(surrogate_import).unwrap_err();
            assert!(
                matches!(err_js, DslError::SandboxError(_)),
                "expected SandboxError for surrogate JS import, got: {err_js:?}"
            );
            if !surrogate_import.starts_with("import \"") {
                let err_ts = evaluate_pipeline_ts(surrogate_import).unwrap_err();
                assert!(
                    matches!(err_ts, DslError::SandboxError(_)),
                    "expected SandboxError for surrogate TS import, got: {err_ts:?}"
                );
            }
        }
    }

    #[test]
    fn issue_206_enforces_source_size_memory_stack_timeout_and_utc_determinism() {
        // Source byte cap
        let prefix = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({ name: "cap", steps: [step("ok", { command: ["true"] })] });
// "#;
        let exact_ts = format!(
            "{prefix}{}",
            "a".repeat(MAX_PIPELINE_TS_BYTES - prefix.len())
        );
        assert_eq!(exact_ts.len(), MAX_PIPELINE_TS_BYTES);
        assert!(evaluate_pipeline_ts(&exact_ts).is_ok());

        let too_big = format!("{exact_ts}x");
        let err = evaluate_pipeline_ts(&too_big).unwrap_err();
        assert!(matches!(err, DslError::SandboxError(ref m) if m.contains("exceeds maximum")));

        // Frozen Math.random, locked Date, and UTC-pinned string methods
        let det_ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            try { (Math as any).random = () => 0.5; } catch (_) {}
            try { (globalThis as any).Date = () => 123; } catch (_) {}
            const d = new Date(0);
            if (Math.random() !== 0 || Date.now() !== 0) {
                throw new Error("Math.random or Date was mutable");
            }
            if (d.getTimezoneOffset() !== 0 || d.toString() !== d.toUTCString()) {
                throw new Error(`non-UTC Date output: ${d.getTimezoneOffset()} / ${d.toString()}`);
            }
            export default definePipeline({
                name: `${d.toDateString()}|${d.toTimeString()}`,
                steps: [step("ok", { command: ["true"] })],
            });
        "#;
        let dag = evaluate_pipeline_ts(det_ts).expect("UTC/frozen globals should pass");
        assert_eq!(
            dag.name,
            "Thu, 01 Jan 1970|00:00:00 GMT+0000 (Coordinated Universal Time)"
        );

        // Timeout boundary helper
        assert!(!is_timed_out(
            Duration::from_millis(199),
            Duration::from_millis(200)
        ));
        assert!(is_timed_out(
            Duration::from_millis(200),
            Duration::from_millis(200)
        ));
        assert!(is_timed_out(
            Duration::from_millis(201),
            Duration::from_millis(200)
        ));

        // Memory limit pinned from both below (4 MiB OK) and above (20 MiB fails)
        let ok_mem = r#"
            import { definePipeline, step } from "@sumex/sdk";
            const buf = "a".repeat(4 * 1024 * 1024);
            export default definePipeline({
                name: `mem-${buf.length}`,
                steps: [step("ok", { command: ["true"] })],
            });
        "#;
        assert_eq!(evaluate_pipeline_ts(ok_mem).unwrap().name, "mem-4194304");

        let over_mem = r#"
            import { definePipeline, step } from "@sumex/sdk";
            const buf = "x".repeat(20 * 1024 * 1024);
            export default definePipeline({
                name: `mem-${buf.length}`,
                steps: [step("ok", { command: ["true"] })],
            });
        "#;
        let mem_err = evaluate_pipeline_ts(over_mem).unwrap_err();
        assert!(
            matches!(mem_err, DslError::SandboxError(_)),
            "expected memory SandboxError, got: {mem_err:?}"
        );

        // Stack limit pinned from both below (depth 100 OK) and above (unbounded fails)
        let ok_stack = r#"
            import { definePipeline, step } from "@sumex/sdk";
            function down(n: number): number { return n === 0 ? 0 : down(n - 1) + 1; }
            export default definePipeline({
                name: `stk-${down(100)}`,
                steps: [step("ok", { command: ["true"] })],
            });
        "#;
        assert_eq!(evaluate_pipeline_ts(ok_stack).unwrap().name, "stk-100");

        let over_stack = r#"
            function boom(): number { return boom() + 1; }
            export default { name: String(boom()), steps: [] };
        "#;
        let stack_err = evaluate_pipeline_ts(over_stack).unwrap_err();
        assert!(
            matches!(stack_err, DslError::SandboxError(_)),
            "expected stack SandboxError, got: {stack_err:?}"
        );
    }

    #[test]
    fn issue_206_covers_comments_masking_import_keys_reexports_and_default_semicolons() {
        // Direct mask_comments boundary coverage with base_offset > 0
        let masked = mask_comments(
            "0123456789",
            10,
            &[(2, 8), (8, 12), (14, 16), (18, 25), (20, 22), (25, 30)],
        );
        assert_eq!(masked, "  23  67  ");

        // Direct skip_ws_and_comments coverage
        let s = "/*a*/   /*b*/x";
        assert_eq!(skip_ws_and_comments(s, &[(0, 5), (8, 13)], 0), 13);
        assert_eq!(skip_ws_and_comments(s, &[(0, 5), (8, 13)], 5), 13);
        assert_eq!(skip_ws_and_comments(s, &[(0, 5), (8, 13)], 13), 13);

        // Indirect & namespace re-exports rejected (`export { step } from ...`, `export * as ns from ...`)
        for reexport in [
            r#"export { step } from "@sumex/sdk";"#,
            r#"export * as ns from "@sumex/sdk";"#,
        ] {
            assert!(
                matches!(
                    evaluate_pipeline_ts(reexport),
                    Err(DslError::SandboxError(_))
                ),
                "expected re-export rejection for: {reexport}"
            );
        }

        // Escaped quoted import keys (single/double quotes, \uXXXX, \u{...}) & compact separators
        let escaped_imports = concat!(
            "import { /*a*/ \"st\\u0065p\" /*b*/ as /*c*/ s, 'define\\u{50}ipeline' as dp } from \"@sumex/sdk\";\n",
            "import {step as s2,evalStep as es2} from \"@sumex/sdk\";\n",
            "export /* c1 */ /* c2 */ const cmd = [\"true\"];\n",
            "/* lead */ export const label = \"ok\";\n",
            "export default dp({ name: label, steps: [s(\"a\", { command: cmd }), s2(\"b\", { command: cmd })], evals: [es2(\"e\", { depends_on: [\"a\"], rubric: \"r\" })] })\n",
        );
        let wrapped_no_semi =
            wrap_for_sandbox(escaped_imports).expect("wrap without trailing semi");
        assert!(
            wrapped_no_semi.contains("}) ;\n") || wrapped_no_semi.contains("});\n"),
            "expected semicolon inserted after default export: {wrapped_no_semi}"
        );
        let json_out = eval_in_sandbox(&wrapped_no_semi, Duration::from_millis(200))
            .expect("escaped import keys should execute");
        let dag: DagSpec = serde_json::from_str(&json_out).unwrap();
        assert_eq!(dag.steps.len(), 2);
        assert_eq!(dag.evals.len(), 1);

        // Trailing semicolon must not be doubled
        let with_semi = concat!(
            "import { definePipeline, step } from \"@sumex/sdk\";\n",
            "export default definePipeline({ name: \"semi\", steps: [step(\"a\", { command: [\"true\"] })] });\n",
        );
        let wrapped_semi = wrap_for_sandbox(with_semi).expect("wrap with trailing semi");
        assert!(
            !wrapped_semi.contains("});;"),
            "must not double trailing semicolon: {wrapped_semi}"
        );
        // Multiple named imports verifying unescaped_js_string & single/double quote matching
        assert_eq!(
            unescape_js_string(r#"a\"b\'c\\d\ne\rf\t\u0065\u{50}\x"#),
            "a\"b'c\\d\ne\rf\tePx"
        );
        let key_dq = r#"import { "st\"ep" as s } from "@sumex/sdk";"#;
        let idx_dq = key_dq.find(" as s").unwrap() + " as ".len();
        assert_eq!(
            resolve_named_import_key(key_dq, 0, idx_dq, "s", &[]),
            "st\"ep"
        );
        let key_sq = r#"import { 'st\'ep' as s } from "@sumex/sdk";"#;
        let idx_sq = key_sq.find(" as s").unwrap() + " as ".len();
        assert_eq!(
            resolve_named_import_key(key_sq, 0, idx_sq, "s", &[]),
            "st'ep"
        );
        let key_brace = r#"import {step as s} from "@sumex/sdk";"#;
        let idx_b = key_brace.find(" as s").unwrap() + " as ".len();
        assert_eq!(
            resolve_named_import_key(key_brace, 0, idx_b, "s", &[]),
            "step"
        );
        let key_comma = r#"import { definePipeline,step as s } from "@sumex/sdk";"#;
        let idx_c = key_comma.find(" as s").unwrap() + " as ".len();
        assert_eq!(
            resolve_named_import_key(key_comma, 0, idx_c, "s", &[]),
            "step"
        );
        let key_plain = r#"import { step } from "@sumex/sdk";"#;
        let idx_p = key_plain.find("step").unwrap();
        assert_eq!(
            resolve_named_import_key(key_plain, 0, idx_p, "step", &[]),
            "step"
        );
    }

    #[test]
    fn issue_226_validates_concurrency_group_and_limits_in_sandbox() {
        let len_64 = "c".repeat(64);
        let len_65 = "c".repeat(65);
        let valid_ts = format!(
            r#"
            import {{ definePipeline, step }} from "@sumex/sdk";
            export default definePipeline({{
                name: "cg-valid",
                concurrency_limits: {{ mutation: 2, "{len_64}": 64, fuzz: 1 }},
                steps: [step("m", {{ command: ["true"], concurrency_group: "mutation" }})],
            }});
            "#
        );
        let dag = evaluate_pipeline_ts(&valid_ts).unwrap();
        assert_eq!(dag.concurrency_limits.get("mutation"), Some(&2));
        assert_eq!(dag.concurrency_limits.get(&len_64), Some(&64));
        assert_eq!(dag.concurrency_limits.get("fuzz"), Some(&1));
        assert_eq!(dag.steps[0].concurrency_group.as_deref(), Some("mutation"));

        for bad_group in ["", "   ", ".", "..", "a/b", "a b", &len_65] {
            let src = format!(
                r#"
                import {{ definePipeline, step }} from "@sumex/sdk";
                export default definePipeline({{
                    name: "cg-bad",
                    steps: [step("m", {{ command: ["true"], concurrency_group: "{bad_group}" }})],
                }});
                "#
            );
            assert!(
                matches!(evaluate_pipeline_ts(&src), Err(DslError::SandboxError(_))),
                "expected SandboxError for group={bad_group:?}"
            );
        }

        for bad_limits_expr in [
            "[]",
            "null",
            "\"bad\"",
            "{ \"mutation\": 0 }",
            "{ \"mutation\": 65 }",
            "{ \"mutation\": 1.5 }",
            "{ \"mutation\": \"2\" }",
            "{ \"../x\": 2 }",
        ] {
            let src = format!(
                r#"
                import {{ definePipeline, step }} from "@sumex/sdk";
                export default definePipeline({{
                    name: "cg-bad-limits",
                    concurrency_limits: {bad_limits_expr},
                    steps: [step("m", {{ command: ["true"] }})],
                }});
                "#
            );
            assert!(
                matches!(evaluate_pipeline_ts(&src), Err(DslError::SandboxError(_))),
                "expected SandboxError for limits={bad_limits_expr}"
            );
        }

        let bad_type_group = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "cg-bad-type",
                steps: [step("m", { command: ["true"], concurrency_group: 123 as any })],
            });
        "#;
        assert!(matches!(
            evaluate_pipeline_ts(bad_type_group),
            Err(DslError::SandboxError(_))
        ));
    }

    #[test]
    fn validates_declarative_step_services_in_ts_sandbox() {
        let valid = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "svc-ok",
                steps: [step("it", {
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
                            name: "pg",
                            kind: "postgres",
                            snapshot_dir: "fixtures/pg",
                            branch_hook: {
                                provider: "neon",
                                project_id: "proj_1",
                                api_base_url: "http://[::1]:8080/api/v2",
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
                                storage_size: "512Mi",
                            },
                        },
                    ],
                })],
            });
        "#;
        let dag = evaluate_pipeline_ts(valid).unwrap();
        assert_eq!(dag.steps[0].services.len(), 3);
        assert_eq!(dag.steps[0].services[0].name, "api-mock");
        assert!(dag.steps[0].services[0].verify_requests);

        for invalid_services_expr in [
            "\"not-array\"",
            "[null]",
            "[{ name: \"___\", kind: \"redis\" }]",
            "[{ name: \"a\", kind: \"redis\" }, { name: \"a\", kind: \"molock\" }]",
            "[{ name: \"a\", kind: \"mysql\" }]",
            "[{ name: \"a\", kind: \"molock\", command: [\"   \"] }]",
            "[{ name: \"a\", kind: \"molock\", config_path: \"../escape\" }]",
            "[{ name: \"a\", kind: \"postgres\", snapshot_dir: \"/abs\" }]",
            "[{ name: \"a\", kind: \"molock\", readiness_path: \"no-slash\" }]",
            "[{ name: \"a\", kind: \"redis\", startup_timeout_ms: 50 }]",
            "[{ name: \"a\", kind: \"postgres\", session_isolation: true }]",
            "[{ name: \"a\", kind: \"postgres\", verify_requests: true }]",
            "[{ name: \"a\", kind: \"postgres\", branch_hook: { provider: \"neon\", project_id: \"p\", api_base_url: \"http://evil.example\" } }]",
            "[{ name: \"a\", kind: \"postgres\", branch_hook: { provider: \"k8s_volume_snapshot\", snapshot_class: \"BAD\", source_snapshot: \"s\" } }]",
            "[{ name: \"a\", kind: \"postgres\", branch_hook: { provider: \"other\" } }]",
            "[{ name: \"s0\", kind: \"redis\" }, { name: \"s1\", kind: \"redis\" }, { name: \"s2\", kind: \"redis\" }, { name: \"s3\", kind: \"redis\" }, { name: \"s4\", kind: \"redis\" }, { name: \"s5\", kind: \"redis\" }, { name: \"s6\", kind: \"redis\" }, { name: \"s7\", kind: \"redis\" }, { name: \"s8\", kind: \"redis\" }]",
        ] {
            let src = format!(
                r#"
                import {{ definePipeline, step }} from "@sumex/sdk";
                export default definePipeline({{
                    name: "svc-bad",
                    steps: [step("it", {{ command: ["true"], services: {invalid_services_expr} }})],
                }});
                "#
            );
            assert!(
                matches!(evaluate_pipeline_ts(&src), Err(DslError::SandboxError(_))),
                "expected SandboxError for services={invalid_services_expr}"
            );
        }
    }

    #[test]
    fn wave_c2_sandbox_fuel_cap_and_post_context_timer() {
        assert_eq!(
            check_sandbox_interrupt(Duration::from_millis(10), Duration::from_millis(200), 9, 10),
            InterruptReason::None
        );
        assert_eq!(
            check_sandbox_interrupt(
                Duration::from_millis(10),
                Duration::from_millis(200),
                10,
                10
            ),
            InterruptReason::FuelExhausted
        );
        assert_eq!(
            check_sandbox_interrupt(
                Duration::from_millis(200),
                Duration::from_millis(200),
                1,
                10
            ),
            InterruptReason::WallTimeout
        );
        assert_eq!(
            check_sandbox_interrupt(
                Duration::from_millis(200),
                Duration::from_millis(200),
                10,
                10
            ),
            InterruptReason::FuelExhausted
        );

        let fuel_err = eval_in_sandbox_with_limits(
            "let s = 0; for (let i = 0; i < 5000000; i++) { s += i; } String(s)",
            Duration::from_secs(5),
            2,
        )
        .unwrap_err();
        assert!(
            fuel_err.to_string().contains("fuel cap exceeded (2 ticks)"),
            "{fuel_err}"
        );

        let time_err = eval_in_sandbox_with_limits(
            "let s = 0; for (let i = 0; i < 20000000; i++) { s += i; } String(s)",
            Duration::from_millis(1),
            u64::MAX,
        )
        .unwrap_err();
        assert!(time_err.to_string().contains("timed out"), "{time_err}");

        let ok_ts = r#"
            import { definePipeline, step, parallel } from "@sumex/sdk";
            export default definePipeline({
                name: "multi-step",
                steps: [
                    step("fmt", { command: ["cargo", "fmt", "--check"] }),
                    ...parallel([
                        step("clippy", { depends_on: ["fmt"], command: ["cargo", "clippy"] }),
                        step("test", { depends_on: ["fmt"], command: ["cargo", "test"] }),
                    ]),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(ok_ts).expect("realistic pipeline should pass");
        assert_eq!(dag.steps.len(), 3);
    }

    #[test]
    fn issue_299_validates_cancel_on_wave_failure_boolean() {
        let valid = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "cancel-flag",
                steps: [
                    step("fast", { command: ["true"] }),
                    step("mut", { command: ["true"], cancel_on_wave_failure: true }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(valid).unwrap();
        assert!(!dag.steps[0].cancel_on_wave_failure);
        assert!(dag.steps[1].cancel_on_wave_failure);

        for bad in ["\"yes\"", "1", "null", "{}"] {
            let invalid = format!(
                r#"
                import {{ definePipeline, step }} from "@sumex/sdk";
                export default definePipeline({{
                    name: "cancel-bad",
                    steps: [step("mut", {{ command: ["true"], cancel_on_wave_failure: {bad} as any }})],
                }});
                "#
            );
            assert!(
                matches!(
                    evaluate_pipeline_ts(&invalid),
                    Err(DslError::SandboxError(_))
                ),
                "expected SandboxError for cancel_on_wave_failure={bad}"
            );
        }
    }

    #[test]
    fn issue_333_validates_multi_cadence_schedules_and_repo_pipeline() {
        let valid = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "multi-cadence",
                schedule: { cron: "35 14 * * 0" },
                steps: [
                    step("weekly", { stage: "scheduled", command: ["true"] }),
                    step("nightly", { stage: "scheduled", schedule: { cron: "0 3 * * *" }, command: ["true"] }),
                    step("hourly", { stage: "scheduled", schedule: { interval_secs: 3600 }, command: ["true"] }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(valid).unwrap();
        assert_eq!(dag.resolved_schedule_groups().len(), 3);

        for bad_step in [
            r#"step("s", { command: ["true"], schedule: { cron: "0 3 * * *" } })"#,
            r#"step("s", { stage: "post_merge", command: ["true"], schedule: { interval_secs: 60 } })"#,
            r#"step("s", { stage: "scheduled", command: ["true"], schedule: null as any })"#,
            r#"step("s", { stage: "scheduled", command: ["true"], schedule: {} })"#,
            r#"step("s", { stage: "scheduled", command: ["true"], schedule: { cron: "" } })"#,
            r#"step("s", { stage: "scheduled", command: ["true"], schedule: { cron: "0 3 *" } })"#,
            r#"step("s", { stage: "scheduled", command: ["true"], schedule: { interval_secs: 0 } })"#,
            r#"step("s", { stage: "scheduled", command: ["true"], schedule: { interval_secs: 59 } })"#,
            r#"step("s", { stage: "scheduled", command: ["true"], schedule: { interval_secs: 31536001 } })"#,
            r#"step("s", { stage: "scheduled", command: ["true"], schedule: { interval_secs: 1.5 } })"#,
        ] {
            let src = format!(
                r#"
                import {{ definePipeline, step }} from "@sumex/sdk";
                export default definePipeline({{ name: "bad", steps: [{bad_step}] }});
                "#
            );
            assert!(
                matches!(evaluate_pipeline_ts(&src), Err(DslError::SandboxError(_))),
                "expected SandboxError for {bad_step}"
            );
        }
        let bad_top = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "bad-top",
                schedule: { cron: "0 3 *" },
                steps: [step("ok", { command: ["true"] })],
            });
        "#;
        assert!(matches!(
            evaluate_pipeline_ts(bad_top),
            Err(DslError::SandboxError(_))
        ));

        // Verify the repository's own .sumex/pipeline.ts evaluates cleanly.
        let repo_pipeline = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../.sumex/pipeline.ts"
        ))
        .unwrap();
        let repo_dag = evaluate_pipeline_ts(&repo_pipeline).unwrap();
        assert!(!repo_dag.steps.is_empty());
    }

    #[test]
    fn issue_337_validates_step_blocking_boolean_and_dependency_rule() {
        let valid = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "advisory-steps",
                steps: [
                    step("default-step", { command: ["true"] }),
                    step("req", { command: ["true"], blocking: true }),
                    step("adv", { command: ["true"], depends_on: ["req"], blocking: false }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(valid).unwrap();
        assert!(dag.steps[0].blocking);
        assert!(dag.steps[1].blocking);
        assert!(!dag.steps[2].blocking);

        for bad in ["\"false\"", "0", "1", "null", "{}"] {
            let invalid = format!(
                r#"
                import {{ definePipeline, step }} from "@sumex/sdk";
                export default definePipeline({{
                    name: "blocking-bad",
                    steps: [step("adv", {{ command: ["true"], blocking: {bad} as any }})],
                }});
                "#
            );
            assert!(
                matches!(
                    evaluate_pipeline_ts(&invalid),
                    Err(DslError::SandboxError(_))
                ),
                "expected SandboxError for blocking={bad}"
            );
        }

        let bad_dep = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "blocking-on-advisory",
                steps: [
                    step("adv", { command: ["true"], blocking: false }),
                    step("req", { command: ["true"], depends_on: ["adv"], blocking: true }),
                ],
            });
        "#;
        assert!(matches!(
            evaluate_pipeline_ts(bad_dep),
            Err(DslError::DagValidation(
                sumex_core::DagError::BlockingDependsOnAdvisory { .. }
            ))
        ));
    }

    #[test]
    fn issue_334_validates_on_demand_boolean_and_dependency_rule() {
        let valid = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "on-demand-steps",
                steps: [
                    step("prep", { command: ["true"] }),
                    step("unit", { command: ["true"], on_demand: false }),
                    step("fuzz", { command: ["true"], depends_on: ["prep"], on_demand: true }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(valid).unwrap();
        assert!(!dag.steps[0].on_demand);
        assert!(!dag.steps[1].on_demand);
        assert!(dag.steps[2].on_demand);

        for bad in ["\"true\"", "1", "null", "{}"] {
            let invalid = format!(
                r#"
                import {{ definePipeline, step }} from "@sumex/sdk";
                export default definePipeline({{
                    name: "on-demand-bad",
                    steps: [step("fuzz", {{ command: ["true"], on_demand: {bad} as any }})],
                }});
                "#
            );
            assert!(
                matches!(
                    evaluate_pipeline_ts(&invalid),
                    Err(DslError::SandboxError(_))
                ),
                "expected SandboxError for on_demand={bad}"
            );
        }

        let bad_dep = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "required-on-demand",
                steps: [
                    step("fuzz", { command: ["true"], on_demand: true }),
                    step("unit", { command: ["true"], depends_on: ["fuzz"], on_demand: false }),
                ],
            });
        "#;
        assert!(matches!(
            evaluate_pipeline_ts(bad_dep),
            Err(DslError::DagValidation(
                sumex_core::DagError::RequiredDependsOnOnDemand { .. }
            ))
        ));
    }

    #[test]
    fn issue_373_parses_and_validates_concurrency_and_priority() {
        let valid = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "prio-and-conc",
                steps: [
                    step("cov", {
                        command: ["cargo", "llvm-cov"],
                        concurrency: { group: "cargo-llvm-cov", max_parallel: 1 },
                        priority: "heavy",
                    }),
                    step("fmt", {
                        command: ["cargo", "fmt", "--check"],
                        priority: "light",
                    }),
                    step("default", { command: ["true"] }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(valid).unwrap();
        assert_eq!(
            dag.steps[0].concurrency,
            Some(sumex_core::StepConcurrencySpec {
                group: "cargo-llvm-cov".into(),
                max_parallel: Some(1),
            })
        );
        assert_eq!(dag.steps[0].priority, sumex_core::StepPriority::Low);
        assert_eq!(dag.steps[1].priority, sumex_core::StepPriority::High);
        assert_eq!(dag.steps[2].priority, sumex_core::StepPriority::Normal);

        for invalid in [
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], concurrency_group: "g", concurrency: { group: "g", max_parallel: 1 } })] });"#,
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], concurrency: { group: "g", max_parallel: 0 } })] });"#,
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], concurrency: { group: "g", max_parallel: 65 } })] });"#,
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], concurrency: { group: "../bad" } })] });"#,
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], priority: "urgent" as any })] });"#,
        ] {
            assert!(
                matches!(
                    evaluate_pipeline_ts(invalid),
                    Err(DslError::SandboxError(_))
                ),
                "expected SandboxError for: {invalid}"
            );
        }
    }

    #[test]
    fn issue_424_date_utc_methods_match_utc_in_current_tz() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            const d = new Date(Date.UTC(2025, 0, 2, 3, 4, 5, 678));
            const pairs = [
                ["getFullYear", d.getFullYear(), d.getUTCFullYear()],
                ["getMonth", d.getMonth(), d.getUTCMonth()],
                ["getDate", d.getDate(), d.getUTCDate()],
                ["getDay", d.getDay(), d.getUTCDay()],
                ["getHours", d.getHours(), d.getUTCHours()],
                ["getMinutes", d.getMinutes(), d.getUTCMinutes()],
                ["getSeconds", d.getSeconds(), d.getUTCSeconds()],
                ["getMilliseconds", d.getMilliseconds(), d.getUTCMilliseconds()],
                ["getYear", d.getYear(), 125],
                ["offset", d.getTimezoneOffset(), 0],
                ["toLocaleString", d.toLocaleString(), d.toUTCString()],
                ["toLocaleDateString", d.toLocaleDateString(), d.toUTCString().slice(0, 16)],
                ["toLocaleTimeString", d.toLocaleTimeString(), d.toUTCString().slice(17, 25) + " GMT+0000 (Coordinated Universal Time)"],
            ];
            for (const [label, got, want] of pairs) {
                if (got !== want) {
                    throw new Error(`${label}: got=${got} want=${want}`);
                }
            }
            const s = new Date(0);
            s.setFullYear(2026);
            s.setMonth(6);
            s.setDate(15);
            s.setHours(23);
            s.setMinutes(45);
            s.setSeconds(12);
            s.setMilliseconds(345);
            if (s.toISOString() !== "2026-07-15T23:45:12.345Z") {
                throw new Error(`setters drifted: ${s.toISOString()}`);
            }
            s.setYear(99);
            if (s.getUTCFullYear() !== 1999) {
                throw new Error(`setYear(99): ${s.getUTCFullYear()}`);
            }
            s.setYear(2030);
            if (s.getUTCFullYear() !== 2030) {
                throw new Error(`setYear(2030): ${s.getUTCFullYear()}`);
            }
            const inv = new Date(NaN);
            if (
                !Number.isNaN(inv.getYear()) ||
                inv.toString() !== "Invalid Date" ||
                inv.toDateString() !== "Invalid Date" ||
                inv.toTimeString() !== "Invalid Date" ||
                inv.toLocaleString() !== "Invalid Date" ||
                inv.toLocaleDateString() !== "Invalid Date" ||
                inv.toLocaleTimeString() !== "Invalid Date"
            ) {
                throw new Error("Invalid Date formatting mismatch");
            }
            inv.setYear(NaN);
            if (!Number.isNaN(inv.getTime())) {
                throw new Error("setYear(NaN) should stay invalid");
            }
            inv.setYear(50);
            if (inv.getUTCFullYear() !== 1950) {
                throw new Error(`Invalid.setYear(50): ${inv.getUTCFullYear()}`);
            }
            const parseChecks = [
                ["iso-dt-t", Date.parse("2025-06-15T12:30:45"), Date.UTC(2025, 5, 15, 12, 30, 45)],
                ["iso-dt-space", Date.parse("2025-06-15 12:30:45"), Date.UTC(2025, 5, 15, 12, 30, 45)],
                ["iso-date-only", Date.parse("2025-06-15"), Date.UTC(2025, 5, 15, 0, 0, 0)],
                ["explicit-tz", Date.parse("2025-06-15T12:30:45+02:00"), Date.UTC(2025, 5, 15, 10, 30, 45)],
                ["explicit-gmt", Date.parse("15 Jun 2025 12:30:45 GMT"), Date.UTC(2025, 5, 15, 12, 30, 45)],
                ["legacy-no-tz", Date.parse("June 15, 2025 12:30:45"), Date.UTC(2025, 5, 15, 12, 30, 45)],
                ["ctor-iso-dt", new Date("2025-06-15T12:30:45").getTime(), Date.UTC(2025, 5, 15, 12, 30, 45)],
                ["ctor-legacy", new Date("June 15, 2025 12:30:45").getTime(), Date.UTC(2025, 5, 15, 12, 30, 45)],
            ];
            for (const [label, got, want] of parseChecks) {
                if (got !== want) {
                    throw new Error(`parse ${label}: got=${got} want=${want}`);
                }
            }
            export default definePipeline({
                name: d.toISOString(),
                steps: [step("ok", { command: ["true"] })],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("UTC Date checks should pass");
        assert_eq!(dag.name, "2025-01-02T03:04:05.678Z");
    }

    #[test]
    fn issue_424_date_utc_pinned_across_non_utc_timezones() {
        if std::env::var_os("SUMEX_DSL_TZ_CHILD").is_some() {
            return;
        }
        let exe = std::env::current_exe().expect("current_exe");
        for tz in [
            "UTC",
            "America/Sao_Paulo",
            "Asia/Tokyo",
            "Pacific/Chatham",
            "BRT3",
            "JST-9",
            "IST-5:30",
        ] {
            let output = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "tests::issue_424_date_utc_methods_match_utc_in_current_tz",
                    "--nocapture",
                ])
                .env("TZ", tz)
                .env("SUMEX_DSL_TZ_CHILD", "1")
                .output()
                .expect("spawn tz child test");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "TZ={tz} failed: status={:?} stdout={stdout} stderr={stderr}",
                output.status
            );
        }
    }

    #[test]
    fn issue_424_export_named_default_reexport_rejection_and_missing_export_error() {
        let named = r#"
            import { definePipeline, step } from "@sumex/sdk";
            const cfg = definePipeline({
                name: "named-default",
                steps: [step("ok", { command: ["true"] })],
            });
            export { cfg as default };
        "#;
        assert_eq!(evaluate_pipeline_ts(named).unwrap().name, "named-default");

        let quoted = r#"
            import { definePipeline, step } from "@sumex/sdk";
            const cfg = definePipeline({
                name: "quoted-default",
                steps: [step("ok", { command: ["true"] })],
            });
            export { cfg as "default" };
        "#;
        assert_eq!(evaluate_pipeline_ts(quoted).unwrap().name, "quoted-default");

        let hoisted = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export { cfg as default };
            const cfg = definePipeline({
                name: "hoisted-default",
                steps: [step("ok", { command: ["true"] })],
            });
        "#;
        assert_eq!(
            evaluate_pipeline_ts(hoisted).unwrap().name,
            "hoisted-default"
        );

        let multi = r#"
            import { definePipeline, step } from "@sumex/sdk";
            const helper = "h";
            const cfg = definePipeline({
                name: "multi-default",
                steps: [step(helper, { command: ["true"] })],
            });
            export { helper, cfg as default };
        "#;
        assert_eq!(evaluate_pipeline_ts(multi).unwrap().name, "multi-default");

        let indirect_reexport = r#"
            import { definePipeline } from "@sumex/sdk";
            export { definePipeline as default };
        "#;
        let err = evaluate_pipeline_ts(indirect_reexport).unwrap_err();
        assert_eq!(
            err.to_string(),
            "JS sandbox execution error: re-exports are not permitted in pipeline"
        );

        let indirect_non_default = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export { definePipeline };
            export default definePipeline({
                name: "indirect-non-default",
                steps: [step("ok", { command: ["true"] })],
            });
        "#;
        assert_eq!(
            evaluate_pipeline_ts(indirect_non_default).unwrap().name,
            "indirect-non-default"
        );

        let missing_export = r#"
            import { definePipeline, step } from "@sumex/sdk";
            const cfg = definePipeline({
                name: "no-export",
                steps: [step("ok", { command: ["true"] })],
            });
            void cfg;
        "#;
        let missing_err = evaluate_pipeline_ts(missing_export).unwrap_err();
        assert!(
            missing_err
                .to_string()
                .contains("pipeline must export a default pipeline object"),
            "unexpected missing export error: {missing_err}"
        );

        for bad_export in [
            "export default null;",
            "export default 42;",
            "export default [];",
            "export default undefined;",
        ] {
            let err = evaluate_pipeline_ts(bad_export).unwrap_err();
            assert!(
                err.to_string()
                    .contains("pipeline default export must be a plain object"),
                "unexpected error for {bad_export}: {err}"
            );
        }
    }

    #[test]
    fn issue_424_validation_parity_step_eval_schedule_resources_flakiness() {
        let valid = r#"
            import { definePipeline, evalStep, step } from "@sumex/sdk";
            export default definePipeline({
                name: "valid-424",
                steps: [
                    step("ok:step_1.0", {
                        command: ["true"],
                        resources: { vcpus: 1, memory_mb: 16, timeout_ms: 1 },
                        flakiness: { retry_on_fail: false, max_retries: 0 },
                    }),
                    step("ok-max", {
                        command: ["true"],
                        resources: { vcpus: 128, memory_mb: 524288, timeout_ms: 86400000 },
                        flakiness: { retry_on_fail: true, max_retries: 10 },
                    }),
                ],
                evals: [
                    evalStep("judge:1", {
                        depends_on: ["ok:step_1.0"],
                        model_profile: "",
                        rubric: "Check invariants",
                        blocking: false,
                    }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(valid).unwrap();
        assert_eq!(dag.name, "valid-424");
        assert_eq!(dag.steps.len(), 2);
        assert_eq!(dag.evals.len(), 1);

        let long_id = "a".repeat(129);
        let invalid_cases = [
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("", { command: ["true"] })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("-bad", { command: ["true"] })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step(".bad", { command: ["true"] })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("bad id", { command: ["true"] })] });"#.to_string(),
            format!(
                r#"import {{ definePipeline, step }} from "@sumex/sdk"; export default definePipeline({{ name: "x", steps: [step("{long_id}", {{ command: ["true"] }})] }});"#
            ),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], resources: null as any })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], resources: { vcpus: 0 } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], resources: { vcpus: 129 } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], resources: { memory_mb: 15 } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], resources: { memory_mb: 524289 } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], resources: { timeout_ms: 0 } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], resources: { timeout_ms: 86400001 } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], flakiness: [] as any })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], flakiness: { retry_on_fail: "yes" as any } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], flakiness: { retry_on_fail: true, max_retries: -1 } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"], flakiness: { retry_on_fail: true, max_retries: 11 } })] });"#.to_string(),
            r#"import { definePipeline, step } from "@sumex/sdk"; export default definePipeline({ name: "x", schedule: { cron: "0 3 * * *", interval_secs: 60 }, steps: [step("a", { command: ["true"] })] });"#.to_string(),
            r#"import { definePipeline, evalStep, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"] })], evals: [evalStep("-bad", { rubric: "ok" })] });"#.to_string(),
            r#"import { definePipeline, evalStep, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"] })], evals: [evalStep("e", null as any)] });"#.to_string(),
            r#"import { definePipeline, evalStep, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"] })], evals: [evalStep("e", { rubric: "   " })] });"#.to_string(),
            r#"import { definePipeline, evalStep, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"] })], evals: [evalStep("e", { rubric: "ok", depends_on: "a" as any })] });"#.to_string(),
            r#"import { definePipeline, evalStep, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"] })], evals: [evalStep("e", { rubric: "ok", depends_on: [""] })] });"#.to_string(),
            r#"import { definePipeline, evalStep, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"] })], evals: [evalStep("e", { rubric: "ok", model_profile: 1 as any })] });"#.to_string(),
            r#"import { definePipeline, evalStep, step } from "@sumex/sdk"; export default definePipeline({ name: "x", steps: [step("a", { command: ["true"] })], evals: [evalStep("e", { rubric: "ok", blocking: "no" as any })] });"#.to_string(),
            r#"import { definePipeline } from "@sumex/sdk"; export default definePipeline(null as any);"#.to_string(),
            r#"import { definePipeline } from "@sumex/sdk"; export default definePipeline([] as any);"#.to_string(),
            r#"import { definePipeline } from "@sumex/sdk"; export default definePipeline("bad" as any);"#.to_string(),
        ];
        for case in invalid_cases {
            assert!(
                matches!(evaluate_pipeline_ts(&case), Err(DslError::SandboxError(_))),
                "expected SandboxError for: {case}"
            );
        }
    }
}
