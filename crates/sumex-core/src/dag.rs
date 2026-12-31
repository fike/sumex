// SPDX-License-Identifier: Apache-2.0

use crate::boundary::{BoundaryError, ValidatedGlob, is_safe_relative_path_str};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use thiserror::Error;

pub const MAX_STEP_ID_LEN: usize = 128;
pub const MIN_VCPUS: u8 = 1;
pub const MAX_VCPUS: u8 = 128;
pub const MIN_MEMORY_MB: u32 = 16;
pub const MAX_MEMORY_MB: u32 = 524_288;
pub const MIN_TIMEOUT_MS: u64 = 1;
pub const MAX_TIMEOUT_MS: u64 = 86_400_000;
pub const MAX_FLAKINESS_RETRIES: u8 = 10;
pub const MAX_CONCURRENCY_GROUP_LEN: usize = 64;
pub const MIN_CONCURRENCY_LIMIT: u32 = 1;
pub const MAX_CONCURRENCY_LIMIT: u32 = 64;
pub const MAX_SERVICES_PER_STEP: usize = 8;
pub const MIN_SERVICE_STARTUP_TIMEOUT_MS: u64 = 100;
pub const MAX_SERVICE_STARTUP_TIMEOUT_MS: u64 = 120_000;

#[derive(Debug, Error)]
pub enum DagError {
    #[error("unsupported schema version: {0} (expected 1.0)")]
    UnsupportedSchemaVersion(String),
    #[error("pipeline must define at least one step")]
    EmptySteps,
    #[error("step id must not be empty")]
    EmptyStepId,
    #[error("step id '{id}' is invalid: {reason}")]
    InvalidStepId { id: String, reason: &'static str },
    #[error("duplicate step id: {0}")]
    DuplicateStepId(String),
    #[error("eval id must not be empty")]
    EmptyEvalId,
    #[error("eval id '{id}' is invalid: {reason}")]
    InvalidEvalId { id: String, reason: &'static str },
    #[error("eval '{eval}' has empty rubric")]
    EmptyEvalRubric { eval: String },
    #[error("duplicate eval id or collision with step id: {0}")]
    DuplicateEvalId(String),
    #[error("step '{step}' has empty command")]
    EmptyCommand { step: String },
    #[error("step '{step}' cannot specify both 'command' and 'commands'")]
    ConflictingCommands { step: String },
    #[error("step '{step}' command argument contains NUL byte")]
    InvalidCommandArg { step: String },
    #[error("step '{step}' has invalid env entry '{key}': {reason}")]
    InvalidEnv {
        step: String,
        key: String,
        reason: &'static str,
    },
    #[error("step '{step}' has invalid resource limit {field}={value} (allowed {min}..={max})")]
    InvalidResourceLimits {
        step: String,
        field: &'static str,
        value: u64,
        min: u64,
        max: u64,
    },
    #[error("step '{step}' has max_retries={max_retries} exceeding maximum {max_allowed}")]
    InvalidFlakinessConfig {
        step: String,
        max_retries: u8,
        max_allowed: u8,
    },
    #[error("step '{step}' depends on unknown step '{dep}'")]
    UnknownDependency { step: String, dep: String },
    #[error("blocking step '{step}' cannot depend on non-blocking (advisory) step '{dep}'")]
    BlockingDependsOnAdvisory { step: String, dep: String },
    #[error("non-on-demand step '{step}' cannot depend on on-demand step '{dep}'")]
    RequiredDependsOnOnDemand { step: String, dep: String },
    #[error("step '{step}' (stage '{step_stage}') cannot depend on '{dep}' (stage '{dep_stage}')")]
    CrossStageDependencyInversion {
        step: String,
        step_stage: String,
        dep: String,
        dep_stage: String,
    },
    #[error("step '{step}' declares interface_inputs without any depends_on upstream step")]
    InterfaceInputsWithoutDependency { step: String },
    #[error("cycle detected in pipeline DAG involving: {0:?}")]
    CycleDetected(Vec<String>),
    #[error("step '{step}' has unsafe path in {field}: '{path}'")]
    UnsafePath {
        step: String,
        field: &'static str,
        path: String,
    },
    #[error("step '{step}' has invalid glob in {field} ('{pattern}'): {reason}")]
    InvalidGlob {
        step: String,
        field: &'static str,
        pattern: String,
        reason: String,
    },
    #[error("step '{step}' has invalid concurrency_group '{group}': {reason}")]
    InvalidConcurrencyGroup {
        step: String,
        group: String,
        reason: &'static str,
    },
    #[error("step '{step}' cannot specify both 'concurrency_group' and 'concurrency'")]
    ConflictingConcurrencyConfig { step: String },
    #[error(
        "step '{step}' concurrency.max_parallel={limit} for group '{group}' is outside allowed range {min}..={max}"
    )]
    InvalidStepConcurrencyLimit {
        step: String,
        group: String,
        limit: u32,
        min: u32,
        max: u32,
    },
    #[error("invalid concurrency_limits key '{group}': {reason}")]
    InvalidConcurrencyLimitKey { group: String, reason: &'static str },
    #[error("concurrency_limits['{group}']={limit} is outside allowed range {min}..={max}")]
    InvalidConcurrencyLimit {
        group: String,
        limit: u32,
        min: u32,
        max: u32,
    },
    #[error("step '{step}' defines {count} services, exceeding maximum {max_allowed}")]
    TooManyServices {
        step: String,
        count: usize,
        max_allowed: usize,
    },
    #[error("step '{step}' defines duplicate service name '{service}'")]
    DuplicateServiceName { step: String, service: String },
    #[error("step '{step}' service '{service}' is invalid: {reason}")]
    InvalidServiceConfig {
        step: String,
        service: String,
        reason: &'static str,
    },
    #[error("invalid pipeline schedule: {reason}")]
    InvalidPipelineSchedule { reason: String },
    #[error("step '{step}' has invalid schedule: {reason}")]
    InvalidStepSchedule { step: String, reason: String },
    #[error("step '{step}' specifies schedule but stage is '{stage}' (expected 'scheduled')")]
    ScheduleOnNonScheduledStep { step: String, stage: &'static str },
    #[error("unknown step id '{0}'")]
    UnknownStepId(String),
    #[error("step '{step}' specifies unknown ast_early_cutoff language '{language}'")]
    InvalidAstLanguage { step: String, language: String },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    #[default]
    PrePr,
    #[serde(alias = "post_pr")]
    PostMerge,
    Release,
    Scheduled,
    Eval,
}

impl Stage {
    /// Parses a stage name (e.g. `pre_pr`, `post_merge`, `release`, `scheduled`, `eval`).
    pub fn parse_opt(raw: &str) -> Option<Self> {
        match raw.trim() {
            "pre_pr" => Some(Self::PrePr),
            "post_merge" | "post_pr" => Some(Self::PostMerge),
            "release" => Some(Self::Release),
            "scheduled" => Some(Self::Scheduled),
            "eval" => Some(Self::Eval),
            _ => None,
        }
    }

    /// Returns the canonical snake_case stage identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrePr => "pre_pr",
            Self::PostMerge => "post_merge",
            Self::Release => "release",
            Self::Scheduled => "scheduled",
            Self::Eval => "eval",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub struct ScheduleSpec {
    #[serde(default)]
    pub cron: Option<String>,
    #[serde(default)]
    pub interval_secs: Option<u64>,
}

impl ScheduleSpec {
    /// Validates `cron` (5-field UTC cron) and `interval_secs` (`60..=31_536_000`).
    /// At least one of `cron` or `interval_secs` must be provided.
    pub fn validate(&self) -> Result<(), String> {
        if self.cron.is_none() && self.interval_secs.is_none() {
            return Err("must specify 'cron' or 'interval_secs'".to_string());
        }
        if self.cron.is_some() && self.interval_secs.is_some() {
            return Err("cannot specify both 'cron' and 'interval_secs'".to_string());
        }
        if let Some(ref raw) = self.cron {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("cron expression must not be empty".to_string());
            }
            crate::schedule::CronSchedule::parse(trimmed).map_err(|e| e.to_string())?;
        }
        if let Some(secs) = self.interval_secs
            && !(crate::schedule::MIN_SCHEDULE_INTERVAL_SECS
                ..=crate::schedule::MAX_SCHEDULE_INTERVAL_SECS)
                .contains(&secs)
        {
            return Err(format!(
                "interval_secs={secs} is outside allowed range {}..={}",
                crate::schedule::MIN_SCHEDULE_INTERVAL_SECS,
                crate::schedule::MAX_SCHEDULE_INTERVAL_SECS
            ));
        }
        Ok(())
    }

    /// Returns a deterministic grouping key for this schedule, or `None` when empty/zero.
    pub fn canonical_key(&self) -> Option<String> {
        if let Some(ref raw) = self.cron {
            let normalized: Vec<&str> = raw.split_whitespace().collect();
            if !normalized.is_empty() {
                return Some(format!("cron:{}", normalized.join(" ")));
            }
        }
        if let Some(secs) = self.interval_secs.filter(|&s| s > 0) {
            return Some(format!("interval:{secs}"));
        }
        None
    }
}

/// A resolved group of `Stage::Scheduled` steps sharing one cadence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedScheduleGroup {
    pub group_id: String,
    pub schedule: ScheduleSpec,
    pub step_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CachePolicy {
    #[default]
    ReadWrite,
    ReadOnly,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DistillerKind {
    #[default]
    Auto,
    Cargo,
    Tsc,
    #[serde(alias = "vitest")]
    Jest,
    Pytest,
    Go,
    #[serde(alias = "maven", alias = "gradle", alias = "javac")]
    Junit,
    #[serde(rename = "sarif")]
    Sarif,
    Generic,
}

impl DistillerKind {
    /// Returns the canonical snake_case distiller identifier used in config and cache keys.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cargo => "cargo",
            Self::Tsc => "tsc",
            Self::Jest => "jest",
            Self::Pytest => "pytest",
            Self::Go => "go",
            Self::Junit => "junit",
            Self::Sarif => "sarif",
            Self::Generic => "generic",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum IsolationTier {
    #[default]
    Auto,
    Warm,
    EphemeralVm,
}

impl IsolationTier {
    /// Returns the canonical snake_case isolation tier identifier used in config and cache keys.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Warm => "warm",
            Self::EphemeralVm => "ephemeral_vm",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AstEarlyCutoffConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub languages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlakinessConfig {
    #[serde(default)]
    pub retry_on_fail: bool,
    #[serde(default = "default_max_retries")]
    pub max_retries: u8,
}

impl Default for FlakinessConfig {
    fn default() -> Self {
        Self {
            retry_on_fail: false,
            max_retries: default_max_retries(),
        }
    }
}

fn default_max_retries() -> u8 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u32,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_vcpus() -> u8 {
    1
}
fn default_memory_mb() -> u32 {
    512
}
fn default_timeout_ms() -> u64 {
    60_000
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            vcpus: default_vcpus(),
            memory_mb: default_memory_mb(),
            timeout_ms: default_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    Molock,
    Postgres,
    Redis,
}

impl ServiceKind {
    /// Returns the canonical snake_case service kind identifier used in config and cache keys.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Molock => "molock",
            Self::Postgres => "postgres",
            Self::Redis => "redis",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum ServiceBranchHook {
    Neon {
        project_id: String,
        #[serde(default)]
        parent_branch_id: Option<String>,
        #[serde(default = "default_neon_api_url")]
        api_base_url: String,
    },
    K8sVolumeSnapshot {
        snapshot_class: String,
        source_snapshot: String,
        #[serde(default)]
        namespace: Option<String>,
        #[serde(default = "default_k8s_storage_size")]
        storage_size: String,
    },
}

fn default_neon_api_url() -> String {
    "https://console.neon.tech/api/v2".to_string()
}

fn default_k8s_storage_size() -> String {
    "1Gi".to_string()
}

fn default_service_startup_timeout_ms() -> u64 {
    15_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub kind: ServiceKind,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub snapshot_dir: Option<String>,
    #[serde(default)]
    pub readiness_path: Option<String>,
    #[serde(default = "default_service_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub session_isolation: bool,
    #[serde(default)]
    pub verify_requests: bool,
    #[serde(default)]
    pub branch_hook: Option<ServiceBranchHook>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepConcurrencySpec {
    pub group: String,
    #[serde(default)]
    pub max_parallel: Option<u32>,
}

#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum StepPriority {
    #[serde(alias = "light", alias = "fast")]
    High,
    #[default]
    Normal,
    #[serde(alias = "heavy", alias = "background")]
    Low,
}

impl StepPriority {
    /// Returns the canonical snake_case scheduling priority label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Normal => "normal",
            Self::Low => "low",
        }
    }

    /// Returns the ascending scheduling rank (`0` = highest priority, `2` = lowest).
    pub fn rank(self) -> u8 {
        match self {
            Self::High => 0,
            Self::Normal => 1,
            Self::Low => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepSpec {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub stage: Stage,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub commands: Vec<Vec<String>>,
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default = "default_inputs")]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub interface_inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cache_policy: CachePolicy,
    #[serde(default)]
    pub ast_early_cutoff: AstEarlyCutoffConfig,
    #[serde(default)]
    pub flakiness: FlakinessConfig,
    #[serde(default)]
    pub resources: ResourceLimits,
    #[serde(default)]
    pub distiller: DistillerKind,
    #[serde(default)]
    pub isolation: IsolationTier,
    #[serde(default)]
    pub concurrency_group: Option<String>,
    #[serde(default)]
    pub concurrency: Option<StepConcurrencySpec>,
    #[serde(default)]
    pub priority: StepPriority,
    #[serde(default)]
    pub cancel_on_wave_failure: bool,
    #[serde(default = "default_blocking")]
    pub blocking: bool,
    #[serde(default)]
    pub on_demand: bool,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub schedule: Option<ScheduleSpec>,
}

fn default_blocking() -> bool {
    true
}

fn default_workdir() -> String {
    ".".to_string()
}

fn default_inputs() -> Vec<String> {
    vec!["**/*".to_string()]
}

impl StepSpec {
    /// Returns the ordered list of argv slices to execute for this step.
    /// Preserves `command` when non-empty for backward compatibility.
    pub fn effective_commands(&self) -> Vec<&[String]> {
        if !self.command.is_empty() {
            vec![self.command.as_slice()]
        } else {
            self.commands.iter().map(Vec::as_slice).collect()
        }
    }

    /// Returns the effective cross-run concurrency group name, if any.
    pub fn effective_concurrency_group(&self) -> Option<&str> {
        self.concurrency
            .as_ref()
            .map(|c| c.group.as_str())
            .or(self.concurrency_group.as_deref())
    }

    /// Returns the effective per-group concurrency limit taking `min` of pipeline and step caps.
    pub fn effective_concurrency_limit(
        &self,
        pipeline_limits: &BTreeMap<String, u32>,
    ) -> Option<u32> {
        let group = self.effective_concurrency_group()?;
        let pipe_opt = pipeline_limits.get(group).copied();
        let step_opt = self.concurrency.as_ref().and_then(|c| c.max_parallel);
        match (pipe_opt, step_opt) {
            (Some(p), Some(s)) => Some(p.min(s)),
            (Some(p), None) => Some(p),
            (None, Some(s)) => Some(s),
            (None, None) => None,
        }
    }

    /// Returns canonical command tokens for CAS action-key hashing.
    /// Keeps exact `command` tokens when `!self.command.is_empty()` for backward-compatible
    /// cache keys, and encodes `commands` with length delimiters to avoid boundary collisions.
    pub fn cache_command_tokens(&self) -> Vec<String> {
        if !self.command.is_empty() {
            return self.command.clone();
        }
        if self.commands.is_empty() {
            return Vec::new();
        }
        let mut tokens = vec!["__sumex_commands_v1__".to_string()];
        for subcmd in &self.commands {
            tokens.push(subcmd.len().to_string());
            tokens.extend(subcmd.iter().cloned());
        }
        tokens
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalSpec {
    pub id: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default = "default_model_profile")]
    pub model_profile: String,
    pub rubric: String,
    #[serde(default)]
    pub blocking: bool,
}

fn default_model_profile() -> String {
    "default-judge".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagSpec {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub name: String,
    pub steps: Vec<StepSpec>,
    #[serde(default)]
    pub evals: Vec<EvalSpec>,
    #[serde(default)]
    pub schedule: Option<ScheduleSpec>,
    #[serde(default)]
    pub concurrency_limits: BTreeMap<String, u32>,
}

fn stage_can_depend_on(step_stage: Stage, dep_stage: Stage) -> bool {
    match step_stage {
        Stage::PrePr => matches!(dep_stage, Stage::PrePr),
        Stage::PostMerge => matches!(dep_stage, Stage::PrePr | Stage::PostMerge),
        Stage::Release => matches!(dep_stage, Stage::PrePr | Stage::PostMerge | Stage::Release),
        Stage::Scheduled => matches!(
            dep_stage,
            Stage::PrePr | Stage::PostMerge | Stage::Scheduled
        ),
        Stage::Eval => matches!(dep_stage, Stage::PrePr | Stage::PostMerge | Stage::Eval),
    }
}

fn default_schema_version() -> String {
    "1.0".to_string()
}

impl DagSpec {
    /// Validates the DAG and returns parallel execution waves in topological order.
    pub fn validate_and_plan(&self) -> Result<Vec<Vec<String>>, DagError> {
        if self.schema_version != "1.0" {
            return Err(DagError::UnsupportedSchemaVersion(
                self.schema_version.clone(),
            ));
        }
        if self.steps.is_empty() {
            return Err(DagError::EmptySteps);
        }

        for (group, &limit) in &self.concurrency_limits {
            if let Err(reason) = validate_concurrency_group_name(group) {
                return Err(DagError::InvalidConcurrencyLimitKey {
                    group: group.clone(),
                    reason,
                });
            }
            if !(MIN_CONCURRENCY_LIMIT..=MAX_CONCURRENCY_LIMIT).contains(&limit) {
                return Err(DagError::InvalidConcurrencyLimit {
                    group: group.clone(),
                    limit,
                    min: MIN_CONCURRENCY_LIMIT,
                    max: MAX_CONCURRENCY_LIMIT,
                });
            }
        }

        if let Some(ref sched) = self.schedule {
            sched
                .validate()
                .map_err(|reason| DagError::InvalidPipelineSchedule { reason })?;
        }

        let mut step_ids = HashSet::new();
        let mut step_flags_by_id: HashMap<&str, (bool, bool, Stage)> = HashMap::new();
        for step in &self.steps {
            if step.id.trim().is_empty() {
                return Err(DagError::EmptyStepId);
            }
            if let Err(reason) = validate_identifier(&step.id) {
                return Err(DagError::InvalidStepId {
                    id: step.id.clone(),
                    reason,
                });
            }
            if !step_ids.insert(step.id.clone()) {
                return Err(DagError::DuplicateStepId(step.id.clone()));
            }
            step_flags_by_id.insert(
                step.id.as_str(),
                (step.blocking, step.on_demand, step.stage),
            );
            if let Some(ref sched) = step.schedule {
                if step.stage != Stage::Scheduled {
                    return Err(DagError::ScheduleOnNonScheduledStep {
                        step: step.id.clone(),
                        stage: step.stage.as_str(),
                    });
                }
                sched
                    .validate()
                    .map_err(|reason| DagError::InvalidStepSchedule {
                        step: step.id.clone(),
                        reason,
                    })?;
            }
            if let Some(ref group) = step.concurrency_group
                && let Err(reason) = validate_concurrency_group_name(group)
            {
                return Err(DagError::InvalidConcurrencyGroup {
                    step: step.id.clone(),
                    group: group.clone(),
                    reason,
                });
            }
            if step.concurrency_group.is_some() && step.concurrency.is_some() {
                return Err(DagError::ConflictingConcurrencyConfig {
                    step: step.id.clone(),
                });
            }
            if let Some(ref conc) = step.concurrency {
                if let Err(reason) = validate_concurrency_group_name(&conc.group) {
                    return Err(DagError::InvalidConcurrencyGroup {
                        step: step.id.clone(),
                        group: conc.group.clone(),
                        reason,
                    });
                }
                if let Some(limit) = conc.max_parallel
                    && !(MIN_CONCURRENCY_LIMIT..=MAX_CONCURRENCY_LIMIT).contains(&limit)
                {
                    return Err(DagError::InvalidStepConcurrencyLimit {
                        step: step.id.clone(),
                        group: conc.group.clone(),
                        limit,
                        min: MIN_CONCURRENCY_LIMIT,
                        max: MAX_CONCURRENCY_LIMIT,
                    });
                }
            }
            validate_step_limits(step)?;
            match (!step.command.is_empty(), !step.commands.is_empty()) {
                (true, true) => {
                    return Err(DagError::ConflictingCommands {
                        step: step.id.clone(),
                    });
                }
                (false, false) => {
                    return Err(DagError::EmptyCommand {
                        step: step.id.clone(),
                    });
                }
                (true, false) => validate_argv(&step.id, &step.command)?,
                (false, true) => {
                    for subcmd in &step.commands {
                        validate_argv(&step.id, subcmd)?;
                    }
                }
            }
            validate_step_env(&step.id, &step.env)?;
            for key in &step.env_allowlist {
                validate_env_key(&step.id, key)?;
            }
            for lang in &step.ast_early_cutoff.languages {
                if crate::AstLanguage::from_name(lang).is_none() {
                    return Err(DagError::InvalidAstLanguage {
                        step: step.id.clone(),
                        language: lang.clone(),
                    });
                }
            }
            validate_step_services(step)?;
            if !is_safe_relative_path_str(&step.workdir, true) {
                return Err(DagError::UnsafePath {
                    step: step.id.clone(),
                    field: "workdir",
                    path: step.workdir.clone(),
                });
            }
            for (field, paths) in [
                ("inputs", &step.inputs),
                ("interface_inputs", &step.interface_inputs),
                ("outputs", &step.outputs),
            ] {
                for p in paths {
                    match ValidatedGlob::parse(p) {
                        Ok(_) => {}
                        Err(BoundaryError::InvalidGlob { pattern, reason }) => {
                            return Err(DagError::InvalidGlob {
                                step: step.id.clone(),
                                field,
                                pattern,
                                reason,
                            });
                        }
                        Err(_) => {
                            return Err(DagError::UnsafePath {
                                step: step.id.clone(),
                                field,
                                path: p.clone(),
                            });
                        }
                    }
                }
            }
        }

        let mut all_ids = step_ids.clone();
        for eval in &self.evals {
            if eval.id.trim().is_empty() {
                return Err(DagError::EmptyEvalId);
            }
            if let Err(reason) = validate_identifier(&eval.id) {
                return Err(DagError::InvalidEvalId {
                    id: eval.id.clone(),
                    reason,
                });
            }
            if !all_ids.insert(eval.id.clone()) {
                return Err(DagError::DuplicateEvalId(eval.id.clone()));
            }
            if eval.rubric.trim().is_empty() {
                return Err(DagError::EmptyEvalRubric {
                    eval: eval.id.clone(),
                });
            }
            for dep in &eval.depends_on {
                let Some(&(dep_blocking, dep_on_demand, dep_stage)) =
                    step_flags_by_id.get(dep.as_str())
                else {
                    return Err(DagError::UnknownDependency {
                        step: eval.id.clone(),
                        dep: dep.clone(),
                    });
                };
                if !stage_can_depend_on(Stage::Eval, dep_stage) {
                    return Err(DagError::CrossStageDependencyInversion {
                        step: eval.id.clone(),
                        step_stage: Stage::Eval.as_str().to_string(),
                        dep: dep.clone(),
                        dep_stage: dep_stage.as_str().to_string(),
                    });
                }
                if eval.blocking && !dep_blocking {
                    return Err(DagError::BlockingDependsOnAdvisory {
                        step: eval.id.clone(),
                        dep: dep.clone(),
                    });
                }
                if dep_on_demand {
                    return Err(DagError::RequiredDependsOnOnDemand {
                        step: eval.id.clone(),
                        dep: dep.clone(),
                    });
                }
            }
        }

        let mut in_degree: HashMap<String, usize> = HashMap::new();
        let mut dependents: HashMap<String, Vec<String>> = HashMap::new();
        for step in &self.steps {
            in_degree.entry(step.id.clone()).or_insert(0);
            if !step.interface_inputs.is_empty() && step.depends_on.is_empty() {
                return Err(DagError::InterfaceInputsWithoutDependency {
                    step: step.id.clone(),
                });
            }
            for dep in &step.depends_on {
                let Some(&(dep_blocking, dep_on_demand, dep_stage)) =
                    step_flags_by_id.get(dep.as_str())
                else {
                    return Err(DagError::UnknownDependency {
                        step: step.id.clone(),
                        dep: dep.clone(),
                    });
                };
                if !stage_can_depend_on(step.stage, dep_stage) {
                    return Err(DagError::CrossStageDependencyInversion {
                        step: step.id.clone(),
                        step_stage: step.stage.as_str().to_string(),
                        dep: dep.clone(),
                        dep_stage: dep_stage.as_str().to_string(),
                    });
                }
                if step.blocking && !dep_blocking {
                    return Err(DagError::BlockingDependsOnAdvisory {
                        step: step.id.clone(),
                        dep: dep.clone(),
                    });
                }
                if !step.on_demand && dep_on_demand {
                    return Err(DagError::RequiredDependsOnOnDemand {
                        step: step.id.clone(),
                        dep: dep.clone(),
                    });
                }
                *in_degree.entry(step.id.clone()).or_insert(0) += 1;
                dependents
                    .entry(dep.clone())
                    .or_default()
                    .push(step.id.clone());
            }
        }

        let mut ready: VecDeque<String> = self
            .steps
            .iter()
            .filter(|s| in_degree.get(&s.id).copied().unwrap_or(0) == 0)
            .map(|s| s.id.clone())
            .collect();

        let mut waves = Vec::new();
        let mut visited = 0usize;

        while let Some(first) = ready.pop_front() {
            let mut wave = vec![first];
            wave.extend(ready.drain(..));
            wave.sort();
            visited += wave.len();
            let mut next_ready = Vec::new();
            for id in &wave {
                if let Some(children) = dependents.get(id) {
                    for child in children {
                        if let Some(deg) = in_degree.get_mut(child) {
                            *deg -= 1;
                            if *deg == 0 {
                                next_ready.push(child.clone());
                            }
                        }
                    }
                }
            }
            waves.push(wave);
            for n in next_ready {
                ready.push_back(n);
            }
        }

        if visited != self.steps.len() {
            let stuck: Vec<String> = in_degree
                .into_iter()
                .filter(|(_, deg)| *deg > 0)
                .map(|(k, _)| k)
                .collect();
            return Err(DagError::CycleDetected(stuck));
        }

        for step in &self.steps {
            if step.stage == Stage::Scheduled
                && !step.on_demand
                && step.schedule.is_none()
                && self.schedule.is_none()
            {
                return Err(DagError::InvalidStepSchedule {
                    step: step.id.clone(),
                    reason: "scheduled step requires step.schedule or pipeline.schedule"
                        .to_string(),
                });
            }
        }

        let schedule_group_count = self.resolved_schedule_groups().len();
        if schedule_group_count > crate::schedule::MAX_SCHEDULE_GROUPS {
            return Err(DagError::InvalidPipelineSchedule {
                reason: format!(
                    "pipeline defines {schedule_group_count} schedule groups, exceeding limit {}",
                    crate::schedule::MAX_SCHEDULE_GROUPS
                ),
            });
        }

        Ok(waves)
    }

    /// Plans parallel execution waves filtered to `stages` plus their transitive dependencies.
    /// When `stages` is empty, returns all non-on-demand steps and their transitive dependencies.
    pub fn plan_for_stages(&self, stages: &[Stage]) -> Result<Vec<Vec<String>>, DagError> {
        let waves = self.validate_and_plan()?;

        let mut needed: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = self
            .steps
            .iter()
            .filter(|s| !s.on_demand && (stages.is_empty() || stages.contains(&s.stage)))
            .map(|s| s.id.clone())
            .collect();
        if stages.is_empty() || stages.contains(&Stage::Eval) {
            for eval in &self.evals {
                queue.extend(eval.depends_on.iter().cloned());
            }
        }

        while let Some(id) = queue.pop_front() {
            if needed.insert(id.clone())
                && let Some(step) = self.step_by_id(&id)
            {
                for dep in &step.depends_on {
                    queue.push_back(dep.clone());
                }
            }
        }

        Ok(waves
            .into_iter()
            .filter_map(|wave| {
                let filtered: Vec<String> =
                    wave.into_iter().filter(|id| needed.contains(id)).collect();
                (!filtered.is_empty()).then_some(filtered)
            })
            .collect())
    }

    /// Groups non-on-demand `Stage::Scheduled` steps by canonical schedule cadence (`"default"` first when present).
    /// When no `Stage::Scheduled` steps exist at all, preserves legacy top-level `schedule` with empty `step_ids`.
    pub fn resolved_schedule_groups(&self) -> Vec<ResolvedScheduleGroup> {
        let has_any_scheduled_step = self.steps.iter().any(|s| s.stage == Stage::Scheduled);
        let scheduled_steps: Vec<&StepSpec> = self
            .steps
            .iter()
            .filter(|s| s.stage == Stage::Scheduled && !s.on_demand)
            .collect();
        let top_key = self.schedule.as_ref().and_then(ScheduleSpec::canonical_key);

        if scheduled_steps.is_empty() {
            if !has_any_scheduled_step
                && let Some(ref top) = self.schedule
                && top_key.is_some()
            {
                return vec![ResolvedScheduleGroup {
                    group_id: "default".to_string(),
                    schedule: top.clone(),
                    step_ids: Vec::new(),
                }];
            }
            return Vec::new();
        }

        let mut default_steps: Vec<String> = Vec::new();
        let mut custom: BTreeMap<String, (ScheduleSpec, Vec<String>)> = BTreeMap::new();
        for step in scheduled_steps {
            if let Some(ref step_sched) = step.schedule {
                let Some(key) = step_sched.canonical_key() else {
                    continue;
                };
                if top_key.as_deref() == Some(key.as_str()) {
                    default_steps.push(step.id.clone());
                } else {
                    custom
                        .entry(key)
                        .or_insert_with(|| (step_sched.clone(), Vec::new()))
                        .1
                        .push(step.id.clone());
                }
            } else if top_key.is_some() {
                default_steps.push(step.id.clone());
            }
        }

        let mut groups = Vec::new();
        if !default_steps.is_empty()
            && let Some(ref top) = self.schedule
        {
            groups.push(ResolvedScheduleGroup {
                group_id: "default".to_string(),
                schedule: top.clone(),
                step_ids: default_steps,
            });
        }
        for (group_id, (schedule, step_ids)) in custom {
            groups.push(ResolvedScheduleGroup {
                group_id,
                schedule,
                step_ids,
            });
        }
        groups
    }

    /// Plans parallel execution waves restricted to `step_ids` and their transitive `depends_on`.
    pub fn plan_for_step_ids(&self, step_ids: &[String]) -> Result<Vec<Vec<String>>, DagError> {
        let waves = self.validate_and_plan()?;
        if step_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut needed: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        for id in step_ids {
            if self.step_by_id(id).is_none() {
                return Err(DagError::UnknownStepId(id.clone()));
            }
            queue.push_back(id.clone());
        }
        while let Some(id) = queue.pop_front() {
            if needed.insert(id.clone())
                && let Some(step) = self.step_by_id(&id)
            {
                for dep in &step.depends_on {
                    queue.push_back(dep.clone());
                }
            }
        }
        Ok(waves
            .into_iter()
            .filter_map(|wave| {
                let filtered: Vec<String> =
                    wave.into_iter().filter(|id| needed.contains(id)).collect();
                (!filtered.is_empty()).then_some(filtered)
            })
            .collect())
    }

    /// Plans parallel execution waves for a resolved schedule group while banning transitive `Stage::Release` steps.
    pub fn plan_for_schedule_group(
        &self,
        group: &ResolvedScheduleGroup,
    ) -> Result<Vec<Vec<String>>, DagError> {
        let waves = if group.step_ids.is_empty() {
            self.plan_for_stages(&[Stage::PrePr])?
        } else {
            self.plan_for_step_ids(&group.step_ids)?
        };
        for wave in &waves {
            for id in wave {
                if self
                    .step_by_id(id)
                    .is_some_and(|s| s.stage == Stage::Release)
                {
                    return Err(DagError::InvalidPipelineSchedule {
                        reason: format!(
                            "scheduled group '{}' cannot transitively execute release step '{id}'",
                            group.group_id
                        ),
                    });
                }
            }
        }
        Ok(waves)
    }

    /// Plans parallel execution waves matching `schedule` plus transitive `depends_on`.
    pub fn plan_for_schedule(&self, schedule: &ScheduleSpec) -> Result<Vec<Vec<String>>, DagError> {
        self.validate_and_plan()?;
        schedule
            .validate()
            .map_err(|reason| DagError::InvalidPipelineSchedule { reason })?;
        let Some(target_key) = schedule.canonical_key() else {
            return Ok(Vec::new());
        };
        let Some(group) = self
            .resolved_schedule_groups()
            .into_iter()
            .find(|g| g.schedule.canonical_key().as_deref() == Some(target_key.as_str()))
        else {
            return Ok(Vec::new());
        };
        self.plan_for_schedule_group(&group)
    }

    pub fn step_by_id(&self, id: &str) -> Option<&StepSpec> {
        self.steps.iter().find(|s| s.id == id)
    }

    /// Returns all transitive `depends_on` step IDs for `step_id` in deterministic traversal order.
    pub fn transitive_dependencies(&self, step_id: &str) -> Vec<String> {
        let Some(start) = self.step_by_id(step_id) else {
            return vec![];
        };
        let mut visited: HashSet<String> = HashSet::from([step_id.to_string()]);
        let mut queue: VecDeque<String> = start.depends_on.iter().cloned().collect();
        let mut deps = Vec::new();
        while let Some(dep_id) = queue.pop_front() {
            if visited.insert(dep_id.clone()) {
                deps.push(dep_id.clone());
                if let Some(dep_step) = self.step_by_id(&dep_id) {
                    for parent in &dep_step.depends_on {
                        queue.push_back(parent.clone());
                    }
                }
            }
        }
        deps
    }

    /// Resolves upstream dependency interface input globs for `step_id`.
    /// Returns explicit `interface_inputs` when set, otherwise collects transitive `depends_on`
    /// step inputs (treating empty upstream `inputs` as `**/*`). Always returns empty for root steps.
    pub fn upstream_interface_inputs(&self, step_id: &str) -> Vec<String> {
        let Some(step) = self.step_by_id(step_id) else {
            return vec![];
        };
        if step.depends_on.is_empty() {
            return vec![];
        }
        if !step.interface_inputs.is_empty() {
            return step.interface_inputs.clone();
        }
        let mut seen: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        let wildcard = ["**/*".to_string()];
        for dep_id in self.transitive_dependencies(step_id) {
            if let Some(dep_step) = self.step_by_id(&dep_id) {
                let dep_inputs = if dep_step.inputs.is_empty() {
                    &wildcard[..]
                } else {
                    dep_step.inputs.as_slice()
                };
                for glob in dep_inputs.iter().chain(dep_step.interface_inputs.iter()) {
                    if seen.insert(glob.clone()) {
                        out.push(glob.clone());
                    }
                }
            }
        }
        out
    }
}

/// Validates a scheduling `concurrency_group` identifier.
/// Allowed characters: ASCII `[A-Za-z0-9._-]`, length `1..=64`, excluding `.` and `..`.
pub fn validate_concurrency_group_name(group: &str) -> Result<(), &'static str> {
    if group.trim().is_empty() {
        return Err("must not be empty or whitespace");
    }
    if group.len() > MAX_CONCURRENCY_GROUP_LEN {
        return Err("exceeds maximum length of 64 bytes");
    }
    if group == "." || group == ".." {
        return Err("must not be '.' or '..'");
    }
    if !group
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("must contain only ASCII letters, digits, '.', '_', or '-'");
    }
    Ok(())
}

pub fn validate_identifier(id: &str) -> Result<(), &'static str> {
    if id.len() > MAX_STEP_ID_LEN {
        return Err("exceeds maximum length of 128 bytes");
    }
    if id.starts_with('-') || id.starts_with('.') {
        return Err("must not start with '-' or '.'");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err("must contain only ASCII letters, digits, '-', '_', '.', or ':'");
    }
    Ok(())
}

fn validate_step_limits(step: &StepSpec) -> Result<(), DagError> {
    if step.resources.vcpus < MIN_VCPUS || step.resources.vcpus > MAX_VCPUS {
        return Err(DagError::InvalidResourceLimits {
            step: step.id.clone(),
            field: "vcpus",
            value: u64::from(step.resources.vcpus),
            min: u64::from(MIN_VCPUS),
            max: u64::from(MAX_VCPUS),
        });
    }
    if step.resources.memory_mb < MIN_MEMORY_MB || step.resources.memory_mb > MAX_MEMORY_MB {
        return Err(DagError::InvalidResourceLimits {
            step: step.id.clone(),
            field: "memory_mb",
            value: u64::from(step.resources.memory_mb),
            min: u64::from(MIN_MEMORY_MB),
            max: u64::from(MAX_MEMORY_MB),
        });
    }
    if step.resources.timeout_ms < MIN_TIMEOUT_MS || step.resources.timeout_ms > MAX_TIMEOUT_MS {
        return Err(DagError::InvalidResourceLimits {
            step: step.id.clone(),
            field: "timeout_ms",
            value: step.resources.timeout_ms,
            min: MIN_TIMEOUT_MS,
            max: MAX_TIMEOUT_MS,
        });
    }
    if step.flakiness.max_retries > MAX_FLAKINESS_RETRIES {
        return Err(DagError::InvalidFlakinessConfig {
            step: step.id.clone(),
            max_retries: step.flakiness.max_retries,
            max_allowed: MAX_FLAKINESS_RETRIES,
        });
    }
    Ok(())
}

fn validate_argv(step_id: &str, argv: &[String]) -> Result<(), DagError> {
    if argv.first().is_none_or(|c| c.trim().is_empty()) {
        return Err(DagError::EmptyCommand {
            step: step_id.to_string(),
        });
    }
    if argv.iter().any(|arg| arg.contains('\0')) {
        return Err(DagError::InvalidCommandArg {
            step: step_id.to_string(),
        });
    }
    Ok(())
}

fn validate_env_key(step_id: &str, key: &str) -> Result<(), DagError> {
    if key.is_empty() {
        return Err(DagError::InvalidEnv {
            step: step_id.to_string(),
            key: key.to_string(),
            reason: "key must not be empty",
        });
    }
    if key.chars().any(char::is_whitespace) {
        return Err(DagError::InvalidEnv {
            step: step_id.to_string(),
            key: key.to_string(),
            reason: "key must not contain whitespace",
        });
    }
    if key.contains('=') {
        return Err(DagError::InvalidEnv {
            step: step_id.to_string(),
            key: key.to_string(),
            reason: "key must not contain '='",
        });
    }
    if key.contains('\0') {
        return Err(DagError::InvalidEnv {
            step: step_id.to_string(),
            key: key.to_string(),
            reason: "key must not contain NUL byte",
        });
    }
    Ok(())
}

fn validate_step_env(step_id: &str, env: &BTreeMap<String, String>) -> Result<(), DagError> {
    for (key, val) in env {
        validate_env_key(step_id, key)?;
        if val.contains('\0') {
            return Err(DagError::InvalidEnv {
                step: step_id.to_string(),
                key: key.clone(),
                reason: "value must not contain NUL byte",
            });
        }
    }
    Ok(())
}

/// Normalizes a service identifier into an uppercase ASCII environment variable prefix.
pub fn normalize_service_env_prefix(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_underscore = false;
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push((b as char).to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    if out.ends_with('_') {
        out.pop();
    }
    out
}

fn is_valid_branch_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_STEP_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn extract_authority_host(authority: &str) -> &str {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return "";
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return "";
        }
        return ipv6;
    }
    authority.split(':').next().unwrap_or("")
}

fn is_valid_neon_api_url(raw: &str) -> bool {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = extract_authority_host(authority);
    if is_https {
        !host.is_empty()
    } else {
        matches!(host, "127.0.0.1" | "localhost" | "::1")
    }
}

fn is_valid_rfc1123_label(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 63
        && !raw.starts_with('-')
        && !raw.ends_with('-')
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_k8s_storage_size(raw: &str) -> bool {
    let digit_end = raw.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_end == 0 {
        return false;
    }
    let (digits, suffix) = raw.split_at(digit_end);
    if !digits.bytes().any(|b| b != b'0') {
        return false;
    }
    matches!(
        suffix,
        "" | "Ki" | "Mi" | "Gi" | "Ti" | "K" | "M" | "G" | "T"
    )
}

fn is_valid_readiness_path(raw: &str) -> bool {
    raw.starts_with('/')
        && !raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        && !raw.split('/').any(|seg| seg == "..")
}

fn validate_service_branch_hook(
    step_id: &str,
    service: &str,
    hook: &ServiceBranchHook,
) -> Result<(), DagError> {
    let invalid = |reason: &'static str| DagError::InvalidServiceConfig {
        step: step_id.to_string(),
        service: service.to_string(),
        reason,
    };
    match hook {
        ServiceBranchHook::Neon {
            project_id,
            parent_branch_id,
            api_base_url,
        } => {
            if !is_valid_branch_id(project_id) {
                return Err(invalid("neon project_id is invalid"));
            }
            if let Some(parent) = parent_branch_id
                && !is_valid_branch_id(parent)
            {
                return Err(invalid("neon parent_branch_id is invalid"));
            }
            if !is_valid_neon_api_url(api_base_url) {
                return Err(invalid(
                    "neon api_base_url must be https:// or loopback http:// without userinfo",
                ));
            }
        }
        ServiceBranchHook::K8sVolumeSnapshot {
            snapshot_class,
            source_snapshot,
            namespace,
            storage_size,
        } => {
            if !is_valid_rfc1123_label(snapshot_class) {
                return Err(invalid("snapshot_class must be a valid RFC 1123 DNS label"));
            }
            if !is_valid_rfc1123_label(source_snapshot) {
                return Err(invalid(
                    "source_snapshot must be a valid RFC 1123 DNS label",
                ));
            }
            if let Some(ns) = namespace
                && !is_valid_rfc1123_label(ns)
            {
                return Err(invalid("namespace must be a valid RFC 1123 DNS label"));
            }
            if !is_valid_k8s_storage_size(storage_size) {
                return Err(invalid(
                    "storage_size must be a positive Kubernetes quantity",
                ));
            }
        }
    }
    Ok(())
}

fn validate_step_services(step: &StepSpec) -> Result<(), DagError> {
    if step.services.len() > MAX_SERVICES_PER_STEP {
        return Err(DagError::TooManyServices {
            step: step.id.clone(),
            count: step.services.len(),
            max_allowed: MAX_SERVICES_PER_STEP,
        });
    }
    let mut seen_names = HashSet::new();
    for svc in &step.services {
        let invalid = |reason: &'static str| DagError::InvalidServiceConfig {
            step: step.id.clone(),
            service: svc.name.clone(),
            reason,
        };
        if svc.name.trim().is_empty() {
            return Err(invalid("service name must not be empty"));
        }
        if let Err(reason) = validate_identifier(&svc.name) {
            return Err(invalid(reason));
        }
        if normalize_service_env_prefix(&svc.name).is_empty() {
            return Err(invalid(
                "service name must contain at least one ASCII alphanumeric character",
            ));
        }
        if !seen_names.insert(svc.name.clone()) {
            return Err(DagError::DuplicateServiceName {
                step: step.id.clone(),
                service: svc.name.clone(),
            });
        }
        if !svc.command.is_empty() {
            validate_argv(&step.id, &svc.command)?;
        }
        if let Some(ref cp) = svc.config_path
            && !is_safe_relative_path_str(cp, false)
        {
            return Err(invalid(
                "config_path must be a safe workspace-relative path",
            ));
        }
        if let Some(ref sd) = svc.snapshot_dir
            && !is_safe_relative_path_str(sd, false)
        {
            return Err(invalid(
                "snapshot_dir must be a safe workspace-relative path",
            ));
        }
        if let Some(ref rp) = svc.readiness_path
            && !is_valid_readiness_path(rp)
        {
            return Err(invalid(
                "readiness_path must start with '/' and contain no traversal, whitespace, or backslashes",
            ));
        }
        if !(MIN_SERVICE_STARTUP_TIMEOUT_MS..=MAX_SERVICE_STARTUP_TIMEOUT_MS)
            .contains(&svc.startup_timeout_ms)
        {
            return Err(invalid("startup_timeout_ms must be between 100 and 120000"));
        }
        validate_step_env(&step.id, &svc.env)?;
        if svc.kind != ServiceKind::Molock && (svc.session_isolation || svc.verify_requests) {
            return Err(invalid(
                "session_isolation and verify_requests are only supported for molock services",
            ));
        }
        if let Some(ref hook) = svc.branch_hook {
            validate_service_branch_hook(&step.id, &svc.name, hook)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_step(id: &str, deps: &[&str]) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: vec!["echo".into(), id.into()],
            commands: vec![],
            workdir: ".".into(),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            inputs: vec!["**/*".into()],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: BTreeMap::new(),
            cache_policy: CachePolicy::ReadWrite,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
        }
    }

    #[test]
    fn plans_parallel_waves() {
        let dag = DagSpec {
            schema_version: "1.0".into(),
            name: "test".into(),
            steps: vec![
                mk_step("lint", &[]),
                mk_step("check", &[]),
                mk_step("test", &["check"]),
                mk_step("package", &["lint", "test"]),
            ],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        let waves = dag.validate_and_plan().unwrap();
        assert_eq!(
            waves,
            vec![vec!["check", "lint"], vec!["test"], vec!["package"]]
        );
    }

    #[test]
    fn rejects_cycle() {
        let dag = DagSpec {
            schema_version: "1.0".into(),
            name: "cycle".into(),
            steps: vec![
                mk_step("root", &[]),
                mk_step("a", &["root", "b"]),
                mk_step("b", &["a"]),
            ],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        let err = dag.validate_and_plan().unwrap_err();
        match err {
            DagError::CycleDetected(mut stuck) => {
                stuck.sort();
                assert_eq!(stuck, vec!["a", "b"]);
            }
            other => panic!("expected CycleDetected, got {other:?}"),
        }
    }

    #[test]
    fn deserializes_defaults_and_looks_up_step_by_id() {
        let json = r#"{
            "name": "minimal",
            "steps": [
                { "id": "lint", "command": ["cargo", "fmt", "--check"], "flakiness": {} }
            ],
            "evals": [
                { "id": "quality", "rubric": "Check clarity" }
            ]
        }"#;
        let dag: DagSpec = serde_json::from_str(json).unwrap();
        assert_eq!(dag.schema_version, "1.0");
        assert_eq!(dag.validate_and_plan().unwrap(), vec![vec!["lint"]]);

        let step = dag.step_by_id("lint").unwrap();
        assert_eq!(step.id, "lint");
        assert_eq!(step.workdir, ".");
        assert_eq!(step.inputs, vec!["**/*"]);
        assert_eq!(step.flakiness.max_retries, 2);
        assert_eq!(step.resources.vcpus, 1);
        assert_eq!(step.resources.memory_mb, 512);
        assert_eq!(step.resources.timeout_ms, 60_000);
        assert!(dag.step_by_id("missing").is_none());

        assert_eq!(dag.evals[0].model_profile, "default-judge");
        assert!(dag.schedule.is_none());
    }

    #[test]
    fn stage_parse_and_plan_for_stages_filters_with_transitive_deps() {
        assert_eq!(Stage::parse_opt("pre_pr"), Some(Stage::PrePr));
        assert_eq!(Stage::parse_opt(" post_merge "), Some(Stage::PostMerge));
        assert_eq!(Stage::parse_opt("post_pr"), Some(Stage::PostMerge));
        assert_eq!(Stage::parse_opt("release"), Some(Stage::Release));
        assert_eq!(Stage::parse_opt("scheduled"), Some(Stage::Scheduled));
        assert_eq!(Stage::parse_opt("eval"), Some(Stage::Eval));
        assert_eq!(Stage::parse_opt(""), None);
        assert_eq!(Stage::parse_opt("all"), None);
        assert_eq!(Stage::parse_opt("unknown"), None);

        assert_eq!(Stage::PrePr.as_str(), "pre_pr");
        assert_eq!(Stage::PostMerge.as_str(), "post_merge");
        assert_eq!(Stage::Release.as_str(), "release");
        assert_eq!(Stage::Scheduled.as_str(), "scheduled");
        assert_eq!(Stage::Eval.as_str(), "eval");

        let json = r#"{
            "name": "multi-stage",
            "schedule": { "cron": "15 3 * * 1-5" },
            "steps": [
                { "id": "lint", "command": ["echo", "lint"], "stage": "pre_pr" },
                { "id": "doc", "command": ["echo", "doc"], "depends_on": ["lint"], "stage": "pre_pr" },
                { "id": "check", "command": ["echo", "check"], "stage": "pre_pr" },
                { "id": "deploy", "command": ["echo", "deploy"], "depends_on": ["check"], "stage": "post_pr" },
                { "id": "sign", "command": ["echo", "sign"], "depends_on": ["deploy"], "stage": "release" },
                { "id": "rel_standalone", "command": ["echo", "rel"], "stage": "release" }
            ]
        }"#;
        let dag: DagSpec = serde_json::from_str(json).unwrap();
        assert_eq!(
            dag.schedule,
            Some(ScheduleSpec {
                cron: Some("15 3 * * 1-5".into()),
                interval_secs: None,
            })
        );
        assert_eq!(dag.step_by_id("deploy").unwrap().stage, Stage::PostMerge);

        // Empty stage filter returns full validated waves
        let all_waves = dag.plan_for_stages(&[]).unwrap();
        assert_eq!(all_waves.len(), 3);

        // PrePr only excludes PostMerge and Release steps
        let pre_pr_waves = dag.plan_for_stages(&[Stage::PrePr]).unwrap();
        assert_eq!(pre_pr_waves, vec![vec!["check", "lint"], vec!["doc"]]);

        // PostMerge pulls its transitive PrePr dependency (`check`)
        let post_merge_waves = dag.plan_for_stages(&[Stage::PostMerge]).unwrap();
        assert_eq!(post_merge_waves, vec![vec!["check"], vec!["deploy"]]);

        // Release pulls 2-hop transitive deps (`check` -> `deploy` -> `sign`) plus `rel_standalone`
        let release_waves = dag.plan_for_stages(&[Stage::Release]).unwrap();
        assert_eq!(
            release_waves,
            vec![
                vec!["check", "rel_standalone"],
                vec!["deploy"],
                vec!["sign"],
            ]
        );

        // Unmatched stage drops all empty waves cleanly
        assert_eq!(
            dag.plan_for_stages(&[Stage::Scheduled]).unwrap(),
            Vec::<Vec<String>>::new()
        );

        // Standalone release-only drops wave 1 (`doc`) completely
        let standalone_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "drop-empty-wave".into(),
            steps: vec![
                mk_step("lint", &[]),
                mk_step("doc", &["lint"]),
                StepSpec {
                    stage: Stage::Release,
                    ..mk_step("rel", &[])
                },
            ],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert_eq!(
            standalone_dag.plan_for_stages(&[Stage::Release]).unwrap(),
            vec![vec!["rel"]]
        );

        // Invalid DAG returns error even for filtered plans
        let invalid_dag = DagSpec {
            schema_version: "2.0".into(),
            name: "bad".into(),
            steps: vec![mk_step("a", &[])],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            invalid_dag.plan_for_stages(&[Stage::PrePr]).unwrap_err(),
            DagError::UnsupportedSchemaVersion(v) if v == "2.0"
        ));

        let go_dag: DagSpec = serde_json::from_str(
            r#"{ "name": "go-ci", "steps": [{ "id": "t", "command": ["go", "test"], "distiller": "go", "isolation": "ephemeral_vm" }] }"#,
        )
        .unwrap();
        assert_eq!(go_dag.steps[0].distiller, DistillerKind::Go);
        assert_eq!(go_dag.steps[0].isolation, IsolationTier::EphemeralVm);

        let sarif_dag: DagSpec = serde_json::from_str(
            r#"{ "name": "sarif-ci", "steps": [{ "id": "sast", "command": ["uirapia", "scan", "."], "distiller": "sarif" }] }"#,
        )
        .unwrap();
        assert_eq!(sarif_dag.steps[0].distiller, DistillerKind::Sarif);
        assert_eq!(
            serde_json::to_string(&DistillerKind::Sarif).unwrap(),
            "\"sarif\""
        );

        let warm_dag: DagSpec = serde_json::from_str(
            r#"{ "name": "warm-ci", "steps": [{ "id": "t", "command": ["echo", "ok"], "isolation": "warm" }] }"#,
        )
        .unwrap();
        assert_eq!(warm_dag.steps[0].isolation, IsolationTier::Warm);
        assert_eq!(mk_step("d", &[]).isolation, IsolationTier::Auto);
    }

    #[test]
    fn resolves_upstream_interface_inputs_and_rejects_interface_inputs_without_dependency() {
        let valid_json = r#"{
            "name": "ast-boundary",
            "steps": [
                { "id": "fmt", "command": ["echo", "fmt"], "inputs": ["**/*.rs"] },
                { "id": "core", "command": ["echo", "core"], "inputs": ["crates/core/**/*.rs"], "ast_early_cutoff": { "enabled": true, "languages": ["rust"] } },
                {
                    "id": "mid",
                    "depends_on": ["core"],
                    "command": ["echo", "mid"],
                    "inputs": ["crates/mid/**/*.rs"],
                    "ast_early_cutoff": { "enabled": true, "languages": ["rust"] }
                },
                {
                    "id": "app",
                    "depends_on": ["fmt", "mid"],
                    "command": ["echo", "app"],
                    "inputs": ["crates/app/**/*.rs"],
                    "interface_inputs": ["crates/mid/**/*.rs"],
                    "ast_early_cutoff": { "enabled": true, "languages": ["rust"] }
                },
                {
                    "id": "leaf",
                    "depends_on": ["core", "app"],
                    "command": ["echo", "leaf"],
                    "inputs": ["crates/leaf/**/*.rs"],
                    "ast_early_cutoff": { "enabled": true, "languages": ["rust"] }
                },
                {
                    "id": "plain",
                    "depends_on": ["core"],
                    "command": ["echo", "plain"],
                    "inputs": ["crates/plain/**/*.rs"]
                }
            ]
        }"#;
        let dag: DagSpec = serde_json::from_str(valid_json).unwrap();
        assert!(dag.validate_and_plan().is_ok());

        // Root steps have no upstream dependencies or interface inputs even when ast_early_cutoff is enabled.
        assert!(dag.transitive_dependencies("core").is_empty());
        assert!(dag.upstream_interface_inputs("core").is_empty());

        // `mid` has `ast_early_cutoff` enabled and inherits transitive `depends_on` inputs (`core`).
        assert_eq!(dag.transitive_dependencies("mid"), vec!["core"]);
        assert_eq!(
            dag.upstream_interface_inputs("mid"),
            vec!["crates/core/**/*.rs"]
        );

        // `app` overrides transitive deps (`fmt`'s `**/*.rs`) via explicit `interface_inputs`.
        let mut app_deps = dag.transitive_dependencies("app");
        app_deps.sort();
        assert_eq!(app_deps, vec!["core", "fmt", "mid"]);
        assert_eq!(
            dag.upstream_interface_inputs("app"),
            vec!["crates/mid/**/*.rs"]
        );

        // `leaf` inherits deduplicated inputs + interface_inputs from transitive deps (`core`, `app`, `fmt`, `mid`).
        let leaf_up = dag.upstream_interface_inputs("leaf");
        assert_eq!(
            leaf_up,
            vec![
                "crates/core/**/*.rs",
                "crates/app/**/*.rs",
                "crates/mid/**/*.rs",
                "**/*.rs",
                "crates/mid/**/*.rs",
            ]
            .into_iter()
            .fold(Vec::<String>::new(), |mut acc, s| {
                if !acc.contains(&s.to_string()) {
                    acc.push(s.to_string());
                }
                acc
            })
        );

        // `plain` has `ast_early_cutoff` disabled and no explicit `interface_inputs`, so it MUST still
        // inherit transitive `depends_on` inputs (`core`) for sound EXACT_CAS keying.
        assert_eq!(
            dag.upstream_interface_inputs("plain"),
            vec!["crates/core/**/*.rs"]
        );
        assert!(dag.upstream_interface_inputs("missing").is_empty());

        // `interface_inputs` without `depends_on` MUST fail validation.
        let invalid_json = r#"{
            "name": "bad-interface-inputs",
            "steps": [
                {
                    "id": "orphan",
                    "command": ["echo", "orphan"],
                    "inputs": ["crates/app/**/*.rs"],
                    "interface_inputs": ["crates/core/**/*.rs"],
                    "ast_early_cutoff": { "enabled": true, "languages": ["rust"] }
                }
            ]
        }"#;
        let bad_dag: DagSpec = serde_json::from_str(invalid_json).unwrap();
        let err = bad_dag.validate_and_plan().unwrap_err();
        assert!(matches!(
            err,
            DagError::InterfaceInputsWithoutDependency { ref step } if step == "orphan"
        ));
    }

    #[test]
    fn validates_step_workdir_inputs_interface_inputs_and_outputs() {
        // Valid paths: `""` and `"."` workdir, `src/range..test.rs`, `1:foo` (digit prefix, not drive letter), `a` (1-char), globs.
        let mut valid_step = mk_step("build", &["prep"]);
        valid_step.workdir = "".into();
        valid_step.inputs = vec!["src/range..test.rs".into(), "1:foo".into(), "a".into()];
        valid_step.interface_inputs = vec!["crates/core/**/range..api.rs".into()];
        valid_step.outputs = vec!["dist/app..bundle.js".into()];

        let valid_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "valid-paths".into(),
            steps: vec![mk_step("prep", &[]), valid_step],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert_eq!(
            valid_dag.validate_and_plan().unwrap(),
            vec![vec!["prep"], vec!["build"]]
        );

        let mut dot_workdir = mk_step("dot", &[]);
        dot_workdir.workdir = ".".into();
        let dot_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "dot-workdir".into(),
            steps: vec![dot_workdir],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert_eq!(dot_dag.validate_and_plan().unwrap(), vec![vec!["dot"]]);

        // Reject unsafe `workdir` values.
        for bad_wd in [
            "/etc",
            "\\etc",
            "../outside",
            "a/../../b",
            "a\\..\\b",
            "C:",
            "C:foo",
            "c:\\bar",
            "sub\0dir",
        ] {
            let mut s = mk_step("bad_wd", &[]);
            s.workdir = bad_wd.into();
            let dag = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-wd".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            let err = dag.validate_and_plan().unwrap_err();
            assert!(
                matches!(
                    err,
                    DagError::UnsafePath { ref step, field: "workdir", ref path }
                    if step == "bad_wd" && path == bad_wd
                ),
                "expected UnsafePath workdir for {bad_wd:?}, got {err:?}"
            );
        }

        // Reject unsafe `inputs`, `interface_inputs`, and `outputs`.
        let unsafe_patterns = [
            "",
            "src\0lib.rs",
            "/etc/passwd",
            "\\Windows\\System32",
            "C:",
            "C:\\secret",
            "../escape.txt",
            "a/../../b.rs",
            "a\\..\\b.rs",
        ];
        for bad in unsafe_patterns {
            let mut s_in = mk_step("s_in", &[]);
            s_in.inputs = vec![bad.into()];
            let err_in = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-in".into(),
                steps: vec![s_in],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err();
            assert!(matches!(
                err_in,
                DagError::UnsafePath { ref step, field: "inputs", ref path }
                if step == "s_in" && path == bad
            ));

            let mut s_iface = mk_step("s_iface", &["prep"]);
            s_iface.interface_inputs = vec![bad.into()];
            let err_iface = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-iface".into(),
                steps: vec![mk_step("prep", &[]), s_iface],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err();
            assert!(matches!(
                err_iface,
                DagError::UnsafePath { ref step, field: "interface_inputs", ref path }
                if step == "s_iface" && path == bad
            ));

            let mut s_out = mk_step("s_out", &[]);
            s_out.outputs = vec![bad.into()];
            let err_out = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-out".into(),
                steps: vec![s_out],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err();
            assert!(matches!(
                err_out,
                DagError::UnsafePath { ref step, field: "outputs", ref path }
                if step == "s_out" && path == bad
            ));
        }
    }

    #[test]
    fn validates_step_ids_commands_and_eval_specs_strictly() {
        let mk_eval = |id: &str, deps: &[&str], rubric: &str| EvalSpec {
            id: id.into(),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            model_profile: "default-judge".into(),
            rubric: rubric.into(),
            blocking: false,
        };

        // 1. Empty steps rejected.
        let empty_steps = DagSpec {
            schema_version: "1.0".into(),
            name: "empty".into(),
            steps: vec![],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            empty_steps.validate_and_plan().unwrap_err(),
            DagError::EmptySteps
        ));

        // 2. Empty and whitespace-only step.id rejected.
        for bad_id in ["", "   ", "\t\n"] {
            let dag = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-step-id".into(),
                steps: vec![mk_step(bad_id, &[])],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            let err = dag.validate_and_plan().unwrap_err();
            assert!(
                matches!(err, DagError::EmptyStepId),
                "expected EmptyStepId for step.id={bad_id:?}, got {err:?}"
            );
        }

        // 3. Empty command vector, empty command[0], and whitespace command[0] rejected,
        //    while non-empty program with empty arg is allowed.
        for bad_cmd in [vec![], vec!["".into()], vec!["  \t".into()]] {
            let mut s = mk_step("bad_cmd", &[]);
            s.command = bad_cmd;
            let dag = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-cmd".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            assert!(matches!(
                dag.validate_and_plan().unwrap_err(),
                DagError::EmptyCommand { ref step } if step == "bad_cmd"
            ));
        }
        let mut ok_cmd = mk_step("ok_cmd", &[]);
        ok_cmd.command = vec!["echo".into(), "".into()];
        assert!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "ok-cmd".into(),
                steps: vec![ok_cmd],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .is_ok()
        );

        // 4. Duplicate step id rejected.
        let dup_steps = DagSpec {
            schema_version: "1.0".into(),
            name: "dup-step".into(),
            steps: vec![mk_step("s1", &[]), mk_step("s1", &[])],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            dup_steps.validate_and_plan().unwrap_err(),
            DagError::DuplicateStepId(ref id) if id == "s1"
        ));

        // 5. Empty/whitespace eval.id rejected.
        for bad_eval_id in ["", "   "] {
            let dag = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-eval-id".into(),
                steps: vec![mk_step("s1", &[])],
                evals: vec![mk_eval(bad_eval_id, &["s1"], "Check safety")],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            assert!(matches!(
                dag.validate_and_plan().unwrap_err(),
                DagError::EmptyEvalId
            ));
        }

        // 6. Empty/whitespace eval.rubric rejected.
        for bad_rubric in ["", "  \n "] {
            let dag = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-rubric".into(),
                steps: vec![mk_step("s1", &[])],
                evals: vec![mk_eval("e1", &["s1"], bad_rubric)],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            assert!(matches!(
                dag.validate_and_plan().unwrap_err(),
                DagError::EmptyEvalRubric { ref eval } if eval == "e1"
            ));
        }

        // 7. Duplicate IDs across steps + evals and eval + eval rejected.
        let step_eval_collision = DagSpec {
            schema_version: "1.0".into(),
            name: "step-eval-dup".into(),
            steps: vec![mk_step("judge", &[])],
            evals: vec![mk_eval("judge", &[], "Check safety")],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            step_eval_collision.validate_and_plan().unwrap_err(),
            DagError::DuplicateEvalId(ref id) if id == "judge"
        ));

        let eval_eval_collision = DagSpec {
            schema_version: "1.0".into(),
            name: "eval-eval-dup".into(),
            steps: vec![mk_step("s1", &[])],
            evals: vec![
                mk_eval("judge", &["s1"], "Check 1"),
                mk_eval("judge", &["s1"], "Check 2"),
            ],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            eval_eval_collision.validate_and_plan().unwrap_err(),
            DagError::DuplicateEvalId(ref id) if id == "judge"
        ));

        // 8. Unknown depends_on in evals (and referencing another eval ID) rejected.
        let eval_unknown_dep = DagSpec {
            schema_version: "1.0".into(),
            name: "eval-unknown-dep".into(),
            steps: vec![mk_step("s1", &[])],
            evals: vec![mk_eval("judge", &["missing"], "Check safety")],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            eval_unknown_dep.validate_and_plan().unwrap_err(),
            DagError::UnknownDependency { ref step, ref dep }
            if step == "judge" && dep == "missing"
        ));

        let eval_depends_on_eval = DagSpec {
            schema_version: "1.0".into(),
            name: "eval-dep-eval".into(),
            steps: vec![mk_step("s1", &[])],
            evals: vec![
                mk_eval("e1", &["s1"], "Check 1"),
                mk_eval("e2", &["e1"], "Check 2"),
            ],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            eval_depends_on_eval.validate_and_plan().unwrap_err(),
            DagError::UnknownDependency { ref step, ref dep }
            if step == "e2" && dep == "e1"
        ));

        // 9. Step depending on an eval ID must also be rejected as unknown dependency.
        let step_depends_on_eval = DagSpec {
            schema_version: "1.0".into(),
            name: "step-dep-eval".into(),
            steps: vec![mk_step("s1", &["e1"])],
            evals: vec![mk_eval("e1", &[], "Check 1")],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            step_depends_on_eval.validate_and_plan().unwrap_err(),
            DagError::UnknownDependency { ref step, ref dep }
            if step == "s1" && dep == "e1"
        ));

        // 10. Valid eval referencing an existing step passes.
        let valid_eval_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "valid-eval".into(),
            steps: vec![mk_step("s1", &[])],
            evals: vec![mk_eval("e1", &["s1"], "Check safety")],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert_eq!(
            valid_eval_dag.validate_and_plan().unwrap(),
            vec![vec!["s1"]]
        );
    }

    #[test]
    fn upstream_inputs_include_empty_as_wildcard_and_reject_invalid_globs_and_plan_eval_deps() {
        // 1. Upstream step with `inputs: []` contributes `**/*` even when ast_early_cutoff is disabled.
        let mut up_empty = mk_step("up_empty", &[]);
        up_empty.inputs = vec![];
        let mut up_scoped = mk_step("up_scoped", &["up_empty"]);
        up_scoped.inputs = vec!["crates/a/**/*.rs".into()];
        let mut down_plain = mk_step("down_plain", &["up_scoped"]);
        down_plain.inputs = vec!["crates/b/**/*.rs".into()];
        let dag = DagSpec {
            schema_version: "1.0".into(),
            name: "upstream-empty-inputs".into(),
            steps: vec![up_empty, up_scoped, down_plain],
            evals: vec![EvalSpec {
                id: "eval_gate".into(),
                depends_on: vec!["up_scoped".into()],
                model_profile: "default-judge".into(),
                rubric: "check".into(),
                blocking: true,
            }],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(dag.validate_and_plan().is_ok());
        assert_eq!(
            dag.upstream_interface_inputs("down_plain"),
            vec!["crates/a/**/*.rs", "**/*"]
        );

        // `Stage::Eval` pulls eval's `depends_on` transitive dependencies, while `Stage::Scheduled` does not.
        assert_eq!(
            dag.plan_for_stages(&[Stage::Eval]).unwrap(),
            vec![vec!["up_empty"], vec!["up_scoped"]]
        );
        assert!(dag.plan_for_stages(&[Stage::Scheduled]).unwrap().is_empty());

        // 2. Invalid glob syntax in inputs, interface_inputs, and outputs fails with InvalidGlob.
        let bad_glob = "crates/[core/**/*.rs";
        let mut bad_in = mk_step("s_in", &[]);
        bad_in.inputs = vec![bad_glob.into()];
        let err_in = DagSpec {
            schema_version: "1.0".into(),
            name: "bad-glob-in".into(),
            steps: vec![bad_in],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        }
        .validate_and_plan()
        .unwrap_err();
        assert!(matches!(
            err_in,
            DagError::InvalidGlob { ref step, field: "inputs", ref pattern, .. }
            if step == "s_in" && pattern == bad_glob
        ));

        let mut bad_iface = mk_step("s_iface", &["prep"]);
        bad_iface.interface_inputs = vec!["crates/{unclosed".into()];
        let err_iface = DagSpec {
            schema_version: "1.0".into(),
            name: "bad-glob-iface".into(),
            steps: vec![mk_step("prep", &[]), bad_iface],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        }
        .validate_and_plan()
        .unwrap_err();
        assert!(matches!(
            err_iface,
            DagError::InvalidGlob { ref step, field: "interface_inputs", .. }
            if step == "s_iface"
        ));

        let mut bad_out = mk_step("s_out", &[]);
        bad_out.outputs = vec![bad_glob.into()];
        let err_out = DagSpec {
            schema_version: "1.0".into(),
            name: "bad-glob-out".into(),
            steps: vec![bad_out],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        }
        .validate_and_plan()
        .unwrap_err();
        assert!(matches!(
            err_out,
            DagError::InvalidGlob { ref step, field: "outputs", .. }
            if step == "s_out"
        ));
    }

    #[test]
    fn issue_73_validates_multi_command_static_env_and_cache_tokens() {
        // 1. Single-command step preserves backward-compatible tokens and effective_commands.
        let single = mk_step("single", &[]);
        assert_eq!(single.effective_commands(), vec![&single.command[..]]);
        assert_eq!(single.cache_command_tokens(), vec!["echo", "single"]);

        // 2. Empty StepSpec (neither command nor commands) produces empty effective_commands/tokens
        //    and fails DAG validation with EmptyCommand.
        let mut empty_both = mk_step("empty_both", &[]);
        empty_both.command.clear();
        assert!(empty_both.effective_commands().is_empty());
        assert!(empty_both.cache_command_tokens().is_empty());
        let err_empty = DagSpec {
            schema_version: "1.0".into(),
            name: "empty-both".into(),
            steps: vec![empty_both],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        }
        .validate_and_plan()
        .unwrap_err();
        assert!(matches!(
            err_empty,
            DagError::EmptyCommand { ref step } if step == "empty_both"
        ));

        // 3. Specifying both `command` and `commands` simultaneously is rejected.
        let mut both_set = mk_step("both_set", &[]);
        both_set.commands = vec![vec!["true".into()]];
        let err_both = DagSpec {
            schema_version: "1.0".into(),
            name: "both-set".into(),
            steps: vec![both_set],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        }
        .validate_and_plan()
        .unwrap_err();
        assert!(matches!(
            err_both,
            DagError::ConflictingCommands { ref step } if step == "both_set"
        ));

        // 4. Multi-command JSON deserialization omits `command`, parses `commands` + `env`,
        //    and produces unambiguous length-delimited cache tokens.
        let multi_json = r#"{
            "name": "multi-cmd",
            "steps": [
                {
                    "id": "lint-and-test",
                    "commands": [["cargo", "fmt"], ["cargo", "test", "--lib"]],
                    "env": { "RUST_BACKTRACE": "1", "CARGO_TERM_COLOR": "always" }
                }
            ]
        }"#;
        let dag: DagSpec = serde_json::from_str(multi_json).unwrap();
        assert!(dag.validate_and_plan().is_ok());
        let multi_step = dag.step_by_id("lint-and-test").unwrap();
        assert!(multi_step.command.is_empty());
        assert_eq!(
            multi_step.effective_commands(),
            vec![
                &["cargo".to_string(), "fmt".to_string()][..],
                &["cargo".to_string(), "test".to_string(), "--lib".to_string()][..],
            ]
        );
        assert_eq!(
            multi_step.env.get("RUST_BACKTRACE").map(String::as_str),
            Some("1")
        );

        let mut split_a = mk_step("split_a", &[]);
        split_a.command.clear();
        split_a.commands = vec![vec!["a".into(), "b".into()], vec!["c".into()]];

        let mut split_b = mk_step("split_b", &[]);
        split_b.command.clear();
        split_b.commands = vec![vec!["a".into()], vec!["b".into(), "c".into()]];

        let mut flat_c = mk_step("flat_c", &[]);
        flat_c.command = vec!["a".into(), "b".into(), "c".into()];

        assert_eq!(
            split_a.cache_command_tokens(),
            vec!["__sumex_commands_v1__", "2", "a", "b", "1", "c"]
        );
        assert_eq!(
            split_b.cache_command_tokens(),
            vec!["__sumex_commands_v1__", "1", "a", "2", "b", "c"]
        );
        assert_ne!(
            split_a.cache_command_tokens(),
            split_b.cache_command_tokens()
        );
        assert_ne!(
            split_a.cache_command_tokens(),
            flat_c.cache_command_tokens()
        );

        // 5. Multi-command rejects empty inner vectors, blank argv[0], and NUL bytes in args.
        for bad_cmds in [
            vec![vec![]],
            vec![vec!["true".into()], vec![]],
            vec![vec!["  \t".into()]],
        ] {
            let mut s = mk_step("bad_multi", &[]);
            s.command.clear();
            s.commands = bad_cmds;
            let err = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-multi".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err();
            assert!(matches!(
                err,
                DagError::EmptyCommand { ref step } if step == "bad_multi"
            ));
        }

        let mut nul_single = mk_step("nul_single", &[]);
        nul_single.command = vec!["echo".into(), "bad\0arg".into()];
        assert!(matches!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "nul-single".into(),
                steps: vec![nul_single],
                evals: vec![],
                schedule: None, concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err(),
            DagError::InvalidCommandArg { ref step } if step == "nul_single"
        ));

        let mut nul_multi = mk_step("nul_multi", &[]);
        nul_multi.command.clear();
        nul_multi.commands = vec![vec!["true".into()], vec!["echo".into(), "bad\0arg".into()]];
        assert!(matches!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "nul-multi".into(),
                steps: vec![nul_multi],
                evals: vec![],
                schedule: None, concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err(),
            DagError::InvalidCommandArg { ref step } if step == "nul_multi"
        ));

        // 6. Static env validation rejects empty, whitespace, '=', NUL in keys, and NUL in values.
        for (bad_k, bad_v, expected_reason) in [
            ("", "1", "empty"),
            ("   ", "1", "whitespace"),
            ("FOO BAR", "1", "whitespace"),
            ("FOO=BAR", "1", "'='"),
            ("FOO\0BAR", "1", "NUL"),
            ("GOOD_KEY", "bad\0val", "NUL"),
        ] {
            let mut s = mk_step("bad_env", &[]);
            s.env.insert(bad_k.into(), bad_v.into());
            let err = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-env".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    DagError::InvalidEnv { ref step, ref key, reason }
                    if step == "bad_env" && key == bad_k && reason.contains(expected_reason)
                ),
                "expected InvalidEnv containing {expected_reason} for ({bad_k:?}, {bad_v:?}), got {err:?}"
            );
        }
    }

    #[test]
    fn issue_168_flakiness_config_default_matches_serde_default() {
        let def = FlakinessConfig::default();
        assert!(!def.retry_on_fail);
        assert_eq!(def.max_retries, 2);

        let from_empty_json: FlakinessConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty_json.retry_on_fail, def.retry_on_fail);
        assert_eq!(from_empty_json.max_retries, def.max_retries);
    }

    #[test]
    fn issue_201_distiller_and_isolation_as_str_canonical_values() {
        assert_eq!(DistillerKind::Auto.as_str(), "auto");
        assert_eq!(DistillerKind::Cargo.as_str(), "cargo");
        assert_eq!(DistillerKind::Tsc.as_str(), "tsc");
        assert_eq!(DistillerKind::Jest.as_str(), "jest");
        assert_eq!(DistillerKind::Pytest.as_str(), "pytest");
        assert_eq!(DistillerKind::Go.as_str(), "go");
        assert_eq!(DistillerKind::Junit.as_str(), "junit");
        assert_eq!(DistillerKind::Sarif.as_str(), "sarif");
        assert_eq!(DistillerKind::Generic.as_str(), "generic");

        for (raw, expected) in [
            ("\"jest\"", DistillerKind::Jest),
            ("\"vitest\"", DistillerKind::Jest),
            ("\"junit\"", DistillerKind::Junit),
            ("\"maven\"", DistillerKind::Junit),
            ("\"gradle\"", DistillerKind::Junit),
            ("\"javac\"", DistillerKind::Junit),
        ] {
            let parsed: DistillerKind = serde_json::from_str(raw).unwrap();
            assert_eq!(parsed, expected, "raw={raw}");
        }

        assert_eq!(IsolationTier::Auto.as_str(), "auto");
        assert_eq!(IsolationTier::Warm.as_str(), "warm");
        assert_eq!(IsolationTier::EphemeralVm.as_str(), "ephemeral_vm");
    }

    #[test]
    fn issue_203_validates_step_and_eval_identifiers() {
        let mk_dag = |step_id: &str, evals: Vec<EvalSpec>| DagSpec {
            schema_version: "1.0".into(),
            name: "id-validation".into(),
            steps: vec![mk_step(step_id, &[])],
            evals,
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        let mk_eval = |id: &str| EvalSpec {
            id: id.into(),
            depends_on: vec![],
            model_profile: "default-judge".into(),
            rubric: "check".into(),
            blocking: false,
        };

        // Empty and whitespace-only identifiers retain EmptyStepId / EmptyEvalId.
        for empty in ["", "   "] {
            assert!(matches!(
                mk_dag(empty, vec![]).validate_and_plan().unwrap_err(),
                DagError::EmptyStepId
            ));
            assert!(matches!(
                mk_dag("ok", vec![mk_eval(empty)])
                    .validate_and_plan()
                    .unwrap_err(),
                DagError::EmptyEvalId
            ));
        }

        // Exact length boundary and all allowed character classes.
        let max_len_id = "a".repeat(MAX_STEP_ID_LEN);
        let over_len_id = "a".repeat(MAX_STEP_ID_LEN + 1);
        assert!(mk_dag(&max_len_id, vec![]).validate_and_plan().is_ok());
        assert!(
            mk_dag("A0_b-c.d:e", vec![mk_eval("Z9_y-x.w:v")])
                .validate_and_plan()
                .is_ok()
        );
        assert!(matches!(
            mk_dag(&over_len_id, vec![]).validate_and_plan().unwrap_err(),
            DagError::InvalidStepId { ref id, reason }
                if id == &over_len_id && reason.contains("128")
        ));
        assert!(matches!(
            mk_dag("ok", vec![mk_eval(&over_len_id)])
                .validate_and_plan()
                .unwrap_err(),
            DagError::InvalidEvalId { ref id, reason }
                if id == &over_len_id && reason.contains("128")
        ));

        for bad in [
            "bad#id", "bad/id", "bad\\id", "bad`id", "bad\nid", "bad id", "-lead", ".lead",
        ] {
            assert!(
                matches!(
                    mk_dag(bad, vec![]).validate_and_plan().unwrap_err(),
                    DagError::InvalidStepId { ref id, .. } if id == bad
                ),
                "expected InvalidStepId for {bad:?}"
            );
            assert!(
                matches!(
                    mk_dag("ok", vec![mk_eval(bad)])
                        .validate_and_plan()
                        .unwrap_err(),
                    DagError::InvalidEvalId { ref id, .. } if id == bad
                ),
                "expected InvalidEvalId for {bad:?}"
            );
        }
    }

    #[test]
    fn issue_203_bounds_resource_limits_and_flakiness_retries() {
        let validate_step = |step: StepSpec| {
            DagSpec {
                schema_version: "1.0".into(),
                name: "limits".into(),
                steps: vec![step],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
        };

        // vcpus: 1..=128
        for ok in [MIN_VCPUS, MAX_VCPUS] {
            let mut s = mk_step("v", &[]);
            s.resources.vcpus = ok;
            assert!(validate_step(s).is_ok());
        }
        for bad in [0u8, MAX_VCPUS + 1] {
            let mut s = mk_step("v", &[]);
            s.resources.vcpus = bad;
            assert!(matches!(
                validate_step(s).unwrap_err(),
                DagError::InvalidResourceLimits {
                    ref step,
                    field: "vcpus",
                    value,
                    min: 1,
                    max: 128,
                } if step == "v" && value == u64::from(bad)
            ));
        }

        // memory_mb: 16..=524_288
        for ok in [MIN_MEMORY_MB, MAX_MEMORY_MB] {
            let mut s = mk_step("m", &[]);
            s.resources.memory_mb = ok;
            assert!(validate_step(s).is_ok());
        }
        for bad in [MIN_MEMORY_MB - 1, MAX_MEMORY_MB + 1] {
            let mut s = mk_step("m", &[]);
            s.resources.memory_mb = bad;
            assert!(matches!(
                validate_step(s).unwrap_err(),
                DagError::InvalidResourceLimits {
                    ref step,
                    field: "memory_mb",
                    value,
                    min: 16,
                    max: 524_288,
                } if step == "m" && value == u64::from(bad)
            ));
        }

        // timeout_ms: 1..=86_400_000
        for ok in [MIN_TIMEOUT_MS, MAX_TIMEOUT_MS] {
            let mut s = mk_step("t", &[]);
            s.resources.timeout_ms = ok;
            assert!(validate_step(s).is_ok());
        }
        for bad in [0u64, MAX_TIMEOUT_MS + 1] {
            let mut s = mk_step("t", &[]);
            s.resources.timeout_ms = bad;
            assert!(matches!(
                validate_step(s).unwrap_err(),
                DagError::InvalidResourceLimits {
                    ref step,
                    field: "timeout_ms",
                    value,
                    min: 1,
                    max: 86_400_000,
                } if step == "t" && value == bad
            ));
        }

        // flakiness.max_retries: 0..=10
        for ok in [0u8, MAX_FLAKINESS_RETRIES] {
            let mut s = mk_step("f", &[]);
            s.flakiness.max_retries = ok;
            assert!(validate_step(s).is_ok());
        }
        for bad in [MAX_FLAKINESS_RETRIES + 1, u8::MAX] {
            let mut s = mk_step("f", &[]);
            s.flakiness.max_retries = bad;
            assert!(matches!(
                validate_step(s).unwrap_err(),
                DagError::InvalidFlakinessConfig {
                    ref step,
                    max_retries,
                    max_allowed: 10,
                } if step == "f" && max_retries == bad
            ));
        }
    }

    #[test]
    fn issue_226_validates_concurrency_group_and_limits_at_exact_boundaries() {
        // Default JSON omits both fields cleanly.
        let minimal: DagSpec = serde_json::from_str(
            r#"{ "name": "no-cg", "steps": [{ "id": "s", "command": ["true"] }] }"#,
        )
        .unwrap();
        assert!(minimal.concurrency_limits.is_empty());
        assert!(minimal.steps[0].concurrency_group.is_none());
        assert!(minimal.validate_and_plan().is_ok());

        // Valid boundaries: len == 1, len == 64, all allowed chars, limits == 1 and 64.
        let len_64 = "g".repeat(MAX_CONCURRENCY_GROUP_LEN);
        let len_65 = "g".repeat(MAX_CONCURRENCY_GROUP_LEN + 1);
        for ok_group in ["a", "mutation", "A0_b-c.d", len_64.as_str()] {
            assert_eq!(validate_concurrency_group_name(ok_group), Ok(()));
        }
        for ok_limit in [MIN_CONCURRENCY_LIMIT, MAX_CONCURRENCY_LIMIT] {
            let mut s = mk_step("mut", &[]);
            s.concurrency_group = Some(len_64.clone());
            let mut limits = BTreeMap::new();
            limits.insert(len_64.clone(), ok_limit);
            let dag = DagSpec {
                schema_version: "1.0".into(),
                name: "cg-ok".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: limits,
            };
            assert!(dag.validate_and_plan().is_ok());
        }

        // Invalid group names on both step.concurrency_group and DagSpec.concurrency_limits keys.
        for bad_group in [
            "",
            "   ",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a b",
            "a\0b",
            "a:b",
            len_65.as_str(),
        ] {
            assert!(
                validate_concurrency_group_name(bad_group).is_err(),
                "expected error for {bad_group:?}"
            );
            let mut s = mk_step("bad_cg", &[]);
            s.concurrency_group = Some(bad_group.into());
            let err = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-cg".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    DagError::InvalidConcurrencyGroup { ref step, ref group, .. }
                    if step == "bad_cg" && group == bad_group
                ),
                "unexpected err for {bad_group:?}: {err:?}"
            );

            let mut limits = BTreeMap::new();
            limits.insert(bad_group.into(), 1);
            let err = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-limit-key".into(),
                steps: vec![mk_step("ok", &[])],
                evals: vec![],
                schedule: None,
                concurrency_limits: limits,
            }
            .validate_and_plan()
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    DagError::InvalidConcurrencyLimitKey { ref group, .. }
                    if group == bad_group
                ),
                "unexpected key err for {bad_group:?}: {err:?}"
            );
        }

        // Invalid limits: 0 and 65.
        for bad_limit in [0u32, MAX_CONCURRENCY_LIMIT + 1] {
            let mut limits = BTreeMap::new();
            limits.insert("mutation".into(), bad_limit);
            let err = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-limit".into(),
                steps: vec![mk_step("ok", &[])],
                evals: vec![],
                schedule: None,
                concurrency_limits: limits,
            }
            .validate_and_plan()
            .unwrap_err();
            assert!(matches!(
                err,
                DagError::InvalidConcurrencyLimit {
                    ref group,
                    limit,
                    min: 1,
                    max: 64,
                } if group == "mutation" && limit == bad_limit
            ));
        }

        // Round-trips JSON fields cleanly.
        let parsed: DagSpec = serde_json::from_str(
            r#"{
                "name": "cg-json",
                "concurrency_limits": { "mutation": 2 },
                "steps": [{ "id": "m1", "command": ["cargo", "mutants"], "concurrency_group": "mutation" }]
            }"#,
        )
        .unwrap();
        assert_eq!(parsed.concurrency_limits.get("mutation"), Some(&2));
        assert_eq!(
            parsed.steps[0].concurrency_group.as_deref(),
            Some("mutation")
        );
        assert!(parsed.validate_and_plan().is_ok());
    }

    #[test]
    fn validates_declarative_step_services_and_env_prefix() {
        assert_eq!(normalize_service_env_prefix("api-mock_1"), "API_MOCK_1");
        assert_eq!(normalize_service_env_prefix("db::pg--v2"), "DB_PG_V2");
        assert_eq!(normalize_service_env_prefix("pg_"), "PG");
        assert_eq!(normalize_service_env_prefix("___"), "");

        let mk_svc = |name: &str, kind: ServiceKind| ServiceSpec {
            name: name.into(),
            kind,
            command: vec![],
            config_path: None,
            snapshot_dir: None,
            readiness_path: None,
            startup_timeout_ms: default_service_startup_timeout_ms(),
            env: BTreeMap::new(),
            session_isolation: false,
            verify_requests: false,
            branch_hook: None,
        };
        let wrap_dag = |services: Vec<ServiceSpec>| DagSpec {
            schema_version: "1.0".into(),
            name: "svc-test".into(),
            steps: vec![StepSpec {
                services,
                ..mk_step("it", &[])
            }],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };

        assert_eq!(ServiceKind::Molock.as_str(), "molock");
        assert_eq!(ServiceKind::Postgres.as_str(), "postgres");
        assert_eq!(ServiceKind::Redis.as_str(), "redis");

        // Valid combination with defaults, Neon loopback, and K8sVolumeSnapshot.
        let valid_json = r#"{
            "name": "svc-json",
            "steps": [{
                "id": "it",
                "command": ["cargo", "test"],
                "services": [
                    {
                        "name": "stripe-mock",
                        "kind": "molock",
                        "config_path": ".sumex/mocks/stripe.json",
                        "readiness_path": "/__molock/health",
                        "session_isolation": true,
                        "verify_requests": true,
                        "env": { "MODE": "strict" }
                    },
                    {
                        "name": "pg-neon",
                        "kind": "postgres",
                        "snapshot_dir": "fixtures/pg",
                        "startup_timeout_ms": 100,
                        "branch_hook": {
                            "provider": "neon",
                            "project_id": "proj_123",
                            "parent_branch_id": "br-main",
                            "api_base_url": "http://127.0.0.1:9000/api/v2"
                        }
                    },
                    {
                        "name": "pg-k8s",
                        "kind": "postgres",
                        "startup_timeout_ms": 120000,
                        "branch_hook": {
                            "provider": "k8s_volume_snapshot",
                            "snapshot_class": "csi-snap-v1",
                            "source_snapshot": "pg-seed-1",
                            "namespace": "ci-ephemeral"
                        }
                    },
                    {
                        "name": "cache",
                        "kind": "redis",
                        "command": ["redis-server", "--port", "{port}"],
                        "branch_hook": {
                            "provider": "neon",
                            "project_id": "proj-default"
                        }
                    }
                ]
            }]
        }"#;
        let parsed: DagSpec = serde_json::from_str(valid_json).unwrap();
        assert!(parsed.validate_and_plan().is_ok());
        assert_eq!(parsed.steps[0].services[0].startup_timeout_ms, 15_000);
        assert!(matches!(
            &parsed.steps[0].services[2].branch_hook,
            Some(ServiceBranchHook::K8sVolumeSnapshot { storage_size, .. }) if storage_size == "1Gi"
        ));
        assert!(matches!(
            &parsed.steps[0].services[3].branch_hook,
            Some(ServiceBranchHook::Neon { api_base_url, .. })
                if api_base_url == "https://console.neon.tech/api/v2"
        ));

        // Max 8 services allowed; 9 rejected.
        let eight: Vec<_> = (0..MAX_SERVICES_PER_STEP)
            .map(|i| mk_svc(&format!("svc-{i}"), ServiceKind::Redis))
            .collect();
        assert!(wrap_dag(eight.clone()).validate_and_plan().is_ok());
        let mut nine = eight;
        nine.push(mk_svc("svc-overflow", ServiceKind::Redis));
        assert!(matches!(
            wrap_dag(nine).validate_and_plan().unwrap_err(),
            DagError::TooManyServices {
                count: 9,
                max_allowed: 8,
                ..
            }
        ));

        // Duplicate name rejected.
        assert!(matches!(
            wrap_dag(vec![
                mk_svc("dup", ServiceKind::Molock),
                mk_svc("dup", ServiceKind::Redis),
            ])
            .validate_and_plan()
            .unwrap_err(),
            DagError::DuplicateServiceName { ref service, .. } if service == "dup"
        ));

        // Invalid names, paths, timeouts, argv, env, flags.
        for bad_name in ["", "   ", "-lead", "bad/name", "___"] {
            assert!(matches!(
                wrap_dag(vec![mk_svc(bad_name, ServiceKind::Molock)])
                    .validate_and_plan()
                    .unwrap_err(),
                DagError::InvalidServiceConfig { .. }
            ));
        }
        let mut bad_cmd = mk_svc("s", ServiceKind::Molock);
        bad_cmd.command = vec!["   ".into()];
        assert!(matches!(
            wrap_dag(vec![bad_cmd]).validate_and_plan().unwrap_err(),
            DagError::EmptyCommand { ref step } if step == "it"
        ));

        for bad_path in ["", "/abs/file", "../escape", "a/../b"] {
            let mut s1 = mk_svc("s", ServiceKind::Molock);
            s1.config_path = Some(bad_path.into());
            assert!(matches!(
                wrap_dag(vec![s1]).validate_and_plan().unwrap_err(),
                DagError::InvalidServiceConfig { ref service, .. } if service == "s"
            ));
            let mut s2 = mk_svc("s", ServiceKind::Postgres);
            s2.snapshot_dir = Some(bad_path.into());
            assert!(matches!(
                wrap_dag(vec![s2]).validate_and_plan().unwrap_err(),
                DagError::InvalidServiceConfig { ref service, .. } if service == "s"
            ));
        }

        for bad_rp in ["health", "/a/../b", "/a b", "/a\\b", "/a\nb"] {
            let mut s = mk_svc("s", ServiceKind::Molock);
            s.readiness_path = Some(bad_rp.into());
            assert!(matches!(
                wrap_dag(vec![s]).validate_and_plan().unwrap_err(),
                DagError::InvalidServiceConfig { ref service, .. } if service == "s"
            ));
        }
        let mut ok_rp = mk_svc("s", ServiceKind::Molock);
        ok_rp.readiness_path = Some("/healthz".into());
        assert_eq!(
            wrap_dag(vec![ok_rp]).validate_and_plan().unwrap(),
            vec![vec!["it"]]
        );

        for bad_timeout in [
            MIN_SERVICE_STARTUP_TIMEOUT_MS - 1,
            MAX_SERVICE_STARTUP_TIMEOUT_MS + 1,
        ] {
            let mut s = mk_svc("s", ServiceKind::Redis);
            s.startup_timeout_ms = bad_timeout;
            assert!(matches!(
                wrap_dag(vec![s]).validate_and_plan().unwrap_err(),
                DagError::InvalidServiceConfig { ref service, .. } if service == "s"
            ));
        }

        let mut bad_env = mk_svc("s", ServiceKind::Redis);
        bad_env.env.insert("BAD=KEY".into(), "1".into());
        assert!(matches!(
            wrap_dag(vec![bad_env]).validate_and_plan().unwrap_err(),
            DagError::InvalidEnv { .. }
        ));

        for (si, vr) in [(true, false), (false, true)] {
            let mut s = mk_svc("pg", ServiceKind::Postgres);
            s.session_isolation = si;
            s.verify_requests = vr;
            assert!(matches!(
                wrap_dag(vec![s]).validate_and_plan().unwrap_err(),
                DagError::InvalidServiceConfig { ref service, .. } if service == "pg"
            ));
        }

        // Neon URL & ID edge cases.
        for ok_url in [
            "https://console.neon.tech/api/v2",
            "http://127.0.0.1:8080/api",
            "http://localhost:8080",
            "http://[::1]:8080/v2",
        ] {
            assert!(is_valid_neon_api_url(ok_url), "expected valid: {ok_url}");
        }
        for bad_url in [
            "ftp://example.com",
            "http://example.com/api",
            "http://127.0.0.1.evil.com",
            "http://[::1]evil",
            "http://[::1",
            "https://user:pass@console.neon.tech/api",
            "https://:443/api",
            "https://[]/api",
            "https://example.com/a b",
            "https://example.com/a\nb",
            "https://",
        ] {
            assert!(
                !is_valid_neon_api_url(bad_url),
                "expected invalid: {bad_url}"
            );
        }
        for bad_hook in [
            ServiceBranchHook::Neon {
                project_id: "".into(),
                parent_branch_id: None,
                api_base_url: "https://console.neon.tech/api/v2".into(),
            },
            ServiceBranchHook::Neon {
                project_id: "proj".into(),
                parent_branch_id: Some("bad/branch".into()),
                api_base_url: "https://console.neon.tech/api/v2".into(),
            },
            ServiceBranchHook::Neon {
                project_id: "proj".into(),
                parent_branch_id: None,
                api_base_url: "http://evil.example/api".into(),
            },
            ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class: "Bad_Class".into(),
                source_snapshot: "snap-1".into(),
                namespace: None,
                storage_size: "1Gi".into(),
            },
            ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class: "csi-snap".into(),
                source_snapshot: "-snap".into(),
                namespace: None,
                storage_size: "1Gi".into(),
            },
            ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class: "csi-snap".into(),
                source_snapshot: "snap-".into(),
                namespace: Some("ns-1".into()),
                storage_size: "1Gi".into(),
            },
            ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class: "csi-snap".into(),
                source_snapshot: "snap-1".into(),
                namespace: Some("BAD".into()),
                storage_size: "1Gi".into(),
            },
            ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class: "csi-snap".into(),
                source_snapshot: "snap-1".into(),
                namespace: None,
                storage_size: "0Gi".into(),
            },
            ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class: "csi-snap".into(),
                source_snapshot: "snap-1".into(),
                namespace: None,
                storage_size: "10XB".into(),
            },
            ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class: "csi-snap".into(),
                source_snapshot: "snap-1".into(),
                namespace: None,
                storage_size: "Gi".into(),
            },
        ] {
            let mut s = mk_svc("pg", ServiceKind::Postgres);
            s.branch_hook = Some(bad_hook);
            assert!(matches!(
                wrap_dag(vec![s]).validate_and_plan().unwrap_err(),
                DagError::InvalidServiceConfig { ref service, .. } if service == "pg"
            ));
        }
        assert!(is_valid_k8s_storage_size("512Mi"));
        assert!(is_valid_k8s_storage_size("1024"));
        assert!(!is_valid_rfc1123_label(&"a".repeat(64)));
        assert!(is_valid_rfc1123_label(&"a".repeat(63)));
    }

    #[test]
    fn issue_333_validates_and_plans_multi_cadence_schedules() {
        // ScheduleSpec::validate boundaries.
        assert_eq!(
            ScheduleSpec::default().validate().unwrap_err(),
            "must specify 'cron' or 'interval_secs'"
        );
        assert_eq!(
            ScheduleSpec {
                cron: Some("   ".into()),
                interval_secs: None
            }
            .validate()
            .unwrap_err(),
            "cron expression must not be empty"
        );
        assert!(
            ScheduleSpec {
                cron: Some("0 25 * * *".into()),
                interval_secs: None
            }
            .validate()
            .unwrap_err()
            .contains("25")
        );
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(0)
            }
            .validate()
            .unwrap_err(),
            format!(
                "interval_secs=0 is outside allowed range {}..={}",
                crate::schedule::MIN_SCHEDULE_INTERVAL_SECS,
                crate::schedule::MAX_SCHEDULE_INTERVAL_SECS
            )
        );
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(crate::schedule::MAX_SCHEDULE_INTERVAL_SECS + 1)
            }
            .validate()
            .unwrap_err(),
            format!(
                "interval_secs={} is outside allowed range {}..={}",
                crate::schedule::MAX_SCHEDULE_INTERVAL_SECS + 1,
                crate::schedule::MIN_SCHEDULE_INTERVAL_SECS,
                crate::schedule::MAX_SCHEDULE_INTERVAL_SECS
            )
        );
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(crate::schedule::MIN_SCHEDULE_INTERVAL_SECS - 1)
            }
            .validate()
            .unwrap_err(),
            format!(
                "interval_secs={} is outside allowed range {}..={}",
                crate::schedule::MIN_SCHEDULE_INTERVAL_SECS - 1,
                crate::schedule::MIN_SCHEDULE_INTERVAL_SECS,
                crate::schedule::MAX_SCHEDULE_INTERVAL_SECS
            )
        );
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(crate::schedule::MIN_SCHEDULE_INTERVAL_SECS)
            }
            .validate(),
            Ok(())
        );
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(crate::schedule::MAX_SCHEDULE_INTERVAL_SECS)
            }
            .validate(),
            Ok(())
        );
        assert_eq!(
            ScheduleSpec {
                cron: Some("  0   3 * * * ".into()),
                interval_secs: None
            }
            .canonical_key()
            .as_deref(),
            Some("cron:0 3 * * *")
        );
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(600)
            }
            .canonical_key()
            .as_deref(),
            Some("interval:600")
        );
        assert_eq!(ScheduleSpec::default().canonical_key(), None);
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(0)
            }
            .canonical_key(),
            None
        );

        // Invalid pipeline-level schedule fails closed.
        let bad_top = DagSpec {
            schema_version: "1.0".into(),
            name: "bad-top".into(),
            steps: vec![mk_step("a", &[])],
            evals: vec![],
            schedule: Some(ScheduleSpec {
                cron: Some("bad".into()),
                interval_secs: None,
            }),
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            bad_top.validate_and_plan(),
            Err(DagError::InvalidPipelineSchedule { .. })
        ));

        // Per-step schedule on non-scheduled stages fails closed.
        for stage in [Stage::PrePr, Stage::PostMerge, Stage::Release, Stage::Eval] {
            let mut s = mk_step("s", &[]);
            s.stage = stage;
            s.schedule = Some(ScheduleSpec {
                cron: Some("0 3 * * *".into()),
                interval_secs: None,
            });
            let dag = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-stage".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            assert!(matches!(
                dag.validate_and_plan(),
                Err(DagError::ScheduleOnNonScheduledStep { .. })
            ));
        }

        // Invalid per-step schedule on scheduled stage fails closed.
        let mut bad_step = mk_step("bad", &[]);
        bad_step.stage = Stage::Scheduled;
        bad_step.schedule = Some(ScheduleSpec {
            cron: None,
            interval_secs: Some(0),
        });
        let bad_step_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "bad-step-sched".into(),
            steps: vec![bad_step],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            bad_step_dag.validate_and_plan(),
            Err(DagError::InvalidStepSchedule { .. })
        ));

        // Legacy pipeline with top-level schedule and no scheduled steps plans PrePr.
        let legacy_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "legacy".into(),
            steps: vec![mk_step("lint", &[])],
            evals: vec![],
            schedule: Some(ScheduleSpec {
                cron: None,
                interval_secs: Some(300),
            }),
            concurrency_limits: BTreeMap::new(),
        };
        let legacy_groups = legacy_dag.resolved_schedule_groups();
        assert_eq!(legacy_groups.len(), 1);
        assert_eq!(legacy_groups[0].group_id, "default");
        assert!(legacy_groups[0].step_ids.is_empty());
        assert_eq!(
            legacy_dag
                .plan_for_schedule(&ScheduleSpec {
                    cron: None,
                    interval_secs: Some(300),
                })
                .unwrap(),
            vec![vec!["lint"]]
        );
        assert!(
            legacy_dag
                .plan_for_schedule(&ScheduleSpec {
                    cron: None,
                    interval_secs: Some(900),
                })
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            legacy_dag.plan_for_schedule(&ScheduleSpec::default()),
            Err(DagError::InvalidPipelineSchedule { .. })
        ));

        // Multi-cadence grouping coalesces matching step schedule into "default", isolates nightly/interval,
        // pulls transitive depends_on, and rejects unknown step IDs.
        let prep = mk_step("prep", &[]);
        let mut weekly_default = mk_step("fuzz-weekly", &["prep"]);
        weekly_default.stage = Stage::Scheduled;
        let mut weekly_explicit = mk_step("scorecard-weekly", &[]);
        weekly_explicit.stage = Stage::Scheduled;
        weekly_explicit.schedule = Some(ScheduleSpec {
            cron: Some("  35  14 * * 0 ".into()),
            interval_secs: None,
        });
        let mut nightly_a = mk_step("mut-core", &["prep"]);
        nightly_a.stage = Stage::Scheduled;
        nightly_a.schedule = Some(ScheduleSpec {
            cron: Some("0 3 * * *".into()),
            interval_secs: None,
        });
        let mut nightly_b = mk_step("mut-policy", &["mut-core"]);
        nightly_b.stage = Stage::Scheduled;
        nightly_b.schedule = Some(ScheduleSpec {
            cron: Some("0 3 * * *".into()),
            interval_secs: None,
        });
        let mut hourly = mk_step("smoke-hourly", &[]);
        hourly.stage = Stage::Scheduled;
        hourly.schedule = Some(ScheduleSpec {
            cron: None,
            interval_secs: Some(3600),
        });
        let multi = DagSpec {
            schema_version: "1.0".into(),
            name: "multi".into(),
            steps: vec![
                prep,
                weekly_default,
                weekly_explicit,
                nightly_a,
                nightly_b,
                hourly,
            ],
            evals: vec![],
            schedule: Some(ScheduleSpec {
                cron: Some("35 14 * * 0".into()),
                interval_secs: None,
            }),
            concurrency_limits: BTreeMap::new(),
        };
        let groups = multi.resolved_schedule_groups();
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].group_id, "default");
        assert_eq!(groups[0].step_ids, vec!["fuzz-weekly", "scorecard-weekly"]);
        assert_eq!(groups[1].group_id, "cron:0 3 * * *");
        assert_eq!(groups[1].step_ids, vec!["mut-core", "mut-policy"]);
        assert_eq!(groups[2].group_id, "interval:3600");
        assert_eq!(groups[2].step_ids, vec!["smoke-hourly"]);

        assert_eq!(
            multi
                .plan_for_schedule(&ScheduleSpec {
                    cron: Some("0 3 * * *".into()),
                    interval_secs: None,
                })
                .unwrap(),
            vec![vec!["prep"], vec!["mut-core"], vec!["mut-policy"]]
        );
        assert_eq!(
            multi
                .plan_for_schedule(&ScheduleSpec {
                    cron: Some("35 14 * * 0".into()),
                    interval_secs: None,
                })
                .unwrap(),
            vec![vec!["prep", "scorecard-weekly"], vec!["fuzz-weekly"]]
        );
        assert!(multi.plan_for_step_ids(&[]).unwrap().is_empty());
        assert!(matches!(
            multi.plan_for_step_ids(&["missing".into()]),
            Err(DagError::UnknownStepId(_))
        ));

        // Pipeline with NO top-level schedule still emits per-step schedule groups.
        let mut only_step = mk_step("daily", &[]);
        only_step.stage = Stage::Scheduled;
        only_step.schedule = Some(ScheduleSpec {
            cron: Some("0 2 * * *".into()),
            interval_secs: None,
        });
        let no_top = DagSpec {
            schema_version: "1.0".into(),
            name: "no-top".into(),
            steps: vec![only_step],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert_eq!(no_top.resolved_schedule_groups().len(), 1);
        assert_eq!(
            no_top.resolved_schedule_groups()[0].group_id,
            "cron:0 2 * * *"
        );
    }

    #[test]
    fn issue_337_validates_blocking_defaults_and_rejects_blocking_on_advisory_dep() {
        let raw_json = serde_json::json!({
            "schema_version": "1.0",
            "name": "advisory-defaults",
            "steps": [
                { "id": "default_step", "command": ["true"] },
                { "id": "advisory_step", "command": ["true"], "blocking": false }
            ]
        });
        let dag: DagSpec = serde_json::from_value(raw_json).unwrap();
        assert!(dag.steps[0].blocking);
        assert!(!dag.steps[1].blocking);
        assert!(dag.validate_and_plan().is_ok());

        // blocking -> advisory MUST fail with BlockingDependsOnAdvisory.
        let mut bad_a = mk_step("adv", &[]);
        bad_a.blocking = false;
        let bad_b = mk_step("block", &["adv"]);
        let bad_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "bad-dep".into(),
            steps: vec![bad_a, bad_b],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        let err = bad_dag.validate_and_plan().unwrap_err();
        assert!(
            matches!(
                &err,
                DagError::BlockingDependsOnAdvisory { step, dep }
                    if step == "block" && dep == "adv"
            ),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "blocking step 'block' cannot depend on non-blocking (advisory) step 'adv'"
        );

        // advisory -> blocking, advisory -> advisory, blocking -> blocking MUST pass.
        let block_root = mk_step("root", &[]);
        let mut adv_on_block = mk_step("adv_child", &["root"]);
        adv_on_block.blocking = false;
        let mut adv_on_adv = mk_step("adv_grandchild", &["adv_child"]);
        adv_on_adv.blocking = false;
        let block_on_block = mk_step("block_child", &["root"]);
        let ok_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "ok-deps".into(),
            steps: vec![block_root, adv_on_block, adv_on_adv, block_on_block],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert_eq!(ok_dag.validate_and_plan().unwrap().len(), 3);
    }

    #[test]
    fn issue_334_on_demand_steps_excluded_from_stage_plan_and_planned_transitively() {
        let raw_json = serde_json::json!({
            "schema_version": "1.0",
            "name": "on-demand-defaults",
            "steps": [
                { "id": "prep", "command": ["true"] },
                { "id": "unit", "command": ["true"], "depends_on": ["prep"] },
                { "id": "deep-fuzz", "command": ["true"], "depends_on": ["prep"], "on_demand": true },
                { "id": "deep-report", "command": ["true"], "depends_on": ["deep-fuzz"], "on_demand": true }
            ]
        });
        let dag: DagSpec = serde_json::from_value(raw_json).unwrap();
        assert!(!dag.steps[0].on_demand);
        assert!(dag.steps[2].on_demand);
        assert!(dag.steps[3].on_demand);

        // Default pre_pr skips on_demand steps while retaining regular steps.
        assert_eq!(
            dag.plan_for_stages(&[Stage::PrePr]).unwrap(),
            vec![vec!["prep"], vec!["unit"]]
        );
        // Empty step_ids returns empty plan.
        assert!(dag.plan_for_step_ids(&[]).unwrap().is_empty());
        // Unknown step fails closed with UnknownStepId.
        let err = dag.plan_for_step_ids(&["missing".to_string()]).unwrap_err();
        assert!(
            matches!(&err, DagError::UnknownStepId(step) if step == "missing"),
            "unexpected error: {err:?}"
        );
        // Targeted plan expands transitive dependencies in topological order.
        assert_eq!(
            dag.plan_for_step_ids(&["deep-report".to_string()]).unwrap(),
            vec![vec!["prep"], vec!["deep-fuzz"], vec!["deep-report"]]
        );

        // Regular step depending on on_demand step is rejected.
        let mut opt_step = mk_step("opt", &[]);
        opt_step.on_demand = true;
        let req_child = mk_step("req", &["opt"]);
        let bad_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "bad-on-demand".into(),
            steps: vec![opt_step, req_child],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        let dep_err = bad_dag.validate_and_plan().unwrap_err();
        assert!(
            matches!(
                &dep_err,
                DagError::RequiredDependsOnOnDemand { step, dep }
                    if step == "req" && dep == "opt"
            ),
            "unexpected error: {dep_err:?}"
        );
        assert_eq!(
            dep_err.to_string(),
            "non-on-demand step 'req' cannot depend on on-demand step 'opt'"
        );
    }

    #[test]
    fn issue_360_on_demand_excluded_from_all_stages_and_schedule_groups() {
        let mut prep = mk_step("prep", &[]);
        prep.stage = Stage::PrePr;
        let mut sched_regular = mk_step("sched-regular", &["prep"]);
        sched_regular.stage = Stage::Scheduled;
        sched_regular.schedule = Some(ScheduleSpec {
            cron: Some("0 3 * * *".into()),
            interval_secs: None,
        });
        let mut sched_opt = mk_step("sched-opt", &["prep"]);
        sched_opt.stage = Stage::Scheduled;
        sched_opt.on_demand = true;
        sched_opt.schedule = Some(ScheduleSpec {
            cron: Some("0 4 * * *".into()),
            interval_secs: None,
        });
        let mut sched_opt_inherit = mk_step("sched-opt-inherit", &[]);
        sched_opt_inherit.stage = Stage::Scheduled;
        sched_opt_inherit.on_demand = true;

        let mixed = DagSpec {
            schema_version: "1.0".into(),
            name: "mixed-on-demand".into(),
            steps: vec![
                prep.clone(),
                sched_regular,
                sched_opt.clone(),
                sched_opt_inherit.clone(),
            ],
            evals: vec![],
            schedule: Some(ScheduleSpec {
                cron: Some("0 2 * * *".into()),
                interval_secs: None,
            }),
            concurrency_limits: BTreeMap::new(),
        };
        assert_eq!(
            mixed.plan_for_stages(&[]).unwrap(),
            vec![vec!["prep"], vec!["sched-regular"]]
        );
        let groups = mixed.resolved_schedule_groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].group_id, "cron:0 3 * * *");
        assert_eq!(groups[0].step_ids, vec!["sched-regular"]);

        // On-demand-only scheduled step with top-level schedule must NOT emit legacy empty default group.
        let opt_only_with_top = DagSpec {
            schema_version: "1.0".into(),
            name: "opt-only-top".into(),
            steps: vec![prep.clone(), sched_opt.clone(), sched_opt_inherit],
            evals: vec![],
            schedule: Some(ScheduleSpec {
                cron: Some("0 2 * * *".into()),
                interval_secs: None,
            }),
            concurrency_limits: BTreeMap::new(),
        };
        assert!(opt_only_with_top.resolved_schedule_groups().is_empty());
        assert_eq!(
            opt_only_with_top.plan_for_stages(&[]).unwrap(),
            vec![vec!["prep"]]
        );

        // On-demand-only scheduled step without top-level schedule must yield zero groups.
        let opt_only_no_top = DagSpec {
            schema_version: "1.0".into(),
            name: "opt-only-no-top".into(),
            steps: vec![prep, sched_opt],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(opt_only_no_top.resolved_schedule_groups().is_empty());
        assert_eq!(
            opt_only_no_top.plan_for_stages(&[]).unwrap(),
            vec![vec!["prep"]]
        );
    }

    #[test]
    fn issue_356_blocking_eval_cannot_depend_on_advisory_step() {
        let mut adv_step = mk_step("adv", &[]);
        adv_step.blocking = false;
        let block_step = mk_step("blk", &[]);

        let mk_eval = |id: &str, dep: &str, blocking: bool| EvalSpec {
            id: id.into(),
            depends_on: vec![dep.into()],
            model_profile: "default".into(),
            rubric: "Check quality".into(),
            blocking,
        };

        // 1. Blocking eval -> advisory step MUST fail with BlockingDependsOnAdvisory.
        let bad_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "bad-eval-dep".into(),
            steps: vec![adv_step.clone(), block_step.clone()],
            evals: vec![mk_eval("eval-gate", "adv", true)],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        let err = bad_dag.validate_and_plan().unwrap_err();
        assert!(
            matches!(
                &err,
                DagError::BlockingDependsOnAdvisory { step, dep }
                    if step == "eval-gate" && dep == "adv"
            ),
            "unexpected error: {err:?}"
        );

        // 2. Advisory eval -> advisory step MUST succeed.
        let ok_adv_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "ok-adv-eval".into(),
            steps: vec![adv_step.clone(), block_step.clone()],
            evals: vec![mk_eval("eval-adv", "adv", false)],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(ok_adv_dag.validate_and_plan().is_ok());

        // 3. Blocking eval -> blocking step MUST succeed.
        let ok_blk_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "ok-blk-eval".into(),
            steps: vec![adv_step.clone(), block_step.clone()],
            evals: vec![mk_eval("eval-blk", "blk", true)],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(ok_blk_dag.validate_and_plan().is_ok());

        // 4. Eval -> unknown step MUST fail with UnknownDependency.
        let unk_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "unk-eval-dep".into(),
            steps: vec![adv_step, block_step],
            evals: vec![mk_eval("eval-unk", "missing", true)],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            unk_dag.validate_and_plan().unwrap_err(),
            DagError::UnknownDependency { step, dep }
                if step == "eval-unk" && dep == "missing"
        ));
    }

    #[test]
    fn issue_363_rejects_cross_stage_dependency_inversions() {
        let all_stages = [
            Stage::PrePr,
            Stage::PostMerge,
            Stage::Release,
            Stage::Scheduled,
            Stage::Eval,
        ];
        for step_stage in all_stages {
            for dep_stage in all_stages {
                let expected = matches!(
                    (step_stage, dep_stage),
                    (Stage::PrePr, Stage::PrePr)
                        | (Stage::PostMerge, Stage::PrePr | Stage::PostMerge)
                        | (
                            Stage::Release,
                            Stage::PrePr | Stage::PostMerge | Stage::Release
                        )
                        | (
                            Stage::Scheduled,
                            Stage::PrePr | Stage::PostMerge | Stage::Scheduled
                        )
                        | (Stage::Eval, Stage::PrePr | Stage::PostMerge | Stage::Eval)
                );
                assert_eq!(
                    stage_can_depend_on(step_stage, dep_stage),
                    expected,
                    "unexpected matrix result for {step_stage:?} -> {dep_stage:?}"
                );

                let mut dep_step = mk_step("dep", &[]);
                dep_step.stage = dep_stage;
                if dep_stage == Stage::Scheduled {
                    dep_step.schedule = Some(ScheduleSpec {
                        cron: Some("0 3 * * *".into()),
                        interval_secs: None,
                    });
                }
                let mut child_step = mk_step("child", &["dep"]);
                child_step.stage = step_stage;
                if step_stage == Stage::Scheduled {
                    child_step.schedule = Some(ScheduleSpec {
                        cron: Some("0 3 * * *".into()),
                        interval_secs: None,
                    });
                }
                let dag = DagSpec {
                    schema_version: "1.0".into(),
                    name: "stage-matrix".into(),
                    steps: vec![dep_step, child_step],
                    evals: vec![],
                    schedule: None,
                    concurrency_limits: BTreeMap::new(),
                };
                let res = dag.validate_and_plan();
                if expected {
                    assert!(
                        res.is_ok(),
                        "expected {step_stage:?} -> {dep_stage:?} to pass, got {res:?}"
                    );
                } else {
                    assert!(
                        matches!(
                            res,
                            Err(DagError::CrossStageDependencyInversion {
                                ref step,
                                ref step_stage,
                                ref dep,
                                ref dep_stage,
                            }) if step == "child"
                                && dep == "dep"
                                && !step_stage.is_empty()
                                && !dep_stage.is_empty()
                        ),
                        "expected CrossStageDependencyInversion for {step_stage:?} -> {dep_stage:?}, got {res:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn issue_362_enforces_max_schedule_groups_min_interval_and_no_release_deps() {
        // 1. Exact interval boundary: 59 rejected, 60 accepted.
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(59),
            }
            .validate()
            .unwrap_err(),
            format!(
                "interval_secs=59 is outside allowed range {}..={}",
                crate::schedule::MIN_SCHEDULE_INTERVAL_SECS,
                crate::schedule::MAX_SCHEDULE_INTERVAL_SECS
            )
        );
        assert_eq!(
            ScheduleSpec {
                cron: None,
                interval_secs: Some(60),
            }
            .validate(),
            Ok(())
        );

        // 2. Exact schedule-group cap: 16 accepted, 17 rejected.
        let mk_group_steps = |count: usize| -> Vec<StepSpec> {
            (0..count)
                .map(|i| {
                    let mut s = mk_step(&format!("s{i}"), &[]);
                    s.stage = Stage::Scheduled;
                    s.schedule = Some(ScheduleSpec {
                        cron: None,
                        interval_secs: Some(60 + i as u64),
                    });
                    s
                })
                .collect()
        };
        let ok_16 = DagSpec {
            schema_version: "1.0".into(),
            name: "cap-16".into(),
            steps: mk_group_steps(crate::schedule::MAX_SCHEDULE_GROUPS),
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(ok_16.validate_and_plan().is_ok());

        let bad_17 = DagSpec {
            schema_version: "1.0".into(),
            name: "cap-17".into(),
            steps: mk_group_steps(crate::schedule::MAX_SCHEDULE_GROUPS + 1),
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        let cap_err = bad_17.validate_and_plan().unwrap_err();
        assert!(
            matches!(cap_err, DagError::InvalidPipelineSchedule { .. }),
            "expected InvalidPipelineSchedule for 17 groups, got {cap_err:?}"
        );

        // 3. Direct and 2-hop transitive Stage::Release dependency from Stage::Scheduled rejected.
        let mut rel = mk_step("rel", &[]);
        rel.stage = Stage::Release;
        let mid = mk_step("mid", &["rel"]);
        let mut sched_direct = mk_step("sched-direct", &["rel"]);
        sched_direct.stage = Stage::Scheduled;
        let mut sched_2hop = mk_step("sched-2hop", &["mid"]);
        sched_2hop.stage = Stage::Scheduled;

        for bad in [
            DagSpec {
                schema_version: "1.0".into(),
                name: "direct-rel".into(),
                steps: vec![rel.clone(), sched_direct],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            },
            DagSpec {
                schema_version: "1.0".into(),
                name: "two-hop-rel".into(),
                steps: vec![rel.clone(), mid.clone(), sched_2hop],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            },
        ] {
            assert!(
                matches!(
                    bad.validate_and_plan().unwrap_err(),
                    DagError::CrossStageDependencyInversion { .. }
                ),
                "expected CrossStageDependencyInversion for {}",
                bad.name
            );
        }

        // 4. Legacy top-level schedule whose PrePr step depends on Release rejected by plan_for_schedule.
        let legacy_sched = ScheduleSpec {
            cron: Some("0 3 * * *".into()),
            interval_secs: None,
        };
        let legacy_rel = DagSpec {
            schema_version: "1.0".into(),
            name: "legacy-rel".into(),
            steps: vec![rel.clone(), mid],
            evals: vec![],
            schedule: Some(legacy_sched.clone()),
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            legacy_rel.plan_for_schedule(&legacy_sched).unwrap_err(),
            DagError::CrossStageDependencyInversion { .. }
        ));

        // 5. Direct call to plan_for_schedule_group with a forged Release step group is rejected.
        let valid_rel_only = DagSpec {
            schema_version: "1.0".into(),
            name: "valid-rel-only".into(),
            steps: vec![rel],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        let forged_group = ResolvedScheduleGroup {
            group_id: "forged".into(),
            schedule: legacy_sched,
            step_ids: vec!["rel".into()],
        };
        assert!(matches!(
            valid_rel_only
                .plan_for_schedule_group(&forged_group)
                .unwrap_err(),
            DagError::InvalidPipelineSchedule { .. }
        ));
    }

    #[test]
    fn issue_373_validates_step_concurrency_spec_and_priority_lanes() {
        assert_eq!(StepPriority::High.as_str(), "high");
        assert_eq!(StepPriority::Normal.as_str(), "normal");
        assert_eq!(StepPriority::Low.as_str(), "low");
        assert_eq!(StepPriority::High.rank(), 0);
        assert_eq!(StepPriority::Normal.rank(), 1);
        assert_eq!(StepPriority::Low.rank(), 2);

        for (json, expected) in [
            (r#""high""#, StepPriority::High),
            (r#""light""#, StepPriority::High),
            (r#""fast""#, StepPriority::High),
            (r#""normal""#, StepPriority::Normal),
            (r#""low""#, StepPriority::Low),
            (r#""heavy""#, StepPriority::Low),
            (r#""background""#, StepPriority::Low),
        ] {
            assert_eq!(
                serde_json::from_str::<StepPriority>(json).unwrap(),
                expected
            );
        }

        // Minimal JSON defaults to Normal and None concurrency.
        let minimal: DagSpec =
            serde_json::from_str(r#"{"name":"d","steps":[{"id":"s","command":["true"]}]}"#)
                .unwrap();
        assert_eq!(minimal.steps[0].priority, StepPriority::Normal);
        assert_eq!(minimal.steps[0].concurrency, None);
        assert_eq!(minimal.steps[0].effective_concurrency_group(), None);
        assert_eq!(
            minimal.steps[0].effective_concurrency_limit(&BTreeMap::new()),
            None
        );

        // Effective group & limit across all 4 (pipe_opt, step_opt) combinations.
        let mut s_legacy = mk_step("legacy", &[]);
        s_legacy.concurrency_group = Some("cg".into());
        assert_eq!(s_legacy.effective_concurrency_group(), Some("cg"));
        assert_eq!(s_legacy.effective_concurrency_limit(&BTreeMap::new()), None);
        let mut limits = BTreeMap::new();
        limits.insert("cg".to_string(), 3u32);
        assert_eq!(s_legacy.effective_concurrency_limit(&limits), Some(3));

        let mut s_conc = mk_step("cov", &[]);
        s_conc.concurrency = Some(StepConcurrencySpec {
            group: "cg".into(),
            max_parallel: Some(2),
        });
        assert_eq!(s_conc.effective_concurrency_group(), Some("cg"));
        assert_eq!(
            s_conc.effective_concurrency_limit(&BTreeMap::new()),
            Some(2)
        );
        assert_eq!(s_conc.effective_concurrency_limit(&limits), Some(2));
        limits.insert("cg".to_string(), 1u32);
        assert_eq!(s_conc.effective_concurrency_limit(&limits), Some(1));

        // Conflict when both concurrency_group and concurrency are set.
        let mut conflict = mk_step("both", &[]);
        conflict.concurrency_group = Some("cg".into());
        conflict.concurrency = Some(StepConcurrencySpec {
            group: "cg".into(),
            max_parallel: Some(1),
        });
        let conflict_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "conflict".into(),
            steps: vec![conflict],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            conflict_dag.validate_and_plan().unwrap_err(),
            DagError::ConflictingConcurrencyConfig { .. }
        ));

        // Validation boundaries: max_parallel None, 1, 64 succeed; 0, 65 and bad group fail.
        for ok_limit in [None, Some(1), Some(64)] {
            let mut s = mk_step("ok", &[]);
            s.concurrency = Some(StepConcurrencySpec {
                group: "cargo-llvm-cov".into(),
                max_parallel: ok_limit,
            });
            let d = DagSpec {
                schema_version: "1.0".into(),
                name: "ok".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            assert!(d.validate_and_plan().is_ok());
        }
        for bad_limit in [0u32, 65] {
            let mut s = mk_step("bad", &[]);
            s.concurrency = Some(StepConcurrencySpec {
                group: "cargo-llvm-cov".into(),
                max_parallel: Some(bad_limit),
            });
            let d = DagSpec {
                schema_version: "1.0".into(),
                name: "bad".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            assert!(matches!(
                d.validate_and_plan().unwrap_err(),
                DagError::InvalidStepConcurrencyLimit { limit, min: 1, max: 64, .. }
                    if limit == bad_limit
            ));
        }
        for bad_group in ["", "../x"] {
            let mut s = mk_step("bad-g", &[]);
            s.concurrency = Some(StepConcurrencySpec {
                group: bad_group.into(),
                max_parallel: Some(1),
            });
            let d = DagSpec {
                schema_version: "1.0".into(),
                name: "bad-g".into(),
                steps: vec![s],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            assert!(matches!(
                d.validate_and_plan().unwrap_err(),
                DagError::InvalidConcurrencyGroup { .. }
            ));
        }
    }

    #[test]
    fn issue_425_validates_schedule_exclusivity_scheduled_steps_eval_deps_allowlist_and_ast_langs()
    {
        // 1. ScheduleSpec rejects simultaneous cron and interval_secs.
        let both = ScheduleSpec {
            cron: Some("0 3 * * *".into()),
            interval_secs: Some(3600),
        };
        assert_eq!(
            both.validate().unwrap_err(),
            "cannot specify both 'cron' and 'interval_secs'"
        );
        let both_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "both-sched".into(),
            steps: vec![mk_step("a", &[])],
            evals: vec![],
            schedule: Some(both),
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            both_dag.validate_and_plan().unwrap_err(),
            DagError::InvalidPipelineSchedule { .. }
        ));

        // 2. Non-on-demand Stage::Scheduled requires step.schedule or pipeline.schedule.
        let mut sched_missing = mk_step("nightly", &[]);
        sched_missing.stage = Stage::Scheduled;
        let missing_dag = DagSpec {
            schema_version: "1.0".into(),
            name: "missing-sched".into(),
            steps: vec![sched_missing.clone()],
            evals: vec![],
            schedule: None,
            concurrency_limits: BTreeMap::new(),
        };
        assert!(matches!(
            missing_dag.validate_and_plan().unwrap_err(),
            DagError::InvalidStepSchedule { ref step, .. } if step == "nightly"
        ));

        let mut sched_on_demand = sched_missing.clone();
        sched_on_demand.on_demand = true;
        assert!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "ok-on-demand".into(),
                steps: vec![sched_on_demand],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .is_ok()
        );

        assert!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "ok-top-sched".into(),
                steps: vec![sched_missing.clone()],
                evals: vec![],
                schedule: Some(ScheduleSpec {
                    cron: Some("0 3 * * *".into()),
                    interval_secs: None,
                }),
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .is_ok()
        );

        let mut sched_own = sched_missing;
        sched_own.schedule = Some(ScheduleSpec {
            cron: None,
            interval_secs: Some(3600),
        });
        assert!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "ok-step-sched".into(),
                steps: vec![sched_own],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .is_ok()
        );

        // 3. Evals cannot depend on on_demand, Stage::Release, or Stage::Scheduled steps.
        let mut opt_step = mk_step("opt", &[]);
        opt_step.on_demand = true;
        let eval_opt = EvalSpec {
            id: "judge".into(),
            depends_on: vec!["opt".into()],
            model_profile: "default-judge".into(),
            rubric: "ok".into(),
            blocking: false,
        };
        assert!(matches!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "eval-opt".into(),
                steps: vec![opt_step],
                evals: vec![eval_opt],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .unwrap_err(),
            DagError::RequiredDependsOnOnDemand { ref step, ref dep }
                if step == "judge" && dep == "opt"
        ));

        for bad_stage in [Stage::Release, Stage::Scheduled] {
            let mut dep_s = mk_step("dep", &[]);
            dep_s.stage = bad_stage;
            if bad_stage == Stage::Scheduled {
                dep_s.schedule = Some(ScheduleSpec {
                    cron: Some("0 3 * * *".into()),
                    interval_secs: None,
                });
            }
            let eval_bad_stage = EvalSpec {
                id: "judge".into(),
                depends_on: vec!["dep".into()],
                model_profile: "default-judge".into(),
                rubric: "ok".into(),
                blocking: false,
            };
            assert!(matches!(
                DagSpec {
                    schema_version: "1.0".into(),
                    name: "eval-bad-stage".into(),
                    steps: vec![dep_s],
                    evals: vec![eval_bad_stage],
                    schedule: None,
                    concurrency_limits: BTreeMap::new(),
                }
                .validate_and_plan()
                .unwrap_err(),
                DagError::CrossStageDependencyInversion { ref step, ref dep, .. }
                    if step == "judge" && dep == "dep"
            ));
        }

        for ok_stage in [Stage::PrePr, Stage::PostMerge] {
            let mut dep_s = mk_step("dep", &[]);
            dep_s.stage = ok_stage;
            let eval_ok = EvalSpec {
                id: "judge".into(),
                depends_on: vec!["dep".into()],
                model_profile: "default-judge".into(),
                rubric: "ok".into(),
                blocking: false,
            };
            assert!(
                DagSpec {
                    schema_version: "1.0".into(),
                    name: "eval-ok-stage".into(),
                    steps: vec![dep_s],
                    evals: vec![eval_ok],
                    schedule: None,
                    concurrency_limits: BTreeMap::new(),
                }
                .validate_and_plan()
                .is_ok()
            );
        }

        // 4. env_allowlist rejects empty, whitespace, '=', and NUL keys.
        for bad_key in ["", "BAD KEY", "A=B", "A\0B"] {
            let mut s = mk_step("s", &[]);
            s.env_allowlist = vec![bad_key.into()];
            assert!(matches!(
                DagSpec {
                    schema_version: "1.0".into(),
                    name: "bad-allowlist".into(),
                    steps: vec![s],
                    evals: vec![],
                    schedule: None,
                    concurrency_limits: BTreeMap::new(),
                }
                .validate_and_plan()
                .unwrap_err(),
                DagError::InvalidEnv { ref step, .. } if step == "s"
            ));
        }
        let mut good_env = mk_step("good-env", &[]);
        good_env.env_allowlist = vec!["CARGO_HOME".into()];
        assert!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "ok-allowlist".into(),
                steps: vec![good_env],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .is_ok()
        );

        // 5. ast_early_cutoff.languages rejects unknown names and accepts all built-ins.
        for bad_lang in ["rustt", ""] {
            let mut s = mk_step("ast", &[]);
            s.ast_early_cutoff.languages = vec![bad_lang.into()];
            assert!(matches!(
                DagSpec {
                    schema_version: "1.0".into(),
                    name: "bad-lang".into(),
                    steps: vec![s],
                    evals: vec![],
                    schedule: None,
                    concurrency_limits: BTreeMap::new(),
                }
                .validate_and_plan()
                .unwrap_err(),
                DagError::InvalidAstLanguage { ref step, ref language }
                    if step == "ast" && language == bad_lang
            ));
        }
        let mut good_langs = mk_step("ast-ok", &[]);
        good_langs.ast_early_cutoff.languages = vec![
            "rust".into(),
            "ts".into(),
            "tsx".into(),
            "python".into(),
            "go".into(),
            "java".into(),
        ];
        assert!(
            DagSpec {
                schema_version: "1.0".into(),
                name: "ok-langs".into(),
                steps: vec![good_langs],
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            }
            .validate_and_plan()
            .is_ok()
        );
    }
}
