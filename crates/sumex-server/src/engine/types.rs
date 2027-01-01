// SPDX-License-Identifier: Apache-2.0

use super::pb;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use sumex_core::{FileDelta, Stage};
use sumex_distill::{DistilledDiagnostics, EvalVerdict};
use sumex_policy::{AuditActor, PolicyEvaluation};
use tokio::sync::{broadcast, mpsc};
use tracing::warn;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunStepResult {
    pub step_id: String,
    pub state: String,
    pub cache_hit: String,
    pub duration_ms: u64,
    pub exit_code: i32,
    pub flaky_detected: bool,
    pub raw_log_cas_hash: String,
    #[serde(default)]
    pub runner_backend: String,
    #[serde(default)]
    pub vm_boot_ms: u64,
    #[serde(default)]
    pub worker_id: Option<String>,
    #[serde(default)]
    pub l1_cache_hits: u64,
    #[serde(default)]
    pub blobs_fetched: u64,
    #[serde(default)]
    pub output_digests: Vec<sumex_policy::SlsaArtifactDigest>,
    #[serde(default)]
    pub advisory: bool,
    #[serde(default)]
    pub queue_wait_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResult {
    pub run_id: String,
    pub repo_id: String,
    pub base_commit: String,
    pub virtual_tree_hash: String,
    pub state: String,
    pub patch_to_feedback_ms: u64,
    pub policy: PolicyEvaluation,
    pub steps: Vec<RunStepResult>,
    pub diagnostics: Vec<DistilledDiagnostics>,
    pub eval_verdicts: Vec<EvalVerdict>,
    pub provenance_cas_hash: String,
    #[serde(default)]
    pub provenance_bundle_cas_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PatchSubmission {
    pub repo_id: String,
    pub base_commit: String,
    pub unified_diff: String,
    pub extra_files: Vec<FileDelta>,
    pub actor: AuditActor,
    pub target_steps: Vec<String>,
    pub stages: Vec<Stage>,
    pub speculative_queue: bool,
    pub preapplied_diff: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TrustedExecutionOptions {
    pub trusted_base_repo: Option<PathBuf>,
    pub trusted_pipeline_ts: Option<String>,
    pub force_high_risk_isolation: bool,
    pub cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    pub pr_key: Option<String>,
    pub pr_number: Option<u64>,
    pub head_sha: Option<String>,
    pub authoritative_trunk_push: bool,
    pub authoritative_release_tag: Option<String>,
    pub allow_provenance_signing: bool,
    pub extra_policy_violations: Vec<String>,
    pub materialize_lock: Option<std::sync::Arc<tokio::sync::Mutex<()>>>,
}

/// Mints and revokes short-lived, repository-scoped credentials exclusively for authoritative
/// `Stage::Release` steps executing inside isolated `ephemeral_vm` sandboxes.
#[async_trait::async_trait]
pub trait ReleaseTokenProvider: Send + Sync {
    /// Mints a short-lived `contents: write` token scoped strictly to `repo` (`owner/name`).
    async fn mint_release_token(&self, repo: &str) -> anyhow::Result<String>;
    /// Best-effort immediate revocation once step execution ends.
    async fn revoke_release_token(&self, token: &str);
}

/// Parses a stage filter string (`""` -> `[PrePr]`, `"all"`/`"*"` -> `[]`, or comma-separated stages).
pub fn parse_stage_filter(raw: Option<&str>) -> std::result::Result<Vec<Stage>, String> {
    let Some(s) = raw else {
        return Ok(vec![Stage::PrePr]);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(vec![Stage::PrePr]);
    }
    if matches!(trimmed, "all" | "*") {
        return Ok(vec![]);
    }
    let mut parsed = Vec::new();
    for tok in trimmed.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let st = Stage::parse_opt(tok).ok_or_else(|| {
            format!(
                "unsupported stage '{tok}' (expected pre_pr, post_merge/post_pr, release, scheduled, eval, comma-separated list, or all/*)"
            )
        })?;
        if !parsed.contains(&st) {
            parsed.push(st);
        }
    }
    if parsed.is_empty() {
        return Ok(vec![Stage::PrePr]);
    }
    Ok(parsed)
}

/// Bounded capacity for per-run observer `mpsc` event channels.
pub const RUN_EVENT_CHANNEL_CAPACITY: usize = 1024;

pub(super) fn emit_run_event(
    tx: &broadcast::Sender<pb::RunEvent>,
    observer: Option<&mpsc::Sender<pb::RunEvent>>,
    ev: pb::RunEvent,
) {
    if let Some(obs) = observer
        && let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = obs.try_send(ev.clone())
    {
        warn!(run_id = %ev.run_id, "dropping run observer event because bounded channel is full");
    }
    let _ = tx.send(ev);
}
pub const DEFAULT_MAX_CONCURRENT_RUNS: usize = 16;

/// Returned when `SumexEngine`'s active-run admission semaphore is saturated.
#[derive(Debug, Clone, Copy)]
pub struct ServerOverloadedError;

impl std::fmt::Display for ServerOverloadedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("server overloaded: too many concurrent runs")
    }
}

impl std::error::Error for ServerOverloadedError {}

/// Returns `true` if `err` represents run admission overload (`ServerOverloadedError`).
pub fn is_overloaded_error(err: &anyhow::Error) -> bool {
    err.chain().any(|c| c.is::<ServerOverloadedError>())
}

/// Security and admission-control configuration for the HTTP/MCP/SSE router.
#[derive(Debug, Clone)]
pub struct HttpSecurityConfig {
    pub strict_loopback_host: bool,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub expected_scheme: String,
    pub rate_limit_per_sec: u32,
    pub rate_limit_burst: u32,
    pub compiler_cache_rate_limit_per_sec: u32,
    pub compiler_cache_rate_limit_burst: u32,
    pub ui_rate_limit_per_sec: u32,
    pub ui_rate_limit_burst: u32,
    pub max_http_concurrency: usize,
    pub max_ui_concurrency: usize,
    pub max_sse_connections: usize,
    pub sse_idle_timeout: Duration,
}

impl Default for HttpSecurityConfig {
    fn default() -> Self {
        Self {
            strict_loopback_host: true,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            expected_scheme: "http".to_string(),
            rate_limit_per_sec: 120,
            rate_limit_burst: 240,
            compiler_cache_rate_limit_per_sec: 600,
            compiler_cache_rate_limit_burst: 1200,
            ui_rate_limit_per_sec: 30,
            ui_rate_limit_burst: 60,
            max_http_concurrency: 128,
            max_ui_concurrency: 32,
            max_sse_connections: 64,
            sse_idle_timeout: Duration::from_secs(300),
        }
    }
}

impl HttpSecurityConfig {
    /// Sets the expected transport scheme (`"http"` or `"https"`) used for Origin validation.
    pub fn with_expected_scheme(mut self, scheme: impl Into<String>) -> Self {
        self.expected_scheme = scheme.into().to_ascii_lowercase();
        self
    }
}

/// Awaits the shutdown watch channel becoming `true` (or closing); pends forever when `None`.
pub async fn wait_for_shutdown(rx: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    let Some(r) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if *r.borrow() {
            return;
        }
        if r.changed().await.is_err() {
            return;
        }
    }
}
pub(super) const MAX_CONCURRENT_DSL_EVALS: usize = 4;
pub(super) const DEFAULT_GC_RUNS_MAX_AGE_SECS: u64 = 2_592_000;

pub(super) fn resolve_action_platform() -> String {
    let base = sumex_core::default_action_platform();
    match std::env::var("SUMEX_TOOLCHAIN_DIGEST") {
        Ok(digest) if !digest.trim().is_empty() => format!("{base}:{}", digest.trim()),
        _ => base,
    }
}
