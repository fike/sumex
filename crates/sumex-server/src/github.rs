// SPDX-License-Identifier: Apache-2.0

mod actor;
mod actor_types;
mod api;
pub(crate) mod auth;
mod checks;
mod error_classify;
pub mod forge;
mod git_mirror;
mod on_demand;
mod review_synthesis;
mod sticky_comment;

pub use actor::{AdminRefRerunResult, AdminRefTarget, AdminRerunError, AdminRerunResult};
pub use auth::{GitHubAppAuth, GitHubAppReleaseTokenProvider, build_app_jwt};
pub use checks::{build_check_run_annotations, strip_ansi_codes};
pub use forge::ForgeProvider;
pub(crate) use git_mirror::validate_repo_slug;

use crate::engine::SumexEngine;
use actor::{BoundedCursorMap, BoundedCursorSet, PrFailureBackoff, insert_cursor_sha};
use api::SUMEX_GITHUB_USER_AGENT;
use auth::{CachedInstallationToken, SumexBotIdentity};
use git_mirror::DEFAULT_GIT_NETWORK_TIMEOUT;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use sumex_core::cas::unix_now_ms;
use tokio::sync::RwLock;
use tracing::warn;

#[derive(Debug, Clone)]
pub struct GitHubConfig {
    pub repos: Vec<String>,
    pub token: Option<String>,
    pub app_auth: Option<GitHubAppAuth>,
    pub poll_interval_secs: u64,
    pub api_base_url: String,
    pub git_clone_base_url: String,
    pub mirrors_dir: PathBuf,
    pub state_path: Option<PathBuf>,
    pub seed_initial_refs: bool,
    pub dry_run_status: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PollerTelemetry {
    pub auth_mode: String,
    pub monitored_repos: Vec<String>,
    pub total_polls: u64,
    pub not_modified_304_hits: u64,
    pub evaluated_prs: Vec<EvaluatedPrRecord>,
    #[serde(default)]
    pub evaluated_events: Vec<EvaluatedEventRecord>,
    #[serde(default)]
    pub rate_limit_until_unix_ms: u64,
    #[serde(default)]
    pub manual_reruns_triggered: u64,
    pub last_poll_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluatedPrRecord {
    pub repo: String,
    pub pr_number: u64,
    pub head_sha: String,
    pub run_id: String,
    pub state: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluatedEventRecord {
    pub kind: String,
    pub repo: String,
    pub reference: String,
    pub head_sha: String,
    pub run_id: String,
    pub state: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(in crate::github) struct PollerCursorState {
    #[serde(default)]
    pub(in crate::github) seen_pr_shas: BoundedCursorSet<(String, String)>,
    #[serde(default)]
    pub(in crate::github) seen_pr_keys: BoundedCursorSet<(String, u64, String, String)>,
    #[serde(default)]
    pub(in crate::github) queued_pr_keys: BoundedCursorSet<(String, u64, String, String)>,
    #[serde(default)]
    pub(in crate::github) branch_heads: BoundedCursorMap<String, String>,
    #[serde(default)]
    pub(in crate::github) seen_tags: HashMap<String, BoundedCursorSet<String>>,
    #[serde(default)]
    pub(in crate::github) handled_check_suite_ms: HashMap<String, u64>,
    #[serde(default)]
    pub(in crate::github) handled_recheck_comment_id: HashMap<String, u64>,
    #[serde(default)]
    pub(in crate::github) handled_merge_comment_id: HashMap<String, u64>,
    #[serde(default)]
    pub(in crate::github) handled_test_comment_id: HashMap<String, u64>,
    #[serde(default)]
    pub(in crate::github) last_seen_pr_head: BoundedCursorMap<String, String>,
    #[serde(default)]
    pub(in crate::github) pr_head_updated_at_ms: HashMap<String, u64>,
    #[serde(default)]
    pub(in crate::github) exhausted_pr_failures: Vec<((String, u64, String), PrFailureBackoff)>,
    #[serde(default)]
    pub(in crate::github) exhausted_ref_failures: Vec<((String, String), PrFailureBackoff)>,
    #[serde(default)]
    pub(in crate::github) pending_merge_prs: Vec<String>,
}

pub(in crate::github) struct ActivePrRun {
    pub(in crate::github) head_sha: String,
    pub(in crate::github) cancel_tx: tokio::sync::watch::Sender<bool>,
}

pub(in crate::github) struct ActiveRefRun {
    pub(in crate::github) cancel_tx: tokio::sync::watch::Sender<bool>,
}

pub struct GitHubPoller {
    pub(in crate::github) config: GitHubConfig,
    pub(in crate::github) engine: Arc<SumexEngine>,
    pub(in crate::github) http: std::result::Result<reqwest::Client, String>,
    pub(in crate::github) etags: RwLock<HashMap<String, String>>,
    pub(in crate::github) open_prs_cache: RwLock<HashMap<String, Vec<api::GhPullRequest>>>,
    pub(in crate::github) pending_admin_reruns: RwLock<HashMap<(String, u64), Option<String>>>,
    pub(in crate::github) pending_admin_branch_reruns: RwLock<HashSet<String>>,
    pub(in crate::github) repo_wake_notifies:
        std::sync::Mutex<HashMap<String, Arc<tokio::sync::Notify>>>,
    pub(in crate::github) recheck_comments: bool,
    pub(in crate::github) speculative_queue: bool,
    pub(in crate::github) seen_shas: RwLock<BoundedCursorSet<(String, String)>>,
    pub(in crate::github) cursors: RwLock<PollerCursorState>,
    pub(in crate::github) cursor_persist_lock: Arc<tokio::sync::Mutex<()>>,
    pub(in crate::github) pr_failures: RwLock<HashMap<(String, u64, String), PrFailureBackoff>>,
    pub(in crate::github) ref_failures: RwLock<HashMap<(String, String), PrFailureBackoff>>,
    pub(in crate::github) active_pr_runs:
        Arc<std::sync::Mutex<HashMap<(String, u64), ActivePrRun>>>,
    pub(in crate::github) active_ref_runs:
        Arc<std::sync::Mutex<HashMap<(String, String), ActiveRefRun>>>,
    pub(in crate::github) max_pr_failure_attempts: u32,
    pub(in crate::github) pr_failure_initial_backoff_ms: u64,
    pub(in crate::github) max_concurrent_pr_polls: usize,
    pub(in crate::github) supersede_watch_interval: Option<Duration>,
    pub(in crate::github) default_branches: RwLock<HashMap<String, (String, u64)>>,
    pub(in crate::github) collaborator_permissions: RwLock<HashMap<(String, String), (bool, u64)>>,
    pub(in crate::github) pending_comment_absorb_heads: RwLock<HashMap<String, String>>,
    pub(in crate::github) installation_tokens: RwLock<HashMap<String, CachedInstallationToken>>,
    pub(in crate::github) token_refresh_locks:
        std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    pub(in crate::github) auth_identity: RwLock<Option<SumexBotIdentity>>,
    pub(in crate::github) repo_locks:
        std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    pub(in crate::github) mirror_locks:
        Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    pub(in crate::github) rate_limit_until_ms: RwLock<u64>,
    pub(in crate::github) per_step_checks: bool,
    pub(in crate::github) check_run_retry_base_ms: u64,
    pub(in crate::github) details_base_url: Option<String>,
    pub(in crate::github) bot_actors: Vec<String>,
    pub(in crate::github) git_network_timeout: Duration,
    pub telemetry: RwLock<PollerTelemetry>,
}

impl GitHubPoller {
    pub fn new(config: GitHubConfig, engine: Arc<SumexEngine>) -> Self {
        let monitored = config.repos.clone();
        let auth_mode = if config.app_auth.is_some() {
            "github_app"
        } else if config.token.is_some() {
            "pat"
        } else {
            "none"
        }
        .to_string();
        let http = reqwest::Client::builder()
            .user_agent(SUMEX_GITHUB_USER_AGENT)
            .connect_timeout(crate::http_util::DEFAULT_HTTP_CONNECT_TIMEOUT)
            .timeout(crate::http_util::DEFAULT_HTTP_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                warn!(error = %err, "failed to configure GitHub reqwest client; requests will fail closed");
                err.to_string()
            });
        if let Some(p) = config.state_path.as_deref() {
            let _ = crate::http_util::sweep_stale_state_tmp_files(
                p,
                crate::http_util::DEFAULT_STALE_STATE_TMP_AGE,
            );
        }
        let loaded_cursors = match config.state_path.as_deref() {
            Some(p) if p.exists() => match std::fs::read(p) {
                Ok(bytes) => match serde_json::from_slice::<PollerCursorState>(&bytes) {
                    Ok(state) => state,
                    Err(err) => {
                        let quarantined = p.with_file_name(format!(
                            "{}.corrupt.{}",
                            p.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
                            unix_now_ms()
                        ));
                        warn!(
                            path = %p.display(),
                            backup = %quarantined.display(),
                            error = %err,
                            "corrupt GitHub poller cursor JSON; quarantining and starting fresh"
                        );
                        let _ = std::fs::rename(p, &quarantined);
                        PollerCursorState::default()
                    }
                },
                Err(err) => {
                    warn!(
                        path = %p.display(),
                        error = %err,
                        "failed reading GitHub poller cursor state; starting fresh"
                    );
                    PollerCursorState::default()
                }
            },
            _ => PollerCursorState::default(),
        };
        let mut seen_pr_shas = loaded_cursors.seen_pr_shas.clone();
        for (repo, _, head_sha, _) in loaded_cursors.seen_pr_keys.iter() {
            insert_cursor_sha(&mut seen_pr_shas, (repo.clone(), head_sha.clone()));
        }
        let restored_pr_failures: HashMap<(String, u64, String), PrFailureBackoff> = loaded_cursors
            .exhausted_pr_failures
            .iter()
            .take(actor::MAX_PR_FAILURE_ENTRIES)
            .cloned()
            .collect();
        let restored_ref_failures: HashMap<(String, String), PrFailureBackoff> = loaded_cursors
            .exhausted_ref_failures
            .iter()
            .take(actor::MAX_PR_FAILURE_ENTRIES)
            .cloned()
            .collect();
        let default_supersede_interval = (config.poll_interval_secs > 0)
            .then(|| Duration::from_secs(config.poll_interval_secs.max(15)));
        Self {
            config,
            engine,
            http,
            etags: RwLock::new(HashMap::new()),
            open_prs_cache: RwLock::new(HashMap::new()),
            pending_admin_reruns: RwLock::new(HashMap::new()),
            pending_admin_branch_reruns: RwLock::new(HashSet::new()),
            repo_wake_notifies: std::sync::Mutex::new(HashMap::new()),
            recheck_comments: true,
            speculative_queue: false,
            seen_shas: RwLock::new(seen_pr_shas),
            cursors: RwLock::new(loaded_cursors),
            cursor_persist_lock: Arc::new(tokio::sync::Mutex::new(())),
            pr_failures: RwLock::new(restored_pr_failures),
            ref_failures: RwLock::new(restored_ref_failures),
            active_pr_runs: Arc::new(std::sync::Mutex::new(HashMap::new())),
            active_ref_runs: Arc::new(std::sync::Mutex::new(HashMap::new())),
            max_pr_failure_attempts: actor::MAX_PR_FAILURE_ATTEMPTS,
            pr_failure_initial_backoff_ms: actor::PR_FAILURE_INITIAL_BACKOFF_MS,
            max_concurrent_pr_polls: actor::DEFAULT_MAX_CONCURRENT_PR_POLLS,
            supersede_watch_interval: default_supersede_interval,
            default_branches: RwLock::new(HashMap::new()),
            collaborator_permissions: RwLock::new(HashMap::new()),
            pending_comment_absorb_heads: RwLock::new(HashMap::new()),
            installation_tokens: RwLock::new(HashMap::new()),
            token_refresh_locks: std::sync::Mutex::new(HashMap::new()),
            auth_identity: RwLock::new(None),
            repo_locks: std::sync::Mutex::new(HashMap::new()),
            mirror_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            rate_limit_until_ms: RwLock::new(0),
            per_step_checks: false,
            check_run_retry_base_ms: checks::DEFAULT_CHECK_RUN_RETRY_BASE_MS,
            details_base_url: None,
            bot_actors: Vec::new(),
            git_network_timeout: DEFAULT_GIT_NETWORK_TIMEOUT,
            telemetry: RwLock::new(PollerTelemetry {
                auth_mode,
                monitored_repos: monitored,
                ..Default::default()
            }),
        }
    }

    /// Enables or disables live per-step GitHub Check Runs (`Sumex CI / <step>`).
    pub fn with_per_step_checks(mut self, enabled: bool) -> Self {
        self.per_step_checks = enabled;
        self
    }

    /// Enables or disables trusted `/recheck` and `/sumex rerun` PR comment triggers.
    pub fn with_recheck_comments(mut self, enabled: bool) -> Self {
        self.recheck_comments = enabled;
        self
    }

    /// Enables or disables automatic `SpeculativeMergeQueue` stacking for all open PRs.
    pub fn with_speculative_queue(mut self, enabled: bool) -> Self {
        self.speculative_queue = enabled;
        self
    }

    /// Returns a shared handle to per-repository mirror locks for coordinating reads with `PipelineScheduler`.
    pub fn mirror_locks_handle(
        &self,
    ) -> Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> {
        Arc::clone(&self.mirror_locks)
    }

    /// Returns the list of repositories monitored by this poller.
    pub fn monitored_repos(&self) -> &[String] {
        &self.config.repos
    }

    #[cfg(test)]
    pub(crate) fn with_check_run_retry_base_ms(mut self, base_ms: u64) -> Self {
        self.check_run_retry_base_ms = base_ms;
        self
    }

    /// Configures an optional external web base URL attached as `details_url` on Check Runs.
    pub fn with_details_base_url(mut self, base_url: Option<String>) -> Self {
        self.details_base_url = base_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        self
    }

    /// Configures GitHub login patterns (exact or glob) treated as AI agent/bot actors.
    pub fn with_bot_actors(mut self, actors: Vec<String>) -> Self {
        self.bot_actors = actors;
        self
    }

    /// Configures the timeout applied to each network `git clone`/`git fetch` subprocess.
    pub fn with_git_network_timeout(mut self, timeout: Duration) -> Self {
        if !timeout.is_zero() {
            self.git_network_timeout = timeout;
        }
        self
    }

    /// Configures the maximum retry attempts for repeated `RUNNER_ERROR` failures on the same PR SHA.
    pub fn with_max_pr_failure_attempts(mut self, attempts: u32) -> Self {
        self.max_pr_failure_attempts = attempts.max(1);
        self
    }

    /// Configures the initial exponential backoff delay after a failed PR run attempt.
    pub fn with_pr_failure_initial_backoff(mut self, delay: Duration) -> Self {
        self.pr_failure_initial_backoff_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self
    }

    /// Configures the interval for live PR head-SHA superseding checks (`None` disables).
    pub fn with_supersede_watch_interval(mut self, interval: Option<Duration>) -> Self {
        self.supersede_watch_interval = interval.filter(|d| !d.is_zero());
        self
    }

    #[cfg(test)]
    pub(crate) fn with_max_concurrent_pr_polls(mut self, max: usize) -> Self {
        self.max_concurrent_pr_polls = max.max(1);
        self
    }

    /// Cancels an active in-flight PR run if its `head_sha` differs from `new_sha`.
    pub fn cancel_superseded_pr_run(&self, repo: &str, pr_number: u64, new_sha: &str) -> bool {
        let guard = self
            .active_pr_runs
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(active) = guard.get(&(repo.to_string(), pr_number))
            && active.head_sha != new_sha
        {
            let _ = active.cancel_tx.send(true);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests;
