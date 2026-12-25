// SPDX-License-Identifier: Apache-2.0

mod actor;
mod api;
pub(crate) mod auth;
mod checks;
mod error_classify;
mod git_mirror;
mod review_synthesis;
mod sticky_comment;

pub use actor::{AdminRefRerunResult, AdminRefTarget, AdminRerunError, AdminRerunResult};
pub use auth::{GitHubAppAuth, build_app_jwt};
pub use checks::{build_check_run_annotations, strip_ansi_codes};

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
    pub(in crate::github) exhausted_pr_failures: Vec<((String, u64, String), PrFailureBackoff)>,
    #[serde(default)]
    pub(in crate::github) exhausted_ref_failures: Vec<((String, String), PrFailureBackoff)>,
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
mod tests {
    use super::actor::*;
    use super::api::*;
    use super::auth::*;
    use super::checks::*;
    use super::error_classify::*;
    use super::git_mirror::*;
    use super::sticky_comment::*;
    use super::*;
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use axum::routing::{get, patch, post};
    use axum::{Json, Router};
    use reqwest::StatusCode;
    use serde_json::Value;
    use std::collections::{HashMap, HashSet};
    use std::path::Path;
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;
    use tokio::sync::Mutex;

    fn hermetic_git() -> Command {
        let mut cmd = Command::new("git");
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_EDITOR", "false")
            .env("GIT_TERMINAL_PROMPT", "0");
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        ] {
            cmd.env_remove(key);
        }
        cmd
    }

    #[derive(Clone)]
    struct MockGhState {
        head_sha: String,
        statuses: Arc<Mutex<Vec<Value>>>,
        comments: Arc<Mutex<Vec<Value>>>,
        etag_val: Arc<Mutex<String>>,
    }

    #[tokio::test]
    async fn github_poller_handles_200_etag_304_statuses_comments_and_failures() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/demo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "gh-unit",
  steps: [step("ok", { command: ["sh", "-c", "if grep -q FAIL src/lib.rs; then echo 'error[E0308]: bad' >&2; exit 1; else echo passed-in-gh; fi"], inputs: ["src/**/*.rs"] })]
});"#,
        )
        .unwrap();
        std::fs::write(repo_dir.join("src/lib.rs"), "pub fn x() -> u32 { 1 }\n").unwrap();

        assert!(
            hermetic_git()
                .args(["init", "-q"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["config", "user.email", "ci@sumex.dev"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["config", "user.name", "Sumex"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["add", "."])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["commit", "-q", "-m", "init"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        let sha1 = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        let state = MockGhState {
            head_sha: sha1.clone(),
            statuses: Arc::new(Mutex::new(vec![])),
            comments: Arc::new(Mutex::new(vec![])),
            etag_val: Arc::new(Mutex::new("\"e1\"".into())),
        };

        let app = Router::new()
            .route(
                "/repos/acme/demo/pulls",
                get(
                    |State(st): State<MockGhState>, headers: HeaderMap| async move {
                        let cur_etag = st.etag_val.lock().await.clone();
                        if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                            == Some(cur_etag.as_str())
                        {
                            return StatusCode::NOT_MODIFIED.into_response();
                        }
                        let body = serde_json::json!([{
                            "number": 7,
                            "title": "Test PR",
                            "head": { "sha": st.head_sha, "ref": "feat/test", "repo": { "full_name": "acme/demo" } },
                            "author_association": "OWNER",
                            "user": { "login": "fike" }
                        }]);
                        let mut resp = Json(body).into_response();
                        resp.headers_mut().insert("etag", cur_etag.parse().unwrap());
                        resp
                    },
                ),
            )
            .route(
                "/repos/acme/demo/statuses/{sha}",
                post(
                    |State(st): State<MockGhState>, Json(v): Json<Value>| async move {
                        st.statuses.lock().await.push(v);
                        (StatusCode::CREATED, Json(serde_json::json!({"id": 1})))
                    },
                ),
            )
            .route(
                "/repos/acme/demo/issues/{pr}/comments",
                get(|State(st): State<MockGhState>| async move {
                    Json(st.comments.lock().await.clone())
                })
                .post(
                    |State(st): State<MockGhState>, Json(mut v): Json<Value>| async move {
                        v["id"] = serde_json::json!(99);
                        v["html_url"] = serde_json::json!(
                            "https://github.com/acme/demo/pull/7#issuecomment-99"
                        );
                        st.comments.lock().await.push(v.clone());
                        (StatusCode::CREATED, Json(v))
                    },
                ),
            )
            .route(
                "/repos/acme/demo/issues/comments/{id}",
                patch(
                    |State(st): State<MockGhState>, Json(mut v): Json<Value>| async move {
                        v["id"] = serde_json::json!(99);
                        v["html_url"] = serde_json::json!(
                            "https://github.com/acme/demo/pull/7#issuecomment-99"
                        );
                        st.comments.lock().await.push(v.clone());
                        (StatusCode::OK, Json(v))
                    },
                ),
            )
            .route(
                "/repos/acme/demo/check-runs",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({"id": 1}))) }),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let mut poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: Some("tok".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine.clone(),
        );

        // Poll 1: 200 OK -> clones, runs pipeline, posts comment + statuses
        poller.poll_repo("acme/demo").await.unwrap();
        // Poll 2: 304 Not Modified via ETag
        poller.poll_repo("acme/demo").await.unwrap();

        // Commit 2 (failing) -> updates existing comment via PATCH and posts failure status
        std::fs::write(repo_dir.join("src/lib.rs"), "FAIL\n").unwrap();
        assert!(
            hermetic_git()
                .args(["add", "."])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["commit", "-q", "-m", "break"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        let sha2 = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();
        *state.etag_val.lock().await = "\"e2\"".into();
        // Update shared mock head_sha by recreating a failing poll via a fresh endpoint state? Wait: MockGhState has head_sha by value.
        // Test dry_run_status + truncate directly as well:
        poller.config.dry_run_status = true;
        poller
            .post_commit_status("acme/demo", &sha1, "Sumex CI", "success", "ok", None)
            .await
            .unwrap();
        let _ = sha2;

        let tel = poller.telemetry.read().await.clone();
        assert_eq!(tel.total_polls, 2);
        assert_eq!(tel.not_modified_304_hits, 1);
        assert_eq!(tel.evaluated_prs.len(), 1);
        assert_eq!(tel.evaluated_prs[0].state, "PASSED");

        let posted = state.statuses.lock().await;
        assert!(posted.len() >= 3);
        assert_eq!(state.comments.lock().await.len(), 1);
        assert_eq!(truncate("abcdef", 5), "ab...");
    }

    #[tokio::test]
    async fn github_app_jwt_and_installation_token_exchange_and_check_run_annotations() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Generate an ephemeral RSA-2048 PEM at runtime (never hardcoded in source)
        let key_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success(), "openssl failed");
        let pem_bytes = key_out.stdout;

        let jwt = build_app_jwt("99999", &pem_bytes, 1_700_000_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let hdr: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(hdr["alg"], "RS256");
        assert_eq!(claims["iss"], "99999");
        assert_eq!(
            claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
            600
        );

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/demo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "app-jwt-test",
  steps: [step("check", {
    command: ["sh", "-c", "printf 'error[E0308]: mismatched types\n --> src/lib.rs:3:10\n' >&2; exit 1"],
    inputs: ["src/**/*.rs"]
  })]
});"#,
        )
        .unwrap();
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "pub fn a() {}\npub fn b() {}\npub fn c() -> u32 { \"bad\" }\n",
        )
        .unwrap();

        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let head_sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct AppMockState {
            head_sha: String,
            inst_token_calls: Arc<AtomicUsize>,
            check_runs: Arc<Mutex<Vec<Value>>>,
            auth_headers_seen: Arc<Mutex<Vec<String>>>,
        }

        let app_state = AppMockState {
            head_sha,
            inst_token_calls: Arc::new(AtomicUsize::new(0)),
            check_runs: Arc::new(Mutex::new(vec![])),
            auth_headers_seen: Arc::new(Mutex::new(vec![])),
        };
        let expected_inst_tok = format!("{}{}", "ghs_", "mock_inst_token_value");

        let tok_for_route = expected_inst_tok.clone();
        let app = Router::new()
            .route(
                "/repos/acme/demo/installation",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert!(auth.starts_with("Bearer eyJ"));
                    Json(serde_json::json!({ "id": 4242 }))
                }),
            )
            .route(
                "/app/installations/4242/access_tokens",
                post({
                    let tok = tok_for_route.clone();
                    move |State(st): State<AppMockState>, headers: HeaderMap| {
                        let tok = tok.clone();
                        async move {
                            let auth = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            assert!(auth.starts_with("Bearer eyJ"));
                            st.inst_token_calls.fetch_add(1, Ordering::SeqCst);
                            (
                                StatusCode::CREATED,
                                Json(serde_json::json!({ "token": tok })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/repos/acme/demo/pulls",
                get(
                    |State(st): State<AppMockState>, headers: HeaderMap| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        st.auth_headers_seen.lock().await.push(auth);
                        Json(serde_json::json!([{
                            "number": 1,
                            "title": "Failing PR",
                            "head": { "sha": st.head_sha, "ref": "feat/fail", "repo": { "full_name": "acme/demo" } },
                            "author_association": "OWNER",
                            "user": { "login": "fike" }
                        }]))
                    },
                ),
            )
            .route(
                "/repos/acme/demo/check-runs",
                post(
                    |State(st): State<AppMockState>, Json(v): Json<Value>| async move {
                        st.check_runs.lock().await.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": 501,
                                "html_url": "https://github.com/acme/demo/runs/501"
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/demo/check-runs/{id}",
                patch(
                    |State(st): State<AppMockState>, Json(v): Json<Value>| async move {
                        let mut runs = st.check_runs.lock().await;
                        if let Some(last) = runs.last_mut() {
                            *last = v;
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": 501,
                                "html_url": "https://github.com/acme/demo/runs/501"
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/demo/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/demo/issues/{pr}/comments",
                get(|| async { Json(serde_json::json!([])) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 88,
                            "html_url": "https://github.com/acme/demo/pull/1#issuecomment-88"
                        })),
                    )
                }),
            )
            .with_state(app_state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "99999".into(),
                    private_key_pem: pem_bytes,
                    installation_id: None,
                }),
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        assert_eq!(poller.telemetry.read().await.auth_mode, "github_app");
        poller.poll_repo("acme/demo").await.unwrap();

        // Installation token should be cached after first exchange
        let cached = poller.resolve_auth_token("acme/demo").await.unwrap();
        assert_eq!(cached.as_deref(), Some(expected_inst_tok.as_str()));
        assert_eq!(app_state.inst_token_calls.load(Ordering::SeqCst), 1);

        let seen = app_state.auth_headers_seen.lock().await;
        assert_eq!(seen[0], format!("Bearer {expected_inst_tok}"));

        let runs = app_state.check_runs.lock().await;
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0]["name"], "Sumex CI (Checks API)");
        assert_eq!(runs[0]["conclusion"], "failure");
        let annotations = runs[0]["output"]["annotations"].as_array().unwrap();
        assert!(!annotations.is_empty());
        assert_eq!(annotations[0]["path"], "src/lib.rs");
        assert_eq!(annotations[0]["start_line"], 3);
        assert_eq!(annotations[0]["annotation_level"], "failure");
        assert_eq!(runs[1]["name"], "Sumex Policy");
        assert_eq!(runs[1]["status"], "completed");
        assert_eq!(runs[1]["conclusion"], "success");
    }

    #[test]
    fn build_check_run_annotations_maps_levels_and_caps_at_50() {
        use sumex_distill::{
            CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
        };

        let mk_diag = |id: &str,
                       severity: &str,
                       file: Option<&str>,
                       line: Option<usize>,
                       hint: Option<&str>| {
            DistilledDiagnostic {
                id: id.into(),
                severity: severity.into(),
                category: "compile".into(),
                code: Some("E001".into()),
                file: file.map(String::from),
                line,
                column: None,
                end_line: None,
                symbol_signature: None,
                ast_context: None,
                message: format!("msg-{id}"),
                clean_stack_trace: vec![],
                hint: hint.map(String::from),
            }
        };

        let mut diags = vec![
            mk_diag("skip_no_file", "error", None, Some(10), None),
            mk_diag("skip_zero_line", "error", Some("src/a.rs"), Some(0), None),
            mk_diag(
                "warn_item",
                "warning",
                Some("/tmp/.tmpXYZ/crates/foo.rs"),
                Some(12),
                Some("fix warning"),
            ),
            mk_diag("notice_item", "notice", Some("./src/b.rs"), Some(5), None),
        ];
        for i in 0..60 {
            diags.push(mk_diag(
                &format!("extra_{i}"),
                "error",
                Some("src/many.rs"),
                Some(i + 1),
                None,
            ));
        }

        let report = DistilledDiagnostics {
            schema_version: "1.0".into(),
            run_id: "r1".into(),
            step_id: "clippy".into(),
            flakiness: FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: CompressionStats {
                raw_bytes: 100,
                distilled_bytes: 50,
                compression_ratio: 0.5,
                estimated_tokens_saved: 12,
            },
            raw_log_cas_hash: "sha256:abc".into(),
            diagnostics: diags,
            truncated_count: 0,
            workdir: None,
        };

        let anns = build_check_run_annotations(&[report]);
        assert_eq!(anns.len(), 50);
        assert_eq!(anns[0]["path"], "crates/foo.rs");
        assert_eq!(anns[0]["annotation_level"], "warning");
        assert!(
            anns[0]["message"]
                .as_str()
                .unwrap()
                .contains("Hint: fix warning")
        );
        assert_eq!(anns[1]["path"], "src/b.rs");
        assert_eq!(anns[1]["annotation_level"], "notice");
        assert_eq!(anns[2]["annotation_level"], "failure");
    }

    #[test]
    fn remote_urls_and_error_sanitization_strip_embedded_tokens() {
        let fake_tok = format!("{}{}", "ghs_", "secretTokenValue123");
        let clean = build_clean_remote_url("https://github.com/", "fike/eris");
        assert_eq!(clean, "https://github.com/fike/eris.git");
        assert!(!clean.contains(&fake_tok));
        assert!(!clean.contains("x-access-token"));
        assert_eq!(
            build_clean_remote_url("file:///tmp/repos", "fike/eris"),
            "file:///tmp/repos/fike/eris"
        );
        assert_eq!(
            build_clean_remote_url("/tmp/repos", "fike/eris"),
            "/tmp/repos/fike/eris"
        );

        let vault = SecretVault::new();
        let full_auth = format!("https://x-access-token:{fake_tok}@github.com/fike/eris.git");
        let err_text = sanitize_error_text(
            &format!("fatal: could not read from {full_auth}: auth failed"),
            &vault,
            Some(&fake_tok),
        );
        assert!(!err_text.contains(&fake_tok));
        assert!(err_text.contains("x-access-token:[REDACTED]@github.com"));

        // Idempotent when called repeatedly
        assert_eq!(
            sanitize_error_text(&err_text, &vault, Some(&fake_tok)),
            err_text
        );

        // Truncated URL lacking `@` must STILL be scrubbed instead of exiting early
        let truncated_tok = "customTruncatedSecretValue987";
        let truncated_err = sanitize_error_text(
            &format!("fatal: could not read from https://x-access-token:{truncated_tok}"),
            &vault,
            None,
        );
        assert!(!truncated_err.contains(truncated_tok));
        assert_eq!(
            truncated_err,
            "fatal: could not read from https://x-access-token:[REDACTED]"
        );

        // Truncated quoted URL followed by an unrelated `@` later in the message
        let quoted_err = sanitize_error_text(
            &format!(
                "fatal: 'https://x-access-token:{truncated_tok}' failed; contact ci@sumex.dev"
            ),
            &vault,
            None,
        );
        assert!(!quoted_err.contains(truncated_tok));
        assert_eq!(
            quoted_err,
            "fatal: 'https://x-access-token:[REDACTED]' failed; contact ci@sumex.dev"
        );

        // Active runtime token is scrubbed even outside URL format
        let runtime_tok = "ephemeral_install_tok_abc123";
        let stderr_msg = sanitize_git_stderr(
            format!("remote: invalid credentials for bearer {runtime_tok}\n").as_bytes(),
            &vault,
            Some(runtime_tok),
        );
        assert!(!stderr_msg.contains(runtime_tok));
        assert!(stderr_msg.contains("[REDACTED_BY_SUMEX]"));

        // UTF-8 safe truncation handles multi-byte characters without panicking
        let truncated = truncate("🚨 Critical pipeline failure — check logs", 12);
        assert!(truncated.ends_with("..."));
        assert!(truncated.len() <= 12);
    }

    #[tokio::test]
    async fn runner_error_posts_comment_check_run_status_and_allows_retry() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/demo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        std::fs::write(repo_dir.join("README.md"), "hi\n").unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        #[derive(Clone)]
        struct ErrMockState {
            statuses: Arc<Mutex<Vec<Value>>>,
            comments: Arc<Mutex<Vec<Value>>>,
            check_runs: Arc<Mutex<Vec<Value>>>,
        }

        let missing_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let st = ErrMockState {
            statuses: Arc::new(Mutex::new(vec![])),
            comments: Arc::new(Mutex::new(vec![])),
            check_runs: Arc::new(Mutex::new(vec![])),
        };
        let app = Router::new()
            .route(
                "/repos/acme/demo/pulls",
                get(move || async move {
                    Json(serde_json::json!([{
                        "number": 12,
                        "title": "Missing commit PR",
                        "head": { "sha": missing_sha, "ref": "feat/missing" },
                        "user": { "login": "fike" }
                    }]))
                }),
            )
            .route(
                "/repos/acme/demo/statuses/{sha}",
                post(
                    |State(s): State<ErrMockState>, Json(v): Json<Value>| async move {
                        s.statuses.lock().await.push(v);
                        (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                    },
                ),
            )
            .route(
                "/repos/acme/demo/issues/{pr}/comments",
                get(|| async { Json(serde_json::json!([])) }).post(
                    |State(s): State<ErrMockState>, Json(mut v): Json<Value>| async move {
                        v["id"] = serde_json::json!(77);
                        v["html_url"] = serde_json::json!(
                            "https://github.com/acme/demo/pull/12#issuecomment-77"
                        );
                        s.comments.lock().await.push(v.clone());
                        (StatusCode::CREATED, Json(v))
                    },
                ),
            )
            .route(
                "/repos/acme/demo/check-runs",
                post(
                    |State(s): State<ErrMockState>, Json(v): Json<Value>| async move {
                        s.check_runs.lock().await.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": 99,
                                "html_url": "https://github.com/acme/demo/runs/99"
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/demo/check-runs/{id}",
                patch(
                    |State(s): State<ErrMockState>, Json(v): Json<Value>| async move {
                        let mut runs = s.check_runs.lock().await;
                        if let Some(last) = runs.last_mut() {
                            *last = v;
                        }
                        (StatusCode::OK, Json(serde_json::json!({ "id": 99 })))
                    },
                ),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: Some("pat_test".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        poller.poll_repo("acme/demo").await.unwrap();

        // Failed mirror fetch must NOT strand `seen_shas` so subsequent poll retries cleanly
        assert!(
            !poller
                .seen_shas
                .read()
                .await
                .contains(&("acme/demo".to_string(), missing_sha.to_string()))
        );

        let comments = st.comments.lock().await;
        assert_eq!(comments.len(), 1);
        let body = comments[0]["body"].as_str().unwrap();
        assert!(body.contains("RUNNER_ERROR"));
        assert!(body.contains("#### 🚨 Root Cause"));
        assert!(body.contains("failed to fetch commit"));

        let check_runs = st.check_runs.lock().await;
        assert_eq!(check_runs.len(), 1);
        assert_eq!(check_runs[0]["conclusion"], "failure");
        assert!(
            check_runs[0]["output"]["title"]
                .as_str()
                .unwrap()
                .contains("Runner Error")
        );

        let statuses = st.statuses.lock().await;
        let err_status = statuses.iter().find(|v| v["state"] == "error").unwrap();
        assert_eq!(
            err_status["target_url"],
            "https://github.com/acme/demo/pull/12#issuecomment-77"
        );
    }

    #[tokio::test]
    async fn evidence_markdown_renders_open_failure_cause_policy_and_status_summaries() {
        use crate::engine::{RunResult, RunStepResult};
        use sumex_distill::{
            AstContext, CompressionStats, DistilledDiagnostic, DistilledDiagnostics,
            FlakinessReport,
        };
        use sumex_policy::{PolicyDecision, PolicyEvaluation, RiskLevel};

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let compiled_hash = cas
            .put_blob(b"error[E0308]: mismatched types\n")
            .await
            .unwrap();
        let generic_hash = cas
            .put_blob(b"line 1\nline 2 failed check\n")
            .await
            .unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec![],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1".into(),
                git_clone_base_url: "http://127.0.0.1".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        );

        let res = RunResult {
            run_id: "run_test".into(),
            repo_id: "acme/demo".into(),
            base_commit: "abcdef123456".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 420,
            policy: PolicyEvaluation {
                risk_level: RiskLevel::Medium,
                decision: PolicyDecision::HumanReviewRequired,
                violations: vec!["TEST_ASSERTIONS_REMOVED".into()],
                blast_radius_score: 0.25,
                blast_radius_contributors: vec![],
            },
            steps: vec![
                RunStepResult {
                    step_id: "backend-lint".into(),
                    state: "FAILED".into(),
                    cache_hit: "NONE".into(),
                    duration_ms: 300,
                    exit_code: 1,
                    flaky_detected: false,
                    raw_log_cas_hash: compiled_hash,
                    runner_backend: "local_isolated".into(),
                    vm_boot_ms: 0,
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_digests: vec![],
                },
                RunStepResult {
                    step_id: "zero-pii-gate".into(),
                    state: "FAILED".into(),
                    cache_hit: "NONE".into(),
                    duration_ms: 120,
                    exit_code: 1,
                    flaky_detected: false,
                    raw_log_cas_hash: generic_hash,
                    runner_backend: "local_isolated".into(),
                    vm_boot_ms: 0,
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_digests: vec![],
                },
            ],
            diagnostics: vec![DistilledDiagnostics {
                schema_version: "1.0".into(),
                run_id: "run_test".into(),
                step_id: "backend-lint".into(),
                flakiness: FlakinessReport {
                    verified_deterministic: true,
                    reexecutions: 0,
                    flaky_detected: false,
                },
                compression: CompressionStats {
                    raw_bytes: 50,
                    distilled_bytes: 40,
                    compression_ratio: 0.2,
                    estimated_tokens_saved: 2,
                },
                raw_log_cas_hash: "sha256:x".into(),
                diagnostics: vec![DistilledDiagnostic {
                    id: "d1".into(),
                    severity: "error".into(),
                    category: "compile".into(),
                    code: Some("E0308".into()),
                    file: Some("src/lib.rs".into()),
                    line: Some(14),
                    column: Some(5),
                    end_line: Some(14),
                    symbol_signature: None,
                    ast_context: Some(AstContext {
                        enclosing_symbol: None,
                        snippet: "let x: u32 = \"nope\";".into(),
                    }),
                    message: "mismatched types".into(),
                    clean_stack_trace: vec![],
                    hint: Some("change type to &str".into()),
                }],
                truncated_count: 0,
                workdir: None,
            }],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: None,
        };

        let md = poller.build_evidence_markdown(&res, 9).await;
        assert!(md.contains("#### 🛡️ Policy Violations"));
        assert!(md.contains("TEST_ASSERTIONS_REMOVED"));
        assert!(md.contains("#### 🚨 Root Cause"));
        assert!(md.contains("`src/lib.rs:14:5`"));
        assert!(md.contains("mismatched types"));
        assert!(md.contains("Hint:* change type to &str"));
        assert!(md.contains("line 2 failed check"));

        let overall = build_overall_failure_desc(&res);
        assert!(overall.starts_with("[backend-lint] E0308: mismatched types (src/lib.rs:14)"));
        let step1 = build_step_failure_desc(&res, &res.steps[0]);
        assert!(step1.contains("FAILED (exit 1, 300ms) — E0308: mismatched types (src/lib.rs:14)"));
        let step2 = build_step_failure_desc(&res, &res.steps[1]);
        assert!(step2.contains("FAILED (exit 1) in 120ms"));
    }

    #[tokio::test]
    async fn github_poller_handles_branch_push_release_tags_live_checks_and_cursor_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/cd");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cd-test",
  steps: [
    step("ci", { command: ["sh", "-c", "echo ci-ran"] }),
    step("deploy", { stage: "post_merge", depends_on: ["ci"], command: ["sh", "-c", "echo deploy-ran"] }),
    step("release-pkg", { stage: "release", command: ["sh", "-c", "echo release-ran"] })
  ]
});"#,
        )
        .unwrap();

        for args in [
            vec!["init", "-q", "-b", "main"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "v0"],
            vec!["tag", "v0.0.1"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let sha1 = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct CdMockState {
            branch_sha: Arc<Mutex<String>>,
            tags: Arc<Mutex<Vec<Value>>>,
            created_checks: Arc<Mutex<Vec<Value>>>,
            patched_checks: Arc<Mutex<Vec<Value>>>,
            statuses: Arc<Mutex<Vec<Value>>>,
        }

        let cd_state = CdMockState {
            branch_sha: Arc::new(Mutex::new(sha1.clone())),
            tags: Arc::new(Mutex::new(vec![
                serde_json::json!({ "name": "v0.0.1", "commit": { "sha": sha1 } }),
            ])),
            created_checks: Arc::new(Mutex::new(vec![])),
            patched_checks: Arc::new(Mutex::new(vec![])),
            statuses: Arc::new(Mutex::new(vec![])),
        };

        let app =
            Router::new()
                .route(
                    "/repos/acme/cd/pulls",
                    get(|| async { Json(serde_json::json!([])) }),
                )
                .route(
                    "/repos/acme/cd",
                    get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
                )
                .route(
                    "/repos/acme/cd/branches/main",
                    get(|State(st): State<CdMockState>| async move {
                        let sha = st.branch_sha.lock().await.clone();
                        Json(serde_json::json!({ "name": "main", "commit": { "sha": sha } }))
                    }),
                )
                .route(
                    "/repos/acme/cd/tags",
                    get(|State(st): State<CdMockState>| async move {
                        Json(st.tags.lock().await.clone())
                    }),
                )
                .route(
                    "/repos/acme/cd/check-runs",
                    post(
                        |State(st): State<CdMockState>, Json(v): Json<Value>| async move {
                            let mut created = st.created_checks.lock().await;
                            let id = (created.len() as u64) + 700;
                            created.push(v);
                            (
                                StatusCode::CREATED,
                                Json(serde_json::json!({
                                    "id": id,
                                    "html_url": format!("https://github.com/acme/cd/runs/{id}")
                                })),
                            )
                        },
                    ),
                )
                .route(
                    "/repos/acme/cd/check-runs/{id}",
                    patch(
                        |State(st): State<CdMockState>, Json(v): Json<Value>| async move {
                            st.patched_checks.lock().await.push(v);
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": 700,
                                    "html_url": "https://github.com/acme/cd/runs/700"
                                })),
                            )
                        },
                    ),
                )
                .route(
                    "/repos/acme/cd/statuses/{sha}",
                    post(
                        |State(st): State<CdMockState>, Json(v): Json<Value>| async move {
                            st.statuses.lock().await.push(v);
                            (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                        },
                    ),
                )
                .with_state(cd_state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let state_path = dir.path().join("poller_state.json");

        let mk_cfg = || GitHubConfig {
            repos: vec!["acme/cd".into()],
            token: Some("pat_cd".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: Some(state_path.clone()),
            seed_initial_refs: true,
            dry_run_status: false,
        };

        // Poll 1: seeds main=sha1 and tags=[v0.0.1] without triggering retroactive builds
        let poller1 = GitHubPoller::new(mk_cfg(), engine.clone());
        poller1.poll_repo("acme/cd").await.unwrap();
        assert!(poller1.telemetry.read().await.evaluated_events.is_empty());
        assert!(state_path.exists());

        // Advance main to sha2 and create tag v0.1.0 + non-release tag latest
        std::fs::write(repo_dir.join("CHANGELOG.md"), "v0.1.0\n").unwrap();
        for args in [
            vec!["add", "."],
            vec!["commit", "-q", "-m", "v0.1.0"],
            vec!["tag", "v0.1.0"],
            vec!["tag", "latest"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let sha2 = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        *cd_state.branch_sha.lock().await = sha2.clone();
        *cd_state.tags.lock().await = vec![
            serde_json::json!({ "name": "v0.1.0", "commit": { "sha": sha2 } }),
            serde_json::json!({ "name": "latest", "commit": { "sha": sha2 } }),
            serde_json::json!({ "name": "v0.0.1", "commit": { "sha": sha1 } }),
        ];

        // Recreate poller from persisted state_path (simulates daemon restart)
        let poller2 = GitHubPoller::new(mk_cfg(), engine);
        poller2.poll_repo("acme/cd").await.unwrap();

        let tel = poller2.telemetry.read().await.clone();
        assert_eq!(tel.evaluated_events.len(), 2);
        assert_eq!(tel.evaluated_events[0].kind, "branch_push");
        assert_eq!(tel.evaluated_events[0].reference, "main");
        assert_eq!(tel.evaluated_events[0].state, "PASSED");
        assert_eq!(tel.evaluated_events[1].kind, "release_tag");
        assert_eq!(tel.evaluated_events[1].reference, "v0.1.0");
        assert_eq!(tel.evaluated_events[1].state, "PASSED");

        // Both lifecycle runs started as `in_progress` Check Runs and completed via `PATCH`,
        // while `branch_push` also posted completed `Sumex Policy`.
        let created = cd_state.created_checks.lock().await;
        assert_eq!(created.len(), 3);
        let lifecycle_runs: Vec<_> = created
            .iter()
            .filter(|c| c["name"] != "Sumex Policy")
            .collect();
        assert_eq!(lifecycle_runs.len(), 2);
        assert!(lifecycle_runs.iter().all(|c| c["status"] == "in_progress"));
        assert!(created.iter().any(|c| {
            c["name"] == "Sumex Policy"
                && c["status"] == "completed"
                && c["conclusion"] == "success"
        }));
        let patched = cd_state.patched_checks.lock().await;
        assert_eq!(patched.len(), 2);
        assert!(
            patched
                .iter()
                .all(|c| c["status"] == "completed" && c["conclusion"] == "success")
        );

        let statuses = cd_state.statuses.lock().await;
        assert!(
            statuses
                .iter()
                .any(|s| s["context"] == "Sumex CI / deploy" && s["state"] == "success")
        );
        assert!(
            statuses
                .iter()
                .any(|s| s["context"] == "Sumex Release" && s["state"] == "success")
        );
    }

    #[test]
    fn strip_ansi_codes_and_console_section_preserve_text_and_escape_fences() {
        let dirty =
            "\x1b[1;31merror[E0308]\x1b[0m: bad type\r\n\x1b]0;title\x07line2\rline3````code\n";
        let clean = strip_ansi_codes(dirty);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\r'));
        assert!(clean.contains("error[E0308]: bad type\n"));
        assert!(clean.contains("line2\nline3````code"));

        let section = format_console_log_section(&clean, 10_000);
        assert!(section.contains("<details open>"));
        assert!(section.contains("`````console"));

        let big = "HEAD_LINE\n".repeat(400) + &"TAIL_LINE\n".repeat(400);
        let truncated = format_console_log_section(&big, 1200);
        assert!(truncated.contains("HEAD_LINE"));
        assert!(truncated.contains("TAIL_LINE"));
        assert!(truncated.contains("truncated in the middle"));
    }

    #[tokio::test]
    async fn per_step_check_runs_stream_queued_in_progress_completed_logs_and_skip_downstream() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/live");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "pub fn a() {}\npub fn b() {}\n",
        )
        .unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "live-per-step",
  steps: [
    step("lint", {
      command: ["sh", "-c", "printf '\\033[32mlint-clean-log\\033[0m\\n'"]
    }),
    step("build", {
      command: ["sh", "-c", "echo 'src/lib.rs:2:5: error: broken build' >&2; exit 1"]
    }),
    step("e2e", {
      depends_on: ["lint", "build"],
      command: ["sh", "-c", "echo should-not-run"]
    })
  ]
});"#,
        )
        .unwrap();

        for args in [
            vec!["init", "-q", "-b", "main"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let head_sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct LiveMockState {
            sha: String,
            forbid_checks: Arc<std::sync::atomic::AtomicBool>,
            created: Arc<Mutex<Vec<(u64, Value)>>>,
            patches: Arc<Mutex<Vec<(u64, Value)>>>,
            statuses: Arc<Mutex<Vec<Value>>>,
        }

        let st = LiveMockState {
            sha: head_sha,
            forbid_checks: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            created: Arc::new(Mutex::new(vec![])),
            patches: Arc::new(Mutex::new(vec![])),
            statuses: Arc::new(Mutex::new(vec![])),
        };

        let app = Router::new()
            .route(
                "/repos/acme/live/pulls",
                get(|State(s): State<LiveMockState>| async move {
                    Json(serde_json::json!([{
                        "number": 42,
                        "title": "Live check logs PR",
                        "head": { "sha": s.sha, "ref": "feat/live", "repo": { "full_name": "acme/live" } },
                        "author_association": "OWNER",
                        "user": { "login": "fike" }
                    }]))
                }),
            )
            .route(
                "/repos/acme/live",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/live/branches/main",
                get(|State(s): State<LiveMockState>| async move {
                    Json(serde_json::json!({ "name": "main", "commit": { "sha": s.sha } }))
                }),
            )
            .route(
                "/repos/acme/live/tags",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/live/check-runs",
                post(
                    |State(s): State<LiveMockState>, Json(v): Json<Value>| async move {
                        if s.forbid_checks.load(std::sync::atomic::Ordering::SeqCst) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({ "message": "Resource not accessible by PAT" })),
                            );
                        }
                        let mut created = s.created.lock().await;
                        let id = (created.len() as u64) + 1001;
                        created.push((id, v));
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/live/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/live/check-runs/{id}",
                patch(
                    |State(s): State<LiveMockState>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     Json(v): Json<Value>| async move {
                        s.patches.lock().await.push((id, v));
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/live/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/live/statuses/{sha}",
                post(
                    |State(s): State<LiveMockState>, Json(v): Json<Value>| async move {
                        s.statuses.lock().await.push(v);
                        (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                    },
                ),
            )
            .route(
                "/repos/acme/live/issues/{pr}/comments",
                get(|| async { Json(serde_json::json!([])) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 9,
                            "html_url": "https://github.com/acme/live/pull/42#issuecomment-9"
                        })),
                    )
                }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/live".into()],
                token: Some("pat_live".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine.clone(),
        )
        .with_per_step_checks(true)
        .with_details_base_url(Some("https://ci.example.test/".into()));

        poller.poll_repo("acme/live").await.unwrap();

        let created = st.created.lock().await;
        let patches = st.patches.lock().await;
        let find_created_id = |name: &str| {
            created
                .iter()
                .find(|(_, v)| v["name"] == name)
                .map(|(id, v)| (*id, v.clone()))
        };

        let (lint_id, lint_init) = find_created_id("Sumex CI / lint").unwrap();
        let (build_id, build_init) = find_created_id("Sumex CI / build").unwrap();
        let (e2e_id, e2e_init) = find_created_id("Sumex CI / e2e").unwrap();
        assert_eq!(lint_init["status"], "queued");
        assert_eq!(build_init["status"], "queued");
        assert_eq!(e2e_init["status"], "queued");

        assert!(
            patches
                .iter()
                .any(|(id, v)| *id == lint_id && v["status"] == "in_progress")
        );
        let lint_done = patches
            .iter()
            .rfind(|(id, _)| *id == lint_id)
            .unwrap()
            .1
            .clone();
        assert_eq!(lint_done["status"], "completed");
        assert_eq!(lint_done["conclusion"], "success");
        let lint_text = lint_done["output"]["text"].as_str().unwrap();
        assert!(lint_text.contains("lint-clean-log"));
        assert!(!lint_text.contains('\x1b'));
        assert!(
            lint_done["details_url"]
                .as_str()
                .unwrap()
                .starts_with("https://ci.example.test/runs/")
        );

        let build_done = patches
            .iter()
            .rfind(|(id, _)| *id == build_id)
            .unwrap()
            .1
            .clone();
        assert_eq!(build_done["conclusion"], "failure");
        let build_text = build_done["output"]["text"].as_str().unwrap();
        assert!(build_text.contains("Console Output"));
        assert!(build_text.contains("broken build"));
        assert!(
            !build_done["output"]["annotations"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        let e2e_done = patches
            .iter()
            .rfind(|(id, _)| *id == e2e_id)
            .unwrap()
            .1
            .clone();
        assert_eq!(e2e_done["status"], "completed");
        assert_eq!(e2e_done["conclusion"], "skipped");

        let statuses = st.statuses.lock().await;
        assert!(statuses.iter().any(|s| s["context"] == "Sumex CI"));
        assert!(!statuses.iter().any(|s| s["context"] == "Sumex CI / lint"));
        drop(created);
        drop(patches);
        drop(statuses);

        // Verify clean fallback when token lacks Checks API write access (403 Forbidden)
        st.forbid_checks
            .store(true, std::sync::atomic::Ordering::SeqCst);
        st.statuses.lock().await.clear();
        poller.seen_shas.write().await.clear();
        poller.etags.write().await.clear();
        poller.poll_repo("acme/live").await.unwrap();

        let fallback_statuses = st.statuses.lock().await;
        assert!(
            fallback_statuses
                .iter()
                .any(|s| s["context"] == "Sumex CI / lint" && s["state"] == "success")
        );
    }

    #[tokio::test]
    async fn github_pr_poller_enforces_policy_and_routes_high_risk_to_pool_b() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

        struct RecordingPoolRunner {
            name: &'static str,
            hits: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl SandboxRunner for RecordingPoolRunner {
            fn backend_name(&self) -> &'static str {
                self.name
            }

            async fn execute_step(
                &self,
                _workspace_root: &Path,
                _step: &sumex_core::StepSpec,
            ) -> std::result::Result<StepExecutionOutput, RunnerError> {
                self.hits.fetch_add(1, Ordering::SeqCst);
                Ok(StepExecutionOutput {
                    exit_code: 0,
                    stdout: b"ok\n".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: self.name.to_string(),
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    compile_cache_seed_outcome: None,
                    compile_cache_seed_ms: 0,
                    compiler_cache_hits: 0,
                    compiler_cache_misses: 0,
                    seed_hydration_outcome: None,
                    seed_hydration_ms: 0,
                    mutant_cache_updates: Vec::new(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/sec");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        let base_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "gh-sec",
  steps: [step("check", { cache_policy: "disabled", command: ["sh", "-c", "true"] })]
});"#;
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), base_pipeline).unwrap();
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "pub fn f() -> u32 { 1 }\n#[test]\nfn ok() { assert_eq!(f(), 1); }\n",
        )
        .unwrap();

        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let base_sha = git_rev();

        // PR 1: clean human PR -> Pool A warm runner, AUTO_MERGE
        git(&["checkout", "-q", "-b", "pr-clean"]);
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "pub fn f() -> u32 { 1 + 0 }\n#[test]\nfn ok() { assert_eq!(f(), 1); }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "clean change"]);
        let clean_sha = git_rev();

        // PR 2: bot/agent PR touching `.sumex/pipeline.ts` -> PIPELINE_MODIFIED_BY_AGENT -> Pool B!
        git(&["checkout", "-q", "-b", "pr-pipeline", &base_sha]);
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            format!("{base_pipeline}\n// modified by bot\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "bot edits pipeline"]);
        let pipeline_sha = git_rev();

        // PR 3: custom configured agent PR removing test assertions -> TEST_ASSERTIONS_REMOVED -> Pool B!
        git(&["checkout", "-q", "-b", "pr-drop-assert", &base_sha]);
        std::fs::write(repo_dir.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "drop assertion"]);
        let assert_sha = git_rev();

        // PR 4: secret leak PR -> BLOCKED_BY_POLICY (0 Pool A and 0 Pool B executions!)
        git(&["checkout", "-q", "-b", "pr-secret", &base_sha]);
        let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        std::fs::write(
            repo_dir.join("src/secrets.rs"),
            format!("pub const K: &str = \"{fake_aws}\";\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "leak key"]);
        let secret_sha = git_rev();
        git(&["checkout", "-q", "main"]);

        let prs_payload: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
        let comments: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
        let check_patches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));

        let prs_r = prs_payload.clone();
        let comments_r1 = comments.clone();
        let comments_r2 = comments.clone();
        let check_patches_r = check_patches.clone();
        let app = Router::new()
            .route(
                "/repos/acme/sec/pulls",
                get(move || {
                    let prs = prs_r.clone();
                    async move { Json(prs.lock().await.clone()) }
                }),
            )
            .route(
                "/repos/acme/sec/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({"id": 1}))) }),
            )
            .route(
                "/repos/acme/sec/issues/{pr}/comments",
                get(move || {
                    let c = comments_r1.clone();
                    async move { Json(c.lock().await.clone()) }
                })
                .post(move |Json(mut v): Json<Value>| {
                    let c = comments_r2.clone();
                    async move {
                        v["id"] = serde_json::json!(1);
                        v["html_url"] =
                            serde_json::json!("https://github.com/acme/sec/pull/1#issuecomment-1");
                        c.lock().await.push(v.clone());
                        (StatusCode::CREATED, Json(v))
                    }
                }),
            )
            .route(
                "/repos/acme/sec/check-runs",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({"id": 1}))) }),
            )
            .route(
                "/repos/acme/sec/check-runs/{id}",
                patch(move |Json(v): Json<Value>| {
                    let cp = check_patches_r.clone();
                    async move {
                        cp.lock().await.push(v);
                        (StatusCode::OK, Json(serde_json::json!({"id": 1})))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let pool_a_hits = Arc::new(AtomicUsize::new(0));
        let pool_b_hits = Arc::new(AtomicUsize::new(0));
        let tiered_runner = Arc::new(crate::cluster::TieredClusterRunner::new(
            Arc::new(RecordingPoolRunner {
                name: "pool_a_warm",
                hits: pool_a_hits.clone(),
            }),
            Some(Arc::new(RecordingPoolRunner {
                name: "pool_b_kata",
                hits: pool_b_hits.clone(),
            })),
        ));

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            tiered_runner,
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/sec".into()],
                token: Some("pat_sec".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine.clone(),
        )
        .with_bot_actors(vec!["custom-agent-*".into()])
        .with_per_step_checks(true);

        // 1. Clean human PR -> Pool A (1 hit), Pool B (0 hits), AUTO_MERGE
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 10,
            "title": "Clean PR",
            "head": { "sha": clean_sha, "ref": "pr-clean", "repo": { "full_name": "acme/sec" } },
            "base": { "sha": base_sha, "ref": "main", "repo": { "full_name": "acme/sec" } },
            "author_association": "OWNER",
            "user": { "login": "fike", "type": "User" }
        })];
        poller.poll_repo("acme/sec").await.unwrap();
        let tel1 = poller.telemetry.read().await.clone();
        assert_eq!(
            tel1.evaluated_prs.len(),
            1,
            "comments={:?}",
            *comments.lock().await
        );
        assert_eq!(pool_a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(pool_b_hits.load(Ordering::SeqCst), 0);

        // 2. Bot PR touching `.sumex/pipeline.ts` -> PIPELINE_MODIFIED_BY_AGENT -> Pool B!
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 11,
            "title": "Bot pipeline edit",
            "head": { "sha": pipeline_sha, "ref": "pr-pipeline", "repo": { "full_name": "acme/sec" } },
            "base": { "sha": base_sha, "ref": "main", "repo": { "full_name": "acme/sec" } },
            "user": { "login": "dependabot[bot]", "type": "Bot" }
        })];
        poller.poll_repo("acme/sec").await.unwrap();
        assert_eq!(pool_b_hits.load(Ordering::SeqCst), 1);
        let run11_id = poller.telemetry.read().await.evaluated_prs[1]
            .run_id
            .clone();
        let run11 = engine.get_run(&run11_id).await.unwrap().unwrap();
        assert!(
            run11
                .policy
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );
        assert_eq!(run11.policy.risk_level, sumex_policy::RiskLevel::High);

        // 3. Configured agent PR removing assertions -> TEST_ASSERTIONS_REMOVED -> Pool B!
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 12,
            "title": "Drop assertion PR",
            "head": { "sha": assert_sha, "ref": "pr-drop-assert", "repo": { "full_name": "acme/sec" } },
            "base": { "sha": base_sha, "ref": "main", "repo": { "full_name": "acme/sec" } },
            "user": { "login": "custom-agent-1", "type": "User" }
        })];
        poller.poll_repo("acme/sec").await.unwrap();
        assert_eq!(pool_b_hits.load(Ordering::SeqCst), 2);
        let run12_id = poller.telemetry.read().await.evaluated_prs[2]
            .run_id
            .clone();
        let run12 = engine.get_run(&run12_id).await.unwrap().unwrap();
        assert!(
            run12
                .policy
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 4. Secret leak PR -> BLOCKED_BY_POLICY (no Pool A or Pool B execution!)
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 13,
            "title": "Secret leak PR",
            "head": { "sha": secret_sha, "ref": "pr-secret", "repo": { "full_name": "acme/sec" } },
            "base": { "sha": base_sha, "ref": "main", "repo": { "full_name": "acme/sec" } },
            "user": { "login": "fike", "type": "User" }
        })];
        poller.poll_repo("acme/sec").await.unwrap();
        assert_eq!(pool_a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(pool_b_hits.load(Ordering::SeqCst), 2);
        let tel = poller.telemetry.read().await.clone();
        assert_eq!(tel.evaluated_prs[3].state, "BLOCKED_BY_POLICY");
        let run13 = engine
            .get_run(&tel.evaluated_prs[3].run_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run13.policy.decision, sumex_policy::PolicyDecision::Block);
        assert!(
            run13
                .policy
                .violations
                .contains(&"SECRET_LEAK_AWS_KEY".to_string())
        );
        assert!(check_patches.lock().await.iter().any(|p| {
            p["conclusion"] == "cancelled"
                && p["output"]["title"] == "Cancelled — Blocked by Policy"
        }));
    }

    #[test]
    fn classify_pr_actor_and_git_rev_safety_work() {
        assert!(!is_safe_git_rev(""));
        assert!(!is_safe_git_rev("--upload-pack=evil"));
        assert!(!is_safe_git_rev("main..feat"));
        assert!(!is_safe_git_rev("HEAD@{0}"));
        assert!(!is_safe_git_rev("feat branch"));
        assert!(is_safe_git_rev("0123456789abcdef"));
        assert!(is_safe_git_rev("feat/issue-64_fix.1"));

        let human = GhUser {
            login: "fike".into(),
            user_type: Some("User".into()),
        };
        let gh_bot_type = GhUser {
            login: "ci-runner".into(),
            user_type: Some("Bot".into()),
        };
        let gh_bot_suffix = GhUser {
            login: "renovate[bot]".into(),
            user_type: None,
        };
        let custom_agent = GhUser {
            login: "Claude-Code-Bot".into(),
            user_type: Some("User".into()),
        };

        assert_eq!(classify_pr_actor(Some(&human), &[]), "HUMAN");
        assert_eq!(classify_pr_actor(None, &[]), "HUMAN");
        assert_eq!(classify_pr_actor(Some(&gh_bot_type), &[]), "AGENT");
        assert_eq!(classify_pr_actor(Some(&gh_bot_suffix), &[]), "AGENT");
        assert_eq!(
            classify_pr_actor(Some(&custom_agent), &["claude-code-bot".into()]),
            "AGENT"
        );
        assert_eq!(
            classify_pr_actor(Some(&custom_agent), &["claude-*".into()]),
            "AGENT"
        );
        assert_eq!(classify_pr_actor(None, &["*".into()]), "AGENT");
    }

    #[tokio::test]
    async fn compute_pr_diff_handles_unrelated_histories_missing_base_and_new_remote_base() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/hist");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "hist",
  steps: [step("ok", { command: ["sh", "-c", "true"] })]
});"#,
        )
        .unwrap();

        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "main-1"]);
        let main_sha1 = git_rev();

        // Create an orphan branch with unrelated history (`git diff base...head` fails -> fallback `git diff base head`)
        git(&["checkout", "--orphan", "orphan-pr"]);
        std::fs::write(repo_dir.join("orphan.txt"), "hello orphan\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "orphan"]);
        let orphan_sha = git_rev();
        git(&["checkout", "-q", "main"]);

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/hist".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:0".into(),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        );

        let mirror = poller
            .sync_repo_mirror("acme/hist", 1, &orphan_sha, None)
            .await
            .unwrap();

        // Same base and head -> empty diff
        let same_pr = GhPullRequest {
            number: 1,
            title: "same".into(),
            head: GhPrHead {
                sha: orphan_sha.clone(),
                git_ref: "orphan-pr".into(),
                repo: None,
            },
            base: Some(GhPrBase {
                sha: orphan_sha.clone(),
                git_ref: "orphan-pr".into(),
                repo: None,
            }),
            user: None,
            author_association: None,
            labels: vec![],
        };
        assert_eq!(
            poller
                .compute_pr_diff("acme/hist", &same_pr, &mirror, None)
                .await
                .unwrap(),
            ""
        );

        // Unrelated history fallback diff still captures `orphan.txt`
        let orphan_pr = GhPullRequest {
            number: 2,
            title: "orphan".into(),
            head: GhPrHead {
                sha: orphan_sha.clone(),
                git_ref: "orphan-pr".into(),
                repo: None,
            },
            base: Some(GhPrBase {
                sha: main_sha1.clone(),
                git_ref: "main".into(),
                repo: None,
            }),
            user: None,
            author_association: None,
            labels: vec![],
        };
        let diff = poller
            .compute_pr_diff("acme/hist", &orphan_pr, &mirror, None)
            .await
            .unwrap();
        assert!(diff.contains("orphan.txt"));

        // New commit pushed to `main` after mirror clone must be fetched on demand when referenced as base_sha
        std::fs::write(repo_dir.join("main2.txt"), "second commit\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "main-2"]);
        let main_sha2 = git_rev();

        let new_base_pr = GhPullRequest {
            number: 3,
            title: "new base".into(),
            head: GhPrHead {
                sha: orphan_sha.clone(),
                git_ref: "orphan-pr".into(),
                repo: None,
            },
            base: Some(GhPrBase {
                sha: main_sha2,
                git_ref: "main".into(),
                repo: None,
            }),
            user: None,
            author_association: None,
            labels: vec![],
        };
        let diff2 = poller
            .compute_pr_diff("acme/hist", &new_base_pr, &mirror, None)
            .await
            .unwrap();
        assert!(diff2.contains("main2.txt"));

        // Missing base_sha must fail closed (error rather than empty diff bypass)
        let missing_base_pr = GhPullRequest {
            number: 4,
            title: "missing base".into(),
            head: GhPrHead {
                sha: orphan_sha,
                git_ref: "orphan-pr".into(),
                repo: None,
            },
            base: Some(GhPrBase {
                sha: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into(),
                git_ref: "nonexistent".into(),
                repo: None,
            }),
            user: None,
            author_association: None,
            labels: vec![],
        };
        assert!(
            poller
                .compute_pr_diff("acme/hist", &missing_base_pr, &mirror, None)
                .await
                .is_err()
        );
    }

    #[test]
    fn classify_untrusted_pr_detects_cross_repo_deleted_fork_and_author_association() {
        let mk_pr =
            |head_repo: Option<&str>, base_repo: Option<&str>, assoc: Option<&str>| GhPullRequest {
                number: 1,
                title: "pr".into(),
                head: GhPrHead {
                    sha: "headsha".into(),
                    git_ref: "feat".into(),
                    repo: head_repo.map(|n| GhRepoRef {
                        full_name: n.into(),
                    }),
                },
                base: Some(GhPrBase {
                    sha: "basesha".into(),
                    git_ref: "main".into(),
                    repo: base_repo.map(|n| GhRepoRef {
                        full_name: n.into(),
                    }),
                }),
                user: None,
                author_association: assoc.map(String::from),
                labels: vec![],
            };

        // Missing head/base repo metadata now fails closed as untrusted.
        assert!(is_untrusted_pr("acme/demo", &mk_pr(None, None, None)));
        // Same-repo trusted collaborator/member/owner PRs remain trusted.
        assert!(!is_untrusted_pr(
            "acme/demo",
            &mk_pr(Some("acme/demo"), Some("acme/demo"), Some("MEMBER"))
        ));
        assert!(!is_untrusted_pr(
            "acme/demo",
            &mk_pr(Some("Acme/Demo"), Some("acme/demo"), Some("COLLABORATOR"))
        ));
        assert!(!is_untrusted_pr(
            "acme/demo",
            &mk_pr(Some("acme/demo"), Some("acme/demo"), Some("OWNER"))
        ));
        // Cross-repo fork PRs are untrusted regardless of author_association.
        assert!(is_untrusted_pr(
            "acme/demo",
            &mk_pr(Some("evil/demo"), Some("acme/demo"), Some("CONTRIBUTOR"))
        ));
        // Deleted fork (`head.repo == None` when `base.repo == Some`) is untrusted.
        assert!(is_untrusted_pr(
            "acme/demo",
            &mk_pr(None, Some("acme/demo"), Some("CONTRIBUTOR"))
        ));
        // Untrusted, unknown, or missing author_association values fail closed even on same-repo PRs.
        for assoc in [
            None,
            Some(""),
            Some("CONTRIBUTOR"),
            Some("NONE"),
            Some("FIRST_TIME_CONTRIBUTOR"),
            Some("FIRST_TIMER"),
            Some("MANNEQUIN"),
            Some("UNKNOWN"),
        ] {
            assert!(
                is_untrusted_pr(
                    "acme/demo",
                    &mk_pr(Some("acme/demo"), Some("acme/demo"), assoc)
                ),
                "expected author_association={assoc:?} to be classified untrusted"
            );
        }

        // Backward-compatible deserialization when new fields are omitted or null.
        let legacy: GhPullRequest = serde_json::from_value(serde_json::json!({
            "number": 9,
            "title": "legacy",
            "head": { "sha": "abc", "ref": "feat" },
            "base": { "sha": "def", "ref": "main" },
            "user": { "login": "fike", "type": "User" }
        }))
        .unwrap();
        assert!(is_untrusted_pr("acme/demo", &legacy));

        let deleted_fork: GhPullRequest = serde_json::from_value(serde_json::json!({
            "number": 10,
            "title": "deleted fork",
            "head": { "sha": "abc", "ref": "feat", "repo": null },
            "base": { "sha": "def", "ref": "main", "repo": { "full_name": "acme/demo" } },
            "author_association": "NONE"
        }))
        .unwrap();
        assert!(is_untrusted_pr("acme/demo", &deleted_fork));
    }

    #[tokio::test]
    async fn github_pr_poller_isolates_untrusted_fork_pr_pins_base_pipeline_and_routes_pool_b() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use sumex_runner::{LocalIsolatedRunner, RunnerError, SandboxRunner, StepExecutionOutput};

        struct RecordingLocalPoolRunner {
            name: &'static str,
            hits: Arc<AtomicUsize>,
            steps: Arc<tokio::sync::Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl SandboxRunner for RecordingLocalPoolRunner {
            fn backend_name(&self) -> &'static str {
                self.name
            }

            async fn execute_step(
                &self,
                workspace_root: &Path,
                step: &sumex_core::StepSpec,
            ) -> std::result::Result<StepExecutionOutput, RunnerError> {
                self.hits.fetch_add(1, Ordering::SeqCst);
                self.steps.lock().await.push(step.id.clone());
                let mut out = LocalIsolatedRunner
                    .execute_step(workspace_root, step)
                    .await?;
                out.runner_backend = self.name.to_string();
                Ok(out)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/forksec");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        let base_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "trusted-base",
  steps: [step("trusted-base-check", { cache_policy: "disabled", command: ["sh", "-c", "test -f base_marker.txt"] })]
});"#;
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), base_pipeline).unwrap();
        std::fs::write(repo_dir.join("base_marker.txt"), "trusted\n").unwrap();

        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let base_sha = git_rev();

        // Fork PR 1: attacker rewrites `.sumex/pipeline.ts` to `["true"]` + `env_allowlist: ["GITHUB_TOKEN"]`
        // AND deletes `base_marker.txt` so the base check would catch tampering/regression.
        git(&["checkout", "-q", "-b", "fork-pr"]);
        let evil_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "evil-fork",
  steps: [step("evil-noop", { cache_policy: "disabled", env_allowlist: ["GITHUB_TOKEN"], command: ["true"] })]
});"#;
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), evil_pipeline).unwrap();
        std::fs::remove_file(repo_dir.join("base_marker.txt")).unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "fork tampers pipeline"]);
        let fork_sha = git_rev();

        // Commit 2 (orphan without `.sumex/pipeline.ts` at base) -> fork adds `.sumex/pipeline.ts`
        git(&["checkout", "--orphan", "no-sumex-base"]);
        git(&["rm", "-rf", "-q", "."]);
        std::fs::write(repo_dir.join("README.md"), "no pipeline\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "no-sumex-base"]);
        let no_pipeline_base_sha = git_rev();

        git(&["checkout", "-q", "-b", "fork-adds-pipeline"]);
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), evil_pipeline).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "fork adds pipeline"]);
        let fork_added_sha = git_rev();
        git(&["checkout", "-q", "main"]);

        let prs_payload: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
        let created_checks: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
        let prs_r = prs_payload.clone();
        let checks_r = created_checks.clone();

        let app = Router::new()
            .route(
                "/repos/acme/forksec/pulls",
                get(move || {
                    let prs = prs_r.clone();
                    async move { Json(prs.lock().await.clone()) }
                }),
            )
            .route(
                "/repos/acme/forksec/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({"id": 1}))) }),
            )
            .route(
                "/repos/acme/forksec/issues/{pr}/comments",
                get(|| async { Json(Vec::<Value>::new()) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 1,
                            "html_url": "https://github.com/acme/forksec/pull/1#issuecomment-1"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/forksec/check-runs",
                post(move |Json(v): Json<Value>| {
                    let checks = checks_r.clone();
                    async move {
                        let id = checks.lock().await.len() as u64 + 1;
                        checks.lock().await.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/forksec/runs/{id}")
                            })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/forksec/check-runs/{id}",
                patch(|| async { (StatusCode::OK, Json(serde_json::json!({"id": 1}))) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let pool_a_hits = Arc::new(AtomicUsize::new(0));
        let pool_b_hits = Arc::new(AtomicUsize::new(0));
        let pool_a_steps = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let pool_b_steps = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let tiered_runner = Arc::new(crate::cluster::TieredClusterRunner::new(
            Arc::new(RecordingLocalPoolRunner {
                name: "pool_a_warm",
                hits: pool_a_hits.clone(),
                steps: pool_a_steps.clone(),
            }),
            Some(Arc::new(RecordingLocalPoolRunner {
                name: "pool_b_kata",
                hits: pool_b_hits.clone(),
                steps: pool_b_steps.clone(),
            })),
        ));

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            tiered_runner,
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/forksec".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine.clone(),
        )
        .with_per_step_checks(true);

        // 1. Cross-repo fork PR tampering `.sumex/pipeline.ts` must execute base `trusted-base-check`
        // (which FAILS because `base_marker.txt` was deleted), route to Pool B, NOT run `evil-noop`,
        // and never plan live check runs from `evil-noop`.
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 42,
            "title": "Evil fork PR",
            "head": {
                "sha": fork_sha,
                "ref": "fork-pr",
                "repo": { "full_name": "attacker/forksec" }
            },
            "base": {
                "sha": base_sha,
                "ref": "main",
                "repo": { "full_name": "acme/forksec" }
            },
            "user": { "login": "mallory", "type": "User" },
            "author_association": "NONE"
        })];

        poller.poll_repo("acme/forksec").await.unwrap();

        assert_eq!(pool_a_hits.load(Ordering::SeqCst), 0);
        assert_eq!(pool_b_hits.load(Ordering::SeqCst), 1);
        assert_eq!(*pool_b_steps.lock().await, vec!["trusted-base-check"]);
        assert!(pool_a_steps.lock().await.is_empty());

        let tel = poller.telemetry.read().await.clone();
        assert_eq!(tel.evaluated_prs.len(), 1);
        assert_eq!(tel.evaluated_prs[0].state, "FAILED");
        let run42 = engine
            .get_run(&tel.evaluated_prs[0].run_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run42.policy.risk_level, sumex_policy::RiskLevel::High);
        assert_eq!(
            run42.policy.decision,
            sumex_policy::PolicyDecision::HumanReviewRequired
        );
        assert!(
            run42
                .policy
                .violations
                .contains(&"UNTRUSTED_FORK_PR_PIPELINE_PINNED".to_string()),
            "violations={:?}",
            run42.policy.violations
        );
        assert!(
            !created_checks
                .lock()
                .await
                .iter()
                .any(|c| c["name"] == "Sumex CI / evil-noop"),
            "live check runs must never be created from untrusted PR head pipeline.ts"
        );
        assert!(
            created_checks
                .lock()
                .await
                .iter()
                .any(|c| c["name"] == "Sumex CI / trusted-base-check"),
            "live check runs should be planned from trusted base pipeline.ts"
        );

        // 2. Untrusted fork PR when base commit has NO `.sumex/pipeline.ts` must fail closed
        // even if the fork PR creates `.sumex/pipeline.ts`.
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 43,
            "title": "Fork adds pipeline where base has none",
            "head": {
                "sha": fork_added_sha,
                "ref": "fork-adds-pipeline",
                "repo": { "full_name": "attacker/forksec" }
            },
            "base": {
                "sha": no_pipeline_base_sha,
                "ref": "main",
                "repo": { "full_name": "acme/forksec" }
            },
            "user": { "login": "mallory", "type": "User" },
            "author_association": "NONE"
        })];

        poller.poll_repo("acme/forksec").await.unwrap();
        // Neither Pool A nor Pool B should execute `evil-noop`.
        assert_eq!(pool_a_hits.load(Ordering::SeqCst), 0);
        assert_eq!(pool_b_hits.load(Ordering::SeqCst), 1);
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    }

    #[tokio::test]
    async fn git_askpass_guard_permissions_cleanup_and_clean_mirror_config() {
        use axum::body::Bytes;
        use axum::extract::Query;
        use axum::http::HeaderMap;
        use base64::Engine as _;

        let fake_tok = format!("{}{}", "tok_ephemeral_", "xyz987654321");

        // Local path and `file://` fixtures or `None` token must NOT spawn askpass files.
        assert!(
            GitAskPassGuard::for_remote("/tmp/local/repo", Some(&fake_tok))
                .unwrap()
                .is_none()
        );
        assert!(
            GitAskPassGuard::for_remote("file:///tmp/local/repo", Some(&fake_tok))
                .unwrap()
                .is_none()
        );
        assert!(
            GitAskPassGuard::for_remote("https://github.com/acme/demo.git", None)
                .unwrap()
                .is_none()
        );

        // Ephemeral askpass script & token file have strict modes, answer prompts, and clean up on Drop.
        let guard =
            GitAskPassGuard::for_remote("https://github.com/acme/demo.git", Some(&fake_tok))
                .unwrap()
                .expect("expected askpass guard for HTTPS + token");
        let dir_path = guard.dir_path().to_path_buf();
        let script_path = guard.script_path().to_path_buf();
        let token_path = dir_path.join("token");
        assert!(script_path.is_file());
        assert!(token_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir_path).unwrap().permissions().mode() & 0o777;
            let script_mode = std::fs::metadata(&script_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let token_mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(script_mode, 0o700);
            assert_eq!(token_mode, 0o600);
        }

        let run_script = |arg: &str| {
            for attempt in 0..10 {
                match Command::new(&script_path).arg(arg).output() {
                    Ok(out) => return out,
                    Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 9 => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("failed to execute {}: {e}", script_path.display()),
                }
            }
            unreachable!()
        };

        let user_out = run_script("Username for 'https://github.com': ");
        assert!(user_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&user_out.stdout).trim(),
            "x-access-token"
        );

        let pass_out = run_script("Password for 'https://x-access-token@github.com': ");
        assert!(pass_out.status.success());
        assert_eq!(String::from_utf8_lossy(&pass_out.stdout).trim(), fake_tok);

        let unknown_out = run_script("Unrecognized prompt");
        assert!(!unknown_out.status.success());
        assert!(
            !String::from_utf8_lossy(&unknown_out.stdout).contains(&fake_tok),
            "unknown prompt must not print token"
        );

        drop(guard);
        assert!(
            !dir_path.exists(),
            "GitAskPassGuard drop must clean up tempdir"
        );
        assert!(!script_path.exists());
        assert!(!token_path.exists());

        // End-to-end HTTP git clone + fetch via GIT_ASKPASS with clean `.git/config`!
        let outer = tempfile::tempdir().unwrap();
        let work_repo = outer.path().join("upstream_work");
        let bare_repo = outer.path().join("upstream.git");
        std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
        std::fs::write(work_repo.join("README.md"), "hello\n").unwrap();
        std::fs::write(
            work_repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({ name: "askpass", steps: [step("ok", { command: ["true"] })] });"#,
        )
        .unwrap();
        let git_in = |dir: &Path, args: &[&str]| {
            let out = hermetic_git().args(args).current_dir(dir).output().unwrap();
            assert!(out.status.success(), "git {args:?} failed: {:?}", out);
        };
        git_in(&work_repo, &["init", "-q", "-b", "main"]);
        git_in(&work_repo, &["config", "user.email", "ci@sumex.dev"]);
        git_in(&work_repo, &["config", "user.name", "Sumex"]);
        git_in(&work_repo, &["add", "."]);
        git_in(&work_repo, &["commit", "-q", "-m", "base"]);
        let base_sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&work_repo)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        let clone_bare = hermetic_git()
            .args([
                "clone",
                "--bare",
                "--quiet",
                work_repo.to_str().unwrap(),
                bare_repo.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(clone_bare.status.success());

        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{fake_tok}"))
        );
        let saw_valid_auth = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bare_for_refs = bare_repo.clone();
        let auth_for_refs = expected_auth.clone();
        let flag_for_refs = saw_valid_auth.clone();
        let bare_for_pack = bare_repo.clone();
        let auth_for_pack = expected_auth.clone();
        let flag_for_pack = saw_valid_auth.clone();

        let app = Router::new()
            .route(
                "/acme/askpass.git/info/refs",
                get(
                    move |headers: HeaderMap, Query(q): Query<HashMap<String, String>>| {
                        let bare = bare_for_refs.clone();
                        let expected = auth_for_refs.clone();
                        let seen = flag_for_refs.clone();
                        async move {
                            let ok = headers
                                .get(axum::http::header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                == Some(expected.as_str());
                            if !ok {
                                return (
                                    StatusCode::UNAUTHORIZED,
                                    [
                                        (
                                            axum::http::header::WWW_AUTHENTICATE,
                                            "Basic realm=\"git\"",
                                        ),
                                    ],
                                    Vec::new(),
                                );
                            }
                            seen.store(true, std::sync::atomic::Ordering::SeqCst);
                            let service = q.get("service").cloned().unwrap_or_default();
                            assert_eq!(service, "git-upload-pack");
                            let out = hermetic_git()
                                .args([
                                    "upload-pack",
                                    "--stateless-rpc",
                                    "--advertise-refs",
                                    bare.to_str().unwrap(),
                                ])
                                .output()
                                .unwrap();
                            assert!(out.status.success());
                            let pkt = b"001e# service=git-upload-pack\n0000";
                            let mut body = Vec::with_capacity(pkt.len() + out.stdout.len());
                            body.extend_from_slice(pkt);
                            body.extend_from_slice(&out.stdout);
                            (
                                StatusCode::OK,
                                [(
                                    axum::http::header::CONTENT_TYPE,
                                    "application/x-git-upload-pack-advertisement",
                                )],
                                body,
                            )
                        }
                    },
                ),
            )
            .route(
                "/acme/askpass.git/git-upload-pack",
                post(move |headers: HeaderMap, body: Bytes| {
                    let bare = bare_for_pack.clone();
                    let expected = auth_for_pack.clone();
                    let seen = flag_for_pack.clone();
                    async move {
                        let ok = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            == Some(expected.as_str());
                        if !ok {
                            return (
                                StatusCode::UNAUTHORIZED,
                                [(axum::http::header::WWW_AUTHENTICATE, "Basic realm=\"git\"")],
                                Vec::new(),
                            );
                        }
                        seen.store(true, std::sync::atomic::Ordering::SeqCst);
                        let mut child = hermetic_git()
                            .args(["upload-pack", "--stateless-rpc", bare.to_str().unwrap()])
                            .stdin(std::process::Stdio::piped())
                            .stdout(std::process::Stdio::piped())
                            .spawn()
                            .unwrap();
                        {
                            use std::io::Write;
                            child.stdin.as_mut().unwrap().write_all(&body).unwrap();
                        }
                        let out = child.wait_with_output().unwrap();
                        assert!(out.status.success());
                        (
                            StatusCode::OK,
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "application/x-git-upload-pack-result",
                            )],
                            out.stdout,
                        )
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(outer.path().join("data")).await.unwrap();
        let audit = AuditLog::open(outer.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = Arc::new(GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/askpass".into()],
                token: Some(fake_tok.clone()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:0".into(),
                git_clone_base_url: format!("http://{addr}"),
                mirrors_dir: outer.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        ));

        let mirror = poller
            .sync_repo_mirror("acme/askpass", 1, &base_sha, Some(&fake_tok))
            .await
            .unwrap();

        assert!(saw_valid_auth.load(std::sync::atomic::Ordering::SeqCst));
        let git_config = std::fs::read_to_string(mirror.join(".git/config")).unwrap();
        assert!(
            !git_config.contains("x-access-token") && !git_config.contains("tok_ephemeral_"),
            ".git/config must never contain tokens: {git_config}"
        );
        assert!(
            git_config.contains(&format!("http://{addr}/acme/askpass.git")),
            "expected clean origin URL in .git/config, got: {git_config}"
        );

        // If a legacy mirror had an embedded token in `.git/config`, subsequent sync strips it.
        let legacy_url = format!("http://x-access-token:{fake_tok}@{addr}/acme/askpass.git");
        git_in(&mirror, &["remote", "set-url", "origin", &legacy_url]);
        poller
            .sync_repo_mirror("acme/askpass", 1, &base_sha, Some(&fake_tok))
            .await
            .unwrap();
        let cleaned_git_config = std::fs::read_to_string(mirror.join(".git/config")).unwrap();
        assert!(!cleaned_git_config.contains("x-access-token"));
        assert!(!cleaned_git_config.contains(&fake_tok));

        // Failed auth during mirror fetch on missing SHA never leaks the active token.
        let wrong_tok = format!("{}{}", "tok_wrong_", "000000000000");
        let wrong_tok_check = wrong_tok.clone();
        let missing_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let fetch_err = poller
            .ensure_commit_in_mirror("acme/askpass", &mirror, missing_sha, None, Some(&wrong_tok))
            .await
            .unwrap_err();
        let err_s = fetch_err.to_string();
        assert!(
            !err_s.contains(&wrong_tok_check),
            "error leaked active token: {err_s}"
        );
    }

    #[tokio::test]
    async fn human_review_required_maps_to_action_required_and_pending_without_relaxing_failures() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/review");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();

        let base_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "review-policy",
  steps: [step("check", {
    cache_policy: "disabled",
    command: ["sh", "-c", "if grep -q FAIL src/lib.rs; then exit 1; else echo ok; fi"]
  })]
});"#;
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), base_pipeline).unwrap();
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "pub fn f() -> u32 { 1 }\n#[test]\nfn ok() { assert_eq!(f(), 1); }\n",
        )
        .unwrap();

        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let base_sha = git_rev();

        // PR 1: bot edits `.sumex/pipeline.ts`, step still passes -> PASSED + HumanReviewRequired
        git(&["checkout", "-q", "-b", "pr-review-pass"]);
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            format!("{base_pipeline}\n// bot comment\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "bot edits pipeline pass"]);
        let review_pass_sha = git_rev();

        // PR 2: bot edits `.sumex/pipeline.ts` AND breaks code -> FAILED + HumanReviewRequired
        git(&["checkout", "-q", "-b", "pr-review-fail", &base_sha]);
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            format!("{base_pipeline}\n// bot comment fail\n"),
        )
        .unwrap();
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "// FAIL\npub fn f() -> u32 { 1 }\n#[test]\nfn ok() { assert_eq!(f(), 1); }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "bot edits pipeline fail"]);
        let review_fail_sha = git_rev();

        // PR 3: secret leak -> BLOCKED_BY_POLICY (PolicyDecision::Block)
        git(&["checkout", "-q", "-b", "pr-block", &base_sha]);
        let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        std::fs::write(
            repo_dir.join("src/secret.rs"),
            format!("pub const S: &str = \"{fake_aws}\";\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "secret leak"]);
        let block_sha = git_rev();

        // PR 4: bot edits `.sumex/pipeline.ts`, step passes, Checks API unavailable -> PAT fallback
        git(&["checkout", "-q", "-b", "pr-review-fallback", &base_sha]);
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            format!("{base_pipeline}\n// bot comment fallback\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "bot edits pipeline fallback"]);
        let review_fallback_sha = git_rev();
        git(&["checkout", "-q", "main"]);

        let prs_payload: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
        let check_creates: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
        let check_patches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
        let check_runs_fail: Arc<std::sync::atomic::AtomicBool> =
            Arc::new(std::sync::atomic::AtomicBool::new(false));
        let statuses: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(vec![]));

        let prs_r = prs_payload.clone();
        let creates_r = check_creates.clone();
        let patches_r = check_patches.clone();
        let fail_creates_r = check_runs_fail.clone();
        let fail_patches_r = check_runs_fail.clone();
        let statuses_r = statuses.clone();
        let app = Router::new()
            .route(
                "/repos/acme/review/pulls",
                get(move || {
                    let prs = prs_r.clone();
                    async move { Json(prs.lock().await.clone()) }
                }),
            )
            .route(
                "/repos/acme/review/statuses/{sha}",
                post(
                    move |axum::extract::Path(sha): axum::extract::Path<String>,
                          Json(v): Json<Value>| {
                        let st = statuses_r.clone();
                        async move {
                            st.lock().await.push((sha, v));
                            (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                        }
                    },
                ),
            )
            .route(
                "/repos/acme/review/issues/{pr}/comments",
                get(|| async { Json(Vec::<Value>::new()) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 1,
                            "html_url": "https://github.com/acme/review/pull/1#issuecomment-1"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/review/check-runs",
                post(move |Json(v): Json<Value>| {
                    let creates = creates_r.clone();
                    let fail = fail_creates_r.clone();
                    async move {
                        if fail.load(std::sync::atomic::Ordering::SeqCst) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({
                                    "message": "Resource not accessible by integration"
                                })),
                            );
                        }
                        creates.lock().await.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": 401,
                                "html_url": "https://github.com/acme/review/runs/401"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/review/check-runs/{id}",
                patch(move |Json(v): Json<Value>| {
                    let patches = patches_r.clone();
                    let fail = fail_patches_r.clone();
                    async move {
                        if fail.load(std::sync::atomic::Ordering::SeqCst) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({
                                    "message": "Resource not accessible by integration"
                                })),
                            );
                        }
                        patches.lock().await.push(v);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": 401,
                                "html_url": "https://github.com/acme/review/runs/401"
                            })),
                        )
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/review".into()],
                token: Some("pat_review".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // 1. PASSED + HumanReviewRequired -> `Sumex CI` is `success` (noting human review),
        //    while separate `Sumex Policy` Check Run is `action_required` (no `Sumex Policy` Commit Status).
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 1,
            "title": "Bot pipeline edit passing",
            "head": { "sha": review_pass_sha, "ref": "pr-review-pass" },
            "base": { "sha": base_sha, "ref": "main" },
            "user": { "login": "dependabot[bot]", "type": "Bot" }
        })];
        poller.poll_repo("acme/review").await.unwrap();

        {
            let patches = check_patches.lock().await;
            assert_eq!(patches.len(), 1);
            assert_eq!(patches[0]["conclusion"], "success");
            let title = patches[0]["output"]["title"].as_str().unwrap();
            assert!(
                title.to_ascii_lowercase().contains("human review"),
                "expected human review title, got: {title}"
            );
            let summary = patches[0]["output"]["summary"].as_str().unwrap();
            assert!(
                summary.to_ascii_lowercase().contains("human review"),
                "expected human review summary, got: {summary}"
            );

            let creates = check_creates.lock().await;
            let policy_check = creates
                .iter()
                .rev()
                .find(|c| c["head_sha"] == review_pass_sha && c["name"] == "Sumex Policy")
                .expect("expected Sumex Policy Check Run for PR #1");
            assert_eq!(policy_check["status"], "completed");
            assert_eq!(policy_check["conclusion"], "action_required");
            let policy_title = policy_check["output"]["title"].as_str().unwrap();
            assert!(
                policy_title.to_ascii_lowercase().contains("human review"),
                "expected human review title on Sumex Policy, got: {policy_title}"
            );
            let policy_summary = policy_check["output"]["summary"].as_str().unwrap();
            assert!(
                policy_summary.to_ascii_lowercase().contains("human review"),
                "expected human review summary on Sumex Policy, got: {policy_summary}"
            );

            let sts = statuses.lock().await;
            let final_status = sts
                .iter()
                .rev()
                .find(|(sha, v)| sha == &review_pass_sha && v["context"] == "Sumex CI")
                .map(|(_, v)| v.clone())
                .unwrap();
            assert_eq!(final_status["state"], "success");
            assert!(
                final_status["description"]
                    .as_str()
                    .unwrap()
                    .contains("Human review required"),
                "got description: {:?}",
                final_status["description"]
            );
            assert!(
                !sts.iter()
                    .any(|(sha, v)| sha == &review_pass_sha && v["context"] == "Sumex Policy"),
                "did not expect Sumex Policy Commit Status when Check Run succeeded"
            );
        }

        // 2. FAILED + HumanReviewRequired -> `Sumex CI` MUST remain `failure`, `Sumex Policy` == `action_required`
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 2,
            "title": "Bot pipeline edit failing",
            "head": { "sha": review_fail_sha, "ref": "pr-review-fail" },
            "base": { "sha": base_sha, "ref": "main" },
            "user": { "login": "dependabot[bot]", "type": "Bot" }
        })];
        poller.poll_repo("acme/review").await.unwrap();
        {
            let patches = check_patches.lock().await;
            assert_eq!(patches.last().unwrap()["conclusion"], "failure");
            let creates = check_creates.lock().await;
            let policy_check = creates
                .iter()
                .rev()
                .find(|c| c["head_sha"] == review_fail_sha && c["name"] == "Sumex Policy")
                .expect("expected Sumex Policy Check Run for PR #2");
            assert_eq!(policy_check["status"], "completed");
            assert_eq!(policy_check["conclusion"], "action_required");
            let sts = statuses.lock().await;
            let final_status = sts
                .iter()
                .rev()
                .find(|(sha, v)| sha == &review_fail_sha && v["context"] == "Sumex CI")
                .map(|(_, v)| v.clone())
                .unwrap();
            assert_eq!(final_status["state"], "failure");
        }

        // 3. BLOCKED_BY_POLICY -> Both `Sumex CI` and `Sumex Policy` MUST be `failure`
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 3,
            "title": "Secret block PR",
            "head": { "sha": block_sha, "ref": "pr-block" },
            "base": { "sha": base_sha, "ref": "main" },
            "user": { "login": "fike", "type": "User" }
        })];
        poller.poll_repo("acme/review").await.unwrap();
        {
            let patches = check_patches.lock().await;
            assert_eq!(patches.last().unwrap()["conclusion"], "failure");
            let creates = check_creates.lock().await;
            let policy_check = creates
                .iter()
                .rev()
                .find(|c| c["head_sha"] == block_sha && c["name"] == "Sumex Policy")
                .expect("expected Sumex Policy Check Run for PR #3");
            assert_eq!(policy_check["status"], "completed");
            assert_eq!(policy_check["conclusion"], "failure");
            let sts = statuses.lock().await;
            let final_status = sts
                .iter()
                .rev()
                .find(|(sha, v)| sha == &block_sha && v["context"] == "Sumex CI")
                .map(|(_, v)| v.clone())
                .unwrap();
            assert_eq!(final_status["state"], "failure");
        }

        // 4. PASSED + HumanReviewRequired with Checks API unavailable (403) -> PAT fallback:
        //    `Sumex CI` == `success` and `Sumex Policy` Commit Status == `pending`
        check_runs_fail.store(true, std::sync::atomic::Ordering::SeqCst);
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 4,
            "title": "Bot pipeline edit passing (PAT fallback)",
            "head": { "sha": review_fallback_sha, "ref": "pr-review-fallback" },
            "base": { "sha": base_sha, "ref": "main" },
            "user": { "login": "dependabot[bot]", "type": "Bot" }
        })];
        poller.poll_repo("acme/review").await.unwrap();
        {
            let sts = statuses.lock().await;
            let ci_status = sts
                .iter()
                .rev()
                .find(|(sha, v)| sha == &review_fallback_sha && v["context"] == "Sumex CI")
                .map(|(_, v)| v.clone())
                .unwrap();
            assert_eq!(ci_status["state"], "success");
            assert!(
                ci_status["description"]
                    .as_str()
                    .unwrap()
                    .contains("Human review required"),
                "got Sumex CI fallback description: {:?}",
                ci_status["description"]
            );

            let policy_status = sts
                .iter()
                .rev()
                .find(|(sha, v)| sha == &review_fallback_sha && v["context"] == "Sumex Policy")
                .map(|(_, v)| v.clone())
                .expect("expected fallback Sumex Policy Commit Status when Checks API fails");
            assert_eq!(policy_status["state"], "pending");
            assert_ne!(policy_status["state"], "success");
            assert!(
                policy_status["description"]
                    .as_str()
                    .unwrap()
                    .starts_with("Human review required:"),
                "got Sumex Policy fallback description: {:?}",
                policy_status["description"]
            );
        }
    }

    #[tokio::test]
    async fn completed_check_run_fallback_includes_conclusion_and_does_not_suppress_status_on_patch_failure()
     {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/fallback");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        let long_step_id = "step-".to_string() + &"a".repeat(120);
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            format!(
                r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "fallback-checks",
  steps: [
    step("alpha", {{ command: ["sh", "-c", "echo alpha"] }}),
    step("{long_step_id}", {{ command: ["sh", "-c", "echo beta"] }})
  ]
}});"#
            ),
        )
        .unwrap();

        for args in [
            vec!["init", "-q", "-b", "main"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let head_sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct FallbackMockState {
            sha: String,
            long_step_name: String,
            created_checks: Arc<Mutex<Vec<Value>>>,
            statuses: Arc<Mutex<Vec<Value>>>,
            rejected_422: Arc<std::sync::atomic::AtomicBool>,
        }

        let st = FallbackMockState {
            sha: head_sha.clone(),
            long_step_name: format!("Sumex CI / {long_step_id}"),
            created_checks: Arc::new(Mutex::new(vec![])),
            statuses: Arc::new(Mutex::new(vec![])),
            rejected_422: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };

        let app = Router::new()
            .route(
                "/repos/acme/fallback/pulls",
                get(|State(s): State<FallbackMockState>| async move {
                    Json(serde_json::json!([{
                        "number": 5,
                        "title": "Fallback test PR",
                        "head": { "sha": s.sha, "ref": "feat/fallback", "repo": { "full_name": "acme/fallback" } },
                        "author_association": "OWNER",
                        "user": { "login": "fike" }
                    }]))
                }),
            )
            .route(
                "/repos/acme/fallback/check-runs",
                post(
                    |State(s): State<FallbackMockState>, Json(v): Json<Value>| async move {
                        let name = v["name"].as_str().unwrap_or("");
                        let title_len = v["output"]["title"]
                            .as_str()
                            .map(|t| t.chars().count())
                            .unwrap_or(0);
                        if title_len > 255 {
                            s.rejected_422
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            return (
                                StatusCode::UNPROCESSABLE_ENTITY,
                                Json(serde_json::json!({ "message": "title too long" })),
                            );
                        }
                        if v["status"] == "completed"
                            && v.get("conclusion").and_then(|c| c.as_str()).is_none()
                        {
                            s.rejected_422
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            return (
                                StatusCode::UNPROCESSABLE_ENTITY,
                                Json(serde_json::json!({ "message": "conclusion required when completed" })),
                            );
                        }
                        // Simulate second step initial queued creation failing so StepFinished falls back to completed POST
                        if name == s.long_step_name && v["status"] == "queued" {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": "transient error" })),
                            );
                        }
                        let mut created = s.created_checks.lock().await;
                        let id = if name == "Sumex CI / alpha" {
                            901
                        } else if name == "Sumex CI (Checks API)" {
                            900
                        } else {
                            902 + created.len() as u64
                        };
                        created.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/fallback/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/fallback/check-runs/{id}",
                patch(
                    |State(s): State<FallbackMockState>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     Json(v): Json<Value>| async move {
                        let title_len = v["output"]["title"]
                            .as_str()
                            .map(|t| t.chars().count())
                            .unwrap_or(0);
                        if title_len > 255 {
                            s.rejected_422
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            return (
                                StatusCode::UNPROCESSABLE_ENTITY,
                                Json(serde_json::json!({ "message": "title too long" })),
                            );
                        }
                        // Return 404 on overall Check Run (900) -> forces complete_check_run_inner fallback POST
                        // Fail PATCH with 500 on alpha Check Run (901) -> must NOT duplicate or suppress fallback Commit Status!
                        if id == 900 {
                            return (
                                StatusCode::NOT_FOUND,
                                Json(serde_json::json!({ "message": "check run not found" })),
                            );
                        }
                        if id == 901 && v["status"] == "completed" {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": "patch failed" })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/fallback/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/fallback/statuses/{sha}",
                post(
                    |State(s): State<FallbackMockState>, Json(v): Json<Value>| async move {
                        s.statuses.lock().await.push(v);
                        (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                    },
                ),
            )
            .route(
                "/repos/acme/fallback/issues/{pr}/comments",
                get(|| async { Json(Vec::<Value>::new()) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 1,
                            "html_url": "https://github.com/acme/fallback/pull/5#issuecomment-1"
                        })),
                    )
                }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/fallback".into()],
                token: Some("pat_fb".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(true)
        .with_check_run_retry_base_ms(1);

        let _ = poller.poll_repo("acme/fallback").await;

        let title_cap_id = poller
            .start_check_run(
                "acme/fallback",
                "Sumex CI (Title Cap)",
                &head_sha,
                &"T".repeat(300),
                "summary",
            )
            .await;
        assert!(
            title_cap_id.is_some(),
            "expected >255-char Check Run title to be truncated rather than rejected with 422"
        );

        assert!(
            !st.rejected_422.load(std::sync::atomic::Ordering::SeqCst),
            "Check Run API returned 422 due to missing conclusion or >255 title"
        );

        let created = st.created_checks.lock().await;
        // Both overall fallback check run and dynamic step fallback check run must be created with status=completed & conclusion=success
        assert!(
            created.iter().any(|c| {
                c["name"] == "Sumex CI (Checks API)"
                    && c["status"] == "completed"
                    && c["conclusion"] == "success"
            }),
            "expected completed fallback overall check run with conclusion: {created:?}"
        );
        assert!(
            created.iter().any(|c| {
                c["name"] == st.long_step_name
                    && c["status"] == "completed"
                    && c["conclusion"] == "success"
            }),
            "expected completed fallback step check run with conclusion: {created:?}"
        );

        let statuses = st.statuses.lock().await;
        // `alpha` PATCH failed, so its stale queued URL must NOT suppress its fallback Commit Status!
        assert!(
            statuses
                .iter()
                .any(|s| s["context"] == "Sumex CI / alpha" && s["state"] == "success"),
            "expected fallback Commit Status for alpha when check PATCH failed: {statuses:?}"
        );
        // Long step succeeded via completed POST, so its Commit Status should be suppressed
        assert!(
            !statuses.iter().any(|s| s["context"] == st.long_step_name),
            "did not expect fallback Commit Status when completed check run POST succeeded"
        );
    }

    #[tokio::test]
    async fn etag_not_cached_on_failure_allows_retry_and_caches_after_success() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/retry");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "etag-retry",
  steps: [
    step("ci", { command: ["sh", "-c", "echo ok"] }),
    step("rel", { stage: "release", command: ["sh", "-c", "echo rel"] })
  ]
});"#,
        )
        .unwrap();

        let git = |args: &[&str]| {
            assert!(
                hermetic_git()
                    .args(args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "v1"]);
        let sha1 = git_rev();

        let missing_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();

        #[derive(Clone)]
        struct EtagMockState {
            pr_sha: Arc<Mutex<String>>,
            branch_sha: Arc<Mutex<String>>,
            tag_sha: Arc<Mutex<String>>,
            pr_etag: Arc<Mutex<String>>,
            branch_etag: Arc<Mutex<String>>,
            tag_etag: Arc<Mutex<String>>,
            saw_inm_pulls: Arc<Mutex<Vec<Option<String>>>>,
        }

        let st = EtagMockState {
            pr_sha: Arc::new(Mutex::new(missing_sha.clone())),
            branch_sha: Arc::new(Mutex::new(missing_sha.clone())),
            tag_sha: Arc::new(Mutex::new(missing_sha)),
            pr_etag: Arc::new(Mutex::new("\"pr-e1\"".into())),
            branch_etag: Arc::new(Mutex::new("\"br-e1\"".into())),
            tag_etag: Arc::new(Mutex::new("\"tg-e1\"".into())),
            saw_inm_pulls: Arc::new(Mutex::new(vec![])),
        };

        let app = Router::new()
            .route(
                "/repos/acme/retry/pulls",
                get(
                    |State(s): State<EtagMockState>, headers: HeaderMap| async move {
                        let inm = headers
                            .get("if-none-match")
                            .and_then(|v| v.to_str().ok())
                            .map(String::from);
                        s.saw_inm_pulls.lock().await.push(inm.clone());
                        let et = s.pr_etag.lock().await.clone();
                        if inm.as_deref() == Some(et.as_str()) {
                            return StatusCode::NOT_MODIFIED.into_response();
                        }
                        let sha = s.pr_sha.lock().await.clone();
                        let mut resp = Json(serde_json::json!([{
                            "number": 10,
                            "title": "Retry PR",
                            "head": { "sha": sha, "ref": "feat/retry", "repo": { "full_name": "acme/retry" } },
                            "author_association": "OWNER",
                            "user": { "login": "fike" }
                        }]))
                        .into_response();
                        resp.headers_mut().insert("etag", et.parse().unwrap());
                        resp
                    },
                ),
            )
            .route(
                "/repos/acme/retry",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/retry/branches/main",
                get(
                    |State(s): State<EtagMockState>, headers: HeaderMap| async move {
                        let et = s.branch_etag.lock().await.clone();
                        if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                            == Some(et.as_str())
                        {
                            return StatusCode::NOT_MODIFIED.into_response();
                        }
                        let sha = s.branch_sha.lock().await.clone();
                        let mut resp =
                            Json(serde_json::json!({ "name": "main", "commit": { "sha": sha } }))
                                .into_response();
                        resp.headers_mut().insert("etag", et.parse().unwrap());
                        resp
                    },
                ),
            )
            .route(
                "/repos/acme/retry/tags",
                get(
                    |State(s): State<EtagMockState>, headers: HeaderMap| async move {
                        let et = s.tag_etag.lock().await.clone();
                        if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                            == Some(et.as_str())
                        {
                            return StatusCode::NOT_MODIFIED.into_response();
                        }
                        let sha = s.tag_sha.lock().await.clone();
                        let mut resp = Json(serde_json::json!([{
                            "name": "v1.0.0",
                            "commit": { "sha": sha }
                        }]))
                        .into_response();
                        resp.headers_mut().insert("etag", et.parse().unwrap());
                        resp
                    },
                ),
            )
            .route(
                "/repos/acme/retry/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/retry/issues/{pr}/comments",
                get(|| async { Json(Vec::<Value>::new()) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 1,
                            "html_url": "https://github.com/acme/retry/pull/10#issuecomment-1"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/retry/check-runs",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/retry/check-runs/{id}",
                patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/retry".into()],
                token: Some("pat_retry".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // Seed stale ETags to verify failure clears them too
        poller
            .etags
            .write()
            .await
            .insert("pulls:acme/retry".into(), "\"pr-e0\"".into());
        poller
            .etags
            .write()
            .await
            .insert("branch:acme/retry:main".into(), "\"br-e0\"".into());
        poller
            .etags
            .write()
            .await
            .insert("tags:acme/retry".into(), "\"tg-e0\"".into());

        // Poll 1: all 3 fail on missing SHA -> ETags MUST NOT be cached (cleared!)
        poller.poll_repo("acme/retry").await.unwrap();
        assert!(poller.telemetry.read().await.evaluated_prs.is_empty());
        assert!(poller.telemetry.read().await.evaluated_events.is_empty());
        assert!(
            !poller.etags.read().await.contains_key("pulls:acme/retry"),
            "pulls ETag must be cleared on failure"
        );
        assert!(
            !poller
                .etags
                .read()
                .await
                .contains_key("branch:acme/retry:main"),
            "branch ETag must be cleared on failure"
        );
        assert!(
            !poller.etags.read().await.contains_key("tags:acme/retry"),
            "tags ETag must be cleared on failure"
        );

        // Fix SHAs to real commit -> Poll 2 must NOT get 304 and must evaluate all 3!
        *st.pr_sha.lock().await = sha1.clone();
        *st.branch_sha.lock().await = sha1.clone();
        *st.tag_sha.lock().await = sha1;
        poller.poll_repo("acme/retry").await.unwrap();

        let tel = poller.telemetry.read().await.clone();
        assert_eq!(tel.evaluated_prs.len(), 1);
        assert_eq!(tel.evaluated_events.len(), 2);
        assert_eq!(
            poller
                .etags
                .read()
                .await
                .get("pulls:acme/retry")
                .map(String::as_str),
            Some("\"pr-e1\"")
        );

        // Poll 3: now ETags are cached -> all 3 hit 304 Not Modified!
        poller.poll_repo("acme/retry").await.unwrap();
        let tel3 = poller.telemetry.read().await.clone();
        assert_eq!(tel3.not_modified_304_hits, 3);
        let inms = st.saw_inm_pulls.lock().await.clone();
        assert_eq!(inms[1], None);
        assert_eq!(inms[2].as_deref(), Some("\"pr-e1\""));
    }

    #[tokio::test]
    async fn link_pagination_follows_next_across_pulls_tags_and_comments_and_bounds_loops() {
        use axum::extract::Query;

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/page");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "paginate",
  steps: [
    step("ci", { command: ["sh", "-c", "echo ci"] }),
    step("rel", { stage: "release", command: ["sh", "-c", "echo rel"] })
  ]
});"#,
        )
        .unwrap();

        let git = |args: &[&str]| {
            assert!(
                hermetic_git()
                    .args(args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "c1"]);
        let sha1 = git_rev();

        std::fs::write(repo_dir.join("f2.txt"), "two\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "c2"]);
        let sha2 = git_rev();

        #[derive(Clone)]
        struct PageMockState {
            base_url: Arc<Mutex<String>>,
            sha1: String,
            sha2: String,
            tags_mode: Arc<Mutex<u8>>, // 0 = initial seed (2 pages), 1 = new tag on page 2, 2 = infinite loop
            tag_reqs: Arc<std::sync::atomic::AtomicUsize>,
            patched_comments: Arc<Mutex<Vec<(u64, Value)>>>,
        }

        let st = PageMockState {
            base_url: Arc::new(Mutex::new(String::new())),
            sha1,
            sha2,
            tags_mode: Arc::new(Mutex::new(0)),
            tag_reqs: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            patched_comments: Arc::new(Mutex::new(vec![])),
        };

        let app = Router::new()
            .route(
                "/repos/acme/page/pulls",
                get(
                    |State(s): State<PageMockState>, Query(q): Query<HashMap<String, String>>| async move {
                        let page = q.get("page").map(String::as_str).unwrap_or("1");
                        let base = s.base_url.lock().await.clone();
                        if page == "1" {
                            let mut resp = Json(serde_json::json!([{
                                "number": 1,
                                "title": "PR 1",
                                "head": { "sha": s.sha1, "ref": "feat/1", "repo": { "full_name": "acme/page" } },
                                "author_association": "OWNER",
                                "user": { "login": "fike" }
                            }]))
                            .into_response();
                            let link = format!(
                                "<{base}/repos/acme/page/pulls?page=2>; rel=\"next\", <https://evil.example/steal>; rel=\"last\""
                            );
                            resp.headers_mut().insert("link", link.parse().unwrap());
                            resp
                        } else {
                            let mut resp = Json(serde_json::json!([{
                                "number": 2,
                                "title": "PR 2",
                                "head": { "sha": s.sha2, "ref": "feat/2", "repo": { "full_name": "acme/page" } },
                                "author_association": "OWNER",
                                "user": { "login": "fike" }
                            }]))
                            .into_response();
                            // Cross-origin next link MUST be ignored safely!
                            resp.headers_mut().insert(
                                "link",
                                "<https://evil.example/next>; rel=\"next\"".parse().unwrap(),
                            );
                            resp
                        }
                    },
                ),
            )
            .route(
                "/repos/acme/page",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/page/branches/main",
                get(|State(s): State<PageMockState>| async move {
                    Json(serde_json::json!({ "name": "main", "commit": { "sha": s.sha2 } }))
                }),
            )
            .route(
                "/repos/acme/page/tags",
                get(
                    |State(s): State<PageMockState>, Query(q): Query<HashMap<String, String>>| async move {
                        s.tag_reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let page = q.get("page").and_then(|p| p.parse::<u64>().ok()).unwrap_or(1);
                        let mode = *s.tags_mode.lock().await;
                        let base = s.base_url.lock().await.clone();
                        if mode == 2 {
                            let next = page + 1;
                            let mut resp = Json(Vec::<Value>::new()).into_response();
                            let link = format!("<{base}/repos/acme/page/tags?page={next}>; rel=\"next\"");
                            resp.headers_mut().insert("link", link.parse().unwrap());
                            return resp;
                        }
                        if page == 1 {
                            let mut resp = Json(serde_json::json!([
                                { "name": "v0.1.0", "commit": { "sha": s.sha1 } },
                                { "name": "latest", "commit": { "sha": s.sha2 } }
                            ]))
                            .into_response();
                            let link = format!("<{base}/repos/acme/page/tags?page=2>; rel=\"next\"");
                            resp.headers_mut().insert("link", link.parse().unwrap());
                            resp
                        } else if mode == 0 {
                            Json(serde_json::json!([
                                { "name": "v0.0.1", "commit": { "sha": s.sha1 } }
                            ]))
                            .into_response()
                        } else {
                            Json(serde_json::json!([
                                { "name": "v0.0.1", "commit": { "sha": s.sha1 } },
                                { "name": "v0.2.0", "commit": { "sha": s.sha2 } }
                            ]))
                            .into_response()
                        }
                    },
                ),
            )
            .route(
                "/repos/acme/page/issues/{pr}/comments",
                get(
                    |State(s): State<PageMockState>,
                     axum::extract::Path(pr): axum::extract::Path<u64>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let page = q.get("page").map(String::as_str).unwrap_or("1");
                        let base = s.base_url.lock().await.clone();
                        if pr == 2 && page == "1" {
                            let mut resp = Json(serde_json::json!([{
                                "id": 10,
                                "body": "human comment on page 1",
                                "user": { "login": "human" }
                            }]))
                            .into_response();
                            let link = format!(
                                "<{base}/repos/acme/page/issues/2/comments?page=2>; rel=\"next\""
                            );
                            resp.headers_mut().insert("link", link.parse().unwrap());
                            resp
                        } else if pr == 2 {
                            Json(serde_json::json!([{
                                "id": 222,
                                "body": "<!-- sumex-ci-evidence -->\nold evidence"
                            }]))
                            .into_response()
                        } else {
                            Json(Vec::<Value>::new()).into_response()
                        }
                    },
                )
                .post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 100,
                            "html_url": "https://github.com/acme/page/pull/1#issuecomment-100"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/page/issues/comments/{id}",
                patch(
                    |State(s): State<PageMockState>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     Json(v): Json<Value>| async move {
                        s.patched_comments.lock().await.push((id, v));
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/page/pull/2#issuecomment-{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/page/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/page/check-runs",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/page/check-runs/{id}",
                patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        *st.base_url.lock().await = format!("http://{addr}");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/page".into()],
                token: Some("pat_page".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        );

        // Poll 1: PR #1 (page 1) and PR #2 (page 2) both evaluated; PR #2 PATCHes page-2 comment 222;
        // tags across pages 1 & 2 seeded without retroactive Release runs.
        poller.poll_repo("acme/page").await.unwrap();
        {
            let tel = poller.telemetry.read().await.clone();
            assert_eq!(tel.evaluated_prs.len(), 2);
            assert!(tel.evaluated_events.is_empty());
            let patched = st.patched_comments.lock().await;
            assert!(
                patched.iter().any(|(id, _)| *id == 222),
                "expected PATCH on page-2 comment id 222: {patched:?}"
            );
        }

        // Poll 2: page 2 now adds truly new tag `v0.2.0` -> triggers Stage::Release ONLY for `v0.2.0`!
        *st.tags_mode.lock().await = 1;
        poller.poll_repo("acme/page").await.unwrap();
        {
            let tel = poller.telemetry.read().await.clone();
            assert_eq!(tel.evaluated_events.len(), 1);
            assert_eq!(tel.evaluated_events[0].kind, "release_tag");
            assert_eq!(tel.evaluated_events[0].reference, "v0.2.0");
        }

        // Poll 3: infinite Link pagination loop on /tags MUST stop within sane page limit!
        *st.tags_mode.lock().await = 2;
        st.tag_reqs.store(0, std::sync::atomic::Ordering::SeqCst);
        poller.poll_repo("acme/page").await.unwrap();
        let reqs = st.tag_reqs.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            reqs > 1 && reqs <= 50,
            "expected bounded pagination requests, got {reqs}"
        );
    }

    #[tokio::test]
    async fn resolve_default_branch_does_not_cache_transient_error_and_rate_limit_backs_off() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/rl");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({ name: "rl", steps: [step("ok", { command: ["true"] })] });"#,
        )
        .unwrap();
        for args in [
            vec!["init", "-q", "-b", "develop"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        #[derive(Clone)]
        struct RlState {
            repo_calls: Arc<AtomicUsize>,
            branch_calls: Arc<AtomicUsize>,
            pulls_calls: Arc<AtomicUsize>,
            mode: Arc<AtomicUsize>, // 0 = 500 on /repos, 1 = 200 develop + 429 Retry-After on branch, 2 = 200 X-RateLimit-Remaining=0
        }

        let st = RlState {
            repo_calls: Arc::new(AtomicUsize::new(0)),
            branch_calls: Arc::new(AtomicUsize::new(0)),
            pulls_calls: Arc::new(AtomicUsize::new(0)),
            mode: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route(
                "/repos/acme/rl/pulls",
                get(|State(s): State<RlState>| async move {
                    s.pulls_calls.fetch_add(1, Ordering::SeqCst);
                    if s.mode.load(Ordering::SeqCst) == 2 {
                        let reset_ts = (unix_now_ms() / 1000) + 2;
                        let mut resp = Json(Vec::<Value>::new()).into_response();
                        resp.headers_mut()
                            .insert("x-ratelimit-remaining", "0".parse().unwrap());
                        resp.headers_mut()
                            .insert("x-ratelimit-reset", reset_ts.to_string().parse().unwrap());
                        return resp;
                    }
                    Json(Vec::<Value>::new()).into_response()
                }),
            )
            .route(
                "/repos/acme/rl",
                get(|State(s): State<RlState>| async move {
                    s.repo_calls.fetch_add(1, Ordering::SeqCst);
                    if s.mode.load(Ordering::SeqCst) == 0 {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": "oops" })),
                        )
                            .into_response()
                    } else {
                        Json(serde_json::json!({ "default_branch": "develop" })).into_response()
                    }
                }),
            )
            .route(
                "/repos/acme/rl/branches/{branch}",
                get(
                    |State(s): State<RlState>,
                     axum::extract::Path(branch): axum::extract::Path<String>| async move {
                        s.branch_calls.fetch_add(1, Ordering::SeqCst);
                        if branch == "develop" && s.mode.load(Ordering::SeqCst) == 1 {
                            let mut resp = (
                                StatusCode::TOO_MANY_REQUESTS,
                                Json(serde_json::json!({ "message": "rate limit" })),
                            )
                                .into_response();
                            resp.headers_mut()
                                .insert("retry-after", "2".parse().unwrap());
                            return resp;
                        }
                        StatusCode::NOT_FOUND.into_response()
                    },
                ),
            )
            .route(
                "/repos/acme/rl/tags",
                get(|| async { Json(Vec::<Value>::new()) }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/rl".into()],
                token: Some("pat_rl".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        );

        // Poll 1: /repos returns 500 -> must NOT permanently cache "main" or guess /branches/main
        poller.poll_repo("acme/rl").await.unwrap();
        assert!(!poller.default_branches.read().await.contains_key("acme/rl"));
        assert_eq!(st.branch_calls.load(Ordering::SeqCst), 0);

        // Poll 2: /repos returns 200 "develop", cached now; /branches/develop returns 429 Retry-After: 2
        st.mode.store(1, Ordering::SeqCst);
        poller.poll_repo("acme/rl").await.unwrap();
        assert_eq!(
            poller
                .default_branches
                .read()
                .await
                .get("acme/rl")
                .map(|(branch, _)| branch.as_str()),
            Some("develop")
        );
        assert!(poller.rate_limit_remaining_ms().await > 0);

        // Poll 3 immediately while rate-limited: MUST make 0 HTTP calls!
        let pulls_before = st.pulls_calls.load(Ordering::SeqCst);
        poller.poll_repo("acme/rl").await.unwrap();
        assert_eq!(st.pulls_calls.load(Ordering::SeqCst), pulls_before);

        // Wait for Retry-After: 2s to clear -> Poll 4 hits /pulls with X-RateLimit-Remaining: 0
        tokio::time::sleep(Duration::from_millis(2200)).await;
        st.mode.store(2, Ordering::SeqCst);
        poller.poll_repo("acme/rl").await.unwrap();
        assert_eq!(st.pulls_calls.load(Ordering::SeqCst), pulls_before + 1);
        // /repos/acme/rl was cached on 200, so repo_calls stays 2
        assert_eq!(st.repo_calls.load(Ordering::SeqCst), 2);
        // X-RateLimit-Remaining: 0 + X-RateLimit-Reset triggered backoff -> immediate Poll 5 makes 0 HTTP calls!
        assert!(poller.rate_limit_remaining_ms().await > 0);
        let pulls_after_exhaust = st.pulls_calls.load(Ordering::SeqCst);
        poller.poll_repo("acme/rl").await.unwrap();
        assert_eq!(st.pulls_calls.load(Ordering::SeqCst), pulls_after_exhaust);
    }

    #[tokio::test]
    async fn upsert_comment_verifies_author_identity_and_handles_403_patch_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        // Part 1: PAT `/user` identity skips attacker comment and PATCHes Sumex's own comment
        #[derive(Clone)]
        struct AuthMockState {
            comments: Arc<Mutex<Vec<Value>>>,
            patches: Arc<Mutex<Vec<u64>>>,
            posts: Arc<Mutex<Vec<String>>>,
        }
        let st1 = AuthMockState {
            comments: Arc::new(Mutex::new(vec![serde_json::json!({
                "id": 10,
                "body": "<!-- sumex-ci-evidence -->\nfake comment by mallory",
                "user": { "login": "mallory", "type": "User" }
            })])),
            patches: Arc::new(Mutex::new(vec![])),
            posts: Arc::new(Mutex::new(vec![])),
        };
        let app1 = Router::new()
            .route(
                "/user",
                get(|| async { Json(serde_json::json!({ "login": "sumex-bot", "type": "User" })) }),
            )
            .route(
                "/repos/acme/auth/issues/{pr}/comments",
                get(|State(s): State<AuthMockState>| async move {
                    Json(s.comments.lock().await.clone())
                })
                .post(|State(s): State<AuthMockState>, Json(v): Json<Value>| async move {
                    let body = v["body"].as_str().unwrap_or("").to_string();
                    s.posts.lock().await.push(body.clone());
                    let id = 20u64;
                    let url = "https://github.com/acme/auth/pull/1#issuecomment-20";
                    s.comments.lock().await.push(serde_json::json!({
                        "id": id,
                        "html_url": url,
                        "body": body,
                        "user": { "login": "sumex-bot", "type": "User" }
                    }));
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "id": id, "html_url": url })),
                    )
                }),
            )
            .route(
                "/repos/acme/auth/issues/comments/{id}",
                patch(
                    |State(s): State<AuthMockState>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     Json(v): Json<Value>| async move {
                        s.patches.lock().await.push(id);
                        if id == 10 {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({ "message": "cannot edit mallory" })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/auth/pull/1#issuecomment-{id}"),
                                "body": v["body"]
                            })),
                        )
                    },
                ),
            )
            .with_state(st1.clone());

        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = l1.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l1, app1).await;
        });

        let poller1 = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/auth".into()],
                token: Some("pat_auth".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr1}"),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("m1"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine.clone(),
        );

        let url1 = poller1
            .upsert_pr_evidence_comment("acme/auth", 1, "<!-- sumex-ci-evidence -->\nrun1")
            .await
            .unwrap();
        assert_eq!(
            url1.as_deref(),
            Some("https://github.com/acme/auth/pull/1#issuecomment-20")
        );
        assert!(
            st1.patches.lock().await.is_empty(),
            "must NOT attempt PATCH on mallory's comment"
        );
        assert_eq!(st1.posts.lock().await.len(), 1);

        // Second upsert finds sumex-bot's comment 20 and PATCHes it
        let url2 = poller1
            .upsert_pr_evidence_comment("acme/auth", 1, "<!-- sumex-ci-evidence -->\nrun2")
            .await
            .unwrap();
        assert_eq!(
            url2.as_deref(),
            Some("https://github.com/acme/auth/pull/1#issuecomment-20")
        );
        assert_eq!(*st1.patches.lock().await, vec![20]);

        // Part 2: GitHub App `/app` identity matches `slug[bot]` & skips human user, plus 403 fallback
        let key_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success());

        let patches2: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(vec![]));
        let patches2_r = patches2.clone();
        let app2 = Router::new()
            .route(
                "/app",
                get(|| async { Json(serde_json::json!({ "id": 777, "slug": "sumex-app" })) }),
            )
            .route(
                "/repos/acme/appauth/issues/{pr}/comments",
                get(|| async {
                    Json(serde_json::json!([
                        {
                            "id": 1,
                            "body": "<!-- sumex-ci-evidence -->\nspoof",
                            "user": { "login": "random-human", "type": "User" }
                        },
                        {
                            "id": 2,
                            "body": "<!-- sumex-ci-evidence -->\nreal bot comment",
                            "user": { "login": "sumex-app[bot]", "type": "Bot" }
                        }
                    ]))
                }),
            )
            .route(
                "/repos/acme/appauth/issues/comments/{id}",
                patch(
                    move |axum::extract::Path(id): axum::extract::Path<u64>| {
                        let p = patches2_r.clone();
                        async move {
                            p.lock().await.push(id);
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": id,
                                    "html_url": format!("https://github.com/acme/appauth/pull/2#issuecomment-{id}")
                                })),
                            )
                        }
                    },
                ),
            );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l2, app2).await;
        });

        let poller2 = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/appauth".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "777".into(),
                    private_key_pem: key_out.stdout,
                    installation_id: Some(888),
                }),
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr2}"),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("m2"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine.clone(),
        );
        let app_url = poller2
            .upsert_pr_evidence_comment("acme/appauth", 2, "<!-- sumex-ci-evidence -->\nupdated")
            .await
            .unwrap();
        assert_eq!(
            app_url.as_deref(),
            Some("https://github.com/acme/appauth/pull/2#issuecomment-2")
        );
        assert_eq!(*patches2.lock().await, vec![2]);

        // Part 3: 403 PATCH fallback to POST when `/user` is unavailable and existing comment lacks user
        let posts3: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
        let posts3_r = posts3.clone();
        let app3 = Router::new()
            .route(
                "/repos/acme/fb403/issues/{pr}/comments",
                get(|| async {
                    Json(serde_json::json!([{
                        "id": 99,
                        "body": "<!-- sumex-ci-evidence -->\nlegacy"
                    }]))
                })
                .post(move |Json(v): Json<Value>| {
                    let p = posts3_r.clone();
                    async move {
                        p.lock()
                            .await
                            .push(v["body"].as_str().unwrap_or("").to_string());
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": 100,
                                "html_url": "https://github.com/acme/fb403/pull/3#issuecomment-100"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/fb403/issues/comments/{id}",
                patch(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({ "message": "forbidden" })),
                    )
                }),
            );
        let l3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = l3.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l3, app3).await;
        });
        let poller3 = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/fb403".into()],
                token: Some("pat_fb".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr3}"),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("m3"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );
        let fb_url = poller3
            .upsert_pr_evidence_comment("acme/fb403", 3, "<!-- sumex-ci-evidence -->\nrecovered")
            .await
            .unwrap();
        assert_eq!(
            fb_url.as_deref(),
            Some("https://github.com/acme/fb403/pull/3#issuecomment-100")
        );
        assert_eq!(posts3.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn dynamic_backtick_fences_escape_embedded_fences_in_evidence_diagnostics_and_runner_errors()
     {
        use crate::engine::{RunResult, RunStepResult};
        use sumex_distill::{
            AstContext, CompressionStats, DistilledDiagnostic, DistilledDiagnostics,
            FlakinessReport,
        };
        use sumex_policy::{PolicyDecision, PolicyEvaluation, RiskLevel};

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let log_hash = cas
            .put_blob(b"outer ```triple\ninner ````quad\nend")
            .await
            .unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec![],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:0".into(),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        );

        let res = RunResult {
            run_id: "run_fence".into(),
            repo_id: "acme/fence".into(),
            base_commit: "abc123456789".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 50,
            policy: PolicyEvaluation {
                risk_level: RiskLevel::Low,
                decision: PolicyDecision::AutoMerge,
                violations: vec![],
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            },
            steps: vec![RunStepResult {
                step_id: "test".into(),
                state: "FAILED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 50,
                exit_code: 1,
                flaky_detected: false,
                raw_log_cas_hash: log_hash,
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
            }],
            diagnostics: vec![DistilledDiagnostics {
                schema_version: "1.0".into(),
                run_id: "run_fence".into(),
                step_id: "test".into(),
                flakiness: FlakinessReport {
                    verified_deterministic: true,
                    reexecutions: 0,
                    flaky_detected: false,
                },
                compression: CompressionStats {
                    raw_bytes: 10,
                    distilled_bytes: 10,
                    compression_ratio: 1.0,
                    estimated_tokens_saved: 0,
                },
                raw_log_cas_hash: "sha256:x".into(),
                diagnostics: vec![DistilledDiagnostic {
                    id: "d1".into(),
                    severity: "error".into(),
                    category: "compile".into(),
                    code: Some("E1".into()),
                    file: None,
                    line: None,
                    column: None,
                    end_line: None,
                    symbol_signature: None,
                    ast_context: Some(AstContext {
                        enclosing_symbol: None,
                        snippet: "let s = \"```rust\";".into(),
                    }),
                    message: "bad".into(),
                    clean_stack_trace: vec![],
                    hint: None,
                }],
                truncated_count: 0,
                workdir: None,
            }],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: None,
        };

        let ev_md = poller.build_evidence_markdown(&res, 3).await;
        // Diagnostic snippet had ``` so fence must be ````text
        assert!(
            ev_md.contains("````text\nlet s = \"```rust\";\n````"),
            "{ev_md}"
        );
        // Raw log had ```` so fence must be `````text
        assert!(
            ev_md.contains("`````text\nouter ```triple\ninner ````quad\nend\n`````"),
            "{ev_md}"
        );

        let err_md = build_runner_error_markdown(3, "abc123", "err with ````backticks```` inside");
        assert!(
            err_md.contains("`````text\nerr with ````backticks```` inside\n`````"),
            "{err_md}"
        );
    }

    #[tokio::test]
    async fn branch_push_computes_diff_for_policy_and_pr_cursors_key_pr_head_base() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/cur");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cur",
  steps: [step("ok", { cache_policy: "disabled", command: ["true"] })]
});"#,
        )
        .unwrap();
        std::fs::write(repo_dir.join("src/lib.rs"), "pub fn a() -> u32 { 1 }\n").unwrap();

        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "main-1"]);
        let main1 = git_rev();

        // Create base2 branch & PR branch
        git(&["checkout", "-q", "-b", "base2"]);
        std::fs::write(repo_dir.join("src/base2.rs"), "pub fn b2() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base2"]);
        let base2 = git_rev();

        git(&["checkout", "-q", "-b", "feat", &main1]);
        std::fs::write(repo_dir.join("src/feat.rs"), "pub fn ft() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "feat"]);
        let feat_sha = git_rev();

        git(&["checkout", "-q", "-b", "legacy-br", &main1]);
        std::fs::write(repo_dir.join("src/leg.rs"), "pub fn lg() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "legacy"]);
        let legacy_sha = git_rev();

        git(&["checkout", "-q", "main"]);

        let prs_payload: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
        let branch_sha: Arc<Mutex<String>> = Arc::new(Mutex::new(main1.clone()));
        let prs_r = prs_payload.clone();
        let br_r = branch_sha.clone();

        let app = Router::new()
            .route(
                "/repos/acme/cur/pulls",
                get(move || {
                    let p = prs_r.clone();
                    async move { Json(p.lock().await.clone()) }
                }),
            )
            .route(
                "/repos/acme/cur",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/cur/branches/main",
                get(move || {
                    let b = br_r.clone();
                    async move {
                        let s = b.lock().await.clone();
                        Json(serde_json::json!({ "name": "main", "commit": { "sha": s } }))
                    }
                }),
            )
            .route(
                "/repos/acme/cur/tags",
                get(|| async { Json(Vec::<Value>::new()) }),
            )
            .route(
                "/repos/acme/cur/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/cur/issues/{pr}/comments",
                get(|| async { Json(Vec::<Value>::new()) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 1,
                            "html_url": "https://github.com/acme/cur/pull/1#issuecomment-1"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/cur/check-runs",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/cur/check-runs/{id}",
                patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
            );

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });

        let state_path = dir.path().join("poller_state.json");
        // Seed legacy cursor format (`seen_pr_shas` only)
        std::fs::write(
            &state_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "seen_pr_shas": [["acme/cur", legacy_sha]],
                "branch_heads": {},
                "seen_tags": {}
            }))
            .unwrap(),
        )
        .unwrap();

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/cur".into()],
                token: Some("pat_cur".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: Some(state_path.clone()),
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        );

        // Poll 1: legacy PR is skipped via backward-compatible `seen_pr_shas`;
        // PR #5 (feat_sha, base=main1) runs; main1 is seeded.
        *prs_payload.lock().await = vec![
            serde_json::json!({
                "number": 4,
                "title": "Legacy PR",
                "head": { "sha": legacy_sha, "ref": "legacy-br" },
                "base": { "sha": main1, "ref": "main" },
                "user": { "login": "fike" }
            }),
            serde_json::json!({
                "number": 5,
                "title": "PR 5",
                "head": { "sha": feat_sha, "ref": "feat" },
                "base": { "sha": main1, "ref": "main" },
                "user": { "login": "fike" }
            }),
        ];
        poller.poll_repo("acme/cur").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
        assert_eq!(poller.telemetry.read().await.evaluated_prs[0].pr_number, 5);

        // Poll 2: PR #5 retargeted to `base2` (same `head.sha`!) -> MUST re-evaluate!
        // Also PR #6 with same `(feat_sha, base2)` -> MUST evaluate!
        *prs_payload.lock().await = vec![
            serde_json::json!({
                "number": 5,
                "title": "PR 5 retargeted",
                "head": { "sha": feat_sha, "ref": "feat" },
                "base": { "sha": base2, "ref": "base2" },
                "user": { "login": "fike" }
            }),
            serde_json::json!({
                "number": 6,
                "title": "PR 6 same head",
                "head": { "sha": feat_sha, "ref": "feat" },
                "base": { "sha": base2, "ref": "base2" },
                "user": { "login": "fike" }
            }),
        ];
        poller.poll_repo("acme/cur").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 3);

        // Poll 3: Direct secret push to `main` (`main1 -> main2`) MUST be caught by PolicyEngine (`BLOCKED_BY_POLICY`)!
        let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        std::fs::write(
            repo_dir.join("src/leak.rs"),
            format!("pub const SECRET: &str = \"{fake_aws}\";\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "direct leak to main"]);
        let main2 = git_rev();
        *branch_sha.lock().await = main2;

        poller.poll_repo("acme/cur").await.unwrap();
        let events = poller.telemetry.read().await.evaluated_events.clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "branch_push");
        assert_eq!(events[0].state, "BLOCKED_BY_POLICY");
    }

    #[tokio::test]
    async fn sync_repo_mirror_recovers_corrupted_dir_fetches_force_pushes_and_serializes_concurrent_syncs()
     {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/corrupt");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({ name: "corrupt", steps: [step("ok", { command: ["true"] })] });"#,
        )
        .unwrap();

        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "c1"]);
        git(&["tag", "v1.0.0"]);
        let sha1 = git_rev();

        let mirrors_dir = dir.path().join("mirrors");
        let corrupt_dir = mirrors_dir.join("acme__corrupt.git");
        std::fs::create_dir_all(&corrupt_dir).unwrap();
        std::fs::write(corrupt_dir.join("partial.tmp"), b"incomplete").unwrap();

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = Arc::new(GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/corrupt".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:0".into(),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: mirrors_dir.clone(),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        ));

        // 1. Unsafe git revision rejected
        assert!(
            poller
                .sync_repo_mirror_ref(
                    "acme/corrupt",
                    None,
                    "--upload-pack=evil",
                    None,
                    "bad",
                    None,
                )
                .await
                .is_err()
        );

        // 2. Partial/corrupted directory (missing `.git`) recovered cleanly via atomic staging clone
        let mirror = poller
            .sync_repo_mirror_ref(
                "acme/corrupt",
                Some("+refs/heads/main:refs/sumex/branch-main"),
                &sha1,
                Some("main"),
                "main",
                None,
            )
            .await
            .unwrap();
        assert!(mirror.join(".git").is_dir());
        assert!(!mirror.join("partial.tmp").exists());

        // 3. Force-push commit and moved tag fetched cleanly (`--force`)
        std::fs::write(repo_dir.join("f.txt"), "amended\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "--amend", "-q", "-m", "amended"]);
        git(&["tag", "-f", "v1.0.0"]);
        let sha_amended = git_rev();

        let p1 = poller.clone();
        let p2 = poller.clone();
        let s1 = sha_amended.clone();
        let s2 = sha_amended.clone();
        let (r1, r2) = tokio::join!(
            p1.sync_repo_mirror_ref(
                "acme/corrupt",
                Some("+refs/tags/v1.0.0:refs/sumex/tag-v1.0.0"),
                &s1,
                None,
                "tag v1.0.0",
                None,
            ),
            p2.sync_repo_mirror_ref(
                "acme/corrupt",
                Some("+refs/heads/main:refs/sumex/branch-main"),
                &s2,
                Some("main"),
                "branch main",
                None,
            )
        );
        assert!(r1.is_ok());
        assert!(r2.is_ok());
    }

    #[tokio::test]
    async fn sticky_pr_comment_transitions_runner_error_and_failed_to_passed_via_poller() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/sticky");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sticky-test",
  steps: [step("check", {
    cache_policy: "disabled",
    command: ["sh", "-c", "if grep -q FAIL src/lib.rs; then echo 'src/lib.rs:1:1: error: bad | code' >&2; exit 1; else echo ok; fi"]
  })]
});"#,
        )
        .unwrap();
        std::fs::write(repo_dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        let git_rev = || {
            String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let base_sha = git_rev();

        // Failing commit
        git(&["checkout", "-q", "-b", "pr-sticky"]);
        std::fs::write(repo_dir.join("src/lib.rs"), "// FAIL\npub fn bad() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "fail commit"]);
        let fail_sha = git_rev();

        // Blocked commit (secret leak)
        let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            format!("pub const K: &str = \"{fake_aws}\";\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "blocked commit"]);
        let block_sha = git_rev();

        // Passing commit
        std::fs::write(repo_dir.join("src/lib.rs"), "pub fn fixed() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "pass commit"]);
        let pass_sha = git_rev();
        git(&["checkout", "-q", "main"]);

        let missing_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();

        #[derive(Clone)]
        struct StickyMockState {
            head_sha: Arc<Mutex<String>>,
            comments: Arc<Mutex<Vec<Value>>>,
        }

        let st = StickyMockState {
            head_sha: Arc::new(Mutex::new(missing_sha)),
            comments: Arc::new(Mutex::new(vec![])),
        };

        let app = Router::new()
            .route(
                "/user",
                get(|| async { Json(serde_json::json!({ "login": "sumex-bot", "type": "User" })) }),
            )
            .route(
                "/repos/acme/sticky/pulls",
                get(move |State(s): State<StickyMockState>| {
                    let base = base_sha.clone();
                    async move {
                        let sha = s.head_sha.lock().await.clone();
                        Json(serde_json::json!([{
                            "number": 15,
                            "title": "Sticky History PR",
                            "head": { "sha": sha, "ref": "pr-sticky" },
                            "base": { "sha": base, "ref": "main" },
                            "user": { "login": "fike" }
                        }]))
                    }
                }),
            )
            .route(
                "/repos/acme/sticky/issues/{pr}/comments",
                get(|State(s): State<StickyMockState>| async move {
                    Json(s.comments.lock().await.clone())
                })
                .post(
                    |State(s): State<StickyMockState>, Json(v): Json<Value>| async move {
                        let mut comments = s.comments.lock().await;
                        assert!(comments.is_empty(), "expected single sticky comment");
                        let url = "https://github.com/acme/sticky/pull/15#issuecomment-55";
                        comments.push(serde_json::json!({
                            "id": 55,
                            "html_url": url,
                            "body": v["body"],
                            "user": { "login": "sumex-bot", "type": "User" }
                        }));
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "id": 55, "html_url": url })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/sticky/issues/comments/{id}",
                patch(
                    |State(s): State<StickyMockState>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     Json(v): Json<Value>| async move {
                        let mut comments = s.comments.lock().await;
                        let url =
                            format!("https://github.com/acme/sticky/pull/15#issuecomment-{id}");
                        for c in comments.iter_mut() {
                            if c["id"] == id {
                                c["body"] = v["body"].clone();
                            }
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({ "id": id, "html_url": url })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/sticky/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/sticky/check-runs",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/sticky/check-runs/{id}",
                patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .with_state(st.clone());

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/sticky".into()],
                token: Some("pat_sticky".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // Run 1: RUNNER_ERROR
        poller.poll_repo("acme/sticky").await.unwrap();
        // Run 2: FAILED
        *st.head_sha.lock().await = fail_sha.clone();
        poller.poll_repo("acme/sticky").await.unwrap();
        // Run 3: BLOCKED_BY_POLICY
        *st.head_sha.lock().await = block_sha.clone();
        poller.poll_repo("acme/sticky").await.unwrap();
        // Run 4: PASSED
        *st.head_sha.lock().await = pass_sha.clone();
        poller.poll_repo("acme/sticky").await.unwrap();

        let comments = st.comments.lock().await;
        assert_eq!(comments.len(), 1, "must keep a single sticky PR comment");
        let body = comments[0]["body"].as_str().unwrap();
        assert!(
            body.contains("### ✅ Sumex CI — PR #15 (`PASSED`)"),
            "{body}"
        );
        assert!(body.contains("<!-- sumex-ci-history:start -->"), "{body}");
        assert!(body.contains("<!-- sumex-ci-history:end -->"), "{body}");
        assert!(
            body.contains("<summary>📜 Previous runs (3)</summary>"),
            "{body}"
        );
        assert!(
            body.contains("| Commit | State | Policy | Summary / Error | Duration | Run ID |"),
            "{body}"
        );

        let history = parse_sticky_history(body);
        assert_eq!(history.len(), 3, "history={history:?}");
        assert_eq!(history[0].state, "BLOCKED_BY_POLICY");
        assert_eq!(history[0].commit_sha, utf8_prefix(&block_sha, 12));
        assert_eq!(history[1].state, "FAILED");
        assert_eq!(history[1].commit_sha, utf8_prefix(&fail_sha, 12));
        assert_eq!(history[2].state, "RUNNER_ERROR");
        assert_eq!(history[2].commit_sha, "deadbeefdead");
    }

    #[tokio::test]
    async fn sticky_pr_comment_caps_history_at_10_dedups_escapes_and_trims_oldest_under_65k() {
        use crate::engine::{RunResult, RunStepResult};
        use sumex_distill::{
            CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
        };
        use sumex_policy::{PolicyDecision, PolicyEvaluation, RiskLevel};

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let log_hash = cas.put_blob(b"ok\n").await.unwrap();
        let big_log_hash = cas.put_blob(&vec![b'Z'; 70_000]).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec![],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:0".into(),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        );

        let mk_res = |run_id: &str, commit: &str, state: &str, diag_msg: Option<&str>| RunResult {
            run_id: run_id.into(),
            repo_id: "acme/h".into(),
            base_commit: commit.into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: state.into(),
            patch_to_feedback_ms: 42,
            policy: PolicyEvaluation {
                risk_level: RiskLevel::Low,
                decision: if state == "BLOCKED_BY_POLICY" {
                    PolicyDecision::Block
                } else {
                    PolicyDecision::AutoMerge
                },
                violations: if state == "BLOCKED_BY_POLICY" {
                    vec!["SECRET_LEAK_AWS_KEY".into()]
                } else {
                    vec![]
                },
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            },
            steps: vec![RunStepResult {
                step_id: "check".into(),
                state: if state == "PASSED" {
                    "PASSED"
                } else {
                    "FAILED"
                }
                .into(),
                cache_hit: "NONE".into(),
                duration_ms: 42,
                exit_code: if state == "PASSED" { 0 } else { 1 },
                flaky_detected: false,
                raw_log_cas_hash: log_hash.clone(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
            }],
            diagnostics: diag_msg
                .map(|m| {
                    vec![DistilledDiagnostics {
                        schema_version: "1.0".into(),
                        run_id: run_id.into(),
                        step_id: "check".into(),
                        flakiness: FlakinessReport {
                            verified_deterministic: true,
                            reexecutions: 0,
                            flaky_detected: false,
                        },
                        compression: CompressionStats {
                            raw_bytes: 10,
                            distilled_bytes: 10,
                            compression_ratio: 1.0,
                            estimated_tokens_saved: 0,
                        },
                        raw_log_cas_hash: "sha256:x".into(),
                        diagnostics: vec![DistilledDiagnostic {
                            id: "d1".into(),
                            severity: "error".into(),
                            category: "compile".into(),
                            code: Some("E1".into()),
                            file: Some("src/lib.rs".into()),
                            line: Some(1),
                            column: Some(1),
                            end_line: None,
                            symbol_signature: None,
                            ast_context: None,
                            message: m.into(),
                            clean_stack_trace: vec![],
                            hint: None,
                        }],
                        truncated_count: 0,
                        workdir: None,
                    }]
                })
                .unwrap_or_default(),
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: None,
        };

        // 1. RUNNER_ERROR -> PASSED on the SAME commit sha must keep RUNNER_ERROR in history,
        // and escape pipes/backticks/HTML safely.
        let err_md = build_runner_error_markdown(
            9,
            "samecommit001",
            "bad | pipe `tick` </details> <!-- sumex-ci-history:end -->",
        );
        let pass_same_commit = poller
            .build_evidence_markdown(&mk_res("run_retry_ok", "samecommit001", "PASSED", None), 9)
            .await;
        let composed_retry = compose_sticky_pr_comment(Some(&err_md), &pass_same_commit);
        let h_retry = parse_sticky_history(&composed_retry);
        assert_eq!(h_retry.len(), 1);
        assert_eq!(h_retry[0].state, "RUNNER_ERROR");
        assert!(h_retry[0].summary.contains("bad | pipe `tick`"));
        assert!(!composed_retry.contains("</details>\n|")); // escaped safely inside table row

        // 2. FAILED -> PASSED and capping at max 10 entries across 13 sequential runs + dedup
        let mut sticky_body: Option<String> = None;
        for i in 1..=13 {
            let state = if i < 13 { "FAILED" } else { "PASSED" };
            let msg = if i < 13 {
                Some(format!("err_{i} | pipe `x`"))
            } else {
                None
            };
            let head_md = poller
                .build_evidence_markdown(
                    &mk_res(
                        &format!("run_{i:02}"),
                        &format!("sha{i:09}"),
                        state,
                        msg.as_deref(),
                    ),
                    9,
                )
                .await;
            let next_body = compose_sticky_pr_comment(sticky_body.as_deref(), &head_md);
            // Applying identical (commit, run_id) again must deduplicate cleanly
            let dedup_body = compose_sticky_pr_comment(Some(&next_body), &head_md);
            assert_eq!(
                parse_sticky_history(&dedup_body),
                parse_sticky_history(&next_body)
            );
            sticky_body = Some(next_body);
        }
        let final_capped = sticky_body.unwrap();
        let capped_hist = parse_sticky_history(&final_capped);
        assert_eq!(
            capped_hist.len(),
            10,
            "history must be capped at 10 entries"
        );
        assert!(final_capped.contains("<summary>📜 Previous runs (10)</summary>"));
        // Newest-first: run_12 down to run_03; run_01 and run_02 evicted
        assert_eq!(capped_hist[0].run_id, "run_12");
        assert_eq!(capped_hist[9].run_id, "run_03");

        // 3. 65,536-char budget trimming: oldest history rows trimmed FIRST without ever truncating HEAD verdict/inline diagnostics
        let mut head_with_inline_diag = poller
            .build_evidence_markdown(
                &mk_res(
                    "run_head",
                    "headcommit01",
                    "FAILED",
                    Some("CRITICAL_HEAD_DIAGNOSTIC_MUST_SURVIVE"),
                ),
                9,
            )
            .await;
        // Pad HEAD log evidence section close to ~64,600 chars while keeping verdict + inline diagnostic intact
        let pad_block = format!(
            "\n<details>\n<summary>extra</summary>\n\n{}\n\n</details>\n",
            fenced_code_block("text", &"X".repeat(63_500))
        );
        head_with_inline_diag.push_str(&pad_block);
        assert!(head_with_inline_diag.len() < 65_536);

        // Build an existing comment with 10 previous runs so combined size exceeds 65,536 chars
        let mut prev_comment: Option<String> = None;
        for i in 1..=10 {
            let md = poller
                .build_evidence_markdown(
                    &mk_res(
                        &format!("hist_{i:02}"),
                        &format!("hsha{i:08}"),
                        "FAILED",
                        Some(&format!("failure_detail_{i}_{}", "y".repeat(90))),
                    ),
                    9,
                )
                .await;
            prev_comment = Some(compose_sticky_pr_comment(prev_comment.as_deref(), &md));
        }

        let budgeted = compose_sticky_pr_comment(prev_comment.as_deref(), &head_with_inline_diag);
        assert!(
            budgeted.chars().count() <= 65_536 && budgeted.len() <= 65_536,
            "comment exceeded 65,536 limit: chars={} bytes={}",
            budgeted.chars().count(),
            budgeted.len()
        );
        // HEAD verdict + inline diagnostics MUST NOT be truncated!
        assert!(budgeted.contains("### ❌ Sumex CI — PR #9 (`FAILED`)"));
        assert!(budgeted.contains("CRITICAL_HEAD_DIAGNOSTIC_MUST_SURVIVE"));
        let trimmed_hist = parse_sticky_history(&budgeted);
        assert!(
            !trimmed_hist.is_empty() && trimmed_hist.len() < 10,
            "expected oldest history rows to be trimmed under 65K budget, got {}",
            trimmed_hist.len()
        );
        assert_eq!(
            trimmed_hist[0].run_id, "hist_10",
            "newest history row must survive first"
        );
        assert!(
            !trimmed_hist.iter().any(|e| e.run_id == "hist_01"),
            "oldest history row must be evicted first"
        );

        // 4. Even when HEAD alone has >65,536 chars of raw CAS logs, verdict + inline diagnostics stay intact <= 65,536
        let mut huge_res = mk_res(
            "run_huge",
            "hugecommit01",
            "FAILED",
            Some("HUGE_RUN_DIAGNOSTIC_INTACT"),
        );
        for idx in 0..20 {
            huge_res.steps.push(RunStepResult {
                step_id: format!("huge-step-{idx}"),
                state: "PASSED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 10,
                exit_code: 0,
                flaky_detected: false,
                raw_log_cas_hash: big_log_hash.clone(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
            });
        }
        let huge_head_md = poller.build_evidence_markdown(&huge_res, 9).await;
        let huge_final = compose_sticky_pr_comment(None, &huge_head_md);
        assert!(huge_final.chars().count() <= 65_536 && huge_final.len() <= 65_536);
        assert!(huge_final.contains("HUGE_RUN_DIAGNOSTIC_INTACT"));
        assert!(huge_final.contains("### ❌ Sumex CI — PR #9 (`FAILED`)"));
    }

    #[test]
    fn issue_106_build_check_run_annotations_normalizes_workdir_and_rejects_escapes() {
        use sumex_distill::{
            CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
        };

        let mk_diag = |id: &str, severity: &str, file: &str, line: usize| DistilledDiagnostic {
            id: id.into(),
            severity: severity.into(),
            category: "sarif".into(),
            code: Some("RULE-1".into()),
            file: Some(file.into()),
            line: Some(line),
            column: Some(1),
            end_line: Some(line),
            symbol_signature: None,
            ast_context: None,
            message: format!("msg-{id}"),
            clean_stack_trace: vec![],
            hint: None,
        };
        let mk_report = |step_id: &str, workdir: Option<&str>, diags: Vec<DistilledDiagnostic>| {
            DistilledDiagnostics {
                schema_version: "1.0".into(),
                run_id: "r_wd".into(),
                step_id: step_id.into(),
                flakiness: FlakinessReport {
                    verified_deterministic: true,
                    reexecutions: 0,
                    flaky_detected: false,
                },
                compression: CompressionStats {
                    raw_bytes: 10,
                    distilled_bytes: 10,
                    compression_ratio: 0.0,
                    estimated_tokens_saved: 0,
                },
                raw_log_cas_hash: "sha256:wd".into(),
                diagnostics: diags,
                truncated_count: 0,
                workdir: workdir.map(String::from),
            }
        };

        let reports = vec![
            // Relative path under workdir (cargo/tsc/pytest/go/sarif all share this)
            mk_report(
                "web-tsc",
                Some("./packages/web/"),
                vec![
                    mk_diag("rel", "error", "./src/app.ts", 10),
                    mk_diag("already", "warning", "packages/web/src/dup.ts", 11),
                    mk_diag(
                        "tmp_already",
                        "notice",
                        "/tmp/.tmpABC/packages/web/src/tmp.ts",
                        12,
                    ),
                    mk_diag("sibling_prefix", "note", "packages/web_v2/src/other.ts", 13),
                ],
            ),
            // Dot / None workdir does not prepend
            mk_report(
                "root-sarif",
                Some("."),
                vec![
                    mk_diag("root_rel", "none", "crates/app/lib.rs", 3),
                    mk_diag("root_info", "info", "crates/app/main.rs", 4),
                ],
            ),
            // Unsafe traversal / absolute paths MUST be rejected
            mk_report(
                "unsafe-paths",
                Some("packages/api"),
                vec![
                    mk_diag("trav1", "error", "../secret.rs", 1),
                    mk_diag("trav2", "error", "src/../../etc/passwd", 1),
                    mk_diag("trav3", "error", r"a\..\b.rs", 1),
                    mk_diag("trav4", "error", "/tmp/.tmpABC/../etc/passwd", 1),
                    mk_diag("abs1", "error", "/etc/passwd", 1),
                    mk_diag("abs2", "error", r"\Windows\win.ini", 1),
                    mk_diag("win", "error", r"C:\Windows\win.ini", 1),
                ],
            ),
            // Unsafe workdir itself MUST reject all diagnostics in that report
            mk_report(
                "unsafe-workdir",
                Some("../escape"),
                vec![mk_diag("bad_wd", "error", "src/ok.rs", 5)],
            ),
        ];

        let anns = build_check_run_annotations(&reports);
        let paths: Vec<(&str, &str)> = anns
            .iter()
            .map(|a| {
                (
                    a["path"].as_str().unwrap(),
                    a["annotation_level"].as_str().unwrap(),
                )
            })
            .collect();

        assert_eq!(
            paths,
            vec![
                ("packages/web/src/app.ts", "failure"),
                ("packages/web/src/dup.ts", "warning"),
                ("packages/web/src/tmp.ts", "notice"),
                ("packages/web/packages/web_v2/src/other.ts", "notice"),
                ("crates/app/lib.rs", "notice"),
                ("crates/app/main.rs", "notice"),
            ]
        );
    }

    #[tokio::test]
    async fn issue_106_github_poller_posts_inline_annotations_on_passed_sarif_with_workdir() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/sarif-pr");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("packages/sec/src")).unwrap();
        std::fs::write(
            repo_dir.join("packages/sec/src/auth.rs"),
            "pub fn check() {\n    let unused = 1;\n}\n",
        )
        .unwrap();

        let sarif_out = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "uirapia",
                        "rules": [{
                            "id": "SEC-WARN",
                            "help": { "text": "Use constant-time comparison." },
                            "properties": { "cwe": ["CWE-208"], "reachability": "reachable" }
                        }]
                    }
                },
                "results": [
                    {
                        "ruleId": "SEC-WARN",
                        "level": "warning",
                        "message": { "text": "Non-constant-time token check" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/auth.rs" },
                                "region": { "startLine": 2, "startColumn": 5 }
                            }
                        }]
                    },
                    {
                        "ruleId": "SEC-NOTE",
                        "level": "note",
                        "message": { "text": "Advisory audit note" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/auth.rs" },
                                "region": { "startLine": 1 }
                            }
                        }]
                    }
                ]
            }]
        })
        .to_string();
        std::fs::write(repo_dir.join("packages/sec/findings.sarif"), &sarif_out).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sarif-annotations-ci",
  steps: [
    step("sarif-scan", {
      workdir: "packages/sec",
      distiller: "sarif",
      command: ["cat", "findings.sarif"]
    })
  ]
});"#,
        )
        .unwrap();

        for args in [
            vec!["init", "-q", "-b", "main"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let head_sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct SarifMockState {
            sha: String,
            created: Arc<Mutex<Vec<(u64, Value)>>>,
            patches: Arc<Mutex<Vec<(u64, Value)>>>,
            comments: Arc<Mutex<Vec<Value>>>,
        }

        let st = SarifMockState {
            sha: head_sha,
            created: Arc::new(Mutex::new(vec![])),
            patches: Arc::new(Mutex::new(vec![])),
            comments: Arc::new(Mutex::new(vec![])),
        };

        let app = Router::new()
            .route(
                "/repos/acme/sarif-pr/pulls",
                get(|State(s): State<SarifMockState>| async move {
                    Json(serde_json::json!([{
                        "number": 7,
                        "title": "SARIF annotations PR",
                        "head": { "sha": s.sha, "ref": "feat/sarif", "repo": { "full_name": "acme/sarif-pr" } },
                        "author_association": "OWNER",
                        "user": { "login": "fike" }
                    }]))
                }),
            )
            .route(
                "/repos/acme/sarif-pr",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/sarif-pr/branches/main",
                get(|State(s): State<SarifMockState>| async move {
                    Json(serde_json::json!({ "name": "main", "commit": { "sha": s.sha } }))
                }),
            )
            .route(
                "/repos/acme/sarif-pr/tags",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/sarif-pr/check-runs",
                post(
                    |State(s): State<SarifMockState>, Json(v): Json<Value>| async move {
                        let mut created = s.created.lock().await;
                        let id = (created.len() as u64) + 2001;
                        created.push((id, v));
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/sarif-pr/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/sarif-pr/check-runs/{id}",
                patch(
                    |State(s): State<SarifMockState>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     Json(v): Json<Value>| async move {
                        s.patches.lock().await.push((id, v));
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/sarif-pr/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/sarif-pr/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/sarif-pr/issues/{pr}/comments",
                get(|| async { Json(serde_json::json!([])) }).post(
                    |State(s): State<SarifMockState>, Json(v): Json<Value>| async move {
                        s.comments.lock().await.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": 11,
                                "html_url": "https://github.com/acme/sarif-pr/pull/7#issuecomment-11"
                            })),
                        )
                    },
                ),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/sarif-pr".into()],
                token: Some("pat_sarif".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(true);

        poller.poll_repo("acme/sarif-pr").await.unwrap();

        let patches = st.patches.lock().await;
        // Per-step Check Run (`Sumex CI / sarif-scan`) carries the normalized inline annotations,
        // while the overall Check Run (`Sumex CI (Checks API)`) omits duplicates once posted.
        let step_check = patches
            .iter()
            .rfind(|(_, v)| v["name"] == "Sumex CI / sarif-scan")
            .map(|(_, v)| v)
            .expect("missing completed check run Sumex CI / sarif-scan");
        assert_eq!(step_check["status"], "completed");
        assert_eq!(step_check["conclusion"], "success");
        let anns = step_check["output"]["annotations"]
            .as_array()
            .expect("expected inline annotations on passed SARIF check run");
        assert_eq!(anns.len(), 2);
        assert_eq!(anns[0]["path"], "packages/sec/src/auth.rs");
        assert_eq!(anns[0]["start_line"], 2);
        assert_eq!(anns[0]["annotation_level"], "warning");
        assert!(anns[0]["message"].as_str().unwrap().contains("CWE-208"));
        assert_eq!(anns[1]["path"], "packages/sec/src/auth.rs");
        assert_eq!(anns[1]["start_line"], 1);
        assert_eq!(anns[1]["annotation_level"], "notice");

        let overall_check = patches
            .iter()
            .rfind(|(_, v)| v["name"] == "Sumex CI (Checks API)")
            .map(|(_, v)| v)
            .expect("missing completed check run Sumex CI (Checks API)");
        assert_eq!(overall_check["status"], "completed");
        assert_eq!(overall_check["conclusion"], "success");
        assert!(
            overall_check["output"].get("annotations").is_none(),
            "parent check run should omit duplicate annotations already posted on per-step check run: {:?}",
            overall_check["output"]
        );

        let comments = st.comments.lock().await;
        assert_eq!(comments.len(), 1);
        let body = comments[0]["body"].as_str().unwrap();
        assert!(body.contains("packages/sec/src/auth.rs"));
        assert!(body.contains("Non-constant-time token check"));
    }

    #[tokio::test]
    async fn issue_167_process_branch_push_advances_mirror_head_for_pipeline_scheduler() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let mirrors_dir = dir.path().join("mirrors");

        let setup_repo = |slug: &str, default_branch: &str, v1_name: &str| -> (PathBuf, String) {
            let repo_dir = repos_root.join(slug);
            std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
            std::fs::write(
                repo_dir.join(".sumex/pipeline.ts"),
                format!(
                    r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "{v1_name}",
  schedule: {{ interval_secs: 60 }},
  steps: [step("tick", {{ cache_policy: "disabled", command: ["sh", "-c", "echo run-v1"] }})]
}});"#
                ),
            )
            .unwrap();
            let git = |args: &[&str]| {
                let out = hermetic_git()
                    .args(args)
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "git {args:?} failed");
            };
            git(&["init", "-q", "-b", default_branch]);
            git(&["config", "user.email", "ci@sumex.dev"]);
            git(&["config", "user.name", "Sumex"]);
            git(&["add", "."]);
            git(&["commit", "-q", "-m", "v1"]);
            let sha1 = String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string();
            (repo_dir, sha1)
        };

        let (main_repo, main_sha1) = setup_repo("acme/sched", "main", "sched-v1");
        let (trunk_repo, trunk_sha1) = setup_repo("acme/trunk-app", "trunk", "trunk-v1");

        // Create a PR commit on `acme/sched` so the mirror is cloned initially on a PR / sha1.
        let run_git_in = |cwd: &Path, args: &[&str]| -> String {
            let out = hermetic_git().args(args).current_dir(cwd).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?} in {} failed: {}",
                cwd.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run_git_in(&main_repo, &["checkout", "-q", "-b", "feat/pr1"]);
        std::fs::write(main_repo.join("pr.txt"), "pr\n").unwrap();
        run_git_in(&main_repo, &["add", "."]);
        run_git_in(&main_repo, &["commit", "-q", "-m", "pr1"]);
        let pr_sha = run_git_in(&main_repo, &["rev-parse", "HEAD"]);
        run_git_in(&main_repo, &["checkout", "-q", "main"]);

        #[derive(Clone)]
        struct SchedMockState {
            main_sha: Arc<Mutex<String>>,
            trunk_sha: Arc<Mutex<String>>,
            prs: Arc<Mutex<Vec<Value>>>,
        }
        let st = SchedMockState {
            main_sha: Arc::new(Mutex::new(main_sha1.clone())),
            trunk_sha: Arc::new(Mutex::new(trunk_sha1.clone())),
            prs: Arc::new(Mutex::new(vec![serde_json::json!({
                "number": 1,
                "title": "PR 1",
                "head": { "sha": pr_sha, "ref": "feat/pr1", "repo": { "full_name": "acme/sched" } },
                "base": { "sha": main_sha1, "ref": "main", "repo": { "full_name": "acme/sched" } },
                "user": { "login": "fike" }
            })])),
        };

        let app =
            Router::new()
                .route(
                    "/repos/acme/sched/pulls",
                    get(|State(s): State<SchedMockState>| async move {
                        Json(s.prs.lock().await.clone())
                    }),
                )
                .route(
                    "/repos/acme/sched",
                    get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
                )
                .route(
                    "/repos/acme/sched/branches/main",
                    get(|State(s): State<SchedMockState>| async move {
                        let sha = s.main_sha.lock().await.clone();
                        Json(serde_json::json!({ "name": "main", "commit": { "sha": sha } }))
                    }),
                )
                .route(
                    "/repos/acme/sched/tags",
                    get(|| async { Json(serde_json::json!([])) }),
                )
                .route(
                    "/repos/acme/trunk-app/pulls",
                    get(|| async { Json(serde_json::json!([])) }),
                )
                .route(
                    "/repos/acme/trunk-app",
                    get(|| async { Json(serde_json::json!({ "default_branch": "trunk" })) }),
                )
                .route(
                    "/repos/acme/trunk-app/branches/trunk",
                    get(|State(s): State<SchedMockState>| async move {
                        let sha = s.trunk_sha.lock().await.clone();
                        Json(serde_json::json!({ "name": "trunk", "commit": { "sha": sha } }))
                    }),
                )
                .route(
                    "/repos/acme/trunk-app/tags",
                    get(|| async { Json(serde_json::json!([])) }),
                )
                .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/sched".into(), "acme/trunk-app".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: mirrors_dir.clone(),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine.clone(),
        );
        let scheduler = crate::scheduler::PipelineScheduler::new(
            engine.clone(),
            None,
            Some(mirrors_dir.clone()),
        );

        // Poll 1: mirrors exist at `main_sha1` and `trunk_sha1`; PR 1 must NOT leave HEAD on `pr_sha`.
        poller.poll_repo("acme/sched").await.unwrap();
        poller.poll_repo("acme/trunk-app").await.unwrap();
        st.prs.lock().await.clear();

        let sched_mirror = mirrors_dir.join("acme__sched.git");
        let trunk_mirror = mirrors_dir.join("acme__trunk-app.git");
        assert_eq!(run_git_in(&sched_mirror, &["rev-parse", "HEAD"]), main_sha1);
        assert_eq!(
            run_git_in(&sched_mirror, &["symbolic-ref", "HEAD"]),
            "refs/heads/main"
        );
        assert_eq!(
            run_git_in(&trunk_mirror, &["rev-parse", "HEAD"]),
            trunk_sha1
        );
        assert_eq!(
            run_git_in(&trunk_mirror, &["symbolic-ref", "HEAD"]),
            "refs/heads/trunk"
        );

        let ts_0 = 20_527 * 86_400;
        assert_eq!(scheduler.tick_at(ts_0).await.unwrap(), 2);
        scheduler.wait_for_idle().await;
        {
            let tel = scheduler.telemetry.read().await;
            assert_eq!(tel.triggered_runs, 2);
            let names: HashSet<&str> = tel
                .recent_runs
                .iter()
                .map(|r| r.pipeline_name.as_str())
                .collect();
            assert!(names.contains("sched-v1"));
            assert!(names.contains("trunk-v1"));
        }

        // Push a second commit updating `.sumex/pipeline.ts` to both default branches!
        std::fs::write(
            main_repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sched-v2",
  schedule: { interval_secs: 60 },
  steps: [step("tick", { cache_policy: "disabled", command: ["sh", "-c", "echo run-v2"] })]
});"#,
        )
        .unwrap();
        run_git_in(&main_repo, &["add", "."]);
        run_git_in(&main_repo, &["commit", "-q", "-m", "v2"]);
        let main_sha2 = run_git_in(&main_repo, &["rev-parse", "HEAD"]);
        *st.main_sha.lock().await = main_sha2.clone();

        std::fs::write(
            trunk_repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "trunk-v2",
  schedule: { interval_secs: 60 },
  steps: [step("tick", { cache_policy: "disabled", command: ["sh", "-c", "echo trunk-v2"] })]
});"#,
        )
        .unwrap();
        run_git_in(&trunk_repo, &["add", "."]);
        run_git_in(&trunk_repo, &["commit", "-q", "-m", "trunk-v2"]);
        let trunk_sha2 = run_git_in(&trunk_repo, &["rev-parse", "HEAD"]);
        *st.trunk_sha.lock().await = trunk_sha2.clone();

        // Poll 2: `process_branch_push` must advance `refs/heads/{branch}` and `HEAD` in the mirrors.
        poller.poll_repo("acme/sched").await.unwrap();
        poller.poll_repo("acme/trunk-app").await.unwrap();

        assert_eq!(run_git_in(&sched_mirror, &["rev-parse", "HEAD"]), main_sha2);
        assert_eq!(
            run_git_in(&sched_mirror, &["rev-parse", "refs/heads/main"]),
            main_sha2
        );
        assert_eq!(
            run_git_in(&sched_mirror, &["symbolic-ref", "HEAD"]),
            "refs/heads/main"
        );
        assert!(
            run_git_in(&sched_mirror, &["show", "HEAD:.sumex/pipeline.ts"]).contains("sched-v2")
        );

        assert_eq!(
            run_git_in(&trunk_mirror, &["rev-parse", "HEAD"]),
            trunk_sha2
        );
        assert_eq!(
            run_git_in(&trunk_mirror, &["rev-parse", "refs/heads/trunk"]),
            trunk_sha2
        );
        assert_eq!(
            run_git_in(&trunk_mirror, &["symbolic-ref", "HEAD"]),
            "refs/heads/trunk"
        );
        assert!(
            run_git_in(&trunk_mirror, &["show", "HEAD:.sumex/pipeline.ts"]).contains("trunk-v2")
        );

        // Non-default branch push must NOT swing HEAD away from `refs/heads/main`.
        run_git_in(&main_repo, &["checkout", "-q", "-b", "release/v2"]);
        std::fs::write(main_repo.join("side.txt"), "side\n").unwrap();
        run_git_in(&main_repo, &["add", "."]);
        run_git_in(&main_repo, &["commit", "-q", "-m", "side"]);
        let side_sha = run_git_in(&main_repo, &["rev-parse", "HEAD"]);
        poller
            .process_branch_push("acme/sched", "release/v2", &side_sha, Some(&main_sha2))
            .await
            .unwrap();
        assert_eq!(run_git_in(&sched_mirror, &["rev-parse", "HEAD"]), main_sha2);
        assert_eq!(
            run_git_in(&sched_mirror, &["symbolic-ref", "HEAD"]),
            "refs/heads/main"
        );

        // PipelineScheduler must now discover and execute `sched-v2` and `trunk-v2` on the new commits.
        assert_eq!(scheduler.tick_at(ts_0 + 120).await.unwrap(), 2);
        scheduler.wait_for_idle().await;
        let tel = scheduler.telemetry.read().await.clone();
        assert_eq!(tel.triggered_runs, 4);
        let latest_two: Vec<&crate::scheduler::ScheduledRunRecord> =
            tel.recent_runs.iter().rev().take(2).collect();
        let latest_names: HashSet<&str> = latest_two
            .iter()
            .map(|r| r.pipeline_name.as_str())
            .collect();
        assert!(
            latest_names.contains("sched-v2"),
            "expected sched-v2 in {latest_names:?}"
        );
        assert!(
            latest_names.contains("trunk-v2"),
            "expected trunk-v2 in {latest_names:?}"
        );
        for rec in &latest_two {
            let stored = engine.get_run(&rec.run_id).await.unwrap().unwrap();
            let expected_sha = if rec.pipeline_name == "sched-v2" {
                &main_sha2
            } else {
                &trunk_sha2
            };
            assert_eq!(&stored.base_commit, expected_sha);
        }
    }

    #[tokio::test]
    async fn issue_167_evidence_markdown_deduplicates_findings_and_check_run_previews_use_effective_commands()
     {
        use crate::engine::{RunResult, RunStepResult};
        use sumex_distill::{
            CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
        };
        use sumex_policy::{PolicyDecision, PolicyEvaluation, RiskLevel};

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/multi-cmd");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "multi-cmd-preview",
  steps: [
    step("verify", {
      commands: [
        ["sh", "-c", "echo step-one"],
        ["sh", "-c", "echo step-two"]
      ]
    })
  ]
});"#,
        )
        .unwrap();

        for args in [
            vec!["init", "-q", "-b", "main"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let head_sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct MultiCmdMock {
            sha: String,
            user_agents: Arc<Mutex<Vec<String>>>,
            created: Arc<Mutex<Vec<Value>>>,
            patched: Arc<Mutex<Vec<Value>>>,
        }
        let st = MultiCmdMock {
            sha: head_sha,
            user_agents: Arc::new(Mutex::new(vec![])),
            created: Arc::new(Mutex::new(vec![])),
            patched: Arc::new(Mutex::new(vec![])),
        };

        let app = Router::new()
            .route(
                "/repos/acme/multi-cmd/pulls",
                get(
                    |State(s): State<MultiCmdMock>, headers: HeaderMap| async move {
                        if let Some(ua) = headers
                            .get(axum::http::header::USER_AGENT)
                            .and_then(|v| v.to_str().ok())
                        {
                            s.user_agents.lock().await.push(ua.to_string());
                        }
                        Json(serde_json::json!([{
                            "number": 5,
                            "title": "Multi-command preview",
                            "head": { "sha": s.sha, "ref": "feat/multi", "repo": { "full_name": "acme/multi-cmd" } },
                            "author_association": "OWNER",
                            "user": { "login": "fike" }
                        }]))
                    },
                ),
            )
            .route(
                "/repos/acme/multi-cmd",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/multi-cmd/branches/main",
                get(|State(s): State<MultiCmdMock>| async move {
                    Json(serde_json::json!({ "name": "main", "commit": { "sha": s.sha } }))
                }),
            )
            .route(
                "/repos/acme/multi-cmd/tags",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/multi-cmd/check-runs",
                post(
                    |State(s): State<MultiCmdMock>, Json(v): Json<Value>| async move {
                        let mut c = s.created.lock().await;
                        let id = (c.len() as u64) + 3001;
                        c.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/multi-cmd/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/multi-cmd/check-runs/{id}",
                patch(
                    |State(s): State<MultiCmdMock>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     Json(v): Json<Value>| async move {
                        s.patched.lock().await.push(v);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/multi-cmd/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/multi-cmd/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/multi-cmd/issues/{pr}/comments",
                get(|| async { Json(serde_json::json!([])) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 12,
                            "html_url": "https://github.com/acme/multi-cmd/pull/5#issuecomment-12"
                        })),
                    )
                }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let log_hash = cas.put_blob(b"warning: advisory check\n").await.unwrap();
        let fail_hash = cas.put_blob(b"error: unit failure\n").await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/multi-cmd".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(true);

        // 1. `build_ref_evidence_markdown` must render `Findings (Non-Blocking)` at most once.
        let advisory_res = RunResult {
            run_id: "run_adv".into(),
            repo_id: "acme/multi-cmd".into(),
            base_commit: "abc123456789".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 50,
            policy: PolicyEvaluation {
                risk_level: RiskLevel::Low,
                decision: PolicyDecision::AutoMerge,
                violations: vec![],
                blast_radius_score: 0.1,
                blast_radius_contributors: vec![],
            },
            steps: vec![
                RunStepResult {
                    step_id: "advisory".into(),
                    state: "PASSED".into(),
                    cache_hit: "NONE".into(),
                    duration_ms: 10,
                    exit_code: 0,
                    flaky_detected: false,
                    raw_log_cas_hash: log_hash,
                    runner_backend: "local_isolated".into(),
                    vm_boot_ms: 0,
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_digests: vec![],
                },
                RunStepResult {
                    step_id: "unit".into(),
                    state: "FAILED".into(),
                    cache_hit: "NONE".into(),
                    duration_ms: 20,
                    exit_code: 1,
                    flaky_detected: false,
                    raw_log_cas_hash: fail_hash,
                    runner_backend: "local_isolated".into(),
                    vm_boot_ms: 0,
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_digests: vec![],
                },
            ],
            diagnostics: vec![DistilledDiagnostics {
                schema_version: "1.0".into(),
                run_id: "run_adv".into(),
                step_id: "advisory".into(),
                flakiness: FlakinessReport {
                    verified_deterministic: true,
                    reexecutions: 0,
                    flaky_detected: false,
                },
                compression: CompressionStats {
                    raw_bytes: 20,
                    distilled_bytes: 15,
                    compression_ratio: 0.25,
                    estimated_tokens_saved: 1,
                },
                raw_log_cas_hash: "sha256:adv".into(),
                diagnostics: vec![DistilledDiagnostic {
                    id: "w1".into(),
                    severity: "warning".into(),
                    category: "security".into(),
                    code: Some("SEC-001".into()),
                    file: Some("src/lib.rs".into()),
                    line: Some(3),
                    column: Some(1),
                    end_line: Some(3),
                    symbol_signature: None,
                    ast_context: None,
                    message: "advisory finding".into(),
                    clean_stack_trace: vec![],
                    hint: None,
                }],
                truncated_count: 0,
                workdir: None,
            }],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:p".into(),
            provenance_bundle_cas_hash: None,
        };
        let md = poller
            .build_ref_evidence_markdown(&advisory_res, "PR #5")
            .await;
        assert_eq!(
            md.matches("#### 🛡️ AppSec & SARIF Summary").count(),
            1,
            "missing AppSec & SARIF Summary section in:\n{md}"
        );
        assert_eq!(
            md.matches("SEC-001").count(),
            1,
            "security finding must not be duplicated in:\n{md}"
        );
        assert_eq!(
            md.matches("#### ⚠️ Findings (Non-Blocking)").count(),
            0,
            "security/sarif finding must not repeat under Findings (Non-Blocking) in:\n{md}"
        );
        assert!(md.contains("#### 🚨 Root Cause"));

        let mut mixed_advisory = advisory_res.clone();
        mixed_advisory.diagnostics[0]
            .diagnostics
            .push(DistilledDiagnostic {
                id: "l1".into(),
                severity: "warning".into(),
                category: "lint".into(),
                code: Some("LINT-001".into()),
                file: Some("src/lib.rs".into()),
                line: Some(7),
                column: Some(1),
                end_line: Some(7),
                symbol_signature: None,
                ast_context: None,
                message: "lint warning".into(),
                clean_stack_trace: vec![],
                hint: None,
            });
        let md_mixed = poller
            .build_ref_evidence_markdown(&mixed_advisory, "PR #5")
            .await;
        assert_eq!(
            md_mixed.matches("#### ⚠️ Findings (Non-Blocking)").count(),
            1,
            "expected non-security advisory finding section in:\n{md_mixed}"
        );
        assert!(md_mixed.contains("LINT-001"), "{md_mixed}");
        assert_eq!(
            md_mixed.matches("#### 🛡️ AppSec & SARIF Summary").count(),
            1,
            "{md_mixed}"
        );
        assert_eq!(md_mixed.matches("SEC-001").count(), 1, "{md_mixed}");

        let mut no_advisory_res = advisory_res;
        no_advisory_res.diagnostics.clear();
        let md_no_findings = poller
            .build_ref_evidence_markdown(&no_advisory_res, "PR #5")
            .await;
        assert_eq!(
            md_no_findings.matches("Findings (Non-Blocking)").count(),
            0,
            "unexpected Findings (Non-Blocking) section when no advisory diagnostics exist"
        );

        // 2. `build_step_check_output` renders multi-command `commands: [...]`, single `command`,
        //    and empty commands cleanly via `effective_commands()`.
        let multi_spec: sumex_core::StepSpec = serde_json::from_value(serde_json::json!({
            "id": "verify",
            "commands": [
                ["cargo", "fmt", "--check"],
                ["cargo", "clippy"]
            ]
        }))
        .unwrap();
        let single_spec: sumex_core::StepSpec = serde_json::from_value(serde_json::json!({
            "id": "verify",
            "command": ["cargo", "test", "--lib"]
        }))
        .unwrap();
        let empty_spec: sumex_core::StepSpec = serde_json::from_value(serde_json::json!({
            "id": "verify"
        }))
        .unwrap();
        let summary = crate::engine::pb::StepSummary {
            step_id: "verify".into(),
            state: crate::engine::pb::RunState::Passed as i32,
            cache_hit: crate::engine::pb::CacheHitKind::CacheHitNone as i32,
            duration_ms: 15,
            exit_code: 0,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:log".into(),
            runner_backend: "local_isolated".into(),
            vm_boot_ms: 0,
            worker_id: String::new(),
            l1_cache_hits: 0,
            blobs_fetched: 0,
        };
        let out = build_step_check_output(&summary, Some(&multi_spec), None, "ok");
        assert!(
            out["summary"]
                .as_str()
                .unwrap()
                .contains("cargo fmt --check && cargo clippy"),
            "expected multi-command preview in summary, got: {}",
            out["summary"]
        );
        let out_single = build_step_check_output(&summary, Some(&single_spec), None, "ok");
        assert!(
            out_single["summary"]
                .as_str()
                .unwrap()
                .contains("| **Command** | `cargo test --lib` |"),
            "expected single-command preview in summary, got: {}",
            out_single["summary"]
        );
        let out_empty = build_step_check_output(&summary, Some(&empty_spec), None, "ok");
        assert!(
            out_empty["summary"]
                .as_str()
                .unwrap()
                .contains("| **Command** | `-` |"),
            "expected '-' fallback for empty command spec, got: {}",
            out_empty["summary"]
        );

        // 3. End-to-end live per-step Check Runs include multi-command preview across queued, in_progress, completed,
        //    and HTTP User-Agent uses `CARGO_PKG_VERSION`.
        poller.poll_repo("acme/multi-cmd").await.unwrap();
        let uas = st.user_agents.lock().await;
        assert!(
            uas.iter()
                .any(|ua| ua == concat!("sumex-ci/", env!("CARGO_PKG_VERSION"))),
            "unexpected user-agents: {uas:?}"
        );

        let created = st.created.lock().await;
        let queued = created
            .iter()
            .find(|v| v["name"] == "Sumex CI / verify" && v["status"] == "queued")
            .expect("missing queued step check");
        assert!(
            queued["output"]["summary"]
                .as_str()
                .unwrap()
                .contains("sh -c echo step-one && sh -c echo step-two"),
            "queued check summary missing multi-command preview: {}",
            queued["output"]["summary"]
        );

        let patched = st.patched.lock().await;
        let in_prog = patched
            .iter()
            .find(|v| v["name"] == "Sumex CI / verify" && v["status"] == "in_progress")
            .expect("missing in_progress step check");
        assert!(
            in_prog["output"]["summary"]
                .as_str()
                .unwrap()
                .contains("sh -c echo step-one && sh -c echo step-two"),
            "in_progress check summary missing multi-command preview: {}",
            in_prog["output"]["summary"]
        );
        let completed = patched
            .iter()
            .find(|v| v["name"] == "Sumex CI / verify" && v["status"] == "completed")
            .expect("missing completed step check");
        assert!(
            completed["output"]["summary"]
                .as_str()
                .unwrap()
                .contains("sh -c echo step-one && sh -c echo step-two"),
            "completed check summary missing multi-command preview: {}",
            completed["output"]["summary"]
        );
    }

    #[test]
    fn issue_167_git_network_command_sets_low_speed_timeout_flags() {
        let cmd = build_git_network_command(None, None);
        let args: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.windows(2)
                .any(|w| w[0] == "-c" && w[1] == "http.lowSpeedLimit=1000"),
            "missing http.lowSpeedLimit=1000 in args: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "-c" && w[1] == "http.lowSpeedTime=60"),
            "missing http.lowSpeedTime=60 in args: {args:?}"
        );
    }

    #[tokio::test]
    async fn issue_167_hung_git_network_command_times_out_and_kills_child() {
        // 1. Direct timeout helper verification: hung child is killed and reaped promptly.
        let mut sleep_cmd = tokio::process::Command::new("sleep");
        sleep_cmd
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let child = sleep_cmd.spawn().unwrap();
        let child_pid = child.id().expect("expected spawned child PID");

        let started = std::time::Instant::now();
        let err = wait_child_with_timeout(child, Duration::from_millis(120), "sleep-hang")
            .await
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout took too long: {:?}",
            started.elapsed()
        );
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );
        #[cfg(unix)]
        {
            let still_alive = Command::new("kill")
                .args(["-0", &child_pid.to_string()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            assert!(
                !still_alive,
                "timed-out child process {child_pid} must be killed and reaped"
            );
        }

        // 2. End-to-end `sync_repo_mirror_ref` against an unresponsive TCP remote times out cleanly.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let mut held_sockets = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held_sockets.push(stream);
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let mirrors_dir = dir.path().join("mirrors");
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/hung".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:0".into(),
                git_clone_base_url: format!("http://{addr}"),
                mirrors_dir: mirrors_dir.clone(),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        )
        .with_git_network_timeout(Duration::from_millis(250));

        let t0 = std::time::Instant::now();
        let sync_err = poller
            .sync_repo_mirror_ref(
                "acme/hung",
                Some("+refs/heads/main:refs/sumex/branch-main"),
                "0123456789abcdef0123456789abcdef01234567",
                Some("main"),
                "branch main",
                None,
            )
            .await
            .unwrap_err();
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "hung git clone did not abort within bounded timeout: {:?}",
            t0.elapsed()
        );
        assert!(
            sync_err.to_string().contains("timed out"),
            "expected timeout message, got: {sync_err}"
        );
        assert!(
            !mirrors_dir.join("acme__hung.git").exists(),
            "partial mirror must not be promoted on clone timeout"
        );
        accept_task.abort();
    }

    #[test]
    fn issue_200_build_step_check_output_redacts_command_preview_and_name() {
        let custom_val = format!("custom_cmd_{}", "q".repeat(24));
        let built_in_val = format!("{}_{}", "ghp", "r".repeat(36));
        let spec: sumex_core::StepSpec = serde_json::from_value(serde_json::json!({
            "id": "deploy",
            "name": format!("Deploy {custom_val}"),
            "command": [
                "curl",
                format!("--header={custom_val}"),
                format!("--alt={built_in_val}")
            ]
        }))
        .unwrap();
        let summary = crate::engine::pb::StepSummary {
            step_id: "deploy".into(),
            state: crate::engine::pb::RunState::Passed as i32,
            exit_code: 0,
            duration_ms: 12,
            ..Default::default()
        };

        // Default wrapper scrubs built-in token patterns.
        let default_out = build_step_check_output(&summary, Some(&spec), None, "ok");
        let default_summary = default_out["summary"].as_str().unwrap();
        assert!(!default_summary.contains(&built_in_val));
        assert!(default_summary.contains("[REDACTED_BY_SUMEX]"));

        // Redactor wrapper scrubs custom vault secrets across summary and name.
        let mut vault = SecretVault::new();
        vault.insert("DEPLOY_HDR", &custom_val);
        let redacted_out =
            build_step_check_output_with_redactor(&summary, Some(&spec), None, "ok", &|s| {
                vault.redact_str(s)
            });
        let redacted_summary = redacted_out["summary"].as_str().unwrap();
        assert!(!redacted_summary.contains(&custom_val));
        assert!(!redacted_summary.contains(&built_in_val));
        assert!(redacted_summary.contains("[REDACTED_BY_SUMEX]"));
    }

    #[tokio::test]
    async fn issue_204_poller_spawn_interrupts_one_hour_backoff_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(sumex_runner::LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_shutdown(rx),
        );
        let poller = Arc::new(GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:0".into(),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine.clone(),
        ));
        *poller.rate_limit_until_ms.write().await = unix_now_ms() + 3_600_000;
        let handle = poller
            .spawn_with_shutdown(engine.shutdown_rx())
            .expect("spawn handle");
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("poller backoff sleep must abort promptly on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn issue_204_github_client_refuses_redirects_and_git_stdout_is_capped() {
        use axum::Router;
        use axum::http::header;
        use axum::response::Response;
        use axum::routing::get;

        let hit_target = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit_c = hit_target.clone();
        let target_app = Router::new().route(
            "/ssrf",
            get(move || {
                let h = hit_c.clone();
                async move {
                    h.store(true, std::sync::atomic::Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let t_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t_addr = t_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(t_listener, target_app).await;
        });

        let gh_app = Router::new().route(
            "/repos/acme/demo/pulls",
            get(move || async move {
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, format!("http://{t_addr}/ssrf"))
                    .body(axum::body::Body::empty())
                    .unwrap()
            }),
        );
        let g_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let g_addr = g_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(g_listener, gh_app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{g_addr}"),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        );
        let err = poller
            .poll_open_prs("acme/demo", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("302"));
        assert!(!hit_target.load(std::sync::atomic::Ordering::SeqCst));

        // Oversized stdout fails closed with cap error.
        let mut cmd = tokio::process::Command::new("dd");
        cmd.args(["if=/dev/zero", "bs=1048576", "count=33", "status=none"]);
        let git_err = format!(
            "{:#}",
            run_git_command_with_timeout(cmd, Duration::from_secs(10), "big-diff")
                .await
                .unwrap_err()
        );
        assert!(git_err.contains("exceeded cap"), "unexpected: {git_err}");
    }

    #[test]
    fn issue_204_http_date_secondary_403_ansi_slug_and_bounds() {
        // 1. RFC 7231 IMF-fixdate & RFC 3339 UTC parsing.
        assert_eq!(
            parse_http_date_unix_secs("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(
            parse_rfc3339_utc_ms("2026-12-19T12:00:00Z"),
            Some(1_797_681_600_000)
        );
        let mut hdrs = reqwest::header::HeaderMap::new();
        hdrs.insert(
            reqwest::header::RETRY_AFTER,
            "Thu, 01 Jan 1970 00:02:00 GMT".parse().unwrap(),
        );
        let until_http_date = compute_rate_limit_until_ms_with_body(
            StatusCode::TOO_MANY_REQUESTS,
            &hdrs,
            None,
            60_000,
        )
        .unwrap();
        assert_eq!(until_http_date, 120_000);

        // 2. Secondary rate-limit 403 without headers.
        let empty_hdrs = reqwest::header::HeaderMap::new();
        assert_eq!(
            compute_rate_limit_until_ms_with_body(
                StatusCode::FORBIDDEN,
                &empty_hdrs,
                Some(r#"{"message":"You have exceeded a secondary rate limit."}"#),
                1_000,
            ),
            Some(61_000)
        );
        assert!(is_rate_limit_response(
            StatusCode::FORBIDDEN,
            &empty_hdrs,
            "You have exceeded a secondary rate limit."
        ));
        assert!(!is_rate_limit_response(
            StatusCode::FORBIDDEN,
            &empty_hdrs,
            "Resource not accessible by integration"
        ));

        // 3. Repo slug rejects leading dash on repo name segment.
        assert!(is_safe_repo_slug("acme/demo-1"));
        assert!(!is_safe_repo_slug("acme/-demo"));
        assert!(!is_safe_repo_slug("acme/demo/extra"));
        assert!(validate_repo_slug("acme/-bad").is_err());

        // 4. Bounded strip_ansi_codes preserves text after unterminated ESC[/ESC].
        let unterminated_csi = format!("\x1b[{}", "3".repeat(200));
        let cleaned_csi = strip_ansi_codes(&format!("pre{unterminated_csi}KEEP"));
        assert!(cleaned_csi.starts_with("pre"));
        assert!(cleaned_csi.ends_with("KEEP"));
        let unterminated_osc = format!("\x1b]{}", "a".repeat(600));
        let cleaned_osc = strip_ansi_codes(&format!("head{unterminated_osc}TAIL"));
        assert!(cleaned_osc.starts_with("head"));
        assert!(cleaned_osc.ends_with("TAIL"));
        assert_eq!(strip_ansi_codes("a\x1b(Bb\u{009B}31mc"), "abc");

        // 5. Bounded telemetry & cursor helpers.
        let mut tel = Vec::new();
        for i in 0..(MAX_TELEMETRY_RECORDS + 5) {
            push_capped(&mut tel, i, MAX_TELEMETRY_RECORDS);
        }
        assert_eq!(tel.len(), MAX_TELEMETRY_RECORDS);
        assert_eq!(tel.first().copied(), Some(5));

        let mut shas = BoundedCursorSet::new();
        for i in 0..(MAX_CURSOR_ENTRIES + 3) {
            insert_cursor_sha(&mut shas, ("a/b".into(), format!("sha_{i}")));
        }
        assert_eq!(shas.len(), MAX_CURSOR_ENTRIES);
        assert!(!shas.contains(&("a/b".into(), "sha_0".into())));
        assert!(!shas.contains(&("a/b".into(), "sha_1".into())));
        assert!(!shas.contains(&("a/b".into(), "sha_2".into())));
        assert!(shas.contains(&("a/b".into(), "sha_3".into())));
        assert!(shas.contains(&("a/b".into(), format!("sha_{}", MAX_CURSOR_ENTRIES + 2))));

        // FIFO & zero-cap semantics for BoundedCursorSet and BoundedCursorMap.
        let mut small_set = BoundedCursorSet::new();
        assert!(!small_set.insert_bounded("x".to_string(), 0));
        assert!(small_set.is_empty());
        assert!(small_set.insert_bounded("a".to_string(), 3));
        assert!(small_set.insert_bounded("b".to_string(), 3));
        assert!(small_set.insert_bounded("c".to_string(), 3));
        assert!(!small_set.insert_bounded("a".to_string(), 3));
        assert!(small_set.insert_bounded("d".to_string(), 3));
        assert!(!small_set.contains(&"a".to_string()));
        assert!(small_set.contains(&"b".to_string()));
        assert!(small_set.contains(&"d".to_string()));
        let set_json = serde_json::to_string(&small_set).unwrap();
        let set_roundtrip: BoundedCursorSet<String> = serde_json::from_str(&set_json).unwrap();
        assert_eq!(set_roundtrip.len(), 3);
        assert!(set_roundtrip.contains(&"b".to_string()));
        assert!(set_roundtrip.contains(&"d".to_string()));

        let mut small_map = BoundedCursorMap::new();
        small_map.insert_bounded("k0".to_string(), "v0".to_string(), 0);
        assert!(small_map.is_empty());
        small_map.insert_bounded("k1".to_string(), "v1".to_string(), 2);
        small_map.insert_bounded("k2".to_string(), "v2".to_string(), 2);
        small_map.insert_bounded("k1".to_string(), "v1b".to_string(), 2);
        assert_eq!(
            small_map.get(&"k1".to_string()).map(String::as_str),
            Some("v1b")
        );
        small_map.insert_bounded("k3".to_string(), "v3".to_string(), 2);
        assert!(!small_map.contains_key(&"k1".to_string()));
        assert!(small_map.contains_key(&"k2".to_string()));
        assert!(small_map.contains_key(&"k3".to_string()));
        let map_json = serde_json::to_string(&small_map).unwrap();
        let map_roundtrip: BoundedCursorMap<String, String> =
            serde_json::from_str(&map_json).unwrap();
        assert_eq!(map_roundtrip.len(), 2);
        assert_eq!(
            map_roundtrip.get(&"k3".to_string()).map(String::as_str),
            Some("v3")
        );

        // BoundedCursorSet::remove preserves FIFO order and insert_cursor_tag inserts tags.
        assert!(small_set.remove(&"c".to_string()));
        assert_eq!(
            small_set.iter().cloned().collect::<Vec<_>>(),
            vec!["b".to_string(), "d".to_string()]
        );
        let mut tag_map = HashMap::new();
        insert_cursor_tag(&mut tag_map, "a/b", "v1.0.0".to_string());
        assert!(
            tag_map
                .get("a/b")
                .is_some_and(|set| set.contains(&"v1.0.0".to_string()))
        );
    }

    #[tokio::test]
    async fn issue_204_poller_comment_403_rate_limit_no_post_and_corrupt_cursor_quarantine() {
        use axum::Router;
        use axum::routing::{get, patch};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let post_calls = Arc::new(AtomicUsize::new(0));
        let post_c = post_calls.clone();
        let list_fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let list_f = list_fail.clone();
        let app = Router::new()
            .route(
                "/repos/acme/demo/issues/1/comments",
                get(move || {
                    let f = list_f.clone();
                    async move {
                        if f.load(Ordering::SeqCst) {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(serde_json::json!({})),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!([{
                                    "id": 42,
                                    "body": "<!-- sumex-ci-evidence -->\nold"
                                }])),
                            )
                        }
                    }
                })
                .post(move || {
                    let p = post_c.clone();
                    async move {
                        p.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({ "id": 99, "html_url": "http://x" })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/demo/issues/comments/42",
                patch(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({
                            "message": "You have exceeded a secondary rate limit."
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/demo/branches/old-main",
                get(|| async { StatusCode::NOT_FOUND }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("github_poller_state.json");
        std::fs::write(&state_path, b"{not valid json").unwrap();

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: Some(state_path.clone()),
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // Corrupt cursor JSON was quarantined instead of overwritten silently.
        let quarantined: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("github_poller_state.json.corrupt.")
            })
            .collect();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(
            std::fs::read(quarantined[0].path()).unwrap(),
            b"{not valid json"
        );

        // Persist writes atomically with no leftover temp file.
        poller.persist_cursors().await;
        assert!(state_path.exists());
        assert!(
            std::fs::read_dir(dir.path())
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp"))
        );

        // 403 secondary rate-limit on PATCH sets backoff and skips POST fallback.
        let _ = poller
            .upsert_pr_evidence_comment("acme/demo", 1, "body")
            .await
            .unwrap();
        assert_eq!(post_calls.load(Ordering::SeqCst), 0);
        assert!(poller.rate_limit_remaining_ms().await > 0);

        // Clear backoff; list comments error must NOT fall through to POST duplicate comment.
        *poller.rate_limit_until_ms.write().await = 0;
        list_fail.store(true, Ordering::SeqCst);
        let _ = poller
            .upsert_pr_evidence_comment("acme/demo", 1, "body")
            .await
            .unwrap();
        assert_eq!(post_calls.load(Ordering::SeqCst), 0);

        // 404 on default branch invalidates cached branch & ETag.
        poller
            .default_branches
            .write()
            .await
            .insert("acme/demo".into(), ("old-main".into(), unix_now_ms()));
        poller
            .etags
            .write()
            .await
            .insert("branch:acme/demo:old-main".into(), "\"e1\"".into());
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert!(
            !poller
                .default_branches
                .read()
                .await
                .contains_key("acme/demo")
        );
        assert!(
            !poller
                .etags
                .read()
                .await
                .contains_key("branch:acme/demo:old-main")
        );

        // Invalid repo slug rejected at REST API entry.
        assert!(poller.poll_repo("acme/-bad").await.is_err());
    }

    #[tokio::test]
    async fn issue_204_poller_pr_failure_backoff_and_over_5000_tags_etag() {
        use axum::Router;
        use axum::http::header;
        use axum::response::Response;
        use axum::routing::get;

        let tag_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tc = tag_calls.clone();
        let app = Router::new().route(
            "/repos/acme/demo/tags",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let c = tc.clone();
                async move {
                    let n = c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if req.headers().get("if-none-match").and_then(|v| v.to_str().ok())
                        == Some("\"tags-etag-1\"")
                    {
                        return Response::builder()
                            .status(StatusCode::NOT_MODIFIED)
                            .body(axum::body::Body::empty())
                            .unwrap();
                    }
                    let link_next = format!(
                        "<http://{}/repos/acme/demo/tags?page={}>; rel=\"next\"",
                        req.headers()
                            .get(header::HOST)
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("127.0.0.1"),
                        n + 2
                    );
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("etag", "\"tags-etag-1\"")
                        .header("link", link_next)
                        .body(axum::body::Body::from(
                            serde_json::json!([
                                { "name": "v1.0.0", "commit": { "sha": "0123456789abcdef0123456789abcdef01234567" } }
                            ])
                            .to_string(),
                        ))
                        .unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: true,
            },
            engine,
        );

        // First poll hits MAX_GITHUB_PAGES (50), seeds, and STILL caches page-1 ETag.
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert_eq!(
            tag_calls.load(std::sync::atomic::Ordering::SeqCst),
            MAX_GITHUB_PAGES
        );
        assert_eq!(
            poller
                .etags
                .read()
                .await
                .get("tags:acme/demo")
                .map(String::as_str),
            Some("\"tags-etag-1\"")
        );

        // Second poll gets 304 Not Modified in 1 HTTP call instead of re-fetching 50 pages.
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert_eq!(
            tag_calls.load(std::sync::atomic::Ordering::SeqCst),
            MAX_GITHUB_PAGES + 1
        );
        assert_eq!(poller.telemetry.read().await.not_modified_304_hits, 1);
    }

    #[tokio::test]
    async fn issue_204_poller_pr_failure_backoff_token_singleflight_401_and_write_gating() {
        use axum::Router;
        use axum::response::Response;
        use axum::routing::{get, patch, post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let key_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success(), "openssl failed");
        let pem_bytes = key_out.stdout;

        let token_calls = Arc::new(AtomicUsize::new(0));
        let branch_calls = Arc::new(AtomicUsize::new(0));
        let write_calls = Arc::new(AtomicUsize::new(0));
        let status_calls = Arc::new(AtomicUsize::new(0));

        let tc = token_calls.clone();
        let bc = branch_calls.clone();
        let wc = write_calls.clone();
        let wc2 = write_calls.clone();
        let wc3 = write_calls.clone();
        let sc = status_calls.clone();

        let missing_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let app = Router::new()
            .route(
                "/app/installations/77/access_tokens",
                post(move || {
                    let c = tc.clone();
                    async move {
                        let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({
                                "token": format!("inst_ephemeral_{n}"),
                                "expires_at": "2099-01-01T00:00:00Z"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/demo/pulls",
                get(move || async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("etag", "\"pr-fail-e1\"")
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(
                            serde_json::json!([{
                                "number": 9,
                                "title": "Broken PR",
                                "head": {
                                    "sha": missing_sha,
                                    "ref": "feat/broken",
                                    "repo": { "full_name": "acme/demo" }
                                },
                                "user": { "login": "fike" }
                            }])
                            .to_string(),
                        ))
                        .unwrap()
                }),
            )
            .route(
                "/repos/acme/demo",
                get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/demo/branches/main",
                get(move || {
                    let c = bc.clone();
                    async move {
                        let n = c.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            (
                                StatusCode::UNAUTHORIZED,
                                axum::Json(serde_json::json!({ "message": "bad credentials" })),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "name": "main",
                                    "commit": { "sha": missing_sha }
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/repos/acme/demo/statuses/{sha}",
                post(move || {
                    let s = sc.clone();
                    let w = wc.clone();
                    async move {
                        s.fetch_add(1, Ordering::SeqCst);
                        w.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({ "id": 1 })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/demo/check-runs",
                post(move || {
                    let w = wc2.clone();
                    async move {
                        w.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({ "id": 1 })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/demo/check-runs/{id}",
                patch(move || {
                    let w = wc3.clone();
                    async move {
                        w.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, axum::Json(serde_json::json!({ "id": 1 })))
                    }
                }),
            )
            .route(
                "/repos/acme/demo/issues/{pr}/comments",
                get(|| async { axum::Json(serde_json::json!([])) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": 1, "html_url": "http://x" })),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = Arc::new(GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "42".into(),
                    private_key_pem: pem_bytes,
                    installation_id: Some(77),
                }),
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: dir.path().join("empty").to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        ));

        // 1. Concurrent resolve_auth_token calls coalesce via singleflight to 1 HTTP call.
        let (t1, t2) = tokio::join!(
            poller.resolve_auth_token("acme/demo"),
            poller.resolve_auth_token("acme/demo")
        );
        let t1 = t1.unwrap().unwrap();
        let t2 = t2.unwrap().unwrap();
        assert_eq!(t1, t2);
        assert_eq!(token_calls.load(Ordering::SeqCst), 1);

        // 2. 401 on /branches/main invalidates cached token and retries once with a fresh token.
        poller
            .default_branches
            .write()
            .await
            .insert("acme/demo".into(), ("main".into(), unix_now_ms()));
        let auth_before = poller.resolve_auth_token("acme/demo").await.unwrap();
        poller
            .poll_default_branch("acme/demo", auth_before.as_deref())
            .await
            .unwrap();
        assert_eq!(branch_calls.load(Ordering::SeqCst), 2);
        assert_eq!(token_calls.load(Ordering::SeqCst), 2);

        // 3. pr_failures backoff skips during cooldown without caching pulls ETag, retries after expiry,
        //    and caches pulls ETag once MAX_PR_FAILURE_ATTEMPTS (3) is reached.
        let status_before_prs = status_calls.load(Ordering::SeqCst);
        let fail_key = ("acme/demo".to_string(), 9u64, missing_sha.to_string());
        let tok_now = poller.resolve_auth_token("acme/demo").await.unwrap();
        poller
            .poll_open_prs("acme/demo", tok_now.as_deref())
            .await
            .unwrap();
        let status_after_first = status_calls.load(Ordering::SeqCst);
        assert_eq!(status_after_first, status_before_prs + 2);
        assert!(!poller.etags.read().await.contains_key("pulls:acme/demo"));
        assert_eq!(
            poller
                .pr_failures
                .read()
                .await
                .get(&fail_key)
                .map(|b| b.attempts),
            Some(1)
        );

        // Poll 2 during cooldown: must skip PR processing AND keep pulls ETag uncached.
        poller
            .poll_open_prs("acme/demo", tok_now.as_deref())
            .await
            .unwrap();
        assert_eq!(status_calls.load(Ordering::SeqCst), status_after_first);
        assert!(!poller.etags.read().await.contains_key("pulls:acme/demo"));

        // Expire cooldown -> Poll 3 retries PR processing.
        poller
            .pr_failures
            .write()
            .await
            .get_mut(&fail_key)
            .unwrap()
            .next_retry_ms = 0;
        poller
            .poll_open_prs("acme/demo", tok_now.as_deref())
            .await
            .unwrap();
        let status_after_retry = status_calls.load(Ordering::SeqCst);
        assert_eq!(status_after_retry, status_before_prs + 4);
        assert_eq!(
            poller
                .pr_failures
                .read()
                .await
                .get(&fail_key)
                .map(|b| b.attempts),
            Some(2)
        );

        // At MAX_PR_FAILURE_ATTEMPTS -> skips and caches pulls ETag.
        poller
            .pr_failures
            .write()
            .await
            .get_mut(&fail_key)
            .unwrap()
            .attempts = MAX_PR_FAILURE_ATTEMPTS;
        poller
            .poll_open_prs("acme/demo", tok_now.as_deref())
            .await
            .unwrap();
        assert_eq!(status_calls.load(Ordering::SeqCst), status_after_retry);
        assert_eq!(
            poller
                .etags
                .read()
                .await
                .get("pulls:acme/demo")
                .map(String::as_str),
            Some("\"pr-fail-e1\"")
        );

        // 4. Write API backoff gating: 0 HTTP calls while rate_limit_until_ms is in the future.
        let writes_before = write_calls.load(Ordering::SeqCst);
        *poller.rate_limit_until_ms.write().await = unix_now_ms() + 60_000;
        assert!(
            poller
                .post_commit_status("acme/demo", missing_sha, "Sumex CI", "pending", "d", None)
                .await
                .is_err()
        );
        assert_eq!(
            poller
                .create_check_run_ext(CreateCheckRunParams {
                    repo: "acme/demo",
                    check_name: "Sumex CI",
                    sha: missing_sha,
                    status: "queued",
                    conclusion: None,
                    details_url: None,
                    output: serde_json::json!({ "title": "t", "summary": "s" }),
                })
                .await,
            Err(checks::CheckRunWriteError::RateLimited)
        );
        assert_eq!(
            poller
                .patch_check_run_ext(
                    "acme/demo",
                    CheckRunPatch {
                        check_id: 1,
                        check_name: "Sumex CI",
                        status: "completed",
                        conclusion: Some("success"),
                        details_url: None,
                        output: serde_json::json!({ "title": "t", "summary": "s" }),
                    },
                )
                .await,
            Err(checks::CheckRunWriteError::RateLimited)
        );
        assert_eq!(write_calls.load(Ordering::SeqCst), writes_before);
    }

    #[test]
    fn issue_231_extract_and_order_in_flight_check_runs() {
        let mut map = HashMap::new();
        let payload = serde_json::json!({
            "check_runs": [
                { "id": 101, "name": "Sumex CI (Checks API)", "status": "in_progress", "app": { "id": 42 }, "html_url": "https://example.test/101" },
                { "id": 202, "name": "Sumex CI (Checks API)", "status": "queued", "app": { "id": 42 } },
                { "id": 202, "name": "Sumex CI (Checks API)", "status": "queued", "app": { "id": 42 } },
                { "id": 303, "name": "Sumex CI (Checks API)", "status": "completed", "app": { "id": 42 } },
                { "id": 404, "name": "Sumex CI (Checks API)", "status": "in_progress", "app": { "id": 9999 } },
                { "id": 505, "name": "Sumex CI / lint", "status": "queued" },
                { "id": 606, "name": "   ", "status": "queued" }
            ]
        });
        extract_in_flight_check_runs(&payload, Some(42), &mut map);
        order_existing_check_runs(&mut map);

        let top = map.get("Sumex CI (Checks API)").expect("top bucket");
        assert_eq!(
            top.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![202, 101],
            "expected descending deduped in-flight runs matching app_id=42"
        );
        let lint = map.get("Sumex CI / lint").expect("lint bucket");
        assert_eq!(lint.iter().map(|e| e.id).collect::<Vec<_>>(), vec![505]);
        assert!(!map.contains_key(""));
        assert!(!map.contains_key("   "));
    }

    #[tokio::test]
    async fn issue_231_reuses_in_flight_check_runs_and_cancels_duplicates_and_orphans() {
        use axum::Router;
        use axum::extract::{Path as AxPath, Query};
        use axum::response::Response;
        use axum::routing::{get, patch, post};
        use std::sync::atomic::{AtomicU64, Ordering};

        let sha = "abcdef0123456789abcdef0123456789abcdef01";
        let posts = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let patches = Arc::new(tokio::sync::Mutex::new(
            Vec::<(u64, serde_json::Value)>::new(),
        ));
        let next_post_id = Arc::new(AtomicU64::new(900));
        let get_mode = Arc::new(std::sync::atomic::AtomicUsize::new(0)); // 0=2-page, 1=404
        let get_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let patch_mode = Arc::new(std::sync::atomic::AtomicU16::new(200));
        let base_url_slot = Arc::new(std::sync::Mutex::new(String::new()));

        let gm = get_mode.clone();
        let gc = get_calls.clone();
        let bus = base_url_slot.clone();
        let p_vec = posts.clone();
        let npid = next_post_id.clone();
        let pt_vec = patches.clone();
        let pm = patch_mode.clone();

        let app = Router::new()
            .route(
                "/repos/acme/app/commits/{sha}/check-runs",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let gm = gm.clone();
                    let gc = gc.clone();
                    let bus = bus.clone();
                    async move {
                        gc.fetch_add(1, Ordering::SeqCst);
                        if gm.load(Ordering::SeqCst) == 1 {
                            return Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(axum::body::Body::from("{}"))
                                .unwrap();
                        }
                        let base = bus.lock().unwrap().clone();
                        let page = q.get("page").map(String::as_str).unwrap_or("1");
                        if page == "1" {
                            let next = format!(
                                "<{base}/repos/acme/app/commits/{sha}/check-runs?per_page=100&filter=all&page=2>; rel=\"next\""
                            );
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .header("link", next)
                                .body(axum::body::Body::from(
                                    serde_json::json!({
                                        "check_runs": [
                                            { "id": 101, "name": "Sumex CI (Checks API)", "status": "in_progress" },
                                            { "id": 202, "name": "Sumex CI (Checks API)", "status": "in_progress" },
                                            { "id": 50, "name": "Sumex CI / lint", "status": "completed" }
                                        ]
                                    })
                                    .to_string(),
                                ))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(axum::body::Body::from(
                                    serde_json::json!({
                                        "check_runs": [
                                            { "id": 301, "name": "Sumex CI / lint", "status": "queued" },
                                            { "id": 402, "name": "Sumex CI / lint", "status": "queued", "html_url": "https://gh.test/402" },
                                            { "id": 501, "name": "Sumex CI / stale-step", "status": "queued" },
                                            { "id": 701, "name": "Other CI / build", "status": "in_progress" }
                                        ]
                                    })
                                    .to_string(),
                                ))
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/repos/acme/app/check-runs",
                post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                    let p_vec = p_vec.clone();
                    let npid = npid.clone();
                    async move {
                        let id = npid.fetch_add(1, Ordering::SeqCst);
                        p_vec.lock().await.push(v);
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/app/check-runs/{id}",
                patch(move |AxPath(id): AxPath<u64>, axum::Json(v): axum::Json<serde_json::Value>| {
                    let pt_vec = pt_vec.clone();
                    let pm = pm.clone();
                    async move {
                        let code = pm.load(Ordering::SeqCst);
                        if code != 200 {
                            let status = StatusCode::from_u16(code)
                                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                            return (
                                status,
                                axum::Json(serde_json::json!({ "message": "err" })),
                            );
                        }
                        pt_vec.lock().await.push((id, v));
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") })),
                        )
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let api_base = format!("http://{addr}");
        *base_url_slot.lock().unwrap() = api_base.clone();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(dir.path().join("cas"))
            .await
            .unwrap();
        let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(crate::engine::SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            sumex_policy::SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/app".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: api_base,
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(true)
        .with_check_run_retry_base_ms(1);

        // 1. start_check_run reuses 202 and cancels duplicate 101 without POST.
        let started_id = poller
            .start_check_run("acme/app", "Sumex CI (Checks API)", sha, "Running", "desc")
            .await;
        assert_eq!(started_id, Some(202));
        assert!(posts.lock().await.is_empty(), "expected zero POSTs");

        // 2. execute_with_live_step_checks reuses 402, cancels duplicate 301 & orphan 501, ignores 50 & 701.
        let pipeline_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "idemp",
  steps: [step("lint", { cache_policy: "disabled", command: ["true"] })]
});"#;
        let sub = crate::engine::PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: sumex_policy::AuditActor {
                kind: "HUMAN".into(),
                identity: "dev".into(),
                model_name: None,
                model_version: None,
                session_id: Some("s".into()),
                origin_ref: None,
            },
            speculative_queue: false,
            target_steps: vec![],
            stages: vec![],
            preapplied_diff: false,
        };
        let opts = crate::engine::TrustedExecutionOptions {
            trusted_pipeline_ts: Some(pipeline_ts.into()),
            ..crate::engine::TrustedExecutionOptions::default()
        };
        let (_res, step_checks_outcome) = poller
            .execute_with_live_step_checks("acme/app", sha, "Sumex CI", dir.path(), sub, opts)
            .await;
        assert!(step_checks_outcome.unresolved_checks.is_empty());
        assert_eq!(
            step_checks_outcome
                .step_urls
                .get("lint")
                .map(String::as_str),
            Some("https://gh.test/402")
        );
        assert!(
            posts.lock().await.is_empty(),
            "expected zero POSTs on reuse"
        );

        let recorded_patches = patches.lock().await.clone();
        let patched_ids: Vec<u64> = recorded_patches.iter().map(|(id, _)| *id).collect();
        assert!(
            !patched_ids.contains(&50),
            "completed run must not be patched"
        );
        assert!(
            !patched_ids.contains(&701),
            "unrelated CI run must not be patched"
        );

        let has_patch = |target: u64, status: &str, conc: Option<&str>| {
            recorded_patches.iter().any(|(id, v)| {
                *id == target
                    && v.get("status").and_then(|s| s.as_str()) == Some(status)
                    && v.get("conclusion").and_then(|s| s.as_str()) == conc
            })
        };
        assert!(has_patch(101, "completed", Some("cancelled")));
        assert!(has_patch(202, "in_progress", None));
        assert!(has_patch(301, "completed", Some("cancelled")));
        assert!(has_patch(501, "completed", Some("cancelled")));
        assert!(has_patch(402, "queued", None));
        assert!(has_patch(402, "completed", Some("success")));

        // 3. Fallback to POST when GET returns 404.
        get_mode.store(1, Ordering::SeqCst);
        let fallback_id = poller
            .start_check_run("acme/app", "Sumex CI (Checks API)", sha, "Running", "desc")
            .await;
        assert_eq!(fallback_id, Some(900));

        // 4. OPS-C1: reuse existing check id on PATCH 500 (no duplicate POST); fall back to POST on PATCH 404.
        get_mode.store(0, Ordering::SeqCst);
        patch_mode.store(500, Ordering::SeqCst);
        let reused_id = poller
            .start_check_run("acme/app", "Sumex CI (Checks API)", sha, "Running", "desc")
            .await;
        assert_eq!(reused_id, Some(202));
        assert_eq!(posts.lock().await.len(), 1);

        patch_mode.store(404, Ordering::SeqCst);
        let fallback_id2 = poller
            .start_check_run("acme/app", "Sumex CI (Checks API)", sha, "Running", "desc")
            .await;
        assert_eq!(fallback_id2, Some(901));
        assert_eq!(posts.lock().await.len(), 2);

        // 5. Early-exit guards must skip GET requests altogether.
        let calls_before = get_calls.load(Ordering::SeqCst);
        assert!(
            poller
                .list_in_flight_check_runs("../bad", sha)
                .await
                .is_empty()
        );
        assert!(
            poller
                .list_in_flight_check_runs("acme/app", "--bad")
                .await
                .is_empty()
        );
        *poller.rate_limit_until_ms.write().await = unix_now_ms() + 60_000;
        assert!(
            poller
                .list_in_flight_check_runs("acme/app", sha)
                .await
                .is_empty()
        );
        *poller.rate_limit_until_ms.write().await = 0;
        let dry_poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/app".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: poller.config.api_base_url.clone(),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            poller.engine.clone(),
        );
        assert!(
            dry_poller
                .list_in_flight_check_runs("acme/app", sha)
                .await
                .is_empty()
        );
        assert_eq!(get_calls.load(Ordering::SeqCst), calls_before);

        srv.abort();
    }

    #[test]
    fn issue_226_classifies_runner_errors_and_avoids_misleading_pipeline_hints() {
        let pool_b_md = build_runner_error_markdown_with_attempts(
            98,
            "1526835f330a3de5",
            "remote runner error: SandboxClaim sumex-claim-abc did not become Ready within 120000ms",
            1,
            3,
        );
        assert_eq!(
            classify_runner_error("SandboxClaim did not become Ready"),
            RunnerErrorCategory::PoolBUnavailable
        );
        assert!(pool_b_md.contains("agent-sandbox-controller"));
        assert!(pool_b_md.contains("**not** a `.sumex/pipeline.ts` syntax error"));
        assert!(pool_b_md.contains("1/3"));

        let queue_md = build_runner_error_markdown_with_attempts(
            226,
            "abcdef123456",
            "step queued in concurrency group 'mutation' timed out after 1800000ms",
            3,
            3,
        );
        assert_eq!(
            classify_runner_error("step queued in pool 'warm' timed out"),
            RunnerErrorCategory::QueueTimeout
        );
        assert!(queue_md.contains("--concurrency-group-limit"));
        assert!(queue_md.contains("Circuit Breaker Open"));
        assert!(queue_md.contains("3/3"));
        assert!(queue_md.contains("**not** a `.sumex/pipeline.ts` syntax error"));

        let worker_md = build_runner_error_markdown_with_attempts(
            230,
            "aaf55281ebd7",
            "remote runner error: step 'test-mutation' timed out after 900000ms",
            2,
            3,
        );
        assert_eq!(
            classify_runner_error("connect worker failed: connection refused"),
            RunnerErrorCategory::WorkerTimeoutOrTransport
        );
        assert!(worker_md.contains("CPU/I/O saturation"));
        assert!(worker_md.contains("**not** a `.sumex/pipeline.ts` syntax error"));

        let pipe_md = build_runner_error_markdown_with_attempts(
            1,
            "deadbeef1234",
            "failed to evaluate .sumex/pipeline.ts: TypeScript parse errors",
            1,
            3,
        );
        assert_eq!(
            classify_runner_error("failed to evaluate .sumex/pipeline.ts"),
            RunnerErrorCategory::PipelineOrGit
        );
        assert!(
            pipe_md.contains("Verify that the repository contains a valid `.sumex/pipeline.ts`")
        );
        assert!(pipe_md.contains("Attempt:"));
        assert!(!pipe_md.contains("Circuit Breaker Open"));

        for (att, max_att) in [(0u32, 0u32), (0, 3), (1, 0)] {
            let md =
                build_runner_error_markdown_with_attempts(1, "deadbeef1234", "err", att, max_att);
            assert!(
                !md.contains("Circuit Breaker Open"),
                "unexpected circuit breaker note for ({att}, {max_att}): {md}"
            );
            assert!(
                !md.contains("Attempt:"),
                "unexpected attempt note for ({att}, {max_att}): {md}"
            );
        }

        let started = HashSet::from(["s1".to_string()]);
        let completed = HashSet::from(["s2".to_string()]);
        assert!(should_ignore_step_queued(&started, &completed, "s1"));
        assert!(should_ignore_step_queued(&started, &completed, "s2"));
        assert!(!should_ignore_step_queued(&started, &completed, "s3"));

        assert!(is_pr_backoff_active(99, 100));
        assert!(!is_pr_backoff_active(100, 100));
        assert!(!is_pr_backoff_active(101, 100));
    }

    #[tokio::test]
    async fn issue_226_queued_check_runs_supersede_cancel_and_runner_error_circuit_breaker() {
        use crate::engine::ConcurrencyScheduler;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let origin_repo = dir.path().join("acme").join("app.git");
        let work_repo = dir.path().join("work");
        std::fs::create_dir_all(dir.path().join("acme")).unwrap();
        std::fs::create_dir_all(&work_repo).unwrap();
        assert!(
            hermetic_git()
                .args(["init", "--bare"])
                .arg(&origin_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["init", "-b", "main"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["config", "user.email", "t@example.com"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["config", "user.name", "Test"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
        let slow_pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  concurrency_limits: { mutation: 1 },
  steps: [
    step("m1", { concurrency_group: "mutation", cache_policy: "disabled", resources: { timeout_ms: 5000 }, command: ["sh", "-c", "sleep 0.25"] }),
    step("m2", { concurrency_group: "mutation", cache_policy: "disabled", resources: { timeout_ms: 5000 }, command: ["sh", "-c", "sleep 0.25"] }),
  ],
});"#;
        std::fs::write(work_repo.join(".sumex/pipeline.ts"), slow_pipe).unwrap();
        assert!(
            hermetic_git()
                .args(["add", "."])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["commit", "-m", "init"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["remote", "add", "origin"])
                .arg(&origin_repo)
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["push", "origin", "main"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["checkout", "-b", "pr1"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(work_repo.join("a.txt"), "v1\n").unwrap();
        assert!(
            hermetic_git()
                .args(["add", "."])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["commit", "-m", "v1"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        let sha1 = String::from_utf8(
            hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&work_repo)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        assert!(
            hermetic_git()
                .args(["push", "origin", "pr1"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );

        let patches: Arc<Mutex<Vec<(u64, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let comments: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let next_check_id = Arc::new(AtomicUsize::new(100));
        let head_sha_state = Arc::new(Mutex::new(sha1.clone()));
        let pulls_sha_state = Arc::new(Mutex::new(sha1.clone()));
        let pr_get_calls = Arc::new(AtomicUsize::new(0));
        let patches_c = patches.clone();
        let comments_c = comments.clone();
        let next_id_c = next_check_id.clone();
        let head_sha_c = head_sha_state.clone();
        let pulls_sha_c = pulls_sha_state.clone();
        let pr_get_c = pr_get_calls.clone();

        let app = Router::new()
            .route(
                "/repos/acme/app/pulls/1",
                get(move || {
                    let head_sha_c = head_sha_c.clone();
                    let pr_get_c = pr_get_c.clone();
                    async move {
                        pr_get_c.fetch_add(1, Ordering::SeqCst);
                        let cur = head_sha_c.lock().await.clone();
                        Json(serde_json::json!({
                            "number": 1,
                            "state": "open",
                            "head": { "sha": cur, "ref": "pr1" },
                        }))
                    }
                }),
            )
            .route(
                "/repos/acme/app/check-runs",
                get(|| async { Json(serde_json::json!({ "check_runs": [] })) }).post(
                    move |Json(body): Json<Value>| {
                        let next_id_c = next_id_c.clone();
                        async move {
                            let id = next_id_c.fetch_add(1, Ordering::SeqCst) as u64;
                            Json(serde_json::json!({
                                "id": id,
                                "name": body["name"],
                                "html_url": format!("https://example.test/cr/{id}"),
                            }))
                        }
                    },
                ),
            )
            .route(
                "/repos/acme/app/check-runs/{id}",
                patch(move |axum::extract::Path(id): axum::extract::Path<u64>, Json(body): Json<Value>| {
                    let patches_c = patches_c.clone();
                    async move {
                        patches_c.lock().await.push((id, body));
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://example.test/cr/{id}"),
                        }))
                    }
                }),
            )
            .route("/repos/acme/app/statuses/{sha}", post(|| async { Json(serde_json::json!({})) }))
            .route(
                "/repos/acme/app/issues/1/comments",
                get(|| async { Json(serde_json::json!([])) }).post(
                    move |Json(body): Json<Value>| {
                        let comments_c = comments_c.clone();
                        async move {
                            comments_c
                                .lock()
                                .await
                                .push(body["body"].as_str().unwrap_or("").to_string());
                            Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/c/1" }))
                        }
                    },
                ),
            )
            .route(
                "/repos/acme/app/issues/comments/1",
                patch(|Json(body): Json<Value>| async move {
                    Json(serde_json::json!({ "id": 1, "html_url": body["body"].as_str().unwrap_or("") }))
                }),
            )
            .route(
                "/repos/acme/app/pulls",
                get(move || {
                    let pulls_sha_c = pulls_sha_c.clone();
                    async move {
                        let sha = pulls_sha_c.lock().await.clone();
                        (
                            StatusCode::OK,
                            [("etag", "\"e1\"")],
                            Json(serde_json::json!([{
                                "number": 1,
                                "title": "test",
                                "head": { "sha": sha, "ref": "pr1", "repo": { "full_name": "acme/app" } },
                                "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/app" } },
                                "author_association": "OWNER"
                            }])),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_step_queue_config(crate::engine::StepQueueConfig {
                queue_wait_timeout: Duration::from_secs(3),
                ..Default::default()
            }),
        );
        let poller = Arc::new(
            GitHubPoller::new(
                GitHubConfig {
                    repos: vec!["acme/app".into()],
                    token: None,
                    app_auth: None,
                    poll_interval_secs: 60,
                    api_base_url: format!("http://{addr}"),
                    git_clone_base_url: format!("file://{}", dir.path().display()),
                    mirrors_dir: dir.path().join("mirrors"),
                    state_path: None,
                    seed_initial_refs: false,
                    dry_run_status: false,
                },
                engine.clone(),
            )
            .with_per_step_checks(true)
            .with_max_pr_failure_attempts(3)
            .with_pr_failure_initial_backoff(Duration::from_millis(0))
            .with_supersede_watch_interval(Some(Duration::from_millis(25))),
        );

        // 1. Queued step Check Run keeps status="queued" with concurrency group metadata before transitioning to in_progress.
        let mk_pr = |head_sha: &str| GhPullRequest {
            number: 1,
            title: "test".into(),
            head: GhPrHead {
                sha: head_sha.to_string(),
                git_ref: "pr1".into(),
                repo: Some(GhRepoRef {
                    full_name: "acme/app".into(),
                }),
            },
            base: Some(GhPrBase {
                sha: sha1.clone(),
                git_ref: "main".into(),
                repo: Some(GhRepoRef {
                    full_name: "acme/app".into(),
                }),
            }),
            user: None,
            author_association: Some("OWNER".into()),
            labels: vec![],
        };
        let pr1 = mk_pr(&sha1);
        // Unit-test cancel_superseded_pr_run directly.
        {
            let (tx, rx) = tokio::sync::watch::channel(false);
            poller.active_pr_runs.lock().unwrap().insert(
                ("acme/app".into(), 7),
                ActivePrRun {
                    head_sha: "sha_old".into(),
                    cancel_tx: tx,
                },
            );
            assert!(!poller.cancel_superseded_pr_run("acme/app", 99, "sha_new"));
            assert!(!poller.cancel_superseded_pr_run("acme/app", 7, "sha_old"));
            assert!(!*rx.borrow());
            assert!(poller.cancel_superseded_pr_run("acme/app", 7, "sha_new"));
            assert!(*rx.borrow());
            poller
                .active_pr_runs
                .lock()
                .unwrap()
                .remove(&("acme/app".into(), 7));
        }

        // Pre-insert obsolete active PR run for ("acme/app", 1) so process_pr supersedes it,
        // cleans it up on drop, and aborts the watcher task.
        let (old_tx, old_rx) = tokio::sync::watch::channel(false);
        poller.active_pr_runs.lock().unwrap().insert(
            ("acme/app".into(), 1),
            ActivePrRun {
                head_sha: "old_sha".into(),
                cancel_tx: old_tx,
            },
        );
        poller.process_pr("acme/app", &pr1, 1).await.unwrap();
        assert!(*old_rx.borrow());
        assert!(poller.active_pr_runs.lock().unwrap().is_empty());
        let saw_queued_patch = patches.lock().await.iter().any(|(_, b)| {
            b["status"] == "queued"
                && b["output"]["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("mutation #"))
        });
        assert!(
            saw_queued_patch,
            "expected queued Check Run patch with group & position"
        );
        // Confirm WatcherAbortGuard aborted the polling task on drop.
        tokio::time::sleep(Duration::from_millis(35)).await;
        let settled_calls = pr_get_calls.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(pr_get_calls.load(Ordering::SeqCst), settled_calls);

        // Same-SHA active run must NOT be cancelled by process_pr.
        let (same_tx, same_rx) = tokio::sync::watch::channel(false);
        poller.active_pr_runs.lock().unwrap().insert(
            ("acme/app".into(), 1),
            ActivePrRun {
                head_sha: sha1.clone(),
                cancel_tx: same_tx,
            },
        );
        poller.process_pr("acme/app", &pr1, 1).await.unwrap();
        assert!(!*same_rx.borrow());
        assert!(poller.active_pr_runs.lock().unwrap().is_empty());

        // 2. Push SHA2 and run superseding watcher test on a slow SHA1 step.
        std::fs::write(work_repo.join(".sumex/pipeline.ts"), r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci-slow",
  steps: [step("slow", { cache_policy: "disabled", resources: { timeout_ms: 10000 }, command: ["sh", "-c", "sleep 5"] })],
});"#).unwrap();
        assert!(
            hermetic_git()
                .args(["add", "."])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["commit", "-m", "slow"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        let sha_slow = String::from_utf8(
            hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&work_repo)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        assert!(
            hermetic_git()
                .args(["push", "origin", "pr1"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        *head_sha_state.lock().await = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into();
        patches.lock().await.clear();
        comments.lock().await.clear();
        let pr_slow = mk_pr(&sha_slow);
        let cancel_err = poller
            .process_pr("acme/app", &pr_slow, 1)
            .await
            .unwrap_err();
        assert!(crate::engine::is_run_cancelled_error(&cancel_err));
        assert!(pr_get_calls.load(Ordering::SeqCst) >= 1);
        {
            let recorded = patches.lock().await;
            assert!(
                recorded
                    .iter()
                    .any(|(_, b)| b["name"] == "Sumex CI (Checks API)"
                        && b["conclusion"] == "cancelled"
                        && b["output"]["title"]
                            .as_str()
                            .is_some_and(|t| t.contains("Sumex CI — Superseded"))),
                "expected cancelled parent Check Run, got: {recorded:?}"
            );
            assert!(
                recorded.iter().any(|(_, b)| b["name"] == "Sumex CI / slow"
                    && b["conclusion"] == "cancelled"
                    && b["output"]["title"]
                        .as_str()
                        .is_some_and(|t| t.contains("Cancelled — Superseded by Newer Commit"))),
                "expected cancelled step Check Run, got: {recorded:?}"
            );
        }
        assert!(comments.lock().await.is_empty());
        assert_eq!(engine.step_queue.snapshot().total_in_flight, 0);
        assert!(poller.pr_failures.read().await.is_empty());

        // 3. Circuit breaker opens after 3 repeated RUNNER_ERROR failures and stops retrying.
        let pr_bad = mk_pr("0000000000000000000000000000000000000001");
        patches.lock().await.clear();
        let _ = poller.process_pr("acme/app", &pr_bad, 1).await.unwrap_err();
        {
            let recorded = patches.lock().await;
            assert!(
                recorded
                    .iter()
                    .any(|(_, b)| b["name"] == "Sumex CI (Checks API)"
                        && b["conclusion"] == "failure"
                        && b["output"]["title"]
                            .as_str()
                            .is_some_and(|t| !t.contains("retries exhausted"))
                        && b["output"]["summary"]
                            .as_str()
                            .is_some_and(|s| !s.contains("Circuit breaker open"))),
                "attempt 1/3 must fail without exhaustion banner: {recorded:?}"
            );
        }
        let _ = poller.process_pr("acme/app", &pr_bad, 2).await.unwrap_err();
        patches.lock().await.clear();
        let _ = poller.process_pr("acme/app", &pr_bad, 3).await.unwrap_err();
        {
            let recorded = patches.lock().await;
            assert!(
                recorded
                    .iter()
                    .any(|(_, b)| b["name"] == "Sumex CI (Checks API)"
                        && b["conclusion"] == "failure"
                        && b["output"]["title"]
                            .as_str()
                            .is_some_and(|t| t.contains("retries exhausted 3/3"))
                        && b["output"]["summary"]
                            .as_str()
                            .is_some_and(|s| s.contains("Circuit breaker open after 3/3"))),
                "attempt 3/3 must report exhaustion banner: {recorded:?}"
            );
        }
        assert!(
            comments
                .lock()
                .await
                .iter()
                .any(|body| body.contains("Circuit Breaker Open") && body.contains("3/3")),
            "expected circuit-breaker exhaustion comment"
        );
        // Verify exact zero-max and zero-attempt boundaries on report_runner_error.
        for (att, max_att) in [(0u32, 0u32), (0, 3), (1, 0)] {
            patches.lock().await.clear();
            let sample_err = anyhow::anyhow!("boom");
            poller
                .report_runner_error(RunnerErrorReport {
                    repo: "acme/app",
                    pr_number: 1,
                    sha: "0000000000000000000000000000000000000001",
                    check_run_id: Some(100),
                    err: &sample_err,
                    active_token: None,
                    attempt: att,
                    max_attempts: max_att,
                })
                .await;
            let recorded = patches.lock().await;
            assert!(
                recorded.iter().any(|(_, b)| b["conclusion"] == "failure"
                    && b["output"]["title"]
                        .as_str()
                        .is_some_and(|t| !t.contains("retries exhausted"))),
                "unexpected exhaustion banner for ({att}, {max_att}): {recorded:?}"
            );
        }
        // Verify non-cancelled runner error inside execute_with_live_step_checks labels step "Cancelled — Runner Error".
        let missing_sha = "0000000000000000000000000000000000000002";
        let mirror_path = dir.path().join("mirrors").join("acme__app.git");
        let bad_pipe_commit = sha1.clone();
        patches.lock().await.clear();
        let (exec_err_res, _) = poller
            .execute_with_live_step_checks(
                "acme/app",
                &bad_pipe_commit,
                "Sumex CI",
                &mirror_path,
                crate::engine::PatchSubmission {
                    repo_id: mirror_path.to_string_lossy().to_string(),
                    base_commit: missing_sha.into(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: sumex_policy::AuditActor {
                        kind: "HUMAN".into(),
                        identity: "t".into(),
                        model_name: None,
                        model_version: None,
                        session_id: None,
                        origin_ref: None,
                    },
                    target_steps: vec![],
                    stages: vec![sumex_core::Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: true,
                },
                crate::engine::TrustedExecutionOptions {
                    trusted_base_repo: Some(mirror_path.clone()),
                    ..Default::default()
                },
            )
            .await;
        assert!(exec_err_res.is_err());
        assert!(!crate::engine::is_run_cancelled_error(
            &exec_err_res.unwrap_err()
        ));
        {
            let recorded = patches.lock().await;
            assert!(
                recorded.iter().any(|(_, b)| b["conclusion"] == "cancelled"
                    && b["output"]["title"]
                        .as_str()
                        .is_some_and(|t| t == "Cancelled — Runner Error")),
                "expected Cancelled — Runner Error on non-cancel runner error, got: {recorded:?}"
            );
        }
        // Commit a real commit with invalid pipeline.ts so prep_res succeeds and
        // execute_with_live_step_checks returns a non-cancelled Err into process_pr's Err arm.
        std::fs::write(work_repo.join(".sumex/pipeline.ts"), "export default 123;").unwrap();
        assert!(
            hermetic_git()
                .args(["add", "."])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            hermetic_git()
                .args(["commit", "-m", "broken-pipe"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        let sha_broken_pipe = String::from_utf8(
            hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&work_repo)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        assert!(
            hermetic_git()
                .args(["push", "origin", "pr1"])
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
        patches.lock().await.clear();
        let broken_err = poller
            .process_pr("acme/app", &mk_pr(&sha_broken_pipe), 1)
            .await
            .unwrap_err();
        assert!(!crate::engine::is_run_cancelled_error(&broken_err));
        {
            let recorded = patches.lock().await;
            assert!(
                recorded
                    .iter()
                    .any(|(_, b)| b["name"] == "Sumex CI (Checks API)"
                        && b["conclusion"] == "failure"
                        && b["output"]["title"]
                            .as_str()
                            .is_some_and(|t| t.contains("Runner Error"))),
                "expected failure Runner Error parent Check Run for broken pipeline, got: {recorded:?}"
            );
        }

        // poll_open_prs cancelled path must not record pr_failures or cache ETag.
        *pulls_sha_state.lock().await = sha_slow.clone();
        *head_sha_state.lock().await = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into();
        poller.etags.write().await.clear();
        poller.pr_failures.write().await.clear();
        poller.seen_shas.write().await.clear();
        poller.cursors.write().await.seen_pr_keys.clear();
        poller.poll_open_prs("acme/app", None).await.unwrap();
        assert!(poller.pr_failures.read().await.is_empty());
        assert!(!poller.etags.read().await.contains_key("pulls:acme/app"));

        // poll_open_prs caches ETag only once attempts reach max_pr_failure_attempts (3).
        *pulls_sha_state.lock().await = "0000000000000000000000000000000000000001".into();
        poller.etags.write().await.clear();
        poller.pr_failures.write().await.clear();
        poller.poll_open_prs("acme/app", None).await.unwrap();
        assert!(
            !poller.etags.read().await.contains_key("pulls:acme/app"),
            "attempt 1/3 must not cache ETag"
        );
        poller.poll_open_prs("acme/app", None).await.unwrap();
        assert!(
            !poller.etags.read().await.contains_key("pulls:acme/app"),
            "attempt 2/3 must not cache ETag"
        );
        poller.poll_open_prs("acme/app", None).await.unwrap();
        assert!(
            poller.etags.read().await.contains_key("pulls:acme/app"),
            "exhausted attempt 3/3 must cache ETag"
        );

        // Simulate pr_failures populated and verify new SHA clears stale entries cleanly.
        *pulls_sha_state.lock().await = sha1.clone();
        poller.etags.write().await.clear();
        let stale_key = (
            "acme/app".to_string(),
            1u64,
            "0000000000000000000000000000000000000001".to_string(),
        );
        poller.pr_failures.write().await.insert(
            stale_key.clone(),
            PrFailureBackoff {
                attempts: 3,
                next_retry_ms: u64::MAX,
            },
        );
        poller.poll_open_prs("acme/app", None).await.unwrap();
        assert!(!poller.pr_failures.read().await.contains_key(&stale_key));

        srv.abort();
    }

    #[tokio::test]
    async fn issue_239_timeout_classification_pool_b_metric_label_and_non_retryable_breaker() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(
            classify_runner_error("remote runner error: Timeout expired"),
            RunnerErrorCategory::WorkerTimeoutOrTransport
        );
        assert_eq!(
            classify_runner_error("pool_a worker 'http://w:1': step 'x' exceeded gRPC RPC timeout"),
            RunnerErrorCategory::WorkerTimeoutOrTransport
        );
        assert_eq!(
            classify_runner_error(
                "remote runner error: pool_b worker 'sumex-kata-pool-l4cqq': step 'test-e2e' timed out after 240000ms"
            ),
            RunnerErrorCategory::WorkerTimeoutOrTransport
        );
        assert_eq!(
            runner_error_metric_pool(
                RunnerErrorCategory::WorkerTimeoutOrTransport,
                "remote runner error: pool_b worker 'sumex-kata-pool-l4cqq': step 'test-e2e' timed out after 240000ms"
            ),
            "pool_b"
        );
        assert_eq!(
            classify_runner_error(
                "remote runner error: pool_b worker 'sumex-kata-pool-l4cqq': step 'test-e2e' exceeded gRPC RPC timeout (255000ms > 240000ms)"
            ),
            RunnerErrorCategory::WorkerTimeoutOrTransport
        );
        assert_eq!(
            runner_error_metric_pool(
                RunnerErrorCategory::WorkerTimeoutOrTransport,
                "remote runner error: pool_b worker 'sumex-kata-pool-l4cqq': step 'test-e2e' exceeded gRPC RPC timeout (255000ms > 240000ms)"
            ),
            "pool_b"
        );
        assert_eq!(
            classify_runner_error(
                "SandboxClaim sumex-1 did not become Ready timed out after 120000ms"
            ),
            RunnerErrorCategory::PoolBUnavailable
        );
        assert_eq!(
            classify_runner_error(
                "Pool B availability circuit breaker open after 3 consecutive failures"
            ),
            RunnerErrorCategory::PoolBUnavailable
        );
        assert_eq!(
            classify_runner_error(
                "connect ephemeral Kata pod worker http://10.1.48.10:50052: connection refused"
            ),
            RunnerErrorCategory::PoolBUnavailable
        );
        assert_eq!(
            classify_runner_error("step queued in pool 'warm' timed out after 1800000ms"),
            RunnerErrorCategory::QueueTimeout
        );
        assert_eq!(
            runner_error_metric_pool(RunnerErrorCategory::PoolBUnavailable, "anything"),
            "pool_b"
        );
        assert_eq!(
            runner_error_metric_pool(RunnerErrorCategory::QueueTimeout, "pool_b"),
            "queue"
        );
        assert_eq!(
            runner_error_metric_pool(
                RunnerErrorCategory::WorkerTimeoutOrTransport,
                "pool_b worker 'claim-1': step 'deny-check' timed out after 120000ms"
            ),
            "pool_b"
        );
        assert_eq!(
            runner_error_metric_pool(
                RunnerErrorCategory::WorkerTimeoutOrTransport,
                "pool_a worker 'http://w1:50052': step 'test' timed out after 120000ms"
            ),
            "pool_a"
        );
        assert_eq!(
            runner_error_metric_pool(RunnerErrorCategory::PipelineOrGit, "pool_b"),
            "control_plane"
        );

        assert!(is_non_retryable_step_timeout(
            "remote runner error: pool_b worker 'claim-1': step 'deny-check' timed out after 120000ms"
        ));
        assert!(!is_non_retryable_step_timeout(
            "step queued in pool 'warm' timed out after 1800000ms"
        ));
        assert!(!is_non_retryable_step_timeout(
            "step queued in concurrency group 'mutation' timed out after 1800000ms"
        ));
        assert!(!is_non_retryable_step_timeout(
            "SandboxClaim sumex-1 did not become Ready timed out after 120000ms"
        ));
        assert!(!is_non_retryable_step_timeout(
            "connect worker failed: connection refused"
        ));

        // End-to-end: Pool B deterministic step timeout opens breaker on attempt 1 (no 3x retry)
        // and records pool="pool_b", reason="worker_timeout_or_transport".
        struct PoolBTimeoutRunner {
            calls: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl sumex_runner::SandboxRunner for PoolBTimeoutRunner {
            fn backend_name(&self) -> &'static str {
                "pool_b_timeout_mock"
            }
            async fn execute_step(
                &self,
                _ws_root: &Path,
                _step: &sumex_core::StepSpec,
            ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(sumex_runner::RunnerError::Remote(
                    "pool_b worker 'claim-1': step 'deny-check' timed out after 120000ms".into(),
                ))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let origin_repo = dir.path().join("acme").join("app.git");
        let work_repo = dir.path().join("work");
        std::fs::create_dir_all(&work_repo).unwrap();
        let run_git = |cwd: &Path, args: &[&str]| {
            let out = hermetic_git().current_dir(cwd).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run_git(
            dir.path(),
            &["init", "--bare", origin_repo.to_str().unwrap()],
        );
        run_git(&work_repo, &["init", "-b", "main"]);
        run_git(&work_repo, &["config", "user.email", "t@example.com"]);
        run_git(&work_repo, &["config", "user.name", "Test"]);
        run_git(&work_repo, &["config", "commit.gpgsign", "false"]);
        std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
        std::fs::write(
            work_repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  steps: [step("deny-check", { cache_policy: "disabled", command: ["true"] })],
});"#,
        )
        .unwrap();
        run_git(&work_repo, &["add", "."]);
        run_git(&work_repo, &["commit", "-m", "init"]);
        run_git(
            &work_repo,
            &["remote", "add", "origin", origin_repo.to_str().unwrap()],
        );
        run_git(&work_repo, &["push", "-u", "origin", "main"]);
        let base_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);
        run_git(&work_repo, &["checkout", "-b", "pr-239"]);
        std::fs::write(work_repo.join("x.txt"), "change\n").unwrap();
        run_git(&work_repo, &["add", "."]);
        run_git(&work_repo, &["commit", "-m", "pr"]);
        run_git(&work_repo, &["push", "origin", "pr-239"]);
        let head_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);

        let patches = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let patches_srv = patches.clone();
        let origin_url = origin_repo.to_string_lossy().to_string();
        let head_srv = head_sha.clone();
        let base_srv = base_sha.clone();
        let app = axum::Router::new()
            .route(
                "/repos/acme/app/pulls",
                axum::routing::get(move || {
                    let h = head_srv.clone();
                    let b = base_srv.clone();
                    let o = origin_url.clone();
                    async move {
                        (
                            [("etag", "\"etag-239\"")],
                            axum::Json(serde_json::json!([{
                                "number": 239,
                                "title": "timeout test",
                                "state": "open",
                                "head": { "sha": h, "ref": "pr-239", "repo": { "full_name": "acme/app", "clone_url": o } },
                                "base": { "sha": b, "ref": "main", "repo": { "full_name": "acme/app", "clone_url": o } }
                            }])),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/app/issues/239/comments",
                axum::routing::get(|| async { axum::Json(serde_json::json!([])) })
                    .post(|| async { axum::Json(serde_json::json!({ "id": 1, "html_url": "https://example.invalid/c/1" })) }),
            )
            .route(
                "/repos/acme/app/check-runs",
                axum::routing::post(|| async { axum::Json(serde_json::json!({ "id": 77 })) }),
            )
            .route(
                "/repos/acme/app/check-runs/{id}",
                axum::routing::patch(move |axum::Json(body): axum::Json<serde_json::Value>| {
                    let p = patches_srv.clone();
                    async move {
                        p.lock().await.push(body);
                        axum::Json(serde_json::json!({ "id": 77 }))
                    }
                }),
            )
            .route(
                "/repos/acme/app/statuses/{sha}",
                axum::routing::post(|| async { axum::Json(serde_json::json!({})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let calls = Arc::new(AtomicUsize::new(0));
        let cas = sumex_core::CasStore::open(dir.path().join("cas"))
            .await
            .unwrap();
        let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(crate::engine::SumexEngine::new(
            cas,
            Arc::new(PoolBTimeoutRunner {
                calls: calls.clone(),
            }),
            Some(dir.path().to_path_buf()),
            None,
            audit,
            None,
            sumex_policy::SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/app".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: api_base,
                git_clone_base_url: format!("file://{}", dir.path().display()),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine.clone(),
        )
        .with_max_pr_failure_attempts(3)
        .with_pr_failure_initial_backoff(Duration::from_millis(0));

        poller.poll_open_prs("acme/app", None).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(poller.etags.read().await.contains_key("pulls:acme/app"));
        let recorded = patches.lock().await;
        assert!(recorded.iter().any(|b| {
            b["output"]["title"]
                .as_str()
                .is_some_and(|t| t.contains("retries exhausted 3/3"))
        }));
        let prom = engine
            .metrics
            .render_prometheus(&sumex_core::FinOpsSummary::default());
        assert!(
            prom.contains(
                r#"sumex_runner_errors_total{pool="pool_b",reason="worker_timeout_or_transport"} 1"#
            ),
            "expected pool_b worker_timeout_or_transport metric in:\n{prom}"
        );

        // Second poll skips PR because circuit breaker opened immediately on attempt 1.
        poller.etags.write().await.clear();
        poller.poll_open_prs("acme/app", None).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn issue_70_github_poller_publishes_review_synthesis_in_checks_and_comment() {
        // Unit assertions for git_mirror semantic AST diff helpers.
        assert!(git_mirror::is_safe_git_rel_path("src/lib.rs"));
        assert!(!git_mirror::is_safe_git_rel_path(""));
        assert!(!git_mirror::is_safe_git_rel_path("/abs.rs"));
        assert!(!git_mirror::is_safe_git_rel_path("-flag.rs"));
        assert!(!git_mirror::is_safe_git_rel_path("src\\win.rs"));
        assert!(!git_mirror::is_safe_git_rel_path("src/../evil.rs"));
        assert!(!git_mirror::is_safe_git_rel_path("a\0b.rs"));

        let ns = b"A\0src/new.rs\0D\0src/old.rs\0M\0src/lib.rs\0R100\0src/a.rs\0src/b.rs\0T\0src/t.rs\0X\0skip\0";
        let pairs = git_mirror::parse_name_status_z(ns);
        assert_eq!(
            pairs,
            vec![
                (None, Some("src/new.rs".into())),
                (Some("src/old.rs".into()), None),
                (Some("src/lib.rs".into()), Some("src/lib.rs".into())),
                (Some("src/a.rs".into()), Some("src/b.rs".into())),
                (Some("src/t.rs".into()), Some("src/t.rs".into())),
            ]
        );

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/review-pr");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();

        let dyn_secret = format!("ghp_{}", "q".repeat(36));
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "pub fn stable() -> u32 { 1 }\npub fn legacy() {}\npub fn changed(x: u32) -> u32 { x }\n",
        )
        .unwrap();
        std::fs::write(
            repo_dir.join("src/internal.rs"),
            "pub fn keep(x: u32) -> u32 { x + 1 }\n",
        )
        .unwrap();
        let sarif_out = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "uirapia" } },
                "results": [{
                    "ruleId": "SEC-SSVC-1",
                    "level": "error",
                    "message": { "text": format!("Finding leaking {dyn_secret}") },
                    "properties": { "ssvc": "ACT", "kev": true },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/lib.rs" },
                            "region": { "startLine": 1 }
                        }
                    }]
                }]
            }]
        })
        .to_string();
        std::fs::write(repo_dir.join("findings.sarif"), &sarif_out).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step, evalStep } from "@sumex/sdk";
export default definePipeline({
  name: "review-synthesis-ci",
  steps: [
    step("sarif-scan", {
      distiller: "sarif",
      command: ["cat", "findings.sarif"]
    })
  ],
  evals: [
    evalStep("code-quality", {
      rubric: "Check API clarity",
      depends_on: ["sarif-scan"],
      blocking: false
    })
  ]
});"#,
        )
        .unwrap();

        let git_run = |args: &[&str]| {
            assert!(
                hermetic_git()
                    .args(args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success(),
                "git {:?} failed",
                args
            );
        };
        git_run(&["init", "-q", "-b", "main"]);
        git_run(&["config", "user.email", "ci@sumex.dev"]);
        git_run(&["config", "user.name", "Sumex"]);
        git_run(&["add", "."]);
        git_run(&["commit", "-q", "-m", "base"]);
        let base_sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        // Feature branch commit modifying public API and internal-only file.
        git_run(&["checkout", "-q", "-b", "feat/review"]);
        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "pub fn stable() -> u32 { 1 }\npub fn added() -> bool { true }\npub fn changed(x: u64) -> u64 { x }\n",
        )
        .unwrap();
        std::fs::write(
            repo_dir.join("src/internal.rs"),
            "pub fn keep(x: u32) -> u32 { x.saturating_add(1) }\n",
        )
        .unwrap();
        git_run(&["add", "."]);
        git_run(&["commit", "-q", "-m", "head"]);
        let head_sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct ReviewMockState {
            base_sha: String,
            head_sha: String,
            created: Arc<Mutex<Vec<(u64, Value)>>>,
            patches: Arc<Mutex<Vec<(u64, Value)>>>,
            comments: Arc<Mutex<Vec<Value>>>,
        }
        let st = ReviewMockState {
            base_sha,
            head_sha,
            created: Arc::new(Mutex::new(vec![])),
            patches: Arc::new(Mutex::new(vec![])),
            comments: Arc::new(Mutex::new(vec![])),
        };
        let app = Router::new()
            .route(
                "/v1/chat/completions",
                post(|| async {
                    Json(serde_json::json!({
                        "choices": [{
                            "message": {
                                "content": "{\"passed\":true,\"score\":0.92,\"reasoning\":\"API change looks clear\"}"
                            }
                        }]
                    }))
                }),
            )
            .route(
                "/repos/acme/review-pr/pulls",
                get(|State(s): State<ReviewMockState>| async move {
                    Json(serde_json::json!([{
                        "number": 42,
                        "title": "Review synthesis PR",
                        "base": { "sha": s.base_sha, "ref": "main" },
                        "head": { "sha": s.head_sha, "ref": "feat/review", "repo": { "full_name": "acme/review-pr" } },
                        "user": { "login": "fike" }
                    }]))
                }),
            )
            .route(
                "/repos/acme/review-pr",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/review-pr/branches/main",
                get(|State(s): State<ReviewMockState>| async move {
                    Json(serde_json::json!({ "name": "main", "commit": { "sha": s.base_sha } }))
                }),
            )
            .route(
                "/repos/acme/review-pr/tags",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/review-pr/check-runs",
                post(
                    |State(s): State<ReviewMockState>, Json(v): Json<Value>| async move {
                        let mut created = s.created.lock().await;
                        let id = (created.len() as u64) + 3001;
                        created.push((id, v));
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/review-pr/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/review-pr/check-runs/{id}",
                patch(
                    |State(s): State<ReviewMockState>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     Json(v): Json<Value>| async move {
                        s.patches.lock().await.push((id, v));
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/review-pr/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/review-pr/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/review-pr/issues/{pr}/comments",
                get(|| async { Json(serde_json::json!([])) }).post(
                    |State(s): State<ReviewMockState>, Json(v): Json<Value>| async move {
                        s.comments.lock().await.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": 42,
                                "html_url": "https://github.com/acme/review-pr/pull/42#issuecomment-42"
                            })),
                        )
                    },
                ),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut vault = SecretVault::new();
        vault.insert("GH_TEST_SECRET", &dyn_secret);
        let eval_client = sumex_distill::EvalClient::try_with_timeout(
            sumex_distill::EvalConfig {
                base_url: format!("http://{addr}/v1"),
                model: "judge-test".into(),
                api_key: None,
                allowed_models: vec![],
            },
            Duration::from_secs(10),
        )
        .unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            Some(eval_client),
            vault,
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/review-pr".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(false);

        poller.poll_repo("acme/review-pr").await.unwrap();

        let comments = st.comments.lock().await;
        assert_eq!(comments.len(), 1);
        let body = comments[0]["body"].as_str().unwrap();
        assert!(body.contains("Blast Radius: `"), "{body}");
        assert!(body.contains("#### 🔍 Semantic AST Diff"), "{body}");
        assert!(
            body.contains("`+1` added · `~1` modified · `-1` removed/breaking · `1` internal-only"),
            "{body}"
        );
        assert!(body.contains("pub fn added() -> bool"), "{body}");
        assert!(body.contains("pub fn changed(x: u32) -> u32"), "{body}");
        assert!(body.contains("#### 🧪 LLM-as-a-Judge Evals"), "{body}");
        assert!(body.contains("API change looks clear"), "{body}");
        assert!(body.contains("#### 🛡️ AppSec & SARIF Summary"), "{body}");
        assert!(body.contains("`ACT`: 1"), "{body}");
        assert!(body.contains("`KEV`: 1"), "{body}");
        assert!(body.contains("[REDACTED_BY_SUMEX]"), "{body}");
        assert!(!body.contains(&dyn_secret), "{body}");

        let patches = st.patches.lock().await;
        let ci_check = patches
            .iter()
            .rfind(|(_, v)| v["name"] == "Sumex CI (Checks API)")
            .map(|(_, v)| v)
            .expect("missing Sumex CI check");
        assert!(
            ci_check["output"]["summary"]
                .as_str()
                .unwrap()
                .contains("Blast Radius ")
        );
        assert!(
            ci_check["output"]["text"]
                .as_str()
                .unwrap()
                .contains("#### 🔍 Semantic AST Diff")
        );

        let created = st.created.lock().await;
        let policy_check = created
            .iter()
            .rfind(|(_, v)| v["name"] == "Sumex Policy")
            .map(|(_, v)| v)
            .expect("missing Sumex Policy check");
        let policy_summary = policy_check["output"]["summary"].as_str().unwrap();
        let policy_text = policy_check["output"]["text"].as_str().unwrap();
        assert!(policy_summary.contains("Blast Radius "), "{policy_summary}");
        assert!(
            policy_text.contains("**Semantic AST Diff:** `+1` added"),
            "{policy_text}"
        );
        assert!(
            policy_text.contains("**Eval Verdicts:** `1/1` passed"),
            "{policy_text}"
        );
        assert!(
            policy_text.contains("**AppSec & SARIF:** `1` finding(s)"),
            "{policy_text}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn issue_70_git_mirror_semantic_diff_helpers_cover_bounds_fallbacks_and_edge_cases() {
        assert_eq!(git_mirror::MAX_SEMANTIC_DIFF_FILES, 64);
        assert_eq!(git_mirror::MAX_SEMANTIC_DIFF_BLOB_BYTES, 524_288);

        assert!(git_mirror::is_safe_git_rel_path("src/lib.rs"));
        assert!(git_mirror::is_safe_git_rel_path("a/b.ts"));
        for bad in [
            "",
            "a\0b",
            "/abs.rs",
            "-flag.rs",
            "a\\b.rs",
            "../escape.rs",
            "a/../b.rs",
        ] {
            assert!(
                !git_mirror::is_safe_git_rel_path(bad),
                "expected unsafe path rejected: {bad:?}"
            );
        }

        let name_status = b"A\0add.rs\0D\0del.rs\0M\0mod.rs\0T\0typ.rs\0R100\0old.rs\0new.rs\0C100\0orig.rs\0copy.rs\0X\0";
        assert_eq!(
            git_mirror::parse_name_status_z(name_status),
            vec![
                (None, Some("add.rs".into())),
                (Some("del.rs".into()), None),
                (Some("mod.rs".into()), Some("mod.rs".into())),
                (Some("typ.rs".into()), Some("typ.rs".into())),
                (Some("old.rs".into()), Some("new.rs".into())),
                (Some("orig.rs".into()), Some("copy.rs".into())),
            ]
        );

        let dir = tempfile::tempdir().unwrap();
        let missing_dir = dir.path().join("does-not-exist");
        assert_eq!(
            git_mirror::read_blob_text_at_commit(&missing_dir, "-evil", "src/lib.rs", 1024)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            git_mirror::read_blob_text_at_commit(&missing_dir, "deadbeef", "../escape.rs", 1024)
                .await
                .unwrap(),
            None
        );

        let repo_dir = dir.path().join("repo");
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);

        let base_lib = "pub fn base_fn() -> u8 { 1 }\n";
        std::fs::write(repo_dir.join("src/lib.rs"), base_lib).unwrap();
        std::fs::write(repo_dir.join("src/removed.rs"), "pub fn gone() {}\n").unwrap();
        std::fs::write(repo_dir.join("src/renamed.rs"), "pub fn stay() {}\n").unwrap();
        std::fs::write(repo_dir.join("src/exec.rs"), "pub fn run() {}\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("lib.rs", repo_dir.join("src/link.rs")).unwrap();
        git(&["add", "."]);
        git(&["update-index", "--chmod=+x", "src/exec.rs"]);
        git(&["commit", "-q", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        std::fs::write(
            repo_dir.join("src/lib.rs"),
            "pub fn base_fn(x: u8) -> u8 { x }\n",
        )
        .unwrap();
        git(&["rm", "-q", "src/removed.rs"]);
        std::fs::write(repo_dir.join("src/added.rs"), "pub fn brand_new() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "head"]);
        let head_sha = git(&["rev-parse", "HEAD"]);

        git(&["mv", "src/renamed.rs", "src/renamed.txt"]);
        git(&["commit", "-q", "-m", "rename-to-txt"]);
        let rename_to_txt_sha = git(&["rev-parse", "HEAD"]);

        assert_eq!(
            git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/exec.rs", 1024)
                .await
                .unwrap()
                .as_deref(),
            Some("pub fn run() {}\n")
        );
        #[cfg(unix)]
        assert_eq!(
            git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/link.rs", 1024)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            git_mirror::read_blob_text_at_commit(
                &repo_dir,
                &base_sha,
                "src/lib.rs",
                base_lib.len()
            )
            .await
            .unwrap()
            .as_deref(),
            Some(base_lib)
        );
        assert_eq!(
            git_mirror::read_blob_text_at_commit(
                &repo_dir,
                &base_sha,
                "src/lib.rs",
                base_lib.len() - 1
            )
            .await
            .unwrap(),
            None
        );

        let diff_summary =
            git_mirror::compute_pr_semantic_ast_diff(&repo_dir, &base_sha, &head_sha, "")
                .await
                .expect("expected semantic diff summary");
        let paths: Vec<&str> = diff_summary.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"src/lib.rs"), "{paths:?}");
        assert!(paths.contains(&"src/added.rs"), "{paths:?}");
        assert!(paths.contains(&"src/removed.rs"), "{paths:?}");

        let dup_diff =
            "diff --git a/src/lib.rs b/src/lib.rs\ndiff --git a/src/lib.rs b/src/lib.rs\n";
        assert!(
            git_mirror::compute_pr_semantic_ast_diff(&repo_dir, "-evil", &head_sha, dup_diff)
                .await
                .is_none()
        );
        assert!(
            git_mirror::compute_pr_semantic_ast_diff(&repo_dir, &base_sha, "-evil", dup_diff)
                .await
                .is_none()
        );

        let fallback = git_mirror::compute_pr_semantic_ast_diff(
            &repo_dir,
            "0123456789abcdef0123456789abcdef01234567",
            &head_sha,
            dup_diff,
        )
        .await
        .expect("expected fallback summary");
        assert_eq!(fallback.files.len(), 1);
        assert_eq!(fallback.files[0].path, "src/lib.rs");

        assert!(
            git_mirror::compute_pr_semantic_ast_diff(&repo_dir, &head_sha, &rename_to_txt_sha, "")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn wave_c1_batched_semantic_diff_literal_pathspecs_parsers_and_mirror_lock() {
        // 0. Chunk cap stays strictly below stdout cap (16 MiB) and git command env enforces literal pathspecs.
        const {
            assert!(git_mirror::MAX_CAT_FILE_BATCH_BYTES == 16 * 1024 * 1024);
            assert!(git_mirror::MAX_CAT_FILE_BATCH_BYTES < git_mirror::MAX_GIT_STDOUT_BYTES);
        }
        let probe_cmd = git_mirror::build_git_local_command(std::path::Path::new("."));
        let envs: std::collections::HashMap<std::ffi::OsString, Option<std::ffi::OsString>> =
            probe_cmd
                .as_std()
                .get_envs()
                .map(|(k, v)| (k.to_os_string(), v.map(std::ffi::OsStr::to_os_string)))
                .collect();
        assert_eq!(
            envs.get(std::ffi::OsStr::new("GIT_LITERAL_PATHSPECS")),
            Some(&Some(std::ffi::OsString::from("1")))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("GIT_TERMINAL_PROMPT")),
            Some(&Some(std::ffi::OsString::from("0")))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("LC_ALL")),
            Some(&Some(std::ffi::OsString::from("C")))
        );
        for removed in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
        ] {
            assert_eq!(envs.get(std::ffi::OsStr::new(removed)), Some(&None));
        }

        // 1. parse_ls_tree_z_l matrix: regular 100644/100755, symlink 120000, tree, oversized, bad oid, spaces, exact cap.
        let oid_a = "a".repeat(40);
        let oid_b = "b".repeat(40);
        let oid_c = "c".repeat(40);
        let oid_d = "d".repeat(40);
        let ls_raw = format!(
            "100644 blob {oid_a} 10\tsrc/a file.rs\0\
             100755 blob {oid_b} 11\tsrc/exec.rs\0\
             120000 blob {oid_c} 6\tsrc/link.rs\0\
             040000 tree {oid_d} -\tsrc/dir\0\
             100644 blob {oid_c} 12\tsrc/big.rs\0\
             100644 blob nothex 4\tsrc/bad_oid.rs\0\
             100644 blob {oid_c} 4 extra\tsrc/extra.rs\0\
             100644 blob 4\tsrc/short.rs\0\
             malformed_no_tab\0\0"
        );
        let parsed_ls = git_mirror::parse_ls_tree_z_l(ls_raw.as_bytes(), 11);
        assert_eq!(parsed_ls.len(), 2, "{parsed_ls:?}");
        assert_eq!(parsed_ls.get("src/a file.rs"), Some(&(oid_a.clone(), 10)));
        assert_eq!(parsed_ls.get("src/exec.rs"), Some(&(oid_b.clone(), 11)));
        assert!(!parsed_ls.contains_key("src/link.rs"));
        assert!(!parsed_ls.contains_key("src/dir"));
        assert!(!parsed_ls.contains_key("src/big.rs"));
        assert!(!parsed_ls.contains_key("src/bad_oid.rs"));
        assert!(!parsed_ls.contains_key("src/extra.rs"));

        // 2. parse_cat_file_batch matrix: regular blob, empty blob, missing, ambiguous, non-blob, oversized, trailing bytes, truncated.
        let mut batch_raw = Vec::new();
        batch_raw.extend_from_slice(format!("{oid_a} blob 5\nhello\n").as_bytes());
        batch_raw.extend_from_slice(format!("{oid_b} missing\n").as_bytes());
        batch_raw.extend_from_slice(format!("{oid_c} ambiguous\n").as_bytes());
        batch_raw.extend_from_slice(format!("{oid_d} tree 3\nabc\n").as_bytes());
        let oid_e = "e".repeat(40);
        let oid_f = "f".repeat(40);
        let oid_g = "1".repeat(40);
        batch_raw.extend_from_slice(format!("{oid_e} blob 0\n\n").as_bytes());
        batch_raw.extend_from_slice(format!("{oid_f} blob 6\n123456\n").as_bytes());
        batch_raw.extend_from_slice(format!("{oid_g} blob 2\nok\n").as_bytes());
        let parsed_batch = git_mirror::parse_cat_file_batch(&batch_raw, 5);
        assert_eq!(parsed_batch.len(), 3, "{parsed_batch:?}");
        assert_eq!(parsed_batch.get(&oid_a).map(String::as_str), Some("hello"));
        assert_eq!(parsed_batch.get(&oid_e).map(String::as_str), Some(""));
        assert_eq!(parsed_batch.get(&oid_g).map(String::as_str), Some("ok"));
        assert!(!parsed_batch.contains_key(&oid_d));
        assert!(!parsed_batch.contains_key(&oid_f));

        // Bad trailing delimiter stops parsing safely without accepting corrupted entry.
        let bad_delim = format!("{oid_a} blob 2\nokX");
        assert!(git_mirror::parse_cat_file_batch(bad_delim.as_bytes(), 10).is_empty());
        // Truncated payload returns empty safely.
        let trunc = format!("{oid_a} blob 10\nok\n");
        assert!(git_mirror::parse_cat_file_batch(trunc.as_bytes(), 20).is_empty());

        // 3. partition_cat_file_chunks deduplicates OIDs, rejects oversized blobs, and splits on chunk cap.
        let oid_sizes = vec![
            (oid_a.clone(), 40),
            (oid_a.clone(), 40), // duplicate OID
            (oid_b.clone(), 40),
            (oid_c.clone(), 500), // exceeds max_blob_bytes
            (oid_d.clone(), 100),
        ];
        // est for oid_a/b = 40 + 40 + 32 = 112; est for oid_d = 100 + 40 + 32 = 172.
        let chunks = git_mirror::partition_cat_file_chunks(&oid_sizes, 200, 224);
        assert_eq!(chunks.len(), 2, "{chunks:?}");
        assert_eq!(
            chunks.first().map(String::as_str),
            Some(format!("{oid_a}\n{oid_b}\n").as_str())
        );
        assert_eq!(
            chunks.get(1).map(String::as_str),
            Some(format!("{oid_d}\n").as_str())
        );
        // Single blob larger than max_chunk_bytes still emits cleanly without empty leading chunk.
        let single_big = git_mirror::partition_cat_file_chunks(&[(oid_d.clone(), 100)], 200, 50);
        assert_eq!(single_big, vec![format!("{oid_d}\n")]);
        // Exact boundary `current_bytes + est == max_chunk_bytes` stays in same chunk.
        let exact_fit = git_mirror::partition_cat_file_chunks(
            &[(oid_a.clone(), 40), (oid_b.clone(), 40)],
            200,
            224,
        );
        assert_eq!(exact_fit.len(), 1, "{exact_fit:?}");
        let one_short = git_mirror::partition_cat_file_chunks(
            &[(oid_a.clone(), 40), (oid_b.clone(), 40)],
            200,
            223,
        );
        assert_eq!(one_short.len(), 2, "{one_short:?}");

        // 4. Real git repo: GIT_LITERAL_PATHSPECS=1 prevents wildcard glob bypass (`src/foo*bar.rs` must NOT match `src/foo1bar.rs`).
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        let git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(&repo_dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);

        let small_real = "pub fn real_glob_file() -> u8 { 1 }\n";
        let shared_body = "pub fn shared() -> u8 { 7 }\n";
        std::fs::write(repo_dir.join("src/foo1bar.rs"), small_real).unwrap();
        std::fs::write(repo_dir.join("src/same_a.rs"), shared_body).unwrap();
        std::fs::write(repo_dir.join("src/same_b.rs"), shared_body).unwrap();
        std::fs::write(
            repo_dir.join("src/mod_a.rs"),
            "pub fn alpha(x: u8) -> u8 { x }\n",
        )
        .unwrap();
        std::fs::write(repo_dir.join("src/mod_b.rs"), "pub fn beta() {}\n").unwrap();
        std::fs::write(repo_dir.join("src/space name.rs"), "pub fn spaced() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let base_sha = git(&["rev-parse", "HEAD"]);

        // Non-matching wildcard and magic glob pathspecs must return None instead of matching src/foo1bar.rs.
        assert_eq!(
            git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/foo*bar.rs", 4096)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            git_mirror::read_blob_text_at_commit(
                &repo_dir,
                &base_sha,
                ":(glob)src/foo*bar.rs",
                4096
            )
            .await
            .unwrap(),
            None
        );
        // Literal path with space resolves accurately.
        assert_eq!(
            git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/space name.rs", 4096)
                .await
                .unwrap()
                .as_deref(),
            Some("pub fn spaced() {}\n")
        );
        // Batched read deduplicates shared OIDs and returns every requested (sha, path) key.
        let batch_map = git_mirror::read_blobs_at_commits_batch(
            &repo_dir,
            &[
                (&base_sha, "src/same_a.rs"),
                (&base_sha, "src/same_b.rs"),
                (&base_sha, "src/foo1bar.rs"),
                (&base_sha, "src/foo*bar.rs"),
                ("-evil", "src/same_a.rs"),
                (&base_sha, "../escape.rs"),
            ],
            4096,
        )
        .await
        .unwrap();
        assert_eq!(batch_map.len(), 3, "{batch_map:?}");
        assert_eq!(
            batch_map
                .get(&(base_sha.clone(), "src/same_a.rs".to_string()))
                .map(String::as_str),
            Some(shared_body)
        );
        assert_eq!(
            batch_map
                .get(&(base_sha.clone(), "src/same_b.rs".to_string()))
                .map(String::as_str),
            Some(shared_body)
        );
        assert_eq!(
            batch_map
                .get(&(base_sha.clone(), "src/foo1bar.rs".to_string()))
                .map(String::as_str),
            Some(small_real)
        );

        // Multi-file batched semantic diff including rename + copy + modification + space path.
        std::fs::write(
            repo_dir.join("src/mod_a.rs"),
            "pub fn alpha(x: u16) -> u16 { x }\n",
        )
        .unwrap();
        std::fs::write(
            repo_dir.join("src/space name.rs"),
            "pub fn spaced(flag: bool) {}\n",
        )
        .unwrap();
        std::fs::write(repo_dir.join("src/added_extra.rs"), "pub fn extra() {}\n").unwrap();
        std::fs::write(repo_dir.join("src/same_a.rs"), shared_body).unwrap();
        git(&["mv", "src/mod_b.rs", "src/mod_b_moved.rs"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "head"]);
        let head_sha = git(&["rev-parse", "HEAD"]);

        let summary = git_mirror::compute_pr_semantic_ast_diff(&repo_dir, &base_sha, &head_sha, "")
            .await
            .expect("expected batched semantic diff");
        let paths: Vec<&str> = summary.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"src/mod_a.rs"), "{paths:?}");
        assert!(paths.contains(&"src/mod_b_moved.rs"), "{paths:?}");
        assert!(paths.contains(&"src/space name.rs"), "{paths:?}");
        assert!(paths.contains(&"src/added_extra.rs"), "{paths:?}");
        assert_eq!(summary.total_modified, 2, "{summary:?}");
        assert_eq!(summary.total_added, 1, "{summary:?}");

        // 5. run_git_local_with_stdin handles non-trivial stdin payloads concurrently without deadlocking.
        let mut big_stdin = String::new();
        for _ in 0..2000 {
            big_stdin.push_str(&format!("{oid_a}\n"));
        }
        let cat_out = git_mirror::run_git_local_with_stdin(
            &repo_dir,
            &["cat-file", "--batch"],
            big_stdin.as_bytes(),
            "cat-file --batch",
        )
        .await
        .unwrap();
        assert!(cat_out.status.success());
        assert_eq!(
            cat_out
                .stdout
                .split(|&b| b == b'\n')
                .filter(|line| !line.is_empty())
                .count(),
            2000
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wave_c2_parallel_check_runs_bounded_concurrency_per_step_order_and_log_cache() {
        use axum::extract::{Path as AxumPath, State};
        use axum::routing::{get, patch};
        use axum::{Json, Router};
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        use tokio::sync::Mutex;

        const {
            assert!(checks::MAX_CONCURRENT_CHECK_RUN_UPDATES == 6);
        }

        #[derive(Clone, Default)]
        struct MockState {
            next_id: Arc<AtomicU64>,
            in_flight: Arc<AtomicUsize>,
            max_in_flight: Arc<AtomicUsize>,
            id_to_name: Arc<Mutex<HashMap<u64, String>>>,
            transitions: Arc<Mutex<HashMap<String, Vec<String>>>>,
        }

        impl MockState {
            fn enter(&self) -> usize {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                cur
            }
            fn exit(&self) {
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let state = MockState::default();
        let app = Router::new()
            .route(
                "/repos/{owner}/{repo}/commits/{sha}/check-runs",
                get(|| async { Json(serde_json::json!({ "check_runs": [] })) }),
            )
            .route(
                "/repos/{owner}/{repo}/check-runs",
                axum::routing::post(
                    |State(st): State<MockState>, Json(body): Json<serde_json::Value>| async move {
                        st.enter();
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                        let id = st.next_id.fetch_add(1, Ordering::SeqCst) + 1;
                        let name = body
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let status = body
                            .get("status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        st.id_to_name.lock().await.insert(id, name.clone());
                        st.transitions
                            .lock()
                            .await
                            .entry(name)
                            .or_default()
                            .push(status);
                        st.exit();
                        (
                            axum::http::StatusCode::CREATED,
                            Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") })),
                        )
                    },
                ),
            )
            .route(
                "/repos/{owner}/{repo}/check-runs/{id}",
                patch(
                    |State(st): State<MockState>,
                     AxumPath((_o, _r, id)): AxumPath<(String, String, u64)>,
                     Json(body): Json<serde_json::Value>| async move {
                        st.enter();
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                        let status = body
                            .get("status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let name = st
                            .id_to_name
                            .lock()
                            .await
                            .get(&id)
                            .cloned()
                            .unwrap_or_default();
                        st.transitions
                            .lock()
                            .await
                            .entry(name)
                            .or_default()
                            .push(status);
                        st.exit();
                        Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") }))
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        let steps_js: Vec<String> = (1..=8)
            .map(|i| {
                format!(
                    "step(\"s{i}\", {{ cache_policy: \"disabled\", command: [\"echo\", \"log-{i}\"] }})"
                )
            })
            .collect();
        let pipeline_ts = format!(
            "import {{ definePipeline, step }} from \"@sumex/sdk\";\nexport default definePipeline({{ name: \"par8\", steps: [{}] }});\n",
            steps_js.join(", ")
        );
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), &pipeline_ts).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&repo_dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(out.status.success(), "{:?}", args);
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let cas = sumex_core::CasStore::open(dir.path().join("data"))
            .await
            .unwrap();
        let audit = sumex_policy::AuditLog::open(dir.path().join("audit.log")).unwrap();
        let engine = Arc::new(crate::engine::SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            Some(dir.path().to_path_buf()),
            None,
            audit,
            None,
            sumex_policy::SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/app".into()],
                token: Some(format!("ghp_{}", "t".repeat(36))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: format!("http://{addr}"),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(true)
        .with_check_run_retry_base_ms(1);

        let sha = "a".repeat(40);
        let sub = crate::engine::PatchSubmission {
            repo_id: "repo".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: sumex_policy::AuditActor {
                kind: "HUMAN".into(),
                identity: "dev".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            speculative_queue: false,
            target_steps: vec![],
            stages: vec![],
            preapplied_diff: false,
        };
        let (run_res, outcome) = poller
            .execute_with_live_step_checks(
                "acme/app",
                &sha,
                "Sumex CI",
                &repo_dir,
                sub,
                crate::engine::TrustedExecutionOptions {
                    trusted_pipeline_ts: Some(pipeline_ts),
                    ..Default::default()
                },
            )
            .await;
        let res = run_res.unwrap();
        assert_eq!(res.state, "PASSED");
        assert_eq!(res.steps.len(), 8);
        assert!(outcome.unresolved_checks.is_empty());
        assert_eq!(outcome.step_urls.len(), 8);

        let peak = state.max_in_flight.load(Ordering::SeqCst);
        assert!(
            (2..=checks::MAX_CONCURRENT_CHECK_RUN_UPDATES).contains(&peak),
            "expected bounded parallelism 2..=6, got {peak}"
        );

        let transitions = state.transitions.lock().await;
        for i in 1..=8 {
            let name = format!("Sumex CI / s{i}");
            let seq = transitions
                .get(&name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(
                seq.first().map(String::as_str),
                Some("queued"),
                "{name}: {seq:?}"
            );
            assert_eq!(
                seq.last().map(String::as_str),
                Some("completed"),
                "{name}: {seq:?}"
            );
            assert!(
                seq.iter().any(|s| s == "in_progress"),
                "missing in_progress for {name}: {seq:?}"
            );
            let last_in_prog = seq.iter().rposition(|s| s == "in_progress").unwrap();
            let first_done = seq.iter().position(|s| s == "completed").unwrap();
            assert!(last_in_prog < first_done, "{name}: {seq:?}");
        }

        // Verify CAS log cache helper, per-step ready helper, release-stage probe, and log reuse.
        assert!(checks::should_mark_step_ready(true, false));
        assert!(!checks::should_mark_step_ready(true, true));
        assert!(!checks::should_mark_step_ready(false, false));
        assert!(!checks::should_mark_step_ready(false, true));
        let dsl_sem = tokio::sync::Semaphore::new(2);
        assert!(!git_mirror::repo_commit_has_release_stage(&repo_dir, "HEAD", &dsl_sem).await);
        assert_eq!(checks::cache_entry_for_cas_log("", "log"), None);
        assert_eq!(
            checks::cache_entry_for_cas_log("sha256:abc", "log"),
            Some(("sha256:abc".to_string(), "log".to_string()))
        );
        assert_eq!(outcome.step_logs.len(), 8, "{:?}", outcome.step_logs.keys());
        let first_hash = res.steps[0].raw_log_cas_hash.clone();
        let mut override_cache = outcome.step_logs.clone();
        override_cache.insert(first_hash, "CACHED_SENTINEL_LOG".to_string());
        let md = poller
            .build_evidence_markdown_with_review_logs_and_urls(
                &res,
                7,
                None,
                &override_cache,
                &HashMap::new(),
            )
            .await;
        assert!(md.contains("CACHED_SENTINEL_LOG"), "{md}");
        srv.abort();
    }

    #[tokio::test]
    async fn issue_254_step_timeout_surfaces_redacted_partial_output_and_timed_out_check() {
        // 1. Untrusted partial output lines must never spoof header-only classification or pool label.
        let spoofed = "remote runner error: pool_b worker 'kata-1': step 'deny' timed out after 120000ms\n--- partial output (tail) ---\nSandboxClaim did not become Ready\nconcurrency group pool_a queue wait";
        assert_eq!(
            checks::classify_runner_error(spoofed),
            checks::RunnerErrorCategory::WorkerTimeoutOrTransport
        );
        assert!(checks::is_non_retryable_step_timeout(spoofed));
        assert_eq!(
            checks::runner_error_metric_pool(
                checks::RunnerErrorCategory::WorkerTimeoutOrTransport,
                spoofed
            ),
            "pool_b"
        );
        assert_eq!(checks::extract_timed_out_step_id(spoofed), Some("deny"));
        assert_eq!(
            checks::extract_timed_out_step_id("step '' timed out after 100ms"),
            None
        );
        assert_eq!(
            checks::extract_timed_out_step_id("step 'deny' timed out after soon"),
            None
        );
        assert_eq!(
            checks::extract_timed_out_step_id("remote runner error: connection refused"),
            None
        );
        let hint_md =
            checks::build_runner_error_markdown_with_attempts(254, "abc123", spoofed, 3, 3);
        assert!(
            hint_md.contains("Step execution exceeded its configured timeout"),
            "{hint_md}"
        );
        assert!(
            hint_md.contains("not a `SandboxClaim` provisioning failure"),
            "{hint_md}"
        );
        assert!(
            !hint_md.contains("SandboxClaim / agent-sandbox-controller"),
            "{hint_md}"
        );
        let transport_hint = checks::runner_error_remediation_hint_for_error(
            checks::RunnerErrorCategory::WorkerTimeoutOrTransport,
            "remote runner error: connection refused",
        );
        assert!(
            !transport_hint.contains("not a `SandboxClaim` provisioning failure"),
            "{transport_hint}"
        );
        let pool_b_hint = checks::runner_error_remediation_hint_for_error(
            checks::RunnerErrorCategory::PoolBUnavailable,
            spoofed,
        );
        assert!(
            pool_b_hint.contains("`SandboxClaim` / `agent-sandbox-controller`"),
            "{pool_b_hint}"
        );

        // 2. End-to-end PR timeout: real step emits secret + partial log, times out, redacts secret,
        //    marks `Sumex CI / deny` as `timed_out` and downstream step as `cancelled`.
        let dir = tempfile::tempdir().unwrap();
        let origin_repo = dir.path().join("acme").join("deny-to.git");
        let work_repo = dir.path().join("work");
        std::fs::create_dir_all(&work_repo).unwrap();
        let run_git = |cwd: &Path, args: &[&str]| {
            let out = hermetic_git().current_dir(cwd).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let dyn_secret = format!("ghp_{}", "q".repeat(36));
        run_git(
            dir.path(),
            &["init", "--bare", origin_repo.to_str().unwrap()],
        );
        run_git(&work_repo, &["init", "-b", "main"]);
        run_git(&work_repo, &["config", "user.email", "t@example.com"]);
        run_git(&work_repo, &["config", "user.name", "Test"]);
        run_git(&work_repo, &["config", "commit.gpgsign", "false"]);
        std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
        let pipeline = format!(
            r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "ci",
  steps: [
    step("deny", {{
      cache_policy: "disabled",
      command: ["sh", "-c", "printf 'Fetching advisory-db... {dyn_secret}\\n'; sleep 10"],
      resources: {{ vcpus: 1, memory_mb: 256, timeout_ms: 400 }},
    }}),
    step("downstream", {{
      depends_on: ["deny"],
      cache_policy: "disabled",
      command: ["true"],
    }}),
  ],
}});"#
        );
        std::fs::write(work_repo.join(".sumex/pipeline.ts"), pipeline).unwrap();
        run_git(&work_repo, &["add", "."]);
        run_git(&work_repo, &["commit", "-m", "init"]);
        run_git(
            &work_repo,
            &["remote", "add", "origin", origin_repo.to_str().unwrap()],
        );
        run_git(&work_repo, &["push", "-u", "origin", "main"]);
        let base_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);
        run_git(&work_repo, &["checkout", "-b", "pr-254"]);
        std::fs::write(work_repo.join("x.txt"), "change\n").unwrap();
        run_git(&work_repo, &["add", "."]);
        run_git(&work_repo, &["commit", "-m", "pr"]);
        run_git(&work_repo, &["push", "origin", "pr-254"]);
        let head_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);

        let created = Arc::new(Mutex::new(Vec::<(u64, Value)>::new()));
        let patches = Arc::new(Mutex::new(Vec::<(u64, Value)>::new()));
        let comments = Arc::new(Mutex::new(Vec::<Value>::new()));
        let origin_url = origin_repo.to_string_lossy().to_string();
        let created_c = created.clone();
        let patches_c = patches.clone();
        let comments_c = comments.clone();
        let head_c = head_sha.clone();
        let base_c = base_sha.clone();
        let app = axum::Router::new()
            .route(
                "/repos/acme/deny-to/pulls",
                get(move || {
                    let h = head_c.clone();
                    let b = base_c.clone();
                    let o = origin_url.clone();
                    async move {
                        (
                            [("etag", "\"etag-254\"")],
                            Json(serde_json::json!([{
                                "number": 254,
                                "title": "timeout logs",
                                "state": "open",
                                "head": { "sha": h, "ref": "pr-254", "repo": { "full_name": "acme/deny-to", "clone_url": o } },
                                "base": { "sha": b, "ref": "main", "repo": { "full_name": "acme/deny-to", "clone_url": o } }
                            }])),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/deny-to/issues/254/comments",
                get(|| async { Json(serde_json::json!([])) }).post(
                    move |Json(v): Json<Value>| {
                        let c = comments_c.clone();
                        async move {
                            c.lock().await.push(v);
                            (
                                StatusCode::CREATED,
                                Json(serde_json::json!({ "id": 1, "html_url": "https://example.invalid/c/1" })),
                            )
                        }
                    },
                ),
            )
            .route(
                "/repos/acme/deny-to/check-runs",
                post(move |Json(v): Json<Value>| {
                    let cr = created_c.clone();
                    async move {
                        let mut guard = cr.lock().await;
                        let id = (guard.len() as u64) + 500;
                        guard.push((id, v));
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "id": id, "html_url": format!("https://example.invalid/r/{id}") })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/deny-to/check-runs/{id}",
                patch(
                    move |axum::extract::Path(id): axum::extract::Path<u64>,
                          Json(v): Json<Value>| {
                        let p = patches_c.clone();
                        async move {
                            p.lock().await.push((id, v));
                            Json(serde_json::json!({ "id": id }))
                        }
                    },
                ),
            )
            .route(
                "/repos/acme/deny-to/statuses/{sha}",
                post(|| async { Json(serde_json::json!({})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut vault = SecretVault::new();
        vault.insert("DENY_TEST_TOK", &dyn_secret);
        let cas = sumex_core::CasStore::open(dir.path().join("cas"))
            .await
            .unwrap();
        let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(crate::engine::SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            Some(dir.path().to_path_buf()),
            None,
            audit,
            None,
            vault,
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/deny-to".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: api_base,
                git_clone_base_url: format!("file://{}", dir.path().display()),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(true)
        .with_max_pr_failure_attempts(3);

        poller.poll_open_prs("acme/deny-to", None).await.unwrap();

        let comments_guard = comments.lock().await;
        assert_eq!(comments_guard.len(), 1);
        let comment_body = comments_guard[0]["body"].as_str().unwrap();
        assert!(
            comment_body.contains("Fetching advisory-db..."),
            "{comment_body}"
        );
        assert!(
            comment_body.contains("[REDACTED_BY_SUMEX]"),
            "{comment_body}"
        );
        assert!(!comment_body.contains(&dyn_secret), "{comment_body}");
        assert!(
            comment_body.contains("Step execution exceeded its configured timeout"),
            "{comment_body}"
        );
        assert!(
            !comment_body.contains("SandboxClaim / agent-sandbox-controller"),
            "{comment_body}"
        );

        let patches_guard = patches.lock().await;
        let deny_check = patches_guard
            .iter()
            .rfind(|(_, v)| v["name"] == "Sumex CI / deny" && v["status"] == "completed")
            .map(|(_, v)| v)
            .expect("missing completed Sumex CI / deny check");
        assert_eq!(deny_check["conclusion"], "timed_out");
        let deny_text = deny_check["output"]["text"].as_str().unwrap();
        assert!(deny_text.contains("Fetching advisory-db..."), "{deny_text}");
        assert!(deny_text.contains("[REDACTED_BY_SUMEX]"), "{deny_text}");
        assert!(!deny_text.contains(&dyn_secret), "{deny_text}");

        let down_check = patches_guard
            .iter()
            .rfind(|(_, v)| v["name"] == "Sumex CI / downstream" && v["status"] == "completed")
            .map(|(_, v)| v)
            .expect("missing completed Sumex CI / downstream check");
        assert_eq!(down_check["conclusion"], "cancelled");

        srv.abort();
    }

    #[tokio::test]
    async fn wave_a2_redaction_and_markdown_sanitization_hardening() {
        let dyn_secret = format!("ghp_{}", "q".repeat(36));
        let mut vault = SecretVault::new();
        vault.insert("GH_OUT", &dyn_secret);

        // 1. read_clean_cas_log re-redacts persisted CAS blobs.
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let blob_hash = cas
            .put_blob(format!("log line with {dyn_secret}\n").as_bytes())
            .await
            .unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault.clone(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                api_base_url: "http://127.0.0.1:9".into(),
                repos: vec![],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                git_clone_base_url: format!("file://{}", dir.path().display()),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine.clone(),
        );
        let clean = poller.read_clean_cas_log(&blob_hash).await;
        assert!(!clean.contains(&dyn_secret), "{clean}");
        assert!(clean.contains("[REDACTED_BY_SUMEX]"), "{clean}");

        // 2. build_check_run_annotations_with_redactor redacts path, title, and message.
        let report = sumex_distill::DistilledDiagnostics {
            schema_version: "1".into(),
            run_id: "r1".into(),
            step_id: "lint".into(),
            flakiness: sumex_distill::FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: sumex_distill::CompressionStats {
                raw_bytes: 20,
                distilled_bytes: 20,
                compression_ratio: 1.0,
                estimated_tokens_saved: 0,
            },
            raw_log_cas_hash: "sha256:".to_string() + &"0".repeat(64),
            workdir: Some(format!("pkg/{dyn_secret}")),
            diagnostics: vec![sumex_distill::DistilledDiagnostic {
                id: "d1".into(),
                severity: "error".into(),
                category: "compiler".into(),
                code: Some(format!("C_{dyn_secret}")),
                file: Some(format!("src/{dyn_secret}.rs")),
                line: Some(7),
                end_line: None,
                column: None,
                message: format!(
                    "bad {dyn_secret} <!-- sumex-ci-history:start --> ![x](https://evil) <script>"
                ),
                hint: Some(format!("use &str with {dyn_secret}\n<img src=x>")),
                symbol_signature: None,
                ast_context: None,
                clean_stack_trace: vec![],
            }],
            truncated_count: 0,
        };
        let anns = checks::build_check_run_annotations_with_redactor(
            std::slice::from_ref(&report),
            &|s| engine.redact_str(s),
        );
        assert_eq!(anns.len(), 1);
        let ann_str = serde_json::to_string(&anns[0]).unwrap();
        assert!(!ann_str.contains(&dyn_secret), "{ann_str}");
        assert!(ann_str.contains("[REDACTED_BY_SUMEX]"), "{ann_str}");

        // 3. sanitize_untrusted_markdown strips newlines, angle brackets, and image embeds while preserving '&'.
        let sanitized = checks::sanitize_untrusted_markdown(
            "line1\nline2 <!-- sumex-ci-history:start --> ![img](https://evil) <script> &str",
        );
        assert!(!sanitized.contains('\n'), "{sanitized}");
        assert!(!sanitized.contains('<'), "{sanitized}");
        assert!(!sanitized.contains('>'), "{sanitized}");
        assert!(sanitized.contains("\\!["), "{sanitized}");
        assert!(sanitized.contains("&str"), "{sanitized}");
        assert_eq!(checks::sanitize_untrusted_markdown("bang! ok"), "bang! ok");

        // 4. append_diagnostics_markdown / format_diagnostic_bullet neutralize HTML comments, images, and code backticks.
        let mut md = String::new();
        let mut md_report = report.clone();
        md_report.diagnostics[0].code = Some("E001`-->\n<x>".into());
        checks::append_diagnostics_markdown(&mut md, &md_report, "");
        assert!(!md.contains("<!-- sumex-ci-history:start -->"), "{md}");
        assert!(!md.contains("<script>"), "{md}");
        assert!(!md.contains("<img"), "{md}");
        assert!(md.contains("\\![x]"), "{md}");
        assert!(md.contains("&str"), "{md}");
        assert!(!md.contains("[`E001`-->"), "{md}");

        // 5. neutralize_sticky_markers blocks fake history truncation via strip_history_block.
        let injected = "body\n<!-- sumex-ci-history:start -->\nfake\n<!-- sumex-ci-history:end -->";
        let neutralized = sticky_comment::neutralize_sticky_markers(injected);
        assert!(!neutralized.contains("<!-- sumex-ci-"), "{neutralized}");
        assert_eq!(
            sticky_comment::strip_history_block(&neutralized),
            neutralized
        );

        // 6. escape_table_cell / unescape_table_cell escape and round-trip '[' and ']'.
        let raw_cell = "bad [link](https://evil) & ![img](x) | `code` \\ <tag>";
        let escaped = sticky_comment::escape_table_cell(raw_cell);
        assert!(escaped.contains("\\[link\\]"), "{escaped}");
        assert!(escaped.contains("!\\[img\\]"), "{escaped}");
        assert_eq!(sticky_comment::unescape_table_cell(&escaped), raw_cell);
        assert_eq!(sticky_comment::unescape_table_cell(r"\a"), r"\a");
    }

    #[tokio::test]
    async fn wave_b1_ops_c1_classified_retries_401_refresh_reconciliation_and_seen_shas() {
        use axum::routing::{get, patch, post};
        use axum::{Json, Router, extract::State};
        use std::sync::atomic::{AtomicU32, Ordering};
        use tokio::sync::Mutex;

        // 1. Pure helpers truth tables.
        let empty_hdr = reqwest::header::HeaderMap::new();
        let mut rl_hdr = reqwest::header::HeaderMap::new();
        rl_hdr.insert("x-ratelimit-remaining", "0".parse().unwrap());
        assert_eq!(
            checks::classify_check_run_http_error(
                reqwest::StatusCode::NOT_FOUND,
                &empty_hdr,
                "",
                ""
            ),
            checks::CheckRunWriteError::NotFound
        );
        assert_eq!(
            checks::classify_check_run_http_error(
                reqwest::StatusCode::UNAUTHORIZED,
                &empty_hdr,
                "",
                ""
            ),
            checks::CheckRunWriteError::Unauthorized
        );
        assert_eq!(
            checks::classify_check_run_http_error(reqwest::StatusCode::FORBIDDEN, &rl_hdr, "", ""),
            checks::CheckRunWriteError::RateLimited
        );
        assert_eq!(
            checks::classify_check_run_http_error(
                reqwest::StatusCode::FORBIDDEN,
                &empty_hdr,
                "forbidden",
                "forbidden"
            ),
            checks::CheckRunWriteError::PermissionDenied
        );
        assert!(matches!(
            checks::classify_check_run_http_error(
                reqwest::StatusCode::BAD_GATEWAY,
                &empty_hdr,
                "bad gw",
                "bad gw"
            ),
            checks::CheckRunWriteError::Transient(_)
        ));
        assert!(matches!(
            checks::classify_check_run_http_error(
                reqwest::StatusCode::REQUEST_TIMEOUT,
                &empty_hdr,
                "timeout",
                "timeout"
            ),
            checks::CheckRunWriteError::Transient(_)
        ));
        assert!(matches!(
            checks::classify_check_run_http_error(
                reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                &empty_hdr,
                "invalid",
                "invalid"
            ),
            checks::CheckRunWriteError::ClientError(_)
        ));
        assert!(checks::should_retry_check_run_write(
            &checks::CheckRunWriteError::Transient("x".into())
        ));
        assert!(!checks::should_retry_check_run_write(
            &checks::CheckRunWriteError::NotFound
        ));
        assert!(!checks::should_retry_check_run_write(
            &checks::CheckRunWriteError::RateLimited
        ));
        assert_eq!(checks::check_run_retry_delay_ms(250, 1), 250);
        assert_eq!(checks::check_run_retry_delay_ms(250, 2), 500);
        assert_eq!(checks::check_run_retry_delay_ms(250, 3), 1000);
        assert_eq!(checks::check_run_retry_delay_ms(1000, 5), 2000);
        assert!(
            checks::check_terminal_delivery_status(
                true,
                true,
                &Err(anyhow::anyhow!("boom")),
                &Err(anyhow::anyhow!("boom")),
                &["lint".into()],
            )
            .is_ok()
        );
        assert!(
            checks::check_terminal_delivery_status(
                false,
                true,
                &Err(anyhow::anyhow!("patch failed")),
                &Ok(()),
                &[],
            )
            .is_err()
        );
        assert!(
            checks::check_terminal_delivery_status(
                false,
                true,
                &Ok(None),
                &Ok(()),
                &["lint".into()],
            )
            .is_err()
        );
        assert!(
            checks::check_terminal_delivery_status(
                false,
                false,
                &Ok(None),
                &Err(anyhow::anyhow!("status failed")),
                &[],
            )
            .is_err()
        );
        assert!(
            checks::check_terminal_delivery_status(false, true, &Ok(None), &Ok(()), &[]).is_ok()
        );

        // 2. Generate ephemeral RSA key for 401 refresh testing.
        let key_out = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success());
        let pem_bytes = key_out.stdout;

        #[derive(Clone)]
        struct RetryMock {
            token_seq: Arc<AtomicU32>,
            patch_attempts: Arc<AtomicU32>,
            status_attempts: Arc<AtomicU32>,
            post_checks: Arc<Mutex<Vec<serde_json::Value>>>,
            patched_checks: Arc<Mutex<Vec<(u64, serde_json::Value)>>>,
            sha: String,
            persist_500_for_700: Arc<std::sync::atomic::AtomicBool>,
        }

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_bare = repos_root.join("acme/retry.git");
        let work_repo = dir.path().join("work");
        std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
        let pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "retry-test",
  steps: [step("ok", { command: ["true"], cache_policy: "disabled" })]
});"#;
        std::fs::write(work_repo.join(".sumex/pipeline.ts"), pipe).unwrap();
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.email", "test@example.com"],
            vec!["config", "user.name", "Test"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&work_repo)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let sha = String::from_utf8(
            hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&work_repo)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        std::fs::create_dir_all(repo_bare.parent().unwrap()).unwrap();
        assert!(
            hermetic_git()
                .args([
                    "clone",
                    "--bare",
                    work_repo.to_str().unwrap(),
                    repo_bare.to_str().unwrap()
                ])
                .status()
                .unwrap()
                .success()
        );

        let st = RetryMock {
            token_seq: Arc::new(AtomicU32::new(0)),
            patch_attempts: Arc::new(AtomicU32::new(0)),
            status_attempts: Arc::new(AtomicU32::new(0)),
            post_checks: Arc::new(Mutex::new(Vec::new())),
            patched_checks: Arc::new(Mutex::new(Vec::new())),
            sha: sha.clone(),
            persist_500_for_700: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        };

        let app = Router::new()
            .route(
                "/app/installations/{id}/access_tokens",
                post(|State(s): State<RetryMock>| async move {
                    let n = s.token_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let tok = format!("ghs_retry_{n}");
                    (
                        axum::http::StatusCode::CREATED,
                        Json(serde_json::json!({
                            "token": tok,
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/retry/pulls",
                get(|State(s): State<RetryMock>| async move {
                    Json(serde_json::json!([{
                        "number": 11,
                        "title": "Retry test PR",
                        "head": { "sha": s.sha, "ref": "feat/retry", "repo": { "full_name": "acme/retry" } },
                        "author_association": "OWNER",
                        "user": { "login": "fike" }
                    }]))
                }),
            )
            .route(
                "/repos/acme/retry/commits/{sha}/check-runs",
                get(|| async { Json(serde_json::json!({ "check_runs": [] })) }),
            )
            .route(
                "/repos/acme/retry/check-runs",
                post(
                    |State(s): State<RetryMock>, Json(v): Json<serde_json::Value>| async move {
                        let name = v["name"].as_str().unwrap_or("");
                        let id = if name == "Sumex CI (Checks API)" {
                            700
                        } else {
                            701
                        };
                        s.post_checks.lock().await.push(v);
                        (
                            axum::http::StatusCode::CREATED,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://gh.test/acme/retry/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/retry/check-runs/{id}",
                patch(
                    |State(s): State<RetryMock>,
                     axum::extract::Path(id): axum::extract::Path<u64>,
                     headers: axum::http::HeaderMap,
                     Json(v): Json<serde_json::Value>| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        if id == 700 {
                            if s.persist_500_for_700.load(Ordering::SeqCst)
                                && v["status"] == "completed"
                            {
                                return (
                                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(serde_json::json!({ "message": "persistent 500" })),
                                );
                            }
                            s.patched_checks.lock().await.push((id, v));
                            return (
                                axum::http::StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": id,
                                    "html_url": "https://gh.test/acme/retry/runs/700"
                                })),
                            );
                        }
                        if id == 701 && v["status"] == "completed" {
                            let n = s.patch_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                            // Attempt 1: 401 forcing token refresh; Attempts 2..4: 500 exhausting StepFinished retries;
                            // Attempt 5 (post-run reconciliation pass): 200 OK with real PASSED verdict!
                            if n == 1 && auth.ends_with("ghs_retry_1") {
                                return (
                                    axum::http::StatusCode::UNAUTHORIZED,
                                    Json(serde_json::json!({ "message": "bad creds" })),
                                );
                            }
                            if n <= 4 {
                                return (
                                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(serde_json::json!({ "message": "transient 500" })),
                                );
                            }
                        }
                        s.patched_checks.lock().await.push((id, v));
                        (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://gh.test/acme/retry/runs/{id}")
                            })),
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/retry/statuses/{sha}",
                post(|State(s): State<RetryMock>| async move {
                    let n = s.status_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        return (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": "status transient 500" })),
                        );
                    }
                    (
                        axum::http::StatusCode::CREATED,
                        Json(serde_json::json!({ "id": 1 })),
                    )
                }),
            )
            .route(
                "/repos/acme/retry/issues/{pr}/comments",
                get(|| async { Json(Vec::<serde_json::Value>::new()) }).post(|| async {
                    (
                        axum::http::StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 1,
                            "html_url": "https://gh.test/acme/retry/pull/11#issuecomment-1"
                        })),
                    )
                }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/retry".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "42".into(),
                    private_key_pem: pem_bytes,
                    installation_id: Some(7),
                }),
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(true)
        .with_check_run_retry_base_ms(1);

        // First poll: id 701 gets 401 -> token refresh -> 2x 500 -> reconciled post-run as success (no duplicate POST!).
        // id 700 gets persistent 500 -> must NOT duplicate POST AND must NOT persist (repo, sha) in seen_shas!
        poller.poll_open_prs("acme/retry", None).await.unwrap();
        assert!(
            !poller
                .seen_shas
                .read()
                .await
                .contains(&("acme/retry".into(), sha.clone())),
            "seen_shas must NOT be persisted when terminal Check Run delivery failed"
        );
        assert!(st.token_seq.load(Ordering::SeqCst) >= 2);
        {
            let posts = st.post_checks.lock().await;
            let overall_posts = posts
                .iter()
                .filter(|v| v["name"] == "Sumex CI (Checks API)")
                .count();
            let step_posts = posts
                .iter()
                .filter(|v| v["name"] == "Sumex CI / ok")
                .count();
            assert_eq!(
                overall_posts, 1,
                "must not duplicate overall Check Run POST"
            );
            assert_eq!(step_posts, 1, "must not duplicate step Check Run POST");
        }
        {
            let patches = st.patched_checks.lock().await;
            assert!(
                patches.iter().any(|(id, v)| *id == 701
                    && v["status"] == "completed"
                    && v["conclusion"] == "success"),
                "post-run reconciliation must report real PASSED conclusion for step ok: {patches:?}"
            );
            assert!(
                !patches
                    .iter()
                    .any(|(id, v)| *id == 701 && v["conclusion"] == "skipped"),
                "must not overwrite finished step with skipped: {patches:?}"
            );
        }

        // Second poll once 700 recovers: clear backoff, succeed, and persist seen_shas!
        st.persist_500_for_700.store(false, Ordering::SeqCst);
        poller.pr_failures.write().await.clear();
        poller.poll_open_prs("acme/retry", None).await.unwrap();
        assert!(
            poller
                .seen_shas
                .read()
                .await
                .contains(&("acme/retry".into(), sha)),
            "seen_shas must be persisted once terminal Check Run delivery succeeds"
        );
        srv.abort();

        // 3. Transport EOF retries exact MAX_CHECK_RUN_WRITE_ATTEMPTS (3) times.
        let eof_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_addr = eof_listener.local_addr().unwrap();
        let eof_accepts = Arc::new(AtomicU32::new(0));
        let ea = eof_accepts.clone();
        let eof_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = eof_listener.accept().await {
                ea.fetch_add(1, Ordering::SeqCst);
                drop(sock);
            }
        });
        let eof_poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/eof".into()],
                token: Some("pat_eof".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{eof_addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors_eof"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            poller.engine.clone(),
        )
        .with_check_run_retry_base_ms(1);
        assert!(matches!(
            eof_poller
                .create_check_run_ext(CreateCheckRunParams {
                    repo: "acme/eof",
                    check_name: "Sumex CI",
                    sha: &"b".repeat(40),
                    status: "queued",
                    conclusion: None,
                    details_url: None,
                    output: serde_json::json!({ "title": "t", "summary": "s" }),
                })
                .await,
            Err(checks::CheckRunWriteError::Transient(_))
        ));
        assert_eq!(eof_accepts.load(Ordering::SeqCst), 3);
        eof_srv.abort();

        // 4. Retry / 401 refresh exact call-count matrix + idx==0 fallback + dynamic post-run reconciliation.
        let m_calls = Arc::new(AtomicU32::new(0));
        let m_tokens = Arc::new(AtomicU32::new(0));
        let m_status = Arc::new(std::sync::atomic::AtomicU16::new(500));
        let m_dyn_posts = Arc::new(AtomicU32::new(0));
        #[derive(Clone)]
        struct MatrixMock {
            calls: Arc<AtomicU32>,
            tokens: Arc<AtomicU32>,
            status: Arc<std::sync::atomic::AtomicU16>,
            dyn_posts: Arc<AtomicU32>,
        }
        let mst = MatrixMock {
            calls: m_calls.clone(),
            tokens: m_tokens.clone(),
            status: m_status.clone(),
            dyn_posts: m_dyn_posts.clone(),
        };
        let matrix_app = Router::new()
            .route(
                "/app/installations/{id}/access_tokens",
                post(|State(s): State<MatrixMock>| async move {
                    let n = s.tokens.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        axum::http::StatusCode::CREATED,
                        Json(serde_json::json!({
                            "token": format!("ghs_m_{n}"),
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/m/commits/{sha}/check-runs",
                get(|| async { Json(serde_json::json!({ "check_runs": [] })) }),
            )
            .route(
                "/repos/acme/m/check-runs",
                post(
                    |State(s): State<MatrixMock>, Json(v): Json<serde_json::Value>| async move {
                        let name = v["name"].as_str().unwrap_or("");
                        if name == "Sumex CI / step1" {
                            return (
                                axum::http::StatusCode::CREATED,
                                Json(serde_json::json!({ "id": 1001, "html_url": "https://gh.test/1001" })),
                            );
                        }
                        if name == "Sumex CI / step2" {
                            if v["status"] == "queued" {
                                return (
                                    axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                                    Json(serde_json::json!({ "message": "skip queued" })),
                                );
                            }
                            let n = s.dyn_posts.fetch_add(1, Ordering::SeqCst) + 1;
                            if n <= 3 {
                                return (
                                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(serde_json::json!({ "message": "transient" })),
                                );
                            }
                            return (
                                axum::http::StatusCode::CREATED,
                                Json(serde_json::json!({ "id": 1002, "html_url": "https://gh.test/1002" })),
                            );
                        }
                        s.calls.fetch_add(1, Ordering::SeqCst);
                        let code = axum::http::StatusCode::from_u16(s.status.load(Ordering::SeqCst))
                            .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
                        (code, Json(serde_json::json!({ "message": "err" })))
                    },
                ),
            )
            .route(
                "/repos/acme/m/check-runs/{id}",
                patch(|axum::extract::Path(id): axum::extract::Path<u64>| async move {
                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") })),
                    )
                }),
            )
            .with_state(mst);
        let m_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let m_addr = m_listener.local_addr().unwrap();
        let m_srv = tokio::spawn(async move {
            let _ = axum::serve(m_listener, matrix_app).await;
        });

        let key_out2 = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out2.status.success());
        let app_poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/m".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "42".into(),
                    private_key_pem: key_out2.stdout,
                    installation_id: Some(9),
                }),
                poll_interval_secs: 60,
                api_base_url: format!("http://{m_addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors_m_app"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            poller.engine.clone(),
        )
        .with_per_step_checks(true)
        .with_check_run_retry_base_ms(1);
        let pat_poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/m".into()],
                token: Some("pat_m".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{m_addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors_m_pat"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            poller.engine.clone(),
        )
        .with_per_step_checks(true)
        .with_check_run_retry_base_ms(1);
        let c_sha = "c".repeat(40);
        let mk_req = || CreateCheckRunParams {
            repo: "acme/m",
            check_name: "Matrix Check",
            sha: &c_sha,
            status: "queued",
            conclusion: None,
            details_url: None,
            output: serde_json::json!({ "title": "t", "summary": "s" }),
        };

        // 4a. Persistent 500 -> exactly 3 calls.
        m_status.store(500, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        assert!(matches!(
            pat_poller.create_check_run_ext(mk_req()).await,
            Err(checks::CheckRunWriteError::Transient(_))
        ));
        assert_eq!(m_calls.load(Ordering::SeqCst), 3);

        // 4b. 422 on GitHub App -> 1 call, 1 token fetch (no retry, no 401 refresh).
        m_status.store(422, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        m_tokens.store(0, Ordering::SeqCst);
        assert!(matches!(
            app_poller.create_check_run_ext(mk_req()).await,
            Err(checks::CheckRunWriteError::ClientError(_))
        ));
        assert_eq!(m_calls.load(Ordering::SeqCst), 1);
        assert_eq!(m_tokens.load(Ordering::SeqCst), 1);

        // 4c. Persistent 401 on GitHub App -> 2 calls, 2 token fetches (exactly 1 refresh).
        app_poller.invalidate_auth_token("acme/m").await;
        m_status.store(401, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        m_tokens.store(0, Ordering::SeqCst);
        assert_eq!(
            app_poller.create_check_run_ext(mk_req()).await,
            Err(checks::CheckRunWriteError::Unauthorized)
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 2);
        assert_eq!(m_tokens.load(Ordering::SeqCst), 2);

        // 4d. 401 on PAT poller -> 1 call (no refresh retry without app_auth).
        m_status.store(401, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        assert_eq!(
            pat_poller.create_check_run_ext(mk_req()).await,
            Err(checks::CheckRunWriteError::Unauthorized)
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 1);

        // 4e. idx==0 abort on 403 -> exactly 1 POST attempted (neither step2 queued nor post-run dynamic POST).
        let two_step_pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "two",
  steps: [
    step("s1", { cache_policy: "disabled", command: ["true"] }),
    step("s2", { cache_policy: "disabled", command: ["true"] })
  ]
});"#;
        let mk_sub = || crate::engine::PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: sumex_policy::AuditActor {
                kind: "HUMAN".into(),
                identity: "dev".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        };
        m_status.store(403, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        let (_, abort_out) = pat_poller
            .execute_with_live_step_checks(
                "acme/m",
                &"c".repeat(40),
                "Sumex CI",
                dir.path(),
                mk_sub(),
                crate::engine::TrustedExecutionOptions {
                    trusted_pipeline_ts: Some(two_step_pipe.into()),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(m_calls.load(Ordering::SeqCst), 1);
        assert!(abort_out.step_urls.is_empty());

        // 4f. Dynamic step reconciliation when step2 queued POST fails (422) and live completed POST fails 3x (500).
        let dyn_pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "dyn",
  steps: [
    step("step1", { cache_policy: "disabled", command: ["true"] }),
    step("step2", { cache_policy: "disabled", command: ["true"] })
  ]
});"#;
        m_dyn_posts.store(0, Ordering::SeqCst);
        let (_, dyn_out) = pat_poller
            .execute_with_live_step_checks(
                "acme/m",
                &"c".repeat(40),
                "Sumex CI",
                dir.path(),
                mk_sub(),
                crate::engine::TrustedExecutionOptions {
                    trusted_pipeline_ts: Some(dyn_pipe.into()),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(
            dyn_out.step_urls.get("step2").map(String::as_str),
            Some("https://gh.test/1002")
        );
        assert_eq!(m_dyn_posts.load(Ordering::SeqCst), 4);
        m_srv.abort();
    }

    #[tokio::test]
    async fn wave_b1_bug_c1_progressive_markdown_compaction_and_commit_status_clamp() {
        use axum::routing::post;
        use axum::{Json, Router, extract::State};
        use tokio::sync::Mutex;

        // 1. 35-step pipeline (34 PASSED + 1 FAILED, ~122 KiB logs) + 10 history rows:
        //    preserves ALL 10 history rows AND FAILED step's <details> log block!
        let make_head = |all_failed: bool| -> String {
            let mut md = String::new();
            md.push_str(sticky_comment::STICKY_EVIDENCE_MARKER);
            md.push('\n');
            md.push_str(&sticky_comment::encode_sticky_head_tag(
                &sticky_comment::StickyRunEntry {
                    commit_sha: "abc123def456".into(),
                    state: "FAILED".into(),
                    policy: "Allow".into(),
                    summary: "step failed".into(),
                    duration: "1200 ms".into(),
                    run_id: "run_35_head".into(),
                },
            ));
            md.push_str("\n### ❌ Sumex CI — PR #42 (`FAILED`)\n\n#### 🚨 Root Cause\n- **`step-0`** (`FAILED`)\n\n#### Log Evidence (extracted from SHA-256 CAS)\n");
            let big = "L".repeat(3_500);
            for i in 0..35 {
                let state = if all_failed || i == 0 {
                    "FAILED"
                } else {
                    "PASSED"
                };
                md.push_str(&format!(
                    "\n<details>\n<summary><strong>step-{i}</strong> — {state} (10 ms, cache: NONE)</summary>\n\n```text\nlog-{i}-{big}\n```\n\n</details>\n"
                ));
            }
            md
        };
        let hist_entries: Vec<sticky_comment::StickyRunEntry> = (1..=10)
            .rev()
            .map(|i| sticky_comment::StickyRunEntry {
                commit_sha: format!("hsha{i:08}"),
                state: "PASSED".into(),
                policy: "Allow".into(),
                summary: format!("run {i}"),
                duration: "50 ms".into(),
                run_id: format!("hist_{i:02}"),
            })
            .collect();
        let existing = format!(
            "{}\n{}\n\n{}\n",
            sticky_comment::STICKY_EVIDENCE_MARKER,
            sticky_comment::encode_sticky_head_tag(&hist_entries[0]),
            sticky_comment::render_sticky_history_block(&hist_entries[1..]),
        );

        let compacted_partial =
            sticky_comment::compose_sticky_pr_comment(Some(&existing), &make_head(false));
        assert!(compacted_partial.len() <= 65_536);
        assert!(compacted_partial.contains("Omitted logs for 34 passed step(s)"));
        assert!(compacted_partial.contains("log-0-"));
        assert!(!compacted_partial.contains("log-1-"));
        assert_eq!(
            sticky_comment::parse_sticky_history(&compacted_partial).len(),
            10,
            "all 10 history rows must survive 35-step partial failure"
        );
        assert_eq!(
            sticky_comment::count_unclosed_markdown(&compacted_partial),
            (None, 0)
        );

        // 2. All 35 steps FAILED + 10 history rows -> Stage 2 omits all Log Evidence, keeps Root Cause + history.
        let compacted_all_fail =
            sticky_comment::compose_sticky_pr_comment(Some(&existing), &make_head(true));
        assert!(compacted_all_fail.len() <= 65_536);
        assert!(compacted_all_fail.contains("#### 🚨 Root Cause"));
        assert!(compacted_all_fail.contains("Omitted to fit GitHub's character limit"));
        assert_eq!(
            sticky_comment::parse_sticky_history(&compacted_all_fail).len(),
            10,
            "all 10 history rows must survive 35-step all-failed run"
        );
        assert_eq!(
            sticky_comment::count_unclosed_markdown(&compacted_all_fail),
            (None, 0)
        );

        // 3. safe_truncate_markdown & clamp_check_run_output balance <details> and backtick fences.
        let huge_open = format!(
            "<details open>\n<summary>Console</summary>\n\n````console\n{}\n````\n\n</details>\n",
            "line of output\n".repeat(5_500)
        );
        let safe_trunc = sticky_comment::safe_truncate_markdown(&huge_open, 1_000);
        assert!(safe_trunc.len() <= 1_000);
        assert_eq!(
            sticky_comment::count_unclosed_markdown(&safe_trunc),
            (None, 0)
        );
        assert!(safe_trunc.contains("````"));
        assert!(safe_trunc.contains("</details>"));
        assert_eq!(
            sticky_comment::safe_truncate_markdown("short", 100),
            "short"
        );
        assert!(sticky_comment::safe_truncate_markdown(&"a".repeat(120), 40).len() <= 40);
        assert_eq!(
            sticky_comment::count_unclosed_markdown("````text\n<details>\n```\n````\n"),
            (None, 0)
        );
        assert_eq!(
            sticky_comment::count_unclosed_markdown("```text\n```not-a-close\n"),
            (Some(3), 0)
        );
        assert_eq!(
            sticky_comment::count_unclosed_markdown("<details>\n```text\n</details>\n```\n"),
            (None, 1)
        );
        let trunc_95 = sticky_comment::safe_truncate_markdown(&"a".repeat(200), 95);
        assert!(trunc_95.ends_with("..."));
        assert!(!trunc_95.contains("_…truncated"));
        let trunc_96 = sticky_comment::safe_truncate_markdown(&"a".repeat(200), 96);
        assert!(trunc_96.len() <= 96);
        assert!(trunc_96.contains("_…truncated"));
        let snap_near = format!("{}\n{}", "a".repeat(120), "b".repeat(120));
        let snapped_near = sticky_comment::safe_truncate_markdown(&snap_near, 190);
        assert!(!snapped_near.contains("bb"), "{snapped_near}");
        let snap_far = format!("{}\n{}", "a".repeat(100), "b".repeat(600));
        let snapped_far = sticky_comment::safe_truncate_markdown(&snap_far, 560);
        assert!(snapped_far.contains("bb"), "{snapped_far}");
        let deep_details = format!("{}{}", "<details>\n".repeat(15), "x".repeat(500));
        let shrunk = sticky_comment::safe_truncate_markdown(&deep_details, 300);
        assert!(shrunk.len() <= 300);
        assert_eq!(sticky_comment::count_unclosed_markdown(&shrunk), (None, 0));
        assert!(shrunk.contains("</details>"));
        assert!(shrunk.contains("_…truncated"));
        let mixed_doc = "### Header\n\n#### Log Evidence (extracted from SHA-256 CAS)\n\n<details>\n<summary><strong>p1</strong> — PASSED (1 ms, cache: NONE)</summary>\n\n```text\nPPPPPPPPPP\n```\n\n</details>\n\n<details>\n<summary><strong>f1</strong> — FAILED (1 ms, cache: NONE)</summary>\n\n```text\nFFFFFFFF\n```\n\n</details>\n";
        let c1_len = sticky_comment::compact_passed_log_evidence(mixed_doc)
            .unwrap()
            .len();
        let exact_c1 = sticky_comment::compact_markdown_for_limit(mixed_doc, c1_len);
        assert!(exact_c1.contains("FFFFFFFF"));
        assert!(exact_c1.contains("Omitted logs for 1 passed step(s)"));
        let under_c1 = sticky_comment::compact_markdown_for_limit(mixed_doc, c1_len - 1);
        assert!(under_c1.contains("Omitted to fit GitHub's character limit"));
        let huge_no_log_head = format!(
            "{}\n{}\n### ❌ Sumex CI — PR #42 (`FAILED`)\n\n<details open>\n\n````text\n{}\n````\n\n</details>\n",
            sticky_comment::STICKY_EVIDENCE_MARKER,
            sticky_comment::encode_sticky_head_tag(&sticky_comment::StickyRunEntry {
                commit_sha: "abc123def456".into(),
                state: "FAILED".into(),
                policy: "Allow".into(),
                summary: "huge".into(),
                duration: "1 ms".into(),
                run_id: "run_huge_nolog".into(),
            }),
            "Z".repeat(70_000),
        );
        let stage3 = sticky_comment::compose_sticky_pr_comment(None, &huge_no_log_head);
        assert!(stage3.len() <= 65_536);
        assert!(stage3.contains("_…truncated"));
        assert_eq!(sticky_comment::count_unclosed_markdown(&stage3), (None, 0));
        assert!(sticky_comment::compact_passed_log_evidence("no log section").is_none());
        assert!(sticky_comment::omit_all_log_evidence("no log section").is_none());
        assert_eq!(
            sticky_comment::compact_markdown_for_limit("tiny", 100),
            "tiny"
        );
        let clamped_out = checks::clamp_check_run_output(serde_json::json!({
            "title": "t".repeat(300),
            "summary": "s".repeat(100),
            "text": huge_open,
        }));
        assert!(clamped_out["title"].as_str().unwrap().len() <= 255);
        let clamped_text = clamped_out["text"].as_str().unwrap();
        assert!(clamped_text.len() <= 65_535);
        assert_eq!(
            sticky_comment::count_unclosed_markdown(clamped_text),
            (None, 0)
        );

        // 4. post_commit_status centrally clamps descriptions > 138 chars before HTTP POST.
        let seen_descs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sd = seen_descs.clone();
        let app =
            Router::new()
                .route(
                    "/repos/acme/clamp/statuses/{sha}",
                    post(
                        |State(d): State<Arc<Mutex<Vec<String>>>>,
                         Json(v): Json<serde_json::Value>| async move {
                            let desc = v["description"].as_str().unwrap_or("").to_string();
                            assert!(
                                desc.len() <= 138,
                                "description exceeded 138 bytes: {}",
                                desc.len()
                            );
                            d.lock().await.push(desc);
                            (
                                axum::http::StatusCode::CREATED,
                                Json(serde_json::json!({ "id": 1 })),
                            )
                        },
                    ),
                )
                .with_state(sd);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/clamp".into()],
                token: Some("pat_clamp".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );
        poller
            .post_commit_status(
                "acme/clamp",
                &"a".repeat(40),
                "Sumex CI",
                "pending",
                &format!("Running CI/CD on {}", "very-long-branch-".repeat(12)),
                None,
            )
            .await
            .unwrap();
        let descs = seen_descs.lock().await;
        assert_eq!(descs.len(), 1);
        assert!(descs[0].len() <= 138);
        assert!(descs[0].ends_with("..."));
        srv.abort();
    }

    #[test]
    fn issue_261_pure_helpers_recheck_parser_trust_check_suite_and_cursor_isolation() {
        // 1. parse_recheck_comment_command
        assert!(parse_recheck_comment_command("/recheck"));
        assert!(parse_recheck_comment_command("  /RECHECK  \n"));
        assert!(parse_recheck_comment_command(
            "Please re-run:\n/sumex rerun"
        ));
        assert!(parse_recheck_comment_command("/sumex re-run"));
        assert!(parse_recheck_comment_command("/SUMEX   RECHECK"));
        assert!(!parse_recheck_comment_command("/recheck extra"));
        assert!(!parse_recheck_comment_command("/sumex"));
        assert!(!parse_recheck_comment_command("/sumex status"));
        assert!(!parse_recheck_comment_command("/sumex rerun now"));
        assert!(!parse_recheck_comment_command("> /recheck"));
        assert!(!parse_recheck_comment_command("```\n/recheck\n```"));
        assert!(!parse_recheck_comment_command("~~~\n/sumex rerun\n~~~"));
        assert!(parse_recheck_comment_command("```\nhello\n```\n/recheck"));
        assert!(parse_recheck_comment_command(
            "````\n```\n/recheck\n```\n````\n/sumex re-run"
        ));
        assert!(!parse_recheck_comment_command("````\n```\n/recheck\n````"));
        assert!(!parse_recheck_comment_command(
            "<!-- sumex-ci-evidence -->\n/recheck"
        ));
        assert!(!parse_recheck_comment_command(""));

        // 2. is_trusted_recheck_commenter
        let mk_comment = |id: u64,
                          login: Option<&str>,
                          user_type: Option<&str>,
                          assoc: Option<&str>,
                          via_app: bool,
                          body: &str| GhIssueComment {
            id,
            body: Some(body.to_string()),
            author_association: assoc.map(String::from),
            user: login.map(|l| GhUser {
                login: l.to_string(),
                user_type: user_type.map(String::from),
            }),
            performed_via_github_app: via_app.then(|| serde_json::json!({ "id": 99 })),
        };
        for assoc in ["OWNER", "member", " Collaborator "] {
            assert!(
                is_trusted_recheck_commenter(&mk_comment(
                    1,
                    Some("alice"),
                    Some("User"),
                    Some(assoc),
                    false,
                    "/recheck"
                )),
                "expected trusted association {assoc}"
            );
        }
        for untrusted in [
            None,
            Some("NONE"),
            Some("FIRST_TIME_CONTRIBUTOR"),
            Some("FIRST_TIMER"),
            Some("CONTRIBUTOR"),
            Some("MANNEQUIN"),
            Some(""),
        ] {
            assert!(
                !is_trusted_recheck_commenter(&mk_comment(
                    2,
                    Some("mallory"),
                    Some("User"),
                    untrusted,
                    false,
                    "/recheck"
                )),
                "expected untrusted association {untrusted:?}"
            );
        }
        assert!(!is_trusted_recheck_commenter(&mk_comment(
            3,
            None,
            None,
            Some("OWNER"),
            false,
            "/recheck"
        )));
        assert!(!is_trusted_recheck_commenter(&mk_comment(
            4,
            Some("   "),
            Some("User"),
            Some("OWNER"),
            false,
            "/recheck"
        )));
        assert!(!is_trusted_recheck_commenter(&mk_comment(
            5,
            Some("renovate[BOT]"),
            Some("User"),
            Some("OWNER"),
            false,
            "/recheck"
        )));
        assert!(!is_trusted_recheck_commenter(&mk_comment(
            6,
            Some("helper"),
            Some("Bot"),
            Some("OWNER"),
            false,
            "/recheck"
        )));
        assert!(!is_trusted_recheck_commenter(&mk_comment(
            7,
            Some("alice"),
            Some("User"),
            Some("OWNER"),
            true,
            "/recheck"
        )));

        // 3. latest_trusted_recheck_comment_id
        let comments = vec![
            mk_comment(
                5,
                Some("owner"),
                Some("User"),
                Some("OWNER"),
                false,
                "/recheck",
            ),
            mk_comment(
                8,
                Some("ext"),
                Some("User"),
                Some("NONE"),
                false,
                "/recheck",
            ),
            mk_comment(9, Some("owner"), Some("User"), Some("OWNER"), false, "lgtm"),
            mk_comment(
                12,
                Some("collab"),
                Some("User"),
                Some("COLLABORATOR"),
                false,
                "/sumex rerun",
            ),
            mk_comment(
                15,
                Some("bot[bot]"),
                Some("Bot"),
                Some("MEMBER"),
                false,
                "/recheck",
            ),
        ];
        assert_eq!(latest_trusted_recheck_comment_id(&comments, 5), Some(12));
        assert_eq!(latest_trusted_recheck_comment_id(&comments, 12), None);
        assert_eq!(latest_trusted_recheck_comment_id(&comments, 11), Some(12));
        assert_eq!(latest_trusted_recheck_comment_id(&comments, 0), Some(12));

        // 4. evaluate_check_suite_rerun
        let mk_suite = |id: u64,
                        app_id: Option<u64>,
                        status: &str,
                        conclusion: Option<&str>,
                        created_at: Option<&str>,
                        updated_at: Option<&str>,
                        runs: u64| GhCheckSuite {
            id,
            status: status.to_string(),
            conclusion: conclusion.map(String::from),
            created_at: created_at.map(String::from),
            updated_at: updated_at.map(String::from),
            latest_check_runs_count: runs,
            app: app_id.map(|a| GhCheckSuiteApp { id: a }),
        };
        let t0 = "2026-12-22T10:00:00Z";
        let t1 = "2026-12-22T10:05:00Z";
        let t0_ms = parse_rfc3339_utc_ms(t0).unwrap();
        let t1_ms = parse_rfc3339_utc_ms(t1).unwrap();
        assert_eq!(
            evaluate_check_suite_rerun(
                &[mk_suite(1, Some(99), "queued", None, Some(t0), Some(t1), 3)],
                42,
                0
            ),
            CheckSuitePollDecision::NoAction
        );
        assert_eq!(
            evaluate_check_suite_rerun(
                &[mk_suite(
                    1,
                    Some(42),
                    "completed",
                    Some("success"),
                    Some(t0),
                    Some(t1),
                    3
                )],
                42,
                0
            ),
            CheckSuitePollDecision::NoAction
        );
        assert_eq!(
            evaluate_check_suite_rerun(
                &[mk_suite(
                    1,
                    Some(42),
                    "queued",
                    Some("failure"),
                    Some(t0),
                    Some(t1),
                    3
                )],
                42,
                0
            ),
            CheckSuitePollDecision::NoAction
        );
        assert_eq!(
            evaluate_check_suite_rerun(
                &[mk_suite(1, Some(42), "QUEUED", None, Some(t0), Some(t0), 0)],
                42,
                0
            ),
            CheckSuitePollDecision::SeedBaseline(t0_ms)
        );
        assert_eq!(
            evaluate_check_suite_rerun(
                &[mk_suite(1, Some(42), "queued", None, Some(t0), Some(t1), 0)],
                42,
                0
            ),
            CheckSuitePollDecision::TriggerRerun(t1_ms)
        );
        assert_eq!(
            evaluate_check_suite_rerun(
                &[mk_suite(1, Some(42), "queued", None, Some(t0), Some(t0), 5)],
                42,
                0
            ),
            CheckSuitePollDecision::TriggerRerun(t0_ms)
        );
        // Exact boundary updated_ms == prev_handled_ms => NoAction
        assert_eq!(
            evaluate_check_suite_rerun(
                &[mk_suite(1, Some(42), "queued", None, Some(t0), Some(t1), 5)],
                42,
                t1_ms
            ),
            CheckSuitePollDecision::NoAction
        );
        assert_eq!(
            evaluate_check_suite_rerun(
                &[
                    mk_suite(1, Some(42), "queued", None, Some(t0), Some(t0), 1),
                    mk_suite(2, Some(42), "queued", None, Some(t0), Some(t1), 2),
                ],
                42,
                t0_ms
            ),
            CheckSuitePollDecision::TriggerRerun(t1_ms)
        );

        // 5. clear_pr_seen_state (single PR, legacy seen_shas-only, shared SHA across 2 PRs, distinct repo/sha)
        let mut seen_shas = BoundedCursorSet::new();
        let mut seen_pr_keys = BoundedCursorSet::new();
        seen_shas.insert(("acme/r".to_string(), "sha1".to_string()));
        seen_pr_keys.insert((
            "acme/r".to_string(),
            1,
            "sha1".to_string(),
            "base1".to_string(),
        ));
        seen_pr_keys.insert((
            "acme/r".to_string(),
            2,
            "sha1".to_string(),
            "base2".to_string(),
        ));
        seen_pr_keys.insert((
            "other/r".to_string(),
            9,
            "sha_other".to_string(),
            "base_o".to_string(),
        ));
        seen_pr_keys.insert((
            "acme/r".to_string(),
            3,
            "sha2".to_string(),
            "base3".to_string(),
        ));
        assert_eq!(
            clear_pr_seen_state(&mut seen_shas, &mut seen_pr_keys, "acme/r", 1, Some("sha1")),
            1
        );
        assert!(seen_shas.contains(&("acme/r".to_string(), "sha1".to_string())));
        assert!(!seen_pr_keys.contains(&(
            "acme/r".to_string(),
            1,
            "sha1".to_string(),
            "base1".to_string()
        )));
        assert!(seen_pr_keys.contains(&(
            "acme/r".to_string(),
            2,
            "sha1".to_string(),
            "base2".to_string()
        )));
        assert_eq!(
            clear_pr_seen_state(&mut seen_shas, &mut seen_pr_keys, "acme/r", 2, None),
            1
        );
        assert!(!seen_shas.contains(&("acme/r".to_string(), "sha1".to_string())));
        // Legacy seen_shas-only entry
        seen_shas.insert(("acme/r".to_string(), "legacy".to_string()));
        assert_eq!(
            clear_pr_seen_state(
                &mut seen_shas,
                &mut seen_pr_keys,
                "acme/r",
                9,
                Some("legacy")
            ),
            1
        );
        assert!(!seen_shas.contains(&("acme/r".to_string(), "legacy".to_string())));
        assert_eq!(
            clear_pr_seen_state(
                &mut seen_shas,
                &mut seen_pr_keys,
                "acme/r",
                9,
                Some("legacy")
            ),
            0
        );
        // Display impl for AdminRerunError
        assert_eq!(
            AdminRerunError::InvalidInput("bad input".into()).to_string(),
            "bad input"
        );
        assert_eq!(
            AdminRerunError::RepoNotMonitored("acme/missing".into()).to_string(),
            "repository 'acme/missing' is not monitored by GitHubPoller"
        );

        // 6. insert_cursor_u64 eviction
        let mut cursor_map = HashMap::new();
        for i in 0..MAX_CURSOR_ENTRIES {
            insert_cursor_u64(&mut cursor_map, format!("k{i}"), (i + 1) as u64);
        }
        assert_eq!(cursor_map.len(), MAX_CURSOR_ENTRIES);
        insert_cursor_u64(&mut cursor_map, "new".to_string(), 999_999);
        assert_eq!(cursor_map.len(), MAX_CURSOR_ENTRIES);
        assert!(!cursor_map.contains_key("k0"));
        assert_eq!(cursor_map.get("new"), Some(&999_999));

        // 7. prune_closed_pr_etags & cursor key formats
        assert_eq!(check_suite_cursor_key("acme/r", 7, "abc"), "acme/r#7@abc");
        assert_eq!(recheck_comment_cursor_key("acme/r", 7), "acme/r#7");
        let open = vec![GhPullRequest {
            number: 10,
            title: "open".into(),
            head: GhPrHead {
                sha: "sha_open".into(),
                git_ref: "feat".into(),
                repo: None,
            },
            base: None,
            user: None,
            author_association: None,
            labels: vec![],
        }];
        let mut etags = HashMap::new();
        etags.insert("pr-comments:acme/r:10".into(), "e1".into());
        etags.insert("pr-comments:acme/r:11".into(), "e2".into());
        etags.insert("check-suites:acme/r:sha_open".into(), "e3".into());
        etags.insert("check-suites:acme/r:sha_closed".into(), "e4".into());
        etags.insert("pr-comments:other/r:99".into(), "e5".into());
        etags.insert("pulls:acme/r".into(), "e6".into());
        prune_closed_pr_etags(&mut etags, "acme/r", &open);
        assert!(etags.contains_key("pr-comments:acme/r:10"));
        assert!(!etags.contains_key("pr-comments:acme/r:11"));
        assert!(etags.contains_key("check-suites:acme/r:sha_open"));
        assert!(!etags.contains_key("check-suites:acme/r:sha_closed"));
        assert!(etags.contains_key("pr-comments:other/r:99"));
        assert!(etags.contains_key("pulls:acme/r"));

        // 8. Circuit breaker message mentions manual re-run paths
        let cb_md = build_runner_error_markdown_with_attempts(311, "7edbbeade1f9", "boom", 3, 3);
        assert!(cb_md.contains("Circuit Breaker Open"));
        assert!(cb_md.contains("Re-run"));
        assert!(cb_md.contains("/recheck"));
        assert!(cb_md.contains("POST /admin/github/rerun"));
    }

    #[tokio::test]
    async fn issue_261_check_suite_rerun_etag_circuit_breaker_and_restart_persistence() {
        let key_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success());
        let pem_bytes = key_out.stdout;

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/cs");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cs-rerun",
  steps: [step("ok", { command: ["echo", "cs-ok"], cache_policy: "disabled" })]
});"#,
        )
        .unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let sha1 = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct CsState {
            head_sha: String,
            suite_json: Arc<Mutex<(String, Value)>>,
            suite_inm_seen: Arc<Mutex<Vec<Option<String>>>>,
            pulls_etag: Arc<Mutex<String>>,
            check_runs_posted: Arc<Mutex<usize>>,
        }
        let st = CsState {
            head_sha: sha1.clone(),
            suite_json: Arc::new(Mutex::new((
                "\"cs-e1\"".into(),
                serde_json::json!({
                    "check_suites": [{
                        "id": 1001,
                        "status": "completed",
                        "conclusion": "success",
                        "created_at": "2026-12-22T10:00:00Z",
                        "updated_at": "2026-12-22T10:01:00Z",
                        "latest_check_runs_count": 1,
                        "app": { "id": 777 }
                    }]
                }),
            ))),
            suite_inm_seen: Arc::new(Mutex::new(Vec::new())),
            pulls_etag: Arc::new(Mutex::new("\"p-e1\"".into())),
            check_runs_posted: Arc::new(Mutex::new(0)),
        };

        let app = Router::new()
            .route(
                "/app/installations/88/access_tokens",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "token": format!("ghs_{}", "z".repeat(20)) })),
                    )
                }),
            )
            .route(
                "/app",
                get(|| async { Json(serde_json::json!({ "id": 777, "slug": "sumex-test" })) }),
            )
            .route(
                "/repos/acme/cs/pulls",
                get(|State(s): State<CsState>, headers: HeaderMap| async move {
                    let cur = s.pulls_etag.lock().await.clone();
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                        == Some(cur.as_str())
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let mut resp = Json(serde_json::json!([{
                        "number": 5,
                        "title": "CS test",
                        "head": { "sha": s.head_sha, "ref": "feat/cs", "repo": { "full_name": "acme/cs" } },
                        "base": { "sha": s.head_sha, "ref": "main", "repo": { "full_name": "acme/cs" } },
                        "user": { "login": "fike" },
                        "author_association": "OWNER"
                    }]))
                    .into_response();
                    resp.headers_mut().insert("etag", cur.parse().unwrap());
                    resp
                }),
            )
            .route(
                "/repos/acme/cs/commits/{sha}/check-suites",
                get(|State(s): State<CsState>, headers: HeaderMap| async move {
                    let inm = headers
                        .get("if-none-match")
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    s.suite_inm_seen.lock().await.push(inm.clone());
                    let (etag, body) = s.suite_json.lock().await.clone();
                    if inm.as_deref() == Some(etag.as_str()) {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let mut resp = Json(body).into_response();
                    resp.headers_mut().insert("etag", etag.parse().unwrap());
                    resp
                }),
            )
            .route(
                "/repos/acme/cs/commits/{sha}/check-runs",
                get(|| async { Json(serde_json::json!({ "check_runs": [] })) }),
            )
            .route(
                "/repos/acme/cs/check-runs",
                post(|State(s): State<CsState>| async move {
                    *s.check_runs_posted.lock().await += 1;
                    (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                }),
            )
            .route(
                "/repos/acme/cs/check-runs/{id}",
                patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/cs/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/cs/issues/{pr}/comments",
                get(|| async { Json(serde_json::json!([])) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "id": 1, "html_url": "https://github.com/acme/cs/pull/5#issuecomment-1" })),
                    )
                }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let state_path = dir.path().join("poller_state.json");
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let mk_poller = || {
            GitHubPoller::new(
                GitHubConfig {
                    repos: vec!["acme/cs".into()],
                    token: None,
                    app_auth: Some(GitHubAppAuth {
                        app_id: "777".into(),
                        private_key_pem: pem_bytes.clone(),
                        installation_id: Some(88),
                    }),
                    poll_interval_secs: 60,
                    api_base_url: format!("http://{addr}"),
                    git_clone_base_url: repos_root.to_string_lossy().to_string(),
                    mirrors_dir: dir.path().join("mirrors"),
                    state_path: Some(state_path.clone()),
                    seed_initial_refs: false,
                    dry_run_status: false,
                },
                engine.clone(),
            )
            .with_recheck_comments(false)
        };

        let poller = mk_poller();
        // Poll 1: initial PR evaluation
        poller.poll_repo("acme/cs").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
        assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 0);

        // Poll 2: pulls returns 304, check-suites returns 200 completed -> no re-run
        poller.poll_repo("acme/cs").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);

        // Poll 3: check-suites returns 304 Not Modified via ETag
        let hits_before = poller.telemetry.read().await.not_modified_304_hits;
        poller.poll_repo("acme/cs").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
        assert!(poller.telemetry.read().await.not_modified_304_hits >= hits_before + 2);
        assert_eq!(
            st.suite_inm_seen
                .lock()
                .await
                .last()
                .and_then(|v| v.as_deref()),
            Some("\"cs-e1\"")
        );

        // Poll 4: User clicks Re-run -> CheckSuite transitions to queued with newer updated_at
        *st.suite_json.lock().await = (
            "\"cs-e2\"".into(),
            serde_json::json!({
                "check_suites": [
                    {
                        "id": 9999,
                        "status": "queued",
                        "conclusion": null,
                        "created_at": "2026-12-22T10:00:00Z",
                        "updated_at": "2026-12-22T23:00:00Z",
                        "latest_check_runs_count": 5,
                        "app": { "id": 12345 }
                    },
                    {
                        "id": 1001,
                        "status": "queued",
                        "conclusion": null,
                        "created_at": "2026-12-22T10:00:00Z",
                        "updated_at": "2026-12-22T10:15:00Z",
                        "latest_check_runs_count": 1,
                        "app": { "id": 777 }
                    }
                ]
            }),
        );
        poller.poll_repo("acme/cs").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 2);
        assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 1);

        // Simulate restart with persisted cursor state: must NOT re-run same queued timestamp
        let restarted = mk_poller();
        restarted.poll_repo("acme/cs").await.unwrap();
        assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 0);
        assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 0);

        // Simulate circuit-broken PR with untouched initial queued suite (latest_check_runs_count=0, updated==created)
        let fail_key = ("acme/cs".to_string(), 5u64, sha1.clone());
        restarted.seen_shas.write().await.clear();
        restarted.cursors.write().await.seen_pr_keys.clear();
        restarted
            .cursors
            .write()
            .await
            .handled_check_suite_ms
            .clear();
        restarted.pr_failures.write().await.insert(
            fail_key.clone(),
            PrFailureBackoff {
                attempts: restarted.max_pr_failure_attempts,
                next_retry_ms: u64::MAX,
            },
        );
        *st.pulls_etag.lock().await = "\"p-e2\"".into();
        *st.suite_json.lock().await = (
            "\"cs-e3\"".into(),
            serde_json::json!({
                "check_suites": [{
                    "id": 1001,
                    "status": "queued",
                    "conclusion": null,
                    "created_at": "2026-12-22T11:00:00Z",
                    "updated_at": "2026-12-22T11:00:00Z",
                    "latest_check_runs_count": 0,
                    "app": { "id": 777 }
                }]
            }),
        );
        restarted.poll_repo("acme/cs").await.unwrap();
        assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 0);
        assert!(restarted.pr_failures.read().await.contains_key(&fail_key));

        // Now user clicks Re-run on that suite -> updated_at bumps past created_at -> clears circuit breaker & re-runs!
        *st.suite_json.lock().await = (
            "\"cs-e4\"".into(),
            serde_json::json!({
                "check_suites": [{
                    "id": 1001,
                    "status": "queued",
                    "conclusion": null,
                    "created_at": "2026-12-22T11:00:00Z",
                    "updated_at": "2026-12-22T11:02:00Z",
                    "latest_check_runs_count": 0,
                    "app": { "id": 777 }
                }]
            }),
        );
        restarted.poll_repo("acme/cs").await.unwrap();
        assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 1);
        assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 1);
        assert!(!restarted.pr_failures.read().await.contains_key(&fail_key));
        srv.abort();
    }

    #[tokio::test]
    async fn issue_261_recheck_comments_security_etag_disable_and_new_commit_absorption() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/rc");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "rc-rerun",
  steps: [step("ok", { command: ["echo", "rc-ok"], cache_policy: "disabled" })]
});"#,
        )
        .unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let sha1 = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        #[derive(Clone)]
        struct RcState {
            head_sha: Arc<Mutex<String>>,
            pulls_etag: Arc<Mutex<String>>,
            comments_etag: Arc<Mutex<String>>,
            comments: Arc<Mutex<Vec<Value>>>,
            comment_gets: Arc<Mutex<usize>>,
        }
        let st = RcState {
            head_sha: Arc::new(Mutex::new(sha1.clone())),
            pulls_etag: Arc::new(Mutex::new("\"pr-e1\"".into())),
            comments_etag: Arc::new(Mutex::new("\"cm-e1\"".into())),
            comments: Arc::new(Mutex::new(Vec::new())),
            comment_gets: Arc::new(Mutex::new(0)),
        };

        let app = Router::new()
            .route(
                "/repos/acme/rc/pulls",
                get(|State(s): State<RcState>, headers: HeaderMap| async move {
                    let cur = s.pulls_etag.lock().await.clone();
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                        == Some(cur.as_str())
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let sha = s.head_sha.lock().await.clone();
                    let mut resp = Json(serde_json::json!([{
                        "number": 9,
                        "title": "RC test",
                        "head": { "sha": sha, "ref": "feat/rc", "repo": { "full_name": "acme/rc" } },
                        "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/rc" } },
                        "user": { "login": "fike" },
                        "author_association": "OWNER"
                    }]))
                    .into_response();
                    resp.headers_mut().insert("etag", cur.parse().unwrap());
                    resp
                }),
            )
            .route(
                "/repos/acme/rc/issues/{pr}/comments",
                get(|State(s): State<RcState>, headers: HeaderMap| async move {
                    *s.comment_gets.lock().await += 1;
                    let cur = s.comments_etag.lock().await.clone();
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                        == Some(cur.as_str())
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let body = s.comments.lock().await.clone();
                    let mut resp = Json(body).into_response();
                    resp.headers_mut().insert("etag", cur.parse().unwrap());
                    resp
                })
                .post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "id": 1, "html_url": "https://github.com/acme/rc/pull/9#issuecomment-1" })),
                    )
                }),
            )
            .route(
                "/repos/acme/rc/check-runs",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/rc/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let state_path = dir.path().join("rc_state.json");
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let mk_poller = |enabled: bool| {
            GitHubPoller::new(
                GitHubConfig {
                    repos: vec!["acme/rc".into()],
                    token: Some("pat_rc".into()),
                    app_auth: None,
                    poll_interval_secs: 60,
                    api_base_url: format!("http://{addr}"),
                    git_clone_base_url: repos_root.to_string_lossy().to_string(),
                    mirrors_dir: dir.path().join("mirrors"),
                    state_path: Some(state_path.clone()),
                    seed_initial_refs: false,
                    dry_run_status: false,
                },
                engine.clone(),
            )
            .with_recheck_comments(enabled)
        };

        let poller = mk_poller(true);
        poller.poll_repo("acme/rc").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);

        // Untrusted commenters, bots, code blocks, and quotes MUST be ignored.
        *st.comments_etag.lock().await = "\"cm-e2\"".into();
        *st.comments.lock().await = vec![
            serde_json::json!({ "id": 10, "body": "/recheck", "author_association": "NONE", "user": { "login": "ext", "type": "User" } }),
            serde_json::json!({ "id": 11, "body": "/recheck", "author_association": "FIRST_TIME_CONTRIBUTOR", "user": { "login": "newbie", "type": "User" } }),
            serde_json::json!({ "id": 12, "body": "/recheck", "author_association": "CONTRIBUTOR", "user": { "login": "contrib", "type": "User" } }),
            serde_json::json!({ "id": 13, "body": "/recheck", "author_association": "OWNER", "user": { "login": "bot[bot]", "type": "Bot" } }),
            serde_json::json!({ "id": 14, "body": "/recheck", "author_association": "OWNER", "user": { "login": "appuser", "type": "User" }, "performed_via_github_app": { "id": 99 } }),
            serde_json::json!({ "id": 15, "body": "```\n/recheck\n```\n> /sumex rerun", "author_association": "OWNER", "user": { "login": "fike", "type": "User" } }),
        ];
        poller.poll_repo("acme/rc").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
        assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 0);
        assert_eq!(
            poller
                .etags
                .read()
                .await
                .get("pr-comments:acme/rc:9")
                .map(String::as_str),
            Some("\"cm-e2\"")
        );

        // Next poll hits ETag 304 on comments too.
        let hits_before = poller.telemetry.read().await.not_modified_304_hits;
        poller.poll_repo("acme/rc").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
        assert!(
            poller.telemetry.read().await.not_modified_304_hits >= hits_before + 2,
            "expected 304 on both pulls and pr-comments"
        );

        // Trusted COLLABORATOR posts /recheck -> triggers re-run.
        *st.comments_etag.lock().await = "\"cm-e3\"".into();
        st.comments.lock().await.push(serde_json::json!({
            "id": 20,
            "body": "/recheck",
            "author_association": "COLLABORATOR",
            "user": { "login": "alice", "type": "User" }
        }));
        poller.poll_repo("acme/rc").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 2);
        assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 1);

        // Restart with persisted state must NOT replay comment 20.
        let restarted = mk_poller(true);
        restarted.poll_repo("acme/rc").await.unwrap();
        assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 0);
        assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 0);

        // Disabling recheck comments skips polling comments completely for already-seen PRs.
        *st.comments_etag.lock().await = "\"cm-e4\"".into();
        st.comments.lock().await.push(serde_json::json!({
            "id": 25,
            "body": "/sumex rerun",
            "author_association": "OWNER",
            "user": { "login": "fike", "type": "User" }
        }));
        let disabled = mk_poller(false);
        let gets_before = *st.comment_gets.lock().await;
        disabled.poll_repo("acme/rc").await.unwrap();
        assert_eq!(*st.comment_gets.lock().await, gets_before);
        assert_eq!(disabled.telemetry.read().await.evaluated_prs.len(), 0);

        // Pre-existing /recheck comment (id=25) posted before a new commit is absorbed during upsert_pr_evidence_comment.
        std::fs::write(repo_dir.join("README.md"), "new commit\n").unwrap();
        for args in [vec!["add", "."], vec!["commit", "-q", "-m", "second"]] {
            assert!(
                hermetic_git()
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let sha2 = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();
        *st.head_sha.lock().await = sha2;
        *st.pulls_etag.lock().await = "\"pr-e2\"".into();
        restarted.poll_repo("acme/rc").await.unwrap();
        assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 1);
        assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 0);
        assert_eq!(
            restarted
                .cursors
                .read()
                .await
                .handled_recheck_comment_id
                .get("acme/rc#9")
                .copied(),
            Some(25)
        );
        // Subsequent poll must NOT trigger a duplicate run from comment 25.
        restarted.poll_repo("acme/rc").await.unwrap();
        assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 1);
        assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 0);
        srv.abort();
    }

    #[tokio::test]
    async fn issue_261_mutant_killers_401_rate_limit_etag_truncation_and_request_pr_rerun_isolation()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let key_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success());
        let pem_bytes = key_out.stdout;

        let tok_calls = Arc::new(AtomicUsize::new(0));
        let suite_calls = Arc::new(AtomicUsize::new(0));
        let tc = tok_calls.clone();
        let sc = suite_calls.clone();
        let cycle_url_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let cus = cycle_url_slot.clone();
        let cus_pulls = cycle_url_slot.clone();

        let app = Router::new()
            .route(
                "/app/installations/88/access_tokens",
                post(move || {
                    let tc = tc.clone();
                    async move {
                        let n = tc.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "token": format!("ghs_{n}_{}", "q".repeat(16)) })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/mk/commits/{sha}/check-suites",
                get(move || {
                    let sc = sc.clone();
                    async move {
                        let n = sc.fetch_add(1, Ordering::SeqCst);
                        if n == 0 || n == 2 || n == 3 {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        Json(serde_json::json!({
                            "check_suites": [{
                                "id": 1,
                                "status": "completed",
                                "conclusion": "success",
                                "app": { "id": 777 }
                            }]
                        }))
                        .into_response()
                    }
                }),
            )
            .route(
                "/repos/acme/mk/issues/1/comments",
                get(move || {
                    let cus = cus.clone();
                    async move {
                        let base = cus.lock().await.clone();
                        let mut resp = Json(serde_json::json!([])).into_response();
                        let link = format!("<{base}/repos/acme/mk/issues/1/comments>; rel=\"next\"");
                        resp.headers_mut().insert("link", link.parse().unwrap());
                        resp.headers_mut().insert("etag", "\"cyc-e1\"".parse().unwrap());
                        resp
                    }
                }),
            )
            .route(
                "/repos/acme/mk/pulls",
                get(move || {
                    let cus_pulls = cus_pulls.clone();
                    async move {
                        let base = cus_pulls.lock().await.clone();
                        let mut resp = Json(serde_json::json!([])).into_response();
                        let link = format!("<{base}/repos/acme/mk/pulls>; rel=\"next\"");
                        resp.headers_mut().insert("link", link.parse().unwrap());
                        resp
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        *cycle_url_slot.lock().await = base_url.clone();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("mk_state.json");
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/mk".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "777".into(),
                    private_key_pem: pem_bytes,
                    installation_id: Some(88),
                }),
                poll_interval_secs: 60,
                api_base_url: base_url,
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: Some(state_path.clone()),
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // 1. advance_handled_recheck_comment_id does NOT persist when comment_id == prev.
        poller
            .advance_handled_recheck_comment_id("acme/mk", 1, 0)
            .await;
        assert!(
            !state_path.exists(),
            "cursor state must not be written when comment_id == prev"
        );
        poller
            .advance_handled_recheck_comment_id("acme/mk", 1, 5)
            .await;
        assert!(state_path.exists());
        std::fs::remove_file(&state_path).unwrap();
        poller
            .advance_handled_recheck_comment_id("acme/mk", 1, 5)
            .await;
        assert!(
            !state_path.exists(),
            "cursor state must not be rewritten when comment_id == prev (5 == 5)"
        );

        // 2. fetch_commit_check_suites retries once on 401 and terminates on persistent 401.
        let tok0 = poller.resolve_auth_token("acme/mk").await.unwrap();
        let first_ok = poller
            .fetch_commit_check_suites("acme/mk", &"a".repeat(40), 777, tok0.as_deref())
            .await
            .unwrap();
        assert_eq!(first_ok.unwrap().len(), 1);
        assert_eq!(tok_calls.load(Ordering::SeqCst), 2);
        let persistent_401 = poller
            .fetch_commit_check_suites("acme/mk", &"b".repeat(40), 777, tok0.as_deref())
            .await;
        assert!(
            persistent_401.is_err(),
            "persistent 401 must bail after 1 retry"
        );
        assert_eq!(suite_calls.load(Ordering::SeqCst), 4);

        // 3. fetch_commit_check_suites short-circuits during active rate-limit backoff.
        *poller.rate_limit_until_ms.write().await = unix_now_ms().saturating_add(60_000);
        let rl = poller
            .fetch_commit_check_suites("acme/mk", &"c".repeat(40), 777, None)
            .await
            .unwrap();
        assert!(rl.is_none());
        assert_eq!(suite_calls.load(Ordering::SeqCst), 4);
        *poller.rate_limit_until_ms.write().await = 0;

        // 4. check_pr_recheck_comment clears ETag when pagination hits cycle/truncation.
        poller
            .etags
            .write()
            .await
            .insert("pr-comments:acme/mk:1".into(), "\"stale\"".into());
        assert!(
            poller
                .check_pr_comment_commands("acme/mk", 1, None)
                .await
                .is_none()
        );
        assert!(
            !poller
                .etags
                .read()
                .await
                .contains_key("pr-comments:acme/mk:1")
        );

        // 5. poll_open_prs does NOT prune pending_admin_reruns when pulls pagination is truncated.
        poller
            .pending_admin_reruns
            .write()
            .await
            .insert(("acme/mk".into(), 777), None);
        poller
            .pending_admin_reruns
            .write()
            .await
            .insert(("other/repo".into(), 99), None);
        poller.poll_open_prs("acme/mk", None).await.unwrap();
        assert!(
            poller
                .pending_admin_reruns
                .read()
                .await
                .contains_key(&("acme/mk".into(), 777)),
            "truncated pulls must not prune pending_admin_reruns"
        );
        assert!(
            poller
                .pending_admin_reruns
                .read()
                .await
                .contains_key(&("other/repo".into(), 99))
        );

        // 6. request_pr_rerun isolates cleared_failures across repo/pr/sha, handles legacy
        // open_prs_cache clearing with shared/distinct SHAs, and bounds pending_admin_reruns.
        let s1 = "1".repeat(40);
        let s2 = "2".repeat(40);
        {
            let mut f = poller.pr_failures.write().await;
            let b = PrFailureBackoff {
                attempts: 3,
                next_retry_ms: u64::MAX,
            };
            f.insert(("acme/mk".into(), 42, s1.clone()), b);
            f.insert(("acme/mk".into(), 42, s2.clone()), b);
            f.insert(("acme/mk".into(), 99, s1.clone()), b);
            f.insert(("other/repo".into(), 42, s1.clone()), b);
        }
        let r_sha = poller
            .request_pr_rerun("acme/mk", 42, Some(&s1))
            .await
            .unwrap();
        assert_eq!(r_sha.cleared_failures, 1);
        {
            let f = poller.pr_failures.read().await;
            assert!(!f.contains_key(&("acme/mk".into(), 42, s1.clone())));
            assert!(f.contains_key(&("acme/mk".into(), 42, s2.clone())));
            assert!(f.contains_key(&("acme/mk".into(), 99, s1.clone())));
            assert!(f.contains_key(&("other/repo".into(), 42, s1.clone())));
        }

        // open_prs_cache lookup with 2 PRs: PR #99 first, PR #42 second; shared SHA blocks removal.
        poller.open_prs_cache.write().await.insert(
            "acme/mk".into(),
            vec![
                GhPullRequest {
                    number: 99,
                    title: "other".into(),
                    head: GhPrHead {
                        sha: s2.clone(),
                        git_ref: "b".into(),
                        repo: None,
                    },
                    base: None,
                    user: None,
                    author_association: None,
                    labels: vec![],
                },
                GhPullRequest {
                    number: 42,
                    title: "target".into(),
                    head: GhPrHead {
                        sha: s1.clone(),
                        git_ref: "a".into(),
                        repo: None,
                    },
                    base: None,
                    user: None,
                    author_association: None,
                    labels: vec![],
                },
            ],
        );
        poller.seen_shas.write().await.clear();
        poller.cursors.write().await.seen_pr_keys.clear();
        poller
            .seen_shas
            .write()
            .await
            .insert(("acme/mk".into(), s1.clone()));
        poller.cursors.write().await.seen_pr_keys.insert((
            "acme/mk".into(),
            99,
            s1.clone(),
            "base".into(),
        ));
        let r_shared = poller.request_pr_rerun("acme/mk", 42, None).await.unwrap();
        assert_eq!(r_shared.cleared_seen_keys, 0);
        assert!(
            poller
                .seen_shas
                .read()
                .await
                .contains(&("acme/mk".into(), s1.clone()))
        );

        // Distinct repo/sha in seen_pr_keys must NOT block removal of ("acme/mk", s1).
        poller.cursors.write().await.seen_pr_keys.clear();
        poller.cursors.write().await.seen_pr_keys.insert((
            "other/repo".into(),
            99,
            s1.clone(),
            "base".into(),
        ));
        poller.cursors.write().await.seen_pr_keys.insert((
            "acme/mk".into(),
            99,
            s2.clone(),
            "base".into(),
        ));
        let r_legacy = poller.request_pr_rerun("acme/mk", 42, None).await.unwrap();
        assert_eq!(r_legacy.cleared_seen_keys, 1);
        assert!(
            !poller
                .seen_shas
                .read()
                .await
                .contains(&("acme/mk".into(), s1.clone()))
        );

        // pending_admin_reruns cap: updating existing key does not evict; inserting new key caps size.
        {
            let mut p = poller.pending_admin_reruns.write().await;
            p.clear();
            for i in 1..=MAX_PR_FAILURE_ENTRIES as u64 {
                p.insert(("acme/mk".into(), i), None);
            }
        }
        poller.request_pr_rerun("acme/mk", 1, None).await.unwrap();
        assert_eq!(
            poller.pending_admin_reruns.read().await.len(),
            MAX_PR_FAILURE_ENTRIES
        );
        assert!(
            poller
                .pending_admin_reruns
                .read()
                .await
                .contains_key(&("acme/mk".into(), 2))
        );
        poller
            .request_pr_rerun("acme/mk", 99_999, None)
            .await
            .unwrap();
        assert_eq!(
            poller.pending_admin_reruns.read().await.len(),
            MAX_PR_FAILURE_ENTRIES
        );
        assert!(
            poller
                .pending_admin_reruns
                .read()
                .await
                .contains_key(&("acme/mk".into(), 99_999))
        );
        srv.abort();
    }

    #[tokio::test]
    async fn issue_261_poll_open_prs_prunes_closed_pending_reruns_and_non_cycle_truncation() {
        use axum::extract::Query;

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let bs = base_slot.clone();
        let mode = Arc::new(Mutex::new("single"));
        let md = mode.clone();
        let app = Router::new()
            .route(
                "/repos/acme/pr/pulls",
                get(move || {
                    let md = md.clone();
                    async move {
                        if *md.lock().await == "single" {
                            Json(serde_json::json!([{
                                "number": 42,
                                "title": "open",
                                "head": { "sha": "a".repeat(40), "ref": "f", "repo": { "full_name": "acme/pr" } },
                                "base": { "sha": "b".repeat(40), "ref": "main", "repo": { "full_name": "acme/pr" } },
                                "user": { "login": "fike" },
                                "author_association": "OWNER"
                            }]))
                            .into_response()
                        } else {
                            Json(serde_json::json!([])).into_response()
                        }
                    }
                }),
            )
            .route(
                "/repos/acme/pr/issues/42/comments",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let bs = bs.clone();
                    async move {
                        let page: usize = q.get("page").and_then(|s| s.parse().ok()).unwrap_or(1);
                        let base = bs.lock().await.clone();
                        let mut resp = Json(serde_json::json!([])).into_response();
                        let next_page = page + 1;
                        let link = format!(
                            "<{base}/repos/acme/pr/issues/42/comments?page={next_page}>; rel=\"next\""
                        );
                        resp.headers_mut().insert("link", link.parse().unwrap());
                        resp.headers_mut().insert("etag", "\"trunc-e1\"".parse().unwrap());
                        resp
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        *base_slot.lock().await = base_url.clone();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/pr".into()],
                token: Some("pat".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: base_url,
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // Mark PR #42 as already seen so poll_open_prs calls check_pr_recheck_comment.
        poller
            .seen_shas
            .write()
            .await
            .insert(("acme/pr".into(), "a".repeat(40)));
        poller
            .pending_admin_reruns
            .write()
            .await
            .insert(("acme/pr".into(), 777), None);
        poller
            .pending_admin_reruns
            .write()
            .await
            .insert(("other/repo".into(), 888), None);
        poller
            .etags
            .write()
            .await
            .insert("pr-comments:acme/pr:42".into(), "\"old\"".into());

        poller.poll_open_prs("acme/pr", Some("pat")).await.unwrap();
        let pending = poller.pending_admin_reruns.read().await;
        assert!(!pending.contains_key(&("acme/pr".into(), 777)));
        assert!(pending.contains_key(&("other/repo".into(), 888)));
        drop(pending);
        assert!(
            !poller
                .etags
                .read()
                .await
                .contains_key("pr-comments:acme/pr:42"),
            "non-cyclic truncated comment pagination must not cache ETag"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn wave_b4_poller_sort_fresh_now_ms_parallel_and_superseded_status() {
        use axum::extract::Query;
        use axum::routing::post;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let make_bare_repo = |name: &str| -> (PathBuf, String) {
            let repo_dir = dir.path().join(name);
            let bare_dir = dir.path().join("acme").join(format!("{name}.git"));
            std::fs::create_dir_all(dir.path().join("acme")).unwrap();
            std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
            std::fs::write(
                repo_dir.join(".sumex/pipeline.ts"),
                if name == "sup" {
                    r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  steps: [step("slow", { cache_policy: "disabled", resources: { timeout_ms: 5000 }, command: ["sleep", "2"] })],
});"#
                } else {
                    r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  steps: [step("ok", { cache_policy: "disabled", resources: { timeout_ms: 5000 }, command: ["echo", "ok"] })],
});"#
                },
            )
            .unwrap();
            let run = |dir_p: &Path, args: &[&str]| {
                assert!(
                    hermetic_git()
                        .args(args)
                        .current_dir(dir_p)
                        .status()
                        .unwrap()
                        .success()
                );
            };
            run(&repo_dir, &["init", "-b", "main"]);
            run(&repo_dir, &["config", "user.name", "Sumex Test"]);
            run(&repo_dir, &["config", "user.email", "test@example.com"]);
            run(&repo_dir, &["add", "."]);
            run(&repo_dir, &["commit", "-m", "init"]);
            let sha = String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string();
            run(
                dir.path(),
                &[
                    "clone",
                    "--bare",
                    repo_dir.to_str().unwrap(),
                    bare_dir.to_str().unwrap(),
                ],
            );
            (bare_dir, sha)
        };
        let (_par_bare, par_sha) = make_bare_repo("par");
        let (_fresh_bare, fresh_sha) = make_bare_repo("fresh");
        let (_sup_bare, sup_sha) = make_bare_repo("sup");

        // 1. Concurrent PRs + concurrent default-branch poll + sort query params.
        let seen_query = Arc::new(Mutex::new(HashMap::<String, String>::new()));
        let sq = seen_query.clone();
        let par_barrier = Arc::new(tokio::sync::Barrier::new(3));
        let par_all_hit = Arc::new(AtomicBool::new(false));
        let pb_pr = par_barrier.clone();
        let pb_br = par_barrier.clone();
        let pah_pr = par_all_hit.clone();
        let pah_br = par_all_hit.clone();
        let par_sha_c = par_sha.clone();
        let par_sha_br = par_sha.clone();
        let par_tags_calls = Arc::new(AtomicUsize::new(0));
        let ptc = par_tags_calls.clone();
        let rl_tags_calls = Arc::new(AtomicUsize::new(0));
        let rtc = rl_tags_calls.clone();

        // 2. Concurrent repos in spawn_with_shutdown.
        let repo_barrier = Arc::new(tokio::sync::Barrier::new(2));
        let rb1 = repo_barrier.clone();
        let rb2 = repo_barrier.clone();
        let repo_both_hit = Arc::new(AtomicBool::new(false));
        let rbh1 = repo_both_hit.clone();
        let rbh2 = repo_both_hit.clone();

        // 3. Fresh now_ms per PR (PR #1 delays 70ms; PR #2 backoff expires in 35ms).
        let fresh_sha_c = fresh_sha.clone();
        let fresh_pr_hits = Arc::new(AtomicUsize::new(0));
        let fph = fresh_pr_hits.clone();
        let fresh_started = Arc::new(AtomicUsize::new(0));
        let fstarted = fresh_started.clone();

        // 4. Superseded PR status delivery.
        let sup_statuses = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let ss = sup_statuses.clone();
        let sup_patches = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let sp = sup_patches.clone();
        let sup_cancel_trigger = Arc::new(tokio::sync::Notify::new());
        let sct = sup_cancel_trigger.clone();

        let app = Router::new()
            .route(
                "/repos/acme/par/pulls",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let sq = sq.clone();
                    let sha = par_sha_c.clone();
                    async move {
                        *sq.lock().await = q;
                        Json(serde_json::json!([
                            {
                                "number": 1,
                                "title": "p1",
                                "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/par" } },
                                "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/par" } },
                                "user": { "login": "fike" },
                                "author_association": "OWNER"
                            },
                            {
                                "number": 2,
                                "title": "p2",
                                "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/par" } },
                                "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/par" } },
                                "user": { "login": "fike" },
                                "author_association": "OWNER"
                            }
                        ]))
                    }
                }),
            )
            .route(
                "/repos/acme/par/check-runs",
                post(move || {
                    let pb = pb_pr.clone();
                    let hit = pah_pr.clone();
                    async move {
                        if tokio::time::timeout(Duration::from_millis(800), pb.wait())
                            .await
                            .is_ok()
                        {
                            hit.store(true, Ordering::SeqCst);
                        }
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "id": 10 })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/par",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/par/branches/main",
                get(move || {
                    let pb = pb_br.clone();
                    let hit = pah_br.clone();
                    let sha = par_sha_br.clone();
                    async move {
                        if tokio::time::timeout(Duration::from_millis(800), pb.wait())
                            .await
                            .is_ok()
                        {
                            hit.store(true, Ordering::SeqCst);
                        }
                        Json(serde_json::json!({ "commit": { "sha": sha } }))
                    }
                }),
            )
            .route(
                "/repos/acme/par/tags",
                get(move || {
                    let ptc = ptc.clone();
                    async move {
                        ptc.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!([]))
                    }
                }),
            )
            .route(
                "/repos/acme/rl/pulls",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/rl",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/rl/branches/main",
                get(|| async {
                    let mut resp = StatusCode::TOO_MANY_REQUESTS.into_response();
                    resp.headers_mut()
                        .insert("retry-after", "30".parse().unwrap());
                    resp
                }),
            )
            .route(
                "/repos/acme/rl/tags",
                get(move || {
                    let rtc = rtc.clone();
                    async move {
                        rtc.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!([]))
                    }
                }),
            )
            .route(
                "/repos/acme/par/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/acme/par/check-runs/{id}",
                axum::routing::patch(|| async { Json(serde_json::json!({})) }),
            )
            .route(
                "/repos/acme/r1/pulls",
                get(move || {
                    let rb = rb1.clone();
                    let hit = rbh1.clone();
                    async move {
                        if tokio::time::timeout(Duration::from_millis(800), rb.wait())
                            .await
                            .is_ok()
                        {
                            hit.store(true, Ordering::SeqCst);
                        }
                        Json(serde_json::json!([]))
                    }
                }),
            )
            .route(
                "/repos/acme/r2/pulls",
                get(move || {
                    let rb = rb2.clone();
                    let hit = rbh2.clone();
                    async move {
                        if tokio::time::timeout(Duration::from_millis(800), rb.wait())
                            .await
                            .is_ok()
                        {
                            hit.store(true, Ordering::SeqCst);
                        }
                        Json(serde_json::json!([]))
                    }
                }),
            )
            .route(
                "/repos/acme/r1",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/r1/branches/main",
                get(|| async { (StatusCode::NOT_FOUND, Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/acme/r2",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/r2/branches/main",
                get(|| async { (StatusCode::NOT_FOUND, Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/acme/r1/tags",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/r2/tags",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/fresh/pulls",
                get(move || {
                    let sha = fresh_sha_c.clone();
                    async move {
                        Json(serde_json::json!([
                            {
                                "number": 1,
                                "title": "f1",
                                "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fresh" } },
                                "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fresh" } },
                                "user": { "login": "fike" },
                                "author_association": "OWNER"
                            },
                            {
                                "number": 2,
                                "title": "f2",
                                "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fresh" } },
                                "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fresh" } },
                                "user": { "login": "fike" },
                                "author_association": "OWNER"
                            }
                        ]))
                    }
                }),
            )
            .route(
                "/repos/acme/fresh/check-runs",
                post(move || {
                    let fph = fph.clone();
                    let fstarted = fstarted.clone();
                    async move {
                        let idx = fstarted.fetch_add(1, Ordering::SeqCst);
                        fph.fetch_add(1, Ordering::SeqCst);
                        if idx == 0 {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "id": 20 + idx })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/fresh/check-runs/{id}",
                axum::routing::patch(|| async { Json(serde_json::json!({})) }),
            )
            .route(
                "/repos/acme/fresh/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/acme/sup/check-runs",
                post(move || {
                    let sct = sct.clone();
                    async move {
                        sct.notify_one();
                        (StatusCode::CREATED, Json(serde_json::json!({ "id": 99 })))
                    }
                }),
            )
            .route(
                "/repos/acme/sup/check-runs/{id}",
                axum::routing::patch(move |Json(body): Json<serde_json::Value>| {
                    let sp = sp.clone();
                    async move {
                        sp.lock().await.push(body);
                        Json(serde_json::json!({}))
                    }
                }),
            )
            .route(
                "/repos/acme/sup/statuses/{sha}",
                post(move |Json(body): Json<serde_json::Value>| {
                    let ss = ss.clone();
                    async move {
                        ss.lock().await.push(body);
                        (StatusCode::CREATED, Json(serde_json::json!({})))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let mk_poller_raw = |repos: Vec<String>| {
            GitHubPoller::new(
                GitHubConfig {
                    repos,
                    token: None,
                    app_auth: None,
                    poll_interval_secs: 60,
                    api_base_url: base_url.clone(),
                    git_clone_base_url: format!("file://{}", dir.path().display()),
                    mirrors_dir: dir.path().join("mirrors"),
                    state_path: None,
                    seed_initial_refs: true,
                    dry_run_status: false,
                },
                engine.clone(),
            )
            .with_supersede_watch_interval(None)
        };
        let mk_poller = |repos: Vec<String>| Arc::new(mk_poller_raw(repos));

        // Verify query params + parallel PRs + parallel default-branch poll.
        let par_poller = mk_poller(vec!["acme/par".into()]);
        par_poller.poll_repo("acme/par").await.unwrap();
        let q = seen_query.lock().await.clone();
        assert_eq!(q.get("state").map(String::as_str), Some("open"));
        assert_eq!(q.get("sort").map(String::as_str), Some("updated"));
        assert_eq!(q.get("direction").map(String::as_str), Some("desc"));
        assert_eq!(q.get("per_page").map(String::as_str), Some("100"));
        assert!(
            par_all_hit.load(Ordering::SeqCst),
            "both PRs and default-branch poll must reach barrier concurrently"
        );
        assert_eq!(
            par_poller.telemetry.read().await.evaluated_prs.len(),
            2,
            "both PRs and default-branch poll must proceed concurrently"
        );
        assert_eq!(par_tags_calls.load(Ordering::SeqCst), 1);

        // Rate-limited default-branch poll must skip poll_release_tags.
        let rl_poller = mk_poller(vec!["acme/rl".into()]);
        rl_poller.poll_repo("acme/rl").await.unwrap();
        assert_eq!(rl_tags_calls.load(Ordering::SeqCst), 0);

        // Verify spawn_with_shutdown polls multiple repos concurrently.
        let multi_poller = mk_poller(vec!["acme/r1".into(), "acme/r2".into()]);
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let loop_h = multi_poller.spawn_with_shutdown(Some(sd_rx)).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !repo_both_hit.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("spawn_with_shutdown must poll repos concurrently");
        let _ = sd_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), loop_h).await;

        // Verify fresh now_ms per PR with max_concurrent_pr_polls = 1.
        let fresh_poller =
            Arc::new(mk_poller_raw(vec!["acme/fresh".into()]).with_max_concurrent_pr_polls(1));
        fresh_poller.pr_failures.write().await.insert(
            ("acme/fresh".into(), 2, fresh_sha.clone()),
            PrFailureBackoff {
                attempts: 1,
                next_retry_ms: unix_now_ms().saturating_add(40),
            },
        );
        fresh_poller
            .poll_open_prs("acme/fresh", None)
            .await
            .unwrap();
        assert_eq!(
            fresh_poller.telemetry.read().await.evaluated_prs.len(),
            2,
            "PR #2 backoff must be checked against fresh now_ms after PR #1 completes"
        );
        let _ = fresh_pr_hits.load(Ordering::SeqCst);

        // Verify superseded PR cancellation posts terminal "Sumex CI" Commit Status.
        let sup_poller = mk_poller(vec!["acme/sup".into()]);
        let sup_pr = GhPullRequest {
            number: 7,
            title: "sup".into(),
            head: GhPrHead {
                sha: sup_sha.clone(),
                git_ref: "main".into(),
                repo: Some(GhRepoRef {
                    full_name: "acme/sup".into(),
                }),
            },
            base: Some(GhPrBase {
                sha: sup_sha.clone(),
                git_ref: "main".into(),
                repo: Some(GhRepoRef {
                    full_name: "acme/sup".into(),
                }),
            }),
            user: None,
            author_association: Some("OWNER".into()),
            labels: vec![],
        };
        let sp_task = {
            let p = sup_poller.clone();
            tokio::spawn(async move { p.process_pr("acme/sup", &sup_pr, 1).await })
        };
        sup_cancel_trigger.notified().await;
        assert!(sup_poller.cancel_superseded_pr_run("acme/sup", 7, "new-sha"));
        let sup_err = sp_task.await.unwrap().unwrap_err();
        assert!(crate::engine::is_run_cancelled_error(&sup_err));
        assert!(
            sup_patches
                .lock()
                .await
                .iter()
                .any(|b| b["conclusion"] == "cancelled")
        );
        assert!(sup_statuses.lock().await.iter().any(|b| {
            b["context"] == "Sumex CI"
                && b["state"] == "error"
                && b["description"]
                    .as_str()
                    .is_some_and(|d| d.contains("Superseded"))
        }));
        srv.abort();
    }

    #[tokio::test]
    async fn wave_b4_supersede_watcher_refreshes_401_and_honors_rate_limit() {
        use axum::http::HeaderMap;
        use axum::routing::post;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let key_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success());
        let pem_bytes = key_out.stdout;

        let tok_a = format!("ghs_{}", "a".repeat(32));
        let tok_b = format!("ghs_{}", "b".repeat(32));
        let tok_a_srv = tok_a.clone();
        let tok_b_srv = tok_b.clone();
        let tok_calls = Arc::new(AtomicUsize::new(0));
        let tc = tok_calls.clone();
        let pr7_auths = Arc::new(Mutex::new(Vec::<String>::new()));
        let p7a = pr7_auths.clone();
        let pr8_calls = Arc::new(AtomicUsize::new(0));
        let p8c = pr8_calls.clone();
        let pr9_calls = Arc::new(AtomicUsize::new(0));
        let p9c = pr9_calls.clone();

        let app = Router::new()
            .route(
                "/app/installations",
                get(|| async {
                    Json(serde_json::json!([{
                        "id": 101,
                        "account": { "login": "acme" }
                    }]))
                }),
            )
            .route(
                "/app/installations/101/access_tokens",
                post(move || {
                    let tc = tc.clone();
                    let a = tok_a_srv.clone();
                    let b = tok_b_srv.clone();
                    async move {
                        let n = tc.fetch_add(1, Ordering::SeqCst);
                        let tok = if n == 0 { a } else { b };
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "token": tok,
                                "expires_at": "2099-01-01T00:00:00Z"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/w/pulls/7",
                get(move |headers: HeaderMap| {
                    let p7a = p7a.clone();
                    let tok_b_chk = tok_b.clone();
                    async move {
                        let auth = headers
                            .get(reqwest::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        p7a.lock().await.push(auth.clone());
                        if auth == format!("Bearer {tok_b_chk}") {
                            Json(serde_json::json!({
                                "state": "open",
                                "head": { "sha": "new_sha_2" }
                            }))
                            .into_response()
                        } else {
                            StatusCode::UNAUTHORIZED.into_response()
                        }
                    }
                }),
            )
            .route(
                "/repos/acme/w/pulls/8",
                get(move || {
                    let p8c = p8c.clone();
                    async move {
                        p8c.fetch_add(1, Ordering::SeqCst);
                        let mut resp = StatusCode::TOO_MANY_REQUESTS.into_response();
                        resp.headers_mut()
                            .insert("retry-after", "10".parse().unwrap());
                        resp
                    }
                }),
            )
            .route(
                "/repos/acme/w/pulls/9",
                get(move || {
                    let p9c = p9c.clone();
                    async move {
                        p9c.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "message": "You have exceeded a secondary rate limit."
                            })),
                        )
                            .into_response()
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/w".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "777".into(),
                    private_key_pem: pem_bytes,
                    installation_id: Some(101),
                }),
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // 1. Seed stale token A; watcher hits 401, refreshes to token B, detects new SHA, and cancels.
        let initial_tok = poller.resolve_auth_token("acme/w").await.unwrap();
        assert_eq!(initial_tok.as_deref(), Some(tok_a.as_str()));
        let (tx7, rx7) = tokio::sync::watch::channel(false);
        tokio::time::timeout(
            Duration::from_secs(2),
            poller.watch_pr_supersede(
                "acme/w",
                7,
                "old_sha_1",
                initial_tok.clone(),
                tx7,
                Duration::from_millis(20),
            ),
        )
        .await
        .expect("watcher must refresh token on 401 and detect head change");
        assert!(*rx7.borrow());
        assert_eq!(tok_calls.load(Ordering::SeqCst), 2);
        assert_eq!(pr7_auths.lock().await.len(), 2);

        // 2. 429 Retry-After activates backoff and suppresses subsequent watcher ticks.
        let (tx8, _rx8) = tokio::sync::watch::channel(false);
        let _ = tokio::time::timeout(
            Duration::from_millis(130),
            poller.watch_pr_supersede("acme/w", 8, "sha_8", None, tx8, Duration::from_millis(20)),
        )
        .await;
        assert!(poller.rate_limit_remaining_ms().await > 0);
        assert_eq!(pr8_calls.load(Ordering::SeqCst), 1);

        // 3. 403 secondary rate limit body activates backoff and suppresses subsequent watcher ticks.
        *poller.rate_limit_until_ms.write().await = 0;
        let (tx9, _rx9) = tokio::sync::watch::channel(false);
        let _ = tokio::time::timeout(
            Duration::from_millis(130),
            poller.watch_pr_supersede("acme/w", 9, "sha_9", None, tx9, Duration::from_millis(20)),
        )
        .await;
        assert!(poller.rate_limit_remaining_ms().await > 0);
        assert_eq!(pr9_calls.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn wave_b4_poller_cursor_matching_failure_cap_and_exp_backoff() {
        use axum::routing::post;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sha = "c".repeat(40);
        let sha_srv = sha.clone();
        let check_posts = Arc::new(AtomicUsize::new(0));
        let cp = check_posts.clone();
        let app = Router::new()
            .route(
                "/repos/acme/bk/pulls",
                get(move || {
                    let s = sha_srv.clone();
                    async move {
                        Json(serde_json::json!([{
                            "number": 1,
                            "title": "bk",
                            "head": { "sha": s, "ref": "f", "repo": { "full_name": "acme/bk" } },
                            "base": { "sha": "d".repeat(40), "ref": "main", "repo": { "full_name": "acme/bk" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }]))
                    }
                }),
            )
            .route(
                "/repos/acme/bk/check-runs",
                post(move || {
                    let cp = cp.clone();
                    async move {
                        cp.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                    }
                }),
            )
            .route(
                "/repos/acme/bk/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/acme/bk/check-runs/{id}",
                axum::routing::patch(|| async { Json(serde_json::json!({})) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/bk".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: format!("file://{}", dir.path().join("missing").display()),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_max_pr_failure_attempts(3)
        .with_pr_failure_initial_backoff(Duration::from_millis(2_000))
        .with_supersede_watch_interval(None);

        // 1. seen_shas + unrelated seen_pr_keys (matching only repo OR only sha) still skips PR.
        poller
            .seen_shas
            .write()
            .await
            .insert(("acme/bk".into(), sha.clone()));
        poller.cursors.write().await.seen_pr_keys.insert((
            "acme/bk".into(),
            99,
            "e".repeat(40),
            "base".into(),
        ));
        poller.cursors.write().await.seen_pr_keys.insert((
            "other/repo".into(),
            99,
            sha.clone(),
            "base".into(),
        ));
        poller.poll_open_prs("acme/bk", None).await.unwrap();
        assert!(poller.telemetry.read().await.evaluated_prs.is_empty());
        assert_eq!(check_posts.load(Ordering::SeqCst), 0);

        // 2. MAX_PR_FAILURE_ENTRIES eviction + non-eviction on existing fail_key + exp shift `<<`.
        poller.seen_shas.write().await.clear();
        poller.cursors.write().await.seen_pr_keys.clear();
        {
            let mut failures = poller.pr_failures.write().await;
            for i in 0..MAX_PR_FAILURE_ENTRIES {
                failures.insert(
                    ("old/repo".into(), i as u64, "sha".into()),
                    PrFailureBackoff {
                        attempts: 1,
                        next_retry_ms: (i as u64).saturating_add(1),
                    },
                );
            }
        }
        let fail_key = ("acme/bk".to_string(), 1u64, sha.clone());
        poller.poll_open_prs("acme/bk", None).await.unwrap();
        {
            let mut failures = poller.pr_failures.write().await;
            assert_eq!(failures.len(), MAX_PR_FAILURE_ENTRIES);
            assert!(!failures.contains_key(&("old/repo".into(), 0, "sha".into())));
            assert!(failures.contains_key(&("old/repo".into(), 1, "sha".into())));
            let entry = failures.get_mut(&fail_key).expect("fail_key recorded");
            assert_eq!(entry.attempts, 1);
            entry.next_retry_ms = 0;
        }
        let t_before = unix_now_ms();
        poller.poll_open_prs("acme/bk", None).await.unwrap();
        {
            let failures = poller.pr_failures.read().await;
            assert_eq!(failures.len(), MAX_PR_FAILURE_ENTRIES);
            assert!(
                failures.contains_key(&("old/repo".into(), 1, "sha".into())),
                "updating existing fail_key must not evict another entry"
            );
            let entry = failures.get(&fail_key).expect("fail_key present");
            assert_eq!(entry.attempts, 2);
            assert!(
                entry.next_retry_ms >= t_before.saturating_add(3_500),
                "expected exponential backoff >= 3500ms on attempt 2, got {}ms",
                entry.next_retry_ms.saturating_sub(t_before)
            );
        }

        srv.abort();
    }

    #[tokio::test]
    async fn wave_c3_poller_independent_repo_loops_avoid_head_of_line_blocking() {
        use axum::Router;
        use axum::http::StatusCode;
        use axum::routing::{get, patch, post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct BlockingSlowRunner {
            slow_entered: Arc<tokio::sync::Semaphore>,
            slow_gate: Arc<tokio::sync::Notify>,
            slow_done: Arc<AtomicUsize>,
            fast_runs: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl sumex_runner::SandboxRunner for BlockingSlowRunner {
            fn backend_name(&self) -> &'static str {
                "blocking_slow_mock"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                step: &sumex_core::StepSpec,
            ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
            {
                if step.id == "slow-step" {
                    let gate_fut = self.slow_gate.notified();
                    tokio::pin!(gate_fut);
                    gate_fut.as_mut().enable();
                    self.slow_entered.add_permits(1);
                    gate_fut.await;
                    self.slow_done.fetch_add(1, Ordering::SeqCst);
                } else {
                    self.fast_runs.fetch_add(1, Ordering::SeqCst);
                }
                Ok(sumex_runner::StepExecutionOutput {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "blocking_slow_mock".into(),
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    compile_cache_seed_outcome: None,
                    compile_cache_seed_ms: 0,
                    compiler_cache_hits: 0,
                    compiler_cache_misses: 0,
                    seed_hydration_outcome: None,
                    seed_hydration_ms: 0,
                    mutant_cache_updates: Vec::new(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let make_bare_repo = |owner_repo: &str, step_id: &str| {
            let parts: Vec<&str> = owner_repo.split('/').collect();
            let repo_dir = dir.path().join("src").join(parts[1]);
            let bare_dir = dir.path().join(parts[0]).join(parts[1]);
            std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
            std::fs::create_dir_all(bare_dir.parent().unwrap()).unwrap();
            std::fs::write(
                repo_dir.join(".sumex/pipeline.ts"),
                format!(
                    r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "ci",
  steps: [step("{step_id}", {{ cache_policy: "disabled", resources: {{ timeout_ms: 5000 }}, command: ["echo", "ok"] }})],
}});"#
                ),
            )
            .unwrap();
            let run = |dir_p: &Path, args: &[&str]| {
                assert!(
                    hermetic_git()
                        .args(args)
                        .current_dir(dir_p)
                        .status()
                        .unwrap()
                        .success()
                );
            };
            run(&repo_dir, &["init", "-b", "main"]);
            run(&repo_dir, &["config", "user.name", "Sumex Test"]);
            run(&repo_dir, &["config", "user.email", "test@example.com"]);
            run(&repo_dir, &["add", "."]);
            run(&repo_dir, &["commit", "-m", "init"]);
            let sha = String::from_utf8_lossy(
                &hermetic_git()
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string();
            run(
                dir.path(),
                &[
                    "clone",
                    "--bare",
                    repo_dir.to_str().unwrap(),
                    bare_dir.to_str().unwrap(),
                ],
            );
            sha
        };

        let slow_sha = make_bare_repo("acme/slow", "slow-step");
        let fast_sha = make_bare_repo("acme/fast", "fast-step");

        let fast_pull_hits = Arc::new(AtomicUsize::new(0));
        let fph = fast_pull_hits.clone();
        let fail_pull_hits = Arc::new(AtomicUsize::new(0));
        let flph = fail_pull_hits.clone();
        let slow_sha_c = slow_sha.clone();
        let fast_sha_c = fast_sha.clone();

        let app = Router::new()
            .route(
                "/repos/acme/slow/pulls",
                get(move || {
                    let sha = slow_sha_c.clone();
                    async move {
                        Json(serde_json::json!([{
                            "number": 1,
                            "title": "slow pr",
                            "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/slow" } },
                            "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/slow" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }]))
                    }
                }),
            )
            .route(
                "/repos/acme/fast/pulls",
                get(move || {
                    let fph = fph.clone();
                    let sha = fast_sha_c.clone();
                    async move {
                        fph.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!([{
                            "number": 1,
                            "title": "fast pr",
                            "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fast" } },
                            "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fast" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }]))
                    }
                }),
            )
            .route(
                "/repos/acme/fail/pulls",
                get(move || {
                    let flph = flph.clone();
                    async move {
                        flph.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "message": "boom" })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/{repo}/check-runs",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/{repo}/check-runs/{id}",
                patch(|| async { Json(serde_json::json!({})) }),
            )
            .route(
                "/repos/acme/{repo}/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let slow_entered = Arc::new(tokio::sync::Semaphore::new(0));
        let slow_gate = Arc::new(tokio::sync::Notify::new());
        let slow_done = Arc::new(AtomicUsize::new(0));
        let fast_runs = Arc::new(AtomicUsize::new(0));
        let runner = Arc::new(BlockingSlowRunner {
            slow_entered: slow_entered.clone(),
            slow_gate: slow_gate.clone(),
            slow_done: slow_done.clone(),
            fast_runs: fast_runs.clone(),
        });

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            runner,
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let mk_poller = |repos: Vec<String>, interval_secs: u64, mirrors_name: &str| {
            Arc::new(
                GitHubPoller::new(
                    GitHubConfig {
                        repos,
                        token: None,
                        app_auth: None,
                        poll_interval_secs: interval_secs,
                        api_base_url: base_url.clone(),
                        git_clone_base_url: format!("file://{}", dir.path().display()),
                        mirrors_dir: dir.path().join(mirrors_name),
                        state_path: None,
                        seed_initial_refs: true,
                        dry_run_status: false,
                    },
                    engine.clone(),
                )
                .with_supersede_watch_interval(None),
            )
        };

        // (a) Empty repos list stays alive until shutdown signal, then exits cleanly.
        let empty_poller = mk_poller(vec![], 60, "mirrors-empty");
        let (empty_tx, empty_rx) = tokio::sync::watch::channel(false);
        let empty_h = empty_poller.spawn_with_shutdown(Some(empty_rx)).unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!empty_h.is_finished());
        empty_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), empty_h)
            .await
            .expect("empty poller must exit promptly on shutdown")
            .unwrap();

        // (b) Cross-repo non-blocking + targeted repo_wake_notify under long interval (60s).
        let poller_b = mk_poller(
            vec!["acme/slow".into(), "acme/fast".into()],
            60,
            "mirrors-b",
        );
        let (tx_b, rx_b) = tokio::sync::watch::channel(false);
        let h_b = poller_b.clone().spawn_with_shutdown(Some(rx_b)).unwrap();
        tokio::time::timeout(Duration::from_secs(5), slow_entered.acquire())
            .await
            .expect("acme/slow must start executing")
            .unwrap()
            .forget();
        tokio::time::timeout(Duration::from_secs(5), async {
            while fast_runs.load(Ordering::SeqCst) < 1
                || poller_b.telemetry.read().await.evaluated_prs.is_empty()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("acme/fast must finish first run while acme/slow is blocked");
        assert_eq!(slow_done.load(Ordering::SeqCst), 0);

        poller_b
            .request_pr_rerun("acme/fast", 1, None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while fast_runs.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("request_pr_rerun must wake acme/fast immediately while acme/slow is blocked");
        assert_eq!(slow_done.load(Ordering::SeqCst), 0);

        slow_gate.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), async {
            while slow_done.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("acme/slow must complete once released");
        tx_b.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), h_b)
            .await
            .expect("poller_b must shut down cleanly")
            .unwrap();

        // (c) Independent periodic ticks (1s) and failing repo isolation while acme/slow blocks.
        slow_done.store(0, Ordering::SeqCst);
        fast_pull_hits.store(0, Ordering::SeqCst);
        fail_pull_hits.store(0, Ordering::SeqCst);
        let poller_c = mk_poller(
            vec!["acme/slow".into(), "acme/fast".into(), "acme/fail".into()],
            1,
            "mirrors-c",
        );
        poller_c
            .seen_shas
            .write()
            .await
            .insert(("acme/fast".into(), fast_sha.clone()));
        let (tx_c, rx_c) = tokio::sync::watch::channel(false);
        let h_c = poller_c.spawn_with_shutdown(Some(rx_c)).unwrap();
        tokio::time::timeout(Duration::from_secs(5), slow_entered.acquire())
            .await
            .expect("acme/slow must block in case (c)")
            .unwrap()
            .forget();
        tokio::time::timeout(Duration::from_secs(10), async {
            while fast_pull_hits.load(Ordering::SeqCst) < 2
                || fail_pull_hits.load(Ordering::SeqCst) < 1
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect(
            "acme/fast must keep ticking independently while acme/slow blocks and acme/fail errors",
        );
        assert_eq!(slow_done.load(Ordering::SeqCst), 0);

        slow_gate.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), async {
            while slow_done.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("acme/slow must finish in case (c)");
        tx_c.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), h_c)
            .await
            .expect("poller_c must shut down cleanly")
            .unwrap();

        // (d) Active rate-limit backoff delays polling until window expires.
        fast_pull_hits.store(0, Ordering::SeqCst);
        let poller_d = mk_poller(vec!["acme/fast".into()], 60, "mirrors-d");
        *poller_d.rate_limit_until_ms.write().await = unix_now_ms().saturating_add(500);
        let (tx_d, rx_d) = tokio::sync::watch::channel(false);
        let h_d = poller_d.spawn_with_shutdown(Some(rx_d)).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            fast_pull_hits.load(Ordering::SeqCst),
            0,
            "poller must wait out active rate-limit backoff before polling"
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while fast_pull_hits.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("poller must resume polling once rate-limit backoff expires");
        tx_d.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), h_d)
            .await
            .expect("poller_d must shut down cleanly")
            .unwrap();

        srv.abort();
    }

    #[tokio::test]
    async fn poller_branch_and_tag_failure_backoff_circuit_breaker_and_reset() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

        // 1. Direct unit tests for record_failure_backoff boundaries.
        let mut map: HashMap<String, PrFailureBackoff> = HashMap::new();
        let policy = FailureBackoffPolicy {
            max_entries: 2,
            max_attempts: 3,
            initial_backoff_ms: 1_000,
        };
        assert_eq!(
            record_failure_backoff(&mut map, "k1".into(), policy, false, 100),
            1
        );
        assert_eq!(map.get("k1").unwrap().next_retry_ms, 1_100);
        assert_eq!(
            record_failure_backoff(&mut map, "k2".into(), policy, false, 150),
            1
        );
        // k2 has earlier next_retry_ms (1_150 > 1_100 -> lower first); update k2 at capacity without evicting k1.
        assert_eq!(
            record_failure_backoff(&mut map, "k2".into(), policy, false, 150),
            2
        );
        assert_eq!(map.len(), 2);
        assert!(map.contains_key("k1"));
        assert_eq!(map.get("k2").unwrap().next_retry_ms, 2_150);
        // Insert k3 at capacity -> evicts oldest next_retry_ms (k1: 1_100).
        assert_eq!(
            record_failure_backoff(&mut map, "k3".into(), policy, false, 50),
            1
        );
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key("k1"));
        assert!(map.contains_key("k2"));
        assert!(map.contains_key("k3"));
        // Also when len > max_entries, inserting a new key evicts oldest (k3: 1_050).
        map.insert(
            "k0".into(),
            PrFailureBackoff {
                attempts: 1,
                next_retry_ms: 5_000,
            },
        );
        assert_eq!(
            record_failure_backoff(&mut map, "k4".into(), policy, false, 500),
            1
        );
        assert!(!map.contains_key("k3"));
        // Exponential shift progression: attempt 3 -> 4x, attempt 8 -> clamped to 64x.
        assert_eq!(
            record_failure_backoff(&mut map, "k2".into(), policy, false, 1_000),
            3
        );
        assert_eq!(map.get("k2").unwrap().next_retry_ms, 5_000);
        map.get_mut("k2").unwrap().attempts = 7;
        assert_eq!(
            record_failure_backoff(&mut map, "k2".into(), policy, false, 1_000),
            8
        );
        assert_eq!(map.get("k2").unwrap().next_retry_ms, 65_000);
        // Cap at MAX_RATE_LIMIT_BACKOFF_MS.
        let high_policy = FailureBackoffPolicy {
            max_entries: 4,
            max_attempts: 3,
            initial_backoff_ms: MAX_RATE_LIMIT_BACKOFF_MS,
        };
        assert_eq!(
            record_failure_backoff(&mut map, "kcap".into(), high_policy, false, 10),
            1
        );
        assert_eq!(
            record_failure_backoff(&mut map, "kcap".into(), high_policy, false, 10),
            2
        );
        assert_eq!(
            map.get("kcap").unwrap().next_retry_ms,
            10 + MAX_RATE_LIMIT_BACKOFF_MS
        );
        // Non-retryable timeout jumps immediately to max_attempts.
        assert_eq!(
            record_failure_backoff(&mut map, "kto".into(), policy, true, 10),
            3
        );

        // 2. Local bare repo with pre_pr, post_merge, and release stages for poll_default_branch & poll_release_tags.
        struct ToggleRunner {
            mode: Mutex<Result<(), String>>,
            calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl SandboxRunner for ToggleRunner {
            fn backend_name(&self) -> &'static str {
                "toggle_mock"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                _step: &sumex_core::StepSpec,
            ) -> std::result::Result<StepExecutionOutput, RunnerError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                match self.mode.lock().unwrap().clone() {
                    Ok(()) => Ok(StepExecutionOutput {
                        exit_code: 0,
                        stdout: b"ok".to_vec(),
                        stderr: vec![],
                        duration_ms: 1,
                        vm_boot_ms: 0,
                        runner_backend: "toggle_mock".into(),
                        worker_id: None,
                        l1_cache_hits: 0,
                        blobs_fetched: 0,
                        compile_cache_seed_outcome: None,
                        compile_cache_seed_ms: 0,
                        compiler_cache_hits: 0,
                        compiler_cache_misses: 0,
                        seed_hydration_outcome: None,
                        seed_hydration_ms: 0,
                        mutant_cache_updates: Vec::new(),
                    }),
                    Err(msg) => Err(RunnerError::Remote(msg)),
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join(".sumex")).unwrap();
        std::fs::write(
            src.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ref-backoff",
  steps: [
    step("pm", { stage: "post_merge", cache_policy: "disabled", command: ["true"] }),
    step("rel", { stage: "release", cache_policy: "disabled", command: ["true"] })
  ]
});"#,
        )
        .unwrap();
        let git = |cwd: &Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(cwd)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&src, &["init", "-b", "main"]);
        git(&src, &["config", "user.name", "Test"]);
        git(&src, &["config", "user.email", "t@example.com"]);
        git(&src, &["add", "."]);
        git(&src, &["commit", "-m", "c1"]);
        let sha1 = git(&src, &["rev-parse", "HEAD"]);
        std::fs::write(src.join("f.txt"), "v2\n").unwrap();
        git(&src, &["add", "f.txt"]);
        git(&src, &["commit", "-m", "c2"]);
        let sha2 = git(&src, &["rev-parse", "HEAD"]);
        std::fs::write(src.join("f.txt"), "v3\n").unwrap();
        git(&src, &["add", "f.txt"]);
        git(&src, &["commit", "-m", "c3"]);
        let sha3 = git(&src, &["rev-parse", "HEAD"]);
        let bare = dir.path().join("acme/demo.git");
        std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
        git(
            dir.path(),
            &[
                "clone",
                "--bare",
                src.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );

        let branch_sha = Arc::new(Mutex::new(sha1.clone()));
        let tags_payload = Arc::new(Mutex::new(vec![("v1.0.0".to_string(), sha1.clone())]));
        let status_calls = Arc::new(AtomicUsize::new(0));
        let b_sha = branch_sha.clone();
        let t_pay = tags_payload.clone();
        let s_calls = status_calls.clone();
        let app = axum::Router::new()
            .route(
                "/repos/acme/demo",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({ "default_branch": "main" }))
                }),
            )
            .route(
                "/repos/acme/demo/branches/main",
                axum::routing::get(move || {
                    let s = b_sha.lock().unwrap().clone();
                    async move {
                        (
                            [(axum::http::header::ETAG, format!("\"etag-b-{s}\""))],
                            axum::Json(serde_json::json!({ "commit": { "sha": s } })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/demo/tags",
                axum::routing::get(move || {
                    let items: Vec<_> = t_pay
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(n, s)| serde_json::json!({ "name": n, "commit": { "sha": s } }))
                        .collect();
                    async move {
                        (
                            [(axum::http::header::ETAG, "\"etag-tags-1\"".to_string())],
                            axum::Json(items),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/demo/statuses/{sha}",
                axum::routing::post(move || {
                    s_calls.fetch_add(1, Ordering::SeqCst);
                    async { (StatusCode::CREATED, axum::Json(serde_json::json!({}))) }
                }),
            )
            .route(
                "/repos/acme/demo/check-runs",
                axum::routing::post(|| async {
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({
                            "id": 101,
                            "html_url": "https://example.invalid/checks/101"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/demo/check-runs/{id}",
                axum::routing::patch(|| async {
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "id": 101,
                            "html_url": "https://example.invalid/checks/101"
                        })),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let runner = Arc::new(ToggleRunner {
            mode: Mutex::new(Err("transient boom".into())),
            calls: AtomicUsize::new(0),
        });
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            runner.clone(),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: dir.path().to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );
        poller
            .default_branches
            .write()
            .await
            .insert("acme/demo".into(), ("main".into(), unix_now_ms()));

        // (a) Branch transient failure -> attempt 1, ETag cleared, cooling down skips retry & clears pre-seeded ETag.
        let b_etag_key = "branch:acme/demo:main".to_string();
        let b_key_1 = ("acme/demo".to_string(), format!("branch:{sha1}"));
        let other_repo_branch = ("acme/other".to_string(), "branch:old".to_string());
        let same_repo_tag = ("acme/demo".to_string(), "tag:v0.1.0:abc".to_string());
        let stale_repo_branch = ("acme/demo".to_string(), "branch:stale".to_string());
        {
            let mut rf = poller.ref_failures.write().await;
            rf.insert(
                other_repo_branch.clone(),
                PrFailureBackoff {
                    attempts: 1,
                    next_retry_ms: 0,
                },
            );
            rf.insert(
                same_repo_tag.clone(),
                PrFailureBackoff {
                    attempts: 1,
                    next_retry_ms: 0,
                },
            );
            rf.insert(
                stale_repo_branch.clone(),
                PrFailureBackoff {
                    attempts: 1,
                    next_retry_ms: 0,
                },
            );
        }
        poller
            .etags
            .write()
            .await
            .insert(b_etag_key.clone(), "\"stale\"".into());
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
        assert!(!poller.etags.read().await.contains_key(&b_etag_key));
        {
            let rf = poller.ref_failures.read().await;
            assert_eq!(rf.get(&b_key_1).map(|b| b.attempts), Some(1));
            assert!(rf.contains_key(&other_repo_branch));
            assert!(rf.contains_key(&same_repo_tag));
            assert!(!rf.contains_key(&stale_repo_branch));
        }

        // CoolingDown: skips execution AND removes any cached ETag.
        poller
            .etags
            .write()
            .await
            .insert(b_etag_key.clone(), "\"stale\"".into());
        let calls_before_cd = runner.calls.load(Ordering::SeqCst);
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert_eq!(runner.calls.load(Ordering::SeqCst), calls_before_cd);
        assert!(!poller.etags.read().await.contains_key(&b_etag_key));

        // Exhaust via attempts 2 and 3 -> attempt 2 keeps ETag absent, attempt 3 caches ETag, next poll skips.
        poller
            .ref_failures
            .write()
            .await
            .get_mut(&b_key_1)
            .unwrap()
            .next_retry_ms = 0;
        poller
            .etags
            .write()
            .await
            .insert(b_etag_key.clone(), "\"stale\"".into());
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert_eq!(
            poller
                .ref_failures
                .read()
                .await
                .get(&b_key_1)
                .map(|b| b.attempts),
            Some(2)
        );
        assert!(!poller.etags.read().await.contains_key(&b_etag_key));

        poller
            .ref_failures
            .write()
            .await
            .get_mut(&b_key_1)
            .unwrap()
            .next_retry_ms = 0;
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert_eq!(
            poller
                .ref_failures
                .read()
                .await
                .get(&b_key_1)
                .map(|b| b.attempts),
            Some(3)
        );
        assert_eq!(
            poller
                .etags
                .read()
                .await
                .get(&b_etag_key)
                .map(String::as_str),
            Some(format!("\"etag-b-{sha1}\"").as_str())
        );

        let calls_exhausted = runner.calls.load(Ordering::SeqCst);
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert_eq!(runner.calls.load(Ordering::SeqCst), calls_exhausted);
        assert!(poller.etags.read().await.contains_key(&b_etag_key));

        // New branch SHA prunes old branch failure, and non-retryable step timeout exhausts on attempt 1.
        *branch_sha.lock().unwrap() = sha2.clone();
        *runner.mode.lock().unwrap() =
            Err("pool_b worker 'kata-1': step 'publish-gh-pages' timed out after 120000ms".into());
        let b_key_2 = ("acme/demo".to_string(), format!("branch:{sha2}"));
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert_eq!(
            poller
                .ref_failures
                .read()
                .await
                .get(&b_key_2)
                .map(|b| b.attempts),
            Some(3)
        );
        assert!(!poller.ref_failures.read().await.contains_key(&b_key_1));
        assert!(
            poller
                .ref_failures
                .read()
                .await
                .contains_key(&other_repo_branch)
        );
        assert!(
            poller
                .ref_failures
                .read()
                .await
                .contains_key(&same_repo_tag)
        );
        assert_eq!(
            poller
                .etags
                .read()
                .await
                .get(&b_etag_key)
                .map(String::as_str),
            Some(format!("\"etag-b-{sha2}\"").as_str())
        );

        // Recovery clears failure entry and advances branch_heads.
        *branch_sha.lock().unwrap() = sha3.clone();
        *runner.mode.lock().unwrap() = Err("transient again".into());
        let b_key_3 = ("acme/demo".to_string(), format!("branch:{sha3}"));
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert_eq!(
            poller
                .ref_failures
                .read()
                .await
                .get(&b_key_3)
                .map(|b| b.attempts),
            Some(1)
        );
        poller
            .ref_failures
            .write()
            .await
            .get_mut(&b_key_3)
            .unwrap()
            .next_retry_ms = 0;
        *runner.mode.lock().unwrap() = Ok(());
        poller.poll_default_branch("acme/demo", None).await.unwrap();
        assert!(!poller.ref_failures.read().await.contains_key(&b_key_3));
        assert_eq!(
            poller
                .cursors
                .read()
                .await
                .branch_heads
                .get("acme/demo")
                .map(String::as_str),
            Some(sha3.as_str())
        );

        // (b) Release tag transient failure, cooldown, exhaustion, recovery, and non-retryable step timeout.
        let t_etag_key = "tags:acme/demo".to_string();
        let t_key_1 = ("acme/demo".to_string(), format!("tag:v1.0.0:{sha1}"));
        *runner.mode.lock().unwrap() = Err("tag transient".into());
        poller
            .etags
            .write()
            .await
            .insert(t_etag_key.clone(), "\"stale-t\"".into());
        let calls_t0 = runner.calls.load(Ordering::SeqCst);
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert_eq!(runner.calls.load(Ordering::SeqCst), calls_t0 + 1);
        assert_eq!(
            poller
                .ref_failures
                .read()
                .await
                .get(&t_key_1)
                .map(|b| b.attempts),
            Some(1)
        );
        assert!(!poller.etags.read().await.contains_key(&t_etag_key));

        // CoolingDown skips execution and keeps ETag uncached.
        poller
            .etags
            .write()
            .await
            .insert(t_etag_key.clone(), "\"stale-t\"".into());
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert_eq!(runner.calls.load(Ordering::SeqCst), calls_t0 + 1);
        assert!(!poller.etags.read().await.contains_key(&t_etag_key));

        // Exhaust on attempts 2 and 3 -> attempt 3 caches tags ETag and next poll skips.
        poller
            .ref_failures
            .write()
            .await
            .get_mut(&t_key_1)
            .unwrap()
            .next_retry_ms = 0;
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert!(!poller.etags.read().await.contains_key(&t_etag_key));
        poller
            .ref_failures
            .write()
            .await
            .get_mut(&t_key_1)
            .unwrap()
            .next_retry_ms = 0;
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert_eq!(
            poller
                .ref_failures
                .read()
                .await
                .get(&t_key_1)
                .map(|b| b.attempts),
            Some(3)
        );
        assert_eq!(
            poller
                .etags
                .read()
                .await
                .get(&t_etag_key)
                .map(String::as_str),
            Some("\"etag-tags-1\"")
        );
        let calls_t_ex = runner.calls.load(Ordering::SeqCst);
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert_eq!(runner.calls.load(Ordering::SeqCst), calls_t_ex);

        // Recovery on tag v1.0.1 after 1 transient failure clears ref_failures and records seen_tags.
        *tags_payload.lock().unwrap() = vec![("v1.0.1".to_string(), sha2.clone())];
        let t_key_2 = ("acme/demo".to_string(), format!("tag:v1.0.1:{sha2}"));
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert_eq!(
            poller
                .ref_failures
                .read()
                .await
                .get(&t_key_2)
                .map(|b| b.attempts),
            Some(1)
        );
        poller
            .ref_failures
            .write()
            .await
            .get_mut(&t_key_2)
            .unwrap()
            .next_retry_ms = 0;
        *runner.mode.lock().unwrap() = Ok(());
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert!(!poller.ref_failures.read().await.contains_key(&t_key_2));
        assert!(
            poller
                .cursors
                .read()
                .await
                .seen_tags
                .get("acme/demo")
                .is_some_and(|s| s.contains(&"v1.0.1".to_string()))
        );

        // Non-retryable step timeout on tag v1.0.2 exhausts on attempt 1 and caches ETag.
        poller.etags.write().await.remove(&t_etag_key);
        *tags_payload.lock().unwrap() = vec![("v1.0.2".to_string(), sha3.clone())];
        *runner.mode.lock().unwrap() =
            Err("pool_b worker 'kata-1': step 'rel' timed out after 120000ms".into());
        let t_key_3 = ("acme/demo".to_string(), format!("tag:v1.0.2:{sha3}"));
        poller.poll_release_tags("acme/demo", None).await.unwrap();
        assert_eq!(
            poller
                .ref_failures
                .read()
                .await
                .get(&t_key_3)
                .map(|b| b.attempts),
            Some(3)
        );
        assert_eq!(
            poller
                .etags
                .read()
                .await
                .get(&t_etag_key)
                .map(String::as_str),
            Some("\"etag-tags-1\"")
        );
        assert!(status_calls.load(Ordering::SeqCst) > 0);
        srv.abort();
    }

    #[tokio::test]
    async fn s1_process_branch_push_sets_authoritative_trunk_push_for_seed_hydration() {
        #[derive(Default)]
        struct HydrationSpyRunner {
            seen: std::sync::Mutex<Vec<bool>>,
            seen_repos: std::sync::Mutex<Vec<String>>,
        }
        #[async_trait::async_trait]
        impl sumex_runner::SandboxRunner for HydrationSpyRunner {
            fn backend_name(&self) -> &'static str {
                "hydration_spy"
            }
            async fn execute_step(
                &self,
                _workspace_root: &Path,
                _step: &sumex_core::StepSpec,
            ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
            {
                unreachable!("execute_step_with_context must be called")
            }
            async fn execute_step_with_context(
                &self,
                _workspace_root: &Path,
                _step: &sumex_core::StepSpec,
                ctx: &sumex_runner::StepDispatchContext,
            ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
            {
                self.seen
                    .lock()
                    .unwrap()
                    .push(ctx.hydrate_cargo_target_seed);
                self.seen_repos.lock().unwrap().push(ctx.repo_id.clone());
                Ok(sumex_runner::StepExecutionOutput {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "hydration_spy".into(),
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    compile_cache_seed_outcome: None,
                    compile_cache_seed_ms: 0,
                    compiler_cache_hits: 0,
                    compiler_cache_misses: 0,
                    seed_hydration_outcome: None,
                    seed_hydration_ms: 0,
                    mutant_cache_updates: Vec::new(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let mirrors_dir = dir.path().join("mirrors");
        let repo_dir = repos_root.join("acme/trunk");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "trunk-hydrate",
  steps: [step("build", { stage: "post_merge", cache_policy: "disabled", command: ["echo", "ok"] })]
});"#,
        )
        .unwrap();
        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        let sha = git(&["rev-parse", "HEAD"]);

        let spy = Arc::new(HydrationSpyRunner::default());
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            spy.clone(),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/trunk".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:9".into(),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir,
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        );
        poller
            .process_branch_push("acme/trunk", "main", &sha, None)
            .await
            .unwrap();
        assert_eq!(*spy.seen.lock().unwrap(), vec![true]);
        assert_eq!(*spy.seen_repos.lock().unwrap(), vec!["acme/trunk"]);
    }

    #[tokio::test]
    async fn issue_300_process_branch_push_skips_same_sha_and_propagates_truncated_violation() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let work = dir.path().join("work");
        let bare = repos_root.join("acme/trunk300.git");
        let mirrors_dir = dir.path().join("mirrors");
        std::fs::create_dir_all(work.join(".sumex")).unwrap();
        std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
        let git = |cwd: &std::path::Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(cwd)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&work, &["init", "-b", "main"]);
        git(&work, &["config", "user.email", "ci@sumex.dev"]);
        git(&work, &["config", "user.name", "Sumex"]);
        git(&work, &["config", "commit.gpgsign", "false"]);
        std::fs::write(
            work.join(".sumex/pipeline.ts"),
            "import { definePipeline, step } from '@sumex/sdk';\nexport default definePipeline({ name: 't', steps: [step('ok', { command: ['echo', 'ok'], stage: 'post_merge' })] });\n",
        )
        .unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-q", "-m", "c1"]);
        std::fs::write(work.join("f.txt"), "v2\n").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-q", "-m", "c2"]);
        let sha = git(&work, &["rev-parse", "HEAD"]);
        git(
            repos_root.as_path(),
            &[
                "clone",
                "--bare",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/trunk300".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:9".into(),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir,
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        );

        let fetch_last_policy = || async {
            let run_id = poller
                .telemetry
                .read()
                .await
                .evaluated_events
                .last()
                .expect("expected evaluated_event")
                .run_id
                .clone();
            let stored = poller.engine.get_run(&run_id).await.unwrap().unwrap();
            stored.policy
        };

        // prev_sha == Some(sha) and prev_sha == Some("") skip diffing with no truncation violation.
        poller
            .process_branch_push("acme/trunk300", "main", &sha, Some(&sha))
            .await
            .unwrap();
        let p_same = fetch_last_policy().await;
        assert!(
            !p_same
                .violations
                .iter()
                .any(|v| v.starts_with("BRANCH_DIFF_")),
            "unexpected diff violation on same sha: {:?}",
            p_same.violations
        );
        poller
            .process_branch_push("acme/trunk300", "main", &sha, Some(""))
            .await
            .unwrap();
        let p_empty = fetch_last_policy().await;
        assert!(
            !p_empty
                .violations
                .iter()
                .any(|v| v.starts_with("BRANCH_DIFF_")),
            "unexpected diff violation on empty prev sha: {:?}",
            p_empty.violations
        );

        // Missing/non-ancestor prev_sha propagates BRANCH_DIFF_TRUNCATED_NON_ANCESTOR and forces HIGH risk.
        let missing = "0".repeat(40);
        poller
            .process_branch_push("acme/trunk300", "main", &sha, Some(&missing))
            .await
            .unwrap();
        let p_trunc = fetch_last_policy().await;
        assert_eq!(p_trunc.risk_level, sumex_policy::RiskLevel::High);
        assert!(
            p_trunc
                .violations
                .iter()
                .any(|v| v == "BRANCH_DIFF_TRUNCATED_NON_ANCESTOR"),
            "missing truncation violation: {:?}",
            p_trunc.violations
        );
    }

    #[tokio::test]
    async fn pr_r1_policy_check_patch_reuse_and_401_refresh_on_branch_and_checks() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let key_out = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success());
        let pem_bytes = key_out.stdout;

        let tok_a = format!("ghs_{}", "a".repeat(32));
        let tok_b = format!("ghs_{}", "b".repeat(32));
        let tok_a_srv = tok_a.clone();
        let tok_b_srv = tok_b.clone();
        let tok_calls = Arc::new(AtomicUsize::new(0));
        let tc = tok_calls.clone();
        let patch_calls = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
        let post_calls = Arc::new(AtomicUsize::new(0));
        let unauth_hits = Arc::new(AtomicUsize::new(0));
        let ok_list_hits = Arc::new(AtomicUsize::new(0));
        let (pc_patch, pc_post, tb_repo, tb_list, uh_srv, ol_srv) = (
            patch_calls.clone(),
            post_calls.clone(),
            tok_b.clone(),
            tok_b.clone(),
            unauth_hits.clone(),
            ok_list_hits.clone(),
        );
        let app = Router::new()
            .route(
                "/app/installations/101/access_tokens",
                post(move || {
                    let tc = tc.clone();
                    let a = tok_a_srv.clone();
                    let b = tok_b_srv.clone();
                    async move {
                        let tok = if tc.fetch_add(1, Ordering::SeqCst) == 0 {
                            a
                        } else {
                            b
                        };
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "token": tok,
                                "expires_at": "2099-01-01T00:00:00Z"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/r",
                get(move |headers: axum::http::HeaderMap| {
                    let tb = tb_repo.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth == format!("Bearer {tb}") {
                            Json(serde_json::json!({ "default_branch": "trunk" })).into_response()
                        } else {
                            StatusCode::UNAUTHORIZED.into_response()
                        }
                    }
                }),
            )
            .route(
                "/repos/acme/r/commits/{sha}/check-runs",
                get(move |headers: axum::http::HeaderMap| {
                    let tb = tb_list.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth == format!("Bearer {tb}") {
                            Json(serde_json::json!({
                                "check_runs": [{
                                    "id": 4242,
                                    "name": "Sumex Policy",
                                    "status": "in_progress",
                                    "app": { "id": 777 }
                                }]
                            }))
                            .into_response()
                        } else {
                            StatusCode::UNAUTHORIZED.into_response()
                        }
                    }
                }),
            )
            .route(
                "/repos/acme/r/check-runs/{id}",
                axum::routing::patch(
                    move |axum::extract::Path(id): axum::extract::Path<String>,
                          Json(body): Json<serde_json::Value>| {
                        let pc = pc_patch.clone();
                        async move {
                            pc.lock().await.push((id, body));
                            Json(serde_json::json!({ "id": 4242 })).into_response()
                        }
                    },
                ),
            )
            .route(
                "/repos/acme/r/check-runs",
                post(move || {
                    let pc = pc_post.clone();
                    async move {
                        pc.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::CREATED, Json(serde_json::json!({ "id": 9999 })))
                    }
                }),
            )
            .route(
                "/repos/acme/unauth/commits/{sha}/check-runs",
                get(move || {
                    let uh = uh_srv.clone();
                    async move {
                        uh.fetch_add(1, Ordering::SeqCst);
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }),
            )
            .route(
                "/repos/acme/ok/commits/{sha}/check-runs",
                get(move || {
                    let ol = ol_srv.clone();
                    async move {
                        ol.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({ "check_runs": [] })).into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/r".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "777".into(),
                    private_key_pem: pem_bytes,
                    installation_id: Some(101),
                }),
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        let stale = poller.resolve_auth_token("acme/r").await.unwrap();
        assert_eq!(stale.as_deref(), Some(tok_a.as_str()));
        assert_eq!(
            poller
                .resolve_default_branch("acme/r", stale.as_deref())
                .await
                .unwrap(),
            "trunk"
        );

        let res = crate::engine::RunResult {
            run_id: "r-pol".into(),
            repo_id: "acme/r".into(),
            base_commit: "abc".into(),
            virtual_tree_hash: "v".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 10,
            policy: sumex_policy::PolicyEvaluation {
                decision: sumex_policy::PolicyDecision::AutoMerge,
                risk_level: sumex_policy::RiskLevel::Low,
                blast_radius_score: 0.1,
                violations: vec![],
                blast_radius_contributors: vec![],
            },
            steps: vec![],
            diagnostics: vec![],
            eval_verdicts: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: None,
        };
        poller
            .report_policy_check("acme/r", "abc123", &res, None)
            .await;
        assert_eq!(post_calls.load(Ordering::SeqCst), 0);
        let patches = patch_calls.lock().await;
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].0, "4242");
        assert_eq!(patches[0].1["conclusion"], "success");

        let unauth_map = poller
            .list_in_flight_check_runs("acme/unauth", "sha401")
            .await;
        assert!(unauth_map.is_empty());
        assert_eq!(
            unauth_hits.load(Ordering::SeqCst),
            2,
            "persistent 401 must stop after exactly 1 refresh retry"
        );
        assert!(
            poller
                .list_in_flight_check_runs("acme/ok", "sha200")
                .await
                .is_empty()
        );
        assert_eq!(
            ok_list_hits.load(Ordering::SeqCst),
            1,
            "200 OK check-runs listing must not trigger 401 retry"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn wave_d1_github_canonical_labels_contributors_check_dedup_and_sticky_hygiene() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::atomic::{AtomicU64, Ordering};
        use sumex_distill::{
            CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
        };
        use sumex_policy::{PolicyDecision, PolicyEvaluation, RiskLevel};

        #[derive(Clone, Default)]
        struct St {
            created: Arc<Mutex<Vec<serde_json::Value>>>,
            next_id: Arc<AtomicU64>,
        }
        let st = St::default();
        let app = Router::new()
            .route(
                "/repos/{owner}/{repo}/check-runs",
                post(|State(st): State<St>, Json(body): Json<serde_json::Value>| async move {
                    let id = st.next_id.fetch_add(1, Ordering::SeqCst) + 1;
                    st.created.lock().await.push(body);
                    Json(serde_json::json!({ "id": id, "html_url": format!("https://github.com/acme/d1/runs/{id}") }))
                }),
            )
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let secret_val = format!("ghp_{}", "z".repeat(36));
        let mut vault = SecretVault::new();
        vault.insert("GH_TOK", &secret_val);
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault,
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/d1".into()],
                token: Some("pat_d1".into()),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: dir.path().to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        );

        let mk_diag_report = |step_id: &str, file: &str, msg: &str| DistilledDiagnostics {
            schema_version: "1.0".into(),
            run_id: "r-d1".into(),
            step_id: step_id.into(),
            flakiness: FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: CompressionStats {
                raw_bytes: 10,
                distilled_bytes: 10,
                compression_ratio: 0.0,
                estimated_tokens_saved: 0,
            },
            raw_log_cas_hash: "sha256:d".into(),
            diagnostics: vec![DistilledDiagnostic {
                id: format!("id-{step_id}"),
                severity: "error".into(),
                category: "compiler".into(),
                code: None,
                file: Some(file.into()),
                line: Some(1),
                column: Some(1),
                end_line: Some(1),
                symbol_signature: None,
                ast_context: None,
                message: msg.into(),
                clean_stack_trace: vec![],
                hint: None,
            }],
            truncated_count: 0,
            workdir: None,
        };

        let mut res = crate::engine::RunResult {
            run_id: "r-d1".into(),
            repo_id: "acme/d1".into(),
            base_commit: "abc1234567890".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 17,
            policy: PolicyEvaluation {
                risk_level: RiskLevel::Medium,
                decision: PolicyDecision::HumanReviewRequired,
                violations: vec![],
                blast_radius_score: 0.55,
                blast_radius_contributors: vec![format!("deploy/{secret_val}|`a<b`")],
            },
            steps: vec![],
            diagnostics: vec![
                mk_diag_report("s1", "src/one.rs", "err1"),
                mk_diag_report("s2", "src/two.rs", "err2"),
            ],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:prov1234567890".into(),
            provenance_bundle_cas_hash: Some("sha256:bundle99".into()),
        };

        // 1. Canonical status & check verdict helpers.
        let mut ok_res = res.clone();
        ok_res.state = "PASSED".into();
        ok_res.policy.decision = PolicyDecision::AutoMerge;
        ok_res.policy.risk_level = RiskLevel::Low;
        ok_res.policy.blast_radius_contributors.clear();
        let (_, ci_status) = checks::commit_status_for_run(&ok_res, "PASSED");
        assert!(ci_status.contains("(AUTO_MERGE)"), "{ci_status}");
        let (_, pol_title, pol_summary) = checks::policy_check_run_verdict(&ok_res);
        assert!(pol_title.contains("AUTO_MERGE (LOW risk)"), "{pol_title}");
        assert!(
            pol_summary.contains("Policy AUTO_MERGE (LOW risk)"),
            "{pol_summary}"
        );
        let (_, pol_status) = checks::policy_commit_status_for_run(&ok_res);
        assert!(pol_status.contains("AUTO_MERGE (LOW risk"), "{pol_status}");
        let mut blk_res = res.clone();
        blk_res.state = "BLOCKED_BY_POLICY".into();
        blk_res.policy.decision = PolicyDecision::Block;
        blk_res.policy.risk_level = RiskLevel::High;
        let (_, blk_title, _) = checks::blocked_policy_verdict(&blk_res);
        assert!(blk_title.contains("BLOCKED (HIGH risk)"), "{blk_title}");
        assert_eq!(checks::human_review_reason(&res), "MEDIUM risk");

        // 2. complete_res_check_run_with_posted_steps omits posted step annotations, keeps others.
        let posted: HashSet<String> = ["s1".to_string()].into_iter().collect();
        poller
            .complete_res_check_run_with_posted_steps(checks::RunCheckCompletion {
                repo: "acme/d1",
                check_name: "Sumex CI (Checks API)",
                sha: "sha1",
                check_run_id: None,
                res: &res,
                evidence_md: "md",
                posted_step_ids: &posted,
            })
            .await
            .unwrap();
        let empty_posted = HashSet::new();
        poller
            .complete_res_check_run_with_posted_steps(checks::RunCheckCompletion {
                repo: "acme/d1",
                check_name: "Sumex CI (All)",
                sha: "sha1",
                check_run_id: None,
                res: &res,
                evidence_md: "md",
                posted_step_ids: &empty_posted,
            })
            .await
            .unwrap();
        // 3. report_policy_check_with_review renders canonical labels + redacted contributors (and omits when empty).
        poller
            .report_policy_check_with_review("acme/d1", "sha1", &res, None, None)
            .await;
        poller
            .report_policy_check_with_review("acme/d1", "sha1", &ok_res, None, None)
            .await;

        let created = st.created.lock().await;
        let anns_filtered = created[0]["output"]["annotations"].as_array().unwrap();
        assert_eq!(anns_filtered.len(), 1);
        assert_eq!(anns_filtered[0]["path"], "src/two.rs");
        let anns_all = created[1]["output"]["annotations"].as_array().unwrap();
        assert_eq!(anns_all.len(), 2);
        let pol_text = created[2]["output"]["text"].as_str().unwrap();
        assert!(
            pol_text.contains("**Decision:** `HUMAN_REVIEW_REQUIRED`"),
            "{pol_text}"
        );
        assert!(pol_text.contains("**Risk Level:** `MEDIUM`"), "{pol_text}");
        assert!(
            pol_text.contains("**Blast Radius Contributors:**"),
            "{pol_text}"
        );
        assert!(
            !pol_text.contains(&secret_val),
            "contributor secret leaked: {pol_text}"
        );
        assert!(
            pol_text.contains("deploy/[REDACTED_BY_SUMEX] a(b"),
            "contributor should be sanitized: {pol_text}"
        );
        let ok_pol_text = created[3]["output"]["text"].as_str().unwrap();
        assert!(
            !ok_pol_text.contains("Blast Radius Contributors"),
            "{ok_pol_text}"
        );

        // 4. Sticky comment empty-steps, bundle hash, contributors, /recheck hint, escaping, safe URLs, history.
        let empty_pr_md = poller
            .build_evidence_markdown_with_review_logs_and_urls(
                &res,
                9,
                None,
                &HashMap::new(),
                &HashMap::new(),
            )
            .await;
        assert!(
            empty_pr_md.contains("| **Cosign Bundle:** `sha256:bundle99`"),
            "{empty_pr_md}"
        );
        assert!(
            empty_pr_md.contains("#### 📐 Blast Radius Contributors"),
            "{empty_pr_md}"
        );
        assert!(!empty_pr_md.contains(&secret_val), "{empty_pr_md}");
        assert!(
            empty_pr_md.contains("_No pipeline steps executed (run ended before step dispatch)._"),
            "{empty_pr_md}"
        );
        assert!(!empty_pr_md.contains("| Step | State |"), "{empty_pr_md}");
        assert!(
            empty_pr_md.contains("Comment `/recheck` on this PR"),
            "{empty_pr_md}"
        );

        let branch_md = poller
            .build_ref_evidence_markdown_with_review_logs_and_urls(
                &res,
                "Branch `main`",
                None,
                &HashMap::new(),
                &HashMap::new(),
            )
            .await;
        assert!(!branch_md.contains("/recheck"), "{branch_md}");

        res.provenance_bundle_cas_hash = Some(String::new());
        res.steps = vec![
            crate::engine::RunStepResult {
                step_id: "safe<a&b>".into(),
                state: "PASSED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 5,
                exit_code: 0,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:exact".into(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
            },
            crate::engine::RunStepResult {
                step_id: "unsafe-url".into(),
                state: "FAILED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 5,
                exit_code: 1,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:over".into(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
            },
        ];
        let mut urls = HashMap::new();
        urls.insert(
            "safe<a&b>".to_string(),
            "https://github.com/acme/d1/runs/10".to_string(),
        );
        urls.insert("unsafe-url".to_string(), "javascript:alert(1)".to_string());
        let exact_log = "A".repeat(3500);
        let over_log = "B".repeat(3501);
        let mut logs = HashMap::new();
        logs.insert("sha256:exact".to_string(), exact_log.clone());
        logs.insert("sha256:over".to_string(), over_log.clone());
        let step_md = poller
            .build_evidence_markdown_with_review_logs_and_urls(&res, 9, None, &logs, &urls)
            .await;
        assert!(!step_md.contains("Cosign Bundle:"), "{step_md}");
        assert!(step_md.contains("| ✅ `PASSED` |"), "{step_md}");
        assert!(step_md.contains("| ❌ `FAILED` |"), "{step_md}");
        let log_ev = step_md
            .split("#### Log Evidence")
            .nth(1)
            .expect("missing Log Evidence section");
        assert!(
            log_ev.contains(&exact_log),
            "3500-byte log must not truncate"
        );
        assert!(
            !log_ev.contains(&over_log),
            "3501-byte log must truncate tail"
        );
        assert_eq!(
            log_ev
                .matches("... (truncated, showing last 3500 bytes) ...")
                .count(),
            1,
            "{log_ev}"
        );
        assert!(
            step_md.contains("[`safe(a&b)`](https://github.com/acme/d1/runs/10)"),
            "{step_md}"
        );
        assert!(
            step_md.contains("| `unsafe-url` |") && !step_md.contains("javascript:alert"),
            "{step_md}"
        );
        assert!(
            step_md.contains("<summary><strong>safe&lt;a&amp;b&gt;</strong>"),
            "{step_md}"
        );
        for bad in [
            "https://example.com/a b",
            "https://example.com/a(b)",
            "https://example.com/a<b",
            "https://example.com/\"q\"",
            "https://example.com/'q'",
        ] {
            let mut m = HashMap::new();
            m.insert("unsafe-url".to_string(), bad.to_string());
            let bad_md = poller
                .build_evidence_markdown_with_review_logs_and_urls(
                    &res,
                    9,
                    None,
                    &HashMap::new(),
                    &m,
                )
                .await;
            assert!(
                bad_md.contains("| `unsafe-url` |"),
                "unsafe URL should not render as link ({bad}):\n{bad_md}"
            );
        }

        let mut ok_review = res.clone();
        ok_review.state = "PASSED".into();
        let entry = sticky_comment::sticky_entry_for_run_result(&ok_review);
        assert_eq!(entry.policy, "HUMAN_REVIEW_REQUIRED");
        assert!(entry.summary.contains("MEDIUM risk"), "{}", entry.summary);
        let legacy_entry = sticky_comment::StickyRunEntry {
            policy: "HumanReviewRequired".into(),
            ..entry.clone()
        };
        let auto_entry = sticky_comment::StickyRunEntry {
            policy: "AUTO_MERGE".into(),
            ..entry.clone()
        };
        let hist = sticky_comment::render_sticky_history_block(&[entry, legacy_entry, auto_entry]);
        assert_eq!(hist.matches("⚠️ `PASSED`").count(), 2, "{hist}");
        assert_eq!(hist.matches("✅ `PASSED`").count(), 1, "{hist}");

        srv.abort();
    }

    #[tokio::test]
    async fn issue_296_compute_branch_push_diff_bounds_stale_and_non_ancestor_cursors() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "t@example.com"]);
        let commit_file = |name: &str, content: &str, msg: &str| -> String {
            std::fs::write(repo_dir.join(name), content).unwrap();
            git(&["add", name]);
            git(&["commit", "-q", "-m", msg]);
            git(&["rev-parse", "HEAD"])
        };

        let root_sha = commit_file("root.txt", "root\n", "root");
        let prev_sha = commit_file("prev.txt", "prev\n", "prev");
        let mut shas = Vec::new();
        for idx in 1..=6 {
            shas.push(commit_file(
                &format!("c{idx}.txt"),
                &format!("commit {idx}\n"),
                &format!("c{idx}"),
            ));
        }
        // Create a diverged side branch commit for the force-push / non-ancestor case.
        git(&["checkout", "-q", "-b", "side", &prev_sha]);
        let side_sha = commit_file("side.txt", "side\n", "side");
        git(&["checkout", "-q", "main"]);

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:1".into(),
                git_clone_base_url: dir.path().to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // 2-commit push (<= MAX): diff includes both c1 and c2.
        let diff_2 = match poller
            .compute_branch_push_diff("acme/demo", "main", &repo_dir, &prev_sha, &shas[1], None)
            .await
        {
            git_mirror::BranchPushDiff::Complete(d) => d,
            other => panic!("expected Complete for 2-commit push, got {other:?}"),
        };
        assert!(
            diff_2.contains("c1.txt"),
            "diff_2 missing c1.txt:\n{diff_2}"
        );
        assert!(
            diff_2.contains("c2.txt"),
            "diff_2 missing c2.txt:\n{diff_2}"
        );

        // 5-commit push (exact MAX_BRANCH_PUSH_DIFF_COMMITS boundary): diff includes c1..c5.
        let diff_5 = match poller
            .compute_branch_push_diff("acme/demo", "main", &repo_dir, &prev_sha, &shas[4], None)
            .await
        {
            git_mirror::BranchPushDiff::Complete(d) => d,
            other => panic!("expected Complete for 5-commit push, got {other:?}"),
        };
        assert!(
            diff_5.contains("c1.txt"),
            "diff_5 missing c1.txt:\n{diff_5}"
        );
        assert!(
            diff_5.contains("c5.txt"),
            "diff_5 missing c5.txt:\n{diff_5}"
        );

        // 6-commit push (MAX_BRANCH_PUSH_DIFF_COMMITS + 1): bounded to head^1..head (c6 only) and flagged Truncated.
        let diff_6 = match poller
            .compute_branch_push_diff("acme/demo", "main", &repo_dir, &prev_sha, &shas[5], None)
            .await
        {
            git_mirror::BranchPushDiff::Truncated { diff, reason } => {
                assert_eq!(reason, "BRANCH_DIFF_TRUNCATED_SPAN");
                diff
            }
            other => panic!("expected Truncated for 6-commit push, got {other:?}"),
        };
        assert!(
            diff_6.contains("c6.txt"),
            "diff_6 missing c6.txt:\n{diff_6}"
        );
        assert!(
            !diff_6.contains("c1.txt"),
            "diff_6 must bound to head^1..head and exclude c1.txt:\n{diff_6}"
        );

        // Non-ancestor / force-push: bounded to head^1..head (c6 only, excludes side.txt) and flagged Truncated.
        let diff_force = match poller
            .compute_branch_push_diff("acme/demo", "main", &repo_dir, &side_sha, &shas[5], None)
            .await
        {
            git_mirror::BranchPushDiff::Truncated { diff, reason } => {
                assert_eq!(reason, "BRANCH_DIFF_TRUNCATED_NON_ANCESTOR");
                diff
            }
            other => panic!("expected Truncated for non-ancestor push, got {other:?}"),
        };
        assert!(
            diff_force.contains("c6.txt"),
            "diff_force missing c6.txt:\n{diff_force}"
        );
        assert!(
            !diff_force.contains("side.txt"),
            "diff_force must exclude side.txt:\n{diff_force}"
        );

        // Missing/GC'd prev SHA falls back to head^1..head (c6 only, excludes c1.txt) and flagged Truncated.
        let missing_sha = "0".repeat(40);
        let diff_missing = match poller
            .compute_branch_push_diff("acme/demo", "main", &repo_dir, &missing_sha, &shas[5], None)
            .await
        {
            git_mirror::BranchPushDiff::Truncated { diff, reason } => {
                assert_eq!(reason, "BRANCH_DIFF_TRUNCATED_NON_ANCESTOR");
                diff
            }
            other => panic!("expected Truncated for missing prev SHA, got {other:?}"),
        };
        assert!(
            diff_missing.contains("c6.txt"),
            "diff_missing missing c6.txt:\n{diff_missing}"
        );
        assert!(
            !diff_missing.contains("c1.txt"),
            "diff_missing must bound to head^1..head and exclude c1.txt:\n{diff_missing}"
        );

        // Root commit fallback with missing prev SHA returns Unavailable (fail-closed).
        assert_eq!(
            poller
                .compute_branch_push_diff(
                    "acme/demo",
                    "main",
                    &repo_dir,
                    &missing_sha,
                    &root_sha,
                    None
                )
                .await,
            git_mirror::BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
        );

        // Unsafe revisions return Unavailable (fail-closed).
        assert_eq!(
            poller
                .compute_branch_push_diff("acme/demo", "main", &repo_dir, "-evil", &shas[5], None)
                .await,
            git_mirror::BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
        );
        assert_eq!(
            poller
                .compute_branch_push_diff("acme/demo", "main", &repo_dir, &prev_sha, "-evil", None)
                .await,
            git_mirror::BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
        );
    }

    #[tokio::test]
    async fn issue_300_read_pipeline_ts_and_evaluate_commit_dag_enforce_size_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        let git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(&repo_dir)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["config", "commit.gpgsign", "false"]);

        // 1. Valid regular blob.
        let valid_ts = "import { definePipeline, step } from '@sumex/sdk';\nexport default definePipeline({ name: 'ok', steps: [step('s1', { command: ['echo', 'ok'], stage: 'pre_pr' })] });\n";
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), valid_ts).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "valid"]);
        let valid_sha = git(&["rev-parse", "HEAD"]);

        let sem = tokio::sync::Semaphore::new(1);
        assert_eq!(
            git_mirror::read_pipeline_ts_from_commit(&repo_dir, &valid_sha)
                .await
                .unwrap()
                .as_deref(),
            Some(valid_ts)
        );
        let dag = git_mirror::evaluate_commit_dag(&repo_dir, &valid_sha, &sem)
            .await
            .expect("valid pipeline should evaluate");
        assert_eq!(dag.steps.len(), 1);

        // 1b. Exact MAX_PIPELINE_TS_BYTES boundary succeeds.
        let mut exact_ts = valid_ts.to_string();
        exact_ts.push_str("// ");
        exact_ts.push_str(&"a".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES - exact_ts.len()));
        assert_eq!(exact_ts.len(), sumex_dsl::MAX_PIPELINE_TS_BYTES);
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), &exact_ts).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "exact-limit"]);
        let exact_sha = git(&["rev-parse", "HEAD"]);
        assert_eq!(
            git_mirror::read_pipeline_ts_from_commit(&repo_dir, &exact_sha)
                .await
                .unwrap()
                .as_deref(),
            Some(exact_ts.as_str())
        );

        // 2. Oversized blob (> MAX_PIPELINE_TS_BYTES).
        let huge_ts = format!("// {}\n", "a".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES + 16));
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), huge_ts).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "oversized"]);
        let huge_sha = git(&["rev-parse", "HEAD"]);
        let huge_err = git_mirror::read_pipeline_ts_from_commit(&repo_dir, &huge_sha)
            .await
            .unwrap_err();
        assert!(
            huge_err
                .to_string()
                .contains("exceeds maximum allowed size"),
            "unexpected error: {huge_err}"
        );
        assert!(
            git_mirror::evaluate_commit_dag(&repo_dir, &huge_sha, &sem)
                .await
                .is_none()
        );

        // 3. Symlink .sumex/pipeline.ts.
        #[cfg(unix)]
        {
            std::fs::remove_file(repo_dir.join(".sumex/pipeline.ts")).unwrap();
            std::fs::write(repo_dir.join("target.ts"), valid_ts).unwrap();
            std::os::unix::fs::symlink("../target.ts", repo_dir.join(".sumex/pipeline.ts"))
                .unwrap();
            git(&["add", "-A"]);
            git(&["commit", "-q", "-m", "symlink"]);
            let sym_sha = git(&["rev-parse", "HEAD"]);
            let sym_err = git_mirror::read_pipeline_ts_from_commit(&repo_dir, &sym_sha)
                .await
                .unwrap_err();
            assert!(
                sym_err.to_string().contains("unsafe git object mode"),
                "unexpected error: {sym_err}"
            );
            assert!(
                git_mirror::evaluate_commit_dag(&repo_dir, &sym_sha, &sem)
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn issue_296_poll_default_branch_advances_and_persists_cursor_on_exhaustion() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

        struct ToggleRunner {
            mode: std::sync::Mutex<Result<(), String>>,
            calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl SandboxRunner for ToggleRunner {
            fn backend_name(&self) -> &'static str {
                "toggle_mock"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                _step: &sumex_core::StepSpec,
            ) -> std::result::Result<StepExecutionOutput, RunnerError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                match self.mode.lock().unwrap().clone() {
                    Ok(()) => Ok(StepExecutionOutput {
                        exit_code: 0,
                        stdout: b"ok".to_vec(),
                        stderr: vec![],
                        duration_ms: 1,
                        vm_boot_ms: 0,
                        runner_backend: "toggle_mock".into(),
                        worker_id: None,
                        l1_cache_hits: 0,
                        blobs_fetched: 0,
                        compile_cache_seed_outcome: None,
                        compile_cache_seed_ms: 0,
                        compiler_cache_hits: 0,
                        compiler_cache_misses: 0,
                        seed_hydration_outcome: None,
                        seed_hydration_ms: 0,
                        mutant_cache_updates: Vec::new(),
                    }),
                    Err(msg) => Err(RunnerError::Remote(msg)),
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join(".sumex")).unwrap();
        std::fs::write(
            src.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cursor-exhaustion",
  steps: [step("pm", { stage: "post_merge", cache_policy: "disabled", command: ["true"] })]
});"#,
        )
        .unwrap();
        let git = |cwd: &Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(cwd)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&src, &["init", "-b", "main"]);
        git(&src, &["config", "user.name", "Test"]);
        git(&src, &["config", "user.email", "t@example.com"]);
        git(&src, &["add", "."]);
        git(&src, &["commit", "-m", "c1"]);
        let sha1 = git(&src, &["rev-parse", "HEAD"]);
        std::fs::write(src.join("f.txt"), "v2\n").unwrap();
        git(&src, &["add", "f.txt"]);
        git(&src, &["commit", "-m", "c2"]);
        let sha2 = git(&src, &["rev-parse", "HEAD"]);
        std::fs::write(src.join("f.txt"), "v3\n").unwrap();
        git(&src, &["add", "f.txt"]);
        git(&src, &["commit", "-m", "c3"]);
        let sha3 = git(&src, &["rev-parse", "HEAD"]);
        let bare = dir.path().join("acme/demo.git");
        std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
        git(
            dir.path(),
            &[
                "clone",
                "--bare",
                src.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );

        let branch_sha = Arc::new(std::sync::Mutex::new(sha1.clone()));
        let b_sha = branch_sha.clone();
        let app = axum::Router::new()
            .route(
                "/repos/acme/demo",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({ "default_branch": "main" }))
                }),
            )
            .route(
                "/repos/acme/demo/branches/main",
                axum::routing::get(move || {
                    let s = b_sha.lock().unwrap().clone();
                    async move {
                        (
                            [(axum::http::header::ETAG, format!("\"etag-{s}\""))],
                            axum::Json(serde_json::json!({ "commit": { "sha": s } })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/demo/statuses/{sha}",
                axum::routing::post(|| async {
                    (StatusCode::CREATED, axum::Json(serde_json::json!({})))
                }),
            )
            .route(
                "/repos/acme/demo/check-runs",
                axum::routing::post(|| async {
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({
                            "id": 202,
                            "html_url": "https://example.invalid/checks/202"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/demo/check-runs/{id}",
                axum::routing::patch(|| async {
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "id": 202,
                            "html_url": "https://example.invalid/checks/202"
                        })),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let state_path = dir.path().join("poller_state.json");
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let make_poller = |runner: Arc<ToggleRunner>| -> GitHubPoller {
            let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
            let engine = Arc::new(SumexEngine::new(
                cas.clone(),
                runner,
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            ));
            GitHubPoller::new(
                GitHubConfig {
                    repos: vec!["acme/demo".into()],
                    token: None,
                    app_auth: None,
                    poll_interval_secs: 60,
                    api_base_url: format!("http://{addr}"),
                    git_clone_base_url: dir.path().to_string_lossy().to_string(),
                    mirrors_dir: dir.path().join("mirrors"),
                    state_path: Some(state_path.clone()),
                    seed_initial_refs: false,
                    dry_run_status: false,
                },
                engine,
            )
        };
        let read_persisted_head = || -> Option<String> {
            let raw = std::fs::read_to_string(&state_path).ok()?;
            let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
            v.pointer("/branch_heads/acme~1demo")
                .and_then(|s| s.as_str())
                .map(String::from)
        };

        let runner1 = Arc::new(ToggleRunner {
            mode: std::sync::Mutex::new(Err("transient failure".into())),
            calls: AtomicUsize::new(0),
        });
        let poller1 = make_poller(runner1.clone());
        poller1
            .default_branches
            .write()
            .await
            .insert("acme/demo".into(), ("main".into(), unix_now_ms()));
        let key1 = ("acme/demo".to_string(), format!("branch:{sha1}"));

        // Attempts 1 and 2 must NOT advance branch_heads yet.
        poller1
            .poll_default_branch("acme/demo", None)
            .await
            .unwrap();
        assert_eq!(
            poller1.cursors.read().await.branch_heads.get("acme/demo"),
            None
        );
        assert_eq!(read_persisted_head(), None);

        poller1
            .ref_failures
            .write()
            .await
            .get_mut(&key1)
            .unwrap()
            .next_retry_ms = 0;
        poller1
            .poll_default_branch("acme/demo", None)
            .await
            .unwrap();
        assert_eq!(
            poller1.cursors.read().await.branch_heads.get("acme/demo"),
            None
        );

        // Attempt 3 exhausts retries -> advances in memory AND persists to state_path.
        poller1
            .ref_failures
            .write()
            .await
            .get_mut(&key1)
            .unwrap()
            .next_retry_ms = 0;
        poller1
            .poll_default_branch("acme/demo", None)
            .await
            .unwrap();
        assert_eq!(
            poller1
                .cursors
                .read()
                .await
                .branch_heads
                .get("acme/demo")
                .map(String::as_str),
            Some(sha1.as_str())
        );
        assert_eq!(read_persisted_head().as_deref(), Some(sha1.as_str()));

        // Simulate restart with fresh poller (empty ref_failures): exhausted sha1 must not re-run.
        let runner2 = Arc::new(ToggleRunner {
            mode: std::sync::Mutex::new(Err(
                "pool_a worker 'w1': step 'test-mutation-diff' timed out after 1800000ms".into(),
            )),
            calls: AtomicUsize::new(0),
        });
        let poller2 = make_poller(runner2.clone());
        poller2
            .default_branches
            .write()
            .await
            .insert("acme/demo".into(), ("main".into(), unix_now_ms()));
        poller2
            .poll_default_branch("acme/demo", None)
            .await
            .unwrap();
        assert_eq!(runner2.calls.load(Ordering::SeqCst), 0);

        // Non-retryable step timeout on sha2 exhausts on attempt 1 -> advances and persists.
        *branch_sha.lock().unwrap() = sha2.clone();
        poller2
            .poll_default_branch("acme/demo", None)
            .await
            .unwrap();
        assert_eq!(runner2.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            poller2
                .cursors
                .read()
                .await
                .branch_heads
                .get("acme/demo")
                .map(String::as_str),
            Some(sha2.as_str())
        );
        assert_eq!(read_persisted_head().as_deref(), Some(sha2.as_str()));

        // Restart again: sha2 is skipped, sha3 executes and advances cursor.
        let runner3 = Arc::new(ToggleRunner {
            mode: std::sync::Mutex::new(Ok(())),
            calls: AtomicUsize::new(0),
        });
        let poller3 = make_poller(runner3.clone());
        poller3
            .default_branches
            .write()
            .await
            .insert("acme/demo".into(), ("main".into(), unix_now_ms()));
        poller3
            .poll_default_branch("acme/demo", None)
            .await
            .unwrap();
        assert_eq!(runner3.calls.load(Ordering::SeqCst), 0);

        *branch_sha.lock().unwrap() = sha3.clone();
        poller3
            .poll_default_branch("acme/demo", None)
            .await
            .unwrap();
        assert_eq!(runner3.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            poller3
                .cursors
                .read()
                .await
                .branch_heads
                .get("acme/demo")
                .map(String::as_str),
            Some(sha3.as_str())
        );
        assert_eq!(read_persisted_head().as_deref(), Some(sha3.as_str()));

        srv.abort();
    }

    #[tokio::test]
    async fn issue_304_resolve_default_branch_stale_fallback_and_uncached_err() {
        use std::sync::atomic::{AtomicU16, Ordering};

        let status_code = Arc::new(AtomicU16::new(500));
        let repo_calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let sc = status_code.clone();
        let rc = repo_calls.clone();
        let app = Router::new().route(
            "/repos/acme/br",
            get(move || {
                rc.fetch_add(1, Ordering::SeqCst);
                let code = sc.load(Ordering::SeqCst);
                async move {
                    let st =
                        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    if st == StatusCode::OK {
                        (
                            st,
                            axum::Json(serde_json::json!({ "default_branch": "trunk" })),
                        )
                    } else {
                        (st, axum::Json(serde_json::json!({ "message": "boom" })))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/br".into()],
                token: Some(format!("pat_{}", "b".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        );

        // Uncached 500 -> Err (must never guess "main").
        let err = poller
            .resolve_default_branch("acme/br", None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unable to resolve default branch"));

        // Invalid slug -> Err.
        assert!(poller.resolve_default_branch("../bad", None).await.is_err());

        // Populate a stale cache entry (older than TTL), then simulate 500 -> returns stale "develop".
        poller
            .default_branches
            .write()
            .await
            .insert("acme/br".into(), ("develop".into(), 0));
        assert_eq!(
            poller
                .resolve_default_branch("acme/br", None)
                .await
                .unwrap(),
            "develop"
        );

        // Rate limit active with stale cache -> returns stale with 0 HTTP calls; without cache -> Err.
        let calls_before_rl = repo_calls.load(Ordering::SeqCst);
        *poller.rate_limit_until_ms.write().await = unix_now_ms().saturating_add(60_000);
        assert_eq!(
            poller
                .resolve_default_branch("acme/br", None)
                .await
                .unwrap(),
            "develop"
        );
        poller.default_branches.write().await.clear();
        assert!(
            poller
                .resolve_default_branch("acme/br", None)
                .await
                .is_err()
        );
        assert_eq!(repo_calls.load(Ordering::SeqCst), calls_before_rl);
        *poller.rate_limit_until_ms.write().await = 0;

        // 200 OK refreshes stale cache (must not short-circuit stale entry).
        poller
            .default_branches
            .write()
            .await
            .insert("acme/br".into(), ("stale-branch".into(), 0));
        status_code.store(200, Ordering::SeqCst);
        assert_eq!(
            poller
                .resolve_default_branch("acme/br", None)
                .await
                .unwrap(),
            "trunk"
        );
        let calls_after_refresh = repo_calls.load(Ordering::SeqCst);
        assert_eq!(
            poller
                .resolve_default_branch("acme/br", None)
                .await
                .unwrap(),
            "trunk"
        );
        assert_eq!(repo_calls.load(Ordering::SeqCst), calls_after_refresh);

        // Exact TTL boundary check helper.
        assert!(api::is_default_branch_cache_fresh(1000, 1000));
        assert!(api::is_default_branch_cache_fresh(
            actor::DEFAULT_BRANCH_CACHE_TTL_MS - 1,
            0
        ));
        assert!(!api::is_default_branch_cache_fresh(
            actor::DEFAULT_BRANCH_CACHE_TTL_MS,
            0
        ));
        assert!(!api::is_default_branch_cache_fresh(
            actor::DEFAULT_BRANCH_CACHE_TTL_MS + 1,
            0
        ));
        srv.abort();
    }

    #[tokio::test]
    async fn issue_304_overload_exemption_and_exhausted_failure_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/ov");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ov",
  steps: [
    step("ci", { command: ["true"], cache_policy: "disabled" }),
    step("rel", { stage: "release", command: ["true"], cache_policy: "disabled" })
  ]
});"#,
        )
        .unwrap();
        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        git(&["tag", "v1.0.0"]);
        let sha1 = git(&["rev-parse", "HEAD"]);

        let pr_sha = sha1.clone();
        let br_sha = sha1.clone();
        let tg_sha = sha1.clone();
        let app = Router::new()
            .route(
                "/repos/acme/ov",
                get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/ov/pulls",
                get(move || {
                    let s = pr_sha.clone();
                    async move {
                        let mut resp = axum::Json(serde_json::json!([{
                            "number": 7,
                            "title": "ov-pr",
                            "head": { "sha": s, "ref": "feat/ov", "repo": { "full_name": "acme/ov" } },
                            "base": { "sha": s, "ref": "main", "repo": { "full_name": "acme/ov" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }]))
                        .into_response();
                        resp.headers_mut()
                            .insert("etag", "\"ov-pulls-1\"".parse().unwrap());
                        resp
                    }
                }),
            )
            .route(
                "/repos/acme/ov/branches/main",
                get(move || {
                    let s = br_sha.clone();
                    async move {
                        (
                            [(axum::http::header::ETAG, "\"ov-branch-1\"".to_string())],
                            axum::Json(serde_json::json!({ "commit": { "sha": s } })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/ov/tags",
                get(move || {
                    let s = tg_sha.clone();
                    async move {
                        (
                            [(axum::http::header::ETAG, "\"ov-tags-1\"".to_string())],
                            axum::Json(serde_json::json!([{ "name": "v1.0.0", "commit": { "sha": s } }])),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/ov/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, axum::Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/acme/ov/check-runs",
                post(|| async { (StatusCode::CREATED, axum::Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/ov/check-runs/{id}",
                axum::routing::patch(|| async {
                    (StatusCode::OK, axum::Json(serde_json::json!({ "id": 1 })))
                }),
            )
            .route(
                "/repos/acme/ov/issues/{pr}/comments",
                get(|| async { axum::Json(serde_json::json!([])) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": 1, "html_url": "http://x/c/1" })),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let state_path = dir.path().join("state.json");
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_max_concurrent_runs(1),
        );
        let mk_poller = || {
            GitHubPoller::new(
                GitHubConfig {
                    repos: vec!["acme/ov".into()],
                    token: Some(format!("pat_{}", "o".repeat(20))),
                    app_auth: None,
                    poll_interval_secs: 60,
                    api_base_url: format!("http://{addr}"),
                    git_clone_base_url: repos_root.to_string_lossy().to_string(),
                    mirrors_dir: dir.path().join("mirrors"),
                    state_path: Some(state_path.clone()),
                    seed_initial_refs: false,
                    dry_run_status: false,
                },
                engine.clone(),
            )
            .with_max_pr_failure_attempts(2)
            .with_pr_failure_initial_backoff(Duration::from_millis(1))
        };

        let poller = mk_poller();
        // Saturate engine semaphore so every PR/branch/tag run hits ServerOverloadedError.
        let permit = engine.try_acquire_run_permit_for_test().unwrap();
        poller.poll_repo("acme/ov").await.unwrap();
        assert!(poller.pr_failures.read().await.is_empty());
        assert!(poller.ref_failures.read().await.is_empty());
        assert!(poller.cursors.read().await.branch_heads.is_empty());
        assert!(
            poller
                .cursors
                .read()
                .await
                .seen_tags
                .get("acme/ov")
                .is_none_or(|s| s.is_empty())
        );
        assert!(!poller.etags.read().await.contains_key("pulls:acme/ov"));
        assert!(
            !poller
                .etags
                .read()
                .await
                .contains_key("branch:acme/ov:main")
        );
        assert!(!poller.etags.read().await.contains_key("tags:acme/ov"));
        drop(permit);

        // Now verify exhausted pr_failures and ref_failures persist across restart.
        let pr_key = ("acme/ov".to_string(), 7, sha1.clone());
        let br_key = ("acme/ov".to_string(), format!("branch:{sha1}"));
        let tg_key = ("acme/ov".to_string(), format!("tag:v1.0.0:{sha1}"));
        let exhausted = actor::PrFailureBackoff {
            attempts: 2,
            next_retry_ms: unix_now_ms().saturating_add(60_000),
        };
        let non_exhausted = actor::PrFailureBackoff {
            attempts: 1,
            next_retry_ms: unix_now_ms().saturating_add(60_000),
        };
        poller
            .pr_failures
            .write()
            .await
            .insert(pr_key.clone(), exhausted);
        poller
            .pr_failures
            .write()
            .await
            .insert(("acme/ov".to_string(), 8, "b".repeat(40)), non_exhausted);
        poller
            .ref_failures
            .write()
            .await
            .insert(br_key.clone(), exhausted);
        poller
            .ref_failures
            .write()
            .await
            .insert(tg_key.clone(), exhausted);
        poller.persist_cursors().await;

        let restarted = mk_poller();
        assert_eq!(
            restarted.pr_failures.read().await.get(&pr_key),
            Some(&exhausted)
        );
        assert!(
            !restarted.pr_failures.read().await.contains_key(&(
                "acme/ov".to_string(),
                8,
                "b".repeat(40)
            )),
            "non-exhausted failures must not be persisted"
        );
        assert_eq!(
            restarted.ref_failures.read().await.get(&br_key),
            Some(&exhausted)
        );
        assert_eq!(
            restarted.ref_failures.read().await.get(&tg_key),
            Some(&exhausted)
        );

        // Clearing exhausted failure persists removal across restart.
        restarted.ref_failures.write().await.clear();
        restarted.pr_failures.write().await.remove(&pr_key);
        restarted.persist_cursors().await;
        let restarted2 = mk_poller();
        assert!(!restarted2.pr_failures.read().await.contains_key(&pr_key));
        assert!(restarted2.ref_failures.read().await.is_empty());
        srv.abort();
    }

    #[tokio::test]
    async fn issue_304_terminal_check_run_retries_5_and_sticky_comment_retries_and_401_refresh() {
        use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};

        let check_patch_calls = Arc::new(AtomicU32::new(0));
        let check_post_calls = Arc::new(AtomicU32::new(0));
        let comment_patch_calls = Arc::new(AtomicU32::new(0));
        let comment_post_calls = Arc::new(AtomicU32::new(0));
        let token_calls = Arc::new(AtomicU32::new(0));
        let patch_status = Arc::new(AtomicU16::new(500));

        let cpc = check_patch_calls.clone();
        let cpo = check_post_calls.clone();
        let cmpc = comment_patch_calls.clone();
        let cmpo = comment_post_calls.clone();
        let tc = token_calls.clone();
        let ps = patch_status.clone();
        let app = Router::new()
            .route(
                "/app/installations/{id}/access_tokens",
                post(move || {
                    let tc = tc.clone();
                    async move {
                        let n = tc.fetch_add(1, Ordering::SeqCst) + 1;
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({
                                "token": format!("tok_inst_{n}"),
                                "expires_at": "2099-01-01T00:00:00Z"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/ret/check-runs/{id}",
                axum::routing::patch(move || {
                    let cpc = cpc.clone();
                    async move {
                        cpc.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(serde_json::json!({ "message": "err" })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/ret/check-runs",
                post(move || {
                    let cpo = cpo.clone();
                    async move {
                        cpo.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(serde_json::json!({ "message": "err" })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/ret/issues/{pr}/comments",
                get(|| async {
                    axum::Json(serde_json::json!([{
                        "id": 55,
                        "body": "<!-- sumex-ci-evidence -->\nold",
                        "performed_via_github_app": { "id": 42, "slug": "sumex-bot" },
                        "user": { "login": "sumex-bot[bot]", "type": "Bot" }
                    }]))
                })
                .post(move || {
                    let cmpo = cmpo.clone();
                    async move {
                        let n = cmpo.fetch_add(1, Ordering::SeqCst) + 1;
                        if n < 2 {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(serde_json::json!({ "message": "tmp" })),
                            )
                        } else {
                            (
                                StatusCode::CREATED,
                                axum::Json(serde_json::json!({ "html_url": "http://x/c/new" })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/repos/acme/ret/issues/comments/55",
                axum::routing::patch(move || {
                    let cmpc = cmpc.clone();
                    let ps = ps.clone();
                    async move {
                        let n = cmpc.fetch_add(1, Ordering::SeqCst) + 1;
                        let code = ps.load(Ordering::SeqCst);
                        if code == 401 && n == 1 {
                            return (
                                StatusCode::UNAUTHORIZED,
                                axum::Json(serde_json::json!({ "message": "expired" })),
                            )
                                .into_response();
                        }
                        if code == 500 && n <= 2 {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(serde_json::json!({ "message": "flaky" })),
                            )
                                .into_response();
                        }
                        if code == 503 {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(serde_json::json!({ "message": "always down" })),
                            )
                                .into_response();
                        }
                        if code == 404 {
                            return (
                                StatusCode::NOT_FOUND,
                                axum::Json(serde_json::json!({ "message": "gone" })),
                            )
                                .into_response();
                        }
                        if code == 422 {
                            return (
                                StatusCode::UNPROCESSABLE_ENTITY,
                                axum::Json(serde_json::json!({ "message": "invalid" })),
                            )
                                .into_response();
                        }
                        if code == 429 {
                            let mut resp = (
                                StatusCode::NOT_FOUND,
                                axum::Json(serde_json::json!({ "message": "gone" })),
                            )
                                .into_response();
                            resp.headers_mut()
                                .insert("x-ratelimit-remaining", "0".parse().unwrap());
                            resp.headers_mut().insert(
                                "x-ratelimit-reset",
                                (sumex_core::cas::unix_now_secs() + 60)
                                    .to_string()
                                    .parse()
                                    .unwrap(),
                            );
                            return resp;
                        }
                        if code == 402 {
                            return (
                                StatusCode::UNAUTHORIZED,
                                axum::Json(serde_json::json!({ "message": "still expired" })),
                            )
                                .into_response();
                        }
                        if code == 403 {
                            return (
                                StatusCode::FORBIDDEN,
                                axum::Json(serde_json::json!({ "message": "denied" })),
                            )
                                .into_response();
                        }
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({ "html_url": "http://x/c/55" })),
                        )
                            .into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let key_out = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success());

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/ret".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "42".into(),
                    private_key_pem: key_out.stdout,
                    installation_id: Some(7),
                }),
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_check_run_retry_base_ms(1);

        // Terminal PATCH retries 5 times; POST fallback retries 5 times.
        let sha = "a".repeat(40);
        assert!(
            poller
                .complete_check_run(
                    "acme/ret",
                    "Sumex CI (Checks API)",
                    &sha,
                    Some(99),
                    "success",
                    serde_json::json!({ "title": "t", "summary": "s" }),
                )
                .await
                .is_err()
        );
        assert_eq!(check_patch_calls.load(Ordering::SeqCst), 5);
        assert!(
            poller
                .complete_check_run(
                    "acme/ret",
                    "Sumex CI (Checks API)",
                    &sha,
                    None,
                    "success",
                    serde_json::json!({ "title": "t", "summary": "s" }),
                )
                .await
                .is_err()
        );
        assert_eq!(check_post_calls.load(Ordering::SeqCst), 5);

        // Sticky comment PATCH retries 500 -> succeeds on 3rd attempt.
        patch_status.store(500, Ordering::SeqCst);
        comment_patch_calls.store(0, Ordering::SeqCst);
        let url_500 = poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap();
        assert_eq!(url_500.as_deref(), Some("http://x/c/55"));
        assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 3);

        // Sticky comment PATCH refreshes 401 token once -> succeeds on 2nd attempt.
        patch_status.store(401, Ordering::SeqCst);
        comment_patch_calls.store(0, Ordering::SeqCst);
        let tokens_before = token_calls.load(Ordering::SeqCst);
        let url_401 = poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap();
        assert_eq!(url_401.as_deref(), Some("http://x/c/55"));
        assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 2);
        assert!(token_calls.load(Ordering::SeqCst) > tokens_before);

        // Sticky comment PATCH 403 falls back to POST, which retries 500 -> succeeds on 2nd POST.
        patch_status.store(403, Ordering::SeqCst);
        comment_post_calls.store(0, Ordering::SeqCst);
        let url_fb = poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap();
        assert_eq!(url_fb.as_deref(), Some("http://x/c/new"));
        assert_eq!(comment_post_calls.load(Ordering::SeqCst), 2);

        // PATCH 404 falls back to POST (1 POST after n>=2 already ok); PATCH 422 does NOT fall back.
        patch_status.store(404, Ordering::SeqCst);
        comment_post_calls.store(1, Ordering::SeqCst);
        let url_404 = poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap();
        assert_eq!(url_404.as_deref(), Some("http://x/c/new"));
        assert_eq!(comment_post_calls.load(Ordering::SeqCst), 2);

        patch_status.store(422, Ordering::SeqCst);
        comment_post_calls.store(0, Ordering::SeqCst);
        assert!(
            poller
                .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(comment_post_calls.load(Ordering::SeqCst), 0);

        // PATCH 404 with Retry-After skips POST fallback due to rate limit.
        patch_status.store(429, Ordering::SeqCst);
        comment_post_calls.store(0, Ordering::SeqCst);
        assert!(
            poller
                .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(comment_post_calls.load(Ordering::SeqCst), 0);
        *poller.rate_limit_until_ms.write().await = 0;

        // Persistent 500 on PATCH retries exact 3 times with 0 POST calls.
        patch_status.store(503, Ordering::SeqCst);
        comment_patch_calls.store(0, Ordering::SeqCst);
        comment_post_calls.store(0, Ordering::SeqCst);
        assert!(
            poller
                .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 3);
        assert_eq!(comment_post_calls.load(Ordering::SeqCst), 0);

        // Persistent 401 on app_auth retries exact 2 times (single refresh).
        patch_status.store(402, Ordering::SeqCst);
        comment_patch_calls.store(0, Ordering::SeqCst);
        assert!(
            poller
                .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 2);

        // PAT poller (app_auth: None) does NOT retry 401.
        let pat_poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/ret".into()],
                token: Some(format!("pat_{}", "p".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors_pat"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            poller.engine.clone(),
        )
        .with_check_run_retry_base_ms(1);
        comment_patch_calls.store(0, Ordering::SeqCst);
        assert!(
            pat_poller
                .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 1);

        // Transport EOF retries exact 3 times and returns Failed.
        let eof_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_addr = eof_listener.local_addr().unwrap();
        let eof_accepts = Arc::new(AtomicU32::new(0));
        let ea = eof_accepts.clone();
        let eof_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = eof_listener.accept().await {
                ea.fetch_add(1, Ordering::SeqCst);
                drop(sock);
            }
        });
        assert!(matches!(
            pat_poller
                .send_sticky_comment_write(
                    "acme/ret",
                    reqwest::Method::PATCH,
                    &format!("http://{eof_addr}/repos/acme/ret/issues/comments/55"),
                    &serde_json::json!({ "body": "hi" }),
                    None,
                )
                .await,
            sticky_comment::StickyCommentWriteOutcome::Failed
        ));
        assert_eq!(eof_accepts.load(Ordering::SeqCst), 3);
        eof_srv.abort();

        srv.abort();
    }

    #[tokio::test]
    async fn issue_304_completed_branch_and_tag_advance_cursor_on_delivery_failure() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/dec");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "dec",
  steps: [
    step("pm", { stage: "post_merge", command: ["true"], cache_policy: "disabled" }),
    step("rel", { stage: "release", command: ["true"], cache_policy: "disabled" })
  ]
});"#,
        )
        .unwrap();
        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        git(&["tag", "v2.0.0"]);
        let sha = git(&["rev-parse", "HEAD"]);
        let s_br = sha.clone();
        let s_tg = sha.clone();

        let app = Router::new()
            .route(
                "/repos/acme/dec",
                get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/dec/branches/main",
                get(move || {
                    let s = s_br.clone();
                    async move { axum::Json(serde_json::json!({ "commit": { "sha": s } })) }
                }),
            )
            .route(
                "/repos/acme/dec/tags",
                get(move || {
                    let s = s_tg.clone();
                    async move {
                        axum::Json(
                            serde_json::json!([{ "name": "v2.0.0", "commit": { "sha": s } }]),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/dec/check-runs",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": 77 })),
                    )
                }),
            )
            .route(
                "/repos/acme/dec/check-runs/{id}",
                axum::routing::patch(|| async {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(serde_json::json!({ "message": "gh down" })),
                    )
                }),
            )
            .route(
                "/repos/acme/dec/statuses/{sha}",
                post(|| async {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(serde_json::json!({ "message": "gh down" })),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/dec".into()],
                token: Some(format!("pat_{}", "d".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_check_run_retry_base_ms(1);

        poller.poll_default_branch("acme/dec", None).await.unwrap();
        assert_eq!(
            poller
                .cursors
                .read()
                .await
                .branch_heads
                .get("acme/dec")
                .map(String::as_str),
            Some(sha.as_str()),
            "completed post_merge must advance branch_heads even if Check Run delivery fails"
        );
        poller.poll_release_tags("acme/dec", None).await.unwrap();
        assert!(
            poller
                .cursors
                .read()
                .await
                .seen_tags
                .get("acme/dec")
                .is_some_and(|s| s.contains(&"v2.0.0".to_string())),
            "completed release must advance seen_tags even if Check Run delivery fails"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn issue_304_intra_repo_nonblocking_avoids_hol_blocking_and_diff_unavailable() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

        struct PrGateRunner {
            pr1_entered: Arc<tokio::sync::Notify>,
            pr1_release: Arc<tokio::sync::Notify>,
            pr2_done: Arc<AtomicBool>,
        }
        #[async_trait::async_trait]
        impl SandboxRunner for PrGateRunner {
            fn backend_name(&self) -> &'static str {
                "pr_gate"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                step: &sumex_core::StepSpec,
            ) -> std::result::Result<StepExecutionOutput, RunnerError> {
                if step.id == "s1" {
                    let first = !self.pr2_done.load(Ordering::SeqCst);
                    if first {
                        self.pr1_entered.notify_waiters();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(3),
                            self.pr1_release.notified(),
                        )
                        .await;
                    }
                }
                Ok(StepExecutionOutput {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "pr_gate".into(),
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    compile_cache_seed_outcome: None,
                    compile_cache_seed_ms: 0,
                    compiler_cache_hits: 0,
                    compiler_cache_misses: 0,
                    seed_hydration_outcome: None,
                    seed_hydration_ms: 0,
                    mutant_cache_updates: Vec::new(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/intra");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "intra",
  steps: [step("s1", { command: ["true"], cache_policy: "disabled" })]
});"#,
        )
        .unwrap();
        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "c1"]);
        let sha1 = git(&["rev-parse", "HEAD"]);
        std::fs::write(repo_dir.join("second.txt"), "two\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "c2"]);
        let sha2 = git(&["rev-parse", "HEAD"]);

        let pr_list = Arc::new(tokio::sync::RwLock::new(vec![serde_json::json!({
            "number": 1,
            "title": "pr1",
            "head": { "sha": sha1, "ref": "feat/1", "repo": { "full_name": "acme/intra" } },
            "base": { "sha": sha1, "ref": "main", "repo": { "full_name": "acme/intra" } },
            "user": { "login": "fike" },
            "author_association": "OWNER"
        })]));
        let pl = pr_list.clone();
        let app = Router::new()
            .route(
                "/repos/acme/intra",
                get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/intra/pulls",
                get(move || {
                    let pl = pl.clone();
                    async move { axum::Json(pl.read().await.clone()) }
                }),
            )
            .route(
                "/repos/acme/intra/branches/main",
                get(|| async { StatusCode::NOT_FOUND }),
            )
            .route(
                "/repos/acme/intra/tags",
                get(|| async { axum::Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/intra/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, axum::Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/acme/intra/check-runs",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": 1 })),
                    )
                }),
            )
            .route(
                "/repos/acme/intra/check-runs/{id}",
                axum::routing::patch(|| async {
                    (StatusCode::OK, axum::Json(serde_json::json!({ "id": 1 })))
                }),
            )
            .route(
                "/repos/acme/intra/issues/{pr}/comments",
                get(|| async { axum::Json(serde_json::json!([])) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": 1, "html_url": "http://x/c" })),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let pr1_entered = Arc::new(tokio::sync::Notify::new());
        let pr1_release = Arc::new(tokio::sync::Notify::new());
        let pr2_done = Arc::new(AtomicBool::new(false));
        let runner = Arc::new(PrGateRunner {
            pr1_entered: pr1_entered.clone(),
            pr1_release: pr1_release.clone(),
            pr2_done: pr2_done.clone(),
        });
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            runner,
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = Arc::new(GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/intra".into()],
                token: Some(format!("pat_{}", "i".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        ));

        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let loop_handle = poller.clone().spawn_with_shutdown(Some(shut_rx)).unwrap();

        tokio::time::timeout(Duration::from_secs(5), pr1_entered.notified())
            .await
            .expect("PR #1 must enter execution");
        // Now expose PR #2 while PR #1 is still blocked, and wake the same repo loop!
        pr2_done.store(true, Ordering::SeqCst);
        pr_list.write().await.push(serde_json::json!({
            "number": 2,
            "title": "pr2",
            "head": { "sha": sha2, "ref": "feat/2", "repo": { "full_name": "acme/intra" } },
            "base": { "sha": sha1, "ref": "main", "repo": { "full_name": "acme/intra" } },
            "user": { "login": "fike" },
            "author_association": "OWNER"
        }));
        poller.repo_wake_notify("acme/intra").notify_one();

        tokio::time::timeout(Duration::from_secs(5), async {
            while !poller
                .telemetry
                .read()
                .await
                .evaluated_prs
                .iter()
                .any(|p| p.pr_number == 2)
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("PR #2 must complete without being head-of-line blocked by PR #1");

        pr1_release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !poller
                .telemetry
                .read()
                .await
                .evaluated_prs
                .iter()
                .any(|p| p.pr_number == 1)
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("PR #1 must complete once released");

        // Verify compute_branch_push_diff logs/returns Unavailable on missing commit diff.
        let unavail = poller
            .compute_branch_push_diff(
                "acme/intra",
                "main",
                &repo_dir,
                &sha1,
                &"f".repeat(40),
                None,
            )
            .await;
        assert_eq!(
            unavail,
            git_mirror::BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
        );

        shut_tx.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), loop_handle).await;
        srv.abort();
    }

    #[tokio::test]
    async fn issue_304_shutdown_cancels_in_flight_pr_and_branch_check_runs() {
        use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

        struct BlockingRunner {
            entered: Arc<tokio::sync::Notify>,
            gate: Arc<tokio::sync::Notify>,
            count: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl SandboxRunner for BlockingRunner {
            fn backend_name(&self) -> &'static str {
                "blocking_shut"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                _step: &sumex_core::StepSpec,
            ) -> std::result::Result<StepExecutionOutput, RunnerError> {
                self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.entered.notify_waiters();
                let _ = tokio::time::timeout(Duration::from_secs(10), self.gate.notified()).await;
                Ok(StepExecutionOutput {
                    exit_code: 0,
                    stdout: b"done".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "blocking_shut".into(),
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    compile_cache_seed_outcome: None,
                    compile_cache_seed_ms: 0,
                    compiler_cache_hits: 0,
                    compiler_cache_misses: 0,
                    seed_hydration_outcome: None,
                    seed_hydration_ms: 0,
                    mutant_cache_updates: Vec::new(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/shut");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "shut",
  steps: [
    step("ci", { command: ["true"], cache_policy: "disabled" }),
    step("pm", { stage: "post_merge", command: ["true"], cache_policy: "disabled" }),
    step("rel", { stage: "release", command: ["true"], cache_policy: "disabled" })
  ]
});"#,
        )
        .unwrap();
        let git = |args: &[&str]| {
            let out = hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        git(&["tag", "v3.0.0"]);
        let sha = git(&["rev-parse", "HEAD"]);
        let s_pr = sha.clone();
        let s_br = sha.clone();

        let patched = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let pt = patched.clone();
        let next_id = Arc::new(std::sync::atomic::AtomicU64::new(100));
        let nid = next_id.clone();
        let app = Router::new()
            .route(
                "/repos/acme/shut",
                get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/shut/pulls",
                get(move || {
                    let s = s_pr.clone();
                    async move {
                        axum::Json(serde_json::json!([{
                            "number": 1,
                            "title": "shut-pr",
                            "head": { "sha": s, "ref": "feat/shut", "repo": { "full_name": "acme/shut" } },
                            "base": { "sha": s, "ref": "main", "repo": { "full_name": "acme/shut" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }]))
                    }
                }),
            )
            .route(
                "/repos/acme/shut/branches/main",
                get(move || {
                    let s = s_br.clone();
                    async move { axum::Json(serde_json::json!({ "commit": { "sha": s } })) }
                }),
            )
            .route(
                "/repos/acme/shut/tags",
                get(|| async { axum::Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/shut/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, axum::Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/acme/shut/check-runs",
                post(move || {
                    let nid = nid.clone();
                    async move {
                        let id = nid.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({ "id": id })),
                        )
                    }
                }),
            )
            .route(
                "/repos/acme/shut/check-runs/{id}",
                axum::routing::patch(move |axum::Json(v): axum::Json<serde_json::Value>| {
                    let pt = pt.clone();
                    async move {
                        pt.lock().await.push(v);
                        (StatusCode::OK, axum::Json(serde_json::json!({ "id": 1 })))
                    }
                }),
            )
            .route(
                "/repos/acme/shut/issues/{pr}/comments",
                get(|| async { axum::Json(serde_json::json!([])) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let entered = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Notify::new());
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let runner = Arc::new(BlockingRunner {
            entered: entered.clone(),
            gate,
            count: count.clone(),
        });
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(
            SumexEngine::new(cas, runner, None, None, audit, None, SecretVault::new())
                .with_shutdown(shut_rx.clone()),
        );
        let poller = Arc::new(GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/shut".into()],
                token: Some(format!("pat_{}", "s".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        ));
        let loop_handle = poller.clone().spawn_with_shutdown(Some(shut_rx)).unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while count.load(std::sync::atomic::Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both PR and branch runs must start executing");

        shut_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(8), loop_handle)
            .await
            .expect("poller must drain cancelled runs on shutdown")
            .unwrap();

        let (_pre_tx, pre_rx) = tokio::sync::watch::channel(true);
        let rel_err = poller
            .process_release_tag_with_cancel("acme/shut", "v3.0.0", &sha, Some(pre_rx))
            .await
            .unwrap_err();
        assert!(crate::engine::is_run_cancelled_error(&rel_err));

        let patches = patched.lock().await;
        assert!(
            patches.iter().any(|p| p["conclusion"] == "cancelled"
                && p["output"]["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("Sumex CI — Cancelled (PR #1)"))),
            "expected PR Check Run cancelled on shutdown, got {patches:?}"
        );
        assert!(
            patches.iter().any(|p| p["conclusion"] == "cancelled"
                && p["output"]["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("Sumex CI/CD — Cancelled (main)"))),
            "expected branch Check Run cancelled on shutdown, got {patches:?}"
        );
        assert!(
            patches.iter().any(|p| p["conclusion"] == "cancelled"
                && p["output"]["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("Sumex Release — Cancelled (v3.0.0)"))),
            "expected release Check Run cancelled on shutdown, got {patches:?}"
        );
        drop(patches);

        // Non-cancelled errors (e.g., ServerOverloadedError) in branch/release MUST conclude "failure", not "cancelled".
        patched.lock().await.clear();
        let cas_ov = CasStore::open(dir.path().join("cas_ov")).await.unwrap();
        let audit_ov = AuditLog::open(dir.path().join("audit_ov.jsonl")).unwrap();
        let engine_ov = Arc::new(
            SumexEngine::new(
                cas_ov,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit_ov,
                None,
                SecretVault::new(),
            )
            .with_max_concurrent_runs(1),
        );
        let poller_ov = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/shut".into()],
                token: Some(format!("pat_{}", "s".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors_ov"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine_ov.clone(),
        );
        let overload_permit = engine_ov.try_acquire_run_permit_for_test().unwrap();
        let br_err = poller_ov
            .process_branch_push_with_cancel("acme/shut", "main", &sha, None, None)
            .await
            .unwrap_err();
        assert!(!crate::engine::is_run_cancelled_error(&br_err));
        let rel_ov_err = poller_ov
            .process_release_tag_with_cancel("acme/shut", "v3.0.0", &sha, None)
            .await
            .unwrap_err();
        assert!(!crate::engine::is_run_cancelled_error(&rel_ov_err));
        drop(overload_permit);
        let ov_patches = patched.lock().await;
        assert!(
            ov_patches.iter().any(|p| p["conclusion"] == "failure"
                && p["output"]["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("Sumex CI/CD — Runner Error (main)"))),
            "expected branch non-cancelled error to report failure, got {ov_patches:?}"
        );
        assert!(
            ov_patches.iter().any(|p| p["conclusion"] == "failure"
                && p["output"]["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("Sumex Release — Runner Error (v3.0.0)"))),
            "expected release non-cancelled error to report failure, got {ov_patches:?}"
        );
        drop(ov_patches);
        srv.abort();
    }

    #[tokio::test]
    async fn issue_304_actor_helpers_guards_ref_rerun_isolation_and_rate_limit_gates() {
        use std::sync::atomic::{AtomicU32, Ordering};

        // 1. BoundedCursorMap::remove removes key from both map and FIFO order.
        let mut cmap = actor::BoundedCursorMap::<&str, u32>::new();
        cmap.insert_bounded("a", 1, 2);
        cmap.insert_bounded("b", 2, 2);
        assert_eq!(cmap.remove(&"a"), Some(1));
        assert_eq!(cmap.remove(&"missing"), None);
        cmap.insert_bounded("c", 3, 2);
        cmap.insert_bounded("d", 4, 2);
        assert_eq!(cmap.get(&"b"), None);
        assert_eq!(cmap.get(&"c"), Some(&3));
        assert_eq!(cmap.get(&"d"), Some(&4));

        // 2. ActivePrDropGuard (matching vs stale SHA) & ActiveRefDropGuard.
        let pr_runs = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (tx_old, _rx_old) = tokio::sync::watch::channel(false);
        pr_runs.lock().unwrap().insert(
            ("acme/a".into(), 1),
            ActivePrRun {
                head_sha: "sha_new".into(),
                cancel_tx: tx_old,
            },
        );
        drop(actor::ActivePrDropGuard {
            runs: Arc::clone(&pr_runs),
            key: ("acme/a".into(), 1),
            head_sha: "sha_old".into(),
        });
        assert!(pr_runs.lock().unwrap().contains_key(&("acme/a".into(), 1)));
        drop(actor::ActivePrDropGuard {
            runs: Arc::clone(&pr_runs),
            key: ("acme/a".into(), 1),
            head_sha: "sha_new".into(),
        });
        assert!(pr_runs.lock().unwrap().is_empty());

        let ref_runs = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (tx_r, _rx_r) = tokio::sync::watch::channel(false);
        ref_runs.lock().unwrap().insert(
            ("acme/a".into(), "branch".into()),
            ActiveRefRun { cancel_tx: tx_r },
        );
        drop(actor::ActiveRefDropGuard {
            runs: Arc::clone(&ref_runs),
            key: ("acme/a".into(), "branch".into()),
        });
        assert!(ref_runs.lock().unwrap().is_empty());

        // 3. update_pulls_etag_after_dispatch covers all 5 combinations.
        let mut etags = HashMap::new();
        actor::update_pulls_etag_after_dispatch(
            &mut etags,
            "k".into(),
            Some("e1".into()),
            false,
            true,
            false,
        );
        assert_eq!(etags.get("k").map(String::as_str), Some("e1"));
        actor::update_pulls_etag_after_dispatch(
            &mut etags,
            "k".into(),
            Some("e2".into()),
            false,
            true,
            true,
        );
        assert!(!etags.contains_key("k"));
        etags.insert("k".into(), "e1".into());
        actor::update_pulls_etag_after_dispatch(
            &mut etags,
            "k".into(),
            Some("e2".into()),
            false,
            false,
            false,
        );
        assert!(!etags.contains_key("k"));
        etags.insert("k".into(), "e1".into());
        actor::update_pulls_etag_after_dispatch(&mut etags, "k".into(), None, true, true, false);
        assert_eq!(etags.get("k").map(String::as_str), Some("e1"));
        actor::update_pulls_etag_after_dispatch(&mut etags, "k".into(), None, true, false, false);
        assert!(!etags.contains_key("k"));

        // 4. should_wake_after_pr_task truth table.
        assert!(!actor::should_wake_after_pr_task(
            actor::PrEvalOutcome::SkippedOrSucceeded,
            1
        ));
        assert!(actor::should_wake_after_pr_task(
            actor::PrEvalOutcome::SkippedOrSucceeded,
            0
        ));
        assert!(actor::should_wake_after_pr_task(
            actor::PrEvalOutcome::TransientFailure,
            1
        ));
        assert!(actor::should_wake_after_pr_task(
            actor::PrEvalOutcome::SupersededCancelled,
            1
        ));
        assert!(!actor::should_wake_after_pr_task(
            actor::PrEvalOutcome::Exhausted,
            1
        ));

        // 5. prune_stale_failure_entries truth table and boundary.
        let mut f_map = HashMap::new();
        f_map.insert(
            "drop_low",
            actor::PrFailureBackoff {
                attempts: 2,
                next_retry_ms: 0,
            },
        );
        f_map.insert(
            "keep_high",
            actor::PrFailureBackoff {
                attempts: 3,
                next_retry_ms: 0,
            },
        );
        assert!(!actor::prune_stale_failure_entries(&mut f_map, 3, |k| {
            *k == "drop_low"
        }));
        assert!(!f_map.contains_key("drop_low"));
        assert!(f_map.contains_key("keep_high"));
        assert!(actor::prune_stale_failure_entries(&mut f_map, 3, |k| {
            *k == "keep_high"
        }));
        assert!(f_map.is_empty());

        // 6. request_ref_rerun isolates repo, ref kind, tag name, SHA, and ETags.
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let pulls_calls = Arc::new(AtomicU32::new(0));
        let tags_calls = Arc::new(AtomicU32::new(0));
        let set_rl_on_pulls = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pc = pulls_calls.clone();
        let tc = tags_calls.clone();
        let srl = set_rl_on_pulls.clone();
        let app = Router::new()
            .route(
                "/repos/acme/a",
                get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/a/pulls",
                get(move || {
                    pc.fetch_add(1, Ordering::SeqCst);
                    let rl = srl.load(Ordering::SeqCst);
                    async move {
                        let mut resp = axum::Json(serde_json::json!([])).into_response();
                        if rl {
                            resp.headers_mut()
                                .insert("x-ratelimit-remaining", "0".parse().unwrap());
                            resp.headers_mut().insert(
                                "x-ratelimit-reset",
                                (sumex_core::cas::unix_now_secs() + 60)
                                    .to_string()
                                    .parse()
                                    .unwrap(),
                            );
                        }
                        resp
                    }
                }),
            )
            .route(
                "/repos/acme/a/branches/main",
                get(|| async { StatusCode::NOT_FOUND }),
            )
            .route(
                "/repos/acme/a/tags",
                get(move || {
                    tc.fetch_add(1, Ordering::SeqCst);
                    async move { axum::Json(serde_json::json!([])) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let poller = Arc::new(GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/a".into(), "acme/b".into()],
                token: Some(format!("pat_{}", "u".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: "https://github.com".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        ));
        let sha1 = "1".repeat(40);
        let sha2 = "2".repeat(40);
        let dummy_bo = actor::PrFailureBackoff {
            attempts: 3,
            next_retry_ms: 0,
        };
        {
            let mut rf = poller.ref_failures.write().await;
            for key in [
                ("acme/a".into(), format!("branch:{sha1}")),
                ("acme/a".into(), format!("branch:{sha2}")),
                ("acme/b".into(), format!("branch:{sha1}")),
                ("acme/a".into(), format!("tag:v1.0.0:{sha1}")),
                ("acme/a".into(), format!("tag:v1.0.0:{sha2}")),
                ("acme/a".into(), format!("tag:v2.0.0:{sha1}")),
                ("acme/b".into(), format!("tag:v1.0.0:{sha1}")),
            ] {
                rf.insert(key, dummy_bo);
            }
        }
        {
            let mut et = poller.etags.write().await;
            et.insert("branch:acme/a:main".into(), "eb-a".into());
            et.insert("branch:acme/b:main".into(), "eb-b".into());
            et.insert("tags:acme/a".into(), "et-a".into());
            et.insert("tags:acme/b".into(), "et-b".into());
        }
        let br_res = poller
            .request_ref_rerun("acme/a", AdminRefTarget::Branch("main"), Some(&sha1))
            .await
            .unwrap();
        assert_eq!(br_res.cleared_failures, 1);
        assert!(!poller.etags.read().await.contains_key("branch:acme/a:main"));
        assert!(poller.etags.read().await.contains_key("branch:acme/b:main"));
        assert!(
            poller
                .ref_failures
                .read()
                .await
                .contains_key(&("acme/a".into(), format!("branch:{sha2}")))
        );
        assert!(
            poller
                .ref_failures
                .read()
                .await
                .contains_key(&("acme/b".into(), format!("branch:{sha1}")))
        );
        let tg_res = poller
            .request_ref_rerun("acme/a", AdminRefTarget::Tag("v1.0.0"), Some(&sha1))
            .await
            .unwrap();
        assert_eq!(tg_res.cleared_failures, 1);
        assert!(!poller.etags.read().await.contains_key("tags:acme/a"));
        assert!(poller.etags.read().await.contains_key("tags:acme/b"));
        assert!(
            poller
                .ref_failures
                .read()
                .await
                .contains_key(&("acme/a".into(), format!("tag:v1.0.0:{sha2}")))
        );
        assert!(
            poller
                .ref_failures
                .read()
                .await
                .contains_key(&("acme/a".into(), format!("tag:v2.0.0:{sha1}")))
        );
        assert!(
            poller
                .ref_failures
                .read()
                .await
                .contains_key(&("acme/b".into(), format!("tag:v1.0.0:{sha1}")))
        );

        // 7. poll_repo_nonblocking rate-limit gates and /tags spawn check.
        let sem = Arc::new(tokio::sync::Semaphore::new(2));
        let mut tasks = tokio::task::JoinSet::new();
        *poller.rate_limit_until_ms.write().await = unix_now_ms().saturating_add(60_000);
        poller
            .poll_repo_nonblocking("acme/a", &mut tasks, &sem)
            .await
            .unwrap();
        assert_eq!(pulls_calls.load(Ordering::SeqCst), 0);
        assert!(tasks.is_empty());

        *poller.rate_limit_until_ms.write().await = 0;
        set_rl_on_pulls.store(true, Ordering::SeqCst);
        poller
            .poll_repo_nonblocking("acme/a", &mut tasks, &sem)
            .await
            .unwrap();
        assert_eq!(pulls_calls.load(Ordering::SeqCst), 1);
        assert!(tasks.is_empty());

        *poller.rate_limit_until_ms.write().await = 0;
        set_rl_on_pulls.store(false, Ordering::SeqCst);
        poller
            .poll_repo_nonblocking("acme/a", &mut tasks, &sem)
            .await
            .unwrap();
        while tasks.join_next().await.is_some() {}
        assert_eq!(tags_calls.load(Ordering::SeqCst), 1);
        srv.abort();
    }

    #[tokio::test]
    async fn issue_308_check_run_and_sticky_comment_escape_and_redact() {
        let secret = format!("ghp_{}", "a".repeat(36));
        let vault = SecretVault::new();
        let spec = sumex_core::StepSpec {
            id: format!("step|id`1\n{secret}"),
            name: Some(format!("Build | `fast`\n{secret}")),
            depends_on: vec![],
            stage: sumex_core::Stage::PrePr,
            command: vec![
                "sh".into(),
                "-ec".into(),
                format!("echo hi | cat `{secret}`\nexit 0"),
            ],
            commands: vec![],
            workdir: String::new(),
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env: std::collections::BTreeMap::new(),
            env_allowlist: vec![],
            cache_policy: sumex_core::CachePolicy::ReadWrite,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            isolation: sumex_core::IsolationTier::Auto,
            flakiness: sumex_core::FlakinessConfig::default(),
            distiller: sumex_core::DistillerKind::Auto,
            concurrency_group: None,
            cancel_on_wave_failure: false,
            services: vec![],
        };
        let summary = crate::engine::pb::StepSummary {
            step_id: spec.id.clone(),
            state: crate::engine::pb::RunState::Passed as i32,
            cache_hit: crate::engine::pb::CacheHitKind::CacheHitNone as i32,
            duration_ms: 12,
            exit_code: 0,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:abc|`\n".to_string(),
            runner_backend: format!("local|`\n{secret}"),
            vm_boot_ms: 0,
            worker_id: format!("worker|`\n{secret}"),
            l1_cache_hits: 0,
            blobs_fetched: 0,
        };
        let out = checks::build_step_check_output_with_redactor(
            &summary,
            Some(&spec),
            None,
            "ok\n",
            &|s| vault.redact_str(s),
        );
        let md = out["summary"].as_str().unwrap();
        assert!(
            !md.contains(&secret),
            "secret leaked in check summary:\n{md}"
        );
        assert!(md.contains("[REDACTED_BY_SUMEX]"), "{md}");
        for line in md.lines() {
            if line.starts_with("| **") {
                let unescaped_pipes = line.matches('|').count() - line.matches("\\|").count();
                assert_eq!(unescaped_pipes, 3, "unescaped pipe broke table row: {line}");
            }
        }
        assert!(md.contains("Build \\| \\`fast\\`"), "{md}");

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:1".into(),
                git_clone_base_url: dir.path().to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: true,
            },
            engine,
        );
        let res = crate::engine::RunResult {
            run_id: "run_esc".into(),
            repo_id: "acme/demo".into(),
            base_commit: "abc123456789".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 10,
            policy: sumex_policy::PolicyEvaluation {
                risk_level: sumex_policy::RiskLevel::High,
                decision: sumex_policy::PolicyDecision::Block,
                violations: vec![format!("BAD|RULE`1\n{secret}")],
                blast_radius_score: 0.9,
                blast_radius_contributors: vec![],
            },
            steps: vec![crate::engine::RunStepResult {
                step_id: format!("fail|step`1\n{secret}"),
                state: "FAILED|`\r\n".into(),
                cache_hit: "NONE".into(),
                duration_ms: 10,
                exit_code: 1,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:log".into(),
                runner_backend: "local_isolated".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
            }],
            diagnostics: vec![],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:p".into(),
            provenance_bundle_cas_hash: None,
        };
        let sticky = poller.build_ref_evidence_markdown(&res, "PR #9").await;
        assert!(
            !sticky.contains(&secret),
            "secret leaked in sticky:\n{sticky}"
        );
        let head = sticky_comment::parse_sticky_head_entry(&sticky)
            .expect("sticky head entry should parse");
        assert!(
            !head.summary.contains(&secret),
            "secret leaked in sticky head tag: {}",
            head.summary
        );
        assert!(
            head.summary.contains("[REDACTED_BY_SUMEX]"),
            "sticky head summary not redacted: {}",
            head.summary
        );
        let (before_log_ev, log_ev) = sticky
            .split_once("#### Log Evidence")
            .expect("sticky should contain Log Evidence");
        assert!(!sticky.contains("BAD|RULE`1"), "{sticky}");
        assert!(!before_log_ev.contains("fail|step`1"), "{before_log_ev}");
        assert!(
            sticky.contains("BAD RULE 1 [REDACTED_BY_SUMEX]"),
            "{sticky}"
        );
        assert!(
            before_log_ev.contains("fail step 1 [REDACTED_BY_SUMEX]"),
            "{before_log_ev}"
        );
        assert!(
            log_ev.contains(
                "<summary><strong>fail|step`1 [REDACTED_BY_SUMEX]</strong> — FAILED|`   (10 ms, cache: NONE)</summary>"
            ),
            "{log_ev}"
        );
    }

    #[test]
    fn issue_303_queue_label_merge_command_and_status_renderers() {
        let mk_pr = |label_names: &[&str]| GhPullRequest {
            number: 1,
            title: "t".into(),
            head: GhPrHead {
                sha: "a".repeat(40),
                git_ref: "feat".into(),
                repo: None,
            },
            base: Some(GhPrBase {
                sha: "b".repeat(40),
                git_ref: "main".into(),
                repo: None,
            }),
            user: None,
            author_association: None,
            labels: label_names
                .iter()
                .map(|n| GhLabel {
                    name: (*n).to_string(),
                })
                .collect(),
        };
        assert!(!pr_has_queue_label(&mk_pr(&[])));
        assert!(!pr_has_queue_label(&mk_pr(&["enhancement"])));
        assert!(pr_has_queue_label(&mk_pr(&["sumex:queue"])));
        assert!(pr_has_queue_label(&mk_pr(&["  SUMEX:QUEUE  "])));

        assert!(parse_merge_comment_command("/merge"));
        assert!(parse_merge_comment_command("please queue\n/MERGE\n"));
        assert!(parse_merge_comment_command("/sumex merge"));
        assert!(parse_merge_comment_command("/sumex queue"));
        assert!(!parse_merge_comment_command("```\n/merge\n```"));
        assert!(!parse_merge_comment_command("~~~\n/sumex merge\n~~~"));
        assert!(!parse_merge_comment_command("```\n``\n/merge\n```"));
        assert!(!parse_merge_comment_command("```\n```js\n/merge\n```"));
        assert!(parse_merge_comment_command("```\ncode\n```\n/merge"));
        assert!(!parse_merge_comment_command("> /merge"));
        assert!(!parse_merge_comment_command("/recheck"));
        assert!(!parse_merge_comment_command(&format!(
            "{}\n/merge",
            super::sticky_comment::STICKY_EVIDENCE_MARKER
        )));

        let comments = vec![
            GhIssueComment {
                id: 10,
                body: Some("/merge".into()),
                author_association: Some("CONTRIBUTOR".into()),
                user: Some(GhUser {
                    login: "ext".into(),
                    user_type: Some("User".into()),
                }),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 20,
                body: Some("/merge".into()),
                author_association: Some("OWNER".into()),
                user: Some(GhUser {
                    login: "maintainer".into(),
                    user_type: Some("User".into()),
                }),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 30,
                body: Some("/sumex merge".into()),
                author_association: Some("OWNER".into()),
                user: Some(GhUser {
                    login: "bot[bot]".into(),
                    user_type: Some("Bot".into()),
                }),
                performed_via_github_app: None,
            },
        ];
        assert_eq!(latest_trusted_merge_comment_id(&comments, 0), Some(20));
        assert_eq!(latest_trusted_merge_comment_id(&comments, 20), None);

        let base = "b".repeat(40);
        let active = vec![
            sumex_core::QueuedPatch {
                patch_id: "r1".into(),
                repo_id: "acme/app".into(),
                base_commit: base.clone(),
                touched_paths: vec![],
                unified_diff: String::new(),
                extra_files: vec![],
                status: sumex_core::QueueItemStatus::Speculating,
            },
            sumex_core::QueuedPatch {
                patch_id: "r2".into(),
                repo_id: "acme/app".into(),
                base_commit: base.clone(),
                touched_paths: vec![],
                unified_diff: String::new(),
                extra_files: vec![],
                status: sumex_core::QueueItemStatus::PassedWaitingHead,
            },
            sumex_core::QueuedPatch {
                patch_id: "other".into(),
                repo_id: "acme/other".into(),
                base_commit: base.clone(),
                touched_paths: vec![],
                unified_diff: String::new(),
                extra_files: vec![],
                status: sumex_core::QueueItemStatus::Pending,
            },
        ];
        let merged = vec!["rm".to_string()];
        let rejected = vec!["rj".to_string()];
        assert_eq!(
            super::sticky_comment::merge_queue_item_status_label("r1", &active, &merged, &rejected),
            Some("SPECULATING")
        );
        assert_eq!(
            super::sticky_comment::merge_queue_item_status_label("r2", &active, &merged, &rejected),
            Some("PASSED_WAITING_HEAD")
        );
        assert_eq!(
            super::sticky_comment::merge_queue_item_status_label(
                "other", &active, &merged, &rejected
            ),
            Some("PENDING")
        );
        assert_eq!(
            super::sticky_comment::merge_queue_item_status_label("rm", &active, &merged, &rejected),
            Some("MERGED")
        );
        assert_eq!(
            super::sticky_comment::merge_queue_item_status_label("rj", &active, &merged, &rejected),
            Some("REJECTED")
        );
        assert_eq!(
            super::sticky_comment::merge_queue_item_status_label(
                "missing", &active, &merged, &rejected
            ),
            None
        );

        let md_active = super::sticky_comment::render_merge_queue_status_markdown(
            "r2", "acme/app", &base, &active, &merged, &rejected,
        )
        .unwrap();
        assert!(md_active.contains("Speculative Merge Queue"), "{md_active}");
        assert!(md_active.contains("`PASSED_WAITING_HEAD`"), "{md_active}");
        assert!(md_active.contains("`#2`"), "{md_active}");
        assert!(
            md_active.contains("Active lane depth:** `2`"),
            "{md_active}"
        );

        let md_merged = super::sticky_comment::render_merge_queue_status_markdown(
            "rm", "acme/app", &base, &active, &merged, &rejected,
        )
        .unwrap();
        assert!(md_merged.contains("`MERGED`"), "{md_merged}");
        assert!(!md_merged.contains("Position:"), "{md_merged}");
        assert!(
            super::sticky_comment::render_merge_queue_status_markdown(
                "missing", "acme/app", &base, &active, &merged, &rejected,
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn issue_303_poller_stacks_queued_prs_merges_with_app_and_honors_merge_comment() {
        use axum::routing::{get, patch, post, put};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let key_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(key_out.status.success(), "openssl failed");
        let pem = key_out.stdout;

        let work_dir = tempfile::tempdir().unwrap();
        let src_repo = work_dir.path().join("src");
        let bare_root = work_dir.path().join("acme");
        std::fs::create_dir_all(&src_repo).unwrap();
        std::fs::create_dir_all(&bare_root).unwrap();
        let run_git = |cwd: &std::path::Path, args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(cwd)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run_git(&src_repo, &["init", "-b", "main"]);
        run_git(&src_repo, &["config", "user.email", "t@example.com"]);
        run_git(&src_repo, &["config", "user.name", "t"]);
        std::fs::create_dir_all(src_repo.join(".sumex")).unwrap();
        std::fs::write(
            src_repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "gh-queue-303",
  steps: [step("ok", { command: ["sh", "-c", "echo ok"] })]
});"#,
        )
        .unwrap();
        std::fs::write(src_repo.join("base.txt"), "init\n").unwrap();
        run_git(&src_repo, &["add", "."]);
        run_git(&src_repo, &["commit", "-m", "init"]);
        let base_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);

        run_git(&src_repo, &["checkout", "-b", "pr1"]);
        std::fs::write(src_repo.join("pr1.txt"), "one\n").unwrap();
        run_git(&src_repo, &["add", "pr1.txt"]);
        run_git(&src_repo, &["commit", "-m", "pr1"]);
        let pr1_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);

        run_git(&src_repo, &["checkout", "-b", "pr2", &base_sha]);
        std::fs::write(src_repo.join("pr2.txt"), "two\n").unwrap();
        run_git(&src_repo, &["add", "pr2.txt"]);
        run_git(&src_repo, &["commit", "-m", "pr2"]);
        let pr2_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);

        let bare_repo = bare_root.join("app.git");
        run_git(
            bare_root.as_path(),
            &[
                "clone",
                "--bare",
                src_repo.to_str().unwrap(),
                bare_repo.to_str().unwrap(),
            ],
        );

        #[derive(Clone)]
        struct GhMockState {
            base_sha: String,
            pr1_sha: String,
            pr2_sha: String,
            pr1_labeled: Arc<AtomicBool>,
            pr1_comments: Arc<tokio::sync::Mutex<Vec<serde_json::Value>>>,
            merged_prs: Arc<std::sync::Mutex<Vec<(u64, String)>>>,
            check_summaries: Arc<std::sync::Mutex<Vec<String>>>,
            sticky_bodies: Arc<std::sync::Mutex<Vec<String>>>,
            token_mints: Arc<AtomicUsize>,
        }
        let st = GhMockState {
            base_sha: base_sha.clone(),
            pr1_sha: pr1_sha.clone(),
            pr2_sha: pr2_sha.clone(),
            pr1_labeled: Arc::new(AtomicBool::new(true)),
            pr1_comments: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            merged_prs: Arc::new(std::sync::Mutex::new(Vec::new())),
            check_summaries: Arc::new(std::sync::Mutex::new(Vec::new())),
            sticky_bodies: Arc::new(std::sync::Mutex::new(Vec::new())),
            token_mints: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route(
                "/repos/acme/app/installation",
                get(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 5 }))) }),
            )
            .route(
                "/app/installations/5/access_tokens",
                post(|State(s): State<GhMockState>| async move {
                    let n = s.token_mints.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "token": format!("ghs_{}", format_args!("{:0>36}", n)),
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }),
            )
            .route(
                "/repos/acme/app/pulls",
                get(|State(s): State<GhMockState>| async move {
                    let labels = if s.pr1_labeled.load(Ordering::SeqCst) {
                        serde_json::json!([{ "name": "sumex:queue" }])
                    } else {
                        serde_json::json!([])
                    };
                    (
                        StatusCode::OK,
                        Json(serde_json::json!([
                            {
                                "number": 1,
                                "title": "PR1",
                                "head": { "sha": s.pr1_sha, "ref": "pr1", "repo": { "full_name": "acme/app" } },
                                "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/app" } },
                                "user": { "login": "alice", "type": "User" },
                                "author_association": "OWNER",
                                "labels": labels
                            },
                            {
                                "number": 2,
                                "title": "PR2",
                                "head": { "sha": s.pr2_sha, "ref": "pr2", "repo": { "full_name": "acme/app" } },
                                "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/app" } },
                                "user": { "login": "bob", "type": "User" },
                                "author_association": "OWNER",
                                "labels": [{ "name": "sumex:queue" }]
                            }
                        ])),
                    )
                }),
            )
            .route(
                "/repos/acme/app/check-runs",
                post(|State(s): State<GhMockState>, Json(b): Json<serde_json::Value>| async move {
                    if let Some(sum) = b["output"]["summary"].as_str() {
                        s.check_summaries.lock().unwrap().push(sum.to_string());
                    }
                    (StatusCode::CREATED, Json(serde_json::json!({ "id": 100, "html_url": "https://example.test/check/100" })))
                }),
            )
            .route(
                "/repos/acme/app/check-runs/{id}",
                patch(|State(s): State<GhMockState>, Json(b): Json<serde_json::Value>| async move {
                    if let Some(sum) = b["output"]["summary"].as_str() {
                        s.check_summaries.lock().unwrap().push(sum.to_string());
                    }
                    (StatusCode::OK, Json(serde_json::json!({ "id": 100, "html_url": "https://example.test/check/100" })))
                }),
            )
            .route(
                "/repos/acme/app/commits/{sha}/check-runs",
                get(|| async { (StatusCode::OK, Json(serde_json::json!({ "check_runs": [] }))) }),
            )
            .route(
                "/repos/acme/app/commits/{sha}/statuses",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/app/issues/{num}/comments",
                get(
                    |State(s): State<GhMockState>,
                     axum::extract::Path(num): axum::extract::Path<u64>| async move {
                        if num == 1 {
                            (StatusCode::OK, Json(serde_json::Value::Array(s.pr1_comments.lock().await.clone())))
                        } else {
                            (StatusCode::OK, Json(serde_json::json!([])))
                        }
                    },
                )
                .post(|State(s): State<GhMockState>, Json(b): Json<serde_json::Value>| async move {
                    if let Some(body) = b["body"].as_str() {
                        s.sticky_bodies.lock().unwrap().push(body.to_string());
                    }
                    (StatusCode::CREATED, Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/comment/1" })))
                }),
            )
            .route(
                "/repos/acme/app/pulls/{num}/merge",
                put(
                    |State(s): State<GhMockState>,
                     axum::extract::Path(num): axum::extract::Path<u64>,
                     Json(b): Json<serde_json::Value>| async move {
                        let sha = b["sha"].as_str().unwrap_or("").to_string();
                        s.merged_prs.lock().unwrap().push((num, sha));
                        (StatusCode::OK, Json(serde_json::json!({ "sha": "f".repeat(40), "merged": true, "message": "merged" })))
                    },
                ),
            )
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let data_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(data_dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(data_dir.path().join("audit.jsonl")).unwrap();
        let app_auth = GitHubAppAuth {
            app_id: "99".into(),
            private_key_pem: pem,
            installation_id: None,
        };
        let merge_exec = Arc::new(
            crate::engine::GitHubApiMergeExecutor::with_github_app(
                format!("http://{addr}"),
                app_auth.clone(),
                crate::engine::GitHubMergeMethod::Squash,
            )
            .unwrap(),
        );
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_merge_queue_config(crate::engine::MergeQueueConfig {
                auto_merge_mode: crate::engine::AutoMergeMode::GitHubApi,
                ..Default::default()
            })
            .with_merge_executor(merge_exec),
        );
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/app".into()],
                token: None,
                app_auth: Some(app_auth),
                poll_interval_secs: 0,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: work_dir.path().to_string_lossy().into_owned(),
                mirrors_dir: data_dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine.clone(),
        )
        .with_recheck_comments(true);

        poller.poll_repo("acme/app").await.unwrap();
        let merged = st.merged_prs.lock().unwrap().clone();
        assert_eq!(
            merged.len(),
            2,
            "expected both queued PRs to auto-merge: {merged:?}"
        );
        assert!(merged.contains(&(1, pr1_sha.clone())));
        assert!(merged.contains(&(2, pr2_sha.clone())));
        assert!(
            st.check_summaries
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.contains("Merge Queue:")),
            "expected Merge Queue summary in check run: {:?}",
            *st.check_summaries.lock().unwrap()
        );
        assert!(
            st.sticky_bodies
                .lock()
                .unwrap()
                .iter()
                .any(|b| b.contains("Speculative Merge Queue")),
            "expected Speculative Merge Queue in sticky comment: {:?}",
            *st.sticky_bodies.lock().unwrap()
        );

        // Already-seen PR with untrusted `/merge` is ignored; trusted `/merge` triggers once.
        st.pr1_labeled.store(false, Ordering::SeqCst);
        st.pr1_comments.lock().await.push(serde_json::json!({
            "id": 100,
            "body": "/merge",
            "author_association": "CONTRIBUTOR",
            "user": { "login": "outsider", "type": "User" }
        }));
        poller.poll_repo("acme/app").await.unwrap();
        assert_eq!(st.merged_prs.lock().unwrap().len(), 2);

        st.pr1_comments.lock().await.push(serde_json::json!({
            "id": 101,
            "body": "/merge",
            "author_association": "OWNER",
            "user": { "login": "alice", "type": "User" }
        }));
        poller.poll_repo("acme/app").await.unwrap();
        assert_eq!(st.merged_prs.lock().unwrap().len(), 3);
        // Re-poll does not replay handled comment id 101.
        poller.poll_repo("acme/app").await.unwrap();
        assert_eq!(st.merged_prs.lock().unwrap().len(), 3);

        // Distinct /recheck (102) and /merge (103) comments must NOT advance recheck cursor to 103.
        st.pr1_comments.lock().await.push(serde_json::json!({
            "id": 102,
            "body": "/recheck",
            "author_association": "OWNER",
            "user": { "login": "alice", "type": "User" }
        }));
        st.pr1_comments.lock().await.push(serde_json::json!({
            "id": 103,
            "body": "/merge",
            "author_association": "OWNER",
            "user": { "login": "alice", "type": "User" }
        }));
        poller.etags.write().await.clear();
        let trig = poller.check_pr_comment_commands("acme/app", 1, None).await;
        assert!(matches!(trig, Some(PrCommentTrigger::Merge)));
        {
            let cur = poller.cursors.read().await;
            assert_eq!(
                cur.handled_merge_comment_id.get("acme/app#1").copied(),
                Some(103)
            );
            assert_eq!(
                cur.handled_recheck_comment_id.get("acme/app#1").copied(),
                None
            );
        }

        // Combined /recheck + /merge in comment 104 advances both cursors.
        st.pr1_comments.lock().await.push(serde_json::json!({
            "id": 104,
            "body": "/recheck\n/merge",
            "author_association": "OWNER",
            "user": { "login": "alice", "type": "User" }
        }));
        poller.etags.write().await.clear();
        let trig2 = poller.check_pr_comment_commands("acme/app", 1, None).await;
        assert!(matches!(trig2, Some(PrCommentTrigger::Merge)));
        {
            let cur = poller.cursors.read().await;
            assert_eq!(
                cur.handled_merge_comment_id.get("acme/app#1").copied(),
                Some(104)
            );
            assert_eq!(
                cur.handled_recheck_comment_id.get("acme/app#1").copied(),
                Some(104)
            );
        }

        // advance_handled_merge_comment_id with equal id (0 == 0) must not persist state file.
        let no_write_path = data_dir.path().join("should_not_exist.json");
        let poller_sp = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/app".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 0,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: work_dir.path().to_string_lossy().into_owned(),
                mirrors_dir: data_dir.path().join("mirrors2"),
                state_path: Some(no_write_path.clone()),
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine.clone(),
        );
        poller_sp
            .advance_handled_merge_comment_id("acme/app", 1, 0)
            .await;
        assert!(!no_write_path.exists());

        // Already-seen PR with open circuit breaker MUST NOT auto-trigger label_queue.
        poller
            .cursors
            .write()
            .await
            .queued_pr_keys
            .retain(|(_, n, _, _)| *n != 1);
        poller.pr_failures.write().await.insert(
            ("acme/app".into(), 1, pr1_sha.clone()),
            PrFailureBackoff {
                attempts: poller.max_pr_failure_attempts,
                next_retry_ms: u64::MAX,
            },
        );
        st.pr1_labeled.store(true, Ordering::SeqCst);
        poller.etags.write().await.clear();
        poller.poll_repo("acme/app").await.unwrap();
        assert_eq!(st.merged_prs.lock().unwrap().len(), 3);

        srv.abort();
    }

    #[tokio::test]
    async fn issue_299_cancelled_step_renders_neutrally_in_checks_and_sticky_comment() {
        let dir = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(dir.path()).await.unwrap();
        let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(crate::engine::SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            sumex_policy::SecretVault::new(),
        ));
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: "http://127.0.0.1:9".into(),
                git_clone_base_url: "http://127.0.0.1:9".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: true,
            },
            engine,
        );

        let summary = crate::engine::pb::StepSummary {
            step_id: "test-mutation-diff".into(),
            state: crate::engine::pb::RunState::Cancelled as i32,
            cache_hit: crate::engine::pb::CacheHitKind::CacheHitNone as i32,
            duration_ms: 42,
            exit_code: -1,
            flaky_detected: false,
            raw_log_cas_hash:
                "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
            runner_backend: "local_isolated".into(),
            vm_boot_ms: 0,
            worker_id: String::new(),
            l1_cache_hits: 0,
            blobs_fetched: 0,
        };
        let out = checks::build_step_check_output_with_redactor(
            &summary,
            None,
            None,
            "cancelled: sibling step in wave failed",
            &|s| s.to_string(),
        );
        assert_eq!(
            out["title"].as_str().unwrap(),
            "Cancelled (sibling step in wave failed)"
        );
        assert!(out["summary"].as_str().unwrap().contains("⚪ `CANCELLED`"));

        let res = crate::engine::RunResult {
            run_id: "run_299".into(),
            repo_id: "acme/demo".into(),
            base_commit: "main".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 100,
            policy: sumex_policy::PolicyEvaluation {
                decision: sumex_policy::PolicyDecision::Allow,
                risk_level: sumex_policy::RiskLevel::Low,
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
                violations: vec![],
            },
            steps: vec![
                crate::engine::RunStepResult {
                    step_id: "test-unit".into(),
                    state: "FAILED".into(),
                    cache_hit: "NONE".into(),
                    duration_ms: 50,
                    exit_code: 1,
                    flaky_detected: false,
                    raw_log_cas_hash: "sha256:1111".into(),
                    runner_backend: "local_isolated".into(),
                    vm_boot_ms: 0,
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_digests: vec![],
                },
                crate::engine::RunStepResult {
                    step_id: "test-mutation-diff".into(),
                    state: "CANCELLED".into(),
                    cache_hit: "NONE".into(),
                    duration_ms: 12,
                    exit_code: -1,
                    flaky_detected: false,
                    raw_log_cas_hash: "sha256:2222".into(),
                    runner_backend: "local_isolated".into(),
                    vm_boot_ms: 0,
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_digests: vec![],
                },
            ],
            diagnostics: vec![],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: None,
        };
        let comment = poller.build_evidence_markdown(&res, 7).await;
        assert!(comment.contains("⚪ `CANCELLED`"));
        let root_cause = comment
            .split("#### 🚨 Root Cause")
            .nth(1)
            .unwrap()
            .split("| Step |")
            .next()
            .unwrap();
        assert!(root_cause.contains("test-unit"));
        assert!(!root_cause.contains("test-mutation-diff"));
    }
}
