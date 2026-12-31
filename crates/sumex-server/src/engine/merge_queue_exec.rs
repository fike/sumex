// SPDX-License-Identifier: Apache-2.0

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use sumex_core::boundary::SafeGitRev;
use sumex_core::patch::{
    is_safe_repo_slug, is_valid_git_oid, safe_directory_for_path, scrub_git_env,
};
use sumex_core::{FileDelta, QueuedPatch, VirtualWorkspace};
use sumex_policy::{PolicyDecision, PolicyEngine, PolicyEvaluation, PolicyFileDelta, RiskLevel};
use tokio::sync::{Notify, watch};

pub const DEFAULT_MAX_SPECULATIVE_DEPTH: usize = 4;
pub const MAX_SPECULATIVE_DEPTH: usize = 16;
pub const MAX_PROMOTED_LAYERS_PER_LANE: usize = 64;
pub const DEFAULT_MERGE_QUEUE_WAIT_TIMEOUT_MS: u64 = 1_800_000;

fn default_merge_queue_wait_timeout_ms() -> u64 {
    DEFAULT_MERGE_QUEUE_WAIT_TIMEOUT_MS
}

fn default_max_merge_queue_depth() -> usize {
    sumex_core::DEFAULT_MAX_MERGE_QUEUE_DEPTH
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoMergeMode {
    #[default]
    Disabled,
    GitFastForward,
    GitHubApi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitHubMergeMethod {
    #[default]
    Squash,
    Merge,
    Rebase,
}

impl GitHubMergeMethod {
    pub fn as_api_str(self) -> &'static str {
        match self {
            Self::Squash => "squash",
            Self::Merge => "merge",
            Self::Rebase => "rebase",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeQueueConfig {
    pub max_speculative_depth: usize,
    #[serde(default = "default_max_merge_queue_depth")]
    pub max_queue_depth: usize,
    pub auto_merge_mode: AutoMergeMode,
    pub auto_merge_branch: String,
    pub github_merge_method: GitHubMergeMethod,
    #[serde(default = "default_merge_queue_wait_timeout_ms")]
    pub wait_timeout_ms: u64,
}

impl Default for MergeQueueConfig {
    fn default() -> Self {
        Self {
            max_speculative_depth: DEFAULT_MAX_SPECULATIVE_DEPTH,
            max_queue_depth: sumex_core::DEFAULT_MAX_MERGE_QUEUE_DEPTH,
            auto_merge_mode: AutoMergeMode::Disabled,
            auto_merge_branch: "main".to_string(),
            github_merge_method: GitHubMergeMethod::Squash,
            wait_timeout_ms: DEFAULT_MERGE_QUEUE_WAIT_TIMEOUT_MS,
        }
    }
}

impl MergeQueueConfig {
    pub fn effective_depth(&self) -> usize {
        self.max_speculative_depth.clamp(1, MAX_SPECULATIVE_DEPTH)
    }

    pub fn effective_max_queue_depth(&self) -> usize {
        self.max_queue_depth.max(1)
    }

    pub fn effective_wait_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.wait_timeout_ms.max(1))
    }
}

#[derive(Debug, Clone)]
pub struct MergeCommitRequest {
    pub patch_id: String,
    pub repo_id: String,
    pub base_commit: String,
    pub base_repo: Option<PathBuf>,
    pub unified_diff: String,
    pub extra_files: Vec<FileDelta>,
    pub apply_unified_diff: bool,
    pub target_branch: String,
    pub pr_number: Option<u64>,
    pub head_sha: Option<String>,
    pub virtual_tree_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MergeExecutionStatus {
    Disabled,
    Merged,
    HeldForReview,
    Blocked,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeExecutionReceipt {
    pub status: MergeExecutionStatus,
    pub commit_oid: Option<String>,
    pub message: String,
}

#[async_trait]
pub trait MergeExecutor: Send + Sync {
    async fn execute_merge(&self, req: &MergeCommitRequest) -> MergeExecutionReceipt;
}

/// Default opt-out executor that never mutates local Git refs or remote GitHub PRs.
#[derive(Debug, Default)]
pub struct NoopMergeExecutor;

#[async_trait]
impl MergeExecutor for NoopMergeExecutor {
    async fn execute_merge(&self, _req: &MergeCommitRequest) -> MergeExecutionReceipt {
        MergeExecutionReceipt {
            status: MergeExecutionStatus::Disabled,
            commit_oid: None,
            message: "auto-merge disabled".to_string(),
        }
    }
}

fn is_valid_target_branch(branch: &str) -> bool {
    SafeGitRev::parse(branch).is_ok()
        && branch != "."
        && !branch.ends_with('/')
        && !branch.ends_with(".lock")
        && !branch.starts_with('/')
        && !branch.contains("//")
}

fn hermetic_git_cmd(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd);
    scrub_git_env(&mut cmd, std::env::vars_os().map(|(k, _)| k));
    if let Some(safe_dir) = safe_directory_for_path(cwd) {
        cmd.arg("-c").arg(format!("safe.directory={safe_dir}"));
    }
    cmd
}

fn run_git_capture(cmd: &mut Command, label: &str) -> Result<String, String> {
    let out = sumex_core::patch::run_command_with_timeout(
        cmd,
        sumex_core::patch::DEFAULT_GIT_LOCAL_TIMEOUT,
        sumex_core::patch::DEFAULT_GIT_MAX_STDOUT_BYTES,
        sumex_core::patch::DEFAULT_GIT_MAX_STDERR_BYTES,
    )
    .map_err(|e| format!("{label} failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn fail_receipt(message: impl Into<String>) -> MergeExecutionReceipt {
    MergeExecutionReceipt {
        status: MergeExecutionStatus::Failed,
        commit_oid: None,
        message: message.into(),
    }
}

/// Opt-in local Git executor that commits onto a clean temporary index and advances
/// `refs/heads/<target_branch>` atomically via compare-and-swap `git update-ref`.
#[derive(Debug, Default)]
pub struct GitFastForwardMergeExecutor;

impl GitFastForwardMergeExecutor {
    fn execute_blocking(req: &MergeCommitRequest) -> MergeExecutionReceipt {
        if !is_valid_target_branch(&req.target_branch) {
            return fail_receipt(format!("unsafe target branch '{}'", req.target_branch));
        }
        if SafeGitRev::parse(&req.base_commit).is_err() {
            return fail_receipt(format!("unsafe base commit '{}'", req.base_commit));
        }
        let Some(repo) = req.base_repo.as_deref() else {
            return fail_receipt("missing local base repository for git-ff merge");
        };

        let git_dir_raw = match run_git_capture(
            hermetic_git_cmd(repo).args(["rev-parse", "--absolute-git-dir"]),
            "git rev-parse --absolute-git-dir",
        ) {
            Ok(s) => s,
            Err(e) => return fail_receipt(e),
        };
        let git_dir = PathBuf::from(git_dir_raw);

        let base_spec = format!("{}^{{commit}}", req.base_commit);
        let base_oid = match run_git_capture(
            hermetic_git_cmd(repo).args(["rev-parse", "--verify", "--end-of-options", &base_spec]),
            "git rev-parse base commit",
        ) {
            Ok(s) => s.to_ascii_lowercase(),
            Err(e) => return fail_receipt(e),
        };
        if !is_valid_git_oid(&base_oid) {
            return fail_receipt(format!("invalid base commit oid '{base_oid}'"));
        }

        let target_ref = format!("refs/heads/{}", req.target_branch);
        let expected_old_oid = match run_git_capture(
            hermetic_git_cmd(repo).args(["rev-parse", "--verify", "--end-of-options", &target_ref]),
            "git rev-parse target ref",
        ) {
            Ok(s) => s.to_ascii_lowercase(),
            Err(e) => return fail_receipt(e),
        };
        if expected_old_oid != base_oid {
            return fail_receipt(format!(
                "fast-forward rejected: '{target_ref}' is at {expected_old_oid}, expected {base_oid}"
            ));
        }

        let ws = match VirtualWorkspace::materialize_with_options(
            Some(repo),
            &base_oid,
            &req.unified_diff,
            &req.extra_files,
            req.apply_unified_diff,
        ) {
            Ok(ws) => ws,
            Err(e) => return fail_receipt(format!("failed to materialize merge tree: {e}")),
        };

        let idx_dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => return fail_receipt(format!("failed to allocate temp index dir: {e}")),
        };
        let tmp_index = idx_dir.path().join("index");

        if let Err(e) = run_git_capture(
            hermetic_git_cmd(&ws.root)
                .env("GIT_DIR", &git_dir)
                .env("GIT_WORK_TREE", &ws.root)
                .env("GIT_INDEX_FILE", &tmp_index)
                .args(["add", "-A", "-f"]),
            "git add",
        ) {
            return fail_receipt(e);
        }

        let tree_oid = match run_git_capture(
            hermetic_git_cmd(&ws.root)
                .env("GIT_DIR", &git_dir)
                .env("GIT_WORK_TREE", &ws.root)
                .env("GIT_INDEX_FILE", &tmp_index)
                .args(["write-tree"]),
            "git write-tree",
        ) {
            Ok(s) => s.to_ascii_lowercase(),
            Err(e) => return fail_receipt(e),
        };
        if !is_valid_git_oid(&tree_oid) {
            return fail_receipt(format!("invalid git tree oid '{tree_oid}'"));
        }

        let commit_msg = format!(
            "sumex: auto-merge {} ({})",
            req.patch_id, req.virtual_tree_hash
        );
        let new_commit_oid = match run_git_capture(
            hermetic_git_cmd(repo)
                .env("GIT_DIR", &git_dir)
                .env("GIT_AUTHOR_NAME", "Sumex")
                .env("GIT_AUTHOR_EMAIL", "sumex@localhost")
                .env("GIT_COMMITTER_NAME", "Sumex")
                .env("GIT_COMMITTER_EMAIL", "sumex@localhost")
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "commit-tree",
                    &tree_oid,
                    "-p",
                    &base_oid,
                    "-m",
                    &commit_msg,
                ]),
            "git commit-tree",
        ) {
            Ok(s) => s.to_ascii_lowercase(),
            Err(e) => return fail_receipt(e),
        };
        if !is_valid_git_oid(&new_commit_oid) {
            return fail_receipt(format!("invalid commit oid '{new_commit_oid}'"));
        }

        if let Err(e) = run_git_capture(
            hermetic_git_cmd(repo).env("GIT_DIR", &git_dir).args([
                "update-ref",
                &target_ref,
                &new_commit_oid,
                &expected_old_oid,
            ]),
            "git update-ref",
        ) {
            return fail_receipt(e);
        }

        MergeExecutionReceipt {
            status: MergeExecutionStatus::Merged,
            commit_oid: Some(new_commit_oid.clone()),
            message: format!("fast-forwarded '{target_ref}' to {new_commit_oid}"),
        }
    }
}

#[async_trait]
impl MergeExecutor for GitFastForwardMergeExecutor {
    async fn execute_merge(&self, req: &MergeCommitRequest) -> MergeExecutionReceipt {
        let req_cloned = req.clone();
        match tokio::task::spawn_blocking(move || Self::execute_blocking(&req_cloned)).await {
            Ok(receipt) => receipt,
            Err(e) => MergeExecutionReceipt {
                status: MergeExecutionStatus::Failed,
                commit_oid: None,
                message: format!("git-ff merge task panicked: {e}"),
            },
        }
    }
}

/// Authentication strategy for [`GitHubApiMergeExecutor`].
enum GitHubMergeAuth {
    Pat(String),
    App {
        auth: crate::github::GitHubAppAuth,
        tokens: tokio::sync::RwLock<HashMap<String, (String, u64)>>,
        refresh_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    },
}

/// Opt-in GitHub REST Pull Request merge executor using pinned head SHA (`sha`).
pub struct GitHubApiMergeExecutor {
    api_base_url: String,
    auth: GitHubMergeAuth,
    merge_method: GitHubMergeMethod,
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct GitHubMergeResponse {
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    message: String,
    #[serde(default)]
    merged: bool,
}

fn validate_github_api_base_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| anyhow::anyhow!("invalid GitHub API base URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("GitHub API base URL missing host"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("GitHub API base URL must not contain userinfo");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("GitHub API base URL must not contain query or fragment");
    }
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        other => {
            anyhow::bail!(
                "GitHub API base URL scheme '{other}' must be https (or http for loopback)"
            );
        }
    }
    Ok(trimmed.to_string())
}

impl GitHubApiMergeExecutor {
    fn build_http_client() -> anyhow::Result<reqwest::Client> {
        Ok(reqwest::Client::builder()
            .connect_timeout(crate::http_util::DEFAULT_HTTP_CONNECT_TIMEOUT)
            .timeout(crate::http_util::DEFAULT_HTTP_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("sumex-ci/", env!("CARGO_PKG_VERSION")))
            .build()?)
    }

    pub fn new(
        api_base_url: String,
        token: String,
        merge_method: GitHubMergeMethod,
    ) -> anyhow::Result<Self> {
        let validated_base_url = validate_github_api_base_url(&api_base_url)?;
        Ok(Self {
            api_base_url: validated_base_url,
            auth: GitHubMergeAuth::Pat(token),
            merge_method,
            client: Self::build_http_client()?,
        })
    }

    /// Creates a merge executor authenticating via short-lived GitHub App installation tokens.
    pub fn with_github_app(
        api_base_url: String,
        app_auth: crate::github::GitHubAppAuth,
        merge_method: GitHubMergeMethod,
    ) -> anyhow::Result<Self> {
        let validated_base_url = validate_github_api_base_url(&api_base_url)?;
        Ok(Self {
            api_base_url: validated_base_url,
            auth: GitHubMergeAuth::App {
                auth: app_auth,
                tokens: tokio::sync::RwLock::new(HashMap::new()),
                refresh_locks: Mutex::new(HashMap::new()),
            },
            merge_method,
            client: Self::build_http_client()?,
        })
    }

    fn scrub_token(text: &str, token: &str) -> String {
        if token.is_empty() {
            text.to_string()
        } else {
            text.replace(token, "[REDACTED]")
        }
    }

    fn cache_key(auth: &crate::github::GitHubAppAuth, repo: &str) -> String {
        auth.installation_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| repo.to_string())
    }

    fn is_token_fresh(now_ms: u64, exp_ms: u64) -> bool {
        now_ms < exp_ms.saturating_sub(120_000)
    }

    async fn read_cached_token(
        tokens: &tokio::sync::RwLock<HashMap<String, (String, u64)>>,
        key: &str,
        force_refresh: bool,
    ) -> Option<String> {
        if force_refresh {
            return None;
        }
        let now_ms = sumex_core::cas::unix_now_ms();
        tokens
            .read()
            .await
            .get(key)
            .filter(|(_, exp_ms)| Self::is_token_fresh(now_ms, *exp_ms))
            .map(|(tok, _)| tok.clone())
    }

    async fn resolve_bearer_token(
        &self,
        repo: &str,
        force_refresh: bool,
    ) -> Result<String, String> {
        match &self.auth {
            GitHubMergeAuth::Pat(tok) => Ok(tok.clone()),
            GitHubMergeAuth::App {
                auth,
                tokens,
                refresh_locks,
            } => {
                let key = Self::cache_key(auth, repo);
                if let Some(tok) = Self::read_cached_token(tokens, &key, force_refresh).await {
                    return Ok(tok);
                }
                let lock = {
                    let mut map = refresh_locks.lock().unwrap_or_else(|p| p.into_inner());
                    map.entry(key.clone())
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                        .clone()
                };
                let _guard = lock.lock().await;
                if let Some(tok) = Self::read_cached_token(tokens, &key, force_refresh).await {
                    return Ok(tok);
                }
                let (tok, exp_ms) = crate::github::auth::mint_installation_token(
                    &self.client,
                    &self.api_base_url,
                    auth,
                    repo,
                )
                .await
                .map_err(|e| format!("{e:#}"))?;
                tokens.write().await.insert(key, (tok.clone(), exp_ms));
                Ok(tok)
            }
        }
    }

    async fn invalidate_cached_token(&self, repo: &str) {
        if let GitHubMergeAuth::App { auth, tokens, .. } = &self.auth {
            let key = Self::cache_key(auth, repo);
            tokens.write().await.remove(&key);
        }
    }
}

#[async_trait]
impl MergeExecutor for GitHubApiMergeExecutor {
    async fn execute_merge(&self, req: &MergeCommitRequest) -> MergeExecutionReceipt {
        if !is_safe_repo_slug(&req.repo_id) {
            return MergeExecutionReceipt {
                status: MergeExecutionStatus::Failed,
                commit_oid: None,
                message: format!("invalid GitHub repository slug '{}'", req.repo_id),
            };
        }
        let Some(pr_number) = req.pr_number.filter(|&n| n > 0) else {
            return MergeExecutionReceipt {
                status: MergeExecutionStatus::Failed,
                commit_oid: None,
                message: "missing pull request number for github merge".to_string(),
            };
        };
        let Some(head_sha) = req
            .head_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| is_valid_git_oid(s))
        else {
            return MergeExecutionReceipt {
                status: MergeExecutionStatus::Failed,
                commit_oid: None,
                message: "missing or invalid PR head SHA for github merge".to_string(),
            };
        };

        let url = format!(
            "{}/repos/{}/pulls/{pr_number}/merge",
            self.api_base_url, req.repo_id
        );
        let body = serde_json::json!({
            "sha": head_sha,
            "merge_method": self.merge_method.as_api_str(),
        });
        let is_app = matches!(self.auth, GitHubMergeAuth::App { .. });
        let mut active_token = match self.resolve_bearer_token(&req.repo_id, false).await {
            Ok(tok) => tok,
            Err(err) => {
                return MergeExecutionReceipt {
                    status: MergeExecutionStatus::Failed,
                    commit_oid: None,
                    message: format!("GitHub App token mint failed: {err}"),
                };
            }
        };
        let mut refreshed_token = false;
        let mut transient_retries: usize = 0;
        let max_http_attempts = MAX_TRANSIENT_MERGE_RETRIES.saturating_add(2);
        let mut resp_opt = None;
        for _ in 0..max_http_attempts {
            match self
                .client
                .put(&url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .bearer_auth(&active_token)
                .json(&body)
                .send()
                .await
            {
                Ok(r)
                    if !refreshed_token
                        && r.status() == reqwest::StatusCode::UNAUTHORIZED
                        && is_app =>
                {
                    refreshed_token = true;
                    self.invalidate_cached_token(&req.repo_id).await;
                    active_token = match self.resolve_bearer_token(&req.repo_id, true).await {
                        Ok(tok) => tok,
                        Err(err) => {
                            return MergeExecutionReceipt {
                                status: MergeExecutionStatus::Failed,
                                commit_oid: None,
                                message: format!("GitHub App token refresh failed: {err}"),
                            };
                        }
                    };
                }
                Ok(r) => {
                    let status = r.status();
                    if status.is_success() {
                        resp_opt = Some(r);
                        break;
                    }
                    let err_text = crate::http_util::read_capped_text(
                        r,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default();
                    if is_transient_github_merge_failure(status, &err_text)
                        && let Some(&delay_ms) = TRANSIENT_MERGE_BACKOFF_MS.get(transient_retries)
                    {
                        transient_retries = transient_retries.saturating_add(1);
                        let jittered_ms =
                            crate::http_util::add_bounded_jitter_ms(delay_ms, delay_ms / 2);
                        tokio::time::sleep(std::time::Duration::from_millis(jittered_ms)).await;
                        continue;
                    }
                    if (status == reqwest::StatusCode::METHOD_NOT_ALLOWED
                        || status == reqwest::StatusCode::CONFLICT
                        || status.is_server_error())
                        && let Some(merged_receipt) = self
                            .verify_pr_already_merged(
                                &req.repo_id,
                                pr_number,
                                head_sha,
                                is_app,
                                &mut active_token,
                                &mut refreshed_token,
                            )
                            .await
                    {
                        return merged_receipt;
                    }
                    return MergeExecutionReceipt {
                        status: MergeExecutionStatus::Failed,
                        commit_oid: None,
                        message: format!(
                            "GitHub merge returned HTTP {}: {}",
                            status.as_u16(),
                            Self::scrub_token(err_text.trim(), &active_token)
                        ),
                    };
                }
                Err(e) => {
                    if let Some(merged_receipt) = self
                        .verify_pr_already_merged(
                            &req.repo_id,
                            pr_number,
                            head_sha,
                            is_app,
                            &mut active_token,
                            &mut refreshed_token,
                        )
                        .await
                    {
                        return merged_receipt;
                    }
                    return MergeExecutionReceipt {
                        status: MergeExecutionStatus::Failed,
                        commit_oid: None,
                        message: format!(
                            "GitHub merge request failed: {}",
                            Self::scrub_token(&e.to_string(), &active_token)
                        ),
                    };
                }
            }
        }
        let Some(resp) = resp_opt else {
            return MergeExecutionReceipt {
                status: MergeExecutionStatus::Failed,
                commit_oid: None,
                message: "GitHub merge exhausted retry attempts".to_string(),
            };
        };

        match crate::http_util::read_capped_json::<GitHubMergeResponse>(
            resp,
            crate::http_util::MAX_API_RESPONSE_BYTES,
        )
        .await
        {
            Ok(parsed) if parsed.merged => MergeExecutionReceipt {
                status: MergeExecutionStatus::Merged,
                commit_oid: parsed.sha,
                message: if parsed.message.is_empty() {
                    format!("merged PR #{pr_number}")
                } else {
                    parsed.message
                },
            },
            Ok(parsed) => MergeExecutionReceipt {
                status: MergeExecutionStatus::Failed,
                commit_oid: parsed.sha,
                message: format!("GitHub did not confirm merge for PR #{pr_number}"),
            },
            Err(e) => MergeExecutionReceipt {
                status: MergeExecutionStatus::Failed,
                commit_oid: None,
                message: format!(
                    "failed to parse GitHub merge response: {}",
                    Self::scrub_token(&e.to_string(), &active_token)
                ),
            },
        }
    }
}

impl GitHubApiMergeExecutor {
    async fn verify_pr_already_merged(
        &self,
        repo_id: &str,
        pr_number: u64,
        expected_head_sha: &str,
        is_app: bool,
        active_token: &mut String,
        refreshed_token: &mut bool,
    ) -> Option<MergeExecutionReceipt> {
        #[derive(Deserialize)]
        struct PullHead {
            sha: Option<String>,
        }
        #[derive(Deserialize)]
        struct PullState {
            merged: Option<bool>,
            merge_commit_sha: Option<String>,
            head: Option<PullHead>,
        }

        let url = format!("{}/repos/{repo_id}/pulls/{pr_number}", self.api_base_url);
        for _ in 0..2 {
            let resp = self
                .client
                .get(&url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .bearer_auth(&*active_token)
                .send()
                .await
                .ok()?;
            if !*refreshed_token && resp.status() == reqwest::StatusCode::UNAUTHORIZED && is_app {
                *refreshed_token = true;
                self.invalidate_cached_token(repo_id).await;
                *active_token = self.resolve_bearer_token(repo_id, true).await.ok()?;
                continue;
            }
            if !resp.status().is_success() {
                return None;
            }
            let parsed = crate::http_util::read_capped_json::<PullState>(
                resp,
                crate::http_util::MAX_API_RESPONSE_BYTES,
            )
            .await
            .ok()?;
            if parsed.merged != Some(true) {
                return None;
            }
            let head_matches = parsed
                .head
                .and_then(|h| h.sha)
                .is_none_or(|sha| sha.is_empty() || sha.eq_ignore_ascii_case(expected_head_sha));
            if !head_matches {
                return None;
            }
            let commit_oid = parsed.merge_commit_sha.filter(|s| is_valid_git_oid(s));
            return Some(MergeExecutionReceipt {
                status: MergeExecutionStatus::Merged,
                commit_oid,
                message: format!("GitHub PR #{pr_number} confirmed already merged on {repo_id}"),
            });
        }
        None
    }
}

const MAX_TRANSIENT_MERGE_RETRIES: usize = 2;
const TRANSIENT_MERGE_BACKOFF_MS: [u64; MAX_TRANSIENT_MERGE_RETRIES] = [50, 150];

fn is_transient_github_merge_failure(status: reqwest::StatusCode, body: &str) -> bool {
    if status.is_server_error() {
        return true;
    }
    if status == reqwest::StatusCode::METHOD_NOT_ALLOWED {
        let lower = body.to_ascii_lowercase();
        return lower.contains("base branch was modified")
            || lower.contains("not mergeable")
            || lower.contains("try again");
    }
    false
}

/// Layer metadata passed into [`evaluate_combined_stack_policy`].
#[derive(Debug, Clone, Copy)]
pub struct PolicyStackLayer<'a> {
    pub is_agent: bool,
    pub touched_paths: &'a [String],
    pub unified_diff: &'a str,
    pub file_deltas: &'a [PolicyFileDelta],
}

fn decision_rank(decision: &PolicyDecision) -> u8 {
    match decision {
        PolicyDecision::Allow => 0,
        PolicyDecision::AutoMerge => 1,
        PolicyDecision::HumanReviewRequired => 2,
        PolicyDecision::Block => 3,
    }
}

fn risk_rank(risk: &RiskLevel) -> u8 {
    match risk {
        RiskLevel::Low => 0,
        RiskLevel::Medium => 1,
        RiskLevel::High => 2,
    }
}

fn append_unified_diff(combined: &mut String, diff: &str) {
    if !diff.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(diff);
    }
}

/// Evaluates every layer individually AND evaluates the composed union of paths, diffs, and
/// file deltas, returning the strictest decision, highest risk, max blast radius, and unioned violations.
pub fn evaluate_combined_stack_policy(
    policy: &PolicyEngine,
    layers: &[PolicyStackLayer<'_>],
) -> PolicyEvaluation {
    if layers.is_empty() {
        return policy.evaluate_patch(false, &[], "", &[]);
    }
    let mut worst_decision = PolicyDecision::Allow;
    let mut worst_risk = RiskLevel::Low;
    let mut max_blast = 0.0_f64;
    let mut violations = Vec::new();
    let mut seen_violations = BTreeSet::new();
    let mut blast_radius_contributors = Vec::new();
    let mut seen_contributors = BTreeSet::new();
    let mut all_paths = BTreeSet::new();
    let mut combined_diff = String::new();
    let mut all_deltas = Vec::new();
    let any_agent = layers.iter().any(|l| l.is_agent);

    for layer in layers {
        let ev = policy.evaluate_patch(
            layer.is_agent,
            layer.touched_paths,
            layer.unified_diff,
            layer.file_deltas,
        );
        worst_decision = std::cmp::max_by_key(worst_decision, ev.decision, decision_rank);
        worst_risk = std::cmp::max_by_key(worst_risk, ev.risk_level, risk_rank);
        max_blast = max_blast.max(ev.blast_radius_score);
        for v in ev.violations {
            if seen_violations.insert(v.clone()) {
                violations.push(v);
            }
        }
        for c in ev.blast_radius_contributors {
            if seen_contributors.insert(c.clone()) {
                blast_radius_contributors.push(c);
            }
        }
        for p in layer.touched_paths {
            all_paths.insert(p.clone());
        }
        append_unified_diff(&mut combined_diff, layer.unified_diff);
        all_deltas.extend(layer.file_deltas.iter().cloned());
    }

    let union_paths: Vec<String> = all_paths.into_iter().collect();
    let combined = policy.evaluate_patch(any_agent, &union_paths, &combined_diff, &all_deltas);
    worst_decision = std::cmp::max_by_key(worst_decision, combined.decision, decision_rank);
    worst_risk = std::cmp::max_by_key(worst_risk, combined.risk_level, risk_rank);
    max_blast = max_blast.max(combined.blast_radius_score);
    for v in combined.violations {
        if seen_violations.insert(v.clone()) {
            violations.push(v);
        }
    }
    for c in combined.blast_radius_contributors {
        if seen_contributors.insert(c.clone()) {
            blast_radius_contributors.push(c);
        }
    }

    PolicyEvaluation {
        risk_level: worst_risk,
        decision: worst_decision,
        violations,
        blast_radius_score: max_blast,
        blast_radius_contributors,
    }
}

#[derive(Debug, Clone)]
pub(in crate::engine) struct PromotedLayer {
    pub patch_id: String,
    pub unified_diff: String,
    pub extra_files: Vec<FileDelta>,
    pub apply_unified_diff: bool,
    pub is_agent: bool,
    pub force_high_risk_isolation: bool,
    pub trusted_pipeline_ts: Option<String>,
    pub touched_paths: Vec<String>,
    pub policy_files: Vec<PolicyFileDelta>,
}

#[derive(Debug, Clone)]
pub(in crate::engine) struct MergeEntryMeta {
    pub lane_key: (String, String),
    pub apply_unified_diff: bool,
    pub is_agent: bool,
    pub force_high_risk_isolation: bool,
    pub trusted_pipeline_ts: Option<String>,
    pub base_repo: Option<PathBuf>,
    pub touched_paths: Vec<String>,
    pub policy_files: Vec<PolicyFileDelta>,
    pub individual_policy: PolicyEvaluation,
    pub pr_number: Option<u64>,
    pub head_sha: Option<String>,
    pub epoch_cancel_tx: Option<(u64, watch::Sender<bool>)>,
}

#[derive(Debug, Default)]
struct CoordinatorState {
    entries: HashMap<String, MergeEntryMeta>,
    live_waiters: HashSet<String>,
    lane_promoted: HashMap<(String, String), VecDeque<PromotedLayer>>,
    lane_head_oid: HashMap<(String, String), String>,
    lane_merge_locks: HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>,
    promoted_outcomes: HashMap<String, MergeExecutionStatus>,
}

/// Coordinates wakeups, per-epoch invalidation cancels, metadata, and promoted layers
/// across concurrent speculative merge-queue executions.
#[derive(Debug, Default)]
pub(in crate::engine) struct SpeculativeQueueCoordinator {
    pub notify: Arc<Notify>,
    state: Mutex<CoordinatorState>,
}

impl SpeculativeQueueCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_entry(&self, patch_id: String, meta: MergeEntryMeta) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.live_waiters.insert(patch_id.clone());
        st.entries.insert(patch_id, meta);
        self.notify.notify_waiters();
    }

    pub fn entry_meta(&self, patch_id: &str) -> Option<MergeEntryMeta> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.entries.get(patch_id).cloned()
    }

    pub fn take_entry(&self, patch_id: &str) -> Option<MergeEntryMeta> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.entries.remove(patch_id)
    }

    pub fn register_epoch_cancel(&self, patch_id: &str, epoch: u64, tx: watch::Sender<bool>) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = st.entries.get_mut(patch_id) {
            entry.epoch_cancel_tx = Some((epoch, tx));
        }
    }

    pub fn clear_epoch_cancel(&self, patch_id: &str, epoch: u64) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = st.entries.get_mut(patch_id)
            && entry
                .epoch_cancel_tx
                .as_ref()
                .is_some_and(|(e, _)| *e == epoch)
        {
            entry.epoch_cancel_tx = None;
        }
    }

    pub fn cancel_invalidated(&self, patch_ids: &[String]) {
        let senders: Vec<watch::Sender<bool>> = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let mut out = Vec::new();
            for id in patch_ids {
                if let Some(entry) = st.entries.get_mut(id)
                    && let Some((_, tx)) = entry.epoch_cancel_tx.take()
                {
                    out.push(tx);
                }
            }
            out
        };
        for tx in senders {
            let _ = tx.send(true);
        }
        self.notify.notify_waiters();
    }

    pub fn promoted_layers(&self, lane_key: &(String, String)) -> Vec<PromotedLayer> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.lane_promoted
            .get(lane_key)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn promoted_layer_count(&self, lane_key: &(String, String)) -> usize {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.lane_promoted.get(lane_key).map_or(0, VecDeque::len)
    }

    pub fn record_promoted_layers(
        &self,
        lane_key: &(String, String),
        layers: Vec<PromotedLayer>,
        lane_has_more: bool,
    ) {
        let drained = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if !lane_has_more {
                st.lane_promoted.remove(lane_key);
                true
            } else {
                let buf = st.lane_promoted.entry(lane_key.clone()).or_default();
                buf.extend(layers);
                false
            }
        };
        if drained {
            self.notify.notify_waiters();
        }
    }

    pub fn lane_head_oid(&self, lane_key: &(String, String)) -> Option<String> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.lane_head_oid.get(lane_key).cloned()
    }

    pub fn set_lane_head_oid(
        &self,
        lane_key: &(String, String),
        oid: Option<String>,
        lane_has_more: bool,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !lane_has_more {
            st.lane_head_oid.remove(lane_key);
            return;
        }
        if let Some(new_oid) = oid {
            st.lane_head_oid.insert(lane_key.clone(), new_oid);
        }
    }

    pub fn clear_lane_if_empty(&self, lane_key: &(String, String), lane_has_more: bool) {
        if !lane_has_more {
            {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                st.lane_promoted.remove(lane_key);
                st.lane_head_oid.remove(lane_key);
                if let Some(lock) = st.lane_merge_locks.get(lane_key)
                    && Arc::strong_count(lock) == 1
                {
                    st.lane_merge_locks.remove(lane_key);
                }
            }
            self.notify.notify_waiters();
        }
    }

    pub fn unregister_waiter(&self, patch_id: &str) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.live_waiters.remove(patch_id);
        st.promoted_outcomes.remove(patch_id);
    }

    pub fn record_promoted_outcome(&self, patch_id: String, status: MergeExecutionStatus) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.live_waiters.contains(&patch_id) {
            st.promoted_outcomes.insert(patch_id, status);
        }
    }

    pub fn take_promoted_outcome(&self, patch_id: &str) -> Option<MergeExecutionStatus> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.live_waiters.remove(patch_id);
        st.promoted_outcomes.remove(patch_id)
    }

    #[cfg(test)]
    pub(crate) fn promoted_outcomes_len(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.promoted_outcomes.len()
    }

    #[cfg(test)]
    pub fn has_lane_merge_lock(&self, lane_key: &(String, String)) -> bool {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.lane_merge_locks.contains_key(lane_key)
    }

    pub async fn lock_lane_merge(
        &self,
        lane_key: &(String, String),
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let mutex = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.lane_merge_locks
                .entry(lane_key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        mutex.lock_owned().await
    }

    pub fn notify_waiters(&self) {
        self.notify.notify_waiters();
    }
}

pub(in crate::engine) fn promoted_layer_from_meta(
    patch: &QueuedPatch,
    meta: &MergeEntryMeta,
) -> PromotedLayer {
    PromotedLayer {
        patch_id: patch.patch_id.clone(),
        unified_diff: patch.unified_diff.clone(),
        extra_files: patch.extra_files.clone(),
        apply_unified_diff: meta.apply_unified_diff,
        is_agent: meta.is_agent,
        force_high_risk_isolation: meta.force_high_risk_isolation,
        trusted_pipeline_ts: meta.trusted_pipeline_ts.clone(),
        touched_paths: meta.touched_paths.clone(),
        policy_files: meta.policy_files.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::put;
    use axum::{Json, Router};
    use sumex_core::FileDeltaOp;

    fn run_git(cwd: &Path, args: &[&str]) -> String {
        let out = hermetic_git_cmd(cwd).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn init_git_repo(dir: &Path) -> String {
        run_git(dir, &["init", "-b", "main"]);
        run_git(dir, &["config", "user.email", "mq@example.com"]);
        run_git(dir, &["config", "user.name", "MQ Test"]);
        run_git(dir, &["config", "commit.gpgsign", "false"]);
        std::fs::write(dir.join("base.txt"), "hello\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-m", "init"]);
        run_git(dir, &["rev-parse", "HEAD"])
    }

    #[test]
    fn issue_67_config_validation_and_combined_stack_policy() {
        let mut cfg = MergeQueueConfig {
            max_speculative_depth: 0,
            ..Default::default()
        };
        assert_eq!(cfg.effective_depth(), 1);
        cfg.max_speculative_depth = 99;
        assert_eq!(cfg.effective_depth(), MAX_SPECULATIVE_DEPTH);
        assert_eq!(GitHubMergeMethod::Squash.as_api_str(), "squash");
        assert_eq!(GitHubMergeMethod::Merge.as_api_str(), "merge");
        assert_eq!(GitHubMergeMethod::Rebase.as_api_str(), "rebase");

        let cfg_deser: MergeQueueConfig = serde_json::from_str(
            r#"{"max_speculative_depth":4,"auto_merge_mode":"disabled","auto_merge_branch":"main","github_merge_method":"squash"}"#,
        )
        .unwrap();
        assert_eq!(
            cfg_deser.wait_timeout_ms,
            DEFAULT_MERGE_QUEUE_WAIT_TIMEOUT_MS
        );
        assert!(is_valid_git_oid(&"a".repeat(40)));
        assert!(is_valid_git_oid(&"b".repeat(64)));
        for bad in [
            "a".repeat(39),
            "a".repeat(41),
            "a".repeat(63),
            "z".repeat(40),
        ] {
            assert!(!is_valid_git_oid(&bad), "expected reject for oid {bad:?}");
        }

        let mut joined = String::new();
        append_unified_diff(&mut joined, "   \n");
        assert_eq!(joined, "");
        append_unified_diff(&mut joined, "line1");
        assert_eq!(joined, "line1");
        append_unified_diff(&mut joined, "line2\n");
        assert_eq!(joined, "line1\nline2\n");
        append_unified_diff(&mut joined, "line3");
        assert_eq!(joined, "line1\nline2\nline3");
        append_unified_diff(&mut joined, "\t ");
        assert_eq!(joined, "line1\nline2\nline3");

        assert!(sumex_core::patch::is_scrubbed_git_config_env(
            "GIT_CONFIG_KEY_0"
        ));
        assert!(sumex_core::patch::is_scrubbed_git_config_env(
            "GIT_CONFIG_VALUE_0"
        ));
        assert!(!sumex_core::patch::is_scrubbed_git_config_env("PATH"));
        assert!(!sumex_core::patch::is_scrubbed_git_config_env(
            "GIT_AUTHOR_NAME"
        ));

        assert!(is_valid_target_branch("main"));
        assert!(is_valid_target_branch("release/v0.3"));
        for bad in [
            "",
            "-main",
            "a..b",
            "main.lock",
            "main/",
            "/main",
            "a//b",
            ".",
        ] {
            assert!(!is_valid_target_branch(bad), "expected reject for {bad:?}");
        }
        assert!(is_safe_repo_slug("fike/sumex"));
        for bad in [
            "",
            "onlyone",
            "a/b/c",
            "../x",
            "a/..",
            "a/b c",
            "-owner/repo",
            "owner/..repo",
            "owner/-repo",
        ] {
            assert!(!is_safe_repo_slug(bad), "expected reject for {bad:?}");
        }

        let policy = PolicyEngine::default();
        assert_eq!(
            evaluate_combined_stack_policy(&policy, &[]).decision,
            PolicyDecision::AutoMerge
        );

        // Two individually Low/AutoMerge patches (5 non-sensitive files = 0.25 each)
        // combine to 10 files (0.50 >= 0.5) -> HumanReviewRequired.
        let l1_paths: Vec<String> = (0..5).map(|i| format!("src/a_{i}.rs")).collect();
        let l2_paths: Vec<String> = (0..5).map(|i| format!("src/b_{i}.rs")).collect();
        let e1 = policy.evaluate_patch(true, &l1_paths, "", &[]);
        let e2 = policy.evaluate_patch(true, &l2_paths, "", &[]);
        assert_eq!(e1.decision, PolicyDecision::AutoMerge);
        assert_eq!(e2.decision, PolicyDecision::AutoMerge);
        let combined = evaluate_combined_stack_policy(
            &policy,
            &[
                PolicyStackLayer {
                    is_agent: true,
                    touched_paths: &l1_paths,
                    unified_diff: "",
                    file_deltas: &[],
                },
                PolicyStackLayer {
                    is_agent: true,
                    touched_paths: &l2_paths,
                    unified_diff: "",
                    file_deltas: &[],
                },
            ],
        );
        assert_eq!(combined.decision, PolicyDecision::HumanReviewRequired);
        assert_eq!(combined.risk_level, RiskLevel::Medium);
        assert!(combined.blast_radius_score >= 0.5);

        // Secret in either layer escalates combined policy to Block / High.
        let dyn_secret = format!("ghp_{}", "b".repeat(36));
        let secret_diff =
            format!("diff --git a/x.rs b/x.rs\n+++ b/x.rs\n@@ -0,0 +1 @@\n+{dyn_secret}\n");
        let blocked = evaluate_combined_stack_policy(
            &policy,
            &[
                PolicyStackLayer {
                    is_agent: false,
                    touched_paths: &["src/a.rs".into()],
                    unified_diff: "",
                    file_deltas: &[],
                },
                PolicyStackLayer {
                    is_agent: true,
                    touched_paths: &["src/x.rs".into()],
                    unified_diff: &secret_diff,
                    file_deltas: &[],
                },
            ],
        );
        assert_eq!(blocked.decision, PolicyDecision::Block);
        assert_eq!(blocked.risk_level, RiskLevel::High);

        // Per-layer violation (missing tests on src/a.rs) must NOT be diluted by another layer adding tests.
        let tdd_policy = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        let l1_src = vec!["src/a.rs".to_string()];
        let l2_test = vec!["tests/b.rs".to_string()];
        let per_layer_eval = evaluate_combined_stack_policy(
            &tdd_policy,
            &[
                PolicyStackLayer {
                    is_agent: true,
                    touched_paths: &l1_src,
                    unified_diff: "+pub fn a() -> u32 { 1 }\n",
                    file_deltas: &[],
                },
                PolicyStackLayer {
                    is_agent: true,
                    touched_paths: &l2_test,
                    unified_diff: "+#[test] fn t() { assert_eq!(1, 1); }\n",
                    file_deltas: &[],
                },
            ],
        );
        assert_eq!(per_layer_eval.decision, PolicyDecision::HumanReviewRequired);
        assert_eq!(per_layer_eval.risk_level, RiskLevel::Medium);
        assert!(
            per_layer_eval
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );
    }

    #[tokio::test]
    async fn issue_67_git_fast_forward_executor_commits_and_rejects_stale_ref_and_unsafe_branch() {
        let dir = tempfile::tempdir().unwrap();
        let base_oid = init_git_repo(dir.path());
        let exec = GitFastForwardMergeExecutor;

        // Unsafe branch name is rejected.
        let bad = exec
            .execute_merge(&MergeCommitRequest {
                patch_id: "P0".into(),
                repo_id: "org/repo".into(),
                base_commit: base_oid.clone(),
                base_repo: Some(dir.path().to_path_buf()),
                unified_diff: String::new(),
                extra_files: vec![],
                apply_unified_diff: true,
                target_branch: "--bad".into(),
                pr_number: None,
                head_sha: None,
                virtual_tree_hash: "sha256:0".into(),
            })
            .await;
        assert_eq!(bad.status, MergeExecutionStatus::Failed);

        // Valid fast-forward advances refs/heads/main cleanly.
        let diff = "--- a/base.txt\n+++ b/base.txt\n@@ -1 +1 @@\n-hello\n+merged\n";
        let ok = exec
            .execute_merge(&MergeCommitRequest {
                patch_id: "P1".into(),
                repo_id: "org/repo".into(),
                base_commit: base_oid.clone(),
                base_repo: Some(dir.path().to_path_buf()),
                unified_diff: diff.into(),
                extra_files: vec![FileDelta {
                    path: "added.txt".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"new\n".to_vec(),
                    mode: None,
                }],
                apply_unified_diff: true,
                target_branch: "main".into(),
                pr_number: None,
                head_sha: None,
                virtual_tree_hash: "sha256:1".into(),
            })
            .await;
        assert_eq!(ok.status, MergeExecutionStatus::Merged, "{}", ok.message);
        let new_oid = ok.commit_oid.expect("commit oid");
        assert_ne!(new_oid, base_oid);
        assert_eq!(
            run_git(dir.path(), &["rev-parse", "refs/heads/main"]),
            new_oid
        );
        assert_eq!(
            run_git(dir.path(), &["show", &format!("{new_oid}:base.txt")]),
            "merged"
        );
        assert_eq!(
            run_git(dir.path(), &["show", &format!("{new_oid}:added.txt")]),
            "new"
        );

        // Stale base_commit after main moved fails CAS check without moving ref.
        let stale = exec
            .execute_merge(&MergeCommitRequest {
                patch_id: "P2".into(),
                repo_id: "org/repo".into(),
                base_commit: base_oid,
                base_repo: Some(dir.path().to_path_buf()),
                unified_diff: String::new(),
                extra_files: vec![],
                apply_unified_diff: true,
                target_branch: "main".into(),
                pr_number: None,
                head_sha: None,
                virtual_tree_hash: "sha256:2".into(),
            })
            .await;
        assert_eq!(stale.status, MergeExecutionStatus::Failed);
        assert!(stale.message.contains("fast-forward rejected"));
        assert_eq!(
            run_git(dir.path(), &["rev-parse", "refs/heads/main"]),
            new_oid
        );
    }

    #[tokio::test]
    async fn issue_67_github_api_merge_executor_sends_sha_method_and_handles_conflict() {
        #[derive(Clone, Default)]
        struct MockState {
            seen_auth: Arc<Mutex<Option<String>>>,
            seen_body: Arc<Mutex<Option<serde_json::Value>>>,
            status: Arc<Mutex<StatusCode>>,
            merged_flag: Arc<Mutex<bool>>,
        }

        let st = MockState {
            status: Arc::new(Mutex::new(StatusCode::OK)),
            merged_flag: Arc::new(Mutex::new(true)),
            ..Default::default()
        };
        let app = Router::new()
            .route(
                "/repos/fike/sumex/pulls/42/merge",
                put(
                    |State(s): State<MockState>,
                     headers: HeaderMap,
                     Json(body): Json<serde_json::Value>| async move {
                        *s.seen_auth.lock().unwrap() = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        *s.seen_body.lock().unwrap() = Some(body);
                        let code = *s.status.lock().unwrap();
                        let merged = *s.merged_flag.lock().unwrap();
                        if code == StatusCode::OK {
                            (
                                code,
                                Json(serde_json::json!({
                                    "sha": "a".repeat(40),
                                    "merged": merged,
                                    "message": "Pull Request successfully merged"
                                })),
                            )
                        } else {
                            (
                                code,
                                Json(serde_json::json!({
                                    "message": "Head branch was modified"
                                })),
                            )
                        }
                    },
                ),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dyn_tok = format!("ghp_{}", "c".repeat(36));
        let exec = GitHubApiMergeExecutor::new(
            format!("http://{addr}"),
            dyn_tok.clone(),
            GitHubMergeMethod::Rebase,
        )
        .unwrap();
        let head_sha = "1".repeat(40);
        let req = MergeCommitRequest {
            patch_id: "P42".into(),
            repo_id: "fike/sumex".into(),
            base_commit: "2".repeat(40),
            base_repo: None,
            unified_diff: String::new(),
            extra_files: vec![],
            apply_unified_diff: false,
            target_branch: "main".into(),
            pr_number: Some(42),
            head_sha: Some(head_sha.clone()),
            virtual_tree_hash: "sha256:42".into(),
        };

        let ok = exec.execute_merge(&req).await;
        assert_eq!(ok.status, MergeExecutionStatus::Merged);
        assert_eq!(ok.commit_oid.as_deref(), Some("a".repeat(40).as_str()));
        assert_eq!(
            st.seen_auth.lock().unwrap().as_deref(),
            Some(format!("Bearer {dyn_tok}").as_str())
        );
        let body = st.seen_body.lock().unwrap().clone().expect("body");
        assert_eq!(body["sha"], head_sha);
        assert_eq!(body["merge_method"], "rebase");

        *st.status.lock().unwrap() = StatusCode::OK;
        *st.merged_flag.lock().unwrap() = false;
        let not_merged = exec.execute_merge(&req).await;
        assert_eq!(not_merged.status, MergeExecutionStatus::Failed);
        assert!(not_merged.message.contains("did not confirm merge"));

        *st.merged_flag.lock().unwrap() = true;
        *st.status.lock().unwrap() = StatusCode::CONFLICT;
        let conflict = exec.execute_merge(&req).await;
        assert_eq!(conflict.status, MergeExecutionStatus::Failed);
        assert!(conflict.message.contains("409"));

        // Reset mock to 200 OK so client-side validation rejections are strictly proven.
        *st.status.lock().unwrap() = StatusCode::OK;
        let bad_repo = exec
            .execute_merge(&MergeCommitRequest {
                repo_id: "bad".into(),
                ..req.clone()
            })
            .await;
        assert_eq!(bad_repo.status, MergeExecutionStatus::Failed);
        assert!(bad_repo.message.contains("invalid GitHub repository slug"));

        for bad_slug in ["-owner/repo", "owner/..repo"] {
            let rejected = exec
                .execute_merge(&MergeCommitRequest {
                    repo_id: bad_slug.into(),
                    ..req.clone()
                })
                .await;
            assert_eq!(rejected.status, MergeExecutionStatus::Failed);
            assert!(rejected.message.contains("invalid GitHub repository slug"));
        }

        let no_pr = exec
            .execute_merge(&MergeCommitRequest {
                pr_number: None,
                ..req.clone()
            })
            .await;
        assert_eq!(no_pr.status, MergeExecutionStatus::Failed);
        assert!(no_pr.message.contains("missing pull request number"));

        let zero_pr = exec
            .execute_merge(&MergeCommitRequest {
                pr_number: Some(0),
                ..req.clone()
            })
            .await;
        assert_eq!(zero_pr.status, MergeExecutionStatus::Failed);
        assert!(zero_pr.message.contains("missing pull request number"));

        let bad_sha = exec
            .execute_merge(&MergeCommitRequest {
                head_sha: Some("short".into()),
                ..req
            })
            .await;
        assert_eq!(bad_sha.status, MergeExecutionStatus::Failed);
        assert!(bad_sha.message.contains("missing or invalid PR head SHA"));

        server.abort();
    }

    #[tokio::test]
    async fn issue_300_github_api_merge_executor_validates_url_and_scrubs_token() {
        let tok = format!("ghp_{}", "d".repeat(36));
        for bad_url in [
            "http://api.github.com",
            "https://user:pass@api.github.com",
            "https://user@api.github.com",
            "https://api.github.com?foo=bar",
            "https://api.github.com#frag",
            "file:///etc/passwd",
            "http://127.0.0.1.evil.example",
        ] {
            assert!(
                GitHubApiMergeExecutor::new(
                    bad_url.to_string(),
                    tok.clone(),
                    GitHubMergeMethod::Squash
                )
                .is_err(),
                "expected invalid URL to be rejected: {bad_url}"
            );
        }
        assert!(
            GitHubApiMergeExecutor::new(
                "https://api.github.com/".to_string(),
                tok.clone(),
                GitHubMergeMethod::Squash
            )
            .is_ok()
        );
        assert!(
            GitHubApiMergeExecutor::new(
                "http://localhost:8080".to_string(),
                tok.clone(),
                GitHubMergeMethod::Squash
            )
            .is_ok()
        );
        assert!(
            GitHubApiMergeExecutor::new(
                "http://[::1]:8080".to_string(),
                tok.clone(),
                GitHubMergeMethod::Squash
            )
            .is_ok()
        );

        let echo_tok = tok.clone();
        let app = Router::new().route(
            "/repos/fike/sumex/pulls/7/merge",
            put(move || {
                let t = echo_tok.clone();
                async move { (StatusCode::BAD_GATEWAY, format!("upstream leak: {t}")) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let exec = GitHubApiMergeExecutor::new(
            format!("http://{addr}"),
            tok.clone(),
            GitHubMergeMethod::Squash,
        )
        .unwrap();
        let res = exec
            .execute_merge(&MergeCommitRequest {
                patch_id: "P7".into(),
                repo_id: "fike/sumex".into(),
                base_commit: "2".repeat(40),
                base_repo: None,
                unified_diff: String::new(),
                extra_files: vec![],
                apply_unified_diff: false,
                target_branch: "main".into(),
                pr_number: Some(7),
                head_sha: Some("1".repeat(40)),
                virtual_tree_hash: "sha256:7".into(),
            })
            .await;
        assert_eq!(res.status, MergeExecutionStatus::Failed);
        assert!(!res.message.contains(&tok), "token leaked: {}", res.message);
        assert!(res.message.contains("[REDACTED]"));

        server.abort();
    }

    #[tokio::test]
    async fn issue_67_coordinator_tracks_entries_epochs_promoted_and_lane_heads() {
        let coord = SpeculativeQueueCoordinator::new();
        let lane = ("org/repo".to_string(), "base1".to_string());
        let mk_meta = || MergeEntryMeta {
            lane_key: lane.clone(),
            apply_unified_diff: true,
            is_agent: true,
            force_high_risk_isolation: false,
            trusted_pipeline_ts: None,
            base_repo: None,
            touched_paths: vec!["src/a.rs".into()],
            policy_files: vec![],
            individual_policy: PolicyEngine::default().evaluate_patch(true, &[], "", &[]),
            pr_number: Some(7),
            head_sha: Some("a".repeat(40)),
            epoch_cancel_tx: None,
        };

        coord.register_entry("P1".into(), mk_meta());
        let meta = coord.entry_meta("P1").expect("entry_meta present");
        assert_eq!(meta.pr_number, Some(7));
        assert_eq!(meta.lane_key, lane);

        let (tx1, rx1) = watch::channel(false);
        coord.register_epoch_cancel("P1", 2, tx1);
        coord.clear_epoch_cancel("P1", 1); // wrong epoch must NOT clear
        coord.cancel_invalidated(&["P1".into()]);
        assert!(*rx1.borrow(), "wrong epoch clear must keep cancel channel");

        let (tx2, rx2) = watch::channel(false);
        coord.register_epoch_cancel("P1", 3, tx2);
        coord.clear_epoch_cancel("P1", 3); // matching epoch MUST clear
        coord.cancel_invalidated(&["P1".into()]);
        assert!(!*rx2.borrow(), "matching epoch clear must detach channel");

        assert!(coord.take_entry("P1").is_some());
        assert!(coord.entry_meta("P1").is_none());

        let mk_layer = |id: &str| PromotedLayer {
            patch_id: id.into(),
            unified_diff: String::new(),
            extra_files: vec![],
            apply_unified_diff: false,
            is_agent: false,
            force_high_risk_isolation: false,
            trusted_pipeline_ts: None,
            touched_paths: vec![],
            policy_files: vec![],
        };
        let many: Vec<PromotedLayer> = (0..(MAX_PROMOTED_LAYERS_PER_LANE + 2))
            .map(|i| mk_layer(&format!("L{i}")))
            .collect();
        coord.record_promoted_layers(&lane, many, true);
        let kept = coord.promoted_layers(&lane);
        assert_eq!(kept.len(), MAX_PROMOTED_LAYERS_PER_LANE + 2);
        assert_eq!(
            coord.promoted_layer_count(&lane),
            MAX_PROMOTED_LAYERS_PER_LANE + 2
        );
        assert_eq!(kept[0].patch_id, "L0");

        coord.set_lane_head_oid(&lane, Some("b".repeat(40)), true);
        assert_eq!(
            coord.lane_head_oid(&lane).as_deref(),
            Some("b".repeat(40).as_str())
        );

        coord.clear_lane_if_empty(&lane, true);
        assert_eq!(
            coord.promoted_layers(&lane).len(),
            MAX_PROMOTED_LAYERS_PER_LANE + 2
        );
        assert!(coord.lane_head_oid(&lane).is_some());

        coord.clear_lane_if_empty(&lane, false);
        assert!(coord.promoted_layers(&lane).is_empty());
        assert_eq!(coord.promoted_layer_count(&lane), 0);
        assert!(coord.lane_head_oid(&lane).is_none());

        let meta_untrusted = MergeEntryMeta {
            force_high_risk_isolation: true,
            trusted_pipeline_ts: Some("pinned-ts".into()),
            ..mk_meta()
        };
        let patch = QueuedPatch {
            patch_id: "P_UNTRUSTED".into(),
            repo_id: lane.0.clone(),
            base_commit: lane.1.clone(),
            touched_paths: vec!["src/a.rs".into()],
            unified_diff: String::new(),
            extra_files: vec![],
            status: sumex_core::QueueItemStatus::Merged,
        };
        let copied = promoted_layer_from_meta(&patch, &meta_untrusted);
        assert!(copied.force_high_risk_isolation);
        assert_eq!(copied.trusted_pipeline_ts.as_deref(), Some("pinned-ts"));

        let lock_guard = coord.lock_lane_merge(&lane).await;
        assert!(coord.has_lane_merge_lock(&lane));
        coord.clear_lane_if_empty(&lane, false);
        assert!(
            coord.has_lane_merge_lock(&lane),
            "clear_lane_if_empty must not prune lane_merge_locks while a guard is held"
        );
        drop(lock_guard);
        coord.clear_lane_if_empty(&lane, false);
        assert!(
            !coord.has_lane_merge_lock(&lane),
            "clear_lane_if_empty must prune lane_merge_locks once strong_count returns to 1"
        );

        coord.record_promoted_layers(&lane, vec![mk_layer("X")], true);
        coord.record_promoted_layers(&lane, vec![mk_layer("Y")], false);
        assert!(coord.promoted_layers(&lane).is_empty());

        coord.set_lane_head_oid(&lane, Some("c".repeat(40)), true);
        coord.set_lane_head_oid(&lane, Some("d".repeat(40)), false);
        assert!(coord.lane_head_oid(&lane).is_none());

        let n = coord.notify.clone();
        let fut = n.notified();
        tokio::pin!(fut);
        fut.as_mut().enable();
        coord.notify_waiters();
        with_timeout("coordinator_notify_waiters", fut).await;
    }

    type StepHookFut = std::pin::Pin<Box<dyn std::future::Future<Output = i32> + Send>>;
    type StepHookFn = Arc<dyn Fn(&Path, &sumex_core::StepSpec) -> StepHookFut + Send + Sync>;

    struct HookRunner {
        inner: sumex_runner::LocalIsolatedRunner,
        on_step: StepHookFn,
    }

    #[async_trait]
    impl sumex_runner::SandboxRunner for HookRunner {
        fn backend_name(&self) -> &'static str {
            "hook_test"
        }

        async fn execute_step(
            &self,
            ws_root: &Path,
            step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            let exit_code = (self.on_step)(ws_root, step).await;
            let _ = &self.inner;
            Ok(sumex_runner::StepExecutionOutput {
                exit_code,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "hook_test".to_string(),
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

    fn test_actor(id: &str) -> sumex_policy::AuditActor {
        sumex_policy::AuditActor {
            kind: "AGENT".into(),
            identity: id.into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        }
    }

    fn seed_pipeline_repo(dir: &Path, step_id: &str) -> String {
        run_git(dir, &["init", "-b", "main"]);
        run_git(dir, &["config", "user.email", "mq@example.com"]);
        run_git(dir, &["config", "user.name", "MQ Test"]);
        run_git(dir, &["config", "commit.gpgsign", "false"]);
        std::fs::create_dir_all(dir.join(".sumex")).unwrap();
        let pipeline = format!(
            "import {{ definePipeline, step }} from \"@sumex/sdk\";\n\
             export default definePipeline({{\n\
               name: \"mq-test\",\n\
               steps: [step(\"{step_id}\", {{ cache_policy: \"disabled\", command: [\"true\"] }})]\n\
             }});\n"
        );
        std::fs::write(dir.join(".sumex/pipeline.ts"), pipeline).unwrap();
        std::fs::write(dir.join("base.txt"), "hello\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-m", "init"]);
        run_git(dir, &["rev-parse", "HEAD"])
    }

    fn mk_submission(
        repo: &Path,
        base_oid: &str,
        actor_id: &str,
        unified_diff: &str,
        extra_files: Vec<FileDelta>,
    ) -> crate::engine::PatchSubmission {
        crate::engine::PatchSubmission {
            repo_id: repo.to_string_lossy().to_string(),
            base_commit: base_oid.to_string(),
            unified_diff: unified_diff.to_string(),
            extra_files,
            actor: test_actor(actor_id),
            target_steps: vec![],
            stages: vec![],
            speculative_queue: true,
            preapplied_diff: false,
        }
    }

    fn mk_engine(
        repo_root: &Path,
        data_dir: &Path,
        runner: Arc<dyn sumex_runner::SandboxRunner>,
        cfg: MergeQueueConfig,
        exec: Arc<dyn MergeExecutor>,
    ) -> (Arc<crate::engine::SumexEngine>, PathBuf) {
        let audit_path = data_dir.join("audit.jsonl");
        let rt = tokio::runtime::Handle::current();
        let cas = tokio::task::block_in_place(|| {
            rt.block_on(sumex_core::CasStore::open(data_dir.join("cas")))
                .unwrap()
        });
        let audit = sumex_policy::AuditLog::open(&audit_path).unwrap();
        let eng = Arc::new(
            crate::engine::SumexEngine::new(
                cas,
                runner,
                Some(repo_root.to_path_buf()),
                None,
                audit,
                None,
                sumex_policy::SecretVault::new(),
            )
            .with_merge_queue_config(cfg)
            .with_merge_executor(exec),
        );
        (eng, audit_path)
    }

    async fn with_timeout<T>(label: &str, fut: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(15), fut)
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for '{label}'"))
    }

    async fn wait_notify(n: &Notify, label: &str) {
        with_timeout(label, n.notified()).await;
    }

    async fn wait_for_queued_entry(eng: &crate::engine::SumexEngine, patch_id: &str) {
        with_timeout(&format!("enqueue_{patch_id}"), async {
            while eng.merge_coordinator.entry_meta(patch_id).is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    fn mk_upsert(path: &str, body: &str) -> FileDelta {
        FileDelta {
            path: path.to_string(),
            op: FileDeltaOp::Upsert,
            content: body.as_bytes().to_vec(),
            mode: None,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_67_concurrent_stack_composition_and_out_of_order_cascade() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let p1_started = Arc::new(Notify::new());
        let p1_release = Arc::new(Notify::new());
        let p2_saw_both = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p1_started_h = p1_started.clone();
        let p1_release_h = p1_release.clone();
        let p2_saw_both_h = p2_saw_both.clone();

        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let has_p1 = ws.join("p1.txt").exists();
                let has_p2 = ws.join("p2.txt").exists();
                let p1_s = p1_started_h.clone();
                let p1_r = p1_release_h.clone();
                let saw = p2_saw_both_h.clone();
                Box::pin(async move {
                    if has_p1 && !has_p2 {
                        p1_s.notify_one();
                        p1_r.notified().await;
                    } else if has_p1 && has_p2 {
                        saw.store(true, std::sync::atomic::Ordering::Release);
                    }
                    0
                })
            }),
        });

        let data_dir = dir.path().join("data");
        let (eng, audit_path) = mk_engine(
            dir.path(),
            &data_dir,
            runner,
            MergeQueueConfig::default(),
            Arc::new(NoopMergeExecutor),
        );

        let eng1 = eng.clone();
        let repo1 = repo.clone();
        let base1 = base_oid.clone();
        let h1 = tokio::spawn(async move {
            eng1.execute_patch_with_events_and_id(
                mk_submission(&repo1, &base1, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                None,
                Some("P1".into()),
            )
            .await
        });
        wait_notify(&p1_started, "p1_started").await;

        let eng2 = eng.clone();
        let repo2 = repo.clone();
        let base2 = base_oid.clone();
        let h2 = tokio::spawn(async move {
            eng2.execute_patch_with_events_and_id(
                mk_submission(&repo2, &base2, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                None,
                Some("P2".into()),
            )
            .await
        });
        with_timeout("p2_waiting_head", async {
            while eng.merge_queue.lock().unwrap().item_status("P2")
                != Some(sumex_core::QueueItemStatus::PassedWaitingHead)
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
        assert_eq!(
            eng.merge_queue.lock().unwrap().item_status("P2"),
            Some(sumex_core::QueueItemStatus::PassedWaitingHead)
        );
        assert!(p2_saw_both.load(std::sync::atomic::Ordering::Acquire));

        let (active_mid, merged_mid, rejected_mid) = eng.merge_queue.lock().unwrap().snapshot();
        assert!(merged_mid.is_empty());
        assert!(rejected_mid.is_empty());
        assert_eq!(active_mid.len(), 2);
        assert_eq!(active_mid[1].patch_id, "P2");
        assert_eq!(
            active_mid[1].status,
            sumex_core::QueueItemStatus::PassedWaitingHead
        );

        p1_release.notify_one();
        let res1 = with_timeout("h1_cascade", h1).await.unwrap().unwrap();
        let res2 = with_timeout("h2_cascade", h2).await.unwrap().unwrap();
        assert_eq!(res1.state, "PASSED");
        assert_eq!(res2.state, "PASSED");
        assert_ne!(res1.virtual_tree_hash, res2.virtual_tree_hash);

        let (active_end, merged_end, rejected_end) = eng.merge_queue.lock().unwrap().snapshot();
        assert!(active_end.is_empty());
        assert_eq!(merged_end, vec!["P1", "P2"]);
        assert!(rejected_end.is_empty());
        assert!(eng.subscribe_events("P1").await.is_none());
        assert!(eng.subscribe_events("P2").await.is_none());
        assert!(
            !std::fs::read_to_string(&audit_path)
                .unwrap()
                .contains("MERGE_DISABLED")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_67_mid_queue_failure_ejects_p2_and_respeculates_p3_on_p1_plus_p3() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let p1_started = Arc::new(Notify::new());
        let p1_release = Arc::new(Notify::new());
        let p2_started = Arc::new(Notify::new());
        let p2_release = Arc::new(Notify::new());
        let p3_first_started = Arc::new(Notify::new());
        let p3_saw_p1_p2_p3 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p3_respec_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let p1_s = p1_started.clone();
        let p1_r = p1_release.clone();
        let p2_s = p2_started.clone();
        let p2_r = p2_release.clone();
        let p3_s = p3_first_started.clone();
        let p3_first = p3_saw_p1_p2_p3.clone();
        let p3_second = p3_respec_ok.clone();

        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let has_p1 = ws.join("p1.txt").exists();
                let has_p2 = ws.join("p2.txt").exists();
                let has_p3 = ws.join("p3.txt").exists();
                let p1_s = p1_s.clone();
                let p1_r = p1_r.clone();
                let p2_s = p2_s.clone();
                let p2_r = p2_r.clone();
                let p3_s = p3_s.clone();
                let p3_first = p3_first.clone();
                let p3_second = p3_second.clone();
                Box::pin(async move {
                    if has_p3 {
                        if has_p1 && has_p2 {
                            p3_first.store(true, std::sync::atomic::Ordering::Release);
                            p3_s.notify_one();
                            std::future::pending::<()>().await;
                            0
                        } else if has_p1 && !has_p2 {
                            p3_second.store(true, std::sync::atomic::Ordering::Release);
                            0
                        } else {
                            1
                        }
                    } else if has_p2 {
                        p2_s.notify_one();
                        p2_r.notified().await;
                        1
                    } else {
                        p1_s.notify_one();
                        p1_r.notified().await;
                        0
                    }
                })
            }),
        });

        let data_dir = dir.path().join("data");
        let (eng, _) = mk_engine(
            dir.path(),
            &data_dir,
            runner,
            MergeQueueConfig::default(),
            Arc::new(NoopMergeExecutor),
        );

        let h1 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                    None,
                    Some("P1".into()),
                )
                .await
            })
        };
        wait_notify(&p1_started, "p1_started").await;

        let h2 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                    None,
                    Some("P2".into()),
                )
                .await
            })
        };
        wait_notify(&p2_started, "p2_started").await;

        let h3 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a3", "", vec![mk_upsert("p3.txt", "3\n")]),
                    None,
                    Some("P3".into()),
                )
                .await
            })
        };
        wait_notify(&p3_first_started, "p3_first_started").await;
        assert!(p3_saw_p1_p2_p3.load(std::sync::atomic::Ordering::Acquire));

        p2_release.notify_one();
        let res2 = with_timeout("h2_mid_fail", h2).await.unwrap().unwrap();
        assert_eq!(res2.state, "FAILED");

        with_timeout("p3_respec_waiting_head", async {
            while !p3_respec_ok.load(std::sync::atomic::Ordering::Acquire)
                || eng.merge_queue.lock().unwrap().item_status("P3")
                    != Some(sumex_core::QueueItemStatus::PassedWaitingHead)
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;

        p1_release.notify_one();
        let res1 = with_timeout("h1_mid_fail", h1).await.unwrap().unwrap();
        let res3 = with_timeout("h3_respec", h3).await.unwrap().unwrap();
        assert_eq!(res1.state, "PASSED");
        assert_eq!(res3.state, "PASSED");
        assert!(
            p3_respec_ok.load(std::sync::atomic::Ordering::Acquire),
            "P3 must automatically re-run on [P1+P3] without P2"
        );

        let (active, merged, rejected) = eng.merge_queue.lock().unwrap().snapshot();
        assert!(active.is_empty());
        assert_eq!(merged, vec!["P1", "P3"]);
        assert_eq!(rejected, vec!["P2"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_67_path_conflict_serializes_and_head_conflict_rejects() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let p1_started = Arc::new(Notify::new());
        let p1_release = Arc::new(Notify::new());
        let p2_started_early = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p1_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p2_saw_p1_done = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let p1_s = p1_started.clone();
        let p1_r = p1_release.clone();
        let p1_d = p1_done.clone();
        let p2_early = p2_started_early.clone();
        let p2_ok = p2_saw_p1_done.clone();

        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let body = std::fs::read_to_string(ws.join("shared.txt")).unwrap_or_default();
                let p1_s = p1_s.clone();
                let p1_r = p1_r.clone();
                let p1_d = p1_d.clone();
                let p2_early = p2_early.clone();
                let p2_ok = p2_ok.clone();
                Box::pin(async move {
                    if body == "v1\n" {
                        p1_s.notify_waiters();
                        p1_r.notified().await;
                        p1_d.store(true, std::sync::atomic::Ordering::Release);
                    } else if body == "v2\n" {
                        if p1_d.load(std::sync::atomic::Ordering::Acquire) {
                            p2_ok.store(true, std::sync::atomic::Ordering::Release);
                        } else {
                            p2_early.store(true, std::sync::atomic::Ordering::Release);
                        }
                    }
                    0
                })
            }),
        });

        let data_dir = dir.path().join("data");
        let (eng, _) = mk_engine(
            dir.path(),
            &data_dir,
            runner,
            MergeQueueConfig::default(),
            Arc::new(NoopMergeExecutor),
        );

        let h1 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(
                        &repo,
                        &base,
                        "a1",
                        "",
                        vec![mk_upsert("shared.txt", "v1\n")],
                    ),
                    None,
                    Some("S1".into()),
                )
                .await
            })
        };
        wait_notify(&p1_started, "s1_started").await;

        let h2 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(
                        &repo,
                        &base,
                        "a2",
                        "",
                        vec![mk_upsert("shared.txt", "v2\n")],
                    ),
                    None,
                    Some("S2".into()),
                )
                .await
            })
        };
        wait_for_queued_entry(&eng, "S2").await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(
            !p2_started_early.load(std::sync::atomic::Ordering::Acquire),
            "conflicting S2 must serialize until S1 resolves"
        );
        p1_release.notify_one();
        assert_eq!(
            with_timeout("s1_done", h1).await.unwrap().unwrap().state,
            "PASSED"
        );
        assert_eq!(
            with_timeout("s2_done", h2).await.unwrap().unwrap().state,
            "PASSED"
        );
        assert!(p2_saw_p1_done.load(std::sync::atomic::Ordering::Acquire));

        // Textual StackConflict at lane head rejects C2 cleanly after C1 merges.
        let diff_c1 = "--- a/base.txt\n+++ b/base.txt\n@@ -1 +1 @@\n-hello\n+c1\n";
        let diff_c2 = "--- a/base.txt\n+++ b/base.txt\n@@ -1 +1 @@\n-hello\n+c2\n";
        let c1_started = Arc::new(Notify::new());
        let c1_release = Arc::new(Notify::new());
        let c1_s = c1_started.clone();
        let c1_r = c1_release.clone();
        let runner2 = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let body = std::fs::read_to_string(ws.join("base.txt")).unwrap_or_default();
                let c1_s = c1_s.clone();
                let c1_r = c1_r.clone();
                Box::pin(async move {
                    if body.contains("c1") {
                        c1_s.notify_waiters();
                        c1_r.notified().await;
                    }
                    0
                })
            }),
        });
        let data_dir2 = dir.path().join("data2");
        let (eng2, _) = mk_engine(
            dir.path(),
            &data_dir2,
            runner2,
            MergeQueueConfig::default(),
            Arc::new(NoopMergeExecutor),
        );
        let hc1 = {
            let (eng, repo, base) = (eng2.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a1", diff_c1, vec![]),
                    None,
                    Some("C1".into()),
                )
                .await
            })
        };
        wait_notify(&c1_started, "c1_started").await;
        let hc2 = {
            let (eng, repo, base) = (eng2.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a2", diff_c2, vec![]),
                    None,
                    Some("C2".into()),
                )
                .await
            })
        };
        wait_for_queued_entry(&eng2, "C2").await;
        c1_release.notify_one();
        assert_eq!(
            with_timeout("c1_done", hc1).await.unwrap().unwrap().state,
            "PASSED"
        );
        let c2_err = with_timeout("c2_conflict", hc2)
            .await
            .unwrap()
            .expect_err("textual conflict must reject C2");
        assert!(c2_err.to_string().contains("stacked patch conflict"));
        let (rem, merged, rejected) = eng2.merge_queue.lock().unwrap().snapshot();
        assert!(rem.is_empty());
        assert_eq!(merged, vec!["C1"]);
        assert_eq!(rejected, vec!["C2"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_67_combined_policy_holds_auto_merge_and_commits_low_risk_stack() {
        // 1. Two Low/AutoMerge patches combining to 4 files -> MERGE_HELD_FOR_REVIEW, ref unchanged.
        let dir = tempfile::tempdir().unwrap();
        let repo_hold = dir.path().join("repo-hold");
        std::fs::create_dir_all(&repo_hold).unwrap();
        let base_hold = seed_pipeline_repo(&repo_hold, "check");

        let p1_started = Arc::new(Notify::new());
        let p1_release = Arc::new(Notify::new());
        let p1_s = p1_started.clone();
        let p1_r = p1_release.clone();
        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let is_p1 = ws.join("auth/f1.txt").exists() && !ws.join("security/f3.txt").exists();
                let p1_s = p1_s.clone();
                let p1_r = p1_r.clone();
                Box::pin(async move {
                    if is_p1 {
                        p1_s.notify_one();
                        p1_r.notified().await;
                    }
                    0
                })
            }),
        });
        let cfg = MergeQueueConfig {
            auto_merge_mode: AutoMergeMode::GitFastForward,
            ..Default::default()
        };
        let (eng_hold, audit_hold) = mk_engine(
            dir.path(),
            &dir.path().join("data-hold"),
            runner,
            cfg.clone(),
            Arc::new(GitFastForwardMergeExecutor),
        );
        let h1 = {
            let (eng, repo, base) = (eng_hold.clone(), repo_hold.clone(), base_hold.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(
                        &repo,
                        &base,
                        "a1",
                        "",
                        vec![mk_upsert("auth/f1.txt", "1\n"), mk_upsert("f2.txt", "2\n")],
                    ),
                    None,
                    Some("H1".into()),
                )
                .await
            })
        };
        wait_notify(&p1_started, "h1_started").await;
        let h2 = {
            let (eng, repo, base) = (eng_hold.clone(), repo_hold.clone(), base_hold.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(
                        &repo,
                        &base,
                        "a2",
                        "",
                        vec![
                            mk_upsert("security/f3.txt", "3\n"),
                            mk_upsert("f4.txt", "4\n"),
                        ],
                    ),
                    None,
                    Some("H2".into()),
                )
                .await
            })
        };
        with_timeout("h2_waiting_head", async {
            while eng_hold.merge_queue.lock().unwrap().item_status("H2")
                != Some(sumex_core::QueueItemStatus::PassedWaitingHead)
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
        assert_eq!(
            eng_hold.merge_queue.lock().unwrap().item_status("H2"),
            Some(sumex_core::QueueItemStatus::PassedWaitingHead)
        );
        assert!(!h2.is_finished());
        p1_release.notify_one();
        assert_eq!(
            with_timeout("h1_hold_done", h1)
                .await
                .unwrap()
                .unwrap()
                .state,
            "PASSED"
        );
        let res_h2 = with_timeout("h2_hold", h2).await.unwrap().unwrap();
        assert_eq!(res_h2.state, "PASSED");
        assert_eq!(res_h2.policy.decision, PolicyDecision::HumanReviewRequired);
        assert_eq!(
            run_git(&repo_hold, &["rev-parse", "refs/heads/main"]),
            base_hold
        );
        let audit_hold_text = std::fs::read_to_string(&audit_hold).unwrap();
        assert!(audit_hold_text.contains("MERGE_HELD_FOR_REVIEW"));
        assert!(!audit_hold_text.contains("AUTO_MERGED"));

        // 2. Two Low/AutoMerge patches combining to 2 files -> AUTO_MERGED sequentially onto main.
        let repo_ok = dir.path().join("repo-ok");
        std::fs::create_dir_all(&repo_ok).unwrap();
        let base_ok = seed_pipeline_repo(&repo_ok, "check");

        let ok1_started = Arc::new(Notify::new());
        let ok1_release = Arc::new(Notify::new());
        let ok1_s = ok1_started.clone();
        let ok1_r = ok1_release.clone();
        let runner_ok = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let is_ok1 = ws.join("ok1.txt").exists() && !ws.join("ok2.txt").exists();
                let ok1_s = ok1_s.clone();
                let ok1_r = ok1_r.clone();
                Box::pin(async move {
                    if is_ok1 {
                        ok1_s.notify_one();
                        ok1_r.notified().await;
                    }
                    0
                })
            }),
        });
        let (eng_ok, audit_ok) = mk_engine(
            dir.path(),
            &dir.path().join("data-ok"),
            runner_ok,
            cfg,
            Arc::new(GitFastForwardMergeExecutor),
        );
        let g1 = {
            let (eng, repo, base) = (eng_ok.clone(), repo_ok.clone(), base_ok.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a1", "", vec![mk_upsert("ok1.txt", "1\n")]),
                    None,
                    Some("G1".into()),
                )
                .await
            })
        };
        wait_notify(&ok1_started, "g1_started").await;
        let g2 = {
            let (eng, repo, base) = (eng_ok.clone(), repo_ok.clone(), base_ok.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a2", "", vec![mk_upsert("ok2.txt", "2\n")]),
                    None,
                    Some("G2".into()),
                )
                .await
            })
        };
        with_timeout("g2_waiting_head", async {
            while eng_ok.merge_queue.lock().unwrap().item_status("G2")
                != Some(sumex_core::QueueItemStatus::PassedWaitingHead)
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
        assert_eq!(
            eng_ok.merge_queue.lock().unwrap().item_status("G2"),
            Some(sumex_core::QueueItemStatus::PassedWaitingHead)
        );
        ok1_release.notify_one();
        assert_eq!(
            with_timeout("g1_commit_done", g1)
                .await
                .unwrap()
                .unwrap()
                .state,
            "PASSED"
        );
        assert_eq!(
            with_timeout("g2_commit", g2).await.unwrap().unwrap().state,
            "PASSED"
        );

        let new_head = run_git(&repo_ok, &["rev-parse", "refs/heads/main"]);
        assert_ne!(new_head, base_ok);
        assert_eq!(
            run_git(&repo_ok, &["show", &format!("{new_head}:ok1.txt")]),
            "1"
        );
        assert_eq!(
            run_git(&repo_ok, &["show", &format!("{new_head}:ok2.txt")]),
            "2"
        );
        let audit_ok_text = std::fs::read_to_string(&audit_ok).unwrap();
        assert_eq!(audit_ok_text.matches("AUTO_MERGED").count(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_67_depth_one_waits_for_slot_and_promotes_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let d1_started = Arc::new(Notify::new());
        let d1_release = Arc::new(Notify::new());
        let d2_started_early = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d1_done = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let d1_s = d1_started.clone();
        let d1_r = d1_release.clone();
        let d2_early = d2_started_early.clone();
        let d1_d = d1_done.clone();

        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let is_d1 = ws.join("d1.txt").exists() && !ws.join("d2.txt").exists();
                let d1_s = d1_s.clone();
                let d1_r = d1_r.clone();
                let d2_early = d2_early.clone();
                let d1_d = d1_d.clone();
                Box::pin(async move {
                    if is_d1 {
                        d1_s.notify_one();
                        d1_r.notified().await;
                        d1_d.store(true, std::sync::atomic::Ordering::Release);
                    } else if !d1_d.load(std::sync::atomic::Ordering::Acquire) {
                        d2_early.store(true, std::sync::atomic::Ordering::Release);
                    }
                    0
                })
            }),
        });
        let cfg = MergeQueueConfig {
            max_speculative_depth: 1,
            ..Default::default()
        };
        let (eng, _) = mk_engine(
            dir.path(),
            &dir.path().join("data"),
            runner,
            cfg,
            Arc::new(NoopMergeExecutor),
        );

        let h1 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a1", "", vec![mk_upsert("d1.txt", "1\n")]),
                    None,
                    Some("D1".into()),
                )
                .await
            })
        };
        wait_notify(&d1_started, "d1_started").await;

        let h2 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a2", "", vec![mk_upsert("d2.txt", "2\n")]),
                    None,
                    Some("D2".into()),
                )
                .await
            })
        };
        wait_for_queued_entry(&eng, "D2").await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(
            !d2_started_early.load(std::sync::atomic::Ordering::Acquire),
            "depth=1 must hold D2 until D1 completes"
        );
        d1_release.notify_one();
        assert_eq!(
            with_timeout("d1_done", h1).await.unwrap().unwrap().state,
            "PASSED"
        );
        assert_eq!(
            with_timeout("d2_done", h2).await.unwrap().unwrap().state,
            "PASSED"
        );
        let (rem, merged, rejected) = eng.merge_queue.lock().unwrap().snapshot();
        assert!(rem.is_empty());
        assert_eq!(merged, vec!["D1", "D2"]);
        assert!(rejected.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wave_b4_failed_auto_merge_does_not_promote_layer_and_respeculates_downstream() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct FailFirstExecutor {
            calls: AtomicUsize,
        }
        #[async_trait]
        impl MergeExecutor for FailFirstExecutor {
            async fn execute_merge(&self, req: &MergeCommitRequest) -> MergeExecutionReceipt {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if req.patch_id == "P1" && n == 0 {
                    MergeExecutionReceipt {
                        status: MergeExecutionStatus::Failed,
                        commit_oid: None,
                        message: "simulated merge failure on P1".to_string(),
                    }
                } else {
                    MergeExecutionReceipt {
                        status: MergeExecutionStatus::Merged,
                        commit_oid: Some("f".repeat(40)),
                        message: "merged".to_string(),
                    }
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo-fail-merge");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let p2_saw_p1_once = Arc::new(AtomicBool::new(false));
        let p2_saw_clean_retry = Arc::new(AtomicBool::new(false));
        let p1_started = Arc::new(Notify::new());
        let p2_first_started = Arc::new(Notify::new());
        let p2_first_release = Arc::new(Notify::new());
        let p1_done_flag = Arc::new(AtomicBool::new(false));
        let s_p1_start = p1_started.clone();
        let s_p2_saw_p1 = p2_saw_p1_once.clone();
        let s_p2_clean = p2_saw_clean_retry.clone();
        let s_p2_start = p2_first_started.clone();
        let s_p2_rel = p2_first_release.clone();
        let s_p1_done = p1_done_flag.clone();

        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let has_p1 = ws.join("p1.txt").exists();
                let has_p2 = ws.join("p2.txt").exists();
                let p1_start = s_p1_start.clone();
                let saw_p1 = s_p2_saw_p1.clone();
                let clean = s_p2_clean.clone();
                let p2_start = s_p2_start.clone();
                let p2_rel = s_p2_rel.clone();
                let p1_done = s_p1_done.clone();
                Box::pin(async move {
                    if has_p1 && has_p2 {
                        saw_p1.store(true, Ordering::Release);
                        p2_start.notify_one();
                        p2_rel.notified().await;
                        // Give P1 time to return MERGE_FAILED and invalidate P2.
                        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                        0
                    } else if !has_p1 && has_p2 {
                        clean.store(true, Ordering::Release);
                        0
                    } else {
                        p1_start.notify_one();
                        while !p1_done.load(Ordering::Acquire) {
                            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        }
                        0
                    }
                })
            }),
        });
        let cfg = MergeQueueConfig {
            auto_merge_mode: AutoMergeMode::GitFastForward,
            ..Default::default()
        };
        let (eng, audit_path) = mk_engine(
            dir.path(),
            &dir.path().join("data"),
            runner,
            cfg,
            Arc::new(FailFirstExecutor {
                calls: AtomicUsize::new(0),
            }),
        );

        let h1 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                    None,
                    Some("P1".into()),
                )
                .await
            })
        };
        wait_notify(&p1_started, "p1_started").await;
        let h2 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                    None,
                    Some("P2".into()),
                )
                .await
            })
        };

        wait_notify(&p2_first_started, "p2_first_started").await;
        p1_done_flag.store(true, Ordering::Release);
        assert_eq!(
            with_timeout("p1_done", h1).await.unwrap().unwrap().state,
            "PASSED"
        );
        p2_first_release.notify_one();
        assert_eq!(
            with_timeout("p2_done", h2).await.unwrap().unwrap().state,
            "PASSED"
        );

        assert!(
            p2_saw_p1_once.load(Ordering::Acquire),
            "P2 should initially speculate atop P1"
        );
        assert!(
            p2_saw_clean_retry.load(Ordering::Acquire),
            "P2 must re-speculate without unmerged P1 layer after P1 auto-merge fails"
        );
        let lane = (repo.to_string_lossy().to_string(), base_oid);
        assert!(eng.merge_coordinator.promoted_layers(&lane).is_empty());
        let (rem, merged, rejected) = eng.merge_queue.lock().unwrap().snapshot();
        assert!(rem.is_empty());
        assert_eq!(merged, vec!["P2"]);
        assert_eq!(rejected, vec!["P1"]);
        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit_text.contains("MERGE_FAILED"));
        assert!(audit_text.contains("AUTO_MERGED"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wave_b4_merge_queue_waiter_releases_run_permit_and_honors_wait_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let repo_a = dir.path().join("repo-a");
        let repo_b = dir.path().join("repo-b");
        std::fs::create_dir_all(&repo_a).unwrap();
        std::fs::create_dir_all(&repo_b).unwrap();
        let base_a = seed_pipeline_repo(&repo_a, "check");
        let base_b = seed_pipeline_repo(&repo_b, "check");

        let p1_started = Arc::new(Notify::new());
        let p1_release = Arc::new(Notify::new());
        let s1 = p1_started.clone();
        let r1 = p1_release.clone();
        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let is_p1 = ws.join("p1.txt").exists() && !ws.join("p2.txt").exists();
                let s1 = s1.clone();
                let r1 = r1.clone();
                Box::pin(async move {
                    if is_p1 {
                        s1.notify_one();
                        r1.notified().await;
                    }
                    0
                })
            }),
        });

        let cfg_a = MergeQueueConfig {
            max_speculative_depth: 1,
            wait_timeout_ms: 5_000,
            ..Default::default()
        };
        assert_eq!(
            cfg_a.effective_wait_timeout(),
            std::time::Duration::from_millis(5_000)
        );
        let (eng_raw, _) = mk_engine(
            dir.path(),
            &dir.path().join("data-a"),
            runner.clone(),
            cfg_a,
            Arc::new(NoopMergeExecutor),
        );
        let eng = Arc::new(
            Arc::try_unwrap(eng_raw)
                .ok()
                .expect("unique engine")
                .with_max_concurrent_runs(2),
        );

        let h1 = {
            let (eng, repo, base) = (eng.clone(), repo_a.clone(), base_a.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                    None,
                    Some("Q1".into()),
                )
                .await
            })
        };
        wait_notify(&p1_started, "q1_started").await;

        let h2 = {
            let (eng, repo, base) = (eng.clone(), repo_a.clone(), base_a.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                    None,
                    Some("Q2".into()),
                )
                .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while eng.merge_coordinator.entry_meta("Q2").is_none()
                || eng.active_run_semaphore.available_permits() < 1
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("parked waiter Q2 must release active_run_semaphore permit");

        // Repo B succeeds immediately using the permit released by parked Q2.
        let r3 = with_timeout(
            "q3_repo_b",
            eng.execute_patch_with_events_and_id(
                mk_submission(&repo_b, &base_b, "b1", "", vec![mk_upsert("p3.txt", "3\n")]),
                None,
                Some("Q3".into()),
            ),
        )
        .await
        .unwrap();
        assert_eq!(r3.state, "PASSED");

        p1_release.notify_one();
        assert_eq!(
            with_timeout("q1_done", h1).await.unwrap().unwrap().state,
            "PASSED"
        );
        assert_eq!(
            with_timeout("q2_done", h2).await.unwrap().unwrap().state,
            "PASSED"
        );

        // Part B: wait timeout rejects and cleans up parked waiter cleanly.
        let t1_started = Arc::new(Notify::new());
        let t1_release = Arc::new(Notify::new());
        let ts1 = t1_started.clone();
        let tr1 = t1_release.clone();
        let runner_t = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let is_t1 = ws.join("t1.txt").exists();
                let ts1 = ts1.clone();
                let tr1 = tr1.clone();
                Box::pin(async move {
                    if is_t1 {
                        ts1.notify_one();
                        tr1.notified().await;
                    }
                    0
                })
            }),
        });
        let cfg_t = MergeQueueConfig {
            max_speculative_depth: 1,
            wait_timeout_ms: 80,
            ..Default::default()
        };
        let (eng_t, _) = mk_engine(
            dir.path(),
            &dir.path().join("data-t"),
            runner_t,
            cfg_t,
            Arc::new(NoopMergeExecutor),
        );
        let ht1 = {
            let (eng, repo, base) = (eng_t.clone(), repo_a.clone(), base_a.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "t1", "", vec![mk_upsert("t1.txt", "1\n")]),
                    None,
                    Some("T1".into()),
                )
                .await
            })
        };
        wait_notify(&t1_started, "t1_started").await;
        let t2_err = with_timeout(
            "t2_timeout",
            eng_t.execute_patch_with_events_and_id(
                mk_submission(&repo_a, &base_a, "t2", "", vec![mk_upsert("t2.txt", "2\n")]),
                None,
                Some("T2".into()),
            ),
        )
        .await
        .unwrap_err();
        assert!(
            t2_err
                .to_string()
                .contains("speculative merge queue wait timed out"),
            "unexpected timeout error: {t2_err}"
        );
        assert!(eng_t.merge_coordinator.entry_meta("T2").is_none());
        t1_release.notify_one();
        assert_eq!(
            with_timeout("t1_done", ht1).await.unwrap().unwrap().state,
            "PASSED"
        );
        assert!(eng_t.merge_queue.lock().unwrap().snapshot().0.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pr_r1_passed_waiting_head_respeculates_when_head_fails() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let p1_started = Arc::new(Notify::new());
        let p1_release = Arc::new(Notify::new());
        let p2_saw_only_p2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (p1s, p1r, p2solo) = (
            p1_started.clone(),
            p1_release.clone(),
            p2_saw_only_p2.clone(),
        );
        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let has_p1 = ws.join("p1.txt").exists();
                let has_p2 = ws.join("p2.txt").exists();
                let (p1s, p1r, p2solo) = (p1s.clone(), p1r.clone(), p2solo.clone());
                Box::pin(async move {
                    if has_p1 && !has_p2 {
                        p1s.notify_one();
                        p1r.notified().await;
                        return 1;
                    }
                    if !has_p1 && has_p2 {
                        p2solo.store(true, std::sync::atomic::Ordering::Release);
                    }
                    0
                })
            }),
        });
        let (eng, _) = mk_engine(
            dir.path(),
            &dir.path().join("data"),
            runner,
            MergeQueueConfig::default(),
            Arc::new(NoopMergeExecutor),
        );
        let h1 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                    None,
                    Some("P1".into()),
                )
                .await
            })
        };
        wait_notify(&p1_started, "p1_started").await;

        let h2 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                    None,
                    Some("P2".into()),
                )
                .await
            })
        };
        with_timeout("p2_waiting_head", async {
            while eng.merge_queue.lock().unwrap().item_status("P2")
                != Some(sumex_core::QueueItemStatus::PassedWaitingHead)
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;

        p1_release.notify_one();
        let res1 = with_timeout("h1_fail", h1).await.unwrap().unwrap();
        let res2 = with_timeout("h2_respec", h2).await.unwrap().unwrap();
        assert_eq!(res1.state, "FAILED");
        assert_eq!(res2.state, "PASSED");
        assert!(p2_saw_only_p2.load(std::sync::atomic::Ordering::Acquire));
        let (active, merged, rejected) = eng.merge_queue.lock().unwrap().snapshot();
        assert!(active.is_empty());
        assert_eq!(merged, vec!["P2"]);
        assert_eq!(rejected, vec!["P1"]);
    }

    #[test]
    fn wave_d1_evaluate_combined_stack_policy_preserves_and_dedups_contributors() {
        let engine = sumex_policy::PolicyEngine::default();
        let layer_paths = vec!["deploy/helm/values.yaml".to_string()];
        let layer = PolicyStackLayer {
            is_agent: false,
            touched_paths: &layer_paths,
            unified_diff: "",
            file_deltas: &[],
        };
        let mut ten_paths = vec!["deploy/helm/values.yaml".to_string()];
        for i in 0..9 {
            ten_paths.push(format!("src/f{i}.rs"));
        }
        let layers: Vec<PolicyStackLayer<'_>> = vec![
            layer,
            PolicyStackLayer {
                is_agent: false,
                touched_paths: &ten_paths,
                unified_diff: "",
                file_deltas: &[],
            },
        ];
        let combined = evaluate_combined_stack_policy(&engine, &layers);
        let helm_count = combined
            .blast_radius_contributors
            .iter()
            .filter(|c| c.contains("deploy/helm/values.yaml"))
            .count();
        assert_eq!(
            helm_count, 1,
            "duplicate sensitive contributor should be deduplicated: {:?}",
            combined.blast_radius_contributors
        );
        assert!(
            combined
                .blast_radius_contributors
                .iter()
                .any(|c| c.contains("10 files touched")),
            "expected combined file-count contributor: {:?}",
            combined.blast_radius_contributors
        );
    }

    #[tokio::test]
    async fn issue_303_github_app_merge_executor_caches_retries_401_and_redacts_tokens() {
        use axum::routing::{get, post};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
        assert!(key_out.status.success(), "openssl failed");
        let pem = key_out.stdout;

        #[derive(Clone)]
        struct AppMockState {
            inst_lookups: Arc<AtomicUsize>,
            token_mints: Arc<AtomicUsize>,
            fail_next_merge_401: Arc<AtomicBool>,
            fail_merge_500: Arc<AtomicBool>,
            omit_expires_at: Arc<AtomicBool>,
            seen_auths: Arc<Mutex<Vec<String>>>,
        }

        let tok1 = format!("ghs_{}", "a".repeat(36));
        let tok2 = format!("ghs_{}", "b".repeat(36));
        let tok1_mint = tok1.clone();
        let tok2_mint = tok2.clone();
        let tok2_err = tok2.clone();
        let st = AppMockState {
            inst_lookups: Arc::new(AtomicUsize::new(0)),
            token_mints: Arc::new(AtomicUsize::new(0)),
            fail_next_merge_401: Arc::new(AtomicBool::new(false)),
            fail_merge_500: Arc::new(AtomicBool::new(false)),
            omit_expires_at: Arc::new(AtomicBool::new(false)),
            seen_auths: Arc::new(Mutex::new(Vec::new())),
        };
        let app = Router::new()
            .route(
                "/repos/fike/sumex/installation",
                get(|State(s): State<AppMockState>| async move {
                    s.inst_lookups.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(serde_json::json!({ "id": 77 })))
                }),
            )
            .route(
                "/app/installations/77/access_tokens",
                post(move |State(s): State<AppMockState>, headers: HeaderMap| {
                    let t1 = tok1_mint.clone();
                    let t2 = tok2_mint.clone();
                    async move {
                        use base64::Engine as _;
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let jwt = auth.strip_prefix("Bearer ").unwrap_or("");
                        let payload_b64 = jwt.split('.').nth(1).unwrap_or("");
                        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(payload_b64)
                            .expect("valid base64url JWT payload");
                        let claims: serde_json::Value =
                            serde_json::from_slice(&payload_bytes).expect("valid JWT JSON");
                        let now_secs = sumex_core::cas::unix_now_ms() / 1000;
                        let iat = claims["iat"].as_u64().expect("iat");
                        let exp = claims["exp"].as_u64().expect("exp");
                        assert!(iat <= now_secs && exp > now_secs && exp <= now_secs + 600);
                        assert_eq!(claims["iss"], "123");

                        let n = s.token_mints.fetch_add(1, Ordering::SeqCst);
                        let tok = if n == 0 { t1 } else { t2 };
                        let mut body = serde_json::json!({ "token": tok });
                        if !s.omit_expires_at.load(Ordering::SeqCst) {
                            body["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
                        }
                        (StatusCode::CREATED, Json(body))
                    }
                }),
            )
            .route(
                "/repos/fike/sumex/pulls/10/merge",
                put(move |State(s): State<AppMockState>, headers: HeaderMap| {
                    let te = tok2_err.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        s.seen_auths.lock().unwrap().push(auth);
                        if s.fail_next_merge_401.swap(false, Ordering::SeqCst) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({ "message": "expired" })),
                            );
                        }
                        if s.fail_merge_500.load(Ordering::SeqCst) {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": format!("bad token {te}") })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "sha": "e".repeat(40),
                                "merged": true,
                                "message": "merged"
                            })),
                        )
                    }
                }),
            )
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let exec_auto = GitHubApiMergeExecutor::with_github_app(
            format!("http://{addr}"),
            crate::github::GitHubAppAuth {
                app_id: "123".into(),
                private_key_pem: pem.clone(),
                installation_id: None,
            },
            GitHubMergeMethod::Squash,
        )
        .unwrap();
        let req = MergeCommitRequest {
            patch_id: "P10".into(),
            repo_id: "fike/sumex".into(),
            base_commit: "2".repeat(40),
            base_repo: None,
            unified_diff: String::new(),
            extra_files: vec![],
            apply_unified_diff: false,
            target_branch: "main".into(),
            pr_number: Some(10),
            head_sha: Some("1".repeat(40)),
            virtual_tree_hash: "sha256:10".into(),
        };

        // Two merges reuse the cached installation token without extra mints.
        assert_eq!(
            exec_auto.execute_merge(&req).await.status,
            MergeExecutionStatus::Merged
        );
        assert_eq!(
            exec_auto.execute_merge(&req).await.status,
            MergeExecutionStatus::Merged
        );
        assert_eq!(st.inst_lookups.load(Ordering::SeqCst), 1);
        assert_eq!(st.token_mints.load(Ordering::SeqCst), 1);

        // 401 invalidates cache, refreshes installation token, and succeeds on retry.
        st.fail_next_merge_401.store(true, Ordering::SeqCst);
        let retried = exec_auto.execute_merge(&req).await;
        assert_eq!(retried.status, MergeExecutionStatus::Merged);
        assert_eq!(st.token_mints.load(Ordering::SeqCst), 2);
        let auths = st.seen_auths.lock().unwrap().clone();
        assert_eq!(auths[0], format!("Bearer {tok1}"));
        assert_eq!(auths[1], format!("Bearer {tok1}"));
        assert_eq!(auths[2], format!("Bearer {tok1}"));
        assert_eq!(auths[3], format!("Bearer {tok2}"));

        // Active token is redacted from HTTP error messages.
        st.fail_merge_500.store(true, Ordering::SeqCst);
        let err_res = exec_auto.execute_merge(&req).await;
        assert_eq!(err_res.status, MergeExecutionStatus::Failed);
        assert!(!err_res.message.contains(&tok2), "{}", err_res.message);
        assert!(
            err_res.message.contains("[REDACTED]"),
            "{}",
            err_res.message
        );

        // Explicit installation_id skips /repos/{repo}/installation lookup.
        let inst_before_explicit = st.inst_lookups.load(Ordering::SeqCst);
        assert_eq!(inst_before_explicit, 2);
        st.fail_merge_500.store(false, Ordering::SeqCst);
        let pem_fallback = pem.clone();
        let exec_explicit = GitHubApiMergeExecutor::with_github_app(
            format!("http://{addr}"),
            crate::github::GitHubAppAuth {
                app_id: "123".into(),
                private_key_pem: pem,
                installation_id: Some(77),
            },
            GitHubMergeMethod::Merge,
        )
        .unwrap();
        assert_eq!(
            exec_explicit.execute_merge(&req).await.status,
            MergeExecutionStatus::Merged
        );
        assert_eq!(st.inst_lookups.load(Ordering::SeqCst), inst_before_explicit);
        assert_eq!(st.token_mints.load(Ordering::SeqCst), 3);

        // Helper predicates: cache_key, token freshness boundary, force_refresh, invalidate, and fallback expiry.
        assert_eq!(
            GitHubApiMergeExecutor::cache_key(
                &crate::github::GitHubAppAuth {
                    app_id: "123".into(),
                    private_key_pem: vec![],
                    installation_id: None,
                },
                "fike/sumex",
            ),
            "fike/sumex"
        );
        assert_eq!(
            GitHubApiMergeExecutor::cache_key(
                &crate::github::GitHubAppAuth {
                    app_id: "123".into(),
                    private_key_pem: vec![],
                    installation_id: Some(77),
                },
                "fike/sumex",
            ),
            "77"
        );
        assert!(!GitHubApiMergeExecutor::is_token_fresh(1_000, 121_000));
        assert!(!GitHubApiMergeExecutor::is_token_fresh(1_000, 120_999));
        assert!(GitHubApiMergeExecutor::is_token_fresh(1_000, 121_001));

        // force_refresh=true bypasses the warm cache and mints a fresh token.
        let forced_tok = exec_explicit
            .resolve_bearer_token("fike/sumex", true)
            .await
            .unwrap();
        assert_eq!(forced_tok, tok2);
        assert_eq!(st.token_mints.load(Ordering::SeqCst), 4);
        // invalidate_cached_token removes the cached entry so the next resolve mints again.
        exec_explicit.invalidate_cached_token("fike/sumex").await;
        if let GitHubMergeAuth::App { tokens, .. } = &exec_explicit.auth {
            assert!(tokens.read().await.is_empty());
        } else {
            panic!("expected App auth");
        }
        // Fallback expiry when expires_at is omitted equals now + 55 minutes.
        st.omit_expires_at.store(true, Ordering::SeqCst);
        let before_ms = sumex_core::cas::unix_now_ms();
        let (fallback_tok, fallback_exp_ms) = crate::github::auth::mint_installation_token(
            &exec_explicit.client,
            &format!("http://{addr}"),
            &crate::github::GitHubAppAuth {
                app_id: "123".into(),
                private_key_pem: pem_fallback,
                installation_id: Some(77),
            },
            "fike/sumex",
        )
        .await
        .expect("mint fallback expiry token");
        let after_ms = sumex_core::cas::unix_now_ms();
        assert_eq!(fallback_tok, tok2);
        let expected_offset = 55 * 60 * 1000;
        assert!(
            fallback_exp_ms >= before_ms + expected_offset
                && fallback_exp_ms <= after_ms + expected_offset,
            "unexpected fallback expiry {fallback_exp_ms} vs [{before_ms}, {after_ms}] + {expected_offset}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn issue_303_build_http_client_blocks_redirects_and_sets_user_agent() {
        let captured_ua: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let ua_state = Arc::clone(&captured_ua);
        let app = axum::Router::new()
            .route(
                "/redirect",
                axum::routing::get(move |headers: axum::http::HeaderMap| {
                    let ua_state = Arc::clone(&ua_state);
                    async move {
                        let ua = headers
                            .get(axum::http::header::USER_AGENT)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        if let Ok(mut guard) = ua_state.lock() {
                            *guard = ua;
                        }
                        (
                            axum::http::StatusCode::FOUND,
                            [(axum::http::header::LOCATION, "/target")],
                        )
                    }
                }),
            )
            .route(
                "/target",
                axum::routing::get(|| async { axum::http::StatusCode::OK }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = GitHubApiMergeExecutor::build_http_client().unwrap();
        let resp = client
            .get(format!("http://{addr}/redirect"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FOUND);
        let got_ua = captured_ua.lock().unwrap().clone();
        assert_eq!(
            got_ua.as_deref(),
            Some(concat!("sumex-ci/", env!("CARGO_PKG_VERSION")))
        );

        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_352_untrusted_fork_pr_never_auto_merges_and_never_stacks_with_trusted_pr() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo-fork");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");
        let base_pipeline = std::fs::read_to_string(repo.join(".sumex/pipeline.ts")).unwrap();

        let fork_started = Arc::new(Notify::new());
        let fork_release = Arc::new(Notify::new());
        let trusted_saw_fork_file = Arc::new(AtomicBool::new(false));
        let fs_h = fork_started.clone();
        let fr_h = fork_release.clone();
        let saw_h = trusted_saw_fork_file.clone();

        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let has_fork = ws.join("fork.txt").exists();
                let has_trusted = ws.join("trusted.txt").exists();
                let fs_h = fs_h.clone();
                let fr_h = fr_h.clone();
                let saw_h = saw_h.clone();
                Box::pin(async move {
                    if has_trusted && has_fork {
                        saw_h.store(true, Ordering::Release);
                    }
                    if has_fork && !has_trusted {
                        fs_h.notify_one();
                        fr_h.notified().await;
                    }
                    0
                })
            }),
        });
        let cfg = MergeQueueConfig {
            auto_merge_mode: AutoMergeMode::GitFastForward,
            ..Default::default()
        };
        let (eng, audit_path) = mk_engine(
            dir.path(),
            &dir.path().join("data-fork"),
            runner,
            cfg,
            Arc::new(GitFastForwardMergeExecutor),
        );

        let fork_task = {
            let (eng, repo, base, pipe) = (
                eng.clone(),
                repo.clone(),
                base_oid.clone(),
                base_pipeline.clone(),
            );
            tokio::spawn(async move {
                eng.execute_patch_with_options_and_id(
                    mk_submission(&repo, &base, "ext", "", vec![mk_upsert("fork.txt", "1\n")]),
                    crate::engine::TrustedExecutionOptions {
                        trusted_pipeline_ts: Some(pipe),
                        force_high_risk_isolation: true,
                        ..Default::default()
                    },
                    None,
                    Some("FORK1".into()),
                )
                .await
            })
        };
        wait_notify(&fork_started, "fork_started").await;
        assert!(
            eng.merge_coordinator.entry_meta("FORK1").is_none(),
            "untrusted fork PR must bypass shared speculative merge queue"
        );

        let trusted_task = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(
                        &repo,
                        &base,
                        "dev",
                        "",
                        vec![mk_upsert("trusted.txt", "2\n")],
                    ),
                    None,
                    Some("TRUSTED1".into()),
                )
                .await
            })
        };
        let trusted_res = with_timeout("trusted_done", trusted_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(trusted_res.state, "PASSED");
        assert!(
            !trusted_saw_fork_file.load(Ordering::Acquire),
            "trusted PR must never materialize untrusted fork PR layer"
        );

        fork_release.notify_one();
        let fork_res = with_timeout("fork_done", fork_task).await.unwrap().unwrap();
        assert_eq!(fork_res.state, "PASSED");
        assert_eq!(fork_res.policy.risk_level, sumex_policy::RiskLevel::High);
        assert_eq!(
            fork_res.policy.decision,
            PolicyDecision::HumanReviewRequired
        );
        assert!(
            fork_res
                .policy
                .violations
                .iter()
                .any(|v| v == "UNTRUSTED_PR_REQUIRES_REVIEW"),
            "violations={:?}",
            fork_res.policy.violations
        );
        assert!(
            !repo.join("fork.txt").exists(),
            "untrusted fork PR must never be auto-merged"
        );
        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        let fork_auto_merged = audit_text
            .lines()
            .any(|l| l.contains("FORK1") && l.contains("AUTO_MERGED"));
        assert!(!fork_auto_merged, "FORK1 must never log AUTO_MERGED");
        assert!(
            audit_text
                .lines()
                .any(|l| l.contains("TRUSTED1") && l.contains("AUTO_MERGED")),
            "TRUSTED1 should still auto-merge normally"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_352_promotion_barrier_prevents_omitted_head_and_demoted_waiter_fails_honestly_and_prunes_lock()
     {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct GatedFailP1Executor {
            p1_entered: Arc<Notify>,
            p1_release: Arc<Notify>,
        }
        #[async_trait]
        impl MergeExecutor for GatedFailP1Executor {
            async fn execute_merge(&self, req: &MergeCommitRequest) -> MergeExecutionReceipt {
                if req.patch_id == "P1" {
                    self.p1_entered.notify_one();
                    self.p1_release.notified().await;
                    MergeExecutionReceipt {
                        status: MergeExecutionStatus::Failed,
                        commit_oid: None,
                        message: "simulated P1 promotion failure".to_string(),
                    }
                } else {
                    MergeExecutionReceipt {
                        status: MergeExecutionStatus::Merged,
                        commit_oid: Some("e".repeat(40)),
                        message: "merged".to_string(),
                    }
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo-barrier");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");
        let lane = (repo.to_string_lossy().to_string(), base_oid.clone());

        let p1_started = Arc::new(Notify::new());
        let p1_release_step = Arc::new(Notify::new());
        let p1_merge_entered = Arc::new(Notify::new());
        let p1_merge_release = Arc::new(Notify::new());
        let p3_started_step = Arc::new(AtomicBool::new(false));
        let p3_saw_p1 = Arc::new(AtomicBool::new(false));

        let ps_h = p1_started.clone();
        let pr_h = p1_release_step.clone();
        let p3s_h = p3_started_step.clone();
        let p3p1_h = p3_saw_p1.clone();
        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let has_p1 = ws.join("p1.txt").exists();
                let has_p2 = ws.join("p2.txt").exists();
                let has_p3 = ws.join("p3.txt").exists();
                let ps_h = ps_h.clone();
                let pr_h = pr_h.clone();
                let p3s_h = p3s_h.clone();
                let p3p1_h = p3p1_h.clone();
                Box::pin(async move {
                    if has_p3 {
                        p3s_h.store(true, Ordering::Release);
                        if has_p1 {
                            p3p1_h.store(true, Ordering::Release);
                        }
                    } else if has_p1 && !has_p2 {
                        ps_h.notify_one();
                        pr_h.notified().await;
                    }
                    0
                })
            }),
        });
        let cfg = MergeQueueConfig {
            auto_merge_mode: AutoMergeMode::GitFastForward,
            ..Default::default()
        };
        let (eng, _) = mk_engine(
            dir.path(),
            &dir.path().join("data-barrier"),
            runner,
            cfg,
            Arc::new(GatedFailP1Executor {
                p1_entered: p1_merge_entered.clone(),
                p1_release: p1_merge_release.clone(),
            }),
        );

        let h1 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                    None,
                    Some("P1".into()),
                )
                .await
            })
        };
        wait_notify(&p1_started, "p1_started").await;
        let h2 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                    None,
                    Some("P2".into()),
                )
                .await
            })
        };
        with_timeout("p2_waiting_head", async {
            while eng.merge_queue.lock().unwrap().item_status("P2")
                != Some(sumex_core::QueueItemStatus::PassedWaitingHead)
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;

        p1_release_step.notify_one();
        wait_notify(&p1_merge_entered, "p1_merge_entered").await;
        assert!(
            eng.merge_queue
                .lock()
                .unwrap()
                .is_lane_promoting(&lane.0, &lane.1),
            "lane promotion barrier must stay held during external merge"
        );
        assert!(eng.merge_coordinator.has_lane_merge_lock(&lane));

        let h3 = {
            let (eng, repo, base) = (eng.clone(), repo.clone(), base_oid.clone());
            tokio::spawn(async move {
                eng.execute_patch_with_events_and_id(
                    mk_submission(&repo, &base, "a3", "", vec![mk_upsert("p3.txt", "3\n")]),
                    None,
                    Some("P3".into()),
                )
                .await
            })
        };
        wait_for_queued_entry(&eng, "P3").await;
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(
            !p3_started_step.load(Ordering::Acquire),
            "P3 must wait behind the promotion barrier instead of omitting popped P1"
        );
        assert!(
            !h2.is_finished(),
            "P2 must wait until P1 promotion barrier finishes before finalizing"
        );

        p1_merge_release.notify_one();
        assert_eq!(
            with_timeout("h1_done", h1).await.unwrap().unwrap().state,
            "PASSED"
        );
        let h2_err = with_timeout("h2_done", h2)
            .await
            .unwrap()
            .expect_err("demoted P2 waiter must fail honestly");
        assert!(
            h2_err
                .to_string()
                .contains("auto-merge failed during lane head promotion"),
            "unexpected h2_err: {h2_err}"
        );
        assert_eq!(
            with_timeout("h3_done", h3).await.unwrap().unwrap().state,
            "PASSED"
        );
        assert!(p3_started_step.load(Ordering::Acquire));
        assert!(!p3_saw_p1.load(Ordering::Acquire));
        assert!(
            !eng.merge_queue
                .lock()
                .unwrap()
                .is_lane_promoting(&lane.0, &lane.1)
        );
        assert!(
            !eng.merge_coordinator.has_lane_merge_lock(&lane),
            "empty lane must prune lane_merge_locks after releasing guard"
        );
    }

    #[tokio::test]
    async fn issue_352_github_api_merge_executor_retries_transient_5xx_and_405_base_modified() {
        use std::collections::VecDeque;

        #[derive(Clone, Default)]
        struct SeqState {
            responses: Arc<Mutex<VecDeque<(StatusCode, &'static str)>>>,
            calls: Arc<std::sync::atomic::AtomicUsize>,
        }
        let st = SeqState::default();
        let app = Router::new()
            .route(
                "/repos/fike/sumex/pulls/77/merge",
                put(|State(s): State<SeqState>| async move {
                    s.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let (code, msg) = s
                        .responses
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or((StatusCode::OK, "Pull Request successfully merged"));
                    if code == StatusCode::OK {
                        (
                            code,
                            Json(serde_json::json!({
                                "sha": "b".repeat(40),
                                "merged": true,
                                "message": msg
                            })),
                        )
                    } else {
                        (code, Json(serde_json::json!({ "message": msg })))
                    }
                }),
            )
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let exec = GitHubApiMergeExecutor::new(
            format!("http://{addr}"),
            format!("ghp_{}", "e".repeat(36)),
            GitHubMergeMethod::Squash,
        )
        .unwrap();
        let req = MergeCommitRequest {
            patch_id: "P77".into(),
            repo_id: "fike/sumex".into(),
            base_commit: "2".repeat(40),
            base_repo: None,
            unified_diff: String::new(),
            extra_files: vec![],
            apply_unified_diff: false,
            target_branch: "main".into(),
            pr_number: Some(77),
            head_sha: Some("1".repeat(40)),
            virtual_tree_hash: "sha256:77".into(),
        };

        // 1. Two transient 503 responses then 200 OK succeeds within MAX_TRANSIENT_MERGE_RETRIES.
        st.calls.store(0, std::sync::atomic::Ordering::SeqCst);
        *st.responses.lock().unwrap() = VecDeque::from([
            (StatusCode::SERVICE_UNAVAILABLE, "try again"),
            (StatusCode::BAD_GATEWAY, "gateway timeout"),
            (StatusCode::OK, "merged"),
        ]);
        assert_eq!(
            exec.execute_merge(&req).await.status,
            MergeExecutionStatus::Merged
        );
        assert_eq!(st.calls.load(std::sync::atomic::Ordering::SeqCst), 3);

        // 2. Transient 405 "Base branch was modified" retries and succeeds.
        st.calls.store(0, std::sync::atomic::Ordering::SeqCst);
        *st.responses.lock().unwrap() = VecDeque::from([
            (
                StatusCode::METHOD_NOT_ALLOWED,
                "Base branch was modified. Review and try the merge again.",
            ),
            (StatusCode::OK, "merged"),
        ]);
        assert_eq!(
            exec.execute_merge(&req).await.status,
            MergeExecutionStatus::Merged
        );
        assert_eq!(st.calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        // 3. Exhausted transient retries (405 not mergeable -> 500 -> 502) fail after 3 attempts.
        st.calls.store(0, std::sync::atomic::Ordering::SeqCst);
        *st.responses.lock().unwrap() = VecDeque::from([
            (
                StatusCode::METHOD_NOT_ALLOWED,
                "Pull Request is not mergeable",
            ),
            (StatusCode::INTERNAL_SERVER_ERROR, "oops"),
            (StatusCode::BAD_GATEWAY, "still down"),
        ]);
        let exh = exec.execute_merge(&req).await;
        assert_eq!(exh.status, MergeExecutionStatus::Failed);
        assert!(exh.message.contains("502"));
        assert_eq!(st.calls.load(std::sync::atomic::Ordering::SeqCst), 3);

        // 4. Non-transient 405 fails immediately without retry.
        st.calls.store(0, std::sync::atomic::Ordering::SeqCst);
        *st.responses.lock().unwrap() = VecDeque::from([(
            StatusCode::METHOD_NOT_ALLOWED,
            "Merge method not allowed for repository",
        )]);
        assert_eq!(
            exec.execute_merge(&req).await.status,
            MergeExecutionStatus::Failed
        );
        assert_eq!(st.calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 5. 409 Conflict "Head branch was modified" fails immediately without retry.
        st.calls.store(0, std::sync::atomic::Ordering::SeqCst);
        *st.responses.lock().unwrap() =
            VecDeque::from([(StatusCode::CONFLICT, "Head branch was modified")]);
        assert_eq!(
            exec.execute_merge(&req).await.status,
            MergeExecutionStatus::Failed
        );
        assert_eq!(st.calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        assert!(is_transient_github_merge_failure(
            StatusCode::METHOD_NOT_ALLOWED,
            "please try again later"
        ));
        assert!(!is_transient_github_merge_failure(
            StatusCode::BAD_REQUEST,
            "try again"
        ));

        server.abort();
    }

    #[test]
    fn issue_406_promoted_outcomes_cleaned_on_cancel_and_post_exit_record_ignored() {
        let coord = SpeculativeQueueCoordinator::new();
        let lane = ("org/repo".to_string(), "a".repeat(40));
        let meta = MergeEntryMeta {
            lane_key: lane.clone(),
            apply_unified_diff: true,
            is_agent: true,
            force_high_risk_isolation: false,
            trusted_pipeline_ts: None,
            base_repo: None,
            touched_paths: vec![],
            policy_files: vec![],
            individual_policy: PolicyEvaluation {
                decision: PolicyDecision::Allow,
                risk_level: RiskLevel::Low,
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
                violations: vec![],
            },
            pr_number: None,
            head_sha: None,
            epoch_cancel_tx: None,
        };
        coord.register_entry("P2".into(), meta.clone());
        coord.record_promoted_outcome("P2".into(), MergeExecutionStatus::Merged);
        assert_eq!(coord.promoted_outcomes_len(), 1);
        coord.unregister_waiter("P2");
        assert_eq!(coord.promoted_outcomes_len(), 0);

        // Simulate waiter cancelling while head is executing promoted merges (`take_entry` ran,
        // waiter exited and called `unregister_waiter`, then head calls `record_promoted_outcome`).
        coord.register_entry("P3".into(), meta);
        assert!(coord.take_entry("P3").is_some());
        coord.unregister_waiter("P3");
        coord.record_promoted_outcome("P3".into(), MergeExecutionStatus::Failed);
        assert_eq!(coord.promoted_outcomes_len(), 0);
    }

    #[tokio::test]
    async fn issue_406_github_merge_executor_confirms_already_merged_pr_after_5xx_or_405() {
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::routing::{get, put};
        use axum::{Json, Router};
        use std::collections::VecDeque;
        use std::sync::Mutex;

        #[derive(Clone)]
        struct MockState {
            put_responses: Arc<Mutex<VecDeque<(StatusCode, &'static str)>>>,
            get_response: Arc<Mutex<(StatusCode, serde_json::Value)>>,
        }

        let head_sha = "1".repeat(40);
        let merge_oid = "2".repeat(40);
        let st = MockState {
            put_responses: Arc::new(Mutex::new(VecDeque::from([
                (StatusCode::INTERNAL_SERVER_ERROR, "oops"),
                (StatusCode::BAD_GATEWAY, "gw"),
                (StatusCode::BAD_GATEWAY, "still down"),
            ]))),
            get_response: Arc::new(Mutex::new((
                StatusCode::OK,
                serde_json::json!({
                    "merged": true,
                    "merge_commit_sha": merge_oid,
                    "head": { "sha": head_sha },
                }),
            ))),
        };
        let app = Router::new()
            .route(
                "/repos/org/repo/pulls/42/merge",
                put(|State(s): State<MockState>| async move {
                    let (code, body) = s
                        .put_responses
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or((StatusCode::BAD_GATEWAY, "exhausted"));
                    (code, body)
                }),
            )
            .route(
                "/repos/org/repo/pulls/42",
                get(|State(s): State<MockState>| async move {
                    let (code, body) = s.get_response.lock().unwrap().clone();
                    (code, Json(body))
                }),
            )
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let exec = GitHubApiMergeExecutor::new(
            format!("http://{addr}"),
            format!("ghp_{}", "a".repeat(36)),
            GitHubMergeMethod::Squash,
        )
        .unwrap();
        let req = MergeCommitRequest {
            patch_id: "P42".into(),
            repo_id: "org/repo".into(),
            base_commit: "a".repeat(40),
            base_repo: None,
            unified_diff: String::new(),
            extra_files: vec![],
            apply_unified_diff: false,
            target_branch: "main".into(),
            pr_number: Some(42),
            head_sha: Some(head_sha.clone()),
            virtual_tree_hash: "sha256:42".into(),
        };

        // 1. Exhausted 5xx confirmed merged via GET returns Merged with merge_commit_sha.
        let r1 = exec.execute_merge(&req).await;
        assert_eq!(r1.status, MergeExecutionStatus::Merged);
        assert_eq!(r1.commit_oid.as_deref(), Some(merge_oid.as_str()));

        // 2. Non-transient 405 confirmed merged via GET returns Merged.
        *st.put_responses.lock().unwrap() = VecDeque::from([(
            StatusCode::METHOD_NOT_ALLOWED,
            "Pull Request already merged",
        )]);
        let r2 = exec.execute_merge(&req).await;
        assert_eq!(r2.status, MergeExecutionStatus::Merged);

        // 3. Mismatched head SHA preserves original PUT error receipt.
        *st.put_responses.lock().unwrap() =
            VecDeque::from([(StatusCode::CONFLICT, "Head branch was modified")]);
        *st.get_response.lock().unwrap() = (
            StatusCode::OK,
            serde_json::json!({
                "merged": true,
                "merge_commit_sha": merge_oid,
                "head": { "sha": "3".repeat(40) },
            }),
        );
        let r3 = exec.execute_merge(&req).await;
        assert_eq!(r3.status, MergeExecutionStatus::Failed);
        assert!(r3.message.contains("409"));

        // 4. `merged: false` preserves original PUT error receipt.
        *st.put_responses.lock().unwrap() =
            VecDeque::from([(StatusCode::CONFLICT, "Conflict here")]);
        *st.get_response.lock().unwrap() = (
            StatusCode::OK,
            serde_json::json!({
                "merged": false,
                "head": { "sha": head_sha },
            }),
        );
        let r4 = exec.execute_merge(&req).await;
        assert_eq!(r4.status, MergeExecutionStatus::Failed);
        assert!(r4.message.contains("409"));

        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn issue_406_lane_promoted_depth_64_backpressure_unblocks_on_drain_and_errors_on_timeout()
    {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo-depth64");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let cfg = MergeQueueConfig {
            auto_merge_mode: AutoMergeMode::GitFastForward,
            wait_timeout_ms: 120,
            ..Default::default()
        };
        let (eng, _) = mk_engine(
            dir.path(),
            &dir.path().join("data-depth64"),
            Arc::new(sumex_runner::LocalIsolatedRunner),
            cfg,
            Arc::new(GitFastForwardMergeExecutor),
        );
        let lane = (repo.to_string_lossy().to_string(), base_oid.clone());
        let mk_layer = |id: &str| PromotedLayer {
            patch_id: id.into(),
            unified_diff: String::new(),
            extra_files: vec![],
            apply_unified_diff: false,
            is_agent: false,
            force_high_risk_isolation: false,
            trusted_pipeline_ts: None,
            touched_paths: vec![],
            policy_files: vec![],
        };
        let fill: Vec<PromotedLayer> = (0..MAX_PROMOTED_LAYERS_PER_LANE)
            .map(|i| mk_layer(&format!("L{i}")))
            .collect();
        eng.merge_coordinator
            .record_promoted_layers(&lane, fill, true);

        // 1. Timeout when lane does not drain returns an explicit rebase-required error.
        let err = eng
            .execute_patch_with_events_and_id(
                mk_submission(&repo, &base_oid, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                None,
                Some("P_TIMEOUT".into()),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("promoted layer depth (64)"),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains("rebase"));

        // 2. Draining the lane (`lane_has_more = false`) wakes a waiting admission cleanly.
        let drain_coord = eng.merge_coordinator.clone();
        let drain_lane = lane.clone();
        let drainer = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            drain_coord.record_promoted_layers(&drain_lane, vec![], false);
        });
        let res = eng
            .execute_patch_with_events_and_id(
                mk_submission(&repo, &base_oid, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                None,
                Some("P_UNBLOCKED".into()),
            )
            .await;
        drainer.await.unwrap();
        assert_eq!(res.unwrap().state, "PASSED");
        assert_eq!(eng.merge_coordinator.promoted_layer_count(&lane), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_451_cancelling_lane_head_mid_promotion_fails_waiter_and_cleans_lane_state() {
        struct BlockingMergeExecutor {
            entered: Arc<Notify>,
            release: Arc<Notify>,
        }

        #[async_trait]
        impl MergeExecutor for BlockingMergeExecutor {
            async fn execute_merge(&self, req: &MergeCommitRequest) -> MergeExecutionReceipt {
                self.entered.notify_waiters();
                self.release.notified().await;
                MergeExecutionReceipt {
                    status: MergeExecutionStatus::Merged,
                    commit_oid: Some("b".repeat(40)),
                    message: format!("merged {}", req.patch_id),
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo-cancel-promo");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let p1_started = Arc::new(Notify::new());
        let p1_release = Arc::new(Notify::new());
        let p2_passed = Arc::new(Notify::new());
        let p1_s = Arc::clone(&p1_started);
        let p1_r = Arc::clone(&p1_release);
        let p2_p = Arc::clone(&p2_passed);

        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                let has_p1 = ws.join("p1.txt").exists();
                let has_p2 = ws.join("p2.txt").exists();
                let p1_s = Arc::clone(&p1_s);
                let p1_r = Arc::clone(&p1_r);
                let p2_p = Arc::clone(&p2_p);
                Box::pin(async move {
                    if has_p1 && !has_p2 {
                        p1_s.notify_waiters();
                        p1_r.notified().await;
                    } else if has_p2 {
                        p2_p.notify_waiters();
                    }
                    0
                })
            }),
        });

        let merge_entered = Arc::new(Notify::new());
        let merge_release = Arc::new(Notify::new());
        let exec = Arc::new(BlockingMergeExecutor {
            entered: Arc::clone(&merge_entered),
            release: Arc::clone(&merge_release),
        });
        let cfg = MergeQueueConfig {
            auto_merge_mode: AutoMergeMode::GitFastForward,
            ..Default::default()
        };
        let (eng, _) = mk_engine(
            dir.path(),
            &dir.path().join("data-cancel-promo"),
            runner,
            cfg,
            exec,
        );
        let lane = (repo.to_string_lossy().to_string(), base_oid.clone());

        let eng1 = Arc::clone(&eng);
        let repo1 = repo.clone();
        let base1 = base_oid.clone();
        let p1_task = tokio::spawn(async move {
            eng1.execute_patch_with_events_and_id(
                mk_submission(&repo1, &base1, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                None,
                Some("P1".into()),
            )
            .await
        });
        wait_notify(&p1_started, "p1_started").await;

        let eng2 = Arc::clone(&eng);
        let repo2 = repo.clone();
        let base2 = base_oid.clone();
        let p2_task = tokio::spawn(async move {
            eng2.execute_patch_with_events_and_id(
                mk_submission(&repo2, &base2, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                None,
                Some("P2".into()),
            )
            .await
        });
        wait_notify(&p2_passed, "p2_passed").await;
        with_timeout("p2_waiting_head", async {
            while eng.merge_queue.lock().unwrap().item_status("P2")
                != Some(sumex_core::QueueItemStatus::PassedWaitingHead)
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;

        // Release P1 so it enters execute_promoted_merges and blocks inside BlockingMergeExecutor.
        let entered_fut = merge_entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();
        p1_release.notify_waiters();
        wait_notify(&merge_entered, "merge_entered").await;
        assert!(
            eng.merge_queue
                .lock()
                .unwrap()
                .is_lane_promoting(&lane.0, &lane.1)
        );

        // Abort P1 mid-promotion: LanePromotionGuard::drop must fail closed.
        p1_task.abort();
        let _ = p1_task.await;

        let p2_res = with_timeout("p2_failed_after_abort", p2_task)
            .await
            .unwrap();
        let p2_err =
            p2_res.expect_err("waiter P2 must fail when lane head is aborted mid-promotion");
        assert!(
            p2_err.to_string().contains("auto-merge failed")
                || p2_err.to_string().contains("missing"),
            "unexpected P2 error: {p2_err}"
        );

        {
            let mq = eng.merge_queue.lock().unwrap();
            assert!(!mq.is_lane_promoting(&lane.0, &lane.1));
            let (active, merged, rejected) = mq.snapshot();
            assert!(active.is_empty());
            assert!(merged.is_empty());
            assert!(rejected.contains(&"P1".to_string()));
            assert!(rejected.contains(&"P2".to_string()));
        }
        assert!(eng.merge_coordinator.entry_meta("P1").is_none());
        assert!(eng.merge_coordinator.entry_meta("P2").is_none());
        assert!(!eng.merge_coordinator.has_lane_merge_lock(&lane));
        assert_eq!(eng.merge_coordinator.promoted_layer_count(&lane), 0);
        assert!(eng.merge_coordinator.lane_head_oid(&lane).is_none());
        assert_eq!(eng.merge_coordinator.promoted_outcomes_len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue_451_merge_queue_full_returns_overload_and_drops_initial_ws_across_waits() {
        let cfg_deser: MergeQueueConfig = serde_json::from_str(
            r#"{"max_speculative_depth":4,"auto_merge_mode":"disabled","auto_merge_branch":"main","github_merge_method":"squash"}"#,
        )
        .unwrap();
        assert_eq!(
            cfg_deser.max_queue_depth,
            sumex_core::DEFAULT_MAX_MERGE_QUEUE_DEPTH
        );
        let zero_cfg = MergeQueueConfig {
            max_queue_depth: 0,
            ..Default::default()
        };
        assert_eq!(zero_cfg.effective_max_queue_depth(), 1);

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo-qcap");
        std::fs::create_dir_all(&repo).unwrap();
        let base_oid = seed_pipeline_repo(&repo, "check");

        let p1_started = Arc::new(Notify::new());
        let p1_release = Arc::new(Notify::new());
        let runner_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p1_s = Arc::clone(&p1_started);
        let p1_r = Arc::clone(&p1_release);
        let rc = Arc::clone(&runner_calls);

        let runner = Arc::new(HookRunner {
            inner: sumex_runner::LocalIsolatedRunner,
            on_step: Arc::new(move |ws, _step| {
                rc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let has_p1 = ws.join("p1.txt").exists() && !ws.join("p2.txt").exists();
                let p1_s = Arc::clone(&p1_s);
                let p1_r = Arc::clone(&p1_r);
                Box::pin(async move {
                    if has_p1 {
                        p1_s.notify_waiters();
                        p1_r.notified().await;
                    }
                    0
                })
            }),
        });

        let cfg = MergeQueueConfig {
            max_speculative_depth: 1,
            max_queue_depth: 1,
            ..Default::default()
        };
        let (eng, _) = mk_engine(
            dir.path(),
            &dir.path().join("data-qcap"),
            runner,
            cfg,
            Arc::new(NoopMergeExecutor),
        );
        assert_eq!(eng.merge_queue.lock().unwrap().max_queue_depth(), 1);

        let p1_ready = p1_started.notified();
        tokio::pin!(p1_ready);
        p1_ready.as_mut().enable();
        let eng1 = Arc::clone(&eng);
        let repo1 = repo.clone();
        let base1 = base_oid.clone();
        let p1_task = tokio::spawn(async move {
            eng1.execute_patch_with_events_and_id(
                mk_submission(&repo1, &base1, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                None,
                Some("P1".into()),
            )
            .await
        });
        with_timeout("p1_started_qcap", p1_ready).await;

        // P2 hits QueueFull -> must return ServerOverloadedError and NEVER fall back to executing directly.
        let p2_err = eng
            .execute_patch_with_events_and_id(
                mk_submission(&repo, &base_oid, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                None,
                Some("P2".into()),
            )
            .await
            .expect_err("queue full must return overload error");
        assert!(
            crate::engine::is_overloaded_error(&p2_err),
            "expected ServerOverloadedError, got: {p2_err:?}"
        );
        assert!(
            format!("{p2_err:#}").contains("speculative merge queue full (max depth 1)"),
            "unexpected error: {p2_err:#}"
        );
        assert_eq!(runner_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        p1_release.notify_waiters();
        assert_eq!(p1_task.await.unwrap().unwrap().state, "PASSED");

        // Now raise max_queue_depth to 2 while keeping max_speculative_depth = 1 so P2 waits for slot
        // (dropping initial_ws_opt and run_permit across the wait) and then re-materializes cleanly.
        eng.merge_queue.lock().unwrap().set_max_queue_depth(2);
        let p1b_ready = p1_started.notified();
        tokio::pin!(p1b_ready);
        p1b_ready.as_mut().enable();
        let eng1b = Arc::clone(&eng);
        let repo1b = repo.clone();
        let base1b = base_oid.clone();
        let p1b_task = tokio::spawn(async move {
            eng1b
                .execute_patch_with_events_and_id(
                    mk_submission(&repo1b, &base1b, "a1", "", vec![mk_upsert("p1.txt", "1\n")]),
                    None,
                    Some("P1B".into()),
                )
                .await
        });
        with_timeout("p1b_started", p1b_ready).await;

        let eng2b = Arc::clone(&eng);
        let repo2b = repo.clone();
        let base2b = base_oid.clone();
        let p2b_task = tokio::spawn(async move {
            eng2b
                .execute_patch_with_events_and_id(
                    mk_submission(&repo2b, &base2b, "a2", "", vec![mk_upsert("p2.txt", "2\n")]),
                    None,
                    Some("P2B".into()),
                )
                .await
        });
        wait_for_queued_entry(&eng, "P2B").await;
        p1_release.notify_waiters();
        assert_eq!(
            with_timeout("p1b_done", p1b_task)
                .await
                .unwrap()
                .unwrap()
                .state,
            "PASSED"
        );
        assert_eq!(
            with_timeout("p2b_done", p2b_task)
                .await
                .unwrap()
                .unwrap()
                .state,
            "PASSED"
        );
    }
}
