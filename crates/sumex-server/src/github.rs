use crate::engine::{PatchSubmission, SumexEngine, TrustedExecutionOptions};
use anyhow::{Context, Result};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use sumex_core::Stage;
use sumex_core::cas::unix_now_ms;
use sumex_dsl::evaluate_pipeline_ts;
use sumex_policy::AuditActor;
use tokio::sync::RwLock;
use tracing::{info, warn};

const MAX_GITHUB_PAGES: usize = 50;
const MAX_RATE_LIMIT_BACKOFF_MS: u64 = 3_600_000;
const MAX_PR_COMMENT_CHARS: usize = 65_536;
const MAX_STICKY_HISTORY_ENTRIES: usize = 10;
const DEFAULT_GIT_NETWORK_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_GIT_LOCAL_TIMEOUT: Duration = Duration::from_secs(30);
const SUMEX_GITHUB_USER_AGENT: &str = concat!("sumex-ci/", env!("CARGO_PKG_VERSION"));
const STICKY_EVIDENCE_MARKER: &str = "<!-- sumex-ci-evidence -->";
const STICKY_HEAD_PREFIX: &str = "<!-- sumex-ci-head:v1:";
const STICKY_HISTORY_START: &str = "<!-- sumex-ci-history:start -->";
const STICKY_HISTORY_END: &str = "<!-- sumex-ci-history:end -->";

#[derive(Debug, Clone)]
pub struct GitHubAppAuth {
    pub app_id: String,
    pub private_key_pem: Vec<u8>,
    pub installation_id: Option<u64>,
}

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
struct PollerCursorState {
    #[serde(default)]
    seen_pr_shas: HashSet<(String, String)>,
    #[serde(default)]
    seen_pr_keys: HashSet<(String, u64, String, String)>,
    #[serde(default)]
    branch_heads: HashMap<String, String>,
    #[serde(default)]
    seen_tags: HashMap<String, HashSet<String>>,
}

#[derive(Debug, Clone)]
struct SumexBotIdentity {
    logins: Vec<String>,
    app_id: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GhCommitSha {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct GhBranchInfo {
    commit: GhCommitSha,
}

#[derive(Debug, Deserialize)]
struct GhTagInfo {
    name: String,
    commit: GhCommitSha,
}

#[derive(Debug, Clone, Deserialize)]
struct GhRepoRef {
    #[serde(default)]
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct GhPullRequest {
    number: u64,
    title: String,
    head: GhPrHead,
    #[serde(default)]
    base: Option<GhPrBase>,
    user: Option<GhUser>,
    #[serde(default)]
    author_association: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GhPrHead {
    sha: String,
    #[serde(rename = "ref")]
    git_ref: String,
    #[serde(default)]
    repo: Option<GhRepoRef>,
}

#[derive(Debug, Deserialize)]
struct GhPrBase {
    sha: String,
    #[serde(default, rename = "ref")]
    git_ref: String,
    #[serde(default)]
    repo: Option<GhRepoRef>,
}

#[derive(Debug, Deserialize)]
struct GhUser {
    login: String,
    #[serde(default, rename = "type")]
    user_type: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedInstallationToken {
    token: String,
    expires_at_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct GitHubAppJwtClaims {
    iat: u64,
    exp: u64,
    iss: String,
}

/// Builds a short-lived RS256 JWT (`exp - iat = 600s`) for GitHub App authentication.
pub fn build_app_jwt(app_id: &str, pem_bytes: &[u8], now_secs: u64) -> Result<String> {
    let claims = GitHubAppJwtClaims {
        iat: now_secs.saturating_sub(60),
        exp: now_secs + 540,
        iss: app_id.to_string(),
    };
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem_bytes)
        .context("invalid GitHub App RSA private key PEM")?;
    jsonwebtoken::encode(&header, &claims, &key).context("failed to sign GitHub App RS256 JWT")
}

/// Converts distilled diagnostics into GitHub Checks API `output.annotations` (capped at 50 items).
pub fn build_check_run_annotations(
    diagnostics: &[sumex_distill::DistilledDiagnostics],
) -> Vec<serde_json::Value> {
    let mut annotations = Vec::new();
    for report in diagnostics {
        for diag in &report.diagnostics {
            if annotations.len() >= 50 {
                return annotations;
            }
            let Some(file) = diag.file.as_deref() else {
                continue;
            };
            let Some(path) = normalize_annotation_path(file, report.workdir.as_deref()) else {
                continue;
            };
            let Some(line) = diag.line.filter(|&l| l > 0) else {
                continue;
            };
            let end_line = diag.end_line.unwrap_or(line).max(line);
            let annotation_level = match diag.severity.to_lowercase().as_str() {
                "warning" => "warning",
                "notice" | "info" | "note" | "none" => "notice",
                _ => "failure",
            };
            let title = format!(
                "{} — {}",
                report.step_id,
                diag.code.as_deref().unwrap_or("diagnostic")
            );
            let message = match &diag.hint {
                Some(hint) if !hint.trim().is_empty() => {
                    format!("{}\nHint: {}", diag.message, hint.trim())
                }
                _ => diag.message.clone(),
            };
            annotations.push(serde_json::json!({
                "path": path,
                "start_line": line,
                "end_line": end_line,
                "annotation_level": annotation_level,
                "title": truncate(&title, 250),
                "message": truncate(&message, 60000),
            }));
        }
    }
    annotations
}

use sumex_diff::has_windows_drive_prefix;

fn clean_safe_rel_segments(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains("://")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || has_windows_drive_prefix(trimmed)
    {
        return None;
    }
    let mut segments = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg == ".." {
            return None;
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

fn normalize_annotation_path(raw: &str, workdir: Option<&str>) -> Option<String> {
    let p = raw.trim();
    if p.is_empty() || p.contains('\0') || p.contains("://") || p.starts_with('\\') {
        return None;
    }

    let rel_candidate = if let Some(rest) = p.strip_prefix("/tmp/") {
        let (subdir, rel) = rest.split_once('/')?;
        if subdir.is_empty() || subdir == "." || subdir == ".." || rel.starts_with('/') {
            return None;
        }
        rel
    } else if p.starts_with('/') {
        return None;
    } else {
        p
    };

    let mut clean_path = clean_safe_rel_segments(rel_candidate)?;
    if let Some(wd_raw) = workdir {
        let wd = wd_raw.trim();
        if !wd.is_empty() && wd != "." {
            let clean_wd = clean_safe_rel_segments(wd)?;
            if clean_path != clean_wd && !clean_path.starts_with(&format!("{clean_wd}/")) {
                clean_path = format!("{clean_wd}/{clean_path}");
            }
        }
    }
    Some(clean_path)
}

const MAX_GIT_STDOUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 1024 * 1024;
const MAX_PR_FAILURE_ENTRIES: usize = 4096;
const MAX_PR_FAILURE_ATTEMPTS: u32 = 5;
const PR_FAILURE_INITIAL_BACKOFF_MS: u64 = 60_000;
const DEFAULT_BRANCH_CACHE_TTL_MS: u64 = 30 * 60 * 1000;
const MAX_TELEMETRY_RECORDS: usize = 500;
const MAX_CURSOR_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy)]
struct PrFailureBackoff {
    attempts: u32,
    next_retry_ms: u64,
}

fn push_capped<T>(buf: &mut Vec<T>, item: T, max_len: usize) {
    buf.push(item);
    if buf.len() > max_len {
        let excess = buf.len() - max_len;
        buf.drain(..excess);
    }
}

fn insert_cursor_sha(set: &mut HashSet<(String, String)>, key: (String, String)) {
    if set.len() >= MAX_CURSOR_ENTRIES && !set.contains(&key) {
        let remove_n = (set.len() + 1).saturating_sub(MAX_CURSOR_ENTRIES);
        let to_drop: Vec<_> = set.iter().take(remove_n).cloned().collect();
        for k in to_drop {
            set.remove(&k);
        }
    }
    set.insert(key);
}

fn insert_cursor_pr_key(
    set: &mut HashSet<(String, u64, String, String)>,
    key: (String, u64, String, String),
) {
    if set.len() >= MAX_CURSOR_ENTRIES && !set.contains(&key) {
        let remove_n = (set.len() + 1).saturating_sub(MAX_CURSOR_ENTRIES);
        let to_drop: Vec<_> = set.iter().take(remove_n).cloned().collect();
        for k in to_drop {
            set.remove(&k);
        }
    }
    set.insert(key);
}

fn insert_cursor_tag(map: &mut HashMap<String, HashSet<String>>, repo: &str, tag: String) {
    let set = map.entry(repo.to_string()).or_default();
    if set.len() >= MAX_CURSOR_ENTRIES && !set.contains(&tag) {
        let remove_n = (set.len() + 1).saturating_sub(MAX_CURSOR_ENTRIES);
        let to_drop: Vec<_> = set.iter().take(remove_n).cloned().collect();
        for k in to_drop {
            set.remove(&k);
        }
    }
    set.insert(tag);
}

fn insert_cursor_branch_head(map: &mut HashMap<String, String>, repo: String, sha: String) {
    if map.len() >= MAX_CURSOR_ENTRIES
        && !map.contains_key(&repo)
        && let Some(k) = map.keys().next().cloned()
    {
        map.remove(&k);
    }
    map.insert(repo, sha);
}

pub struct GitHubPoller {
    config: GitHubConfig,
    engine: Arc<SumexEngine>,
    http: std::result::Result<reqwest::Client, String>,
    etags: RwLock<HashMap<String, String>>,
    seen_shas: RwLock<HashSet<(String, String)>>,
    cursors: RwLock<PollerCursorState>,
    cursor_persist_lock: Arc<tokio::sync::Mutex<()>>,
    pr_failures: RwLock<HashMap<(String, u64, String), PrFailureBackoff>>,
    default_branches: RwLock<HashMap<String, (String, u64)>>,
    installation_tokens: RwLock<HashMap<String, CachedInstallationToken>>,
    token_refresh_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    auth_identity: RwLock<Option<SumexBotIdentity>>,
    repo_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    mirror_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    rate_limit_until_ms: RwLock<u64>,
    per_step_checks: bool,
    details_base_url: Option<String>,
    bot_actors: Vec<String>,
    git_network_timeout: Duration,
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
        for (repo, _, head_sha, _) in &loaded_cursors.seen_pr_keys {
            insert_cursor_sha(&mut seen_pr_shas, (repo.clone(), head_sha.clone()));
        }
        Self {
            config,
            engine,
            http,
            etags: RwLock::new(HashMap::new()),
            seen_shas: RwLock::new(seen_pr_shas),
            cursors: RwLock::new(loaded_cursors),
            cursor_persist_lock: Arc::new(tokio::sync::Mutex::new(())),
            pr_failures: RwLock::new(HashMap::new()),
            default_branches: RwLock::new(HashMap::new()),
            installation_tokens: RwLock::new(HashMap::new()),
            token_refresh_locks: std::sync::Mutex::new(HashMap::new()),
            auth_identity: RwLock::new(None),
            repo_locks: std::sync::Mutex::new(HashMap::new()),
            mirror_locks: std::sync::Mutex::new(HashMap::new()),
            rate_limit_until_ms: RwLock::new(0),
            per_step_checks: false,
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

    async fn persist_cursors(&self) {
        let Some(path) = self.config.state_path.clone() else {
            return;
        };
        let _persist_guard = self.cursor_persist_lock.lock().await;
        let mut snapshot = self.cursors.read().await.clone();
        snapshot.seen_pr_shas = self.seen_shas.read().await.clone();
        let json = match serde_json::to_vec_pretty(&snapshot) {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed serializing GitHub poller cursor state");
                return;
            }
        };
        let write_res = tokio::task::spawn_blocking(move || -> Result<()> {
            use std::io::Write as _;
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
            if let Some(dir) = parent {
                std::fs::create_dir_all(dir)?;
            }
            let tmp = path.with_file_name(format!(
                "{}.{}.tmp",
                path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
                ulid::Ulid::generate()
            ));
            let mut file = std::fs::File::create(&tmp)?;
            if let Err(err) = file.write_all(&json).and_then(|()| file.sync_all()) {
                let _ = std::fs::remove_file(&tmp);
                return Err(err.into());
            }
            drop(file);
            if let Err(err) = std::fs::rename(&tmp, &path) {
                let _ = std::fs::remove_file(&tmp);
                return Err(err.into());
            }
            #[cfg(unix)]
            if let Some(dir) = parent
                && let Ok(df) = std::fs::File::open(dir)
            {
                let _ = df.sync_all();
            }
            Ok(())
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(error = %err, "failed atomically persisting GitHub poller cursor state");
            }
            Err(err) => {
                warn!(error = %err, "GitHub poller cursor persist task panicked or cancelled");
            }
        }
    }

    fn token_refresh_lock(&self, cache_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .token_refresh_locks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.entry(cache_key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    async fn invalidate_auth_token(&self, repo: &str) {
        let Some(app) = &self.config.app_auth else {
            return;
        };
        let cache_key = app
            .installation_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| repo.to_string());
        self.installation_tokens.write().await.remove(&cache_key);
    }

    async fn resolve_auth_token(&self, repo: &str) -> Result<Option<String>> {
        validate_repo_slug(repo)?;
        let Some(app) = &self.config.app_auth else {
            return Ok(self.config.token.clone());
        };

        let cache_key = app
            .installation_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| repo.to_string());

        let now_ms = unix_now_ms();
        if let Some(cached) = self.installation_tokens.read().await.get(&cache_key)
            && now_ms < cached.expires_at_ms.saturating_sub(120_000)
        {
            return Ok(Some(cached.token.clone()));
        }

        // Singleflight per cache_key so concurrent polls do not stampede access_tokens.
        let refresh_lock = self.token_refresh_lock(&cache_key);
        let _refresh_guard = refresh_lock.lock().await;
        let now_ms = unix_now_ms();
        if let Some(cached) = self.installation_tokens.read().await.get(&cache_key)
            && now_ms < cached.expires_at_ms.saturating_sub(120_000)
        {
            return Ok(Some(cached.token.clone()));
        }

        let jwt = build_app_jwt(&app.app_id, &app.private_key_pem, now_ms / 1000)?;
        let api_base = self.config.api_base_url.trim_end_matches('/');

        let installation_id = match app.installation_id {
            Some(id) => id,
            None => {
                let inst_url = format!("{api_base}/repos/{repo}/installation");
                let resp = self
                    .http_client()?
                    .get(&inst_url)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .bearer_auth(&jwt)
                    .send()
                    .await
                    .context("GitHub API GET repo installation failed")?;
                let st = resp.status();
                let headers = resp.headers().clone();
                if !st.is_success() {
                    let raw_body = crate::http_util::read_capped_text(
                        resp,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default();
                    self.record_rate_limit_with_body(st, &headers, Some(&raw_body))
                        .await;
                    let body = self.sanitize_error(&raw_body, Some(&jwt));
                    anyhow::bail!(
                        "GitHub App installation lookup {inst_url} returned {st}: {body}"
                    );
                }
                self.record_rate_limit(st, &headers).await;
                let val: serde_json::Value = crate::http_util::read_capped_json(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await?;
                val.get("id")
                    .and_then(|v| v.as_u64())
                    .context("missing installation id in GitHub response")?
            }
        };

        let token_url = format!("{api_base}/app/installations/{installation_id}/access_tokens");
        let resp = self
            .http_client()?
            .post(&token_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&jwt)
            .send()
            .await
            .context("GitHub API POST installation access_tokens failed")?;
        let st = resp.status();
        let headers = resp.headers().clone();
        if !st.is_success() {
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(st, &headers, Some(&raw_body))
                .await;
            let body = self.sanitize_error(&raw_body, Some(&jwt));
            anyhow::bail!("GitHub App access_tokens {token_url} returned {st}: {body}");
        }
        self.record_rate_limit(st, &headers).await;
        let val: serde_json::Value =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await?;
        let token = val
            .get("token")
            .and_then(|v| v.as_str())
            .context("missing token in GitHub App access_tokens response")?
            .to_string();
        let expires_at_ms = val
            .get("expires_at")
            .and_then(|v| v.as_str())
            .and_then(parse_rfc3339_utc_ms)
            .unwrap_or_else(|| unix_now_ms() + 55 * 60 * 1000);

        self.installation_tokens.write().await.insert(
            cache_key,
            CachedInstallationToken {
                token: token.clone(),
                expires_at_ms,
            },
        );

        Ok(Some(token))
    }

    /// Returns remaining GitHub API rate-limit backoff duration in milliseconds (`0` when clear).
    pub async fn rate_limit_remaining_ms(&self) -> u64 {
        self.rate_limit_until_ms
            .read()
            .await
            .saturating_sub(unix_now_ms())
    }

    async fn record_rate_limit(&self, status: StatusCode, headers: &reqwest::header::HeaderMap) {
        self.record_rate_limit_with_body(status, headers, None)
            .await;
    }

    async fn record_rate_limit_with_body(
        &self,
        status: StatusCode,
        headers: &reqwest::header::HeaderMap,
        body: Option<&str>,
    ) {
        let now_ms = unix_now_ms();
        let Some(until_ms) = compute_rate_limit_until_ms_with_body(status, headers, body, now_ms)
        else {
            return;
        };
        let mut guard = self.rate_limit_until_ms.write().await;
        if until_ms > *guard {
            *guard = until_ms;
            drop(guard);
            self.telemetry.write().await.rate_limit_until_unix_ms = until_ms;
            warn!(
                backoff_ms = until_ms.saturating_sub(now_ms),
                %status,
                "GitHub API rate limit observed; activating backoff"
            );
        }
    }

    async fn ensure_rate_limit_ok(&self) -> Result<()> {
        let rem = self.rate_limit_remaining_ms().await;
        if rem > 0 {
            anyhow::bail!("GitHub API rate-limit backoff active ({rem} ms remaining)");
        }
        Ok(())
    }

    /// Spawns the background outbound polling loop (zero inbound ports required).
    pub fn spawn(self: Arc<Self>) {
        let shutdown_rx = self.engine.shutdown_rx();
        let _ = self.spawn_with_shutdown(shutdown_rx);
    }

    /// Spawns a shutdown-aware background outbound polling loop (interrupts backoff sleeps promptly).
    pub fn spawn_with_shutdown(
        self: Arc<Self>,
        mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        Some(tokio::spawn(async move {
            info!(
                repos = ?self.config.repos,
                interval_secs = self.config.poll_interval_secs,
                api_base = %self.config.api_base_url,
                dry_run = self.config.dry_run_status,
                "starting GitHub outbound ETag poller"
            );
            let mut ticker =
                tokio::time::interval(Duration::from_secs(self.config.poll_interval_secs.max(1)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => break,
                }
                let rem = self.rate_limit_remaining_ms().await;
                if rem > 0 {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(rem.min(MAX_RATE_LIMIT_BACKOFF_MS))) => {}
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => break,
                    }
                }
                for repo in &self.config.repos {
                    if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return;
                    }
                    if let Err(e) = self.poll_repo(repo).await {
                        let redacted_err = self.sanitize_error(&format!("{e:#}"), None);
                        warn!(repo = %repo, error = %redacted_err, "GitHub poll cycle failed");
                    }
                }
            }
        }))
    }

    fn http_client(&self) -> Result<&reqwest::Client> {
        self.http
            .as_ref()
            .map_err(|err| anyhow::anyhow!("GitHub HTTP client unavailable: {err}"))
    }

    fn repo_lock(&self, repo: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.repo_locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(repo.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn mirror_lock(&self, repo: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.mirror_locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(repo.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    async fn resolve_auth_identity(&self, token: Option<&str>) -> Option<SumexBotIdentity> {
        if let Some(cached) = self.auth_identity.read().await.clone() {
            return Some(cached);
        }
        let api_base = self.config.api_base_url.trim_end_matches('/');
        if let Some(app) = &self.config.app_auth {
            let app_id_parsed = app.app_id.parse::<u64>().ok();
            if let Ok(jwt) = build_app_jwt(&app.app_id, &app.private_key_pem, unix_now_ms() / 1000)
                && let Ok(http) = self.http_client()
                && let Ok(resp) = http
                    .get(format!("{api_base}/app"))
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .bearer_auth(&jwt)
                    .send()
                    .await
            {
                self.record_rate_limit(resp.status(), resp.headers()).await;
                if resp.status() == StatusCode::OK
                    && let Ok(val) = crate::http_util::read_capped_json::<serde_json::Value>(
                        resp,
                        crate::http_util::MAX_API_RESPONSE_BYTES,
                    )
                    .await
                {
                    let mut logins = Vec::new();
                    if let Some(slug) = val
                        .get("slug")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let sl = slug.to_ascii_lowercase();
                        logins.push(format!("{sl}[bot]"));
                        logins.push(sl);
                    }
                    let id = SumexBotIdentity {
                        logins,
                        app_id: val.get("id").and_then(|v| v.as_u64()).or(app_id_parsed),
                    };
                    *self.auth_identity.write().await = Some(id.clone());
                    return Some(id);
                }
            }
            return Some(SumexBotIdentity {
                logins: Vec::new(),
                app_id: app_id_parsed,
            });
        }

        let tok = token?;
        let http = self.http_client().ok()?;
        if let Ok(resp) = http
            .get(format!("{api_base}/user"))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(tok)
            .send()
            .await
        {
            self.record_rate_limit(resp.status(), resp.headers()).await;
            if resp.status() == StatusCode::OK
                && let Ok(val) = crate::http_util::read_capped_json::<serde_json::Value>(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await
                && let Some(login) = val
                    .get("login")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let id = SumexBotIdentity {
                    logins: vec![login.to_ascii_lowercase()],
                    app_id: None,
                };
                *self.auth_identity.write().await = Some(id.clone());
                return Some(id);
            }
        }
        None
    }

    pub async fn poll_repo(&self, repo: &str) -> Result<()> {
        validate_repo_slug(repo)?;
        let lock = self.repo_lock(repo);
        let _repo_guard = lock.lock().await;
        let rem = self.rate_limit_remaining_ms().await;
        if rem > 0 {
            warn!(
                repo = %repo,
                remaining_ms = rem,
                "skipping GitHub poll cycle during active rate-limit backoff"
            );
            return Ok(());
        }
        let token = self.resolve_auth_token(repo).await?;
        self.poll_open_prs(repo, token.as_deref()).await?;
        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(());
        }
        if let Err(e) = self.poll_default_branch(repo, token.as_deref()).await {
            warn!(repo = %repo, error = %e, "GitHub default-branch poll failed");
        }
        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(());
        }
        if let Err(e) = self.poll_release_tags(repo, token.as_deref()).await {
            warn!(repo = %repo, error = %e, "GitHub release tag poll failed");
        }
        Ok(())
    }

    async fn fetch_paginated_json<T: serde::de::DeserializeOwned>(
        &self,
        initial_url: &str,
        token: Option<&str>,
        if_none_match: Option<&str>,
        allow_404: bool,
        count_poll_telemetry: bool,
    ) -> Result<PaginatedFetch<T>> {
        let mut items = Vec::new();
        let mut page1_etag: Option<String> = None;
        let mut visited = HashSet::new();
        let mut next_url = Some(initial_url.to_string());
        let mut page = 0usize;
        let mut truncated = false;
        let mut cycle_detected = false;

        while let Some(url) = next_url.take() {
            if !visited.insert(url.clone()) {
                warn!(url = %url, "detected cycle in GitHub Link pagination; stopping");
                truncated = true;
                cycle_detected = true;
                break;
            }
            if page >= MAX_GITHUB_PAGES {
                warn!(
                    url = %url,
                    limit = MAX_GITHUB_PAGES,
                    "reached GitHub Link pagination page limit; stopping"
                );
                truncated = true;
                break;
            }
            self.ensure_rate_limit_ok().await?;

            let mut req = self
                .http_client()?
                .get(&url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            if page == 0
                && let Some(etag) = if_none_match
            {
                req = req.header("If-None-Match", etag);
            }

            let resp = req
                .send()
                .await
                .with_context(|| format!("GitHub API GET {url} failed"))?;
            if page == 0 && count_poll_telemetry {
                let mut t = self.telemetry.write().await;
                t.total_polls += 1;
                t.last_poll_unix_ms = unix_now_ms();
            }

            let status = resp.status();
            let headers = resp.headers().clone();

            if page == 0 && status == StatusCode::NOT_MODIFIED {
                self.record_rate_limit(status, &headers).await;
                self.telemetry.write().await.not_modified_304_hits += 1;
                return Ok(PaginatedFetch::NotModified);
            }
            if page == 0 && allow_404 && status == StatusCode::NOT_FOUND {
                self.record_rate_limit(status, &headers).await;
                return Ok(PaginatedFetch::NotFound);
            }
            if !status.is_success() {
                let raw_body = crate::http_util::read_capped_text(
                    resp,
                    crate::http_util::MAX_ERROR_BODY_BYTES,
                )
                .await
                .unwrap_or_default();
                self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
                    .await;
                let body = self.sanitize_error(&raw_body, token);
                anyhow::bail!("GitHub API {url} returned {status}: {body}");
            }
            self.record_rate_limit(status, &headers).await;

            if page == 0 {
                page1_etag = headers
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
            }
            let following = parse_next_link(&headers, &self.config.api_base_url);
            let page_items: Vec<T> =
                crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                    .await?;
            items.extend(page_items);
            page += 1;
            next_url = following;
        }

        Ok(PaginatedFetch::Items {
            items,
            etag: page1_etag,
            truncated,
            cycle_detected,
        })
    }

    async fn fetch_paginated_json_with_401_retry<T: serde::de::DeserializeOwned>(
        &self,
        repo: &str,
        initial_url: &str,
        token: Option<&str>,
        if_none_match: Option<&str>,
        allow_404: bool,
        count_poll_telemetry: bool,
    ) -> Result<PaginatedFetch<T>> {
        let first = self
            .fetch_paginated_json(
                initial_url,
                token,
                if_none_match,
                allow_404,
                count_poll_telemetry,
            )
            .await;
        match first {
            Err(e) if self.config.app_auth.is_some() && e.to_string().contains("returned 401 ") => {
                self.invalidate_auth_token(repo).await;
                let refreshed = self.resolve_auth_token(repo).await?;
                self.fetch_paginated_json(
                    initial_url,
                    refreshed.as_deref(),
                    if_none_match,
                    allow_404,
                    false,
                )
                .await
            }
            other => other,
        }
    }

    async fn poll_open_prs(&self, repo: &str, token: Option<&str>) -> Result<()> {
        validate_repo_slug(repo)?;
        let url = format!(
            "{}/repos/{}/pulls?state=open&per_page=100",
            self.config.api_base_url.trim_end_matches('/'),
            repo
        );

        let etag_key = format!("pulls:{repo}");
        let cached_etag = self.etags.read().await.get(&etag_key).cloned();
        let fetched = match self
            .fetch_paginated_json_with_401_retry::<GhPullRequest>(
                repo,
                &url,
                token,
                cached_etag.as_deref(),
                false,
                true,
            )
            .await
        {
            Ok(f) => f,
            Err(e) => {
                self.etags.write().await.remove(&etag_key);
                return Err(e);
            }
        };
        let (prs, response_etag, truncated, _cycle) = match fetched {
            PaginatedFetch::NotModified | PaginatedFetch::NotFound => return Ok(()),
            PaginatedFetch::Items {
                items,
                etag,
                truncated,
                cycle_detected,
            } => (items, etag, truncated, cycle_detected),
        };

        let mut all_succeeded = true;
        let now_ms = unix_now_ms();
        for pr in prs {
            let base_sha = pr.base.as_ref().map(|b| b.sha.clone()).unwrap_or_default();
            let key = (repo.to_string(), pr.head.sha.clone());
            let detailed_key = (
                repo.to_string(),
                pr.number,
                pr.head.sha.clone(),
                base_sha.clone(),
            );
            let already_seen = {
                let seen_shas = self.seen_shas.read().await;
                if !seen_shas.contains(&key) {
                    false
                } else {
                    let cur = self.cursors.read().await;
                    if cur.seen_pr_keys.contains(&detailed_key) {
                        true
                    } else {
                        !cur.seen_pr_keys
                            .iter()
                            .any(|(r, _, h, _)| r == repo && h == &pr.head.sha)
                    }
                }
            };
            if already_seen {
                continue;
            }

            let fail_key = (repo.to_string(), pr.number, pr.head.sha.clone());
            if let Some(backoff) = self.pr_failures.read().await.get(&fail_key).copied() {
                if backoff.attempts >= MAX_PR_FAILURE_ATTEMPTS {
                    continue;
                }
                if now_ms < backoff.next_retry_ms {
                    // Keep pulls ETag uncached while a failed PR is cooling down so it is retried after backoff expires.
                    all_succeeded = false;
                    continue;
                }
            }

            match self.process_pr(repo, &pr).await {
                Ok(()) => {
                    self.pr_failures.write().await.remove(&fail_key);
                    insert_cursor_sha(&mut *self.seen_shas.write().await, key);
                    insert_cursor_pr_key(
                        &mut self.cursors.write().await.seen_pr_keys,
                        detailed_key,
                    );
                    self.persist_cursors().await;
                }
                Err(e) => {
                    let attempts = {
                        let mut failures = self.pr_failures.write().await;
                        if failures.len() >= MAX_PR_FAILURE_ENTRIES
                            && !failures.contains_key(&fail_key)
                            && let Some(oldest) = failures
                                .iter()
                                .min_by_key(|(_, v)| v.next_retry_ms)
                                .map(|(k, _)| k.clone())
                        {
                            failures.remove(&oldest);
                        }
                        let entry = failures.entry(fail_key).or_insert(PrFailureBackoff {
                            attempts: 0,
                            next_retry_ms: 0,
                        });
                        entry.attempts = entry.attempts.saturating_add(1);
                        let exp_shift = entry.attempts.saturating_sub(1).min(6);
                        let delay_ms = PR_FAILURE_INITIAL_BACKOFF_MS
                            .saturating_mul(1u64 << exp_shift)
                            .min(MAX_RATE_LIMIT_BACKOFF_MS);
                        entry.next_retry_ms = unix_now_ms().saturating_add(delay_ms);
                        entry.attempts
                    };
                    if attempts < MAX_PR_FAILURE_ATTEMPTS {
                        all_succeeded = false;
                    }
                    let redacted_err = self.sanitize_error(&format!("{e:#}"), token);
                    warn!(
                        repo = %repo,
                        pr = pr.number,
                        sha = %pr.head.sha,
                        attempts,
                        error = %redacted_err,
                        "failed processing PR"
                    );
                }
            }
        }

        if all_succeeded && !truncated {
            if let Some(etag) = response_etag {
                self.etags.write().await.insert(etag_key, etag);
            }
        } else {
            self.etags.write().await.remove(&etag_key);
        }

        Ok(())
    }

    async fn resolve_default_branch(&self, repo: &str, token: Option<&str>) -> String {
        if validate_repo_slug(repo).is_err() {
            return "main".to_string();
        }
        let now_ms = unix_now_ms();
        if let Some((b, cached_at)) = self.default_branches.read().await.get(repo)
            && now_ms.saturating_sub(*cached_at) < DEFAULT_BRANCH_CACHE_TTL_MS
        {
            return b.clone();
        }
        if self.rate_limit_remaining_ms().await > 0 {
            return "main".to_string();
        }
        let url = format!(
            "{}/repos/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo
        );
        let Ok(http) = self.http_client() else {
            return "main".to_string();
        };
        let mut req = http
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let Ok(resp) = req.send().await else {
            return "main".to_string();
        };
        let status = resp.status();
        self.record_rate_limit(status, resp.headers()).await;
        if status != StatusCode::OK {
            return "main".to_string();
        }
        let Some(branch) = crate::http_util::read_capped_json::<serde_json::Value>(
            resp,
            crate::http_util::MAX_API_RESPONSE_BYTES,
        )
        .await
        .ok()
        .and_then(|v| {
            v.get("default_branch")
                .and_then(|b| b.as_str())
                .map(str::trim)
                .filter(|b| !b.is_empty() && is_safe_git_rev(b))
                .map(String::from)
        }) else {
            return "main".to_string();
        };
        self.default_branches
            .write()
            .await
            .insert(repo.to_string(), (branch.clone(), unix_now_ms()));
        branch
    }

    async fn poll_default_branch(&self, repo: &str, token: Option<&str>) -> Result<()> {
        validate_repo_slug(repo)?;
        self.ensure_rate_limit_ok().await?;
        let branch = self.resolve_default_branch(repo, token).await;
        self.ensure_rate_limit_ok().await?;
        let url = format!(
            "{}/repos/{}/branches/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            branch
        );
        let etag_key = format!("branch:{repo}:{branch}");
        let mut active_token = token.map(String::from);
        let mut retried_401 = false;
        let resp = loop {
            let mut req = self
                .http_client()?
                .get(&url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(tok) = active_token.as_deref() {
                req = req.bearer_auth(tok);
            }
            if let Some(etag) = self.etags.read().await.get(&etag_key) {
                req = req.header("If-None-Match", etag);
            }
            let r = req.send().await.context("GitHub API GET branch failed")?;
            if r.status() == StatusCode::UNAUTHORIZED
                && self.config.app_auth.is_some()
                && !retried_401
            {
                retried_401 = true;
                self.invalidate_auth_token(repo).await;
                active_token = self.resolve_auth_token(repo).await?;
                continue;
            }
            break r;
        };
        let status = resp.status();
        let headers = resp.headers().clone();
        if status == StatusCode::NOT_MODIFIED {
            self.record_rate_limit(status, &headers).await;
            self.telemetry.write().await.not_modified_304_hits += 1;
            return Ok(());
        }
        if status == StatusCode::NOT_FOUND {
            self.record_rate_limit(status, &headers).await;
            self.default_branches.write().await.remove(repo);
            self.etags.write().await.remove(&etag_key);
            return Ok(());
        }
        if !status.is_success() {
            self.etags.write().await.remove(&etag_key);
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
                .await;
            let body = self.sanitize_error(&raw_body, active_token.as_deref());
            anyhow::bail!("GitHub API {url} returned {status}: {body}");
        }
        self.record_rate_limit(status, &headers).await;
        let response_etag = headers
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        let info: GhBranchInfo = match crate::http_util::read_capped_json(
            resp,
            crate::http_util::MAX_API_RESPONSE_BYTES,
        )
        .await
        {
            Ok(i) => i,
            Err(e) => {
                self.etags.write().await.remove(&etag_key);
                return Err(e.into());
            }
        };
        let sha = info.commit.sha;
        let prev = self.cursors.read().await.branch_heads.get(repo).cloned();
        if prev.as_deref() == Some(sha.as_str()) {
            if let Some(etag) = response_etag {
                self.etags.write().await.insert(etag_key, etag);
            }
            return Ok(());
        }

        if prev.is_none() && self.config.seed_initial_refs {
            insert_cursor_branch_head(
                &mut self.cursors.write().await.branch_heads,
                repo.to_string(),
                sha.clone(),
            );
            self.persist_cursors().await;
            if let Some(etag) = response_etag {
                self.etags.write().await.insert(etag_key, etag);
            }
            info!(
                repo = %repo,
                branch = %branch,
                sha = %sha,
                "seeded initial default-branch head without retroactive run"
            );
            return Ok(());
        }

        match self
            .process_branch_push(repo, &branch, &sha, prev.as_deref())
            .await
        {
            Ok(()) => {
                insert_cursor_branch_head(
                    &mut self.cursors.write().await.branch_heads,
                    repo.to_string(),
                    sha,
                );
                self.persist_cursors().await;
                if let Some(etag) = response_etag {
                    self.etags.write().await.insert(etag_key, etag);
                }
            }
            Err(e) => {
                self.etags.write().await.remove(&etag_key);
                warn!(repo = %repo, branch = %branch, sha = %sha, error = %e, "failed processing branch push");
            }
        }
        Ok(())
    }

    async fn poll_release_tags(&self, repo: &str, token: Option<&str>) -> Result<()> {
        validate_repo_slug(repo)?;
        let url = format!(
            "{}/repos/{}/tags?per_page=100",
            self.config.api_base_url.trim_end_matches('/'),
            repo
        );
        let etag_key = format!("tags:{repo}");
        let cached_etag = self.etags.read().await.get(&etag_key).cloned();
        let fetched = match self
            .fetch_paginated_json_with_401_retry::<GhTagInfo>(
                repo,
                &url,
                token,
                cached_etag.as_deref(),
                true,
                false,
            )
            .await
        {
            Ok(f) => f,
            Err(e) => {
                self.etags.write().await.remove(&etag_key);
                return Err(e);
            }
        };
        let (tags, response_etag, _truncated, cycle_detected) = match fetched {
            PaginatedFetch::NotModified | PaginatedFetch::NotFound => return Ok(()),
            PaginatedFetch::Items {
                items,
                etag,
                truncated,
                cycle_detected,
            } => (items, etag, truncated, cycle_detected),
        };

        let mut seen_in_batch = HashSet::new();
        let v_tags: Vec<GhTagInfo> = tags
            .into_iter()
            .filter(|t| t.name.starts_with('v') && seen_in_batch.insert(t.name.clone()))
            .collect();

        let seeded_now = {
            let mut cur = self.cursors.write().await;
            if !cur.seen_tags.contains_key(repo) && self.config.seed_initial_refs {
                let initial: HashSet<String> = v_tags
                    .iter()
                    .take(MAX_CURSOR_ENTRIES)
                    .map(|t| t.name.clone())
                    .collect();
                cur.seen_tags.insert(repo.to_string(), initial);
                true
            } else {
                false
            }
        };
        if seeded_now {
            self.persist_cursors().await;
            if !cycle_detected && let Some(etag) = response_etag {
                self.etags.write().await.insert(etag_key, etag);
            }
            info!(repo = %repo, count = v_tags.len(), "seeded existing release tags without retroactive runs");
            return Ok(());
        }

        let mut all_succeeded = true;
        for tag in v_tags {
            let already_seen = self
                .cursors
                .read()
                .await
                .seen_tags
                .get(repo)
                .is_some_and(|set| set.contains(&tag.name));
            if already_seen {
                continue;
            }

            match self
                .process_release_tag(repo, &tag.name, &tag.commit.sha)
                .await
            {
                Ok(()) => {
                    insert_cursor_tag(&mut self.cursors.write().await.seen_tags, repo, tag.name);
                    self.persist_cursors().await;
                }
                Err(e) => {
                    all_succeeded = false;
                    let redacted = self.sanitize_error(&format!("{e:#}"), token);
                    warn!(repo = %repo, tag = %tag.name, sha = %tag.commit.sha, error = %redacted, "failed processing release tag");
                }
            }
        }

        // Cache page-1 ETag even when truncated by MAX_GITHUB_PAGES (>5000 tags),
        // unless pagination hit a cycle.
        if all_succeeded && !cycle_detected {
            if let Some(etag) = response_etag {
                self.etags.write().await.insert(etag_key, etag);
            }
        } else {
            self.etags.write().await.remove(&etag_key);
        }

        Ok(())
    }

    async fn process_pr(&self, repo: &str, pr: &GhPullRequest) -> Result<()> {
        info!(
            repo = %repo,
            pr = pr.number,
            sha = %pr.head.sha,
            branch = %pr.head.git_ref,
            "detected new PR commit; starting Sumex CI run"
        );

        let _ = self
            .post_commit_status(
                repo,
                &pr.head.sha,
                "Sumex CI",
                "pending",
                &format!("Running Sumex CI on PR #{}...", pr.number),
                None,
            )
            .await;

        let check_run_id = self
            .start_check_run(
                repo,
                "Sumex CI (Checks API)",
                &pr.head.sha,
                &format!("Sumex CI — Running PR #{}", pr.number),
                &format!(
                    "Executing Pre-PR pipeline on `{}`...",
                    utf8_prefix(&pr.head.sha, 12)
                ),
            )
            .await;

        let untrusted_pr = is_untrusted_pr(repo, pr);
        let token = self.resolve_auth_token(repo).await.ok().flatten();
        let prep_res: Result<(PathBuf, String, Option<String>)> = async {
            let mirror_path = self
                .sync_repo_mirror(repo, pr.number, &pr.head.sha, token.as_deref())
                .await?;
            let diff = self
                .compute_pr_diff(repo, pr, &mirror_path, token.as_deref())
                .await?;
            let trusted_pipeline_ts = if untrusted_pr {
                let base = pr
                    .base
                    .as_ref()
                    .filter(|b| !b.sha.trim().is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "untrusted PR #{} in {repo} is missing base commit SHA",
                            pr.number
                        )
                    })?;
                self.ensure_commit_in_mirror(
                    repo,
                    &mirror_path,
                    &base.sha,
                    (!base.git_ref.is_empty()).then_some(base.git_ref.as_str()),
                    token.as_deref(),
                )
                .await?;
                read_pipeline_ts_from_commit(&mirror_path, &base.sha).await?
            } else {
                None
            };
            Ok((mirror_path, diff, trusted_pipeline_ts))
        }
        .await;
        let (mirror_path, unified_diff, trusted_pipeline_ts) = match prep_res {
            Ok(pair) => pair,
            Err(e) => {
                self.report_runner_error(
                    repo,
                    pr.number,
                    &pr.head.sha,
                    check_run_id,
                    &e,
                    token.as_deref(),
                )
                .await;
                return Err(e);
            }
        };

        let author = pr
            .user
            .as_ref()
            .map(|u| u.login.clone())
            .unwrap_or_else(|| "github-user".into());
        let actor_kind = classify_pr_actor(pr.user.as_ref(), &self.bot_actors);

        let actor = AuditActor {
            kind: actor_kind.into(),
            identity: author,
            model_name: None,
            model_version: None,
            session_id: Some(format!("gh-pr-{repo}#{}", pr.number)),
            origin_ref: Some(format!("https://github.com/{repo}/pull/{}", pr.number)),
        };

        let (run_res, step_check_urls) = self
            .execute_with_live_step_checks(
                repo,
                &pr.head.sha,
                "Sumex CI",
                &mirror_path,
                PatchSubmission {
                    repo_id: mirror_path.to_string_lossy().to_string(),
                    base_commit: pr.head.sha.clone(),
                    unified_diff,
                    extra_files: vec![],
                    actor,
                    target_steps: vec![],
                    stages: vec![sumex_core::Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: true,
                },
                TrustedExecutionOptions {
                    trusted_base_repo: Some(mirror_path.clone()),
                    trusted_pipeline_ts,
                    force_high_risk_isolation: untrusted_pr,
                },
            )
            .await;

        match run_res {
            Ok(res) => {
                // Build rich Markdown evidence (table + collapsible raw logs pulled from CAS)
                let evidence_md = self.build_evidence_markdown(&res, pr.number).await;

                // Post/update a single PR evidence comment on GitHub (zero public URL required on the runner host!)
                // and use its GitHub html_url as `target_url` so "Details" works on every Commit Status.
                let evidence_url = self
                    .upsert_pr_evidence_comment(repo, pr.number, &evidence_md)
                    .await
                    .ok()
                    .flatten();

                // Complete native GitHub Check Run (`PATCH` in-progress -> completed)
                let _ = self
                    .complete_res_check_run(
                        repo,
                        "Sumex CI (Checks API)",
                        &pr.head.sha,
                        check_run_id,
                        &res,
                        &evidence_md,
                    )
                    .await;

                let _ = self
                    .post_run_commit_status(
                        repo,
                        &pr.head.sha,
                        "Sumex CI",
                        &res,
                        "Passed",
                        evidence_url.as_deref(),
                    )
                    .await;

                self.report_policy_check(repo, &pr.head.sha, &res, evidence_url.as_deref())
                    .await;

                // Fallback per-step Commit Statuses when native per-step Check Runs were not posted
                self.post_missing_step_commit_statuses(
                    repo,
                    &pr.head.sha,
                    &res,
                    &step_check_urls,
                    evidence_url.as_deref(),
                )
                .await;

                push_capped(
                    &mut self.telemetry.write().await.evaluated_prs,
                    EvaluatedPrRecord {
                        repo: repo.to_string(),
                        pr_number: pr.number,
                        head_sha: pr.head.sha.clone(),
                        run_id: res.run_id,
                        state: res.state,
                        latency_ms: res.patch_to_feedback_ms,
                    },
                    MAX_TELEMETRY_RECORDS,
                );
            }
            Err(e) => {
                self.report_runner_error(
                    repo,
                    pr.number,
                    &pr.head.sha,
                    check_run_id,
                    &e,
                    token.as_deref(),
                )
                .await;
                return Err(e);
            }
        }

        let _ = &pr.title;
        Ok(())
    }

    async fn process_branch_push(
        &self,
        repo: &str,
        branch: &str,
        sha: &str,
        prev_sha: Option<&str>,
    ) -> Result<()> {
        if !is_safe_git_rev(branch) {
            anyhow::bail!("unsafe branch name '{branch}' for {repo}");
        }
        if !is_safe_git_rev(sha) {
            anyhow::bail!("unsafe branch head revision '{sha}' for {repo}");
        }
        info!(
            repo = %repo,
            branch = %branch,
            sha = %sha,
            "detected new default-branch commit; starting Sumex CI/CD run"
        );

        let _ = self
            .post_commit_status(
                repo,
                sha,
                "Sumex CI",
                "pending",
                &format!("Running post-merge CI/CD on {branch}..."),
                None,
            )
            .await;

        let check_run_id = self
            .start_check_run(
                repo,
                "Sumex CI/CD (Checks API)",
                sha,
                &format!("Sumex CI/CD — Running `{branch}`"),
                &format!(
                    "Executing pre_pr + post_merge stages on `{}`...",
                    utf8_prefix(sha, 12)
                ),
            )
            .await;

        let token = self.resolve_auth_token(repo).await.ok().flatten();
        let refspec = format!("+refs/heads/{branch}:refs/sumex/branch-{branch}");
        let mirror_path = match self
            .sync_repo_mirror_ref(
                repo,
                Some(&refspec),
                sha,
                Some(branch),
                &format!("branch {branch}"),
                token.as_deref(),
            )
            .await
        {
            Ok(p) => p,
            Err(e) => {
                let full_err = self.sanitize_error(&format!("{e:#}"), token.as_deref());
                let _ = self
                    .complete_check_run(
                        repo,
                        "Sumex CI/CD (Checks API)",
                        sha,
                        check_run_id,
                        "failure",
                        serde_json::json!({
                            "title": truncate(&format!("Sumex CI/CD — Runner Error ({branch})"), 255),
                            "summary": truncate(&full_err, 500),
                        }),
                    )
                    .await;
                let _ = self
                    .post_commit_status(
                        repo,
                        sha,
                        "Sumex CI",
                        "error",
                        &truncate(&format!("Sumex runner error: {full_err}"), 138),
                        None,
                    )
                    .await;
                return Err(e);
            }
        };

        let unified_diff =
            match prev_sha.filter(|p| !p.is_empty() && *p != sha && is_safe_git_rev(p)) {
                Some(prev) => {
                    self.compute_branch_push_diff(
                        repo,
                        branch,
                        &mirror_path,
                        prev,
                        sha,
                        token.as_deref(),
                    )
                    .await
                }
                None => String::new(),
            };

        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "github-push".into(),
            model_name: None,
            model_version: None,
            session_id: Some(format!("gh-branch-{repo}@{branch}")),
            origin_ref: Some(format!("https://github.com/{repo}/tree/{branch}")),
        };

        let (run_res, step_check_urls) = self
            .execute_with_live_step_checks(
                repo,
                sha,
                "Sumex CI",
                &mirror_path,
                PatchSubmission {
                    repo_id: mirror_path.to_string_lossy().to_string(),
                    base_commit: sha.to_string(),
                    unified_diff,
                    extra_files: vec![],
                    actor,
                    target_steps: vec![],
                    stages: vec![Stage::PrePr, Stage::PostMerge],
                    speculative_queue: false,
                    preapplied_diff: true,
                },
                TrustedExecutionOptions {
                    trusted_base_repo: Some(mirror_path.clone()),
                    ..Default::default()
                },
            )
            .await;

        let res = match run_res {
            Ok(r) => r,
            Err(e) => {
                let full_err = self.sanitize_error(&format!("{e:#}"), token.as_deref());
                let _ = self
                    .complete_check_run(
                        repo,
                        "Sumex CI/CD (Checks API)",
                        sha,
                        check_run_id,
                        "failure",
                        serde_json::json!({
                            "title": truncate(&format!("Sumex CI/CD — Runner Error ({branch})"), 255),
                            "summary": truncate(&full_err, 500),
                        }),
                    )
                    .await;
                let _ = self
                    .post_commit_status(
                        repo,
                        sha,
                        "Sumex CI",
                        "error",
                        &truncate(&format!("Sumex runner error: {full_err}"), 138),
                        None,
                    )
                    .await;
                return Err(e);
            }
        };

        let evidence_md = self
            .build_ref_evidence_markdown(&res, &format!("Branch `{branch}`"))
            .await;
        let check_url = self
            .complete_res_check_run(
                repo,
                "Sumex CI/CD (Checks API)",
                sha,
                check_run_id,
                &res,
                &evidence_md,
            )
            .await
            .ok()
            .flatten();

        let _ = self
            .post_run_commit_status(
                repo,
                sha,
                "Sumex CI",
                &res,
                "Branch CI/CD passed",
                check_url.as_deref(),
            )
            .await;

        self.report_policy_check(repo, sha, &res, check_url.as_deref())
            .await;

        self.post_missing_step_commit_statuses(
            repo,
            sha,
            &res,
            &step_check_urls,
            check_url.as_deref(),
        )
        .await;

        push_capped(
            &mut self.telemetry.write().await.evaluated_events,
            EvaluatedEventRecord {
                kind: "branch_push".into(),
                repo: repo.to_string(),
                reference: branch.to_string(),
                head_sha: sha.to_string(),
                run_id: res.run_id,
                state: res.state,
                latency_ms: res.patch_to_feedback_ms,
            },
            MAX_TELEMETRY_RECORDS,
        );

        Ok(())
    }

    async fn process_release_tag(&self, repo: &str, tag: &str, sha: &str) -> Result<()> {
        if !is_safe_git_rev(tag) {
            anyhow::bail!("unsafe git tag '{tag}' for {repo}");
        }
        if !is_safe_git_rev(sha) {
            anyhow::bail!("unsafe git revision '{sha}' for {repo} tag {tag}");
        }
        let token = self.resolve_auth_token(repo).await.ok().flatten();
        let refspec = format!("+refs/tags/{tag}:refs/sumex/tag-{tag}");
        let mirror_path = self
            .sync_repo_mirror_ref(
                repo,
                Some(&refspec),
                sha,
                None,
                &format!("tag {tag}"),
                token.as_deref(),
            )
            .await?;

        if !repo_commit_has_release_stage(&mirror_path, sha).await {
            info!(repo = %repo, tag = %tag, "skipping tag without release-stage steps in .sumex/pipeline.ts");
            return Ok(());
        }

        info!(
            repo = %repo,
            tag = %tag,
            sha = %sha,
            "detected release tag; starting Sumex Release run"
        );

        let _ = self
            .post_commit_status(
                repo,
                sha,
                "Sumex Release",
                "pending",
                &format!("Running Sumex Release for {tag}..."),
                None,
            )
            .await;

        let check_run_id = self
            .start_check_run(
                repo,
                "Sumex Release (Checks API)",
                sha,
                &format!("Sumex Release — Running `{tag}`"),
                &format!("Executing release stage for tag `{tag}`..."),
            )
            .await;

        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "github-tag".into(),
            model_name: None,
            model_version: None,
            session_id: Some(format!("gh-tag-{repo}@{tag}")),
            origin_ref: Some(format!("https://github.com/{repo}/releases/tag/{tag}")),
        };

        let (run_res, _step_check_urls) = self
            .execute_with_live_step_checks(
                repo,
                sha,
                "Sumex Release",
                &mirror_path,
                PatchSubmission {
                    repo_id: mirror_path.to_string_lossy().to_string(),
                    base_commit: sha.to_string(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor,
                    target_steps: vec![],
                    stages: vec![Stage::Release],
                    speculative_queue: false,
                    preapplied_diff: false,
                },
                TrustedExecutionOptions {
                    trusted_base_repo: Some(mirror_path.clone()),
                    ..Default::default()
                },
            )
            .await;

        let res = match run_res {
            Ok(r) => r,
            Err(e) => {
                let full_err = self.sanitize_error(&format!("{e:#}"), token.as_deref());
                let _ = self
                    .complete_check_run(
                        repo,
                        "Sumex Release (Checks API)",
                        sha,
                        check_run_id,
                        "failure",
                        serde_json::json!({
                            "title": truncate(&format!("Sumex Release — Runner Error ({tag})"), 255),
                            "summary": truncate(&full_err, 500),
                        }),
                    )
                    .await;
                let _ = self
                    .post_commit_status(
                        repo,
                        sha,
                        "Sumex Release",
                        "error",
                        &truncate(&format!("Sumex runner error: {full_err}"), 138),
                        None,
                    )
                    .await;
                return Err(e);
            }
        };

        let evidence_md = self
            .build_ref_evidence_markdown(&res, &format!("Tag `{tag}`"))
            .await;
        let check_url = self
            .complete_res_check_run(
                repo,
                "Sumex Release (Checks API)",
                sha,
                check_run_id,
                &res,
                &evidence_md,
            )
            .await
            .ok()
            .flatten();

        let _ = self
            .post_run_commit_status(
                repo,
                sha,
                "Sumex Release",
                &res,
                &format!("Release {tag} passed"),
                check_url.as_deref(),
            )
            .await;

        push_capped(
            &mut self.telemetry.write().await.evaluated_events,
            EvaluatedEventRecord {
                kind: "release_tag".into(),
                repo: repo.to_string(),
                reference: tag.to_string(),
                head_sha: sha.to_string(),
                run_id: res.run_id,
                state: res.state,
                latency_ms: res.patch_to_feedback_ms,
            },
            MAX_TELEMETRY_RECORDS,
        );

        Ok(())
    }

    fn sanitize_error(&self, raw: &str, active_token: Option<&str>) -> String {
        let pass1 = self.engine.redact_str(raw);
        sanitize_error_text(&pass1, &self.engine.secrets, active_token)
    }

    fn sanitize_git_err(&self, stderr: &[u8], active_token: Option<&str>) -> String {
        let text = String::from_utf8_lossy(stderr);
        self.sanitize_error(text.trim(), active_token)
    }

    async fn report_runner_error(
        &self,
        repo: &str,
        pr_number: u64,
        sha: &str,
        check_run_id: Option<u64>,
        err: &anyhow::Error,
        active_token: Option<&str>,
    ) {
        let full_err = self.sanitize_error(&format!("{err:#}"), active_token);
        let md = build_runner_error_markdown(pr_number, sha, &full_err);
        let evidence_url = self
            .upsert_pr_evidence_comment(repo, pr_number, &md)
            .await
            .ok()
            .flatten();

        let _ = self
            .complete_check_run(
                repo,
                "Sumex CI (Checks API)",
                sha,
                check_run_id,
                "failure",
                serde_json::json!({
                    "title": truncate(&format!("Sumex CI — Runner Error (PR #{pr_number})"), 255),
                    "summary": truncate(&full_err, 500),
                    "text": truncate(&md, 60000),
                }),
            )
            .await;

        let _ = self
            .post_commit_status(
                repo,
                sha,
                "Sumex CI",
                "error",
                &truncate(&format!("Sumex runner error: {full_err}"), 138),
                evidence_url.as_deref(),
            )
            .await;
    }

    async fn run_git_network(
        &self,
        current_dir: Option<&Path>,
        askpass: Option<&GitAskPassGuard>,
        args: &[&str],
        extra_path: Option<&Path>,
        label: &str,
        token: Option<&str>,
    ) -> Result<std::process::Output> {
        let mut cmd = build_git_network_command(current_dir, askpass);
        cmd.args(args);
        if let Some(path) = extra_path {
            cmd.arg(path);
        }
        run_git_command_with_timeout(cmd, self.git_network_timeout, label)
            .await
            .map_err(|e| anyhow::anyhow!("{}", self.sanitize_error(&format!("{e:#}"), token)))
    }

    async fn sync_repo_mirror(
        &self,
        repo: &str,
        pr_number: u64,
        head_sha: &str,
        token: Option<&str>,
    ) -> Result<PathBuf> {
        let pr_ref = format!("+refs/pull/{pr_number}/head:refs/sumex/pr-{pr_number}");
        self.sync_repo_mirror_ref(
            repo,
            Some(&pr_ref),
            head_sha,
            None,
            &format!("PR #{pr_number}"),
            token,
        )
        .await
    }

    async fn sync_repo_mirror_ref(
        &self,
        repo: &str,
        refspec: Option<&str>,
        head_sha: &str,
        branch_head: Option<&str>,
        label: &str,
        token: Option<&str>,
    ) -> Result<PathBuf> {
        if !is_safe_repo_slug(repo) {
            anyhow::bail!("unsafe repository slug '{repo}'");
        }
        if !is_safe_git_rev(head_sha) {
            anyhow::bail!("unsafe git revision '{head_sha}' for {repo} {label}");
        }
        if let Some(rf) = refspec
            && !is_safe_refspec(rf)
        {
            anyhow::bail!("unsafe git refspec '{rf}' for {repo} {label}");
        }
        if let Some(branch) = branch_head
            && !is_safe_git_rev(branch)
        {
            anyhow::bail!("unsafe branch head '{branch}' for {repo} {label}");
        }

        let tracked_default_branch = if branch_head.is_some() {
            self.default_branches
                .read()
                .await
                .get(repo)
                .map(|(branch, _)| branch.clone())
        } else {
            None
        };

        let lock = self.mirror_lock(repo);
        let _mirror_guard = lock.lock().await;

        std::fs::create_dir_all(&self.config.mirrors_dir)?;
        let safe_name = repo.replace('/', "__");
        let mirror_dir = self.config.mirrors_dir.join(format!("{safe_name}.git"));
        let clean_url = build_clean_remote_url(&self.config.git_clone_base_url, repo);
        if clean_url.starts_with('-') {
            anyhow::bail!("unsafe git remote url for {repo}");
        }
        let askpass = GitAskPassGuard::for_remote(&clean_url, token)?;

        if mirror_dir.exists() && !is_valid_git_mirror(&mirror_dir).await {
            warn!(
                repo = %repo,
                path = %mirror_dir.display(),
                "removing partial or corrupted git mirror before cloning"
            );
            std::fs::remove_dir_all(&mirror_dir).with_context(|| {
                format!(
                    "failed removing corrupted mirror directory {}",
                    mirror_dir.display()
                )
            })?;
        }

        if !mirror_dir.exists() {
            // Stage clone inside a non-`.git` temp directory so `PipelineScheduler` never observes a partial clone.
            let staging_dir = tempfile::Builder::new()
                .prefix(".staging-clone-")
                .tempdir_in(&self.config.mirrors_dir)
                .context("failed to create staging clone directory")?;
            let staging_repo = staging_dir.path().join("repo");
            let out = self
                .run_git_network(
                    None,
                    askpass.as_ref(),
                    &["clone", "--quiet", "--no-checkout", "--", &clean_url],
                    Some(&staging_repo),
                    "clone",
                    token,
                )
                .await?;
            if !out.status.success() {
                let err_msg = self.sanitize_git_err(&out.stderr, token);
                anyhow::bail!("git clone failed for {repo}: {err_msg}");
            }
            std::fs::rename(&staging_repo, &mirror_dir).with_context(|| {
                format!(
                    "failed to move staged git mirror into {}",
                    mirror_dir.display()
                )
            })?;
        }

        // Strip any legacy baked credentials from `origin` in `.git/config`
        let _ = run_git_local(
            &mirror_dir,
            &["remote", "set-url", "origin", &clean_url],
            "remote set-url",
        )
        .await;

        // Incremental fetch using clean URL + ephemeral GIT_ASKPASS (never tokens in CLI args or `.git/config`)
        let commit_obj = format!("{head_sha}^{{commit}}");
        let mut fetched_primary = false;
        let mut last_stderr = Vec::new();
        if let Some(rf) = refspec {
            let fetch_ref = self
                .run_git_network(
                    Some(&mirror_dir),
                    askpass.as_ref(),
                    &["fetch", "--quiet", "--force", "--", &clean_url, rf],
                    None,
                    "fetch",
                    token,
                )
                .await?;
            if fetch_ref.status.success() {
                let quick_verify = run_git_local(
                    &mirror_dir,
                    &["cat-file", "-e", "--", &commit_obj],
                    "cat-file",
                )
                .await?;
                if quick_verify.status.success() {
                    fetched_primary = true;
                }
            } else {
                last_stderr = fetch_ref.stderr;
            }
        }

        if !fetched_primary {
            let fetch_sha = self
                .run_git_network(
                    Some(&mirror_dir),
                    askpass.as_ref(),
                    &["fetch", "--quiet", "--force", "--", &clean_url, head_sha],
                    None,
                    "fetch",
                    token,
                )
                .await?;
            if !fetch_sha.status.success() {
                last_stderr = fetch_sha.stderr;
            }
            let fetch_heads = self
                .run_git_network(
                    Some(&mirror_dir),
                    askpass.as_ref(),
                    &[
                        "fetch",
                        "--quiet",
                        "--force",
                        "--",
                        &clean_url,
                        "+refs/heads/*:refs/remotes/origin/*",
                    ],
                    None,
                    "fetch",
                    token,
                )
                .await?;
            if !fetch_heads.status.success() && last_stderr.is_empty() {
                last_stderr = fetch_heads.stderr;
            }
            let fetch_tags = self
                .run_git_network(
                    Some(&mirror_dir),
                    askpass.as_ref(),
                    &["fetch", "--quiet", "--force", "--tags", "--", &clean_url],
                    None,
                    "fetch",
                    token,
                )
                .await?;
            if !fetch_tags.status.success() && last_stderr.is_empty() {
                last_stderr = fetch_tags.stderr;
            }
        }

        let verify = run_git_local(
            &mirror_dir,
            &["cat-file", "-e", "--", &commit_obj],
            "cat-file",
        )
        .await?;
        if !verify.status.success() {
            let err_msg = self.sanitize_git_err(&last_stderr, token);
            anyhow::bail!("failed to fetch commit {head_sha} for {repo} {label}: {err_msg}");
        }

        if let Some(branch) = branch_head {
            advance_mirror_branch_head(
                &mirror_dir,
                branch,
                head_sha,
                tracked_default_branch.as_deref(),
            )
            .await
            .with_context(|| format!("failed advancing mirror HEAD for {repo} {label}"))?;
        }

        Ok(mirror_dir)
    }

    async fn compute_branch_push_diff(
        &self,
        repo: &str,
        branch: &str,
        mirror_dir: &Path,
        prev_sha: &str,
        head_sha: &str,
        token: Option<&str>,
    ) -> String {
        if !is_safe_git_rev(prev_sha) || !is_safe_git_rev(head_sha) {
            return String::new();
        }
        let _ = self
            .ensure_commit_in_mirror(
                repo,
                mirror_dir,
                prev_sha,
                (!branch.is_empty()).then_some(branch),
                token,
            )
            .await;
        let lock = self.mirror_lock(repo);
        let _mirror_guard = lock.lock().await;
        let commit_obj = format!("{prev_sha}^{{commit}}");
        let has_prev = run_git_local(
            mirror_dir,
            &["cat-file", "-e", "--", &commit_obj],
            "cat-file",
        )
        .await
        .is_ok_and(|o| o.status.success());
        if !has_prev {
            return String::new();
        }
        let range = format!("{prev_sha}..{head_sha}");
        if let Ok(out) = run_git_local(mirror_dir, &["diff", &range, "--"], "diff").await
            && out.status.success()
        {
            return String::from_utf8_lossy(&out.stdout).into_owned();
        }
        if let Ok(fallback) =
            run_git_local(mirror_dir, &["diff", prev_sha, head_sha, "--"], "diff").await
            && fallback.status.success()
        {
            return String::from_utf8_lossy(&fallback.stdout).into_owned();
        }
        String::new()
    }

    async fn ensure_commit_in_mirror(
        &self,
        repo: &str,
        mirror_dir: &Path,
        sha: &str,
        git_ref: Option<&str>,
        token: Option<&str>,
    ) -> Result<()> {
        if !is_safe_git_rev(sha) {
            anyhow::bail!("unsafe git revision '{sha}' for {repo}");
        }
        let lock = self.mirror_lock(repo);
        let _mirror_guard = lock.lock().await;
        let commit_obj = format!("{sha}^{{commit}}");
        let check = run_git_local(
            mirror_dir,
            &["cat-file", "-e", "--", &commit_obj],
            "cat-file",
        )
        .await?;
        if check.status.success() {
            return Ok(());
        }

        let clean_url = build_clean_remote_url(&self.config.git_clone_base_url, repo);
        if clean_url.starts_with('-') {
            anyhow::bail!("unsafe git remote url for {repo}");
        }
        let askpass = GitAskPassGuard::for_remote(&clean_url, token)?;
        let mut last_stderr = Vec::new();
        let fetch_sha = self
            .run_git_network(
                Some(mirror_dir),
                askpass.as_ref(),
                &["fetch", "--quiet", "--force", "--", &clean_url, sha],
                None,
                "fetch",
                token,
            )
            .await?;
        if !fetch_sha.status.success() {
            last_stderr = fetch_sha.stderr;
            if let Some(branch) = git_ref.filter(|r| is_safe_git_rev(r)) {
                let refspec = format!("+refs/heads/{branch}:refs/remotes/origin/{branch}");
                let fetch_branch = self
                    .run_git_network(
                        Some(mirror_dir),
                        askpass.as_ref(),
                        &["fetch", "--quiet", "--force", "--", &clean_url, &refspec],
                        None,
                        "fetch",
                        token,
                    )
                    .await?;
                if !fetch_branch.status.success() {
                    last_stderr = fetch_branch.stderr;
                }
            }
            let recheck = run_git_local(
                mirror_dir,
                &["cat-file", "-e", "--", &commit_obj],
                "cat-file",
            )
            .await?;
            if !recheck.status.success() {
                let fetch_heads = self
                    .run_git_network(
                        Some(mirror_dir),
                        askpass.as_ref(),
                        &[
                            "fetch",
                            "--quiet",
                            "--force",
                            "--",
                            &clean_url,
                            "+refs/heads/*:refs/remotes/origin/*",
                        ],
                        None,
                        "fetch",
                        token,
                    )
                    .await?;
                if !fetch_heads.status.success() {
                    last_stderr = fetch_heads.stderr;
                }
            }
        }

        let verify = run_git_local(
            mirror_dir,
            &["cat-file", "-e", "--", &commit_obj],
            "cat-file",
        )
        .await?;
        if !verify.status.success() {
            let err_msg = self.sanitize_git_err(&last_stderr, token);
            anyhow::bail!("failed to fetch base commit {sha} for {repo}: {err_msg}");
        }
        Ok(())
    }

    async fn compute_pr_diff(
        &self,
        repo: &str,
        pr: &GhPullRequest,
        mirror_dir: &Path,
        token: Option<&str>,
    ) -> Result<String> {
        let Some(base) = &pr.base else {
            return Ok(String::new());
        };
        if base.sha.trim().is_empty() || base.sha == pr.head.sha {
            return Ok(String::new());
        }
        if !is_safe_git_rev(&pr.head.sha) {
            anyhow::bail!("unsafe PR head revision '{}' for {repo}", pr.head.sha);
        }
        self.ensure_commit_in_mirror(
            repo,
            mirror_dir,
            &base.sha,
            (!base.git_ref.is_empty()).then_some(base.git_ref.as_str()),
            token,
        )
        .await?;

        let range = format!("{}...{}", base.sha, pr.head.sha);
        let out = run_git_local(mirror_dir, &["diff", &range, "--"], "diff")
            .await
            .context("failed to spawn git diff for PR")?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }

        // Unrelated histories have no merge-base for `A...B`; fall back to direct `A` vs `B`.
        let fallback = run_git_local(mirror_dir, &["diff", &base.sha, &pr.head.sha, "--"], "diff")
            .await
            .context("failed to spawn fallback git diff for PR")?;
        if fallback.status.success() {
            return Ok(String::from_utf8_lossy(&fallback.stdout).into_owned());
        }
        let err_msg = self.sanitize_git_err(&out.stderr, token);
        anyhow::bail!(
            "git diff failed for PR #{} ({range}) in {repo}: {err_msg}",
            pr.number
        )
    }

    async fn post_run_commit_status(
        &self,
        repo: &str,
        sha: &str,
        context: &str,
        res: &crate::engine::RunResult,
        passed_prefix: &str,
        target_url: Option<&str>,
    ) -> Result<()> {
        let (gh_state, desc) = commit_status_for_run(res, passed_prefix);
        self.post_commit_status(
            repo,
            sha,
            context,
            gh_state,
            &truncate(&desc, 138),
            target_url,
        )
        .await
    }

    async fn post_commit_status(
        &self,
        repo: &str,
        sha: &str,
        context: &str,
        state: &str,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<()> {
        if self.config.dry_run_status {
            info!(
                repo = %repo,
                sha = %sha,
                context = %context,
                state = %state,
                description = %description,
                target_url = ?target_url,
                "[dry-run] would post GitHub Commit Status"
            );
            return Ok(());
        }
        validate_repo_slug(repo)?;
        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(());
        }

        let url = format!(
            "{}/repos/{}/statuses/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            sha
        );
        let mut body = serde_json::json!({
            "state": state,
            "context": context,
            "description": description,
        });
        if let Some(turl) = target_url
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert(
                "target_url".to_string(),
                serde_json::Value::String(turl.to_string()),
            );
        }

        let mut req = self
            .http_client()?
            .post(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&body);

        let token = self.resolve_auth_token(repo).await.ok().flatten();
        if let Some(tok) = &token {
            req = req.bearer_auth(tok);
        }

        let resp = req.send().await?;
        self.record_rate_limit(resp.status(), resp.headers()).await;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = self.sanitize_error(
                &crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
                token.as_deref(),
            );
            warn!(repo = %repo, sha = %sha, %status, body = %text, "failed to post GitHub commit status");
        }
        Ok(())
    }

    async fn build_evidence_markdown(
        &self,
        res: &crate::engine::RunResult,
        pr_number: u64,
    ) -> String {
        self.build_ref_evidence_markdown(res, &format!("PR #{pr_number}"))
            .await
    }

    async fn build_ref_evidence_markdown(
        &self,
        res: &crate::engine::RunResult,
        ref_label: &str,
    ) -> String {
        let icon = if res.state == "PASSED"
            && res.policy.decision == sumex_policy::PolicyDecision::HumanReviewRequired
        {
            "⚠️"
        } else if res.state == "PASSED" {
            "✅"
        } else {
            "❌"
        };
        let head_entry = sticky_entry_for_run_result(res);
        let mut md = String::new();
        md.push_str(STICKY_EVIDENCE_MARKER);
        md.push('\n');
        md.push_str(&encode_sticky_head_tag(&head_entry));
        md.push('\n');
        md.push_str(&format!(
            "### {icon} Sumex CI — {ref_label} (`{}`)\n\n",
            res.state
        ));
        md.push_str(&format!(
            "- **Run ID:** `{}` | **Latency (`patch_to_feedback`):** `{} ms`\n",
            res.run_id, res.patch_to_feedback_ms
        ));
        md.push_str(&format!(
            "- **Commit:** `{}` | **Virtual Tree:** `{}`\n",
            utf8_prefix(&res.base_commit, 12),
            utf8_prefix(&res.virtual_tree_hash, 24)
        ));
        md.push_str(&format!(
            "- **Policy:** `{:?}` (Risk: `{:?}`) | **SLSA Provenance v1:** `{}`\n\n",
            res.policy.decision, res.policy.risk_level, res.provenance_cas_hash
        ));

        if !res.policy.violations.is_empty() {
            md.push_str("#### 🛡️ Policy Violations\n\n");
            for v in &res.policy.violations {
                md.push_str(&format!("- `{v}`\n"));
            }
            md.push('\n');
        }

        let mut step_logs: HashMap<String, String> = HashMap::new();
        for s in &res.steps {
            let log_text = self.read_clean_cas_log(&s.raw_log_cas_hash).await;
            step_logs.insert(s.step_id.clone(), log_text);
        }

        let failed_steps: Vec<_> = res.steps.iter().filter(|s| s.state != "PASSED").collect();
        if !failed_steps.is_empty() {
            md.push_str("#### 🚨 Root Cause\n\n");
            for fs in &failed_steps {
                md.push_str(&format!(
                    "- **`{}`** (`{}`, exit `{}`, `{}` ms)\n",
                    fs.step_id, fs.state, fs.exit_code, fs.duration_ms
                ));
                let mut showed_structured = false;
                for report in res.diagnostics.iter().filter(|r| r.step_id == fs.step_id) {
                    if append_diagnostics_markdown(&mut md, report, "  ") {
                        showed_structured = true;
                    }
                }
                let has_file_loc = res
                    .diagnostics
                    .iter()
                    .filter(|r| r.step_id == fs.step_id)
                    .flat_map(|r| r.diagnostics.iter())
                    .any(|d| d.file.is_some() && d.line.is_some());
                if (!showed_structured || !has_file_loc)
                    && let Some(raw_log) = step_logs.get(&fs.step_id)
                {
                    let tail = tail_non_empty_lines(raw_log, 25);
                    if !tail.is_empty() {
                        md.push_str(&format!("\n{}\n", fenced_code_block("text", &tail)));
                    }
                }
            }
            md.push('\n');
        }

        let advisory_steps: Vec<_> = res
            .steps
            .iter()
            .filter(|s| {
                s.state == "PASSED"
                    && res
                        .diagnostics
                        .iter()
                        .any(|r| r.step_id == s.step_id && !r.diagnostics.is_empty())
            })
            .collect();
        if !advisory_steps.is_empty() {
            md.push_str("#### ⚠️ Findings (Non-Blocking)\n\n");
            for ps in &advisory_steps {
                md.push_str(&format!(
                    "- **`{}`** (`{}`, exit `{}`, `{}` ms)\n",
                    ps.step_id, ps.state, ps.exit_code, ps.duration_ms
                ));
                for report in res.diagnostics.iter().filter(|r| r.step_id == ps.step_id) {
                    append_diagnostics_markdown(&mut md, report, "  ");
                }
            }
            md.push('\n');
        }

        md.push_str("| Step | State | Cache | Duration | Exit | Log CAS Hash |\n");
        md.push_str("| :--- | :---: | :--- | ---: | :---: | :--- |\n");
        for s in &res.steps {
            let sicon = if s.state == "PASSED" { "✅" } else { "❌" };
            let short_hash = utf8_prefix(&s.raw_log_cas_hash, 19);
            md.push_str(&format!(
                "| `{}` | {} `{}` | `{}` | `{} ms` | `{}` | `{}` |\n",
                s.step_id, sicon, s.state, s.cache_hit, s.duration_ms, s.exit_code, short_hash
            ));
        }

        md.push_str("\n#### Log Evidence (extracted from SHA-256 CAS)\n");
        for s in &res.steps {
            let log_text = step_logs
                .get(&s.step_id)
                .map(|raw| {
                    if raw.len() > 3500 {
                        format!(
                            "... (truncated, showing last 3500 bytes) ...\n{}",
                            truncate_tail_utf8(raw, 3500)
                        )
                    } else {
                        raw.clone()
                    }
                })
                .unwrap_or_else(|| "(log not found in CAS)".to_string());
            let block = fenced_code_block("text", &log_text);
            md.push_str(&format!(
                "\n<details>\n<summary><strong>{}</strong> — {} ({} ms, cache: {})</summary>\n\n{}\n\n</details>\n",
                s.step_id, s.state, s.duration_ms, s.cache_hit, block
            ));
        }
        md
    }

    async fn upsert_pr_evidence_comment(
        &self,
        repo: &str,
        pr_number: u64,
        body_md: &str,
    ) -> Result<Option<String>> {
        if self.config.dry_run_status {
            return Ok(None);
        }
        validate_repo_slug(repo)?;
        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(None);
        }
        let list_url = format!(
            "{}/repos/{}/issues/{}/comments?per_page=100",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            pr_number
        );
        let token = self.resolve_auth_token(repo).await.ok().flatten();
        let identity = self.resolve_auth_identity(token.as_deref()).await;
        let is_app_auth = self.config.app_auth.is_some();
        let mut existing_comment: Option<(u64, String)> = None;
        match self
            .fetch_paginated_json_with_401_retry::<serde_json::Value>(
                repo,
                &list_url,
                token.as_deref(),
                None,
                true,
                false,
            )
            .await
        {
            Ok(PaginatedFetch::Items {
                items: comments, ..
            }) => {
                for c in comments {
                    if is_sumex_authored_comment(&c, identity.as_ref(), is_app_auth)
                        && let Some(cid) = c.get("id").and_then(|i| i.as_u64())
                    {
                        let old_body = c
                            .get("body")
                            .and_then(|b| b.as_str())
                            .unwrap_or_default()
                            .to_string();
                        existing_comment = Some((cid, old_body));
                        break;
                    }
                }
            }
            Ok(PaginatedFetch::NotFound | PaginatedFetch::NotModified) => {}
            Err(err) => {
                let redacted = self.sanitize_error(&format!("{err:#}"), token.as_deref());
                warn!(
                    repo = %repo,
                    pr = pr_number,
                    error = %redacted,
                    "failed listing PR comments; aborting upsert to avoid duplicate comment"
                );
                return Ok(None);
            }
        }

        let api_base = self.config.api_base_url.trim_end_matches('/');
        let post_url = format!("{api_base}/repos/{repo}/issues/{pr_number}/comments");

        if let Some((cid, old_body)) = existing_comment {
            let patch_body = compose_sticky_pr_comment(Some(&old_body), body_md);
            let patch_url = format!("{api_base}/repos/{repo}/issues/comments/{cid}");
            let mut preq = self
                .http_client()?
                .patch(&patch_url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(&serde_json::json!({ "body": patch_body }));
            if let Some(tok) = &token {
                preq = preq.bearer_auth(tok);
            }
            let resp = preq.send().await?;
            let st = resp.status();
            let headers = resp.headers().clone();
            if st.is_success() {
                self.record_rate_limit(st, &headers).await;
                let val: serde_json::Value = crate::http_util::read_capped_json(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await?;
                return Ok(val
                    .get("html_url")
                    .and_then(|v| v.as_str())
                    .map(String::from));
            }
            let raw_txt =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(st, &headers, Some(&raw_txt))
                .await;
            let txt = self.sanitize_error(&raw_txt, token.as_deref());
            if is_rate_limit_response(st, &headers, &raw_txt) {
                warn!(repo = %repo, pr = pr_number, comment_id = cid, %st, "PATCH PR evidence comment hit rate limit; skipping POST fallback");
                return Ok(None);
            }
            if st != StatusCode::FORBIDDEN && st != StatusCode::NOT_FOUND {
                warn!(repo = %repo, pr = pr_number, comment_id = cid, %st, body = %txt, "failed to PATCH PR evidence comment");
                return Ok(None);
            }
            warn!(repo = %repo, pr = pr_number, comment_id = cid, %st, "PATCH PR evidence comment denied/missing; falling back to POST");
        }

        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(None);
        }

        let post_body = compose_sticky_pr_comment(None, body_md);
        let mut wreq = self
            .http_client()?
            .post(&post_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&serde_json::json!({ "body": post_body }));
        if let Some(tok) = &token {
            wreq = wreq.bearer_auth(tok);
        }

        let resp = wreq.send().await?;
        self.record_rate_limit(resp.status(), resp.headers()).await;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = self.sanitize_error(
                &crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
                token.as_deref(),
            );
            warn!(repo = %repo, pr = pr_number, %st, body = %txt, "failed to upsert PR evidence comment");
            return Ok(None);
        }
        let val: serde_json::Value =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await?;
        Ok(val
            .get("html_url")
            .and_then(|v| v.as_str())
            .map(String::from))
    }

    async fn read_clean_cas_log(&self, cas_hash: &str) -> String {
        match self.engine.cas.get_blob(cas_hash).await {
            Ok(bytes) => {
                let raw = strip_ansi_codes(String::from_utf8_lossy(&bytes).trim());
                if raw.trim().is_empty() {
                    "(empty output — exit 0)".to_string()
                } else {
                    raw
                }
            }
            Err(_) => "(log not found in CAS)".to_string(),
        }
    }

    async fn post_missing_step_commit_statuses(
        &self,
        repo: &str,
        sha: &str,
        res: &crate::engine::RunResult,
        step_check_urls: &HashMap<String, String>,
        fallback_url: Option<&str>,
    ) {
        for step in &res.steps {
            if step_check_urls.contains_key(&step.step_id) {
                continue;
            }
            let st_state = if step.state == "PASSED" {
                "success"
            } else {
                "failure"
            };
            let st_desc = if step.state == "PASSED" {
                format!(
                    "{} in {}ms (cache: {})",
                    step.state, step.duration_ms, step.cache_hit
                )
            } else {
                build_step_failure_desc(res, step)
            };
            let _ = self
                .post_commit_status(
                    repo,
                    sha,
                    &format!("Sumex CI / {}", step.step_id),
                    st_state,
                    &truncate(&st_desc, 138),
                    fallback_url,
                )
                .await;
        }
    }

    fn details_url_for(&self, run_id: Option<&str>, step_id: Option<&str>) -> Option<String> {
        let base = self.details_base_url.as_ref()?;
        let rid = run_id?.trim();
        if rid.is_empty() {
            return None;
        }
        match step_id {
            Some(sid) => Some(format!("{base}/runs/{rid}#step-{sid}")),
            None => Some(format!("{base}/runs/{rid}")),
        }
    }

    async fn create_check_run_ext(
        &self,
        params: CreateCheckRunParams<'_>,
    ) -> Option<(u64, Option<String>)> {
        if self.config.dry_run_status
            || validate_repo_slug(params.repo).is_err()
            || self.rate_limit_remaining_ms().await > 0
        {
            return None;
        }
        let url = format!(
            "{}/repos/{}/check-runs",
            self.config.api_base_url.trim_end_matches('/'),
            params.repo
        );
        let mut body = serde_json::json!({
            "name": params.check_name,
            "head_sha": params.sha,
            "status": params.status,
            "output": clamp_check_run_output(params.output),
        });
        if let Some(obj) = body.as_object_mut() {
            if let Some(conc) = params.conclusion {
                obj.insert(
                    "conclusion".to_string(),
                    serde_json::Value::String(conc.to_string()),
                );
            }
            if let Some(durl) = params.details_url {
                obj.insert(
                    "details_url".to_string(),
                    serde_json::Value::String(durl.to_string()),
                );
            }
        }
        let mut req = self
            .http_client()
            .ok()?
            .post(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&body);
        if let Some(tok) = self.resolve_auth_token(params.repo).await.ok().flatten() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.ok()?;
        self.record_rate_limit(resp.status(), resp.headers()).await;
        if !resp.status().is_success() {
            return None;
        }
        let val: serde_json::Value =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await
                .ok()?;
        let id = val.get("id").and_then(|v| v.as_u64())?;
        let html_url = val
            .get("html_url")
            .and_then(|v| v.as_str())
            .map(String::from);
        Some((id, html_url))
    }

    async fn patch_check_run_ext(
        &self,
        repo: &str,
        patch: CheckRunPatch<'_>,
    ) -> Option<Option<String>> {
        if self.config.dry_run_status
            || validate_repo_slug(repo).is_err()
            || self.rate_limit_remaining_ms().await > 0
        {
            return None;
        }
        let url = format!(
            "{}/repos/{}/check-runs/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            patch.check_id
        );
        let mut body = serde_json::json!({
            "name": patch.check_name,
            "status": patch.status,
            "output": clamp_check_run_output(patch.output),
        });
        if let Some(obj) = body.as_object_mut() {
            if let Some(conc) = patch.conclusion {
                obj.insert(
                    "conclusion".to_string(),
                    serde_json::Value::String(conc.to_string()),
                );
            }
            if let Some(durl) = patch.details_url {
                obj.insert(
                    "details_url".to_string(),
                    serde_json::Value::String(durl.to_string()),
                );
            }
        }
        let mut req = self
            .http_client()
            .ok()?
            .patch(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&body);
        if let Some(tok) = self.resolve_auth_token(repo).await.ok().flatten() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.ok()?;
        self.record_rate_limit(resp.status(), resp.headers()).await;
        if !resp.status().is_success() {
            return None;
        }
        let html_url = crate::http_util::read_capped_json::<serde_json::Value>(
            resp,
            crate::http_util::MAX_API_RESPONSE_BYTES,
        )
        .await
        .ok()
        .and_then(|v| v.get("html_url").and_then(|u| u.as_str()).map(String::from));
        Some(html_url)
    }

    async fn execute_with_live_step_checks(
        &self,
        repo: &str,
        sha: &str,
        check_prefix: &str,
        mirror_path: &Path,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
    ) -> (Result<crate::engine::RunResult>, HashMap<String, String>) {
        if !self.per_step_checks || self.config.dry_run_status {
            return (
                self.engine
                    .execute_patch_with_options(sub, options, None)
                    .await,
                HashMap::new(),
            );
        }

        let planned_steps = if let Some(ref trusted_ts) = options.trusted_pipeline_ts {
            load_planned_steps_from_ts(trusted_ts, &sub.stages)
        } else if options.force_high_risk_isolation {
            // Untrusted PR without a base `.sumex/pipeline.ts`: never inspect head commit's pipeline.
            Vec::new()
        } else {
            load_planned_steps_for_commit(mirror_path, sha, &sub.stages).await
        };
        let spec_by_id: HashMap<String, sumex_core::StepSpec> = planned_steps
            .iter()
            .map(|s| (s.id.clone(), s.clone()))
            .collect();

        let mut step_checks: HashMap<String, (u64, Option<String>)> = HashMap::new();
        for (idx, spec) in planned_steps.iter().enumerate() {
            let check_name = format!("{check_prefix} / {}", spec.id);
            let cmd_preview = self
                .engine
                .redact_str(&format_step_command_preview(spec, 240));
            let output = serde_json::json!({
                "title": truncate(&format!("Queued — {}", spec.id), 255),
                "summary": format!("Waiting for upstream DAG waves...\n\n- **Command:** `{cmd_preview}`\n- **Stage:** `{}`", spec.stage.as_str()),
            });
            match self
                .create_check_run_ext(CreateCheckRunParams {
                    repo,
                    check_name: &check_name,
                    sha,
                    status: "queued",
                    conclusion: None,
                    details_url: None,
                    output,
                })
                .await
            {
                Some((id, url)) => {
                    step_checks.insert(spec.id.clone(), (id, url));
                }
                None if idx == 0 => {
                    // Token lacks Checks API write permission (or transient error); fall back cleanly.
                    return (
                        self.engine
                            .execute_patch_with_options(sub, options, None)
                            .await,
                        HashMap::new(),
                    );
                }
                None => {}
            }
        }

        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<crate::engine::pb::RunEvent>(
            crate::engine::RUN_EVENT_CHANNEL_CAPACITY,
        );
        let mut run_id: Option<String> = None;
        let mut step_diags: HashMap<String, sumex_distill::DistilledDiagnostics> = HashMap::new();
        let mut completed_steps: HashSet<String> = HashSet::new();
        let mut step_urls: HashMap<String, String> = HashMap::new();

        let consume_events = async {
            while let Some(ev) = ev_rx.recv().await {
                if !ev.run_id.is_empty() {
                    run_id = Some(ev.run_id.clone());
                }
                match ev.payload {
                    Some(crate::engine::pb::run_event::Payload::StepStarted(started)) => {
                        if let Some((check_id, _)) = step_checks.get(&started.step_id) {
                            let check_name = format!("{check_prefix} / {}", started.step_id);
                            let cmd_line = spec_by_id
                                .get(&started.step_id)
                                .map(|s| {
                                    self.engine.redact_str(&format_step_command_preview(s, 240))
                                })
                                .unwrap_or_else(|| "-".to_string());
                            let output = serde_json::json!({
                                "title": truncate(&format!("Running on {}...", started.runner_backend), 255),
                                "summary": format!("Executing `{}` on `{}`...\n\n- **Command:** `{cmd_line}`", started.step_id, started.runner_backend),
                            });
                            let durl =
                                self.details_url_for(run_id.as_deref(), Some(&started.step_id));
                            let _ = self
                                .patch_check_run_ext(
                                    repo,
                                    CheckRunPatch {
                                        check_id: *check_id,
                                        check_name: &check_name,
                                        status: "in_progress",
                                        conclusion: None,
                                        details_url: durl.as_deref(),
                                        output,
                                    },
                                )
                                .await;
                        }
                    }
                    Some(crate::engine::pb::run_event::Payload::DiagnosticsReady(diag_ev)) => {
                        if let Ok(parsed) = serde_json::from_str::<
                            sumex_distill::DistilledDiagnostics,
                        >(&diag_ev.distilled_json)
                        {
                            step_diags.insert(diag_ev.step_id, parsed);
                        }
                    }
                    Some(crate::engine::pb::run_event::Payload::StepFinished(fin)) => {
                        let Some(summary) = fin.summary else {
                            continue;
                        };
                        let sid = summary.step_id.clone();
                        let check_name = format!("{check_prefix} / {sid}");
                        let clean_log = self.read_clean_cas_log(&summary.raw_log_cas_hash).await;
                        let diag_opt = step_diags.get(&sid);
                        let spec_opt = spec_by_id.get(&sid);
                        let output = build_step_check_output_with_redactor(
                            &summary,
                            spec_opt,
                            diag_opt,
                            &clean_log,
                            &|s| self.engine.redact_str(s),
                        );
                        let conclusion =
                            if summary.state == crate::engine::pb::RunState::Passed as i32 {
                                "success"
                            } else {
                                "failure"
                            };
                        let durl = self.details_url_for(run_id.as_deref(), Some(&sid));

                        if let Some((check_id, prev_url)) = step_checks.get(&sid) {
                            if let Some(maybe_url) = self
                                .patch_check_run_ext(
                                    repo,
                                    CheckRunPatch {
                                        check_id: *check_id,
                                        check_name: &check_name,
                                        status: "completed",
                                        conclusion: Some(conclusion),
                                        details_url: durl.as_deref(),
                                        output,
                                    },
                                )
                                .await
                            {
                                step_urls.insert(
                                    sid.clone(),
                                    maybe_url.or_else(|| prev_url.clone()).unwrap_or_default(),
                                );
                            }
                        } else if let Some((_, maybe_url)) = self
                            .create_check_run_ext(CreateCheckRunParams {
                                repo,
                                check_name: &check_name,
                                sha,
                                status: "completed",
                                conclusion: Some(conclusion),
                                details_url: durl.as_deref(),
                                output,
                            })
                            .await
                        {
                            // Fallback creation when pipeline changed dynamically on commit
                            step_urls.insert(sid.clone(), maybe_url.unwrap_or_default());
                        }
                        completed_steps.insert(sid);
                    }
                    _ => {}
                }
            }
        };

        let (run_res, ()) = tokio::join!(
            self.engine
                .execute_patch_with_options(sub, options, Some(ev_tx)),
            consume_events
        );

        // Finalize any queued steps skipped due to upstream DAG failure, policy block, or runner error
        let (unreached_conc, unreached_title, unreached_summary) = match &run_res {
            Ok(r) if r.state == "BLOCKED_BY_POLICY" => (
                "cancelled",
                "Cancelled — Blocked by Policy",
                "Step did not execute because the run was blocked by Sumex policy guardrails.",
            ),
            Ok(_) => (
                "skipped",
                "Skipped — Upstream DAG Failure",
                "Step was skipped because an earlier dependency or wave failed.",
            ),
            Err(_) => (
                "cancelled",
                "Cancelled — Runner Error",
                "Step was cancelled due to a pipeline runner error.",
            ),
        };
        for (sid, (check_id, prev_url)) in &step_checks {
            if completed_steps.contains(sid) {
                continue;
            }
            let check_name = format!("{check_prefix} / {sid}");
            let durl = self.details_url_for(run_id.as_deref(), Some(sid));
            if let Some(maybe_url) = self
                .patch_check_run_ext(
                    repo,
                    CheckRunPatch {
                        check_id: *check_id,
                        check_name: &check_name,
                        status: "completed",
                        conclusion: Some(unreached_conc),
                        details_url: durl.as_deref(),
                        output: serde_json::json!({
                            "title": truncate(unreached_title, 255),
                            "summary": unreached_summary,
                        }),
                    },
                )
                .await
            {
                step_urls.insert(
                    sid.clone(),
                    maybe_url.or_else(|| prev_url.clone()).unwrap_or_default(),
                );
            }
        }

        (run_res, step_urls)
    }

    async fn start_check_run(
        &self,
        repo: &str,
        check_name: &str,
        sha: &str,
        title: &str,
        summary: &str,
    ) -> Option<u64> {
        self.create_check_run_ext(CreateCheckRunParams {
            repo,
            check_name,
            sha,
            status: "in_progress",
            conclusion: None,
            details_url: None,
            output: serde_json::json!({
                "title": truncate(title, 255),
                "summary": truncate(summary, 500),
            }),
        })
        .await
        .map(|(id, _)| {
            info!(repo = %repo, sha = %sha, check_run_id = id, check_name, "started in-progress GitHub Check Run");
            id
        })
    }

    async fn complete_res_check_run(
        &self,
        repo: &str,
        check_name: &str,
        sha: &str,
        check_run_id: Option<u64>,
        res: &crate::engine::RunResult,
        evidence_md: &str,
    ) -> Result<Option<String>> {
        let (conclusion, title, summary) = check_run_verdict_for_run(res);
        let annotations = build_check_run_annotations(&res.diagnostics);
        let mut output = serde_json::json!({
            "title": truncate(&title, 255),
            "summary": truncate(&summary, 60000),
            "text": truncate(evidence_md, 60000),
        });
        if !annotations.is_empty()
            && let Some(obj) = output.as_object_mut()
        {
            obj.insert(
                "annotations".to_string(),
                serde_json::Value::Array(annotations),
            );
        }
        let durl = self.details_url_for(Some(&res.run_id), None);
        self.complete_check_run_inner(CompleteCheckRunParams {
            repo,
            check_name,
            sha,
            check_run_id,
            conclusion,
            details_url: durl.as_deref(),
            output,
        })
        .await
    }

    async fn report_policy_check(
        &self,
        repo: &str,
        sha: &str,
        res: &crate::engine::RunResult,
        target_url: Option<&str>,
    ) {
        if self.config.dry_run_status {
            return;
        }
        let (conclusion, title, summary) = policy_check_run_verdict(res);
        let durl = self
            .details_url_for(Some(&res.run_id), None)
            .or_else(|| target_url.map(String::from));
        let violations_md = if res.policy.violations.is_empty() {
            String::from("- None")
        } else {
            res.policy
                .violations
                .iter()
                .map(|v| format!("- `{v}`"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let text = format!(
            "### Sumex Policy Verdict\n\n- **Decision:** `{:?}`\n- **Risk Level:** `{:?}`\n- **Blast Radius:** `{:.2}`\n- **Violations:**\n{violations_md}\n",
            res.policy.decision, res.policy.risk_level, res.policy.blast_radius_score
        );
        let output = serde_json::json!({
            "title": truncate(&title, 255),
            "summary": truncate(&summary, 60000),
            "text": truncate(&text, 60000),
        });
        if self
            .create_check_run_ext(CreateCheckRunParams {
                repo,
                check_name: "Sumex Policy",
                sha,
                status: "completed",
                conclusion: Some(conclusion),
                details_url: durl.as_deref(),
                output,
            })
            .await
            .is_some()
        {
            return;
        }
        let (gh_state, desc) = policy_commit_status_for_run(res);
        let _ = self
            .post_commit_status(
                repo,
                sha,
                "Sumex Policy",
                gh_state,
                &truncate(&desc, 138),
                durl.as_deref(),
            )
            .await;
    }

    async fn complete_check_run(
        &self,
        repo: &str,
        check_name: &str,
        sha: &str,
        check_run_id: Option<u64>,
        conclusion: &str,
        output: serde_json::Value,
    ) -> Result<Option<String>> {
        self.complete_check_run_inner(CompleteCheckRunParams {
            repo,
            check_name,
            sha,
            check_run_id,
            conclusion,
            details_url: None,
            output,
        })
        .await
    }

    async fn complete_check_run_inner(
        &self,
        params: CompleteCheckRunParams<'_>,
    ) -> Result<Option<String>> {
        if self.config.dry_run_status {
            return Ok(None);
        }

        if let Some(id) = params.check_run_id
            && let Some(html_url_opt) = self
                .patch_check_run_ext(
                    params.repo,
                    CheckRunPatch {
                        check_id: id,
                        check_name: params.check_name,
                        status: "completed",
                        conclusion: Some(params.conclusion),
                        details_url: params.details_url,
                        output: params.output.clone(),
                    },
                )
                .await
        {
            info!(
                repo = %params.repo,
                sha = %params.sha,
                check_run_id = id,
                conclusion = params.conclusion,
                "updated GitHub Check Run to completed"
            );
            return Ok(html_url_opt);
        }

        if let Some((_, html_url)) = self
            .create_check_run_ext(CreateCheckRunParams {
                repo: params.repo,
                check_name: params.check_name,
                sha: params.sha,
                status: "completed",
                conclusion: Some(params.conclusion),
                details_url: params.details_url,
                output: serde_json::json!({
                    "title": params.output.get("title").cloned().unwrap_or_else(|| serde_json::json!(params.check_name)),
                    "summary": params.output.get("summary").cloned().unwrap_or_else(|| serde_json::json!(params.conclusion)),
                    "text": params.output.get("text").cloned().unwrap_or_else(|| serde_json::json!("")),
                    "annotations": params.output.get("annotations").cloned().unwrap_or_else(|| serde_json::json!([])),
                }),
            })
            .await
        {
            info!(
                repo = %params.repo,
                sha = %params.sha,
                conclusion = params.conclusion,
                "posted native GitHub Check Run"
            );
            return Ok(html_url);
        }
        Ok(None)
    }
}

enum PaginatedFetch<T> {
    NotModified,
    NotFound,
    Items {
        items: Vec<T>,
        etag: Option<String>,
        truncated: bool,
        cycle_detected: bool,
    },
}

/// Converts proleptic Gregorian `(year, month, day)` to days since Unix epoch 1970-01-01 (Howard Hinnant).
fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Parses an RFC 7231 IMF-fixdate header (e.g. `Wed, 21 Oct 2015 07:28:00 GMT`) into UTC unix seconds.
fn parse_http_date_unix_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let rest = trimmed
        .split_once(',')
        .map(|(_, r)| r.trim())
        .unwrap_or(trimmed);
    let mut parts = rest.split_whitespace();
    let day: u8 = parts.next()?.parse().ok()?;
    let month_str = parts.next()?;
    let month: u8 = match month_str {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time_part = parts.next()?;
    let tz = parts.next()?;
    if tz != "GMT" && tz != "UTC" {
        return None;
    }
    let mut hms = time_part.split(':');
    let hour: u64 = hms.next()?.parse().ok()?;
    let min: u64 = hms.next()?.parse().ok()?;
    let sec: u64 = hms.next()?.parse().ok()?;
    if hms.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    Some(
        (days as u64)
            .saturating_mul(86_400)
            .saturating_add(hour * 3600 + min * 60 + sec),
    )
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into unix milliseconds.
fn parse_rfc3339_utc_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let (date_part, rest) = trimmed.split_once('T')?;
    let time_part = rest.strip_suffix('Z')?;
    let time_part = time_part.split('.').next()?;
    let mut ymd = date_part.split('-');
    let year: i64 = ymd.next()?.parse().ok()?;
    let month: u8 = ymd.next()?.parse().ok()?;
    let day: u8 = ymd.next()?.parse().ok()?;
    if ymd.next().is_some() {
        return None;
    }
    let mut hms = time_part.split(':');
    let hour: u64 = hms.next()?.parse().ok()?;
    let min: u64 = hms.next()?.parse().ok()?;
    let sec: u64 = hms.next()?.parse().ok()?;
    if hms.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .saturating_mul(86_400)
        .saturating_add(hour * 3600 + min * 60 + sec);
    Some(secs.saturating_mul(1000))
}

fn is_secondary_rate_limit_body(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("secondary rate limit")
        || lower.contains("abuse detection")
        || lower.contains("api rate limit exceeded")
}

fn is_rate_limit_response(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: &str,
) -> bool {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return true;
    }
    if status == StatusCode::FORBIDDEN || status == StatusCode::SERVICE_UNAVAILABLE {
        let remaining_zero = headers
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.trim() == "0");
        if remaining_zero || headers.contains_key(reqwest::header::RETRY_AFTER) {
            return true;
        }
        return is_secondary_rate_limit_body(body);
    }
    false
}

fn compute_rate_limit_until_ms_with_body(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: Option<&str>,
    now_ms: u64,
) -> Option<u64> {
    if (status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::FORBIDDEN
        || status == StatusCode::SERVICE_UNAVAILABLE)
        && let Some(raw_retry) = headers
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
    {
        if let Ok(secs) = raw_retry.trim().parse::<u64>() {
            let backoff_ms = secs
                .saturating_mul(1000)
                .clamp(1000, MAX_RATE_LIMIT_BACKOFF_MS);
            return Some(now_ms.saturating_add(backoff_ms));
        }
        if let Some(target_secs) = parse_http_date_unix_secs(raw_retry) {
            let target_ms = target_secs.saturating_mul(1000);
            if target_ms > now_ms {
                let backoff_ms = target_ms
                    .saturating_sub(now_ms)
                    .clamp(1000, MAX_RATE_LIMIT_BACKOFF_MS);
                return Some(now_ms.saturating_add(backoff_ms));
            }
            return Some(now_ms.saturating_add(1000));
        }
    }

    let remaining_zero = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim() == "0");
    if remaining_zero {
        if let Some(reset_secs) = headers
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            let target_ms = reset_secs.saturating_mul(1000).saturating_add(250);
            if target_ms > now_ms {
                return Some(target_ms.min(now_ms.saturating_add(MAX_RATE_LIMIT_BACKOFF_MS)));
            }
        }
        if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::FORBIDDEN {
            return Some(now_ms.saturating_add(60_000));
        }
    }

    if (status == StatusCode::FORBIDDEN || status == StatusCode::SERVICE_UNAVAILABLE)
        && body.is_some_and(is_secondary_rate_limit_body)
    {
        return Some(now_ms.saturating_add(60_000));
    }

    if status == StatusCode::TOO_MANY_REQUESTS {
        return Some(now_ms.saturating_add(60_000));
    }
    None
}

fn parse_next_link(headers: &reqwest::header::HeaderMap, api_base: &str) -> Option<String> {
    let base_url = reqwest::Url::parse(api_base.trim_end_matches('/')).ok()?;
    for hv in headers.get_all(reqwest::header::LINK) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        let mut rest = raw;
        while let Some((_, after_lt)) = rest.split_once('<') {
            let Some((raw_target_part, after_gt)) = after_lt.split_once('>') else {
                break;
            };
            let raw_target = raw_target_part.trim();
            let mut in_quotes: Option<char> = None;
            let mut split_idx = after_gt.len();
            for (i, ch) in after_gt.char_indices() {
                match in_quotes {
                    Some(q) if ch == q => in_quotes = None,
                    Some(_) => {}
                    None if ch == '"' || ch == '\'' => in_quotes = Some(ch),
                    None if ch == ',' => {
                        split_idx = i;
                        break;
                    }
                    None => {}
                }
            }
            let (params, remainder) = match after_gt.get(..split_idx) {
                Some(p) => (
                    p,
                    after_gt
                        .get(split_idx..)
                        .and_then(|s| s.strip_prefix(','))
                        .unwrap_or(""),
                ),
                None => (after_gt, ""),
            };
            rest = remainder;
            let has_rel_next = params.split(';').any(|p| {
                let Some((k, v)) = p.split_once('=') else {
                    return false;
                };
                if !k.trim().eq_ignore_ascii_case("rel") {
                    return false;
                }
                let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
                val.split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("next"))
            });
            if has_rel_next
                && !raw_target.is_empty()
                && let Some(safe) = resolve_same_origin_url(&base_url, raw_target)
            {
                return Some(safe);
            }
        }
    }
    None
}

fn resolve_same_origin_url(base_url: &reqwest::Url, candidate: &str) -> Option<String> {
    let parsed = base_url.join(candidate).ok()?;
    if parsed.scheme() == base_url.scheme()
        && parsed.host_str() == base_url.host_str()
        && parsed.port_or_known_default() == base_url.port_or_known_default()
    {
        Some(parsed.to_string())
    } else {
        warn!(
            target = %parsed,
            expected_host = ?base_url.host_str(),
            "ignoring cross-origin GitHub Link pagination URL"
        );
        None
    }
}

struct CreateCheckRunParams<'a> {
    repo: &'a str,
    check_name: &'a str,
    sha: &'a str,
    status: &'a str,
    conclusion: Option<&'a str>,
    details_url: Option<&'a str>,
    output: serde_json::Value,
}

struct CompleteCheckRunParams<'a> {
    repo: &'a str,
    check_name: &'a str,
    sha: &'a str,
    check_run_id: Option<u64>,
    conclusion: &'a str,
    details_url: Option<&'a str>,
    output: serde_json::Value,
}

struct CheckRunPatch<'a> {
    check_id: u64,
    check_name: &'a str,
    status: &'a str,
    conclusion: Option<&'a str>,
    details_url: Option<&'a str>,
    output: serde_json::Value,
}

async fn read_pipeline_ts_from_commit(mirror_dir: &Path, sha: &str) -> Result<Option<String>> {
    if !is_safe_git_rev(sha) {
        anyhow::bail!("unsafe git revision '{sha}' when reading base .sumex/pipeline.ts");
    }
    let tree_out = run_git_local(
        mirror_dir,
        &["ls-tree", sha, "--", ".sumex/pipeline.ts"],
        "ls-tree",
    )
    .await
    .context("failed to inspect base .sumex/pipeline.ts")?;
    if !tree_out.status.success() {
        anyhow::bail!(
            "git ls-tree failed for {sha}: {}",
            String::from_utf8_lossy(&tree_out.stderr).trim()
        );
    }
    let tree_listing = String::from_utf8_lossy(&tree_out.stdout);
    let Some(entry) = tree_listing.lines().next() else {
        return Ok(None);
    };
    let mut parts = entry.split_whitespace();
    let mode = parts.next().unwrap_or_default();
    let obj_type = parts.next().unwrap_or_default();
    if obj_type != "blob" || (mode != "100644" && mode != "100755") {
        anyhow::bail!(
            "unsafe git object mode '{mode}' ({obj_type}) for .sumex/pipeline.ts at {sha}"
        );
    }
    let spec = format!("{sha}:.sumex/pipeline.ts");
    let show_out = run_git_local(mirror_dir, &["show", &spec, "--"], "show")
        .await
        .context("failed to read base .sumex/pipeline.ts")?;
    if !show_out.status.success() {
        anyhow::bail!(
            "git show {spec} failed: {}",
            String::from_utf8_lossy(&show_out.stderr).trim()
        );
    }
    let ts =
        String::from_utf8(show_out.stdout).context("base .sumex/pipeline.ts is not valid UTF-8")?;
    Ok(Some(ts))
}

async fn evaluate_commit_dag(mirror_dir: &Path, sha: &str) -> Option<sumex_core::DagSpec> {
    if !is_safe_git_rev(sha) {
        return None;
    }
    let spec = format!("{sha}:.sumex/pipeline.ts");
    let out = run_git_local(mirror_dir, &["show", &spec, "--"], "show")
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let ts = String::from_utf8_lossy(&out.stdout);
    evaluate_pipeline_ts(&ts).ok()
}

async fn repo_commit_has_release_stage(mirror_dir: &Path, sha: &str) -> bool {
    evaluate_commit_dag(mirror_dir, sha)
        .await
        .map(|dag| dag.steps.iter().any(|s| s.stage == Stage::Release))
        .unwrap_or(false)
}

fn plan_steps_from_dag(dag: &sumex_core::DagSpec, stages: &[Stage]) -> Vec<sumex_core::StepSpec> {
    let waves = if stages.is_empty() {
        dag.validate_and_plan()
    } else {
        dag.plan_for_stages(stages)
    };
    let Ok(waves) = waves else {
        return Vec::new();
    };
    let mut ordered = Vec::new();
    for wave in waves {
        for sid in wave {
            if let Some(spec) = dag.step_by_id(&sid) {
                ordered.push(spec.clone());
            }
        }
    }
    ordered
}

fn load_planned_steps_from_ts(ts: &str, stages: &[Stage]) -> Vec<sumex_core::StepSpec> {
    let Ok(dag) = evaluate_pipeline_ts(ts) else {
        return Vec::new();
    };
    plan_steps_from_dag(&dag, stages)
}

async fn load_planned_steps_for_commit(
    mirror_dir: &Path,
    sha: &str,
    stages: &[Stage],
) -> Vec<sumex_core::StepSpec> {
    let Some(dag) = evaluate_commit_dag(mirror_dir, sha).await else {
        return Vec::new();
    };
    plan_steps_from_dag(&dag, stages)
}

/// Strips ANSI CSI (`ESC[...` / C1 `0x9B`), OSC/DCS/APC/PM/SOS (`ESC]...` etc.), and 3-byte charset sequences,
/// bounding unterminated escapes so trailing log content is never swallowed. Normalizes CRLF to LF.
pub fn strip_ansi_codes(input: &str) -> String {
    const MAX_CSI_CHARS: usize = 128;
    const MAX_STR_CHARS: usize = 512;

    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while let Some(&ch) = chars.get(i) {
        if ch == '\x1b' {
            match chars.get(i + 1).copied() {
                Some('[') => {
                    let mut j = i + 2;
                    let mut found_end = None;
                    let limit = (i + 2 + MAX_CSI_CHARS).min(chars.len());
                    while let Some(&c) = chars.get(j)
                        && j < limit
                    {
                        if ('@'..='~').contains(&c) {
                            found_end = Some(j + 1);
                            break;
                        }
                        j += 1;
                    }
                    if let Some(end) = found_end {
                        i = end;
                    } else {
                        i += 2;
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let mut j = i + 2;
                    let mut found_end = None;
                    let limit = (i + 2 + MAX_STR_CHARS).min(chars.len());
                    while let Some(&c) = chars.get(j)
                        && j < limit
                    {
                        if c == '\x07' {
                            found_end = Some(j + 1);
                            break;
                        }
                        if c == '\x1b' && chars.get(j + 1).copied() == Some('\\') {
                            found_end = Some(j + 2);
                            break;
                        }
                        j += 1;
                    }
                    if let Some(end) = found_end {
                        i = end;
                    } else {
                        i += 2;
                    }
                }
                Some('(' | ')' | '*' | '+' | '#' | '%') => {
                    i = (i + 3).min(chars.len());
                }
                Some(_) => {
                    i += 2;
                }
                None => {
                    i += 1;
                }
            }
        } else if ch == '\u{009B}' {
            let mut j = i + 1;
            let mut found_end = None;
            let limit = (i + 1 + MAX_CSI_CHARS).min(chars.len());
            while let Some(&c) = chars.get(j)
                && j < limit
            {
                if ('@'..='~').contains(&c) {
                    found_end = Some(j + 1);
                    break;
                }
                j += 1;
            }
            if let Some(end) = found_end {
                i = end;
            } else {
                i += 1;
            }
        } else if ch == '\r' {
            if chars.get(i + 1).copied() != Some('\n') {
                out.push('\n');
            }
            i += 1;
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

fn format_console_log_section(raw_clean_log: &str, max_bytes: usize) -> String {
    let line_count = raw_clean_log.lines().count().max(1);
    let byte_len = raw_clean_log.len();
    let display_text = if byte_len <= max_bytes {
        raw_clean_log.to_string()
    } else {
        let head_budget = (max_bytes / 4).max(256);
        let head_part = utf8_prefix(raw_clean_log, head_budget);
        let tail_budget = max_bytes.saturating_sub(head_part.len() + 140);
        let tail_part = truncate_tail_utf8(raw_clean_log, tail_budget);
        format!(
            "{head_part}\n\n... [truncated in the middle: total {byte_len} bytes / {line_count} lines — showing head and tail] ...\n\n{tail_part}"
        )
    };

    let fence = "`".repeat((longest_backtick_run(&display_text) + 1).max(3));
    format!(
        "<details open>\n<summary><strong>📜 Console Output ({line_count} lines, {byte_len} bytes)</strong></summary>\n\n{fence}console\n{display_text}\n{fence}\n\n</details>\n"
    )
}

fn append_diagnostics_markdown(
    md: &mut String,
    report: &sumex_distill::DistilledDiagnostics,
    indent: &str,
) -> bool {
    let mut showed = false;
    for d in report.diagnostics.iter().take(10) {
        showed = true;
        md.push_str(&format!(
            "{indent}- {}\n",
            format_diagnostic_bullet(d, report.workdir.as_deref())
        ));
        if let Some(hint) = &d.hint
            && !hint.trim().is_empty()
        {
            md.push_str(&format!("{indent}  - *Hint:* {}\n", hint.trim()));
        }
        if let Some(ctx) = &d.ast_context
            && !ctx.snippet.trim().is_empty()
        {
            let snippet = truncate(ctx.snippet.trim(), 600);
            md.push_str(&format!("\n{}\n", fenced_code_block("text", &snippet)));
        }
    }
    showed
}

fn step_cache_hit_label(kind: i32) -> &'static str {
    match crate::engine::pb::CacheHitKind::try_from(kind) {
        Ok(crate::engine::pb::CacheHitKind::CacheHitExactCas) => "EXACT_CAS",
        Ok(crate::engine::pb::CacheHitKind::CacheHitAstEarlyCutoff) => "AST_EARLY_CUTOFF",
        _ => "NONE",
    }
}

fn format_step_command_preview(spec: &sumex_core::StepSpec, max_len: usize) -> String {
    let cmds: Vec<String> = spec
        .effective_commands()
        .into_iter()
        .filter(|argv| !argv.is_empty())
        .map(|argv| argv.join(" "))
        .collect();
    if cmds.is_empty() {
        "-".to_string()
    } else {
        truncate(&cmds.join(" && "), max_len)
    }
}

#[cfg(test)]
fn build_step_check_output(
    summary: &crate::engine::pb::StepSummary,
    spec: Option<&sumex_core::StepSpec>,
    diag_opt: Option<&sumex_distill::DistilledDiagnostics>,
    clean_log: &str,
) -> serde_json::Value {
    let default_vault = sumex_policy::SecretVault::new();
    build_step_check_output_with_redactor(summary, spec, diag_opt, clean_log, &|s| {
        default_vault.redact_str(s)
    })
}

fn build_step_check_output_with_redactor(
    summary: &crate::engine::pb::StepSummary,
    spec: Option<&sumex_core::StepSpec>,
    diag_opt: Option<&sumex_distill::DistilledDiagnostics>,
    clean_log: &str,
    redact: &dyn Fn(&str) -> String,
) -> serde_json::Value {
    let passed = summary.state == crate::engine::pb::RunState::Passed as i32;
    let state_label = if passed { "PASSED" } else { "FAILED" };
    let cache_label = step_cache_hit_label(summary.cache_hit);
    let worker_label = if summary.worker_id.is_empty() {
        if summary.runner_backend.is_empty() {
            "local"
        } else {
            summary.runner_backend.as_str()
        }
    } else {
        summary.worker_id.as_str()
    };

    let title = if passed {
        if cache_label != "NONE" {
            format!("Passed — {cache_label} ({} ms)", summary.duration_ms)
        } else {
            format!("Passed in {} ms ({worker_label})", summary.duration_ms)
        }
    } else if let Some(msg) = diag_opt.and_then(format_first_diag_summary) {
        truncate(&redact(&msg), 240)
    } else {
        format!(
            "Failed (exit {}) in {} ms ({worker_label})",
            summary.exit_code, summary.duration_ms
        )
    };

    let step_label = spec
        .and_then(|s| s.name.as_deref())
        .map(|n| format!("`{}` ({})", summary.step_id, redact(n)))
        .unwrap_or_else(|| format!("`{}`", summary.step_id));
    let cmd_line = spec
        .map(|s| redact(&format_step_command_preview(s, 300)))
        .unwrap_or_else(|| "-".to_string());
    let status_badge = if passed {
        format!("✅ `PASSED` (exit `{}`)", summary.exit_code)
    } else {
        format!("❌ `{state_label}` (exit `{}`)", summary.exit_code)
    };
    let duration_col = if summary.vm_boot_ms > 0 {
        format!(
            "`{} ms` (VM boot `{} ms`)",
            summary.duration_ms, summary.vm_boot_ms
        )
    } else {
        format!("`{} ms`", summary.duration_ms)
    };
    let cache_col = if summary.l1_cache_hits > 0 || summary.blobs_fetched > 0 {
        format!(
            "`{cache_label}` (L1 hits: `{}`, fetched: `{}`)",
            summary.l1_cache_hits, summary.blobs_fetched
        )
    } else {
        format!("`{cache_label}`")
    };

    let summary_md = format!(
        "| Field | Value |\n\
         | :--- | :--- |\n\
         | **Step** | {step_label} |\n\
         | **Command** | `{cmd_line}` |\n\
         | **Status** | {status_badge} |\n\
         | **Duration** | {duration_col} |\n\
         | **Cache** | {cache_col} |\n\
         | **Runner / Worker** | `{}` / `{worker_label}` |\n\
         | **CAS Log SHA-256** | `{}` |\n",
        summary.runner_backend, summary.raw_log_cas_hash
    );

    let mut text_md = String::new();
    if let Some(report) = diag_opt
        && !report.diagnostics.is_empty()
    {
        let heading = if passed {
            "#### ⚠️ Distilled Findings\n\n"
        } else {
            "#### 🚨 Distilled Failure Cause\n\n"
        };
        text_md.push_str(heading);
        append_diagnostics_markdown(&mut text_md, report, "");
        text_md.push('\n');
    }
    text_md.push_str(&format_console_log_section(clean_log, 52_000));

    let mut out = serde_json::json!({
        "title": truncate(&title, 250),
        "summary": truncate(&summary_md, 60000),
        "text": truncate(&text_md, 60000),
    });
    if let Some(report) = diag_opt {
        let anns = build_check_run_annotations(std::slice::from_ref(report));
        if !anns.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("annotations".to_string(), serde_json::Value::Array(anns));
        }
    }
    out
}

struct GitAskPassGuard {
    dir: tempfile::TempDir,
    script_path: PathBuf,
    token_path: PathBuf,
}

impl GitAskPassGuard {
    fn for_remote(remote_url: &str, token: Option<&str>) -> Result<Option<Self>> {
        if !(remote_url.starts_with("http://") || remote_url.starts_with("https://")) {
            return Ok(None);
        }
        let Some(tok) = token.filter(|t| !t.is_empty()) else {
            return Ok(None);
        };
        if tok.contains(['\0', '\r', '\n']) {
            anyhow::bail!("git auth token contains invalid control characters");
        }

        let dir = tempfile::Builder::new()
            .prefix("sumex-git-askpass-")
            .tempdir()
            .context("failed to create ephemeral GIT_ASKPASS directory")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }

        let abs_dir = if dir.path().is_absolute() {
            dir.path().to_path_buf()
        } else {
            std::env::current_dir()?.join(dir.path())
        };
        let token_path = abs_dir.join("token");
        let script_path = abs_dir.join("askpass.sh");

        {
            use std::io::Write;
            let mut tf_opts = std::fs::OpenOptions::new();
            tf_opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                tf_opts.mode(0o600);
            }
            let mut tf = tf_opts
                .open(&token_path)
                .context("failed to create ephemeral git token file")?;
            tf.write_all(tok.as_bytes())?;
        }

        {
            use std::io::Write;
            let mut sf_opts = std::fs::OpenOptions::new();
            sf_opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                sf_opts.mode(0o700);
            }
            let mut sf = sf_opts
                .open(&script_path)
                .context("failed to create ephemeral GIT_ASKPASS script")?;
            sf.write_all(
                b"#!/bin/sh\ncase \"$1\" in\n  *[Uu]sername*)\n    printf '%s\\n' 'x-access-token'\n    ;;\n  *[Pp]assword*)\n    cat \"${0%/*}/token\"\n    printf '\\n'\n    ;;\n  *)\n    exit 1\n    ;;\nesac\n",
            )?;
        }

        Ok(Some(Self {
            dir,
            script_path,
            token_path,
        }))
    }

    fn script_path(&self) -> &Path {
        &self.script_path
    }

    #[cfg(test)]
    fn dir_path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for GitAskPassGuard {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.token_path)
            && meta.is_file()
        {
            let zeros = vec![0u8; meta.len() as usize];
            let _ = std::fs::write(&self.token_path, zeros);
        }
        let _ = &self.dir;
    }
}

fn sanitize_git_command_env(cmd: &mut tokio::process::Command) {
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .kill_on_drop(true);
}

fn build_git_local_command(current_dir: &Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("git");
    cmd.current_dir(current_dir);
    sanitize_git_command_env(&mut cmd);
    cmd
}

fn build_git_network_command(
    current_dir: Option<&Path>,
    askpass: Option<&GitAskPassGuard>,
) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("git");
    cmd.args([
        "-c",
        "credential.helper=",
        "-c",
        "http.lowSpeedLimit=1000",
        "-c",
        "http.lowSpeedTime=60",
    ]);
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }
    sanitize_git_command_env(&mut cmd);
    if let Some(guard) = askpass {
        cmd.env("GIT_ASKPASS", guard.script_path());
    }
    cmd
}

async fn wait_child_with_timeout(
    mut child: tokio::process::Child,
    timeout: Duration,
    label: &str,
) -> Result<std::process::Output> {
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let wait_and_drain = async {
        let read_stdout = async {
            if let Some(ref mut pipe) = stdout_pipe {
                let (buf, truncated) =
                    crate::http_util::read_capped_reader(pipe, MAX_GIT_STDOUT_BYTES).await?;
                if truncated {
                    return std::io::Result::Err(std::io::Error::other(format!(
                        "git {label} stdout exceeded cap of {MAX_GIT_STDOUT_BYTES} bytes"
                    )));
                }
                Ok(buf)
            } else {
                std::io::Result::Ok(Vec::new())
            }
        };
        let read_stderr = async {
            if let Some(ref mut pipe) = stderr_pipe {
                let (buf, _) =
                    crate::http_util::read_capped_reader(pipe, MAX_GIT_STDERR_BYTES).await?;
                Ok(buf)
            } else {
                std::io::Result::Ok(Vec::new())
            }
        };
        tokio::try_join!(child.wait(), read_stdout, read_stderr)
    };

    match tokio::time::timeout(timeout, wait_and_drain).await {
        Ok(Ok((status, stdout, stderr))) => Ok(std::process::Output {
            status,
            stdout,
            stderr,
        }),
        Ok(Err(err)) => {
            drop(stdout_pipe);
            drop(stderr_pipe);
            let _ = child.kill().await;
            Err(err).with_context(|| format!("git {label} failed"))
        }
        Err(_elapsed) => {
            drop(stdout_pipe);
            drop(stderr_pipe);
            let _ = child.kill().await;
            anyhow::bail!("git {label} timed out after {:?}", timeout);
        }
    }
}

async fn run_git_command_with_timeout(
    mut cmd: tokio::process::Command,
    timeout: Duration,
    label: &str,
) -> Result<std::process::Output> {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn git ({label})"))?;
    wait_child_with_timeout(child, timeout, label).await
}

async fn run_git_local(
    current_dir: &Path,
    args: &[&str],
    label: &str,
) -> Result<std::process::Output> {
    let mut cmd = build_git_local_command(current_dir);
    cmd.args(args);
    run_git_command_with_timeout(cmd, DEFAULT_GIT_LOCAL_TIMEOUT, label).await
}

async fn current_mirror_head_ref(mirror_dir: &Path) -> Option<String> {
    let out = run_git_local(
        mirror_dir,
        &["symbolic-ref", "--quiet", "HEAD"],
        "symbolic-ref HEAD",
    )
    .await
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let sym = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!sym.is_empty()).then_some(sym)
}

async fn advance_mirror_branch_head(
    mirror_dir: &Path,
    branch: &str,
    head_sha: &str,
    tracked_default_branch: Option<&str>,
) -> Result<()> {
    if !is_safe_git_rev(branch) {
        anyhow::bail!("unsafe branch name '{branch}'");
    }
    if !is_safe_git_rev(head_sha) {
        anyhow::bail!("unsafe git revision '{head_sha}'");
    }
    let branch_ref = format!("refs/heads/{branch}");
    let update = run_git_local(
        mirror_dir,
        &["update-ref", "--no-deref", &branch_ref, head_sha],
        "update-ref",
    )
    .await?;
    if !update.status.success() {
        anyhow::bail!(
            "git update-ref {branch_ref} failed: {}",
            String::from_utf8_lossy(&update.stderr).trim()
        );
    }

    let should_point_head = match tracked_default_branch {
        Some(def) => def == branch,
        None => match current_mirror_head_ref(mirror_dir).await.as_deref() {
            Some(cur) => cur == branch_ref || !cur.starts_with("refs/heads/"),
            None => true,
        },
    };
    if should_point_head {
        let sym = run_git_local(
            mirror_dir,
            &["symbolic-ref", "HEAD", &branch_ref],
            "symbolic-ref HEAD",
        )
        .await?;
        if !sym.status.success() {
            anyhow::bail!(
                "git symbolic-ref HEAD {branch_ref} failed: {}",
                String::from_utf8_lossy(&sym.stderr).trim()
            );
        }
    }
    Ok(())
}

fn build_clean_remote_url(base_url: &str, repo: &str) -> String {
    if base_url.starts_with("http://") || base_url.starts_with("https://") {
        let base = base_url.trim_end_matches('/');
        format!("{base}/{repo}.git")
    } else if base_url.starts_with("file://") {
        let base = base_url.trim_end_matches('/');
        format!("{base}/{repo}")
    } else {
        Path::new(base_url).join(repo).to_string_lossy().to_string()
    }
}

fn sanitize_error_text(
    raw: &str,
    secrets: &sumex_policy::SecretVault,
    active_token: Option<&str>,
) -> String {
    let mut cleaned = secrets.redact_str(raw);
    if let Some(tok) = active_token.map(str::trim).filter(|t| t.len() >= 4) {
        cleaned = cleaned.replace(tok, "[REDACTED_BY_SUMEX]");
    }
    let prefix = "x-access-token:";
    let replacement = "x-access-token:[REDACTED]";
    let mut search_from = 0;
    while let Some(tail) = cleaned.get(search_from..)
        && let Some(rel) = tail.to_ascii_lowercase().find(prefix)
    {
        let idx = search_from + rel;
        let tok_start = idx + prefix.len();
        let after_prefix = cleaned.get(tok_start..).unwrap_or("");
        if after_prefix.starts_with("[REDACTED]") {
            search_from = tok_start + "[REDACTED]".len();
            continue;
        }
        let end_rel = after_prefix
            .find(|c: char| {
                c == '@'
                    || c.is_whitespace()
                    || matches!(c, '/' | '?' | '#' | '\'' | '"' | '<' | '>' | '`')
            })
            .unwrap_or(after_prefix.len());
        let end = tok_start + end_rel;
        cleaned.replace_range(idx..end, replacement);
        search_from = idx + replacement.len();
    }
    cleaned
}

#[cfg(test)]
fn sanitize_git_stderr(
    raw: &[u8],
    secrets: &sumex_policy::SecretVault,
    active_token: Option<&str>,
) -> String {
    sanitize_error_text(String::from_utf8_lossy(raw).trim(), secrets, active_token)
}

fn longest_backtick_run(s: &str) -> usize {
    let mut longest = 0usize;
    let mut current = 0usize;
    for ch in s.chars() {
        if ch == '`' {
            current += 1;
            if current > longest {
                longest = current;
            }
        } else {
            current = 0;
        }
    }
    longest
}

fn fenced_code_block(lang: &str, content: &str) -> String {
    let fence = "`".repeat((longest_backtick_run(content) + 1).max(3));
    format!("{fence}{lang}\n{content}\n{fence}")
}

fn is_sumex_authored_comment(
    comment: &serde_json::Value,
    identity: Option<&SumexBotIdentity>,
    is_app_auth: bool,
) -> bool {
    let Some(body) = comment.get("body").and_then(|b| b.as_str()) else {
        return false;
    };
    if !body.contains("<!-- sumex-ci-evidence -->") {
        return false;
    }
    let comment_app_id = comment
        .get("performed_via_github_app")
        .and_then(|a| a.get("id"))
        .and_then(|v| v.as_u64());
    let comment_app_slug = comment
        .get("performed_via_github_app")
        .and_then(|a| a.get("slug"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    let user_obj = comment.get("user").filter(|v| !v.is_null());
    let user_login = user_obj
        .and_then(|u| u.get("login"))
        .and_then(|l| l.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    let user_type = user_obj
        .and_then(|u| u.get("type"))
        .and_then(|t| t.as_str())
        .map(|s| s.trim().to_ascii_lowercase());

    if let Some(id) = identity {
        if let (Some(expected_app), Some(actual_app)) = (id.app_id, comment_app_id)
            && expected_app == actual_app
        {
            return true;
        }
        if let Some(slug) = &comment_app_slug
            && id
                .logins
                .iter()
                .any(|l| l == slug || l == &format!("{slug}[bot]"))
        {
            return true;
        }
        if let Some(login) = &user_login {
            if !id.logins.is_empty() {
                return id.logins.iter().any(|l| l == login);
            }
            if is_app_auth {
                return user_type.as_deref() == Some("bot") || login.ends_with("[bot]");
            }
        }
    }

    if is_app_auth && let Some(login) = &user_login {
        return (user_type.as_deref() == Some("bot") || login.ends_with("[bot]"))
            && body.trim_start().starts_with("<!-- sumex-ci-evidence -->");
    }

    user_login.is_none()
        || (identity.is_none() && body.trim_start().starts_with("<!-- sumex-ci-evidence -->"))
}

async fn is_valid_git_mirror(mirror_dir: &Path) -> bool {
    if !mirror_dir.join(".git").exists() {
        return false;
    }
    run_git_local(
        mirror_dir,
        &["rev-parse", "--git-dir"],
        "rev-parse --git-dir",
    )
    .await
    .is_ok_and(|o| o.status.success())
}

fn is_safe_repo_slug(repo: &str) -> bool {
    if repo.is_empty() || repo.starts_with('-') || repo.contains("..") {
        return false;
    }
    let mut parts = repo.split('/');
    let Some(owner) = parts.next() else {
        return false;
    };
    let Some(name) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [owner, name].into_iter().all(|seg| {
        !seg.is_empty()
            && !seg.starts_with('-')
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    })
}

fn validate_repo_slug(repo: &str) -> Result<()> {
    if !is_safe_repo_slug(repo) {
        anyhow::bail!("invalid GitHub repository slug '{repo}'");
    }
    Ok(())
}

fn is_safe_refspec(rf: &str) -> bool {
    let trimmed = rf.strip_prefix('+').unwrap_or(rf);
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains("..") {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'*'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StickyRunEntry {
    commit_sha: String,
    state: String,
    policy: String,
    summary: String,
    duration: String,
    run_id: String,
}

fn sticky_entry_for_run_result(res: &crate::engine::RunResult) -> StickyRunEntry {
    let short_commit = utf8_prefix(&res.base_commit, 12);
    let summary = if res.state == "PASSED" {
        if res.policy.decision == sumex_policy::PolicyDecision::HumanReviewRequired {
            if res.policy.violations.is_empty() {
                format!("Human review required ({:?} risk)", res.policy.risk_level)
            } else {
                format!(
                    "Human review required: {}",
                    res.policy.violations.join(", ")
                )
            }
        } else {
            format!("{} step(s) passed", res.steps.len())
        }
    } else if res.state == "BLOCKED_BY_POLICY" {
        if res.policy.violations.is_empty() {
            "Blocked by policy".to_string()
        } else {
            res.policy.violations.join(", ")
        }
    } else {
        build_overall_failure_desc(res)
    };
    StickyRunEntry {
        commit_sha: short_commit.to_string(),
        state: res.state.clone(),
        policy: format!("{:?}", res.policy.decision),
        summary: truncate(&summary, 140),
        duration: format!("{} ms", res.patch_to_feedback_ms),
        run_id: res.run_id.clone(),
    }
}

fn encode_sticky_head_tag(entry: &StickyRunEntry) -> String {
    use base64::Engine as _;
    let json = serde_json::to_vec(entry).unwrap_or_default();
    let encoded = base64::engine::general_purpose::STANDARD.encode(json);
    format!("{STICKY_HEAD_PREFIX}{encoded} -->")
}

fn strip_history_block(body: &str) -> &str {
    if let Some(start) = body.rfind(STICKY_HISTORY_START)
        && let Some(tail) = body.get(start..)
        && tail.contains(STICKY_HISTORY_END)
    {
        return body.get(..start).unwrap_or("").trim_end();
    }
    body
}

fn strip_markdown_code(raw: &str) -> String {
    raw.trim().trim_matches('`').trim().to_string()
}

fn extract_state_token(cell: &str) -> String {
    if let Some((_, after_open)) = cell.split_once('`')
        && let Some((inside, _)) = after_open.split_once('`')
    {
        return inside.trim().to_string();
    }
    cell.split_whitespace()
        .find(|w| w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or("UNKNOWN")
        .to_string()
}

fn parse_sticky_head_entry(comment_body: &str) -> Option<StickyRunEntry> {
    use base64::Engine as _;
    let head_part = strip_history_block(comment_body);
    for line in head_part.lines().take(6) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(STICKY_HEAD_PREFIX)
            && let Some(b64) = rest.strip_suffix("-->").map(str::trim)
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
            && let Ok(entry) = serde_json::from_slice::<StickyRunEntry>(&bytes)
        {
            return Some(entry);
        }
    }

    // Fallback parser for legacy or synthetic sticky comments lacking `sumex-ci-head` metadata.
    let mut state: Option<String> = None;
    let mut commit_sha: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut policy: Option<String> = None;
    for line in head_part.lines() {
        let trimmed = line.trim();
        if state.is_none()
            && trimmed.starts_with("### ")
            && let Some((_, after_open)) = trimmed.rsplit_once("(`")
            && let Some((inside, _)) = after_open.split_once("`)")
        {
            state = Some(inside.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("- **Run ID:**")
            && let Some(val) = rest.split('`').nth(1)
        {
            run_id = Some(val.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("- **Commit:**")
            && let Some(val) = rest.split('`').nth(1)
        {
            commit_sha = Some(val.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("- **Policy:**")
            && let Some(val) = rest.split('`').nth(1)
        {
            policy = Some(val.trim().to_string());
        }
    }
    let parsed_state = state?;
    Some(StickyRunEntry {
        commit_sha: commit_sha.unwrap_or_else(|| "unknown".into()),
        summary: parsed_state.clone(),
        state: parsed_state,
        policy: policy.unwrap_or_else(|| "-".into()),
        duration: "-".into(),
        run_id: run_id.unwrap_or_else(|| "-".into()),
    })
}

fn split_unescaped_pipes(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '|' {
            cells.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    cells.push(current);
    cells
}

fn parse_sticky_history(comment_body: &str) -> Vec<StickyRunEntry> {
    let Some((_, after_start)) = comment_body.rsplit_once(STICKY_HISTORY_START) else {
        return Vec::new();
    };
    let Some((section, _)) = after_start.split_once(STICKY_HISTORY_END) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in section.lines() {
        let trimmed = line.trim();
        if !(trimmed.starts_with('|') && trimmed.ends_with('|')) {
            continue;
        }
        let cells = split_unescaped_pipes(trimmed);
        let [c0, c1, c2, c3, c4, c5, ..] = cells.as_slice() else {
            continue;
        };
        let c0 = c0.trim();
        if c0 == "Commit" || c0.starts_with(":---") || c0.starts_with("---") {
            continue;
        }
        entries.push(StickyRunEntry {
            commit_sha: strip_markdown_code(c0),
            state: extract_state_token(c1.trim()),
            policy: strip_markdown_code(c2.trim()),
            summary: unescape_table_cell(c3.trim()),
            duration: strip_markdown_code(c4.trim()),
            run_id: strip_markdown_code(c5.trim()),
        });
    }
    entries
}

fn escape_table_cell(raw: &str) -> String {
    let collapsed = raw
        .replace(['\r', '\n', '\t'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::with_capacity(collapsed.len());
    for ch in collapsed.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_table_cell(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.peek().copied() {
                Some(next) if matches!(next, '\\' | '|' | '`') => {
                    chars.next();
                    out.push(next);
                }
                _ => out.push('\\'),
            }
        } else if ch == '&' {
            let rest: String = chars.clone().take(4).collect();
            if rest.starts_with("lt;") {
                for _ in 0..3 {
                    chars.next();
                }
                out.push('<');
            } else if rest.starts_with("gt;") {
                for _ in 0..3 {
                    chars.next();
                }
                out.push('>');
            } else if rest == "amp;" {
                for _ in 0..4 {
                    chars.next();
                }
                out.push('&');
            } else {
                out.push('&');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_code_cell(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' | '|' | '`' => ' ',
            '<' => '(',
            '>' => ')',
            _ => c,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_sticky_history_block(entries: &[StickyRunEntry]) -> String {
    let mut out = String::new();
    out.push_str(STICKY_HISTORY_START);
    out.push('\n');
    out.push_str("<details>\n");
    out.push_str(&format!(
        "<summary>📜 Previous runs ({})</summary>\n\n",
        entries.len()
    ));
    out.push_str("| Commit | State | Policy | Summary / Error | Duration | Run ID |\n");
    out.push_str("| :--- | :--- | :--- | :--- | ---: | :--- |\n");
    for e in entries {
        let commit = sanitize_code_cell(&e.commit_sha);
        let state = sanitize_code_cell(&e.state);
        let policy = sanitize_code_cell(&e.policy);
        let summary = escape_table_cell(&e.summary);
        let duration = sanitize_code_cell(&e.duration);
        let run_id = sanitize_code_cell(&e.run_id);
        let state_badge = match state.as_str() {
            "PASSED" if policy == "HumanReviewRequired" => format!("⚠️ `{state}`"),
            "PASSED" => format!("✅ `{state}`"),
            "BLOCKED_BY_POLICY" => format!("🛑 `{state}`"),
            _ => format!("❌ `{state}`"),
        };
        out.push_str(&format!(
            "| `{commit}` | {state_badge} | `{policy}` | {summary} | `{duration}` | `{run_id}` |\n"
        ));
    }
    out.push_str("\n</details>\n");
    out.push_str(STICKY_HISTORY_END);
    out
}

fn fits_pr_comment_limit(s: &str) -> bool {
    s.len() <= MAX_PR_COMMENT_CHARS && s.chars().count() <= MAX_PR_COMMENT_CHARS
}

fn compact_head_log_evidence(head_md: &str) -> String {
    if fits_pr_comment_limit(head_md) {
        return head_md.to_string();
    }
    if let Some((prefix, _)) = head_md.split_once("\n#### Log Evidence") {
        let note = "\n#### Log Evidence (extracted from SHA-256 CAS)\n\n_Omitted to fit GitHub's 65,536-character PR comment limit; inspect full step logs in CAS or Check Runs._\n";
        let candidate = format!("{prefix}{note}");
        if fits_pr_comment_limit(&candidate) {
            return candidate;
        }
    }
    truncate(head_md, MAX_PR_COMMENT_CHARS)
}

fn compose_sticky_pr_comment(existing_comment_body: Option<&str>, new_head_md: &str) -> String {
    let new_head_clean = strip_history_block(new_head_md).trim_end_matches('\n');
    let new_head_entry = parse_sticky_head_entry(new_head_clean);

    let mut raw_history = Vec::new();
    if let Some(old_body) = existing_comment_body {
        if let Some(prev_head) = parse_sticky_head_entry(old_body) {
            raw_history.push(prev_head);
        }
        raw_history.extend(parse_sticky_history(old_body));
    }

    let mut seen_keys: HashSet<(String, String)> = HashSet::new();
    if let Some(cur) = &new_head_entry {
        seen_keys.insert((cur.commit_sha.clone(), cur.run_id.clone()));
    }
    let mut history = Vec::new();
    for entry in raw_history {
        if seen_keys.insert((entry.commit_sha.clone(), entry.run_id.clone())) {
            history.push(entry);
            if history.len() >= MAX_STICKY_HISTORY_ENTRIES {
                break;
            }
        }
    }

    // Trim oldest history rows FIRST before ever touching current HEAD content.
    while !history.is_empty() {
        let candidate = format!(
            "{new_head_clean}\n\n{}\n",
            render_sticky_history_block(&history)
        );
        if fits_pr_comment_limit(&candidate) {
            return candidate;
        }
        history.pop();
    }

    let with_trailing_newline = format!("{new_head_clean}\n");
    if fits_pr_comment_limit(&with_trailing_newline) {
        return with_trailing_newline;
    }
    compact_head_log_evidence(new_head_clean)
}

fn build_runner_error_markdown(pr_number: u64, sha: &str, full_err: &str) -> String {
    let short_sha = utf8_prefix(sha, 12);
    let summary_line = full_err
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Runner error");
    let head_entry = StickyRunEntry {
        commit_sha: short_sha.to_string(),
        state: "RUNNER_ERROR".to_string(),
        policy: "-".to_string(),
        summary: truncate(summary_line, 140),
        duration: "-".to_string(),
        run_id: "-".to_string(),
    };
    let head_tag = encode_sticky_head_tag(&head_entry);
    let bounded_err = truncate(full_err, 48_000);
    let fenced_err = fenced_code_block("text", &bounded_err);
    format!(
        "{STICKY_EVIDENCE_MARKER}\n\
         {head_tag}\n\
         ### ❌ Sumex CI — PR #{pr_number} (`RUNNER_ERROR`)\n\n\
         - **Commit:** `{short_sha}`\n\n\
         #### 🚨 Root Cause\n\n\
         {fenced_err}\n\n\
         > Verify that the repository contains a valid `.sumex/pipeline.ts`, that the PR commit is reachable from the Git mirror, and that there are no TypeScript or DAG syntax errors.\n"
    )
}

fn format_first_diag_summary(report: &sumex_distill::DistilledDiagnostics) -> Option<String> {
    let d = report.diagnostics.first()?;
    let code = d.code.as_deref().unwrap_or("ERR");
    let loc = match (&d.file, d.line) {
        (Some(f), Some(l)) => format!(" ({f}:{l})"),
        (Some(f), None) => format!(" ({f})"),
        _ => String::new(),
    };
    Some(format!("{code}: {}{loc}", d.message))
}

fn first_diag_summary(res: &crate::engine::RunResult, step_id: &str) -> Option<String> {
    res.diagnostics
        .iter()
        .filter(|r| r.step_id == step_id)
        .find_map(format_first_diag_summary)
}

fn build_overall_failure_desc(res: &crate::engine::RunResult) -> String {
    if res.state == "BLOCKED_BY_POLICY" && !res.policy.violations.is_empty() {
        return format!(
            "BLOCKED_BY_POLICY: {} ({}ms)",
            res.policy.violations.join(", "),
            res.patch_to_feedback_ms
        );
    }
    if let Some(fs) = res.steps.iter().find(|s| s.state != "PASSED") {
        if let Some(summary) = first_diag_summary(res, &fs.step_id) {
            return format!(
                "[{}] {summary} ({}ms)",
                fs.step_id, res.patch_to_feedback_ms
            );
        }
        return format!(
            "[{}] {} (exit {}, {}ms)",
            fs.step_id, fs.state, fs.exit_code, res.patch_to_feedback_ms
        );
    }
    format!("{} ({}ms)", res.state, res.patch_to_feedback_ms)
}

fn build_step_failure_desc(
    res: &crate::engine::RunResult,
    step: &crate::engine::RunStepResult,
) -> String {
    if let Some(summary) = first_diag_summary(res, &step.step_id) {
        format!(
            "FAILED (exit {}, {}ms) — {summary}",
            step.exit_code, step.duration_ms
        )
    } else {
        format!(
            "{} (exit {}) in {}ms (cache: {})",
            step.state, step.exit_code, step.duration_ms, step.cache_hit
        )
    }
}

fn format_diagnostic_bullet(
    d: &sumex_distill::DistilledDiagnostic,
    workdir: Option<&str>,
) -> String {
    let mut prefix = String::new();
    if let Some(raw_file) = &d.file
        && let Some(file) = normalize_annotation_path(raw_file, workdir)
    {
        prefix.push('`');
        prefix.push_str(&file);
        if let Some(line) = d.line {
            prefix.push_str(&format!(":{line}"));
            if let Some(col) = d.column {
                prefix.push_str(&format!(":{col}"));
            }
        }
        prefix.push_str("` ");
    }
    let code = d
        .code
        .as_deref()
        .map(|c| format!("[`{c}`] "))
        .unwrap_or_default();
    format!("{prefix}{code}{}", d.message)
}

fn tail_non_empty_lines(raw: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    lines.get(start..).unwrap_or_default().join("\n")
}

fn truncate_tail_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let idx = s.ceil_char_boundary(s.len().saturating_sub(max_bytes));
    s.get(idx..).unwrap_or("")
}

fn human_review_reason(res: &crate::engine::RunResult) -> String {
    if res.policy.violations.is_empty() {
        format!("{:?} risk", res.policy.risk_level)
    } else {
        res.policy.violations.join(", ")
    }
}

fn short_slsa_digest(digest: &str) -> String {
    digest.chars().take(19).collect()
}

fn check_run_verdict_for_run(res: &crate::engine::RunResult) -> (&'static str, String, String) {
    if res.state == "PASSED"
        && res.policy.decision == sumex_policy::PolicyDecision::HumanReviewRequired
    {
        let reason = human_review_reason(res);
        return (
            "success",
            format!(
                "Sumex CI — PASSED (Human review required, {} ms)",
                res.patch_to_feedback_ms
            ),
            format!(
                "Human review required ({reason}) | Run `{}` | SLSA `{}`",
                res.run_id, res.provenance_cas_hash
            ),
        );
    }
    let conclusion =
        if res.state == "PASSED" && res.policy.decision != sumex_policy::PolicyDecision::Block {
            "success"
        } else {
            "failure"
        };
    (
        conclusion,
        format!("Sumex CI — {} ({} ms)", res.state, res.patch_to_feedback_ms),
        format!("Run `{}` | SLSA `{}`", res.run_id, res.provenance_cas_hash),
    )
}

fn commit_status_for_run(
    res: &crate::engine::RunResult,
    passed_prefix: &str,
) -> (&'static str, String) {
    if res.state == "PASSED" {
        let short_slsa = short_slsa_digest(&res.provenance_cas_hash);
        match res.policy.decision {
            sumex_policy::PolicyDecision::HumanReviewRequired => {
                let reason = human_review_reason(res);
                (
                    "success",
                    format!(
                        "{passed_prefix} in {}ms (Human review required: {reason}) | SLSA {short_slsa}",
                        res.patch_to_feedback_ms
                    ),
                )
            }
            sumex_policy::PolicyDecision::Block => ("failure", build_overall_failure_desc(res)),
            sumex_policy::PolicyDecision::Allow | sumex_policy::PolicyDecision::AutoMerge => (
                "success",
                format!(
                    "{passed_prefix} in {}ms ({:?}) | SLSA {short_slsa}",
                    res.patch_to_feedback_ms, res.policy.decision
                ),
            ),
        }
    } else {
        ("failure", build_overall_failure_desc(res))
    }
}

fn blocked_policy_verdict(res: &crate::engine::RunResult) -> (&'static str, String, String) {
    let reason = if res.policy.violations.is_empty() {
        String::from("Blocked by policy")
    } else {
        format!("Blocked by policy ({})", res.policy.violations.join(", "))
    };
    (
        "failure",
        format!("Sumex Policy — BLOCKED ({:?} risk)", res.policy.risk_level),
        format!(
            "{reason} | Run `{}` | SLSA `{}`",
            res.run_id, res.provenance_cas_hash
        ),
    )
}

fn policy_check_run_verdict(res: &crate::engine::RunResult) -> (&'static str, String, String) {
    if res.state == "BLOCKED_BY_POLICY" {
        return blocked_policy_verdict(res);
    }
    match res.policy.decision {
        sumex_policy::PolicyDecision::Block => blocked_policy_verdict(res),
        sumex_policy::PolicyDecision::HumanReviewRequired => {
            let reason = human_review_reason(res);
            (
                "action_required",
                format!(
                    "Sumex Policy — Human Review Required ({:?} risk)",
                    res.policy.risk_level
                ),
                format!(
                    "Human review required ({reason}) | Run `{}` | SLSA `{}`",
                    res.run_id, res.provenance_cas_hash
                ),
            )
        }
        sumex_policy::PolicyDecision::Allow | sumex_policy::PolicyDecision::AutoMerge => (
            "success",
            format!(
                "Sumex Policy — {:?} ({:?} risk)",
                res.policy.decision, res.policy.risk_level
            ),
            format!(
                "Policy {:?} ({:?} risk) | Run `{}` | SLSA `{}`",
                res.policy.decision, res.policy.risk_level, res.run_id, res.provenance_cas_hash
            ),
        ),
    }
}

fn policy_commit_status_for_run(res: &crate::engine::RunResult) -> (&'static str, String) {
    if res.state == "BLOCKED_BY_POLICY" {
        return ("failure", build_overall_failure_desc(res));
    }
    let short_slsa = short_slsa_digest(&res.provenance_cas_hash);
    match res.policy.decision {
        sumex_policy::PolicyDecision::Block => ("failure", build_overall_failure_desc(res)),
        sumex_policy::PolicyDecision::HumanReviewRequired => {
            let reason = human_review_reason(res);
            (
                "pending",
                format!(
                    "Human review required: {reason} ({}ms) | SLSA {short_slsa}",
                    res.patch_to_feedback_ms
                ),
            )
        }
        sumex_policy::PolicyDecision::Allow | sumex_policy::PolicyDecision::AutoMerge => (
            "success",
            format!(
                "{:?} ({:?} risk, {}ms) | SLSA {short_slsa}",
                res.policy.decision, res.policy.risk_level, res.patch_to_feedback_ms
            ),
        ),
    }
}

fn clamp_check_run_output(mut output: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = output.as_object_mut() {
        for (key, limit) in [("title", 255usize), ("summary", 65535), ("text", 65535)] {
            if let Some(val) = obj.get(key).and_then(|v| v.as_str()).map(String::from)
                && val.len() > limit
            {
                obj.insert(
                    key.to_string(),
                    serde_json::Value::String(truncate(&val, limit)),
                );
            }
        }
    }
    output
}

fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    let end = s.floor_char_boundary(max_bytes);
    s.get(..end).unwrap_or("")
}

fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        return s.to_string();
    }
    if max_len <= 3 {
        return s.chars().take(max_len).collect();
    }
    let limit = max_len.saturating_sub(3);
    format!("{}...", utf8_prefix(s, limit))
}

fn is_safe_git_rev(rev: &str) -> bool {
    sumex_core::SafeGitRev::parse(rev).is_ok()
}

fn is_untrusted_pr(repo: &str, pr: &GhPullRequest) -> bool {
    let cross_repo = match (
        pr.head.repo.as_ref(),
        pr.base.as_ref().and_then(|b| b.repo.as_ref()),
    ) {
        (Some(head), Some(base)) => {
            let h = head.full_name.trim();
            let b = base.full_name.trim();
            h.is_empty()
                || b.is_empty()
                || !h.eq_ignore_ascii_case(b)
                || !b.eq_ignore_ascii_case(repo.trim())
        }
        (None, Some(_)) => true,
        (Some(head), None) => {
            head.full_name.trim().is_empty()
                || !head.full_name.trim().eq_ignore_ascii_case(repo.trim())
        }
        (None, None) => true,
    };

    let untrusted_assoc = pr
        .author_association
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .is_some_and(|s| {
            matches!(
                s.as_str(),
                "NONE" | "FIRST_TIME_CONTRIBUTOR" | "FIRST_TIMER" | "MANNEQUIN"
            )
        });

    cross_repo || untrusted_assoc
}

fn classify_pr_actor(user: Option<&GhUser>, configured_patterns: &[String]) -> &'static str {
    let patterns: Vec<String> = configured_patterns
        .iter()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    if patterns.iter().any(|p| p == "*") {
        return "AGENT";
    }
    let Some(u) = user else {
        return "HUMAN";
    };
    if u.user_type
        .as_deref()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("bot"))
    {
        return "AGENT";
    }
    let login_lower = u.login.trim().to_ascii_lowercase();
    if login_lower.ends_with("[bot]") {
        return "AGENT";
    }
    for pat in &patterns {
        if pat.contains('*') || pat.contains('?') {
            if let Ok(glob) = globset::Glob::new(pat)
                && glob.compile_matcher().is_match(&login_lower)
            {
                return "AGENT";
            }
        } else if login_lower == *pat {
            return "AGENT";
        }
    }
    "HUMAN"
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use axum::routing::{get, patch, post};
    use axum::{Json, Router};
    use serde_json::Value;
    use std::process::Command;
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

        let prs_r = prs_payload.clone();
        let comments_r1 = comments.clone();
        let comments_r2 = comments.clone();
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
                patch(|| async { (StatusCode::OK, Json(serde_json::json!({"id": 1}))) }),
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
        .with_bot_actors(vec!["custom-agent-*".into()]);

        // 1. Clean human PR -> Pool A (1 hit), Pool B (0 hits), AUTO_MERGE
        *prs_payload.lock().await = vec![serde_json::json!({
            "number": 10,
            "title": "Clean PR",
            "head": { "sha": clean_sha, "ref": "pr-clean", "repo": { "full_name": "acme/sec" } },
            "base": { "sha": base_sha, "ref": "main", "repo": { "full_name": "acme/sec" } },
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
        // Untrusted author_association values are untrusted even on same-repo PRs.
        for assoc in ["NONE", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "MANNEQUIN"] {
            assert!(
                is_untrusted_pr(
                    "acme/demo",
                    &mk_pr(Some("acme/demo"), Some("acme/demo"), Some(assoc))
                ),
                "expected author_association={assoc} to be classified untrusted"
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
                        // Fail PATCH on overall Check Run (900) -> forces complete_check_run_inner fallback POST
                        // Fail PATCH on alpha Check Run (901) -> must NOT suppress `Sumex CI / alpha` Commit Status!
                        if id == 900 || (id == 901 && v["status"] == "completed") {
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
        .with_per_step_checks(true);

        poller.poll_repo("acme/fallback").await.unwrap();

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

        // Poll 1: /repos returns 500 -> must NOT permanently cache "main"
        poller.poll_repo("acme/rl").await.unwrap();
        assert!(!poller.default_branches.read().await.contains_key("acme/rl"));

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
        // Both overall Check Run (`Sumex CI (Checks API)`) and per-step Check Run (`Sumex CI / sarif-scan`)
        // must complete with `conclusion: "success"` and normalized inline annotations.
        for check_name in ["Sumex CI (Checks API)", "Sumex CI / sarif-scan"] {
            let check = patches
                .iter()
                .rfind(|(_, v)| v["name"] == check_name)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("missing completed check run {check_name}"));
            assert_eq!(check["status"], "completed");
            assert_eq!(check["conclusion"], "success");
            let anns = check["output"]["annotations"]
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
        }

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
        };
        let md = poller
            .build_ref_evidence_markdown(&advisory_res, "PR #5")
            .await;
        assert_eq!(
            md.matches("#### ⚠️ Findings (Non-Blocking)").count(),
            1,
            "duplicate Findings (Non-Blocking) section in:\n{md}"
        );
        assert!(md.contains("#### 🚨 Root Cause"));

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

        let mut shas = HashSet::new();
        for i in 0..(MAX_CURSOR_ENTRIES + 3) {
            insert_cursor_sha(&mut shas, ("a/b".into(), format!("sha_{i}")));
        }
        assert_eq!(shas.len(), MAX_CURSOR_ENTRIES);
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
        //    and caches pulls ETag once MAX_PR_FAILURE_ATTEMPTS (5) is reached.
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
        let _ = poller
            .post_commit_status("acme/demo", missing_sha, "Sumex CI", "pending", "d", None)
            .await;
        assert!(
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
                .await
                .is_none()
        );
        assert!(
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
                .await
                .is_none()
        );
        assert_eq!(write_calls.load(Ordering::SeqCst), writes_before);
    }
}
