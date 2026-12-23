// SPDX-License-Identifier: Apache-2.0

use super::api::{
    GhBranchInfo, GhPullRequest, GhTagInfo, GhUser, MAX_RATE_LIMIT_BACKOFF_MS, PaginatedFetch,
};
use super::checks::{truncate, utf8_prefix};
use super::git_mirror::{
    is_safe_git_rev, read_pipeline_ts_from_commit, repo_commit_has_release_stage,
    validate_repo_slug,
};
use super::{EvaluatedEventRecord, EvaluatedPrRecord, GitHubPoller};
use crate::engine::{PatchSubmission, TrustedExecutionOptions};
use anyhow::{Context, Result};
use reqwest::StatusCode;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use sumex_core::Stage;
use sumex_core::cas::unix_now_ms;
use sumex_policy::AuditActor;
use tracing::{info, warn};

pub(super) const MAX_PR_FAILURE_ENTRIES: usize = 4096;
pub(super) const MAX_PR_FAILURE_ATTEMPTS: u32 = 3;
pub(super) const PR_FAILURE_INITIAL_BACKOFF_MS: u64 = 60_000;
pub(super) const DEFAULT_BRANCH_CACHE_TTL_MS: u64 = 30 * 60 * 1000;
pub(super) const MAX_TELEMETRY_RECORDS: usize = 500;
pub(super) const MAX_CURSOR_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy)]
pub(super) struct PrFailureBackoff {
    pub(super) attempts: u32,
    pub(super) next_retry_ms: u64,
}

pub(super) fn push_capped<T>(buf: &mut Vec<T>, item: T, max_len: usize) {
    buf.push(item);
    if buf.len() > max_len {
        let excess = buf.len() - max_len;
        buf.drain(..excess);
    }
}

pub(super) fn insert_cursor_sha(set: &mut HashSet<(String, String)>, key: (String, String)) {
    if set.len() >= MAX_CURSOR_ENTRIES && !set.contains(&key) {
        let remove_n = (set.len() + 1).saturating_sub(MAX_CURSOR_ENTRIES);
        let to_drop: Vec<_> = set.iter().take(remove_n).cloned().collect();
        for k in to_drop {
            set.remove(&k);
        }
    }
    set.insert(key);
}

pub(super) fn insert_cursor_pr_key(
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

pub(super) fn insert_cursor_tag(
    map: &mut HashMap<String, HashSet<String>>,
    repo: &str,
    tag: String,
) {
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

pub(super) fn insert_cursor_branch_head(
    map: &mut HashMap<String, String>,
    repo: String,
    sha: String,
) {
    if map.len() >= MAX_CURSOR_ENTRIES
        && !map.contains_key(&repo)
        && let Some(k) = map.keys().next().cloned()
    {
        map.remove(&k);
    }
    map.insert(repo, sha);
}

pub(super) fn is_untrusted_pr(repo: &str, pr: &GhPullRequest) -> bool {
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

pub(super) fn classify_pr_actor(
    user: Option<&GhUser>,
    configured_patterns: &[String],
) -> &'static str {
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

pub(super) fn is_pr_backoff_active(now_ms: u64, next_retry_ms: u64) -> bool {
    now_ms < next_retry_ms
}

impl GitHubPoller {
    pub(super) async fn persist_cursors(&self) {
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

    pub(super) fn http_client(&self) -> Result<&reqwest::Client> {
        self.http
            .as_ref()
            .map_err(|err| anyhow::anyhow!("GitHub HTTP client unavailable: {err}"))
    }

    pub(super) fn repo_lock(&self, repo: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.repo_locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(repo.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub(super) fn mirror_lock(&self, repo: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.mirror_locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(repo.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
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

    pub(super) async fn poll_open_prs(&self, repo: &str, token: Option<&str>) -> Result<()> {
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
            // Immediately cancel any obsolete in-flight run for an older SHA on this PR and reset
            // stale failure backoff entries so a fresh commit starts cleanly at attempt 1.
            self.cancel_superseded_pr_run(repo, pr.number, &pr.head.sha);
            self.pr_failures
                .write()
                .await
                .retain(|(r, n, s), _| !(r == repo && *n == pr.number && s != &pr.head.sha));
            let prior_attempts =
                if let Some(backoff) = self.pr_failures.read().await.get(&fail_key).copied() {
                    if backoff.attempts >= self.max_pr_failure_attempts {
                        continue;
                    }
                    if is_pr_backoff_active(now_ms, backoff.next_retry_ms) {
                        // Keep pulls ETag uncached while a failed PR is cooling down so it is retried after backoff expires.
                        all_succeeded = false;
                        continue;
                    }
                    backoff.attempts
                } else {
                    0
                };

            let next_attempt = prior_attempts.saturating_add(1);
            match self.process_pr(repo, &pr, next_attempt).await {
                Ok(()) => {
                    self.pr_failures.write().await.remove(&fail_key);
                    insert_cursor_sha(&mut *self.seen_shas.write().await, key);
                    insert_cursor_pr_key(
                        &mut self.cursors.write().await.seen_pr_keys,
                        detailed_key,
                    );
                    self.persist_cursors().await;
                }
                Err(e) if crate::engine::is_run_cancelled_error(&e) => {
                    // Superseded by a newer commit SHA: do not penalize retry backoff or cache ETag.
                    all_succeeded = false;
                    info!(
                        repo = %repo,
                        pr = pr.number,
                        sha = %pr.head.sha,
                        "PR run cancelled because a newer commit superseded it"
                    );
                }
                Err(e) => {
                    let redacted_err = self.sanitize_error(&format!("{e:#}"), token);
                    let non_retryable_timeout =
                        super::checks::is_non_retryable_step_timeout(&redacted_err);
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
                        entry.attempts = if non_retryable_timeout {
                            self.max_pr_failure_attempts
                        } else {
                            entry.attempts.saturating_add(1)
                        };
                        let exp_shift = entry.attempts.saturating_sub(1).min(6);
                        let delay_ms = self
                            .pr_failure_initial_backoff_ms
                            .saturating_mul(1u64 << exp_shift)
                            .min(MAX_RATE_LIMIT_BACKOFF_MS);
                        entry.next_retry_ms = unix_now_ms().saturating_add(delay_ms);
                        entry.attempts
                    };
                    if attempts < self.max_pr_failure_attempts {
                        all_succeeded = false;
                    }
                    warn!(
                        repo = %repo,
                        pr = pr.number,
                        sha = %pr.head.sha,
                        attempts,
                        max_attempts = self.max_pr_failure_attempts,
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

    pub(super) async fn poll_default_branch(&self, repo: &str, token: Option<&str>) -> Result<()> {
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
                return Err(e);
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

    pub(super) async fn poll_release_tags(&self, repo: &str, token: Option<&str>) -> Result<()> {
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

    pub(super) async fn process_pr(
        &self,
        repo: &str,
        pr: &GhPullRequest,
        attempt: u32,
    ) -> Result<()> {
        struct ActivePrRunGuard {
            runs: Arc<std::sync::Mutex<HashMap<(String, u64), super::ActivePrRun>>>,
            key: (String, u64),
            head_sha: String,
        }
        impl Drop for ActivePrRunGuard {
            fn drop(&mut self) {
                let mut guard = self.runs.lock().unwrap_or_else(|p| p.into_inner());
                if guard
                    .get(&self.key)
                    .is_some_and(|active| active.head_sha == self.head_sha)
                {
                    guard.remove(&self.key);
                }
            }
        }
        struct WatcherAbortGuard(Option<tokio::task::JoinHandle<()>>);
        impl Drop for WatcherAbortGuard {
            fn drop(&mut self) {
                if let Some(handle) = self.0.take() {
                    handle.abort();
                }
            }
        }

        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let run_key = (repo.to_string(), pr.number);
        {
            let mut guard = self
                .active_pr_runs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(prev) = guard.get(&run_key)
                && prev.head_sha != pr.head.sha
            {
                let _ = prev.cancel_tx.send(true);
            }
            guard.insert(
                run_key.clone(),
                super::ActivePrRun {
                    head_sha: pr.head.sha.clone(),
                    cancel_tx: cancel_tx.clone(),
                },
            );
        }
        let _active_guard = ActivePrRunGuard {
            runs: Arc::clone(&self.active_pr_runs),
            key: run_key,
            head_sha: pr.head.sha.clone(),
        };

        info!(
            repo = %repo,
            pr = pr.number,
            sha = %pr.head.sha,
            branch = %pr.head.git_ref,
            attempt,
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
                self.report_runner_error(super::checks::RunnerErrorReport {
                    repo,
                    pr_number: pr.number,
                    sha: &pr.head.sha,
                    check_run_id,
                    err: &e,
                    active_token: token.as_deref(),
                    attempt,
                    max_attempts: self.max_pr_failure_attempts,
                })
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

        let _watcher_guard =
            WatcherAbortGuard(self.supersede_watch_interval.and_then(|interval| {
                let client = self.http.as_ref().ok()?.clone();
                let url = format!(
                    "{}/repos/{}/pulls/{}",
                    self.config.api_base_url.trim_end_matches('/'),
                    repo,
                    pr.number
                );
                let expected_sha = pr.head.sha.clone();
                let tok = token.clone();
                let tx = cancel_tx.clone();
                Some(tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(interval);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    // Delay the initial tick by `interval` so fast runs emit zero extra API calls.
                    ticker.tick().await;
                    let mut etag: Option<String> = None;
                    loop {
                        ticker.tick().await;
                        if *tx.borrow() {
                            break;
                        }
                        let mut req = client
                            .get(&url)
                            .header("Accept", "application/vnd.github+json")
                            .header("X-GitHub-Api-Version", "2022-11-28");
                        if let Some(ref t) = tok {
                            req = req.bearer_auth(t);
                        }
                        if let Some(ref e) = etag {
                            req = req.header("If-None-Match", e);
                        }
                        let Ok(resp) = req.send().await else {
                            continue;
                        };
                        if resp.status() == StatusCode::NOT_MODIFIED {
                            continue;
                        }
                        if !resp.status().is_success() {
                            continue;
                        }
                        if let Some(new_etag) = resp
                            .headers()
                            .get(reqwest::header::ETAG)
                            .and_then(|v| v.to_str().ok())
                        {
                            etag = Some(new_etag.to_string());
                        }
                        let Ok(doc) = crate::http_util::read_capped_json::<serde_json::Value>(
                            resp,
                            crate::http_util::MAX_API_RESPONSE_BYTES,
                        )
                        .await
                        else {
                            continue;
                        };
                        let head_changed = doc
                            .pointer("/head/sha")
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| s != expected_sha);
                        let closed = doc
                            .get("state")
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| !s.eq_ignore_ascii_case("open"));
                        if head_changed || closed {
                            let _ = tx.send(true);
                            break;
                        }
                    }
                }))
            }));

        let (run_res, step_checks_outcome) = self
            .execute_with_live_step_checks(
                repo,
                &pr.head.sha,
                "Sumex CI",
                &mirror_path,
                PatchSubmission {
                    repo_id: mirror_path.to_string_lossy().to_string(),
                    base_commit: pr.head.sha.clone(),
                    unified_diff: unified_diff.clone(),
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
                    cancel_rx: Some(cancel_rx),
                    pr_key: Some(format!("pr#{}", pr.number)),
                    pr_number: Some(pr.number),
                    head_sha: Some(pr.head.sha.clone()),
                },
            )
            .await;
        drop(_watcher_guard);

        match run_res {
            Ok(res) => {
                let semantic_diff =
                    if let Some(base) = pr.base.as_ref().filter(|b| !b.sha.trim().is_empty()) {
                        let _ = self
                            .ensure_commit_in_mirror(
                                repo,
                                &mirror_path,
                                &base.sha,
                                Some(base.git_ref.as_str()),
                                token.as_deref(),
                            )
                            .await;
                        super::git_mirror::compute_pr_semantic_ast_diff(
                            &mirror_path,
                            &base.sha,
                            &pr.head.sha,
                            &unified_diff,
                        )
                        .await
                    } else {
                        None
                    };

                // Build rich Markdown evidence (review synthesis + table + collapsible raw logs pulled from CAS)
                let evidence_md = self
                    .build_evidence_markdown_with_review(&res, pr.number, semantic_diff.as_ref())
                    .await;

                // Post/update a single PR evidence comment on GitHub (zero public URL required on the runner host!)
                // and use its GitHub html_url as `target_url` so "Details" works on every Commit Status.
                let evidence_url = self
                    .upsert_pr_evidence_comment(repo, pr.number, &evidence_md)
                    .await
                    .ok()
                    .flatten();

                // Complete native GitHub Check Run (`PATCH` in-progress -> completed)
                let check_res = self
                    .complete_res_check_run(
                        repo,
                        "Sumex CI (Checks API)",
                        &pr.head.sha,
                        check_run_id,
                        &res,
                        &evidence_md,
                    )
                    .await;

                let status_res = self
                    .post_run_commit_status(
                        repo,
                        &pr.head.sha,
                        "Sumex CI",
                        &res,
                        "Passed",
                        evidence_url.as_deref(),
                    )
                    .await;

                self.report_policy_check_with_review(
                    repo,
                    &pr.head.sha,
                    &res,
                    evidence_url.as_deref(),
                    semantic_diff.as_ref(),
                )
                .await;

                // Fallback per-step Commit Statuses when native per-step Check Runs were not posted
                self.post_missing_step_commit_statuses(
                    repo,
                    &pr.head.sha,
                    &res,
                    &step_checks_outcome.step_urls,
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

                super::checks::check_terminal_delivery_status(
                    self.config.dry_run_status,
                    check_run_id.is_some(),
                    &check_res,
                    &status_res,
                    &step_checks_outcome.unresolved_checks,
                )?;
            }
            Err(e) if crate::engine::is_run_cancelled_error(&e) => {
                let _ = self
                    .complete_check_run(
                        repo,
                        "Sumex CI (Checks API)",
                        &pr.head.sha,
                        check_run_id,
                        "cancelled",
                        serde_json::json!({
                            "title": truncate(&format!("Sumex CI — Superseded (PR #{})", pr.number), 255),
                            "summary": "Run was cancelled because a newer commit was pushed to this pull request.",
                        }),
                    )
                    .await;
                return Err(e);
            }
            Err(e) => {
                let effective_attempt =
                    if super::checks::is_non_retryable_step_timeout(&format!("{e:#}")) {
                        self.max_pr_failure_attempts
                    } else {
                        attempt
                    };
                self.report_runner_error(super::checks::RunnerErrorReport {
                    repo,
                    pr_number: pr.number,
                    sha: &pr.head.sha,
                    check_run_id,
                    err: &e,
                    active_token: token.as_deref(),
                    attempt: effective_attempt,
                    max_attempts: self.max_pr_failure_attempts,
                })
                .await;
                return Err(e);
            }
        }

        let _ = &pr.title;
        Ok(())
    }

    pub(super) async fn process_branch_push(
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

        let (run_res, step_checks_outcome) = self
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
        let check_res = self
            .complete_res_check_run(
                repo,
                "Sumex CI/CD (Checks API)",
                sha,
                check_run_id,
                &res,
                &evidence_md,
            )
            .await;
        let check_url = check_res.as_ref().ok().and_then(|u| u.as_deref());

        let status_res = self
            .post_run_commit_status(
                repo,
                sha,
                "Sumex CI",
                &res,
                "Branch CI/CD passed",
                check_url,
            )
            .await;

        self.report_policy_check(repo, sha, &res, check_url).await;

        self.post_missing_step_commit_statuses(
            repo,
            sha,
            &res,
            &step_checks_outcome.step_urls,
            check_url,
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

        super::checks::check_terminal_delivery_status(
            self.config.dry_run_status,
            check_run_id.is_some(),
            &check_res,
            &status_res,
            &step_checks_outcome.unresolved_checks,
        )?;

        Ok(())
    }

    pub(super) async fn process_release_tag(&self, repo: &str, tag: &str, sha: &str) -> Result<()> {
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

        let (run_res, step_checks_outcome) = self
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
        let check_res = self
            .complete_res_check_run(
                repo,
                "Sumex Release (Checks API)",
                sha,
                check_run_id,
                &res,
                &evidence_md,
            )
            .await;
        let check_url = check_res.as_ref().ok().and_then(|u| u.as_deref());

        let status_res = self
            .post_run_commit_status(
                repo,
                sha,
                "Sumex Release",
                &res,
                &format!("Release {tag} passed"),
                check_url,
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

        super::checks::check_terminal_delivery_status(
            self.config.dry_run_status,
            check_run_id.is_some(),
            &check_res,
            &status_res,
            &step_checks_outcome.unresolved_checks,
        )?;

        Ok(())
    }
}
