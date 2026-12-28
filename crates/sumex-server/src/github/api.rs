// SPDX-License-Identifier: Apache-2.0

use super::GitHubPoller;
use super::actor::DEFAULT_BRANCH_CACHE_TTL_MS;
use super::git_mirror::{is_safe_git_rev, validate_repo_slug};
use anyhow::{Context, Result};
use reqwest::StatusCode;
use serde::Deserialize;
use std::collections::HashSet;
use sumex_core::cas::unix_now_ms;
use tracing::warn;

pub(super) const MAX_GITHUB_PAGES: usize = 50;
pub(super) const MAX_RATE_LIMIT_BACKOFF_MS: u64 = 3_600_000;

pub(super) const SUMEX_GITHUB_USER_AGENT: &str = concat!("sumex-ci/", env!("CARGO_PKG_VERSION"));

#[derive(Debug)]
pub(super) enum GitHubApiError {
    HttpStatus {
        url: String,
        status: StatusCode,
        body: String,
    },
}

impl std::fmt::Display for GitHubApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HttpStatus { url, status, body } => {
                write!(f, "GitHub API {url} returned {status}: {body}")
            }
        }
    }
}

impl std::error::Error for GitHubApiError {}

#[derive(Debug, Deserialize)]
pub(super) struct GhCommitSha {
    pub(super) sha: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct GhBranchInfo {
    pub(super) commit: GhCommitSha,
}

#[derive(Debug, Deserialize)]
pub(super) struct GhTagInfo {
    pub(super) name: String,
    pub(super) commit: GhCommitSha,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhRepoRef {
    #[serde(default)]
    pub(super) full_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhLabel {
    pub(super) name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhPullRequest {
    pub(super) number: u64,
    pub(super) title: String,
    pub(super) head: GhPrHead,
    #[serde(default)]
    pub(super) base: Option<GhPrBase>,
    pub(super) user: Option<GhUser>,
    #[serde(default)]
    pub(super) author_association: Option<String>,
    #[serde(default)]
    pub(super) updated_at: Option<String>,
    #[serde(default)]
    pub(super) labels: Vec<GhLabel>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhPrHead {
    pub(super) sha: String,
    #[serde(rename = "ref")]
    pub(super) git_ref: String,
    #[serde(default)]
    pub(super) repo: Option<GhRepoRef>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhPrBase {
    pub(super) sha: String,
    #[serde(default, rename = "ref")]
    pub(super) git_ref: String,
    #[serde(default)]
    pub(super) repo: Option<GhRepoRef>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhUser {
    pub(super) login: String,
    #[serde(default, rename = "type")]
    pub(super) user_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhCheckSuiteApp {
    pub(super) id: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhCheckSuite {
    pub(super) id: u64,
    pub(super) status: String,
    #[serde(default)]
    pub(super) conclusion: Option<String>,
    #[serde(default)]
    pub(super) created_at: Option<String>,
    #[serde(default)]
    pub(super) updated_at: Option<String>,
    #[serde(default)]
    pub(super) latest_check_runs_count: u64,
    #[serde(default)]
    pub(super) app: Option<GhCheckSuiteApp>,
}

#[derive(Debug, Deserialize)]
pub(super) struct GhCheckSuitesResponse {
    #[serde(default)]
    pub(super) check_suites: Vec<GhCheckSuite>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhIssueComment {
    pub(super) id: u64,
    #[serde(default)]
    pub(super) body: Option<String>,
    #[serde(default)]
    pub(super) author_association: Option<String>,
    #[serde(default)]
    pub(super) user: Option<GhUser>,
    #[serde(default)]
    pub(super) performed_via_github_app: Option<serde_json::Value>,
    #[serde(default)]
    pub(super) created_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhCollaboratorPermission {
    #[serde(default)]
    pub(super) permission: Option<String>,
    #[serde(default)]
    pub(super) role_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GhIssueEvent {
    #[serde(default)]
    pub(super) event: String,
    #[serde(default)]
    pub(super) label: Option<GhLabel>,
    #[serde(default)]
    pub(super) actor: Option<GhUser>,
}

pub(super) fn is_valid_github_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 64
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(super) fn is_write_or_higher_permission(
    permission: Option<&str>,
    role_name: Option<&str>,
) -> bool {
    if let Some(role) = role_name
        && matches!(
            role.trim().to_ascii_lowercase().as_str(),
            "read" | "triage" | "none"
        )
    {
        return false;
    }
    permission.is_some_and(|perm| {
        matches!(
            perm.trim().to_ascii_lowercase().as_str(),
            "admin" | "maintain" | "write"
        )
    })
}

pub(super) fn encode_github_label_segment(label: &str) -> Option<String> {
    if label.is_empty() || label.len() > 100 || label == "." || label == ".." {
        return None;
    }
    let mut out = String::with_capacity(label.len() + 4);
    for b in label.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else if b == b':' {
            out.push_str("%3A");
        } else {
            return None;
        }
    }
    Some(out)
}

pub(super) enum PaginatedFetch<T> {
    NotModified,
    NotFound,
    Items {
        items: Vec<T>,
        etag: Option<String>,
        truncated: bool,
        cycle_detected: bool,
        pages_fetched: usize,
    },
}

/// Converts proleptic Gregorian `(year, month, day)` to days since Unix epoch 1970-01-01 (Howard Hinnant).
pub(super) fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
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
pub(super) fn parse_http_date_unix_secs(raw: &str) -> Option<u64> {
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
pub(super) fn parse_rfc3339_utc_ms(raw: &str) -> Option<u64> {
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

pub(super) fn is_secondary_rate_limit_body(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("secondary rate limit")
        || lower.contains("abuse detection")
        || lower.contains("api rate limit exceeded")
}

pub(super) fn is_rate_limit_response(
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

pub(super) fn compute_rate_limit_until_ms_with_body(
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
            let backoff_ms = target_ms
                .saturating_sub(now_ms)
                .clamp(1000, MAX_RATE_LIMIT_BACKOFF_MS);
            return Some(now_ms.saturating_add(backoff_ms));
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

pub(super) fn parse_next_link(
    headers: &reqwest::header::HeaderMap,
    api_base: &str,
) -> Option<String> {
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

pub(super) fn resolve_same_origin_url(base_url: &reqwest::Url, candidate: &str) -> Option<String> {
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

pub(super) fn is_default_branch_cache_fresh(now_ms: u64, cached_at: u64) -> bool {
    now_ms.saturating_sub(cached_at) < DEFAULT_BRANCH_CACHE_TTL_MS
}

impl GitHubPoller {
    /// Returns remaining GitHub API rate-limit backoff duration in milliseconds (`0` when clear).
    pub async fn rate_limit_remaining_ms(&self) -> u64 {
        self.rate_limit_until_ms
            .read()
            .await
            .saturating_sub(unix_now_ms())
    }

    pub(super) async fn record_rate_limit(
        &self,
        status: StatusCode,
        headers: &reqwest::header::HeaderMap,
    ) {
        self.record_rate_limit_with_body(status, headers, None)
            .await;
    }

    pub(super) async fn record_rate_limit_with_body(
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

    pub(super) async fn ensure_rate_limit_ok(&self) -> Result<()> {
        let rem = self.rate_limit_remaining_ms().await;
        if rem > 0 {
            anyhow::bail!("GitHub API rate-limit backoff active ({rem} ms remaining)");
        }
        Ok(())
    }

    pub(super) async fn fetch_paginated_json<T: serde::de::DeserializeOwned>(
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
        let mut pages_fetched = 0usize;
        let mut truncated = false;
        let mut cycle_detected = false;

        for page in 0usize.. {
            let Some(url) = next_url.take() else {
                break;
            };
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
                return Err(GitHubApiError::HttpStatus { url, status, body }.into());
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
            pages_fetched = page + 1;
            next_url = following;
        }

        Ok(PaginatedFetch::Items {
            items,
            etag: page1_etag,
            truncated,
            cycle_detected,
            pages_fetched,
        })
    }

    pub(super) async fn fetch_paginated_json_with_401_retry<T: serde::de::DeserializeOwned>(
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
            Err(e)
                if self.config.app_auth.is_some()
                    && e.downcast_ref::<GitHubApiError>().is_some_and(|ge| {
                        matches!(
                            ge,
                            GitHubApiError::HttpStatus { status, .. }
                                if *status == StatusCode::UNAUTHORIZED
                        )
                    }) =>
            {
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

    pub(super) async fn resolve_default_branch(
        &self,
        repo: &str,
        token: Option<&str>,
    ) -> Result<String> {
        validate_repo_slug(repo)?;
        let now_ms = unix_now_ms();
        let stale_cached = match self.default_branches.read().await.get(repo) {
            Some((b, cached_at)) if is_default_branch_cache_fresh(now_ms, *cached_at) => {
                return Ok(b.clone());
            }
            Some((b, _)) => Some(b.clone()),
            None => None,
        };
        let fallback_or_err = |reason: String| -> Result<String> {
            if let Some(ref stale) = stale_cached {
                warn!(
                    repo = %repo,
                    branch = %stale,
                    reason = %reason,
                    "failed refreshing default branch; reusing previously cached branch"
                );
                return Ok(stale.clone());
            }
            Err(anyhow::anyhow!(
                "unable to resolve default branch for {repo}: {reason}"
            ))
        };
        if self.rate_limit_remaining_ms().await > 0 {
            return fallback_or_err("GitHub rate limit active".to_string());
        }
        let url = format!(
            "{}/repos/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo
        );
        let http = match self.http_client() {
            Ok(client) => client,
            Err(e) => return fallback_or_err(e.to_string()),
        };
        let mut active_token = token.map(String::from);
        let mut retried_401 = false;
        let resp = loop {
            let mut req = http
                .get(&url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(ref tok) = active_token {
                req = req.bearer_auth(tok);
            }
            let r = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let msg = self.sanitize_error(&e.to_string(), active_token.as_deref());
                    return fallback_or_err(msg);
                }
            };
            if r.status() == StatusCode::UNAUTHORIZED
                && self.config.app_auth.is_some()
                && !retried_401
            {
                retried_401 = true;
                self.invalidate_auth_token(repo).await;
                active_token = match self.resolve_auth_token(repo).await {
                    Ok(t) => t,
                    Err(e) => return fallback_or_err(format!("401 token refresh failed: {e}")),
                };
                continue;
            }
            break r;
        };
        let status = resp.status();
        self.record_rate_limit(status, resp.headers()).await;
        if status != StatusCode::OK {
            return fallback_or_err(format!("HTTP {status}"));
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
            return fallback_or_err("missing or invalid default_branch in response".to_string());
        };
        self.default_branches
            .write()
            .await
            .insert(repo.to_string(), (branch.clone(), unix_now_ms()));
        Ok(branch)
    }

    pub(super) async fn fetch_commit_check_suites(
        &self,
        repo: &str,
        sha: &str,
        app_id: u64,
        token: Option<&str>,
    ) -> Result<Option<Vec<GhCheckSuite>>> {
        validate_repo_slug(repo)?;
        if !is_safe_git_rev(sha) {
            anyhow::bail!("unsafe commit revision '{sha}' for {repo}");
        }
        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(None);
        }
        let url = format!(
            "{}/repos/{}/commits/{}/check-suites?app_id={}&per_page=100",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            sha,
            app_id
        );
        let etag_key = format!("check-suites:{repo}:{sha}");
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
            let r = req
                .send()
                .await
                .context("GitHub API GET commit check-suites failed")?;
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
            return Ok(None);
        }
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
                .await;
            self.etags.write().await.remove(&etag_key);
            return Ok(None);
        }
        if !status.is_success() {
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
                .await;
            self.etags.write().await.remove(&etag_key);
            let body = self.sanitize_error(&raw_body, active_token.as_deref());
            anyhow::bail!("GitHub API {url} returned {status}: {body}");
        }
        self.record_rate_limit(status, &headers).await;
        let response_etag = headers
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let parsed: GhCheckSuitesResponse = match crate::http_util::read_capped_json(
            resp,
            crate::http_util::MAX_API_RESPONSE_BYTES,
        )
        .await
        {
            Ok(doc) => doc,
            Err(e) => {
                self.etags.write().await.remove(&etag_key);
                return Err(e);
            }
        };
        if let Some(etag) = response_etag {
            self.etags.write().await.insert(etag_key, etag);
        }
        let matching = parsed
            .check_suites
            .into_iter()
            .filter(|suite| suite.app.as_ref().is_some_and(|a| a.id == app_id))
            .collect();
        Ok(Some(matching))
    }

    async fn send_github_request_with_401_retry(
        &self,
        repo: &str,
        method: reqwest::Method,
        url: &str,
        token: Option<&str>,
    ) -> Result<(reqwest::Response, Option<String>)> {
        let mut active_token = token.map(String::from);
        for attempt in 0..2usize {
            let mut req = self
                .http_client()?
                .request(method.clone(), url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(tok) = active_token.as_deref() {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .with_context(|| format!("GitHub API {method} {url} failed"))?;
            if resp.status() == StatusCode::UNAUTHORIZED
                && self.config.app_auth.is_some()
                && attempt == 0
            {
                self.invalidate_auth_token(repo).await;
                active_token = self.resolve_auth_token(repo).await?;
                continue;
            }
            return Ok((resp, active_token));
        }
        unreachable!("bounded 2-attempt loop always returns on attempt 1")
    }

    /// Queries GitHub collaborator permission level (`write`, `maintain`, or `admin`).
    /// Returns `Ok(Some(bool))` on HTTP 200, `Ok(None)` on 403/404/422 (fail closed),
    /// and `Err` on transient network or 5xx errors so callers avoid caching outages.
    pub(super) async fn fetch_collaborator_permission(
        &self,
        repo: &str,
        login: &str,
        token: Option<&str>,
    ) -> Result<Option<bool>> {
        validate_repo_slug(repo)?;
        if !is_valid_github_login(login) {
            return Ok(None);
        }
        self.ensure_rate_limit_ok().await?;
        let url = format!(
            "{}/repos/{}/collaborators/{}/permission",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            login
        );
        let (resp, active_token) = self
            .send_github_request_with_401_retry(repo, reqwest::Method::GET, &url, token)
            .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        if matches!(
            status,
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
                .await;
            return Ok(None);
        }
        if !status.is_success() {
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
                .await;
            let body = self.sanitize_error(&raw_body, active_token.as_deref());
            return Err(GitHubApiError::HttpStatus { url, status, body }.into());
        }
        self.record_rate_limit(status, &headers).await;
        let parsed: GhCollaboratorPermission =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await?;
        Ok(Some(is_write_or_higher_permission(
            parsed.permission.as_deref(),
            parsed.role_name.as_deref(),
        )))
    }

    /// Removes a label from a pull request unless `dry_run_status` is enabled.
    pub(super) async fn remove_pr_label(
        &self,
        repo: &str,
        pr_number: u64,
        label: &str,
        token: Option<&str>,
    ) -> Result<()> {
        if self.config.dry_run_status {
            return Ok(());
        }
        validate_repo_slug(repo)?;
        let Some(encoded_label) = encode_github_label_segment(label) else {
            anyhow::bail!("unsafe GitHub label segment '{label}'");
        };
        self.ensure_rate_limit_ok().await?;
        let url = format!(
            "{}/repos/{}/issues/{}/labels/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            pr_number,
            encoded_label
        );
        let (resp, active_token) = self
            .send_github_request_with_401_retry(repo, reqwest::Method::DELETE, &url, token)
            .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        if matches!(
            status,
            StatusCode::OK | StatusCode::NO_CONTENT | StatusCode::NOT_FOUND
        ) {
            self.record_rate_limit(status, &headers).await;
            return Ok(());
        }
        let raw_body =
            crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
        self.record_rate_limit_with_body(status, &headers, Some(&raw_body))
            .await;
        let body = self.sanitize_error(&raw_body, active_token.as_deref());
        Err(GitHubApiError::HttpStatus { url, status, body }.into())
    }

    /// Fetches issue events for a pull request to verify who applied `sumex:queue`.
    pub(super) async fn fetch_pr_issue_events(
        &self,
        repo: &str,
        pr_number: u64,
        token: Option<&str>,
    ) -> Result<Vec<GhIssueEvent>> {
        validate_repo_slug(repo)?;
        let url = format!(
            "{}/repos/{}/issues/{}/events?per_page=100",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            pr_number
        );
        match self
            .fetch_paginated_json_with_401_retry::<GhIssueEvent>(
                repo, &url, token, None, true, false,
            )
            .await?
        {
            PaginatedFetch::Items { items, .. } => Ok(items),
            PaginatedFetch::NotFound | PaginatedFetch::NotModified => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::SumexEngine;
    use crate::github::GitHubConfig;
    use axum::Router;
    use axum::extract::State;
    use axum::routing::get;
    use std::sync::Arc;
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    #[test]
    fn issue_319_days_from_civil_and_date_parsers_cover_boundaries() {
        assert_eq!(days_from_civil(2024, 0, 15), None);
        assert_eq!(days_from_civil(2024, 13, 15), None);
        assert_eq!(days_from_civil(2024, 5, 0), None);
        assert_eq!(days_from_civil(2024, 5, 32), None);
        assert_eq!(days_from_civil(-1, 12, 31), Some(-719_529));
        assert_eq!(days_from_civil(2024, 2, 29), Some(19_782));

        for (month, day_offset) in [
            ("Jan", 0u64),
            ("Feb", 31),
            ("Mar", 59),
            ("Apr", 90),
            ("May", 120),
            ("Jun", 151),
            ("Jul", 181),
            ("Aug", 212),
            ("Sep", 243),
            ("Oct", 273),
            ("Nov", 304),
            ("Dec", 334),
        ] {
            let hdr = format!("01 {month} 1970 00:00:00 GMT");
            assert_eq!(
                parse_http_date_unix_secs(&hdr),
                Some(day_offset * 86_400),
                "month={month}"
            );
        }
        assert_eq!(
            parse_http_date_unix_secs("Thu, 01 Jan 1970 00:00:00 GMT"),
            Some(0)
        );
        assert_eq!(
            parse_http_date_unix_secs("Thu, 01 Jan 1970 00:00:00 UTC"),
            Some(0)
        );
        assert_eq!(
            parse_http_date_unix_secs("Wed, 31 Dec 1969 23:59:59 GMT"),
            None
        );
        assert_eq!(
            parse_http_date_unix_secs("Thu, 01 Jan 1970 01:02:03 GMT"),
            Some(3_723)
        );
        assert_eq!(
            parse_http_date_unix_secs("Thu, 01 Jan 1970 23:59:60 GMT"),
            Some(86_400)
        );
        for bad in [
            "01 Jan 1970 00:00:00:01 GMT",
            "01 Jan 1970 24:00:00 GMT",
            "01 Jan 1970 25:00:00 GMT",
            "01 Jan 1970 00:60:00 GMT",
            "01 Jan 1970 00:61:00 GMT",
            "01 Jan 1970 00:00:61 GMT",
            "01 Jan 1970 00:00:62 GMT",
        ] {
            assert_eq!(parse_http_date_unix_secs(bad), None, "bad={bad}");
        }

        assert_eq!(parse_rfc3339_utc_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_utc_ms("1969-12-31T23:59:59Z"), None);
        assert_eq!(
            parse_rfc3339_utc_ms("1970-01-01T01:02:03Z"),
            Some(3_723_000)
        );
        assert_eq!(
            parse_rfc3339_utc_ms("1970-01-01T23:59:60Z"),
            Some(86_400_000)
        );
        for bad in [
            "2024-01-01T00:00:00:01Z",
            "2024-01-01T25:00:00Z",
            "2024-01-01T00:61:00Z",
            "2024-01-01T00:00:62Z",
        ] {
            assert_eq!(parse_rfc3339_utc_ms(bad), None, "bad={bad}");
        }
    }

    #[test]
    fn issue_319_rate_limit_and_link_header_guards() {
        let now_ms = 1_000_000u64;

        let mut retry_headers = reqwest::header::HeaderMap::new();
        retry_headers.insert(reqwest::header::RETRY_AFTER, "30".parse().unwrap());
        assert!(!is_rate_limit_response(StatusCode::OK, &retry_headers, ""));
        assert_eq!(
            compute_rate_limit_until_ms_with_body(StatusCode::OK, &retry_headers, None, now_ms),
            None
        );
        assert_eq!(
            compute_rate_limit_until_ms_with_body(
                StatusCode::SERVICE_UNAVAILABLE,
                &retry_headers,
                None,
                now_ms
            ),
            Some(now_ms + 30_000)
        );
        assert!(is_secondary_rate_limit_body("API rate limit exceeded"));

        let mut eq_reset = reqwest::header::HeaderMap::new();
        eq_reset.insert("x-ratelimit-remaining", "0".parse().unwrap());
        eq_reset.insert("x-ratelimit-reset", "1000".parse().unwrap());
        assert_eq!(
            compute_rate_limit_until_ms_with_body(
                StatusCode::FORBIDDEN,
                &eq_reset,
                None,
                1_000_250
            ),
            Some(1_000_250 + 60_000)
        );

        let mut zero_rem = reqwest::header::HeaderMap::new();
        zero_rem.insert("x-ratelimit-remaining", "0".parse().unwrap());
        assert_eq!(
            compute_rate_limit_until_ms_with_body(StatusCode::FORBIDDEN, &zero_rem, None, now_ms),
            Some(now_ms + 60_000)
        );
        assert_eq!(
            compute_rate_limit_until_ms_with_body(StatusCode::OK, &zero_rem, None, now_ms),
            None
        );

        let empty = reqwest::header::HeaderMap::new();
        assert_eq!(
            compute_rate_limit_until_ms_with_body(
                StatusCode::OK,
                &empty,
                Some("secondary rate limit"),
                now_ms
            ),
            None
        );

        let mut dq_link = reqwest::header::HeaderMap::new();
        dq_link.insert(
            reqwest::header::LINK,
            "<https://api.github.com/items?page=2>; title=\"a,b\"; rel=\"next\""
                .parse()
                .unwrap(),
        );
        assert_eq!(
            parse_next_link(&dq_link, "https://api.github.com"),
            Some("https://api.github.com/items?page=2".to_string())
        );

        let mut sq_link = reqwest::header::HeaderMap::new();
        sq_link.insert(
            reqwest::header::LINK,
            "<https://api.github.com/items?page=2>; title='a,b'; rel='next'"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            parse_next_link(&sq_link, "https://api.github.com"),
            Some("https://api.github.com/items?page=2".to_string())
        );

        let base = reqwest::Url::parse("https://api.github.com").unwrap();
        assert_eq!(
            resolve_same_origin_url(&base, "https://evil.example/page=2"),
            None
        );
    }

    async fn mk_test_poller(api_base_url: String) -> (tempfile::TempDir, GitHubPoller) {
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
                repos: vec!["acme/api".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url,
                git_clone_base_url: "http://127.0.0.1:0".into(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: true,
            },
            engine,
        );
        (dir, poller)
    }

    #[tokio::test]
    async fn issue_319_poller_rate_limit_pagination_and_default_branch_checks() {
        let base_slot = Arc::new(tokio::sync::Mutex::new(String::new()));
        let app = Router::new()
            .route(
                "/single",
                get(|| async { (StatusCode::OK, [("etag", "\"s1\"")], "[1]") }),
            )
            .route(
                "/p1",
                get(
                    |State(b): State<Arc<tokio::sync::Mutex<String>>>| async move {
                        let base = b.lock().await.clone();
                        (
                            StatusCode::OK,
                            [
                                ("etag", "\"p1\"".to_string()),
                                ("link", format!("<{base}/p2>; rel=\"next\"")),
                            ],
                            "[1]",
                        )
                    },
                ),
            )
            .route("/p2", get(|| async { (StatusCode::OK, "[2]") }))
            .route("/missing", get(|| async { StatusCode::NOT_FOUND }))
            .route(
                "/p1_then_404",
                get(
                    |State(b): State<Arc<tokio::sync::Mutex<String>>>| async move {
                        let base = b.lock().await.clone();
                        (
                            StatusCode::OK,
                            [("link", format!("<{base}/missing>; rel=\"next\""))],
                            "[1]",
                        )
                    },
                ),
            )
            .route(
                "/repos/acme/evil",
                get(|| async { (StatusCode::OK, r#"{"default_branch":"../evil"}"#) }),
            )
            .route(
                "/repos/acme/blank",
                get(|| async { (StatusCode::OK, r#"{"default_branch":""}"#) }),
            )
            .route(
                "/repos/acme/good",
                get(|| async { (StatusCode::OK, r#"{"default_branch":"main"}"#) }),
            )
            .with_state(base_slot.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        *base_slot.lock().await = base_url.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (_dir, poller) = mk_test_poller(base_url.clone()).await;

        // ensure_rate_limit_ok: clear -> Ok, active -> Err.
        assert!(poller.ensure_rate_limit_ok().await.is_ok());

        // record_rate_limit_with_body: strict `>` does not overwrite when until_ms == current guard.
        let future_secs = unix_now_ms() / 1000 + 120;
        let target_ms = future_secs * 1000 + 250;
        *poller.rate_limit_until_ms.write().await = target_ms;
        poller.telemetry.write().await.rate_limit_until_unix_ms = 1;
        let mut rl_headers = reqwest::header::HeaderMap::new();
        rl_headers.insert("x-ratelimit-remaining", "0".parse().unwrap());
        rl_headers.insert(
            "x-ratelimit-reset",
            future_secs.to_string().parse().unwrap(),
        );
        poller
            .record_rate_limit_with_body(StatusCode::FORBIDDEN, &rl_headers, None)
            .await;
        assert_eq!(poller.telemetry.read().await.rate_limit_until_unix_ms, 1);

        let err = poller.ensure_rate_limit_ok().await.unwrap_err();
        assert!(err.to_string().contains("rate-limit backoff active"));

        let higher_secs = future_secs + 1;
        let higher_ms = higher_secs * 1000 + 250;
        rl_headers.insert(
            "x-ratelimit-reset",
            higher_secs.to_string().parse().unwrap(),
        );
        poller
            .record_rate_limit_with_body(StatusCode::FORBIDDEN, &rl_headers, None)
            .await;
        assert_eq!(
            poller.telemetry.read().await.rate_limit_until_unix_ms,
            higher_ms
        );

        // Reset backoff for pagination / default_branch assertions.
        *poller.rate_limit_until_ms.write().await = 0;

        match poller
            .fetch_paginated_json::<i64>(&format!("{base_url}/single"), None, None, false, false)
            .await
            .unwrap()
        {
            PaginatedFetch::Items {
                items,
                etag,
                pages_fetched,
                ..
            } => {
                assert_eq!(items, vec![1]);
                assert_eq!(etag.as_deref(), Some("\"s1\""));
                assert_eq!(pages_fetched, 1);
            }
            _ => panic!("expected Items"),
        }

        match poller
            .fetch_paginated_json::<i64>(&format!("{base_url}/p1"), None, None, false, false)
            .await
            .unwrap()
        {
            PaginatedFetch::Items {
                items,
                etag,
                pages_fetched,
                ..
            } => {
                assert_eq!(items, vec![1, 2]);
                assert_eq!(etag.as_deref(), Some("\"p1\""));
                assert_eq!(pages_fetched, 2);
            }
            _ => panic!("expected Items"),
        }

        assert!(matches!(
            poller
                .fetch_paginated_json::<i64>(
                    &format!("{base_url}/missing"),
                    None,
                    None,
                    true,
                    false
                )
                .await
                .unwrap(),
            PaginatedFetch::NotFound
        ));

        let p2_err = poller
            .fetch_paginated_json::<i64>(
                &format!("{base_url}/p1_then_404"),
                None,
                None,
                true,
                false,
            )
            .await
            .err()
            .expect("page 2 404 must error even when allow_404=true");
        assert!(p2_err.to_string().contains("404"));

        assert!(
            poller
                .resolve_default_branch("acme/evil", None)
                .await
                .is_err()
        );
        assert!(
            poller
                .resolve_default_branch("acme/blank", None)
                .await
                .is_err()
        );
        assert_eq!(
            poller
                .resolve_default_branch("acme/good", None)
                .await
                .unwrap(),
            "main"
        );
    }
}
