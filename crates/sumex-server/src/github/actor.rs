// SPDX-License-Identifier: Apache-2.0

use super::api::{
    GhBranchInfo, GhCheckSuite, GhIssueComment, GhIssueEvent, GhPullRequest, GhTagInfo, GhUser,
    MAX_RATE_LIMIT_BACKOFF_MS, PaginatedFetch, parse_rfc3339_utc_ms,
};
use super::checks::{truncate, utf8_prefix};
use super::git_mirror::{
    BranchPushDiff, is_safe_git_rev, read_pipeline_ts_from_commit, repo_commit_has_release_stage,
    validate_repo_slug,
};
use super::{EvaluatedEventRecord, EvaluatedPrRecord, GitHubPoller};
use crate::engine::{PatchSubmission, TrustedExecutionOptions};
use anyhow::{Context, Result};
use futures::stream::StreamExt as _;
use reqwest::StatusCode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
pub(super) const DEFAULT_MAX_CONCURRENT_PR_POLLS: usize = 4;

/// FIFO-bounded set preserving insertion order for deterministic eviction and JSON array compatibility.
#[derive(Debug, Clone)]
pub(in crate::github) struct BoundedCursorSet<T> {
    order: VecDeque<T>,
    set: HashSet<T>,
}

impl<T> Default for BoundedCursorSet<T> {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }
}

impl<T: Eq + Hash + Clone> BoundedCursorSet<T> {
    pub(in crate::github) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(in crate::github) fn len(&self) -> usize {
        self.set.len()
    }

    #[cfg(test)]
    pub(in crate::github) fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub(in crate::github) fn contains(&self, value: &T) -> bool {
        self.set.contains(value)
    }

    #[cfg(test)]
    pub(in crate::github) fn clear(&mut self) {
        self.order.clear();
        self.set.clear();
    }

    pub(in crate::github) fn iter(&self) -> std::collections::vec_deque::Iter<'_, T> {
        self.order.iter()
    }

    pub(in crate::github) fn insert_bounded(&mut self, key: T, max_entries: usize) -> bool {
        if self.set.contains(&key) || max_entries == 0 {
            return false;
        }
        while self.set.len() >= max_entries
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        self.set.insert(key.clone());
        self.order.push_back(key);
        true
    }

    #[cfg(test)]
    pub(in crate::github) fn insert(&mut self, key: T) -> bool {
        self.insert_bounded(key, MAX_CURSOR_ENTRIES)
    }

    pub(in crate::github) fn remove(&mut self, key: &T) -> bool {
        if !self.set.remove(key) {
            return false;
        }
        self.order.retain(|item| item != key);
        true
    }

    pub(in crate::github) fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&T) -> bool,
    {
        let set = &mut self.set;
        self.order.retain(|item| {
            let keep = f(item);
            if !keep {
                set.remove(item);
            }
            keep
        });
    }
}

impl<T: Serialize> Serialize for BoundedCursorSet<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.order.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de> + Eq + Hash + Clone> Deserialize<'de> for BoundedCursorSet<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let items = Vec::<T>::deserialize(deserializer)?;
        let mut out = Self::new();
        for item in items {
            out.insert_bounded(item, MAX_CURSOR_ENTRIES);
        }
        Ok(out)
    }
}

/// FIFO-bounded map preserving insertion order for deterministic eviction and JSON object compatibility.
#[derive(Debug, Clone)]
pub(in crate::github) struct BoundedCursorMap<K, V> {
    order: VecDeque<K>,
    map: HashMap<K, V>,
}

impl<K, V> Default for BoundedCursorMap<K, V> {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            map: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Clone, V> BoundedCursorMap<K, V> {
    #[cfg(test)]
    pub(in crate::github) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(in crate::github) fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    pub(in crate::github) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub(in crate::github) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: std::borrow::Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        self.map.get(key)
    }

    #[cfg(test)]
    pub(in crate::github) fn contains_key(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    pub(in crate::github) fn remove(&mut self, key: &K) -> Option<V> {
        let removed = self.map.remove(key)?;
        self.order.retain(|k| k != key);
        Some(removed)
    }

    pub(in crate::github) fn insert_bounded(&mut self, key: K, value: V, max_entries: usize) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(key.clone()) {
            e.insert(value);
            return;
        }
        if max_entries == 0 {
            return;
        }
        while self.map.len() >= max_entries
            && let Some(oldest) = self.order.pop_front()
        {
            self.map.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }
}

impl<K: Serialize + Eq + Hash, V: Serialize> Serialize for BoundedCursorMap<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.map.serialize(serializer)
    }
}

impl<'de, K: Deserialize<'de> + Eq + Hash + Clone, V: Deserialize<'de>> Deserialize<'de>
    for BoundedCursorMap<K, V>
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let entries = HashMap::<K, V>::deserialize(deserializer)?;
        let mut out = Self::default();
        for (k, v) in entries {
            out.insert_bounded(k, v, MAX_CURSOR_ENTRIES);
        }
        Ok(out)
    }
}

pub(super) struct FetchedOpenPrs {
    prs: Vec<GhPullRequest>,
    etag_key: String,
    response_etag: Option<String>,
    truncated: bool,
    from_pulls_cache: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PrFailureBackoff {
    pub(super) attempts: u32,
    pub(super) next_retry_ms: u64,
    #[serde(default)]
    pub(super) retries_suppressed: bool,
}

impl PrFailureBackoff {
    pub(super) fn is_exhausted(&self, max_attempts: u32) -> bool {
        self.retries_suppressed || self.attempts >= max_attempts
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FailureBackoffOutcome {
    pub(super) attempts: u32,
    pub(super) retries_suppressed: bool,
    pub(super) exhausted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RefBackoffDecision {
    Proceed,
    CoolingDown,
    Exhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrEvalOutcome {
    SkippedOrSucceeded,
    TransientFailure,
    SupersededCancelled,
    Exhausted,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FailureBackoffPolicy {
    pub(super) max_entries: usize,
    pub(super) max_attempts: u32,
    pub(super) initial_backoff_ms: u64,
}

pub(super) fn record_failure_backoff<K: Eq + std::hash::Hash + Clone>(
    failures: &mut HashMap<K, PrFailureBackoff>,
    fail_key: K,
    policy: FailureBackoffPolicy,
    non_retryable_timeout: bool,
    now_ms: u64,
) -> FailureBackoffOutcome {
    if failures.len() >= policy.max_entries
        && !failures.contains_key(&fail_key)
        && let Some(oldest) = failures
            .iter()
            .min_by_key(|(_, v)| v.next_retry_ms)
            .map(|(k, _)| k.clone())
    {
        failures.remove(&oldest);
    }
    let entry = failures.entry(fail_key).or_default();
    entry.attempts = entry.attempts.saturating_add(1);
    entry.retries_suppressed |= non_retryable_timeout;
    let exp_shift = entry.attempts.saturating_sub(1).min(6);
    let delay_ms = policy
        .initial_backoff_ms
        .saturating_mul(1u64 << exp_shift)
        .min(MAX_RATE_LIMIT_BACKOFF_MS);
    entry.next_retry_ms = now_ms.saturating_add(delay_ms);
    FailureBackoffOutcome {
        attempts: entry.attempts,
        retries_suppressed: entry.retries_suppressed,
        exhausted: entry.is_exhausted(policy.max_attempts),
    }
}

pub(super) fn push_capped<T>(buf: &mut Vec<T>, item: T, max_len: usize) {
    buf.push(item);
    if buf.len() > max_len {
        let excess = buf.len() - max_len;
        buf.drain(..excess);
    }
}

pub(super) fn insert_cursor_sha(
    set: &mut BoundedCursorSet<(String, String)>,
    key: (String, String),
) {
    let _ = set.insert_bounded(key, MAX_CURSOR_ENTRIES);
}

pub(super) fn insert_cursor_pr_key(
    set: &mut BoundedCursorSet<(String, u64, String, String)>,
    key: (String, u64, String, String),
) {
    let _ = set.insert_bounded(key, MAX_CURSOR_ENTRIES);
}

pub(super) fn insert_cursor_tag(
    map: &mut HashMap<String, BoundedCursorSet<String>>,
    repo: &str,
    tag: String,
) {
    let set = map.entry(repo.to_string()).or_default();
    let _ = set.insert_bounded(tag, MAX_CURSOR_ENTRIES);
}

pub(super) fn insert_cursor_branch_head(
    map: &mut BoundedCursorMap<String, String>,
    repo: String,
    sha: String,
) {
    map.insert_bounded(repo, sha, MAX_CURSOR_ENTRIES);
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

    let trusted_assoc = pr
        .author_association
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .is_some_and(|s| matches!(s.as_str(), "OWNER" | "MEMBER" | "COLLABORATOR"));

    cross_repo || !trusted_assoc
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

pub(super) use super::actor_types::{
    ActivePrDropGuard, ActiveRefDropGuard, CheckSuitePollDecision,
};
pub use super::actor_types::{
    AdminRefRerunResult, AdminRefTarget, AdminRerunError, AdminRerunResult,
};

pub(super) fn check_suite_cursor_key(repo: &str, pr_number: u64, head_sha: &str) -> String {
    format!("{repo}#{pr_number}@{head_sha}")
}

pub(super) fn recheck_comment_cursor_key(repo: &str, pr_number: u64) -> String {
    format!("{repo}#{pr_number}")
}

pub(super) fn insert_cursor_u64(map: &mut HashMap<String, u64>, key: String, val: u64) {
    if map.len() >= MAX_CURSOR_ENTRIES
        && !map.contains_key(&key)
        && let Some(oldest) = map.iter().min_by_key(|(_, v)| **v).map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    map.insert(key, val);
}

pub(super) fn pr_has_queue_label(pr: &GhPullRequest) -> bool {
    pr.labels
        .iter()
        .any(|l| l.name.trim().eq_ignore_ascii_case("sumex:queue"))
}

pub(super) const PR_COMMENTS_PER_PAGE: usize = 100;
pub(super) const COLLABORATOR_PERMISSION_CACHE_TTL_MS: u64 = 300_000;

pub(super) fn should_cache_pr_comments_etag(
    comments_len: usize,
    pages_fetched: usize,
    truncated: bool,
    cycle_detected: bool,
) -> bool {
    !truncated && !cycle_detected && pages_fetched <= 1 && comments_len < PR_COMMENTS_PER_PAGE
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MergeCommentCommand {
    pub(super) target_sha_prefix: Option<String>,
}

fn is_valid_commit_sha_prefix(tok: &str) -> bool {
    (7..=40).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn parse_merge_comment_command_spec(body: &str) -> Option<MergeCommentCommand> {
    if super::sticky_comment::is_sumex_comment_marker_body(body) {
        return None;
    }
    let mut fence: Option<(char, usize)> = None;
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if let Some((fc, flen)) = fence {
            let count = trimmed.chars().take_while(|&c| c == fc).count();
            if count >= flen && trimmed.chars().all(|c| c == fc) {
                fence = None;
            }
            continue;
        }
        if let Some(first) = trimmed.chars().next()
            && (first == '`' || first == '~')
        {
            let count = trimmed.chars().take_while(|&c| c == first).count();
            if count >= 3 {
                fence = Some((first, count));
                continue;
            }
        }
        if trimmed.starts_with('>') {
            continue;
        }
        let tokens: Vec<String> = trimmed
            .split_ascii_whitespace()
            .map(|tok| tok.to_ascii_lowercase())
            .collect();
        match tokens.as_slice() {
            [cmd] if cmd == "/merge" => {
                return Some(MergeCommentCommand {
                    target_sha_prefix: None,
                });
            }
            [cmd, sha] if cmd == "/merge" && is_valid_commit_sha_prefix(sha) => {
                return Some(MergeCommentCommand {
                    target_sha_prefix: Some(sha.clone()),
                });
            }
            [cmd, arg] if cmd == "/sumex" && matches!(arg.as_str(), "merge" | "queue") => {
                return Some(MergeCommentCommand {
                    target_sha_prefix: None,
                });
            }
            [cmd, arg, sha]
                if cmd == "/sumex"
                    && matches!(arg.as_str(), "merge" | "queue")
                    && is_valid_commit_sha_prefix(sha) =>
            {
                return Some(MergeCommentCommand {
                    target_sha_prefix: Some(sha.clone()),
                });
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
pub(super) fn parse_merge_comment_command(body: &str) -> bool {
    parse_merge_comment_command_spec(body).is_some()
}

pub(super) fn merge_comment_matches_head(
    cmd: &MergeCommentCommand,
    head_sha: &str,
    comment_created_at: Option<&str>,
    head_updated_at_ms: Option<u64>,
) -> bool {
    if let Some(ref prefix) = cmd.target_sha_prefix
        && !head_sha.to_ascii_lowercase().starts_with(prefix)
    {
        return false;
    }
    if let (Some(created_raw), Some(head_ms)) = (comment_created_at, head_updated_at_ms)
        && let Some(comment_ms) = parse_rfc3339_utc_ms(created_raw)
        && comment_ms < head_ms
    {
        return false;
    }
    true
}

pub(super) fn latest_queue_label_actor(events: &[GhIssueEvent]) -> Option<String> {
    let mut actor_login: Option<String> = None;
    for ev in events {
        let is_queue_label = ev
            .label
            .as_ref()
            .is_some_and(|l| l.name.trim().eq_ignore_ascii_case("sumex:queue"));
        if !is_queue_label {
            continue;
        }
        match ev.event.trim().to_ascii_lowercase().as_str() {
            "labeled" => {
                let candidate = ev.actor.as_ref().and_then(|u| {
                    let login = u.login.trim();
                    let is_bot = login.is_empty()
                        || login.to_ascii_lowercase().ends_with("[bot]")
                        || u.user_type
                            .as_deref()
                            .is_some_and(|t| t.trim().eq_ignore_ascii_case("bot"));
                    (!is_bot).then(|| login.to_string())
                });
                actor_login = candidate;
            }
            "unlabeled" => {
                actor_login = None;
            }
            _ => {}
        }
    }
    actor_login
}

#[cfg(test)]
pub(super) fn latest_trusted_merge_comment_id(
    comments: &[GhIssueComment],
    last_handled_id: u64,
) -> Option<u64> {
    comments
        .iter()
        .filter(|c| {
            c.id > last_handled_id
                && is_trusted_recheck_commenter(c)
                && c.body.as_deref().is_some_and(parse_merge_comment_command)
        })
        .map(|c| c.id)
        .max()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OnDemandPrRequest {
    pub(super) comment_id: u64,
    pub(super) commenter: String,
    pub(super) requested_steps: Vec<String>,
}

struct RejectedOnDemandAudit<'a> {
    repo: &'a str,
    pr_number: u64,
    head_sha: &'a str,
    comment_id: u64,
    commenter: &'a str,
    risk_level: &'a str,
    reason_code: &'a str,
    detail: &'a str,
}

pub(super) enum PrCommentTrigger {
    Recheck,
    Merge,
    OnDemandSteps(OnDemandPrRequest),
}

pub(super) fn parse_recheck_comment_command(body: &str) -> bool {
    if super::sticky_comment::is_sumex_comment_marker_body(body) {
        return false;
    }
    let mut fence: Option<(char, usize)> = None;
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if let Some((fc, flen)) = fence {
            let count = trimmed.chars().take_while(|&c| c == fc).count();
            if count >= flen && trimmed.chars().all(|c| c == fc) {
                fence = None;
            }
            continue;
        }
        if let Some(first) = trimmed.chars().next()
            && (first == '`' || first == '~')
        {
            let count = trimmed.chars().take_while(|&c| c == first).count();
            if count >= 3 {
                fence = Some((first, count));
                continue;
            }
        }
        if trimmed.starts_with('>') {
            continue;
        }
        let tokens: Vec<String> = trimmed
            .split_ascii_whitespace()
            .map(|tok| tok.to_ascii_lowercase())
            .collect();
        match tokens.as_slice() {
            [cmd] if cmd == "/recheck" => return true,
            [cmd, arg]
                if cmd == "/sumex" && matches!(arg.as_str(), "rerun" | "re-run" | "recheck") =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn is_trusted_recheck_commenter(comment: &GhIssueComment) -> bool {
    if comment.performed_via_github_app.is_some() {
        return false;
    }
    let Some(user) = comment.user.as_ref() else {
        return false;
    };
    let login = user.login.trim();
    if login.is_empty() || login.to_ascii_lowercase().ends_with("[bot]") {
        return false;
    }
    if user
        .user_type
        .as_deref()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("bot"))
    {
        return false;
    }
    comment
        .author_association
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .is_some_and(|assoc| matches!(assoc.as_str(), "OWNER" | "MEMBER" | "COLLABORATOR"))
}

#[cfg(test)]
pub(super) fn latest_trusted_recheck_comment_id(
    comments: &[GhIssueComment],
    last_handled_id: u64,
) -> Option<u64> {
    comments
        .iter()
        .filter(|c| {
            c.id > last_handled_id
                && is_trusted_recheck_commenter(c)
                && c.body.as_deref().is_some_and(parse_recheck_comment_command)
        })
        .map(|c| c.id)
        .max()
}

pub(super) fn evaluate_check_suite_rerun(
    suites: &[GhCheckSuite],
    app_id: u64,
    prev_handled_ms: u64,
) -> CheckSuitePollDecision {
    let newest = suites
        .iter()
        .filter(|suite| {
            suite.app.as_ref().is_some_and(|a| a.id == app_id)
                && suite.status.trim().eq_ignore_ascii_case("queued")
                && suite.conclusion.is_none()
        })
        .filter_map(|suite| {
            let updated_ms = suite.updated_at.as_deref().and_then(parse_rfc3339_utc_ms)?;
            let created_ms = suite.created_at.as_deref().and_then(parse_rfc3339_utc_ms);
            Some((
                updated_ms,
                suite.id,
                created_ms,
                suite.latest_check_runs_count,
            ))
        })
        .max_by_key(|(updated_ms, id, _, _)| (*updated_ms, *id));

    let Some((updated_ms, _, created_ms, check_runs_count)) = newest else {
        return CheckSuitePollDecision::NoAction;
    };
    if updated_ms <= prev_handled_ms {
        return CheckSuitePollDecision::NoAction;
    }
    if check_runs_count == 0 && created_ms.is_some_and(|c| updated_ms <= c) {
        CheckSuitePollDecision::SeedBaseline(updated_ms)
    } else {
        CheckSuitePollDecision::TriggerRerun(updated_ms)
    }
}

pub(super) fn clear_pr_seen_state(
    seen_shas: &mut BoundedCursorSet<(String, String)>,
    seen_pr_keys: &mut BoundedCursorSet<(String, u64, String, String)>,
    repo: &str,
    pr_number: u64,
    head_sha: Option<&str>,
) -> usize {
    let mut affected_shas: HashSet<String> = HashSet::new();
    if let Some(sha) = head_sha {
        affected_shas.insert(sha.to_string());
    }
    let before_keys = seen_pr_keys.order.len();
    seen_pr_keys.retain(|(r, n, h, _)| {
        let matches_pr = r == repo && *n == pr_number;
        let matches_sha = head_sha.is_none_or(|s| s == h);
        if matches_pr && matches_sha {
            affected_shas.insert(h.clone());
            false
        } else {
            true
        }
    });
    let removed_keys = before_keys.saturating_sub(seen_pr_keys.order.len());
    let mut removed_shas = 0usize;
    for sha in affected_shas {
        let still_referenced = seen_pr_keys
            .iter()
            .any(|(r, _, h, _)| r == repo && h == &sha);
        if !still_referenced && seen_shas.remove(&(repo.to_string(), sha)) {
            removed_shas = removed_shas.saturating_add(1);
        }
    }
    if removed_keys > 0 {
        removed_keys
    } else {
        removed_shas
    }
}

pub(super) fn prune_closed_pr_etags(
    etags: &mut HashMap<String, String>,
    repo: &str,
    open_prs: &[GhPullRequest],
) {
    let open_numbers: HashSet<u64> = open_prs.iter().map(|p| p.number).collect();
    let open_shas: HashSet<&str> = open_prs.iter().map(|p| p.head.sha.as_str()).collect();
    let comment_prefix = format!("pr-comments:{repo}:");
    let suite_prefix = format!("check-suites:{repo}:");
    etags.retain(|k, _| {
        if let Some(num_str) = k.strip_prefix(&comment_prefix) {
            num_str
                .parse::<u64>()
                .is_ok_and(|n| open_numbers.contains(&n))
        } else if let Some(sha) = k.strip_prefix(&suite_prefix) {
            open_shas.contains(sha)
        } else {
            true
        }
    });
}

pub(super) fn update_pulls_etag_after_dispatch(
    etags: &mut HashMap<String, String>,
    etag_key: String,
    response_etag: Option<String>,
    from_pulls_cache: bool,
    cache_etag: bool,
    truncated: bool,
) {
    if !from_pulls_cache {
        if cache_etag && !truncated {
            if let Some(etag) = response_etag {
                etags.insert(etag_key, etag);
            }
        } else {
            etags.remove(&etag_key);
        }
    } else if !cache_etag {
        etags.remove(&etag_key);
    }
}

pub(super) fn should_wake_after_pr_task(
    outcome: PrEvalOutcome,
    available_permits_before_drop: usize,
) -> bool {
    matches!(
        outcome,
        PrEvalOutcome::TransientFailure | PrEvalOutcome::SupersededCancelled
    ) || available_permits_before_drop == 0
}

pub(super) fn prune_stale_failure_entries<K, F>(
    failures: &mut HashMap<K, PrFailureBackoff>,
    max_attempts: u32,
    mut should_drop: F,
) -> bool
where
    F: FnMut(&K) -> bool,
{
    let mut any_exhausted = false;
    failures.retain(|k, v| {
        let drop_it = should_drop(k);
        if drop_it && v.is_exhausted(max_attempts) {
            any_exhausted = true;
        }
        !drop_it
    });
    any_exhausted
}

pub(super) fn pending_merge_pr_key(repo: &str, pr_number: u64, head_sha: &str) -> String {
    format!("{repo}#{pr_number}#{head_sha}")
}

pub(super) fn reconcile_pending_merge_prs(
    pending: &mut Vec<String>,
    repo: &str,
    pr_number: u64,
    head_sha: &str,
    already_seen: bool,
    already_queued: bool,
) -> (bool, bool) {
    let key = pending_merge_pr_key(repo, pr_number, head_sha);
    let prefix = format!("{repo}#{pr_number}#");
    let mut changed = false;
    if !already_seen {
        let before = pending.len();
        pending.retain(|k| !k.starts_with(&prefix) || k == &key);
        changed = pending.len() != before;
    }
    let has_pending = if already_queued {
        let before = pending.len();
        pending.retain(|k| k != &key);
        changed |= pending.len() != before;
        false
    } else {
        pending.iter().any(|k| k == &key)
    };
    (has_pending, changed)
}

pub(super) fn record_pending_merge_pr(pending: &mut Vec<String>, key: String, cap: usize) {
    if !pending.iter().any(|k| k == &key) {
        pending.push(key);
        let excess = pending.len().saturating_sub(cap);
        pending.drain(..excess);
    }
}

pub(super) fn is_collaborator_perm_cache_fresh(now_ms: u64, cached_at_ms: u64) -> bool {
    now_ms.saturating_sub(cached_at_ms) < COLLABORATOR_PERMISSION_CACHE_TTL_MS
}

pub(super) fn insert_collaborator_perm_cache(
    cache: &mut HashMap<(String, String), (bool, u64)>,
    key: (String, String),
    val: (bool, u64),
    max_entries: usize,
) {
    if cache.len() >= max_entries
        && !cache.contains_key(&key)
        && let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, (_, ts))| *ts)
            .map(|(k, _)| k.clone())
    {
        cache.remove(&oldest);
    }
    cache.insert(key, val);
}

pub(super) fn should_remove_queue_label_on_run_result(
    has_queue_label: bool,
    state: &str,
    decision: &sumex_policy::PolicyDecision,
) -> bool {
    has_queue_label && (state != "PASSED" || *decision != sumex_policy::PolicyDecision::AutoMerge)
}

pub(super) fn should_remove_queue_label_on_error(
    has_queue_label: bool,
    is_overloaded: bool,
) -> bool {
    !is_overloaded && has_queue_label
}

impl GitHubPoller {
    pub(super) async fn persist_cursors(&self) {
        let Some(path) = self.config.state_path.clone() else {
            return;
        };
        let _persist_guard = self.cursor_persist_lock.lock().await;
        let mut snapshot = self.cursors.read().await.clone();
        snapshot.seen_pr_shas = self.seen_shas.read().await.clone();
        snapshot.exhausted_pr_failures = self
            .pr_failures
            .read()
            .await
            .iter()
            .filter(|(_, v)| v.is_exhausted(self.max_pr_failure_attempts))
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        snapshot.exhausted_ref_failures = self
            .ref_failures
            .read()
            .await
            .iter()
            .filter(|(_, v)| v.is_exhausted(self.max_pr_failure_attempts))
            .map(|(k, v)| (k.clone(), *v))
            .collect();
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

    pub(super) fn repo_wake_notify(&self, repo: &str) -> Arc<tokio::sync::Notify> {
        let mut map = self
            .repo_wake_notifies
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(repo.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Notify::new()))
            .clone()
    }

    pub(super) async fn run_repo_poll_loop(
        self: Arc<Self>,
        repo: String,
        mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) {
        let mut ticker =
            tokio::time::interval(Duration::from_secs(self.config.poll_interval_secs.max(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let wake = self.repo_wake_notify(&repo);
        let pr_sem = Arc::new(tokio::sync::Semaphore::new(
            self.max_concurrent_pr_polls.max(1),
        ));
        let mut in_flight_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => break,
                _ = ticker.tick() => {}
                () = wake.notified() => {}
            }
            while in_flight_tasks.try_join_next().is_some() {}
            if let Some(delay_ms) = std::num::NonZeroU64::new(self.rate_limit_remaining_ms().await)
            {
                tokio::select! {
                    biased;
                    () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => break,
                    () = tokio::time::sleep(Duration::from_millis(delay_ms.get().min(MAX_RATE_LIMIT_BACKOFF_MS))) => {}
                }
            }
            if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                break;
            }
            let poll_fut = async {
                if let Err(e) = self
                    .poll_repo_nonblocking(&repo, &mut in_flight_tasks, &pr_sem)
                    .await
                {
                    let redacted_err = self.sanitize_error(&format!("{e:#}"), None);
                    warn!(repo = %repo, error = %redacted_err, "GitHub poll cycle failed");
                }
            };
            tokio::select! {
                biased;
                () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => break,
                () = poll_fut => {}
            }
        }
        {
            let pr_guard = self
                .active_pr_runs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for ((r, _), active) in pr_guard.iter() {
                if r == &repo {
                    let _ = active.cancel_tx.send(true);
                }
            }
        }
        {
            let ref_guard = self
                .active_ref_runs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for ((r, _), active) in ref_guard.iter() {
                if r == &repo {
                    let _ = active.cancel_tx.send(true);
                }
            }
        }
        if tokio::time::timeout(Duration::from_secs(12), async {
            while in_flight_tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            warn!(
                repo = %repo,
                "timed out draining in-flight GitHub poller tasks on shutdown; aborting remaining tasks"
            );
            in_flight_tasks.abort_all();
        }
    }

    /// Spawns shutdown-aware independent polling loops (one per configured repository).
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
            if self.config.repos.is_empty() {
                crate::engine::wait_for_shutdown(&mut shutdown_rx).await;
                return;
            }
            let mut handles = Vec::with_capacity(self.config.repos.len());
            for repo in self.config.repos.clone() {
                handles.push(tokio::spawn(
                    Arc::clone(&self).run_repo_poll_loop(repo, shutdown_rx.clone()),
                ));
            }
            for h in handles {
                let _ = h.await;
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
        let fetched_prs = self.fetch_open_prs_page(repo, token.as_deref()).await?;
        drop(_repo_guard);
        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(());
        }
        let prs_fut = async {
            if let Some(fetched) = fetched_prs {
                self.process_fetched_open_prs(repo, token.as_deref(), fetched)
                    .await;
            }
        };
        let refs_fut = async {
            if let Err(e) = self.poll_default_branch(repo, token.as_deref()).await {
                warn!(repo = %repo, error = %e, "GitHub default-branch poll failed");
            }
            if self.rate_limit_remaining_ms().await == 0
                && let Err(e) = self.poll_release_tags(repo, token.as_deref()).await
            {
                warn!(repo = %repo, error = %e, "GitHub release tag poll failed");
            }
        };
        tokio::join!(prs_fut, refs_fut);
        Ok(())
    }

    pub(super) async fn poll_repo_nonblocking(
        self: &Arc<Self>,
        repo: &str,
        in_flight_tasks: &mut tokio::task::JoinSet<()>,
        pr_sem: &Arc<tokio::sync::Semaphore>,
    ) -> Result<()> {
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
        let fetched_prs = self.fetch_open_prs_page(repo, token.as_deref()).await?;
        drop(_repo_guard);
        if self.rate_limit_remaining_ms().await > 0 {
            return Ok(());
        }

        if let Some(fetched) = fetched_prs {
            let mut cache_etag = true;
            let mut to_spawn = Vec::new();
            for pr in fetched.prs {
                let run_key = (repo.to_string(), pr.number);
                let active_state = {
                    let guard = self
                        .active_pr_runs
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    guard.get(&run_key).map(|active| {
                        let same_sha = active.head_sha == pr.head.sha;
                        if !same_sha {
                            let _ = active.cancel_tx.send(true);
                        }
                        same_sha
                    })
                };
                match active_state {
                    Some(true) => continue,
                    Some(false) => {
                        cache_etag = false;
                        continue;
                    }
                    None => {}
                }
                match pr_sem.clone().try_acquire_owned() {
                    Ok(permit) => to_spawn.push((pr, permit)),
                    Err(_) => {
                        cache_etag = false;
                    }
                }
            }
            update_pulls_etag_after_dispatch(
                &mut *self.etags.write().await,
                fetched.etag_key,
                fetched.response_etag,
                fetched.from_pulls_cache,
                cache_etag,
                fetched.truncated,
            );
            let pulls_etag_key = format!("pulls:{repo}");
            for (pr, permit) in to_spawn {
                let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
                let run_key = (repo.to_string(), pr.number);
                let head_sha = pr.head.sha.clone();
                {
                    let mut guard = self
                        .active_pr_runs
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    if guard.contains_key(&run_key) {
                        drop(permit);
                        continue;
                    }
                    guard.insert(
                        run_key.clone(),
                        super::ActivePrRun {
                            head_sha: head_sha.clone(),
                            cancel_tx: cancel_tx.clone(),
                        },
                    );
                }
                let poller = Arc::clone(self);
                let repo_owned = repo.to_string();
                let token_owned = token.clone();
                let pulls_etag_key = pulls_etag_key.clone();
                let sem_ref = Arc::clone(pr_sem);
                in_flight_tasks.spawn(async move {
                    let _active_guard = ActivePrDropGuard {
                        runs: Arc::clone(&poller.active_pr_runs),
                        key: run_key,
                        head_sha,
                    };
                    let outcome = poller
                        .evaluate_single_pr(
                            &repo_owned,
                            token_owned.as_deref(),
                            pr,
                            Some((cancel_tx, cancel_rx)),
                        )
                        .await;
                    let should_wake =
                        should_wake_after_pr_task(outcome, sem_ref.available_permits());
                    if matches!(
                        outcome,
                        PrEvalOutcome::TransientFailure | PrEvalOutcome::SupersededCancelled
                    ) {
                        poller.etags.write().await.remove(&pulls_etag_key);
                    }
                    drop(permit);
                    if should_wake {
                        poller.repo_wake_notify(&repo_owned).notify_one();
                    }
                });
            }
        }

        let branch_key = (repo.to_string(), "branch".to_string());
        let branch_tx = {
            let mut guard = self
                .active_ref_runs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if guard.contains_key(&branch_key) {
                None
            } else {
                let (tx, rx) = tokio::sync::watch::channel(false);
                guard.insert(branch_key.clone(), super::ActiveRefRun { cancel_tx: tx });
                Some(rx)
            }
        };
        if let Some(rx) = branch_tx {
            let poller = Arc::clone(self);
            let repo_owned = repo.to_string();
            let token_owned = token.clone();
            in_flight_tasks.spawn(async move {
                let _guard = ActiveRefDropGuard {
                    runs: Arc::clone(&poller.active_ref_runs),
                    key: branch_key,
                };
                if let Err(e) = poller
                    .poll_default_branch_with_cancel(&repo_owned, token_owned.as_deref(), Some(rx))
                    .await
                {
                    let redacted = poller.sanitize_error(&format!("{e:#}"), token_owned.as_deref());
                    warn!(repo = %repo_owned, error = %redacted, "GitHub default-branch poll failed");
                }
            });
        }

        let tags_key = (repo.to_string(), "tags".to_string());
        let tags_tx = {
            let mut guard = self
                .active_ref_runs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if guard.contains_key(&tags_key) {
                None
            } else {
                let (tx, rx) = tokio::sync::watch::channel(false);
                guard.insert(tags_key.clone(), super::ActiveRefRun { cancel_tx: tx });
                Some(rx)
            }
        };
        if let Some(rx) = tags_tx {
            let poller = Arc::clone(self);
            let repo_owned = repo.to_string();
            let token_owned = token.clone();
            in_flight_tasks.spawn(async move {
                let _guard = ActiveRefDropGuard {
                    runs: Arc::clone(&poller.active_ref_runs),
                    key: tags_key,
                };
                if poller.rate_limit_remaining_ms().await == 0
                    && let Err(e) = poller
                        .poll_release_tags_with_cancel(
                            &repo_owned,
                            token_owned.as_deref(),
                            Some(rx),
                        )
                        .await
                {
                    let redacted = poller.sanitize_error(&format!("{e:#}"), token_owned.as_deref());
                    warn!(repo = %repo_owned, error = %redacted, "GitHub release tag poll failed");
                }
            });
        }

        Ok(())
    }

    pub(super) async fn advance_handled_recheck_comment_id(
        &self,
        repo: &str,
        pr_number: u64,
        comment_id: u64,
    ) {
        let key = recheck_comment_cursor_key(repo, pr_number);
        let updated = {
            let mut cur = self.cursors.write().await;
            let prev = cur
                .handled_recheck_comment_id
                .get(&key)
                .copied()
                .unwrap_or(0);
            if comment_id > prev {
                insert_cursor_u64(&mut cur.handled_recheck_comment_id, key, comment_id);
                true
            } else {
                false
            }
        };
        if updated {
            self.persist_cursors().await;
        }
    }

    pub(super) async fn check_suite_rerun_requested(
        &self,
        repo: &str,
        pr_number: u64,
        head_sha: &str,
        token: Option<&str>,
    ) -> Option<u64> {
        let app_id = self
            .config
            .app_auth
            .as_ref()
            .and_then(|a| a.app_id.trim().parse::<u64>().ok())?;
        let suites = match self
            .fetch_commit_check_suites(repo, head_sha, app_id, token)
            .await
        {
            Ok(Some(s)) => s,
            Ok(None) => return None,
            Err(e) => {
                let redacted = self.sanitize_error(&format!("{e:#}"), token);
                warn!(
                    repo = %repo,
                    pr = pr_number,
                    sha = %head_sha,
                    error = %redacted,
                    "failed polling GitHub check-suites for manual re-run"
                );
                return None;
            }
        };
        let key = check_suite_cursor_key(repo, pr_number, head_sha);
        let prev_ms = self
            .cursors
            .read()
            .await
            .handled_check_suite_ms
            .get(&key)
            .copied()
            .unwrap_or(0);
        match evaluate_check_suite_rerun(&suites, app_id, prev_ms) {
            CheckSuitePollDecision::NoAction => None,
            CheckSuitePollDecision::SeedBaseline(ts_ms) => {
                insert_cursor_u64(
                    &mut self.cursors.write().await.handled_check_suite_ms,
                    key,
                    ts_ms,
                );
                self.persist_cursors().await;
                None
            }
            CheckSuitePollDecision::TriggerRerun(ts_ms) => {
                insert_cursor_u64(
                    &mut self.cursors.write().await.handled_check_suite_ms,
                    key,
                    ts_ms,
                );
                self.persist_cursors().await;
                Some(ts_ms)
            }
        }
    }

    pub(super) async fn advance_handled_merge_comment_id(
        &self,
        repo: &str,
        pr_number: u64,
        comment_id: u64,
    ) {
        let key = recheck_comment_cursor_key(repo, pr_number);
        let updated = {
            let mut cur = self.cursors.write().await;
            let prev = cur.handled_merge_comment_id.get(&key).copied().unwrap_or(0);
            if comment_id > prev {
                insert_cursor_u64(&mut cur.handled_merge_comment_id, key, comment_id);
                true
            } else {
                false
            }
        };
        if updated {
            self.persist_cursors().await;
        }
    }

    pub(super) async fn advance_handled_test_comment_id(
        &self,
        repo: &str,
        pr_number: u64,
        comment_id: u64,
    ) {
        let key = recheck_comment_cursor_key(repo, pr_number);
        let updated = {
            let mut cur = self.cursors.write().await;
            let prev = cur.handled_test_comment_id.get(&key).copied().unwrap_or(0);
            if comment_id > prev {
                insert_cursor_u64(&mut cur.handled_test_comment_id, key, comment_id);
                true
            } else {
                false
            }
        };
        if updated {
            self.persist_cursors().await;
        }
    }

    async fn audit_rejected_on_demand_command(&self, event: RejectedOnDemandAudit<'_>) {
        let redacted_detail = self.engine.redact_str(event.detail);
        warn!(
            repo = %event.repo,
            pr = event.pr_number,
            comment_id = event.comment_id,
            commenter = %event.commenter,
            reason_code = event.reason_code,
            detail = %redacted_detail,
            "rejected PR /test on-demand command"
        );
        let _ = self
            .engine
            .append_audit_record(sumex_policy::AuditRecord {
                timestamp_unix_ms: unix_now_ms(),
                actor: AuditActor {
                    kind: "HUMAN".into(),
                    identity: event.commenter.to_string(),
                    model_name: None,
                    model_version: None,
                    session_id: Some(format!("gh-pr-{}#{}", event.repo, event.pr_number)),
                    origin_ref: Some(format!(
                        "https://github.com/{}/pull/{}#issuecomment-{}",
                        event.repo, event.pr_number, event.comment_id
                    )),
                },
                run_id: format!(
                    "ondemand-rejected-{}-{}-{}",
                    event.pr_number, event.comment_id, event.reason_code
                ),
                repo_id: event.repo.to_string(),
                base_commit: event.head_sha.to_string(),
                virtual_tree_hash: String::new(),
                run_state: "ON_DEMAND_COMMAND_REJECTED".into(),
                policy_decision: "BLOCK".into(),
                risk_level: event.risk_level.to_string(),
                provenance_cas_hash: String::new(),
            })
            .await;
    }

    async fn post_rejected_on_demand_feedback(&self, event: &RejectedOnDemandAudit<'_>) {
        let short_sha = utf8_prefix(event.head_sha, 12);
        let redacted_detail = self.engine.redact_str(event.detail);
        let head_entry = super::sticky_comment::StickyRunEntry {
            commit_sha: short_sha.to_string(),
            state: "ON_DEMAND_REJECTED".to_string(),
            policy: "BLOCK".to_string(),
            summary: truncate(&redacted_detail, 140),
            duration: "-".to_string(),
            run_id: format!("ondemand-rejected-{}-{}", event.pr_number, event.comment_id),
        };
        let head_tag = super::sticky_comment::encode_sticky_head_tag(&head_entry);
        let safe_commenter =
            super::sticky_comment::sanitize_code_cell(&self.engine.redact_str(event.commenter));
        let safe_reason = super::sticky_comment::sanitize_code_cell(event.reason_code);
        let safe_detail =
            super::checks::fenced_code_block("text", &truncate(&redacted_detail, 2000));
        let body = super::sticky_comment::neutralize_sticky_markers(&format!(
            "### ⚪ Sumex CI (On-Demand) — PR #{} (`REJECTED`)\n\n\
             - **Commit:** `{short_sha}` | **Comment:** `#{}` | **Actor:** `{safe_commenter}` | **Reason:** `{safe_reason}`\n\n\
             {safe_detail}\n",
            event.pr_number, event.comment_id
        ));
        let md = format!(
            "{}\n{head_tag}\n{body}",
            super::sticky_comment::STICKY_ON_DEMAND_MARKER
        );
        let _ = self
            .upsert_pr_evidence_comment_with_marker(
                event.repo,
                event.pr_number,
                &md,
                super::sticky_comment::STICKY_ON_DEMAND_MARKER,
            )
            .await;
    }

    pub(super) async fn has_write_or_higher_permission(
        &self,
        repo: &str,
        actor_login: &str,
        token: Option<&str>,
    ) -> bool {
        let login = actor_login.trim();
        if login.is_empty() {
            return false;
        }
        let cache_key = (repo.to_string(), login.to_ascii_lowercase());
        let now_ms = unix_now_ms();
        if let Some(&(allowed, cached_at_ms)) =
            self.collaborator_permissions.read().await.get(&cache_key)
            && is_collaborator_perm_cache_fresh(now_ms, cached_at_ms)
        {
            return allowed;
        }
        match self.fetch_collaborator_permission(repo, login, token).await {
            Ok(Some(allowed)) => {
                let mut cache = self.collaborator_permissions.write().await;
                insert_collaborator_perm_cache(
                    &mut cache,
                    cache_key,
                    (allowed, now_ms),
                    MAX_CURSOR_ENTRIES,
                );
                allowed
            }
            Ok(None) => false,
            Err(e) => {
                let redacted = self.sanitize_error(&format!("{e:#}"), token);
                warn!(
                    repo = %repo,
                    user = %login,
                    error = %redacted,
                    "failed verifying GitHub collaborator permission; failing closed"
                );
                false
            }
        }
    }

    async fn absorb_preexisting_pr_comment_cursors(
        &self,
        repo: &str,
        pr_number: u64,
        head_sha: &str,
        token: Option<&str>,
    ) {
        let key = recheck_comment_cursor_key(repo, pr_number);
        let url = format!(
            "{}/repos/{}/issues/{}/comments?per_page=100",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            pr_number
        );
        match self
            .fetch_paginated_json_with_401_retry::<GhIssueComment>(
                repo, &url, token, None, true, false,
            )
            .await
        {
            Ok(PaginatedFetch::Items { items, .. }) => {
                if let Some(max_id) = items.iter().map(|c| c.id).max() {
                    self.advance_handled_merge_comment_id(repo, pr_number, max_id)
                        .await;
                    self.advance_handled_recheck_comment_id(repo, pr_number, max_id)
                        .await;
                    self.advance_handled_test_comment_id(repo, pr_number, max_id)
                        .await;
                }
                self.pending_comment_absorb_heads.write().await.remove(&key);
            }
            Ok(PaginatedFetch::NotFound | PaginatedFetch::NotModified) => {
                self.pending_comment_absorb_heads.write().await.remove(&key);
            }
            Err(e) => {
                let redacted = self.sanitize_error(&format!("{e:#}"), token);
                warn!(
                    repo = %repo,
                    pr = pr_number,
                    sha = %head_sha,
                    error = %redacted,
                    "failed absorbing pre-existing PR comments for new head SHA; deferring fail-closed"
                );
                self.pending_comment_absorb_heads
                    .write()
                    .await
                    .insert(key, head_sha.to_string());
            }
        }
    }

    async fn resolve_effective_queue_label(
        &self,
        repo: &str,
        pr: &GhPullRequest,
        token: Option<&str>,
    ) -> bool {
        if self.speculative_queue {
            return true;
        }
        if !pr_has_queue_label(pr) {
            return false;
        }
        let pr_key = recheck_comment_cursor_key(repo, pr.number);
        let prev_head = self
            .cursors
            .read()
            .await
            .last_seen_pr_head
            .get(&pr_key)
            .cloned();
        if prev_head.as_deref().is_some_and(|p| p != pr.head.sha) {
            warn!(
                repo = %repo,
                pr = pr.number,
                prev_sha = %prev_head.as_deref().unwrap_or(""),
                new_sha = %pr.head.sha,
                "stale sumex:queue label detected on new commit; removing without re-enqueueing"
            );
            let _ = self
                .remove_pr_label(repo, pr.number, "sumex:queue", token)
                .await;
            return false;
        }
        let events = match self.fetch_pr_issue_events(repo, pr.number, token).await {
            Ok(ev) => ev,
            Err(e) => {
                let redacted = self.sanitize_error(&format!("{e:#}"), token);
                warn!(
                    repo = %repo,
                    pr = pr.number,
                    error = %redacted,
                    "failed fetching PR issue events to verify sumex:queue actor; failing closed"
                );
                return false;
            }
        };
        if let Some(actor) = latest_queue_label_actor(&events)
            && self
                .has_write_or_higher_permission(repo, &actor, token)
                .await
        {
            return true;
        }
        warn!(
            repo = %repo,
            pr = pr.number,
            "sumex:queue label was not applied by a write/maintain/admin collaborator; removing"
        );
        let _ = self
            .remove_pr_label(repo, pr.number, "sumex:queue", token)
            .await;
        false
    }

    pub(super) async fn check_pr_comment_commands(
        &self,
        repo: &str,
        pr_number: u64,
        head_sha: &str,
        token: Option<&str>,
    ) -> Option<PrCommentTrigger> {
        if !self.recheck_comments {
            return None;
        }
        let url = format!(
            "{}/repos/{}/issues/{}/comments?per_page=100",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            pr_number
        );
        let etag_key = format!("pr-comments:{repo}:{pr_number}");
        let cached_etag = self.etags.read().await.get(&etag_key).cloned();
        let fetched = match self
            .fetch_paginated_json_with_401_retry::<GhIssueComment>(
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
                let redacted = self.sanitize_error(&format!("{e:#}"), token);
                warn!(
                    repo = %repo,
                    pr = pr_number,
                    error = %redacted,
                    "failed polling PR comments for /recheck or /merge command"
                );
                return None;
            }
        };
        let (comments, response_etag, truncated, cycle_detected, pages_fetched) = match fetched {
            PaginatedFetch::NotModified | PaginatedFetch::NotFound => return None,
            PaginatedFetch::Items {
                items,
                etag,
                truncated,
                cycle_detected,
                pages_fetched,
            } => (items, etag, truncated, cycle_detected, pages_fetched),
        };
        let cacheable_etag = if should_cache_pr_comments_etag(
            comments.len(),
            pages_fetched,
            truncated,
            cycle_detected,
        ) {
            response_etag
        } else {
            self.etags.write().await.remove(&etag_key);
            None
        };
        let key = recheck_comment_cursor_key(repo, pr_number);
        let pending_absorb = self
            .pending_comment_absorb_heads
            .read()
            .await
            .get(&key)
            .is_some_and(|s| s == head_sha);
        if pending_absorb {
            if let Some(max_id) = comments.iter().map(|c| c.id).max() {
                self.advance_handled_merge_comment_id(repo, pr_number, max_id)
                    .await;
                self.advance_handled_recheck_comment_id(repo, pr_number, max_id)
                    .await;
                self.advance_handled_test_comment_id(repo, pr_number, max_id)
                    .await;
            }
            self.pending_comment_absorb_heads.write().await.remove(&key);
            if let Some(etag) = cacheable_etag {
                self.etags.write().await.insert(etag_key, etag);
            }
            return None;
        }
        let (last_recheck_id, last_merge_id, last_test_id, head_updated_at_ms) = {
            let cur = self.cursors.read().await;
            (
                cur.handled_recheck_comment_id
                    .get(&key)
                    .copied()
                    .unwrap_or(0),
                cur.handled_merge_comment_id.get(&key).copied().unwrap_or(0),
                cur.handled_test_comment_id.get(&key).copied().unwrap_or(0),
                cur.pr_head_updated_at_ms.get(&key).copied(),
            )
        };
        let mut sorted_comments: Vec<&GhIssueComment> = comments.iter().collect();
        sorted_comments.sort_by_key(|c| std::cmp::Reverse(c.id));

        let mut max_rejected_merge_id = 0u64;
        for c in &sorted_comments {
            if c.id <= last_merge_id || !is_trusted_recheck_commenter(c) {
                continue;
            }
            let Some(cmd) = c.body.as_deref().and_then(parse_merge_comment_command_spec) else {
                continue;
            };
            let login = c.user.as_ref().map(|u| u.login.trim()).unwrap_or_default();
            let allowed = self
                .has_write_or_higher_permission(repo, login, token)
                .await;
            let matches_head = merge_comment_matches_head(
                &cmd,
                head_sha,
                c.created_at.as_deref(),
                head_updated_at_ms,
            );
            if allowed && matches_head {
                self.advance_handled_merge_comment_id(
                    repo,
                    pr_number,
                    c.id.max(max_rejected_merge_id),
                )
                .await;
                if c.body.as_deref().is_some_and(parse_recheck_comment_command) {
                    self.advance_handled_recheck_comment_id(repo, pr_number, c.id)
                        .await;
                }
                self.etags.write().await.remove(&etag_key);
                return Some(PrCommentTrigger::Merge);
            }
            max_rejected_merge_id = max_rejected_merge_id.max(c.id);
        }
        self.advance_handled_merge_comment_id(repo, pr_number, max_rejected_merge_id)
            .await;

        let mut max_rejected_recheck_id = 0u64;
        for c in &sorted_comments {
            if c.id <= last_recheck_id || !is_trusted_recheck_commenter(c) {
                continue;
            }
            if !c.body.as_deref().is_some_and(parse_recheck_comment_command) {
                continue;
            }
            let login = c.user.as_ref().map(|u| u.login.trim()).unwrap_or_default();
            if self
                .has_write_or_higher_permission(repo, login, token)
                .await
            {
                self.advance_handled_recheck_comment_id(
                    repo,
                    pr_number,
                    c.id.max(max_rejected_recheck_id),
                )
                .await;
                self.etags.write().await.remove(&etag_key);
                return Some(PrCommentTrigger::Recheck);
            }
            max_rejected_recheck_id = max_rejected_recheck_id.max(c.id);
        }
        self.advance_handled_recheck_comment_id(repo, pr_number, max_rejected_recheck_id)
            .await;

        // Scan /test commands in FIFO ascending ID order so multiple commands in one poll
        // execute sequentially without dropping earlier requests or caching the ETag prematurely.
        let mut seen_test_ids = std::collections::HashSet::new();
        let mut audited_untrusted_reasons = std::collections::HashSet::new();
        let mut max_seen_test_id: Option<u64> = None;
        for c in sorted_comments.iter().rev() {
            if c.id <= last_test_id || !seen_test_ids.insert(c.id) {
                continue;
            }
            let Some(parsed) = c
                .body
                .as_deref()
                .and_then(super::on_demand::parse_test_comment_command)
            else {
                continue;
            };
            max_seen_test_id = Some(max_seen_test_id.map_or(c.id, |m| m.max(c.id)));
            let login = c
                .user
                .as_ref()
                .map(|u| u.login.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();
            if !is_trusted_recheck_commenter(c) {
                if audited_untrusted_reasons.insert("untrusted_commenter") {
                    self.audit_rejected_on_demand_command(RejectedOnDemandAudit {
                        repo,
                        pr_number,
                        head_sha,
                        comment_id: c.id,
                        commenter: &login,
                        risk_level: "HIGH",
                        reason_code: "untrusted_commenter",
                        detail: "commenter is not a trusted OWNER/MEMBER/COLLABORATOR",
                    })
                    .await;
                }
                continue;
            }
            if !self
                .has_write_or_higher_permission(repo, &login, token)
                .await
            {
                if audited_untrusted_reasons.insert("insufficient_collaborator_permission") {
                    self.audit_rejected_on_demand_command(RejectedOnDemandAudit {
                        repo,
                        pr_number,
                        head_sha,
                        comment_id: c.id,
                        commenter: &login,
                        risk_level: "HIGH",
                        reason_code: "insufficient_collaborator_permission",
                        detail: "commenter lacks write, maintain, or admin repository permission",
                    })
                    .await;
                }
                continue;
            }
            match parsed {
                super::on_demand::ParsedTestCommand::Rejected { reason } => {
                    let event = RejectedOnDemandAudit {
                        repo,
                        pr_number,
                        head_sha,
                        comment_id: c.id,
                        commenter: &login,
                        risk_level: "MEDIUM",
                        reason_code: "invalid_step_command",
                        detail: &reason,
                    };
                    self.audit_rejected_on_demand_command(RejectedOnDemandAudit {
                        repo: event.repo,
                        pr_number: event.pr_number,
                        head_sha: event.head_sha,
                        comment_id: event.comment_id,
                        commenter: event.commenter,
                        risk_level: event.risk_level,
                        reason_code: event.reason_code,
                        detail: event.detail,
                    })
                    .await;
                    self.post_rejected_on_demand_feedback(&event).await;
                }
                super::on_demand::ParsedTestCommand::Valid(requested_steps) => {
                    self.advance_handled_test_comment_id(repo, pr_number, c.id)
                        .await;
                    self.etags.write().await.remove(&etag_key);
                    return Some(PrCommentTrigger::OnDemandSteps(OnDemandPrRequest {
                        comment_id: c.id,
                        commenter: login,
                        requested_steps,
                    }));
                }
            }
        }
        if let Some(max_id) = max_seen_test_id {
            self.advance_handled_test_comment_id(repo, pr_number, max_id)
                .await;
        }
        if let Some(etag) = cacheable_etag {
            self.etags.write().await.insert(etag_key, etag);
        }
        None
    }

    /// Validates and queues a manual PR re-run, clearing circuit-breaker and seen state.
    pub async fn request_pr_rerun(
        &self,
        repo: &str,
        pr_number: u64,
        head_sha: Option<&str>,
    ) -> std::result::Result<AdminRerunResult, AdminRerunError> {
        let trimmed_repo = repo.trim();
        validate_repo_slug(trimmed_repo).map_err(|e| {
            AdminRerunError::InvalidInput(format!("invalid repo '{trimmed_repo}': {e}"))
        })?;
        if pr_number == 0 {
            return Err(AdminRerunError::InvalidInput(
                "pr_number must be >= 1".to_string(),
            ));
        }
        let normalized_sha = match head_sha.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sha) => {
                if !is_safe_git_rev(sha) {
                    return Err(AdminRerunError::InvalidInput(format!(
                        "invalid head_sha '{sha}'"
                    )));
                }
                Some(sha.to_ascii_lowercase())
            }
            None => None,
        };
        let canonical_repo = self
            .config
            .repos
            .iter()
            .find(|r| r.eq_ignore_ascii_case(trimmed_repo))
            .cloned()
            .ok_or_else(|| AdminRerunError::RepoNotMonitored(trimmed_repo.to_string()))?;

        let cleared_failures = {
            let mut failures = self.pr_failures.write().await;
            let before = failures.len();
            failures.retain(|(r, n, s), _| {
                let matches = r == &canonical_repo
                    && *n == pr_number
                    && normalized_sha
                        .as_deref()
                        .is_none_or(|sha| s.eq_ignore_ascii_case(sha));
                !matches
            });
            before.saturating_sub(failures.len())
        };

        let cached_sha = if normalized_sha.is_none() {
            self.open_prs_cache
                .read()
                .await
                .get(&canonical_repo)
                .and_then(|prs| prs.iter().find(|p| p.number == pr_number))
                .map(|p| p.head.sha.clone())
        } else {
            None
        };
        let cleared_seen_keys = {
            let mut seen_shas = self.seen_shas.write().await;
            let mut cur = self.cursors.write().await;
            let mut cleared = clear_pr_seen_state(
                &mut seen_shas,
                &mut cur.seen_pr_keys,
                &canonical_repo,
                pr_number,
                normalized_sha.as_deref(),
            );
            if let Some(ref csha) = cached_sha
                && !cur
                    .seen_pr_keys
                    .iter()
                    .any(|(r, _, h, _)| r == &canonical_repo && h == csha)
                && seen_shas.remove(&(canonical_repo.clone(), csha.clone()))
            {
                cleared = cleared.saturating_add(1);
            }
            cleared
        };
        self.persist_cursors().await;
        self.etags
            .write()
            .await
            .remove(&format!("pulls:{canonical_repo}"));
        {
            let mut pending = self.pending_admin_reruns.write().await;
            let pending_key = (canonical_repo.clone(), pr_number);
            if pending.len() >= MAX_PR_FAILURE_ENTRIES
                && !pending.contains_key(&pending_key)
                && let Some(evict) = pending.keys().next().cloned()
            {
                pending.remove(&evict);
            }
            pending.insert(pending_key, normalized_sha.clone());
        }
        self.repo_wake_notify(&canonical_repo).notify_one();
        info!(
            repo = %canonical_repo,
            pr = pr_number,
            head_sha = ?normalized_sha,
            cleared_failures,
            cleared_seen_keys,
            "queued manual PR re-run via admin API"
        );
        Ok(AdminRerunResult {
            repo: canonical_repo,
            pr_number,
            head_sha: normalized_sha,
            cleared_failures,
            cleared_seen_keys,
        })
    }

    /// Validates and queues a manual default-branch or release-tag re-run,
    /// clearing circuit-breaker, cursor, and ETag state for that reference.
    pub async fn request_ref_rerun(
        &self,
        repo: &str,
        target: AdminRefTarget<'_>,
        head_sha: Option<&str>,
    ) -> std::result::Result<AdminRefRerunResult, AdminRerunError> {
        let trimmed_repo = repo.trim();
        validate_repo_slug(trimmed_repo).map_err(|e| {
            AdminRerunError::InvalidInput(format!("invalid repo '{trimmed_repo}': {e}"))
        })?;
        let (kind, raw_ref) = match target {
            AdminRefTarget::Branch(b) => ("branch", b),
            AdminRefTarget::Tag(t) => ("tag", t),
        };
        let reference = raw_ref.trim();
        if reference.is_empty() || !is_safe_git_rev(reference) {
            return Err(AdminRerunError::InvalidInput(format!(
                "invalid {kind} reference '{reference}'"
            )));
        }
        let normalized_sha = match head_sha.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sha) => {
                if !is_safe_git_rev(sha) {
                    return Err(AdminRerunError::InvalidInput(format!(
                        "invalid head_sha '{sha}'"
                    )));
                }
                Some(sha.to_ascii_lowercase())
            }
            None => None,
        };
        let canonical_repo = self
            .config
            .repos
            .iter()
            .find(|r| r.eq_ignore_ascii_case(trimmed_repo))
            .cloned()
            .ok_or_else(|| AdminRerunError::RepoNotMonitored(trimmed_repo.to_string()))?;

        let (cleared_failures, cleared_seen_keys) = match target {
            AdminRefTarget::Branch(_) => {
                let cleared_failures = {
                    let mut failures = self.ref_failures.write().await;
                    let before = failures.len();
                    failures.retain(|(r, k), _| {
                        let matches = r == &canonical_repo
                            && k.starts_with("branch:")
                            && normalized_sha.as_deref().is_none_or(|sha| {
                                k.strip_prefix("branch:")
                                    .is_some_and(|s| s.eq_ignore_ascii_case(sha))
                            });
                        !matches
                    });
                    before.saturating_sub(failures.len())
                };
                let cleared_seen = usize::from(
                    self.cursors
                        .write()
                        .await
                        .branch_heads
                        .remove(&canonical_repo)
                        .is_some(),
                );
                self.pending_admin_branch_reruns
                    .write()
                    .await
                    .insert(canonical_repo.clone());
                let etag_prefix = format!("branch:{canonical_repo}:");
                self.etags
                    .write()
                    .await
                    .retain(|k, _| !k.starts_with(&etag_prefix));
                (cleared_failures, cleared_seen)
            }
            AdminRefTarget::Tag(_) => {
                let tag_prefix = format!("tag:{reference}:");
                let cleared_failures = {
                    let mut failures = self.ref_failures.write().await;
                    let before = failures.len();
                    failures.retain(|(r, k), _| {
                        let matches = r == &canonical_repo
                            && k.starts_with(&tag_prefix)
                            && normalized_sha.as_deref().is_none_or(|sha| {
                                k.strip_prefix(&tag_prefix)
                                    .is_some_and(|s| s.eq_ignore_ascii_case(sha))
                            });
                        !matches
                    });
                    before.saturating_sub(failures.len())
                };
                let cleared_seen = {
                    let mut cur = self.cursors.write().await;
                    // Keep `canonical_repo` present in `seen_tags` so `seed_initial_refs`
                    // does not re-seed the removed tag on the next poll.
                    let set = cur.seen_tags.entry(canonical_repo.clone()).or_default();
                    usize::from(set.remove(&reference.to_string()))
                };
                self.etags
                    .write()
                    .await
                    .remove(&format!("tags:{canonical_repo}"));
                (cleared_failures, cleared_seen)
            }
        };
        self.persist_cursors().await;
        self.repo_wake_notify(&canonical_repo).notify_one();
        info!(
            repo = %canonical_repo,
            kind,
            reference = %reference,
            head_sha = ?normalized_sha,
            cleared_failures,
            cleared_seen_keys,
            "queued manual ref re-run via admin API"
        );
        Ok(AdminRefRerunResult {
            repo: canonical_repo,
            kind,
            reference: reference.to_string(),
            head_sha: normalized_sha,
            cleared_failures,
            cleared_seen_keys,
        })
    }

    pub(super) async fn fetch_open_prs_page(
        &self,
        repo: &str,
        token: Option<&str>,
    ) -> Result<Option<FetchedOpenPrs>> {
        validate_repo_slug(repo)?;
        let url = format!(
            "{}/repos/{}/pulls?state=open&sort=updated&direction=desc&per_page=100",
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
        let (prs, response_etag, truncated, from_pulls_cache) = match fetched {
            PaginatedFetch::NotFound => {
                self.open_prs_cache.write().await.remove(repo);
                return Ok(None);
            }
            PaginatedFetch::NotModified => {
                let cached = self
                    .open_prs_cache
                    .read()
                    .await
                    .get(repo)
                    .cloned()
                    .unwrap_or_default();
                if cached.is_empty() {
                    return Ok(None);
                }
                (cached, None, false, true)
            }
            PaginatedFetch::Items {
                items,
                etag,
                truncated,
                cycle_detected: _,
                pages_fetched: _,
            } => {
                self.open_prs_cache
                    .write()
                    .await
                    .insert(repo.to_string(), items.clone());
                if !truncated {
                    let open_numbers: HashSet<u64> = items.iter().map(|p| p.number).collect();
                    prune_closed_pr_etags(&mut *self.etags.write().await, repo, &items);
                    self.pending_admin_reruns
                        .write()
                        .await
                        .retain(|(r, n), _| r != repo || open_numbers.contains(n));
                }
                (items, etag, truncated, false)
            }
        };

        Ok(Some(FetchedOpenPrs {
            prs,
            etag_key,
            response_etag,
            truncated,
            from_pulls_cache,
        }))
    }

    pub(super) async fn evaluate_single_pr(
        &self,
        repo: &str,
        token: Option<&str>,
        pr: GhPullRequest,
        pre_cancel: Option<(
            tokio::sync::watch::Sender<bool>,
            tokio::sync::watch::Receiver<bool>,
        )>,
    ) -> PrEvalOutcome {
        let base_sha = pr.base.as_ref().map(|b| b.sha.clone()).unwrap_or_default();
        let key = (repo.to_string(), pr.head.sha.clone());
        let detailed_key = (
            repo.to_string(),
            pr.number,
            pr.head.sha.clone(),
            base_sha.clone(),
        );
        let fail_key = (repo.to_string(), pr.number, pr.head.sha.clone());
        let mut manual_rerun_reason: Option<&'static str> = None;
        if let Some(expected_sha) = self
            .pending_admin_reruns
            .write()
            .await
            .remove(&(repo.to_string(), pr.number))
            && expected_sha
                .as_deref()
                .is_none_or(|s| s.eq_ignore_ascii_case(&pr.head.sha))
        {
            manual_rerun_reason = Some("admin_api");
        }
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
        let label_or_global_queue = self.resolve_effective_queue_label(repo, &pr, token).await;
        if !already_seen {
            let pr_key = recheck_comment_cursor_key(repo, pr.number);
            let head_ts = pr.updated_at.as_deref().and_then(parse_rfc3339_utc_ms);
            {
                let mut cur = self.cursors.write().await;
                cur.last_seen_pr_head.insert_bounded(
                    pr_key.clone(),
                    pr.head.sha.clone(),
                    MAX_CURSOR_ENTRIES,
                );
                if let Some(ts) = head_ts {
                    insert_cursor_u64(&mut cur.pr_head_updated_at_ms, pr_key, ts);
                } else {
                    cur.pr_head_updated_at_ms.remove(&pr_key);
                }
            }
            self.persist_cursors().await;
            if self.recheck_comments {
                self.absorb_preexisting_pr_comment_cursors(repo, pr.number, &pr.head.sha, token)
                    .await;
            }
        }
        let already_queued = self
            .cursors
            .read()
            .await
            .queued_pr_keys
            .contains(&detailed_key);
        let pending_merge_key = pending_merge_pr_key(repo, pr.number, &pr.head.sha);
        let (has_pending_merge, stale_pending_removed) = {
            let mut cur = self.cursors.write().await;
            reconcile_pending_merge_prs(
                &mut cur.pending_merge_prs,
                repo,
                pr.number,
                &pr.head.sha,
                already_seen,
                already_queued,
            )
        };
        if stale_pending_removed {
            self.persist_cursors().await;
        }
        let mut use_speculative_queue = label_or_global_queue || has_pending_merge;
        let mut on_demand_request: Option<OnDemandPrRequest> = None;
        let circuit_breaker_open = self
            .pr_failures
            .read()
            .await
            .get(&fail_key)
            .is_some_and(|backoff| backoff.is_exhausted(self.max_pr_failure_attempts));
        if manual_rerun_reason.is_none() && (already_seen || circuit_breaker_open) {
            if has_pending_merge {
                manual_rerun_reason = Some("comment_merge_recovery");
                use_speculative_queue = true;
            } else if already_seen
                && !circuit_breaker_open
                && label_or_global_queue
                && !already_queued
            {
                manual_rerun_reason = Some("label_queue");
                use_speculative_queue = true;
            } else if self
                .check_suite_rerun_requested(repo, pr.number, &pr.head.sha, token)
                .await
                .is_some()
            {
                manual_rerun_reason = Some("check_suite_rerequested");
            } else {
                match self
                    .check_pr_comment_commands(repo, pr.number, &pr.head.sha, token)
                    .await
                {
                    Some(PrCommentTrigger::Merge) => {
                        manual_rerun_reason = Some("comment_merge");
                        use_speculative_queue = true;
                    }
                    Some(PrCommentTrigger::Recheck) => {
                        manual_rerun_reason = Some("comment_recheck");
                    }
                    Some(PrCommentTrigger::OnDemandSteps(req)) => {
                        manual_rerun_reason = Some("comment_test");
                        on_demand_request = Some(req);
                    }
                    None => return PrEvalOutcome::SkippedOrSucceeded,
                }
            }
        }

        if let Some(reason) = manual_rerun_reason {
            if on_demand_request.is_none() {
                self.pr_failures.write().await.remove(&fail_key);
                let cleared_seen = {
                    let mut seen_shas = self.seen_shas.write().await;
                    let mut cur = self.cursors.write().await;
                    if reason == "comment_merge" {
                        record_pending_merge_pr(
                            &mut cur.pending_merge_prs,
                            pending_merge_key.clone(),
                            MAX_PR_FAILURE_ENTRIES,
                        );
                    }
                    clear_pr_seen_state(
                        &mut seen_shas,
                        &mut cur.seen_pr_keys,
                        repo,
                        pr.number,
                        Some(&pr.head.sha),
                    )
                };
                self.persist_cursors().await;
                self.telemetry.write().await.manual_reruns_triggered += 1;
                info!(
                    repo = %repo,
                    pr = pr.number,
                    sha = %pr.head.sha,
                    reason,
                    cleared_seen,
                    "triggering manual Sumex CI re-run for PR"
                );
            } else {
                info!(
                    repo = %repo,
                    pr = pr.number,
                    sha = %pr.head.sha,
                    reason,
                    "evaluating on-demand PR /test step run"
                );
            }
        }

        // Immediately cancel any obsolete in-flight run for an older SHA on this PR and reset
        // stale failure backoff entries so a fresh commit starts cleanly at attempt 1.
        self.cancel_superseded_pr_run(repo, pr.number, &pr.head.sha);
        let removed_exhausted = prune_stale_failure_entries(
            &mut *self.pr_failures.write().await,
            self.max_pr_failure_attempts,
            |(r, n, s)| r == repo && *n == pr.number && s != &pr.head.sha,
        );
        if removed_exhausted {
            self.persist_cursors().await;
        }
        let is_on_demand = on_demand_request.is_some();
        let prior_attempts = if is_on_demand {
            0
        } else if let Some(backoff) = self.pr_failures.read().await.get(&fail_key).copied() {
            if backoff.is_exhausted(self.max_pr_failure_attempts) {
                return PrEvalOutcome::SkippedOrSucceeded;
            }
            let now_ms = unix_now_ms();
            if is_pr_backoff_active(now_ms, backoff.next_retry_ms) {
                // Keep pulls ETag uncached while a failed PR is cooling down so it is retried after backoff expires.
                return PrEvalOutcome::TransientFailure;
            }
            backoff.attempts
        } else {
            0
        };

        let next_attempt = prior_attempts.saturating_add(1);
        match self
            .process_pr_inner(
                repo,
                &pr,
                next_attempt,
                pre_cancel,
                use_speculative_queue,
                on_demand_request,
            )
            .await
        {
            Ok(()) => {
                if !is_on_demand {
                    self.pr_failures.write().await.remove(&fail_key);
                    insert_cursor_sha(&mut *self.seen_shas.write().await, key);
                    {
                        let mut cur = self.cursors.write().await;
                        cur.pending_merge_prs.retain(|k| k != &pending_merge_key);
                        if use_speculative_queue {
                            insert_cursor_pr_key(&mut cur.queued_pr_keys, detailed_key.clone());
                        }
                        insert_cursor_pr_key(&mut cur.seen_pr_keys, detailed_key);
                    }
                    self.persist_cursors().await;
                }
                PrEvalOutcome::SkippedOrSucceeded
            }
            Err(e) if crate::engine::is_run_cancelled_error(&e) => {
                // Superseded by a newer commit SHA or server shutdown: do not penalize retry backoff or cache ETag.
                info!(
                    repo = %repo,
                    pr = pr.number,
                    sha = %pr.head.sha,
                    "PR run cancelled before completion"
                );
                PrEvalOutcome::SupersededCancelled
            }
            Err(e) if crate::engine::is_overloaded_error(&e) => {
                // Backpressure/overload must never consume circuit-breaker retries or cache ETag.
                let redacted_err = self.sanitize_error(&format!("{e:#}"), token);
                warn!(
                    repo = %repo,
                    pr = pr.number,
                    sha = %pr.head.sha,
                    error = %redacted_err,
                    "PR run deferred due to server overload; exempting from failure backoff"
                );
                PrEvalOutcome::TransientFailure
            }
            Err(e) => {
                let redacted_err = self.sanitize_error(&format!("{e:#}"), token);
                if is_on_demand {
                    warn!(
                        repo = %repo,
                        pr = pr.number,
                        sha = %pr.head.sha,
                        error = %redacted_err,
                        "on-demand PR /test run failed; leaving routine failure backoff untouched"
                    );
                    return PrEvalOutcome::SkippedOrSucceeded;
                }
                let non_retryable_timeout =
                    super::checks::is_non_retryable_runner_error(&redacted_err);
                let outcome = {
                    let mut failures = self.pr_failures.write().await;
                    record_failure_backoff(
                        &mut failures,
                        fail_key,
                        FailureBackoffPolicy {
                            max_entries: MAX_PR_FAILURE_ENTRIES,
                            max_attempts: self.max_pr_failure_attempts,
                            initial_backoff_ms: self.pr_failure_initial_backoff_ms,
                        },
                        non_retryable_timeout,
                        unix_now_ms(),
                    )
                };
                warn!(
                    repo = %repo,
                    pr = pr.number,
                    sha = %pr.head.sha,
                    attempts = outcome.attempts,
                    retries_suppressed = outcome.retries_suppressed,
                    max_attempts = self.max_pr_failure_attempts,
                    error = %redacted_err,
                    "failed processing PR"
                );
                if outcome.exhausted {
                    self.cursors
                        .write()
                        .await
                        .pending_merge_prs
                        .retain(|k| k != &pending_merge_key);
                    self.persist_cursors().await;
                    PrEvalOutcome::Exhausted
                } else {
                    PrEvalOutcome::TransientFailure
                }
            }
        }
    }

    pub(super) async fn process_fetched_open_prs(
        &self,
        repo: &str,
        token: Option<&str>,
        fetched: FetchedOpenPrs,
    ) {
        let all_succeeded = AtomicBool::new(true);
        let max_concurrency = self.max_concurrent_pr_polls.max(1);
        futures::stream::iter(fetched.prs)
            .for_each_concurrent(max_concurrency, |pr| {
                let all_succeeded = &all_succeeded;
                async move {
                    if matches!(
                        self.evaluate_single_pr(repo, token, pr, None).await,
                        PrEvalOutcome::TransientFailure | PrEvalOutcome::SupersededCancelled
                    ) {
                        all_succeeded.store(false, Ordering::Release);
                    }
                }
            })
            .await;

        let succeeded = all_succeeded.load(Ordering::Acquire);
        if !fetched.from_pulls_cache {
            if succeeded && !fetched.truncated {
                if let Some(etag) = fetched.response_etag {
                    self.etags.write().await.insert(fetched.etag_key, etag);
                }
            } else {
                self.etags.write().await.remove(&fetched.etag_key);
            }
        } else if !succeeded {
            self.etags.write().await.remove(&fetched.etag_key);
        }
    }

    #[cfg(test)]
    pub(super) async fn poll_open_prs(&self, repo: &str, token: Option<&str>) -> Result<()> {
        if let Some(fetched) = self.fetch_open_prs_page(repo, token).await? {
            self.process_fetched_open_prs(repo, token, fetched).await;
        }
        Ok(())
    }

    pub(super) async fn check_ref_failure_backoff(
        &self,
        fail_key: &(String, String),
    ) -> RefBackoffDecision {
        let Some(backoff) = self.ref_failures.read().await.get(fail_key).copied() else {
            return RefBackoffDecision::Proceed;
        };
        if backoff.is_exhausted(self.max_pr_failure_attempts) {
            return RefBackoffDecision::Exhausted;
        }
        if is_pr_backoff_active(unix_now_ms(), backoff.next_retry_ms) {
            return RefBackoffDecision::CoolingDown;
        }
        RefBackoffDecision::Proceed
    }

    async fn record_ref_failure(
        &self,
        fail_key: (String, String),
        redacted_err: &str,
    ) -> FailureBackoffOutcome {
        let non_retryable_timeout = super::checks::is_non_retryable_runner_error(redacted_err);
        let mut failures = self.ref_failures.write().await;
        record_failure_backoff(
            &mut failures,
            fail_key,
            FailureBackoffPolicy {
                max_entries: MAX_PR_FAILURE_ENTRIES,
                max_attempts: self.max_pr_failure_attempts,
                initial_backoff_ms: self.pr_failure_initial_backoff_ms,
            },
            non_retryable_timeout,
            unix_now_ms(),
        )
    }

    pub(super) async fn poll_default_branch(&self, repo: &str, token: Option<&str>) -> Result<()> {
        self.poll_default_branch_with_cancel(repo, token, None)
            .await
    }

    pub(super) async fn poll_default_branch_with_cancel(
        &self,
        repo: &str,
        token: Option<&str>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<()> {
        validate_repo_slug(repo)?;
        self.ensure_rate_limit_ok().await?;
        let branch = self.resolve_default_branch(repo, token).await?;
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
        let force_rerun = self.pending_admin_branch_reruns.write().await.remove(repo);
        let prev = self.cursors.read().await.branch_heads.get(repo).cloned();
        if !force_rerun && prev.as_deref() == Some(sha.as_str()) {
            if let Some(etag) = response_etag {
                self.etags.write().await.insert(etag_key, etag);
            }
            return Ok(());
        }

        if !force_rerun && prev.is_none() && self.config.seed_initial_refs {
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

        let fail_key = (repo.to_string(), format!("branch:{sha}"));
        let removed_exhausted = prune_stale_failure_entries(
            &mut *self.ref_failures.write().await,
            self.max_pr_failure_attempts,
            |(r, k)| r == repo && k.starts_with("branch:") && k != &fail_key.1,
        );
        if removed_exhausted {
            self.persist_cursors().await;
        }
        match self.check_ref_failure_backoff(&fail_key).await {
            RefBackoffDecision::Exhausted => {
                if let Some(etag) = response_etag {
                    self.etags.write().await.insert(etag_key, etag);
                }
                return Ok(());
            }
            RefBackoffDecision::CoolingDown => {
                self.etags.write().await.remove(&etag_key);
                return Ok(());
            }
            RefBackoffDecision::Proceed => {}
        }

        match self
            .process_branch_push_with_cancel(repo, &branch, &sha, prev.as_deref(), cancel_rx)
            .await
        {
            Ok(()) => {
                self.ref_failures.write().await.remove(&fail_key);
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
            Err(e)
                if crate::engine::is_overloaded_error(&e)
                    || crate::engine::is_run_cancelled_error(&e) =>
            {
                self.etags.write().await.remove(&etag_key);
                let redacted_err = self.sanitize_error(&format!("{e:#}"), active_token.as_deref());
                warn!(
                    repo = %repo,
                    branch = %branch,
                    sha = %sha,
                    error = %redacted_err,
                    "branch push deferred due to overload or cancellation; exempting from failure backoff"
                );
            }
            Err(e) => {
                let redacted_err = self.sanitize_error(&format!("{e:#}"), active_token.as_deref());
                let outcome = self.record_ref_failure(fail_key, &redacted_err).await;
                if outcome.exhausted {
                    insert_cursor_branch_head(
                        &mut self.cursors.write().await.branch_heads,
                        repo.to_string(),
                        sha.clone(),
                    );
                    self.persist_cursors().await;
                    if let Some(etag) = response_etag {
                        self.etags.write().await.insert(etag_key, etag);
                    }
                } else {
                    self.etags.write().await.remove(&etag_key);
                }
                warn!(
                    repo = %repo,
                    branch = %branch,
                    sha = %sha,
                    attempts = outcome.attempts,
                    retries_suppressed = outcome.retries_suppressed,
                    max_attempts = self.max_pr_failure_attempts,
                    error = %redacted_err,
                    "failed processing branch push"
                );
            }
        }
        Ok(())
    }

    pub(super) async fn poll_release_tags(&self, repo: &str, token: Option<&str>) -> Result<()> {
        self.poll_release_tags_with_cancel(repo, token, None).await
    }

    pub(super) async fn poll_release_tags_with_cancel(
        &self,
        repo: &str,
        token: Option<&str>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<()> {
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
                pages_fetched: _,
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
                let mut initial = BoundedCursorSet::new();
                for t in v_tags.iter().take(MAX_CURSOR_ENTRIES) {
                    let _ = initial.insert_bounded(t.name.clone(), MAX_CURSOR_ENTRIES);
                }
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

            let fail_key = (
                repo.to_string(),
                format!("tag:{}:{}", tag.name, tag.commit.sha),
            );
            match self.check_ref_failure_backoff(&fail_key).await {
                RefBackoffDecision::Exhausted => continue,
                RefBackoffDecision::CoolingDown => {
                    all_succeeded = false;
                    continue;
                }
                RefBackoffDecision::Proceed => {}
            }

            match self
                .process_release_tag_with_cancel(
                    repo,
                    &tag.name,
                    &tag.commit.sha,
                    cancel_rx.clone(),
                )
                .await
            {
                Ok(()) => {
                    self.ref_failures.write().await.remove(&fail_key);
                    insert_cursor_tag(&mut self.cursors.write().await.seen_tags, repo, tag.name);
                    self.persist_cursors().await;
                }
                Err(e)
                    if crate::engine::is_overloaded_error(&e)
                        || crate::engine::is_run_cancelled_error(&e) =>
                {
                    all_succeeded = false;
                    let redacted = self.sanitize_error(&format!("{e:#}"), token);
                    warn!(
                        repo = %repo,
                        tag = %tag.name,
                        sha = %tag.commit.sha,
                        error = %redacted,
                        "release tag deferred due to overload or cancellation; exempting from failure backoff"
                    );
                }
                Err(e) => {
                    let redacted = self.sanitize_error(&format!("{e:#}"), token);
                    let outcome = self.record_ref_failure(fail_key, &redacted).await;
                    if outcome.exhausted {
                        self.persist_cursors().await;
                    } else {
                        all_succeeded = false;
                    }
                    warn!(
                        repo = %repo,
                        tag = %tag.name,
                        sha = %tag.commit.sha,
                        attempts = outcome.attempts,
                        retries_suppressed = outcome.retries_suppressed,
                        max_attempts = self.max_pr_failure_attempts,
                        error = %redacted,
                        "failed processing release tag"
                    );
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

    pub(super) async fn watch_pr_supersede(
        &self,
        repo: &str,
        pr_number: u64,
        expected_sha: &str,
        initial_token: Option<String>,
        cancel_tx: tokio::sync::watch::Sender<bool>,
        interval: Duration,
    ) {
        let Ok(client) = self.http_client() else {
            return;
        };
        let url = format!(
            "{}/repos/{}/pulls/{}",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            pr_number
        );
        let mut active_token = initial_token;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Delay the initial tick by `interval` so fast runs emit zero extra API calls.
        ticker.tick().await;
        let mut etag: Option<String> = None;
        loop {
            ticker.tick().await;
            if *cancel_tx.borrow() {
                break;
            }
            if self.rate_limit_remaining_ms().await > 0 {
                continue;
            }
            let mut retried_401 = false;
            let resp = loop {
                let mut req = client
                    .get(&url)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28");
                if let Some(ref t) = active_token {
                    req = req.bearer_auth(t);
                }
                if let Some(ref e) = etag {
                    req = req.header("If-None-Match", e);
                }
                let Ok(r) = req.send().await else {
                    break None;
                };
                if r.status() == StatusCode::UNAUTHORIZED
                    && self.config.app_auth.is_some()
                    && !retried_401
                {
                    retried_401 = true;
                    self.invalidate_auth_token(repo).await;
                    active_token = self.resolve_auth_token(repo).await.ok().flatten();
                    continue;
                }
                break Some(r);
            };
            let Some(resp) = resp else {
                continue;
            };
            let status = resp.status();
            let headers = resp.headers().clone();
            if status == StatusCode::NOT_MODIFIED {
                self.record_rate_limit(status, &headers).await;
                continue;
            }
            if !status.is_success() {
                let body = crate::http_util::read_capped_text(
                    resp,
                    crate::http_util::MAX_ERROR_BODY_BYTES,
                )
                .await
                .unwrap_or_default();
                self.record_rate_limit_with_body(status, &headers, Some(&body))
                    .await;
                continue;
            }
            self.record_rate_limit(status, &headers).await;
            if let Some(new_etag) = headers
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
                let _ = cancel_tx.send(true);
                break;
            }
        }
    }

    #[cfg(test)]
    pub(super) async fn process_pr(
        &self,
        repo: &str,
        pr: &GhPullRequest,
        attempt: u32,
    ) -> Result<()> {
        self.process_pr_inner(
            repo,
            pr,
            attempt,
            None,
            self.speculative_queue || pr_has_queue_label(pr),
            None,
        )
        .await
    }

    pub(super) async fn process_pr_inner(
        &self,
        repo: &str,
        pr: &GhPullRequest,
        attempt: u32,
        pre_cancel: Option<(
            tokio::sync::watch::Sender<bool>,
            tokio::sync::watch::Receiver<bool>,
        )>,
        use_speculative_queue: bool,
        on_demand_request: Option<OnDemandPrRequest>,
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

        let (cancel_tx, cancel_rx) =
            pre_cancel.unwrap_or_else(|| tokio::sync::watch::channel(false));
        let run_key = (repo.to_string(), pr.number);
        let _active_guard = {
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
            ActivePrRunGuard {
                runs: Arc::clone(&self.active_pr_runs),
                key: run_key,
                head_sha: pr.head.sha.clone(),
            }
        };

        info!(
            repo = %repo,
            pr = pr.number,
            sha = %pr.head.sha,
            branch = %pr.head.git_ref,
            attempt,
            "detected new PR commit; starting Sumex CI run"
        );

        let is_on_demand = on_demand_request.is_some();
        let overall_check_name = if is_on_demand {
            "Sumex CI (On-Demand)"
        } else {
            "Sumex CI (Checks API)"
        };
        let overall_status_context = if is_on_demand {
            "Sumex CI (On-Demand)"
        } else {
            "Sumex CI"
        };

        let mut check_run_id = None;
        if !is_on_demand {
            let _ = self
                .post_commit_status(
                    repo,
                    &pr.head.sha,
                    overall_status_context,
                    "pending",
                    &format!("Running Sumex CI on PR #{}...", pr.number),
                    None,
                )
                .await;

            check_run_id = self
                .start_check_run(
                    repo,
                    overall_check_name,
                    &pr.head.sha,
                    &format!("Sumex CI — Running PR #{}", pr.number),
                    &format!(
                        "Executing Pre-PR pipeline on `{}`...",
                        utf8_prefix(&pr.head.sha, 12)
                    ),
                )
                .await;
        }

        let untrusted_pr = is_untrusted_pr(repo, pr);
        let token = match self.resolve_auth_token(repo).await {
            Ok(tok) => tok,
            Err(e) => {
                self.report_runner_error(super::checks::RunnerErrorReport {
                    repo,
                    pr_number: pr.number,
                    sha: &pr.head.sha,
                    check_run_id,
                    check_name: overall_check_name,
                    status_context: overall_status_context,
                    is_on_demand,
                    err: &e,
                    active_token: None,
                    attempt,
                    max_attempts: self.max_pr_failure_attempts,
                    retries_suppressed: false,
                })
                .await;
                return Err(e);
            }
        };
        let queue_base_sha = if use_speculative_queue {
            match pr
                .base
                .as_ref()
                .map(|b| b.sha.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            {
                Some(sha) => Some(sha),
                None => {
                    warn!(
                        repo = %repo,
                        pr = pr.number,
                        "PR is missing base commit SHA; falling back to non-queued evaluation"
                    );
                    None
                }
            }
        } else {
            None
        };
        let prep_res: Result<(PathBuf, String, Option<String>)> = async {
            let mirror_path = self
                .sync_repo_mirror(repo, pr.number, &pr.head.sha, token.as_deref())
                .await?;
            let diff = self
                .compute_pr_diff(repo, pr, &mirror_path, token.as_deref())
                .await?;
            let trusted_pipeline_ts = if untrusted_pr || queue_base_sha.is_some() {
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
                if untrusted_pr {
                    read_pipeline_ts_from_commit(&mirror_path, &base.sha).await?
                } else {
                    None
                }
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
                    check_name: overall_check_name,
                    status_context: overall_status_context,
                    is_on_demand,
                    err: &e,
                    active_token: token.as_deref(),
                    attempt,
                    max_attempts: self.max_pr_failure_attempts,
                    retries_suppressed: false,
                })
                .await;
                return Err(e);
            }
        };

        let (target_steps, actor, base_commit, speculative_queue, preapplied_diff) =
            if let Some(req) = on_demand_request {
                let pipeline_ts = if let Some(ref ts) = trusted_pipeline_ts {
                    ts.clone()
                } else if untrusted_pr {
                    let event = RejectedOnDemandAudit {
                        repo,
                        pr_number: pr.number,
                        head_sha: &pr.head.sha,
                        comment_id: req.comment_id,
                        commenter: &req.commenter,
                        risk_level: "MEDIUM",
                        reason_code: "invalid_step_target",
                        detail: "untrusted PR has no trusted base .sumex/pipeline.ts",
                    };
                    self.audit_rejected_on_demand_command(RejectedOnDemandAudit {
                        repo: event.repo,
                        pr_number: event.pr_number,
                        head_sha: event.head_sha,
                        comment_id: event.comment_id,
                        commenter: event.commenter,
                        risk_level: event.risk_level,
                        reason_code: event.reason_code,
                        detail: event.detail,
                    })
                    .await;
                    self.post_rejected_on_demand_feedback(&event).await;
                    return Ok(());
                } else {
                    match read_pipeline_ts_from_commit(&mirror_path, &pr.head.sha).await? {
                        Some(ts) => ts,
                        None => {
                            let event = RejectedOnDemandAudit {
                                repo,
                                pr_number: pr.number,
                                head_sha: &pr.head.sha,
                                comment_id: req.comment_id,
                                commenter: &req.commenter,
                                risk_level: "MEDIUM",
                                reason_code: "invalid_step_target",
                                detail: "missing .sumex/pipeline.ts on PR commit",
                            };
                            self.audit_rejected_on_demand_command(RejectedOnDemandAudit {
                                repo: event.repo,
                                pr_number: event.pr_number,
                                head_sha: event.head_sha,
                                comment_id: event.comment_id,
                                commenter: event.commenter,
                                risk_level: event.risk_level,
                                reason_code: event.reason_code,
                                detail: event.detail,
                            })
                            .await;
                            self.post_rejected_on_demand_feedback(&event).await;
                            return Ok(());
                        }
                    }
                };
                let dag = match self
                    .engine
                    .evaluate_pipeline_ts_offloaded(pipeline_ts)
                    .await
                {
                    Ok(d) => d,
                    Err(e) => {
                        let detail = format!("invalid pipeline.ts: {e:#}");
                        let event = RejectedOnDemandAudit {
                            repo,
                            pr_number: pr.number,
                            head_sha: &pr.head.sha,
                            comment_id: req.comment_id,
                            commenter: &req.commenter,
                            risk_level: "MEDIUM",
                            reason_code: "invalid_step_target",
                            detail: &detail,
                        };
                        self.audit_rejected_on_demand_command(RejectedOnDemandAudit {
                            repo: event.repo,
                            pr_number: event.pr_number,
                            head_sha: event.head_sha,
                            comment_id: event.comment_id,
                            commenter: event.commenter,
                            risk_level: event.risk_level,
                            reason_code: event.reason_code,
                            detail: event.detail,
                        })
                        .await;
                        self.post_rejected_on_demand_feedback(&event).await;
                        return Ok(());
                    }
                };
                let resolved_steps = match super::on_demand::resolve_on_demand_target_steps(
                    &dag,
                    &req.requested_steps,
                ) {
                    Ok(s) => s,
                    Err(reason) => {
                        let event = RejectedOnDemandAudit {
                            repo,
                            pr_number: pr.number,
                            head_sha: &pr.head.sha,
                            comment_id: req.comment_id,
                            commenter: &req.commenter,
                            risk_level: "MEDIUM",
                            reason_code: "invalid_step_target",
                            detail: &reason,
                        };
                        self.audit_rejected_on_demand_command(RejectedOnDemandAudit {
                            repo: event.repo,
                            pr_number: event.pr_number,
                            head_sha: event.head_sha,
                            comment_id: event.comment_id,
                            commenter: event.commenter,
                            risk_level: event.risk_level,
                            reason_code: event.reason_code,
                            detail: event.detail,
                        })
                        .await;
                        self.post_rejected_on_demand_feedback(&event).await;
                        return Ok(());
                    }
                };
                self.telemetry.write().await.manual_reruns_triggered += 1;
                let _ = self
                    .post_commit_status(
                        repo,
                        &pr.head.sha,
                        overall_status_context,
                        "pending",
                        &format!("Running on-demand steps on PR #{}...", pr.number),
                        None,
                    )
                    .await;
                check_run_id = self
                    .start_check_run(
                        repo,
                        overall_check_name,
                        &pr.head.sha,
                        &format!("Sumex CI (On-Demand) — Running PR #{}", pr.number),
                        &format!(
                            "Executing on-demand steps (`{}`) on `{}`...",
                            req.requested_steps.join(", "),
                            utf8_prefix(&pr.head.sha, 12)
                        ),
                    )
                    .await;
                let actor = AuditActor {
                    kind: "HUMAN".into(),
                    identity: req.commenter,
                    model_name: None,
                    model_version: None,
                    session_id: Some(format!("gh-pr-{repo}#{}", pr.number)),
                    origin_ref: Some(format!(
                        "https://github.com/{repo}/pull/{}#issuecomment-{}",
                        pr.number, req.comment_id
                    )),
                };
                (resolved_steps, actor, pr.head.sha.clone(), false, true)
            } else {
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
                let (base_commit, speculative_queue, preapplied_diff) = match queue_base_sha {
                    Some(base_sha) => (base_sha, true, false),
                    None => (pr.head.sha.clone(), false, true),
                };
                (
                    vec![],
                    actor,
                    base_commit,
                    speculative_queue,
                    preapplied_diff,
                )
            };
        let (run_res, step_checks_outcome) = {
            let mut exec_fut = std::pin::pin!(self.execute_with_live_step_checks(
                repo,
                &pr.head.sha,
                overall_status_context,
                &mirror_path,
                PatchSubmission {
                    repo_id: repo.to_string(),
                    base_commit,
                    unified_diff: unified_diff.clone(),
                    extra_files: vec![],
                    actor,
                    target_steps,
                    stages: vec![sumex_core::Stage::PrePr],
                    speculative_queue,
                    preapplied_diff,
                },
                TrustedExecutionOptions {
                    trusted_base_repo: Some(mirror_path.clone()),
                    trusted_pipeline_ts,
                    force_high_risk_isolation: untrusted_pr,
                    cancel_rx: Some(cancel_rx),
                    pr_key: Some(format!("pr#{}", pr.number)),
                    pr_number: Some(pr.number),
                    head_sha: Some(pr.head.sha.clone()),
                    authoritative_trunk_push: false,
                    authoritative_release_tag: None,
                    allow_provenance_signing: false,
                    extra_policy_violations: vec![],
                    materialize_lock: None,
                },
            ));
            let mut watch_fut = std::pin::pin!(async {
                if let Some(interval) = self.supersede_watch_interval {
                    self.watch_pr_supersede(
                        repo,
                        pr.number,
                        &pr.head.sha,
                        token.clone(),
                        cancel_tx.clone(),
                        interval,
                    )
                    .await;
                }
                std::future::pending::<()>().await
            });
            loop {
                tokio::select! {
                    res = &mut exec_fut => break res,
                    () = &mut watch_fut => {}
                }
            }
        };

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
                        let mirror_lock = self.mirror_lock(repo);
                        let _mirror_guard = mirror_lock.lock().await;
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
                let (evidence_md, evidence_marker) = if is_on_demand {
                    (
                        self.build_on_demand_evidence_markdown_with_review_logs_and_urls(
                            &res,
                            pr.number,
                            semantic_diff.as_ref(),
                            &step_checks_outcome.step_logs,
                            &step_checks_outcome.step_urls,
                        )
                        .await,
                        super::sticky_comment::STICKY_ON_DEMAND_MARKER,
                    )
                } else {
                    (
                        self.build_evidence_markdown_with_review_logs_and_urls(
                            &res,
                            pr.number,
                            semantic_diff.as_ref(),
                            &step_checks_outcome.step_logs,
                            &step_checks_outcome.step_urls,
                        )
                        .await,
                        super::sticky_comment::STICKY_EVIDENCE_MARKER,
                    )
                };

                // Post/update a single PR evidence comment on GitHub (zero public URL required on the runner host!)
                // and use its GitHub html_url as `target_url` so "Details" works on every Commit Status.
                let evidence_url = self
                    .upsert_pr_evidence_comment_with_marker(
                        repo,
                        pr.number,
                        &evidence_md,
                        evidence_marker,
                    )
                    .await
                    .ok()
                    .flatten();

                // Complete native GitHub Check Run (`PATCH` in-progress -> completed)
                let posted_step_ids: std::collections::HashSet<String> =
                    step_checks_outcome.step_urls.keys().cloned().collect();
                let check_res = self
                    .complete_res_check_run_with_posted_steps(super::checks::RunCheckCompletion {
                        repo,
                        check_name: overall_check_name,
                        sha: &pr.head.sha,
                        check_run_id,
                        res: &res,
                        evidence_md: &evidence_md,
                        posted_step_ids: &posted_step_ids,
                    })
                    .await;

                let status_res = self
                    .post_run_commit_status(
                        repo,
                        &pr.head.sha,
                        overall_status_context,
                        &res,
                        "Passed",
                        evidence_url.as_deref(),
                    )
                    .await;

                if !is_on_demand {
                    self.report_policy_check_with_review(
                        repo,
                        &pr.head.sha,
                        &res,
                        evidence_url.as_deref(),
                        semantic_diff.as_ref(),
                    )
                    .await;
                }

                // Fallback per-step Commit Statuses when native per-step Check Runs were not posted
                self.post_missing_step_commit_statuses(
                    repo,
                    &pr.head.sha,
                    overall_status_context,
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
                        state: res.state.clone(),
                        latency_ms: res.patch_to_feedback_ms,
                    },
                    MAX_TELEMETRY_RECORDS,
                );

                if should_remove_queue_label_on_run_result(
                    pr_has_queue_label(pr),
                    &res.state,
                    &res.policy.decision,
                ) {
                    let _ = self
                        .remove_pr_label(repo, pr.number, "sumex:queue", token.as_deref())
                        .await;
                }

                super::checks::check_terminal_delivery_status(
                    self.config.dry_run_status,
                    check_run_id.is_some(),
                    &check_res,
                    &status_res,
                    &step_checks_outcome.unresolved_checks,
                )?;
            }
            Err(e) if crate::engine::is_run_cancelled_error(&e) => {
                let shutting_down = self.engine.shutdown_rx().is_some_and(|rx| *rx.borrow());
                let (title, summary, status_desc) = if shutting_down {
                    (
                        format!("{overall_status_context} — Cancelled (PR #{})", pr.number),
                        "Run was cancelled because the server is shutting down.",
                        format!("Cancelled on server shutdown for PR #{}", pr.number),
                    )
                } else {
                    (
                        format!("{overall_status_context} — Superseded (PR #{})", pr.number),
                        "Run was cancelled because a newer commit was pushed to this pull request.",
                        format!("Superseded by newer commit on PR #{}", pr.number),
                    )
                };
                let _ = self
                    .complete_check_run(
                        repo,
                        overall_check_name,
                        &pr.head.sha,
                        check_run_id,
                        "cancelled",
                        serde_json::json!({
                            "title": truncate(&title, 255),
                            "summary": summary,
                        }),
                    )
                    .await;
                let _ = self
                    .post_commit_status(
                        repo,
                        &pr.head.sha,
                        overall_status_context,
                        "error",
                        &status_desc,
                        None,
                    )
                    .await;
                return Err(e);
            }
            Err(e) => {
                if should_remove_queue_label_on_error(
                    pr_has_queue_label(pr),
                    crate::engine::is_overloaded_error(&e),
                ) {
                    let _ = self
                        .remove_pr_label(repo, pr.number, "sumex:queue", token.as_deref())
                        .await;
                }
                let retries_suppressed =
                    super::checks::is_non_retryable_runner_error(&format!("{e:#}"));
                self.report_runner_error(super::checks::RunnerErrorReport {
                    repo,
                    pr_number: pr.number,
                    sha: &pr.head.sha,
                    check_run_id,
                    check_name: overall_check_name,
                    status_context: overall_status_context,
                    is_on_demand,
                    err: &e,
                    active_token: token.as_deref(),
                    attempt,
                    max_attempts: self.max_pr_failure_attempts,
                    retries_suppressed,
                })
                .await;
                return Err(e);
            }
        }

        let _ = &pr.title;
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn process_branch_push(
        &self,
        repo: &str,
        branch: &str,
        sha: &str,
        prev_sha: Option<&str>,
    ) -> Result<()> {
        self.process_branch_push_with_cancel(repo, branch, sha, prev_sha, None)
            .await
    }

    pub(super) async fn process_branch_push_with_cancel(
        &self,
        repo: &str,
        branch: &str,
        sha: &str,
        prev_sha: Option<&str>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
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

        let token = match self.resolve_auth_token(repo).await {
            Ok(tok) => tok,
            Err(e) => {
                let full_err = self.sanitize_error(&format!("{e:#}"), None);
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

        let (unified_diff, extra_policy_violations) = match prev_sha
            .filter(|p| !p.is_empty() && *p != sha)
        {
            Some(prev) => {
                match self
                    .compute_branch_push_diff(
                        repo,
                        branch,
                        &mirror_path,
                        prev,
                        sha,
                        token.as_deref(),
                    )
                    .await
                {
                    BranchPushDiff::Complete(diff) => (diff, vec![]),
                    BranchPushDiff::Truncated { diff, reason } => (diff, vec![reason.to_string()]),
                    BranchPushDiff::Unavailable(reason) => {
                        (String::new(), vec![reason.to_string()])
                    }
                }
            }
            None => (String::new(), vec![]),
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
                    repo_id: repo.to_string(),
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
                    head_sha: Some(sha.to_string()),
                    authoritative_trunk_push: true,
                    allow_provenance_signing: true,
                    extra_policy_violations,
                    cancel_rx,
                    ..Default::default()
                },
            )
            .await;

        let res = match run_res {
            Ok(r) => r,
            Err(e) if crate::engine::is_run_cancelled_error(&e) => {
                let _ = self
                    .complete_check_run(
                        repo,
                        "Sumex CI/CD (Checks API)",
                        sha,
                        check_run_id,
                        "cancelled",
                        serde_json::json!({
                            "title": truncate(&format!("Sumex CI/CD — Cancelled ({branch})"), 255),
                            "summary": "Run was cancelled because the server is shutting down.",
                        }),
                    )
                    .await;
                let _ = self
                    .post_commit_status(
                        repo,
                        sha,
                        "Sumex CI",
                        "error",
                        "Cancelled on server shutdown",
                        None,
                    )
                    .await;
                return Err(e);
            }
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
            .build_ref_evidence_markdown_with_review_logs_and_urls(
                &res,
                &format!("Branch `{branch}`"),
                None,
                &step_checks_outcome.step_logs,
                &step_checks_outcome.step_urls,
            )
            .await;
        let posted_step_ids: std::collections::HashSet<String> =
            step_checks_outcome.step_urls.keys().cloned().collect();
        let check_res = self
            .complete_res_check_run_with_posted_steps(super::checks::RunCheckCompletion {
                repo,
                check_name: "Sumex CI/CD (Checks API)",
                sha,
                check_run_id,
                res: &res,
                evidence_md: &evidence_md,
                posted_step_ids: &posted_step_ids,
            })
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
            "Sumex CI",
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

        if let Err(err) = super::checks::check_terminal_delivery_status(
            self.config.dry_run_status,
            check_run_id.is_some(),
            &check_res,
            &status_res,
            &step_checks_outcome.unresolved_checks,
        ) {
            warn!(
                repo = %repo,
                branch = %branch,
                sha = %sha,
                error = %err,
                "completed post-merge pipeline but terminal GitHub status delivery failed; advancing cursor to avoid duplicate side effects"
            );
        }

        Ok(())
    }

    pub(super) async fn process_release_tag_with_cancel(
        &self,
        repo: &str,
        tag: &str,
        sha: &str,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<()> {
        if !is_safe_git_rev(tag) {
            anyhow::bail!("unsafe git tag '{tag}' for {repo}");
        }
        if !is_safe_git_rev(sha) {
            anyhow::bail!("unsafe git revision '{sha}' for {repo} tag {tag}");
        }
        let token = self.resolve_auth_token(repo).await.inspect_err(|e| {
            warn!(repo = %repo, tag = %tag, error = %e, "failed resolving GitHub auth token for release tag");
        })?;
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

        if !repo_commit_has_release_stage(&mirror_path, sha, &self.engine.dsl_eval_semaphore).await
        {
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
                    repo_id: repo.to_string(),
                    base_commit: sha.to_string(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor,
                    target_steps: vec![],
                    stages: vec![Stage::Release],
                    speculative_queue: false,
                    preapplied_diff: true,
                },
                TrustedExecutionOptions {
                    trusted_base_repo: Some(mirror_path.clone()),
                    head_sha: Some(sha.to_string()),
                    authoritative_release_tag: Some(tag.to_string()),
                    allow_provenance_signing: true,
                    cancel_rx,
                    ..Default::default()
                },
            )
            .await;

        let res = match run_res {
            Ok(r) => r,
            Err(e) if crate::engine::is_run_cancelled_error(&e) => {
                let _ = self
                    .complete_check_run(
                        repo,
                        "Sumex Release (Checks API)",
                        sha,
                        check_run_id,
                        "cancelled",
                        serde_json::json!({
                            "title": truncate(&format!("Sumex Release — Cancelled ({tag})"), 255),
                            "summary": "Run was cancelled because the server is shutting down.",
                        }),
                    )
                    .await;
                let _ = self
                    .post_commit_status(
                        repo,
                        sha,
                        "Sumex Release",
                        "error",
                        "Cancelled on server shutdown",
                        None,
                    )
                    .await;
                return Err(e);
            }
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
            .build_ref_evidence_markdown_with_review_logs_and_urls(
                &res,
                &format!("Tag `{tag}`"),
                None,
                &step_checks_outcome.step_logs,
                &step_checks_outcome.step_urls,
            )
            .await;
        let posted_step_ids: std::collections::HashSet<String> =
            step_checks_outcome.step_urls.keys().cloned().collect();
        let check_res = self
            .complete_res_check_run_with_posted_steps(super::checks::RunCheckCompletion {
                repo,
                check_name: "Sumex Release (Checks API)",
                sha,
                check_run_id,
                res: &res,
                evidence_md: &evidence_md,
                posted_step_ids: &posted_step_ids,
            })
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

        if let Err(err) = super::checks::check_terminal_delivery_status(
            self.config.dry_run_status,
            check_run_id.is_some(),
            &check_res,
            &status_res,
            &step_checks_outcome.unresolved_checks,
        ) {
            warn!(
                repo = %repo,
                tag = %tag,
                sha = %sha,
                error = %err,
                "completed release pipeline but terminal GitHub status delivery failed; advancing cursor to avoid duplicate side effects"
            );
        }

        Ok(())
    }
}
