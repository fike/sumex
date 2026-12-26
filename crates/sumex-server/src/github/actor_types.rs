// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::sync::Arc;

/// Result returned after queuing a manual PR re-run via [`super::GitHubPoller::request_pr_rerun`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AdminRerunResult {
    pub repo: String,
    pub pr_number: u64,
    pub head_sha: Option<String>,
    pub cleared_failures: usize,
    pub cleared_seen_keys: usize,
}

/// Target reference for [`super::GitHubPoller::request_ref_rerun`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRefTarget<'a> {
    Branch(&'a str),
    Tag(&'a str),
}

/// Result returned after queuing a manual branch or tag re-run via [`super::GitHubPoller::request_ref_rerun`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AdminRefRerunResult {
    pub repo: String,
    pub kind: &'static str,
    pub reference: String,
    pub head_sha: Option<String>,
    pub cleared_failures: usize,
    pub cleared_seen_keys: usize,
}

/// Validation errors returned by [`super::GitHubPoller::request_pr_rerun`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminRerunError {
    InvalidInput(String),
    RepoNotMonitored(String),
}

impl std::fmt::Display for AdminRerunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "{msg}"),
            Self::RepoNotMonitored(repo) => {
                write!(f, "repository '{repo}' is not monitored by GitHubPoller")
            }
        }
    }
}

impl std::error::Error for AdminRerunError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CheckSuitePollDecision {
    NoAction,
    SeedBaseline(u64),
    TriggerRerun(u64),
}

pub(super) struct ActivePrDropGuard {
    pub(super) runs: Arc<std::sync::Mutex<HashMap<(String, u64), super::ActivePrRun>>>,
    pub(super) key: (String, u64),
    pub(super) head_sha: String,
}

impl Drop for ActivePrDropGuard {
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

pub(super) struct ActiveRefDropGuard {
    pub(super) runs: Arc<std::sync::Mutex<HashMap<(String, String), super::ActiveRefRun>>>,
    pub(super) key: (String, String),
}

impl Drop for ActiveRefDropGuard {
    fn drop(&mut self) {
        let mut guard = self.runs.lock().unwrap_or_else(|p| p.into_inner());
        guard.remove(&self.key);
    }
}
