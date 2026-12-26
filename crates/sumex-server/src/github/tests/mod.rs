// SPDX-License-Identifier: Apache-2.0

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

pub(super) fn hermetic_git() -> Command {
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
pub(super) struct MockGhState {
    head_sha: String,
    statuses: Arc<Mutex<Vec<Value>>>,
    comments: Arc<Mutex<Vec<Value>>>,
    etag_val: Arc<Mutex<String>>,
}

mod app_auth_and_security;
mod checks_and_comments;
mod poller_core;
mod reruns_and_branches;
