// SPDX-License-Identifier: Apache-2.0

use super::GitHubPoller;
use anyhow::Result;
use async_trait::async_trait;

/// Object-safe seam abstracting source-forge operations away from `GitHubPoller`.
#[async_trait]
pub trait ForgeProvider: Send + Sync {
    fn forge_name(&self) -> &'static str;

    async fn resolve_default_branch(&self, repo: &str, token: Option<&str>) -> Result<String>;

    async fn check_write_permission(
        &self,
        repo: &str,
        actor_login: &str,
        token: Option<&str>,
    ) -> bool;

    async fn post_commit_status(
        &self,
        repo: &str,
        sha: &str,
        context: &str,
        state: &str,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<()>;

    async fn poll_repo(&self, repo: &str) -> Result<()>;
}

#[async_trait]
impl ForgeProvider for GitHubPoller {
    fn forge_name(&self) -> &'static str {
        "github"
    }

    async fn resolve_default_branch(&self, repo: &str, token: Option<&str>) -> Result<String> {
        Self::resolve_default_branch(self, repo, token).await
    }

    async fn check_write_permission(
        &self,
        repo: &str,
        actor_login: &str,
        token: Option<&str>,
    ) -> bool {
        self.has_write_or_higher_permission(repo, actor_login, token)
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
        Self::post_commit_status(self, repo, sha, context, state, description, target_url).await
    }

    async fn poll_repo(&self, repo: &str) -> Result<()> {
        Self::poll_repo(self, repo).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::SumexEngine;
    use crate::github::GitHubConfig;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    #[tokio::test]
    async fn forge_provider_trait_object_dispatches_to_github_poller() {
        let recorded_status = Arc::new(Mutex::new(None::<serde_json::Value>));
        let recorded_for_route = Arc::clone(&recorded_status);
        let app = Router::new()
            .route(
                "/repos/acme/demo",
                get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
            )
            .route(
                "/repos/acme/demo/collaborators/alice/permission",
                get(|| async { Json(serde_json::json!({ "permission": "write" })) }),
            )
            .route(
                "/repos/acme/demo/statuses/abc123",
                post(
                    |State(slot): State<Arc<Mutex<Option<serde_json::Value>>>>,
                     Json(body): Json<serde_json::Value>| async move {
                        *slot.lock().unwrap() = Some(body);
                        (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                    },
                ),
            )
            .route(
                "/repos/acme/demo/pulls",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/repos/acme/demo/git/ref/heads/main",
                get(|| async { Json(serde_json::json!({ "object": { "sha": "abc123" } })) }),
            )
            .route(
                "/repos/acme/demo/tags",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .with_state(recorded_for_route);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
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
        let mock_base = format!("http://{addr}");
        let poller = GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: Some(format!("tok_{}", "x".repeat(20))),
                app_auth: None,
                poll_interval_secs: 0,
                api_base_url: mock_base.clone(),
                git_clone_base_url: mock_base,
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine,
        );
        let forge: &dyn ForgeProvider = &poller;

        assert_eq!(forge.forge_name(), "github");
        assert_eq!(
            forge
                .resolve_default_branch("acme/demo", None)
                .await
                .unwrap(),
            "main"
        );
        assert!(
            forge
                .check_write_permission("acme/demo", "alice", None)
                .await
        );
        forge
            .post_commit_status(
                "acme/demo",
                "abc123",
                "sumex/pre_pr",
                "success",
                "All checks passed",
                Some("https://ci.example/runs/1"),
            )
            .await
            .unwrap();
        let posted = recorded_status.lock().unwrap().clone().unwrap();
        assert_eq!(
            posted.get("state").and_then(|v| v.as_str()),
            Some("success")
        );
        assert_eq!(
            posted.get("context").and_then(|v| v.as_str()),
            Some("sumex/pre_pr")
        );
        assert_eq!(
            posted.get("description").and_then(|v| v.as_str()),
            Some("All checks passed")
        );
        assert_eq!(
            posted.get("target_url").and_then(|v| v.as_str()),
            Some("https://ci.example/runs/1")
        );

        forge.poll_repo("acme/demo").await.unwrap();
        assert_eq!(poller.telemetry.read().await.total_polls, 1);

        server.abort();
    }
}
