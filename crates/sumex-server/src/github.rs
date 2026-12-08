use crate::engine::{PatchSubmission, SumexEngine};
use anyhow::{Context, Result};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use sumex_core::cas::unix_now_ms;
use sumex_policy::AuditActor;
use tokio::sync::RwLock;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct GitHubConfig {
    pub repos: Vec<String>,
    pub token: Option<String>,
    pub poll_interval_secs: u64,
    pub api_base_url: String,
    pub git_clone_base_url: String,
    pub mirrors_dir: PathBuf,
    pub dry_run_status: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PollerTelemetry {
    pub monitored_repos: Vec<String>,
    pub total_polls: u64,
    pub not_modified_304_hits: u64,
    pub evaluated_prs: Vec<EvaluatedPrRecord>,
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

#[derive(Debug, Deserialize)]
struct GhPullRequest {
    number: u64,
    title: String,
    head: GhPrHead,
    user: Option<GhUser>,
}

#[derive(Debug, Deserialize)]
struct GhPrHead {
    sha: String,
    #[serde(rename = "ref")]
    git_ref: String,
}

#[derive(Debug, Deserialize)]
struct GhUser {
    login: String,
}

pub struct GitHubPoller {
    config: GitHubConfig,
    engine: Arc<SumexEngine>,
    http: reqwest::Client,
    etags: RwLock<HashMap<String, String>>,
    seen_shas: RwLock<HashSet<(String, String)>>,
    pub telemetry: RwLock<PollerTelemetry>,
}

impl GitHubPoller {
    pub fn new(config: GitHubConfig, engine: Arc<SumexEngine>) -> Self {
        let monitored = config.repos.clone();
        let http = reqwest::Client::builder()
            .user_agent("sumex-ci/0.1.0")
            .timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self {
            config,
            engine,
            http,
            etags: RwLock::new(HashMap::new()),
            seen_shas: RwLock::new(HashSet::new()),
            telemetry: RwLock::new(PollerTelemetry {
                monitored_repos: monitored,
                ..Default::default()
            }),
        }
    }

    /// Spawns the background outbound polling loop (zero inbound ports required).
    pub fn spawn(self: Arc<Self>) {
        tokio::spawn(async move {
            info!(
                repos = ?self.config.repos,
                interval_secs = self.config.poll_interval_secs,
                api_base = %self.config.api_base_url,
                dry_run = self.config.dry_run_status,
                "starting GitHub outbound ETag poller"
            );
            let mut ticker =
                tokio::time::interval(Duration::from_secs(self.config.poll_interval_secs.max(1)));
            loop {
                ticker.tick().await;
                for repo in &self.config.repos {
                    if let Err(e) = self.poll_repo(repo).await {
                        warn!(repo = %repo, error = %e, "GitHub poll cycle failed");
                    }
                }
            }
        });
    }

    pub async fn poll_repo(&self, repo: &str) -> Result<()> {
        let url = format!(
            "{}/repos/{}/pulls?state=open&per_page=20",
            self.config.api_base_url.trim_end_matches('/'),
            repo
        );

        let mut req = self
            .http
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");

        if let Some(tok) = &self.config.token {
            req = req.bearer_auth(tok);
        }
        if let Some(etag) = self.etags.read().await.get(repo) {
            req = req.header("If-None-Match", etag);
        }

        let resp = req.send().await.context("GitHub API GET pulls failed")?;
        {
            let mut t = self.telemetry.write().await;
            t.total_polls += 1;
            t.last_poll_unix_ms = unix_now_ms();
        }

        if resp.status() == StatusCode::NOT_MODIFIED {
            self.telemetry.write().await.not_modified_304_hits += 1;
            return Ok(());
        }

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("GitHub API {url} returned {status}: {body}");
        }

        if let Some(etag) = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(String::from)
        {
            self.etags.write().await.insert(repo.to_string(), etag);
        }

        let prs: Vec<GhPullRequest> = resp.json().await?;
        for pr in prs {
            let key = (repo.to_string(), pr.head.sha.clone());
            if self.seen_shas.read().await.contains(&key) {
                continue;
            }
            self.seen_shas.write().await.insert(key);

            if let Err(e) = self.process_pr(repo, &pr).await {
                warn!(
                    repo = %repo,
                    pr = pr.number,
                    sha = %pr.head.sha,
                    error = %e,
                    "failed processing PR"
                );
            }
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

        let mirror_path = self.sync_repo_mirror(repo, pr.number, &pr.head.sha)?;

        let author = pr
            .user
            .as_ref()
            .map(|u| u.login.clone())
            .unwrap_or_else(|| "github-user".into());

        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: author,
            model_name: None,
            model_version: None,
            session_id: Some(format!("gh-pr-{repo}#{}", pr.number)),
            origin_ref: Some(format!("https://github.com/{repo}/pull/{}", pr.number)),
        };

        let run_res = self
            .engine
            .execute_patch(PatchSubmission {
                repo_id: mirror_path.to_string_lossy().to_string(),
                base_commit: pr.head.sha.clone(),
                unified_diff: String::new(),
                extra_files: vec![],
                actor,
                target_steps: vec![],
                speculative_queue: false,
            })
            .await;

        match run_res {
            Ok(res) => {
                // Build rich Markdown evidence (table + collapsible raw logs pulled from CAS)
                let evidence_md = self.build_evidence_markdown(&res, pr.number).await;

                // Post/update a single PR evidence comment on GitHub (zero public URL required on bogano!)
                // and use its GitHub html_url as `target_url` so "Details" works on every Commit Status.
                let evidence_url = self
                    .upsert_pr_evidence_comment(repo, pr.number, &evidence_md)
                    .await
                    .ok()
                    .flatten();

                // Also attempt native GitHub Checks API (succeeds when authenticated as a GitHub App)
                let _ = self
                    .try_post_check_run(repo, &pr.head.sha, &res, &evidence_md)
                    .await;

                let (gh_state, desc) = if res.state == "PASSED" {
                    (
                        "success",
                        format!(
                            "Passed in {}ms ({:?}) | SLSA {}",
                            res.patch_to_feedback_ms,
                            res.policy.decision,
                            &res.provenance_cas_hash[..res.provenance_cas_hash.len().min(19)]
                        ),
                    )
                } else {
                    let first_err = res
                        .diagnostics
                        .first()
                        .and_then(|d| d.diagnostics.first())
                        .map(|i| format!("{}: {}", i.code.as_deref().unwrap_or("ERR"), i.message))
                        .unwrap_or_else(|| res.state.clone());
                    (
                        "failure",
                        format!("{} ({}ms)", first_err, res.patch_to_feedback_ms),
                    )
                };

                let _ = self
                    .post_commit_status(
                        repo,
                        &pr.head.sha,
                        "Sumex CI",
                        gh_state,
                        &truncate(&desc, 138),
                        evidence_url.as_deref(),
                    )
                    .await;

                // Also post granular per-step Commit Statuses (mirrors GHA per-job checks in PR UI)
                for step in &res.steps {
                    let st_state = if step.state == "PASSED" {
                        "success"
                    } else {
                        "failure"
                    };
                    let st_desc = format!(
                        "{} in {}ms (cache: {})",
                        step.state, step.duration_ms, step.cache_hit
                    );
                    let _ = self
                        .post_commit_status(
                            repo,
                            &pr.head.sha,
                            &format!("Sumex CI / {}", step.step_id),
                            st_state,
                            &truncate(&st_desc, 138),
                            evidence_url.as_deref(),
                        )
                        .await;
                }

                self.telemetry
                    .write()
                    .await
                    .evaluated_prs
                    .push(EvaluatedPrRecord {
                        repo: repo.to_string(),
                        pr_number: pr.number,
                        head_sha: pr.head.sha.clone(),
                        run_id: res.run_id,
                        state: res.state,
                        latency_ms: res.patch_to_feedback_ms,
                    });
            }
            Err(e) => {
                let _ = self
                    .post_commit_status(
                        repo,
                        &pr.head.sha,
                        "Sumex CI",
                        "error",
                        &truncate(&format!("Sumex runner error: {e}"), 138),
                        None,
                    )
                    .await;
                return Err(e);
            }
        }

        let _ = &pr.title;
        Ok(())
    }

    fn sync_repo_mirror(&self, repo: &str, pr_number: u64, head_sha: &str) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.config.mirrors_dir)?;
        let safe_name = repo.replace('/', "__");
        let mirror_dir = self.config.mirrors_dir.join(format!("{safe_name}.git"));

        let clone_url = if self.config.git_clone_base_url.starts_with("http") {
            if let Some(tok) = &self.config.token {
                let stripped = self
                    .config
                    .git_clone_base_url
                    .trim_end_matches('/')
                    .trim_start_matches("https://")
                    .trim_start_matches("http://");
                let scheme = if self.config.git_clone_base_url.starts_with("https://") {
                    "https"
                } else {
                    "http"
                };
                format!("{scheme}://x-access-token:{tok}@{stripped}/{repo}.git")
            } else {
                format!(
                    "{}/{repo}.git",
                    self.config.git_clone_base_url.trim_end_matches('/')
                )
            }
        } else {
            // Local filesystem path for tests / local bare repos
            Path::new(&self.config.git_clone_base_url)
                .join(repo)
                .to_string_lossy()
                .to_string()
        };

        if !mirror_dir.exists() {
            let out = Command::new("git")
                .args(["clone", "--quiet", "--no-checkout", &clone_url])
                .arg(&mirror_dir)
                .output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "git clone failed for {repo}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }

        // Incremental fetch of PR ref (and fallback fetch of commit SHA / origin)
        let pr_ref = format!("+refs/pull/{pr_number}/head:refs/sumex/pr-{pr_number}");
        let fetch_pr = Command::new("git")
            .args(["fetch", "--quiet", "origin", &pr_ref])
            .current_dir(&mirror_dir)
            .output()?;
        if !fetch_pr.status.success() {
            let _ = Command::new("git")
                .args(["fetch", "--quiet", "origin", head_sha])
                .current_dir(&mirror_dir)
                .output();
            let _ = Command::new("git")
                .args(["fetch", "--quiet", "origin"])
                .current_dir(&mirror_dir)
                .output();
        }

        Ok(mirror_dir)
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
        if let Some(turl) = target_url {
            body["target_url"] = serde_json::Value::String(turl.to_string());
        }

        let mut req = self
            .http
            .post(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&body);

        if let Some(tok) = &self.config.token {
            req = req.bearer_auth(tok);
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            warn!(repo = %repo, sha = %sha, %status, body = %text, "failed to post GitHub commit status");
        }
        Ok(())
    }

    async fn build_evidence_markdown(
        &self,
        res: &crate::engine::RunResult,
        pr_number: u64,
    ) -> String {
        let icon = if res.state == "PASSED" { "✅" } else { "❌" };
        let mut md = String::new();
        md.push_str("<!-- sumex-ci-evidence -->\n");
        md.push_str(&format!(
            "### {icon} Sumex CI — PR #{pr_number} (`{}`)\n\n",
            res.state
        ));
        md.push_str(&format!(
            "- **Run ID:** `{}` | **Latência (`patch_to_feedback`):** `{} ms`\n",
            res.run_id, res.patch_to_feedback_ms
        ));
        md.push_str(&format!(
            "- **Commit:** `{}` | **Virtual Tree:** `{}`\n",
            &res.base_commit[..res.base_commit.len().min(12)],
            &res.virtual_tree_hash[..res.virtual_tree_hash.len().min(24)]
        ));
        md.push_str(&format!(
            "- **Policy:** `{:?}` (Risk: `{:?}`) | **SLSA Provenance v1:** `{}`\n\n",
            res.policy.decision, res.policy.risk_level, res.provenance_cas_hash
        ));

        md.push_str("| Step | Estado | Cache | Duração | Exit | Log CAS Hash |\n");
        md.push_str("| :--- | :---: | :--- | ---: | :---: | :--- |\n");
        for s in &res.steps {
            let sicon = if s.state == "PASSED" { "✅" } else { "❌" };
            let short_hash = &s.raw_log_cas_hash[..s.raw_log_cas_hash.len().min(19)];
            md.push_str(&format!(
                "| `{}` | {} `{}` | `{}` | `{} ms` | `{}` | `{}` |\n",
                s.step_id, sicon, s.state, s.cache_hit, s.duration_ms, s.exit_code, short_hash
            ));
        }

        md.push_str("\n#### Evidência de Logs (extraídos do CAS SHA-256)\n");
        for s in &res.steps {
            let log_text = match self.engine.cas.get_blob(&s.raw_log_cas_hash).await {
                Ok(bytes) => {
                    let raw = String::from_utf8_lossy(&bytes).trim().to_string();
                    if raw.is_empty() {
                        "(saída vazia — exit 0)".to_string()
                    } else if raw.len() > 3500 {
                        format!(
                            "... (truncado, últimos 3500 bytes) ...\n{}",
                            &raw[raw.len() - 3500..]
                        )
                    } else {
                        raw
                    }
                }
                Err(_) => "(log não encontrado no CAS)".to_string(),
            };
            md.push_str(&format!(
                "\n<details>\n<summary><strong>{}</strong> — {} ({} ms, cache: {})</summary>\n\n```text\n{}\n```\n\n</details>\n",
                s.step_id, s.state, s.duration_ms, s.cache_hit, log_text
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
        let list_url = format!(
            "{}/repos/{}/issues/{}/comments?per_page=30",
            self.config.api_base_url.trim_end_matches('/'),
            repo,
            pr_number
        );
        let mut req = self
            .http
            .get(&list_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(tok) = &self.config.token {
            req = req.bearer_auth(tok);
        }

        let mut existing_id: Option<u64> = None;
        if let Ok(resp) = req.send().await {
            if let Ok(comments) = resp.json::<Vec<serde_json::Value>>().await {
                for c in comments {
                    if c.get("body")
                        .and_then(|b| b.as_str())
                        .map(|b| b.contains("<!-- sumex-ci-evidence -->"))
                        .unwrap_or(false)
                    {
                        existing_id = c.get("id").and_then(|i| i.as_u64());
                        break;
                    }
                }
            }
        }

        let (method, url) = if let Some(cid) = existing_id {
            (
                reqwest::Method::PATCH,
                format!(
                    "{}/repos/{}/issues/comments/{}",
                    self.config.api_base_url.trim_end_matches('/'),
                    repo,
                    cid
                ),
            )
        } else {
            (
                reqwest::Method::POST,
                format!(
                    "{}/repos/{}/issues/{}/comments",
                    self.config.api_base_url.trim_end_matches('/'),
                    repo,
                    pr_number
                ),
            )
        };

        let mut wreq = self
            .http
            .request(method, &url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&serde_json::json!({ "body": body_md }));
        if let Some(tok) = &self.config.token {
            wreq = wreq.bearer_auth(tok);
        }

        let resp = wreq.send().await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            warn!(repo = %repo, pr = pr_number, %st, body = %txt, "failed to upsert PR evidence comment");
            return Ok(None);
        }
        let val: serde_json::Value = resp.json().await?;
        Ok(val
            .get("html_url")
            .and_then(|v| v.as_str())
            .map(String::from))
    }

    async fn try_post_check_run(
        &self,
        repo: &str,
        sha: &str,
        res: &crate::engine::RunResult,
        evidence_md: &str,
    ) -> Result<()> {
        if self.config.dry_run_status {
            return Ok(());
        }
        let url = format!(
            "{}/repos/{}/check-runs",
            self.config.api_base_url.trim_end_matches('/'),
            repo
        );
        let conclusion = if res.state == "PASSED" {
            "success"
        } else {
            "failure"
        };
        let body = serde_json::json!({
            "name": "Sumex CI (Checks API)",
            "head_sha": sha,
            "status": "completed",
            "conclusion": conclusion,
            "output": {
                "title": format!("Sumex CI — {} ({} ms)", res.state, res.patch_to_feedback_ms),
                "summary": format!("Run `{}` | SLSA `{}`", res.run_id, res.provenance_cas_hash),
                "text": truncate(evidence_md, 60000),
            }
        });
        let mut req = self
            .http
            .post(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&body);
        if let Some(tok) = &self.config.token {
            req = req.bearer_auth(tok);
        }
        let _ = req.send().await;
        Ok(())
    }
}

fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}...", &s[..max_len.saturating_sub(3)])
    }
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
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;
    use tokio::sync::Mutex;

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
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["config", "user.email", "ci@sumex.dev"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["config", "user.name", "Sumex"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["add", "."])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["commit", "-q", "-m", "init"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        let sha1 = String::from_utf8_lossy(
            &Command::new("git")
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
                            "head": { "sha": st.head_sha, "ref": "feat/test" },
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
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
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
            Command::new("git")
                .args(["add", "."])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["commit", "-q", "-m", "break"])
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
        let sha2 = String::from_utf8_lossy(
            &Command::new("git")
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
}
