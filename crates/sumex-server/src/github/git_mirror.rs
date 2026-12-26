// SPDX-License-Identifier: Apache-2.0

use super::GitHubPoller;
use super::api::GhPullRequest;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;
use sumex_core::Stage;
use sumex_dsl::evaluate_pipeline_ts;
use tracing::warn;

pub(super) const DEFAULT_GIT_NETWORK_TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const DEFAULT_GIT_LOCAL_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) const MAX_GIT_STDOUT_BYTES: usize = 32 * 1024 * 1024;
pub(super) const MAX_GIT_STDERR_BYTES: usize = 1024 * 1024;

/// Maximum first-parent commit span allowed when diffing `prev_sha..head_sha`
/// on a default-branch push. Beyond this cap (e.g., stale cursor after downtime
/// or prior failures), fall back to `head_sha^1..head_sha` so a trunk run never
/// inherits an unbounded multi-PR accumulated diff.
pub(super) const MAX_BRANCH_PUSH_DIFF_COMMITS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BranchPushDiff {
    Complete(String),
    Truncated { diff: String, reason: &'static str },
    Unavailable(&'static str),
}

pub(super) async fn read_pipeline_ts_from_commit(
    mirror_dir: &Path,
    sha: &str,
) -> Result<Option<String>> {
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
    let size_out = run_git_local(mirror_dir, &["cat-file", "-s", &spec], "cat-file")
        .await
        .context("failed to stat base .sumex/pipeline.ts")?;
    if !size_out.status.success() {
        anyhow::bail!(
            "git cat-file -s {spec} failed: {}",
            String::from_utf8_lossy(&size_out.stderr).trim()
        );
    }
    let size: usize = String::from_utf8_lossy(&size_out.stdout)
        .trim()
        .parse()
        .context("invalid blob size for base .sumex/pipeline.ts")?;
    if size > sumex_dsl::MAX_PIPELINE_TS_BYTES {
        anyhow::bail!(
            "base .sumex/pipeline.ts ({size} bytes) exceeds maximum allowed size ({} bytes)",
            sumex_dsl::MAX_PIPELINE_TS_BYTES
        );
    }
    let show_out = run_git_local(mirror_dir, &["show", &spec, "--"], "show")
        .await
        .context("failed to read base .sumex/pipeline.ts")?;
    if !show_out.status.success() {
        anyhow::bail!(
            "git show {spec} failed: {}",
            String::from_utf8_lossy(&show_out.stderr).trim()
        );
    }
    if show_out.stdout.len() > sumex_dsl::MAX_PIPELINE_TS_BYTES {
        anyhow::bail!(
            "base .sumex/pipeline.ts ({} bytes) exceeds maximum allowed size ({} bytes)",
            show_out.stdout.len(),
            sumex_dsl::MAX_PIPELINE_TS_BYTES
        );
    }
    let ts =
        String::from_utf8(show_out.stdout).context("base .sumex/pipeline.ts is not valid UTF-8")?;
    Ok(Some(ts))
}

pub(super) async fn evaluate_commit_dag(
    mirror_dir: &Path,
    sha: &str,
    dsl_eval_semaphore: &tokio::sync::Semaphore,
) -> Option<sumex_core::DagSpec> {
    let ts = read_pipeline_ts_from_commit(mirror_dir, sha).await.ok()??;
    let _permit = dsl_eval_semaphore.acquire().await.ok()?;
    tokio::task::spawn_blocking(move || evaluate_pipeline_ts(&ts))
        .await
        .ok()?
        .ok()
}

pub(super) async fn repo_commit_has_release_stage(
    mirror_dir: &Path,
    sha: &str,
    dsl_eval_semaphore: &tokio::sync::Semaphore,
) -> bool {
    evaluate_commit_dag(mirror_dir, sha, dsl_eval_semaphore)
        .await
        .map(|dag| dag.steps.iter().any(|s| s.stage == Stage::Release))
        .unwrap_or(false)
}

pub(super) fn plan_steps_from_dag(
    dag: &sumex_core::DagSpec,
    stages: &[Stage],
    target_steps: &[String],
) -> Vec<sumex_core::StepSpec> {
    let waves = if !target_steps.is_empty() {
        dag.plan_for_step_ids(target_steps)
    } else if stages.is_empty() {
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

pub(super) async fn load_planned_steps_from_ts(
    ts: &str,
    stages: &[Stage],
    target_steps: &[String],
    dsl_eval_semaphore: &tokio::sync::Semaphore,
) -> Vec<sumex_core::StepSpec> {
    let ts_owned = ts.to_string();
    let Ok(_permit) = dsl_eval_semaphore.acquire().await else {
        return Vec::new();
    };
    let Ok(Ok(dag)) = tokio::task::spawn_blocking(move || evaluate_pipeline_ts(&ts_owned)).await
    else {
        return Vec::new();
    };
    plan_steps_from_dag(&dag, stages, target_steps)
}

pub(super) async fn load_planned_steps_for_commit(
    mirror_dir: &Path,
    sha: &str,
    stages: &[Stage],
    target_steps: &[String],
    dsl_eval_semaphore: &tokio::sync::Semaphore,
) -> Vec<sumex_core::StepSpec> {
    let Some(dag) = evaluate_commit_dag(mirror_dir, sha, dsl_eval_semaphore).await else {
        return Vec::new();
    };
    plan_steps_from_dag(&dag, stages, target_steps)
}

pub(super) struct GitAskPassGuard {
    pub(super) dir: tempfile::TempDir,
    pub(super) script_path: PathBuf,
    pub(super) token_path: PathBuf,
}

impl GitAskPassGuard {
    pub(super) fn for_remote(remote_url: &str, token: Option<&str>) -> Result<Option<Self>> {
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

    pub(super) fn script_path(&self) -> &Path {
        &self.script_path
    }

    #[cfg(test)]
    pub(super) fn dir_path(&self) -> &Path {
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

pub(super) fn sanitize_git_command_env(cmd: &mut tokio::process::Command) {
    for var in sumex_core::patch::SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    for (key, _) in std::env::vars_os() {
        if let Some(s) = key.to_str()
            && sumex_core::patch::is_scrubbed_git_config_env(s)
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("LC_ALL", "C")
        .kill_on_drop(true);
}

pub(super) fn build_git_local_command(current_dir: &Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("git");
    cmd.current_dir(current_dir);
    sanitize_git_command_env(&mut cmd);
    cmd
}

pub(super) fn build_git_network_command(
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

pub(super) async fn wait_child_with_timeout(
    child: tokio::process::Child,
    timeout: Duration,
    label: &str,
) -> Result<std::process::Output> {
    wait_child_with_stdin_timeout(child, None, timeout, label).await
}

pub(super) async fn wait_child_with_stdin_timeout(
    mut child: tokio::process::Child,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    label: &str,
) -> Result<std::process::Output> {
    let mut stdin_pipe = if stdin_bytes.is_some() {
        child.stdin.take()
    } else {
        None
    };
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let wait_and_drain = async {
        let write_stdin = async {
            if let (Some(bytes), Some(mut pipe)) = (stdin_bytes, stdin_pipe.take()) {
                use tokio::io::AsyncWriteExt;
                pipe.write_all(bytes).await?;
                pipe.shutdown().await?;
                drop(pipe);
            }
            std::io::Result::Ok(())
        };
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
        let (status, (), stdout, stderr) =
            tokio::try_join!(child.wait(), write_stdin, read_stdout, read_stderr)?;
        std::io::Result::Ok((status, stdout, stderr))
    };

    match tokio::time::timeout(timeout, wait_and_drain).await {
        Ok(Ok((status, stdout, stderr))) => Ok(std::process::Output {
            status,
            stdout,
            stderr,
        }),
        Ok(Err(err)) => {
            drop(stdin_pipe);
            drop(stdout_pipe);
            drop(stderr_pipe);
            let _ = child.kill().await;
            Err(err).with_context(|| format!("git {label} failed"))
        }
        Err(_elapsed) => {
            drop(stdin_pipe);
            drop(stdout_pipe);
            drop(stderr_pipe);
            let _ = child.kill().await;
            anyhow::bail!("git {label} timed out after {:?}", timeout);
        }
    }
}

pub(super) async fn run_git_local_with_stdin(
    current_dir: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    label: &str,
) -> Result<std::process::Output> {
    let mut cmd = build_git_local_command(current_dir);
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn git ({label})"))?;
    wait_child_with_stdin_timeout(child, Some(stdin_bytes), DEFAULT_GIT_LOCAL_TIMEOUT, label).await
}

pub(super) async fn run_git_command_with_timeout(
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

pub(super) async fn run_git_local(
    current_dir: &Path,
    args: &[&str],
    label: &str,
) -> Result<std::process::Output> {
    let mut cmd = build_git_local_command(current_dir);
    cmd.args(args);
    run_git_command_with_timeout(cmd, DEFAULT_GIT_LOCAL_TIMEOUT, label).await
}

pub(super) async fn current_mirror_head_ref(mirror_dir: &Path) -> Option<String> {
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

pub(super) async fn advance_mirror_branch_head(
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

pub(super) fn build_clean_remote_url(base_url: &str, repo: &str) -> String {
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

pub(super) fn sanitize_error_text(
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
pub(super) fn sanitize_git_stderr(
    raw: &[u8],
    secrets: &sumex_policy::SecretVault,
    active_token: Option<&str>,
) -> String {
    sanitize_error_text(String::from_utf8_lossy(raw).trim(), secrets, active_token)
}

pub(super) async fn is_valid_git_mirror(mirror_dir: &Path) -> bool {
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

pub(super) fn is_safe_repo_slug(repo: &str) -> bool {
    sumex_core::patch::is_safe_repo_slug(repo)
}

pub(super) fn validate_repo_slug(repo: &str) -> Result<()> {
    if !is_safe_repo_slug(repo) {
        anyhow::bail!("invalid GitHub repository slug '{repo}'");
    }
    Ok(())
}

pub(super) fn is_safe_refspec(rf: &str) -> bool {
    let trimmed = rf.strip_prefix('+').unwrap_or(rf);
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains("..") {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'*'))
}

pub(super) fn is_safe_git_rev(rev: &str) -> bool {
    sumex_core::SafeGitRev::parse(rev).is_ok()
}

impl GitHubPoller {
    pub(super) fn sanitize_error(&self, raw: &str, active_token: Option<&str>) -> String {
        let pass1 = self.engine.redact_str(raw);
        sanitize_error_text(&pass1, &self.engine.secrets, active_token)
    }

    pub(super) fn sanitize_git_err(&self, stderr: &[u8], active_token: Option<&str>) -> String {
        let text = String::from_utf8_lossy(stderr);
        self.sanitize_error(text.trim(), active_token)
    }

    pub(super) async fn run_git_network(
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

    pub(super) async fn sync_repo_mirror(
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

    pub(super) async fn sync_repo_mirror_ref(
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

    pub(super) async fn compute_branch_push_diff(
        &self,
        repo: &str,
        branch: &str,
        mirror_dir: &Path,
        prev_sha: &str,
        head_sha: &str,
        token: Option<&str>,
    ) -> BranchPushDiff {
        if !is_safe_git_rev(prev_sha) || !is_safe_git_rev(head_sha) {
            return BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE");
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
        let is_ancestor = run_git_local(
            mirror_dir,
            &["merge-base", "--is-ancestor", prev_sha, head_sha],
            "merge-base",
        )
        .await
        .is_ok_and(|o| o.status.success());
        let first_parent_commits = if is_ancestor {
            let max_count_arg = format!("--max-count={}", MAX_BRANCH_PUSH_DIFF_COMMITS + 1);
            let range = format!("{prev_sha}..{head_sha}");
            run_git_local(
                mirror_dir,
                &["rev-list", "--first-parent", &max_count_arg, &range],
                "rev-list",
            )
            .await
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count()
            })
        } else {
            None
        };
        let (base_rev, truncated_reason) =
            if first_parent_commits.is_some_and(|n| n <= MAX_BRANCH_PUSH_DIFF_COMMITS) {
                (prev_sha.to_string(), None)
            } else {
                let reason = if is_ancestor {
                    "BRANCH_DIFF_TRUNCATED_SPAN"
                } else {
                    "BRANCH_DIFF_TRUNCATED_NON_ANCESTOR"
                };
                warn!(
                    repo = %repo,
                    branch = %branch,
                    prev_sha = %prev_sha,
                    head_sha = %head_sha,
                    is_ancestor,
                    first_parent_commits = ?first_parent_commits,
                    max_commits = MAX_BRANCH_PUSH_DIFF_COMMITS,
                    reason,
                    "branch push cursor stale or non-ancestor; bounding diff to head^1..head"
                );
                (format!("{head_sha}^1"), Some(reason))
            };
        match run_git_local(mirror_dir, &["diff", &base_rev, head_sha, "--"], "diff").await {
            Ok(out) if out.status.success() => {
                let diff = String::from_utf8_lossy(&out.stdout).into_owned();
                return match truncated_reason {
                    Some(reason) => BranchPushDiff::Truncated { diff, reason },
                    None => BranchPushDiff::Complete(diff),
                };
            }
            Ok(out) => {
                let stderr = self.sanitize_git_err(&out.stderr, token);
                warn!(
                    repo = %repo,
                    branch = %branch,
                    base_rev = %base_rev,
                    head_sha = %head_sha,
                    status = ?out.status.code(),
                    stderr = %stderr,
                    "git diff failed while computing branch push diff"
                );
            }
            Err(err) => {
                let redacted = self.sanitize_error(&format!("{err:#}"), token);
                warn!(
                    repo = %repo,
                    branch = %branch,
                    base_rev = %base_rev,
                    head_sha = %head_sha,
                    error = %redacted,
                    "git diff timed out, hit stdout cap, or failed to spawn while computing branch push diff"
                );
            }
        }
        BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
    }

    pub(super) async fn ensure_commit_in_mirror(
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

    pub(super) async fn compute_pr_diff(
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
}

pub(super) const MAX_SEMANTIC_DIFF_FILES: usize = 64;
pub(super) const MAX_SEMANTIC_DIFF_BLOB_BYTES: usize = 512 * 1024;
pub(super) const MAX_CAT_FILE_BATCH_BYTES: usize = MAX_GIT_STDOUT_BYTES / 2;

pub(super) fn is_safe_git_rel_path(path: &str) -> bool {
    if path.is_empty()
        || path.contains('\0')
        || path.starts_with('/')
        || path.starts_with('-')
        || path.contains('\\')
    {
        return false;
    }
    !path.split('/').any(|seg| seg == "..")
}

pub(super) fn parse_name_status_z(stdout: &[u8]) -> Vec<(Option<String>, Option<String>)> {
    let mut out = Vec::new();
    let mut fields = stdout.split(|&b| b == 0).filter(|f| !f.is_empty());
    while let Some(status_raw) = fields.next() {
        let status = String::from_utf8_lossy(status_raw);
        let first = status.as_bytes().first().copied();
        match first {
            Some(b'A') => {
                if let Some(p) = fields.next() {
                    let new_p = String::from_utf8_lossy(p).into_owned();
                    out.push((None, Some(new_p)));
                }
            }
            Some(b'D') => {
                if let Some(p) = fields.next() {
                    let old_p = String::from_utf8_lossy(p).into_owned();
                    out.push((Some(old_p), None));
                }
            }
            Some(b'R' | b'C') => {
                if let (Some(old_raw), Some(new_raw)) = (fields.next(), fields.next()) {
                    let old_p = String::from_utf8_lossy(old_raw).into_owned();
                    let new_p = String::from_utf8_lossy(new_raw).into_owned();
                    out.push((Some(old_p), Some(new_p)));
                }
            }
            Some(b'M' | b'T') => {
                if let Some(p) = fields.next() {
                    let path = String::from_utf8_lossy(p).into_owned();
                    out.push((Some(path.clone()), Some(path)));
                }
            }
            _ => {}
        }
    }
    out
}

pub(super) fn parse_ls_tree_z_l(
    stdout: &[u8],
    max_bytes: usize,
) -> std::collections::HashMap<String, (String, usize)> {
    let mut out = std::collections::HashMap::new();
    for record in stdout.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab_pos) = record.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let Some(meta_bytes) = record.get(..tab_pos) else {
            continue;
        };
        let Some(path_bytes) = record.get(tab_pos.saturating_add(1)..) else {
            continue;
        };
        let Ok(meta) = std::str::from_utf8(meta_bytes) else {
            continue;
        };
        let Ok(path) = std::str::from_utf8(path_bytes) else {
            continue;
        };
        let mut parts = meta.split_whitespace();
        let mode = parts.next().unwrap_or_default();
        let obj_type = parts.next().unwrap_or_default();
        let oid = parts.next().unwrap_or_default();
        let size_tok = parts.next().unwrap_or_default();
        if parts.next().is_some()
            || obj_type != "blob"
            || (mode != "100644" && mode != "100755")
            || oid.is_empty()
            || !oid.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let Ok(size_bytes) = size_tok.parse::<usize>() else {
            continue;
        };
        if size_bytes > max_bytes {
            continue;
        }
        out.insert(path.to_string(), (oid.to_string(), size_bytes));
    }
    out
}

pub(super) fn parse_cat_file_batch(
    stdout: &[u8],
    max_blob_bytes: usize,
) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut pos = 0usize;
    while let Some(rest) = stdout.get(pos..) {
        if rest.is_empty() {
            break;
        }
        let Some(nl_rel) = rest.iter().position(|&b| b == b'\n') else {
            break;
        };
        let Some(header_bytes) = rest.get(..nl_rel) else {
            break;
        };
        let body_start = pos.saturating_add(nl_rel).saturating_add(1);
        let Ok(header) = std::str::from_utf8(header_bytes) else {
            break;
        };
        let mut parts = header.split_whitespace();
        let oid = parts.next().unwrap_or_default();
        let obj_type = parts.next().unwrap_or_default();
        if obj_type == "missing" || obj_type == "ambiguous" {
            pos = body_start;
            continue;
        }
        let size_tok = parts.next().unwrap_or_default();
        let Ok(size) = size_tok.parse::<usize>() else {
            break;
        };
        let Some(body_end) = body_start.checked_add(size) else {
            break;
        };
        let Some(next_pos) = body_end.checked_add(1) else {
            break;
        };
        let Some(body) = stdout.get(body_start..body_end) else {
            break;
        };
        if stdout.get(body_end) != Some(&b'\n') {
            break;
        }
        if obj_type == "blob"
            && size <= max_blob_bytes
            && let Ok(text) = std::str::from_utf8(body)
        {
            out.insert(oid.to_string(), text.to_string());
        }
        pos = next_pos;
    }
    out
}

pub(super) fn partition_cat_file_chunks(
    oid_sizes: &[(String, usize)],
    max_blob_bytes: usize,
    max_chunk_bytes: usize,
) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut current = String::new();
    let mut current_bytes = 0usize;
    for (oid, size) in oid_sizes {
        if *size > max_blob_bytes || !seen.insert(oid.as_str()) {
            continue;
        }
        let est = size.saturating_add(oid.len()).saturating_add(32);
        if !current.is_empty() && current_bytes.saturating_add(est) > max_chunk_bytes {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current.push_str(oid);
        current.push('\n');
        current_bytes = current_bytes.saturating_add(est);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

pub(super) async fn batch_fetch_blobs_by_oids(
    mirror_dir: &Path,
    oid_sizes: &[(String, usize)],
    max_blob_bytes: usize,
) -> Result<std::collections::HashMap<String, String>> {
    let mut out = std::collections::HashMap::new();
    for chunk in partition_cat_file_chunks(oid_sizes, max_blob_bytes, MAX_CAT_FILE_BATCH_BYTES) {
        let res = run_git_local_with_stdin(
            mirror_dir,
            &["cat-file", "--batch"],
            chunk.as_bytes(),
            "cat-file --batch",
        )
        .await
        .context("failed to batch read blobs for semantic AST diff")?;
        if res.status.success() {
            out.extend(parse_cat_file_batch(&res.stdout, max_blob_bytes));
        }
    }
    Ok(out)
}

pub(super) async fn read_blobs_at_commits_batch(
    mirror_dir: &Path,
    requests: &[(&str, &str)],
    max_bytes: usize,
) -> Result<std::collections::HashMap<(String, String), String>> {
    let mut by_commit: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for &(sha, rel_path) in requests {
        if is_safe_git_rev(sha) && is_safe_git_rel_path(rel_path) {
            by_commit.entry(sha).or_default().insert(rel_path);
        }
    }
    if by_commit.is_empty() {
        return Ok(std::collections::HashMap::new());
    }

    let mut path_to_oid: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    let mut oid_sizes: Vec<(String, usize)> = Vec::new();
    for (sha, paths) in by_commit {
        let mut args = Vec::with_capacity(paths.len().saturating_add(5));
        args.extend(["ls-tree", "-z", "-l", sha, "--"]);
        args.extend(paths.iter().copied());
        let tree_out = run_git_local(mirror_dir, &args, "ls-tree")
            .await
            .context("failed to inspect blob metadata for semantic AST diff")?;
        if !tree_out.status.success() {
            continue;
        }
        for (path, (oid, size_bytes)) in parse_ls_tree_z_l(&tree_out.stdout, max_bytes) {
            oid_sizes.push((oid.clone(), size_bytes));
            path_to_oid.insert((sha.to_string(), path), oid);
        }
    }
    if oid_sizes.is_empty() {
        return Ok(std::collections::HashMap::new());
    }

    let blobs = batch_fetch_blobs_by_oids(mirror_dir, &oid_sizes, max_bytes).await?;
    let mut out = std::collections::HashMap::new();
    for (key, oid) in path_to_oid {
        if let Some(text) = blobs.get(&oid) {
            out.insert(key, text.clone());
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(super) async fn read_blob_text_at_commit(
    mirror_dir: &Path,
    sha: &str,
    rel_path: &str,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut map = read_blobs_at_commits_batch(mirror_dir, &[(sha, rel_path)], max_bytes).await?;
    Ok(map.remove(&(sha.to_string(), rel_path.to_string())))
}

pub(super) async fn compute_pr_semantic_ast_diff(
    mirror_dir: &Path,
    base_sha: &str,
    head_sha: &str,
    unified_diff: &str,
) -> Option<sumex_core::SemanticDiffSummary> {
    if !is_safe_git_rev(base_sha) || !is_safe_git_rev(head_sha) {
        return None;
    }
    let range = format!("{base_sha}...{head_sha}");
    let pairs = match run_git_local(
        mirror_dir,
        &["diff", "--name-status", "-z", &range, "--"],
        "diff-name-status",
    )
    .await
    {
        Ok(out) if out.status.success() => parse_name_status_z(&out.stdout),
        _ => {
            let mut fallback_paths = Vec::new();
            sumex_diff::visit_diff_header_lines(unified_diff, |line, _is_new| {
                if let Some(rest) = line.strip_prefix("diff --git ") {
                    for p in sumex_diff::parse_diff_git_paths(rest) {
                        if !fallback_paths.contains(&p) {
                            fallback_paths.push(p);
                        }
                    }
                }
                std::ops::ControlFlow::Continue(())
            });
            fallback_paths
                .into_iter()
                .map(|p| (Some(p.clone()), Some(p)))
                .collect()
        }
    };

    let ast_pairs: Vec<(Option<String>, Option<String>)> = pairs
        .into_iter()
        .filter(|(old_p, new_p)| {
            old_p
                .as_deref()
                .is_some_and(|p| sumex_core::AstLanguage::from_path(Path::new(p)).is_some())
                || new_p
                    .as_deref()
                    .is_some_and(|p| sumex_core::AstLanguage::from_path(Path::new(p)).is_some())
        })
        .collect();
    if ast_pairs.is_empty() {
        return None;
    }
    let overflow = ast_pairs.len().saturating_sub(MAX_SEMANTIC_DIFF_FILES);
    let selected: Vec<(Option<String>, Option<String>)> = ast_pairs
        .into_iter()
        .take(MAX_SEMANTIC_DIFF_FILES)
        .collect();
    let mut requests: Vec<(&str, &str)> = Vec::new();
    for (old_p, new_p) in &selected {
        if let Some(p) = old_p.as_deref() {
            requests.push((base_sha, p));
        }
        if let Some(p) = new_p.as_deref() {
            requests.push((head_sha, p));
        }
    }
    let blobs = read_blobs_at_commits_batch(mirror_dir, &requests, MAX_SEMANTIC_DIFF_BLOB_BYTES)
        .await
        .unwrap_or_default();
    let mut loaded: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    for (old_p, new_p) in selected {
        let display_path = match new_p.clone().or_else(|| old_p.clone()) {
            Some(p) => p,
            None => continue,
        };
        let base_src = old_p
            .as_deref()
            .and_then(|p| blobs.get(&(base_sha.to_string(), p.to_string())).cloned());
        let head_src = new_p
            .as_deref()
            .and_then(|p| blobs.get(&(head_sha.to_string(), p.to_string())).cloned());
        if base_src.is_some() || head_src.is_some() {
            loaded.push((display_path, base_src, head_src));
        }
    }
    if loaded.is_empty() {
        return None;
    }
    let mut summary = tokio::task::spawn_blocking(move || {
        let diffs: Vec<sumex_core::FileSemanticDiff> = loaded
            .iter()
            .filter_map(|(path, base_src, head_src)| {
                sumex_core::diff_file_public_api(path, base_src.as_deref(), head_src.as_deref())
            })
            .collect();
        sumex_core::summarize_semantic_diffs(diffs, 15)
    })
    .await
    .ok()?;
    summary.truncated_files = summary.truncated_files.saturating_add(overflow);
    if summary.files.is_empty() {
        return None;
    }
    Some(summary)
}
