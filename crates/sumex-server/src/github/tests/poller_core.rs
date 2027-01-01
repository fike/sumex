// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn strip_ansi_codes_and_console_section_preserve_text_and_escape_fences() {
    let dirty = "\x1b[1;31merror[E0308]\x1b[0m: bad type\r\n\x1b]0;title\x07line2\rline3````code\n";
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
    let check_patches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));

    let prs_r = prs_payload.clone();
    let comments_r1 = comments.clone();
    let comments_r2 = comments.clone();
    let check_patches_r = check_patches.clone();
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
            patch(move |Json(v): Json<Value>| {
                let cp = check_patches_r.clone();
                async move {
                    cp.lock().await.push(v);
                    (StatusCode::OK, Json(serde_json::json!({"id": 1})))
                }
            }),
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
    .with_bot_actors(vec!["custom-agent-*".into()])
    .with_per_step_checks(true);

    // 1. Clean human PR -> Pool A (1 hit), Pool B (0 hits), AUTO_MERGE
    *prs_payload.lock().await = vec![serde_json::json!({
        "number": 10,
        "title": "Clean PR",
        "head": { "sha": clean_sha, "ref": "pr-clean", "repo": { "full_name": "acme/sec" } },
        "base": { "sha": base_sha, "ref": "main", "repo": { "full_name": "acme/sec" } },
        "author_association": "OWNER",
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
    assert!(check_patches.lock().await.iter().any(|p| {
        p["conclusion"] == "cancelled" && p["output"]["title"] == "Cancelled — Blocked by Policy"
    }));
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
        updated_at: None,
        labels: vec![],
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
        updated_at: None,
        labels: vec![],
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
        updated_at: None,
        labels: vec![],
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
        updated_at: None,
        labels: vec![],
    };
    assert!(
        poller
            .compute_pr_diff("acme/hist", &missing_base_pr, &mirror, None)
            .await
            .is_err()
    );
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
async fn dynamic_backtick_fences_escape_embedded_fences_in_evidence_diagnostics_and_runner_errors()
{
    use crate::engine::{RunResult, RunStepResult};
    use sumex_distill::{
        AstContext, CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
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
            blast_radius_contributors: vec![],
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
            output_digests: vec![],
            advisory: false,
            queue_wait_ms: 0,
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
        provenance_bundle_cas_hash: None,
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
    let until_http_date =
        compute_rate_limit_until_ms_with_body(StatusCode::TOO_MANY_REQUESTS, &hdrs, None, 60_000)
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

    let mut shas = BoundedCursorSet::new();
    for i in 0..(MAX_CURSOR_ENTRIES + 3) {
        insert_cursor_sha(&mut shas, ("a/b".into(), format!("sha_{i}")));
    }
    assert_eq!(shas.len(), MAX_CURSOR_ENTRIES);
    assert!(!shas.contains(&("a/b".into(), "sha_0".into())));
    assert!(!shas.contains(&("a/b".into(), "sha_1".into())));
    assert!(!shas.contains(&("a/b".into(), "sha_2".into())));
    assert!(shas.contains(&("a/b".into(), "sha_3".into())));
    assert!(shas.contains(&("a/b".into(), format!("sha_{}", MAX_CURSOR_ENTRIES + 2))));

    // FIFO & zero-cap semantics for BoundedCursorSet and BoundedCursorMap.
    let mut small_set = BoundedCursorSet::new();
    assert!(!small_set.insert_bounded("x".to_string(), 0));
    assert!(small_set.is_empty());
    assert!(small_set.insert_bounded("a".to_string(), 3));
    assert!(small_set.insert_bounded("b".to_string(), 3));
    assert!(small_set.insert_bounded("c".to_string(), 3));
    assert!(!small_set.insert_bounded("a".to_string(), 3));
    assert!(small_set.insert_bounded("d".to_string(), 3));
    assert!(!small_set.contains(&"a".to_string()));
    assert!(small_set.contains(&"b".to_string()));
    assert!(small_set.contains(&"d".to_string()));
    let set_json = serde_json::to_string(&small_set).unwrap();
    let set_roundtrip: BoundedCursorSet<String> = serde_json::from_str(&set_json).unwrap();
    assert_eq!(set_roundtrip.len(), 3);
    assert!(set_roundtrip.contains(&"b".to_string()));
    assert!(set_roundtrip.contains(&"d".to_string()));

    let mut small_map = BoundedCursorMap::new();
    small_map.insert_bounded("k0".to_string(), "v0".to_string(), 0);
    assert!(small_map.is_empty());
    small_map.insert_bounded("k1".to_string(), "v1".to_string(), 2);
    small_map.insert_bounded("k2".to_string(), "v2".to_string(), 2);
    small_map.insert_bounded("k1".to_string(), "v1b".to_string(), 2);
    assert_eq!(
        small_map.get(&"k1".to_string()).map(String::as_str),
        Some("v1b")
    );
    small_map.insert_bounded("k3".to_string(), "v3".to_string(), 2);
    assert!(!small_map.contains_key(&"k1".to_string()));
    assert!(small_map.contains_key(&"k2".to_string()));
    assert!(small_map.contains_key(&"k3".to_string()));
    let map_json = serde_json::to_string(&small_map).unwrap();
    let map_roundtrip: BoundedCursorMap<String, String> = serde_json::from_str(&map_json).unwrap();
    assert_eq!(map_roundtrip.len(), 2);
    assert_eq!(
        map_roundtrip.get(&"k3".to_string()).map(String::as_str),
        Some("v3")
    );

    // BoundedCursorSet::remove preserves FIFO order and insert_cursor_tag inserts tags.
    assert!(small_set.remove(&"c".to_string()));
    assert_eq!(
        small_set.iter().cloned().collect::<Vec<_>>(),
        vec!["b".to_string(), "d".to_string()]
    );
    let mut tag_map = HashMap::new();
    insert_cursor_tag(&mut tag_map, "a/b", "v1.0.0".to_string());
    assert!(
        tag_map
            .get("a/b")
            .is_some_and(|set| set.contains(&"v1.0.0".to_string()))
    );
}

#[test]
fn issue_226_classifies_runner_errors_and_avoids_misleading_pipeline_hints() {
    let pool_b_md = build_runner_error_markdown_with_attempts(
        98,
        "1526835f330a3de5",
        "remote runner error: SandboxClaim sumex-claim-abc did not become Ready within 120000ms",
        1,
        3,
    );
    assert_eq!(
        classify_runner_error("SandboxClaim did not become Ready"),
        RunnerErrorCategory::PoolBUnavailable
    );
    assert!(pool_b_md.contains("agent-sandbox-controller"));
    assert!(pool_b_md.contains("**not** a `.sumex/pipeline.ts` syntax error"));
    assert!(pool_b_md.contains("1/3"));

    let queue_md = build_runner_error_markdown_with_attempts(
        226,
        "abcdef123456",
        "step queued in concurrency group 'mutation' timed out after 1800000ms",
        3,
        3,
    );
    assert_eq!(
        classify_runner_error("step queued in pool 'warm' timed out"),
        RunnerErrorCategory::QueueTimeout
    );
    assert!(queue_md.contains("--concurrency-group-limit"));
    assert!(queue_md.contains("Circuit Breaker Open"));
    assert!(queue_md.contains("3/3"));
    assert!(queue_md.contains("**not** a `.sumex/pipeline.ts` syntax error"));

    let worker_md = build_runner_error_markdown_with_attempts(
        230,
        "aaf55281ebd7",
        "remote runner error: step 'test-mutation' timed out after 900000ms",
        2,
        3,
    );
    assert_eq!(
        classify_runner_error("connect worker failed: connection refused"),
        RunnerErrorCategory::WorkerTimeoutOrTransport
    );
    assert!(worker_md.contains("CPU/I/O saturation"));
    assert!(worker_md.contains("**not** a `.sumex/pipeline.ts` syntax error"));

    let pipe_md = build_runner_error_markdown_with_attempts(
        1,
        "deadbeef1234",
        "failed to evaluate .sumex/pipeline.ts: TypeScript parse errors",
        1,
        3,
    );
    assert_eq!(
        classify_runner_error("failed to evaluate .sumex/pipeline.ts"),
        RunnerErrorCategory::PipelineOrGit
    );
    assert!(pipe_md.contains("Verify that the repository contains a valid `.sumex/pipeline.ts`"));
    assert!(pipe_md.contains("Attempt:"));
    assert!(!pipe_md.contains("Circuit Breaker Open"));

    for (att, max_att) in [(0u32, 0u32), (0, 3), (1, 0)] {
        let md = build_runner_error_markdown_with_attempts(1, "deadbeef1234", "err", att, max_att);
        assert!(
            !md.contains("Circuit Breaker Open"),
            "unexpected circuit breaker note for ({att}, {max_att}): {md}"
        );
        assert!(
            !md.contains("Attempt:"),
            "unexpected attempt note for ({att}, {max_att}): {md}"
        );
    }

    let started = HashSet::from(["s1".to_string()]);
    let completed = HashSet::from(["s2".to_string()]);
    assert!(should_ignore_step_queued(&started, &completed, "s1"));
    assert!(should_ignore_step_queued(&started, &completed, "s2"));
    assert!(!should_ignore_step_queued(&started, &completed, "s3"));

    assert!(is_pr_backoff_active(99, 100));
    assert!(!is_pr_backoff_active(100, 100));
    assert!(!is_pr_backoff_active(101, 100));
}

#[tokio::test]
async fn issue_239_timeout_classification_pool_b_metric_label_and_non_retryable_breaker() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    assert_eq!(
        classify_runner_error("remote runner error: Timeout expired"),
        RunnerErrorCategory::WorkerTimeoutOrTransport
    );
    assert_eq!(
        classify_runner_error("pool_a worker 'http://w:1': step 'x' exceeded gRPC RPC timeout"),
        RunnerErrorCategory::WorkerTimeoutOrTransport
    );
    assert_eq!(
        classify_runner_error(
            "remote runner error: pool_b worker 'sumex-kata-pool-l4cqq': step 'test-e2e' timed out after 240000ms"
        ),
        RunnerErrorCategory::WorkerTimeoutOrTransport
    );
    assert_eq!(
        runner_error_metric_pool(
            RunnerErrorCategory::WorkerTimeoutOrTransport,
            "remote runner error: pool_b worker 'sumex-kata-pool-l4cqq': step 'test-e2e' timed out after 240000ms"
        ),
        "pool_b"
    );
    assert_eq!(
        classify_runner_error(
            "remote runner error: pool_b worker 'sumex-kata-pool-l4cqq': step 'test-e2e' exceeded gRPC RPC timeout (255000ms > 240000ms)"
        ),
        RunnerErrorCategory::WorkerTimeoutOrTransport
    );
    assert_eq!(
        runner_error_metric_pool(
            RunnerErrorCategory::WorkerTimeoutOrTransport,
            "remote runner error: pool_b worker 'sumex-kata-pool-l4cqq': step 'test-e2e' exceeded gRPC RPC timeout (255000ms > 240000ms)"
        ),
        "pool_b"
    );
    assert_eq!(
        classify_runner_error("SandboxClaim sumex-1 did not become Ready timed out after 120000ms"),
        RunnerErrorCategory::PoolBUnavailable
    );
    assert_eq!(
        classify_runner_error(
            "Pool B availability circuit breaker open after 3 consecutive failures"
        ),
        RunnerErrorCategory::PoolBUnavailable
    );
    assert_eq!(
        classify_runner_error(
            "connect ephemeral Kata pod worker http://10.1.48.10:50052: connection refused"
        ),
        RunnerErrorCategory::PoolBUnavailable
    );
    assert_eq!(
        classify_runner_error("step queued in pool 'warm' timed out after 1800000ms"),
        RunnerErrorCategory::QueueTimeout
    );
    assert_eq!(
        runner_error_metric_pool(RunnerErrorCategory::PoolBUnavailable, "anything"),
        "pool_b"
    );
    assert_eq!(
        runner_error_metric_pool(RunnerErrorCategory::QueueTimeout, "pool_b"),
        "queue"
    );
    assert_eq!(
        runner_error_metric_pool(
            RunnerErrorCategory::WorkerTimeoutOrTransport,
            "pool_b worker 'claim-1': step 'deny-check' timed out after 120000ms"
        ),
        "pool_b"
    );
    assert_eq!(
        runner_error_metric_pool(
            RunnerErrorCategory::WorkerTimeoutOrTransport,
            "pool_a worker 'http://w1:50052': step 'test' timed out after 120000ms"
        ),
        "pool_a"
    );
    assert_eq!(
        runner_error_metric_pool(RunnerErrorCategory::PipelineOrGit, "pool_b"),
        "control_plane"
    );

    assert!(is_non_retryable_step_timeout(
        "remote runner error: pool_b worker 'claim-1': step 'deny-check' timed out after 120000ms"
    ));
    assert!(!is_non_retryable_step_timeout(
        "step queued in pool 'warm' timed out after 1800000ms"
    ));
    assert!(!is_non_retryable_step_timeout(
        "step queued in concurrency group 'mutation' timed out after 1800000ms"
    ));
    assert!(!is_non_retryable_step_timeout(
        "SandboxClaim sumex-1 did not become Ready timed out after 120000ms"
    ));
    assert!(!is_non_retryable_step_timeout(
        "connect worker failed: connection refused"
    ));

    // End-to-end: Pool B deterministic step timeout opens breaker on attempt 1 (no 3x retry)
    // and records pool="pool_b", reason="worker_timeout_or_transport".
    struct PoolBTimeoutRunner {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl sumex_runner::SandboxRunner for PoolBTimeoutRunner {
        fn backend_name(&self) -> &'static str {
            "pool_b_timeout_mock"
        }
        async fn execute_step(
            &self,
            _ws_root: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(sumex_runner::RunnerError::Remote(
                "pool_b worker 'claim-1': step 'deny-check' timed out after 120000ms".into(),
            ))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let origin_repo = dir.path().join("acme").join("app.git");
    let work_repo = dir.path().join("work");
    std::fs::create_dir_all(&work_repo).unwrap();
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = hermetic_git().current_dir(cwd).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(
        dir.path(),
        &["init", "--bare", origin_repo.to_str().unwrap()],
    );
    run_git(&work_repo, &["init", "-b", "main"]);
    run_git(&work_repo, &["config", "user.email", "t@example.com"]);
    run_git(&work_repo, &["config", "user.name", "Test"]);
    run_git(&work_repo, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
    std::fs::write(
        work_repo.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  steps: [step("deny-check", { cache_policy: "disabled", command: ["true"] })],
});"#,
    )
    .unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "init"]);
    run_git(
        &work_repo,
        &["remote", "add", "origin", origin_repo.to_str().unwrap()],
    );
    run_git(&work_repo, &["push", "-u", "origin", "main"]);
    let base_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);
    run_git(&work_repo, &["checkout", "-b", "pr-239"]);
    std::fs::write(work_repo.join("x.txt"), "change\n").unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "pr"]);
    run_git(&work_repo, &["push", "origin", "pr-239"]);
    let head_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);

    let patches = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let patches_srv = patches.clone();
    let origin_url = origin_repo.to_string_lossy().to_string();
    let head_srv = head_sha.clone();
    let base_srv = base_sha.clone();
    let app = axum::Router::new()
        .route(
            "/repos/acme/app/pulls",
            axum::routing::get(move || {
                let h = head_srv.clone();
                let b = base_srv.clone();
                let o = origin_url.clone();
                async move {
                    (
                        [("etag", "\"etag-239\"")],
                        axum::Json(serde_json::json!([{
                            "number": 239,
                            "title": "timeout test",
                            "state": "open",
                            "head": { "sha": h, "ref": "pr-239", "repo": { "full_name": "acme/app", "clone_url": o } },
                            "base": { "sha": b, "ref": "main", "repo": { "full_name": "acme/app", "clone_url": o } }
                        }])),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/app/issues/239/comments",
            axum::routing::get(|| async { axum::Json(serde_json::json!([])) })
                .post(|| async { axum::Json(serde_json::json!({ "id": 1, "html_url": "https://example.invalid/c/1" })) }),
        )
        .route(
            "/repos/acme/app/check-runs",
            axum::routing::post(|| async { axum::Json(serde_json::json!({ "id": 77 })) }),
        )
        .route(
            "/repos/acme/app/check-runs/{id}",
            axum::routing::patch(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let p = patches_srv.clone();
                async move {
                    p.lock().await.push(body);
                    axum::Json(serde_json::json!({ "id": 77 }))
                }
            }),
        )
        .route(
            "/repos/acme/app/statuses/{sha}",
            axum::routing::post(|| async { axum::Json(serde_json::json!({})) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let calls = Arc::new(AtomicUsize::new(0));
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(crate::engine::SumexEngine::new(
        cas,
        Arc::new(PoolBTimeoutRunner {
            calls: calls.clone(),
        }),
        Some(dir.path().to_path_buf()),
        None,
        audit,
        None,
        sumex_policy::SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/app".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: api_base,
            git_clone_base_url: format!("file://{}", dir.path().display()),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    )
    .with_max_pr_failure_attempts(3)
    .with_pr_failure_initial_backoff(Duration::from_millis(0));

    poller.poll_open_prs("acme/app", None).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(poller.etags.read().await.contains_key("pulls:acme/app"));
    let recorded = patches.lock().await;
    assert!(recorded.iter().any(|b| {
        b["output"]["title"].as_str().is_some_and(|t| {
            t.contains("retries suppressed after attempt 1/3") && !t.contains("3/3")
        })
    }));
    let prom = engine
        .metrics
        .render_prometheus(&sumex_core::FinOpsSummary::default());
    assert!(
        prom.contains(
            r#"sumex_runner_errors_total{pool="pool_b",reason="worker_timeout_or_transport"} 1"#
        ),
        "expected pool_b worker_timeout_or_transport metric in:\n{prom}"
    );

    // Second poll skips PR because circuit breaker opened immediately on attempt 1.
    poller.etags.write().await.clear();
    poller.poll_open_prs("acme/app", None).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    srv.abort();
}

#[tokio::test]
async fn issue_420_pool_b_underscore_classification_oom_hint_and_non_retryable_breaker() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    assert_eq!(
        classify_runner_error(
            "remote runner error: pool_b worker 'sumex-kata-pool-2z9fk': http2 error"
        ),
        RunnerErrorCategory::PoolBUnavailable
    );
    let oom_err = "remote runner error: pool_b worker 'sumex-kata-pool-2z9fk': Pool B Kata worker OOMKilled while running step 'build' (container 'sumex-worker', exit_code=137, limits.memory=8Gi)";
    assert_eq!(
        classify_runner_error(oom_err),
        RunnerErrorCategory::PoolBUnavailable
    );
    assert!(checks::is_non_retryable_pool_b_oom(oom_err));
    assert!(checks::is_non_retryable_runner_error(oom_err));
    assert!(!checks::is_non_retryable_pool_b_oom(
        "remote runner error: pool_b worker 'sb-1': http2 error"
    ));
    let hint = checks::runner_error_remediation_hint_for_error(
        RunnerErrorCategory::PoolBUnavailable,
        oom_err,
    );
    assert!(hint.contains("OOMKilled"), "{hint}");
    assert!(
        hint.contains("RuntimeClass.overhead.podFixed.memory"),
        "{hint}"
    );
    assert!(hint.contains("sandbox_cgroup_only"), "{hint}");

    struct PoolBOomRunner {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl sumex_runner::SandboxRunner for PoolBOomRunner {
        fn backend_name(&self) -> &'static str {
            "pool_b_oom_mock"
        }
        async fn execute_step(
            &self,
            _ws_root: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(sumex_runner::RunnerError::Remote(
                "pool_b worker 'sumex-kata-pool-2z9fk': Pool B Kata worker OOMKilled while running step 'build' (container 'sumex-worker', exit_code=137, limits.memory=8Gi)".into(),
            ))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let origin_repo = dir.path().join("acme").join("oom.git");
    let work_repo = dir.path().join("work");
    std::fs::create_dir_all(&work_repo).unwrap();
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = hermetic_git().current_dir(cwd).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(
        dir.path(),
        &["init", "--bare", origin_repo.to_str().unwrap()],
    );
    run_git(&work_repo, &["init", "-b", "main"]);
    run_git(&work_repo, &["config", "user.email", "t@example.com"]);
    run_git(&work_repo, &["config", "user.name", "Test"]);
    run_git(&work_repo, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
    std::fs::write(
        work_repo.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  steps: [step("build", { cache_policy: "disabled", command: ["true"] })],
});"#,
    )
    .unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "init"]);
    run_git(
        &work_repo,
        &["remote", "add", "origin", origin_repo.to_str().unwrap()],
    );
    run_git(&work_repo, &["push", "-u", "origin", "main"]);
    let base_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);
    run_git(&work_repo, &["checkout", "-b", "pr-420"]);
    std::fs::write(work_repo.join("x.txt"), "oom\n").unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "pr"]);
    run_git(&work_repo, &["push", "origin", "pr-420"]);
    let head_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);

    let origin_url = origin_repo.to_string_lossy().to_string();
    let head_srv = head_sha.clone();
    let base_srv = base_sha.clone();
    let app = axum::Router::new()
        .route(
            "/repos/acme/oom/pulls",
            axum::routing::get(move || {
                let (h, b, o) = (head_srv.clone(), base_srv.clone(), origin_url.clone());
                async move {
                    axum::Json(serde_json::json!([{
                        "number": 420,
                        "title": "oom test",
                        "state": "open",
                        "head": { "sha": h, "ref": "pr-420", "repo": { "full_name": "acme/oom", "clone_url": o } },
                        "base": { "sha": b, "ref": "main", "repo": { "full_name": "acme/oom", "clone_url": o } }
                    }]))
                }
            }),
        )
        .route(
            "/repos/acme/oom/issues/420/comments",
            axum::routing::get(|| async { axum::Json(serde_json::json!([])) })
                .post(|| async { axum::Json(serde_json::json!({ "id": 1, "html_url": "https://example.invalid/c/1" })) }),
        )
        .route(
            "/repos/acme/oom/check-runs",
            axum::routing::post(|| async { axum::Json(serde_json::json!({ "id": 88 })) }),
        )
        .route(
            "/repos/acme/oom/check-runs/{id}",
            axum::routing::patch(|| async { axum::Json(serde_json::json!({ "id": 88 })) }),
        )
        .route(
            "/repos/acme/oom/statuses/{sha}",
            axum::routing::post(|| async { axum::Json(serde_json::json!({})) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let calls = Arc::new(AtomicUsize::new(0));
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(crate::engine::SumexEngine::new(
        cas,
        Arc::new(PoolBOomRunner {
            calls: calls.clone(),
        }),
        Some(dir.path().to_path_buf()),
        None,
        audit,
        None,
        sumex_policy::SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/oom".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: api_base,
            git_clone_base_url: format!("file://{}", dir.path().display()),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    )
    .with_max_pr_failure_attempts(3)
    .with_pr_failure_initial_backoff(Duration::from_millis(0));

    poller.poll_open_prs("acme/oom", None).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let prom = engine
        .metrics
        .render_prometheus(&sumex_core::FinOpsSummary::default());
    assert!(
        prom.contains(r#"sumex_runner_errors_total{pool="pool_b",reason="pool_b_unavailable"} 1"#),
        "expected pool_b pool_b_unavailable metric in:\n{prom}"
    );
    poller.etags.write().await.clear();
    poller.poll_open_prs("acme/oom", None).await.unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "OOM must not blindly retry"
    );

    srv.abort();
}

#[tokio::test]
async fn issue_70_git_mirror_semantic_diff_helpers_cover_bounds_fallbacks_and_edge_cases() {
    assert_eq!(git_mirror::MAX_SEMANTIC_DIFF_FILES, 64);
    assert_eq!(git_mirror::MAX_SEMANTIC_DIFF_BLOB_BYTES, 524_288);

    assert!(git_mirror::is_safe_git_rel_path("src/lib.rs"));
    assert!(git_mirror::is_safe_git_rel_path("a/b.ts"));
    for bad in [
        "",
        "a\0b",
        "/abs.rs",
        "-flag.rs",
        "a\\b.rs",
        "../escape.rs",
        "a/../b.rs",
    ] {
        assert!(
            !git_mirror::is_safe_git_rel_path(bad),
            "expected unsafe path rejected: {bad:?}"
        );
    }

    let name_status = b"A\0add.rs\0D\0del.rs\0M\0mod.rs\0T\0typ.rs\0R100\0old.rs\0new.rs\0C100\0orig.rs\0copy.rs\0X\0";
    assert_eq!(
        git_mirror::parse_name_status_z(name_status),
        vec![
            (None, Some("add.rs".into())),
            (Some("del.rs".into()), None),
            (Some("mod.rs".into()), Some("mod.rs".into())),
            (Some("typ.rs".into()), Some("typ.rs".into())),
            (Some("old.rs".into()), Some("new.rs".into())),
            (Some("orig.rs".into()), Some("copy.rs".into())),
        ]
    );

    let dir = tempfile::tempdir().unwrap();
    let missing_dir = dir.path().join("does-not-exist");
    assert_eq!(
        git_mirror::read_blob_text_at_commit(&missing_dir, "-evil", "src/lib.rs", 1024)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        git_mirror::read_blob_text_at_commit(&missing_dir, "deadbeef", "../escape.rs", 1024)
            .await
            .unwrap(),
        None
    );

    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    let git = |args: &[&str]| {
        let out = hermetic_git()
            .args(args)
            .current_dir(&repo_dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "ci@sumex.dev"]);
    git(&["config", "user.name", "Sumex"]);

    let base_lib = "pub fn base_fn() -> u8 { 1 }\n";
    std::fs::write(repo_dir.join("src/lib.rs"), base_lib).unwrap();
    std::fs::write(repo_dir.join("src/removed.rs"), "pub fn gone() {}\n").unwrap();
    std::fs::write(repo_dir.join("src/renamed.rs"), "pub fn stay() {}\n").unwrap();
    std::fs::write(repo_dir.join("src/exec.rs"), "pub fn run() {}\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("lib.rs", repo_dir.join("src/link.rs")).unwrap();
    git(&["add", "."]);
    git(&["update-index", "--chmod=+x", "src/exec.rs"]);
    git(&["commit", "-q", "-m", "base"]);
    let base_sha = git(&["rev-parse", "HEAD"]);

    std::fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn base_fn(x: u8) -> u8 { x }\n",
    )
    .unwrap();
    git(&["rm", "-q", "src/removed.rs"]);
    std::fs::write(repo_dir.join("src/added.rs"), "pub fn brand_new() {}\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "head"]);
    let head_sha = git(&["rev-parse", "HEAD"]);

    git(&["mv", "src/renamed.rs", "src/renamed.txt"]);
    git(&["commit", "-q", "-m", "rename-to-txt"]);
    let rename_to_txt_sha = git(&["rev-parse", "HEAD"]);

    assert_eq!(
        git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/exec.rs", 1024)
            .await
            .unwrap()
            .as_deref(),
        Some("pub fn run() {}\n")
    );
    #[cfg(unix)]
    assert_eq!(
        git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/link.rs", 1024)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/lib.rs", base_lib.len())
            .await
            .unwrap()
            .as_deref(),
        Some(base_lib)
    );
    assert_eq!(
        git_mirror::read_blob_text_at_commit(
            &repo_dir,
            &base_sha,
            "src/lib.rs",
            base_lib.len() - 1
        )
        .await
        .unwrap(),
        None
    );

    let diff_summary =
        git_mirror::compute_pr_semantic_ast_diff(&repo_dir, &base_sha, &head_sha, "")
            .await
            .expect("expected semantic diff summary");
    let paths: Vec<&str> = diff_summary.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&"src/lib.rs"), "{paths:?}");
    assert!(paths.contains(&"src/added.rs"), "{paths:?}");
    assert!(paths.contains(&"src/removed.rs"), "{paths:?}");

    let dup_diff = "diff --git a/src/lib.rs b/src/lib.rs\ndiff --git a/src/lib.rs b/src/lib.rs\n";
    assert!(
        git_mirror::compute_pr_semantic_ast_diff(&repo_dir, "-evil", &head_sha, dup_diff)
            .await
            .is_none()
    );
    assert!(
        git_mirror::compute_pr_semantic_ast_diff(&repo_dir, &base_sha, "-evil", dup_diff)
            .await
            .is_none()
    );

    let fallback = git_mirror::compute_pr_semantic_ast_diff(
        &repo_dir,
        "0123456789abcdef0123456789abcdef01234567",
        &head_sha,
        dup_diff,
    )
    .await
    .expect("expected fallback summary");
    assert_eq!(fallback.files.len(), 1);
    assert_eq!(fallback.files[0].path, "src/lib.rs");

    assert!(
        git_mirror::compute_pr_semantic_ast_diff(&repo_dir, &head_sha, &rename_to_txt_sha, "")
            .await
            .is_none()
    );
}

#[tokio::test]
async fn wave_c1_batched_semantic_diff_literal_pathspecs_parsers_and_mirror_lock() {
    // 0. Chunk cap stays strictly below stdout cap (16 MiB) and git command env enforces literal pathspecs.
    const {
        assert!(git_mirror::MAX_CAT_FILE_BATCH_BYTES == 16 * 1024 * 1024);
        assert!(git_mirror::MAX_CAT_FILE_BATCH_BYTES < git_mirror::MAX_GIT_STDOUT_BYTES);
    }
    let probe_cmd = git_mirror::build_git_local_command(std::path::Path::new("."));
    let envs: std::collections::HashMap<std::ffi::OsString, Option<std::ffi::OsString>> = probe_cmd
        .as_std()
        .get_envs()
        .map(|(k, v)| (k.to_os_string(), v.map(std::ffi::OsStr::to_os_string)))
        .collect();
    assert_eq!(
        envs.get(std::ffi::OsStr::new("GIT_LITERAL_PATHSPECS")),
        Some(&Some(std::ffi::OsString::from("1")))
    );
    assert_eq!(
        envs.get(std::ffi::OsStr::new("GIT_TERMINAL_PROMPT")),
        Some(&Some(std::ffi::OsString::from("0")))
    );
    assert_eq!(
        envs.get(std::ffi::OsStr::new("LC_ALL")),
        Some(&Some(std::ffi::OsString::from("C")))
    );
    for removed in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
    ] {
        assert_eq!(envs.get(std::ffi::OsStr::new(removed)), Some(&None));
    }

    // 1. parse_ls_tree_z_l matrix: regular 100644/100755, symlink 120000, tree, oversized, bad oid, spaces, exact cap.
    let oid_a = "a".repeat(40);
    let oid_b = "b".repeat(40);
    let oid_c = "c".repeat(40);
    let oid_d = "d".repeat(40);
    let ls_raw = format!(
        "100644 blob {oid_a} 10\tsrc/a file.rs\0\
             100755 blob {oid_b} 11\tsrc/exec.rs\0\
             120000 blob {oid_c} 6\tsrc/link.rs\0\
             040000 tree {oid_d} -\tsrc/dir\0\
             100644 blob {oid_c} 12\tsrc/big.rs\0\
             100644 blob nothex 4\tsrc/bad_oid.rs\0\
             100644 blob {oid_c} 4 extra\tsrc/extra.rs\0\
             100644 blob 4\tsrc/short.rs\0\
             malformed_no_tab\0\0"
    );
    let parsed_ls = git_mirror::parse_ls_tree_z_l(ls_raw.as_bytes(), 11);
    assert_eq!(parsed_ls.len(), 2, "{parsed_ls:?}");
    assert_eq!(parsed_ls.get("src/a file.rs"), Some(&(oid_a.clone(), 10)));
    assert_eq!(parsed_ls.get("src/exec.rs"), Some(&(oid_b.clone(), 11)));
    assert!(!parsed_ls.contains_key("src/link.rs"));
    assert!(!parsed_ls.contains_key("src/dir"));
    assert!(!parsed_ls.contains_key("src/big.rs"));
    assert!(!parsed_ls.contains_key("src/bad_oid.rs"));
    assert!(!parsed_ls.contains_key("src/extra.rs"));

    // 2. parse_cat_file_batch matrix: regular blob, empty blob, missing, ambiguous, non-blob, oversized, trailing bytes, truncated.
    let mut batch_raw = Vec::new();
    batch_raw.extend_from_slice(format!("{oid_a} blob 5\nhello\n").as_bytes());
    batch_raw.extend_from_slice(format!("{oid_b} missing\n").as_bytes());
    batch_raw.extend_from_slice(format!("{oid_c} ambiguous\n").as_bytes());
    batch_raw.extend_from_slice(format!("{oid_d} tree 3\nabc\n").as_bytes());
    let oid_e = "e".repeat(40);
    let oid_f = "f".repeat(40);
    let oid_g = "1".repeat(40);
    batch_raw.extend_from_slice(format!("{oid_e} blob 0\n\n").as_bytes());
    batch_raw.extend_from_slice(format!("{oid_f} blob 6\n123456\n").as_bytes());
    batch_raw.extend_from_slice(format!("{oid_g} blob 2\nok\n").as_bytes());
    let parsed_batch = git_mirror::parse_cat_file_batch(&batch_raw, 5);
    assert_eq!(parsed_batch.len(), 3, "{parsed_batch:?}");
    assert_eq!(parsed_batch.get(&oid_a).map(String::as_str), Some("hello"));
    assert_eq!(parsed_batch.get(&oid_e).map(String::as_str), Some(""));
    assert_eq!(parsed_batch.get(&oid_g).map(String::as_str), Some("ok"));
    assert!(!parsed_batch.contains_key(&oid_d));
    assert!(!parsed_batch.contains_key(&oid_f));

    // Bad trailing delimiter stops parsing safely without accepting corrupted entry.
    let bad_delim = format!("{oid_a} blob 2\nokX");
    assert!(git_mirror::parse_cat_file_batch(bad_delim.as_bytes(), 10).is_empty());
    // Truncated payload returns empty safely.
    let trunc = format!("{oid_a} blob 10\nok\n");
    assert!(git_mirror::parse_cat_file_batch(trunc.as_bytes(), 20).is_empty());

    // 3. partition_cat_file_chunks deduplicates OIDs, rejects oversized blobs, and splits on chunk cap.
    let oid_sizes = vec![
        (oid_a.clone(), 40),
        (oid_a.clone(), 40), // duplicate OID
        (oid_b.clone(), 40),
        (oid_c.clone(), 500), // exceeds max_blob_bytes
        (oid_d.clone(), 100),
    ];
    // est for oid_a/b = 40 + 40 + 32 = 112; est for oid_d = 100 + 40 + 32 = 172.
    let chunks = git_mirror::partition_cat_file_chunks(&oid_sizes, 200, 224);
    assert_eq!(chunks.len(), 2, "{chunks:?}");
    assert_eq!(
        chunks.first().map(String::as_str),
        Some(format!("{oid_a}\n{oid_b}\n").as_str())
    );
    assert_eq!(
        chunks.get(1).map(String::as_str),
        Some(format!("{oid_d}\n").as_str())
    );
    // Single blob larger than max_chunk_bytes still emits cleanly without empty leading chunk.
    let single_big = git_mirror::partition_cat_file_chunks(&[(oid_d.clone(), 100)], 200, 50);
    assert_eq!(single_big, vec![format!("{oid_d}\n")]);
    // Exact boundary `current_bytes + est == max_chunk_bytes` stays in same chunk.
    let exact_fit = git_mirror::partition_cat_file_chunks(
        &[(oid_a.clone(), 40), (oid_b.clone(), 40)],
        200,
        224,
    );
    assert_eq!(exact_fit.len(), 1, "{exact_fit:?}");
    let one_short = git_mirror::partition_cat_file_chunks(
        &[(oid_a.clone(), 40), (oid_b.clone(), 40)],
        200,
        223,
    );
    assert_eq!(one_short.len(), 2, "{one_short:?}");

    // 4. Real git repo: GIT_LITERAL_PATHSPECS=1 prevents wildcard glob bypass (`src/foo*bar.rs` must NOT match `src/foo1bar.rs`).
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().to_path_buf();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(&repo_dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "ci@sumex.dev"]);
    git(&["config", "user.name", "Sumex"]);

    let small_real = "pub fn real_glob_file() -> u8 { 1 }\n";
    let shared_body = "pub fn shared() -> u8 { 7 }\n";
    std::fs::write(repo_dir.join("src/foo1bar.rs"), small_real).unwrap();
    std::fs::write(repo_dir.join("src/same_a.rs"), shared_body).unwrap();
    std::fs::write(repo_dir.join("src/same_b.rs"), shared_body).unwrap();
    std::fs::write(
        repo_dir.join("src/mod_a.rs"),
        "pub fn alpha(x: u8) -> u8 { x }\n",
    )
    .unwrap();
    std::fs::write(repo_dir.join("src/mod_b.rs"), "pub fn beta() {}\n").unwrap();
    std::fs::write(repo_dir.join("src/space name.rs"), "pub fn spaced() {}\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "base"]);
    let base_sha = git(&["rev-parse", "HEAD"]);

    // Non-matching wildcard and magic glob pathspecs must return None instead of matching src/foo1bar.rs.
    assert_eq!(
        git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/foo*bar.rs", 4096)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, ":(glob)src/foo*bar.rs", 4096)
            .await
            .unwrap(),
        None
    );
    // Literal path with space resolves accurately.
    assert_eq!(
        git_mirror::read_blob_text_at_commit(&repo_dir, &base_sha, "src/space name.rs", 4096)
            .await
            .unwrap()
            .as_deref(),
        Some("pub fn spaced() {}\n")
    );
    // Batched read deduplicates shared OIDs and returns every requested (sha, path) key.
    let batch_map = git_mirror::read_blobs_at_commits_batch(
        &repo_dir,
        &[
            (&base_sha, "src/same_a.rs"),
            (&base_sha, "src/same_b.rs"),
            (&base_sha, "src/foo1bar.rs"),
            (&base_sha, "src/foo*bar.rs"),
            ("-evil", "src/same_a.rs"),
            (&base_sha, "../escape.rs"),
        ],
        4096,
    )
    .await
    .unwrap();
    assert_eq!(batch_map.len(), 3, "{batch_map:?}");
    assert_eq!(
        batch_map
            .get(&(base_sha.clone(), "src/same_a.rs".to_string()))
            .map(String::as_str),
        Some(shared_body)
    );
    assert_eq!(
        batch_map
            .get(&(base_sha.clone(), "src/same_b.rs".to_string()))
            .map(String::as_str),
        Some(shared_body)
    );
    assert_eq!(
        batch_map
            .get(&(base_sha.clone(), "src/foo1bar.rs".to_string()))
            .map(String::as_str),
        Some(small_real)
    );

    // Multi-file batched semantic diff including rename + copy + modification + space path.
    std::fs::write(
        repo_dir.join("src/mod_a.rs"),
        "pub fn alpha(x: u16) -> u16 { x }\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("src/space name.rs"),
        "pub fn spaced(flag: bool) {}\n",
    )
    .unwrap();
    std::fs::write(repo_dir.join("src/added_extra.rs"), "pub fn extra() {}\n").unwrap();
    std::fs::write(repo_dir.join("src/same_a.rs"), shared_body).unwrap();
    git(&["mv", "src/mod_b.rs", "src/mod_b_moved.rs"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "head"]);
    let head_sha = git(&["rev-parse", "HEAD"]);

    let summary = git_mirror::compute_pr_semantic_ast_diff(&repo_dir, &base_sha, &head_sha, "")
        .await
        .expect("expected batched semantic diff");
    let paths: Vec<&str> = summary.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&"src/mod_a.rs"), "{paths:?}");
    assert!(paths.contains(&"src/mod_b_moved.rs"), "{paths:?}");
    assert!(paths.contains(&"src/space name.rs"), "{paths:?}");
    assert!(paths.contains(&"src/added_extra.rs"), "{paths:?}");
    assert_eq!(summary.total_modified, 2, "{summary:?}");
    assert_eq!(summary.total_added, 1, "{summary:?}");

    // 5. run_git_local_with_stdin handles non-trivial stdin payloads concurrently without deadlocking.
    let mut big_stdin = String::new();
    for _ in 0..2000 {
        big_stdin.push_str(&format!("{oid_a}\n"));
    }
    let cat_out = git_mirror::run_git_local_with_stdin(
        &repo_dir,
        &["cat-file", "--batch"],
        big_stdin.as_bytes(),
        "cat-file --batch",
    )
    .await
    .unwrap();
    assert!(cat_out.status.success());
    assert_eq!(
        cat_out
            .stdout
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .count(),
        2000
    );
}

#[tokio::test]
async fn wave_c3_poller_independent_repo_loops_avoid_head_of_line_blocking() {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::{get, patch, post};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct BlockingSlowRunner {
        slow_entered: Arc<tokio::sync::Semaphore>,
        slow_gate: Arc<tokio::sync::Notify>,
        slow_done: Arc<AtomicUsize>,
        fast_runs: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl sumex_runner::SandboxRunner for BlockingSlowRunner {
        fn backend_name(&self) -> &'static str {
            "blocking_slow_mock"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            step: &sumex_core::StepSpec,
        ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
        {
            if step.id == "slow-step" {
                let gate_fut = self.slow_gate.notified();
                tokio::pin!(gate_fut);
                gate_fut.as_mut().enable();
                self.slow_entered.add_permits(1);
                gate_fut.await;
                self.slow_done.fetch_add(1, Ordering::SeqCst);
            } else {
                self.fast_runs.fetch_add(1, Ordering::SeqCst);
            }
            Ok(sumex_runner::StepExecutionOutput {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "blocking_slow_mock".into(),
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

    let dir = tempfile::tempdir().unwrap();
    let make_bare_repo = |owner_repo: &str, step_id: &str| {
        let parts: Vec<&str> = owner_repo.split('/').collect();
        let repo_dir = dir.path().join("src").join(parts[1]);
        let bare_dir = dir.path().join(parts[0]).join(parts[1]);
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(bare_dir.parent().unwrap()).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            format!(
                r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "ci",
  steps: [step("{step_id}", {{ cache_policy: "disabled", resources: {{ timeout_ms: 5000 }}, command: ["echo", "ok"] }})],
}});"#
            ),
        )
        .unwrap();
        let run = |dir_p: &Path, args: &[&str]| {
            assert!(
                hermetic_git()
                    .args(args)
                    .current_dir(dir_p)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        run(&repo_dir, &["init", "-b", "main"]);
        run(&repo_dir, &["config", "user.name", "Sumex Test"]);
        run(&repo_dir, &["config", "user.email", "test@example.com"]);
        run(&repo_dir, &["add", "."]);
        run(&repo_dir, &["commit", "-m", "init"]);
        let sha = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();
        run(
            dir.path(),
            &[
                "clone",
                "--bare",
                repo_dir.to_str().unwrap(),
                bare_dir.to_str().unwrap(),
            ],
        );
        sha
    };

    let slow_sha = make_bare_repo("acme/slow", "slow-step");
    let fast_sha = make_bare_repo("acme/fast", "fast-step");

    let fast_pull_hits = Arc::new(AtomicUsize::new(0));
    let fph = fast_pull_hits.clone();
    let fail_pull_hits = Arc::new(AtomicUsize::new(0));
    let flph = fail_pull_hits.clone();
    let slow_sha_c = slow_sha.clone();
    let fast_sha_c = fast_sha.clone();

    let app = Router::new()
        .route(
            "/repos/acme/slow/pulls",
            get(move || {
                let sha = slow_sha_c.clone();
                async move {
                    Json(serde_json::json!([{
                        "number": 1,
                        "title": "slow pr",
                        "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/slow" } },
                        "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/slow" } },
                        "user": { "login": "fike" },
                        "author_association": "OWNER"
                    }]))
                }
            }),
        )
        .route(
            "/repos/acme/fast/pulls",
            get(move || {
                let fph = fph.clone();
                let sha = fast_sha_c.clone();
                async move {
                    fph.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!([{
                        "number": 1,
                        "title": "fast pr",
                        "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fast" } },
                        "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fast" } },
                        "user": { "login": "fike" },
                        "author_association": "OWNER"
                    }]))
                }
            }),
        )
        .route(
            "/repos/acme/fail/pulls",
            get(move || {
                let flph = flph.clone();
                async move {
                    flph.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "message": "boom" })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/{repo}/check-runs",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/{repo}/check-runs/{id}",
            patch(|| async { Json(serde_json::json!({})) }),
        )
        .route(
            "/repos/acme/{repo}/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let slow_entered = Arc::new(tokio::sync::Semaphore::new(0));
    let slow_gate = Arc::new(tokio::sync::Notify::new());
    let slow_done = Arc::new(AtomicUsize::new(0));
    let fast_runs = Arc::new(AtomicUsize::new(0));
    let runner = Arc::new(BlockingSlowRunner {
        slow_entered: slow_entered.clone(),
        slow_gate: slow_gate.clone(),
        slow_done: slow_done.clone(),
        fast_runs: fast_runs.clone(),
    });

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        runner,
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));

    let mk_poller = |repos: Vec<String>, interval_secs: u64, mirrors_name: &str| {
        Arc::new(
            GitHubPoller::new(
                GitHubConfig {
                    repos,
                    token: None,
                    app_auth: None,
                    poll_interval_secs: interval_secs,
                    api_base_url: base_url.clone(),
                    git_clone_base_url: format!("file://{}", dir.path().display()),
                    mirrors_dir: dir.path().join(mirrors_name),
                    state_path: None,
                    seed_initial_refs: true,
                    dry_run_status: false,
                },
                engine.clone(),
            )
            .with_supersede_watch_interval(None),
        )
    };

    // (a) Empty repos list stays alive until shutdown signal, then exits cleanly.
    let empty_poller = mk_poller(vec![], 60, "mirrors-empty");
    let (empty_tx, empty_rx) = tokio::sync::watch::channel(false);
    let empty_h = empty_poller.spawn_with_shutdown(Some(empty_rx)).unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!empty_h.is_finished());
    empty_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), empty_h)
        .await
        .expect("empty poller must exit promptly on shutdown")
        .unwrap();

    // (b) Cross-repo non-blocking + targeted repo_wake_notify under long interval (60s).
    let poller_b = mk_poller(
        vec!["acme/slow".into(), "acme/fast".into()],
        60,
        "mirrors-b",
    );
    let (tx_b, rx_b) = tokio::sync::watch::channel(false);
    let h_b = poller_b.clone().spawn_with_shutdown(Some(rx_b)).unwrap();
    tokio::time::timeout(Duration::from_secs(5), slow_entered.acquire())
        .await
        .expect("acme/slow must start executing")
        .unwrap()
        .forget();
    tokio::time::timeout(Duration::from_secs(5), async {
        while fast_runs.load(Ordering::SeqCst) < 1
            || poller_b.telemetry.read().await.evaluated_prs.is_empty()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("acme/fast must finish first run while acme/slow is blocked");
    assert_eq!(slow_done.load(Ordering::SeqCst), 0);

    poller_b
        .request_pr_rerun("acme/fast", 1, None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fast_runs.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("request_pr_rerun must wake acme/fast immediately while acme/slow is blocked");
    assert_eq!(slow_done.load(Ordering::SeqCst), 0);

    slow_gate.notify_waiters();
    tokio::time::timeout(Duration::from_secs(2), async {
        while slow_done.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("acme/slow must complete once released");
    tx_b.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), h_b)
        .await
        .expect("poller_b must shut down cleanly")
        .unwrap();

    // (c) Independent periodic ticks (1s) and failing repo isolation while acme/slow blocks.
    slow_done.store(0, Ordering::SeqCst);
    fast_pull_hits.store(0, Ordering::SeqCst);
    fail_pull_hits.store(0, Ordering::SeqCst);
    let poller_c = mk_poller(
        vec!["acme/slow".into(), "acme/fast".into(), "acme/fail".into()],
        1,
        "mirrors-c",
    );
    poller_c
        .seen_shas
        .write()
        .await
        .insert(("acme/fast".into(), fast_sha.clone()));
    let (tx_c, rx_c) = tokio::sync::watch::channel(false);
    let h_c = poller_c.spawn_with_shutdown(Some(rx_c)).unwrap();
    tokio::time::timeout(Duration::from_secs(5), slow_entered.acquire())
        .await
        .expect("acme/slow must block in case (c)")
        .unwrap()
        .forget();
    tokio::time::timeout(Duration::from_secs(10), async {
        while fast_pull_hits.load(Ordering::SeqCst) < 2 || fail_pull_hits.load(Ordering::SeqCst) < 1
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect(
        "acme/fast must keep ticking independently while acme/slow blocks and acme/fail errors",
    );
    assert_eq!(slow_done.load(Ordering::SeqCst), 0);

    slow_gate.notify_waiters();
    tokio::time::timeout(Duration::from_secs(2), async {
        while slow_done.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("acme/slow must finish in case (c)");
    tx_c.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), h_c)
        .await
        .expect("poller_c must shut down cleanly")
        .unwrap();

    // (d) Active rate-limit backoff delays polling until window expires.
    fast_pull_hits.store(0, Ordering::SeqCst);
    let poller_d = mk_poller(vec!["acme/fast".into()], 60, "mirrors-d");
    *poller_d.rate_limit_until_ms.write().await = unix_now_ms().saturating_add(500);
    let (tx_d, rx_d) = tokio::sync::watch::channel(false);
    let h_d = poller_d.spawn_with_shutdown(Some(rx_d)).unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        fast_pull_hits.load(Ordering::SeqCst),
        0,
        "poller must wait out active rate-limit backoff before polling"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while fast_pull_hits.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("poller must resume polling once rate-limit backoff expires");
    tx_d.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), h_d)
        .await
        .expect("poller_d must shut down cleanly")
        .unwrap();

    srv.abort();
}

#[tokio::test]
async fn issue_300_read_pipeline_ts_and_evaluate_commit_dag_enforce_size_and_mode() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(&repo_dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "ci@sumex.dev"]);
    git(&["config", "user.name", "Sumex"]);
    git(&["config", "commit.gpgsign", "false"]);

    // 1. Valid regular blob.
    let valid_ts = "import { definePipeline, step } from '@sumex/sdk';\nexport default definePipeline({ name: 'ok', steps: [step('s1', { command: ['echo', 'ok'], stage: 'pre_pr' })] });\n";
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), valid_ts).unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "valid"]);
    let valid_sha = git(&["rev-parse", "HEAD"]);

    let sem = tokio::sync::Semaphore::new(1);
    assert_eq!(
        git_mirror::read_pipeline_ts_from_commit(&repo_dir, &valid_sha)
            .await
            .unwrap()
            .as_deref(),
        Some(valid_ts)
    );
    let dag = git_mirror::evaluate_commit_dag(&repo_dir, &valid_sha, &sem)
        .await
        .expect("valid pipeline should evaluate");
    assert_eq!(dag.steps.len(), 1);

    // 1b. Exact MAX_PIPELINE_TS_BYTES boundary succeeds.
    let mut exact_ts = valid_ts.to_string();
    exact_ts.push_str("// ");
    exact_ts.push_str(&"a".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES - exact_ts.len()));
    assert_eq!(exact_ts.len(), sumex_dsl::MAX_PIPELINE_TS_BYTES);
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), &exact_ts).unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "exact-limit"]);
    let exact_sha = git(&["rev-parse", "HEAD"]);
    assert_eq!(
        git_mirror::read_pipeline_ts_from_commit(&repo_dir, &exact_sha)
            .await
            .unwrap()
            .as_deref(),
        Some(exact_ts.as_str())
    );

    // 2. Oversized blob (> MAX_PIPELINE_TS_BYTES).
    let huge_ts = format!("// {}\n", "a".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES + 16));
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), huge_ts).unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "oversized"]);
    let huge_sha = git(&["rev-parse", "HEAD"]);
    let huge_err = git_mirror::read_pipeline_ts_from_commit(&repo_dir, &huge_sha)
        .await
        .unwrap_err();
    assert!(
        huge_err
            .to_string()
            .contains("exceeds maximum allowed size"),
        "unexpected error: {huge_err}"
    );
    assert!(
        git_mirror::evaluate_commit_dag(&repo_dir, &huge_sha, &sem)
            .await
            .is_none()
    );

    // 3. Symlink .sumex/pipeline.ts.
    #[cfg(unix)]
    {
        std::fs::remove_file(repo_dir.join(".sumex/pipeline.ts")).unwrap();
        std::fs::write(repo_dir.join("target.ts"), valid_ts).unwrap();
        std::os::unix::fs::symlink("../target.ts", repo_dir.join(".sumex/pipeline.ts")).unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "symlink"]);
        let sym_sha = git(&["rev-parse", "HEAD"]);
        let sym_err = git_mirror::read_pipeline_ts_from_commit(&repo_dir, &sym_sha)
            .await
            .unwrap_err();
        assert!(
            sym_err.to_string().contains("unsafe git object mode"),
            "unexpected error: {sym_err}"
        );
        assert!(
            git_mirror::evaluate_commit_dag(&repo_dir, &sym_sha, &sem)
                .await
                .is_none()
        );
    }
}

#[tokio::test]
async fn issue_304_overload_exemption_and_exhausted_failure_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/ov");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ov",
  steps: [
    step("ci", { command: ["true"], cache_policy: "disabled" }),
    step("rel", { stage: "release", command: ["true"], cache_policy: "disabled" })
  ]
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
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "ci@sumex.dev"]);
    git(&["config", "user.name", "Sumex"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);
    git(&["tag", "v1.0.0"]);
    let sha1 = git(&["rev-parse", "HEAD"]);

    let pr_sha = sha1.clone();
    let br_sha = sha1.clone();
    let tg_sha = sha1.clone();
    let app = Router::new()
        .route(
            "/repos/acme/ov",
            get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/ov/pulls",
            get(move || {
                let s = pr_sha.clone();
                async move {
                    let mut resp = axum::Json(serde_json::json!([{
                        "number": 7,
                        "title": "ov-pr",
                        "head": { "sha": s, "ref": "feat/ov", "repo": { "full_name": "acme/ov" } },
                        "base": { "sha": s, "ref": "main", "repo": { "full_name": "acme/ov" } },
                        "user": { "login": "fike" },
                        "author_association": "OWNER"
                    }]))
                    .into_response();
                    resp.headers_mut()
                        .insert("etag", "\"ov-pulls-1\"".parse().unwrap());
                    resp
                }
            }),
        )
        .route(
            "/repos/acme/ov/branches/main",
            get(move || {
                let s = br_sha.clone();
                async move {
                    (
                        [(axum::http::header::ETAG, "\"ov-branch-1\"".to_string())],
                        axum::Json(serde_json::json!({ "commit": { "sha": s } })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/ov/tags",
            get(move || {
                let s = tg_sha.clone();
                async move {
                    (
                        [(axum::http::header::ETAG, "\"ov-tags-1\"".to_string())],
                        axum::Json(
                            serde_json::json!([{ "name": "v1.0.0", "commit": { "sha": s } }]),
                        ),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/ov/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, axum::Json(serde_json::json!({}))) }),
        )
        .route(
            "/repos/acme/ov/check-runs",
            post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({ "id": 1 })),
                )
            }),
        )
        .route(
            "/repos/acme/ov/check-runs/{id}",
            axum::routing::patch(|| async {
                (StatusCode::OK, axum::Json(serde_json::json!({ "id": 1 })))
            }),
        )
        .route(
            "/repos/acme/ov/issues/{pr}/comments",
            get(|| async { axum::Json(serde_json::json!([])) }).post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({ "id": 1, "html_url": "http://x/c/1" })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let state_path = dir.path().join("state.json");
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(
        SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        )
        .with_max_concurrent_runs(1),
    );
    let mk_poller = || {
        GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/ov".into()],
                token: Some(format!("pat_{}", "o".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: Some(state_path.clone()),
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine.clone(),
        )
        .with_max_pr_failure_attempts(2)
        .with_pr_failure_initial_backoff(Duration::from_millis(1))
    };

    let poller = mk_poller();
    // Saturate engine semaphore so every PR/branch/tag run hits ServerOverloadedError.
    let permit = engine.try_acquire_run_permit_for_test().unwrap();
    poller.poll_repo("acme/ov").await.unwrap();
    assert!(poller.pr_failures.read().await.is_empty());
    assert!(poller.ref_failures.read().await.is_empty());
    assert!(poller.cursors.read().await.branch_heads.is_empty());
    assert!(
        poller
            .cursors
            .read()
            .await
            .seen_tags
            .get("acme/ov")
            .is_none_or(|s| s.is_empty())
    );
    assert!(!poller.etags.read().await.contains_key("pulls:acme/ov"));
    assert!(
        !poller
            .etags
            .read()
            .await
            .contains_key("branch:acme/ov:main")
    );
    assert!(!poller.etags.read().await.contains_key("tags:acme/ov"));
    drop(permit);

    // Now verify exhausted pr_failures and ref_failures persist across restart.
    let pr_key = ("acme/ov".to_string(), 7, sha1.clone());
    let br_key = ("acme/ov".to_string(), format!("branch:{sha1}"));
    let tg_key = ("acme/ov".to_string(), format!("tag:v1.0.0:{sha1}"));
    let exhausted = actor::PrFailureBackoff {
        attempts: 2,
        next_retry_ms: unix_now_ms().saturating_add(60_000),
        ..Default::default()
    };
    let non_exhausted = actor::PrFailureBackoff {
        attempts: 1,
        next_retry_ms: unix_now_ms().saturating_add(60_000),
        ..Default::default()
    };
    poller
        .pr_failures
        .write()
        .await
        .insert(pr_key.clone(), exhausted);
    poller
        .pr_failures
        .write()
        .await
        .insert(("acme/ov".to_string(), 8, "b".repeat(40)), non_exhausted);
    poller
        .ref_failures
        .write()
        .await
        .insert(br_key.clone(), exhausted);
    poller
        .ref_failures
        .write()
        .await
        .insert(tg_key.clone(), exhausted);
    poller.persist_cursors().await;

    let restarted = mk_poller();
    assert_eq!(
        restarted.pr_failures.read().await.get(&pr_key),
        Some(&exhausted)
    );
    assert!(
        !restarted.pr_failures.read().await.contains_key(&(
            "acme/ov".to_string(),
            8,
            "b".repeat(40)
        )),
        "non-exhausted failures must not be persisted"
    );
    assert_eq!(
        restarted.ref_failures.read().await.get(&br_key),
        Some(&exhausted)
    );
    assert_eq!(
        restarted.ref_failures.read().await.get(&tg_key),
        Some(&exhausted)
    );

    // Clearing exhausted failure persists removal across restart.
    restarted.ref_failures.write().await.clear();
    restarted.pr_failures.write().await.remove(&pr_key);
    restarted.persist_cursors().await;
    let restarted2 = mk_poller();
    assert!(!restarted2.pr_failures.read().await.contains_key(&pr_key));
    assert!(restarted2.ref_failures.read().await.is_empty());
    srv.abort();
}

#[tokio::test]
async fn issue_304_intra_repo_nonblocking_avoids_hol_blocking_and_diff_unavailable() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

    struct PrGateRunner {
        pr1_entered: Arc<tokio::sync::Notify>,
        pr1_release: Arc<tokio::sync::Notify>,
        pr2_done: Arc<AtomicBool>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for PrGateRunner {
        fn backend_name(&self) -> &'static str {
            "pr_gate"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            step: &sumex_core::StepSpec,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            if step.id == "s1" {
                let first = !self.pr2_done.load(Ordering::SeqCst);
                if first {
                    self.pr1_entered.notify_waiters();
                    let _ =
                        tokio::time::timeout(Duration::from_secs(3), self.pr1_release.notified())
                            .await;
                }
            }
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "pr_gate".into(),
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

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/intra");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "intra",
  steps: [step("s1", { command: ["true"], cache_policy: "disabled" })]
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
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "ci@sumex.dev"]);
    git(&["config", "user.name", "Sumex"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "c1"]);
    let sha1 = git(&["rev-parse", "HEAD"]);
    std::fs::write(repo_dir.join("second.txt"), "two\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "c2"]);
    let sha2 = git(&["rev-parse", "HEAD"]);

    let pr_list = Arc::new(tokio::sync::RwLock::new(vec![serde_json::json!({
        "number": 1,
        "title": "pr1",
        "head": { "sha": sha1, "ref": "feat/1", "repo": { "full_name": "acme/intra" } },
        "base": { "sha": sha1, "ref": "main", "repo": { "full_name": "acme/intra" } },
        "user": { "login": "fike" },
        "author_association": "OWNER"
    })]));
    let pl = pr_list.clone();
    let app = Router::new()
        .route(
            "/repos/acme/intra",
            get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/intra/pulls",
            get(move || {
                let pl = pl.clone();
                async move { axum::Json(pl.read().await.clone()) }
            }),
        )
        .route(
            "/repos/acme/intra/branches/main",
            get(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/repos/acme/intra/tags",
            get(|| async { axum::Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/intra/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, axum::Json(serde_json::json!({}))) }),
        )
        .route(
            "/repos/acme/intra/check-runs",
            post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({ "id": 1 })),
                )
            }),
        )
        .route(
            "/repos/acme/intra/check-runs/{id}",
            axum::routing::patch(|| async {
                (StatusCode::OK, axum::Json(serde_json::json!({ "id": 1 })))
            }),
        )
        .route(
            "/repos/acme/intra/issues/{pr}/comments",
            get(|| async { axum::Json(serde_json::json!([])) }).post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({ "id": 1, "html_url": "http://x/c" })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let pr1_entered = Arc::new(tokio::sync::Notify::new());
    let pr1_release = Arc::new(tokio::sync::Notify::new());
    let pr2_done = Arc::new(AtomicBool::new(false));
    let runner = Arc::new(PrGateRunner {
        pr1_entered: pr1_entered.clone(),
        pr1_release: pr1_release.clone(),
        pr2_done: pr2_done.clone(),
    });
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        runner,
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let poller = Arc::new(GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/intra".into()],
            token: Some(format!("pat_{}", "i".repeat(20))),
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
    ));

    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
    let loop_handle = poller.clone().spawn_with_shutdown(Some(shut_rx)).unwrap();

    tokio::time::timeout(Duration::from_secs(5), pr1_entered.notified())
        .await
        .expect("PR #1 must enter execution");
    // Now expose PR #2 while PR #1 is still blocked, and wake the same repo loop!
    pr2_done.store(true, Ordering::SeqCst);
    pr_list.write().await.push(serde_json::json!({
        "number": 2,
        "title": "pr2",
        "head": { "sha": sha2, "ref": "feat/2", "repo": { "full_name": "acme/intra" } },
        "base": { "sha": sha1, "ref": "main", "repo": { "full_name": "acme/intra" } },
        "user": { "login": "fike" },
        "author_association": "OWNER"
    }));
    poller.repo_wake_notify("acme/intra").notify_one();

    tokio::time::timeout(Duration::from_secs(5), async {
        while !poller
            .telemetry
            .read()
            .await
            .evaluated_prs
            .iter()
            .any(|p| p.pr_number == 2)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("PR #2 must complete without being head-of-line blocked by PR #1");

    pr1_release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !poller
            .telemetry
            .read()
            .await
            .evaluated_prs
            .iter()
            .any(|p| p.pr_number == 1)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("PR #1 must complete once released");

    // Verify compute_branch_push_diff logs/returns Unavailable on missing commit diff.
    let unavail = poller
        .compute_branch_push_diff(
            "acme/intra",
            "main",
            &repo_dir,
            &sha1,
            &"f".repeat(40),
            None,
        )
        .await;
    assert_eq!(
        unavail,
        git_mirror::BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
    );

    shut_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), loop_handle).await;
    srv.abort();
}

#[tokio::test]
async fn issue_308_check_run_and_sticky_comment_escape_and_redact() {
    let secret = format!("ghp_{}", "a".repeat(36));
    let vault = SecretVault::new();
    let spec = sumex_core::StepSpec {
        id: format!("step|id`1\n{secret}"),
        name: Some(format!("Build | `fast`\n{secret}")),
        depends_on: vec![],
        stage: sumex_core::Stage::PrePr,
        command: vec![
            "sh".into(),
            "-ec".into(),
            format!("echo hi | cat `{secret}`\nexit 0"),
        ],
        commands: vec![],
        workdir: String::new(),
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        env: std::collections::BTreeMap::new(),
        env_allowlist: vec![],
        cache_policy: sumex_core::CachePolicy::ReadWrite,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        resources: sumex_core::ResourceLimits::default(),
        isolation: sumex_core::IsolationTier::Auto,
        flakiness: sumex_core::FlakinessConfig::default(),
        distiller: sumex_core::DistillerKind::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    let summary = crate::engine::pb::StepSummary {
        step_id: spec.id.clone(),
        state: crate::engine::pb::RunState::Passed as i32,
        cache_hit: crate::engine::pb::CacheHitKind::CacheHitNone as i32,
        duration_ms: 12,
        exit_code: 0,
        flaky_detected: false,
        raw_log_cas_hash: "sha256:abc|`\n".to_string(),
        runner_backend: format!("local|`\n{secret}"),
        vm_boot_ms: 0,
        worker_id: format!("worker|`\n{secret}"),
        l1_cache_hits: 0,
        blobs_fetched: 0,
        advisory: false,
        queue_wait_ms: 0,
    };
    let out =
        checks::build_step_check_output_with_redactor(&summary, Some(&spec), None, "ok\n", &|s| {
            vault.redact_str(s)
        });
    let md = out["summary"].as_str().unwrap();
    assert!(
        !md.contains(&secret),
        "secret leaked in check summary:\n{md}"
    );
    assert!(md.contains("[REDACTED_BY_SUMEX]"), "{md}");
    for line in md.lines() {
        if line.starts_with("| **") {
            let unescaped_pipes = line.matches('|').count() - line.matches("\\|").count();
            assert_eq!(unescaped_pipes, 3, "unescaped pipe broke table row: {line}");
        }
    }
    assert!(md.contains("Build \\| \\`fast\\`"), "{md}");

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
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/demo".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: "http://127.0.0.1:1".into(),
            git_clone_base_url: dir.path().to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: true,
            dry_run_status: true,
        },
        engine,
    );
    let res = crate::engine::RunResult {
        run_id: "run_esc".into(),
        repo_id: "acme/demo".into(),
        base_commit: "abc123456789".into(),
        virtual_tree_hash: "sha256:vt".into(),
        state: "FAILED".into(),
        patch_to_feedback_ms: 10,
        policy: sumex_policy::PolicyEvaluation {
            risk_level: sumex_policy::RiskLevel::High,
            decision: sumex_policy::PolicyDecision::Block,
            violations: vec![format!("BAD|RULE`1\n{secret}")],
            blast_radius_score: 0.9,
            blast_radius_contributors: vec![],
        },
        steps: vec![crate::engine::RunStepResult {
            step_id: format!("fail|step`1\n{secret}"),
            state: "FAILED|`\r\n".into(),
            cache_hit: "NONE".into(),
            duration_ms: 10,
            exit_code: 1,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:log".into(),
            runner_backend: "local_isolated".into(),
            vm_boot_ms: 0,
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
            output_digests: vec![],
            advisory: false,
            queue_wait_ms: 0,
        }],
        diagnostics: vec![],
        eval_verdicts: vec![],
        provenance_cas_hash: "sha256:p".into(),
        provenance_bundle_cas_hash: None,
    };
    let sticky = poller.build_ref_evidence_markdown(&res, "PR #9").await;
    assert!(
        !sticky.contains(&secret),
        "secret leaked in sticky:\n{sticky}"
    );
    let head =
        sticky_comment::parse_sticky_head_entry(&sticky).expect("sticky head entry should parse");
    assert!(
        !head.summary.contains(&secret),
        "secret leaked in sticky head tag: {}",
        head.summary
    );
    assert!(
        head.summary.contains("[REDACTED_BY_SUMEX]"),
        "sticky head summary not redacted: {}",
        head.summary
    );
    let (before_log_ev, log_ev) = sticky
        .split_once("#### Log Evidence")
        .expect("sticky should contain Log Evidence");
    assert!(!sticky.contains("BAD|RULE`1"), "{sticky}");
    assert!(!before_log_ev.contains("fail|step`1"), "{before_log_ev}");
    assert!(
        sticky.contains("BAD RULE 1 [REDACTED_BY_SUMEX]"),
        "{sticky}"
    );
    assert!(
        before_log_ev.contains("fail step 1 [REDACTED_BY_SUMEX]"),
        "{before_log_ev}"
    );
    assert!(
        log_ev.contains(
            "<summary><strong>fail|step`1 [REDACTED_BY_SUMEX]</strong> — FAILED|`   (10 ms, cache: NONE)</summary>"
        ),
        "{log_ev}"
    );
}

#[tokio::test]
async fn issue_303_poller_stacks_queued_prs_merges_with_app_and_honors_merge_comment() {
    use axum::routing::{get, patch, post};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
    let pem = key_out.stdout;

    let work_dir = tempfile::tempdir().unwrap();
    let src_repo = work_dir.path().join("src");
    let bare_root = work_dir.path().join("acme");
    std::fs::create_dir_all(&src_repo).unwrap();
    std::fs::create_dir_all(&bare_root).unwrap();
    let run_git = |cwd: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&src_repo, &["init", "-b", "main"]);
    run_git(&src_repo, &["config", "user.email", "t@example.com"]);
    run_git(&src_repo, &["config", "user.name", "t"]);
    std::fs::create_dir_all(src_repo.join(".sumex")).unwrap();
    std::fs::write(
        src_repo.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "gh-queue-303",
  steps: [step("ok", { command: ["sh", "-c", "echo ok"] })]
});"#,
    )
    .unwrap();
    std::fs::write(src_repo.join("base.txt"), "init\n").unwrap();
    run_git(&src_repo, &["add", "."]);
    run_git(&src_repo, &["commit", "-m", "init"]);
    let base_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);

    run_git(&src_repo, &["checkout", "-b", "pr1"]);
    std::fs::write(src_repo.join("pr1.txt"), "one\n").unwrap();
    run_git(&src_repo, &["add", "pr1.txt"]);
    run_git(&src_repo, &["commit", "-m", "pr1"]);
    let pr1_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);

    run_git(&src_repo, &["checkout", "-b", "pr2", &base_sha]);
    std::fs::write(src_repo.join("pr2.txt"), "two\n").unwrap();
    run_git(&src_repo, &["add", "pr2.txt"]);
    run_git(&src_repo, &["commit", "-m", "pr2"]);
    let pr2_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);

    let bare_repo = bare_root.join("app.git");
    run_git(
        bare_root.as_path(),
        &[
            "clone",
            "--bare",
            src_repo.to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ],
    );

    #[derive(Clone)]
    struct GhMockState {
        base_sha: String,
        pr1_sha: String,
        pr2_sha: String,
        pr1_labeled: Arc<AtomicBool>,
        pr1_comments: Arc<tokio::sync::Mutex<Vec<serde_json::Value>>>,
        merged_prs: Arc<std::sync::Mutex<Vec<(u64, String)>>>,
        check_summaries: Arc<std::sync::Mutex<Vec<String>>>,
        sticky_bodies: Arc<std::sync::Mutex<Vec<String>>>,
        token_mints: Arc<AtomicUsize>,
    }
    let st = GhMockState {
        base_sha: base_sha.clone(),
        pr1_sha: pr1_sha.clone(),
        pr2_sha: pr2_sha.clone(),
        pr1_labeled: Arc::new(AtomicBool::new(true)),
        pr1_comments: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        merged_prs: Arc::new(std::sync::Mutex::new(Vec::new())),
        check_summaries: Arc::new(std::sync::Mutex::new(Vec::new())),
        sticky_bodies: Arc::new(std::sync::Mutex::new(Vec::new())),
        token_mints: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .route(
            "/repos/acme/app/installation",
            get(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 5 }))) }),
        )
        .route(
            "/app/installations/5/access_tokens",
            post(|State(s): State<GhMockState>| async move {
                let n = s.token_mints.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "token": format!("ghs_{}", format_args!("{:0>36}", n)),
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/app/pulls",
            get(|State(s): State<GhMockState>| async move {
                let labels = if s.pr1_labeled.load(Ordering::SeqCst) {
                    serde_json::json!([{ "name": "sumex:queue" }])
                } else {
                    serde_json::json!([])
                };
                (
                    StatusCode::OK,
                    Json(serde_json::json!([
                        {
                            "number": 1,
                            "title": "PR1",
                            "head": { "sha": s.pr1_sha, "ref": "pr1", "repo": { "full_name": "acme/app" } },
                            "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/app" } },
                            "user": { "login": "alice", "type": "User" },
                            "author_association": "OWNER",
                            "labels": labels
                        },
                        {
                            "number": 2,
                            "title": "PR2",
                            "head": { "sha": s.pr2_sha, "ref": "pr2", "repo": { "full_name": "acme/app" } },
                            "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/app" } },
                            "user": { "login": "bob", "type": "User" },
                            "author_association": "OWNER",
                            "labels": [{ "name": "sumex:queue" }]
                        }
                    ])),
                )
            }),
        )
        .route(
            "/repos/acme/app/check-runs",
            post(|State(s): State<GhMockState>, Json(b): Json<serde_json::Value>| async move {
                if let Some(sum) = b["output"]["summary"].as_str() {
                    s.check_summaries.lock().unwrap().push(sum.to_string());
                }
                (StatusCode::CREATED, Json(serde_json::json!({ "id": 100, "html_url": "https://example.test/check/100" })))
            }),
        )
        .route(
            "/repos/acme/app/check-runs/{id}",
            patch(|State(s): State<GhMockState>, Json(b): Json<serde_json::Value>| async move {
                if let Some(sum) = b["output"]["summary"].as_str() {
                    s.check_summaries.lock().unwrap().push(sum.to_string());
                }
                (StatusCode::OK, Json(serde_json::json!({ "id": 100, "html_url": "https://example.test/check/100" })))
            }),
        )
        .route(
            "/repos/acme/app/commits/{sha}/check-runs",
            get(|| async { (StatusCode::OK, Json(serde_json::json!({ "check_runs": [] }))) }),
        )
        .route(
            "/repos/acme/app/commits/{sha}/statuses",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/app/collaborators/{username}/permission",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "permission": "admin", "role_name": "admin" })),
                )
            }),
        )
        .route(
            "/repos/acme/app/issues/{num}/events",
            get(|axum::extract::Path(num): axum::extract::Path<u64>| async move {
                let actor = if num == 1 { "alice" } else { "bob" };
                (
                    StatusCode::OK,
                    Json(serde_json::json!([{
                        "event": "labeled",
                        "label": { "name": "sumex:queue" },
                        "actor": { "login": actor, "type": "User" }
                    }])),
                )
            }),
        )
        .route(
            "/repos/acme/app/issues/{num}/comments",
            get(
                |State(s): State<GhMockState>,
                 axum::extract::Path(num): axum::extract::Path<u64>| async move {
                    if num == 1 {
                        (StatusCode::OK, Json(serde_json::Value::Array(s.pr1_comments.lock().await.clone())))
                    } else {
                        (StatusCode::OK, Json(serde_json::json!([])))
                    }
                },
            )
            .post(|State(s): State<GhMockState>, Json(b): Json<serde_json::Value>| async move {
                if let Some(body) = b["body"].as_str() {
                    s.sticky_bodies.lock().unwrap().push(body.to_string());
                }
                (StatusCode::CREATED, Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/comment/1" })))
            }),
        )
        .route(
            "/repos/acme/app/pulls/{num}/merge",
            axum::routing::put(
                |State(s): State<GhMockState>,
                 axum::extract::Path(num): axum::extract::Path<u64>,
                 Json(b): Json<serde_json::Value>| async move {
                    let sha = b["sha"].as_str().unwrap_or("").to_string();
                    s.merged_prs.lock().unwrap().push((num, sha));
                    (StatusCode::OK, Json(serde_json::json!({ "sha": "f".repeat(40), "merged": true, "message": "merged" })))
                },
            ),
        )
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let data_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(data_dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(data_dir.path().join("audit.jsonl")).unwrap();
    let app_auth = GitHubAppAuth {
        app_id: "99".into(),
        private_key_pem: pem,
        installation_id: None,
    };
    let merge_exec = Arc::new(
        crate::engine::GitHubApiMergeExecutor::with_github_app(
            format!("http://{addr}"),
            app_auth.clone(),
            crate::engine::GitHubMergeMethod::Squash,
        )
        .unwrap(),
    );
    let engine = Arc::new(
        SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        )
        .with_merge_queue_config(crate::engine::MergeQueueConfig {
            auto_merge_mode: crate::engine::AutoMergeMode::GitHubApi,
            ..Default::default()
        })
        .with_merge_executor(merge_exec),
    );
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/app".into()],
            token: None,
            app_auth: Some(app_auth),
            poll_interval_secs: 0,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: work_dir.path().to_string_lossy().into_owned(),
            mirrors_dir: data_dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    )
    .with_recheck_comments(true);

    poller.poll_repo("acme/app").await.unwrap();
    let merged = st.merged_prs.lock().unwrap().clone();
    assert_eq!(
        merged.len(),
        2,
        "expected both queued PRs to auto-merge: {merged:?}"
    );
    assert!(merged.contains(&(1, pr1_sha.clone())));
    assert!(merged.contains(&(2, pr2_sha.clone())));
    assert!(
        st.check_summaries
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("Merge Queue:")),
        "expected Merge Queue summary in check run: {:?}",
        *st.check_summaries.lock().unwrap()
    );
    assert!(
        st.sticky_bodies
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.contains("Speculative Merge Queue")),
        "expected Speculative Merge Queue in sticky comment: {:?}",
        *st.sticky_bodies.lock().unwrap()
    );

    // Already-seen PR with untrusted `/merge` is ignored; trusted `/merge` triggers once.
    st.pr1_labeled.store(false, Ordering::SeqCst);
    st.pr1_comments.lock().await.push(serde_json::json!({
        "id": 100,
        "body": "/merge",
        "author_association": "CONTRIBUTOR",
        "user": { "login": "outsider", "type": "User" }
    }));
    poller.poll_repo("acme/app").await.unwrap();
    assert_eq!(st.merged_prs.lock().unwrap().len(), 2);

    st.pr1_comments.lock().await.push(serde_json::json!({
        "id": 101,
        "body": "/merge",
        "author_association": "OWNER",
        "user": { "login": "alice", "type": "User" }
    }));
    poller.poll_repo("acme/app").await.unwrap();
    assert_eq!(st.merged_prs.lock().unwrap().len(), 3);
    // Re-poll does not replay handled comment id 101.
    poller.poll_repo("acme/app").await.unwrap();
    assert_eq!(st.merged_prs.lock().unwrap().len(), 3);

    // Distinct /recheck (102) and /merge (103) comments must NOT advance recheck cursor to 103.
    st.pr1_comments.lock().await.push(serde_json::json!({
        "id": 102,
        "body": "/recheck",
        "author_association": "OWNER",
        "user": { "login": "alice", "type": "User" }
    }));
    st.pr1_comments.lock().await.push(serde_json::json!({
        "id": 103,
        "body": "/merge",
        "author_association": "OWNER",
        "user": { "login": "alice", "type": "User" }
    }));
    poller.etags.write().await.clear();
    let trig = poller
        .check_pr_comment_commands("acme/app", 1, "head-sha", None)
        .await;
    assert!(matches!(trig, Some(PrCommentTrigger::Merge)));
    {
        let cur = poller.cursors.read().await;
        assert_eq!(
            cur.handled_merge_comment_id.get("acme/app#1").copied(),
            Some(103)
        );
        assert_eq!(
            cur.handled_recheck_comment_id.get("acme/app#1").copied(),
            None
        );
    }

    // Combined /recheck + /merge in comment 104 advances both cursors.
    st.pr1_comments.lock().await.push(serde_json::json!({
        "id": 104,
        "body": "/recheck\n/merge",
        "author_association": "OWNER",
        "user": { "login": "alice", "type": "User" }
    }));
    poller.etags.write().await.clear();
    let trig2 = poller
        .check_pr_comment_commands("acme/app", 1, "head-sha", None)
        .await;
    assert!(matches!(trig2, Some(PrCommentTrigger::Merge)));
    {
        let cur = poller.cursors.read().await;
        assert_eq!(
            cur.handled_merge_comment_id.get("acme/app#1").copied(),
            Some(104)
        );
        assert_eq!(
            cur.handled_recheck_comment_id.get("acme/app#1").copied(),
            Some(104)
        );
    }

    // advance_handled_merge_comment_id with equal id (0 == 0) must not persist state file.
    let no_write_path = data_dir.path().join("should_not_exist.json");
    let poller_sp = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/app".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 0,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: work_dir.path().to_string_lossy().into_owned(),
            mirrors_dir: data_dir.path().join("mirrors2"),
            state_path: Some(no_write_path.clone()),
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine.clone(),
    );
    poller_sp
        .advance_handled_merge_comment_id("acme/app", 1, 0)
        .await;
    assert!(!no_write_path.exists());

    // Already-seen PR with open circuit breaker MUST NOT auto-trigger label_queue.
    poller
        .cursors
        .write()
        .await
        .queued_pr_keys
        .retain(|(_, n, _, _)| *n != 1);
    poller.pr_failures.write().await.insert(
        ("acme/app".into(), 1, pr1_sha.clone()),
        PrFailureBackoff {
            attempts: poller.max_pr_failure_attempts,
            next_retry_ms: u64::MAX,
            ..Default::default()
        },
    );
    st.pr1_labeled.store(true, Ordering::SeqCst);
    poller.etags.write().await.clear();
    poller.poll_repo("acme/app").await.unwrap();
    assert_eq!(st.merged_prs.lock().unwrap().len(), 3);

    srv.abort();
}

#[tokio::test]
async fn issue_352_pending_merge_comment_recovers_after_restart_and_prunes_on_new_sha() {
    let work_dir = tempfile::tempdir().unwrap();
    let bare_root = work_dir.path().join("acme");
    let src_repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(&bare_root).unwrap();
    let run_git = |cwd: &std::path::Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(src_repo.path(), &["init", "-b", "main"]);
    run_git(src_repo.path(), &["config", "user.email", "t@example.com"]);
    run_git(src_repo.path(), &["config", "user.name", "t"]);
    std::fs::create_dir_all(src_repo.path().join(".sumex")).unwrap();
    std::fs::write(
        src_repo.path().join(".sumex/pipeline.ts"),
        "import { definePipeline, step } from \"@sumex/sdk\";\n\
         export default definePipeline({\n\
           name: \"i352-pending-merge\",\n\
           steps: [step(\"ok\", { cache_policy: \"disabled\", command: [\"true\"] })]\n\
         });\n",
    )
    .unwrap();
    std::fs::write(src_repo.path().join("base.txt"), "init\n").unwrap();
    run_git(src_repo.path(), &["add", "."]);
    run_git(src_repo.path(), &["commit", "-m", "init"]);
    let base_sha = run_git(src_repo.path(), &["rev-parse", "HEAD"]);

    run_git(src_repo.path(), &["checkout", "-b", "pr1"]);
    std::fs::write(src_repo.path().join("pr1.txt"), "one\n").unwrap();
    run_git(src_repo.path(), &["add", "pr1.txt"]);
    run_git(src_repo.path(), &["commit", "-m", "pr1"]);
    let pr1_sha = run_git(src_repo.path(), &["rev-parse", "HEAD"]);

    std::fs::write(src_repo.path().join("pr1.txt"), "two\n").unwrap();
    run_git(src_repo.path(), &["add", "pr1.txt"]);
    run_git(src_repo.path(), &["commit", "-m", "pr1-v2"]);
    let pr1_sha2 = run_git(src_repo.path(), &["rev-parse", "HEAD"]);

    let bare_repo = bare_root.join("app.git");
    run_git(
        bare_root.as_path(),
        &[
            "clone",
            "--bare",
            src_repo.path().to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ],
    );

    #[derive(Clone)]
    struct MockSt {
        base_sha: String,
        active_sha: Arc<tokio::sync::Mutex<String>>,
        comments: Arc<tokio::sync::Mutex<Vec<serde_json::Value>>>,
        merged: Arc<std::sync::Mutex<Vec<(u64, String)>>>,
    }
    let st = MockSt {
        base_sha: base_sha.clone(),
        active_sha: Arc::new(tokio::sync::Mutex::new(pr1_sha.clone())),
        comments: Arc::new(tokio::sync::Mutex::new(vec![])),
        merged: Arc::new(std::sync::Mutex::new(vec![])),
    };
    let app = Router::new()
        .route(
            "/repos/acme/app/pulls",
            get(|State(s): State<MockSt>| async move {
                let sha = s.active_sha.lock().await.clone();
                (
                    StatusCode::OK,
                    Json(serde_json::json!([{
                        "number": 1,
                        "title": "PR1",
                        "head": { "sha": sha, "ref": "pr1", "repo": { "full_name": "acme/app" } },
                        "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/app" } },
                        "user": { "login": "alice", "type": "User" },
                        "author_association": "OWNER",
                        "labels": []
                    }])),
                )
            }),
        )
        .route(
            "/repos/acme/app/check-runs",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/c/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/app/check-runs/{id}",
            patch(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/c/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/app/commits/{sha}/check-runs",
            get(|| async { (StatusCode::OK, Json(serde_json::json!({ "check_runs": [] }))) }),
        )
        .route(
            "/repos/acme/app/commits/{sha}/statuses",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/app/collaborators/{username}/permission",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "permission": "admin", "role_name": "admin" })),
                )
            }),
        )
        .route(
            "/repos/acme/app/issues/1/comments",
            get(|State(s): State<MockSt>| async move {
                (
                    StatusCode::OK,
                    Json(serde_json::Value::Array(s.comments.lock().await.clone())),
                )
            })
            .post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/m/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/app/pulls/{num}/merge",
            axum::routing::put(
                |State(s): State<MockSt>,
                 axum::extract::Path(num): axum::extract::Path<u64>,
                 Json(b): Json<serde_json::Value>| async move {
                    s.merged
                        .lock()
                        .unwrap()
                        .push((num, b["sha"].as_str().unwrap_or("").to_string()));
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "sha": "f".repeat(40), "merged": true, "message": "merged" })),
                    )
                },
            ),
        )
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let data_dir = tempfile::tempdir().unwrap();
    let state_path = data_dir.path().join("poller-state.json");
    let dyn_tok = format!("ghs_{}", "f".repeat(36));
    let mk_poller = |cas_name: &str, audit_name: &str| {
        let data = data_dir.path().to_path_buf();
        let cas_path = data.join(cas_name);
        let audit_path = data.join(audit_name);
        let addr_s = format!("http://{addr}");
        let tok_s = dyn_tok.clone();
        let state_p = state_path.clone();
        let git_base = work_dir.path().to_string_lossy().into_owned();
        let mirrors = data.join("mirrors");
        async move {
            let cas = CasStore::open(cas_path).await.unwrap();
            let audit = AuditLog::open(audit_path).unwrap();
            let exec = Arc::new(
                crate::engine::GitHubApiMergeExecutor::new(
                    addr_s.clone(),
                    tok_s.clone(),
                    crate::engine::GitHubMergeMethod::Squash,
                )
                .unwrap(),
            );
            let eng = Arc::new(
                SumexEngine::new(
                    cas,
                    Arc::new(LocalIsolatedRunner),
                    None,
                    None,
                    audit,
                    None,
                    SecretVault::new(),
                )
                .with_merge_queue_config(crate::engine::MergeQueueConfig {
                    auto_merge_mode: crate::engine::AutoMergeMode::GitHubApi,
                    ..Default::default()
                })
                .with_merge_executor(exec),
            );
            GitHubPoller::new(
                GitHubConfig {
                    repos: vec!["acme/app".into()],
                    token: Some(tok_s),
                    app_auth: None,
                    poll_interval_secs: 0,
                    api_base_url: addr_s,
                    git_clone_base_url: git_base,
                    mirrors_dir: mirrors,
                    state_path: Some(state_p),
                    seed_initial_refs: false,
                    dry_run_status: false,
                },
                eng,
            )
            .with_recheck_comments(true)
        }
    };

    // 1. Initial non-queued run marks pr1_sha as already seen without merging.
    let poller1 = mk_poller("cas1", "audit1.jsonl").await;
    poller1.poll_repo("acme/app").await.unwrap();
    assert!(st.merged.lock().unwrap().is_empty());

    // 2. /merge arrives, gets persisted as pending_merge_prs, then run is cancelled before finish.
    st.comments.lock().await.push(serde_json::json!({
        "id": 501,
        "body": "/merge",
        "author_association": "OWNER",
        "user": { "login": "alice", "type": "User" }
    }));
    let pr1_obj: GhPullRequest = serde_json::from_value(serde_json::json!({
        "number": 1,
        "title": "PR1",
        "head": { "sha": pr1_sha, "ref": "pr1", "repo": { "full_name": "acme/app" } },
        "base": { "sha": base_sha, "ref": "main", "repo": { "full_name": "acme/app" } },
        "user": { "login": "alice", "type": "User" },
        "author_association": "OWNER",
        "labels": []
    }))
    .unwrap();
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(true);
    let outcome = poller1
        .evaluate_single_pr(
            "acme/app",
            Some(&dyn_tok),
            pr1_obj.clone(),
            Some((cancel_tx, cancel_rx)),
        )
        .await;
    assert!(matches!(outcome, PrEvalOutcome::SupersededCancelled));
    let expected_pending = crate::github::actor::pending_merge_pr_key("acme/app", 1, &pr1_sha);
    assert_eq!(
        poller1.cursors.read().await.pending_merge_prs,
        vec![expected_pending.clone()]
    );
    assert_eq!(
        poller1
            .cursors
            .read()
            .await
            .handled_merge_comment_id
            .get("acme/app#1")
            .copied(),
        Some(501)
    );
    assert!(st.merged.lock().unwrap().is_empty());

    // 3. Simulated restart: fresh poller reloads state_path and recovers pending /merge even with
    //    speculative_queue=false and no sumex:queue label.
    let poller2 = mk_poller("cas2", "audit2.jsonl").await;
    poller2.poll_repo("acme/app").await.unwrap();
    let merged = st.merged.lock().unwrap().clone();
    assert_eq!(merged, vec![(1, pr1_sha.clone())]);
    assert!(poller2.cursors.read().await.pending_merge_prs.is_empty());

    // 4. Stale pending_merge_prs entry for an older SHA is pruned when a new SHA arrives.
    let stale_key = crate::github::actor::pending_merge_pr_key("acme/app", 1, &pr1_sha);
    poller2
        .cursors
        .write()
        .await
        .pending_merge_prs
        .push(stale_key);
    poller2.persist_cursors().await;
    *st.active_sha.lock().await = pr1_sha2.clone();
    let mut pr1_v2 = pr1_obj;
    pr1_v2.head.sha = pr1_sha2.clone();
    let _ = poller2
        .evaluate_single_pr("acme/app", Some(&dyn_tok), pr1_v2, None)
        .await;
    assert!(
        poller2.cursors.read().await.pending_merge_prs.is_empty(),
        "stale pending /merge entry must be pruned when a new SHA arrives"
    );
    let disk_state = std::fs::read_to_string(&state_path).unwrap();
    assert!(!disk_state.contains(&expected_pending));

    // 5. Exhausted PR failure clears pending_merge_prs and persists state without it.
    let mut pr1_fail = serde_json::from_value::<GhPullRequest>(serde_json::json!({
        "number": 1,
        "title": "PR1",
        "head": { "sha": pr1_sha2, "ref": "pr1", "repo": { "full_name": "acme/app" } },
        "base": { "sha": base_sha, "ref": "main", "repo": { "full_name": "acme/app" } },
        "user": { "login": "alice", "type": "User" },
        "author_association": "OWNER",
        "labels": []
    }))
    .unwrap();
    pr1_fail.head.sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into();
    let dead_key = crate::github::actor::pending_merge_pr_key("acme/app", 1, &pr1_fail.head.sha);
    poller2.cursors.write().await.pending_merge_prs.clear();
    poller2
        .cursors
        .write()
        .await
        .pending_merge_prs
        .push(dead_key.clone());
    poller2.pr_failures.write().await.insert(
        ("acme/app".into(), 1, pr1_fail.head.sha.clone()),
        PrFailureBackoff {
            attempts: poller2.max_pr_failure_attempts.saturating_sub(1),
            next_retry_ms: 0,
            ..Default::default()
        },
    );
    let ex_out = poller2
        .evaluate_single_pr("acme/app", Some(&dyn_tok), pr1_fail, None)
        .await;
    assert!(matches!(ex_out, PrEvalOutcome::Exhausted));
    assert!(poller2.cursors.read().await.pending_merge_prs.is_empty());
    let disk_after_exhaust = std::fs::read_to_string(&state_path).unwrap();
    assert!(!disk_after_exhaust.contains(&dead_key));

    // 6. Pure helper checks for reconcile_pending_merge_prs and record_pending_merge_pr.
    let mut buf = vec![
        "acme/other#1#old".to_string(),
        "acme/app#2#old".to_string(),
        "acme/app#1#old".to_string(),
        "acme/app#1#cur".to_string(),
    ];
    assert_eq!(
        crate::github::actor::reconcile_pending_merge_prs(
            &mut buf, "acme/app", 1, "cur", true, false
        ),
        (true, false)
    );
    assert_eq!(buf.len(), 4);
    assert_eq!(
        crate::github::actor::reconcile_pending_merge_prs(
            &mut buf, "acme/app", 1, "cur", false, false
        ),
        (true, true)
    );
    assert_eq!(
        buf,
        vec![
            "acme/other#1#old".to_string(),
            "acme/app#2#old".to_string(),
            "acme/app#1#cur".to_string(),
        ]
    );
    assert_eq!(
        crate::github::actor::reconcile_pending_merge_prs(
            &mut buf, "acme/app", 1, "cur", false, false
        ),
        (true, false)
    );
    assert_eq!(
        crate::github::actor::reconcile_pending_merge_prs(
            &mut buf, "acme/app", 1, "cur", true, true
        ),
        (false, true)
    );
    assert_eq!(
        crate::github::actor::reconcile_pending_merge_prs(
            &mut buf, "acme/app", 1, "cur", true, true
        ),
        (false, false)
    );
    assert_eq!(
        buf,
        vec!["acme/other#1#old".to_string(), "acme/app#2#old".to_string()]
    );

    let mut capped = Vec::new();
    crate::github::actor::record_pending_merge_pr(&mut capped, "k1".into(), 2);
    crate::github::actor::record_pending_merge_pr(&mut capped, "k1".into(), 2);
    assert_eq!(capped, vec!["k1"]);
    crate::github::actor::record_pending_merge_pr(&mut capped, "k2".into(), 2);
    crate::github::actor::record_pending_merge_pr(&mut capped, "k3".into(), 2);
    assert_eq!(capped, vec!["k2", "k3"]);

    srv.abort();
}

#[tokio::test]
async fn issue_485_step_timeout_reports_honest_attempt_1_of_3_and_persists_suppressed_breaker() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Backward-compatible serde for PrFailureBackoff.
    let legacy: actor::PrFailureBackoff =
        serde_json::from_str(r#"{"attempts":3,"next_retry_ms":100}"#).unwrap();
    assert!(!legacy.retries_suppressed);
    assert!(legacy.is_exhausted(3));
    let suppressed_json: actor::PrFailureBackoff =
        serde_json::from_str(r#"{"attempts":1,"next_retry_ms":100,"retries_suppressed":true}"#)
            .unwrap();
    assert!(suppressed_json.retries_suppressed);
    assert!(suppressed_json.is_exhausted(3));
    assert_eq!(suppressed_json.attempts, 1);

    // 2. format_timed_out_step_check_text distinguishes captured vs silent timeouts.
    let with_tail = checks::format_timed_out_step_check_text(
        "pool_a worker 'w1': step 'deny' timed out after 120000ms\n--- partial output (tail) ---\n[active processes at timeout]\npid=99 (git)",
    );
    assert!(with_tail.contains("[active processes at timeout]"));
    assert!(!with_tail.contains("no stdout/stderr output was captured"));
    let without_tail = checks::format_timed_out_step_check_text(
        "pool_a worker 'w1': step 'deny' timed out after 120000ms",
    );
    assert!(without_tail.contains("no stdout/stderr output was captured before timeout"));

    // 2b. Breaker truth table for build_runner_error_markdown_for_context.
    let md_sup = checks::build_runner_error_markdown_for_context(
        485,
        "deadbeef1234",
        "pool_a worker 'w1': step 'deny' timed out after 120000ms",
        1,
        3,
        false,
        true,
    );
    assert!(md_sup.contains("retries were suppressed after attempt 1/3"));
    assert!(!md_sup.contains("are exhausted"));

    let md_sup_on_demand = checks::build_runner_error_markdown_for_context(
        485,
        "deadbeef1234",
        "err",
        1,
        3,
        true,
        true,
    );
    assert!(!md_sup_on_demand.contains("Circuit Breaker Open"));
    assert!(!md_sup_on_demand.contains("Attempt:"));

    let md_sup_zero_max = checks::build_runner_error_markdown_for_context(
        485,
        "deadbeef1234",
        "err",
        0,
        0,
        false,
        true,
    );
    assert!(!md_sup_zero_max.contains("Circuit Breaker Open"));

    let md_sup_at_max = checks::build_runner_error_markdown_for_context(
        485,
        "deadbeef1234",
        "err",
        3,
        3,
        false,
        true,
    );
    assert!(md_sup_at_max.contains("are exhausted (3/3)"));
    assert!(!md_sup_at_max.contains("were suppressed"));

    let md_ex = checks::build_runner_error_markdown_for_context(
        485,
        "deadbeef1234",
        "err",
        3,
        3,
        false,
        false,
    );
    assert!(md_ex.contains("are exhausted (3/3)"));

    let md_attempt = checks::build_runner_error_markdown_for_context(
        485,
        "deadbeef1234",
        "err",
        1,
        3,
        false,
        false,
    );
    assert!(md_attempt.contains("- **Attempt:** `1/3`"));
    assert!(!md_attempt.contains("Circuit Breaker Open"));

    for (att, max_att) in [(0u32, 3u32), (1, 0), (0, 0)] {
        let md_none = checks::build_runner_error_markdown_for_context(
            485,
            "deadbeef1234",
            "err",
            att,
            max_att,
            false,
            false,
        );
        assert!(
            !md_none.contains("Circuit Breaker Open") && !md_none.contains("Attempt:"),
            "unexpected banner for ({att}, {max_att}): {md_none}"
        );
    }

    // Also test non-trivial summary_line with leading blank line so empty-line filtering stays covered.
    let md_blank = checks::build_runner_error_markdown_for_context(
        485,
        "deadbeef1234",
        "\n  actual root cause  \nmore",
        0,
        0,
        false,
        false,
    );
    assert!(md_blank.contains("actual root cause"));

    // 3. End-to-end PR timeout on attempt 1 reports retries suppressed after attempt 1/3 (never 3/3),
    //    opens the circuit breaker (calls == 1 on repoll), and persists across restart.
    struct PoolATimeoutRunner {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl sumex_runner::SandboxRunner for PoolATimeoutRunner {
        fn backend_name(&self) -> &'static str {
            "pool_a_timeout_mock"
        }
        async fn execute_step(
            &self,
            _ws_root: &Path,
            _step: &sumex_core::StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(sumex_runner::RunnerError::Remote(
                "pool_a worker 'http://10.0.0.1:50052': step 'deny' timed out after 120000ms"
                    .into(),
            ))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let origin_repo = dir.path().join("acme").join("to.git");
    let work_repo = dir.path().join("work");
    std::fs::create_dir_all(&work_repo).unwrap();
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = hermetic_git().current_dir(cwd).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(
        dir.path(),
        &["init", "--bare", origin_repo.to_str().unwrap()],
    );
    run_git(&work_repo, &["init", "-b", "main"]);
    run_git(&work_repo, &["config", "user.email", "t@example.com"]);
    run_git(&work_repo, &["config", "user.name", "Test"]);
    run_git(&work_repo, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
    std::fs::write(
        work_repo.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  steps: [step("deny", { cache_policy: "disabled", command: ["true"] })],
});"#,
    )
    .unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "init"]);
    run_git(
        &work_repo,
        &["remote", "add", "origin", origin_repo.to_str().unwrap()],
    );
    run_git(&work_repo, &["push", "-u", "origin", "main"]);
    let base_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);
    run_git(&work_repo, &["checkout", "-b", "pr-485"]);
    std::fs::write(work_repo.join("x.txt"), "timeout\n").unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "pr"]);
    run_git(&work_repo, &["push", "origin", "pr-485"]);
    let head_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);

    let patches = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let comments = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let statuses = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let patches_srv = patches.clone();
    let comments_srv = comments.clone();
    let statuses_srv = statuses.clone();
    let origin_url = origin_repo.to_string_lossy().to_string();
    let head_srv = head_sha.clone();
    let base_srv = base_sha.clone();
    let app = axum::Router::new()
        .route(
            "/repos/acme/to/pulls",
            axum::routing::get(move || {
                let (h, b, o) = (head_srv.clone(), base_srv.clone(), origin_url.clone());
                async move {
                    axum::Json(serde_json::json!([{
                        "number": 485,
                        "title": "timeout test",
                        "state": "open",
                        "head": { "sha": h, "ref": "pr-485", "repo": { "full_name": "acme/to", "clone_url": o } },
                        "base": { "sha": b, "ref": "main", "repo": { "full_name": "acme/to", "clone_url": o } }
                    }]))
                }
            }),
        )
        .route(
            "/repos/acme/to/issues/485/comments",
            axum::routing::get(|| async { axum::Json(serde_json::json!([])) }).post(
                move |axum::Json(body): axum::Json<serde_json::Value>| {
                    let c = comments_srv.clone();
                    async move {
                        if let Some(s) = body["body"].as_str() {
                            c.lock().await.push(s.to_string());
                        }
                        axum::Json(serde_json::json!({ "id": 1, "html_url": "https://example.invalid/c/1" }))
                    }
                },
            ),
        )
        .route(
            "/repos/acme/to/check-runs",
            axum::routing::post(|| async { axum::Json(serde_json::json!({ "id": 99 })) }),
        )
        .route(
            "/repos/acme/to/check-runs/{id}",
            axum::routing::patch(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let p = patches_srv.clone();
                async move {
                    p.lock().await.push(body);
                    axum::Json(serde_json::json!({ "id": 99 }))
                }
            }),
        )
        .route(
            "/repos/acme/to/statuses/{sha}",
            axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let s = statuses_srv.clone();
                async move {
                    s.lock().await.push(body);
                    axum::Json(serde_json::json!({}))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let state_path = dir.path().join("state.json");
    let calls = Arc::new(AtomicUsize::new(0));
    let make_poller = |calls: Arc<AtomicUsize>| {
        let dir_path = dir.path().to_path_buf();
        let api_base = api_base.clone();
        let state_path = state_path.clone();
        async move {
            let cas = sumex_core::CasStore::open(dir_path.join("cas"))
                .await
                .unwrap();
            let audit = sumex_policy::AuditLog::open(dir_path.join("audit.jsonl")).unwrap();
            let engine = Arc::new(crate::engine::SumexEngine::new(
                cas,
                Arc::new(PoolATimeoutRunner { calls }),
                Some(dir_path.clone()),
                None,
                audit,
                None,
                sumex_policy::SecretVault::new(),
            ));
            GitHubPoller::new(
                GitHubConfig {
                    repos: vec!["acme/to".into()],
                    token: None,
                    app_auth: None,
                    poll_interval_secs: 60,
                    api_base_url: api_base,
                    git_clone_base_url: format!("file://{}", dir_path.display()),
                    mirrors_dir: dir_path.join("mirrors"),
                    state_path: Some(state_path),
                    seed_initial_refs: false,
                    dry_run_status: false,
                },
                engine,
            )
            .with_max_pr_failure_attempts(3)
            .with_pr_failure_initial_backoff(Duration::from_millis(0))
        }
    };

    let poller = make_poller(calls.clone()).await;
    poller.poll_open_prs("acme/to", None).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Check Run title/summary must show honest 1/3 retries suppressed (never 3/3 / exhausted).
    let rec_patches = patches.lock().await;
    assert!(
        rec_patches.iter().any(|b| {
            let title = b["output"]["title"].as_str().unwrap_or("");
            let summary = b["output"]["summary"].as_str().unwrap_or("");
            title.contains("retries suppressed after attempt 1/3")
                && !title.contains("3/3")
                && !title.contains("retries exhausted")
                && summary.contains(
                    "Circuit breaker open (automatic retries suppressed after attempt 1/3)",
                )
                && !summary.contains("3/3")
        }),
        "expected honest 1/3 suppressed check run output, got: {rec_patches:?}"
    );
    drop(rec_patches);

    // PR comment must say retries were suppressed after attempt 1/3 and omit stale partial output advice.
    let rec_comments = comments.lock().await;
    assert!(
        rec_comments.iter().any(|c| {
            c.contains("Automatic retries were suppressed after attempt 1/3")
                && !c.contains("3/3")
                && !c.contains("Inspect the partial stdout/stderr above")
                && c.contains("no stdout/stderr captured")
        }),
        "expected honest 1/3 suppressed comment, got: {rec_comments:?}"
    );
    drop(rec_comments);

    // Commit status prefix must reflect suppressed retries.
    let rec_statuses = statuses.lock().await;
    assert!(
        rec_statuses.iter().any(|s| {
            s["description"]
                .as_str()
                .is_some_and(|d| d.starts_with("Sumex runner error (retries suppressed):"))
        }),
        "expected retries suppressed commit status, got: {rec_statuses:?}"
    );
    drop(rec_statuses);

    // Restart from persisted state: suppressed entry with attempts=1 must remain open and skip re-run.
    let persisted = std::fs::read_to_string(&state_path).unwrap();
    assert!(
        persisted.contains("\"retries_suppressed\": true"),
        "{persisted}"
    );
    assert!(persisted.contains("\"attempts\": 1"), "{persisted}");
    let poller2 = make_poller(calls.clone()).await;
    poller2.poll_open_prs("acme/to", None).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    srv.abort();
}
