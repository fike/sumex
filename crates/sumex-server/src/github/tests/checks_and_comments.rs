// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn build_check_run_annotations_maps_levels_and_caps_at_50() {
    use sumex_distill::{
        CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
    };

    let mk_diag =
        |id: &str, severity: &str, file: Option<&str>, line: Option<usize>, hint: Option<&str>| {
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
                    v["html_url"] =
                        serde_json::json!("https://github.com/acme/demo/pull/12#issuecomment-77");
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
        engine.clone(),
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
        AstContext, CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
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
            blast_radius_contributors: vec![],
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
                output_digests: vec![],
                advisory: false,
                queue_wait_ms: 0,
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
                output_digests: vec![],
                advisory: false,
                queue_wait_ms: 0,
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
        provenance_bundle_cas_hash: None,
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
                    "author_association": "OWNER",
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
        engine.clone(),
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
                    "author_association": "OWNER",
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
                    // Return 404 on overall Check Run (900) -> forces complete_check_run_inner fallback POST
                    // Fail PATCH with 500 on alpha Check Run (901) -> must NOT duplicate or suppress fallback Commit Status!
                    if id == 900 {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(serde_json::json!({ "message": "check run not found" })),
                        );
                    }
                    if id == 901 && v["status"] == "completed" {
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
    .with_per_step_checks(true)
    .with_check_run_retry_base_ms(1);

    let _ = poller.poll_repo("acme/fallback").await;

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

    let app =
        Router::new()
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
                            "head": { "sha": sha, "ref": "pr-sticky", "repo": { "full_name": "acme/sticky" } },
                            "base": { "sha": base, "ref": "main", "repo": { "full_name": "acme/sticky" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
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
        engine.clone(),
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
            blast_radius_contributors: vec![],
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
            output_digests: vec![],
            advisory: false,
            queue_wait_ms: 0,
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
        provenance_bundle_cas_hash: None,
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
            output_digests: vec![],
            advisory: false,
            queue_wait_ms: 0,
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
                    "author_association": "OWNER",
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
    // Per-step Check Run (`Sumex CI / sarif-scan`) carries the normalized inline annotations,
    // while the overall Check Run (`Sumex CI (Checks API)`) omits duplicates once posted.
    let step_check = patches
        .iter()
        .rfind(|(_, v)| v["name"] == "Sumex CI / sarif-scan")
        .map(|(_, v)| v)
        .expect("missing completed check run Sumex CI / sarif-scan");
    assert_eq!(step_check["status"], "completed");
    assert_eq!(step_check["conclusion"], "success");
    let anns = step_check["output"]["annotations"]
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

    let overall_check = patches
        .iter()
        .rfind(|(_, v)| v["name"] == "Sumex CI (Checks API)")
        .map(|(_, v)| v)
        .expect("missing completed check run Sumex CI (Checks API)");
    assert_eq!(overall_check["status"], "completed");
    assert_eq!(overall_check["conclusion"], "success");
    assert!(
        overall_check["output"].get("annotations").is_none(),
        "parent check run should omit duplicate annotations already posted on per-step check run: {:?}",
        overall_check["output"]
    );

    let comments = st.comments.lock().await;
    assert_eq!(comments.len(), 1);
    let body = comments[0]["body"].as_str().unwrap();
    assert!(body.contains("packages/sec/src/auth.rs"));
    assert!(body.contains("Non-constant-time token check"));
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
                        "author_association": "OWNER",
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
            blast_radius_contributors: vec![],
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
                output_digests: vec![],
                advisory: false,
                queue_wait_ms: 0,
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
                output_digests: vec![],
                advisory: false,
                queue_wait_ms: 0,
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
        provenance_bundle_cas_hash: None,
    };
    let md = poller
        .build_ref_evidence_markdown(&advisory_res, "PR #5")
        .await;
    assert_eq!(
        md.matches("#### 🛡️ AppSec & SARIF Summary").count(),
        1,
        "missing AppSec & SARIF Summary section in:\n{md}"
    );
    assert_eq!(
        md.matches("SEC-001").count(),
        1,
        "security finding must not be duplicated in:\n{md}"
    );
    assert_eq!(
        md.matches("#### ⚠️ Findings (Non-Blocking)").count(),
        0,
        "security/sarif finding must not repeat under Findings (Non-Blocking) in:\n{md}"
    );
    assert!(md.contains("#### 🚨 Root Cause"));

    let mut mixed_advisory = advisory_res.clone();
    mixed_advisory.diagnostics[0]
        .diagnostics
        .push(DistilledDiagnostic {
            id: "l1".into(),
            severity: "warning".into(),
            category: "lint".into(),
            code: Some("LINT-001".into()),
            file: Some("src/lib.rs".into()),
            line: Some(7),
            column: Some(1),
            end_line: Some(7),
            symbol_signature: None,
            ast_context: None,
            message: "lint warning".into(),
            clean_stack_trace: vec![],
            hint: None,
        });
    let md_mixed = poller
        .build_ref_evidence_markdown(&mixed_advisory, "PR #5")
        .await;
    assert_eq!(
        md_mixed.matches("#### ⚠️ Findings (Non-Blocking)").count(),
        1,
        "expected non-security advisory finding section in:\n{md_mixed}"
    );
    assert!(md_mixed.contains("LINT-001"), "{md_mixed}");
    assert_eq!(
        md_mixed.matches("#### 🛡️ AppSec & SARIF Summary").count(),
        1,
        "{md_mixed}"
    );
    assert_eq!(md_mixed.matches("SEC-001").count(), 1, "{md_mixed}");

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
        advisory: false,
        queue_wait_ms: 0,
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
                                "body": "<!-- sumex-ci-evidence -->\nold",
                                "user": { "login": "sumex-bot" }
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
            "/user",
            get(|| async { axum::Json(serde_json::json!({ "login": "sumex-bot" })) }),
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
            token: Some("pat_demo".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: "http://127.0.0.1:0".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: Some(state_path.clone()),
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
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

#[test]
fn issue_231_extract_and_order_in_flight_check_runs() {
    let mut map = HashMap::new();
    let payload = serde_json::json!({
        "check_runs": [
            { "id": 101, "name": "Sumex CI (Checks API)", "status": "in_progress", "app": { "id": 42 }, "html_url": "https://example.test/101" },
            { "id": 202, "name": "Sumex CI (Checks API)", "status": "queued", "app": { "id": 42 } },
            { "id": 202, "name": "Sumex CI (Checks API)", "status": "queued", "app": { "id": 42 } },
            { "id": 303, "name": "Sumex CI (Checks API)", "status": "completed", "app": { "id": 42 } },
            { "id": 404, "name": "Sumex CI (Checks API)", "status": "in_progress", "app": { "id": 9999 } },
            { "id": 505, "name": "Sumex CI / lint", "status": "queued" },
            { "id": 606, "name": "   ", "status": "queued" }
        ]
    });
    extract_in_flight_check_runs(&payload, Some(42), &mut map);
    order_existing_check_runs(&mut map);

    let top = map.get("Sumex CI (Checks API)").expect("top bucket");
    assert_eq!(
        top.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![202, 101],
        "expected descending deduped in-flight runs matching app_id=42"
    );
    let lint = map.get("Sumex CI / lint").expect("lint bucket");
    assert_eq!(lint.iter().map(|e| e.id).collect::<Vec<_>>(), vec![505]);
    assert!(!map.contains_key(""));
    assert!(!map.contains_key("   "));
}

#[tokio::test]
async fn issue_231_reuses_in_flight_check_runs_and_cancels_duplicates_and_orphans() {
    use axum::Router;
    use axum::extract::{Path as AxPath, Query};
    use axum::response::Response;
    use axum::routing::{get, patch, post};
    use std::sync::atomic::{AtomicU64, Ordering};

    let sha = "abcdef0123456789abcdef0123456789abcdef01";
    let posts = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let patches = Arc::new(tokio::sync::Mutex::new(
        Vec::<(u64, serde_json::Value)>::new(),
    ));
    let next_post_id = Arc::new(AtomicU64::new(900));
    let get_mode = Arc::new(std::sync::atomic::AtomicUsize::new(0)); // 0=2-page, 1=404
    let get_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let patch_mode = Arc::new(std::sync::atomic::AtomicU16::new(200));
    let base_url_slot = Arc::new(std::sync::Mutex::new(String::new()));

    let gm = get_mode.clone();
    let gc = get_calls.clone();
    let bus = base_url_slot.clone();
    let p_vec = posts.clone();
    let npid = next_post_id.clone();
    let pt_vec = patches.clone();
    let pm = patch_mode.clone();

    let app = Router::new()
        .route(
            "/repos/acme/app/commits/{sha}/check-runs",
            get(move |Query(q): Query<HashMap<String, String>>| {
                let gm = gm.clone();
                let gc = gc.clone();
                let bus = bus.clone();
                async move {
                    gc.fetch_add(1, Ordering::SeqCst);
                    if gm.load(Ordering::SeqCst) == 1 {
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(axum::body::Body::from("{}"))
                            .unwrap();
                    }
                    let base = bus.lock().unwrap().clone();
                    let page = q.get("page").map(String::as_str).unwrap_or("1");
                    if page == "1" {
                        let next = format!(
                            "<{base}/repos/acme/app/commits/{sha}/check-runs?per_page=100&filter=all&page=2>; rel=\"next\""
                        );
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("link", next)
                            .body(axum::body::Body::from(
                                serde_json::json!({
                                    "check_runs": [
                                        { "id": 101, "name": "Sumex CI (Checks API)", "status": "in_progress" },
                                        { "id": 202, "name": "Sumex CI (Checks API)", "status": "in_progress" },
                                        { "id": 50, "name": "Sumex CI / lint", "status": "completed" }
                                    ]
                                })
                                .to_string(),
                            ))
                            .unwrap()
                    } else {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(axum::body::Body::from(
                                serde_json::json!({
                                    "check_runs": [
                                        { "id": 301, "name": "Sumex CI / lint", "status": "queued" },
                                        { "id": 402, "name": "Sumex CI / lint", "status": "queued", "html_url": "https://gh.test/402" },
                                        { "id": 501, "name": "Sumex CI / stale-step", "status": "queued" },
                                        { "id": 701, "name": "Other CI / build", "status": "in_progress" }
                                    ]
                                })
                                .to_string(),
                            ))
                            .unwrap()
                    }
                }
            }),
        )
        .route(
            "/repos/acme/app/check-runs",
            post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let p_vec = p_vec.clone();
                let npid = npid.clone();
                async move {
                    let id = npid.fetch_add(1, Ordering::SeqCst);
                    p_vec.lock().await.push(v);
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/app/check-runs/{id}",
            patch(move |AxPath(id): AxPath<u64>, axum::Json(v): axum::Json<serde_json::Value>| {
                let pt_vec = pt_vec.clone();
                let pm = pm.clone();
                async move {
                    let code = pm.load(Ordering::SeqCst);
                    if code != 200 {
                        let status = StatusCode::from_u16(code)
                            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                        return (
                            status,
                            axum::Json(serde_json::json!({ "message": "err" })),
                        );
                    }
                    pt_vec.lock().await.push((id, v));
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") })),
                    )
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let api_base = format!("http://{addr}");
    *base_url_slot.lock().unwrap() = api_base.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(crate::engine::SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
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
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    )
    .with_per_step_checks(true)
    .with_check_run_retry_base_ms(1);

    // 1. start_check_run reuses 202 and cancels duplicate 101 without POST.
    let started_id = poller
        .start_check_run("acme/app", "Sumex CI (Checks API)", sha, "Running", "desc")
        .await;
    assert_eq!(started_id, Some(202));
    assert!(posts.lock().await.is_empty(), "expected zero POSTs");

    // 2. execute_with_live_step_checks reuses 402, cancels duplicate 301 & orphan 501, ignores 50 & 701.
    let pipeline_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "idemp",
  steps: [step("lint", { cache_policy: "disabled", command: ["true"] })]
});"#;
    let sub = crate::engine::PatchSubmission {
        repo_id: "mem".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: sumex_policy::AuditActor {
            kind: "HUMAN".into(),
            identity: "dev".into(),
            model_name: None,
            model_version: None,
            session_id: Some("s".into()),
            origin_ref: None,
        },
        speculative_queue: false,
        target_steps: vec![],
        stages: vec![],
        preapplied_diff: false,
    };
    let opts = crate::engine::TrustedExecutionOptions {
        trusted_pipeline_ts: Some(pipeline_ts.into()),
        ..crate::engine::TrustedExecutionOptions::default()
    };
    let (_res, step_checks_outcome) = poller
        .execute_with_live_step_checks("acme/app", sha, "Sumex CI", dir.path(), sub, opts)
        .await;
    assert!(step_checks_outcome.unresolved_checks.is_empty());
    assert_eq!(
        step_checks_outcome
            .step_urls
            .get("lint")
            .map(String::as_str),
        Some("https://gh.test/402")
    );
    assert!(
        posts.lock().await.is_empty(),
        "expected zero POSTs on reuse"
    );

    let recorded_patches = patches.lock().await.clone();
    let patched_ids: Vec<u64> = recorded_patches.iter().map(|(id, _)| *id).collect();
    assert!(
        !patched_ids.contains(&50),
        "completed run must not be patched"
    );
    assert!(
        !patched_ids.contains(&701),
        "unrelated CI run must not be patched"
    );

    let has_patch = |target: u64, status: &str, conc: Option<&str>| {
        recorded_patches.iter().any(|(id, v)| {
            *id == target
                && v.get("status").and_then(|s| s.as_str()) == Some(status)
                && v.get("conclusion").and_then(|s| s.as_str()) == conc
        })
    };
    assert!(has_patch(101, "completed", Some("cancelled")));
    assert!(has_patch(202, "in_progress", None));
    assert!(has_patch(301, "completed", Some("cancelled")));
    assert!(has_patch(501, "completed", Some("cancelled")));
    assert!(has_patch(402, "queued", None));
    assert!(has_patch(402, "completed", Some("success")));

    // 3. Fallback to POST when GET returns 404.
    get_mode.store(1, Ordering::SeqCst);
    let fallback_id = poller
        .start_check_run("acme/app", "Sumex CI (Checks API)", sha, "Running", "desc")
        .await;
    assert_eq!(fallback_id, Some(900));

    // 4. OPS-C1: reuse existing check id on PATCH 500 (no duplicate POST); fall back to POST on PATCH 404.
    get_mode.store(0, Ordering::SeqCst);
    patch_mode.store(500, Ordering::SeqCst);
    let reused_id = poller
        .start_check_run("acme/app", "Sumex CI (Checks API)", sha, "Running", "desc")
        .await;
    assert_eq!(reused_id, Some(202));
    assert_eq!(posts.lock().await.len(), 1);

    patch_mode.store(404, Ordering::SeqCst);
    let fallback_id2 = poller
        .start_check_run("acme/app", "Sumex CI (Checks API)", sha, "Running", "desc")
        .await;
    assert_eq!(fallback_id2, Some(901));
    assert_eq!(posts.lock().await.len(), 2);

    // 5. Early-exit guards must skip GET requests altogether.
    let calls_before = get_calls.load(Ordering::SeqCst);
    assert!(
        poller
            .list_in_flight_check_runs("../bad", sha)
            .await
            .is_empty()
    );
    assert!(
        poller
            .list_in_flight_check_runs("acme/app", "--bad")
            .await
            .is_empty()
    );
    *poller.rate_limit_until_ms.write().await = unix_now_ms() + 60_000;
    assert!(
        poller
            .list_in_flight_check_runs("acme/app", sha)
            .await
            .is_empty()
    );
    *poller.rate_limit_until_ms.write().await = 0;
    let dry_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/app".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: poller.config.api_base_url.clone(),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        poller.engine.clone(),
    );
    assert!(
        dry_poller
            .list_in_flight_check_runs("acme/app", sha)
            .await
            .is_empty()
    );
    assert_eq!(get_calls.load(Ordering::SeqCst), calls_before);

    srv.abort();
}

#[tokio::test]
async fn issue_70_github_poller_publishes_review_synthesis_in_checks_and_comment() {
    // Unit assertions for git_mirror semantic AST diff helpers.
    assert!(git_mirror::is_safe_git_rel_path("src/lib.rs"));
    assert!(!git_mirror::is_safe_git_rel_path(""));
    assert!(!git_mirror::is_safe_git_rel_path("/abs.rs"));
    assert!(!git_mirror::is_safe_git_rel_path("-flag.rs"));
    assert!(!git_mirror::is_safe_git_rel_path("src\\win.rs"));
    assert!(!git_mirror::is_safe_git_rel_path("src/../evil.rs"));
    assert!(!git_mirror::is_safe_git_rel_path("a\0b.rs"));

    let ns = b"A\0src/new.rs\0D\0src/old.rs\0M\0src/lib.rs\0R100\0src/a.rs\0src/b.rs\0T\0src/t.rs\0X\0skip\0";
    let pairs = git_mirror::parse_name_status_z(ns);
    assert_eq!(
        pairs,
        vec![
            (None, Some("src/new.rs".into())),
            (Some("src/old.rs".into()), None),
            (Some("src/lib.rs".into()), Some("src/lib.rs".into())),
            (Some("src/a.rs".into()), Some("src/b.rs".into())),
            (Some("src/t.rs".into()), Some("src/t.rs".into())),
        ]
    );

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/review-pr");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();

    let dyn_secret = format!("ghp_{}", "q".repeat(36));
    std::fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn stable() -> u32 { 1 }\npub fn legacy() {}\npub fn changed(x: u32) -> u32 { x }\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("src/internal.rs"),
        "pub fn keep(x: u32) -> u32 { x + 1 }\n",
    )
    .unwrap();
    let sarif_out = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "uirapia" } },
            "results": [{
                "ruleId": "SEC-SSVC-1",
                "level": "error",
                "message": { "text": format!("Finding leaking {dyn_secret}") },
                "properties": { "ssvc": "ACT", "kev": true },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "src/lib.rs" },
                        "region": { "startLine": 1 }
                    }
                }]
            }]
        }]
    })
    .to_string();
    std::fs::write(repo_dir.join("findings.sarif"), &sarif_out).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step, evalStep } from "@sumex/sdk";
export default definePipeline({
  name: "review-synthesis-ci",
  steps: [
    step("sarif-scan", {
      distiller: "sarif",
      command: ["cat", "findings.sarif"]
    })
  ],
  evals: [
    evalStep("code-quality", {
      rubric: "Check API clarity",
      depends_on: ["sarif-scan"],
      blocking: false
    })
  ]
});"#,
    )
    .unwrap();

    let git_run = |args: &[&str]| {
        assert!(
            hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success(),
            "git {:?} failed",
            args
        );
    };
    git_run(&["init", "-q", "-b", "main"]);
    git_run(&["config", "user.email", "ci@sumex.dev"]);
    git_run(&["config", "user.name", "Sumex"]);
    git_run(&["add", "."]);
    git_run(&["commit", "-q", "-m", "base"]);
    let base_sha = String::from_utf8_lossy(
        &hermetic_git()
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    // Feature branch commit modifying public API and internal-only file.
    git_run(&["checkout", "-q", "-b", "feat/review"]);
    std::fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn stable() -> u32 { 1 }\npub fn added() -> bool { true }\npub fn changed(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("src/internal.rs"),
        "pub fn keep(x: u32) -> u32 { x.saturating_add(1) }\n",
    )
    .unwrap();
    git_run(&["add", "."]);
    git_run(&["commit", "-q", "-m", "head"]);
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
    struct ReviewMockState {
        base_sha: String,
        head_sha: String,
        created: Arc<Mutex<Vec<(u64, Value)>>>,
        patches: Arc<Mutex<Vec<(u64, Value)>>>,
        comments: Arc<Mutex<Vec<Value>>>,
    }
    let st = ReviewMockState {
        base_sha,
        head_sha,
        created: Arc::new(Mutex::new(vec![])),
        patches: Arc::new(Mutex::new(vec![])),
        comments: Arc::new(Mutex::new(vec![])),
    };
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|| async {
                Json(serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": "{\"passed\":true,\"score\":0.92,\"reasoning\":\"API change looks clear\"}"
                        }
                    }]
                }))
            }),
        )
        .route(
            "/repos/acme/review-pr/pulls",
            get(|State(s): State<ReviewMockState>| async move {
                Json(serde_json::json!([{
                    "number": 42,
                    "title": "Review synthesis PR",
                    "base": { "sha": s.base_sha, "ref": "main" },
                    "head": { "sha": s.head_sha, "ref": "feat/review", "repo": { "full_name": "acme/review-pr" } },
                    "user": { "login": "fike" }
                }]))
            }),
        )
        .route(
            "/repos/acme/review-pr",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/review-pr/branches/main",
            get(|State(s): State<ReviewMockState>| async move {
                Json(serde_json::json!({ "name": "main", "commit": { "sha": s.base_sha } }))
            }),
        )
        .route(
            "/repos/acme/review-pr/tags",
            get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/review-pr/check-runs",
            post(
                |State(s): State<ReviewMockState>, Json(v): Json<Value>| async move {
                    let mut created = s.created.lock().await;
                    let id = (created.len() as u64) + 3001;
                    created.push((id, v));
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://github.com/acme/review-pr/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/review-pr/check-runs/{id}",
            patch(
                |State(s): State<ReviewMockState>,
                 axum::extract::Path(id): axum::extract::Path<u64>,
                 Json(v): Json<Value>| async move {
                    s.patches.lock().await.push((id, v));
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://github.com/acme/review-pr/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/review-pr/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/review-pr/issues/{pr}/comments",
            get(|| async { Json(serde_json::json!([])) }).post(
                |State(s): State<ReviewMockState>, Json(v): Json<Value>| async move {
                    s.comments.lock().await.push(v);
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 42,
                            "html_url": "https://github.com/acme/review-pr/pull/42#issuecomment-42"
                        })),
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

    let mut vault = SecretVault::new();
    vault.insert("GH_TEST_SECRET", &dyn_secret);
    let eval_client = sumex_distill::EvalClient::try_with_timeout(
        sumex_distill::EvalConfig {
            base_url: format!("http://{addr}/v1"),
            model: "judge-test".into(),
            api_key: None,
            allowed_models: vec![],
        },
        Duration::from_secs(10),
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
        Some(eval_client),
        vault,
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/review-pr".into()],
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
    .with_per_step_checks(false);

    poller.poll_repo("acme/review-pr").await.unwrap();

    let comments = st.comments.lock().await;
    assert_eq!(comments.len(), 1);
    let body = comments[0]["body"].as_str().unwrap();
    assert!(body.contains("Blast Radius: `"), "{body}");
    assert!(body.contains("#### 🔍 Semantic AST Diff"), "{body}");
    assert!(
        body.contains("`+1` added · `~1` modified · `-1` removed/breaking · `1` internal-only"),
        "{body}"
    );
    assert!(body.contains("pub fn added() -> bool"), "{body}");
    assert!(body.contains("pub fn changed(x: u32) -> u32"), "{body}");
    assert!(body.contains("#### 🧪 LLM-as-a-Judge Evals"), "{body}");
    assert!(body.contains("API change looks clear"), "{body}");
    assert!(body.contains("#### 🛡️ AppSec & SARIF Summary"), "{body}");
    assert!(body.contains("`ACT`: 1"), "{body}");
    assert!(body.contains("`KEV`: 1"), "{body}");
    assert!(body.contains("[REDACTED_BY_SUMEX]"), "{body}");
    assert!(!body.contains(&dyn_secret), "{body}");

    let patches = st.patches.lock().await;
    let ci_check = patches
        .iter()
        .rfind(|(_, v)| v["name"] == "Sumex CI (Checks API)")
        .map(|(_, v)| v)
        .expect("missing Sumex CI check");
    assert!(
        ci_check["output"]["summary"]
            .as_str()
            .unwrap()
            .contains("Blast Radius ")
    );
    assert!(
        ci_check["output"]["text"]
            .as_str()
            .unwrap()
            .contains("#### 🔍 Semantic AST Diff")
    );

    let created = st.created.lock().await;
    let policy_check = created
        .iter()
        .rfind(|(_, v)| v["name"] == "Sumex Policy")
        .map(|(_, v)| v)
        .expect("missing Sumex Policy check");
    let policy_summary = policy_check["output"]["summary"].as_str().unwrap();
    let policy_text = policy_check["output"]["text"].as_str().unwrap();
    assert!(policy_summary.contains("Blast Radius "), "{policy_summary}");
    assert!(
        policy_text.contains("**Semantic AST Diff:** `+1` added"),
        "{policy_text}"
    );
    assert!(
        policy_text.contains("**Eval Verdicts:** `1/1` passed"),
        "{policy_text}"
    );
    assert!(
        policy_text.contains("**AppSec & SARIF:** `1` finding(s)"),
        "{policy_text}"
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wave_c2_parallel_check_runs_bounded_concurrency_per_step_order_and_log_cache() {
    use axum::extract::{Path as AxumPath, State};
    use axum::routing::{get, patch};
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use tokio::sync::Mutex;

    const {
        assert!(checks::MAX_CONCURRENT_CHECK_RUN_UPDATES == 6);
    }

    #[derive(Clone, Default)]
    struct MockState {
        next_id: Arc<AtomicU64>,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        id_to_name: Arc<Mutex<HashMap<u64, String>>>,
        transitions: Arc<Mutex<HashMap<String, Vec<String>>>>,
    }

    impl MockState {
        fn enter(&self) -> usize {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
            cur
        }
        fn exit(&self) {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let state = MockState::default();
    let app = Router::new()
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(|| async { Json(serde_json::json!({ "check_runs": [] })) }),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs",
            axum::routing::post(
                |State(st): State<MockState>, Json(body): Json<serde_json::Value>| async move {
                    st.enter();
                    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                    let id = st.next_id.fetch_add(1, Ordering::SeqCst) + 1;
                    let name = body
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let status = body
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    st.id_to_name.lock().await.insert(id, name.clone());
                    st.transitions
                        .lock()
                        .await
                        .entry(name)
                        .or_default()
                        .push(status);
                    st.exit();
                    (
                        axum::http::StatusCode::CREATED,
                        Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs/{id}",
            patch(
                |State(st): State<MockState>,
                 AxumPath((_o, _r, id)): AxumPath<(String, String, u64)>,
                 Json(body): Json<serde_json::Value>| async move {
                    st.enter();
                    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                    let status = body
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let name = st
                        .id_to_name
                        .lock()
                        .await
                        .get(&id)
                        .cloned()
                        .unwrap_or_default();
                    st.transitions
                        .lock()
                        .await
                        .entry(name)
                        .or_default()
                        .push(status);
                    st.exit();
                    Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") }))
                },
            ),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    let steps_js: Vec<String> = (1..=8)
        .map(|i| {
            format!(
                "step(\"s{i}\", {{ cache_policy: \"disabled\", command: [\"echo\", \"log-{i}\"] }})"
            )
        })
        .collect();
    let pipeline_ts = format!(
        "import {{ definePipeline, step }} from \"@sumex/sdk\";\nexport default definePipeline({{ name: \"par8\", steps: [{}] }});\n",
        steps_js.join(", ")
    );
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), &pipeline_ts).unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo_dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(out.status.success(), "{:?}", args);
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "ci@sumex.dev"]);
    git(&["config", "user.name", "Sumex"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    let cas = sumex_core::CasStore::open(dir.path().join("data"))
        .await
        .unwrap();
    let audit = sumex_policy::AuditLog::open(dir.path().join("audit.log")).unwrap();
    let engine = Arc::new(crate::engine::SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        Some(dir.path().to_path_buf()),
        None,
        audit,
        None,
        sumex_policy::SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/app".into()],
            token: Some(format!("ghp_{}", "t".repeat(36))),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: format!("http://{addr}"),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    )
    .with_per_step_checks(true)
    .with_check_run_retry_base_ms(1);

    let sha = "a".repeat(40);
    let sub = crate::engine::PatchSubmission {
        repo_id: "repo".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: sumex_policy::AuditActor {
            kind: "HUMAN".into(),
            identity: "dev".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        },
        speculative_queue: false,
        target_steps: vec![],
        stages: vec![],
        preapplied_diff: false,
    };
    let (run_res, outcome) = poller
        .execute_with_live_step_checks(
            "acme/app",
            &sha,
            "Sumex CI",
            &repo_dir,
            sub,
            crate::engine::TrustedExecutionOptions {
                trusted_pipeline_ts: Some(pipeline_ts),
                ..Default::default()
            },
        )
        .await;
    let res = run_res.unwrap();
    assert_eq!(res.state, "PASSED");
    assert_eq!(res.steps.len(), 8);
    assert!(outcome.unresolved_checks.is_empty());
    assert_eq!(outcome.step_urls.len(), 8);

    let peak = state.max_in_flight.load(Ordering::SeqCst);
    assert!(
        (2..=checks::MAX_CONCURRENT_CHECK_RUN_UPDATES).contains(&peak),
        "expected bounded parallelism 2..=6, got {peak}"
    );

    let transitions = state.transitions.lock().await;
    for i in 1..=8 {
        let name = format!("Sumex CI / s{i}");
        let seq = transitions
            .get(&name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(
            seq.first().map(String::as_str),
            Some("queued"),
            "{name}: {seq:?}"
        );
        assert_eq!(
            seq.last().map(String::as_str),
            Some("completed"),
            "{name}: {seq:?}"
        );
        assert!(
            seq.iter().any(|s| s == "in_progress"),
            "missing in_progress for {name}: {seq:?}"
        );
        let last_in_prog = seq.iter().rposition(|s| s == "in_progress").unwrap();
        let first_done = seq.iter().position(|s| s == "completed").unwrap();
        assert!(last_in_prog < first_done, "{name}: {seq:?}");
    }

    // Verify CAS log cache helper, per-step ready helper, release-stage probe, and log reuse.
    assert!(checks::should_mark_step_ready(true, false));
    assert!(!checks::should_mark_step_ready(true, true));
    assert!(!checks::should_mark_step_ready(false, false));
    assert!(!checks::should_mark_step_ready(false, true));
    let dsl_sem = tokio::sync::Semaphore::new(2);
    assert!(!git_mirror::repo_commit_has_release_stage(&repo_dir, "HEAD", &dsl_sem).await);
    assert_eq!(checks::cache_entry_for_cas_log("", "log"), None);
    assert_eq!(
        checks::cache_entry_for_cas_log("sha256:abc", "log"),
        Some(("sha256:abc".to_string(), "log".to_string()))
    );
    assert_eq!(outcome.step_logs.len(), 8, "{:?}", outcome.step_logs.keys());
    let first_hash = res.steps[0].raw_log_cas_hash.clone();
    let mut override_cache = outcome.step_logs.clone();
    override_cache.insert(first_hash, "CACHED_SENTINEL_LOG".to_string());
    let md = poller
        .build_evidence_markdown_with_review_logs_and_urls(
            &res,
            7,
            None,
            &override_cache,
            &HashMap::new(),
        )
        .await;
    assert!(md.contains("CACHED_SENTINEL_LOG"), "{md}");
    srv.abort();
}

#[tokio::test]
async fn wave_b1_bug_c1_progressive_markdown_compaction_and_commit_status_clamp() {
    use axum::routing::post;
    use axum::{Json, Router, extract::State};
    use tokio::sync::Mutex;

    // 1. 35-step pipeline (34 PASSED + 1 FAILED, ~122 KiB logs) + 10 history rows:
    //    preserves ALL 10 history rows AND FAILED step's <details> log block!
    let make_head = |all_failed: bool| -> String {
        let mut md = String::new();
        md.push_str(sticky_comment::STICKY_EVIDENCE_MARKER);
        md.push('\n');
        md.push_str(&sticky_comment::encode_sticky_head_tag(
            &sticky_comment::StickyRunEntry {
                commit_sha: "abc123def456".into(),
                state: "FAILED".into(),
                policy: "Allow".into(),
                summary: "step failed".into(),
                duration: "1200 ms".into(),
                run_id: "run_35_head".into(),
            },
        ));
        md.push_str("\n### ❌ Sumex CI — PR #42 (`FAILED`)\n\n#### 🚨 Root Cause\n- **`step-0`** (`FAILED`)\n\n#### Log Evidence (extracted from SHA-256 CAS)\n");
        let big = "L".repeat(3_500);
        for i in 0..35 {
            let state = if all_failed || i == 0 {
                "FAILED"
            } else {
                "PASSED"
            };
            md.push_str(&format!(
                "\n<details>\n<summary><strong>step-{i}</strong> — {state} (10 ms, cache: NONE)</summary>\n\n```text\nlog-{i}-{big}\n```\n\n</details>\n"
            ));
        }
        md
    };
    let hist_entries: Vec<sticky_comment::StickyRunEntry> = (1..=10)
        .rev()
        .map(|i| sticky_comment::StickyRunEntry {
            commit_sha: format!("hsha{i:08}"),
            state: "PASSED".into(),
            policy: "Allow".into(),
            summary: format!("run {i}"),
            duration: "50 ms".into(),
            run_id: format!("hist_{i:02}"),
        })
        .collect();
    let existing = format!(
        "{}\n{}\n\n{}\n",
        sticky_comment::STICKY_EVIDENCE_MARKER,
        sticky_comment::encode_sticky_head_tag(&hist_entries[0]),
        sticky_comment::render_sticky_history_block(&hist_entries[1..]),
    );

    let compacted_partial =
        sticky_comment::compose_sticky_pr_comment(Some(&existing), &make_head(false));
    assert!(compacted_partial.len() <= 65_536);
    assert!(compacted_partial.contains("Omitted logs for 34 passed step(s)"));
    assert!(compacted_partial.contains("log-0-"));
    assert!(!compacted_partial.contains("log-1-"));
    assert_eq!(
        sticky_comment::parse_sticky_history(&compacted_partial).len(),
        10,
        "all 10 history rows must survive 35-step partial failure"
    );
    assert_eq!(
        sticky_comment::count_unclosed_markdown(&compacted_partial),
        (None, 0)
    );

    // 2. All 35 steps FAILED + 10 history rows -> Stage 2 omits all Log Evidence, keeps Root Cause + history.
    let compacted_all_fail =
        sticky_comment::compose_sticky_pr_comment(Some(&existing), &make_head(true));
    assert!(compacted_all_fail.len() <= 65_536);
    assert!(compacted_all_fail.contains("#### 🚨 Root Cause"));
    assert!(compacted_all_fail.contains("Omitted to fit GitHub's character limit"));
    assert_eq!(
        sticky_comment::parse_sticky_history(&compacted_all_fail).len(),
        10,
        "all 10 history rows must survive 35-step all-failed run"
    );
    assert_eq!(
        sticky_comment::count_unclosed_markdown(&compacted_all_fail),
        (None, 0)
    );

    // 3. safe_truncate_markdown & clamp_check_run_output balance <details> and backtick fences.
    let huge_open = format!(
        "<details open>\n<summary>Console</summary>\n\n````console\n{}\n````\n\n</details>\n",
        "line of output\n".repeat(5_500)
    );
    let safe_trunc = sticky_comment::safe_truncate_markdown(&huge_open, 1_000);
    assert!(safe_trunc.len() <= 1_000);
    assert_eq!(
        sticky_comment::count_unclosed_markdown(&safe_trunc),
        (None, 0)
    );
    assert!(safe_trunc.contains("````"));
    assert!(safe_trunc.contains("</details>"));
    assert_eq!(
        sticky_comment::safe_truncate_markdown("short", 100),
        "short"
    );
    assert!(sticky_comment::safe_truncate_markdown(&"a".repeat(120), 40).len() <= 40);
    assert_eq!(
        sticky_comment::count_unclosed_markdown("````text\n<details>\n```\n````\n"),
        (None, 0)
    );
    assert_eq!(
        sticky_comment::count_unclosed_markdown("```text\n```not-a-close\n"),
        (Some(3), 0)
    );
    assert_eq!(
        sticky_comment::count_unclosed_markdown("<details>\n```text\n</details>\n```\n"),
        (None, 1)
    );
    let trunc_95 = sticky_comment::safe_truncate_markdown(&"a".repeat(200), 95);
    assert!(trunc_95.ends_with("..."));
    assert!(!trunc_95.contains("_…truncated"));
    let trunc_96 = sticky_comment::safe_truncate_markdown(&"a".repeat(200), 96);
    assert!(trunc_96.len() <= 96);
    assert!(trunc_96.contains("_…truncated"));
    let snap_near = format!("{}\n{}", "a".repeat(120), "b".repeat(120));
    let snapped_near = sticky_comment::safe_truncate_markdown(&snap_near, 190);
    assert!(!snapped_near.contains("bb"), "{snapped_near}");
    let snap_far = format!("{}\n{}", "a".repeat(100), "b".repeat(600));
    let snapped_far = sticky_comment::safe_truncate_markdown(&snap_far, 560);
    assert!(snapped_far.contains("bb"), "{snapped_far}");
    let deep_details = format!("{}{}", "<details>\n".repeat(15), "x".repeat(500));
    let shrunk = sticky_comment::safe_truncate_markdown(&deep_details, 300);
    assert!(shrunk.len() <= 300);
    assert_eq!(sticky_comment::count_unclosed_markdown(&shrunk), (None, 0));
    assert!(shrunk.contains("</details>"));
    assert!(shrunk.contains("_…truncated"));
    let mixed_doc = "### Header\n\n#### Log Evidence (extracted from SHA-256 CAS)\n\n<details>\n<summary><strong>p1</strong> — PASSED (1 ms, cache: NONE)</summary>\n\n```text\nPPPPPPPPPP\n```\n\n</details>\n\n<details>\n<summary><strong>f1</strong> — FAILED (1 ms, cache: NONE)</summary>\n\n```text\nFFFFFFFF\n```\n\n</details>\n";
    let c1_len = sticky_comment::compact_passed_log_evidence(mixed_doc)
        .unwrap()
        .len();
    let exact_c1 = sticky_comment::compact_markdown_for_limit(mixed_doc, c1_len);
    assert!(exact_c1.contains("FFFFFFFF"));
    assert!(exact_c1.contains("Omitted logs for 1 passed step(s)"));
    let under_c1 = sticky_comment::compact_markdown_for_limit(mixed_doc, c1_len - 1);
    assert!(under_c1.contains("Omitted to fit GitHub's character limit"));
    let huge_no_log_head = format!(
        "{}\n{}\n### ❌ Sumex CI — PR #42 (`FAILED`)\n\n<details open>\n\n````text\n{}\n````\n\n</details>\n",
        sticky_comment::STICKY_EVIDENCE_MARKER,
        sticky_comment::encode_sticky_head_tag(&sticky_comment::StickyRunEntry {
            commit_sha: "abc123def456".into(),
            state: "FAILED".into(),
            policy: "Allow".into(),
            summary: "huge".into(),
            duration: "1 ms".into(),
            run_id: "run_huge_nolog".into(),
        }),
        "Z".repeat(70_000),
    );
    let stage3 = sticky_comment::compose_sticky_pr_comment(None, &huge_no_log_head);
    assert!(stage3.len() <= 65_536);
    assert!(stage3.contains("_…truncated"));
    assert_eq!(sticky_comment::count_unclosed_markdown(&stage3), (None, 0));
    assert!(sticky_comment::compact_passed_log_evidence("no log section").is_none());
    assert!(sticky_comment::omit_all_log_evidence("no log section").is_none());
    assert_eq!(
        sticky_comment::compact_markdown_for_limit("tiny", 100),
        "tiny"
    );
    let clamped_out = checks::clamp_check_run_output(serde_json::json!({
        "title": "t".repeat(300),
        "summary": "s".repeat(100),
        "text": huge_open,
    }));
    assert!(clamped_out["title"].as_str().unwrap().len() <= 255);
    let clamped_text = clamped_out["text"].as_str().unwrap();
    assert!(clamped_text.len() <= 65_535);
    assert_eq!(
        sticky_comment::count_unclosed_markdown(clamped_text),
        (None, 0)
    );

    // 4. post_commit_status centrally clamps descriptions > 138 chars before HTTP POST.
    let seen_descs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sd = seen_descs.clone();
    let app =
        Router::new()
            .route(
                "/repos/acme/clamp/statuses/{sha}",
                post(
                    |State(d): State<Arc<Mutex<Vec<String>>>>,
                     Json(v): Json<serde_json::Value>| async move {
                        let desc = v["description"].as_str().unwrap_or("").to_string();
                        assert!(
                            desc.len() <= 138,
                            "description exceeded 138 bytes: {}",
                            desc.len()
                        );
                        d.lock().await.push(desc);
                        (
                            axum::http::StatusCode::CREATED,
                            Json(serde_json::json!({ "id": 1 })),
                        )
                    },
                ),
            )
            .with_state(sd);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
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
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/clamp".into()],
            token: Some("pat_clamp".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    );
    poller
        .post_commit_status(
            "acme/clamp",
            &"a".repeat(40),
            "Sumex CI",
            "pending",
            &format!("Running CI/CD on {}", "very-long-branch-".repeat(12)),
            None,
        )
        .await
        .unwrap();
    let descs = seen_descs.lock().await;
    assert_eq!(descs.len(), 1);
    assert!(descs[0].len() <= 138);
    assert!(descs[0].ends_with("..."));
    srv.abort();
}

#[tokio::test]
async fn wave_d1_github_canonical_labels_contributors_check_dedup_and_sticky_hygiene() {
    use axum::{Json, Router, extract::State, routing::post};
    use std::sync::atomic::{AtomicU64, Ordering};
    use sumex_distill::{
        CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
    };
    use sumex_policy::{PolicyDecision, PolicyEvaluation, RiskLevel};

    #[derive(Clone, Default)]
    struct St {
        created: Arc<Mutex<Vec<serde_json::Value>>>,
        next_id: Arc<AtomicU64>,
    }
    let st = St::default();
    let app = Router::new()
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(|State(st): State<St>, Json(body): Json<serde_json::Value>| async move {
                let id = st.next_id.fetch_add(1, Ordering::SeqCst) + 1;
                st.created.lock().await.push(body);
                Json(serde_json::json!({ "id": id, "html_url": format!("https://github.com/acme/d1/runs/{id}") }))
            }),
        )
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let secret_val = format!("ghp_{}", "z".repeat(36));
    let mut vault = SecretVault::new();
    vault.insert("GH_TOK", &secret_val);
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        vault,
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/d1".into()],
            token: Some("pat_d1".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: dir.path().to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: true,
            dry_run_status: false,
        },
        engine,
    );

    let mk_diag_report = |step_id: &str, file: &str, msg: &str| DistilledDiagnostics {
        schema_version: "1.0".into(),
        run_id: "r-d1".into(),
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
        raw_log_cas_hash: "sha256:d".into(),
        diagnostics: vec![DistilledDiagnostic {
            id: format!("id-{step_id}"),
            severity: "error".into(),
            category: "compiler".into(),
            code: None,
            file: Some(file.into()),
            line: Some(1),
            column: Some(1),
            end_line: Some(1),
            symbol_signature: None,
            ast_context: None,
            message: msg.into(),
            clean_stack_trace: vec![],
            hint: None,
        }],
        truncated_count: 0,
        workdir: None,
    };

    let mut res = crate::engine::RunResult {
        run_id: "r-d1".into(),
        repo_id: "acme/d1".into(),
        base_commit: "abc1234567890".into(),
        virtual_tree_hash: "sha256:vt".into(),
        state: "FAILED".into(),
        patch_to_feedback_ms: 17,
        policy: PolicyEvaluation {
            risk_level: RiskLevel::Medium,
            decision: PolicyDecision::HumanReviewRequired,
            violations: vec![],
            blast_radius_score: 0.55,
            blast_radius_contributors: vec![format!("deploy/{secret_val}|`a<b`")],
        },
        steps: vec![],
        diagnostics: vec![
            mk_diag_report("s1", "src/one.rs", "err1"),
            mk_diag_report("s2", "src/two.rs", "err2"),
        ],
        eval_verdicts: vec![],
        provenance_cas_hash: "sha256:prov1234567890".into(),
        provenance_bundle_cas_hash: Some("sha256:bundle99".into()),
    };

    // 1. Canonical status & check verdict helpers.
    let mut ok_res = res.clone();
    ok_res.state = "PASSED".into();
    ok_res.policy.decision = PolicyDecision::AutoMerge;
    ok_res.policy.risk_level = RiskLevel::Low;
    ok_res.policy.blast_radius_contributors.clear();
    let (_, ci_status) = checks::commit_status_for_run(&ok_res, "PASSED");
    assert!(ci_status.contains("(AUTO_MERGE)"), "{ci_status}");
    let (_, pol_title, pol_summary) = checks::policy_check_run_verdict(&ok_res);
    assert!(pol_title.contains("AUTO_MERGE (LOW risk)"), "{pol_title}");
    assert!(
        pol_summary.contains("Policy AUTO_MERGE (LOW risk)"),
        "{pol_summary}"
    );
    let (_, pol_status) = checks::policy_commit_status_for_run(&ok_res);
    assert!(pol_status.contains("AUTO_MERGE (LOW risk"), "{pol_status}");
    let mut blk_res = res.clone();
    blk_res.state = "BLOCKED_BY_POLICY".into();
    blk_res.policy.decision = PolicyDecision::Block;
    blk_res.policy.risk_level = RiskLevel::High;
    let (_, blk_title, _) = checks::blocked_policy_verdict(&blk_res);
    assert!(blk_title.contains("BLOCKED (HIGH risk)"), "{blk_title}");
    assert_eq!(checks::human_review_reason(&res), "MEDIUM risk");

    // 2. complete_res_check_run_with_posted_steps omits posted step annotations, keeps others.
    let posted: HashSet<String> = ["s1".to_string()].into_iter().collect();
    poller
        .complete_res_check_run_with_posted_steps(checks::RunCheckCompletion {
            repo: "acme/d1",
            check_name: "Sumex CI (Checks API)",
            sha: "sha1",
            check_run_id: None,
            res: &res,
            evidence_md: "md",
            posted_step_ids: &posted,
        })
        .await
        .unwrap();
    let empty_posted = HashSet::new();
    poller
        .complete_res_check_run_with_posted_steps(checks::RunCheckCompletion {
            repo: "acme/d1",
            check_name: "Sumex CI (All)",
            sha: "sha1",
            check_run_id: None,
            res: &res,
            evidence_md: "md",
            posted_step_ids: &empty_posted,
        })
        .await
        .unwrap();
    // 3. report_policy_check_with_review renders canonical labels + redacted contributors & violations (and omits when empty).
    let mut viol_res = res.clone();
    viol_res.policy.violations = vec![format!("LEAK `{secret_val}`\ninjected")];
    poller
        .report_policy_check_with_review("acme/d1", "sha1", &viol_res, None, None)
        .await;
    poller
        .report_policy_check_with_review("acme/d1", "sha1", &ok_res, None, None)
        .await;

    let created = st.created.lock().await;
    let anns_filtered = created[0]["output"]["annotations"].as_array().unwrap();
    assert_eq!(anns_filtered.len(), 1);
    assert_eq!(anns_filtered[0]["path"], "src/two.rs");
    let anns_all = created[1]["output"]["annotations"].as_array().unwrap();
    assert_eq!(anns_all.len(), 2);
    let pol_text = created[2]["output"]["text"].as_str().unwrap();
    assert!(
        pol_text.contains("**Decision:** `HUMAN_REVIEW_REQUIRED`"),
        "{pol_text}"
    );
    assert!(pol_text.contains("**Risk Level:** `MEDIUM`"), "{pol_text}");
    assert!(
        pol_text.contains("**Blast Radius Contributors:**"),
        "{pol_text}"
    );
    assert!(
        !pol_text.contains(&secret_val),
        "contributor or violation secret leaked: {pol_text}"
    );
    assert!(
        pol_text.contains("- `LEAK [REDACTED_BY_SUMEX] injected`"),
        "violation should be redacted and sanitized: {pol_text}"
    );
    let pol_summary = created[2]["output"]["summary"].as_str().unwrap();
    assert!(
        !pol_summary.contains(&secret_val),
        "policy summary leaked secret: {pol_summary}"
    );
    assert!(
        pol_text.contains("deploy/[REDACTED_BY_SUMEX] a(b"),
        "contributor should be sanitized: {pol_text}"
    );
    let ok_pol_text = created[3]["output"]["text"].as_str().unwrap();
    assert!(
        !ok_pol_text.contains("Blast Radius Contributors"),
        "{ok_pol_text}"
    );

    // 4. Sticky comment empty-steps, bundle hash, contributors, /recheck hint, escaping, safe URLs, history.
    let empty_pr_md = poller
        .build_evidence_markdown_with_review_logs_and_urls(
            &res,
            9,
            None,
            &HashMap::new(),
            &HashMap::new(),
        )
        .await;
    assert!(
        empty_pr_md.contains("| **Cosign Bundle:** `sha256:bundle99`"),
        "{empty_pr_md}"
    );
    assert!(
        empty_pr_md.contains("#### 📐 Blast Radius Contributors"),
        "{empty_pr_md}"
    );
    assert!(!empty_pr_md.contains(&secret_val), "{empty_pr_md}");
    assert!(
        empty_pr_md.contains("_No pipeline steps executed (run ended before step dispatch)._"),
        "{empty_pr_md}"
    );
    assert!(!empty_pr_md.contains("| Step | State |"), "{empty_pr_md}");
    assert!(
        empty_pr_md.contains("Comment `/recheck` on this PR"),
        "{empty_pr_md}"
    );

    let branch_md = poller
        .build_ref_evidence_markdown_with_review_logs_and_urls(
            &res,
            "Branch `main`",
            None,
            &HashMap::new(),
            &HashMap::new(),
        )
        .await;
    assert!(!branch_md.contains("/recheck"), "{branch_md}");

    res.provenance_bundle_cas_hash = Some(String::new());
    res.steps = vec![
        crate::engine::RunStepResult {
            step_id: "safe<a&b>".into(),
            state: "PASSED".into(),
            cache_hit: "NONE".into(),
            duration_ms: 5,
            exit_code: 0,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:exact".into(),
            runner_backend: "local".into(),
            vm_boot_ms: 0,
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
            output_digests: vec![],
            advisory: false,
            queue_wait_ms: 0,
        },
        crate::engine::RunStepResult {
            step_id: "unsafe-url".into(),
            state: "FAILED".into(),
            cache_hit: "NONE".into(),
            duration_ms: 5,
            exit_code: 1,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:over".into(),
            runner_backend: "local".into(),
            vm_boot_ms: 0,
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
            output_digests: vec![],
            advisory: false,
            queue_wait_ms: 0,
        },
    ];
    let mut urls = HashMap::new();
    urls.insert(
        "safe<a&b>".to_string(),
        "https://github.com/acme/d1/runs/10".to_string(),
    );
    urls.insert("unsafe-url".to_string(), "javascript:alert(1)".to_string());
    let exact_log = "A".repeat(3500);
    let over_log = "B".repeat(3501);
    let mut logs = HashMap::new();
    logs.insert("sha256:exact".to_string(), exact_log.clone());
    logs.insert("sha256:over".to_string(), over_log.clone());
    let step_md = poller
        .build_evidence_markdown_with_review_logs_and_urls(&res, 9, None, &logs, &urls)
        .await;
    assert!(!step_md.contains("Cosign Bundle:"), "{step_md}");
    assert!(step_md.contains("| ✅ `PASSED` |"), "{step_md}");
    assert!(step_md.contains("| ❌ `FAILED` |"), "{step_md}");
    let log_ev = step_md
        .split("#### Log Evidence")
        .nth(1)
        .expect("missing Log Evidence section");
    assert!(
        log_ev.contains(&exact_log),
        "3500-byte log must not truncate"
    );
    assert!(
        !log_ev.contains(&over_log),
        "3501-byte log must truncate tail"
    );
    assert_eq!(
        log_ev
            .matches("... (truncated, showing last 3500 bytes) ...")
            .count(),
        1,
        "{log_ev}"
    );
    assert!(
        step_md.contains("[`safe(a&b)`](https://github.com/acme/d1/runs/10)"),
        "{step_md}"
    );
    assert!(
        step_md.contains("| `unsafe-url` |") && !step_md.contains("javascript:alert"),
        "{step_md}"
    );
    assert!(
        step_md.contains("<summary><strong>safe&lt;a&amp;b&gt;</strong>"),
        "{step_md}"
    );
    for bad in [
        "https://example.com/a b",
        "https://example.com/a(b)",
        "https://example.com/a<b",
        "https://example.com/\"q\"",
        "https://example.com/'q'",
    ] {
        let mut m = HashMap::new();
        m.insert("unsafe-url".to_string(), bad.to_string());
        let bad_md = poller
            .build_evidence_markdown_with_review_logs_and_urls(&res, 9, None, &HashMap::new(), &m)
            .await;
        assert!(
            bad_md.contains("| `unsafe-url` |"),
            "unsafe URL should not render as link ({bad}):\n{bad_md}"
        );
    }

    let mut ok_review = res.clone();
    ok_review.state = "PASSED".into();
    let entry = sticky_comment::sticky_entry_for_run_result(&ok_review);
    assert_eq!(entry.policy, "HUMAN_REVIEW_REQUIRED");
    assert!(entry.summary.contains("MEDIUM risk"), "{}", entry.summary);
    let legacy_entry = sticky_comment::StickyRunEntry {
        policy: "HumanReviewRequired".into(),
        ..entry.clone()
    };
    let auto_entry = sticky_comment::StickyRunEntry {
        policy: "AUTO_MERGE".into(),
        ..entry.clone()
    };
    let hist = sticky_comment::render_sticky_history_block(&[entry, legacy_entry, auto_entry]);
    assert_eq!(hist.matches("⚠️ `PASSED`").count(), 2, "{hist}");
    assert_eq!(hist.matches("✅ `PASSED`").count(), 1, "{hist}");

    srv.abort();
}

#[test]
fn issue_303_queue_label_merge_command_and_status_renderers() {
    let mk_pr = |label_names: &[&str]| GhPullRequest {
        number: 1,
        title: "t".into(),
        head: GhPrHead {
            sha: "a".repeat(40),
            git_ref: "feat".into(),
            repo: None,
        },
        base: Some(GhPrBase {
            sha: "b".repeat(40),
            git_ref: "main".into(),
            repo: None,
        }),
        user: None,
        author_association: None,
        updated_at: None,
        labels: label_names
            .iter()
            .map(|n| GhLabel {
                name: (*n).to_string(),
            })
            .collect(),
    };
    assert!(!pr_has_queue_label(&mk_pr(&[])));
    assert!(!pr_has_queue_label(&mk_pr(&["enhancement"])));
    assert!(pr_has_queue_label(&mk_pr(&["sumex:queue"])));
    assert!(pr_has_queue_label(&mk_pr(&["  SUMEX:QUEUE  "])));

    assert!(parse_merge_comment_command("/merge"));
    assert!(parse_merge_comment_command("please queue\n/MERGE\n"));
    assert!(parse_merge_comment_command("/sumex merge"));
    assert!(parse_merge_comment_command("/sumex queue"));
    assert!(!parse_merge_comment_command("```\n/merge\n```"));
    assert!(!parse_merge_comment_command("~~~\n/sumex merge\n~~~"));
    assert!(!parse_merge_comment_command("```\n``\n/merge\n```"));
    assert!(!parse_merge_comment_command("```\n```js\n/merge\n```"));
    assert!(parse_merge_comment_command("```\ncode\n```\n/merge"));
    assert!(!parse_merge_comment_command("> /merge"));
    assert!(!parse_merge_comment_command("/recheck"));
    assert!(!parse_merge_comment_command(&format!(
        "{}\n/merge",
        super::sticky_comment::STICKY_EVIDENCE_MARKER
    )));

    let comments = vec![
        GhIssueComment {
            id: 10,
            body: Some("/merge".into()),
            author_association: Some("CONTRIBUTOR".into()),
            user: Some(GhUser {
                login: "ext".into(),
                user_type: Some("User".into()),
            }),
            performed_via_github_app: None,
            created_at: None,
        },
        GhIssueComment {
            id: 20,
            body: Some("/merge".into()),
            author_association: Some("OWNER".into()),
            user: Some(GhUser {
                login: "maintainer".into(),
                user_type: Some("User".into()),
            }),
            performed_via_github_app: None,
            created_at: None,
        },
        GhIssueComment {
            id: 30,
            body: Some("/sumex merge".into()),
            author_association: Some("OWNER".into()),
            user: Some(GhUser {
                login: "bot[bot]".into(),
                user_type: Some("Bot".into()),
            }),
            performed_via_github_app: None,
            created_at: None,
        },
    ];
    assert_eq!(latest_trusted_merge_comment_id(&comments, 0), Some(20));
    assert_eq!(latest_trusted_merge_comment_id(&comments, 20), None);

    let base = "b".repeat(40);
    let active = vec![
        sumex_core::QueuedPatch {
            patch_id: "r1".into(),
            repo_id: "acme/app".into(),
            base_commit: base.clone(),
            touched_paths: vec![],
            unified_diff: String::new(),
            extra_files: vec![],
            status: sumex_core::QueueItemStatus::Speculating,
        },
        sumex_core::QueuedPatch {
            patch_id: "r2".into(),
            repo_id: "acme/app".into(),
            base_commit: base.clone(),
            touched_paths: vec![],
            unified_diff: String::new(),
            extra_files: vec![],
            status: sumex_core::QueueItemStatus::PassedWaitingHead,
        },
        sumex_core::QueuedPatch {
            patch_id: "other".into(),
            repo_id: "acme/other".into(),
            base_commit: base.clone(),
            touched_paths: vec![],
            unified_diff: String::new(),
            extra_files: vec![],
            status: sumex_core::QueueItemStatus::Pending,
        },
    ];
    let merged = vec!["rm".to_string()];
    let rejected = vec!["rj".to_string()];
    assert_eq!(
        super::sticky_comment::merge_queue_item_status_label("r1", &active, &merged, &rejected),
        Some("SPECULATING")
    );
    assert_eq!(
        super::sticky_comment::merge_queue_item_status_label("r2", &active, &merged, &rejected),
        Some("PASSED_WAITING_HEAD")
    );
    assert_eq!(
        super::sticky_comment::merge_queue_item_status_label("other", &active, &merged, &rejected),
        Some("PENDING")
    );
    assert_eq!(
        super::sticky_comment::merge_queue_item_status_label("rm", &active, &merged, &rejected),
        Some("MERGED")
    );
    assert_eq!(
        super::sticky_comment::merge_queue_item_status_label("rj", &active, &merged, &rejected),
        Some("REJECTED")
    );
    assert_eq!(
        super::sticky_comment::merge_queue_item_status_label(
            "missing", &active, &merged, &rejected
        ),
        None
    );

    let md_active = super::sticky_comment::render_merge_queue_status_markdown(
        "r2", "acme/app", &base, &active, &merged, &rejected,
    )
    .unwrap();
    assert!(md_active.contains("Speculative Merge Queue"), "{md_active}");
    assert!(md_active.contains("`PASSED_WAITING_HEAD`"), "{md_active}");
    assert!(md_active.contains("`#2`"), "{md_active}");
    assert!(
        md_active.contains("Active lane depth:** `2`"),
        "{md_active}"
    );

    let md_merged = super::sticky_comment::render_merge_queue_status_markdown(
        "rm", "acme/app", &base, &active, &merged, &rejected,
    )
    .unwrap();
    assert!(md_merged.contains("`MERGED`"), "{md_merged}");
    assert!(!md_merged.contains("Position:"), "{md_merged}");
    assert!(
        super::sticky_comment::render_merge_queue_status_markdown(
            "missing", "acme/app", &base, &active, &merged, &rejected,
        )
        .is_none()
    );
}

#[tokio::test]
async fn issue_299_cancelled_step_renders_neutrally_in_checks_and_sticky_comment() {
    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path()).await.unwrap();
    let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(crate::engine::SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        sumex_policy::SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/demo".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: "http://127.0.0.1:9".into(),
            git_clone_base_url: "http://127.0.0.1:9".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine,
    );

    let summary = crate::engine::pb::StepSummary {
        step_id: "test-mutation-diff".into(),
        state: crate::engine::pb::RunState::Cancelled as i32,
        cache_hit: crate::engine::pb::CacheHitKind::CacheHitNone as i32,
        duration_ms: 42,
        exit_code: -1,
        flaky_detected: false,
        raw_log_cas_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            .into(),
        runner_backend: "local_isolated".into(),
        vm_boot_ms: 0,
        worker_id: String::new(),
        l1_cache_hits: 0,
        blobs_fetched: 0,
        advisory: false,
        queue_wait_ms: 0,
    };
    let out = checks::build_step_check_output_with_redactor(
        &summary,
        None,
        None,
        "cancelled: sibling step in wave failed",
        &|s| s.to_string(),
    );
    assert_eq!(
        out["title"].as_str().unwrap(),
        "Cancelled (sibling step in wave failed)"
    );
    assert!(out["summary"].as_str().unwrap().contains("⚪ `CANCELLED`"));

    let res = crate::engine::RunResult {
        run_id: "run_299".into(),
        repo_id: "acme/demo".into(),
        base_commit: "main".into(),
        virtual_tree_hash: "sha256:v".into(),
        state: "FAILED".into(),
        patch_to_feedback_ms: 100,
        policy: sumex_policy::PolicyEvaluation {
            decision: sumex_policy::PolicyDecision::Allow,
            risk_level: sumex_policy::RiskLevel::Low,
            blast_radius_score: 0.0,
            blast_radius_contributors: vec![],
            violations: vec![],
        },
        steps: vec![
            crate::engine::RunStepResult {
                step_id: "test-unit".into(),
                state: "FAILED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 50,
                exit_code: 1,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:1111".into(),
                runner_backend: "local_isolated".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
                advisory: false,
                queue_wait_ms: 0,
            },
            crate::engine::RunStepResult {
                step_id: "test-mutation-diff".into(),
                state: "CANCELLED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 12,
                exit_code: -1,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:2222".into(),
                runner_backend: "local_isolated".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
                advisory: false,
                queue_wait_ms: 0,
            },
        ],
        diagnostics: vec![],
        eval_verdicts: vec![],
        provenance_cas_hash: "sha256:prov".into(),
        provenance_bundle_cas_hash: None,
    };
    let comment = poller.build_evidence_markdown(&res, 7).await;
    assert!(comment.contains("⚪ `CANCELLED`"));
    let root_cause = comment
        .split("#### 🚨 Root Cause")
        .nth(1)
        .unwrap()
        .split("| Step |")
        .next()
        .unwrap();
    assert!(root_cause.contains("test-unit"));
    assert!(!root_cause.contains("test-mutation-diff"));
}

#[tokio::test]
async fn issue_337_advisory_steps_render_neutral_checks_warnings_and_sticky_comment() {
    use crate::github::checks::{
        build_completed_step_payload, build_overall_failure_desc, check_run_verdict_for_run,
        commit_status_for_run,
    };
    use crate::github::sticky_comment::sticky_entry_for_run_result;

    let adv_diag = sumex_distill::DistilledDiagnostics {
        schema_version: "1.0".into(),
        run_id: "r-adv".into(),
        step_id: "adv-mut".into(),
        flakiness: sumex_distill::FlakinessReport {
            verified_deterministic: true,
            reexecutions: 0,
            flaky_detected: false,
        },
        compression: sumex_distill::CompressionStats {
            raw_bytes: 100,
            distilled_bytes: 50,
            compression_ratio: 0.5,
            estimated_tokens_saved: 10,
        },
        diagnostics: vec![sumex_distill::DistilledDiagnostic {
            id: "d1".into(),
            severity: "error".into(),
            category: "test".into(),
            code: Some("MUT1".into()),
            file: Some("src/lib.rs".into()),
            line: Some(10),
            column: None,
            end_line: Some(10),
            symbol_signature: None,
            ast_context: None,
            message: "surviving mutant".into(),
            clean_stack_trace: vec![],
            hint: None,
        }],
        raw_log_cas_hash: "sha256:advlog".into(),
        workdir: None,
        truncated_count: 0,
    };
    let adv_summary = crate::engine::pb::StepSummary {
        step_id: "adv-mut".into(),
        state: crate::engine::pb::RunState::AdvisoryFailed as i32,
        cache_hit: crate::engine::pb::CacheHitKind::CacheHitNone as i32,
        duration_ms: 25,
        exit_code: 2,
        flaky_detected: false,
        raw_log_cas_hash: "sha256:advlog".into(),
        runner_backend: "local".into(),
        vm_boot_ms: 0,
        worker_id: String::new(),
        l1_cache_hits: 0,
        blobs_fetched: 0,
        advisory: true,
        queue_wait_ms: 0,
    };
    let (conc, output) =
        build_completed_step_payload(&adv_summary, None, Some(&adv_diag), "mutant log\n", &|s| {
            s.to_string()
        });
    assert_eq!(conc, "neutral");
    assert!(
        output["title"]
            .as_str()
            .unwrap()
            .starts_with("Advisory warning —")
    );
    assert!(
        output["summary"]
            .as_str()
            .unwrap()
            .contains("⚠️ `ADVISORY_FAILED` (non-blocking, exit `2`)")
    );
    assert!(
        output["text"]
            .as_str()
            .unwrap()
            .contains("#### ⚠️ Distilled Advisory Findings")
    );
    assert_eq!(output["annotations"][0]["annotation_level"], "warning");

    // Passing advisory step marks `(advisory)` in badge.
    let mut adv_pass_pb = adv_summary.clone();
    adv_pass_pb.state = crate::engine::pb::RunState::Passed as i32;
    adv_pass_pb.exit_code = 0;
    let (pass_conc, pass_out) =
        build_completed_step_payload(&adv_pass_pb, None, None, "ok\n", &|s| s.to_string());
    assert_eq!(pass_conc, "success");
    assert!(
        pass_out["summary"]
            .as_str()
            .unwrap()
            .contains("✅ `PASSED` (advisory, exit `0`)")
    );

    // Blocking failure still returns failure with failure annotation level.
    let mut blk_pb = adv_summary.clone();
    blk_pb.state = crate::engine::pb::RunState::Failed as i32;
    blk_pb.advisory = false;
    let (blk_conc, blk_out) =
        build_completed_step_payload(&blk_pb, None, Some(&adv_diag), "boom\n", &|s| s.to_string());
    assert_eq!(blk_conc, "failure");
    assert_eq!(blk_out["annotations"][0]["annotation_level"], "failure");

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let adv_hash = cas.put_blob(b"raw advisory tail\n").await.unwrap();
    let suppressed_hash = cas.put_blob(b"inline-tail-suppressed\n").await.unwrap();
    let missing_line_hash = cas.put_blob(b"missing-line-tail\n").await.unwrap();
    let blank_hash = cas.put_blob(b"   \n").await.unwrap();
    let engine = std::sync::Arc::new(crate::engine::SumexEngine::new(
        cas,
        std::sync::Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        None,
        sumex_policy::SecretVault::new(),
    ));
    let poller = crate::github::GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/demo".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: "http://127.0.0.1:9".into(),
            git_clone_base_url: "http://127.0.0.1:9".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine,
    );

    let res = crate::engine::RunResult {
        run_id: "r-adv".into(),
        repo_id: "acme/app".into(),
        base_commit: "deadbeef1234567890".into(),
        virtual_tree_hash: "tree123".into(),
        state: "PASSED".into(),
        patch_to_feedback_ms: 88,
        policy: sumex_policy::PolicyEvaluation {
            decision: sumex_policy::PolicyDecision::Allow,
            risk_level: sumex_policy::RiskLevel::Low,
            blast_radius_score: 0.1,
            blast_radius_contributors: vec![],
            violations: vec![],
        },
        steps: vec![
            crate::engine::RunStepResult {
                step_id: "unit".into(),
                state: "PASSED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 20,
                exit_code: 0,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:ok".into(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
                advisory: false,
                queue_wait_ms: 0,
            },
            crate::engine::RunStepResult {
                step_id: "adv-mut".into(),
                state: "ADVISORY_FAILED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 25,
                exit_code: 2,
                flaky_detected: false,
                raw_log_cas_hash: adv_hash,
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
                advisory: true,
                queue_wait_ms: 0,
            },
            crate::engine::RunStepResult {
                step_id: "adv-ok".into(),
                state: "PASSED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 5,
                exit_code: 0,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:ok2".into(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
                advisory: true,
                queue_wait_ms: 0,
            },
        ],
        diagnostics: vec![],
        eval_verdicts: vec![],
        provenance_cas_hash: "sha256:prov".into(),
        provenance_bundle_cas_hash: None,
    };

    let (verdict_conc, verdict_title, verdict_summary) = check_run_verdict_for_run(&res);
    assert_eq!(verdict_conc, "success");
    assert!(verdict_title.contains("1 advisory warning(s)"));
    assert!(verdict_summary.contains("1 advisory warning(s)"));

    let (st_state, st_desc) = commit_status_for_run(&res, "Passed");
    assert_eq!(st_state, "success");
    assert!(st_desc.contains("1 advisory warning(s)"));

    let entry = sticky_entry_for_run_result(&res);
    assert_eq!(entry.summary, "2 step(s) passed, 1 advisory warning(s)");

    // Blocking failure description must skip earlier advisory failure.
    let mut mixed = res.clone();
    mixed.state = "FAILED".into();
    mixed.steps.insert(
        0,
        crate::engine::RunStepResult {
            step_id: "adv-first".into(),
            state: "ADVISORY_FAILED".into(),
            cache_hit: "NONE".into(),
            duration_ms: 5,
            exit_code: 2,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:a".into(),
            runner_backend: "local".into(),
            vm_boot_ms: 0,
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
            output_digests: vec![],
            advisory: true,
            queue_wait_ms: 0,
        },
    );
    mixed.steps.push(crate::engine::RunStepResult {
        step_id: "blk-real".into(),
        state: "FAILED".into(),
        cache_hit: "NONE".into(),
        duration_ms: 5,
        exit_code: 1,
        flaky_detected: false,
        raw_log_cas_hash: "sha256:b".into(),
        runner_backend: "local".into(),
        vm_boot_ms: 0,
        worker_id: None,
        l1_cache_hits: 0,
        blobs_fetched: 0,
        output_digests: vec![],
        advisory: false,
        queue_wait_ms: 0,
    });
    assert!(build_overall_failure_desc(&mixed).starts_with("[blk-real]"));

    let comment = poller.build_evidence_markdown(&res, 9).await;
    assert!(comment.starts_with("<!-- sumex-ci-evidence -->"));
    assert!(comment.contains("### ⚠️ Sumex CI — PR #9 (`PASSED`)"));
    assert!(!comment.contains("#### 🚨 Root Cause"));
    assert!(comment.contains("#### ⚠️ Findings (Non-Blocking)"));
    assert!(comment.contains("raw advisory tail"));
    assert!(comment.contains("⚠️ `ADVISORY_FAILED`"));
    assert!(comment.contains("✅ `PASSED` _(advisory)_"));

    // checks.rs verdict boundaries: 0 vs 1 advisory warnings across Allow, HumanReviewRequired, FAILED.
    let mut pass_no_adv = res.clone();
    pass_no_adv
        .steps
        .retain(|s| s.state == "PASSED" && !s.advisory);
    let (_, ok_title, ok_summary) = check_run_verdict_for_run(&pass_no_adv);
    assert!(!ok_title.contains("advisory warning"), "{ok_title}");
    assert!(!ok_summary.contains("advisory warning"), "{ok_summary}");
    assert_eq!(
        sticky_entry_for_run_result(&pass_no_adv).summary,
        "1 step(s) passed"
    );

    let mut failed_with_adv = res.clone();
    failed_with_adv.state = "FAILED".into();
    let (_, fail_title, _) = check_run_verdict_for_run(&failed_with_adv);
    assert!(fail_title.starts_with("Sumex CI — FAILED"), "{fail_title}");

    let mut hr_no_adv = pass_no_adv.clone();
    hr_no_adv.policy.decision = sumex_policy::PolicyDecision::HumanReviewRequired;
    let (_, hr0_title, hr0_summary) = check_run_verdict_for_run(&hr_no_adv);
    assert!(hr0_title.contains("Human review required, "), "{hr0_title}");
    assert!(!hr0_title.contains("advisory warning"), "{hr0_title}");
    assert!(!hr0_summary.contains("advisory warning"), "{hr0_summary}");

    let mut hr_with_adv = res.clone();
    hr_with_adv.policy.decision = sumex_policy::PolicyDecision::HumanReviewRequired;
    let (_, hr1_title, hr1_summary) = check_run_verdict_for_run(&hr_with_adv);
    assert!(
        hr1_title.contains("Human review required, 1 advisory warning(s), "),
        "{hr1_title}"
    );
    assert!(
        hr1_summary.contains("| 1 advisory warning(s)"),
        "{hr1_summary}"
    );

    // sticky_comment.rs Findings section tail-fallback matrix (slice before `| Step |`).
    let findings_of = |md: &str| -> String {
        md.split("#### ⚠️ Findings (Non-Blocking)")
            .nth(1)
            .unwrap()
            .split("| Step |")
            .next()
            .unwrap()
            .to_string()
    };

    // Case A: adv-mut has file+line diag, another step has non-located diag -> inline tail suppressed.
    let mut case_a = res.clone();
    case_a.steps[1].raw_log_cas_hash = suppressed_hash;
    let mut other_diag = adv_diag.clone();
    other_diag.step_id = "other-step".into();
    other_diag.diagnostics[0].file = None;
    other_diag.diagnostics[0].line = None;
    case_a.diagnostics = vec![other_diag, adv_diag.clone()];
    let findings_a = findings_of(&poller.build_evidence_markdown(&case_a, 9).await);
    assert!(findings_a.contains("surviving mutant"), "{findings_a}");
    assert!(
        !findings_a.contains("inline-tail-suppressed"),
        "{findings_a}"
    );

    // Case B: structured diag with file present but line=None -> raw tail shown.
    let mut case_b = res.clone();
    case_b.steps[1].raw_log_cas_hash = missing_line_hash;
    let mut no_line_diag = adv_diag.clone();
    no_line_diag.diagnostics[0].line = None;
    case_b.diagnostics = vec![no_line_diag];
    let findings_b = findings_of(&poller.build_evidence_markdown(&case_b, 9).await);
    assert!(findings_b.contains("missing-line-tail"), "{findings_b}");

    // Case C: no diagnostics + whitespace-only cached log -> no empty fenced text block.
    let mut case_c = res.clone();
    case_c.steps[1].raw_log_cas_hash = blank_hash.clone();
    case_c.diagnostics = vec![];
    let mut blank_cached = std::collections::HashMap::new();
    blank_cached.insert(blank_hash, "   \n".to_string());
    let empty_urls = std::collections::HashMap::new();
    let findings_c = findings_of(
        &poller
            .build_ref_evidence_markdown_with_review_logs_and_urls(
                &case_c,
                "PR #9",
                None,
                &blank_cached,
                &empty_urls,
            )
            .await,
    );
    assert!(!findings_c.contains("```text"), "{findings_c}");
}

#[tokio::test]
async fn issue_360_labels_empty_log_cancelled_and_on_demand_marker_helpers() {
    use super::checks::{build_runner_error_markdown_for_context, check_run_verdict_for_run};
    use super::sticky_comment::{
        STICKY_EVIDENCE_MARKER, STICKY_ON_DEMAND_MARKER, StickyRunEntry,
        is_sumex_authored_comment_with_marker, is_sumex_comment_marker_body,
        render_sticky_history_block,
    };
    use axum::{Router, http::StatusCode, routing::post};
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    let posted_statuses: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ps_clone = posted_statuses.clone();
    let app = Router::new().route(
        "/repos/acme/lbl/statuses/{sha}",
        post(move |axum::Json(v): axum::Json<serde_json::Value>| {
            let ps = ps_clone.clone();
            async move {
                if let Some(ctx) = v.get("context").and_then(|c| c.as_str()) {
                    ps.lock().await.push(ctx.to_string());
                }
                (StatusCode::CREATED, "{}".to_string())
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let empty_hash = cas.put_blob(b"   \n").await.unwrap();
    let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(crate::engine::SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        sumex_policy::SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/lbl".into()],
            token: Some("pat_lbl".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: dir.path().to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    );

    assert_eq!(
        poller.read_clean_cas_log(&empty_hash).await,
        "(empty output)"
    );

    let cancelled_res = crate::engine::RunResult {
        run_id: "r-cancel".into(),
        repo_id: "acme/lbl".into(),
        base_commit: "abcdef0123456789".into(),
        virtual_tree_hash: "vt-hash".into(),
        state: "CANCELLED".into(),
        policy: sumex_policy::PolicyEvaluation {
            decision: sumex_policy::PolicyDecision::Allow,
            risk_level: sumex_policy::RiskLevel::Low,
            blast_radius_score: 0.1,
            blast_radius_contributors: vec![],
            violations: vec![],
        },
        provenance_cas_hash: "slsa-hash".into(),
        provenance_bundle_cas_hash: None,
        patch_to_feedback_ms: 42,
        steps: vec![crate::engine::RunStepResult {
            step_id: "unit".into(),
            state: "FAILED".into(),
            cache_hit: "MISS".into(),
            duration_ms: 10,
            exit_code: 1,
            flaky_detected: false,
            raw_log_cas_hash: empty_hash,
            runner_backend: "local".into(),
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
    };
    let (conclusion, _, _) = check_run_verdict_for_run(&cancelled_res);
    assert_eq!(conclusion, "cancelled");

    let hist = render_sticky_history_block(&[StickyRunEntry {
        commit_sha: "abcdef012345".into(),
        state: "CANCELLED".into(),
        policy: "ALLOW".into(),
        summary: "cancelled".into(),
        duration: "42 ms".into(),
        run_id: "r-cancel".into(),
    }]);
    assert!(hist.contains("⚪ `CANCELLED`"), "{hist}");

    let cancel_md = poller
        .build_ref_evidence_markdown(&cancelled_res, "PR #5")
        .await;
    assert!(
        cancel_md.contains("### ⚪ Sumex CI — PR #5 (`CANCELLED`)"),
        "{cancel_md}"
    );
    assert!(cancel_md.starts_with(STICKY_EVIDENCE_MARKER));

    let od_md = poller
        .build_on_demand_evidence_markdown_with_review_logs_and_urls(
            &cancelled_res,
            5,
            None,
            &HashMap::new(),
            &HashMap::new(),
        )
        .await;
    assert!(od_md.starts_with(STICKY_ON_DEMAND_MARKER), "{od_md}");
    assert!(
        od_md.contains("Sumex CI (On-Demand) — PR #5 (`CANCELLED`)"),
        "{od_md}"
    );

    let err_od =
        build_runner_error_markdown_for_context(5, "abcdef012345", "boom", 3, 3, true, false);
    assert!(err_od.starts_with(STICKY_ON_DEMAND_MARKER));
    assert!(err_od.contains("Sumex CI (On-Demand) — PR #5 (`RUNNER_ERROR`)"));
    assert!(!err_od.contains("Circuit Breaker Open"));

    assert!(is_sumex_comment_marker_body(STICKY_EVIDENCE_MARKER));
    assert!(is_sumex_comment_marker_body(STICKY_ON_DEMAND_MARKER));
    assert!(!is_sumex_comment_marker_body("plain comment"));
    assert!(!parse_recheck_comment_command(&format!(
        "{STICKY_ON_DEMAND_MARKER}\n/recheck"
    )));
    assert!(
        parse_merge_comment_command_spec(&format!("{STICKY_ON_DEMAND_MARKER}\n/merge")).is_none()
    );

    let bot_identity = super::auth::SumexBotIdentity {
        app_id: Some(123),
        logins: vec!["sumex[bot]".into(), "sumex".into()],
    };
    let od_comment = serde_json::json!({
        "id": 1,
        "body": format!("{STICKY_ON_DEMAND_MARKER}\nhi"),
        "user": { "login": "sumex[bot]", "type": "Bot" }
    });
    assert!(is_sumex_authored_comment_with_marker(
        &od_comment,
        Some(&bot_identity),
        STICKY_ON_DEMAND_MARKER
    ));
    assert!(!is_sumex_authored_comment_with_marker(
        &od_comment,
        Some(&bot_identity),
        STICKY_EVIDENCE_MARKER
    ));
    // Fail-closed: unresolved identity (e.g. PAT /user 500) must never match.
    assert!(!is_sumex_authored_comment_with_marker(
        &od_comment,
        None,
        STICKY_ON_DEMAND_MARKER
    ));
    // Fail-closed: third-party bot must not hijack even with matching marker.
    let third_party_bot = serde_json::json!({
        "id": 2,
        "body": format!("{STICKY_ON_DEMAND_MARKER}\nhi"),
        "user": { "login": "other-bot[bot]", "type": "Bot" }
    });
    assert!(!is_sumex_authored_comment_with_marker(
        &third_party_bot,
        Some(&bot_identity),
        STICKY_ON_DEMAND_MARKER
    ));
    // Fail-closed: deleted/null user without matching performed_via_github_app must not match.
    let null_user = serde_json::json!({
        "id": 3,
        "body": format!("{STICKY_ON_DEMAND_MARKER}\nhi"),
        "user": null
    });
    assert!(!is_sumex_authored_comment_with_marker(
        &null_user,
        Some(&bot_identity),
        STICKY_ON_DEMAND_MARKER
    ));
    // Fail-closed: explicit App ID mismatch overrides matching slug/login.
    let app_id_mismatch = serde_json::json!({
        "id": 4,
        "body": format!("{STICKY_ON_DEMAND_MARKER}\nhi"),
        "performed_via_github_app": { "id": 999, "slug": "sumex" },
        "user": { "login": "sumex[bot]", "type": "Bot" }
    });
    assert!(!is_sumex_authored_comment_with_marker(
        &app_id_mismatch,
        Some(&bot_identity),
        STICKY_ON_DEMAND_MARKER
    ));
    // Positive: matching App ID passes even if slug/login differs.
    let app_id_match = serde_json::json!({
        "id": 5,
        "body": format!("{STICKY_ON_DEMAND_MARKER}\nhi"),
        "performed_via_github_app": { "id": 123, "slug": "renamed-app" },
        "user": { "login": "renamed-app[bot]", "type": "Bot" }
    });
    assert!(is_sumex_authored_comment_with_marker(
        &app_id_match,
        Some(&bot_identity),
        STICKY_ON_DEMAND_MARKER
    ));
    // Positive: matching App slug when app_id is absent.
    let slug_match = serde_json::json!({
        "id": 6,
        "body": format!("{STICKY_ON_DEMAND_MARKER}\nhi"),
        "performed_via_github_app": { "slug": "sumex" },
        "user": { "login": "someone-else", "type": "Bot" }
    });
    assert!(is_sumex_authored_comment_with_marker(
        &slug_match,
        Some(&bot_identity),
        STICKY_ON_DEMAND_MARKER
    ));
    let spoofed_non_bot = serde_json::json!({
        "id": 7,
        "body": format!("{STICKY_ON_DEMAND_MARKER}\nspoof"),
        "user": { "login": "other-user", "type": "User" }
    });
    assert!(!is_sumex_authored_comment_with_marker(
        &spoofed_non_bot,
        Some(&bot_identity),
        STICKY_ON_DEMAND_MARKER
    ));
    // Fail-closed: empty logins + missing performed_via_github_app cannot match arbitrary user.
    let empty_logins_id = super::auth::SumexBotIdentity {
        app_id: Some(123),
        logins: vec![],
    };
    assert!(!is_sumex_authored_comment_with_marker(
        &od_comment,
        Some(&empty_logins_id),
        STICKY_ON_DEMAND_MARKER
    ));
    // Integration check: PAT /user returning 500 must NOT hijack/PATCH an existing comment.
    let hijack_patches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hj_p = hijack_patches.clone();
    let hijack_app = Router::new()
        .route(
            "/user",
            get(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(serde_json::json!({ "message": "boom" })),
                )
            }),
        )
        .route(
            "/repos/acme/hj/issues/1/comments",
            get(|| async {
                axum::Json(serde_json::json!([{
                    "id": 77,
                    "body": "<!-- sumex-ci-evidence -->\nattacker",
                    "user": { "login": "attacker", "type": "User" }
                }]))
            })
            .post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({ "id": 78, "html_url": "http://x/78" })),
                )
            }),
        )
        .route(
            "/repos/acme/hj/issues/comments/77",
            patch(move || {
                let p = hj_p.clone();
                async move {
                    p.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
    let hj_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hj_addr = hj_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(hj_listener, hijack_app).await;
    });
    let hj_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/hj".into()],
            token: Some("pat_hj".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{hj_addr}"),
            git_clone_base_url: dir.path().to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors-hj"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    );
    let hj_url = hj_poller
        .upsert_pr_evidence_comment("acme/hj", 1, "<!-- sumex-ci-evidence -->\nnew")
        .await
        .unwrap();
    assert_eq!(hj_url.as_deref(), Some("http://x/78"));
    assert_eq!(
        hijack_patches.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "must never PATCH attacker comment when /user fails"
    );
    let dry_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/lbl".into()],
            token: Some("pat_lbl".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: dir.path().to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors-dry"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        poller.engine.clone(),
    );
    assert_eq!(
        dry_poller
            .upsert_pr_evidence_comment_with_marker(
                "acme/lbl",
                5,
                &format!("{STICKY_ON_DEMAND_MARKER}\nnoop"),
                STICKY_ON_DEMAND_MARKER,
            )
            .await
            .unwrap(),
        None
    );

    let empty_urls = HashMap::new();
    poller
        .post_missing_step_commit_statuses(
            "acme/lbl",
            "abcdef0123456789",
            "Sumex CI (On-Demand)",
            &cancelled_res,
            &empty_urls,
            None,
        )
        .await;
    assert_eq!(
        posted_statuses.lock().await.as_slice(),
        &["Sumex CI (On-Demand) / unit".to_string()]
    );

    srv.abort();
}

#[tokio::test]
async fn issue_372_step_check_runs_stay_queued_until_worker_claim_and_report_wait_and_exec() {
    // Unit assertions on payload builder and step summary table.
    let no_start = build_check_run_payload(
        "Sumex CI / fmt",
        Some("abcdef"),
        "queued",
        None,
        None,
        None,
        serde_json::json!({ "title": "t", "summary": "s" }),
    );
    assert!(no_start.get("started_at").is_none());
    let with_start = build_check_run_payload(
        "Sumex CI / fmt",
        None,
        "in_progress",
        None,
        None,
        Some("2026-12-28T00:00:00Z"),
        serde_json::json!({ "title": "t", "summary": "s" }),
    );
    assert_eq!(with_start["started_at"], "2026-12-28T00:00:00Z");

    let summary_pb = crate::engine::pb::StepSummary {
        step_id: "fmt".into(),
        state: crate::engine::pb::RunState::Passed as i32,
        cache_hit: crate::engine::pb::CacheHitKind::CacheHitNone as i32,
        duration_ms: 1488,
        exit_code: 0,
        flaky_detected: false,
        raw_log_cas_hash: "sha256:log".into(),
        runner_backend: "remote_worker_pool".into(),
        vm_boot_ms: 0,
        worker_id: "warm-worker-2".into(),
        l1_cache_hits: 0,
        blobs_fetched: 0,
        advisory: false,
        queue_wait_ms: 450,
    };
    let rendered = build_step_check_output(&summary_pb, None, None, "ok");
    let rendered_summary = rendered["summary"].as_str().unwrap();
    assert!(
        rendered_summary.contains("| **Queue Wait** | `450 ms` |"),
        "{rendered_summary}"
    );
    assert!(
        rendered_summary.contains("| **Execution Duration** | `1488 ms` |"),
        "{rendered_summary}"
    );
    assert!(
        rendered_summary.contains("`remote_worker_pool` / `warm-worker-2`"),
        "{rendered_summary}"
    );

    // Gated runner simulating a saturated worker pool before claim.
    struct GatedClaimRunner {
        waiting: Arc<tokio::sync::Notify>,
        gate: Arc<tokio::sync::Notify>,
    }
    #[async_trait::async_trait]
    impl sumex_runner::SandboxRunner for GatedClaimRunner {
        fn backend_name(&self) -> &'static str {
            "remote_worker_pool"
        }

        async fn execute_step(
            &self,
            _workspace_root: &Path,
            _step: &sumex_core::StepSpec,
        ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
        {
            Ok(sumex_runner::StepExecutionOutput {
                exit_code: 0,
                stdout: b"ok\n".to_vec(),
                stderr: Vec::new(),
                duration_ms: 19,
                vm_boot_ms: 0,
                runner_backend: "remote_worker_pool".into(),
                worker_id: Some("warm-worker-2".into()),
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

        async fn execute_step_with_context(
            &self,
            _workspace_root: &Path,
            _step: &sumex_core::StepSpec,
            ctx: &sumex_runner::StepDispatchContext,
        ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
        {
            self.waiting.notify_one();
            self.gate.notified().await;
            ctx.notify_claimed(sumex_runner::StepClaimInfo {
                runner_backend: "remote_worker_pool".into(),
                worker_id: Some("warm-worker-2".into()),
                vm_boot_ms: 0,
                queue_wait_ms: 45,
            });
            self.execute_step(_workspace_root, _step).await
        }
    }

    let created: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let patches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let created_c = created.clone();
    let patches_c = patches.clone();
    let app = Router::new()
        .route(
            "/repos/acme/q372/check-runs",
            get(|| async { Json(serde_json::json!({ "check_runs": [] })) }).post(
                move |Json(body): Json<Value>| {
                    let created_c = created_c.clone();
                    async move {
                        created_c.lock().await.push(body.clone());
                        let id = created_c.lock().await.len() as u64;
                        Json(serde_json::json!({
                            "id": id,
                            "name": body["name"],
                            "html_url": format!("https://example.test/cr/{id}"),
                        }))
                    }
                },
            ),
        )
        .route(
            "/repos/acme/q372/check-runs/{id}",
            patch(
                move |axum::extract::Path(id): axum::extract::Path<u64>,
                      Json(body): Json<Value>| {
                    let patches_c = patches_c.clone();
                    async move {
                        patches_c.lock().await.push(body);
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://example.test/cr/{id}"),
                        }))
                    }
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    let pipeline_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "q372",
  steps: [step("sast", { command: ["true"], cache_policy: "disabled" })],
});"#;
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

    let waiting = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Notify::new());
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(GatedClaimRunner {
            waiting: waiting.clone(),
            gate: gate.clone(),
        }),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let poller = Arc::new(
        GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/q372".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: format!("file://{}", dir.path().display()),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
        .with_per_step_checks(true),
    );

    let poller_c = poller.clone();
    let repo_c = repo_dir.clone();
    let exec_task = tokio::spawn(async move {
        poller_c
            .execute_with_live_step_checks(
                "acme/q372",
                "abcdef0123456789",
                "Sumex CI",
                &repo_c,
                crate::engine::PatchSubmission {
                    repo_id: "acme/q372".into(),
                    base_commit: String::new(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: sumex_policy::AuditActor {
                        kind: "HUMAN".into(),
                        identity: "t".into(),
                        model_name: None,
                        model_version: None,
                        session_id: None,
                        origin_ref: None,
                    },
                    target_steps: vec![],
                    stages: vec![sumex_core::Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: true,
                },
                crate::engine::TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_c.clone()),
                    trusted_pipeline_ts: Some(pipeline_ts.to_string()),
                    ..Default::default()
                },
            )
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), waiting.notified())
        .await
        .expect("step must reach gated runner before claim");
    tokio::time::sleep(Duration::from_millis(40)).await;
    {
        let created_guard = created.lock().await;
        assert_eq!(created_guard.len(), 1);
        assert_eq!(created_guard[0]["status"], "queued");
        assert!(created_guard[0].get("started_at").is_none());
        let patches_guard = patches.lock().await;
        assert!(
            !patches_guard.iter().any(|p| p["status"] == "in_progress"),
            "step must remain queued until worker claims execution: {patches_guard:?}"
        );
    }

    gate.notify_one();
    let (run_res, _) = tokio::time::timeout(Duration::from_secs(5), exec_task)
        .await
        .unwrap()
        .unwrap();
    let res = run_res.unwrap();
    assert_eq!(res.state, "PASSED");
    assert!(
        res.steps[0].queue_wait_ms >= 45,
        "expected queue_wait_ms >= 45, got {}",
        res.steps[0].queue_wait_ms
    );

    let patches_guard = patches.lock().await;
    let started_patch = patches_guard
        .iter()
        .find(|p| p["status"] == "in_progress")
        .expect("expected in_progress patch after claim");
    let started_at = started_patch["started_at"]
        .as_str()
        .expect("expected ISO-8601 started_at on in_progress patch");
    assert!(started_at.ends_with('Z'), "{started_at}");
    assert!(
        started_patch["output"]["title"]
            .as_str()
            .unwrap()
            .contains("warm-worker-2"),
        "{started_patch:?}"
    );
    assert!(
        started_patch["output"]["summary"]
            .as_str()
            .unwrap()
            .contains("Queue Wait"),
        "{started_patch:?}"
    );
    let completed_patch = patches_guard
        .iter()
        .find(|p| p["status"] == "completed")
        .expect("expected completed patch");
    assert_eq!(completed_patch["started_at"], started_at);
    let comp_summary = completed_patch["output"]["summary"].as_str().unwrap();
    assert!(
        comp_summary.contains("| **Queue Wait** |"),
        "{comp_summary}"
    );
    assert!(
        comp_summary.contains("| **Execution Duration** |"),
        "{comp_summary}"
    );
    assert!(comp_summary.contains("warm-worker-2"), "{comp_summary}");

    srv.abort();
}
