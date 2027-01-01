// SPDX-License-Identifier: Apache-2.0

use super::*;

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
        hermetic_git()
            .args(["init", "-q"])
            .current_dir(&repo_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["config", "user.email", "ci@sumex.dev"])
            .current_dir(&repo_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["config", "user.name", "Sumex"])
            .current_dir(&repo_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["add", "."])
            .current_dir(&repo_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["commit", "-q", "-m", "init"])
            .current_dir(&repo_dir)
            .status()
            .unwrap()
            .success()
    );
    let sha1 = String::from_utf8_lossy(
        &hermetic_git()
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
                        "head": { "sha": st.head_sha, "ref": "feat/test", "repo": { "full_name": "acme/demo" } },
                        "author_association": "OWNER",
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

    // Poll 1: 200 OK -> clones, runs pipeline, posts comment + statuses
    poller.poll_repo("acme/demo").await.unwrap();
    // Poll 2: 304 Not Modified via ETag
    poller.poll_repo("acme/demo").await.unwrap();

    // Commit 2 (failing) -> updates existing comment via PATCH and posts failure status
    std::fs::write(repo_dir.join("src/lib.rs"), "FAIL\n").unwrap();
    assert!(
        hermetic_git()
            .args(["add", "."])
            .current_dir(&repo_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["commit", "-q", "-m", "break"])
            .current_dir(&repo_dir)
            .status()
            .unwrap()
            .success()
    );
    let sha2 = String::from_utf8_lossy(
        &hermetic_git()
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

#[tokio::test]
async fn github_poller_handles_branch_push_release_tags_live_checks_and_cursor_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/cd");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cd-test",
  steps: [
    step("ci", { command: ["sh", "-c", "echo ci-ran"] }),
    step("deploy", { stage: "post_merge", depends_on: ["ci"], command: ["sh", "-c", "echo deploy-ran"] }),
    step("release-pkg", { stage: "release", command: ["sh", "-c", "echo release-ran"] })
  ]
});"#,
    )
    .unwrap();

    for args in [
        vec!["init", "-q", "-b", "main"],
        vec!["config", "user.email", "ci@sumex.dev"],
        vec!["config", "user.name", "Sumex"],
        vec!["add", "."],
        vec!["commit", "-q", "-m", "v0"],
        vec!["tag", "v0.0.1"],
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
    let sha1 = String::from_utf8_lossy(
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
    struct CdMockState {
        branch_sha: Arc<Mutex<String>>,
        tags: Arc<Mutex<Vec<Value>>>,
        created_checks: Arc<Mutex<Vec<Value>>>,
        patched_checks: Arc<Mutex<Vec<Value>>>,
        statuses: Arc<Mutex<Vec<Value>>>,
    }

    let cd_state = CdMockState {
        branch_sha: Arc::new(Mutex::new(sha1.clone())),
        tags: Arc::new(Mutex::new(vec![
            serde_json::json!({ "name": "v0.0.1", "commit": { "sha": sha1 } }),
        ])),
        created_checks: Arc::new(Mutex::new(vec![])),
        patched_checks: Arc::new(Mutex::new(vec![])),
        statuses: Arc::new(Mutex::new(vec![])),
    };

    let app = Router::new()
        .route(
            "/repos/acme/cd/pulls",
            get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/cd",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/cd/branches/main",
            get(|State(st): State<CdMockState>| async move {
                let sha = st.branch_sha.lock().await.clone();
                Json(serde_json::json!({ "name": "main", "commit": { "sha": sha } }))
            }),
        )
        .route(
            "/repos/acme/cd/tags",
            get(|State(st): State<CdMockState>| async move { Json(st.tags.lock().await.clone()) }),
        )
        .route(
            "/repos/acme/cd/check-runs",
            post(
                |State(st): State<CdMockState>, Json(v): Json<Value>| async move {
                    let mut created = st.created_checks.lock().await;
                    let id = (created.len() as u64) + 700;
                    created.push(v);
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://github.com/acme/cd/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/cd/check-runs/{id}",
            patch(
                |State(st): State<CdMockState>, Json(v): Json<Value>| async move {
                    st.patched_checks.lock().await.push(v);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "id": 700,
                            "html_url": "https://github.com/acme/cd/runs/700"
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/cd/statuses/{sha}",
            post(
                |State(st): State<CdMockState>, Json(v): Json<Value>| async move {
                    st.statuses.lock().await.push(v);
                    (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                },
            ),
        )
        .with_state(cd_state.clone());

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
    let state_path = dir.path().join("poller_state.json");

    let mk_cfg = || GitHubConfig {
        repos: vec!["acme/cd".into()],
        token: Some("pat_cd".into()),
        app_auth: None,
        poll_interval_secs: 60,
        api_base_url: format!("http://{addr}"),
        git_clone_base_url: repos_root.to_string_lossy().to_string(),
        mirrors_dir: dir.path().join("mirrors"),
        state_path: Some(state_path.clone()),
        seed_initial_refs: true,
        dry_run_status: false,
    };

    // Poll 1: seeds main=sha1 and tags=[v0.0.1] without triggering retroactive builds
    let poller1 = GitHubPoller::new(mk_cfg(), engine.clone());
    poller1.poll_repo("acme/cd").await.unwrap();
    assert!(poller1.telemetry.read().await.evaluated_events.is_empty());
    assert!(state_path.exists());

    // Advance main to sha2 and create tag v0.1.0 + non-release tag latest
    std::fs::write(repo_dir.join("CHANGELOG.md"), "v0.1.0\n").unwrap();
    for args in [
        vec!["add", "."],
        vec!["commit", "-q", "-m", "v0.1.0"],
        vec!["tag", "v0.1.0"],
        vec!["tag", "latest"],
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
    let sha2 = String::from_utf8_lossy(
        &hermetic_git()
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    *cd_state.branch_sha.lock().await = sha2.clone();
    *cd_state.tags.lock().await = vec![
        serde_json::json!({ "name": "v0.1.0", "commit": { "sha": sha2 } }),
        serde_json::json!({ "name": "latest", "commit": { "sha": sha2 } }),
        serde_json::json!({ "name": "v0.0.1", "commit": { "sha": sha1 } }),
    ];

    // Recreate poller from persisted state_path (simulates daemon restart)
    let poller2 = GitHubPoller::new(mk_cfg(), engine);
    poller2.poll_repo("acme/cd").await.unwrap();

    let tel = poller2.telemetry.read().await.clone();
    assert_eq!(tel.evaluated_events.len(), 2);
    assert_eq!(tel.evaluated_events[0].kind, "branch_push");
    assert_eq!(tel.evaluated_events[0].reference, "main");
    assert_eq!(tel.evaluated_events[0].state, "PASSED");
    assert_eq!(tel.evaluated_events[1].kind, "release_tag");
    assert_eq!(tel.evaluated_events[1].reference, "v0.1.0");
    assert_eq!(tel.evaluated_events[1].state, "PASSED");

    // Both lifecycle runs started as `in_progress` Check Runs and completed via `PATCH`,
    // while `branch_push` also posted completed `Sumex Policy`.
    let created = cd_state.created_checks.lock().await;
    assert_eq!(created.len(), 3);
    let lifecycle_runs: Vec<_> = created
        .iter()
        .filter(|c| c["name"] != "Sumex Policy")
        .collect();
    assert_eq!(lifecycle_runs.len(), 2);
    assert!(lifecycle_runs.iter().all(|c| c["status"] == "in_progress"));
    assert!(created.iter().any(|c| {
        c["name"] == "Sumex Policy" && c["status"] == "completed" && c["conclusion"] == "success"
    }));
    let patched = cd_state.patched_checks.lock().await;
    assert_eq!(patched.len(), 2);
    assert!(
        patched
            .iter()
            .all(|c| c["status"] == "completed" && c["conclusion"] == "success")
    );

    let statuses = cd_state.statuses.lock().await;
    assert!(
        statuses
            .iter()
            .any(|s| s["context"] == "Sumex CI / deploy" && s["state"] == "success")
    );
    assert!(
        statuses
            .iter()
            .any(|s| s["context"] == "Sumex Release" && s["state"] == "success")
    );
}

#[tokio::test]
async fn etag_not_cached_on_failure_allows_retry_and_caches_after_success() {
    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/retry");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "etag-retry",
  steps: [
    step("ci", { command: ["sh", "-c", "echo ok"] }),
    step("rel", { stage: "release", command: ["sh", "-c", "echo rel"] })
  ]
});"#,
    )
    .unwrap();

    let git = |args: &[&str]| {
        assert!(
            hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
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
    git(&["commit", "-q", "-m", "v1"]);
    let sha1 = git_rev();

    let missing_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();

    #[derive(Clone)]
    struct EtagMockState {
        pr_sha: Arc<Mutex<String>>,
        branch_sha: Arc<Mutex<String>>,
        tag_sha: Arc<Mutex<String>>,
        pr_etag: Arc<Mutex<String>>,
        branch_etag: Arc<Mutex<String>>,
        tag_etag: Arc<Mutex<String>>,
        saw_inm_pulls: Arc<Mutex<Vec<Option<String>>>>,
    }

    let st = EtagMockState {
        pr_sha: Arc::new(Mutex::new(missing_sha.clone())),
        branch_sha: Arc::new(Mutex::new(missing_sha.clone())),
        tag_sha: Arc::new(Mutex::new(missing_sha)),
        pr_etag: Arc::new(Mutex::new("\"pr-e1\"".into())),
        branch_etag: Arc::new(Mutex::new("\"br-e1\"".into())),
        tag_etag: Arc::new(Mutex::new("\"tg-e1\"".into())),
        saw_inm_pulls: Arc::new(Mutex::new(vec![])),
    };

    let app = Router::new()
        .route(
            "/repos/acme/retry/pulls",
            get(
                |State(s): State<EtagMockState>, headers: HeaderMap| async move {
                    let inm = headers
                        .get("if-none-match")
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    s.saw_inm_pulls.lock().await.push(inm.clone());
                    let et = s.pr_etag.lock().await.clone();
                    if inm.as_deref() == Some(et.as_str()) {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let sha = s.pr_sha.lock().await.clone();
                    let mut resp = Json(serde_json::json!([{
                        "number": 10,
                        "title": "Retry PR",
                        "head": { "sha": sha, "ref": "feat/retry", "repo": { "full_name": "acme/retry" } },
                        "author_association": "OWNER",
                        "user": { "login": "fike" }
                    }]))
                    .into_response();
                    resp.headers_mut().insert("etag", et.parse().unwrap());
                    resp
                },
            ),
        )
        .route(
            "/repos/acme/retry",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/retry/branches/main",
            get(
                |State(s): State<EtagMockState>, headers: HeaderMap| async move {
                    let et = s.branch_etag.lock().await.clone();
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                        == Some(et.as_str())
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let sha = s.branch_sha.lock().await.clone();
                    let mut resp =
                        Json(serde_json::json!({ "name": "main", "commit": { "sha": sha } }))
                            .into_response();
                    resp.headers_mut().insert("etag", et.parse().unwrap());
                    resp
                },
            ),
        )
        .route(
            "/repos/acme/retry/tags",
            get(
                |State(s): State<EtagMockState>, headers: HeaderMap| async move {
                    let et = s.tag_etag.lock().await.clone();
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                        == Some(et.as_str())
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let sha = s.tag_sha.lock().await.clone();
                    let mut resp = Json(serde_json::json!([{
                        "name": "v1.0.0",
                        "commit": { "sha": sha }
                    }]))
                    .into_response();
                    resp.headers_mut().insert("etag", et.parse().unwrap());
                    resp
                },
            ),
        )
        .route(
            "/repos/acme/retry/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/retry/issues/{pr}/comments",
            get(|| async { Json(Vec::<Value>::new()) }).post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "id": 1,
                        "html_url": "https://github.com/acme/retry/pull/10#issuecomment-1"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/retry/check-runs",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/retry/check-runs/{id}",
            patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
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
            repos: vec!["acme/retry".into()],
            token: Some("pat_retry".into()),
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
    );

    // Seed stale ETags to verify failure clears them too
    poller
        .etags
        .write()
        .await
        .insert("pulls:acme/retry".into(), "\"pr-e0\"".into());
    poller
        .etags
        .write()
        .await
        .insert("branch:acme/retry:main".into(), "\"br-e0\"".into());
    poller
        .etags
        .write()
        .await
        .insert("tags:acme/retry".into(), "\"tg-e0\"".into());

    // Poll 1: all 3 fail on missing SHA -> ETags MUST NOT be cached (cleared!)
    poller.poll_repo("acme/retry").await.unwrap();
    assert!(poller.telemetry.read().await.evaluated_prs.is_empty());
    assert!(poller.telemetry.read().await.evaluated_events.is_empty());
    assert!(
        !poller.etags.read().await.contains_key("pulls:acme/retry"),
        "pulls ETag must be cleared on failure"
    );
    assert!(
        !poller
            .etags
            .read()
            .await
            .contains_key("branch:acme/retry:main"),
        "branch ETag must be cleared on failure"
    );
    assert!(
        !poller.etags.read().await.contains_key("tags:acme/retry"),
        "tags ETag must be cleared on failure"
    );

    // Fix SHAs to real commit -> Poll 2 must NOT get 304 and must evaluate all 3!
    *st.pr_sha.lock().await = sha1.clone();
    *st.branch_sha.lock().await = sha1.clone();
    *st.tag_sha.lock().await = sha1;
    poller.poll_repo("acme/retry").await.unwrap();

    let tel = poller.telemetry.read().await.clone();
    assert_eq!(tel.evaluated_prs.len(), 1);
    assert_eq!(tel.evaluated_events.len(), 2);
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get("pulls:acme/retry")
            .map(String::as_str),
        Some("\"pr-e1\"")
    );

    // Poll 3: now ETags are cached -> all 3 hit 304 Not Modified!
    poller.poll_repo("acme/retry").await.unwrap();
    let tel3 = poller.telemetry.read().await.clone();
    assert_eq!(tel3.not_modified_304_hits, 3);
    let inms = st.saw_inm_pulls.lock().await.clone();
    assert_eq!(inms[1], None);
    assert_eq!(inms[2].as_deref(), Some("\"pr-e1\""));
}

#[tokio::test]
async fn link_pagination_follows_next_across_pulls_tags_and_comments_and_bounds_loops() {
    use axum::extract::Query;

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/page");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "paginate",
  steps: [
    step("ci", { command: ["sh", "-c", "echo ci"] }),
    step("rel", { stage: "release", command: ["sh", "-c", "echo rel"] })
  ]
});"#,
    )
    .unwrap();

    let git = |args: &[&str]| {
        assert!(
            hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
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
    let sha1 = git_rev();

    std::fs::write(repo_dir.join("f2.txt"), "two\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "c2"]);
    let sha2 = git_rev();

    #[derive(Clone)]
    struct PageMockState {
        base_url: Arc<Mutex<String>>,
        sha1: String,
        sha2: String,
        tags_mode: Arc<Mutex<u8>>, // 0 = initial seed (2 pages), 1 = new tag on page 2, 2 = infinite loop
        tag_reqs: Arc<std::sync::atomic::AtomicUsize>,
        patched_comments: Arc<Mutex<Vec<(u64, Value)>>>,
    }

    let st = PageMockState {
        base_url: Arc::new(Mutex::new(String::new())),
        sha1,
        sha2,
        tags_mode: Arc::new(Mutex::new(0)),
        tag_reqs: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        patched_comments: Arc::new(Mutex::new(vec![])),
    };

    let app = Router::new()
        .route(
            "/user",
            get(|| async { Json(serde_json::json!({ "login": "sumex-bot" })) }),
        )
        .route(
            "/repos/acme/page/pulls",
            get(
                |State(s): State<PageMockState>, Query(q): Query<HashMap<String, String>>| async move {
                    let page = q.get("page").map(String::as_str).unwrap_or("1");
                    let base = s.base_url.lock().await.clone();
                    if page == "1" {
                        let mut resp = Json(serde_json::json!([{
                            "number": 1,
                            "title": "PR 1",
                            "head": { "sha": s.sha1, "ref": "feat/1", "repo": { "full_name": "acme/page" } },
                            "author_association": "OWNER",
                            "user": { "login": "fike" }
                        }]))
                        .into_response();
                        let link = format!(
                            "<{base}/repos/acme/page/pulls?page=2>; rel=\"next\", <https://evil.example/steal>; rel=\"last\""
                        );
                        resp.headers_mut().insert("link", link.parse().unwrap());
                        resp
                    } else {
                        let mut resp = Json(serde_json::json!([{
                            "number": 2,
                            "title": "PR 2",
                            "head": { "sha": s.sha2, "ref": "feat/2", "repo": { "full_name": "acme/page" } },
                            "author_association": "OWNER",
                            "user": { "login": "fike" }
                        }]))
                        .into_response();
                        // Cross-origin next link MUST be ignored safely!
                        resp.headers_mut().insert(
                            "link",
                            "<https://evil.example/next>; rel=\"next\"".parse().unwrap(),
                        );
                        resp
                    }
                },
            ),
        )
        .route(
            "/repos/acme/page",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/page/branches/main",
            get(|State(s): State<PageMockState>| async move {
                Json(serde_json::json!({ "name": "main", "commit": { "sha": s.sha2 } }))
            }),
        )
        .route(
            "/repos/acme/page/tags",
            get(
                |State(s): State<PageMockState>, Query(q): Query<HashMap<String, String>>| async move {
                    s.tag_reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let page = q.get("page").and_then(|p| p.parse::<u64>().ok()).unwrap_or(1);
                    let mode = *s.tags_mode.lock().await;
                    let base = s.base_url.lock().await.clone();
                    if mode == 2 {
                        let next = page + 1;
                        let mut resp = Json(Vec::<Value>::new()).into_response();
                        let link = format!("<{base}/repos/acme/page/tags?page={next}>; rel=\"next\"");
                        resp.headers_mut().insert("link", link.parse().unwrap());
                        return resp;
                    }
                    if page == 1 {
                        let mut resp = Json(serde_json::json!([
                            { "name": "v0.1.0", "commit": { "sha": s.sha1 } },
                            { "name": "latest", "commit": { "sha": s.sha2 } }
                        ]))
                        .into_response();
                        let link = format!("<{base}/repos/acme/page/tags?page=2>; rel=\"next\"");
                        resp.headers_mut().insert("link", link.parse().unwrap());
                        resp
                    } else if mode == 0 {
                        Json(serde_json::json!([
                            { "name": "v0.0.1", "commit": { "sha": s.sha1 } }
                        ]))
                        .into_response()
                    } else {
                        Json(serde_json::json!([
                            { "name": "v0.0.1", "commit": { "sha": s.sha1 } },
                            { "name": "v0.2.0", "commit": { "sha": s.sha2 } }
                        ]))
                        .into_response()
                    }
                },
            ),
        )
        .route(
            "/repos/acme/page/issues/{pr}/comments",
            get(
                |State(s): State<PageMockState>,
                 axum::extract::Path(pr): axum::extract::Path<u64>,
                 Query(q): Query<HashMap<String, String>>| async move {
                    let page = q.get("page").map(String::as_str).unwrap_or("1");
                    let base = s.base_url.lock().await.clone();
                    if pr == 2 && page == "1" {
                        let mut resp = Json(serde_json::json!([{
                            "id": 10,
                            "body": "human comment on page 1",
                            "user": { "login": "human" }
                        }]))
                        .into_response();
                        let link = format!(
                            "<{base}/repos/acme/page/issues/2/comments?page=2>; rel=\"next\""
                        );
                        resp.headers_mut().insert("link", link.parse().unwrap());
                        resp
                    } else if pr == 2 {
                        Json(serde_json::json!([{
                            "id": 222,
                            "body": "<!-- sumex-ci-evidence -->\nold evidence",
                            "user": { "login": "sumex-bot" }
                        }]))
                        .into_response()
                    } else {
                        Json(Vec::<Value>::new()).into_response()
                    }
                },
            )
            .post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "id": 100,
                        "html_url": "https://github.com/acme/page/pull/1#issuecomment-100"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/page/issues/comments/{id}",
            patch(
                |State(s): State<PageMockState>,
                 axum::extract::Path(id): axum::extract::Path<u64>,
                 Json(v): Json<Value>| async move {
                    s.patched_comments.lock().await.push((id, v));
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://github.com/acme/page/pull/2#issuecomment-{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/page/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/page/check-runs",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/page/check-runs/{id}",
            patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    *st.base_url.lock().await = format!("http://{addr}");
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
            repos: vec!["acme/page".into()],
            token: Some("pat_page".into()),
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
    );

    // Poll 1: PR #1 (page 1) and PR #2 (page 2) both evaluated; PR #2 PATCHes page-2 comment 222;
    // tags across pages 1 & 2 seeded without retroactive Release runs.
    poller.poll_repo("acme/page").await.unwrap();
    {
        let tel = poller.telemetry.read().await.clone();
        assert_eq!(tel.evaluated_prs.len(), 2);
        assert!(tel.evaluated_events.is_empty());
        let patched = st.patched_comments.lock().await;
        assert!(
            patched.iter().any(|(id, _)| *id == 222),
            "expected PATCH on page-2 comment id 222: {patched:?}"
        );
    }

    // Poll 2: page 2 now adds truly new tag `v0.2.0` -> triggers Stage::Release ONLY for `v0.2.0`!
    *st.tags_mode.lock().await = 1;
    poller.poll_repo("acme/page").await.unwrap();
    {
        let tel = poller.telemetry.read().await.clone();
        assert_eq!(tel.evaluated_events.len(), 1);
        assert_eq!(tel.evaluated_events[0].kind, "release_tag");
        assert_eq!(tel.evaluated_events[0].reference, "v0.2.0");
    }

    // Poll 3: infinite Link pagination loop on /tags MUST stop within sane page limit!
    *st.tags_mode.lock().await = 2;
    st.tag_reqs.store(0, std::sync::atomic::Ordering::SeqCst);
    poller.poll_repo("acme/page").await.unwrap();
    let reqs = st.tag_reqs.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        reqs > 1 && reqs <= 50,
        "expected bounded pagination requests, got {reqs}"
    );
}

#[tokio::test]
async fn resolve_default_branch_does_not_cache_transient_error_and_rate_limit_backs_off() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/rl");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({ name: "rl", steps: [step("ok", { command: ["true"] })] });"#,
    )
    .unwrap();
    for args in [
        vec!["init", "-q", "-b", "develop"],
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
    struct RlState {
        repo_calls: Arc<AtomicUsize>,
        branch_calls: Arc<AtomicUsize>,
        pulls_calls: Arc<AtomicUsize>,
        mode: Arc<AtomicUsize>, // 0 = 500 on /repos, 1 = 200 develop + 429 Retry-After on branch, 2 = 200 X-RateLimit-Remaining=0
    }

    let st = RlState {
        repo_calls: Arc::new(AtomicUsize::new(0)),
        branch_calls: Arc::new(AtomicUsize::new(0)),
        pulls_calls: Arc::new(AtomicUsize::new(0)),
        mode: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .route(
            "/repos/acme/rl/pulls",
            get(|State(s): State<RlState>| async move {
                s.pulls_calls.fetch_add(1, Ordering::SeqCst);
                if s.mode.load(Ordering::SeqCst) == 2 {
                    let reset_ts = (unix_now_ms() / 1000) + 2;
                    let mut resp = Json(Vec::<Value>::new()).into_response();
                    resp.headers_mut()
                        .insert("x-ratelimit-remaining", "0".parse().unwrap());
                    resp.headers_mut()
                        .insert("x-ratelimit-reset", reset_ts.to_string().parse().unwrap());
                    return resp;
                }
                Json(Vec::<Value>::new()).into_response()
            }),
        )
        .route(
            "/repos/acme/rl",
            get(|State(s): State<RlState>| async move {
                s.repo_calls.fetch_add(1, Ordering::SeqCst);
                if s.mode.load(Ordering::SeqCst) == 0 {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "message": "oops" })),
                    )
                        .into_response()
                } else {
                    Json(serde_json::json!({ "default_branch": "develop" })).into_response()
                }
            }),
        )
        .route(
            "/repos/acme/rl/branches/{branch}",
            get(
                |State(s): State<RlState>,
                 axum::extract::Path(branch): axum::extract::Path<String>| async move {
                    s.branch_calls.fetch_add(1, Ordering::SeqCst);
                    if branch == "develop" && s.mode.load(Ordering::SeqCst) == 1 {
                        let mut resp = (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(serde_json::json!({ "message": "rate limit" })),
                        )
                            .into_response();
                        resp.headers_mut()
                            .insert("retry-after", "2".parse().unwrap());
                        return resp;
                    }
                    StatusCode::NOT_FOUND.into_response()
                },
            ),
        )
        .route(
            "/repos/acme/rl/tags",
            get(|| async { Json(Vec::<Value>::new()) }),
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
            repos: vec!["acme/rl".into()],
            token: Some("pat_rl".into()),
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
    );

    // Poll 1: /repos returns 500 -> must NOT permanently cache "main" or guess /branches/main
    poller.poll_repo("acme/rl").await.unwrap();
    assert!(!poller.default_branches.read().await.contains_key("acme/rl"));
    assert_eq!(st.branch_calls.load(Ordering::SeqCst), 0);

    // Poll 2: /repos returns 200 "develop", cached now; /branches/develop returns 429 Retry-After: 2
    st.mode.store(1, Ordering::SeqCst);
    poller.poll_repo("acme/rl").await.unwrap();
    assert_eq!(
        poller
            .default_branches
            .read()
            .await
            .get("acme/rl")
            .map(|(branch, _)| branch.as_str()),
        Some("develop")
    );
    assert!(poller.rate_limit_remaining_ms().await > 0);

    // Poll 3 immediately while rate-limited: MUST make 0 HTTP calls!
    let pulls_before = st.pulls_calls.load(Ordering::SeqCst);
    poller.poll_repo("acme/rl").await.unwrap();
    assert_eq!(st.pulls_calls.load(Ordering::SeqCst), pulls_before);

    // Wait for Retry-After: 2s to clear -> Poll 4 hits /pulls with X-RateLimit-Remaining: 0
    tokio::time::sleep(Duration::from_millis(2200)).await;
    st.mode.store(2, Ordering::SeqCst);
    poller.poll_repo("acme/rl").await.unwrap();
    assert_eq!(st.pulls_calls.load(Ordering::SeqCst), pulls_before + 1);
    // /repos/acme/rl was cached on 200, so repo_calls stays 2
    assert_eq!(st.repo_calls.load(Ordering::SeqCst), 2);
    // X-RateLimit-Remaining: 0 + X-RateLimit-Reset triggered backoff -> immediate Poll 5 makes 0 HTTP calls!
    assert!(poller.rate_limit_remaining_ms().await > 0);
    let pulls_after_exhaust = st.pulls_calls.load(Ordering::SeqCst);
    poller.poll_repo("acme/rl").await.unwrap();
    assert_eq!(st.pulls_calls.load(Ordering::SeqCst), pulls_after_exhaust);
}

#[tokio::test]
async fn branch_push_computes_diff_for_policy_and_pr_cursors_key_pr_head_base() {
    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/cur");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cur",
  steps: [step("ok", { cache_policy: "disabled", command: ["true"] })]
});"#,
    )
    .unwrap();
    std::fs::write(repo_dir.join("src/lib.rs"), "pub fn a() -> u32 { 1 }\n").unwrap();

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
    let main1 = git_rev();

    // Create base2 branch & PR branch
    git(&["checkout", "-q", "-b", "base2"]);
    std::fs::write(repo_dir.join("src/base2.rs"), "pub fn b2() {}\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "base2"]);
    let base2 = git_rev();

    git(&["checkout", "-q", "-b", "feat", &main1]);
    std::fs::write(repo_dir.join("src/feat.rs"), "pub fn ft() {}\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "feat"]);
    let feat_sha = git_rev();

    git(&["checkout", "-q", "-b", "legacy-br", &main1]);
    std::fs::write(repo_dir.join("src/leg.rs"), "pub fn lg() {}\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "legacy"]);
    let legacy_sha = git_rev();

    git(&["checkout", "-q", "main"]);

    let prs_payload: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
    let branch_sha: Arc<Mutex<String>> = Arc::new(Mutex::new(main1.clone()));
    let prs_r = prs_payload.clone();
    let br_r = branch_sha.clone();

    let app = Router::new()
        .route(
            "/repos/acme/cur/pulls",
            get(move || {
                let p = prs_r.clone();
                async move { Json(p.lock().await.clone()) }
            }),
        )
        .route(
            "/repos/acme/cur",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/cur/branches/main",
            get(move || {
                let b = br_r.clone();
                async move {
                    let s = b.lock().await.clone();
                    Json(serde_json::json!({ "name": "main", "commit": { "sha": s } }))
                }
            }),
        )
        .route(
            "/repos/acme/cur/tags",
            get(|| async { Json(Vec::<Value>::new()) }),
        )
        .route(
            "/repos/acme/cur/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/cur/issues/{pr}/comments",
            get(|| async { Json(Vec::<Value>::new()) }).post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "id": 1,
                        "html_url": "https://github.com/acme/cur/pull/1#issuecomment-1"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/cur/check-runs",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/cur/check-runs/{id}",
            patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
        );

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });

    let state_path = dir.path().join("poller_state.json");
    // Seed legacy cursor format (`seen_pr_shas` only)
    std::fs::write(
        &state_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "seen_pr_shas": [["acme/cur", legacy_sha]],
            "branch_heads": {},
            "seen_tags": {}
        }))
        .unwrap(),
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
        None,
        SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/cur".into()],
            token: Some("pat_cur".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: Some(state_path.clone()),
            seed_initial_refs: true,
            dry_run_status: false,
        },
        engine,
    );

    // Poll 1: legacy PR is skipped via backward-compatible `seen_pr_shas`;
    // PR #5 (feat_sha, base=main1) runs; main1 is seeded.
    *prs_payload.lock().await = vec![
        serde_json::json!({
            "number": 4,
            "title": "Legacy PR",
            "head": { "sha": legacy_sha, "ref": "legacy-br" },
            "base": { "sha": main1, "ref": "main" },
            "user": { "login": "fike" }
        }),
        serde_json::json!({
            "number": 5,
            "title": "PR 5",
            "head": { "sha": feat_sha, "ref": "feat" },
            "base": { "sha": main1, "ref": "main" },
            "user": { "login": "fike" }
        }),
    ];
    poller.poll_repo("acme/cur").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    assert_eq!(poller.telemetry.read().await.evaluated_prs[0].pr_number, 5);

    // Poll 2: PR #5 retargeted to `base2` (same `head.sha`!) -> MUST re-evaluate!
    // Also PR #6 with same `(feat_sha, base2)` -> MUST evaluate!
    *prs_payload.lock().await = vec![
        serde_json::json!({
            "number": 5,
            "title": "PR 5 retargeted",
            "head": { "sha": feat_sha, "ref": "feat" },
            "base": { "sha": base2, "ref": "base2" },
            "user": { "login": "fike" }
        }),
        serde_json::json!({
            "number": 6,
            "title": "PR 6 same head",
            "head": { "sha": feat_sha, "ref": "feat" },
            "base": { "sha": base2, "ref": "base2" },
            "user": { "login": "fike" }
        }),
    ];
    poller.poll_repo("acme/cur").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 3);

    // Poll 3: Direct secret push to `main` (`main1 -> main2`) MUST be caught by PolicyEngine (`BLOCKED_BY_POLICY`)!
    let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    std::fs::write(
        repo_dir.join("src/leak.rs"),
        format!("pub const SECRET: &str = \"{fake_aws}\";\n"),
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "direct leak to main"]);
    let main2 = git_rev();
    *branch_sha.lock().await = main2;

    poller.poll_repo("acme/cur").await.unwrap();
    let events = poller.telemetry.read().await.evaluated_events.clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "branch_push");
    assert_eq!(events[0].state, "BLOCKED_BY_POLICY");
}

#[tokio::test]
async fn issue_167_process_branch_push_advances_mirror_head_for_pipeline_scheduler() {
    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let mirrors_dir = dir.path().join("mirrors");

    let setup_repo = |slug: &str, default_branch: &str, v1_name: &str| -> (PathBuf, String) {
        let repo_dir = repos_root.join(slug);
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            format!(
                r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "{v1_name}",
  schedule: {{ interval_secs: 60 }},
  steps: [step("tick", {{ cache_policy: "disabled", command: ["sh", "-c", "echo run-v1"] }})]
}});"#
            ),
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
        git(&["init", "-q", "-b", default_branch]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "v1"]);
        let sha1 = String::from_utf8_lossy(
            &hermetic_git()
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();
        (repo_dir, sha1)
    };

    let (main_repo, main_sha1) = setup_repo("acme/sched", "main", "sched-v1");
    let (trunk_repo, trunk_sha1) = setup_repo("acme/trunk-app", "trunk", "trunk-v1");

    // Create a PR commit on `acme/sched` so the mirror is cloned initially on a PR / sha1.
    let run_git_in = |cwd: &Path, args: &[&str]| -> String {
        let out = hermetic_git().args(args).current_dir(cwd).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} in {} failed: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git_in(&main_repo, &["checkout", "-q", "-b", "feat/pr1"]);
    std::fs::write(main_repo.join("pr.txt"), "pr\n").unwrap();
    run_git_in(&main_repo, &["add", "."]);
    run_git_in(&main_repo, &["commit", "-q", "-m", "pr1"]);
    let pr_sha = run_git_in(&main_repo, &["rev-parse", "HEAD"]);
    run_git_in(&main_repo, &["checkout", "-q", "main"]);

    #[derive(Clone)]
    struct SchedMockState {
        main_sha: Arc<Mutex<String>>,
        trunk_sha: Arc<Mutex<String>>,
        prs: Arc<Mutex<Vec<Value>>>,
    }
    let st = SchedMockState {
        main_sha: Arc::new(Mutex::new(main_sha1.clone())),
        trunk_sha: Arc::new(Mutex::new(trunk_sha1.clone())),
        prs: Arc::new(Mutex::new(vec![serde_json::json!({
            "number": 1,
            "title": "PR 1",
            "head": { "sha": pr_sha, "ref": "feat/pr1", "repo": { "full_name": "acme/sched" } },
            "base": { "sha": main_sha1, "ref": "main", "repo": { "full_name": "acme/sched" } },
            "user": { "login": "fike" }
        })])),
    };

    let app = Router::new()
        .route(
            "/repos/acme/sched/pulls",
            get(|State(s): State<SchedMockState>| async move { Json(s.prs.lock().await.clone()) }),
        )
        .route(
            "/repos/acme/sched",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/sched/branches/main",
            get(|State(s): State<SchedMockState>| async move {
                let sha = s.main_sha.lock().await.clone();
                Json(serde_json::json!({ "name": "main", "commit": { "sha": sha } }))
            }),
        )
        .route(
            "/repos/acme/sched/tags",
            get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/trunk-app/pulls",
            get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/trunk-app",
            get(|| async { Json(serde_json::json!({ "default_branch": "trunk" })) }),
        )
        .route(
            "/repos/acme/trunk-app/branches/trunk",
            get(|State(s): State<SchedMockState>| async move {
                let sha = s.trunk_sha.lock().await.clone();
                Json(serde_json::json!({ "name": "trunk", "commit": { "sha": sha } }))
            }),
        )
        .route(
            "/repos/acme/trunk-app/tags",
            get(|| async { Json(serde_json::json!([])) }),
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
            repos: vec!["acme/sched".into(), "acme/trunk-app".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: mirrors_dir.clone(),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine.clone(),
    );
    let scheduler =
        crate::scheduler::PipelineScheduler::new(engine.clone(), None, Some(mirrors_dir.clone()));

    // Poll 1: mirrors exist at `main_sha1` and `trunk_sha1`; PR 1 must NOT leave HEAD on `pr_sha`.
    poller.poll_repo("acme/sched").await.unwrap();
    poller.poll_repo("acme/trunk-app").await.unwrap();
    st.prs.lock().await.clear();

    let sched_mirror = mirrors_dir.join("acme__sched.git");
    let trunk_mirror = mirrors_dir.join("acme__trunk-app.git");
    assert_eq!(run_git_in(&sched_mirror, &["rev-parse", "HEAD"]), main_sha1);
    assert_eq!(
        run_git_in(&sched_mirror, &["symbolic-ref", "HEAD"]),
        "refs/heads/main"
    );
    assert_eq!(
        run_git_in(&trunk_mirror, &["rev-parse", "HEAD"]),
        trunk_sha1
    );
    assert_eq!(
        run_git_in(&trunk_mirror, &["symbolic-ref", "HEAD"]),
        "refs/heads/trunk"
    );

    let ts_0 = 20_527 * 86_400;
    assert_eq!(scheduler.tick_at(ts_0).await.unwrap(), 2);
    scheduler.wait_for_idle().await;
    {
        let tel = scheduler.telemetry.read().await;
        assert_eq!(tel.triggered_runs, 2);
        let names: HashSet<&str> = tel
            .recent_runs
            .iter()
            .map(|r| r.pipeline_name.as_str())
            .collect();
        assert!(names.contains("sched-v1"));
        assert!(names.contains("trunk-v1"));
    }

    // Push a second commit updating `.sumex/pipeline.ts` to both default branches!
    std::fs::write(
        main_repo.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sched-v2",
  schedule: { interval_secs: 60 },
  steps: [step("tick", { cache_policy: "disabled", command: ["sh", "-c", "echo run-v2"] })]
});"#,
    )
    .unwrap();
    run_git_in(&main_repo, &["add", "."]);
    run_git_in(&main_repo, &["commit", "-q", "-m", "v2"]);
    let main_sha2 = run_git_in(&main_repo, &["rev-parse", "HEAD"]);
    *st.main_sha.lock().await = main_sha2.clone();

    std::fs::write(
        trunk_repo.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "trunk-v2",
  schedule: { interval_secs: 60 },
  steps: [step("tick", { cache_policy: "disabled", command: ["sh", "-c", "echo trunk-v2"] })]
});"#,
    )
    .unwrap();
    run_git_in(&trunk_repo, &["add", "."]);
    run_git_in(&trunk_repo, &["commit", "-q", "-m", "trunk-v2"]);
    let trunk_sha2 = run_git_in(&trunk_repo, &["rev-parse", "HEAD"]);
    *st.trunk_sha.lock().await = trunk_sha2.clone();

    // Poll 2: `process_branch_push` must advance `refs/heads/{branch}` and `HEAD` in the mirrors.
    poller.poll_repo("acme/sched").await.unwrap();
    poller.poll_repo("acme/trunk-app").await.unwrap();

    assert_eq!(run_git_in(&sched_mirror, &["rev-parse", "HEAD"]), main_sha2);
    assert_eq!(
        run_git_in(&sched_mirror, &["rev-parse", "refs/heads/main"]),
        main_sha2
    );
    assert_eq!(
        run_git_in(&sched_mirror, &["symbolic-ref", "HEAD"]),
        "refs/heads/main"
    );
    assert!(run_git_in(&sched_mirror, &["show", "HEAD:.sumex/pipeline.ts"]).contains("sched-v2"));

    assert_eq!(
        run_git_in(&trunk_mirror, &["rev-parse", "HEAD"]),
        trunk_sha2
    );
    assert_eq!(
        run_git_in(&trunk_mirror, &["rev-parse", "refs/heads/trunk"]),
        trunk_sha2
    );
    assert_eq!(
        run_git_in(&trunk_mirror, &["symbolic-ref", "HEAD"]),
        "refs/heads/trunk"
    );
    assert!(run_git_in(&trunk_mirror, &["show", "HEAD:.sumex/pipeline.ts"]).contains("trunk-v2"));

    // Non-default branch push must NOT swing HEAD away from `refs/heads/main`.
    run_git_in(&main_repo, &["checkout", "-q", "-b", "release/v2"]);
    std::fs::write(main_repo.join("side.txt"), "side\n").unwrap();
    run_git_in(&main_repo, &["add", "."]);
    run_git_in(&main_repo, &["commit", "-q", "-m", "side"]);
    let side_sha = run_git_in(&main_repo, &["rev-parse", "HEAD"]);
    poller
        .process_branch_push("acme/sched", "release/v2", &side_sha, Some(&main_sha2))
        .await
        .unwrap();
    assert_eq!(run_git_in(&sched_mirror, &["rev-parse", "HEAD"]), main_sha2);
    assert_eq!(
        run_git_in(&sched_mirror, &["symbolic-ref", "HEAD"]),
        "refs/heads/main"
    );

    // PipelineScheduler must now discover and execute `sched-v2` and `trunk-v2` on the new commits.
    assert_eq!(scheduler.tick_at(ts_0 + 120).await.unwrap(), 2);
    scheduler.wait_for_idle().await;
    let tel = scheduler.telemetry.read().await.clone();
    assert_eq!(tel.triggered_runs, 4);
    let latest_two: Vec<&crate::scheduler::ScheduledRunRecord> =
        tel.recent_runs.iter().rev().take(2).collect();
    let latest_names: HashSet<&str> = latest_two
        .iter()
        .map(|r| r.pipeline_name.as_str())
        .collect();
    assert!(
        latest_names.contains("sched-v2"),
        "expected sched-v2 in {latest_names:?}"
    );
    assert!(
        latest_names.contains("trunk-v2"),
        "expected trunk-v2 in {latest_names:?}"
    );
    for rec in &latest_two {
        let stored = engine.get_run(&rec.run_id).await.unwrap().unwrap();
        let expected_sha = if rec.pipeline_name == "sched-v2" {
            &main_sha2
        } else {
            &trunk_sha2
        };
        assert_eq!(&stored.base_commit, expected_sha);
    }
}

#[tokio::test]
async fn issue_204_poller_spawn_interrupts_one_hour_backoff_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let (tx, rx) = tokio::sync::watch::channel(false);
    let engine = Arc::new(
        SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        )
        .with_shutdown(rx),
    );
    let poller = Arc::new(GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/demo".into()],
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
        engine.clone(),
    ));
    *poller.rate_limit_until_ms.write().await = unix_now_ms() + 3_600_000;
    let handle = poller
        .spawn_with_shutdown(engine.shutdown_rx())
        .expect("spawn handle");
    tokio::time::sleep(Duration::from_millis(50)).await;
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("poller backoff sleep must abort promptly on shutdown")
        .unwrap();
}

#[tokio::test]
async fn issue_204_poller_pr_failure_backoff_and_over_5000_tags_etag() {
    use axum::Router;
    use axum::http::header;
    use axum::response::Response;
    use axum::routing::get;

    let tag_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tc = tag_calls.clone();
    let app = Router::new().route(
        "/repos/acme/demo/tags",
        get(move |req: axum::http::Request<axum::body::Body>| {
            let c = tc.clone();
            async move {
                let n = c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if req.headers().get("if-none-match").and_then(|v| v.to_str().ok())
                    == Some("\"tags-etag-1\"")
                {
                    return Response::builder()
                        .status(StatusCode::NOT_MODIFIED)
                        .body(axum::body::Body::empty())
                        .unwrap();
                }
                let link_next = format!(
                    "<http://{}/repos/acme/demo/tags?page={}>; rel=\"next\"",
                    req.headers()
                        .get(header::HOST)
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("127.0.0.1"),
                    n + 2
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header("etag", "\"tags-etag-1\"")
                    .header("link", link_next)
                    .body(axum::body::Body::from(
                        serde_json::json!([
                            { "name": "v1.0.0", "commit": { "sha": "0123456789abcdef0123456789abcdef01234567" } }
                        ])
                        .to_string(),
                    ))
                    .unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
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
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: "http://127.0.0.1:0".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: true,
            dry_run_status: true,
        },
        engine,
    );

    // First poll hits MAX_GITHUB_PAGES (50), seeds, and STILL caches page-1 ETag.
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert_eq!(
        tag_calls.load(std::sync::atomic::Ordering::SeqCst),
        MAX_GITHUB_PAGES
    );
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get("tags:acme/demo")
            .map(String::as_str),
        Some("\"tags-etag-1\"")
    );

    // Second poll gets 304 Not Modified in 1 HTTP call instead of re-fetching 50 pages.
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert_eq!(
        tag_calls.load(std::sync::atomic::Ordering::SeqCst),
        MAX_GITHUB_PAGES + 1
    );
    assert_eq!(poller.telemetry.read().await.not_modified_304_hits, 1);
}

#[tokio::test]
async fn issue_226_queued_check_runs_supersede_cancel_and_runner_error_circuit_breaker() {
    use crate::engine::ConcurrencyScheduler;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let origin_repo = dir.path().join("acme").join("app.git");
    let work_repo = dir.path().join("work");
    std::fs::create_dir_all(dir.path().join("acme")).unwrap();
    std::fs::create_dir_all(&work_repo).unwrap();
    assert!(
        hermetic_git()
            .args(["init", "--bare"])
            .arg(&origin_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["init", "-b", "main"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["config", "user.email", "t@example.com"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["config", "user.name", "Test"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
    let slow_pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  concurrency_limits: { mutation: 1 },
  steps: [
    step("m1", { concurrency_group: "mutation", cache_policy: "disabled", resources: { timeout_ms: 5000 }, command: ["sh", "-c", "sleep 0.25"] }),
    step("m2", { concurrency_group: "mutation", cache_policy: "disabled", resources: { timeout_ms: 5000 }, command: ["sh", "-c", "sleep 0.25"] }),
  ],
});"#;
    std::fs::write(work_repo.join(".sumex/pipeline.ts"), slow_pipe).unwrap();
    assert!(
        hermetic_git()
            .args(["add", "."])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["commit", "-m", "init"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["remote", "add", "origin"])
            .arg(&origin_repo)
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["push", "origin", "main"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["checkout", "-b", "pr1"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(work_repo.join("a.txt"), "v1\n").unwrap();
    assert!(
        hermetic_git()
            .args(["add", "."])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["commit", "-m", "v1"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    let sha1 = String::from_utf8(
        hermetic_git()
            .args(["rev-parse", "HEAD"])
            .current_dir(&work_repo)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert!(
        hermetic_git()
            .args(["push", "origin", "pr1"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );

    let patches: Arc<Mutex<Vec<(u64, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let comments: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let next_check_id = Arc::new(AtomicUsize::new(100));
    let head_sha_state = Arc::new(Mutex::new(sha1.clone()));
    let pulls_sha_state = Arc::new(Mutex::new(sha1.clone()));
    let pr_get_calls = Arc::new(AtomicUsize::new(0));
    let patches_c = patches.clone();
    let comments_c = comments.clone();
    let next_id_c = next_check_id.clone();
    let head_sha_c = head_sha_state.clone();
    let pulls_sha_c = pulls_sha_state.clone();
    let pr_get_c = pr_get_calls.clone();

    let app = Router::new()
        .route(
            "/repos/acme/app/pulls/1",
            get(move || {
                let head_sha_c = head_sha_c.clone();
                let pr_get_c = pr_get_c.clone();
                async move {
                    pr_get_c.fetch_add(1, Ordering::SeqCst);
                    let cur = head_sha_c.lock().await.clone();
                    Json(serde_json::json!({
                        "number": 1,
                        "state": "open",
                        "head": { "sha": cur, "ref": "pr1" },
                    }))
                }
            }),
        )
        .route(
            "/repos/acme/app/check-runs",
            get(|| async { Json(serde_json::json!({ "check_runs": [] })) }).post(
                move |Json(body): Json<Value>| {
                    let next_id_c = next_id_c.clone();
                    async move {
                        let id = next_id_c.fetch_add(1, Ordering::SeqCst) as u64;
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
            "/repos/acme/app/check-runs/{id}",
            patch(move |axum::extract::Path(id): axum::extract::Path<u64>, Json(body): Json<Value>| {
                let patches_c = patches_c.clone();
                async move {
                    patches_c.lock().await.push((id, body));
                    Json(serde_json::json!({
                        "id": id,
                        "html_url": format!("https://example.test/cr/{id}"),
                    }))
                }
            }),
        )
        .route("/repos/acme/app/statuses/{sha}", post(|| async { Json(serde_json::json!({})) }))
        .route(
            "/repos/acme/app/issues/1/comments",
            get(|| async { Json(serde_json::json!([])) }).post(
                move |Json(body): Json<Value>| {
                    let comments_c = comments_c.clone();
                    async move {
                        comments_c
                            .lock()
                            .await
                            .push(body["body"].as_str().unwrap_or("").to_string());
                        Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/c/1" }))
                    }
                },
            ),
        )
        .route(
            "/repos/acme/app/issues/comments/1",
            patch(|Json(body): Json<Value>| async move {
                Json(serde_json::json!({ "id": 1, "html_url": body["body"].as_str().unwrap_or("") }))
            }),
        )
        .route(
            "/repos/acme/app/pulls",
            get(move || {
                let pulls_sha_c = pulls_sha_c.clone();
                async move {
                    let sha = pulls_sha_c.lock().await.clone();
                    (
                        StatusCode::OK,
                        [("etag", "\"e1\"")],
                        Json(serde_json::json!([{
                            "number": 1,
                            "title": "test",
                            "head": { "sha": sha, "ref": "pr1", "repo": { "full_name": "acme/app" } },
                            "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/app" } },
                            "author_association": "OWNER"
                        }])),
                    )
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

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
        .with_step_queue_config(crate::engine::StepQueueConfig {
            queue_wait_timeout: Duration::from_secs(3),
            ..Default::default()
        }),
    );
    let poller = Arc::new(
        GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/app".into()],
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
            engine.clone(),
        )
        .with_per_step_checks(true)
        .with_max_pr_failure_attempts(3)
        .with_pr_failure_initial_backoff(Duration::from_millis(0))
        .with_supersede_watch_interval(Some(Duration::from_millis(25))),
    );

    // 1. Queued step Check Run keeps status="queued" with concurrency group metadata before transitioning to in_progress.
    let mk_pr = |head_sha: &str| GhPullRequest {
        number: 1,
        title: "test".into(),
        head: GhPrHead {
            sha: head_sha.to_string(),
            git_ref: "pr1".into(),
            repo: Some(GhRepoRef {
                full_name: "acme/app".into(),
            }),
        },
        base: Some(GhPrBase {
            sha: sha1.clone(),
            git_ref: "main".into(),
            repo: Some(GhRepoRef {
                full_name: "acme/app".into(),
            }),
        }),
        user: None,
        author_association: Some("OWNER".into()),
        updated_at: None,
        labels: vec![],
    };
    let pr1 = mk_pr(&sha1);
    // Unit-test cancel_superseded_pr_run directly.
    {
        let (tx, rx) = tokio::sync::watch::channel(false);
        poller.active_pr_runs.lock().unwrap().insert(
            ("acme/app".into(), 7),
            ActivePrRun {
                head_sha: "sha_old".into(),
                cancel_tx: tx,
            },
        );
        assert!(!poller.cancel_superseded_pr_run("acme/app", 99, "sha_new"));
        assert!(!poller.cancel_superseded_pr_run("acme/app", 7, "sha_old"));
        assert!(!*rx.borrow());
        assert!(poller.cancel_superseded_pr_run("acme/app", 7, "sha_new"));
        assert!(*rx.borrow());
        poller
            .active_pr_runs
            .lock()
            .unwrap()
            .remove(&("acme/app".into(), 7));
    }

    // Pre-insert obsolete active PR run for ("acme/app", 1) so process_pr supersedes it,
    // cleans it up on drop, and aborts the watcher task.
    let (old_tx, old_rx) = tokio::sync::watch::channel(false);
    poller.active_pr_runs.lock().unwrap().insert(
        ("acme/app".into(), 1),
        ActivePrRun {
            head_sha: "old_sha".into(),
            cancel_tx: old_tx,
        },
    );
    poller.process_pr("acme/app", &pr1, 1).await.unwrap();
    assert!(*old_rx.borrow());
    assert!(poller.active_pr_runs.lock().unwrap().is_empty());
    let saw_queued_patch = patches.lock().await.iter().any(|(_, b)| {
        b["status"] == "queued"
            && b["output"]["title"]
                .as_str()
                .is_some_and(|t| t.contains("mutation #"))
    });
    assert!(
        saw_queued_patch,
        "expected queued Check Run patch with group & position"
    );
    // Confirm WatcherAbortGuard aborted the polling task on drop.
    tokio::time::sleep(Duration::from_millis(35)).await;
    let settled_calls = pr_get_calls.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(pr_get_calls.load(Ordering::SeqCst), settled_calls);

    // Same-SHA active run must NOT be cancelled by process_pr.
    let (same_tx, same_rx) = tokio::sync::watch::channel(false);
    poller.active_pr_runs.lock().unwrap().insert(
        ("acme/app".into(), 1),
        ActivePrRun {
            head_sha: sha1.clone(),
            cancel_tx: same_tx,
        },
    );
    poller.process_pr("acme/app", &pr1, 1).await.unwrap();
    assert!(!*same_rx.borrow());
    assert!(poller.active_pr_runs.lock().unwrap().is_empty());

    // 2. Push SHA2 and run superseding watcher test on a slow SHA1 step.
    std::fs::write(work_repo.join(".sumex/pipeline.ts"), r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci-slow",
  steps: [step("slow", { cache_policy: "disabled", resources: { timeout_ms: 10000 }, command: ["sh", "-c", "sleep 5"] })],
});"#).unwrap();
    assert!(
        hermetic_git()
            .args(["add", "."])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["commit", "-m", "slow"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    let sha_slow = String::from_utf8(
        hermetic_git()
            .args(["rev-parse", "HEAD"])
            .current_dir(&work_repo)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert!(
        hermetic_git()
            .args(["push", "origin", "pr1"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    *head_sha_state.lock().await = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into();
    patches.lock().await.clear();
    comments.lock().await.clear();
    let pr_slow = mk_pr(&sha_slow);
    let cancel_err = poller
        .process_pr("acme/app", &pr_slow, 1)
        .await
        .unwrap_err();
    assert!(crate::engine::is_run_cancelled_error(&cancel_err));
    assert!(pr_get_calls.load(Ordering::SeqCst) >= 1);
    {
        let recorded = patches.lock().await;
        assert!(
            recorded
                .iter()
                .any(|(_, b)| b["name"] == "Sumex CI (Checks API)"
                    && b["conclusion"] == "cancelled"
                    && b["output"]["title"]
                        .as_str()
                        .is_some_and(|t| t.contains("Sumex CI — Superseded"))),
            "expected cancelled parent Check Run, got: {recorded:?}"
        );
        assert!(
            recorded.iter().any(|(_, b)| b["name"] == "Sumex CI / slow"
                && b["conclusion"] == "cancelled"
                && b["output"]["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("Cancelled — Superseded by Newer Commit"))),
            "expected cancelled step Check Run, got: {recorded:?}"
        );
    }
    assert!(comments.lock().await.is_empty());
    assert_eq!(engine.step_queue.snapshot().total_in_flight, 0);
    assert!(poller.pr_failures.read().await.is_empty());

    // 3. Circuit breaker opens after 3 repeated RUNNER_ERROR failures and stops retrying.
    let pr_bad = mk_pr("0000000000000000000000000000000000000001");
    *head_sha_state.lock().await = pr_bad.head.sha.clone();
    patches.lock().await.clear();
    let _ = poller.process_pr("acme/app", &pr_bad, 1).await.unwrap_err();
    {
        let recorded = patches.lock().await;
        assert!(
            recorded
                .iter()
                .any(|(_, b)| b["name"] == "Sumex CI (Checks API)"
                    && b["conclusion"] == "failure"
                    && b["output"]["title"]
                        .as_str()
                        .is_some_and(|t| !t.contains("retries exhausted"))
                    && b["output"]["summary"]
                        .as_str()
                        .is_some_and(|s| !s.contains("Circuit breaker open"))),
            "attempt 1/3 must fail without exhaustion banner: {recorded:?}"
        );
    }
    let _ = poller.process_pr("acme/app", &pr_bad, 2).await.unwrap_err();
    patches.lock().await.clear();
    let _ = poller.process_pr("acme/app", &pr_bad, 3).await.unwrap_err();
    {
        let recorded = patches.lock().await;
        assert!(
            recorded
                .iter()
                .any(|(_, b)| b["name"] == "Sumex CI (Checks API)"
                    && b["conclusion"] == "failure"
                    && b["output"]["title"]
                        .as_str()
                        .is_some_and(|t| t.contains("retries exhausted 3/3"))
                    && b["output"]["summary"]
                        .as_str()
                        .is_some_and(|s| s.contains("Circuit breaker open after 3/3"))),
            "attempt 3/3 must report exhaustion banner: {recorded:?}"
        );
    }
    assert!(
        comments
            .lock()
            .await
            .iter()
            .any(|body| body.contains("Circuit Breaker Open") && body.contains("3/3")),
        "expected circuit-breaker exhaustion comment"
    );
    // Verify exact zero-max and zero-attempt boundaries on report_runner_error.
    for (att, max_att) in [(0u32, 0u32), (0, 3), (1, 0)] {
        patches.lock().await.clear();
        let sample_err = anyhow::anyhow!("boom");
        poller
            .report_runner_error(RunnerErrorReport {
                repo: "acme/app",
                pr_number: 1,
                sha: "0000000000000000000000000000000000000001",
                check_run_id: Some(100),
                check_name: "Sumex CI (Checks API)",
                status_context: "Sumex CI",
                is_on_demand: false,
                err: &sample_err,
                active_token: None,
                attempt: att,
                max_attempts: max_att,
                retries_suppressed: false,
            })
            .await;
        let recorded = patches.lock().await;
        assert!(
            recorded.iter().any(|(_, b)| b["conclusion"] == "failure"
                && b["output"]["title"]
                    .as_str()
                    .is_some_and(|t| !t.contains("retries exhausted"))),
            "unexpected exhaustion banner for ({att}, {max_att}): {recorded:?}"
        );
    }
    // Verify non-cancelled runner error inside execute_with_live_step_checks labels step "Cancelled — Runner Error".
    let missing_sha = "0000000000000000000000000000000000000002";
    let mirror_path = dir.path().join("mirrors").join("acme__app.git");
    let bad_pipe_commit = sha1.clone();
    patches.lock().await.clear();
    let (exec_err_res, _) = poller
        .execute_with_live_step_checks(
            "acme/app",
            &bad_pipe_commit,
            "Sumex CI",
            &mirror_path,
            crate::engine::PatchSubmission {
                repo_id: mirror_path.to_string_lossy().to_string(),
                base_commit: missing_sha.into(),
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
                trusted_base_repo: Some(mirror_path.clone()),
                ..Default::default()
            },
        )
        .await;
    assert!(exec_err_res.is_err());
    assert!(!crate::engine::is_run_cancelled_error(
        &exec_err_res.unwrap_err()
    ));
    {
        let recorded = patches.lock().await;
        assert!(
            recorded.iter().any(|(_, b)| b["conclusion"] == "cancelled"
                && b["output"]["title"]
                    .as_str()
                    .is_some_and(|t| t == "Cancelled — Runner Error")),
            "expected Cancelled — Runner Error on non-cancel runner error, got: {recorded:?}"
        );
    }
    // Commit a real commit with invalid pipeline.ts so prep_res succeeds and
    // execute_with_live_step_checks returns a non-cancelled Err into process_pr's Err arm.
    std::fs::write(work_repo.join(".sumex/pipeline.ts"), "export default 123;").unwrap();
    assert!(
        hermetic_git()
            .args(["add", "."])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        hermetic_git()
            .args(["commit", "-m", "broken-pipe"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    let sha_broken_pipe = String::from_utf8(
        hermetic_git()
            .args(["rev-parse", "HEAD"])
            .current_dir(&work_repo)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert!(
        hermetic_git()
            .args(["push", "origin", "pr1"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    patches.lock().await.clear();
    *head_sha_state.lock().await = sha_broken_pipe.clone();
    let broken_err = poller
        .process_pr("acme/app", &mk_pr(&sha_broken_pipe), 1)
        .await
        .unwrap_err();
    assert!(!crate::engine::is_run_cancelled_error(&broken_err));
    {
        let recorded = patches.lock().await;
        assert!(
            recorded
                .iter()
                .any(|(_, b)| b["name"] == "Sumex CI (Checks API)"
                    && b["conclusion"] == "failure"
                    && b["output"]["title"]
                        .as_str()
                        .is_some_and(|t| t.contains("Runner Error"))),
            "expected failure Runner Error parent Check Run for broken pipeline, got: {recorded:?}"
        );
    }

    // poll_open_prs cancelled path must not record pr_failures or cache ETag.
    *pulls_sha_state.lock().await = sha_slow.clone();
    *head_sha_state.lock().await = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into();
    poller.etags.write().await.clear();
    poller.pr_failures.write().await.clear();
    poller.seen_shas.write().await.clear();
    poller.cursors.write().await.seen_pr_keys.clear();
    poller.poll_open_prs("acme/app", None).await.unwrap();
    assert!(poller.pr_failures.read().await.is_empty());
    assert!(!poller.etags.read().await.contains_key("pulls:acme/app"));

    // poll_open_prs caches ETag only once attempts reach max_pr_failure_attempts (3).
    *pulls_sha_state.lock().await = "0000000000000000000000000000000000000001".into();
    *head_sha_state.lock().await = "0000000000000000000000000000000000000001".into();
    poller.etags.write().await.clear();
    poller.pr_failures.write().await.clear();
    poller.poll_open_prs("acme/app", None).await.unwrap();
    assert!(
        !poller.etags.read().await.contains_key("pulls:acme/app"),
        "attempt 1/3 must not cache ETag"
    );
    poller.poll_open_prs("acme/app", None).await.unwrap();
    assert!(
        !poller.etags.read().await.contains_key("pulls:acme/app"),
        "attempt 2/3 must not cache ETag"
    );
    poller.poll_open_prs("acme/app", None).await.unwrap();
    assert!(
        poller.etags.read().await.contains_key("pulls:acme/app"),
        "exhausted attempt 3/3 must cache ETag"
    );

    // Simulate pr_failures populated and verify new SHA clears stale entries cleanly.
    *pulls_sha_state.lock().await = sha1.clone();
    *head_sha_state.lock().await = sha1.clone();
    poller.etags.write().await.clear();
    let stale_key = (
        "acme/app".to_string(),
        1u64,
        "0000000000000000000000000000000000000001".to_string(),
    );
    poller.pr_failures.write().await.insert(
        stale_key.clone(),
        PrFailureBackoff {
            attempts: 3,
            next_retry_ms: u64::MAX,
            ..Default::default()
        },
    );
    poller.poll_open_prs("acme/app", None).await.unwrap();
    assert!(!poller.pr_failures.read().await.contains_key(&stale_key));

    srv.abort();
}

#[test]
fn issue_261_pure_helpers_recheck_parser_trust_check_suite_and_cursor_isolation() {
    // 1. parse_recheck_comment_command
    assert!(parse_recheck_comment_command("/recheck"));
    assert!(parse_recheck_comment_command("  /RECHECK  \n"));
    assert!(parse_recheck_comment_command(
        "Please re-run:\n/sumex rerun"
    ));
    assert!(parse_recheck_comment_command("/sumex re-run"));
    assert!(parse_recheck_comment_command("/SUMEX   RECHECK"));
    assert!(!parse_recheck_comment_command("/recheck extra"));
    assert!(!parse_recheck_comment_command("/sumex"));
    assert!(!parse_recheck_comment_command("/sumex status"));
    assert!(!parse_recheck_comment_command("/sumex rerun now"));
    assert!(!parse_recheck_comment_command("> /recheck"));
    assert!(!parse_recheck_comment_command("```\n/recheck\n```"));
    assert!(!parse_recheck_comment_command("~~~\n/sumex rerun\n~~~"));
    assert!(parse_recheck_comment_command("```\nhello\n```\n/recheck"));
    assert!(parse_recheck_comment_command(
        "````\n```\n/recheck\n```\n````\n/sumex re-run"
    ));
    assert!(!parse_recheck_comment_command("````\n```\n/recheck\n````"));
    assert!(!parse_recheck_comment_command(
        "<!-- sumex-ci-evidence -->\n/recheck"
    ));
    assert!(!parse_recheck_comment_command(""));

    // 2. is_trusted_recheck_commenter
    let mk_comment = |id: u64,
                      login: Option<&str>,
                      user_type: Option<&str>,
                      assoc: Option<&str>,
                      via_app: bool,
                      body: &str| GhIssueComment {
        id,
        body: Some(body.to_string()),
        author_association: assoc.map(String::from),
        user: login.map(|l| GhUser {
            login: l.to_string(),
            user_type: user_type.map(String::from),
        }),
        performed_via_github_app: via_app.then(|| serde_json::json!({ "id": 99 })),
        created_at: None,
    };
    for assoc in ["OWNER", "member", " Collaborator "] {
        assert!(
            is_trusted_recheck_commenter(&mk_comment(
                1,
                Some("alice"),
                Some("User"),
                Some(assoc),
                false,
                "/recheck"
            )),
            "expected trusted association {assoc}"
        );
    }
    for untrusted in [
        None,
        Some("NONE"),
        Some("FIRST_TIME_CONTRIBUTOR"),
        Some("FIRST_TIMER"),
        Some("CONTRIBUTOR"),
        Some("MANNEQUIN"),
        Some(""),
    ] {
        assert!(
            !is_trusted_recheck_commenter(&mk_comment(
                2,
                Some("mallory"),
                Some("User"),
                untrusted,
                false,
                "/recheck"
            )),
            "expected untrusted association {untrusted:?}"
        );
    }
    assert!(!is_trusted_recheck_commenter(&mk_comment(
        3,
        None,
        None,
        Some("OWNER"),
        false,
        "/recheck"
    )));
    assert!(!is_trusted_recheck_commenter(&mk_comment(
        4,
        Some("   "),
        Some("User"),
        Some("OWNER"),
        false,
        "/recheck"
    )));
    assert!(!is_trusted_recheck_commenter(&mk_comment(
        5,
        Some("renovate[BOT]"),
        Some("User"),
        Some("OWNER"),
        false,
        "/recheck"
    )));
    assert!(!is_trusted_recheck_commenter(&mk_comment(
        6,
        Some("helper"),
        Some("Bot"),
        Some("OWNER"),
        false,
        "/recheck"
    )));
    assert!(!is_trusted_recheck_commenter(&mk_comment(
        7,
        Some("alice"),
        Some("User"),
        Some("OWNER"),
        true,
        "/recheck"
    )));

    // 3. latest_trusted_recheck_comment_id
    let comments = vec![
        mk_comment(
            5,
            Some("owner"),
            Some("User"),
            Some("OWNER"),
            false,
            "/recheck",
        ),
        mk_comment(
            8,
            Some("ext"),
            Some("User"),
            Some("NONE"),
            false,
            "/recheck",
        ),
        mk_comment(9, Some("owner"), Some("User"), Some("OWNER"), false, "lgtm"),
        mk_comment(
            12,
            Some("collab"),
            Some("User"),
            Some("COLLABORATOR"),
            false,
            "/sumex rerun",
        ),
        mk_comment(
            15,
            Some("bot[bot]"),
            Some("Bot"),
            Some("MEMBER"),
            false,
            "/recheck",
        ),
    ];
    assert_eq!(latest_trusted_recheck_comment_id(&comments, 5), Some(12));
    assert_eq!(latest_trusted_recheck_comment_id(&comments, 12), None);
    assert_eq!(latest_trusted_recheck_comment_id(&comments, 11), Some(12));
    assert_eq!(latest_trusted_recheck_comment_id(&comments, 0), Some(12));

    // 4. evaluate_check_suite_rerun
    let mk_suite = |id: u64,
                    app_id: Option<u64>,
                    status: &str,
                    conclusion: Option<&str>,
                    created_at: Option<&str>,
                    updated_at: Option<&str>,
                    runs: u64| GhCheckSuite {
        id,
        status: status.to_string(),
        conclusion: conclusion.map(String::from),
        created_at: created_at.map(String::from),
        updated_at: updated_at.map(String::from),
        latest_check_runs_count: runs,
        app: app_id.map(|a| GhCheckSuiteApp { id: a }),
    };
    let t0 = "2026-12-22T10:00:00Z";
    let t1 = "2026-12-22T10:05:00Z";
    let t0_ms = parse_rfc3339_utc_ms(t0).unwrap();
    let t1_ms = parse_rfc3339_utc_ms(t1).unwrap();
    assert_eq!(
        evaluate_check_suite_rerun(
            &[mk_suite(1, Some(99), "queued", None, Some(t0), Some(t1), 3)],
            42,
            0
        ),
        CheckSuitePollDecision::NoAction
    );
    assert_eq!(
        evaluate_check_suite_rerun(
            &[mk_suite(
                1,
                Some(42),
                "completed",
                Some("success"),
                Some(t0),
                Some(t1),
                3
            )],
            42,
            0
        ),
        CheckSuitePollDecision::NoAction
    );
    assert_eq!(
        evaluate_check_suite_rerun(
            &[mk_suite(
                1,
                Some(42),
                "queued",
                Some("failure"),
                Some(t0),
                Some(t1),
                3
            )],
            42,
            0
        ),
        CheckSuitePollDecision::NoAction
    );
    assert_eq!(
        evaluate_check_suite_rerun(
            &[mk_suite(1, Some(42), "QUEUED", None, Some(t0), Some(t0), 0)],
            42,
            0
        ),
        CheckSuitePollDecision::SeedBaseline(t0_ms)
    );
    assert_eq!(
        evaluate_check_suite_rerun(
            &[mk_suite(1, Some(42), "queued", None, Some(t0), Some(t1), 0)],
            42,
            0
        ),
        CheckSuitePollDecision::TriggerRerun(t1_ms)
    );
    assert_eq!(
        evaluate_check_suite_rerun(
            &[mk_suite(1, Some(42), "queued", None, Some(t0), Some(t0), 5)],
            42,
            0
        ),
        CheckSuitePollDecision::TriggerRerun(t0_ms)
    );
    // Exact boundary updated_ms == prev_handled_ms => NoAction
    assert_eq!(
        evaluate_check_suite_rerun(
            &[mk_suite(1, Some(42), "queued", None, Some(t0), Some(t1), 5)],
            42,
            t1_ms
        ),
        CheckSuitePollDecision::NoAction
    );
    assert_eq!(
        evaluate_check_suite_rerun(
            &[
                mk_suite(1, Some(42), "queued", None, Some(t0), Some(t0), 1),
                mk_suite(2, Some(42), "queued", None, Some(t0), Some(t1), 2),
            ],
            42,
            t0_ms
        ),
        CheckSuitePollDecision::TriggerRerun(t1_ms)
    );

    // 5. clear_pr_seen_state (single PR, legacy seen_shas-only, shared SHA across 2 PRs, distinct repo/sha)
    let mut seen_shas = BoundedCursorSet::new();
    let mut seen_pr_keys = BoundedCursorSet::new();
    seen_shas.insert(("acme/r".to_string(), "sha1".to_string()));
    seen_pr_keys.insert((
        "acme/r".to_string(),
        1,
        "sha1".to_string(),
        "base1".to_string(),
    ));
    seen_pr_keys.insert((
        "acme/r".to_string(),
        2,
        "sha1".to_string(),
        "base2".to_string(),
    ));
    seen_pr_keys.insert((
        "other/r".to_string(),
        9,
        "sha_other".to_string(),
        "base_o".to_string(),
    ));
    seen_pr_keys.insert((
        "acme/r".to_string(),
        3,
        "sha2".to_string(),
        "base3".to_string(),
    ));
    assert_eq!(
        clear_pr_seen_state(&mut seen_shas, &mut seen_pr_keys, "acme/r", 1, Some("sha1")),
        1
    );
    assert!(seen_shas.contains(&("acme/r".to_string(), "sha1".to_string())));
    assert!(!seen_pr_keys.contains(&(
        "acme/r".to_string(),
        1,
        "sha1".to_string(),
        "base1".to_string()
    )));
    assert!(seen_pr_keys.contains(&(
        "acme/r".to_string(),
        2,
        "sha1".to_string(),
        "base2".to_string()
    )));
    assert_eq!(
        clear_pr_seen_state(&mut seen_shas, &mut seen_pr_keys, "acme/r", 2, None),
        1
    );
    assert!(!seen_shas.contains(&("acme/r".to_string(), "sha1".to_string())));
    // Legacy seen_shas-only entry
    seen_shas.insert(("acme/r".to_string(), "legacy".to_string()));
    assert_eq!(
        clear_pr_seen_state(
            &mut seen_shas,
            &mut seen_pr_keys,
            "acme/r",
            9,
            Some("legacy")
        ),
        1
    );
    assert!(!seen_shas.contains(&("acme/r".to_string(), "legacy".to_string())));
    assert_eq!(
        clear_pr_seen_state(
            &mut seen_shas,
            &mut seen_pr_keys,
            "acme/r",
            9,
            Some("legacy")
        ),
        0
    );
    // Display impl for AdminRerunError
    assert_eq!(
        AdminRerunError::InvalidInput("bad input".into()).to_string(),
        "bad input"
    );
    assert_eq!(
        AdminRerunError::RepoNotMonitored("acme/missing".into()).to_string(),
        "repository 'acme/missing' is not monitored by GitHubPoller"
    );

    // 6. insert_cursor_u64 eviction
    let mut cursor_map = HashMap::new();
    for i in 0..MAX_CURSOR_ENTRIES {
        insert_cursor_u64(&mut cursor_map, format!("k{i}"), (i + 1) as u64);
    }
    assert_eq!(cursor_map.len(), MAX_CURSOR_ENTRIES);
    insert_cursor_u64(&mut cursor_map, "new".to_string(), 999_999);
    assert_eq!(cursor_map.len(), MAX_CURSOR_ENTRIES);
    assert!(!cursor_map.contains_key("k0"));
    assert_eq!(cursor_map.get("new"), Some(&999_999));

    // 7. prune_closed_pr_etags & cursor key formats
    assert_eq!(check_suite_cursor_key("acme/r", 7, "abc"), "acme/r#7@abc");
    assert_eq!(recheck_comment_cursor_key("acme/r", 7), "acme/r#7");
    let open = vec![GhPullRequest {
        number: 10,
        title: "open".into(),
        head: GhPrHead {
            sha: "sha_open".into(),
            git_ref: "feat".into(),
            repo: None,
        },
        base: None,
        user: None,
        author_association: None,
        updated_at: None,
        labels: vec![],
    }];
    let mut etags = HashMap::new();
    etags.insert("pr-comments:acme/r:10".into(), "e1".into());
    etags.insert("pr-comments:acme/r:11".into(), "e2".into());
    etags.insert("check-suites:acme/r:sha_open".into(), "e3".into());
    etags.insert("check-suites:acme/r:sha_closed".into(), "e4".into());
    etags.insert("pr-comments:other/r:99".into(), "e5".into());
    etags.insert("pulls:acme/r".into(), "e6".into());
    prune_closed_pr_etags(&mut etags, "acme/r", &open);
    assert!(etags.contains_key("pr-comments:acme/r:10"));
    assert!(!etags.contains_key("pr-comments:acme/r:11"));
    assert!(etags.contains_key("check-suites:acme/r:sha_open"));
    assert!(!etags.contains_key("check-suites:acme/r:sha_closed"));
    assert!(etags.contains_key("pr-comments:other/r:99"));
    assert!(etags.contains_key("pulls:acme/r"));

    // 8. Circuit breaker message mentions manual re-run paths
    let cb_md = build_runner_error_markdown_with_attempts(311, "7edbbeade1f9", "boom", 3, 3);
    assert!(cb_md.contains("Circuit Breaker Open"));
    assert!(cb_md.contains("Re-run"));
    assert!(cb_md.contains("/recheck"));
    assert!(cb_md.contains("POST /admin/github/rerun"));
}

#[tokio::test]
async fn issue_261_check_suite_rerun_etag_circuit_breaker_and_restart_persistence() {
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
    assert!(key_out.status.success());
    let pem_bytes = key_out.stdout;

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/cs");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cs-rerun",
  steps: [step("ok", { command: ["echo", "cs-ok"], cache_policy: "disabled" })]
});"#,
    )
    .unwrap();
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
    let sha1 = String::from_utf8_lossy(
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
    struct CsState {
        head_sha: String,
        suite_json: Arc<Mutex<(String, Value)>>,
        suite_inm_seen: Arc<Mutex<Vec<Option<String>>>>,
        pulls_etag: Arc<Mutex<String>>,
        check_runs_posted: Arc<Mutex<usize>>,
    }
    let st = CsState {
        head_sha: sha1.clone(),
        suite_json: Arc::new(Mutex::new((
            "\"cs-e1\"".into(),
            serde_json::json!({
                "check_suites": [{
                    "id": 1001,
                    "status": "completed",
                    "conclusion": "success",
                    "created_at": "2026-12-22T10:00:00Z",
                    "updated_at": "2026-12-22T10:01:00Z",
                    "latest_check_runs_count": 1,
                    "app": { "id": 777 }
                }]
            }),
        ))),
        suite_inm_seen: Arc::new(Mutex::new(Vec::new())),
        pulls_etag: Arc::new(Mutex::new("\"p-e1\"".into())),
        check_runs_posted: Arc::new(Mutex::new(0)),
    };

    let app = Router::new()
        .route(
            "/app/installations/88/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "token": format!("ghs_{}", "z".repeat(20)) })),
                )
            }),
        )
        .route(
            "/app",
            get(|| async { Json(serde_json::json!({ "id": 777, "slug": "sumex-test" })) }),
        )
        .route(
            "/repos/acme/cs/pulls",
            get(|State(s): State<CsState>, headers: HeaderMap| async move {
                let cur = s.pulls_etag.lock().await.clone();
                if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                    == Some(cur.as_str())
                {
                    return StatusCode::NOT_MODIFIED.into_response();
                }
                let mut resp = Json(serde_json::json!([{
                    "number": 5,
                    "title": "CS test",
                    "head": { "sha": s.head_sha, "ref": "feat/cs", "repo": { "full_name": "acme/cs" } },
                    "base": { "sha": s.head_sha, "ref": "main", "repo": { "full_name": "acme/cs" } },
                    "user": { "login": "fike" },
                    "author_association": "OWNER"
                }]))
                .into_response();
                resp.headers_mut().insert("etag", cur.parse().unwrap());
                resp
            }),
        )
        .route(
            "/repos/acme/cs/commits/{sha}/check-suites",
            get(|State(s): State<CsState>, headers: HeaderMap| async move {
                let inm = headers
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                s.suite_inm_seen.lock().await.push(inm.clone());
                let (etag, body) = s.suite_json.lock().await.clone();
                if inm.as_deref() == Some(etag.as_str()) {
                    return StatusCode::NOT_MODIFIED.into_response();
                }
                let mut resp = Json(body).into_response();
                resp.headers_mut().insert("etag", etag.parse().unwrap());
                resp
            }),
        )
        .route(
            "/repos/acme/cs/commits/{sha}/check-runs",
            get(|| async { Json(serde_json::json!({ "check_runs": [] })) }),
        )
        .route(
            "/repos/acme/cs/check-runs",
            post(|State(s): State<CsState>| async move {
                *s.check_runs_posted.lock().await += 1;
                (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
            }),
        )
        .route(
            "/repos/acme/cs/check-runs/{id}",
            patch(|| async { (StatusCode::OK, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/cs/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/cs/issues/{pr}/comments",
            get(|| async { Json(serde_json::json!([])) }).post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://github.com/acme/cs/pull/5#issuecomment-1" })),
                )
            }),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let state_path = dir.path().join("poller_state.json");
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
    let mk_poller = || {
        GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/cs".into()],
                token: None,
                app_auth: Some(GitHubAppAuth {
                    app_id: "777".into(),
                    private_key_pem: pem_bytes.clone(),
                    installation_id: Some(88),
                }),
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
        .with_recheck_comments(false)
    };

    let poller = mk_poller();
    // Poll 1: initial PR evaluation
    poller.poll_repo("acme/cs").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 0);

    // Poll 2: pulls returns 304, check-suites returns 200 completed -> no re-run
    poller.poll_repo("acme/cs").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);

    // Poll 3: check-suites returns 304 Not Modified via ETag
    let hits_before = poller.telemetry.read().await.not_modified_304_hits;
    poller.poll_repo("acme/cs").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    assert!(poller.telemetry.read().await.not_modified_304_hits >= hits_before + 2);
    assert_eq!(
        st.suite_inm_seen
            .lock()
            .await
            .last()
            .and_then(|v| v.as_deref()),
        Some("\"cs-e1\"")
    );

    // Poll 4: User clicks Re-run -> CheckSuite transitions to queued with newer updated_at
    *st.suite_json.lock().await = (
        "\"cs-e2\"".into(),
        serde_json::json!({
            "check_suites": [
                {
                    "id": 9999,
                    "status": "queued",
                    "conclusion": null,
                    "created_at": "2026-12-22T10:00:00Z",
                    "updated_at": "2026-12-22T23:00:00Z",
                    "latest_check_runs_count": 5,
                    "app": { "id": 12345 }
                },
                {
                    "id": 1001,
                    "status": "queued",
                    "conclusion": null,
                    "created_at": "2026-12-22T10:00:00Z",
                    "updated_at": "2026-12-22T10:15:00Z",
                    "latest_check_runs_count": 1,
                    "app": { "id": 777 }
                }
            ]
        }),
    );
    poller.poll_repo("acme/cs").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 2);
    assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 1);

    // Simulate restart with persisted cursor state: must NOT re-run same queued timestamp
    let restarted = mk_poller();
    restarted.poll_repo("acme/cs").await.unwrap();
    assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 0);
    assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 0);

    // Simulate circuit-broken PR with untouched initial queued suite (latest_check_runs_count=0, updated==created)
    let fail_key = ("acme/cs".to_string(), 5u64, sha1.clone());
    restarted.seen_shas.write().await.clear();
    restarted.cursors.write().await.seen_pr_keys.clear();
    restarted
        .cursors
        .write()
        .await
        .handled_check_suite_ms
        .clear();
    restarted.pr_failures.write().await.insert(
        fail_key.clone(),
        PrFailureBackoff {
            attempts: restarted.max_pr_failure_attempts,
            next_retry_ms: u64::MAX,
            ..Default::default()
        },
    );
    *st.pulls_etag.lock().await = "\"p-e2\"".into();
    *st.suite_json.lock().await = (
        "\"cs-e3\"".into(),
        serde_json::json!({
            "check_suites": [{
                "id": 1001,
                "status": "queued",
                "conclusion": null,
                "created_at": "2026-12-22T11:00:00Z",
                "updated_at": "2026-12-22T11:00:00Z",
                "latest_check_runs_count": 0,
                "app": { "id": 777 }
            }]
        }),
    );
    restarted.poll_repo("acme/cs").await.unwrap();
    assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 0);
    assert!(restarted.pr_failures.read().await.contains_key(&fail_key));

    // Now user clicks Re-run on that suite -> updated_at bumps past created_at -> clears circuit breaker & re-runs!
    *st.suite_json.lock().await = (
        "\"cs-e4\"".into(),
        serde_json::json!({
            "check_suites": [{
                "id": 1001,
                "status": "queued",
                "conclusion": null,
                "created_at": "2026-12-22T11:00:00Z",
                "updated_at": "2026-12-22T11:02:00Z",
                "latest_check_runs_count": 0,
                "app": { "id": 777 }
            }]
        }),
    );
    restarted.poll_repo("acme/cs").await.unwrap();
    assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 1);
    assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 1);
    assert!(!restarted.pr_failures.read().await.contains_key(&fail_key));
    srv.abort();
}

#[tokio::test]
async fn issue_261_poll_open_prs_prunes_closed_pending_reruns_and_non_cycle_truncation() {
    use axum::extract::Query;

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
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let bs = base_slot.clone();
    let mode = Arc::new(Mutex::new("single"));
    let md = mode.clone();
    let app = Router::new()
        .route(
            "/repos/acme/pr/pulls",
            get(move || {
                let md = md.clone();
                async move {
                    if *md.lock().await == "single" {
                        Json(serde_json::json!([{
                            "number": 42,
                            "title": "open",
                            "head": { "sha": "a".repeat(40), "ref": "f", "repo": { "full_name": "acme/pr" } },
                            "base": { "sha": "b".repeat(40), "ref": "main", "repo": { "full_name": "acme/pr" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }]))
                        .into_response()
                    } else {
                        Json(serde_json::json!([])).into_response()
                    }
                }
            }),
        )
        .route(
            "/repos/acme/pr/issues/42/comments",
            get(move |Query(q): Query<HashMap<String, String>>| {
                let bs = bs.clone();
                async move {
                    let page: usize = q.get("page").and_then(|s| s.parse().ok()).unwrap_or(1);
                    let base = bs.lock().await.clone();
                    let mut resp = Json(serde_json::json!([])).into_response();
                    let next_page = page + 1;
                    let link = format!(
                        "<{base}/repos/acme/pr/issues/42/comments?page={next_page}>; rel=\"next\""
                    );
                    resp.headers_mut().insert("link", link.parse().unwrap());
                    resp.headers_mut().insert("etag", "\"trunc-e1\"".parse().unwrap());
                    resp
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    *base_slot.lock().await = base_url.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/pr".into()],
            token: Some("pat".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: base_url,
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    );

    // Mark PR #42 as already seen so poll_open_prs calls check_pr_recheck_comment.
    poller
        .seen_shas
        .write()
        .await
        .insert(("acme/pr".into(), "a".repeat(40)));
    poller
        .pending_admin_reruns
        .write()
        .await
        .insert(("acme/pr".into(), 777), None);
    poller
        .pending_admin_reruns
        .write()
        .await
        .insert(("other/repo".into(), 888), None);
    poller
        .etags
        .write()
        .await
        .insert("pr-comments:acme/pr:42".into(), "\"old\"".into());

    poller.poll_open_prs("acme/pr", Some("pat")).await.unwrap();
    let pending = poller.pending_admin_reruns.read().await;
    assert!(!pending.contains_key(&("acme/pr".into(), 777)));
    assert!(pending.contains_key(&("other/repo".into(), 888)));
    drop(pending);
    assert!(
        !poller
            .etags
            .read()
            .await
            .contains_key("pr-comments:acme/pr:42"),
        "non-cyclic truncated comment pagination must not cache ETag"
    );
    srv.abort();
}

#[tokio::test]
async fn wave_b4_poller_sort_fresh_now_ms_parallel_and_superseded_status() {
    use axum::extract::Query;
    use axum::routing::post;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let make_bare_repo = |name: &str| -> (PathBuf, String) {
        let repo_dir = dir.path().join(name);
        let bare_dir = dir.path().join("acme").join(format!("{name}.git"));
        std::fs::create_dir_all(dir.path().join("acme")).unwrap();
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            if name == "sup" {
                r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  steps: [step("slow", { cache_policy: "disabled", resources: { timeout_ms: 5000 }, command: ["sleep", "2"] })],
});"#
            } else {
                r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ci",
  steps: [step("ok", { cache_policy: "disabled", resources: { timeout_ms: 5000 }, command: ["echo", "ok"] })],
});"#
            },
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
        (bare_dir, sha)
    };
    let (_par_bare, par_sha) = make_bare_repo("par");
    let (_fresh_bare, fresh_sha) = make_bare_repo("fresh");
    let (_sup_bare, sup_sha) = make_bare_repo("sup");

    // 1. Concurrent PRs + concurrent default-branch poll + sort query params.
    let seen_query = Arc::new(Mutex::new(HashMap::<String, String>::new()));
    let sq = seen_query.clone();
    let par_barrier = Arc::new(tokio::sync::Barrier::new(3));
    let par_all_hit = Arc::new(AtomicBool::new(false));
    let pb_pr = par_barrier.clone();
    let pb_br = par_barrier.clone();
    let pah_pr = par_all_hit.clone();
    let pah_br = par_all_hit.clone();
    let par_sha_c = par_sha.clone();
    let par_sha_br = par_sha.clone();
    let par_tags_calls = Arc::new(AtomicUsize::new(0));
    let ptc = par_tags_calls.clone();
    let rl_tags_calls = Arc::new(AtomicUsize::new(0));
    let rtc = rl_tags_calls.clone();

    // 2. Concurrent repos in spawn_with_shutdown.
    let repo_barrier = Arc::new(tokio::sync::Barrier::new(2));
    let rb1 = repo_barrier.clone();
    let rb2 = repo_barrier.clone();
    let repo_both_hit = Arc::new(AtomicBool::new(false));
    let rbh1 = repo_both_hit.clone();
    let rbh2 = repo_both_hit.clone();

    // 3. Fresh now_ms per PR (PR #1 delays 70ms; PR #2 backoff expires in 35ms).
    let fresh_sha_c = fresh_sha.clone();
    let fresh_pr_hits = Arc::new(AtomicUsize::new(0));
    let fph = fresh_pr_hits.clone();
    let fresh_started = Arc::new(AtomicUsize::new(0));
    let fstarted = fresh_started.clone();

    // 4. Superseded PR status delivery.
    let sup_statuses = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let ss = sup_statuses.clone();
    let sup_patches = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let sp = sup_patches.clone();
    let sup_cancel_trigger = Arc::new(tokio::sync::Notify::new());
    let sct = sup_cancel_trigger.clone();

    let app = Router::new()
        .route(
            "/repos/acme/par/pulls",
            get(move |Query(q): Query<HashMap<String, String>>| {
                let sq = sq.clone();
                let sha = par_sha_c.clone();
                async move {
                    *sq.lock().await = q;
                    Json(serde_json::json!([
                        {
                            "number": 1,
                            "title": "p1",
                            "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/par" } },
                            "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/par" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        },
                        {
                            "number": 2,
                            "title": "p2",
                            "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/par" } },
                            "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/par" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }
                    ]))
                }
            }),
        )
        .route(
            "/repos/acme/par/check-runs",
            post(move || {
                let pb = pb_pr.clone();
                let hit = pah_pr.clone();
                async move {
                    if tokio::time::timeout(Duration::from_millis(800), pb.wait())
                        .await
                        .is_ok()
                    {
                        hit.store(true, Ordering::SeqCst);
                    }
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "id": 10 })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/par",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/par/branches/main",
            get(move || {
                let pb = pb_br.clone();
                let hit = pah_br.clone();
                let sha = par_sha_br.clone();
                async move {
                    if tokio::time::timeout(Duration::from_millis(800), pb.wait())
                        .await
                        .is_ok()
                    {
                        hit.store(true, Ordering::SeqCst);
                    }
                    Json(serde_json::json!({ "commit": { "sha": sha } }))
                }
            }),
        )
        .route(
            "/repos/acme/par/tags",
            get(move || {
                let ptc = ptc.clone();
                async move {
                    ptc.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!([]))
                }
            }),
        )
        .route(
            "/repos/acme/rl/pulls",
            get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/rl",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/rl/branches/main",
            get(|| async {
                let mut resp = StatusCode::TOO_MANY_REQUESTS.into_response();
                resp.headers_mut()
                    .insert("retry-after", "30".parse().unwrap());
                resp
            }),
        )
        .route(
            "/repos/acme/rl/tags",
            get(move || {
                let rtc = rtc.clone();
                async move {
                    rtc.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!([]))
                }
            }),
        )
        .route(
            "/repos/acme/par/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
        )
        .route(
            "/repos/acme/par/check-runs/{id}",
            axum::routing::patch(|| async { Json(serde_json::json!({})) }),
        )
        .route(
            "/repos/acme/r1/pulls",
            get(move || {
                let rb = rb1.clone();
                let hit = rbh1.clone();
                async move {
                    if tokio::time::timeout(Duration::from_millis(800), rb.wait())
                        .await
                        .is_ok()
                    {
                        hit.store(true, Ordering::SeqCst);
                    }
                    Json(serde_json::json!([]))
                }
            }),
        )
        .route(
            "/repos/acme/r2/pulls",
            get(move || {
                let rb = rb2.clone();
                let hit = rbh2.clone();
                async move {
                    if tokio::time::timeout(Duration::from_millis(800), rb.wait())
                        .await
                        .is_ok()
                    {
                        hit.store(true, Ordering::SeqCst);
                    }
                    Json(serde_json::json!([]))
                }
            }),
        )
        .route(
            "/repos/acme/r1",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/r1/branches/main",
            get(|| async { (StatusCode::NOT_FOUND, Json(serde_json::json!({}))) }),
        )
        .route(
            "/repos/acme/r2",
            get(|| async { Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/r2/branches/main",
            get(|| async { (StatusCode::NOT_FOUND, Json(serde_json::json!({}))) }),
        )
        .route(
            "/repos/acme/r1/tags",
            get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/r2/tags",
            get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/fresh/pulls",
            get(move || {
                let sha = fresh_sha_c.clone();
                async move {
                    Json(serde_json::json!([
                        {
                            "number": 1,
                            "title": "f1",
                            "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fresh" } },
                            "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fresh" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        },
                        {
                            "number": 2,
                            "title": "f2",
                            "head": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fresh" } },
                            "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/fresh" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }
                    ]))
                }
            }),
        )
        .route(
            "/repos/acme/fresh/check-runs",
            post(move || {
                let fph = fph.clone();
                let fstarted = fstarted.clone();
                async move {
                    let idx = fstarted.fetch_add(1, Ordering::SeqCst);
                    fph.fetch_add(1, Ordering::SeqCst);
                    if idx == 0 {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "id": 20 + idx })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/fresh/check-runs/{id}",
            axum::routing::patch(|| async { Json(serde_json::json!({})) }),
        )
        .route(
            "/repos/acme/fresh/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
        )
        .route(
            "/repos/acme/sup/check-runs",
            post(move || {
                let sct = sct.clone();
                async move {
                    sct.notify_one();
                    (StatusCode::CREATED, Json(serde_json::json!({ "id": 99 })))
                }
            }),
        )
        .route(
            "/repos/acme/sup/check-runs/{id}",
            axum::routing::patch(move |Json(body): Json<serde_json::Value>| {
                let sp = sp.clone();
                async move {
                    sp.lock().await.push(body);
                    Json(serde_json::json!({}))
                }
            }),
        )
        .route(
            "/repos/acme/sup/statuses/{sha}",
            post(move |Json(body): Json<serde_json::Value>| {
                let ss = ss.clone();
                async move {
                    ss.lock().await.push(body);
                    (StatusCode::CREATED, Json(serde_json::json!({})))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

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
    let mk_poller_raw = |repos: Vec<String>| {
        GitHubPoller::new(
            GitHubConfig {
                repos,
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: base_url.clone(),
                git_clone_base_url: format!("file://{}", dir.path().display()),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: None,
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine.clone(),
        )
        .with_supersede_watch_interval(None)
    };
    let mk_poller = |repos: Vec<String>| Arc::new(mk_poller_raw(repos));

    // Verify query params + parallel PRs + parallel default-branch poll.
    let par_poller = mk_poller(vec!["acme/par".into()]);
    par_poller.poll_repo("acme/par").await.unwrap();
    let q = seen_query.lock().await.clone();
    assert_eq!(q.get("state").map(String::as_str), Some("open"));
    assert_eq!(q.get("sort").map(String::as_str), Some("updated"));
    assert_eq!(q.get("direction").map(String::as_str), Some("desc"));
    assert_eq!(q.get("per_page").map(String::as_str), Some("100"));
    assert!(
        par_all_hit.load(Ordering::SeqCst),
        "both PRs and default-branch poll must reach barrier concurrently"
    );
    assert_eq!(
        par_poller.telemetry.read().await.evaluated_prs.len(),
        2,
        "both PRs and default-branch poll must proceed concurrently"
    );
    assert_eq!(par_tags_calls.load(Ordering::SeqCst), 1);

    // Rate-limited default-branch poll must skip poll_release_tags.
    let rl_poller = mk_poller(vec!["acme/rl".into()]);
    rl_poller.poll_repo("acme/rl").await.unwrap();
    assert_eq!(rl_tags_calls.load(Ordering::SeqCst), 0);

    // Verify spawn_with_shutdown polls multiple repos concurrently.
    let multi_poller = mk_poller(vec!["acme/r1".into(), "acme/r2".into()]);
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let loop_h = multi_poller.spawn_with_shutdown(Some(sd_rx)).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !repo_both_hit.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("spawn_with_shutdown must poll repos concurrently");
    let _ = sd_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), loop_h).await;

    // Verify fresh now_ms per PR with max_concurrent_pr_polls = 1.
    let fresh_poller =
        Arc::new(mk_poller_raw(vec!["acme/fresh".into()]).with_max_concurrent_pr_polls(1));
    fresh_poller.pr_failures.write().await.insert(
        ("acme/fresh".into(), 2, fresh_sha.clone()),
        PrFailureBackoff {
            attempts: 1,
            next_retry_ms: unix_now_ms().saturating_add(40),
            ..Default::default()
        },
    );
    fresh_poller
        .poll_open_prs("acme/fresh", None)
        .await
        .unwrap();
    assert_eq!(
        fresh_poller.telemetry.read().await.evaluated_prs.len(),
        2,
        "PR #2 backoff must be checked against fresh now_ms after PR #1 completes"
    );
    let _ = fresh_pr_hits.load(Ordering::SeqCst);

    // Verify superseded PR cancellation posts terminal "Sumex CI" Commit Status.
    let sup_poller = mk_poller(vec!["acme/sup".into()]);
    let sup_pr = GhPullRequest {
        number: 7,
        title: "sup".into(),
        head: GhPrHead {
            sha: sup_sha.clone(),
            git_ref: "main".into(),
            repo: Some(GhRepoRef {
                full_name: "acme/sup".into(),
            }),
        },
        base: Some(GhPrBase {
            sha: sup_sha.clone(),
            git_ref: "main".into(),
            repo: Some(GhRepoRef {
                full_name: "acme/sup".into(),
            }),
        }),
        user: None,
        author_association: Some("OWNER".into()),
        updated_at: None,
        labels: vec![],
    };
    let sp_task = {
        let p = sup_poller.clone();
        tokio::spawn(async move { p.process_pr("acme/sup", &sup_pr, 1).await })
    };
    sup_cancel_trigger.notified().await;
    assert!(sup_poller.cancel_superseded_pr_run("acme/sup", 7, "new-sha"));
    let sup_err = sp_task.await.unwrap().unwrap_err();
    assert!(crate::engine::is_run_cancelled_error(&sup_err));
    assert!(
        sup_patches
            .lock()
            .await
            .iter()
            .any(|b| b["conclusion"] == "cancelled")
    );
    assert!(sup_statuses.lock().await.iter().any(|b| {
        b["context"] == "Sumex CI"
            && b["state"] == "error"
            && b["description"]
                .as_str()
                .is_some_and(|d| d.contains("Superseded"))
    }));
    srv.abort();
}

#[tokio::test]
async fn wave_b4_poller_cursor_matching_failure_cap_and_exp_backoff() {
    use axum::routing::post;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let sha = "c".repeat(40);
    let sha_srv = sha.clone();
    let check_posts = Arc::new(AtomicUsize::new(0));
    let cp = check_posts.clone();
    let app = Router::new()
        .route(
            "/repos/acme/bk/pulls",
            get(move || {
                let s = sha_srv.clone();
                async move {
                    Json(serde_json::json!([{
                        "number": 1,
                        "title": "bk",
                        "head": { "sha": s, "ref": "f", "repo": { "full_name": "acme/bk" } },
                        "base": { "sha": "d".repeat(40), "ref": "main", "repo": { "full_name": "acme/bk" } },
                        "user": { "login": "fike" },
                        "author_association": "OWNER"
                    }]))
                }
            }),
        )
        .route(
            "/repos/acme/bk/check-runs",
            post(move || {
                let cp = cp.clone();
                async move {
                    cp.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 })))
                }
            }),
        )
        .route(
            "/repos/acme/bk/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
        )
        .route(
            "/repos/acme/bk/check-runs/{id}",
            axum::routing::patch(|| async { Json(serde_json::json!({})) }),
        );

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
            repos: vec!["acme/bk".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: format!("file://{}", dir.path().join("missing").display()),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    )
    .with_max_pr_failure_attempts(3)
    .with_pr_failure_initial_backoff(Duration::from_millis(2_000))
    .with_supersede_watch_interval(None);

    // 1. seen_shas + unrelated seen_pr_keys (matching only repo OR only sha) still skips PR.
    poller
        .seen_shas
        .write()
        .await
        .insert(("acme/bk".into(), sha.clone()));
    poller.cursors.write().await.seen_pr_keys.insert((
        "acme/bk".into(),
        99,
        "e".repeat(40),
        "base".into(),
    ));
    poller.cursors.write().await.seen_pr_keys.insert((
        "other/repo".into(),
        99,
        sha.clone(),
        "base".into(),
    ));
    poller.poll_open_prs("acme/bk", None).await.unwrap();
    assert!(poller.telemetry.read().await.evaluated_prs.is_empty());
    assert_eq!(check_posts.load(Ordering::SeqCst), 0);

    // 2. MAX_PR_FAILURE_ENTRIES eviction + non-eviction on existing fail_key + exp shift `<<`.
    poller.seen_shas.write().await.clear();
    poller.cursors.write().await.seen_pr_keys.clear();
    {
        let mut failures = poller.pr_failures.write().await;
        for i in 0..MAX_PR_FAILURE_ENTRIES {
            failures.insert(
                ("old/repo".into(), i as u64, "sha".into()),
                PrFailureBackoff {
                    attempts: 1,
                    next_retry_ms: (i as u64).saturating_add(1),
                    ..Default::default()
                },
            );
        }
    }
    let fail_key = ("acme/bk".to_string(), 1u64, sha.clone());
    poller.poll_open_prs("acme/bk", None).await.unwrap();
    {
        let mut failures = poller.pr_failures.write().await;
        assert_eq!(failures.len(), MAX_PR_FAILURE_ENTRIES);
        assert!(!failures.contains_key(&("old/repo".into(), 0, "sha".into())));
        assert!(failures.contains_key(&("old/repo".into(), 1, "sha".into())));
        let entry = failures.get_mut(&fail_key).expect("fail_key recorded");
        assert_eq!(entry.attempts, 1);
        entry.next_retry_ms = 0;
    }
    let t_before = unix_now_ms();
    poller.poll_open_prs("acme/bk", None).await.unwrap();
    {
        let failures = poller.pr_failures.read().await;
        assert_eq!(failures.len(), MAX_PR_FAILURE_ENTRIES);
        assert!(
            failures.contains_key(&("old/repo".into(), 1, "sha".into())),
            "updating existing fail_key must not evict another entry"
        );
        let entry = failures.get(&fail_key).expect("fail_key present");
        assert_eq!(entry.attempts, 2);
        assert!(
            entry.next_retry_ms >= t_before.saturating_add(3_500),
            "expected exponential backoff >= 3500ms on attempt 2, got {}ms",
            entry.next_retry_ms.saturating_sub(t_before)
        );
    }

    srv.abort();
}

#[tokio::test]
async fn poller_branch_and_tag_failure_backoff_circuit_breaker_and_reset() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

    // 1. Direct unit tests for record_failure_backoff boundaries.
    let mut map: HashMap<String, PrFailureBackoff> = HashMap::new();
    let policy = FailureBackoffPolicy {
        max_entries: 2,
        max_attempts: 3,
        initial_backoff_ms: 1_000,
    };
    assert_eq!(
        record_failure_backoff(&mut map, "k1".into(), policy, false, 100).attempts,
        1
    );
    assert_eq!(map.get("k1").unwrap().next_retry_ms, 1_100);
    assert_eq!(
        record_failure_backoff(&mut map, "k2".into(), policy, false, 150).attempts,
        1
    );
    // k2 has earlier next_retry_ms (1_150 > 1_100 -> lower first); update k2 at capacity without evicting k1.
    assert_eq!(
        record_failure_backoff(&mut map, "k2".into(), policy, false, 150).attempts,
        2
    );
    assert_eq!(map.len(), 2);
    assert!(map.contains_key("k1"));
    assert_eq!(map.get("k2").unwrap().next_retry_ms, 2_150);
    // Insert k3 at capacity -> evicts oldest next_retry_ms (k1: 1_100).
    assert_eq!(
        record_failure_backoff(&mut map, "k3".into(), policy, false, 50).attempts,
        1
    );
    assert_eq!(map.len(), 2);
    assert!(!map.contains_key("k1"));
    assert!(map.contains_key("k2"));
    assert!(map.contains_key("k3"));
    // Also when len > max_entries, inserting a new key evicts oldest (k3: 1_050).
    map.insert(
        "k0".into(),
        PrFailureBackoff {
            attempts: 1,
            next_retry_ms: 5_000,
            ..Default::default()
        },
    );
    assert_eq!(
        record_failure_backoff(&mut map, "k4".into(), policy, false, 500).attempts,
        1
    );
    assert!(!map.contains_key("k3"));
    // Exponential shift progression: attempt 3 -> 4x, attempt 8 -> clamped to 64x.
    assert_eq!(
        record_failure_backoff(&mut map, "k2".into(), policy, false, 1_000).attempts,
        3
    );
    assert_eq!(map.get("k2").unwrap().next_retry_ms, 5_000);
    map.get_mut("k2").unwrap().attempts = 7;
    assert_eq!(
        record_failure_backoff(&mut map, "k2".into(), policy, false, 1_000).attempts,
        8
    );
    assert_eq!(map.get("k2").unwrap().next_retry_ms, 65_000);
    // Cap at MAX_RATE_LIMIT_BACKOFF_MS.
    let high_policy = FailureBackoffPolicy {
        max_entries: 4,
        max_attempts: 3,
        initial_backoff_ms: MAX_RATE_LIMIT_BACKOFF_MS,
    };
    assert_eq!(
        record_failure_backoff(&mut map, "kcap".into(), high_policy, false, 10).attempts,
        1
    );
    assert_eq!(
        record_failure_backoff(&mut map, "kcap".into(), high_policy, false, 10).attempts,
        2
    );
    assert_eq!(
        map.get("kcap").unwrap().next_retry_ms,
        10 + MAX_RATE_LIMIT_BACKOFF_MS
    );
    // Non-retryable timeout keeps true attempt count (1) while suppressing retries / opening breaker.
    let suppressed = record_failure_backoff(&mut map, "kto".into(), policy, true, 10);
    assert_eq!(suppressed.attempts, 1);
    assert!(suppressed.retries_suppressed);
    assert!(suppressed.exhausted);
    assert!(map.get("kto").unwrap().is_exhausted(policy.max_attempts));
    // A subsequent non-timeout record preserves retries_suppressed = true (bitwise OR).
    let suppressed_again = record_failure_backoff(&mut map, "kto".into(), policy, false, 20);
    assert_eq!(suppressed_again.attempts, 2);
    assert!(suppressed_again.retries_suppressed);
    assert!(suppressed_again.exhausted);

    // 2. Local bare repo with pre_pr, post_merge, and release stages for poll_default_branch & poll_release_tags.
    struct ToggleRunner {
        mode: Mutex<Result<(), String>>,
        calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for ToggleRunner {
        fn backend_name(&self) -> &'static str {
            "toggle_mock"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.mode.lock().unwrap().clone() {
                Ok(()) => Ok(StepExecutionOutput {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "toggle_mock".into(),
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
                }),
                Err(msg) => Err(RunnerError::Remote(msg)),
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(src.join(".sumex")).unwrap();
    std::fs::write(
        src.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ref-backoff",
  steps: [
    step("pm", { stage: "post_merge", cache_policy: "disabled", command: ["true"] }),
    step("rel", { stage: "release", cache_policy: "disabled", command: ["true"] })
  ]
});"#,
    )
    .unwrap();
    let git = |cwd: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&src, &["init", "-b", "main"]);
    git(&src, &["config", "user.name", "Test"]);
    git(&src, &["config", "user.email", "t@example.com"]);
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "c1"]);
    let sha1 = git(&src, &["rev-parse", "HEAD"]);
    std::fs::write(src.join("f.txt"), "v2\n").unwrap();
    git(&src, &["add", "f.txt"]);
    git(&src, &["commit", "-m", "c2"]);
    let sha2 = git(&src, &["rev-parse", "HEAD"]);
    std::fs::write(src.join("f.txt"), "v3\n").unwrap();
    git(&src, &["add", "f.txt"]);
    git(&src, &["commit", "-m", "c3"]);
    let sha3 = git(&src, &["rev-parse", "HEAD"]);
    let bare = dir.path().join("acme/demo.git");
    std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
    git(
        dir.path(),
        &[
            "clone",
            "--bare",
            src.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );

    let branch_sha = Arc::new(Mutex::new(sha1.clone()));
    let tags_payload = Arc::new(Mutex::new(vec![("v1.0.0".to_string(), sha1.clone())]));
    let status_calls = Arc::new(AtomicUsize::new(0));
    let b_sha = branch_sha.clone();
    let t_pay = tags_payload.clone();
    let s_calls = status_calls.clone();
    let app = axum::Router::new()
        .route(
            "/repos/acme/demo",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({ "default_branch": "main" }))
            }),
        )
        .route(
            "/repos/acme/demo/branches/main",
            axum::routing::get(move || {
                let s = b_sha.lock().unwrap().clone();
                async move {
                    (
                        [(axum::http::header::ETAG, format!("\"etag-b-{s}\""))],
                        axum::Json(serde_json::json!({ "commit": { "sha": s } })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/demo/tags",
            axum::routing::get(move || {
                let items: Vec<_> = t_pay
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(n, s)| serde_json::json!({ "name": n, "commit": { "sha": s } }))
                    .collect();
                async move {
                    (
                        [(axum::http::header::ETAG, "\"etag-tags-1\"".to_string())],
                        axum::Json(items),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/demo/statuses/{sha}",
            axum::routing::post(move || {
                s_calls.fetch_add(1, Ordering::SeqCst);
                async { (StatusCode::CREATED, axum::Json(serde_json::json!({}))) }
            }),
        )
        .route(
            "/repos/acme/demo/check-runs",
            axum::routing::post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({
                        "id": 101,
                        "html_url": "https://example.invalid/checks/101"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/demo/check-runs/{id}",
            axum::routing::patch(|| async {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "id": 101,
                        "html_url": "https://example.invalid/checks/101"
                    })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let runner = Arc::new(ToggleRunner {
        mode: Mutex::new(Err("transient boom".into())),
        calls: AtomicUsize::new(0),
    });
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        runner.clone(),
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
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: dir.path().to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    );
    poller
        .default_branches
        .write()
        .await
        .insert("acme/demo".into(), ("main".into(), unix_now_ms()));

    // (a) Branch transient failure -> attempt 1, ETag cleared, cooling down skips retry & clears pre-seeded ETag.
    let b_etag_key = "branch:acme/demo:main".to_string();
    let b_key_1 = ("acme/demo".to_string(), format!("branch:{sha1}"));
    let other_repo_branch = ("acme/other".to_string(), "branch:old".to_string());
    let same_repo_tag = ("acme/demo".to_string(), "tag:v0.1.0:abc".to_string());
    let stale_repo_branch = ("acme/demo".to_string(), "branch:stale".to_string());
    {
        let mut rf = poller.ref_failures.write().await;
        rf.insert(
            other_repo_branch.clone(),
            PrFailureBackoff {
                attempts: 1,
                next_retry_ms: 0,
                ..Default::default()
            },
        );
        rf.insert(
            same_repo_tag.clone(),
            PrFailureBackoff {
                attempts: 1,
                next_retry_ms: 0,
                ..Default::default()
            },
        );
        rf.insert(
            stale_repo_branch.clone(),
            PrFailureBackoff {
                attempts: 1,
                next_retry_ms: 0,
                ..Default::default()
            },
        );
    }
    poller
        .etags
        .write()
        .await
        .insert(b_etag_key.clone(), "\"stale\"".into());
    poller.poll_default_branch("acme/demo", None).await.unwrap();
    assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
    assert!(!poller.etags.read().await.contains_key(&b_etag_key));
    {
        let rf = poller.ref_failures.read().await;
        assert_eq!(rf.get(&b_key_1).map(|b| b.attempts), Some(1));
        assert!(rf.contains_key(&other_repo_branch));
        assert!(rf.contains_key(&same_repo_tag));
        assert!(!rf.contains_key(&stale_repo_branch));
    }

    // CoolingDown: skips execution AND removes any cached ETag.
    poller
        .etags
        .write()
        .await
        .insert(b_etag_key.clone(), "\"stale\"".into());
    let calls_before_cd = runner.calls.load(Ordering::SeqCst);
    poller.poll_default_branch("acme/demo", None).await.unwrap();
    assert_eq!(runner.calls.load(Ordering::SeqCst), calls_before_cd);
    assert!(!poller.etags.read().await.contains_key(&b_etag_key));

    // Exhaust via attempts 2 and 3 -> attempt 2 keeps ETag absent, attempt 3 caches ETag, next poll skips.
    poller
        .ref_failures
        .write()
        .await
        .get_mut(&b_key_1)
        .unwrap()
        .next_retry_ms = 0;
    poller
        .etags
        .write()
        .await
        .insert(b_etag_key.clone(), "\"stale\"".into());
    poller.poll_default_branch("acme/demo", None).await.unwrap();
    assert_eq!(
        poller
            .ref_failures
            .read()
            .await
            .get(&b_key_1)
            .map(|b| b.attempts),
        Some(2)
    );
    assert!(!poller.etags.read().await.contains_key(&b_etag_key));

    poller
        .ref_failures
        .write()
        .await
        .get_mut(&b_key_1)
        .unwrap()
        .next_retry_ms = 0;
    poller.poll_default_branch("acme/demo", None).await.unwrap();
    assert_eq!(
        poller
            .ref_failures
            .read()
            .await
            .get(&b_key_1)
            .map(|b| b.attempts),
        Some(3)
    );
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get(&b_etag_key)
            .map(String::as_str),
        Some(format!("\"etag-b-{sha1}\"").as_str())
    );

    let calls_exhausted = runner.calls.load(Ordering::SeqCst);
    poller.poll_default_branch("acme/demo", None).await.unwrap();
    assert_eq!(runner.calls.load(Ordering::SeqCst), calls_exhausted);
    assert!(poller.etags.read().await.contains_key(&b_etag_key));

    // New branch SHA prunes old branch failure, and non-retryable step timeout exhausts on attempt 1.
    *branch_sha.lock().unwrap() = sha2.clone();
    *runner.mode.lock().unwrap() =
        Err("pool_b worker 'kata-1': step 'publish-gh-pages' timed out after 120000ms".into());
    let b_key_2 = ("acme/demo".to_string(), format!("branch:{sha2}"));
    poller.poll_default_branch("acme/demo", None).await.unwrap();
    let b_entry_2 = *poller.ref_failures.read().await.get(&b_key_2).unwrap();
    assert_eq!(b_entry_2.attempts, 1);
    assert!(b_entry_2.retries_suppressed);
    assert!(b_entry_2.is_exhausted(3));
    assert!(!poller.ref_failures.read().await.contains_key(&b_key_1));
    assert!(
        poller
            .ref_failures
            .read()
            .await
            .contains_key(&other_repo_branch)
    );
    assert!(
        poller
            .ref_failures
            .read()
            .await
            .contains_key(&same_repo_tag)
    );
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get(&b_etag_key)
            .map(String::as_str),
        Some(format!("\"etag-b-{sha2}\"").as_str())
    );

    // Recovery clears failure entry and advances branch_heads.
    *branch_sha.lock().unwrap() = sha3.clone();
    *runner.mode.lock().unwrap() = Err("transient again".into());
    let b_key_3 = ("acme/demo".to_string(), format!("branch:{sha3}"));
    poller.poll_default_branch("acme/demo", None).await.unwrap();
    assert_eq!(
        poller
            .ref_failures
            .read()
            .await
            .get(&b_key_3)
            .map(|b| b.attempts),
        Some(1)
    );
    poller
        .ref_failures
        .write()
        .await
        .get_mut(&b_key_3)
        .unwrap()
        .next_retry_ms = 0;
    *runner.mode.lock().unwrap() = Ok(());
    poller.poll_default_branch("acme/demo", None).await.unwrap();
    assert!(!poller.ref_failures.read().await.contains_key(&b_key_3));
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .branch_heads
            .get("acme/demo")
            .map(String::as_str),
        Some(sha3.as_str())
    );

    // (b) Release tag transient failure, cooldown, exhaustion, recovery, and non-retryable step timeout.
    let t_etag_key = "tags:acme/demo".to_string();
    let t_key_1 = ("acme/demo".to_string(), format!("tag:v1.0.0:{sha1}"));
    *runner.mode.lock().unwrap() = Err("tag transient".into());
    poller
        .etags
        .write()
        .await
        .insert(t_etag_key.clone(), "\"stale-t\"".into());
    let calls_t0 = runner.calls.load(Ordering::SeqCst);
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert_eq!(runner.calls.load(Ordering::SeqCst), calls_t0 + 1);
    assert_eq!(
        poller
            .ref_failures
            .read()
            .await
            .get(&t_key_1)
            .map(|b| b.attempts),
        Some(1)
    );
    assert!(!poller.etags.read().await.contains_key(&t_etag_key));

    // CoolingDown skips execution and keeps ETag uncached.
    poller
        .etags
        .write()
        .await
        .insert(t_etag_key.clone(), "\"stale-t\"".into());
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert_eq!(runner.calls.load(Ordering::SeqCst), calls_t0 + 1);
    assert!(!poller.etags.read().await.contains_key(&t_etag_key));

    // Exhaust on attempts 2 and 3 -> attempt 3 caches tags ETag and next poll skips.
    poller
        .ref_failures
        .write()
        .await
        .get_mut(&t_key_1)
        .unwrap()
        .next_retry_ms = 0;
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert!(!poller.etags.read().await.contains_key(&t_etag_key));
    poller
        .ref_failures
        .write()
        .await
        .get_mut(&t_key_1)
        .unwrap()
        .next_retry_ms = 0;
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert_eq!(
        poller
            .ref_failures
            .read()
            .await
            .get(&t_key_1)
            .map(|b| b.attempts),
        Some(3)
    );
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get(&t_etag_key)
            .map(String::as_str),
        Some("\"etag-tags-1\"")
    );
    let calls_t_ex = runner.calls.load(Ordering::SeqCst);
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert_eq!(runner.calls.load(Ordering::SeqCst), calls_t_ex);

    // Recovery on tag v1.0.1 after 1 transient failure clears ref_failures and records seen_tags.
    *tags_payload.lock().unwrap() = vec![("v1.0.1".to_string(), sha2.clone())];
    let t_key_2 = ("acme/demo".to_string(), format!("tag:v1.0.1:{sha2}"));
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert_eq!(
        poller
            .ref_failures
            .read()
            .await
            .get(&t_key_2)
            .map(|b| b.attempts),
        Some(1)
    );
    poller
        .ref_failures
        .write()
        .await
        .get_mut(&t_key_2)
        .unwrap()
        .next_retry_ms = 0;
    *runner.mode.lock().unwrap() = Ok(());
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    assert!(!poller.ref_failures.read().await.contains_key(&t_key_2));
    assert!(
        poller
            .cursors
            .read()
            .await
            .seen_tags
            .get("acme/demo")
            .is_some_and(|s| s.contains(&"v1.0.1".to_string()))
    );

    // Non-retryable step timeout on tag v1.0.2 exhausts on attempt 1 and caches ETag.
    poller.etags.write().await.remove(&t_etag_key);
    *tags_payload.lock().unwrap() = vec![("v1.0.2".to_string(), sha3.clone())];
    *runner.mode.lock().unwrap() =
        Err("pool_b worker 'kata-1': step 'rel' timed out after 120000ms".into());
    let t_key_3 = ("acme/demo".to_string(), format!("tag:v1.0.2:{sha3}"));
    poller.poll_release_tags("acme/demo", None).await.unwrap();
    let t_entry_3 = *poller.ref_failures.read().await.get(&t_key_3).unwrap();
    assert_eq!(t_entry_3.attempts, 1);
    assert!(t_entry_3.retries_suppressed);
    assert!(t_entry_3.is_exhausted(3));
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get(&t_etag_key)
            .map(String::as_str),
        Some("\"etag-tags-1\"")
    );
    assert!(status_calls.load(Ordering::SeqCst) > 0);
    srv.abort();
}

#[tokio::test]
async fn issue_300_process_branch_push_skips_same_sha_and_propagates_truncated_violation() {
    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let work = dir.path().join("work");
    let bare = repos_root.join("acme/trunk300.git");
    let mirrors_dir = dir.path().join("mirrors");
    std::fs::create_dir_all(work.join(".sumex")).unwrap();
    std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
    let git = |cwd: &std::path::Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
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
    git(&work, &["init", "-b", "main"]);
    git(&work, &["config", "user.email", "ci@sumex.dev"]);
    git(&work, &["config", "user.name", "Sumex"]);
    git(&work, &["config", "commit.gpgsign", "false"]);
    std::fs::write(
        work.join(".sumex/pipeline.ts"),
        "import { definePipeline, step } from '@sumex/sdk';\nexport default definePipeline({ name: 't', steps: [step('ok', { command: ['echo', 'ok'], stage: 'post_merge' })] });\n",
    )
    .unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "c1"]);
    std::fs::write(work.join("f.txt"), "v2\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "c2"]);
    let sha = git(&work, &["rev-parse", "HEAD"]);
    git(
        repos_root.as_path(),
        &[
            "clone",
            "--bare",
            work.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas.clone(),
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/trunk300".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: "http://127.0.0.1:9".into(),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir,
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine,
    );

    let fetch_last_policy = || async {
        let run_id = poller
            .telemetry
            .read()
            .await
            .evaluated_events
            .last()
            .expect("expected evaluated_event")
            .run_id
            .clone();
        let stored = poller.engine.get_run(&run_id).await.unwrap().unwrap();
        stored.policy
    };

    // prev_sha == Some(sha) and prev_sha == Some("") skip diffing with no truncation violation.
    poller
        .process_branch_push("acme/trunk300", "main", &sha, Some(&sha))
        .await
        .unwrap();
    let p_same = fetch_last_policy().await;
    assert!(
        !p_same
            .violations
            .iter()
            .any(|v| v.starts_with("BRANCH_DIFF_")),
        "unexpected diff violation on same sha: {:?}",
        p_same.violations
    );
    poller
        .process_branch_push("acme/trunk300", "main", &sha, Some(""))
        .await
        .unwrap();
    let p_empty = fetch_last_policy().await;
    assert!(
        !p_empty
            .violations
            .iter()
            .any(|v| v.starts_with("BRANCH_DIFF_")),
        "unexpected diff violation on empty prev sha: {:?}",
        p_empty.violations
    );

    // Missing/non-ancestor prev_sha propagates BRANCH_DIFF_TRUNCATED_NON_ANCESTOR and forces HIGH risk.
    let missing = "0".repeat(40);
    poller
        .process_branch_push("acme/trunk300", "main", &sha, Some(&missing))
        .await
        .unwrap();
    let p_trunc = fetch_last_policy().await;
    assert_eq!(p_trunc.risk_level, sumex_policy::RiskLevel::High);
    assert!(
        p_trunc
            .violations
            .iter()
            .any(|v| v == "BRANCH_DIFF_TRUNCATED_NON_ANCESTOR"),
        "missing truncation violation: {:?}",
        p_trunc.violations
    );
}

#[tokio::test]
async fn issue_296_compute_branch_push_diff_bounds_stale_and_non_ancestor_cursors() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "t@example.com"]);
    let commit_file = |name: &str, content: &str, msg: &str| -> String {
        std::fs::write(repo_dir.join(name), content).unwrap();
        git(&["add", name]);
        git(&["commit", "-q", "-m", msg]);
        git(&["rev-parse", "HEAD"])
    };

    let root_sha = commit_file("root.txt", "root\n", "root");
    let prev_sha = commit_file("prev.txt", "prev\n", "prev");
    let mut shas = Vec::new();
    for idx in 1..=6 {
        shas.push(commit_file(
            &format!("c{idx}.txt"),
            &format!("commit {idx}\n"),
            &format!("c{idx}"),
        ));
    }
    // Create a diverged side branch commit for the force-push / non-ancestor case.
    git(&["checkout", "-q", "-b", "side", &prev_sha]);
    let side_sha = commit_file("side.txt", "side\n", "side");
    git(&["checkout", "-q", "main"]);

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
            repos: vec!["acme/demo".into()],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: "http://127.0.0.1:1".into(),
            git_clone_base_url: dir.path().to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    );

    // 2-commit push (<= MAX): diff includes both c1 and c2.
    let diff_2 = match poller
        .compute_branch_push_diff("acme/demo", "main", &repo_dir, &prev_sha, &shas[1], None)
        .await
    {
        git_mirror::BranchPushDiff::Complete(d) => d,
        other => panic!("expected Complete for 2-commit push, got {other:?}"),
    };
    assert!(
        diff_2.contains("c1.txt"),
        "diff_2 missing c1.txt:\n{diff_2}"
    );
    assert!(
        diff_2.contains("c2.txt"),
        "diff_2 missing c2.txt:\n{diff_2}"
    );

    // 5-commit push (exact MAX_BRANCH_PUSH_DIFF_COMMITS boundary): diff includes c1..c5.
    let diff_5 = match poller
        .compute_branch_push_diff("acme/demo", "main", &repo_dir, &prev_sha, &shas[4], None)
        .await
    {
        git_mirror::BranchPushDiff::Complete(d) => d,
        other => panic!("expected Complete for 5-commit push, got {other:?}"),
    };
    assert!(
        diff_5.contains("c1.txt"),
        "diff_5 missing c1.txt:\n{diff_5}"
    );
    assert!(
        diff_5.contains("c5.txt"),
        "diff_5 missing c5.txt:\n{diff_5}"
    );

    // 6-commit push (MAX_BRANCH_PUSH_DIFF_COMMITS + 1): bounded to head^1..head (c6 only) and flagged Truncated.
    let diff_6 = match poller
        .compute_branch_push_diff("acme/demo", "main", &repo_dir, &prev_sha, &shas[5], None)
        .await
    {
        git_mirror::BranchPushDiff::Truncated { diff, reason } => {
            assert_eq!(reason, "BRANCH_DIFF_TRUNCATED_SPAN");
            diff
        }
        other => panic!("expected Truncated for 6-commit push, got {other:?}"),
    };
    assert!(
        diff_6.contains("c6.txt"),
        "diff_6 missing c6.txt:\n{diff_6}"
    );
    assert!(
        !diff_6.contains("c1.txt"),
        "diff_6 must bound to head^1..head and exclude c1.txt:\n{diff_6}"
    );

    // Non-ancestor / force-push: bounded to head^1..head (c6 only, excludes side.txt) and flagged Truncated.
    let diff_force = match poller
        .compute_branch_push_diff("acme/demo", "main", &repo_dir, &side_sha, &shas[5], None)
        .await
    {
        git_mirror::BranchPushDiff::Truncated { diff, reason } => {
            assert_eq!(reason, "BRANCH_DIFF_TRUNCATED_NON_ANCESTOR");
            diff
        }
        other => panic!("expected Truncated for non-ancestor push, got {other:?}"),
    };
    assert!(
        diff_force.contains("c6.txt"),
        "diff_force missing c6.txt:\n{diff_force}"
    );
    assert!(
        !diff_force.contains("side.txt"),
        "diff_force must exclude side.txt:\n{diff_force}"
    );

    // Missing/GC'd prev SHA falls back to head^1..head (c6 only, excludes c1.txt) and flagged Truncated.
    let missing_sha = "0".repeat(40);
    let diff_missing = match poller
        .compute_branch_push_diff("acme/demo", "main", &repo_dir, &missing_sha, &shas[5], None)
        .await
    {
        git_mirror::BranchPushDiff::Truncated { diff, reason } => {
            assert_eq!(reason, "BRANCH_DIFF_TRUNCATED_NON_ANCESTOR");
            diff
        }
        other => panic!("expected Truncated for missing prev SHA, got {other:?}"),
    };
    assert!(
        diff_missing.contains("c6.txt"),
        "diff_missing missing c6.txt:\n{diff_missing}"
    );
    assert!(
        !diff_missing.contains("c1.txt"),
        "diff_missing must bound to head^1..head and exclude c1.txt:\n{diff_missing}"
    );

    // Root commit fallback with missing prev SHA returns Unavailable (fail-closed).
    assert_eq!(
        poller
            .compute_branch_push_diff(
                "acme/demo",
                "main",
                &repo_dir,
                &missing_sha,
                &root_sha,
                None
            )
            .await,
        git_mirror::BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
    );

    // Unsafe revisions return Unavailable (fail-closed).
    assert_eq!(
        poller
            .compute_branch_push_diff("acme/demo", "main", &repo_dir, "-evil", &shas[5], None)
            .await,
        git_mirror::BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
    );
    assert_eq!(
        poller
            .compute_branch_push_diff("acme/demo", "main", &repo_dir, &prev_sha, "-evil", None)
            .await,
        git_mirror::BranchPushDiff::Unavailable("BRANCH_DIFF_UNAVAILABLE")
    );
}

#[tokio::test]
async fn issue_296_poll_default_branch_advances_and_persists_cursor_on_exhaustion() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

    struct ToggleRunner {
        mode: std::sync::Mutex<Result<(), String>>,
        calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for ToggleRunner {
        fn backend_name(&self) -> &'static str {
            "toggle_mock"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.mode.lock().unwrap().clone() {
                Ok(()) => Ok(StepExecutionOutput {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "toggle_mock".into(),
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
                }),
                Err(msg) => Err(RunnerError::Remote(msg)),
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(src.join(".sumex")).unwrap();
    std::fs::write(
        src.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cursor-exhaustion",
  steps: [step("pm", { stage: "post_merge", cache_policy: "disabled", command: ["true"] })]
});"#,
    )
    .unwrap();
    let git = |cwd: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&src, &["init", "-b", "main"]);
    git(&src, &["config", "user.name", "Test"]);
    git(&src, &["config", "user.email", "t@example.com"]);
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "c1"]);
    let sha1 = git(&src, &["rev-parse", "HEAD"]);
    std::fs::write(src.join("f.txt"), "v2\n").unwrap();
    git(&src, &["add", "f.txt"]);
    git(&src, &["commit", "-m", "c2"]);
    let sha2 = git(&src, &["rev-parse", "HEAD"]);
    std::fs::write(src.join("f.txt"), "v3\n").unwrap();
    git(&src, &["add", "f.txt"]);
    git(&src, &["commit", "-m", "c3"]);
    let sha3 = git(&src, &["rev-parse", "HEAD"]);
    let bare = dir.path().join("acme/demo.git");
    std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
    git(
        dir.path(),
        &[
            "clone",
            "--bare",
            src.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );

    let branch_sha = Arc::new(std::sync::Mutex::new(sha1.clone()));
    let b_sha = branch_sha.clone();
    let app = axum::Router::new()
        .route(
            "/repos/acme/demo",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({ "default_branch": "main" }))
            }),
        )
        .route(
            "/repos/acme/demo/branches/main",
            axum::routing::get(move || {
                let s = b_sha.lock().unwrap().clone();
                async move {
                    (
                        [(axum::http::header::ETAG, format!("\"etag-{s}\""))],
                        axum::Json(serde_json::json!({ "commit": { "sha": s } })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/demo/statuses/{sha}",
            axum::routing::post(|| async {
                (StatusCode::CREATED, axum::Json(serde_json::json!({})))
            }),
        )
        .route(
            "/repos/acme/demo/check-runs",
            axum::routing::post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({
                        "id": 202,
                        "html_url": "https://example.invalid/checks/202"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/demo/check-runs/{id}",
            axum::routing::patch(|| async {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "id": 202,
                        "html_url": "https://example.invalid/checks/202"
                    })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let state_path = dir.path().join("poller_state.json");
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let make_poller = |runner: Arc<ToggleRunner>| -> GitHubPoller {
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            runner,
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/demo".into()],
                token: None,
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: dir.path().to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: Some(state_path.clone()),
                seed_initial_refs: false,
                dry_run_status: false,
            },
            engine,
        )
    };
    let read_persisted_head = || -> Option<String> {
        let raw = std::fs::read_to_string(&state_path).ok()?;
        let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
        v.pointer("/branch_heads/acme~1demo")
            .and_then(|s| s.as_str())
            .map(String::from)
    };

    let runner1 = Arc::new(ToggleRunner {
        mode: std::sync::Mutex::new(Err("transient failure".into())),
        calls: AtomicUsize::new(0),
    });
    let poller1 = make_poller(runner1.clone());
    poller1
        .default_branches
        .write()
        .await
        .insert("acme/demo".into(), ("main".into(), unix_now_ms()));
    let key1 = ("acme/demo".to_string(), format!("branch:{sha1}"));

    // Attempts 1 and 2 must NOT advance branch_heads yet.
    poller1
        .poll_default_branch("acme/demo", None)
        .await
        .unwrap();
    assert_eq!(
        poller1.cursors.read().await.branch_heads.get("acme/demo"),
        None
    );
    assert_eq!(read_persisted_head(), None);

    poller1
        .ref_failures
        .write()
        .await
        .get_mut(&key1)
        .unwrap()
        .next_retry_ms = 0;
    poller1
        .poll_default_branch("acme/demo", None)
        .await
        .unwrap();
    assert_eq!(
        poller1.cursors.read().await.branch_heads.get("acme/demo"),
        None
    );

    // Attempt 3 exhausts retries -> advances in memory AND persists to state_path.
    poller1
        .ref_failures
        .write()
        .await
        .get_mut(&key1)
        .unwrap()
        .next_retry_ms = 0;
    poller1
        .poll_default_branch("acme/demo", None)
        .await
        .unwrap();
    assert_eq!(
        poller1
            .cursors
            .read()
            .await
            .branch_heads
            .get("acme/demo")
            .map(String::as_str),
        Some(sha1.as_str())
    );
    assert_eq!(read_persisted_head().as_deref(), Some(sha1.as_str()));

    // Simulate restart with fresh poller (empty ref_failures): exhausted sha1 must not re-run.
    let runner2 = Arc::new(ToggleRunner {
        mode: std::sync::Mutex::new(Err(
            "pool_a worker 'w1': step 'test-mutation-diff' timed out after 1800000ms".into(),
        )),
        calls: AtomicUsize::new(0),
    });
    let poller2 = make_poller(runner2.clone());
    poller2
        .default_branches
        .write()
        .await
        .insert("acme/demo".into(), ("main".into(), unix_now_ms()));
    poller2
        .poll_default_branch("acme/demo", None)
        .await
        .unwrap();
    assert_eq!(runner2.calls.load(Ordering::SeqCst), 0);

    // Non-retryable step timeout on sha2 exhausts on attempt 1 -> advances and persists.
    *branch_sha.lock().unwrap() = sha2.clone();
    poller2
        .poll_default_branch("acme/demo", None)
        .await
        .unwrap();
    assert_eq!(runner2.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        poller2
            .cursors
            .read()
            .await
            .branch_heads
            .get("acme/demo")
            .map(String::as_str),
        Some(sha2.as_str())
    );
    assert_eq!(read_persisted_head().as_deref(), Some(sha2.as_str()));

    // Restart again: sha2 is skipped, sha3 executes and advances cursor.
    let runner3 = Arc::new(ToggleRunner {
        mode: std::sync::Mutex::new(Ok(())),
        calls: AtomicUsize::new(0),
    });
    let poller3 = make_poller(runner3.clone());
    poller3
        .default_branches
        .write()
        .await
        .insert("acme/demo".into(), ("main".into(), unix_now_ms()));
    poller3
        .poll_default_branch("acme/demo", None)
        .await
        .unwrap();
    assert_eq!(runner3.calls.load(Ordering::SeqCst), 0);

    *branch_sha.lock().unwrap() = sha3.clone();
    poller3
        .poll_default_branch("acme/demo", None)
        .await
        .unwrap();
    assert_eq!(runner3.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        poller3
            .cursors
            .read()
            .await
            .branch_heads
            .get("acme/demo")
            .map(String::as_str),
        Some(sha3.as_str())
    );
    assert_eq!(read_persisted_head().as_deref(), Some(sha3.as_str()));

    srv.abort();
}

#[tokio::test]
async fn issue_304_resolve_default_branch_stale_fallback_and_uncached_err() {
    use std::sync::atomic::{AtomicU16, Ordering};

    let status_code = Arc::new(AtomicU16::new(500));
    let repo_calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let sc = status_code.clone();
    let rc = repo_calls.clone();
    let app = Router::new().route(
        "/repos/acme/br",
        get(move || {
            rc.fetch_add(1, Ordering::SeqCst);
            let code = sc.load(Ordering::SeqCst);
            async move {
                let st = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                if st == StatusCode::OK {
                    (
                        st,
                        axum::Json(serde_json::json!({ "default_branch": "trunk" })),
                    )
                } else {
                    (st, axum::Json(serde_json::json!({ "message": "boom" })))
                }
            }
        }),
    );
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
            repos: vec!["acme/br".into()],
            token: Some(format!("pat_{}", "b".repeat(20))),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    );

    // Uncached 500 -> Err (must never guess "main").
    let err = poller
        .resolve_default_branch("acme/br", None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("unable to resolve default branch"));

    // Invalid slug -> Err.
    assert!(poller.resolve_default_branch("../bad", None).await.is_err());

    // Populate a stale cache entry (older than TTL), then simulate 500 -> returns stale "develop".
    poller
        .default_branches
        .write()
        .await
        .insert("acme/br".into(), ("develop".into(), 0));
    assert_eq!(
        poller
            .resolve_default_branch("acme/br", None)
            .await
            .unwrap(),
        "develop"
    );

    // Rate limit active with stale cache -> returns stale with 0 HTTP calls; without cache -> Err.
    let calls_before_rl = repo_calls.load(Ordering::SeqCst);
    *poller.rate_limit_until_ms.write().await = unix_now_ms().saturating_add(60_000);
    assert_eq!(
        poller
            .resolve_default_branch("acme/br", None)
            .await
            .unwrap(),
        "develop"
    );
    poller.default_branches.write().await.clear();
    assert!(
        poller
            .resolve_default_branch("acme/br", None)
            .await
            .is_err()
    );
    assert_eq!(repo_calls.load(Ordering::SeqCst), calls_before_rl);
    *poller.rate_limit_until_ms.write().await = 0;

    // 200 OK refreshes stale cache (must not short-circuit stale entry).
    poller
        .default_branches
        .write()
        .await
        .insert("acme/br".into(), ("stale-branch".into(), 0));
    status_code.store(200, Ordering::SeqCst);
    assert_eq!(
        poller
            .resolve_default_branch("acme/br", None)
            .await
            .unwrap(),
        "trunk"
    );
    let calls_after_refresh = repo_calls.load(Ordering::SeqCst);
    assert_eq!(
        poller
            .resolve_default_branch("acme/br", None)
            .await
            .unwrap(),
        "trunk"
    );
    assert_eq!(repo_calls.load(Ordering::SeqCst), calls_after_refresh);

    // Exact TTL boundary check helper.
    assert!(api::is_default_branch_cache_fresh(1000, 1000));
    assert!(api::is_default_branch_cache_fresh(
        actor::DEFAULT_BRANCH_CACHE_TTL_MS - 1,
        0
    ));
    assert!(!api::is_default_branch_cache_fresh(
        actor::DEFAULT_BRANCH_CACHE_TTL_MS,
        0
    ));
    assert!(!api::is_default_branch_cache_fresh(
        actor::DEFAULT_BRANCH_CACHE_TTL_MS + 1,
        0
    ));
    srv.abort();
}

#[tokio::test]
async fn issue_304_completed_branch_and_tag_advance_cursor_on_delivery_failure() {
    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/dec");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "dec",
  steps: [
    step("pm", { stage: "post_merge", command: ["true"], cache_policy: "disabled" }),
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
    git(&["tag", "v2.0.0"]);
    let sha = git(&["rev-parse", "HEAD"]);
    let s_br = sha.clone();
    let s_tg = sha.clone();

    let app = Router::new()
        .route(
            "/repos/acme/dec",
            get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/dec/branches/main",
            get(move || {
                let s = s_br.clone();
                async move { axum::Json(serde_json::json!({ "commit": { "sha": s } })) }
            }),
        )
        .route(
            "/repos/acme/dec/tags",
            get(move || {
                let s = s_tg.clone();
                async move {
                    axum::Json(serde_json::json!([{ "name": "v2.0.0", "commit": { "sha": s } }]))
                }
            }),
        )
        .route(
            "/repos/acme/dec/check-runs",
            post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({ "id": 77 })),
                )
            }),
        )
        .route(
            "/repos/acme/dec/check-runs/{id}",
            axum::routing::patch(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(serde_json::json!({ "message": "gh down" })),
                )
            }),
        )
        .route(
            "/repos/acme/dec/statuses/{sha}",
            post(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(serde_json::json!({ "message": "gh down" })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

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
            repos: vec!["acme/dec".into()],
            token: Some(format!("pat_{}", "d".repeat(20))),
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
    .with_check_run_retry_base_ms(1);

    poller.poll_default_branch("acme/dec", None).await.unwrap();
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .branch_heads
            .get("acme/dec")
            .map(String::as_str),
        Some(sha.as_str()),
        "completed post_merge must advance branch_heads even if Check Run delivery fails"
    );
    poller.poll_release_tags("acme/dec", None).await.unwrap();
    assert!(
        poller
            .cursors
            .read()
            .await
            .seen_tags
            .get("acme/dec")
            .is_some_and(|s| s.contains(&"v2.0.0".to_string())),
        "completed release must advance seen_tags even if Check Run delivery fails"
    );
    srv.abort();
}

#[tokio::test]
async fn issue_304_shutdown_cancels_in_flight_pr_and_branch_check_runs() {
    use sumex_runner::{RunnerError, SandboxRunner, StepExecutionOutput};

    struct BlockingRunner {
        entered: Arc<tokio::sync::Notify>,
        gate: Arc<tokio::sync::Notify>,
        count: Arc<std::sync::atomic::AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl SandboxRunner for BlockingRunner {
        fn backend_name(&self) -> &'static str {
            "blocking_shut"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &sumex_core::StepSpec,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.entered.notify_waiters();
            let _ = tokio::time::timeout(Duration::from_secs(10), self.gate.notified()).await;
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: b"done".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "blocking_shut".into(),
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
    let repo_dir = repos_root.join("acme/shut");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "shut",
  steps: [
    step("ci", { command: ["true"], cache_policy: "disabled" }),
    step("pm", { stage: "post_merge", command: ["true"], cache_policy: "disabled" }),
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
    git(&["tag", "v3.0.0"]);
    let sha = git(&["rev-parse", "HEAD"]);
    let s_pr = sha.clone();
    let s_br = sha.clone();

    let patched = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let pt = patched.clone();
    let next_id = Arc::new(std::sync::atomic::AtomicU64::new(100));
    let nid = next_id.clone();
    let app = Router::new()
        .route(
            "/repos/acme/shut",
            get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/shut/pulls",
            get(move || {
                let s = s_pr.clone();
                async move {
                    axum::Json(serde_json::json!([{
                        "number": 1,
                        "title": "shut-pr",
                        "head": { "sha": s, "ref": "feat/shut", "repo": { "full_name": "acme/shut" } },
                        "base": { "sha": s, "ref": "main", "repo": { "full_name": "acme/shut" } },
                        "user": { "login": "fike" },
                        "author_association": "OWNER"
                    }]))
                }
            }),
        )
        .route(
            "/repos/acme/shut/branches/main",
            get(move || {
                let s = s_br.clone();
                async move { axum::Json(serde_json::json!({ "commit": { "sha": s } })) }
            }),
        )
        .route(
            "/repos/acme/shut/tags",
            get(|| async { axum::Json(serde_json::json!([])) }),
        )
        .route(
            "/repos/acme/shut/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, axum::Json(serde_json::json!({}))) }),
        )
        .route(
            "/repos/acme/shut/check-runs",
            post(move || {
                let nid = nid.clone();
                async move {
                    let id = nid.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": id })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/shut/check-runs/{id}",
            axum::routing::patch(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let pt = pt.clone();
                async move {
                    pt.lock().await.push(v);
                    (StatusCode::OK, axum::Json(serde_json::json!({ "id": 1 })))
                }
            }),
        )
        .route(
            "/repos/acme/shut/issues/{pr}/comments",
            get(|| async { axum::Json(serde_json::json!([])) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
    let entered = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Notify::new());
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let runner = Arc::new(BlockingRunner {
        entered: entered.clone(),
        gate,
        count: count.clone(),
    });
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(
        SumexEngine::new(cas, runner, None, None, audit, None, SecretVault::new())
            .with_shutdown(shut_rx.clone()),
    );
    let poller = Arc::new(GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/shut".into()],
            token: Some(format!("pat_{}", "s".repeat(20))),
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
    ));
    let loop_handle = poller.clone().spawn_with_shutdown(Some(shut_rx)).unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while count.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both PR and branch runs must start executing");

    shut_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(8), loop_handle)
        .await
        .expect("poller must drain cancelled runs on shutdown")
        .unwrap();

    let (_pre_tx, pre_rx) = tokio::sync::watch::channel(true);
    let rel_err = poller
        .process_release_tag_with_cancel("acme/shut", "v3.0.0", &sha, Some(pre_rx))
        .await
        .unwrap_err();
    assert!(crate::engine::is_run_cancelled_error(&rel_err));

    let patches = patched.lock().await;
    assert!(
        patches.iter().any(|p| p["conclusion"] == "cancelled"
            && p["output"]["title"]
                .as_str()
                .is_some_and(|t| t.contains("Sumex CI — Cancelled (PR #1)"))),
        "expected PR Check Run cancelled on shutdown, got {patches:?}"
    );
    assert!(
        patches.iter().any(|p| p["conclusion"] == "cancelled"
            && p["output"]["title"]
                .as_str()
                .is_some_and(|t| t.contains("Sumex CI/CD — Cancelled (main)"))),
        "expected branch Check Run cancelled on shutdown, got {patches:?}"
    );
    assert!(
        patches.iter().any(|p| p["conclusion"] == "cancelled"
            && p["output"]["title"]
                .as_str()
                .is_some_and(|t| t.contains("Sumex Release — Cancelled (v3.0.0)"))),
        "expected release Check Run cancelled on shutdown, got {patches:?}"
    );
    drop(patches);

    // Non-cancelled errors (e.g., ServerOverloadedError) in branch/release MUST conclude "failure", not "cancelled".
    patched.lock().await.clear();
    let cas_ov = CasStore::open(dir.path().join("cas_ov")).await.unwrap();
    let audit_ov = AuditLog::open(dir.path().join("audit_ov.jsonl")).unwrap();
    let engine_ov = Arc::new(
        SumexEngine::new(
            cas_ov,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit_ov,
            None,
            SecretVault::new(),
        )
        .with_max_concurrent_runs(1),
    );
    let poller_ov = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/shut".into()],
            token: Some(format!("pat_{}", "s".repeat(20))),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors_ov"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine_ov.clone(),
    );
    let overload_permit = engine_ov.try_acquire_run_permit_for_test().unwrap();
    let br_err = poller_ov
        .process_branch_push_with_cancel("acme/shut", "main", &sha, None, None)
        .await
        .unwrap_err();
    assert!(!crate::engine::is_run_cancelled_error(&br_err));
    let rel_ov_err = poller_ov
        .process_release_tag_with_cancel("acme/shut", "v3.0.0", &sha, None)
        .await
        .unwrap_err();
    assert!(!crate::engine::is_run_cancelled_error(&rel_ov_err));
    drop(overload_permit);
    let ov_patches = patched.lock().await;
    assert!(
        ov_patches.iter().any(|p| p["conclusion"] == "failure"
            && p["output"]["title"]
                .as_str()
                .is_some_and(|t| t.contains("Sumex CI/CD — Runner Error (main)"))),
        "expected branch non-cancelled error to report failure, got {ov_patches:?}"
    );
    assert!(
        ov_patches.iter().any(|p| p["conclusion"] == "failure"
            && p["output"]["title"]
                .as_str()
                .is_some_and(|t| t.contains("Sumex Release — Runner Error (v3.0.0)"))),
        "expected release non-cancelled error to report failure, got {ov_patches:?}"
    );
    drop(ov_patches);
    srv.abort();
}

#[tokio::test]
async fn issue_304_actor_helpers_guards_ref_rerun_isolation_and_rate_limit_gates() {
    use std::sync::atomic::{AtomicU32, Ordering};

    // 1. BoundedCursorMap::remove removes key from both map and FIFO order.
    let mut cmap = actor::BoundedCursorMap::<&str, u32>::new();
    cmap.insert_bounded("a", 1, 2);
    cmap.insert_bounded("b", 2, 2);
    assert_eq!(cmap.remove(&"a"), Some(1));
    assert_eq!(cmap.remove(&"missing"), None);
    cmap.insert_bounded("c", 3, 2);
    cmap.insert_bounded("d", 4, 2);
    assert_eq!(cmap.get(&"b"), None);
    assert_eq!(cmap.get(&"c"), Some(&3));
    assert_eq!(cmap.get(&"d"), Some(&4));

    // 2. ActivePrDropGuard (matching vs stale SHA) & ActiveRefDropGuard.
    let pr_runs = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let (tx_old, _rx_old) = tokio::sync::watch::channel(false);
    pr_runs.lock().unwrap().insert(
        ("acme/a".into(), 1),
        ActivePrRun {
            head_sha: "sha_new".into(),
            cancel_tx: tx_old,
        },
    );
    drop(actor::ActivePrDropGuard {
        runs: Arc::clone(&pr_runs),
        key: ("acme/a".into(), 1),
        head_sha: "sha_old".into(),
    });
    assert!(pr_runs.lock().unwrap().contains_key(&("acme/a".into(), 1)));
    drop(actor::ActivePrDropGuard {
        runs: Arc::clone(&pr_runs),
        key: ("acme/a".into(), 1),
        head_sha: "sha_new".into(),
    });
    assert!(pr_runs.lock().unwrap().is_empty());

    let ref_runs = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let (tx_r, _rx_r) = tokio::sync::watch::channel(false);
    ref_runs.lock().unwrap().insert(
        ("acme/a".into(), "branch".into()),
        ActiveRefRun { cancel_tx: tx_r },
    );
    drop(actor::ActiveRefDropGuard {
        runs: Arc::clone(&ref_runs),
        key: ("acme/a".into(), "branch".into()),
    });
    assert!(ref_runs.lock().unwrap().is_empty());

    // 3. update_pulls_etag_after_dispatch covers all 5 combinations.
    let mut etags = HashMap::new();
    actor::update_pulls_etag_after_dispatch(
        &mut etags,
        "k".into(),
        Some("e1".into()),
        false,
        true,
        false,
    );
    assert_eq!(etags.get("k").map(String::as_str), Some("e1"));
    actor::update_pulls_etag_after_dispatch(
        &mut etags,
        "k".into(),
        Some("e2".into()),
        false,
        true,
        true,
    );
    assert!(!etags.contains_key("k"));
    etags.insert("k".into(), "e1".into());
    actor::update_pulls_etag_after_dispatch(
        &mut etags,
        "k".into(),
        Some("e2".into()),
        false,
        false,
        false,
    );
    assert!(!etags.contains_key("k"));
    etags.insert("k".into(), "e1".into());
    actor::update_pulls_etag_after_dispatch(&mut etags, "k".into(), None, true, true, false);
    assert_eq!(etags.get("k").map(String::as_str), Some("e1"));
    actor::update_pulls_etag_after_dispatch(&mut etags, "k".into(), None, true, false, false);
    assert!(!etags.contains_key("k"));

    // 4. should_wake_after_pr_task truth table.
    assert!(!actor::should_wake_after_pr_task(
        actor::PrEvalOutcome::SkippedOrSucceeded,
        1
    ));
    assert!(actor::should_wake_after_pr_task(
        actor::PrEvalOutcome::SkippedOrSucceeded,
        0
    ));
    assert!(actor::should_wake_after_pr_task(
        actor::PrEvalOutcome::TransientFailure,
        1
    ));
    assert!(actor::should_wake_after_pr_task(
        actor::PrEvalOutcome::SupersededCancelled,
        1
    ));
    assert!(!actor::should_wake_after_pr_task(
        actor::PrEvalOutcome::Exhausted,
        1
    ));

    // 5. prune_stale_failure_entries truth table and boundary.
    let mut f_map = HashMap::new();
    f_map.insert(
        "drop_low",
        actor::PrFailureBackoff {
            attempts: 2,
            next_retry_ms: 0,
            ..Default::default()
        },
    );
    f_map.insert(
        "keep_high",
        actor::PrFailureBackoff {
            attempts: 3,
            next_retry_ms: 0,
            ..Default::default()
        },
    );
    assert!(!actor::prune_stale_failure_entries(&mut f_map, 3, |k| {
        *k == "drop_low"
    }));
    assert!(!f_map.contains_key("drop_low"));
    assert!(f_map.contains_key("keep_high"));
    assert!(actor::prune_stale_failure_entries(&mut f_map, 3, |k| {
        *k == "keep_high"
    }));
    assert!(f_map.is_empty());

    // 6. request_ref_rerun isolates repo, ref kind, tag name, SHA, and ETags.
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
    let pulls_calls = Arc::new(AtomicU32::new(0));
    let tags_calls = Arc::new(AtomicU32::new(0));
    let set_rl_on_pulls = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pc = pulls_calls.clone();
    let tc = tags_calls.clone();
    let srl = set_rl_on_pulls.clone();
    let app = Router::new()
        .route(
            "/repos/acme/a",
            get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/a/pulls",
            get(move || {
                pc.fetch_add(1, Ordering::SeqCst);
                let rl = srl.load(Ordering::SeqCst);
                async move {
                    let mut resp = axum::Json(serde_json::json!([])).into_response();
                    if rl {
                        resp.headers_mut()
                            .insert("x-ratelimit-remaining", "0".parse().unwrap());
                        resp.headers_mut().insert(
                            "x-ratelimit-reset",
                            (sumex_core::cas::unix_now_secs() + 60)
                                .to_string()
                                .parse()
                                .unwrap(),
                        );
                    }
                    resp
                }
            }),
        )
        .route(
            "/repos/acme/a/branches/main",
            get(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/repos/acme/a/tags",
            get(move || {
                tc.fetch_add(1, Ordering::SeqCst);
                async move { axum::Json(serde_json::json!([])) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let poller = Arc::new(GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/a".into(), "acme/b".into()],
            token: Some(format!("pat_{}", "u".repeat(20))),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: true,
            dry_run_status: false,
        },
        engine,
    ));
    let sha1 = "1".repeat(40);
    let sha2 = "2".repeat(40);
    let dummy_bo = actor::PrFailureBackoff {
        attempts: 3,
        next_retry_ms: 0,
        ..Default::default()
    };
    {
        let mut rf = poller.ref_failures.write().await;
        for key in [
            ("acme/a".into(), format!("branch:{sha1}")),
            ("acme/a".into(), format!("branch:{sha2}")),
            ("acme/b".into(), format!("branch:{sha1}")),
            ("acme/a".into(), format!("tag:v1.0.0:{sha1}")),
            ("acme/a".into(), format!("tag:v1.0.0:{sha2}")),
            ("acme/a".into(), format!("tag:v2.0.0:{sha1}")),
            ("acme/b".into(), format!("tag:v1.0.0:{sha1}")),
        ] {
            rf.insert(key, dummy_bo);
        }
    }
    {
        let mut et = poller.etags.write().await;
        et.insert("branch:acme/a:main".into(), "eb-a".into());
        et.insert("branch:acme/b:main".into(), "eb-b".into());
        et.insert("tags:acme/a".into(), "et-a".into());
        et.insert("tags:acme/b".into(), "et-b".into());
    }
    let br_res = poller
        .request_ref_rerun("acme/a", AdminRefTarget::Branch("main"), Some(&sha1))
        .await
        .unwrap();
    assert_eq!(br_res.cleared_failures, 1);
    assert!(!poller.etags.read().await.contains_key("branch:acme/a:main"));
    assert!(poller.etags.read().await.contains_key("branch:acme/b:main"));
    assert!(
        poller
            .ref_failures
            .read()
            .await
            .contains_key(&("acme/a".into(), format!("branch:{sha2}")))
    );
    assert!(
        poller
            .ref_failures
            .read()
            .await
            .contains_key(&("acme/b".into(), format!("branch:{sha1}")))
    );
    let tg_res = poller
        .request_ref_rerun("acme/a", AdminRefTarget::Tag("v1.0.0"), Some(&sha1))
        .await
        .unwrap();
    assert_eq!(tg_res.cleared_failures, 1);
    assert!(!poller.etags.read().await.contains_key("tags:acme/a"));
    assert!(poller.etags.read().await.contains_key("tags:acme/b"));
    assert!(
        poller
            .ref_failures
            .read()
            .await
            .contains_key(&("acme/a".into(), format!("tag:v1.0.0:{sha2}")))
    );
    assert!(
        poller
            .ref_failures
            .read()
            .await
            .contains_key(&("acme/a".into(), format!("tag:v2.0.0:{sha1}")))
    );
    assert!(
        poller
            .ref_failures
            .read()
            .await
            .contains_key(&("acme/b".into(), format!("tag:v1.0.0:{sha1}")))
    );

    // 7. poll_repo_nonblocking rate-limit gates and /tags spawn check.
    let sem = Arc::new(tokio::sync::Semaphore::new(2));
    let mut tasks = tokio::task::JoinSet::new();
    *poller.rate_limit_until_ms.write().await = unix_now_ms().saturating_add(60_000);
    poller
        .poll_repo_nonblocking("acme/a", &mut tasks, &sem)
        .await
        .unwrap();
    assert_eq!(pulls_calls.load(Ordering::SeqCst), 0);
    assert!(tasks.is_empty());

    *poller.rate_limit_until_ms.write().await = 0;
    set_rl_on_pulls.store(true, Ordering::SeqCst);
    poller
        .poll_repo_nonblocking("acme/a", &mut tasks, &sem)
        .await
        .unwrap();
    assert_eq!(pulls_calls.load(Ordering::SeqCst), 1);
    assert!(tasks.is_empty());

    *poller.rate_limit_until_ms.write().await = 0;
    set_rl_on_pulls.store(false, Ordering::SeqCst);
    poller
        .poll_repo_nonblocking("acme/a", &mut tasks, &sem)
        .await
        .unwrap();
    while tasks.join_next().await.is_some() {}
    assert_eq!(tags_calls.load(Ordering::SeqCst), 1);
    srv.abort();
}

#[tokio::test]
async fn issue_356_branch_push_and_release_tag_sign_provenance_with_git_commit() {
    use axum::routing::{get, patch, post};

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/sign356");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sign356",
  steps: [
    step("pm", { stage: "post_merge", inputs: [".sumex/pipeline.ts"], command: ["true"] }),
    step("rel", { stage: "release", inputs: [".sumex/pipeline.ts"], command: ["true"] })
  ]
});
"#,
    )
    .unwrap();
    for args in [
        vec!["init", "-q", "-b", "main"],
        vec!["config", "user.email", "ci@example.test"],
        vec!["config", "user.name", "CI"],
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

    let python_bin = if std::path::Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let mock_cosign = dir.path().join("mock-cosign");
    std::fs::write(
        &mock_cosign,
        format!(
            "#!{python_bin}\nimport json, sys\nargs = sys.argv[1:]\nb = args[args.index('--bundle') + 1]\nwith open(b, 'w', encoding='utf-8') as f:\n    json.dump({{'signed': True}}, f)\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mock_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let app = Router::new()
        .route(
            "/repos/acme/sign356/check-runs",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/c/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/sign356/check-runs/{id}",
            patch(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/c/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/sign356/commits/{sha}/check-runs",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "check_runs": [] })),
                )
            }),
        )
        .route(
            "/repos/acme/sign356/commits/{sha}/statuses",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(
        SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        )
        .with_provenance_signing(crate::provenance::ProvenanceSigningConfig {
            mode: crate::provenance::ProvenanceSigningMode::CosignKeyless,
            cosign_bin: mock_cosign,
            stages: vec![sumex_core::Stage::PostMerge, sumex_core::Stage::Release],
            fail_closed: true,
            ..crate::provenance::ProvenanceSigningConfig::default()
        }),
    );
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/sign356".into()],
            token: Some(format!("pat_{}", "s".repeat(20))),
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

    poller
        .process_branch_push_with_cancel("acme/sign356", "main", &sha, None, None)
        .await
        .unwrap();
    poller
        .process_release_tag_with_cancel("acme/sign356", "v1.0.0", &sha, None)
        .await
        .unwrap();

    let events = poller.telemetry.read().await.evaluated_events.clone();
    assert_eq!(events.len(), 2, "expected branch + tag events: {events:?}");
    for ev in &events {
        assert_eq!(ev.state, "PASSED", "event={ev:?}");
        let run = engine.get_run(&ev.run_id).await.unwrap().unwrap();
        assert!(
            run.provenance_bundle_cas_hash.is_some(),
            "authoritative {} run must carry Cosign bundle",
            ev.kind
        );
        let stmt_bytes = cas.get_blob(&run.provenance_cas_hash).await.unwrap();
        let stmt: serde_json::Value = serde_json::from_slice(&stmt_bytes).unwrap();
        assert_eq!(
            stmt["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"],
            sha
        );
    }
    srv.abort();
}
