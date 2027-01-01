// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn github_app_jwt_and_installation_token_exchange_and_check_run_annotations() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Generate an ephemeral RSA-2048 PEM at runtime (never hardcoded in source)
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
    let pem_bytes = key_out.stdout;

    let jwt = build_app_jwt("99999", &pem_bytes, 1_700_000_000).unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let hdr: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(hdr["alg"], "RS256");
    assert_eq!(claims["iss"], "99999");
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        600
    );

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/demo");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "app-jwt-test",
  steps: [step("check", {
    command: ["sh", "-c", "printf 'error[E0308]: mismatched types\n --> src/lib.rs:3:10\n' >&2; exit 1"],
    inputs: ["src/**/*.rs"]
  })]
});"#,
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn a() {}\npub fn b() {}\npub fn c() -> u32 { \"bad\" }\n",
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
    struct AppMockState {
        head_sha: String,
        inst_token_calls: Arc<AtomicUsize>,
        check_runs: Arc<Mutex<Vec<Value>>>,
        auth_headers_seen: Arc<Mutex<Vec<String>>>,
    }

    let app_state = AppMockState {
        head_sha,
        inst_token_calls: Arc::new(AtomicUsize::new(0)),
        check_runs: Arc::new(Mutex::new(vec![])),
        auth_headers_seen: Arc::new(Mutex::new(vec![])),
    };
    let expected_inst_tok = format!("{}{}", "ghs_", "mock_inst_token_value");

    let tok_for_route = expected_inst_tok.clone();
    let app = Router::new()
        .route(
            "/repos/acme/demo/installation",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert!(auth.starts_with("Bearer eyJ"));
                Json(serde_json::json!({ "id": 4242 }))
            }),
        )
        .route(
            "/app/installations/4242/access_tokens",
            post({
                let tok = tok_for_route.clone();
                move |State(st): State<AppMockState>, headers: HeaderMap| {
                    let tok = tok.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert!(auth.starts_with("Bearer eyJ"));
                        st.inst_token_calls.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "token": tok })),
                        )
                    }
                }
            }),
        )
        .route(
            "/repos/acme/demo/pulls",
            get(
                |State(st): State<AppMockState>, headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    st.auth_headers_seen.lock().await.push(auth);
                    Json(serde_json::json!([{
                        "number": 1,
                        "title": "Failing PR",
                        "head": { "sha": st.head_sha, "ref": "feat/fail", "repo": { "full_name": "acme/demo" } },
                        "author_association": "OWNER",
                        "user": { "login": "fike" }
                    }]))
                },
            ),
        )
        .route(
            "/repos/acme/demo/check-runs",
            post(
                |State(st): State<AppMockState>, Json(v): Json<Value>| async move {
                    st.check_runs.lock().await.push(v);
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 501,
                            "html_url": "https://github.com/acme/demo/runs/501"
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/demo/check-runs/{id}",
            patch(
                |State(st): State<AppMockState>, Json(v): Json<Value>| async move {
                    let mut runs = st.check_runs.lock().await;
                    if let Some(last) = runs.last_mut() {
                        *last = v;
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "id": 501,
                            "html_url": "https://github.com/acme/demo/runs/501"
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/demo/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/demo/issues/{pr}/comments",
            get(|| async { Json(serde_json::json!([])) }).post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "id": 88,
                        "html_url": "https://github.com/acme/demo/pull/1#issuecomment-88"
                    })),
                )
            }),
        )
        .with_state(app_state.clone());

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
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "99999".into(),
                private_key_pem: pem_bytes,
                installation_id: None,
            }),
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

    assert_eq!(poller.telemetry.read().await.auth_mode, "github_app");
    poller.poll_repo("acme/demo").await.unwrap();

    // Installation token should be cached after first exchange
    let cached = poller.resolve_auth_token("acme/demo").await.unwrap();
    assert_eq!(cached.as_deref(), Some(expected_inst_tok.as_str()));
    assert_eq!(app_state.inst_token_calls.load(Ordering::SeqCst), 1);

    let seen = app_state.auth_headers_seen.lock().await;
    assert_eq!(seen[0], format!("Bearer {expected_inst_tok}"));

    let runs = app_state.check_runs.lock().await;
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["name"], "Sumex CI (Checks API)");
    assert_eq!(runs[0]["conclusion"], "failure");
    let annotations = runs[0]["output"]["annotations"].as_array().unwrap();
    assert!(!annotations.is_empty());
    assert_eq!(annotations[0]["path"], "src/lib.rs");
    assert_eq!(annotations[0]["start_line"], 3);
    assert_eq!(annotations[0]["annotation_level"], "failure");
    assert_eq!(runs[1]["name"], "Sumex Policy");
    assert_eq!(runs[1]["status"], "completed");
    assert_eq!(runs[1]["conclusion"], "success");
}

#[test]
fn remote_urls_and_error_sanitization_strip_embedded_tokens() {
    let fake_tok = format!("{}{}", "ghs_", "secretTokenValue123");
    let clean = build_clean_remote_url("https://github.com/", "fike/eris");
    assert_eq!(clean, "https://github.com/fike/eris.git");
    assert!(!clean.contains(&fake_tok));
    assert!(!clean.contains("x-access-token"));
    assert_eq!(
        build_clean_remote_url("file:///tmp/repos", "fike/eris"),
        "file:///tmp/repos/fike/eris"
    );
    assert_eq!(
        build_clean_remote_url("/tmp/repos", "fike/eris"),
        "/tmp/repos/fike/eris"
    );

    let vault = SecretVault::new();
    let full_auth = format!("https://x-access-token:{fake_tok}@github.com/fike/eris.git");
    let err_text = sanitize_error_text(
        &format!("fatal: could not read from {full_auth}: auth failed"),
        &vault,
        Some(&fake_tok),
    );
    assert!(!err_text.contains(&fake_tok));
    assert!(err_text.contains("x-access-token:[REDACTED]@github.com"));

    // Idempotent when called repeatedly
    assert_eq!(
        sanitize_error_text(&err_text, &vault, Some(&fake_tok)),
        err_text
    );

    // Truncated URL lacking `@` must STILL be scrubbed instead of exiting early
    let truncated_tok = "customTruncatedSecretValue987";
    let truncated_err = sanitize_error_text(
        &format!("fatal: could not read from https://x-access-token:{truncated_tok}"),
        &vault,
        None,
    );
    assert!(!truncated_err.contains(truncated_tok));
    assert_eq!(
        truncated_err,
        "fatal: could not read from https://x-access-token:[REDACTED]"
    );

    // Truncated quoted URL followed by an unrelated `@` later in the message
    let quoted_err = sanitize_error_text(
        &format!("fatal: 'https://x-access-token:{truncated_tok}' failed; contact ci@sumex.dev"),
        &vault,
        None,
    );
    assert!(!quoted_err.contains(truncated_tok));
    assert_eq!(
        quoted_err,
        "fatal: 'https://x-access-token:[REDACTED]' failed; contact ci@sumex.dev"
    );

    // Active runtime token is scrubbed even outside URL format
    let runtime_tok = "ephemeral_install_tok_abc123";
    let stderr_msg = sanitize_git_stderr(
        format!("remote: invalid credentials for bearer {runtime_tok}\n").as_bytes(),
        &vault,
        Some(runtime_tok),
    );
    assert!(!stderr_msg.contains(runtime_tok));
    assert!(stderr_msg.contains("[REDACTED_BY_SUMEX]"));

    // UTF-8 safe truncation handles multi-byte characters without panicking
    let truncated = truncate("🚨 Critical pipeline failure — check logs", 12);
    assert!(truncated.ends_with("..."));
    assert!(truncated.len() <= 12);
}

#[test]
fn classify_untrusted_pr_detects_cross_repo_deleted_fork_and_author_association() {
    let mk_pr =
        |head_repo: Option<&str>, base_repo: Option<&str>, assoc: Option<&str>| GhPullRequest {
            number: 1,
            title: "pr".into(),
            head: GhPrHead {
                sha: "headsha".into(),
                git_ref: "feat".into(),
                repo: head_repo.map(|n| GhRepoRef {
                    full_name: n.into(),
                }),
            },
            base: Some(GhPrBase {
                sha: "basesha".into(),
                git_ref: "main".into(),
                repo: base_repo.map(|n| GhRepoRef {
                    full_name: n.into(),
                }),
            }),
            user: None,
            author_association: assoc.map(String::from),
            updated_at: None,
            labels: vec![],
        };

    // Missing head/base repo metadata now fails closed as untrusted.
    assert!(is_untrusted_pr("acme/demo", &mk_pr(None, None, None)));
    // Same-repo trusted collaborator/member/owner PRs remain trusted.
    assert!(!is_untrusted_pr(
        "acme/demo",
        &mk_pr(Some("acme/demo"), Some("acme/demo"), Some("MEMBER"))
    ));
    assert!(!is_untrusted_pr(
        "acme/demo",
        &mk_pr(Some("Acme/Demo"), Some("acme/demo"), Some("COLLABORATOR"))
    ));
    assert!(!is_untrusted_pr(
        "acme/demo",
        &mk_pr(Some("acme/demo"), Some("acme/demo"), Some("OWNER"))
    ));
    // Cross-repo fork PRs are untrusted regardless of author_association.
    assert!(is_untrusted_pr(
        "acme/demo",
        &mk_pr(Some("evil/demo"), Some("acme/demo"), Some("CONTRIBUTOR"))
    ));
    // Deleted fork (`head.repo == None` when `base.repo == Some`) is untrusted.
    assert!(is_untrusted_pr(
        "acme/demo",
        &mk_pr(None, Some("acme/demo"), Some("CONTRIBUTOR"))
    ));
    // Untrusted, unknown, or missing author_association values fail closed even on same-repo PRs.
    for assoc in [
        None,
        Some(""),
        Some("CONTRIBUTOR"),
        Some("NONE"),
        Some("FIRST_TIME_CONTRIBUTOR"),
        Some("FIRST_TIMER"),
        Some("MANNEQUIN"),
        Some("UNKNOWN"),
    ] {
        assert!(
            is_untrusted_pr(
                "acme/demo",
                &mk_pr(Some("acme/demo"), Some("acme/demo"), assoc)
            ),
            "expected author_association={assoc:?} to be classified untrusted"
        );
    }

    // Backward-compatible deserialization when new fields are omitted or null.
    let legacy: GhPullRequest = serde_json::from_value(serde_json::json!({
        "number": 9,
        "title": "legacy",
        "head": { "sha": "abc", "ref": "feat" },
        "base": { "sha": "def", "ref": "main" },
        "user": { "login": "fike", "type": "User" }
    }))
    .unwrap();
    assert!(is_untrusted_pr("acme/demo", &legacy));

    let deleted_fork: GhPullRequest = serde_json::from_value(serde_json::json!({
        "number": 10,
        "title": "deleted fork",
        "head": { "sha": "abc", "ref": "feat", "repo": null },
        "base": { "sha": "def", "ref": "main", "repo": { "full_name": "acme/demo" } },
        "author_association": "NONE"
    }))
    .unwrap();
    assert!(is_untrusted_pr("acme/demo", &deleted_fork));
}

#[tokio::test]
async fn git_askpass_guard_permissions_cleanup_and_clean_mirror_config() {
    use axum::body::Bytes;
    use axum::extract::Query;
    use axum::http::HeaderMap;
    use base64::Engine as _;

    let fake_tok = format!("{}{}", "tok_ephemeral_", "xyz987654321");

    // Local path and `file://` fixtures or `None` token must NOT spawn askpass files.
    assert!(
        GitAskPassGuard::for_remote("/tmp/local/repo", Some(&fake_tok))
            .unwrap()
            .is_none()
    );
    assert!(
        GitAskPassGuard::for_remote("file:///tmp/local/repo", Some(&fake_tok))
            .unwrap()
            .is_none()
    );
    assert!(
        GitAskPassGuard::for_remote("https://github.com/acme/demo.git", None)
            .unwrap()
            .is_none()
    );

    // Ephemeral askpass script & token file have strict modes, answer prompts, and clean up on Drop.
    let guard = GitAskPassGuard::for_remote("https://github.com/acme/demo.git", Some(&fake_tok))
        .unwrap()
        .expect("expected askpass guard for HTTPS + token");
    let dir_path = guard.dir_path().to_path_buf();
    let script_path = guard.script_path().to_path_buf();
    let token_path = dir_path.join("token");
    assert!(script_path.is_file());
    assert!(token_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&dir_path).unwrap().permissions().mode() & 0o777;
        let script_mode = std::fs::metadata(&script_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let token_mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(script_mode, 0o700);
        assert_eq!(token_mode, 0o600);
    }

    let run_script = |arg: &str| {
        for attempt in 0..10 {
            match Command::new(&script_path).arg(arg).output() {
                Ok(out) => return out,
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 9 => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("failed to execute {}: {e}", script_path.display()),
            }
        }
        unreachable!()
    };

    let user_out = run_script("Username for 'https://github.com': ");
    assert!(user_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&user_out.stdout).trim(),
        "x-access-token"
    );

    let pass_out = run_script("Password for 'https://x-access-token@github.com': ");
    assert!(pass_out.status.success());
    assert_eq!(String::from_utf8_lossy(&pass_out.stdout).trim(), fake_tok);

    let unknown_out = run_script("Unrecognized prompt");
    assert!(!unknown_out.status.success());
    assert!(
        !String::from_utf8_lossy(&unknown_out.stdout).contains(&fake_tok),
        "unknown prompt must not print token"
    );

    drop(guard);
    assert!(
        !dir_path.exists(),
        "GitAskPassGuard drop must clean up tempdir"
    );
    assert!(!script_path.exists());
    assert!(!token_path.exists());

    // End-to-end HTTP git clone + fetch via GIT_ASKPASS with clean `.git/config`!
    let outer = tempfile::tempdir().unwrap();
    let work_repo = outer.path().join("upstream_work");
    let bare_repo = outer.path().join("upstream.git");
    std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
    std::fs::write(work_repo.join("README.md"), "hello\n").unwrap();
    std::fs::write(
        work_repo.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({ name: "askpass", steps: [step("ok", { command: ["true"] })] });"#,
    )
    .unwrap();
    let git_in = |dir: &Path, args: &[&str]| {
        let out = hermetic_git().args(args).current_dir(dir).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed: {:?}", out);
    };
    git_in(&work_repo, &["init", "-q", "-b", "main"]);
    git_in(&work_repo, &["config", "user.email", "ci@sumex.dev"]);
    git_in(&work_repo, &["config", "user.name", "Sumex"]);
    git_in(&work_repo, &["add", "."]);
    git_in(&work_repo, &["commit", "-q", "-m", "base"]);
    let base_sha = String::from_utf8_lossy(
        &hermetic_git()
            .args(["rev-parse", "HEAD"])
            .current_dir(&work_repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    let clone_bare = hermetic_git()
        .args([
            "clone",
            "--bare",
            "--quiet",
            work_repo.to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(clone_bare.status.success());

    let expected_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{fake_tok}"))
    );
    let saw_valid_auth = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let bare_for_refs = bare_repo.clone();
    let auth_for_refs = expected_auth.clone();
    let flag_for_refs = saw_valid_auth.clone();
    let bare_for_pack = bare_repo.clone();
    let auth_for_pack = expected_auth.clone();
    let flag_for_pack = saw_valid_auth.clone();

    let app = Router::new()
        .route(
            "/acme/askpass.git/info/refs",
            get(
                move |headers: HeaderMap, Query(q): Query<HashMap<String, String>>| {
                    let bare = bare_for_refs.clone();
                    let expected = auth_for_refs.clone();
                    let seen = flag_for_refs.clone();
                    async move {
                        let ok = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            == Some(expected.as_str());
                        if !ok {
                            return (
                                StatusCode::UNAUTHORIZED,
                                [(axum::http::header::WWW_AUTHENTICATE, "Basic realm=\"git\"")],
                                Vec::new(),
                            );
                        }
                        seen.store(true, std::sync::atomic::Ordering::SeqCst);
                        let service = q.get("service").cloned().unwrap_or_default();
                        assert_eq!(service, "git-upload-pack");
                        let out = hermetic_git()
                            .args([
                                "upload-pack",
                                "--stateless-rpc",
                                "--advertise-refs",
                                bare.to_str().unwrap(),
                            ])
                            .output()
                            .unwrap();
                        assert!(out.status.success());
                        let pkt = b"001e# service=git-upload-pack\n0000";
                        let mut body = Vec::with_capacity(pkt.len() + out.stdout.len());
                        body.extend_from_slice(pkt);
                        body.extend_from_slice(&out.stdout);
                        (
                            StatusCode::OK,
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "application/x-git-upload-pack-advertisement",
                            )],
                            body,
                        )
                    }
                },
            ),
        )
        .route(
            "/acme/askpass.git/git-upload-pack",
            post(move |headers: HeaderMap, body: Bytes| {
                let bare = bare_for_pack.clone();
                let expected = auth_for_pack.clone();
                let seen = flag_for_pack.clone();
                async move {
                    let ok = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        == Some(expected.as_str());
                    if !ok {
                        return (
                            StatusCode::UNAUTHORIZED,
                            [(axum::http::header::WWW_AUTHENTICATE, "Basic realm=\"git\"")],
                            Vec::new(),
                        );
                    }
                    seen.store(true, std::sync::atomic::Ordering::SeqCst);
                    let mut child = hermetic_git()
                        .args(["upload-pack", "--stateless-rpc", bare.to_str().unwrap()])
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .spawn()
                        .unwrap();
                    {
                        use std::io::Write;
                        child.stdin.as_mut().unwrap().write_all(&body).unwrap();
                    }
                    let out = child.wait_with_output().unwrap();
                    assert!(out.status.success());
                    (
                        StatusCode::OK,
                        [(
                            axum::http::header::CONTENT_TYPE,
                            "application/x-git-upload-pack-result",
                        )],
                        out.stdout,
                    )
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cas = CasStore::open(outer.path().join("data")).await.unwrap();
    let audit = AuditLog::open(outer.path().join("data/audit.jsonl")).unwrap();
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
            repos: vec!["acme/askpass".into()],
            token: Some(fake_tok.clone()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: "http://127.0.0.1:0".into(),
            git_clone_base_url: format!("http://{addr}"),
            mirrors_dir: outer.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine,
    ));

    let mirror = poller
        .sync_repo_mirror("acme/askpass", 1, &base_sha, Some(&fake_tok))
        .await
        .unwrap();

    assert!(saw_valid_auth.load(std::sync::atomic::Ordering::SeqCst));
    let git_config = std::fs::read_to_string(mirror.join(".git/config")).unwrap();
    assert!(
        !git_config.contains("x-access-token") && !git_config.contains("tok_ephemeral_"),
        ".git/config must never contain tokens: {git_config}"
    );
    assert!(
        git_config.contains(&format!("http://{addr}/acme/askpass.git")),
        "expected clean origin URL in .git/config, got: {git_config}"
    );

    // If a legacy mirror had an embedded token in `.git/config`, subsequent sync strips it.
    let legacy_url = format!("http://x-access-token:{fake_tok}@{addr}/acme/askpass.git");
    git_in(&mirror, &["remote", "set-url", "origin", &legacy_url]);
    poller
        .sync_repo_mirror("acme/askpass", 1, &base_sha, Some(&fake_tok))
        .await
        .unwrap();
    let cleaned_git_config = std::fs::read_to_string(mirror.join(".git/config")).unwrap();
    assert!(!cleaned_git_config.contains("x-access-token"));
    assert!(!cleaned_git_config.contains(&fake_tok));

    // Failed auth during mirror fetch on missing SHA never leaks the active token.
    let wrong_tok = format!("{}{}", "tok_wrong_", "000000000000");
    let wrong_tok_check = wrong_tok.clone();
    let missing_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let fetch_err = poller
        .ensure_commit_in_mirror("acme/askpass", &mirror, missing_sha, None, Some(&wrong_tok))
        .await
        .unwrap_err();
    let err_s = fetch_err.to_string();
    assert!(
        !err_s.contains(&wrong_tok_check),
        "error leaked active token: {err_s}"
    );
}

#[tokio::test]
async fn upsert_comment_verifies_author_identity_and_handles_403_patch_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("data")).await.unwrap();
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

    // Part 1: PAT `/user` identity skips attacker comment and PATCHes Sumex's own comment
    #[derive(Clone)]
    struct AuthMockState {
        comments: Arc<Mutex<Vec<Value>>>,
        patches: Arc<Mutex<Vec<u64>>>,
        posts: Arc<Mutex<Vec<String>>>,
    }
    let st1 = AuthMockState {
        comments: Arc::new(Mutex::new(vec![serde_json::json!({
            "id": 10,
            "body": "<!-- sumex-ci-evidence -->\nfake comment by mallory",
            "user": { "login": "mallory", "type": "User" }
        })])),
        patches: Arc::new(Mutex::new(vec![])),
        posts: Arc::new(Mutex::new(vec![])),
    };
    let app1 = Router::new()
        .route(
            "/user",
            get(|| async { Json(serde_json::json!({ "login": "sumex-bot", "type": "User" })) }),
        )
        .route(
            "/repos/acme/auth/issues/{pr}/comments",
            get(|State(s): State<AuthMockState>| async move {
                Json(s.comments.lock().await.clone())
            })
            .post(|State(s): State<AuthMockState>, Json(v): Json<Value>| async move {
                let body = v["body"].as_str().unwrap_or("").to_string();
                s.posts.lock().await.push(body.clone());
                let id = 20u64;
                let url = "https://github.com/acme/auth/pull/1#issuecomment-20";
                s.comments.lock().await.push(serde_json::json!({
                    "id": id,
                    "html_url": url,
                    "body": body,
                    "user": { "login": "sumex-bot", "type": "User" }
                }));
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": id, "html_url": url })),
                )
            }),
        )
        .route(
            "/repos/acme/auth/issues/comments/{id}",
            patch(
                |State(s): State<AuthMockState>,
                 axum::extract::Path(id): axum::extract::Path<u64>,
                 Json(v): Json<Value>| async move {
                    s.patches.lock().await.push(id);
                    if id == 10 {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "message": "cannot edit mallory" })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://github.com/acme/auth/pull/1#issuecomment-{id}"),
                            "body": v["body"]
                        })),
                    )
                },
            ),
        )
        .with_state(st1.clone());

    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = l1.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l1, app1).await;
    });

    let poller1 = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/auth".into()],
            token: Some("pat_auth".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr1}"),
            git_clone_base_url: "http://127.0.0.1:0".into(),
            mirrors_dir: dir.path().join("m1"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    );

    let url1 = poller1
        .upsert_pr_evidence_comment("acme/auth", 1, "<!-- sumex-ci-evidence -->\nrun1")
        .await
        .unwrap();
    assert_eq!(
        url1.as_deref(),
        Some("https://github.com/acme/auth/pull/1#issuecomment-20")
    );
    assert!(
        st1.patches.lock().await.is_empty(),
        "must NOT attempt PATCH on mallory's comment"
    );
    assert_eq!(st1.posts.lock().await.len(), 1);

    // Second upsert finds sumex-bot's comment 20 and PATCHes it
    let url2 = poller1
        .upsert_pr_evidence_comment("acme/auth", 1, "<!-- sumex-ci-evidence -->\nrun2")
        .await
        .unwrap();
    assert_eq!(
        url2.as_deref(),
        Some("https://github.com/acme/auth/pull/1#issuecomment-20")
    );
    assert_eq!(*st1.patches.lock().await, vec![20]);

    // Part 2: GitHub App `/app` identity matches `slug[bot]` & skips human user, plus 403 fallback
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

    let patches2: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(vec![]));
    let patches2_r = patches2.clone();
    let app2 = Router::new()
        .route(
            "/app",
            get(|| async { Json(serde_json::json!({ "id": 777, "slug": "sumex-app" })) }),
        )
        .route(
            "/repos/acme/appauth/issues/{pr}/comments",
            get(|| async {
                Json(serde_json::json!([
                    {
                        "id": 1,
                        "body": "<!-- sumex-ci-evidence -->\nspoof",
                        "user": { "login": "random-human", "type": "User" }
                    },
                    {
                        "id": 2,
                        "body": "<!-- sumex-ci-evidence -->\nreal bot comment",
                        "user": { "login": "sumex-app[bot]", "type": "Bot" }
                    }
                ]))
            }),
        )
        .route(
            "/repos/acme/appauth/issues/comments/{id}",
            patch(
                move |axum::extract::Path(id): axum::extract::Path<u64>| {
                    let p = patches2_r.clone();
                    async move {
                        p.lock().await.push(id);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": format!("https://github.com/acme/appauth/pull/2#issuecomment-{id}")
                            })),
                        )
                    }
                },
            ),
        );
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = l2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l2, app2).await;
    });

    let poller2 = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/appauth".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "777".into(),
                private_key_pem: key_out.stdout,
                installation_id: Some(888),
            }),
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr2}"),
            git_clone_base_url: "http://127.0.0.1:0".into(),
            mirrors_dir: dir.path().join("m2"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    );
    let app_url = poller2
        .upsert_pr_evidence_comment("acme/appauth", 2, "<!-- sumex-ci-evidence -->\nupdated")
        .await
        .unwrap();
    assert_eq!(
        app_url.as_deref(),
        Some("https://github.com/acme/appauth/pull/2#issuecomment-2")
    );
    assert_eq!(*patches2.lock().await, vec![2]);

    // Part 3: 403 PATCH fallback to POST when comment belongs to authenticated PAT user
    let posts3: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
    let posts3_r = posts3.clone();
    let app3 = Router::new()
        .route(
            "/user",
            get(|| async { Json(serde_json::json!({ "login": "sumex-bot" })) }),
        )
        .route(
            "/repos/acme/fb403/issues/{pr}/comments",
            get(|| async {
                Json(serde_json::json!([{
                    "id": 99,
                    "body": "<!-- sumex-ci-evidence -->\nlegacy",
                    "user": { "login": "sumex-bot" }
                }]))
            })
            .post(move |Json(v): Json<Value>| {
                let p = posts3_r.clone();
                async move {
                    p.lock()
                        .await
                        .push(v["body"].as_str().unwrap_or("").to_string());
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": 100,
                            "html_url": "https://github.com/acme/fb403/pull/3#issuecomment-100"
                        })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/fb403/issues/comments/{id}",
            patch(|| async {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "message": "forbidden" })),
                )
            }),
        );
    let l3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = l3.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l3, app3).await;
    });
    let poller3 = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/fb403".into()],
            token: Some("pat_fb".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr3}"),
            git_clone_base_url: "http://127.0.0.1:0".into(),
            mirrors_dir: dir.path().join("m3"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    );
    let fb_url = poller3
        .upsert_pr_evidence_comment("acme/fb403", 3, "<!-- sumex-ci-evidence -->\nrecovered")
        .await
        .unwrap();
    assert_eq!(
        fb_url.as_deref(),
        Some("https://github.com/acme/fb403/pull/3#issuecomment-100")
    );
    assert_eq!(posts3.lock().await.len(), 1);
}

#[test]
fn issue_200_build_step_check_output_redacts_command_preview_and_name() {
    let custom_val = format!("custom_cmd_{}", "q".repeat(24));
    let built_in_val = format!("{}_{}", "ghp", "r".repeat(36));
    let spec: sumex_core::StepSpec = serde_json::from_value(serde_json::json!({
        "id": "deploy",
        "name": format!("Deploy {custom_val}"),
        "command": [
            "curl",
            format!("--header={custom_val}"),
            format!("--alt={built_in_val}")
        ]
    }))
    .unwrap();
    let summary = crate::engine::pb::StepSummary {
        step_id: "deploy".into(),
        state: crate::engine::pb::RunState::Passed as i32,
        exit_code: 0,
        duration_ms: 12,
        ..Default::default()
    };

    // Default wrapper scrubs built-in token patterns.
    let default_out = build_step_check_output(&summary, Some(&spec), None, "ok");
    let default_summary = default_out["summary"].as_str().unwrap();
    assert!(!default_summary.contains(&built_in_val));
    assert!(default_summary.contains("[REDACTED_BY_SUMEX]"));

    // Redactor wrapper scrubs custom vault secrets across summary and name.
    let mut vault = SecretVault::new();
    vault.insert("DEPLOY_HDR", &custom_val);
    let redacted_out =
        build_step_check_output_with_redactor(&summary, Some(&spec), None, "ok", &|s| {
            vault.redact_str(s)
        });
    let redacted_summary = redacted_out["summary"].as_str().unwrap();
    assert!(!redacted_summary.contains(&custom_val));
    assert!(!redacted_summary.contains(&built_in_val));
    assert!(redacted_summary.contains("[REDACTED_BY_SUMEX]"));
}

#[tokio::test]
async fn issue_204_poller_pr_failure_backoff_token_singleflight_401_and_write_gating() {
    use axum::Router;
    use axum::response::Response;
    use axum::routing::{get, patch, post};
    use std::sync::atomic::{AtomicUsize, Ordering};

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
    let pem_bytes = key_out.stdout;

    let token_calls = Arc::new(AtomicUsize::new(0));
    let branch_calls = Arc::new(AtomicUsize::new(0));
    let write_calls = Arc::new(AtomicUsize::new(0));
    let status_calls = Arc::new(AtomicUsize::new(0));

    let tc = token_calls.clone();
    let bc = branch_calls.clone();
    let wc = write_calls.clone();
    let wc2 = write_calls.clone();
    let wc3 = write_calls.clone();
    let sc = status_calls.clone();

    let missing_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let app = Router::new()
        .route(
            "/app/installations/77/access_tokens",
            post(move || {
                let c = tc.clone();
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({
                            "token": format!("inst_ephemeral_{n}"),
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/demo/pulls",
            get(move || async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("etag", "\"pr-fail-e1\"")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        serde_json::json!([{
                            "number": 9,
                            "title": "Broken PR",
                            "head": {
                                "sha": missing_sha,
                                "ref": "feat/broken",
                                "repo": { "full_name": "acme/demo" }
                            },
                            "user": { "login": "fike" }
                        }])
                        .to_string(),
                    ))
                    .unwrap()
            }),
        )
        .route(
            "/repos/acme/demo",
            get(|| async { axum::Json(serde_json::json!({ "default_branch": "main" })) }),
        )
        .route(
            "/repos/acme/demo/branches/main",
            get(move || {
                let c = bc.clone();
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(serde_json::json!({ "message": "bad credentials" })),
                        )
                    } else {
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "name": "main",
                                "commit": { "sha": missing_sha }
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/repos/acme/demo/statuses/{sha}",
            post(move || {
                let s = sc.clone();
                let w = wc.clone();
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    w.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": 1 })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/demo/check-runs",
            post(move || {
                let w = wc2.clone();
                async move {
                    w.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "id": 1 })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/demo/check-runs/{id}",
            patch(move || {
                let w = wc3.clone();
                async move {
                    w.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, axum::Json(serde_json::json!({ "id": 1 })))
                }
            }),
        )
        .route(
            "/repos/acme/demo/issues/{pr}/comments",
            get(|| async { axum::Json(serde_json::json!([])) }).post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({ "id": 1, "html_url": "http://x" })),
                )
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
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let poller = Arc::new(GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/demo".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "42".into(),
                private_key_pem: pem_bytes,
                installation_id: Some(77),
            }),
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: dir.path().join("empty").to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    ));

    // 1. Concurrent resolve_auth_token calls coalesce via singleflight to 1 HTTP call.
    let (t1, t2) = tokio::join!(
        poller.resolve_auth_token("acme/demo"),
        poller.resolve_auth_token("acme/demo")
    );
    let t1 = t1.unwrap().unwrap();
    let t2 = t2.unwrap().unwrap();
    assert_eq!(t1, t2);
    assert_eq!(token_calls.load(Ordering::SeqCst), 1);

    // 2. 401 on /branches/main invalidates cached token and retries once with a fresh token.
    poller
        .default_branches
        .write()
        .await
        .insert("acme/demo".into(), ("main".into(), unix_now_ms()));
    let auth_before = poller.resolve_auth_token("acme/demo").await.unwrap();
    poller
        .poll_default_branch("acme/demo", auth_before.as_deref())
        .await
        .unwrap();
    assert_eq!(branch_calls.load(Ordering::SeqCst), 2);
    assert_eq!(token_calls.load(Ordering::SeqCst), 2);

    // 3. pr_failures backoff skips during cooldown without caching pulls ETag, retries after expiry,
    //    and caches pulls ETag once MAX_PR_FAILURE_ATTEMPTS (3) is reached.
    let status_before_prs = status_calls.load(Ordering::SeqCst);
    let fail_key = ("acme/demo".to_string(), 9u64, missing_sha.to_string());
    let tok_now = poller.resolve_auth_token("acme/demo").await.unwrap();
    poller
        .poll_open_prs("acme/demo", tok_now.as_deref())
        .await
        .unwrap();
    let status_after_first = status_calls.load(Ordering::SeqCst);
    assert_eq!(status_after_first, status_before_prs + 2);
    assert!(!poller.etags.read().await.contains_key("pulls:acme/demo"));
    assert_eq!(
        poller
            .pr_failures
            .read()
            .await
            .get(&fail_key)
            .map(|b| b.attempts),
        Some(1)
    );

    // Poll 2 during cooldown: must skip PR processing AND keep pulls ETag uncached.
    poller
        .poll_open_prs("acme/demo", tok_now.as_deref())
        .await
        .unwrap();
    assert_eq!(status_calls.load(Ordering::SeqCst), status_after_first);
    assert!(!poller.etags.read().await.contains_key("pulls:acme/demo"));

    // Expire cooldown -> Poll 3 retries PR processing.
    poller
        .pr_failures
        .write()
        .await
        .get_mut(&fail_key)
        .unwrap()
        .next_retry_ms = 0;
    poller
        .poll_open_prs("acme/demo", tok_now.as_deref())
        .await
        .unwrap();
    let status_after_retry = status_calls.load(Ordering::SeqCst);
    assert_eq!(status_after_retry, status_before_prs + 4);
    assert_eq!(
        poller
            .pr_failures
            .read()
            .await
            .get(&fail_key)
            .map(|b| b.attempts),
        Some(2)
    );

    // At MAX_PR_FAILURE_ATTEMPTS -> skips and caches pulls ETag.
    poller
        .pr_failures
        .write()
        .await
        .get_mut(&fail_key)
        .unwrap()
        .attempts = MAX_PR_FAILURE_ATTEMPTS;
    poller
        .poll_open_prs("acme/demo", tok_now.as_deref())
        .await
        .unwrap();
    assert_eq!(status_calls.load(Ordering::SeqCst), status_after_retry);
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get("pulls:acme/demo")
            .map(String::as_str),
        Some("\"pr-fail-e1\"")
    );

    // 4. Write API backoff gating: 0 HTTP calls while rate_limit_until_ms is in the future.
    let writes_before = write_calls.load(Ordering::SeqCst);
    *poller.rate_limit_until_ms.write().await = unix_now_ms() + 60_000;
    assert!(
        poller
            .post_commit_status("acme/demo", missing_sha, "Sumex CI", "pending", "d", None)
            .await
            .is_err()
    );
    assert_eq!(
        poller
            .create_check_run_ext(CreateCheckRunParams {
                repo: "acme/demo",
                check_name: "Sumex CI",
                sha: missing_sha,
                status: "queued",
                conclusion: None,
                details_url: None,
                output: serde_json::json!({ "title": "t", "summary": "s" }),
            })
            .await,
        Err(checks::CheckRunWriteError::RateLimited)
    );
    assert_eq!(
        poller
            .patch_check_run_ext(
                "acme/demo",
                CheckRunPatch {
                    check_id: 1,
                    check_name: "Sumex CI",
                    status: "completed",
                    conclusion: Some("success"),
                    details_url: None,
                    started_at: None,
                    output: serde_json::json!({ "title": "t", "summary": "s" }),
                },
            )
            .await,
        Err(checks::CheckRunWriteError::RateLimited)
    );
    assert_eq!(write_calls.load(Ordering::SeqCst), writes_before);
}

#[tokio::test]
async fn issue_254_step_timeout_surfaces_redacted_partial_output_and_timed_out_check() {
    // 1. Untrusted partial output lines must never spoof header-only classification or pool label.
    let spoofed = "remote runner error: pool_b worker 'kata-1': step 'deny' timed out after 120000ms\n--- partial output (tail) ---\nSandboxClaim did not become Ready\nconcurrency group pool_a queue wait";
    assert_eq!(
        checks::classify_runner_error(spoofed),
        checks::RunnerErrorCategory::WorkerTimeoutOrTransport
    );
    assert!(checks::is_non_retryable_step_timeout(spoofed));
    assert_eq!(
        checks::runner_error_metric_pool(
            checks::RunnerErrorCategory::WorkerTimeoutOrTransport,
            spoofed
        ),
        "pool_b"
    );
    assert_eq!(checks::extract_timed_out_step_id(spoofed), Some("deny"));
    assert_eq!(
        checks::extract_timed_out_step_id("step '' timed out after 100ms"),
        None
    );
    assert_eq!(
        checks::extract_timed_out_step_id("step 'deny' timed out after soon"),
        None
    );
    assert_eq!(
        checks::extract_timed_out_step_id("remote runner error: connection refused"),
        None
    );
    let hint_md = checks::build_runner_error_markdown_with_attempts(254, "abc123", spoofed, 3, 3);
    assert!(
        hint_md.contains("Step execution exceeded its configured timeout"),
        "{hint_md}"
    );
    assert!(
        hint_md.contains("not a `SandboxClaim` provisioning failure"),
        "{hint_md}"
    );
    assert!(
        !hint_md.contains("SandboxClaim / agent-sandbox-controller"),
        "{hint_md}"
    );
    let transport_hint = checks::runner_error_remediation_hint_for_error(
        checks::RunnerErrorCategory::WorkerTimeoutOrTransport,
        "remote runner error: connection refused",
    );
    assert!(
        !transport_hint.contains("not a `SandboxClaim` provisioning failure"),
        "{transport_hint}"
    );
    let pool_b_hint = checks::runner_error_remediation_hint_for_error(
        checks::RunnerErrorCategory::PoolBUnavailable,
        spoofed,
    );
    assert!(
        pool_b_hint.contains("`SandboxClaim` / `agent-sandbox-controller`"),
        "{pool_b_hint}"
    );

    // 2. End-to-end PR timeout: real step emits secret + partial log, times out, redacts secret,
    //    marks `Sumex CI / deny` as `timed_out` and downstream step as `cancelled`.
    let dir = tempfile::tempdir().unwrap();
    let origin_repo = dir.path().join("acme").join("deny-to.git");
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
    let dyn_secret = format!("ghp_{}", "q".repeat(36));
    run_git(
        dir.path(),
        &["init", "--bare", origin_repo.to_str().unwrap()],
    );
    run_git(&work_repo, &["init", "-b", "main"]);
    run_git(&work_repo, &["config", "user.email", "t@example.com"]);
    run_git(&work_repo, &["config", "user.name", "Test"]);
    run_git(&work_repo, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
    let pipeline = format!(
        r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "ci",
  steps: [
    step("deny", {{
      cache_policy: "disabled",
      command: ["sh", "-c", "printf 'Fetching advisory-db... {dyn_secret}\\n'; sleep 10"],
      resources: {{ vcpus: 1, memory_mb: 256, timeout_ms: 400 }},
    }}),
    step("downstream", {{
      depends_on: ["deny"],
      cache_policy: "disabled",
      command: ["true"],
    }}),
  ],
}});"#
    );
    std::fs::write(work_repo.join(".sumex/pipeline.ts"), pipeline).unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "init"]);
    run_git(
        &work_repo,
        &["remote", "add", "origin", origin_repo.to_str().unwrap()],
    );
    run_git(&work_repo, &["push", "-u", "origin", "main"]);
    let base_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);
    run_git(&work_repo, &["checkout", "-b", "pr-254"]);
    std::fs::write(work_repo.join("x.txt"), "change\n").unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "pr"]);
    run_git(&work_repo, &["push", "origin", "pr-254"]);
    let head_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);

    let created = Arc::new(Mutex::new(Vec::<(u64, Value)>::new()));
    let patches = Arc::new(Mutex::new(Vec::<(u64, Value)>::new()));
    let comments = Arc::new(Mutex::new(Vec::<Value>::new()));
    let origin_url = origin_repo.to_string_lossy().to_string();
    let created_c = created.clone();
    let patches_c = patches.clone();
    let comments_c = comments.clone();
    let head_c = head_sha.clone();
    let base_c = base_sha.clone();
    let app = axum::Router::new()
        .route(
            "/repos/acme/deny-to/pulls",
            get(move || {
                let h = head_c.clone();
                let b = base_c.clone();
                let o = origin_url.clone();
                async move {
                    (
                        [("etag", "\"etag-254\"")],
                        Json(serde_json::json!([{
                            "number": 254,
                            "title": "timeout logs",
                            "state": "open",
                            "head": { "sha": h, "ref": "pr-254", "repo": { "full_name": "acme/deny-to", "clone_url": o } },
                            "base": { "sha": b, "ref": "main", "repo": { "full_name": "acme/deny-to", "clone_url": o } }
                        }])),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/deny-to/issues/254/comments",
            get(|| async { Json(serde_json::json!([])) }).post(
                move |Json(v): Json<Value>| {
                    let c = comments_c.clone();
                    async move {
                        c.lock().await.push(v);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "id": 1, "html_url": "https://example.invalid/c/1" })),
                        )
                    }
                },
            ),
        )
        .route(
            "/repos/acme/deny-to/check-runs",
            post(move |Json(v): Json<Value>| {
                let cr = created_c.clone();
                async move {
                    let mut guard = cr.lock().await;
                    let id = (guard.len() as u64) + 500;
                    guard.push((id, v));
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "id": id, "html_url": format!("https://example.invalid/r/{id}") })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/deny-to/check-runs/{id}",
            patch(
                move |axum::extract::Path(id): axum::extract::Path<u64>,
                      Json(v): Json<Value>| {
                    let p = patches_c.clone();
                    async move {
                        p.lock().await.push((id, v));
                        Json(serde_json::json!({ "id": id }))
                    }
                },
            ),
        )
        .route(
            "/repos/acme/deny-to/statuses/{sha}",
            post(|| async { Json(serde_json::json!({})) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut vault = SecretVault::new();
    vault.insert("DENY_TEST_TOK", &dyn_secret);
    let cas = sumex_core::CasStore::open(dir.path().join("cas"))
        .await
        .unwrap();
    let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(crate::engine::SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        Some(dir.path().to_path_buf()),
        None,
        audit,
        None,
        vault,
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/deny-to".into()],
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
        engine,
    )
    .with_per_step_checks(true)
    .with_max_pr_failure_attempts(3);

    poller.poll_open_prs("acme/deny-to", None).await.unwrap();

    let comments_guard = comments.lock().await;
    assert_eq!(comments_guard.len(), 1);
    let comment_body = comments_guard[0]["body"].as_str().unwrap();
    assert!(
        comment_body.contains("Fetching advisory-db..."),
        "{comment_body}"
    );
    assert!(
        comment_body.contains("[REDACTED_BY_SUMEX]"),
        "{comment_body}"
    );
    assert!(!comment_body.contains(&dyn_secret), "{comment_body}");
    assert!(
        comment_body.contains("Step execution exceeded its configured timeout"),
        "{comment_body}"
    );
    assert!(
        !comment_body.contains("SandboxClaim / agent-sandbox-controller"),
        "{comment_body}"
    );

    let patches_guard = patches.lock().await;
    let deny_check = patches_guard
        .iter()
        .rfind(|(_, v)| v["name"] == "Sumex CI / deny" && v["status"] == "completed")
        .map(|(_, v)| v)
        .expect("missing completed Sumex CI / deny check");
    assert_eq!(deny_check["conclusion"], "timed_out");
    let deny_text = deny_check["output"]["text"].as_str().unwrap();
    assert!(deny_text.contains("Fetching advisory-db..."), "{deny_text}");
    assert!(deny_text.contains("[REDACTED_BY_SUMEX]"), "{deny_text}");
    assert!(!deny_text.contains(&dyn_secret), "{deny_text}");

    let down_check = patches_guard
        .iter()
        .rfind(|(_, v)| v["name"] == "Sumex CI / downstream" && v["status"] == "completed")
        .map(|(_, v)| v)
        .expect("missing completed Sumex CI / downstream check");
    assert_eq!(down_check["conclusion"], "cancelled");

    srv.abort();
}

#[tokio::test]
async fn wave_a2_redaction_and_markdown_sanitization_hardening() {
    let dyn_secret = format!("ghp_{}", "q".repeat(36));
    let mut vault = SecretVault::new();
    vault.insert("GH_OUT", &dyn_secret);

    // 1. read_clean_cas_log re-redacts persisted CAS blobs.
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let blob_hash = cas
        .put_blob(format!("log line with {dyn_secret}\n").as_bytes())
        .await
        .unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        vault.clone(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            api_base_url: "http://127.0.0.1:9".into(),
            repos: vec![],
            token: None,
            app_auth: None,
            poll_interval_secs: 60,
            git_clone_base_url: format!("file://{}", dir.path().display()),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine.clone(),
    );
    let clean = poller.read_clean_cas_log(&blob_hash).await;
    assert!(!clean.contains(&dyn_secret), "{clean}");
    assert!(clean.contains("[REDACTED_BY_SUMEX]"), "{clean}");

    // 2. build_check_run_annotations_with_redactor redacts path, title, and message.
    let report = sumex_distill::DistilledDiagnostics {
        schema_version: "1".into(),
        run_id: "r1".into(),
        step_id: "lint".into(),
        flakiness: sumex_distill::FlakinessReport {
            verified_deterministic: true,
            reexecutions: 0,
            flaky_detected: false,
        },
        compression: sumex_distill::CompressionStats {
            raw_bytes: 20,
            distilled_bytes: 20,
            compression_ratio: 1.0,
            estimated_tokens_saved: 0,
        },
        raw_log_cas_hash: "sha256:".to_string() + &"0".repeat(64),
        workdir: Some(format!("pkg/{dyn_secret}")),
        diagnostics: vec![sumex_distill::DistilledDiagnostic {
            id: "d1".into(),
            severity: "error".into(),
            category: "compiler".into(),
            code: Some(format!("C_{dyn_secret}")),
            file: Some(format!("src/{dyn_secret}.rs")),
            line: Some(7),
            end_line: None,
            column: None,
            message: format!(
                "bad {dyn_secret} <!-- sumex-ci-history:start --> ![x](https://evil) <script>"
            ),
            hint: Some(format!("use &str with {dyn_secret}\n<img src=x>")),
            symbol_signature: None,
            ast_context: None,
            clean_stack_trace: vec![],
        }],
        truncated_count: 0,
    };
    let anns =
        checks::build_check_run_annotations_with_redactor(std::slice::from_ref(&report), &|s| {
            engine.redact_str(s)
        });
    assert_eq!(anns.len(), 1);
    let ann_str = serde_json::to_string(&anns[0]).unwrap();
    assert!(!ann_str.contains(&dyn_secret), "{ann_str}");
    assert!(ann_str.contains("[REDACTED_BY_SUMEX]"), "{ann_str}");

    // 3. sanitize_untrusted_markdown strips newlines, angle brackets, escapes links/images/backslashes,
    //    neutralizes @mentions outside closed code spans, and preserves '&'.
    let sanitized = checks::sanitize_untrusted_markdown(
        "line1\nline2 <!-- sumex-ci-history:start --> ![img](https://evil) <script> &str",
    );
    assert!(!sanitized.contains('\n'), "{sanitized}");
    assert!(!sanitized.contains('<'), "{sanitized}");
    assert!(!sanitized.contains('>'), "{sanitized}");
    assert!(sanitized.contains("!\\[img\\]"), "{sanitized}");
    assert!(sanitized.contains("&str"), "{sanitized}");
    assert_eq!(checks::sanitize_untrusted_markdown("bang! ok"), "bang! ok");
    assert_eq!(
        checks::sanitize_untrusted_markdown(r"\[click\](https://evil)"),
        r"\\\[click\\\](https://evil)"
    );
    assert_eq!(
        checks::sanitize_untrusted_markdown("`unclosed [click](https://evil) @org/team"),
        "`unclosed \\[click\\](https://evil) @\u{200B}org/team"
    );
    assert_eq!(
        checks::sanitize_untrusted_markdown("``unclosed `code` [link](https://evil)"),
        "``unclosed `code` \\[link\\](https://evil)"
    );
    assert_eq!(
        checks::sanitize_untrusted_markdown("cc @org/team and (@alice) user@example.com @ @ sp"),
        "cc @\u{200B}org/team and (@\u{200B}alice) user@example.com @ @ sp"
    );
    assert_eq!(
        checks::sanitize_untrusted_markdown("`closed [ok](x) @team <tag>\nline2\rline3`"),
        "`closed [ok](x) @team <tag> line2 line3`"
    );
    assert_eq!(
        checks::sanitize_untrusted_markdown("``double ` [ok](x) @team``"),
        "``double ` [ok](x) @team``"
    );

    // 4. append_diagnostics_markdown / format_diagnostic_bullet neutralize HTML comments, images, and code backticks.
    let mut md = String::new();
    let mut md_report = report.clone();
    md_report.diagnostics[0].code = Some("E001`-->\n<x>".into());
    checks::append_diagnostics_markdown(&mut md, &md_report, "");
    assert!(!md.contains("<!-- sumex-ci-history:start -->"), "{md}");
    assert!(!md.contains("<script>"), "{md}");
    assert!(!md.contains("<img"), "{md}");
    assert!(md.contains("!\\[x\\]"), "{md}");
    assert!(md.contains("&str"), "{md}");
    assert!(!md.contains("[`E001`-->"), "{md}");

    // 5. neutralize_sticky_markers blocks fake history truncation via strip_history_block.
    let injected = "body\n<!-- sumex-ci-history:start -->\nfake\n<!-- sumex-ci-history:end -->";
    let neutralized = sticky_comment::neutralize_sticky_markers(injected);
    assert!(!neutralized.contains("<!-- sumex-ci-"), "{neutralized}");
    assert_eq!(
        sticky_comment::strip_history_block(&neutralized),
        neutralized
    );

    // 6. escape_table_cell / unescape_table_cell escape and round-trip '[' and ']'.
    let raw_cell = "bad [link](https://evil) & ![img](x) | `code` \\ <tag>";
    let escaped = sticky_comment::escape_table_cell(raw_cell);
    assert!(escaped.contains("\\[link\\]"), "{escaped}");
    assert!(escaped.contains("!\\[img\\]"), "{escaped}");
    assert_eq!(sticky_comment::unescape_table_cell(&escaped), raw_cell);
    assert_eq!(sticky_comment::unescape_table_cell(r"\a"), r"\a");
}

#[tokio::test]
async fn wave_b1_ops_c1_classified_retries_401_refresh_reconciliation_and_seen_shas() {
    use axum::routing::{get, patch, post};
    use axum::{Json, Router, extract::State};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::Mutex;

    // 1. Pure helpers truth tables.
    let empty_hdr = reqwest::header::HeaderMap::new();
    let mut rl_hdr = reqwest::header::HeaderMap::new();
    rl_hdr.insert("x-ratelimit-remaining", "0".parse().unwrap());
    assert_eq!(
        checks::classify_check_run_http_error(reqwest::StatusCode::NOT_FOUND, &empty_hdr, "", ""),
        checks::CheckRunWriteError::NotFound
    );
    assert_eq!(
        checks::classify_check_run_http_error(
            reqwest::StatusCode::UNAUTHORIZED,
            &empty_hdr,
            "",
            ""
        ),
        checks::CheckRunWriteError::Unauthorized
    );
    assert_eq!(
        checks::classify_check_run_http_error(reqwest::StatusCode::FORBIDDEN, &rl_hdr, "", ""),
        checks::CheckRunWriteError::RateLimited
    );
    assert_eq!(
        checks::classify_check_run_http_error(
            reqwest::StatusCode::FORBIDDEN,
            &empty_hdr,
            "forbidden",
            "forbidden"
        ),
        checks::CheckRunWriteError::PermissionDenied
    );
    assert!(matches!(
        checks::classify_check_run_http_error(
            reqwest::StatusCode::BAD_GATEWAY,
            &empty_hdr,
            "bad gw",
            "bad gw"
        ),
        checks::CheckRunWriteError::Transient(_)
    ));
    assert!(matches!(
        checks::classify_check_run_http_error(
            reqwest::StatusCode::REQUEST_TIMEOUT,
            &empty_hdr,
            "timeout",
            "timeout"
        ),
        checks::CheckRunWriteError::Transient(_)
    ));
    assert!(matches!(
        checks::classify_check_run_http_error(
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            &empty_hdr,
            "invalid",
            "invalid"
        ),
        checks::CheckRunWriteError::ClientError(_)
    ));
    assert!(checks::should_retry_check_run_write(
        &checks::CheckRunWriteError::Transient("x".into())
    ));
    assert!(!checks::should_retry_check_run_write(
        &checks::CheckRunWriteError::NotFound
    ));
    assert!(!checks::should_retry_check_run_write(
        &checks::CheckRunWriteError::RateLimited
    ));
    assert_eq!(checks::check_run_retry_delay_ms(250, 1), 250);
    assert_eq!(checks::check_run_retry_delay_ms(250, 2), 500);
    assert_eq!(checks::check_run_retry_delay_ms(250, 3), 1000);
    assert_eq!(checks::check_run_retry_delay_ms(1000, 5), 2000);
    assert!(
        checks::check_terminal_delivery_status(
            true,
            true,
            &Err(anyhow::anyhow!("boom")),
            &Err(anyhow::anyhow!("boom")),
            &["lint".into()],
        )
        .is_ok()
    );
    assert!(
        checks::check_terminal_delivery_status(
            false,
            true,
            &Err(anyhow::anyhow!("patch failed")),
            &Ok(()),
            &[],
        )
        .is_err()
    );
    assert!(
        checks::check_terminal_delivery_status(false, true, &Ok(None), &Ok(()), &["lint".into()],)
            .is_err()
    );
    assert!(
        checks::check_terminal_delivery_status(
            false,
            false,
            &Ok(None),
            &Err(anyhow::anyhow!("status failed")),
            &[],
        )
        .is_err()
    );
    assert!(checks::check_terminal_delivery_status(false, true, &Ok(None), &Ok(()), &[]).is_ok());

    // 2. Generate ephemeral RSA key for 401 refresh testing.
    let key_out = std::process::Command::new("openssl")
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

    #[derive(Clone)]
    struct RetryMock {
        token_seq: Arc<AtomicU32>,
        patch_attempts: Arc<AtomicU32>,
        status_attempts: Arc<AtomicU32>,
        post_checks: Arc<Mutex<Vec<serde_json::Value>>>,
        patched_checks: Arc<Mutex<Vec<(u64, serde_json::Value)>>>,
        sha: String,
        persist_500_for_700: Arc<std::sync::atomic::AtomicBool>,
    }

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_bare = repos_root.join("acme/retry.git");
    let work_repo = dir.path().join("work");
    std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();
    let pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "retry-test",
  steps: [step("ok", { command: ["true"], cache_policy: "disabled" })]
});"#;
    std::fs::write(work_repo.join(".sumex/pipeline.ts"), pipe).unwrap();
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "."],
        vec!["commit", "-m", "init"],
    ] {
        assert!(
            hermetic_git()
                .args(&args)
                .current_dir(&work_repo)
                .status()
                .unwrap()
                .success()
        );
    }
    let sha = String::from_utf8(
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
    std::fs::create_dir_all(repo_bare.parent().unwrap()).unwrap();
    assert!(
        hermetic_git()
            .args([
                "clone",
                "--bare",
                work_repo.to_str().unwrap(),
                repo_bare.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );

    let st = RetryMock {
        token_seq: Arc::new(AtomicU32::new(0)),
        patch_attempts: Arc::new(AtomicU32::new(0)),
        status_attempts: Arc::new(AtomicU32::new(0)),
        post_checks: Arc::new(Mutex::new(Vec::new())),
        patched_checks: Arc::new(Mutex::new(Vec::new())),
        sha: sha.clone(),
        persist_500_for_700: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    };

    let app = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            post(|State(s): State<RetryMock>| async move {
                let n = s.token_seq.fetch_add(1, Ordering::SeqCst) + 1;
                let tok = format!("ghs_retry_{n}");
                (
                    axum::http::StatusCode::CREATED,
                    Json(serde_json::json!({
                        "token": tok,
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/retry/pulls",
            get(|State(s): State<RetryMock>| async move {
                Json(serde_json::json!([{
                    "number": 11,
                    "title": "Retry test PR",
                    "head": { "sha": s.sha, "ref": "feat/retry", "repo": { "full_name": "acme/retry" } },
                    "author_association": "OWNER",
                    "user": { "login": "fike" }
                }]))
            }),
        )
        .route(
            "/repos/acme/retry/commits/{sha}/check-runs",
            get(|| async { Json(serde_json::json!({ "check_runs": [] })) }),
        )
        .route(
            "/repos/acme/retry/check-runs",
            post(
                |State(s): State<RetryMock>, Json(v): Json<serde_json::Value>| async move {
                    let name = v["name"].as_str().unwrap_or("");
                    let id = if name == "Sumex CI (Checks API)" {
                        700
                    } else {
                        701
                    };
                    s.post_checks.lock().await.push(v);
                    (
                        axum::http::StatusCode::CREATED,
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://gh.test/acme/retry/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/retry/check-runs/{id}",
            patch(
                |State(s): State<RetryMock>,
                 axum::extract::Path(id): axum::extract::Path<u64>,
                 headers: axum::http::HeaderMap,
                 Json(v): Json<serde_json::Value>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("");
                    if id == 700 {
                        if s.persist_500_for_700.load(Ordering::SeqCst)
                            && v["status"] == "completed"
                        {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": "persistent 500" })),
                            );
                        }
                        s.patched_checks.lock().await.push((id, v));
                        return (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!({
                                "id": id,
                                "html_url": "https://gh.test/acme/retry/runs/700"
                            })),
                        );
                    }
                    if id == 701 && v["status"] == "completed" {
                        let n = s.patch_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                        // Attempt 1: 401 forcing token refresh; Attempts 2..4: 500 exhausting StepFinished retries;
                        // Attempt 5 (post-run reconciliation pass): 200 OK with real PASSED verdict!
                        if n == 1 && auth.ends_with("ghs_retry_1") {
                            return (
                                axum::http::StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({ "message": "bad creds" })),
                            );
                        }
                        if n <= 4 {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": "transient 500" })),
                            );
                        }
                    }
                    s.patched_checks.lock().await.push((id, v));
                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({
                            "id": id,
                            "html_url": format!("https://gh.test/acme/retry/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/retry/statuses/{sha}",
            post(|State(s): State<RetryMock>| async move {
                let n = s.status_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    return (
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "message": "status transient 500" })),
                    );
                }
                (
                    axum::http::StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 1 })),
                )
            }),
        )
        .route(
            "/repos/acme/retry/issues/{pr}/comments",
            get(|| async { Json(Vec::<serde_json::Value>::new()) }).post(|| async {
                (
                    axum::http::StatusCode::CREATED,
                    Json(serde_json::json!({
                        "id": 1,
                        "html_url": "https://gh.test/acme/retry/pull/11#issuecomment-1"
                    })),
                )
            }),
        )
        .with_state(st.clone());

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
            repos: vec!["acme/retry".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "42".into(),
                private_key_pem: pem_bytes,
                installation_id: Some(7),
            }),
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

    // First poll: id 701 gets 401 -> token refresh -> 2x 500 -> reconciled post-run as success (no duplicate POST!).
    // id 700 gets persistent 500 -> must NOT duplicate POST AND must NOT persist (repo, sha) in seen_shas!
    poller.poll_open_prs("acme/retry", None).await.unwrap();
    assert!(
        !poller
            .seen_shas
            .read()
            .await
            .contains(&("acme/retry".into(), sha.clone())),
        "seen_shas must NOT be persisted when terminal Check Run delivery failed"
    );
    assert!(st.token_seq.load(Ordering::SeqCst) >= 2);
    {
        let posts = st.post_checks.lock().await;
        let overall_posts = posts
            .iter()
            .filter(|v| v["name"] == "Sumex CI (Checks API)")
            .count();
        let step_posts = posts
            .iter()
            .filter(|v| v["name"] == "Sumex CI / ok")
            .count();
        assert_eq!(
            overall_posts, 1,
            "must not duplicate overall Check Run POST"
        );
        assert_eq!(step_posts, 1, "must not duplicate step Check Run POST");
    }
    {
        let patches = st.patched_checks.lock().await;
        assert!(
            patches.iter().any(|(id, v)| *id == 701
                && v["status"] == "completed"
                && v["conclusion"] == "success"),
            "post-run reconciliation must report real PASSED conclusion for step ok: {patches:?}"
        );
        assert!(
            !patches
                .iter()
                .any(|(id, v)| *id == 701 && v["conclusion"] == "skipped"),
            "must not overwrite finished step with skipped: {patches:?}"
        );
    }

    // Second poll once 700 recovers: clear backoff, succeed, and persist seen_shas!
    st.persist_500_for_700.store(false, Ordering::SeqCst);
    poller.pr_failures.write().await.clear();
    poller.poll_open_prs("acme/retry", None).await.unwrap();
    assert!(
        poller
            .seen_shas
            .read()
            .await
            .contains(&("acme/retry".into(), sha)),
        "seen_shas must be persisted once terminal Check Run delivery succeeds"
    );
    srv.abort();

    // 3. Transport EOF retries exact MAX_CHECK_RUN_WRITE_ATTEMPTS (3) times.
    let eof_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eof_addr = eof_listener.local_addr().unwrap();
    let eof_accepts = Arc::new(AtomicU32::new(0));
    let ea = eof_accepts.clone();
    let eof_srv = tokio::spawn(async move {
        while let Ok((sock, _)) = eof_listener.accept().await {
            ea.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });
    let eof_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/eof".into()],
            token: Some("pat_eof".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{eof_addr}"),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors_eof"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        poller.engine.clone(),
    )
    .with_check_run_retry_base_ms(1);
    assert!(matches!(
        eof_poller
            .create_check_run_ext(CreateCheckRunParams {
                repo: "acme/eof",
                check_name: "Sumex CI",
                sha: &"b".repeat(40),
                status: "queued",
                conclusion: None,
                details_url: None,
                output: serde_json::json!({ "title": "t", "summary": "s" }),
            })
            .await,
        Err(checks::CheckRunWriteError::Transient(_))
    ));
    assert_eq!(eof_accepts.load(Ordering::SeqCst), 3);
    eof_srv.abort();

    // 4. Retry / 401 refresh exact call-count matrix + idx==0 fallback + dynamic post-run reconciliation.
    let m_calls = Arc::new(AtomicU32::new(0));
    let m_tokens = Arc::new(AtomicU32::new(0));
    let m_status = Arc::new(std::sync::atomic::AtomicU16::new(500));
    let m_dyn_posts = Arc::new(AtomicU32::new(0));
    #[derive(Clone)]
    struct MatrixMock {
        calls: Arc<AtomicU32>,
        tokens: Arc<AtomicU32>,
        status: Arc<std::sync::atomic::AtomicU16>,
        dyn_posts: Arc<AtomicU32>,
    }
    let mst = MatrixMock {
        calls: m_calls.clone(),
        tokens: m_tokens.clone(),
        status: m_status.clone(),
        dyn_posts: m_dyn_posts.clone(),
    };
    let matrix_app = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            post(|State(s): State<MatrixMock>| async move {
                let n = s.tokens.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    axum::http::StatusCode::CREATED,
                    Json(serde_json::json!({
                        "token": format!("ghs_m_{n}"),
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/m/commits/{sha}/check-runs",
            get(|| async { Json(serde_json::json!({ "check_runs": [] })) }),
        )
        .route(
            "/repos/acme/m/check-runs",
            post(
                |State(s): State<MatrixMock>, Json(v): Json<serde_json::Value>| async move {
                    let name = v["name"].as_str().unwrap_or("");
                    if name == "Sumex CI / step1" {
                        return (
                            axum::http::StatusCode::CREATED,
                            Json(serde_json::json!({ "id": 1001, "html_url": "https://gh.test/1001" })),
                        );
                    }
                    if name == "Sumex CI / step2" {
                        if v["status"] == "queued" {
                            return (
                                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                                Json(serde_json::json!({ "message": "skip queued" })),
                            );
                        }
                        let n = s.dyn_posts.fetch_add(1, Ordering::SeqCst) + 1;
                        if n <= 3 {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "message": "transient" })),
                            );
                        }
                        return (
                            axum::http::StatusCode::CREATED,
                            Json(serde_json::json!({ "id": 1002, "html_url": "https://gh.test/1002" })),
                        );
                    }
                    s.calls.fetch_add(1, Ordering::SeqCst);
                    let code = axum::http::StatusCode::from_u16(s.status.load(Ordering::SeqCst))
                        .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
                    (code, Json(serde_json::json!({ "message": "err" })))
                },
            ),
        )
        .route(
            "/repos/acme/m/check-runs/{id}",
            patch(|axum::extract::Path(id): axum::extract::Path<u64>| async move {
                (
                    axum::http::StatusCode::OK,
                    Json(serde_json::json!({ "id": id, "html_url": format!("https://gh.test/{id}") })),
                )
            }),
        )
        .with_state(mst);
    let m_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    let m_srv = tokio::spawn(async move {
        let _ = axum::serve(m_listener, matrix_app).await;
    });

    let key_out2 = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("openssl genpkey");
    assert!(key_out2.status.success());
    let app_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/m".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "42".into(),
                private_key_pem: key_out2.stdout,
                installation_id: Some(9),
            }),
            poll_interval_secs: 60,
            api_base_url: format!("http://{m_addr}"),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors_m_app"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        poller.engine.clone(),
    )
    .with_per_step_checks(true)
    .with_check_run_retry_base_ms(1);
    let pat_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/m".into()],
            token: Some("pat_m".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{m_addr}"),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors_m_pat"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        poller.engine.clone(),
    )
    .with_per_step_checks(true)
    .with_check_run_retry_base_ms(1);
    let c_sha = "c".repeat(40);
    let mk_req = || CreateCheckRunParams {
        repo: "acme/m",
        check_name: "Matrix Check",
        sha: &c_sha,
        status: "queued",
        conclusion: None,
        details_url: None,
        output: serde_json::json!({ "title": "t", "summary": "s" }),
    };

    // 4a. Persistent 500 -> exactly 3 calls.
    m_status.store(500, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    assert!(matches!(
        pat_poller.create_check_run_ext(mk_req()).await,
        Err(checks::CheckRunWriteError::Transient(_))
    ));
    assert_eq!(m_calls.load(Ordering::SeqCst), 3);

    // 4b. 422 on GitHub App -> 1 call, 1 token fetch (no retry, no 401 refresh).
    m_status.store(422, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    m_tokens.store(0, Ordering::SeqCst);
    assert!(matches!(
        app_poller.create_check_run_ext(mk_req()).await,
        Err(checks::CheckRunWriteError::ClientError(_))
    ));
    assert_eq!(m_calls.load(Ordering::SeqCst), 1);
    assert_eq!(m_tokens.load(Ordering::SeqCst), 1);

    // 4c. Persistent 401 on GitHub App -> 2 calls, 2 token fetches (exactly 1 refresh).
    app_poller.invalidate_auth_token("acme/m").await;
    m_status.store(401, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    m_tokens.store(0, Ordering::SeqCst);
    assert_eq!(
        app_poller.create_check_run_ext(mk_req()).await,
        Err(checks::CheckRunWriteError::Unauthorized)
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 2);
    assert_eq!(m_tokens.load(Ordering::SeqCst), 2);

    // 4d. 401 on PAT poller -> 1 call (no refresh retry without app_auth).
    m_status.store(401, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    assert_eq!(
        pat_poller.create_check_run_ext(mk_req()).await,
        Err(checks::CheckRunWriteError::Unauthorized)
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 1);

    // 4e. idx==0 abort on 403 -> exactly 1 POST attempted (neither step2 queued nor post-run dynamic POST).
    let two_step_pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "two",
  steps: [
    step("s1", { cache_policy: "disabled", command: ["true"] }),
    step("s2", { cache_policy: "disabled", command: ["true"] })
  ]
});"#;
    let mk_sub = || crate::engine::PatchSubmission {
        repo_id: "mem".into(),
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
        target_steps: vec![],
        stages: vec![],
        speculative_queue: false,
        preapplied_diff: false,
    };
    m_status.store(403, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    let (_, abort_out) = pat_poller
        .execute_with_live_step_checks(
            "acme/m",
            &"c".repeat(40),
            "Sumex CI",
            dir.path(),
            mk_sub(),
            crate::engine::TrustedExecutionOptions {
                trusted_pipeline_ts: Some(two_step_pipe.into()),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(m_calls.load(Ordering::SeqCst), 1);
    assert!(abort_out.step_urls.is_empty());

    // 4f. Dynamic step reconciliation when step2 queued POST fails (422) and live completed POST fails 3x (500).
    let dyn_pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "dyn",
  steps: [
    step("step1", { cache_policy: "disabled", command: ["true"] }),
    step("step2", { cache_policy: "disabled", command: ["true"] })
  ]
});"#;
    m_dyn_posts.store(0, Ordering::SeqCst);
    let (_, dyn_out) = pat_poller
        .execute_with_live_step_checks(
            "acme/m",
            &"c".repeat(40),
            "Sumex CI",
            dir.path(),
            mk_sub(),
            crate::engine::TrustedExecutionOptions {
                trusted_pipeline_ts: Some(dyn_pipe.into()),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        dyn_out.step_urls.get("step2").map(String::as_str),
        Some("https://gh.test/1002")
    );
    assert_eq!(m_dyn_posts.load(Ordering::SeqCst), 4);
    m_srv.abort();
}

#[tokio::test]
async fn issue_261_recheck_comments_security_etag_disable_and_new_commit_absorption() {
    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/rc");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "rc-rerun",
  steps: [step("ok", { command: ["echo", "rc-ok"], cache_policy: "disabled" })]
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
    struct RcState {
        head_sha: Arc<Mutex<String>>,
        pulls_etag: Arc<Mutex<String>>,
        comments_etag: Arc<Mutex<String>>,
        comments: Arc<Mutex<Vec<Value>>>,
        comment_gets: Arc<Mutex<usize>>,
    }
    let st = RcState {
        head_sha: Arc::new(Mutex::new(sha1.clone())),
        pulls_etag: Arc::new(Mutex::new("\"pr-e1\"".into())),
        comments_etag: Arc::new(Mutex::new("\"cm-e1\"".into())),
        comments: Arc::new(Mutex::new(Vec::new())),
        comment_gets: Arc::new(Mutex::new(0)),
    };

    let app = Router::new()
        .route(
            "/repos/acme/rc/pulls",
            get(|State(s): State<RcState>, headers: HeaderMap| async move {
                let cur = s.pulls_etag.lock().await.clone();
                if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                    == Some(cur.as_str())
                {
                    return StatusCode::NOT_MODIFIED.into_response();
                }
                let sha = s.head_sha.lock().await.clone();
                let mut resp = Json(serde_json::json!([{
                    "number": 9,
                    "title": "RC test",
                    "head": { "sha": sha, "ref": "feat/rc", "repo": { "full_name": "acme/rc" } },
                    "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/rc" } },
                    "user": { "login": "fike" },
                    "author_association": "OWNER"
                }]))
                .into_response();
                resp.headers_mut().insert("etag", cur.parse().unwrap());
                resp
            }),
        )
        .route(
            "/repos/acme/rc/issues/{pr}/comments",
            get(|State(s): State<RcState>, headers: HeaderMap| async move {
                *s.comment_gets.lock().await += 1;
                let cur = s.comments_etag.lock().await.clone();
                if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                    == Some(cur.as_str())
                {
                    return StatusCode::NOT_MODIFIED.into_response();
                }
                let body = s.comments.lock().await.clone();
                let mut resp = Json(body).into_response();
                resp.headers_mut().insert("etag", cur.parse().unwrap());
                resp
            })
            .post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://github.com/acme/rc/pull/9#issuecomment-1" })),
                )
            }),
        )
        .route(
            "/repos/acme/rc/collaborators/{username}/permission",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "permission": "write", "role_name": "write" })),
                )
            }),
        )
        .route(
            "/repos/acme/rc/check-runs",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/rc/statuses/{sha}",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let state_path = dir.path().join("rc_state.json");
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
    let mk_poller = |enabled: bool| {
        GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/rc".into()],
                token: Some("pat_rc".into()),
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
        .with_recheck_comments(enabled)
    };

    let poller = mk_poller(true);
    poller.poll_repo("acme/rc").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);

    // Untrusted commenters, bots, code blocks, and quotes MUST be ignored.
    *st.comments_etag.lock().await = "\"cm-e2\"".into();
    *st.comments.lock().await = vec![
        serde_json::json!({ "id": 10, "body": "/recheck", "author_association": "NONE", "user": { "login": "ext", "type": "User" } }),
        serde_json::json!({ "id": 11, "body": "/recheck", "author_association": "FIRST_TIME_CONTRIBUTOR", "user": { "login": "newbie", "type": "User" } }),
        serde_json::json!({ "id": 12, "body": "/recheck", "author_association": "CONTRIBUTOR", "user": { "login": "contrib", "type": "User" } }),
        serde_json::json!({ "id": 13, "body": "/recheck", "author_association": "OWNER", "user": { "login": "bot[bot]", "type": "Bot" } }),
        serde_json::json!({ "id": 14, "body": "/recheck", "author_association": "OWNER", "user": { "login": "appuser", "type": "User" }, "performed_via_github_app": { "id": 99 } }),
        serde_json::json!({ "id": 15, "body": "```\n/recheck\n```\n> /sumex rerun", "author_association": "OWNER", "user": { "login": "fike", "type": "User" } }),
    ];
    poller.poll_repo("acme/rc").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 0);
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get("pr-comments:acme/rc:9")
            .map(String::as_str),
        Some("\"cm-e2\"")
    );

    // Next poll hits ETag 304 on comments too.
    let hits_before = poller.telemetry.read().await.not_modified_304_hits;
    poller.poll_repo("acme/rc").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    assert!(
        poller.telemetry.read().await.not_modified_304_hits >= hits_before + 2,
        "expected 304 on both pulls and pr-comments"
    );

    // Trusted COLLABORATOR posts /recheck -> triggers re-run.
    *st.comments_etag.lock().await = "\"cm-e3\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 20,
        "body": "/recheck",
        "author_association": "COLLABORATOR",
        "user": { "login": "alice", "type": "User" }
    }));
    poller.poll_repo("acme/rc").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 2);
    assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 1);

    // Restart with persisted state must NOT replay comment 20.
    let restarted = mk_poller(true);
    restarted.poll_repo("acme/rc").await.unwrap();
    assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 0);
    assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 0);

    // Disabling recheck comments skips polling comments completely for already-seen PRs.
    *st.comments_etag.lock().await = "\"cm-e4\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 25,
        "body": "/sumex rerun",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    let disabled = mk_poller(false);
    let gets_before = *st.comment_gets.lock().await;
    disabled.poll_repo("acme/rc").await.unwrap();
    assert_eq!(*st.comment_gets.lock().await, gets_before);
    assert_eq!(disabled.telemetry.read().await.evaluated_prs.len(), 0);

    // Pre-existing /recheck comment (id=25) posted before a new commit is absorbed during upsert_pr_evidence_comment.
    std::fs::write(repo_dir.join("README.md"), "new commit\n").unwrap();
    for args in [vec!["add", "."], vec!["commit", "-q", "-m", "second"]] {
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
    *st.head_sha.lock().await = sha2;
    *st.pulls_etag.lock().await = "\"pr-e2\"".into();
    restarted.poll_repo("acme/rc").await.unwrap();
    assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 1);
    assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 0);
    assert_eq!(
        restarted
            .cursors
            .read()
            .await
            .handled_recheck_comment_id
            .get("acme/rc#9")
            .copied(),
        Some(25)
    );
    // Subsequent poll must NOT trigger a duplicate run from comment 25.
    restarted.poll_repo("acme/rc").await.unwrap();
    assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 1);
    assert_eq!(restarted.telemetry.read().await.manual_reruns_triggered, 0);
    srv.abort();
}

#[tokio::test]
async fn issue_261_mutant_killers_401_rate_limit_etag_truncation_and_request_pr_rerun_isolation() {
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    let tok_calls = Arc::new(AtomicUsize::new(0));
    let suite_calls = Arc::new(AtomicUsize::new(0));
    let tc = tok_calls.clone();
    let sc = suite_calls.clone();
    let cycle_url_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let cus = cycle_url_slot.clone();
    let cus_pulls = cycle_url_slot.clone();

    let app = Router::new()
        .route(
            "/app/installations/88/access_tokens",
            post(move || {
                let tc = tc.clone();
                async move {
                    let n = tc.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({ "token": format!("ghs_{n}_{}", "q".repeat(16)) })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/mk/commits/{sha}/check-suites",
            get(move || {
                let sc = sc.clone();
                async move {
                    let n = sc.fetch_add(1, Ordering::SeqCst);
                    if n == 0 || n == 2 || n == 3 {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(serde_json::json!({
                        "check_suites": [{
                            "id": 1,
                            "status": "completed",
                            "conclusion": "success",
                            "app": { "id": 777 }
                        }]
                    }))
                    .into_response()
                }
            }),
        )
        .route(
            "/repos/acme/mk/issues/1/comments",
            get(move || {
                let cus = cus.clone();
                async move {
                    let base = cus.lock().await.clone();
                    let mut resp = Json(serde_json::json!([])).into_response();
                    let link = format!("<{base}/repos/acme/mk/issues/1/comments>; rel=\"next\"");
                    resp.headers_mut().insert("link", link.parse().unwrap());
                    resp.headers_mut()
                        .insert("etag", "\"cyc-e1\"".parse().unwrap());
                    resp
                }
            }),
        )
        .route(
            "/repos/acme/mk/pulls",
            get(move || {
                let cus_pulls = cus_pulls.clone();
                async move {
                    let base = cus_pulls.lock().await.clone();
                    let mut resp = Json(serde_json::json!([])).into_response();
                    let link = format!("<{base}/repos/acme/mk/pulls>; rel=\"next\"");
                    resp.headers_mut().insert("link", link.parse().unwrap());
                    resp
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    *cycle_url_slot.lock().await = base_url.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("mk_state.json");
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
            repos: vec!["acme/mk".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "777".into(),
                private_key_pem: pem_bytes,
                installation_id: Some(88),
            }),
            poll_interval_secs: 60,
            api_base_url: base_url,
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: Some(state_path.clone()),
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    );

    // 1. advance_handled_recheck_comment_id does NOT persist when comment_id == prev.
    poller
        .advance_handled_recheck_comment_id("acme/mk", 1, 0)
        .await;
    assert!(
        !state_path.exists(),
        "cursor state must not be written when comment_id == prev"
    );
    poller
        .advance_handled_recheck_comment_id("acme/mk", 1, 5)
        .await;
    assert!(state_path.exists());
    std::fs::remove_file(&state_path).unwrap();
    poller
        .advance_handled_recheck_comment_id("acme/mk", 1, 5)
        .await;
    assert!(
        !state_path.exists(),
        "cursor state must not be rewritten when comment_id == prev (5 == 5)"
    );

    // 2. fetch_commit_check_suites retries once on 401 and terminates on persistent 401.
    let tok0 = poller.resolve_auth_token("acme/mk").await.unwrap();
    let first_ok = poller
        .fetch_commit_check_suites("acme/mk", &"a".repeat(40), 777, tok0.as_deref())
        .await
        .unwrap();
    assert_eq!(first_ok.unwrap().len(), 1);
    assert_eq!(tok_calls.load(Ordering::SeqCst), 2);
    let persistent_401 = poller
        .fetch_commit_check_suites("acme/mk", &"b".repeat(40), 777, tok0.as_deref())
        .await;
    assert!(
        persistent_401.is_err(),
        "persistent 401 must bail after 1 retry"
    );
    assert_eq!(suite_calls.load(Ordering::SeqCst), 4);

    // 3. fetch_commit_check_suites short-circuits during active rate-limit backoff.
    *poller.rate_limit_until_ms.write().await = unix_now_ms().saturating_add(60_000);
    let rl = poller
        .fetch_commit_check_suites("acme/mk", &"c".repeat(40), 777, None)
        .await
        .unwrap();
    assert!(rl.is_none());
    assert_eq!(suite_calls.load(Ordering::SeqCst), 4);
    *poller.rate_limit_until_ms.write().await = 0;

    // 4. check_pr_recheck_comment clears ETag when pagination hits cycle/truncation.
    poller
        .etags
        .write()
        .await
        .insert("pr-comments:acme/mk:1".into(), "\"stale\"".into());
    assert!(
        poller
            .check_pr_comment_commands("acme/mk", 1, "head-sha", None)
            .await
            .is_none()
    );
    assert!(
        !poller
            .etags
            .read()
            .await
            .contains_key("pr-comments:acme/mk:1")
    );

    // 5. poll_open_prs does NOT prune pending_admin_reruns when pulls pagination is truncated.
    poller
        .pending_admin_reruns
        .write()
        .await
        .insert(("acme/mk".into(), 777), None);
    poller
        .pending_admin_reruns
        .write()
        .await
        .insert(("other/repo".into(), 99), None);
    poller.poll_open_prs("acme/mk", None).await.unwrap();
    assert!(
        poller
            .pending_admin_reruns
            .read()
            .await
            .contains_key(&("acme/mk".into(), 777)),
        "truncated pulls must not prune pending_admin_reruns"
    );
    assert!(
        poller
            .pending_admin_reruns
            .read()
            .await
            .contains_key(&("other/repo".into(), 99))
    );

    // 6. request_pr_rerun isolates cleared_failures across repo/pr/sha, handles legacy
    // open_prs_cache clearing with shared/distinct SHAs, and bounds pending_admin_reruns.
    let s1 = "1".repeat(40);
    let s2 = "2".repeat(40);
    {
        let mut f = poller.pr_failures.write().await;
        let b = PrFailureBackoff {
            attempts: 3,
            next_retry_ms: u64::MAX,
            ..Default::default()
        };
        f.insert(("acme/mk".into(), 42, s1.clone()), b);
        f.insert(("acme/mk".into(), 42, s2.clone()), b);
        f.insert(("acme/mk".into(), 99, s1.clone()), b);
        f.insert(("other/repo".into(), 42, s1.clone()), b);
    }
    let r_sha = poller
        .request_pr_rerun("acme/mk", 42, Some(&s1))
        .await
        .unwrap();
    assert_eq!(r_sha.cleared_failures, 1);
    {
        let f = poller.pr_failures.read().await;
        assert!(!f.contains_key(&("acme/mk".into(), 42, s1.clone())));
        assert!(f.contains_key(&("acme/mk".into(), 42, s2.clone())));
        assert!(f.contains_key(&("acme/mk".into(), 99, s1.clone())));
        assert!(f.contains_key(&("other/repo".into(), 42, s1.clone())));
    }

    // open_prs_cache lookup with 2 PRs: PR #99 first, PR #42 second; shared SHA blocks removal.
    poller.open_prs_cache.write().await.insert(
        "acme/mk".into(),
        vec![
            GhPullRequest {
                number: 99,
                title: "other".into(),
                head: GhPrHead {
                    sha: s2.clone(),
                    git_ref: "b".into(),
                    repo: None,
                },
                base: None,
                user: None,
                author_association: None,
                updated_at: None,
                labels: vec![],
            },
            GhPullRequest {
                number: 42,
                title: "target".into(),
                head: GhPrHead {
                    sha: s1.clone(),
                    git_ref: "a".into(),
                    repo: None,
                },
                base: None,
                user: None,
                author_association: None,
                updated_at: None,
                labels: vec![],
            },
        ],
    );
    poller.seen_shas.write().await.clear();
    poller.cursors.write().await.seen_pr_keys.clear();
    poller
        .seen_shas
        .write()
        .await
        .insert(("acme/mk".into(), s1.clone()));
    poller.cursors.write().await.seen_pr_keys.insert((
        "acme/mk".into(),
        99,
        s1.clone(),
        "base".into(),
    ));
    let r_shared = poller.request_pr_rerun("acme/mk", 42, None).await.unwrap();
    assert_eq!(r_shared.cleared_seen_keys, 0);
    assert!(
        poller
            .seen_shas
            .read()
            .await
            .contains(&("acme/mk".into(), s1.clone()))
    );

    // Distinct repo/sha in seen_pr_keys must NOT block removal of ("acme/mk", s1).
    poller.cursors.write().await.seen_pr_keys.clear();
    poller.cursors.write().await.seen_pr_keys.insert((
        "other/repo".into(),
        99,
        s1.clone(),
        "base".into(),
    ));
    poller.cursors.write().await.seen_pr_keys.insert((
        "acme/mk".into(),
        99,
        s2.clone(),
        "base".into(),
    ));
    let r_legacy = poller.request_pr_rerun("acme/mk", 42, None).await.unwrap();
    assert_eq!(r_legacy.cleared_seen_keys, 1);
    assert!(
        !poller
            .seen_shas
            .read()
            .await
            .contains(&("acme/mk".into(), s1.clone()))
    );

    // pending_admin_reruns cap: updating existing key does not evict; inserting new key caps size.
    {
        let mut p = poller.pending_admin_reruns.write().await;
        p.clear();
        for i in 1..=MAX_PR_FAILURE_ENTRIES as u64 {
            p.insert(("acme/mk".into(), i), None);
        }
    }
    poller.request_pr_rerun("acme/mk", 1, None).await.unwrap();
    assert_eq!(
        poller.pending_admin_reruns.read().await.len(),
        MAX_PR_FAILURE_ENTRIES
    );
    assert!(
        poller
            .pending_admin_reruns
            .read()
            .await
            .contains_key(&("acme/mk".into(), 2))
    );
    poller
        .request_pr_rerun("acme/mk", 99_999, None)
        .await
        .unwrap();
    assert_eq!(
        poller.pending_admin_reruns.read().await.len(),
        MAX_PR_FAILURE_ENTRIES
    );
    assert!(
        poller
            .pending_admin_reruns
            .read()
            .await
            .contains_key(&("acme/mk".into(), 99_999))
    );
    srv.abort();
}

#[tokio::test]
async fn wave_b4_supersede_watcher_refreshes_401_and_honors_rate_limit() {
    use axum::http::HeaderMap;
    use axum::routing::post;
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    let tok_a = format!("ghs_{}", "a".repeat(32));
    let tok_b = format!("ghs_{}", "b".repeat(32));
    let tok_a_srv = tok_a.clone();
    let tok_b_srv = tok_b.clone();
    let tok_calls = Arc::new(AtomicUsize::new(0));
    let tc = tok_calls.clone();
    let pr7_auths = Arc::new(Mutex::new(Vec::<String>::new()));
    let p7a = pr7_auths.clone();
    let pr8_calls = Arc::new(AtomicUsize::new(0));
    let p8c = pr8_calls.clone();
    let pr9_calls = Arc::new(AtomicUsize::new(0));
    let p9c = pr9_calls.clone();

    let app = Router::new()
        .route(
            "/app/installations",
            get(|| async {
                Json(serde_json::json!([{
                    "id": 101,
                    "account": { "login": "acme" }
                }]))
            }),
        )
        .route(
            "/app/installations/101/access_tokens",
            post(move || {
                let tc = tc.clone();
                let a = tok_a_srv.clone();
                let b = tok_b_srv.clone();
                async move {
                    let n = tc.fetch_add(1, Ordering::SeqCst);
                    let tok = if n == 0 { a } else { b };
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "token": tok,
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/w/pulls/7",
            get(move |headers: HeaderMap| {
                let p7a = p7a.clone();
                let tok_b_chk = tok_b.clone();
                async move {
                    let auth = headers
                        .get(reqwest::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    p7a.lock().await.push(auth.clone());
                    if auth == format!("Bearer {tok_b_chk}") {
                        Json(serde_json::json!({
                            "state": "open",
                            "head": { "sha": "new_sha_2" }
                        }))
                        .into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }
            }),
        )
        .route(
            "/repos/acme/w/pulls/8",
            get(move || {
                let p8c = p8c.clone();
                async move {
                    p8c.fetch_add(1, Ordering::SeqCst);
                    let mut resp = StatusCode::TOO_MANY_REQUESTS.into_response();
                    resp.headers_mut()
                        .insert("retry-after", "10".parse().unwrap());
                    resp
                }
            }),
        )
        .route(
            "/repos/acme/w/pulls/9",
            get(move || {
                let p9c = p9c.clone();
                async move {
                    p9c.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "message": "You have exceeded a secondary rate limit."
                        })),
                    )
                        .into_response()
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
            repos: vec!["acme/w".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "777".into(),
                private_key_pem: pem_bytes,
                installation_id: Some(101),
            }),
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

    // 1. Seed stale token A; watcher hits 401, refreshes to token B, detects new SHA, and cancels.
    let initial_tok = poller.resolve_auth_token("acme/w").await.unwrap();
    assert_eq!(initial_tok.as_deref(), Some(tok_a.as_str()));
    let (tx7, rx7) = tokio::sync::watch::channel(false);
    tokio::time::timeout(
        Duration::from_secs(2),
        poller.watch_pr_supersede(
            "acme/w",
            7,
            "old_sha_1",
            initial_tok.clone(),
            tx7,
            Duration::from_millis(20),
        ),
    )
    .await
    .expect("watcher must refresh token on 401 and detect head change");
    assert!(*rx7.borrow());
    assert_eq!(tok_calls.load(Ordering::SeqCst), 2);
    assert_eq!(pr7_auths.lock().await.len(), 2);

    // 2. 429 Retry-After activates backoff and suppresses subsequent watcher ticks.
    let (tx8, _rx8) = tokio::sync::watch::channel(false);
    let _ = tokio::time::timeout(
        Duration::from_millis(130),
        poller.watch_pr_supersede("acme/w", 8, "sha_8", None, tx8, Duration::from_millis(20)),
    )
    .await;
    assert!(poller.rate_limit_remaining_ms().await > 0);
    assert_eq!(pr8_calls.load(Ordering::SeqCst), 1);

    // 3. 403 secondary rate limit body activates backoff and suppresses subsequent watcher ticks.
    *poller.rate_limit_until_ms.write().await = 0;
    let (tx9, _rx9) = tokio::sync::watch::channel(false);
    let _ = tokio::time::timeout(
        Duration::from_millis(130),
        poller.watch_pr_supersede("acme/w", 9, "sha_9", None, tx9, Duration::from_millis(20)),
    )
    .await;
    assert!(poller.rate_limit_remaining_ms().await > 0);
    assert_eq!(pr9_calls.load(Ordering::SeqCst), 1);

    srv.abort();
}

#[tokio::test]
async fn s1_process_branch_push_sets_authoritative_trunk_push_for_seed_hydration() {
    #[derive(Default)]
    struct HydrationSpyRunner {
        seen: std::sync::Mutex<Vec<bool>>,
        seen_repos: std::sync::Mutex<Vec<String>>,
    }
    #[async_trait::async_trait]
    impl sumex_runner::SandboxRunner for HydrationSpyRunner {
        fn backend_name(&self) -> &'static str {
            "hydration_spy"
        }
        async fn execute_step(
            &self,
            _workspace_root: &Path,
            _step: &sumex_core::StepSpec,
        ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
        {
            unreachable!("execute_step_with_context must be called")
        }
        async fn execute_step_with_context(
            &self,
            _workspace_root: &Path,
            _step: &sumex_core::StepSpec,
            ctx: &sumex_runner::StepDispatchContext,
        ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
        {
            self.seen
                .lock()
                .unwrap()
                .push(ctx.hydrate_cargo_target_seed);
            self.seen_repos.lock().unwrap().push(ctx.repo_id.clone());
            Ok(sumex_runner::StepExecutionOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "hydration_spy".into(),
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
    let mirrors_dir = dir.path().join("mirrors");
    let repo_dir = repos_root.join("acme/trunk");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "trunk-hydrate",
  steps: [step("build", { stage: "post_merge", cache_policy: "disabled", command: ["echo", "ok"] })]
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
    let sha = git(&["rev-parse", "HEAD"]);

    let spy = Arc::new(HydrationSpyRunner::default());
    let cas = CasStore::open(dir.path().join("data")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        spy.clone(),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/trunk".into()],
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
    poller
        .process_branch_push("acme/trunk", "main", &sha, None)
        .await
        .unwrap();
    assert_eq!(*spy.seen.lock().unwrap(), vec![true]);
    assert_eq!(*spy.seen_repos.lock().unwrap(), vec!["acme/trunk"]);
}

#[tokio::test]
async fn pr_r1_policy_check_patch_reuse_and_401_refresh_on_branch_and_checks() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let key_out = std::process::Command::new("openssl")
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

    let tok_a = format!("ghs_{}", "a".repeat(32));
    let tok_b = format!("ghs_{}", "b".repeat(32));
    let tok_a_srv = tok_a.clone();
    let tok_b_srv = tok_b.clone();
    let tok_calls = Arc::new(AtomicUsize::new(0));
    let tc = tok_calls.clone();
    let patch_calls = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
    let post_calls = Arc::new(AtomicUsize::new(0));
    let unauth_hits = Arc::new(AtomicUsize::new(0));
    let ok_list_hits = Arc::new(AtomicUsize::new(0));
    let (pc_patch, pc_post, tb_repo, tb_list, uh_srv, ol_srv) = (
        patch_calls.clone(),
        post_calls.clone(),
        tok_b.clone(),
        tok_b.clone(),
        unauth_hits.clone(),
        ok_list_hits.clone(),
    );
    let app = Router::new()
        .route(
            "/app/installations/101/access_tokens",
            post(move || {
                let tc = tc.clone();
                let a = tok_a_srv.clone();
                let b = tok_b_srv.clone();
                async move {
                    let tok = if tc.fetch_add(1, Ordering::SeqCst) == 0 {
                        a
                    } else {
                        b
                    };
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "token": tok,
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/r",
            get(move |headers: axum::http::HeaderMap| {
                let tb = tb_repo.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth == format!("Bearer {tb}") {
                        Json(serde_json::json!({ "default_branch": "trunk" })).into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }
            }),
        )
        .route(
            "/repos/acme/r/commits/{sha}/check-runs",
            get(move |headers: axum::http::HeaderMap| {
                let tb = tb_list.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth == format!("Bearer {tb}") {
                        Json(serde_json::json!({
                            "check_runs": [{
                                "id": 4242,
                                "name": "Sumex Policy",
                                "status": "in_progress",
                                "app": { "id": 777 }
                            }]
                        }))
                        .into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }
            }),
        )
        .route(
            "/repos/acme/r/check-runs/{id}",
            axum::routing::patch(
                move |axum::extract::Path(id): axum::extract::Path<String>,
                      Json(body): Json<serde_json::Value>| {
                    let pc = pc_patch.clone();
                    async move {
                        pc.lock().await.push((id, body));
                        Json(serde_json::json!({ "id": 4242 })).into_response()
                    }
                },
            ),
        )
        .route(
            "/repos/acme/r/check-runs",
            post(move || {
                let pc = pc_post.clone();
                async move {
                    pc.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::CREATED, Json(serde_json::json!({ "id": 9999 })))
                }
            }),
        )
        .route(
            "/repos/acme/unauth/commits/{sha}/check-runs",
            get(move || {
                let uh = uh_srv.clone();
                async move {
                    uh.fetch_add(1, Ordering::SeqCst);
                    StatusCode::UNAUTHORIZED.into_response()
                }
            }),
        )
        .route(
            "/repos/acme/ok/commits/{sha}/check-runs",
            get(move || {
                let ol = ol_srv.clone();
                async move {
                    ol.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({ "check_runs": [] })).into_response()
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
            repos: vec!["acme/r".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "777".into(),
                private_key_pem: pem_bytes,
                installation_id: Some(101),
            }),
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

    let stale = poller.resolve_auth_token("acme/r").await.unwrap();
    assert_eq!(stale.as_deref(), Some(tok_a.as_str()));
    assert_eq!(
        poller
            .resolve_default_branch("acme/r", stale.as_deref())
            .await
            .unwrap(),
        "trunk"
    );

    let res = crate::engine::RunResult {
        run_id: "r-pol".into(),
        repo_id: "acme/r".into(),
        base_commit: "abc".into(),
        virtual_tree_hash: "v".into(),
        state: "PASSED".into(),
        patch_to_feedback_ms: 10,
        policy: sumex_policy::PolicyEvaluation {
            decision: sumex_policy::PolicyDecision::AutoMerge,
            risk_level: sumex_policy::RiskLevel::Low,
            blast_radius_score: 0.1,
            violations: vec![],
            blast_radius_contributors: vec![],
        },
        steps: vec![],
        diagnostics: vec![],
        eval_verdicts: vec![],
        provenance_cas_hash: String::new(),
        provenance_bundle_cas_hash: None,
    };
    poller
        .report_policy_check("acme/r", "abc123", &res, None)
        .await;
    assert_eq!(post_calls.load(Ordering::SeqCst), 0);
    let patches = patch_calls.lock().await;
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0].0, "4242");
    assert_eq!(patches[0].1["conclusion"], "success");

    let unauth_map = poller
        .list_in_flight_check_runs("acme/unauth", "sha401")
        .await;
    assert!(unauth_map.is_empty());
    assert_eq!(
        unauth_hits.load(Ordering::SeqCst),
        2,
        "persistent 401 must stop after exactly 1 refresh retry"
    );
    assert!(
        poller
            .list_in_flight_check_runs("acme/ok", "sha200")
            .await
            .is_empty()
    );
    assert_eq!(
        ok_list_hits.load(Ordering::SeqCst),
        1,
        "200 OK check-runs listing must not trigger 401 retry"
    );
    srv.abort();
}

#[tokio::test]
async fn issue_304_terminal_check_run_retries_5_and_sticky_comment_retries_and_401_refresh() {
    use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};

    let check_patch_calls = Arc::new(AtomicU32::new(0));
    let check_post_calls = Arc::new(AtomicU32::new(0));
    let comment_patch_calls = Arc::new(AtomicU32::new(0));
    let comment_post_calls = Arc::new(AtomicU32::new(0));
    let token_calls = Arc::new(AtomicU32::new(0));
    let patch_status = Arc::new(AtomicU16::new(500));

    let cpc = check_patch_calls.clone();
    let cpo = check_post_calls.clone();
    let cmpc = comment_patch_calls.clone();
    let cmpo = comment_post_calls.clone();
    let tc = token_calls.clone();
    let ps = patch_status.clone();
    let app = Router::new()
        .route(
            "/user",
            get(|| async { axum::Json(serde_json::json!({ "login": "sumex-bot[bot]" })) }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(move || {
                let tc = tc.clone();
                async move {
                    let n = tc.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({
                            "token": format!("tok_inst_{n}"),
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/ret/check-runs/{id}",
            axum::routing::patch(move || {
                let cpc = cpc.clone();
                async move {
                    cpc.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(serde_json::json!({ "message": "err" })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/ret/check-runs",
            post(move || {
                let cpo = cpo.clone();
                async move {
                    cpo.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(serde_json::json!({ "message": "err" })),
                    )
                }
            }),
        )
        .route(
            "/repos/acme/ret/issues/{pr}/comments",
            get(|| async {
                axum::Json(serde_json::json!([{
                    "id": 55,
                    "body": "<!-- sumex-ci-evidence -->\nold",
                    "performed_via_github_app": { "id": 42, "slug": "sumex-bot" },
                    "user": { "login": "sumex-bot[bot]", "type": "Bot" }
                }]))
            })
            .post(move || {
                let cmpo = cmpo.clone();
                async move {
                    let n = cmpo.fetch_add(1, Ordering::SeqCst) + 1;
                    if n < 2 {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(serde_json::json!({ "message": "tmp" })),
                        )
                    } else {
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({ "html_url": "http://x/c/new" })),
                        )
                    }
                }
            }),
        )
        .route(
            "/repos/acme/ret/issues/comments/55",
            axum::routing::patch(move || {
                let cmpc = cmpc.clone();
                let ps = ps.clone();
                async move {
                    let n = cmpc.fetch_add(1, Ordering::SeqCst) + 1;
                    let code = ps.load(Ordering::SeqCst);
                    if code == 401 && n == 1 {
                        return (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(serde_json::json!({ "message": "expired" })),
                        )
                            .into_response();
                    }
                    if code == 500 && n <= 2 {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(serde_json::json!({ "message": "flaky" })),
                        )
                            .into_response();
                    }
                    if code == 503 {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(serde_json::json!({ "message": "always down" })),
                        )
                            .into_response();
                    }
                    if code == 404 {
                        return (
                            StatusCode::NOT_FOUND,
                            axum::Json(serde_json::json!({ "message": "gone" })),
                        )
                            .into_response();
                    }
                    if code == 422 {
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            axum::Json(serde_json::json!({ "message": "invalid" })),
                        )
                            .into_response();
                    }
                    if code == 429 {
                        let mut resp = (
                            StatusCode::NOT_FOUND,
                            axum::Json(serde_json::json!({ "message": "gone" })),
                        )
                            .into_response();
                        resp.headers_mut()
                            .insert("x-ratelimit-remaining", "0".parse().unwrap());
                        resp.headers_mut().insert(
                            "x-ratelimit-reset",
                            (sumex_core::cas::unix_now_secs() + 60)
                                .to_string()
                                .parse()
                                .unwrap(),
                        );
                        return resp;
                    }
                    if code == 402 {
                        return (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(serde_json::json!({ "message": "still expired" })),
                        )
                            .into_response();
                    }
                    if code == 403 {
                        return (
                            StatusCode::FORBIDDEN,
                            axum::Json(serde_json::json!({ "message": "denied" })),
                        )
                            .into_response();
                    }
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({ "html_url": "http://x/c/55" })),
                    )
                        .into_response()
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let key_out = std::process::Command::new("openssl")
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
            repos: vec!["acme/ret".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "42".into(),
                private_key_pem: key_out.stdout,
                installation_id: Some(7),
            }),
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    )
    .with_check_run_retry_base_ms(1);

    // Terminal PATCH retries 5 times; POST fallback retries 5 times.
    let sha = "a".repeat(40);
    assert!(
        poller
            .complete_check_run(
                "acme/ret",
                "Sumex CI (Checks API)",
                &sha,
                Some(99),
                "success",
                serde_json::json!({ "title": "t", "summary": "s" }),
            )
            .await
            .is_err()
    );
    assert_eq!(check_patch_calls.load(Ordering::SeqCst), 5);
    assert!(
        poller
            .complete_check_run(
                "acme/ret",
                "Sumex CI (Checks API)",
                &sha,
                None,
                "success",
                serde_json::json!({ "title": "t", "summary": "s" }),
            )
            .await
            .is_err()
    );
    assert_eq!(check_post_calls.load(Ordering::SeqCst), 5);

    // Sticky comment PATCH retries 500 -> succeeds on 3rd attempt.
    patch_status.store(500, Ordering::SeqCst);
    comment_patch_calls.store(0, Ordering::SeqCst);
    let url_500 = poller
        .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
        .await
        .unwrap();
    assert_eq!(url_500.as_deref(), Some("http://x/c/55"));
    assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 3);

    // Sticky comment PATCH refreshes 401 token once -> succeeds on 2nd attempt.
    patch_status.store(401, Ordering::SeqCst);
    comment_patch_calls.store(0, Ordering::SeqCst);
    let tokens_before = token_calls.load(Ordering::SeqCst);
    let url_401 = poller
        .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
        .await
        .unwrap();
    assert_eq!(url_401.as_deref(), Some("http://x/c/55"));
    assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 2);
    assert!(token_calls.load(Ordering::SeqCst) > tokens_before);

    // Sticky comment PATCH 403 falls back to POST, which retries 500 -> succeeds on 2nd POST.
    patch_status.store(403, Ordering::SeqCst);
    comment_post_calls.store(0, Ordering::SeqCst);
    let url_fb = poller
        .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
        .await
        .unwrap();
    assert_eq!(url_fb.as_deref(), Some("http://x/c/new"));
    assert_eq!(comment_post_calls.load(Ordering::SeqCst), 2);

    // PATCH 404 falls back to POST (1 POST after n>=2 already ok); PATCH 422 does NOT fall back.
    patch_status.store(404, Ordering::SeqCst);
    comment_post_calls.store(1, Ordering::SeqCst);
    let url_404 = poller
        .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
        .await
        .unwrap();
    assert_eq!(url_404.as_deref(), Some("http://x/c/new"));
    assert_eq!(comment_post_calls.load(Ordering::SeqCst), 2);

    patch_status.store(422, Ordering::SeqCst);
    comment_post_calls.store(0, Ordering::SeqCst);
    assert!(
        poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(comment_post_calls.load(Ordering::SeqCst), 0);

    // PATCH 404 with Retry-After skips POST fallback due to rate limit.
    patch_status.store(429, Ordering::SeqCst);
    comment_post_calls.store(0, Ordering::SeqCst);
    assert!(
        poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(comment_post_calls.load(Ordering::SeqCst), 0);
    *poller.rate_limit_until_ms.write().await = 0;

    // Persistent 500 on PATCH retries exact 3 times with 0 POST calls.
    patch_status.store(503, Ordering::SeqCst);
    comment_patch_calls.store(0, Ordering::SeqCst);
    comment_post_calls.store(0, Ordering::SeqCst);
    assert!(
        poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 3);
    assert_eq!(comment_post_calls.load(Ordering::SeqCst), 0);

    // Persistent 401 on app_auth retries exact 2 times (single refresh).
    patch_status.store(402, Ordering::SeqCst);
    comment_patch_calls.store(0, Ordering::SeqCst);
    assert!(
        poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 2);

    // PAT poller (app_auth: None) does NOT retry 401.
    let pat_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/ret".into()],
            token: Some(format!("pat_{}", "p".repeat(20))),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: "https://github.com".into(),
            mirrors_dir: dir.path().join("mirrors_pat"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        poller.engine.clone(),
    )
    .with_check_run_retry_base_ms(1);
    comment_patch_calls.store(0, Ordering::SeqCst);
    assert!(
        pat_poller
            .upsert_pr_evidence_comment("acme/ret", 1, "<!-- sumex-ci-evidence -->\nnew")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(comment_patch_calls.load(Ordering::SeqCst), 1);

    // Transport EOF retries exact 3 times and returns Failed.
    let eof_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eof_addr = eof_listener.local_addr().unwrap();
    let eof_accepts = Arc::new(AtomicU32::new(0));
    let ea = eof_accepts.clone();
    let eof_srv = tokio::spawn(async move {
        while let Ok((sock, _)) = eof_listener.accept().await {
            ea.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });
    assert!(matches!(
        pat_poller
            .send_sticky_comment_write(
                "acme/ret",
                reqwest::Method::PATCH,
                &format!("http://{eof_addr}/repos/acme/ret/issues/comments/55"),
                &serde_json::json!({ "body": "hi" }),
                None,
            )
            .await,
        sticky_comment::StickyCommentWriteOutcome::Failed
    ));
    assert_eq!(eof_accepts.load(Ordering::SeqCst), 3);
    eof_srv.abort();

    srv.abort();
}

#[tokio::test]
async fn issue_307_fetch_paginated_json_with_401_retry_typed_error_paths() {
    use std::sync::atomic::{AtomicUsize, Ordering};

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
    let tmp_dir = tempfile::tempdir().unwrap();
    let pem_path = tmp_dir.path().join("app.pem");
    std::fs::write(&pem_path, &key_out.stdout).unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(AtomicUsize::new(0)); // 0 = 401 then 200, 1 = always 401, 2 = 500
    let st_hits = Arc::clone(&hits);
    let st_mode = Arc::clone(&mode);

    let app = Router::new()
        .route(
            "/repos/acme/demo/installation",
            get(|| async { Json(serde_json::json!({ "id": 77 })) }),
        )
        .route(
            "/app/installations/77/access_tokens",
            post(|| async {
                Json(serde_json::json!({
                    "token": "fresh-inst-token",
                    "expires_at": "2099-01-01T00:00:00Z"
                }))
            }),
        )
        .route(
            "/repos/acme/demo/items",
            get(move || {
                let h = Arc::clone(&st_hits);
                let m = Arc::clone(&st_mode);
                async move {
                    let n = h.fetch_add(1, Ordering::SeqCst);
                    match m.load(Ordering::SeqCst) {
                        0 if n == 0 => (StatusCode::UNAUTHORIZED, Json(serde_json::json!([]))),
                        0 => (
                            StatusCode::OK,
                            Json(serde_json::json!([{ "full_name": "acme/demo" }])),
                        ),
                        1 => (StatusCode::UNAUTHORIZED, Json(serde_json::json!([]))),
                        _ => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!([])),
                        ),
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cas = CasStore::open(tmp_dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(tmp_dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let app_auth = GitHubAppAuth {
        app_id: "123".into(),
        private_key_pem: key_out.stdout,
        installation_id: Some(77),
    };
    let poller_app = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/demo".into()],
            token: None,
            app_auth: Some(app_auth),
            poll_interval_secs: 60,
            api_base_url: base_url.clone(),
            git_clone_base_url: base_url.clone(),
            mirrors_dir: tmp_dir.path().join("mirrors-a"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine.clone(),
    );
    let items_url = format!("{base_url}/repos/acme/demo/items");

    // 1. App auth + 401 -> retries once and succeeds.
    hits.store(0, Ordering::SeqCst);
    mode.store(0, Ordering::SeqCst);
    let res = poller_app
        .fetch_paginated_json_with_401_retry::<GhRepoRef>(
            "acme/demo",
            &items_url,
            Some("stale-tok"),
            None,
            false,
            false,
        )
        .await
        .unwrap();
    assert!(matches!(res, PaginatedFetch::Items { items, .. } if items.len() == 1));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 2. App auth + 500 -> does NOT retry (non-401 typed GitHubApiError).
    hits.store(0, Ordering::SeqCst);
    mode.store(2, Ordering::SeqCst);
    let Err(err_500) = poller_app
        .fetch_paginated_json_with_401_retry::<GhRepoRef>(
            "acme/demo",
            &items_url,
            Some("stale-tok"),
            None,
            false,
            false,
        )
        .await
    else {
        panic!("expected 500 error");
    };
    assert!(matches!(
        err_500.downcast_ref::<GitHubApiError>(),
        Some(GitHubApiError::HttpStatus { status, .. }) if *status == StatusCode::INTERNAL_SERVER_ERROR
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. No app auth + 401 -> does NOT retry.
    let poller_pat = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/demo".into()],
            token: Some("pat".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: base_url.clone(),
            git_clone_base_url: base_url,
            mirrors_dir: tmp_dir.path().join("mirrors-b"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: true,
        },
        engine,
    );
    hits.store(0, Ordering::SeqCst);
    mode.store(1, Ordering::SeqCst);
    let Err(err_401) = poller_pat
        .fetch_paginated_json_with_401_retry::<GhRepoRef>(
            "acme/demo",
            &items_url,
            Some("pat"),
            None,
            false,
            false,
        )
        .await
    else {
        panic!("expected 401 error");
    };
    assert!(matches!(
        err_401.downcast_ref::<GitHubApiError>(),
        Some(GitHubApiError::HttpStatus { status, .. }) if *status == StatusCode::UNAUTHORIZED
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn issue_334_on_demand_pr_comment_triggers_targeted_steps_and_audits_rejections() {
    use axum::Router;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, patch, post};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Clone)]
    struct OdState {
        head_sha: Arc<tokio::sync::Mutex<String>>,
        pulls_etag: Arc<tokio::sync::Mutex<String>>,
        comments: Arc<tokio::sync::Mutex<Vec<serde_json::Value>>>,
        comments_etag: Arc<tokio::sync::Mutex<String>>,
        posted_checks: Arc<tokio::sync::Mutex<Vec<String>>>,
        next_check_id: Arc<AtomicU64>,
    }

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/od");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(repo_dir.join("seed.txt"), "seed\n").unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "od-ci",
  steps: [
    step("prep", { inputs: ["seed.txt"], command: ["true"], cache_policy: "read_write" }),
    step("unit", { depends_on: ["prep"], inputs: ["seed.txt"], command: ["true"], cache_policy: "read_write" }),
    step("deep-fuzz", { depends_on: ["prep"], inputs: ["seed.txt"], command: ["true"], on_demand: true, cache_policy: "read_write" }),
    step("release-pub", { stage: "release", inputs: ["seed.txt"], command: ["true"], cache_policy: "disabled" }),
  ],
});
"#,
    )
    .unwrap();
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.email", "t@example.com"],
        vec!["config", "user.name", "t"],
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

    let st = OdState {
        head_sha: Arc::new(tokio::sync::Mutex::new(head_sha.clone())),
        pulls_etag: Arc::new(tokio::sync::Mutex::new("\"pr-1\"".into())),
        comments: Arc::new(tokio::sync::Mutex::new(vec![])),
        comments_etag: Arc::new(tokio::sync::Mutex::new("\"cm-1\"".into())),
        posted_checks: Arc::new(tokio::sync::Mutex::new(vec![])),
        next_check_id: Arc::new(AtomicU64::new(1)),
    };

    let app = Router::new()
        .route(
            "/repos/acme/od/pulls",
            get(|State(st): State<OdState>, headers: HeaderMap| async move {
                let etag = st.pulls_etag.lock().await.clone();
                if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some(etag.as_str())
                {
                    return (StatusCode::NOT_MODIFIED, HeaderMap::new(), String::new());
                }
                let sha = st.head_sha.lock().await.clone();
                let mut h = HeaderMap::new();
                h.insert("etag", etag.parse().unwrap());
                let body = serde_json::json!([{
                    "number": 7,
                    "title": "on-demand test PR",
                    "state": "open",
                    "author_association": "OWNER",
                    "user": { "login": "fike", "type": "User" },
                    "head": { "sha": sha, "ref": "feat", "repo": { "full_name": "acme/od" } },
                    "base": { "sha": sha, "ref": "main", "repo": { "full_name": "acme/od" } }
                }])
                .to_string();
                (StatusCode::OK, h, body)
            }),
        )
        .route(
            "/repos/acme/od/issues/7/comments",
            get(|State(st): State<OdState>, headers: HeaderMap| async move {
                let etag = st.comments_etag.lock().await.clone();
                if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some(etag.as_str())
                {
                    return (StatusCode::NOT_MODIFIED, HeaderMap::new(), String::new());
                }
                let mut h = HeaderMap::new();
                h.insert("etag", etag.parse().unwrap());
                let body = serde_json::Value::Array(st.comments.lock().await.clone()).to_string();
                (StatusCode::OK, h, body)
            })
            .post(|axum::Json(_): axum::Json<serde_json::Value>| async move {
                (
                    StatusCode::CREATED,
                    serde_json::json!({ "id": 999, "html_url": "https://github.com/acme/od/pull/7#issuecomment-999" }).to_string(),
                )
            }),
        )
        .route(
            "/repos/acme/od/issues/comments/{id}",
            patch(|AxumPath(id): AxumPath<u64>, axum::Json(_): axum::Json<serde_json::Value>| async move {
                (
                    StatusCode::OK,
                    serde_json::json!({ "id": id, "html_url": "https://github.com/acme/od/pull/7#issuecomment-999" }).to_string(),
                )
            }),
        )
        .route(
            "/repos/acme/od/collaborators/{username}/permission",
            get(|| async {
                (
                    StatusCode::OK,
                    serde_json::json!({ "permission": "admin", "role_name": "admin" }).to_string(),
                )
            }),
        )
        .route(
            "/repos/acme/od/statuses/{sha}",
            post(|axum::Json(_): axum::Json<serde_json::Value>| async move {
                (StatusCode::CREATED, "{}".to_string())
            }),
        )
        .route(
            "/repos/acme/od/check-runs",
            post(|State(st): State<OdState>, axum::Json(v): axum::Json<serde_json::Value>| async move {
                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                    st.posted_checks.lock().await.push(name.to_string());
                }
                let id = st.next_check_id.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::CREATED,
                    serde_json::json!({ "id": id, "html_url": format!("https://github.com/acme/od/runs/{id}") }).to_string(),
                )
            })
            .get(|| async move {
                (StatusCode::OK, serde_json::json!({ "check_runs": [] }).to_string())
            }),
        )
        .route(
            "/repos/acme/od/check-runs/{id}",
            patch(|AxumPath(id): AxumPath<u64>, axum::Json(_): axum::Json<serde_json::Value>| async move {
                (
                    StatusCode::OK,
                    serde_json::json!({ "id": id, "html_url": format!("https://github.com/acme/od/runs/{id}") }).to_string(),
                )
            }),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = AuditLog::open(audit_path.clone()).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let state_path = dir.path().join("gh_state.json");
    let mk_poller = || {
        GitHubPoller::new(
            GitHubConfig {
                repos: vec!["acme/od".into()],
                token: Some("pat_od".into()),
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
        .with_recheck_comments(true)
        .with_per_step_checks(true)
    };

    let poller = mk_poller();
    // Poll 1: routine pre_pr runs prep + unit (skips deep-fuzz and release-pub).
    poller.poll_repo("acme/od").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    let checks_p1 = st.posted_checks.lock().await.clone();
    assert!(checks_p1.iter().any(|c| c == "Sumex CI / unit"));
    assert!(!checks_p1.iter().any(|c| c == "Sumex CI / deep-fuzz"));
    assert!(!checks_p1.iter().any(|c| c == "Sumex CI / release-pub"));
    st.posted_checks.lock().await.clear();

    // Poll 2: untrusted CONTRIBUTOR /test -> ignored + HIGH audit entry.
    *st.comments_etag.lock().await = "\"cm-2\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 10,
        "body": "/test deep-fuzz",
        "author_association": "CONTRIBUTOR",
        "user": { "login": "ext", "type": "User" }
    }));
    poller.poll_repo("acme/od").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    assert!(st.posted_checks.lock().await.is_empty());
    let audit_txt = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_txt.contains("ON_DEMAND_COMMAND_REJECTED"));
    assert!(audit_txt.contains("untrusted_commenter"));

    // Poll 3: trusted OWNER shell injection -> rejected fail-closed + audited.
    *st.comments_etag.lock().await = "\"cm-3\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 11,
        "body": "/test deep-fuzz;id",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    poller.poll_repo("acme/od").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    assert!(st.posted_checks.lock().await.is_empty());
    assert!(
        std::fs::read_to_string(&audit_path)
            .unwrap()
            .contains("invalid_step_command")
    );

    // Poll 4: trusted OWNER targets release-only step -> rejected against DAG + audited, zero checks clobbered.
    *st.comments_etag.lock().await = "\"cm-4\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 12,
        "body": "/test release-pub",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    poller.poll_repo("acme/od").await.unwrap();
    assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);
    assert!(st.posted_checks.lock().await.is_empty());
    assert!(
        std::fs::read_to_string(&audit_path)
            .unwrap()
            .contains("invalid_step_target")
    );

    // Poll 5: trusted OWNER runs /test deep-fuzz -> executes prep (EXACT_CAS) + deep-fuzz (live) under Sumex CI (On-Demand).
    *st.comments_etag.lock().await = "\"cm-5\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 13,
        "body": "/test deep-fuzz",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    poller.poll_repo("acme/od").await.unwrap();
    let evals = poller.telemetry.read().await.evaluated_prs.clone();
    assert_eq!(evals.len(), 2);
    // Poll 4 (/test release-pub) was rejected before DAG dispatch, so only Poll 5 (/test deep-fuzz) incremented manual_reruns_triggered.
    assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 1);
    let checks_p5 = st.posted_checks.lock().await.clone();
    assert!(checks_p5.iter().any(|c| c == "Sumex CI (On-Demand)"));
    assert!(
        checks_p5
            .iter()
            .any(|c| c == "Sumex CI (On-Demand) / deep-fuzz")
    );
    assert!(!checks_p5.iter().any(|c| c == "Sumex CI / unit"));
    let od_run = cas.get_run(&evals[1].run_id).await.unwrap().unwrap();
    assert_eq!(od_run.state, "PASSED");
    let od_steps: serde_json::Value = serde_json::from_str(&od_run.steps_json).unwrap();
    let prep_entry = od_steps
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step_id"] == "prep")
        .unwrap();
    assert_eq!(prep_entry["cache_hit"], "EXACT_CAS");
    assert!(
        od_steps
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["step_id"] == "deep-fuzz" && s["state"] == "PASSED")
    );
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .handled_test_comment_id
            .get("acme/od#7")
            .copied(),
        Some(13)
    );
    assert!(poller.cursors.read().await.seen_pr_keys.contains(&(
        "acme/od".into(),
        7,
        head_sha.clone(),
        head_sha
    )));

    // Poll 6: restart with persisted state must NOT replay comment 13; equal ID must NOT rewrite state file.
    let restarted = mk_poller();
    restarted.poll_repo("acme/od").await.unwrap();
    assert_eq!(restarted.telemetry.read().await.evaluated_prs.len(), 0);
    std::fs::remove_file(&state_path).unwrap();
    restarted
        .advance_handled_test_comment_id("acme/od", 7, 13)
        .await;
    assert!(
        !state_path.exists(),
        "cursor state must not rewrite when test comment_id == prev"
    );
}

#[test]
fn issue_357_unit_helpers_permissions_etag_sha_binding_and_label_actor() {
    use super::api::{
        GhIssueEvent, encode_github_label_segment, is_valid_github_login,
        is_write_or_higher_permission,
    };

    // Login validation
    assert!(is_valid_github_login("octocat"));
    assert!(is_valid_github_login("team-user_1"));
    assert!(!is_valid_github_login(""));
    assert!(!is_valid_github_login("a/b"));
    assert!(!is_valid_github_login(".."));
    assert!(!is_valid_github_login("foo%20bar"));
    assert!(!is_valid_github_login(&"a".repeat(65)));

    // Label segment encoding
    assert_eq!(encode_github_label_segment(""), None);
    assert_eq!(encode_github_label_segment("."), None);
    assert_eq!(encode_github_label_segment(".."), None);
    assert_eq!(encode_github_label_segment("bad/label"), None);
    let len_100 = "a".repeat(100);
    assert_eq!(encode_github_label_segment(&len_100), Some(len_100));
    assert_eq!(encode_github_label_segment(&"a".repeat(101)), None);
    assert_eq!(
        encode_github_label_segment("sumex:queue"),
        Some("sumex%3Aqueue".into())
    );

    // Collaborator permission classification (read/triage/none fail closed)
    assert!(is_write_or_higher_permission(Some("admin"), Some("admin")));
    assert!(is_write_or_higher_permission(
        Some("maintain"),
        Some("maintain")
    ));
    assert!(is_write_or_higher_permission(Some("write"), Some("write")));
    assert!(is_write_or_higher_permission(Some("write"), None));
    assert!(!is_write_or_higher_permission(Some("read"), Some("read")));
    assert!(!is_write_or_higher_permission(
        Some("write"),
        Some("triage")
    ));
    assert!(!is_write_or_higher_permission(Some("write"), Some("read")));
    assert!(!is_write_or_higher_permission(Some("write"), Some("none")));
    assert!(!is_write_or_higher_permission(Some("none"), None));
    assert!(!is_write_or_higher_permission(None, None));

    // Page-1 ETag caching rule (must NOT cache when >= 100 comments or > 1 page)
    assert!(should_cache_pr_comments_etag(99, 1, false, false));
    assert!(!should_cache_pr_comments_etag(100, 1, false, false));
    assert!(!should_cache_pr_comments_etag(105, 2, false, false));
    assert!(!should_cache_pr_comments_etag(10, 2, false, false));
    assert!(!should_cache_pr_comments_etag(10, 1, true, false));
    assert!(!should_cache_pr_comments_etag(10, 1, false, true));

    // /merge command parsing with optional commit SHA prefix
    assert_eq!(
        parse_merge_comment_command_spec("/merge"),
        Some(MergeCommentCommand {
            target_sha_prefix: None
        })
    );
    assert_eq!(
        parse_merge_comment_command_spec("/merge AbCd123"),
        Some(MergeCommentCommand {
            target_sha_prefix: Some("abcd123".into())
        })
    );
    assert_eq!(
        parse_merge_comment_command_spec("/sumex merge 1234567890"),
        Some(MergeCommentCommand {
            target_sha_prefix: Some("1234567890".into())
        })
    );
    assert_eq!(
        parse_merge_comment_command_spec("/sumex queue 1234567"),
        Some(MergeCommentCommand {
            target_sha_prefix: Some("1234567".into())
        })
    );
    assert_eq!(parse_merge_comment_command_spec("/merge 123456"), None);
    assert_eq!(parse_merge_comment_command_spec("/merge nothex1"), None);
    assert_eq!(parse_merge_comment_command_spec("/sumex rerun"), None);
    assert_eq!(parse_merge_comment_command_spec("/other merge"), None);
    assert_eq!(
        parse_merge_comment_command_spec("/other merge 1234567"),
        None
    );
    assert_eq!(
        parse_merge_comment_command_spec("/sumex other 1234567"),
        None
    );
    assert_eq!(
        parse_merge_comment_command_spec("/sumex merge 123456"),
        None
    );
    assert_eq!(
        parse_merge_comment_command_spec("/sumex merge zzzzzzz"),
        None
    );
    assert_eq!(
        parse_merge_comment_command_spec(&format!("/merge {}", "a".repeat(41))),
        None
    );

    // Commit SHA and timestamp binding
    let head_a = "aaaaaaa111111111111111111111111111111111";
    let head_b = "bbbbbbb222222222222222222222222222222222";
    let bare_cmd = MergeCommentCommand {
        target_sha_prefix: None,
    };
    let sha_a_cmd = MergeCommentCommand {
        target_sha_prefix: Some("aaaaaaa".into()),
    };
    let t1_ms = parse_rfc3339_utc_ms("2026-12-27T10:00:00Z").unwrap();
    assert!(merge_comment_matches_head(
        &bare_cmd,
        head_a,
        Some("2026-12-27T10:00:00Z"),
        Some(t1_ms)
    ));
    assert!(!merge_comment_matches_head(
        &bare_cmd,
        head_a,
        Some("2026-12-27T09:59:59Z"),
        Some(t1_ms)
    ));
    assert!(merge_comment_matches_head(&sha_a_cmd, head_a, None, None));
    assert!(!merge_comment_matches_head(&sha_a_cmd, head_b, None, None));

    // Queue label actor resolution
    let mk_ev = |event: &str, label: &str, login: &str, u_type: &str| GhIssueEvent {
        event: event.into(),
        label: Some(GhLabel { name: label.into() }),
        actor: Some(GhUser {
            login: login.into(),
            user_type: Some(u_type.into()),
        }),
    };
    let evs = vec![
        mk_ev("labeled", "sumex:queue", "triage_user", "User"),
        mk_ev("unlabeled", "sumex:queue", "maintainer", "User"),
        mk_ev("labeled", "other", "someone", "User"),
    ];
    assert_eq!(latest_queue_label_actor(&evs), None);
    let mut evs2 = evs.clone();
    evs2.push(mk_ev("labeled", "sumex:queue", "bot[bot]", "Bot"));
    assert_eq!(latest_queue_label_actor(&evs2), None);
    evs2.push(mk_ev("labeled", "sumex:queue", "", "User"));
    assert_eq!(latest_queue_label_actor(&evs2), None);
    evs2.push(mk_ev("labeled", "sumex:queue", "ci[bot]", "User"));
    assert_eq!(latest_queue_label_actor(&evs2), None);
    evs2.push(mk_ev("labeled", "sumex:queue", "ci-user", "Bot"));
    assert_eq!(latest_queue_label_actor(&evs2), None);
    evs2.push(mk_ev("labeled", "SUMEX:QUEUE", "writer", "User"));
    assert_eq!(latest_queue_label_actor(&evs2), Some("writer".into()));

    // Permission cache TTL boundary and bounded eviction
    assert!(is_collaborator_perm_cache_fresh(
        COLLABORATOR_PERMISSION_CACHE_TTL_MS - 1,
        0
    ));
    assert!(!is_collaborator_perm_cache_fresh(
        COLLABORATOR_PERMISSION_CACHE_TTL_MS,
        0
    ));
    assert!(!is_collaborator_perm_cache_fresh(
        COLLABORATOR_PERMISSION_CACHE_TTL_MS + 1,
        0
    ));
    let mut perm_cache = HashMap::new();
    insert_collaborator_perm_cache(&mut perm_cache, ("r".into(), "u1".into()), (true, 10), 2);
    insert_collaborator_perm_cache(&mut perm_cache, ("r".into(), "u2".into()), (false, 20), 2);
    // Updating existing key at capacity must NOT evict the other key.
    insert_collaborator_perm_cache(&mut perm_cache, ("r".into(), "u1".into()), (true, 30), 2);
    assert_eq!(perm_cache.len(), 2);
    assert!(perm_cache.contains_key(&("r".into(), "u2".into())));
    // Inserting a new key at capacity evicts the oldest timestamp (u2 at ts=20).
    insert_collaborator_perm_cache(&mut perm_cache, ("r".into(), "u3".into()), (true, 40), 2);
    assert_eq!(perm_cache.len(), 2);
    assert!(!perm_cache.contains_key(&("r".into(), "u2".into())));
    assert!(perm_cache.contains_key(&("r".into(), "u1".into())));
    assert!(perm_cache.contains_key(&("r".into(), "u3".into())));

    // Queue label removal truth tables
    use sumex_policy::PolicyDecision;
    assert!(!should_remove_queue_label_on_run_result(
        false,
        "FAILED",
        &PolicyDecision::HumanReviewRequired
    ));
    assert!(!should_remove_queue_label_on_run_result(
        true,
        "PASSED",
        &PolicyDecision::AutoMerge
    ));
    assert!(should_remove_queue_label_on_run_result(
        true,
        "FAILED",
        &PolicyDecision::AutoMerge
    ));
    assert!(should_remove_queue_label_on_run_result(
        true,
        "PASSED",
        &PolicyDecision::HumanReviewRequired
    ));
    assert!(should_remove_queue_label_on_run_result(
        true,
        "FAILED",
        &PolicyDecision::Block
    ));
    assert!(!should_remove_queue_label_on_error(false, false));
    assert!(!should_remove_queue_label_on_error(false, true));
    assert!(!should_remove_queue_label_on_error(true, true));
    assert!(should_remove_queue_label_on_error(true, false));
}

#[tokio::test]
async fn issue_357_rejects_read_triage_stale_merge_persistent_queue_and_105_comment_etag() {
    use axum::extract::{Path as AxumPath, Query};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/sec357");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sec357",
  steps: [step("ok", { stage: "pre_pr", inputs: ["README.md"], command: ["true"] })]
});
"#,
    )
    .unwrap();
    std::fs::write(repo_dir.join("README.md"), "v1\n").unwrap();
    let git_ok = |args: &[&str]| {
        assert!(
            hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
    };
    git_ok(&["init", "-q", "-b", "main"]);
    git_ok(&["config", "user.email", "ci@example.test"]);
    git_ok(&["config", "user.name", "CI"]);
    git_ok(&["add", "."]);
    git_ok(&["commit", "-q", "-m", "commit A"]);
    let sha_a = String::from_utf8_lossy(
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
    struct St357 {
        head_sha: Arc<Mutex<String>>,
        base_sha: String,
        pr_updated_at: Arc<Mutex<String>>,
        has_queue_label: Arc<AtomicBool>,
        label_actor: Arc<Mutex<String>>,
        removed_labels: Arc<Mutex<Vec<String>>>,
        comments: Arc<Mutex<Vec<serde_json::Value>>>,
        perm_hits: Arc<AtomicUsize>,
        merged_shas: Arc<Mutex<Vec<String>>>,
        paginate_105: Arc<AtomicBool>,
    }

    let st = St357 {
        head_sha: Arc::new(Mutex::new(sha_a.clone())),
        base_sha: sha_a.clone(),
        pr_updated_at: Arc::new(Mutex::new("2026-12-27T10:00:00Z".into())),
        has_queue_label: Arc::new(AtomicBool::new(false)),
        label_actor: Arc::new(Mutex::new("triage_u".into())),
        removed_labels: Arc::new(Mutex::new(Vec::new())),
        comments: Arc::new(Mutex::new(Vec::new())),
        perm_hits: Arc::new(AtomicUsize::new(0)),
        merged_shas: Arc::new(Mutex::new(Vec::new())),
        paginate_105: Arc::new(AtomicBool::new(false)),
    };

    let addr_holder: Arc<std::sync::OnceLock<std::net::SocketAddr>> =
        Arc::new(std::sync::OnceLock::new());
    let addr_ref = Arc::clone(&addr_holder);

    let app = Router::new()
        .route(
            "/repos/acme/sec357/pulls",
            get(|State(s): State<St357>| async move {
                let sha = s.head_sha.lock().await.clone();
                let updated_at = s.pr_updated_at.lock().await.clone();
                let labels = if s.has_queue_label.load(Ordering::SeqCst) {
                    serde_json::json!([{ "name": "sumex:queue" }])
                } else {
                    serde_json::json!([])
                };
                (
                    StatusCode::OK,
                    Json(serde_json::json!([{
                        "number": 1,
                        "title": "PR 357",
                        "head": { "sha": sha, "ref": "feat/357", "repo": { "full_name": "acme/sec357" } },
                        "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/sec357" } },
                        "user": { "login": "writer_u", "type": "User" },
                        "author_association": "OWNER",
                        "updated_at": updated_at,
                        "labels": labels
                    }])),
                )
            }),
        )
        .route(
            "/repos/acme/sec357/collaborators/{user}/permission",
            get(
                |State(s): State<St357>, AxumPath(user): AxumPath<String>| async move {
                    s.perm_hits.fetch_add(1, Ordering::SeqCst);
                    let (perm, role) = match user.as_str() {
                        "writer_u" => ("write", "write"),
                        "admin_u" => ("admin", "admin"),
                        "triage_u" => ("read", "triage"),
                        "read_u" => ("read", "read"),
                        _ => ("none", "none"),
                    };
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "permission": perm, "role_name": role })),
                    )
                },
            ),
        )
        .route(
            "/repos/acme/sec357/issues/1/events",
            get(|State(s): State<St357>| async move {
                let actor = s.label_actor.lock().await.clone();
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
            "/repos/acme/sec357/issues/1/labels/{label}",
            axum::routing::delete(
                |State(s): State<St357>, AxumPath(label): AxumPath<String>| async move {
                    s.removed_labels.lock().await.push(label);
                    s.has_queue_label.store(false, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route(
            "/repos/acme/sec357/issues/1/comments",
            get(
                move |State(s): State<St357>,
                      headers: HeaderMap,
                      Query(q): Query<HashMap<String, String>>| {
                    let addr_ref = Arc::clone(&addr_ref);
                    async move {
                        if s.paginate_105.load(Ordering::SeqCst) {
                            let page = q.get("page").and_then(|p| p.parse::<usize>().ok()).unwrap_or(1);
                            let all = s.comments.lock().await.clone();
                            if page == 1 {
                                if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                                    == Some("\"p1-static\"")
                                {
                                    // Simulate GitHub returning 304 forever on unchanged Page 1.
                                    return StatusCode::NOT_MODIFIED.into_response();
                                }
                                let p1: Vec<_> = all.iter().take(100).cloned().collect();
                                let mut resp = Json(p1).into_response();
                                resp.headers_mut()
                                    .insert("etag", "\"p1-static\"".parse().unwrap());
                                let addr = addr_ref.get().unwrap();
                                resp.headers_mut().insert(
                                    "link",
                                    format!(
                                        "<http://{addr}/repos/acme/sec357/issues/1/comments?per_page=100&page=2>; rel=\"next\""
                                    )
                                    .parse()
                                    .unwrap(),
                                );
                                return resp;
                            }
                            let p2: Vec<_> = all.iter().skip(100).cloned().collect();
                            return Json(p2).into_response();
                        }
                        let body = s.comments.lock().await.clone();
                        Json(body).into_response()
                    }
                },
            )
            .post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 9999, "html_url": "https://example.test/c/9999" })),
                )
            }),
        )
        .route(
            "/repos/acme/sec357/check-runs",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/cr/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/sec357/check-runs/{id}",
            patch(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/cr/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/sec357/commits/{sha}/check-runs",
            get(|| async { (StatusCode::OK, Json(serde_json::json!({ "check_runs": [] }))) }),
        )
        .route(
            "/repos/acme/sec357/commits/{sha}/statuses",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/sec357/pulls/1/merge",
            axum::routing::put(
                |State(s): State<St357>, Json(b): Json<serde_json::Value>| async move {
                    let sha = b["sha"].as_str().unwrap_or("").to_string();
                    s.merged_shas.lock().await.push(sha);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "sha": "f".repeat(40), "merged": true, "message": "ok" })),
                    )
                },
            ),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _ = addr_holder.set(addr);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let data_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(data_dir.path().join("cas")).await.unwrap();
    let audit_path = data_dir.path().join("audit.jsonl");
    let audit = AuditLog::open(&audit_path).unwrap();
    let merge_exec = Arc::new(
        crate::engine::GitHubApiMergeExecutor::new(
            format!("http://{addr}"),
            format!("pat_{}", "m".repeat(20)),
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
            repos: vec!["acme/sec357".into()],
            token: Some(format!("pat_{}", "t".repeat(20))),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: data_dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    )
    .with_recheck_comments(true);

    // 1. Triage user applies sumex:queue -> rejected, NOT merged, label removed.
    st.has_queue_label.store(true, Ordering::SeqCst);
    poller.poll_repo("acme/sec357").await.unwrap();
    assert!(st.merged_shas.lock().await.is_empty());
    assert!(
        st.removed_labels
            .lock()
            .await
            .iter()
            .any(|l| l == "sumex:queue")
    );
    st.removed_labels.lock().await.clear();

    // 2. Read & Triage COLLABORATORs rejected on /merge, /recheck, and /test (with HIGH audit entry).
    st.comments.lock().await.extend([
        serde_json::json!({ "id": 10, "body": "/merge", "author_association": "COLLABORATOR", "user": { "login": "read_u", "type": "User" }, "created_at": "2026-12-27T10:01:00Z" }),
        serde_json::json!({ "id": 11, "body": "/recheck", "author_association": "MEMBER", "user": { "login": "triage_u", "type": "User" }, "created_at": "2026-12-27T10:01:01Z" }),
        serde_json::json!({ "id": 12, "body": "/test ok", "author_association": "COLLABORATOR", "user": { "login": "triage_u", "type": "User" }, "created_at": "2026-12-27T10:01:02Z" }),
    ]);
    let evals_before = poller.telemetry.read().await.evaluated_prs.len();
    poller.poll_repo("acme/sec357").await.unwrap();
    assert_eq!(
        poller.telemetry.read().await.evaluated_prs.len(),
        evals_before
    );
    assert!(st.merged_shas.lock().await.is_empty());
    let audit_txt = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        audit_txt.contains("insufficient_collaborator_permission"),
        "expected insufficient_collaborator_permission audit entry: {audit_txt}"
    );

    // Permission response is cached within TTL (triage_u queried once across label + recheck + test).
    let hits_before = st.perm_hits.load(Ordering::SeqCst);
    assert!(
        poller
            .has_write_or_higher_permission("acme/sec357", "writer_u", None)
            .await
    );
    assert!(
        poller
            .has_write_or_higher_permission("acme/sec357", "writer_u", None)
            .await
    );
    assert_eq!(st.perm_hits.load(Ordering::SeqCst), hits_before + 1);

    // 3. Stale /merge posted on commit A + new commit B pushed BEFORE next poll -> absorbed & NOT merged;
    //    stale created_at and wrong SHA prefix rejected; matching SHA prefix merges commit B.
    st.comments.lock().await.push(serde_json::json!({
        "id": 20,
        "body": "/merge",
        "author_association": "OWNER",
        "user": { "login": "writer_u", "type": "User" },
        "created_at": "2026-12-27T10:02:00Z"
    }));
    std::fs::write(repo_dir.join("README.md"), "v2\n").unwrap();
    git_ok(&["add", "."]);
    git_ok(&["commit", "-q", "-m", "commit B"]);
    let sha_b = String::from_utf8_lossy(
        &hermetic_git()
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    *st.head_sha.lock().await = sha_b.clone();
    *st.pr_updated_at.lock().await = "2026-12-27T10:05:00Z".into();
    // Persistent sumex:queue left on PR from commit A (even from admin_u) must be removed on commit B.
    *st.label_actor.lock().await = "admin_u".into();
    st.has_queue_label.store(true, Ordering::SeqCst);

    poller.poll_repo("acme/sec357").await.unwrap();
    assert!(st.merged_shas.lock().await.is_empty());
    assert!(
        st.removed_labels
            .lock()
            .await
            .iter()
            .any(|l| l == "sumex:queue"),
        "stale sumex:queue must be removed when commit B arrives"
    );
    // Tick 2 on commit B must NOT merge B from stale comment 20.
    poller.poll_repo("acme/sec357").await.unwrap();
    assert!(st.merged_shas.lock().await.is_empty());

    // Wrong SHA prefix and stale created_at rejected.
    st.comments.lock().await.push(serde_json::json!({
        "id": 21,
        "body": format!("/merge {}", sha_a.get(..7).unwrap()),
        "author_association": "OWNER",
        "user": { "login": "writer_u", "type": "User" },
        "created_at": "2026-12-27T10:06:00Z"
    }));
    st.comments.lock().await.push(serde_json::json!({
        "id": 22,
        "body": "/merge",
        "author_association": "OWNER",
        "user": { "login": "writer_u", "type": "User" },
        "created_at": "2026-12-27T10:04:00Z"
    }));
    poller.poll_repo("acme/sec357").await.unwrap();
    assert!(st.merged_shas.lock().await.is_empty());

    // Matching /merge <short-sha-B> executes merge.
    st.comments.lock().await.push(serde_json::json!({
        "id": 23,
        "body": format!("/merge {}", sha_b.get(..7).unwrap()),
        "author_association": "OWNER",
        "user": { "login": "writer_u", "type": "User" },
        "created_at": "2026-12-27T10:07:00Z"
    }));
    poller.poll_repo("acme/sec357").await.unwrap();
    assert_eq!(*st.merged_shas.lock().await, vec![sha_b.clone()]);

    // 4. 105-comment PR pagination: Page-1 ETag "p1-static" MUST NOT be cached; comment #106 observed!
    {
        let mut c = st.comments.lock().await;
        c.clear();
        for id in 100..205u64 {
            c.push(serde_json::json!({
                "id": id,
                "body": "chatter",
                "author_association": "NONE",
                "user": { "login": "ext", "type": "User" },
                "created_at": "2026-12-27T10:08:00Z"
            }));
        }
    }
    st.paginate_105.store(true, Ordering::SeqCst);
    poller.etags.write().await.clear();
    poller.poll_repo("acme/sec357").await.unwrap();
    assert!(
        !poller
            .etags
            .read()
            .await
            .contains_key("pr-comments:acme/sec357:1"),
        "page-1 ETag must not be cached when comments.len() >= 100"
    );

    // Append comment #106 (/recheck) on Page 2 -> next poll must NOT send If-None-Match and must run recheck!
    st.comments.lock().await.push(serde_json::json!({
        "id": 206,
        "body": "/recheck",
        "author_association": "OWNER",
        "user": { "login": "admin_u", "type": "User" },
        "created_at": "2026-12-27T10:09:00Z"
    }));
    let before_recheck = poller.telemetry.read().await.manual_reruns_triggered;
    poller.poll_repo("acme/sec357").await.unwrap();
    assert_eq!(
        poller.telemetry.read().await.manual_reruns_triggered,
        before_recheck + 1,
        "comment #106 on page 2 must be observed without Page-1 ETag 304 blindness"
    );
    srv.abort();
}

#[tokio::test]
async fn issue_357_absorb_pending_login_norm_queue_removal_and_401_retry() {
    use axum::extract::Path as AxumPath;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/r357");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "r357",
  steps: [step("ok", { stage: "pre_pr", inputs: ["README.md"], command: ["true"] })]
});
"#,
    )
    .unwrap();
    std::fs::write(repo_dir.join("README.md"), "a\n").unwrap();
    let git_ok = |args: &[&str]| {
        assert!(
            hermetic_git()
                .args(args)
                .current_dir(&repo_dir)
                .status()
                .unwrap()
                .success()
        );
    };
    git_ok(&["init", "-q", "-b", "main"]);
    git_ok(&["config", "user.email", "ci@example.test"]);
    git_ok(&["config", "user.name", "CI"]);
    git_ok(&["add", "."]);
    git_ok(&["commit", "-q", "-m", "base"]);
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

    // Commit B modifies .sumex/pipeline.ts so policy triggers HUMAN_REVIEW_REQUIRED.
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "r357-mod",
  steps: [step("ok", { stage: "pre_pr", inputs: ["README.md"], command: ["true"] })]
});
"#,
    )
    .unwrap();
    git_ok(&["add", "."]);
    git_ok(&["commit", "-q", "-m", "mod pipeline"]);
    let sha_b = String::from_utf8_lossy(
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
    struct St2 {
        head_sha: Arc<Mutex<String>>,
        base_sha: String,
        has_queue_label: Arc<AtomicBool>,
        removed_labels: Arc<Mutex<Vec<String>>>,
        comments: Arc<Mutex<Vec<serde_json::Value>>>,
        merged_count: Arc<AtomicUsize>,
        perm_mode: Arc<AtomicUsize>,
        perm_hits: Arc<AtomicUsize>,
    }

    let st = St2 {
        head_sha: Arc::new(Mutex::new(base_sha.clone())),
        base_sha: base_sha.clone(),
        has_queue_label: Arc::new(AtomicBool::new(false)),
        removed_labels: Arc::new(Mutex::new(Vec::new())),
        comments: Arc::new(Mutex::new(Vec::new())),
        merged_count: Arc::new(AtomicUsize::new(0)),
        perm_mode: Arc::new(AtomicUsize::new(0)),
        perm_hits: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .route(
            "/app/installations/888/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "token": format!("ghs_{}", "r".repeat(24)),
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/r357/pulls",
            get(|State(s): State<St2>| async move {
                let sha = s.head_sha.lock().await.clone();
                let labels = if s.has_queue_label.load(Ordering::SeqCst) {
                    serde_json::json!([{ "name": "sumex:queue" }])
                } else {
                    serde_json::json!([])
                };
                // Omit `updated_at` intentionally so stale /merge blocking depends solely on cursor absorption.
                (
                    StatusCode::OK,
                    Json(serde_json::json!([{
                        "number": 1,
                        "title": "PR r357",
                        "head": { "sha": sha, "ref": "feat/r357", "repo": { "full_name": "acme/r357" } },
                        "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/r357" } },
                        "user": { "login": "writer_u", "type": "User" },
                        "author_association": "OWNER",
                        "labels": labels
                    }])),
                )
            }),
        )
        .route(
            "/repos/acme/r357/collaborators/{user}/permission",
            get(|State(s): State<St2>, AxumPath(_user): AxumPath<String>| async move {
                let hit = s.perm_hits.fetch_add(1, Ordering::SeqCst);
                let mode = s.perm_mode.load(Ordering::SeqCst);
                if (mode == 1 && hit == 0) || mode == 2 {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "message": "bad token" })),
                    );
                }
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "permission": "write", "role_name": "write" })),
                )
            }),
        )
        .route(
            "/repos/acme/r357/issues/1/events",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!([{
                        "event": "labeled",
                        "label": { "name": "sumex:queue" },
                        "actor": { "login": "writer_u", "type": "User" }
                    }])),
                )
            }),
        )
        .route(
            "/repos/acme/r357/issues/1/labels/{label}",
            axum::routing::delete(
                |State(s): State<St2>, AxumPath(label): AxumPath<String>| async move {
                    s.removed_labels.lock().await.push(label);
                    s.has_queue_label.store(false, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route(
            "/repos/acme/r357/issues/1/comments",
            get(|State(s): State<St2>| async move {
                Json(s.comments.lock().await.clone()).into_response()
            })
            .post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 9999, "html_url": "https://example.test/c/9999" })),
                )
            }),
        )
        .route(
            "/repos/acme/r357/check-runs",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/cr/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/r357/check-runs/{id}",
            patch(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "id": 1, "html_url": "https://example.test/cr/1" })),
                )
            }),
        )
        .route(
            "/repos/acme/r357/commits/{sha}/check-runs",
            get(|| async { (StatusCode::OK, Json(serde_json::json!({ "check_runs": [] }))) }),
        )
        .route(
            "/repos/acme/r357/commits/{sha}/statuses",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({ "id": 1 }))) }),
        )
        .route(
            "/repos/acme/r357/pulls/1/merge",
            axum::routing::put(|State(s): State<St2>| async move {
                s.merged_count.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "sha": "f".repeat(40), "merged": true, "message": "ok" })),
                )
            }),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let data_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(data_dir.path().join("cas")).await.unwrap();
    let audit_path = data_dir.path().join("audit.jsonl");
    let audit = AuditLog::open(&audit_path).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let pat_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/r357".into()],
            token: Some(format!("pat_{}", "p".repeat(20))),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: data_dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    )
    .with_recheck_comments(true);

    // 1. Unseen head absorption WITHOUT updated_at/created_at timestamps:
    //    /merge posted before unseen commit B is absorbed on tick 1 so tick 2 never merges B.
    st.comments.lock().await.push(serde_json::json!({
        "id": 10,
        "body": "/merge",
        "author_association": "OWNER",
        "user": { "login": "writer_u", "type": "User" }
    }));
    *st.head_sha.lock().await = sha_b.clone();
    // Commit B edits .sumex/pipeline.ts with sumex:queue -> HUMAN_REVIEW_REQUIRED removes label!
    st.has_queue_label.store(true, Ordering::SeqCst);
    pat_poller.poll_repo("acme/r357").await.unwrap();
    assert_eq!(st.merged_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        pat_poller
            .cursors
            .read()
            .await
            .handled_merge_comment_id
            .get("acme/r357#1")
            .copied(),
        Some(10),
        "unseen head B must absorb pre-existing /merge comment id 10"
    );
    assert!(
        st.removed_labels
            .lock()
            .await
            .iter()
            .any(|l| l == "sumex:queue"),
        "sumex:queue must be removed when run decision is HUMAN_REVIEW_REQUIRED"
    );
    pat_poller.poll_repo("acme/r357").await.unwrap();
    assert_eq!(
        pat_poller.telemetry.read().await.manual_reruns_triggered,
        0,
        "stale /merge without timestamps must not trigger rerun after unseen head B"
    );

    // 2. pending_comment_absorb_heads mismatch still processes /recheck; exact match absorbs & returns None.
    st.comments.lock().await.push(serde_json::json!({
        "id": 20,
        "body": "/recheck",
        "author_association": "OWNER",
        "user": { "login": "writer_u", "type": "User" }
    }));
    pat_poller
        .pending_comment_absorb_heads
        .write()
        .await
        .insert("acme/r357#1".into(), "other_sha".into());
    assert!(matches!(
        pat_poller
            .check_pr_comment_commands("acme/r357", 1, &sha_b, None)
            .await,
        Some(PrCommentTrigger::Recheck)
    ));
    st.comments.lock().await.push(serde_json::json!({
        "id": 21,
        "body": "/recheck",
        "author_association": "OWNER",
        "user": { "login": "writer_u", "type": "User" }
    }));
    pat_poller
        .pending_comment_absorb_heads
        .write()
        .await
        .insert("acme/r357#1".into(), sha_b.clone());
    assert!(
        pat_poller
            .check_pr_comment_commands("acme/r357", 1, &sha_b, None)
            .await
            .is_none()
    );
    assert!(
        !pat_poller
            .pending_comment_absorb_heads
            .read()
            .await
            .contains_key("acme/r357#1")
    );

    // 3. /test login normalization across ticks: non-empty login preserved; blank login -> "unknown".
    st.comments.lock().await.push(serde_json::json!({
        "id": 30,
        "body": "/test ok",
        "author_association": "CONTRIBUTOR",
        "user": { "login": "ext_user", "type": "User" }
    }));
    assert!(
        pat_poller
            .check_pr_comment_commands("acme/r357", 1, &sha_b, None)
            .await
            .is_none()
    );
    pat_poller
        .etags
        .write()
        .await
        .remove("pr-comments:acme/r357:1");
    st.comments.lock().await.push(serde_json::json!({
        "id": 31,
        "body": "/test ok",
        "author_association": "CONTRIBUTOR",
        "user": { "login": "   ", "type": "User" }
    }));
    assert!(
        pat_poller
            .check_pr_comment_commands("acme/r357", 1, &sha_b, None)
            .await
            .is_none()
    );
    let audit_txt = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        audit_txt.contains("ext_user"),
        "expected ext_user in audit log: {audit_txt}"
    );
    assert!(
        audit_txt.contains("unknown"),
        "expected blank login normalized to unknown in audit log: {audit_txt}"
    );

    // 4. send_github_request_with_401_retry:
    //    - PAT poller (app_auth=None): single 401 -> 1 hit, Err.
    st.perm_mode.store(2, Ordering::SeqCst);
    st.perm_hits.store(0, Ordering::SeqCst);
    assert!(
        pat_poller
            .fetch_collaborator_permission("acme/r357", "writer_u", Some("stale"))
            .await
            .is_err()
    );
    assert_eq!(st.perm_hits.load(Ordering::SeqCst), 1);

    //    - GitHub App poller: transient 401 then 200 -> 2 hits, Ok(Some(true)).
    let key_out = std::process::Command::new("openssl")
        .args(["genrsa", "2048"])
        .output()
        .expect("openssl genrsa");
    assert!(key_out.status.success());
    let app_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/r357".into()],
            token: None,
            app_auth: Some(GitHubAppAuth {
                app_id: "777".into(),
                private_key_pem: key_out.stdout,
                installation_id: Some(888),
            }),
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: data_dir.path().join("mirrors-app"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    );
    st.perm_mode.store(1, Ordering::SeqCst);
    st.perm_hits.store(0, Ordering::SeqCst);
    assert_eq!(
        app_poller
            .fetch_collaborator_permission("acme/r357", "writer_u", Some("stale"))
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(st.perm_hits.load(Ordering::SeqCst), 2);

    //    - GitHub App poller: persistent 401 -> bounded to 2 hits, Err.
    st.perm_mode.store(2, Ordering::SeqCst);
    st.perm_hits.store(0, Ordering::SeqCst);
    assert!(
        app_poller
            .fetch_collaborator_permission("acme/r357", "writer_u", Some("stale"))
            .await
            .is_err()
    );
    assert_eq!(st.perm_hits.load(Ordering::SeqCst), 2);

    srv.abort();
}

#[tokio::test]
async fn issue_360_on_demand_lifecycle_isolation_fifo_feedback_and_labels() {
    use super::sticky_comment::{STICKY_EVIDENCE_MARKER, STICKY_ON_DEMAND_MARKER};
    use axum::{
        Router,
        extract::{Path as AxumPath, State},
        http::{HeaderMap, StatusCode},
        routing::{get, patch, post},
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::Mutex;

    let dir = tempfile::tempdir().unwrap();
    let repos_root = dir.path().join("repos");
    let bare_repo = repos_root.join("acme/od360.git");
    std::fs::create_dir_all(&bare_repo).unwrap();
    let work_repo = dir.path().join("work");
    std::fs::create_dir_all(work_repo.join(".sumex")).unwrap();

    let run_git = |cwd: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&bare_repo, &["init", "--bare", "-b", "main"]);
    run_git(&work_repo, &["init", "-b", "main"]);
    run_git(&work_repo, &["config", "user.email", "test@sumex.local"]);
    run_git(&work_repo, &["config", "user.name", "Sumex Test"]);
    std::fs::write(
        work_repo.join(".sumex/pipeline.ts"),
        r#"
        import { definePipeline, step } from "@sumex/sdk";
        export default definePipeline({
            name: "od360",
            steps: [
                step("prep", { command: ["true"], stage: "pre_pr" }),
                step("unit", { command: ["true"], stage: "pre_pr", depends_on: ["prep"] }),
                step("step-a", { command: ["true"], stage: "pre_pr", on_demand: true, depends_on: ["prep"] }),
                step("step-b", { command: ["true"], stage: "pre_pr", on_demand: true, depends_on: ["prep"] }),
                step("release-pub", { command: ["true"], stage: "release" }),
            ],
        });
        "#,
    )
    .unwrap();
    run_git(&work_repo, &["add", "."]);
    run_git(&work_repo, &["commit", "-m", "init"]);
    let head_sha = run_git(&work_repo, &["rev-parse", "HEAD"]);
    run_git(
        &work_repo,
        &["remote", "add", "origin", &bare_repo.to_string_lossy()],
    );
    run_git(&work_repo, &["push", "origin", "main"]);

    type RecordedCommentWrites = Arc<Mutex<Vec<(String, Option<u64>, String)>>>;

    #[derive(Clone)]
    struct Od360State {
        head_sha: String,
        comments: Arc<Mutex<Vec<serde_json::Value>>>,
        comments_etag: Arc<Mutex<String>>,
        posted_comments: RecordedCommentWrites,
        posted_checks: Arc<Mutex<Vec<String>>>,
        posted_statuses: Arc<Mutex<Vec<(String, String)>>>,
        next_check_id: Arc<AtomicU64>,
        next_comment_id: Arc<AtomicU64>,
        comment_gets: Arc<AtomicU64>,
    }
    let st = Od360State {
        head_sha: head_sha.clone(),
        comments: Arc::new(Mutex::new(Vec::new())),
        comments_etag: Arc::new(Mutex::new("\"cm-1\"".into())),
        posted_comments: Arc::new(Mutex::new(Vec::new())),
        posted_checks: Arc::new(Mutex::new(Vec::new())),
        posted_statuses: Arc::new(Mutex::new(Vec::new())),
        next_check_id: Arc::new(AtomicU64::new(100)),
        next_comment_id: Arc::new(AtomicU64::new(900)),
        comment_gets: Arc::new(AtomicU64::new(0)),
    };

    let app = Router::new()
        .route(
            "/user",
            get(|| async {
                (
                    StatusCode::OK,
                    HeaderMap::new(),
                    serde_json::json!({ "login": "sumex[bot]" }).to_string(),
                )
            }),
        )
        .route(
            "/repos/acme/od360/pulls",
            get(|State(st): State<Od360State>| async move {
                let body = serde_json::json!([{
                    "number": 11,
                    "title": "issue 360 PR",
                    "state": "open",
                    "author_association": "OWNER",
                    "user": { "login": "fike", "type": "User" },
                    "head": { "sha": st.head_sha, "ref": "feat", "repo": { "full_name": "acme/od360" } },
                    "base": { "sha": st.head_sha, "ref": "main", "repo": { "full_name": "acme/od360" } }
                }])
                .to_string();
                (StatusCode::OK, HeaderMap::new(), body)
            }),
        )
        .route(
            "/repos/acme/od360/issues/11/comments",
            get(|State(st): State<Od360State>, headers: HeaderMap| async move {
                st.comment_gets.fetch_add(1, Ordering::SeqCst);
                let etag = st.comments_etag.lock().await.clone();
                if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some(etag.as_str())
                {
                    return (StatusCode::NOT_MODIFIED, HeaderMap::new(), String::new());
                }
                let mut h = HeaderMap::new();
                h.insert("etag", etag.parse().unwrap());
                let body = serde_json::Value::Array(st.comments.lock().await.clone()).to_string();
                (StatusCode::OK, h, body)
            })
            .post(|State(st): State<Od360State>, axum::Json(v): axum::Json<serde_json::Value>| async move {
                let id = st.next_comment_id.fetch_add(1, Ordering::SeqCst);
                let body = v["body"].as_str().unwrap_or_default().to_string();
                st.posted_comments.lock().await.push(("POST".into(), Some(id), body.clone()));
                st.comments.lock().await.push(serde_json::json!({
                    "id": id,
                    "body": body,
                    "user": { "login": "sumex[bot]", "type": "Bot" }
                }));
                (
                    StatusCode::CREATED,
                    serde_json::json!({ "id": id, "html_url": format!("https://github.com/acme/od360/pull/11#issuecomment-{id}") }).to_string(),
                )
            }),
        )
        .route(
            "/repos/acme/od360/issues/comments/{id}",
            patch(|State(st): State<Od360State>, AxumPath(id): AxumPath<u64>, axum::Json(v): axum::Json<serde_json::Value>| async move {
                let body = v["body"].as_str().unwrap_or_default().to_string();
                st.posted_comments.lock().await.push(("PATCH".into(), Some(id), body.clone()));
                for c in st.comments.lock().await.iter_mut() {
                    if c.get("id").and_then(|x| x.as_u64()) == Some(id) {
                        c["body"] = serde_json::Value::String(body.clone());
                    }
                }
                (
                    StatusCode::OK,
                    serde_json::json!({ "id": id, "html_url": format!("https://github.com/acme/od360/pull/11#issuecomment-{id}") }).to_string(),
                )
            }),
        )
        .route(
            "/repos/acme/od360/collaborators/{login}/permission",
            get(|| async {
                (
                    StatusCode::OK,
                    serde_json::json!({ "permission": "admin", "role_name": "admin" }).to_string(),
                )
            }),
        )
        .route(
            "/repos/acme/od360/statuses/{sha}",
            post(|State(st): State<Od360State>, axum::Json(v): axum::Json<serde_json::Value>| async move {
                st.posted_statuses.lock().await.push((
                    v["context"].as_str().unwrap_or_default().to_string(),
                    v["state"].as_str().unwrap_or_default().to_string(),
                ));
                (StatusCode::CREATED, "{}".to_string())
            }),
        )
        .route(
            "/repos/acme/od360/check-runs",
            post(|State(st): State<Od360State>, axum::Json(v): axum::Json<serde_json::Value>| async move {
                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                    st.posted_checks.lock().await.push(name.to_string());
                }
                let id = st.next_check_id.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::CREATED,
                    serde_json::json!({ "id": id, "html_url": format!("https://github.com/acme/od360/runs/{id}") }).to_string(),
                )
            })
            .get(|| async move {
                (StatusCode::OK, serde_json::json!({ "check_runs": [] }).to_string())
            }),
        )
        .route(
            "/repos/acme/od360/check-runs/{id}",
            patch(|AxumPath(id): AxumPath<u64>, axum::Json(_): axum::Json<serde_json::Value>| async move {
                (
                    StatusCode::OK,
                    serde_json::json!({ "id": id, "html_url": format!("https://github.com/acme/od360/runs/{id}") }).to_string(),
                )
            }),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = AuditLog::open(audit_path.clone()).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/od360".into()],
            token: Some("pat_od360".into()),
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
    .with_recheck_comments(true)
    .with_per_step_checks(true);

    // Poll 1: routine pre_pr creates routine sticky comment + checks.
    poller.poll_repo("acme/od360").await.unwrap();
    let routine_comment_id = {
        let posted = st.posted_comments.lock().await;
        assert_eq!(posted.len(), 1);
        assert!(posted[0].2.starts_with(STICKY_EVIDENCE_MARKER));
        posted[0].1.unwrap()
    };
    st.posted_comments.lock().await.clear();
    st.posted_checks.lock().await.clear();
    st.posted_statuses.lock().await.clear();

    // Simulate open circuit breaker / active backoff in pr_failures.
    let fail_key = ("acme/od360".to_string(), 11u64, head_sha.clone());
    poller.pr_failures.write().await.insert(
        fail_key.clone(),
        PrFailureBackoff {
            attempts: poller.max_pr_failure_attempts,
            next_retry_ms: u64::MAX / 2,
            ..Default::default()
        },
    );

    // Poll 2: trusted OWNER requests rejected release-pub -> bypasses backoff, posts feedback on ON_DEMAND marker,
    // does NOT increment manual_reruns_triggered, does NOT touch routine comment/checks/pr_failures.
    *st.comments_etag.lock().await = "\"cm-2\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 10,
        "body": "/test release-pub",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    poller.poll_repo("acme/od360").await.unwrap();
    assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 0);
    assert!(st.posted_checks.lock().await.is_empty());
    assert!(st.posted_statuses.lock().await.is_empty());
    let od_reject_comment_id = {
        let posted = st.posted_comments.lock().await;
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].0, "POST");
        assert_ne!(posted[0].1, Some(routine_comment_id));
        assert!(posted[0].2.starts_with(STICKY_ON_DEMAND_MARKER));
        assert!(posted[0].2.contains("REJECTED") && posted[0].2.contains("release-pub"));
        posted[0].1.unwrap()
    };
    assert_eq!(
        poller
            .pr_failures
            .read()
            .await
            .get(&fail_key)
            .map(|b| b.attempts),
        Some(poller.max_pr_failure_attempts)
    );
    st.posted_comments.lock().await.clear();

    // Poll 3: 3 untrusted CONTRIBUTOR /test comments -> coalesced to 1 audit entry, zero GitHub comments.
    *st.comments_etag.lock().await = "\"cm-3\"".into();
    for id in [11u64, 12, 13] {
        st.comments.lock().await.push(serde_json::json!({
            "id": id,
            "body": "/test step-a",
            "author_association": "CONTRIBUTOR",
            "user": { "login": "spammer", "type": "User" }
        }));
    }
    poller.poll_repo("acme/od360").await.unwrap();
    assert!(st.posted_comments.lock().await.is_empty());
    let untrusted_lines = std::fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .filter(|l| l.contains("untrusted_commenter"))
        .count();
    assert_eq!(
        untrusted_lines, 1,
        "untrusted spam must coalesce to 1 audit entry per tick"
    );
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .handled_test_comment_id
            .get("acme/od360#11")
            .copied(),
        Some(13)
    );

    // Poll 4 & 5: two trusted /test comments in ONE poll -> FIFO execution, ETag cleared until drained,
    // routine checks/status/comment untouched, circuit breaker STILL open and bypassed for both.
    *st.comments_etag.lock().await = "\"cm-4\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 14,
        "body": "/test step-a",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    st.comments.lock().await.push(serde_json::json!({
        "id": 15,
        "body": "/test step-b",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));

    poller.poll_repo("acme/od360").await.unwrap();
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .handled_test_comment_id
            .get("acme/od360#11")
            .copied(),
        Some(14)
    );
    assert!(
        !poller
            .etags
            .read()
            .await
            .contains_key("pr-comments:acme/od360:11"),
        "ETag must not be cached while another /test comment remains"
    );
    assert!(
        st.posted_checks
            .lock()
            .await
            .iter()
            .any(|c| c == "Sumex CI (On-Demand) / step-a")
    );
    assert!(
        !st.posted_checks
            .lock()
            .await
            .iter()
            .any(|c| c == "Sumex CI (On-Demand) / step-b")
    );
    assert!(
        !st.posted_checks
            .lock()
            .await
            .iter()
            .any(|c| c == "Sumex CI / unit")
    );
    assert!(
        st.posted_statuses
            .lock()
            .await
            .iter()
            .all(|(ctx, _)| ctx.starts_with("Sumex CI (On-Demand)"))
    );
    {
        let posted = st.posted_comments.lock().await;
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].0, "PATCH");
        assert_eq!(posted[0].1, Some(od_reject_comment_id));
        assert!(posted[0].2.starts_with(STICKY_ON_DEMAND_MARKER));
    }
    st.posted_comments.lock().await.clear();
    st.posted_checks.lock().await.clear();
    st.posted_statuses.lock().await.clear();

    // Poll 5 picks up comment 15 automatically even though comments ETag did not change.
    poller.poll_repo("acme/od360").await.unwrap();
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .handled_test_comment_id
            .get("acme/od360#11")
            .copied(),
        Some(15)
    );
    assert!(
        st.posted_checks
            .lock()
            .await
            .iter()
            .any(|c| c == "Sumex CI (On-Demand) / step-b")
    );
    assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 2);
    assert_eq!(
        poller
            .pr_failures
            .read()
            .await
            .get(&fail_key)
            .map(|b| b.attempts),
        Some(poller.max_pr_failure_attempts)
    );

    // Poll 6: after draining, ETag is cached again.
    poller.poll_repo("acme/od360").await.unwrap();
    assert_eq!(
        poller
            .etags
            .read()
            .await
            .get("pr-comments:acme/od360:11")
            .map(String::as_str),
        Some("\"cm-4\"")
    );

    // Poll 7 & 8: /recheck and /test in the same poll -> /recheck clears ETag so /test runs next poll.
    st.posted_comments.lock().await.clear();
    st.posted_checks.lock().await.clear();
    st.posted_statuses.lock().await.clear();
    *st.comments_etag.lock().await = "\"cm-5\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 20,
        "body": "/recheck",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    st.comments.lock().await.push(serde_json::json!({
        "id": 21,
        "body": "/test step-a",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    poller.poll_repo("acme/od360").await.unwrap();
    assert!(
        st.posted_checks
            .lock()
            .await
            .iter()
            .any(|c| c == "Sumex CI / unit")
    );
    assert!(
        !poller
            .etags
            .read()
            .await
            .contains_key("pr-comments:acme/od360:11"),
        "ETag must not be cached when /recheck leaves /test pending"
    );
    st.posted_checks.lock().await.clear();
    st.posted_statuses.lock().await.clear();
    poller.poll_repo("acme/od360").await.unwrap();
    assert!(
        st.posted_checks
            .lock()
            .await
            .iter()
            .any(|c| c == "Sumex CI (On-Demand) / step-a")
    );
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .handled_recheck_comment_id
            .get("acme/od360#11")
            .copied(),
        Some(20)
    );
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .handled_test_comment_id
            .get("acme/od360#11")
            .copied(),
        Some(21)
    );

    // On-demand upsert must NOT advance handled_recheck_comment_id.
    *st.comments_etag.lock().await = "\"cm-6\"".into();
    st.comments.lock().await.push(serde_json::json!({
        "id": 30,
        "body": "/recheck",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    poller
        .upsert_pr_evidence_comment_with_marker(
            "acme/od360",
            11,
            &format!("{STICKY_ON_DEMAND_MARKER}\nupdate"),
            STICKY_ON_DEMAND_MARKER,
        )
        .await
        .unwrap();
    assert_eq!(
        poller
            .cursors
            .read()
            .await
            .handled_recheck_comment_id
            .get("acme/od360#11")
            .copied(),
        Some(20)
    );

    // On-demand runner error must leave routine Sumex CI checks/statuses and pr_failures untouched.
    let broken_poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/od360".into()],
            token: Some("pat_od360".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: format!("http://{addr}"),
            git_clone_base_url: dir
                .path()
                .join("nonexistent-repos")
                .to_string_lossy()
                .to_string(),
            mirrors_dir: dir.path().join("broken-mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    )
    .with_recheck_comments(true)
    .with_per_step_checks(true);
    broken_poller
        .seen_shas
        .write()
        .await
        .insert(("acme/od360".into(), head_sha.clone()));
    broken_poller.cursors.write().await.seen_pr_keys.insert((
        "acme/od360".into(),
        11,
        head_sha.clone(),
        head_sha.clone(),
    ));
    broken_poller
        .advance_handled_recheck_comment_id("acme/od360", 11, 30)
        .await;
    broken_poller
        .advance_handled_test_comment_id("acme/od360", 11, 21)
        .await;
    st.comments.lock().await.push(serde_json::json!({
        "id": 31,
        "body": "/test step-a",
        "author_association": "OWNER",
        "user": { "login": "fike", "type": "User" }
    }));
    st.posted_checks.lock().await.clear();
    st.posted_statuses.lock().await.clear();
    broken_poller.poll_repo("acme/od360").await.unwrap();
    assert!(broken_poller.pr_failures.read().await.is_empty());
    assert!(
        st.posted_statuses
            .lock()
            .await
            .iter()
            .all(|(ctx, _)| ctx == "Sumex CI (On-Demand)"),
        "on-demand runner error must not touch routine Sumex CI status: {:?}",
        *st.posted_statuses.lock().await
    );
    assert!(
        st.posted_checks
            .lock()
            .await
            .iter()
            .all(|c| c == "Sumex CI (On-Demand)"),
        "on-demand runner error must not touch routine Sumex CI check: {:?}",
        *st.posted_checks.lock().await
    );

    srv.abort();
}
