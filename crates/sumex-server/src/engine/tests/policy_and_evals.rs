// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn diagnostics_redacts_secrets_from_events_and_persisted_runs() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();

    let vault_secret = format!("sumex_vault_{}", "z".repeat(24));
    let mut vault = SecretVault::new();
    vault.insert("TEST_SECRET", &vault_secret);

    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        vault,
    );

    let pipeline_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "diag-redact",
  steps: [
    step("check", {
      cache_policy: "disabled",
      distiller: "cargo",
      command: ["sh", "-c", "cat err.json && exit 1"]
    })
  ]
});"#;
    let source_rs =
        format!("pub fn helper_{vault_secret}() -> &'static str {{\n    \"{vault_secret}\"\n}}\n");
    let cargo_json = serde_json::json!({
        "reason": "compiler-message",
        "message": {
            "level": "error",
            "message": "mismatched types",
            "code": { "code": "E0308" },
            "spans": [{
                "file_name": "src/lib.rs",
                "line_start": 2,
                "column_start": 5,
                "line_end": 2,
                "is_primary": true
            }],
            "children": [{ "level": "help", "message": "return an integer" }]
        }
    })
    .to_string();

    let (ev_tx, mut ev_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
    let res = engine
        .execute_patch_with_events(
            PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![
                    sumex_core::FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: pipeline_ts.as_bytes().to_vec(),
                        mode: None,
                    },
                    sumex_core::FileDelta {
                        path: "src/lib.rs".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: source_rs.into_bytes(),
                        mode: None,
                    },
                    sumex_core::FileDelta {
                        path: "err.json".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: format!("{cargo_json}\n").into_bytes(),
                        mode: None,
                    },
                ],
                actor: AuditActor {
                    kind: "HUMAN".into(),
                    identity: "tester".into(),
                    model_name: None,
                    model_version: None,
                    session_id: None,
                    origin_ref: None,
                },
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            },
            Some(ev_tx),
        )
        .await
        .unwrap();

    assert_eq!(res.state, "FAILED");
    assert!(!res.diagnostics.is_empty());
    let res_json = serde_json::to_string(&res.diagnostics).unwrap();
    assert!(
        !res_json.contains(&vault_secret),
        "res diagnostics leaked vault secret: {res_json}"
    );

    let stored = engine.get_run(&res.run_id).await.unwrap().unwrap();
    let stored_json = serde_json::to_string(&stored.diagnostics).unwrap();
    assert!(!stored_json.contains(&vault_secret));

    let mut saw_diag_event = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if let Some(pb::run_event::Payload::DiagnosticsReady(d)) = ev.payload {
            saw_diag_event = true;
            assert!(!d.distilled_json.contains(&vault_secret));
        }
    }
    assert!(saw_diag_event);

    // Also test `redact_diagnostics` across every diagnostic field.
    let mut synthetic = DistilledDiagnostics {
        schema_version: "1.0".into(),
        run_id: "r".into(),
        step_id: "s".into(),
        flakiness: sumex_distill::FlakinessReport {
            verified_deterministic: true,
            reexecutions: 0,
            flaky_detected: false,
        },
        compression: sumex_distill::CompressionStats {
            raw_bytes: 10,
            distilled_bytes: 10,
            compression_ratio: 0.0,
            estimated_tokens_saved: 0,
        },
        raw_log_cas_hash: "sha256:0".into(),
        diagnostics: vec![sumex_distill::DistilledDiagnostic {
            id: "1".into(),
            severity: "error".into(),
            category: "compile_error".into(),
            code: None,
            file: Some("src/lib.rs".into()),
            line: Some(1),
            column: None,
            end_line: None,
            symbol_signature: Some(format!("fn {vault_secret}()")),
            ast_context: Some(sumex_distill::AstContext {
                enclosing_symbol: Some(format!("fn {vault_secret}()")),
                snippet: format!("let x = \"{vault_secret}\";"),
            }),
            message: format!("err {vault_secret}"),
            clean_stack_trace: vec![format!("at {vault_secret}")],
            hint: Some(format!("try {vault_secret}")),
        }],
        truncated_count: 0,
        workdir: None,
    };
    redact_diagnostics(&mut synthetic, &engine.secrets);
    let red_json = serde_json::to_string(&synthetic).unwrap();
    assert!(!red_json.contains(&vault_secret));
}

#[tokio::test]
async fn execute_patch_in_dir_runs_trusted_mirror_outside_repo_root() {
    let outer = tempfile::tempdir().unwrap();
    let configured_root = outer.path().join("repos");
    let mirror_dir = outer.path().join("mirrors/acme__demo.git");
    std::fs::create_dir_all(&configured_root).unwrap();
    std::fs::create_dir_all(mirror_dir.join(".sumex")).unwrap();
    std::fs::write(
        mirror_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mirror-test",
  steps: [step("check", { cache_policy: "disabled", command: ["cat", "mirror_marker.txt"] })]
});"#,
    )
    .unwrap();
    std::fs::write(mirror_dir.join("mirror_marker.txt"), "trusted-mirror\n").unwrap();

    let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        Some(configured_root),
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let sub = PatchSubmission {
        repo_id: mirror_dir.to_string_lossy().to_string(),
        base_commit: String::new(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: AuditActor {
            kind: "SYSTEM".into(),
            identity: "mirror-test".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        },
        target_steps: vec![],
        stages: vec![Stage::PrePr],
        speculative_queue: false,
        preapplied_diff: false,
    };

    // Untrusted `execute_patch` must NOT resolve mirror outside `repo_root`.
    assert!(engine.resolve_repo_path(&sub.repo_id).is_none());
    let untrusted_err = engine.execute_patch(sub.clone()).await.unwrap_err();
    assert!(
        untrusted_err
            .to_string()
            .contains("missing .sumex/pipeline.ts")
    );

    // Trusted `execute_patch_in_dir` executes the mirror explicitly.
    let res = engine.execute_patch_in_dir(sub, mirror_dir).await.unwrap();
    assert_eq!(res.state, "PASSED");
}

#[tokio::test]
async fn execute_patch_with_options_pins_trusted_pipeline_escalates_risk_and_fails_closed() {
    let outer = tempfile::tempdir().unwrap();
    let repo_dir = outer.path().join("repo");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();

    let base_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "base-trusted",
  steps: [step("base-gate", { cache_policy: "disabled", command: ["sh", "-c", "test -f expected_base_only.txt"] })]
});"#;
    let fork_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "fork-tampered",
  steps: [step("evil-bypass", { cache_policy: "disabled", env_allowlist: ["GITHUB_TOKEN"], command: ["true"] })]
});"#;

    // Simulate a PR head directory where attacker replaced `.sumex/pipeline.ts` with `fork_pipeline`.
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), fork_pipeline).unwrap();

    let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let diff_touching_pipeline = concat!(
        "diff --git a/.sumex/pipeline.ts b/.sumex/pipeline.ts\n",
        "--- a/.sumex/pipeline.ts\n",
        "+++ b/.sumex/pipeline.ts\n",
        "@@ -1 +1 @@\n",
        "-base\n",
        "+fork\n",
    );

    let sub = PatchSubmission {
        repo_id: repo_dir.to_string_lossy().to_string(),
        base_commit: String::new(),
        unified_diff: diff_touching_pipeline.to_string(),
        extra_files: vec![],
        actor: AuditActor {
            kind: "HUMAN".into(),
            identity: "external-contributor".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        },
        target_steps: vec![],
        stages: vec![Stage::PrePr],
        speculative_queue: false,
        preapplied_diff: true,
    };

    // 1. With trusted base pipeline pinned: must run `base-gate` (which fails because
    // `expected_base_only.txt` is absent), NOT `evil-bypass`, escalate to `High` risk,
    // require human review, and record `UNTRUSTED_FORK_PR_PIPELINE_PINNED`.
    let res = engine
        .execute_patch_with_options(
            sub.clone(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.clone()),
                trusted_pipeline_ts: Some(base_pipeline.to_string()),
                force_high_risk_isolation: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

    assert_eq!(res.state, "FAILED");
    assert_eq!(res.steps.len(), 1);
    assert_eq!(res.steps[0].step_id, "base-gate");
    assert_eq!(res.policy.risk_level, sumex_policy::RiskLevel::High);
    assert_eq!(
        res.policy.decision,
        sumex_policy::PolicyDecision::HumanReviewRequired
    );
    assert!(
        res.policy
            .violations
            .contains(&"UNTRUSTED_FORK_PR_PIPELINE_PINNED".to_string()),
        "violations={:?}",
        res.policy.violations
    );

    // 2. Clean untrusted fork PR (did not touch `.sumex/pipeline.ts`) still escalates to High
    // without recording `UNTRUSTED_FORK_PR_PIPELINE_PINNED`.
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), base_pipeline).unwrap();
    std::fs::write(repo_dir.join("expected_base_only.txt"), "ok\n").unwrap();
    let mut clean_sub = sub.clone();
    clean_sub.unified_diff =
        "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b\n"
            .to_string();
    let clean_res = engine
        .execute_patch_with_options(
            clean_sub,
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.clone()),
                trusted_pipeline_ts: Some(base_pipeline.to_string()),
                force_high_risk_isolation: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(clean_res.state, "PASSED");
    assert_eq!(clean_res.policy.risk_level, sumex_policy::RiskLevel::High);
    assert!(
        !clean_res
            .policy
            .violations
            .contains(&"UNTRUSTED_FORK_PR_PIPELINE_PINNED".to_string())
    );

    // 3. Symlink `.sumex/pipeline.ts` in workspace must never be followed when pinning base pipeline.
    #[cfg(unix)]
    {
        let outside_target = outer.path().join("outside_secret.txt");
        std::fs::write(&outside_target, "do-not-overwrite\n").unwrap();
        let symlink_ws = outer.path().join("symlink_ws");
        std::fs::create_dir_all(symlink_ws.join(".sumex")).unwrap();
        std::os::unix::fs::symlink(&outside_target, symlink_ws.join(".sumex/pipeline.ts")).unwrap();
        overwrite_trusted_pipeline_ts(&symlink_ws, base_pipeline).unwrap();
        assert_eq!(
            std::fs::read_to_string(&outside_target).unwrap(),
            "do-not-overwrite\n"
        );
        assert!(
            !std::fs::symlink_metadata(symlink_ws.join(".sumex/pipeline.ts"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    // 4. Untrusted PR when base has NO `.sumex/pipeline.ts` must fail closed even if fork added one.
    let missing_err = engine
        .execute_patch_with_options(
            sub,
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir),
                trusted_pipeline_ts: None,
                force_high_risk_isolation: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(
        missing_err
            .to_string()
            .contains("trusted .sumex/pipeline.ts"),
        "unexpected error: {missing_err}"
    );
}

#[tokio::test]
async fn wave_a2_untrusted_fork_run_skips_action_cache_writes() {
    let outer = tempfile::tempdir().unwrap();
    let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );
    let repo_dir = outer.path().join("repo");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(repo_dir.join("lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "fork-ro-cas",
  steps: [
    step("api", {
      inputs: ["lib.rs"],
      cache_policy: "read_write",
      command: ["true"],
    }),
    step("check", {
      depends_on: ["api"],
      inputs: ["lib.rs"],
      interface_inputs: ["lib.rs"],
      cache_policy: "read_write",
      ast_early_cutoff: { enabled: true },
      outputs: ["out.txt"],
      command: ["sh", "-c", "printf 'ok' > out.txt"],
    }),
  ],
});
"#;
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), pipeline).unwrap();
    let run_git = |args: &[&str]| {
        assert!(
            std::process::Command::new("git")
                .current_dir(&repo_dir)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@example.com")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@example.com")
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "init"]);

    let sub = PatchSubmission {
        repo_id: repo_dir.to_string_lossy().into_owned(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: AuditActor {
            kind: "HUMAN".into(),
            identity: "fork-user".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        },
        target_steps: vec![],
        stages: vec![Stage::PrePr],
        preapplied_diff: false,
        speculative_queue: false,
    };
    let fork_res = engine
        .execute_patch_with_options(
            sub.clone(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.clone()),
                trusted_pipeline_ts: Some(pipeline.into()),
                force_high_risk_isolation: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(fork_res.state, "PASSED");
    let fork_check = fork_res
        .steps
        .iter()
        .find(|s| s.step_id == "check")
        .unwrap();
    assert_eq!(fork_check.cache_hit, "NONE");
    assert!(
        !fork_check.output_digests.is_empty(),
        "SLSA output digests should still be collected on untrusted runs"
    );

    // Subsequent trusted run must NOT hit an action cache entry written by the fork PR.
    let trusted_res = engine
        .execute_patch_with_options(
            sub.clone(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.clone()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(trusted_res.state, "PASSED");
    assert!(trusted_res.steps.iter().all(|s| s.cache_hit == "NONE"));

    // Confirm action keys match: a third trusted run hits EXACT_CAS populated by run #2.
    let cached_res = engine
        .execute_patch_with_options(
            sub,
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(cached_res.state, "PASSED");
    assert!(cached_res.steps.iter().all(|s| s.cache_hit == "EXACT_CAS"));
}

#[tokio::test]
async fn issue_114_and_116_red_engine_outputs_cas_unknown_target_evals_and_wave_abort() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let outer = tempfile::tempdir().unwrap();
    let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();

    let captured_eval_body = Arc::new(tokio::sync::Mutex::new(String::new()));
    let captured_c = captured_eval_body.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eval_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let c = captured_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                *c.lock().await = req_text.clone();
                let resp = if req_text.contains("FORCE_500_EVAL") {
                    "HTTP/1.1 500 ERR\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom"
                        .to_string()
                } else {
                    let body = serde_json::json!({
                        "choices": [{ "message": { "content": r#"{"passed":true,"score":0.95,"reasoning":"ok"}"# } }]
                    })
                    .to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let eval_client = EvalClient::new(sumex_distill::EvalConfig {
        base_url: format!("http://{eval_addr}/v1"),
        model: "judge".into(),
        api_key: None,
        allowed_models: vec![],
    });
    let mut secrets = SecretVault::new();
    let leaked_eval_tok = format!("tok_{}_eval_secret", "xyz");
    secrets.insert("EVAL_SECRET", &leaked_eval_tok);

    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        Some(eval_client),
        secrets,
    );

    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };

    // 1. Unknown target_steps must return Err instead of silently passing.
    let pipeline = r#"import { definePipeline, step, evalStep } from "@sumex/sdk";
export default definePipeline({
  name: "outputs-eval",
  steps: [
    step("gen", {
      inputs: ["seed.txt"],
      command: ["install", "-D", "-m", "755", "seed.txt", "target/release/tool"],
      outputs: ["target/release/tool"]
    }),
    step("consume", {
      depends_on: ["gen"],
      inputs: ["target/release/tool", "consume.flag"],
      command: ["test", "-x", "target/release/tool"]
    })
  ],
  evals: [
    evalStep("judge", { rubric: "review", blocking: true })
  ]
});"#;
    let deltas = vec![
        sumex_core::FileDelta {
            path: ".sumex/pipeline.ts".into(),
            op: sumex_core::FileDeltaOp::Upsert,
            content: pipeline.as_bytes().to_vec(),
            mode: None,
        },
        sumex_core::FileDelta {
            path: "seed.txt".into(),
            op: sumex_core::FileDeltaOp::Upsert,
            content: b"tool-bin".to_vec(),
            mode: None,
        },
        sumex_core::FileDelta {
            path: "consume.flag".into(),
            op: sumex_core::FileDeltaOp::Upsert,
            content: b"v1".to_vec(),
            mode: None,
        },
    ];

    assert!(
        engine
            .execute_patch(PatchSubmission {
                repo_id: "r1".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: deltas.clone(),
                actor: actor.clone(),
                stages: vec![],
                target_steps: vec!["no_such_step".into()],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .is_err(),
        "unknown target_steps must be rejected"
    );

    // 2. First run builds `target/release/tool`; second run (cache hit on `gen`, miss on `consume`)
    // must restore `target/release/tool` from CAS onto workspace before running `consume`.
    let r1 = engine
        .execute_patch(PatchSubmission {
            repo_id: "r1".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: deltas.clone(),
            actor: actor.clone(),
            stages: vec![],
            target_steps: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(r1.state, "PASSED");

    let mut deltas2 = deltas.clone();
    deltas2[2].content = b"v2".to_vec();
    let r2 = engine
        .execute_patch(PatchSubmission {
            repo_id: "r1".into(),
            base_commit: "HEAD".into(),
            unified_diff: format!("+nonsecret note {leaked_eval_tok}\n"),
            extra_files: deltas2,
            actor: actor.clone(),
            stages: vec![],
            target_steps: vec![],
            speculative_queue: false,
            preapplied_diff: true,
        })
        .await
        .unwrap();
    assert_eq!(r2.state, "PASSED");
    assert_eq!(r2.steps[0].cache_hit, "EXACT_CAS");
    assert_eq!(r2.steps[1].state, "PASSED");

    // SecretVault token must be redacted before reaching EvalClient.
    let sent_body = captured_eval_body.lock().await.clone();
    assert!(
        !sent_body.contains(&leaked_eval_tok),
        "EvalClient received unredacted secret: {sent_body}"
    );

    // 3. Blocking eval endpoint 500 error must fail closed (`state == FAILED`), never pass.
    let r3 = engine
        .execute_patch(PatchSubmission {
            repo_id: "r1".into(),
            base_commit: "HEAD".into(),
            unified_diff: "+FORCE_500_EVAL\n".into(),
            extra_files: deltas,
            actor,
            stages: vec![],
            target_steps: vec![],
            speculative_queue: false,
            preapplied_diff: true,
        })
        .await
        .unwrap();
    assert_eq!(r3.state, "FAILED", "blocking eval failure must fail run");
}

#[tokio::test]
async fn issue_116_wave_abort_blocked_events_eviction_cross_repo_and_eval_stages() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();

    let eval_calls = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let eval_calls_c = eval_calls.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eval_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let ec = eval_calls_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                ec.lock().await.push(req);
                let body = serde_json::json!({
                    "choices": [{ "message": { "content": r#"{"passed":true,"score":1.0,"reasoning":"ok"}"# } }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let eval_client = EvalClient::new(sumex_distill::EvalConfig {
        base_url: format!("http://{eval_addr}/v1"),
        model: "judge".into(),
        api_key: None,
        allowed_models: vec![],
    });
    let engine = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        Some(eval_client),
        SecretVault::new(),
    )
    .with_gc_max_age_secs(1234)
    .with_gc_runs_max_age_secs(Some(7200));
    assert_eq!(engine.gc_max_age_secs(), 1234);
    assert_eq!(engine.gc_runs_max_age_secs(), Some(7200));
    assert_eq!(engine.cached_session_attempt("nonexistent").await, None);

    let actor = AuditActor {
        kind: "AGENT".into(),
        identity: "bot".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };

    // 1. Wave error/timeout aborts & joins sibling tasks, persists FAILED run, releases SpeculativeMergeQueue, and evicts events.
    let abort_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "wave-abort",
  steps: [
    step("fast_timeout", { command: ["sleep", "5"], resources: { timeout_ms: 50 } }),
    step("slow_sibling", { command: ["sleep", "5"], resources: { timeout_ms: 10000 } })
  ]
});"#;
    let t_abort = std::time::Instant::now();
    let (abort_obs_tx, mut abort_obs_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
    let abort_err = engine
        .execute_patch_with_events(
            PatchSubmission {
                repo_id: "repo-abort".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: abort_pipeline.as_bytes().to_vec(),
                    mode: None,
                }],
                actor: actor.clone(),
                stages: vec![],
                target_steps: vec![],
                speculative_queue: true,
                preapplied_diff: false,
            },
            Some(abort_obs_tx),
        )
        .await
        .unwrap_err();
    assert!(abort_err.to_string().contains("timed out"));
    assert!(t_abort.elapsed() < std::time::Duration::from_secs(2));
    assert!(engine.events.read().unwrap().is_empty());
    assert!(
        engine
            .merge_queue
            .lock()
            .unwrap()
            .plan_speculative_batches(4)
            .is_empty()
    );
    let mut aborted_run_id = None;
    while let Ok(ev) = abort_obs_rx.try_recv() {
        if matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_))) {
            aborted_run_id = Some(ev.run_id);
        }
    }
    let persisted_failed = engine
        .get_run(&aborted_run_id.expect("wave abort must emit RunCompleted"))
        .await
        .unwrap()
        .expect("aborted run must be persisted");
    assert_eq!(persisted_failed.state, "FAILED");

    // 2. BLOCKED_BY_POLICY emits RunCompleted and evicts events.
    let (obs_tx, mut obs_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
    let dyn_secret = format!("ghp_{}", "a".repeat(36));
    let blocked = engine
        .execute_patch_with_events(
            PatchSubmission {
                repo_id: "repo-block".into(),
                base_commit: "HEAD".into(),
                unified_diff: format!("+{dyn_secret}\n"),
                extra_files: vec![],
                actor: actor.clone(),
                stages: vec![],
                target_steps: vec![],
                speculative_queue: true,
                preapplied_diff: true,
            },
            Some(obs_tx),
        )
        .await
        .unwrap();
    assert_eq!(blocked.state, "BLOCKED_BY_POLICY");
    assert!(engine.events.read().unwrap().is_empty());
    assert!(
        engine
            .merge_queue
            .lock()
            .unwrap()
            .plan_speculative_batches(4)
            .is_empty()
    );
    let mut saw_completed = false;
    while let Ok(ev) = obs_rx.try_recv() {
        if matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_))) {
            saw_completed = true;
        }
    }
    assert!(
        saw_completed,
        "BLOCKED_BY_POLICY must emit RunCompletedEvent"
    );

    // 3. Cross-repo isolation + missing CAS output blob re-executes + eval depends_on/stage/target_steps filtering.
    let staged_eval_pipeline = r#"import { definePipeline, step, evalStep } from "@sumex/sdk";
export default definePipeline({
  name: "staged-eval",
  steps: [
    step("pre", {
      stage: "pre_pr",
      command: ["install", "-D", "-m", "755", "seed.txt", "target/out.bin"],
      outputs: ["target/out.bin"]
    }),
    step("post", {
      stage: "post_merge",
      depends_on: ["pre"],
      command: ["true"]
    })
  ],
  evals: [
    evalStep("post_judge", { depends_on: ["post"], rubric: "POST_RUBRIC", blocking: true })
  ]
});"#;
    let deltas = vec![
        sumex_core::FileDelta {
            path: ".sumex/pipeline.ts".into(),
            op: sumex_core::FileDeltaOp::Upsert,
            content: staged_eval_pipeline.as_bytes().to_vec(),
            mode: None,
        },
        sumex_core::FileDelta {
            path: "seed.txt".into(),
            op: sumex_core::FileDeltaOp::Upsert,
            content: b"payload".to_vec(),
            mode: None,
        },
    ];

    // Running pre_pr skips `post_judge` (depends_on `post` which is post_merge).
    let pre_res = engine
        .execute_patch(PatchSubmission {
            repo_id: "repo-1".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: deltas.clone(),
            actor: actor.clone(),
            stages: vec![Stage::PrePr],
            target_steps: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(pre_res.state, "PASSED");
    assert!(pre_res.eval_verdicts.is_empty());
    assert!(eval_calls.lock().await.is_empty());

    // Same files on a different repo_id MUST NOT reuse repo-1's EXACT_CAS entry.
    let repo2_res = engine
        .execute_patch(PatchSubmission {
            repo_id: "repo-2".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: deltas.clone(),
            actor: actor.clone(),
            stages: vec![Stage::PrePr],
            target_steps: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(repo2_res.steps[0].cache_hit, "NONE");

    // Targeted run of `pre` skips `post_judge`; Stage::Eval runs `post` -> `post_judge`.
    let target_res = engine
        .execute_patch(PatchSubmission {
            repo_id: "repo-1".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: deltas.clone(),
            actor: actor.clone(),
            stages: vec![],
            target_steps: vec!["pre".into()],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(target_res.steps[0].cache_hit, "EXACT_CAS");
    assert!(target_res.eval_verdicts.is_empty());

    let eval_stage_res = engine
        .execute_patch(PatchSubmission {
            repo_id: "repo-1".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: deltas.clone(),
            actor: actor.clone(),
            stages: vec![Stage::Eval],
            target_steps: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(eval_stage_res.state, "PASSED");
    assert_eq!(eval_stage_res.eval_verdicts.len(), 1);
    assert_eq!(eval_calls.lock().await.len(), 1);

    // If a cached output blob is removed/missing from CAS, restore_cached_outputs returns Ok(false)
    // so the engine falls back to re-executing the step instead of running downstream without outputs.
    assert!(
        !restore_cached_outputs(
            &cas,
            dir.path(),
            &[sumex_core::cas::CachedOutputFile {
                path: "target/out.bin".into(),
                cas_hash: format!("sha256:{}", "f".repeat(64)),
                mode: 0o755,
            }],
        )
        .await
        .unwrap()
    );
}
