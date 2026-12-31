// SPDX-License-Identifier: Apache-2.0

use crate::engine::pipeline_io::*;
use crate::engine::types::*;
use crate::engine::*;
use sumex_core::{Stage, StoredRun};
use sumex_policy::AuditActor;
use sumex_runner::LocalIsolatedRunner;
use tokio::sync::mpsc;

#[tokio::test]
async fn exit_zero_sarif_and_auto_distill_with_workdir_redaction_and_cas_replay() {
    let outer = tempfile::tempdir().unwrap();
    let repo_dir = outer.path().join("repo");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::create_dir_all(repo_dir.join("packages/api/src")).unwrap();
    std::fs::write(
        repo_dir.join("packages/api/src/handler.ts"),
        "export function handle(x: string) {\n  return eval(x);\n}\n",
    )
    .unwrap();

    let vault_secret = format!("sumex_sarif_tok_{}", "q".repeat(20));
    let sarif_pkg = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "uirapia",
                    "rules": [{
                        "id": "JS-EVAL",
                        "help": { "text": "Avoid dynamic evaluation." },
                        "properties": { "cwe": ["CWE-95"] }
                    }]
                }
            },
            "results": [
                {
                    "ruleId": "JS-EVAL",
                    "level": "warning",
                    "message": { "text": format!("Dangerous eval leak {vault_secret}") },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/handler.ts" },
                            "region": { "startLine": 2, "startColumn": 10 }
                        }
                    }]
                },
                {
                    "ruleId": "JS-INFO",
                    "level": "note",
                    "message": { "text": "Advisory check" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/handler.ts" },
                            "region": { "startLine": 1 }
                        }
                    }]
                }
            ]
        }]
    })
    .to_string();
    std::fs::write(repo_dir.join("packages/api/report.sarif"), &sarif_pkg).unwrap();

    let sarif_auto = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "auto-scan" } },
            "results": [{
                "ruleId": "AUTO-1",
                "level": "warning",
                "message": { "text": "Auto-detected warning" },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "packages/api/src/handler.ts" },
                        "region": { "startLine": 1 }
                    }
                }]
            }]
        }]
    })
    .to_string();
    std::fs::write(repo_dir.join("auto.sarif"), &sarif_auto).unwrap();

    let sarif_clean = serde_json::json!({
        "version": "2.1.0",
        "runs": [{ "tool": { "driver": { "name": "clean" } }, "results": [] }]
    })
    .to_string();
    std::fs::write(repo_dir.join("clean.sarif"), &sarif_clean).unwrap();

    let pipeline_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sarif-exit0-ci",
  steps: [
    step("sarif-explicit", {
      workdir: "packages/api",
      distiller: "sarif",
      command: ["cat", "report.sarif"]
    }),
    step("sarif-auto", {
      distiller: "auto",
      command: ["cat", "auto.sarif"]
    }),
    step("sarif-clean", {
      distiller: "sarif",
      command: ["cat", "clean.sarif"]
    }),
    step("plain-pass", {
      distiller: "auto",
      command: ["echo", "all good"]
    })
  ]
});"#;
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

    let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
    let mut vault = SecretVault::new();
    vault.insert("SARIF_SECRET", &vault_secret);
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        vault,
    );

    let sub = PatchSubmission {
        repo_id: repo_dir.to_string_lossy().to_string(),
        base_commit: String::new(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: AuditActor {
            kind: "HUMAN".into(),
            identity: "sarif-tester".into(),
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

    let (ev_tx, mut ev_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
    let res = engine
        .execute_patch_with_options(
            sub.clone(),
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir.clone()),
                ..Default::default()
            },
            Some(ev_tx),
        )
        .await
        .unwrap();

    assert_eq!(res.state, "PASSED");
    assert_eq!(res.steps.len(), 4);
    assert_eq!(
        res.diagnostics.len(),
        1,
        "expected diagnostics only for explicit sarif-explicit on exit 0 (not distiller: auto), got {:?}",
        res.diagnostics
    );

    let pkg_rep = res
        .diagnostics
        .iter()
        .find(|r| r.step_id == "sarif-explicit")
        .unwrap();
    assert_eq!(pkg_rep.workdir.as_deref(), Some("packages/api"));
    assert_eq!(pkg_rep.diagnostics.len(), 2);
    assert_eq!(pkg_rep.diagnostics[0].severity, "warning");
    assert!(!pkg_rep.diagnostics[0].message.contains(&vault_secret));
    assert!(
        pkg_rep.diagnostics[0]
            .ast_context
            .as_ref()
            .is_some_and(|c| c.snippet.contains("eval(x)"))
    );
    assert_eq!(pkg_rep.diagnostics[1].severity, "notice");
    assert!(
        res.diagnostics.iter().all(|r| r.step_id != "sarif-auto"),
        "distiller: auto must not auto-detect SARIF on exit 0"
    );
    assert!(
        res.steps
            .iter()
            .any(|s| s.step_id == "sarif-auto" && s.state == "PASSED"),
        "sarif-auto step must still execute and pass on exit 0"
    );

    // Persisted run retains workdir and redacted diagnostics.
    let stored = engine.get_run(&res.run_id).await.unwrap().unwrap();
    assert_eq!(stored.diagnostics.len(), 1);
    assert!(
        !serde_json::to_string(&stored.diagnostics)
            .unwrap()
            .contains(&vault_secret)
    );

    let mut diag_steps = Vec::new();
    while let Ok(ev) = ev_rx.try_recv() {
        if let Some(pb::run_event::Payload::DiagnosticsReady(d)) = ev.payload {
            assert!(!d.distilled_json.contains(&vault_secret));
            diag_steps.push(d.step_id);
        }
    }
    assert_eq!(diag_steps, vec!["sarif-explicit"]);

    // Second run hits EXACT_CAS and replays SARIF diagnostics + DiagnosticsReady events.
    let (ev_tx2, mut ev_rx2) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
    let res2 = engine
        .execute_patch_with_options(
            sub,
            TrustedExecutionOptions {
                trusted_base_repo: Some(repo_dir),
                ..Default::default()
            },
            Some(ev_tx2),
        )
        .await
        .unwrap();
    assert_eq!(res2.state, "PASSED");
    assert!(res2.steps.iter().all(|s| s.cache_hit == "EXACT_CAS"));
    assert_eq!(res2.diagnostics.len(), 1);
    let pkg_rep2 = res2
        .diagnostics
        .iter()
        .find(|r| r.step_id == "sarif-explicit")
        .unwrap();
    assert_eq!(pkg_rep2.workdir.as_deref(), Some("packages/api"));

    let mut cached_diag_steps = Vec::new();
    while let Ok(ev) = ev_rx2.try_recv() {
        if let Some(pb::run_event::Payload::DiagnosticsReady(d)) = ev.payload {
            cached_diag_steps.push(d.step_id);
        }
    }
    assert_eq!(cached_diag_steps, vec!["sarif-explicit"]);
}

#[tokio::test]
async fn issue_65_persists_eval_verdicts_session_attempts_and_finops_across_restarts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    let cas_dir = dir.path().join("cas");
    let audit_path = dir.path().join("audit.jsonl");

    // Local mock OpenAI eval server returning deterministic EvalVerdict
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eval_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let _ = sock.read(&mut buf).await;
                let body = serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": r#"{"passed":true,"score":0.95,"reasoning":"clean diff"}"#
                        }
                    }]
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

    let eval_cfg = sumex_distill::EvalConfig {
        base_url: format!("http://{eval_addr}/v1"),
        model: "judge-model".into(),
        api_key: None,
        allowed_models: vec![],
    };

    let pipeline = r#"import { definePipeline, step, evalStep } from "@sumex/sdk";
export default definePipeline({
  name: "finops-eval",
  steps: [
    step("check", {
      command: ["sh", "-c", "grep -q READY flag.txt || (echo 'error[E0308]: missing READY' >&2; exit 1)"],
      inputs: ["flag.txt"],
      resources: { vcpus: 2 }
    })
  ],
  evals: [
    evalStep("quality", { rubric: "check diff", blocking: true })
  ]
});"#;

    let agent_actor = AuditActor {
        kind: "AGENT".into(),
        identity: "dev-agent".into(),
        model_name: Some("claude-sonnet".into()),
        model_version: None,
        session_id: Some("sess-restart-1".into()),
        origin_ref: None,
    };

    let make_sub = |flag_content: &str, actor: AuditActor| PatchSubmission {
        repo_id: "org/finops".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![
            sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: pipeline.as_bytes().to_vec(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "flag.txt".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: flag_content.as_bytes().to_vec(),
                mode: None,
            },
        ],
        actor,
        target_steps: vec![],
        stages: vec![],
        speculative_queue: false,
        preapplied_diff: false,
    };

    // Engine instance 1: Attempt 1 FAILED (records diagnostics + tokens_saved + attempt 1)
    {
        let cas = CasStore::open(&cas_dir).await.unwrap();
        let audit = AuditLog::open(&audit_path).unwrap();
        let engine1 = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            Some(EvalClient::new(eval_cfg.clone())),
            SecretVault::new(),
        );
        let r1 = engine1
            .execute_patch(make_sub("NOT_YET\n", agent_actor.clone()))
            .await
            .unwrap();
        assert_eq!(r1.state, "FAILED");
        assert!(!r1.diagnostics.is_empty());
        let stored1 = engine1.cas.get_run(&r1.run_id).await.unwrap().unwrap();
        assert_eq!(stored1.attempt_number, 1);
        assert!(stored1.compute_vcpu_ms >= 2);
        assert_eq!(stored1.cache_misses, 1);
        assert_eq!(stored1.cache_hits_exact, 0);
    }

    // Engine instance 2 (simulated server restart on same CasStore):
    // Attempt 2 PASSED -> convergence loop MUST resume at 2, and get_run MUST restore provenance & eval_verdicts!
    let cas2 = CasStore::open(&cas_dir).await.unwrap();
    let audit2 = AuditLog::open(&audit_path).unwrap();
    let engine2 = SumexEngine::new(
        cas2,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit2,
        Some(EvalClient::new(eval_cfg)),
        SecretVault::new(),
    );
    let r2 = engine2
        .execute_patch(make_sub("READY\n", agent_actor.clone()))
        .await
        .unwrap();
    assert_eq!(r2.state, "PASSED");
    assert_eq!(r2.eval_verdicts.len(), 1);
    assert!(r2.eval_verdicts[0].passed);

    let hydrated = engine2.get_run(&r2.run_id).await.unwrap().unwrap();
    assert_eq!(hydrated.provenance_cas_hash, r2.provenance_cas_hash);
    assert!(!hydrated.provenance_cas_hash.is_empty());
    assert_eq!(hydrated.eval_verdicts.len(), 1);
    assert_eq!(hydrated.eval_verdicts[0].eval_id, "quality");
    assert!((hydrated.eval_verdicts[0].score - 0.95).abs() < 1e-6);

    let stored2 = engine2.cas.get_run(&r2.run_id).await.unwrap().unwrap();
    assert_eq!(stored2.attempt_number, 2);

    // Attempt 3: identical patch hits EXACT_CAS -> compute_vcpu_ms == 0, cache_hits_exact == 1
    let r3 = engine2
        .execute_patch(make_sub("READY\n", agent_actor))
        .await
        .unwrap();
    assert_eq!(r3.steps[0].cache_hit, "EXACT_CAS");
    let stored3 = engine2.cas.get_run(&r3.run_id).await.unwrap().unwrap();
    assert_eq!(stored3.compute_vcpu_ms, 0);
    assert_eq!(stored3.cache_hits_exact, 1);
    assert_eq!(stored3.cache_misses, 0);

    // Legacy row with empty eval_verdicts_json hydrates as vec![]
    engine2
        .cas
        .upsert_run(&StoredRun {
            run_id: "run_empty_evals".into(),
            repo_id: "org/legacy".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 1,
            policy_json: serde_json::to_string(&r2.policy).unwrap(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            eval_verdicts_json: String::new(),
            ..Default::default()
        })
        .await
        .unwrap();
    let legacy_hydrated = engine2.get_run("run_empty_evals").await.unwrap().unwrap();
    assert!(legacy_hydrated.eval_verdicts.is_empty());

    // Blocked session run contributes to abandoned_sessions
    let dyn_secret = format!("ghp_{}", "b".repeat(36));
    let blocked_actor = AuditActor {
        kind: "AGENT".into(),
        identity: "blocked-agent".into(),
        model_name: Some("gpt-5".into()),
        model_version: None,
        session_id: Some("sess-blocked-1".into()),
        origin_ref: None,
    };
    let blocked = engine2
        .execute_patch(PatchSubmission {
            repo_id: "org/finops".into(),
            base_commit: "HEAD".into(),
            unified_diff: format!("+{dyn_secret}\n"),
            extra_files: vec![],
            actor: blocked_actor,
            target_steps: vec![],
            stages: vec![],
            speculative_queue: false,
            preapplied_diff: true,
        })
        .await
        .unwrap();
    assert_eq!(blocked.state, "BLOCKED_BY_POLICY");

    let finops = engine2
        .finops_summary(Some("org/finops"), None)
        .await
        .unwrap();
    assert_eq!(finops.total_runs, 4);
    assert_eq!(finops.passed_runs, 2);
    assert_eq!(finops.failed_runs, 1);
    assert_eq!(finops.blocked_runs, 1);
    assert_eq!(finops.total_sessions, 2);
    assert_eq!(finops.converged_sessions, 1);
    assert_eq!(finops.abandoned_sessions, 1);
    assert!((finops.abandonment_rate - 0.5).abs() < 1e-9);
    assert_eq!(finops.cache_hits_exact, 1);
    assert_eq!(finops.cache_misses, 2);

    let prom = engine2.render_prometheus_metrics().await.unwrap();
    assert!(prom.contains("sumex_runs_total{state=\"PASSED\"} 3"));
    assert!(prom.contains("sumex_finops_abandonment_rate"));
}

#[tokio::test]
async fn issue_233_restart_seeds_counters_and_exports_pr_trigger_and_step_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let cas_dir = dir.path().join("cas");
    let audit_path = dir.path().join("audit.jsonl");
    let pipe_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "metrics-persist",
  steps: [step("ok", { command: ["true"], cache_policy: "disabled" })]
});"#;
    let mk_engine = |cas: CasStore| {
        let audit = AuditLog::open(&audit_path).unwrap();
        Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ))
    };
    let run_sub = |engine: Arc<SumexEngine>, session_id: &str| {
        let sub = PatchSubmission {
            repo_id: "fike/sumex".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: pipe_ts.as_bytes().to_vec(),
                mode: None,
            }],
            actor: AuditActor {
                kind: "HUMAN".into(),
                identity: "u1".into(),
                model_name: None,
                model_version: None,
                session_id: Some(session_id.into()),
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: true,
        };
        async move { engine.execute_patch(sub).await }
    };

    let cas1 = CasStore::open(&cas_dir).await.unwrap();
    let eng1 = mk_engine(cas1);
    assert_eq!(
        run_sub(eng1.clone(), "gh-pr-fike/sumex#12")
            .await
            .unwrap()
            .state,
        "PASSED"
    );
    assert_eq!(
        run_sub(eng1.clone(), "gh-pr-fike/sumex#12")
            .await
            .unwrap()
            .state,
        "PASSED"
    );
    drop(eng1);

    // Simulated restart: fresh MetricsRegistry seeded from persisted SQLite runs.
    let cas2 = CasStore::open(&cas_dir).await.unwrap();
    let eng2 = mk_engine(cas2);
    eng2.seed_metrics_from_cas().await.unwrap();
    let seeded_only = eng2
        .metrics
        .render_prometheus(&sumex_core::FinOpsSummary::default());
    assert!(
        seeded_only.contains("sumex_steps_executed_total 2"),
        "seed_metrics_from_cas must populate in-memory step counter before new runs:\n{seeded_only}"
    );
    assert!(
        seeded_only.contains("sumex_runs_total{state=\"PASSED\"} 2"),
        "seed_metrics_from_cas must populate in-memory run counter before new runs:\n{seeded_only}"
    );
    assert_eq!(
        run_sub(eng2.clone(), "gh-pr-fike/sumex#13")
            .await
            .unwrap()
            .state,
        "PASSED"
    );

    let prom = eng2.render_prometheus_metrics().await.unwrap();
    for expected in [
        r#"sumex_finops_github_prs_distinct{repo="fike/sumex"} 2"#,
        r#"sumex_finops_github_pr_runs{repo="fike/sumex",state="PASSED"} 3"#,
        r#"sumex_finops_runs_by_trigger{trigger="github_pr",state="PASSED"} 3"#,
        "sumex_steps_executed_total 3",
        "sumex_finops_steps_total 3",
    ] {
        assert!(
            prom.contains(expected),
            "missing '{expected}' in restarted Prometheus output:\n{prom}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn issue_165_red_pipeline_ts_rejects_symlinks_and_cancel_cleans_up() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside_dir = dir.path().join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_pipeline = outside_dir.join("evil_pipeline.ts");
    let ts_body = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "symlink-bypass",
  steps: [step("ok", { command: ["true"] })]
});"#;
    std::fs::write(&outside_pipeline, ts_body).unwrap();

    let repos_root = dir.path().join("repos");
    let repo_sym_file = repos_root.join("org/sym-file");
    std::fs::create_dir_all(repo_sym_file.join(".sumex")).unwrap();
    symlink(&outside_pipeline, repo_sym_file.join(".sumex/pipeline.ts")).unwrap();

    let repo_sym_dir = repos_root.join("org/sym-dir");
    std::fs::create_dir_all(&repo_sym_dir).unwrap();
    std::fs::write(outside_dir.join("pipeline.ts"), ts_body).unwrap();
    symlink(&outside_dir, repo_sym_dir.join(".sumex")).unwrap();

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        Some(repos_root.clone()),
        None,
        audit,
        None,
        SecretVault::new(),
    );
    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };

    for repo in ["org/sym-file", "org/sym-dir"] {
        let err = engine
            .execute_patch(PatchSubmission {
                repo_id: repo.into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![],
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap_err();
        let full_err = format!("{err:#}");
        assert!(
            full_err.contains(".sumex/pipeline.ts")
                && (full_err.contains("unsafe path") || full_err.contains("symlink")),
            "expected Layer-1/Layer-2 symlink rejection for {repo}, got: {full_err}"
        );
    }

    // Layer-2 direct defense in depth: read_confined_pipeline_ts must also reject both symlink forms.
    for sym_ws in [&repo_sym_file, &repo_sym_dir] {
        let err = read_confined_pipeline_ts(sym_ws).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected direct symlink rejection for {}, got: {err}",
            sym_ws.display()
        );
    }

    // Mid-run cancellation via select! must evict run_id from events AND reject from merge_queue.
    let slow_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "slow-cancel",
  steps: [step("sleep", { cache_policy: "disabled", command: ["sleep", "5"] })]
});"#;
    let repo_cancel = repos_root.join("org/mem-cancel");
    std::fs::create_dir_all(repo_cancel.join(".sumex")).unwrap();
    std::fs::write(repo_cancel.join(".sumex/pipeline.ts"), slow_pipeline).unwrap();
    let (obs_tx, mut obs_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
    {
        let fut = engine.execute_patch_with_events(
            PatchSubmission {
                repo_id: "org/mem-cancel".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: "touch.txt".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: b"cancel\n".to_vec(),
                    mode: None,
                }],
                actor,
                target_steps: vec![],
                stages: vec![],
                speculative_queue: true,
                preapplied_diff: false,
            },
            Some(obs_tx),
        );
        tokio::pin!(fut);
        tokio::select! {
            _ = &mut fut => panic!("slow step finished unexpectedly"),
            _ = async {
                while let Some(ev) = obs_rx.recv().await {
                    if matches!(ev.payload, Some(pb::run_event::Payload::StepStarted(_))) {
                        break;
                    }
                }
            } => {}
        }
    }
    assert!(
        engine.events.read().unwrap().is_empty(),
        "cancelled run must evict run_id from events"
    );
    let (mq_active, _, mq_rejected) = engine.merge_queue.lock().unwrap().snapshot();
    assert!(
        mq_active.is_empty(),
        "cancelled run must be ejected from active merge_queue: {mq_active:?}"
    );
    assert_eq!(mq_rejected.len(), 1);
}

#[test]
fn issue_165_session_attempts_cache_evicts_expired_and_caps_size() {
    let mut cache = SessionAttemptsCache::default();
    cache.insert_bounded("s1", 1, 1_000, 3, 500);
    cache.insert_bounded("s2", 2, 1_100, 3, 500);
    cache.insert_bounded("s3", 3, 1_200, 3, 500);
    // Updating existing key within cap keeps all 3.
    cache.insert_bounded("s1", 4, 1_250, 3, 500);
    assert_eq!(cache.entries.len(), 3);
    assert_eq!(cache.get_attempt("s1", 1_250, 500), Some(4));

    // Adding s4 evicts oldest active entry (s2 at 1_100).
    cache.insert_bounded("s4", 1, 1_300, 3, 500);
    assert_eq!(cache.entries.len(), 3);
    assert_eq!(cache.get_attempt("s2", 1_300, 500), None);
    assert_eq!(cache.get_attempt("s1", 1_300, 500), Some(4));

    // TTL expiry prunes entries older than ttl_ms (1_900 - 1_250 = 650 > 500).
    cache.insert_bounded("s5", 1, 1_900, 3, 500);
    assert_eq!(cache.entries.len(), 1);
    assert!(cache.entries.contains_key("s5"));
}

#[test]
fn issue_206_read_confined_pipeline_ts_rejects_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    let sumex_dir = dir.path().join(".sumex");
    std::fs::create_dir_all(&sumex_dir).unwrap();
    let oversized = "a".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES + 1);
    std::fs::write(sumex_dir.join("pipeline.ts"), oversized).unwrap();
    let err = read_confined_pipeline_ts(dir.path()).unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum allowed size"),
        "expected size limit rejection, got: {err}"
    );
}

#[tokio::test]
async fn issue_201_switching_distiller_generic_to_sarif_misses_cache_and_preserves_findings() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let sarif_payload = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scan"}},"results":[{"ruleId":"SEC-1","level":"warning","message":{"text":"issue found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"},"region":{"startLine":1}}}]}]}]}"#;
    let make_pipeline = |distiller: &str| {
        format!(
            r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "sarif-cache-key",
  steps: [
    step("scan", {{
      command: ["printf", "%s", '{}'],
      distiller: "{distiller}",
      inputs: ["src/**"],
      cache_policy: "read_write"
    }})
  ]
}});"#,
            sarif_payload
        )
    };
    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };
    let make_sub = |distiller: &str| PatchSubmission {
        repo_id: "mem".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![
            sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: make_pipeline(distiller).into_bytes(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "src/lib.rs".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: b"pub fn ok() {}\n".to_vec(),
                mode: None,
            },
        ],
        actor: actor.clone(),
        target_steps: vec![],
        stages: vec![Stage::PrePr],
        speculative_queue: false,
        preapplied_diff: false,
    };

    // Run 1 with distiller = "generic": passes and populates EXACT_CAS with no diagnostics.
    let r1 = engine.execute_patch(make_sub("generic")).await.unwrap();
    assert_eq!(r1.state, "PASSED");
    assert_eq!(r1.steps[0].cache_hit, "NONE");
    assert!(r1.diagnostics.is_empty());

    // Run 2 with distiller = "sarif": MUST miss EXACT_CAS and emit SARIF finding!
    let r2 = engine.execute_patch(make_sub("sarif")).await.unwrap();
    assert_eq!(r2.state, "PASSED");
    assert_eq!(r2.steps[0].cache_hit, "NONE");
    assert_eq!(r2.diagnostics.len(), 1);
    assert_eq!(r2.diagnostics[0].diagnostics.len(), 1);
    assert_eq!(
        r2.diagnostics[0].diagnostics[0].code.as_deref(),
        Some("SEC-1")
    );

    // Run 3 with distiller = "sarif": hits EXACT_CAS and replays SARIF diagnostics.
    let r3 = engine.execute_patch(make_sub("sarif")).await.unwrap();
    assert_eq!(r3.state, "PASSED");
    assert_eq!(r3.steps[0].cache_hit, "EXACT_CAS");
    assert_eq!(r3.diagnostics.len(), 1);
    assert_eq!(
        r3.diagnostics[0].diagnostics[0].code.as_deref(),
        Some("SEC-1")
    );
}

#[test]
fn issue_200_engine_redact_str_picks_up_runtime_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let cas = rt.block_on(CasStore::open(dir.path().join("cas"))).unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );
    let dyn_val = format!("dyn_rt_{}", "k".repeat(24));
    assert!(
        engine
            .redact_str(&format!("before {dyn_val}"))
            .contains(&dyn_val)
    );
    engine
        .runtime_secrets()
        .write()
        .unwrap()
        .insert("DYN_RT", &dyn_val);
    let after = engine.redact_str(&format!("after {dyn_val}"));
    assert!(!after.contains(&dyn_val));
    assert!(after.contains("[REDACTED_BY_SUMEX]"));
}

#[tokio::test]
async fn issue_204_spawn_periodic_gc_exits_promptly_on_shutdown() {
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
    let handle = engine
        .spawn_periodic_gc_with_shutdown(3600, 3600, engine.shutdown_rx())
        .unwrap();
    assert!(tx.send(true).is_ok());
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("GC task must exit promptly on shutdown")
        .unwrap();
}

#[tokio::test]
async fn issue_204_flaky_retry_isolates_attempts_preserves_logs_and_bounds_observer() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join(".sumex")).unwrap();
    let flag_file = dir.path().join("attempt1.flag");
    let pipeline = format!(
        r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "flaky-iso",
  steps: [
    step("flaky", {{
      command: ["sh", "-c", "if [ -e polluted.txt ]; then echo POLLUTED >&2; exit 2; fi; if [ ! -e \"$FLAG_FILE\" ]; then echo fail-attempt-1 >&2; echo dirty > polluted.txt; touch \"$FLAG_FILE\"; sleep 0.05; exit 1; fi; echo retry-ok; echo artifact-ok > out.txt"],
      outputs: ["out.txt"],
      env: {{ FLAG_FILE: "{}" }},
      cache_policy: "disabled",
      flakiness: {{ retry_on_fail: true, max_retries: 1 }}
    }}),
    step("verify", {{
      depends_on: ["flaky"],
      command: ["cat", "out.txt"],
      cache_policy: "disabled"
    }})
  ]
}});"#,
        flag_file.display()
    );
    std::fs::write(repo.join(".sumex/pipeline.ts"), pipeline).unwrap();
    std::fs::write(repo.join("README.md"), "ok\n").unwrap();

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas.clone(),
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let res = engine
        .execute_patch_in_dir(
            PatchSubmission {
                repo_id: "flaky-repo".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![],
                actor: AuditActor {
                    kind: "HUMAN".into(),
                    identity: "tester".into(),
                    model_name: None,
                    model_version: None,
                    session_id: None,
                    origin_ref: None,
                },
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: true,
            },
            repo,
        )
        .await
        .unwrap();
    assert_eq!(res.state, "PASSED");
    let flaky = res.steps.iter().find(|s| s.step_id == "flaky").unwrap();
    let verify = res.steps.iter().find(|s| s.step_id == "verify").unwrap();
    assert!(flaky.flaky_detected);
    assert!(
        flaky.duration_ms >= 40,
        "expected cumulative duration >= 40ms, got {}",
        flaky.duration_ms
    );
    let raw_log =
        String::from_utf8_lossy(&cas.get_blob(&flaky.raw_log_cas_hash).await.unwrap()).to_string();
    assert!(
        raw_log.contains("attempt 1/2 (exit_code=1)"),
        "log={raw_log}"
    );
    assert!(raw_log.contains("fail-attempt-1"), "log={raw_log}");
    assert!(raw_log.contains("retry 1/1 (exit_code=0)"), "log={raw_log}");
    assert!(raw_log.contains("retry-ok"), "log={raw_log}");
    assert!(
        !raw_log.contains("POLLUTED"),
        "polluted.txt leaked into retry: {raw_log}"
    );
    let verify_log =
        String::from_utf8_lossy(&cas.get_blob(&verify.raw_log_cas_hash).await.unwrap()).to_string();
    assert!(
        verify_log.contains("artifact-ok"),
        "verify_log={verify_log}"
    );

    // Bounded emit_run_event drops cleanly without panic or blocking when channel is full.
    let (btx, _brx) = broadcast::channel(4);
    let (otx, mut orx) = mpsc::channel(1);
    emit_run_event(
        &btx,
        Some(&otx),
        pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 1,
            payload: None,
        },
    );
    emit_run_event(
        &btx,
        Some(&otx),
        pb::RunEvent {
            run_id: "r2".into(),
            timestamp_unix_ms: 2,
            payload: None,
        },
    );
    assert_eq!(orx.recv().await.unwrap().run_id, "r1");
    assert!(orx.try_recv().is_err());
}

#[tokio::test]
async fn issue_205_unconfigured_evals_targeted_deps_rubric_redaction_and_auto_sarif_fail() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let audit2 = AuditLog::open(dir.path().join("audit2.jsonl")).unwrap();
    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };

    // 1. Unconfigured eval_client: blocking:true fails closed, blocking:false passes with SKIPPED verdict.
    let engine_no_eval = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );
    let make_eval_pipeline = |blocking: bool| {
        format!(
            r#"import {{ definePipeline, step, evalStep }} from "@sumex/sdk";
export default definePipeline({{
  name: "unconfigured-eval",
  steps: [step("ok", {{ command: ["true"], cache_policy: "disabled" }})],
  evals: [evalStep("gate", {{ depends_on: ["ok"], rubric: "check", blocking: {blocking} }})]
}});"#
        )
    };
    let blocked_res = engine_no_eval
        .execute_patch(PatchSubmission {
            repo_id: "r-block".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: make_eval_pipeline(true).into_bytes(),
                mode: None,
            }],
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(blocked_res.state, "FAILED");
    assert_eq!(blocked_res.eval_verdicts.len(), 1);
    assert!(!blocked_res.eval_verdicts[0].passed);
    assert_eq!(blocked_res.eval_verdicts[0].model, "unconfigured");
    assert!(
        blocked_res.eval_verdicts[0]
            .reasoning
            .contains("SKIPPED (unconfigured)")
    );

    let advisory_res = engine_no_eval
        .execute_patch(PatchSubmission {
            repo_id: "r-adv".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: make_eval_pipeline(false).into_bytes(),
                mode: None,
            }],
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(advisory_res.state, "PASSED");
    assert_eq!(advisory_res.eval_verdicts.len(), 1);
    assert!(!advisory_res.eval_verdicts[0].passed);
    assert!(
        advisory_res.eval_verdicts[0]
            .reasoning
            .contains("SKIPPED (unconfigured)")
    );

    // 2. Targeted eval ID enforces depends_on.
    let dag = sumex_core::DagSpec {
        schema_version: "1".into(),
        name: "d".into(),
        steps: vec![
            serde_json::from_value(serde_json::json!({
                "id": "post",
                "stage": "post_merge",
                "command": ["true"]
            }))
            .unwrap(),
        ],
        evals: vec![sumex_core::EvalSpec {
            id: "post_judge".into(),
            depends_on: vec!["post".into()],
            model_profile: "default-judge".into(),
            rubric: "r".into(),
            blocking: true,
        }],
        schedule: None,
        concurrency_limits: std::collections::BTreeMap::new(),
    };
    let sub_target = PatchSubmission {
        repo_id: "r".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: actor.clone(),
        target_steps: vec!["post_judge".into()],
        stages: vec![],
        speculative_queue: false,
        preapplied_diff: false,
    };
    let mut passed = std::collections::HashSet::new();
    assert!(!eval_should_run(&dag.evals[0], &dag, &sub_target, &passed));
    passed.insert("post".into());
    assert!(eval_should_run(&dag.evals[0], &dag, &sub_target, &passed));

    // 3. eval_spec.rubric secret is redacted before reaching EvalClient.
    let captured = Arc::new(tokio::sync::Mutex::new(String::new()));
    let captured_c = captured.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eval_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 32768];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            *captured_c.lock().await = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = serde_json::json!({
                "choices": [{ "message": { "content": r#"{"passed":true,"score":0.9,"reasoning":"ok"}"# } }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let rubric_secret = format!("rubric_tok_{}", "q".repeat(20));
    let mut vault = SecretVault::new();
    vault.insert("RUBRIC_SECRET", &rubric_secret);
    let engine_eval = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit2,
        Some(EvalClient::new(sumex_distill::EvalConfig {
            base_url: format!("http://{eval_addr}/v1"),
            model: "judge".into(),
            api_key: None,
            allowed_models: vec![],
        })),
        vault,
    );
    let rubric_pipe = format!(
        r#"import {{ definePipeline, step, evalStep }} from "@sumex/sdk";
export default definePipeline({{
  name: "rubric-redact",
  steps: [step("ok", {{ command: ["true"], cache_policy: "disabled" }})],
  evals: [evalStep("gate", {{ rubric: "check {rubric_secret}", blocking: true }})]
}});"#
    );
    let red_res = engine_eval
        .execute_patch(PatchSubmission {
            repo_id: "r-redact".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: rubric_pipe.into_bytes(),
                mode: None,
            }],
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(red_res.state, "PASSED");
    let sent = captured.lock().await.clone();
    assert!(!sent.contains(&rubric_secret));
    assert!(sent.contains("[REDACTED_BY_SUMEX]"));

    // 4. distiller: auto still detects SARIF when a step fails (exit != 0).
    let fail_sarif = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "auto-fail" } },
            "results": [{
                "ruleId": "AF-1",
                "level": "error",
                "message": { "text": "Failing finding" }
            }]
        }]
    })
    .to_string();
    let fail_pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "auto-sarif-fail",
  steps: [step("sast", {
    distiller: "auto",
    cache_policy: "disabled",
    command: ["sh", "-c", "cat fail.sarif; exit 1"]
  })]
});"#;
    let fail_res = engine_no_eval
        .execute_patch(PatchSubmission {
            repo_id: "r-auto-fail".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![
                sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: fail_pipe.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "fail.sarif".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: fail_sarif.into_bytes(),
                    mode: None,
                },
            ],
            actor,
            target_steps: vec![],
            stages: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(fail_res.state, "FAILED");
    assert_eq!(fail_res.diagnostics.len(), 1);
    assert_eq!(
        fail_res.diagnostics[0].diagnostics[0].code.as_deref(),
        Some("AF-1")
    );
}

#[tokio::test]
async fn issue_226_engine_emits_step_queued_under_contention_and_cancels_cleanly() {
    let dir = tempfile::tempdir().unwrap();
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
        .with_step_queue_config(StepQueueConfig {
            group_limits: std::collections::BTreeMap::from([("mutation".into(), 1)]),
            queue_wait_timeout: Duration::from_secs(3),
            ..StepQueueConfig::default()
        }),
    );

    let pipe_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "queued-engine",
  concurrency_limits: { mutation: 1 },
  steps: [
    step("m1", {
      concurrency_group: "mutation",
      cache_policy: "disabled",
      resources: { timeout_ms: 5000 },
      command: ["sh", "-c", "sleep 0.15; echo m1-ok"]
    }),
    step("m2", {
      concurrency_group: "mutation",
      cache_policy: "disabled",
      resources: { timeout_ms: 5000 },
      command: ["sh", "-c", "sleep 0.15; echo m2-ok"]
    })
  ]
});"#;
    let actor = AuditActor {
        kind: "AGENT".into(),
        identity: "bot".into(),
        model_name: None,
        model_version: None,
        session_id: Some("sess-q".into()),
        origin_ref: None,
    };
    let (tx, mut rx) = mpsc::channel::<pb::RunEvent>(64);
    let res = engine
        .execute_patch_with_events(
            PatchSubmission {
                repo_id: "r-q".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipe_ts.as_bytes().to_vec(),
                    mode: None,
                }],
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            },
            Some(tx),
        )
        .await
        .unwrap();
    assert_eq!(res.state, "PASSED");
    let mut saw_queued = 0usize;
    let mut saw_started = 0usize;
    while let Ok(ev) = rx.try_recv() {
        match ev.payload {
            Some(pb::run_event::Payload::StepQueued(q)) => {
                assert_eq!(q.concurrency_group, "mutation");
                assert!(q.queue_position >= 1);
                saw_queued += 1;
            }
            Some(pb::run_event::Payload::StepStarted(_)) => saw_started += 1,
            _ => {}
        }
    }
    assert_eq!(saw_queued, 1);
    assert_eq!(saw_started, 2);
    assert_eq!(engine.step_queue.snapshot().total_in_flight, 0);
    assert_eq!(engine.step_queue.snapshot().total_queued, 0);

    // Queue wait timeout must fire independently of step.resources.timeout_ms.
    let held = engine
        .step_queue
        .acquire(
            StepQueueRequest {
                run_id: "blocker".into(),
                repo_id: "other".into(),
                pr_key: "pr#99".into(),
                step_id: "hold".into(),
                group: "tight".into(),
                pipeline_limit: Some(1),
                queue_timeout: None,
            },
            None,
            &|_| {},
        )
        .await
        .unwrap();
    let tight_engine = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("audit2.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_step_queue(Arc::new(StepConcurrencyQueue::new(
        StepQueueConfig {
            group_limits: std::collections::BTreeMap::from([("tight".into(), 1)]),
            queue_wait_timeout: Duration::from_millis(50),
            ..StepQueueConfig::default()
        },
        Arc::new(SqliteStepQueueStore(cas.clone())),
    )));
    let hold2 = tight_engine
        .step_queue
        .acquire(
            StepQueueRequest {
                run_id: "b2".into(),
                repo_id: "other".into(),
                pr_key: "pr#1".into(),
                step_id: "hold".into(),
                group: "tight".into(),
                pipeline_limit: None,
                queue_timeout: None,
            },
            None,
            &|_| {},
        )
        .await
        .unwrap();
    let tight_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "tight-q",
  steps: [step("s1", {
    concurrency_group: "tight",
    cache_policy: "disabled",
    resources: { timeout_ms: 10000 },
    command: ["true"]
  })]
});"#;
    let q_err = tight_engine
        .execute_patch(PatchSubmission {
            repo_id: "r-tight".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: tight_ts.as_bytes().to_vec(),
                mode: None,
            }],
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap_err();
    assert!(is_queue_error(&q_err));
    drop(hold2);
    drop(held);

    // Mid-wave cancellation persists CANCELLED and releases permits cleanly.
    let slow_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cancel-me",
  steps: [step("slow", {
    concurrency_group: "mutation",
    cache_policy: "disabled",
    resources: { timeout_ms: 10000 },
    command: ["sh", "-c", "sleep 5"]
  })]
});"#;
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let (ev_tx, mut ev_rx) = mpsc::channel::<pb::RunEvent>(32);
    let engine_c = engine.clone();
    let task = tokio::spawn(async move {
        engine_c
            .execute_patch_with_options(
                PatchSubmission {
                    repo_id: "r-cancel".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![sumex_core::FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: slow_ts.as_bytes().to_vec(),
                        mode: None,
                    }],
                    actor,
                    target_steps: vec![],
                    stages: vec![Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: false,
                },
                TrustedExecutionOptions {
                    cancel_rx: Some(cancel_rx),
                    pr_key: Some("pr#7".into()),
                    ..Default::default()
                },
                Some(ev_tx),
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    cancel_tx.send(true).unwrap();
    let cancel_err = task.await.unwrap().unwrap_err();
    assert!(is_run_cancelled_error(&cancel_err));

    let mut cancelled_run_id = None;
    while let Ok(ev) = ev_rx.try_recv() {
        if let Some(pb::run_event::Payload::RunCompleted(done)) = ev.payload {
            assert_eq!(done.final_state, pb::RunState::Cancelled as i32);
            cancelled_run_id = Some(ev.run_id);
        }
    }
    let rid = cancelled_run_id.expect("expected RunCompleted(CANCELLED)");
    assert_eq!(cas.get_run(&rid).await.unwrap().unwrap().state, "CANCELLED");
    assert_eq!(engine.step_queue.snapshot().total_in_flight, 0);
    assert_eq!(engine.step_queue.snapshot().total_queued, 0);
}

#[tokio::test]
async fn issue_225_engine_composes_and_caches_step_diff_for_allowlisted_steps() {
    use runner::compose_step_unified_diff;
    use sumex_core::{FileDelta, FileDeltaOp};

    let existing = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\t2026-12-21\n@@ -1 +1 @@\n-old\n+new";
    let extras = vec![
        FileDelta {
            path: "src/a.rs".into(),
            op: FileDeltaOp::Upsert,
            content: b"dup\n".to_vec(),
            mode: None,
        },
        FileDelta {
            path: "src/new.rs".into(),
            op: FileDeltaOp::Upsert,
            content: b"pub fn hi() {}\n".to_vec(),
            mode: None,
        },
        FileDelta {
            path: "src/empty.rs".into(),
            op: FileDeltaOp::Upsert,
            content: vec![],
            mode: None,
        },
        FileDelta {
            path: "src/del.rs".into(),
            op: FileDeltaOp::Delete,
            content: vec![],
            mode: None,
        },
        FileDelta {
            path: "../escape.rs".into(),
            op: FileDeltaOp::Upsert,
            content: b"bad".to_vec(),
            mode: None,
        },
        FileDelta {
            path: "src/bin.dat".into(),
            op: FileDeltaOp::Upsert,
            content: vec![0xff, 0xfe],
            mode: None,
        },
    ];
    let composed = compose_step_unified_diff(existing, &extras, 4096).unwrap();
    assert!(composed.contains("+++ b/src/a.rs"));
    assert!(!composed.contains("+dup"));
    assert!(composed.contains("+++ b/src/new.rs\n@@ -0,0 +1,1 @@\n+pub fn hi() {}\n"));
    assert!(composed.contains("+++ b/src/empty.rs\n"));
    assert!(!composed.contains("del.rs"));
    assert!(!composed.contains("escape.rs"));
    assert!(!composed.contains("bin.dat"));
    assert!(compose_step_unified_diff(existing, &extras, 10).is_none());
    // Exact boundary and separator newline handling.
    assert_eq!(
        compose_step_unified_diff("abcd", &[], 4).as_deref(),
        Some("abcd")
    );
    assert!(compose_step_unified_diff("abcde", &[], 4).is_none());
    assert!(composed.contains("+new\ndiff --git a/src/new.rs"));
    let one_new = vec![FileDelta {
        path: "a.rs".into(),
        op: FileDeltaOp::Upsert,
        content: b"hi\n".to_vec(),
        mode: None,
    }];
    let from_empty = compose_step_unified_diff("", &one_new, 4096).unwrap();
    assert!(!from_empty.starts_with('\n'));
    assert_eq!(
        compose_step_unified_diff("", &one_new, from_empty.len()).as_deref(),
        Some(from_empty.as_str())
    );
    assert!(compose_step_unified_diff("", &one_new, from_empty.len() - 1).is_none());
    let with_nl = compose_step_unified_diff("line\n", &one_new, 4096).unwrap();
    assert!(!with_nl.contains("\n\ndiff --git"));
    let one_empty = vec![FileDelta {
        path: "e.rs".into(),
        op: FileDeltaOp::Upsert,
        content: vec![],
        mode: None,
    }];
    let empty_only = compose_step_unified_diff("", &one_empty, 4096).unwrap();
    assert_eq!(
        compose_step_unified_diff("", &one_empty, empty_only.len()).as_deref(),
        Some(empty_only.as_str())
    );
    assert!(compose_step_unified_diff("", &one_empty, empty_only.len() - 1).is_none());

    // End-to-end engine test: cache hits on identical diff and misses when diff changes.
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
    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "diff-cache-test",
  steps: [step("read-diff", {
    env_allowlist: ["SUMEX_DIFF_FILE"],
    inputs: [".sumex/pipeline.ts"],
    command: ["sh", "-c", "grep -q 'pub fn' \"$SUMEX_DIFF_FILE\""]
  })]
});"#;
    let run_with = |diff: &str, extra_body: &str| {
        let eng = engine.clone();
        let d = diff.to_string();
        let eb = extra_body.to_string();
        let pl = pipeline.to_string();
        async move {
            let mut extra_files = vec![FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: FileDeltaOp::Upsert,
                content: pl.as_bytes().to_vec(),
                mode: None,
            }];
            if !eb.is_empty() {
                extra_files.push(FileDelta {
                    path: "src/extra.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: eb.as_bytes().to_vec(),
                    mode: None,
                });
            }
            eng.execute_patch(PatchSubmission {
                repo_id: "r-diff".into(),
                base_commit: "HEAD".into(),
                unified_diff: d,
                extra_files,
                actor: AuditActor {
                    kind: "HUMAN".into(),
                    identity: "u1".into(),
                    model_name: None,
                    model_version: None,
                    session_id: None,
                    origin_ref: None,
                },
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: true,
            })
            .await
            .unwrap()
        }
    };

    let r1 = run_with("", "pub fn one() {}\n").await;
    assert_eq!(r1.state, "PASSED");
    assert_eq!(r1.steps[0].cache_hit, "NONE");

    let r2 = run_with("", "pub fn one() {}\n").await;
    assert_eq!(r2.state, "PASSED");
    assert_eq!(r2.steps[0].cache_hit, "EXACT_CAS");

    let r3 = run_with("", "pub fn two() {}\n").await;
    assert_eq!(r3.state, "PASSED");
    assert_eq!(r3.steps[0].cache_hit, "NONE");
}

#[tokio::test]
async fn issue_245_run_lease_scope_guard_releases_on_pass_fail_and_drop() {
    use axum::Router;
    use axum::extract::Path as AxumPath;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone)]
    struct St {
        worker_ip: String,
        creates: Arc<AtomicUsize>,
        deletes: Arc<AtomicUsize>,
        claims: Arc<tokio::sync::Mutex<HashMap<String, String>>>,
    }
    async fn create_c(
        axum::extract::State(st): axum::extract::State<St>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> (StatusCode, axum::Json<serde_json::Value>) {
        let name = body
            .pointer("/metadata/name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let idx = st.creates.fetch_add(1, Ordering::SeqCst) + 1;
        let sb = format!("sb-{idx}");
        st.claims.lock().await.insert(name.clone(), sb.clone());
        (
            StatusCode::CREATED,
            axum::Json(serde_json::json!({
                "metadata": { "name": name },
                "status": {
                    "conditions": [{ "type": "Ready", "status": "True" }],
                    "sandbox": { "name": sb, "podIPs": [st.worker_ip] }
                }
            })),
        )
    }
    async fn get_c(
        axum::extract::State(st): axum::extract::State<St>,
        AxumPath(name): AxumPath<String>,
    ) -> (StatusCode, axum::Json<serde_json::Value>) {
        if let Some(sb) = st.claims.lock().await.get(&name).cloned() {
            (
                StatusCode::OK,
                axum::Json(serde_json::json!({
                    "metadata": { "name": name },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": sb, "podIPs": [st.worker_ip] }
                    }
                })),
            )
        } else {
            (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({})))
        }
    }
    async fn del_c(
        axum::extract::State(st): axum::extract::State<St>,
        AxumPath(name): AxumPath<String>,
    ) -> StatusCode {
        st.deletes.fetch_add(1, Ordering::SeqCst);
        st.claims.lock().await.remove(&name);
        StatusCode::OK
    }
    struct MockW {
        fail_step: Arc<AtomicBool>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for MockW {
        async fn ping(
            &self,
            _r: tonic::Request<pb::WorkerPingRequest>,
        ) -> std::result::Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status> {
            Ok(tonic::Response::new(pb::WorkerPingResponse {
                worker_id: "w".into(),
                backend: "local_isolated".into(),
                kernel_release: "6.12".into(),
                ready: true,
                max_slots: 0,
            }))
        }
        async fn execute_remote_step(
            &self,
            _r: tonic::Request<pb::ExecuteRemoteStepRequest>,
        ) -> std::result::Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status>
        {
            let rc = i32::from(self.fail_step.load(Ordering::SeqCst));
            Ok(tonic::Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: rc,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: "w".into(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_files: vec![],
                output_blobs: vec![],
                compile_cache_seed_outcome: String::new(),
                compile_cache_seed_ms: 0,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: String::new(),
                seed_hydration_ms: 0,
                mutant_cache_updates: Vec::new(),
            }))
        }
    }

    let fail_step = Arc::new(AtomicBool::new(false));
    let wl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wport = wl.local_addr().unwrap().port();
    let fs_srv = fail_step.clone();
    let wsrv = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(MockW {
                    fail_step: fs_srv,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(wl))
            .await
            .unwrap();
    });
    let st = St {
        worker_ip: "127.0.0.1".into(),
        creates: Arc::new(AtomicUsize::new(0)),
        deletes: Arc::new(AtomicUsize::new(0)),
        claims: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
    };
    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(create_c),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(get_c).delete(del_c),
        )
        .with_state(st.clone());
    let kl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kurl = format!("http://{}", kl.local_addr().unwrap());
    let ksrv = tokio::spawn(async move {
        axum::serve(kl, app).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let registry = Arc::new(crate::cluster::WorkerRegistry::new(cas.clone(), 30_000));
    let pool_b = Arc::new(
        crate::cluster::K8sSandboxPoolRunner::new(
            crate::cluster::K8sSandboxConfig {
                api_url: kurl,
                namespace: "ns".into(),
                warm_pool: "kata-pool".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: wport,
                control_plane_advertise_url: "http://127.0.0.1:1".into(),
                claim_timeout: std::time::Duration::from_secs(5),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_max_concurrent_claims(1),
    );
    fn run_git(cwd: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init"]);
    run_git(&repo, &["config", "user.email", "t@example.com"]);
    run_git(&repo, &["config", "user.name", "t"]);
    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "p",
  steps: [
    step("a", { command: ["true"], cache_policy: "disabled" }),
    step("b", { depends_on: ["a"], command: ["true"], cache_policy: "disabled" })
  ]
});"#;
    std::fs::create_dir_all(repo.join(".sumex")).unwrap();
    std::fs::write(repo.join(".sumex/pipeline.ts"), pipeline).unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "init"]);

    let engine = SumexEngine::new(
        cas,
        pool_b.clone(),
        Some(repo.clone()),
        None,
        audit,
        None,
        SecretVault::new(),
    )
    .with_k8s_pool_b(pool_b.clone());

    let sub = PatchSubmission {
        repo_id: repo.to_string_lossy().into_owned(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: AuditActor {
            kind: "HUMAN".into(),
            identity: "u1".into(),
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

    // Pass run: 2 sequential steps share 1 claim and guard releases it synchronously (no Drop spawn).
    let r_pass = engine.execute_patch(sub.clone()).await.unwrap();
    assert_eq!(r_pass.state, "PASSED");
    assert_eq!(st.creates.load(Ordering::SeqCst), 1);
    assert_eq!(st.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(pool_b.pending_cleanup_task_count().await, 0);

    // Failing run: guard still releases claim synchronously (no Drop spawn).
    fail_step.store(true, Ordering::SeqCst);
    let r_fail = engine.execute_patch(sub).await.unwrap();
    assert_eq!(r_fail.state, "FAILED");
    assert_eq!(st.creates.load(Ordering::SeqCst), 2);
    assert_eq!(st.deletes.load(Ordering::SeqCst), 2);
    assert_eq!(pool_b.pending_cleanup_task_count().await, 0);

    // Unarmed guard (None pool_b) is a clean no-op on both release() and Drop.
    runner::RunLeaseScopeGuard::new(None, "no_pool")
        .release()
        .await;
    drop(runner::RunLeaseScopeGuard::new(None, "no_pool"));
    assert_eq!(pool_b.pending_cleanup_task_count().await, 0);

    // Dropped RunLeaseScopeGuard triggers async lease cleanup tracked in cleanup_tasks
    // BEFORE drain_claim_cleanups runs.
    fail_step.store(false, Ordering::SeqCst);
    let step_only = sumex_core::StepSpec {
        id: "s-drop".into(),
        name: None,
        stage: Stage::PrePr,
        command: vec!["true".into()],
        commands: vec![],
        workdir: ".".into(),
        depends_on: vec![],
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        env_allowlist: vec![],
        env: Default::default(),
        cache_policy: sumex_core::CachePolicy::Disabled,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: sumex_core::FlakinessConfig::default(),
        resources: sumex_core::ResourceLimits::default(),
        distiller: sumex_core::DistillerKind::Auto,
        isolation: sumex_core::IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    let drop_ctx = sumex_runner::StepDispatchContext {
        run_id: Some("run_drop_guard".into()),
        repo_id: repo.to_string_lossy().into_owned(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    pool_b
        .execute_step_with_context(&repo, &step_only, &drop_ctx)
        .await
        .unwrap();
    assert_eq!(st.creates.load(Ordering::SeqCst), 3);
    assert_eq!(st.deletes.load(Ordering::SeqCst), 2);
    {
        let _guard = runner::RunLeaseScopeGuard::new(Some(pool_b.clone()), "run_drop_guard");
    }
    assert!(pool_b.pending_cleanup_task_count().await >= 1);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if st.deletes.load(Ordering::SeqCst) == 3 && !pool_b.has_run_lease("run_drop_guard").await {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "RunLeaseScopeGuard Drop did not release claim asynchronously"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    pool_b
        .drain_claim_cleanups(std::time::Duration::from_secs(5))
        .await;
    assert_eq!(st.deletes.load(Ordering::SeqCst), 3);

    wsrv.abort();
    ksrv.abort();
}

#[tokio::test]
async fn issue_70_engine_builds_complete_slsa_and_signs_release_only() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let runner = Arc::new(LocalIsolatedRunner);

    let python_bin = if std::path::Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let mock_cosign = dir.path().join("mock-cosign");
    let mock_script = format!(
        r#"#!{python_bin}
import json, os, sys
args = sys.argv[1:]
bundle_path = args[args.index("--bundle") + 1]
if os.environ.get("MOCK_COSIGN_FAIL") == "1":
    sys.stderr.write("fatal signing error\n")
    sys.exit(2)
with open(bundle_path, "w", encoding="utf-8") as fh:
    json.dump({{"mockBundle": True, "args": args}}, fh)
"#,
    );
    std::fs::write(&mock_cosign, mock_script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mock_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let signing_cfg = crate::provenance::ProvenanceSigningConfig {
        mode: crate::provenance::ProvenanceSigningMode::CosignKeyless,
        cosign_bin: mock_cosign.clone(),
        stages: vec![Stage::PostMerge, Stage::Release],
        ..crate::provenance::ProvenanceSigningConfig::default()
    };

    let engine = SumexEngine::new(
        cas.clone(),
        runner.clone(),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    )
    .with_provenance_signing(signing_cfg.clone());

    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "slsa-test",
  steps: [
    step("emit", {
      stage: "release",
      cache_policy: "disabled",
      inputs: [".sumex/pipeline.ts"],
      outputs: ["out/artifact.txt"],
      command: ["sh", "-c", "mkdir -p out && printf 'hello-slsa' > out/artifact.txt"]
    }),
    step("emit-cached", {
      stage: "release",
      cache_policy: "read_write",
      inputs: [".sumex/pipeline.ts"],
      outputs: ["out/cached.txt"],
      command: ["sh", "-c", "mkdir -p out && printf 'hello-cached' > out/cached.txt"]
    }),
    step("emit-readonly", {
      stage: "release",
      cache_policy: "read_only",
      inputs: [".sumex/pipeline.ts"],
      command: ["sh", "-c", "echo ro"]
    }),
    step("check", {
      stage: "pre_pr",
      inputs: [".sumex/pipeline.ts"],
      command: ["sh", "-c", "echo ok"]
    })
  ]
});"#;
    let base_repo = dir.path().join("base-repo");
    std::fs::create_dir_all(base_repo.join(".sumex")).unwrap();
    std::fs::write(base_repo.join(".sumex/pipeline.ts"), pipeline.as_bytes()).unwrap();
    let commit_sha = "a1".repeat(20);
    let mk_sub = |stage: Stage, base_commit: &str| PatchSubmission {
        repo_id: "fike/sumex".into(),
        base_commit: base_commit.to_string(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: AuditActor {
            kind: "HUMAN".into(),
            identity: "fike".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        },
        target_steps: vec![],
        stages: vec![stage],
        speculative_queue: false,
        preapplied_diff: true,
    };
    let mk_auth_opts = |head_sha: &str| TrustedExecutionOptions {
        trusted_base_repo: Some(base_repo.clone()),
        head_sha: Some(head_sha.to_string()),
        allow_provenance_signing: true,
        ..TrustedExecutionOptions::default()
    };

    // 1. pre_pr skips signing even when mode and allow_provenance_signing are enabled.
    let pre_pr_res = engine
        .execute_patch_with_options(
            mk_sub(Stage::PrePr, &commit_sha),
            mk_auth_opts(&commit_sha),
            None,
        )
        .await
        .unwrap();
    assert_eq!(pre_pr_res.state, "PASSED");
    assert!(pre_pr_res.provenance_bundle_cas_hash.is_none());

    // 2. release run signs SLSA statement containing outputs (disabled + cached), pipeline digest, policy, stages, and gitCommit.
    let rel_res = engine
        .execute_patch_with_options(
            mk_sub(Stage::Release, "HEAD"),
            mk_auth_opts(&commit_sha),
            None,
        )
        .await
        .unwrap();
    assert_eq!(rel_res.state, "PASSED");
    let ro_step_1 = rel_res
        .steps
        .iter()
        .find(|s| s.step_id == "emit-readonly")
        .unwrap();
    assert_eq!(ro_step_1.cache_hit, "NONE");
    let bundle_hash = rel_res
        .provenance_bundle_cas_hash
        .clone()
        .expect("release run must be signed");
    let fetched = engine.get_run(&rel_res.run_id).await.unwrap().unwrap();
    assert_eq!(
        fetched.provenance_bundle_cas_hash.as_deref(),
        Some(bundle_hash.as_str())
    );

    let slsa_bytes = cas.get_blob(&rel_res.provenance_cas_hash).await.unwrap();
    let slsa_val: serde_json::Value = serde_json::from_slice(&slsa_bytes).unwrap();
    let expected_pipe = sumex_core::cas::sha256_hex(pipeline.as_bytes());
    let expected_art = sumex_core::cas::sha256_hex(b"hello-slsa");
    let expected_cached = sumex_core::cas::sha256_hex(b"hello-cached");
    assert_eq!(
        slsa_val["subject"][1]["name"],
        "step/emit-cached/out/cached.txt"
    );
    assert_eq!(slsa_val["subject"][1]["digest"]["sha256"], expected_cached);
    assert_eq!(slsa_val["subject"][2]["name"], "step/emit/out/artifact.txt");
    assert_eq!(slsa_val["subject"][2]["digest"]["sha256"], expected_art);
    assert_eq!(
        slsa_val["predicate"]["buildDefinition"]["externalParameters"]["pipeline"]["digest"]["sha256"],
        expected_pipe
    );
    assert_eq!(
        slsa_val["predicate"]["buildDefinition"]["externalParameters"]["stages"],
        serde_json::json!(["release"])
    );
    assert_eq!(
        slsa_val["predicate"]["buildDefinition"]["externalParameters"]["policy"]["decision"],
        "AUTO_MERGE"
    );
    assert_eq!(
        slsa_val["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"],
        commit_sha
    );

    // Second release run with non-immutable head_sha skips signing and omits gitCommit digest.
    let rel_res_cached = engine
        .execute_patch_with_options(
            mk_sub(Stage::Release, "HEAD"),
            mk_auth_opts("not-a-commit"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(rel_res_cached.state, "PASSED");
    assert!(
        rel_res_cached.provenance_bundle_cas_hash.is_none(),
        "non-immutable head_sha must skip provenance signing"
    );
    let cached_step = rel_res_cached
        .steps
        .iter()
        .find(|s| s.step_id == "emit-cached")
        .unwrap();
    assert_eq!(cached_step.cache_hit, "EXACT_CAS");
    let ro_step_2 = rel_res_cached
        .steps
        .iter()
        .find(|s| s.step_id == "emit-readonly")
        .unwrap();
    assert_eq!(ro_step_2.cache_hit, "NONE");
    let slsa_cached_bytes = cas
        .get_blob(&rel_res_cached.provenance_cas_hash)
        .await
        .unwrap();
    let slsa_cached: serde_json::Value = serde_json::from_slice(&slsa_cached_bytes).unwrap();
    assert_eq!(
        slsa_cached["subject"][1]["name"],
        "step/emit-cached/out/cached.txt"
    );
    assert_eq!(
        slsa_cached["subject"][1]["digest"]["sha256"],
        expected_cached
    );
    assert_eq!(
        slsa_cached["subject"][2]["name"],
        "step/emit/out/artifact.txt"
    );
    assert_eq!(slsa_cached["subject"][2]["digest"]["sha256"], expected_art);
    assert!(
        slsa_cached["predicate"]["buildDefinition"]["resolvedDependencies"][0]
            .get("digest")
            .is_none(),
        "non-immutable head_sha must be filtered out"
    );

    let bundle_bytes = cas.get_blob(&bundle_hash).await.unwrap();
    let bundle_val: serde_json::Value = serde_json::from_slice(&bundle_bytes).unwrap();
    assert_eq!(bundle_val["mockBundle"], true);

    // 3. Verify fail-open and fail-closed on signing errors.
    let fail_script =
        format!("#!{python_bin}\nimport sys\nsys.stderr.write('boom\\n')\nsys.exit(2)\n");
    let fail_cosign = dir.path().join("fail-cosign");
    std::fs::write(&fail_cosign, fail_script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fail_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let fail_open_eng = SumexEngine::new(
        cas.clone(),
        runner.clone(),
        None,
        None,
        AuditLog::open(dir.path().join("audit-open.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_provenance_signing(crate::provenance::ProvenanceSigningConfig {
        cosign_bin: fail_cosign.clone(),
        fail_closed: false,
        ..signing_cfg.clone()
    });
    let open_res = fail_open_eng
        .execute_patch_with_options(
            mk_sub(Stage::Release, &commit_sha),
            mk_auth_opts(&commit_sha),
            None,
        )
        .await
        .unwrap();
    assert_eq!(open_res.state, "PASSED");
    assert!(open_res.provenance_bundle_cas_hash.is_none());

    let fail_closed_eng = SumexEngine::new(
        cas,
        runner,
        None,
        None,
        AuditLog::open(dir.path().join("audit-closed.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_provenance_signing(crate::provenance::ProvenanceSigningConfig {
        cosign_bin: fail_cosign,
        fail_closed: true,
        ..signing_cfg
    });
    let closed_err = fail_closed_eng
        .execute_patch_with_options(
            mk_sub(Stage::Release, &commit_sha),
            mk_auth_opts(&commit_sha),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        closed_err.to_string().contains("fail-closed"),
        "unexpected error: {closed_err:#}"
    );
}

#[tokio::test]
async fn wave_a2_provenance_stages_fail_closed_audit_and_diagnostics_redaction() {
    use sumex_distill::{
        CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
    };

    // 1. collect_effective_run_stages unions executed DAG step stages with requested stages.
    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "eff-stages",
  steps: [
    step("check", { stage: "pre_pr", command: ["true"] }),
    step("pub", { stage: "release", command: ["true"] })
  ]
});"#;
    let dag = sumex_dsl::evaluate_pipeline_ts(pipeline).unwrap();
    let steps = vec![RunStepResult {
        step_id: "pub".into(),
        state: "PASSED".into(),
        cache_hit: "NONE".into(),
        duration_ms: 1,
        exit_code: 0,
        flaky_detected: false,
        raw_log_cas_hash: "sha256:".to_string() + &"0".repeat(64),
        output_digests: vec![],
        advisory: false,
        queue_wait_ms: 0,
        runner_backend: "local".into(),
        vm_boot_ms: 0,
        worker_id: None,
        l1_cache_hits: 0,
        blobs_fetched: 0,
    }];
    let eff = runner::collect_effective_run_stages(&[Stage::PrePr], &steps, Some(&dag));
    assert_eq!(eff, vec![Stage::PrePr, Stage::Release]);

    // 2. build_slsa_statement_for_run fails on invalid hash when fail_closed=true, falls back when false.
    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };
    let bad_slsa_input = sumex_policy::SlsaProvenanceInput {
        run_id: "r1",
        repo_id: "fike/sumex",
        base_commit: "HEAD",
        virtual_tree_hash: "not-a-valid-sha256",
        runner_backend: "local",
        actor: &actor,
        step_log_hashes: &[],
        finished_on_unix_ms: 1,
        git_commit: None,
        declared_outputs: &[],
        pipeline_sha256: None,
        policy_summary: None,
        stages: &[],
    };
    assert!(runner::build_slsa_statement_for_run(&bad_slsa_input, true).is_err());
    assert!(runner::build_slsa_statement_for_run(&bad_slsa_input, false).is_ok());
    assert!(!runner::strict_slsa_required(false, false));
    assert!(!runner::strict_slsa_required(false, true));
    assert!(!runner::strict_slsa_required(true, false));
    assert!(runner::strict_slsa_required(true, true));

    // 3. Fail-closed signing failure logs PROVENANCE_SIGNING_FAILED and redacts cosign stderr secrets.
    let dir = tempfile::tempdir().unwrap();
    let dyn_secret = format!("ghp_{}", "z".repeat(36));
    let mut vault = SecretVault::new();
    vault.insert("COSIGN_ERR_SEC", &dyn_secret);
    let python_bin = if std::path::Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let fail_cosign = dir.path().join("fail-secret-cosign");
    std::fs::write(
        &fail_cosign,
        format!(
            "#!{python_bin}\nimport sys\nsys.stderr.write('leaked {dyn_secret}\\n')\nsys.exit(2)\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fail_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = AuditLog::open(&audit_path).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        vault.clone(),
    )
    .with_provenance_signing(crate::provenance::ProvenanceSigningConfig {
        mode: crate::provenance::ProvenanceSigningMode::CosignKeyless,
        cosign_bin: fail_cosign,
        stages: vec![Stage::Release],
        fail_closed: true,
        ..crate::provenance::ProvenanceSigningConfig::default()
    });
    let base_repo = dir.path().join("base-repo");
    std::fs::create_dir_all(base_repo.join(".sumex")).unwrap();
    std::fs::write(base_repo.join(".sumex/pipeline.ts"), pipeline.as_bytes()).unwrap();
    let commit_sha = "b2".repeat(20);
    let err = engine
        .execute_patch_with_options(
            PatchSubmission {
                repo_id: "fike/sumex".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![],
                actor,
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: true,
            },
            TrustedExecutionOptions {
                trusted_base_repo: Some(base_repo),
                head_sha: Some(commit_sha),
                allow_provenance_signing: true,
                ..TrustedExecutionOptions::default()
            },
            None,
        )
        .await
        .unwrap_err();
    let err_msg = format!("{err:#}");
    assert!(err_msg.contains("fail-closed"), "{err_msg}");
    assert!(!err_msg.contains(&dyn_secret), "{err_msg}");
    assert!(err_msg.contains("[REDACTED_BY_SUMEX]"), "{err_msg}");
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        audit_text.contains("\"PROVENANCE_SIGNING_FAILED\""),
        "expected PROVENANCE_SIGNING_FAILED in audit log: {audit_text}"
    );

    // 4. redact_diagnostics_with redacts workdir, code, and file in addition to message/hint/etc.
    let mut diag = DistilledDiagnostics {
        schema_version: "1".into(),
        run_id: "r1".into(),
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
        raw_log_cas_hash: "sha256:".to_string() + &"0".repeat(64),
        workdir: Some(format!("svc/{dyn_secret}")),
        diagnostics: vec![DistilledDiagnostic {
            id: "d1".into(),
            severity: "error".into(),
            category: "compiler".into(),
            code: Some(format!("E_{dyn_secret}")),
            file: Some(format!("src/{dyn_secret}.rs")),
            line: Some(1),
            end_line: None,
            column: None,
            message: "boom".into(),
            hint: None,
            symbol_signature: None,
            ast_context: None,
            clean_stack_trace: vec![],
        }],
        truncated_count: 0,
    };
    pipeline_io::redact_diagnostics_with(&mut diag, |s| vault.redact_str(s));
    assert!(!diag.workdir.unwrap().contains(&dyn_secret));
    assert!(
        !diag.diagnostics[0]
            .code
            .as_ref()
            .unwrap()
            .contains(&dyn_secret)
    );
    assert!(
        !diag.diagnostics[0]
            .file
            .as_ref()
            .unwrap()
            .contains(&dyn_secret)
    );
}

#[tokio::test]
async fn wave_c2_metrics_finops_cache_and_invalidation() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.log")).unwrap();
    let engine = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let initial = engine
        .cached_metrics_finops_summary(std::time::Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(initial.total_runs, 0);

    cas.upsert_run(&StoredRun {
        run_id: "r1".into(),
        repo_id: "org/app".into(),
        base_commit: "HEAD".into(),
        virtual_tree_hash: "sha256:t".into(),
        state: "PASSED".into(),
        patch_to_feedback_ms: 10,
        policy_json: "{}".into(),
        steps_json: "[]".into(),
        diagnostics_json: "[]".into(),
        ..Default::default()
    })
    .await
    .unwrap();

    // Within TTL, cached snapshot is returned without re-querying SQLite.
    let cached = engine
        .cached_metrics_finops_summary(std::time::Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(cached.total_runs, 0);

    // Explicit invalidation forces an immediate refresh.
    engine.invalidate_metrics_finops_cache().await;
    let refreshed = engine
        .cached_metrics_finops_summary(std::time::Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(refreshed.total_runs, 1);

    // Expired TTL also triggers a refresh.
    cas.upsert_run(&StoredRun {
        run_id: "r2".into(),
        repo_id: "org/app".into(),
        base_commit: "HEAD".into(),
        virtual_tree_hash: "sha256:t".into(),
        state: "PASSED".into(),
        patch_to_feedback_ms: 12,
        policy_json: "{}".into(),
        steps_json: "[]".into(),
        diagnostics_json: "[]".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    let expired = engine
        .cached_metrics_finops_summary(std::time::Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(expired.total_runs, 2);

    // seed_metrics_from_cas primes cache as well.
    engine.seed_metrics_from_cas().await.unwrap();
    assert!(engine.metrics_finops_cache.lock().await.is_some());

    // Exact TTL boundary is stale (strict `<`).
    assert!(cache_entry_is_fresh(
        Duration::from_secs(14),
        Duration::from_secs(15)
    ));
    assert!(!cache_entry_is_fresh(
        Duration::from_secs(15),
        Duration::from_secs(15)
    ));
}

#[tokio::test]
async fn wave_c2_incremental_wave_refresh_and_offloaded_dsl() {
    assert!(!LocalIsolatedRunner.isolates_workspace());
    assert!(
        !LocalIsolatedRunner::with_extra_env(std::collections::BTreeMap::new())
            .isolates_workspace()
    );
    assert!(sumex_runner::OverlayIsolatedRunner.isolates_workspace());
    assert!(runner::step_mutated_in_place(false, false));
    assert!(!runner::step_mutated_in_place(true, false));
    assert!(!runner::step_mutated_in_place(false, true));
    assert!(!runner::step_mutated_in_place(true, true));
    assert_eq!(
        runner::classify_wave_index_action(true, &[]),
        runner::WaveIndexAction::FullScan
    );
    assert_eq!(
        runner::classify_wave_index_action(true, &["a.txt".into()]),
        runner::WaveIndexAction::FullScan
    );
    assert_eq!(
        runner::classify_wave_index_action(false, &["a.txt".into()]),
        runner::WaveIndexAction::IncrementalRefresh
    );
    assert_eq!(
        runner::classify_wave_index_action(false, &[]),
        runner::WaveIndexAction::Reuse
    );

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "two-wave",
  steps: [
    step("gen", {
      command: ["sh", "-c", "printf v2 > out.txt"],
      outputs: ["out.txt"],
      cache_policy: "disabled"
    }),
    step("noop", {
      depends_on: ["gen"],
      command: ["true"],
      cache_policy: "disabled"
    }),
    step("check", {
      depends_on: ["noop"],
      command: ["grep", "-q", "v2", "out.txt"],
      inputs: ["out.txt"],
      cache_policy: "disabled"
    })
  ]
});"#;
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), pipeline).unwrap();
    std::fs::write(repo_dir.join("out.txt"), "v1\n").unwrap();
    let git = |args: &[&str]| {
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
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "ci@sumex.dev"]);
    git(&["config", "user.name", "Sumex"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    let cas = CasStore::open(dir.path().join("data")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.log")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(sumex_runner::OverlayIsolatedRunner),
        Some(dir.path().to_path_buf()),
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let dag = engine
        .evaluate_pipeline_ts_offloaded(pipeline.to_string())
        .await
        .unwrap();
    assert_eq!(dag.steps.len(), 3);

    // Prime cache with 0 runs before executing so we verify post-upsert invalidation.
    let prom_before = engine.render_prometheus_metrics().await.unwrap();
    assert!(
        prom_before.contains("sumex_finops_runs_total 0"),
        "{prom_before}"
    );

    let res = engine
        .execute_patch_with_options(
            PatchSubmission {
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![],
                actor: AuditActor {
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
            },
            TrustedExecutionOptions {
                trusted_pipeline_ts: Some(pipeline.to_string()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res.state, "PASSED");
    assert_eq!(res.steps.len(), 3);
    let prom = engine.render_prometheus_metrics().await.unwrap();
    assert!(prom.contains("sumex_finops_runs_total 1"), "{prom}");
    assert!(
        prom.contains("sumex_runs_total{state=\"PASSED\"} 1"),
        "{prom}"
    );
}

#[tokio::test]
async fn issue_309_verify_compiler_cache_bearer_requires_auth_when_any_token_configured() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let all_none = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );
    assert_eq!(
        all_none.verify_compiler_cache_bearer(None),
        Some(CompilerCacheAuthContext {
            access: CompilerCacheAccess::ReadWrite,
            pool: "pool_a",
        })
    );

    let admin_only = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        Some("adm".into()),
        AuditLog::open(dir.path().join("a1.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    );
    assert_eq!(admin_only.verify_compiler_cache_bearer(None), None);
    assert_eq!(
        admin_only.verify_compiler_cache_bearer(Some("Bearer adm")),
        None
    );

    let pool_a_only = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("a2.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_worker_auth_tokens(Some("pa".into()), None);
    assert_eq!(pool_a_only.verify_compiler_cache_bearer(None), None);
    assert_eq!(
        pool_a_only.verify_compiler_cache_bearer(Some("Bearer pa")),
        Some(CompilerCacheAuthContext {
            access: CompilerCacheAccess::ReadWrite,
            pool: "pool_a",
        })
    );
    assert_eq!(
        pool_a_only.verify_compiler_cache_bearer(Some("Bearer wrong")),
        None
    );
    assert_eq!(
        pool_a_only.verify_compiler_cache_bearer(Some("Bearer   ")),
        None
    );
    assert_eq!(
        pool_a_only.verify_compiler_cache_bearer(Some("Basic pa")),
        None
    );

    let pool_b_only = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("a3.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_worker_auth_tokens(None, Some("pb".into()));
    assert_eq!(pool_b_only.verify_compiler_cache_bearer(None), None);
    assert_eq!(
        pool_b_only.verify_compiler_cache_bearer(Some("Bearer pb")),
        Some(CompilerCacheAuthContext {
            access: CompilerCacheAccess::ReadOnly,
            pool: "pool_b",
        })
    );
    assert_eq!(
        pool_b_only.verify_compiler_cache_bearer(Some("Bearer wrong")),
        None
    );

    let combined = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        Some("adm".into()),
        AuditLog::open(dir.path().join("a4.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_worker_auth_tokens(Some("pa".into()), Some("pb".into()));
    assert_eq!(
        combined.verify_compiler_cache_bearer(Some("Bearer pa")),
        Some(CompilerCacheAuthContext {
            access: CompilerCacheAccess::ReadWrite,
            pool: "pool_a",
        })
    );
    assert_eq!(
        combined.verify_compiler_cache_bearer(Some("Bearer pb")),
        Some(CompilerCacheAuthContext {
            access: CompilerCacheAccess::ReadOnly,
            pool: "pool_b",
        })
    );
    assert_eq!(
        combined.verify_compiler_cache_bearer(Some("Bearer adm")),
        None
    );

    // Issue #455 (SEC-4): admin auth_token must be rejected even if duplicated into worker/kata/cache tokens.
    let dup_legacy = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        Some("shared-adm".into()),
        AuditLog::open(dir.path().join("a5.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_worker_auth_tokens(Some("shared-adm".into()), Some("shared-adm".into()));
    assert_eq!(
        dup_legacy.verify_compiler_cache_bearer(Some("Bearer shared-adm")),
        None
    );

    let dup_dedicated = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        Some("shared-adm".into()),
        AuditLog::open(dir.path().join("a6.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_compiler_cache_auth_tokens(Some("shared-adm".into()), Some("shared-adm".into()));
    assert_eq!(
        dup_dedicated.verify_compiler_cache_bearer(Some("Bearer shared-adm")),
        None
    );
    let distinct_dedicated = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        Some("adm-only".into()),
        AuditLog::open(dir.path().join("a7.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_compiler_cache_auth_tokens(Some("cc-rw".into()), Some("cc-ro".into()));
    assert_eq!(
        distinct_dedicated.verify_compiler_cache_bearer(Some("Bearer adm-only")),
        None
    );
    assert_eq!(
        distinct_dedicated.verify_compiler_cache_bearer(Some("Bearer cc-rw")),
        Some(CompilerCacheAuthContext {
            access: CompilerCacheAccess::ReadWrite,
            pool: "pool_a",
        })
    );
    assert_eq!(
        distinct_dedicated.verify_compiler_cache_bearer(Some("Bearer cc-ro")),
        Some(CompilerCacheAuthContext {
            access: CompilerCacheAccess::ReadOnly,
            pool: "pool_b",
        })
    );

    // Issue #455 (SEC-5): has_compiler_cache_auth checks all 5 token fields for non-blank values.
    assert!(!all_none.has_compiler_cache_auth());
    assert!(admin_only.has_compiler_cache_auth());
    assert!(pool_a_only.has_compiler_cache_auth());
    assert!(pool_b_only.has_compiler_cache_auth());
    let cc_rw_only = SumexEngine::new(
        all_none.cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("a8.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_compiler_cache_auth_tokens(Some("rw".into()), None);
    assert!(cc_rw_only.has_compiler_cache_auth());
    let cc_ro_only = SumexEngine::new(
        all_none.cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("a9.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_compiler_cache_auth_tokens(None, Some("ro".into()));
    assert!(cc_ro_only.has_compiler_cache_auth());
    let ws_only = SumexEngine::new(
        all_none.cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        Some("   ".into()),
        AuditLog::open(dir.path().join("a10.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_worker_auth_tokens(Some("  ".into()), Some("\t".into()))
    .with_compiler_cache_auth_tokens(Some("".into()), Some(" \n ".into()));
    assert!(!ws_only.has_compiler_cache_auth());
}

#[test]
fn issue_306_overloaded_classifier_and_ast_key_gate() {
    let direct = anyhow::Error::new(ServerOverloadedError);
    assert!(is_overloaded_error(&direct));
    let wrapped = direct.context("submit patch").context("grpc");
    assert!(is_overloaded_error(&wrapped));
    let unrelated = anyhow::anyhow!("other").context("outer");
    assert!(!is_overloaded_error(&unrelated));

    use sumex_core::CachePolicy;
    assert!(!runner::should_compute_ast_action_key(
        &CachePolicy::Disabled,
        true,
        true
    ));
    assert!(!runner::should_compute_ast_action_key(
        &CachePolicy::ReadOnly,
        false,
        true
    ));
    assert!(!runner::should_compute_ast_action_key(
        &CachePolicy::ReadOnly,
        true,
        false
    ));
    assert!(runner::should_compute_ast_action_key(
        &CachePolicy::ReadOnly,
        true,
        true
    ));
    assert!(!runner::should_compute_ast_action_key(
        &CachePolicy::ReadWrite,
        false,
        true
    ));
    assert!(!runner::should_compute_ast_action_key(
        &CachePolicy::ReadWrite,
        true,
        false
    ));
    assert!(runner::should_compute_ast_action_key(
        &CachePolicy::ReadWrite,
        true,
        true
    ));
}

#[test]
fn issue_301_slice_step_logs_handles_tail_lines_and_utf8_max_tokens() {
    let empty = slice_step_logs("", None, None);
    assert_eq!(empty, (String::new(), 0, 0, 0, 0, false));

    let text = "line1\nline2\nline3\nline4";
    let (out0, tot0, ret0, _, _, trunc0) = slice_step_logs(text, Some(0), None);
    assert_eq!((out0.as_str(), tot0, ret0, trunc0), ("", 4, 0, true));

    let (out_empty_0, _, _, _, _, trunc_empty_0) = slice_step_logs("", Some(0), None);
    assert_eq!((out_empty_0.as_str(), trunc_empty_0), ("", false));

    let (out2, tot2, ret2, tb2, rb2, trunc2) = slice_step_logs(text, Some(2), None);
    assert_eq!(out2, "line3\nline4");
    assert_eq!((tot2, ret2, tb2, rb2, trunc2), (4, 2, text.len(), 11, true));

    // Non-power-of-two line count distinguishes `total_lines - n` from `total_lines / n`.
    let five = "l1\nl2\nl3\nl4\nl5";
    let (out5, tot5, ret5, _, _, trunc5) = slice_step_logs(five, Some(2), None);
    assert_eq!(out5, "l4\nl5");
    assert_eq!((tot5, ret5, trunc5), (5, 2, true));

    // Exact token byte boundary (8 bytes == 2 * 4) is NOT truncated.
    let exact = "12345678";
    let (out_exact, _, _, _, rb_exact, trunc_exact) = slice_step_logs(exact, None, Some(2));
    assert_eq!(out_exact, exact);
    assert_eq!((rb_exact, trunc_exact), (8, false));

    let (out_all, _, ret_all, _, _, trunc_all) = slice_step_logs(text, Some(4), None);
    assert_eq!(out_all, text);
    assert_eq!((ret_all, trunc_all), (4, false));

    let (out_tok0, _, _, _, _, trunc_tok0) = slice_step_logs(text, None, Some(0));
    assert_eq!((out_tok0.as_str(), trunc_tok0), ("", true));

    let (out_empty_tok0, _, _, _, _, trunc_empty_tok0) = slice_step_logs("", None, Some(0));
    assert_eq!((out_empty_tok0.as_str(), trunc_empty_tok0), ("", false));

    // UTF-8 multi-byte tail slicing never panics or splits code points.
    let utf8 = "áéíóú1234";
    let (out_utf8, _, _, _, rb_u, trunc_u) = slice_step_logs(utf8, None, Some(1));
    assert!(trunc_u);
    assert!(rb_u <= 4);
    assert_eq!(out_utf8, "1234");
}

#[test]
fn issue_358_slice_step_logs_clamps_max_tokens_to_upper_cap() {
    let max_bytes = MAX_STEP_LOGS_MAX_TOKENS * 4;
    let exact = "a".repeat(max_bytes);
    let (out_exact, _, _, tb_exact, rb_exact, trunc_exact) =
        slice_step_logs(&exact, None, Some(MAX_STEP_LOGS_MAX_TOKENS));
    assert_eq!(tb_exact, max_bytes);
    assert_eq!(rb_exact, max_bytes);
    assert_eq!(out_exact.len(), max_bytes);
    assert!(!trunc_exact);

    let over = "b".repeat(max_bytes + 100);
    for req_budget in [MAX_STEP_LOGS_MAX_TOKENS + 50_000, usize::MAX] {
        let (out_over, _, _, tb_over, rb_over, trunc_over) =
            slice_step_logs(&over, None, Some(req_budget));
        assert_eq!(tb_over, max_bytes + 100);
        assert_eq!(rb_over, max_bytes);
        assert_eq!(out_over.len(), max_bytes);
        assert!(trunc_over);
    }
}

#[tokio::test]
async fn issue_301_get_step_logs_redacts_secrets_and_cancel_run_stops_active_step() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("data")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
    let secret_val = format!("ghp_{}", "s".repeat(36));
    let mut vault = SecretVault::new();
    vault.insert("GH_TOKEN", &secret_val);

    let raw_hash = cas
        .put_blob(format!("first\nleak={secret_val}\nlast").as_bytes())
        .await
        .unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        vault,
    ));
    let step_res = RunStepResult {
        step_id: "build".into(),
        state: "PASSED".into(),
        cache_hit: "NONE".into(),
        duration_ms: 10,
        exit_code: 0,
        flaky_detected: false,
        raw_log_cas_hash: raw_hash.clone(),
        runner_backend: "local".into(),
        vm_boot_ms: 0,
        worker_id: None,
        l1_cache_hits: 0,
        blobs_fetched: 0,
        output_digests: vec![],
        advisory: false,
        queue_wait_ms: 0,
    };
    let empty_step = RunStepResult {
        step_id: "empty".into(),
        raw_log_cas_hash: String::new(),
        ..step_res.clone()
    };
    cas.upsert_run(&sumex_core::StoredRun {
        run_id: "run_logs".into(),
        repo_id: "repo".into(),
        base_commit: "HEAD".into(),
        virtual_tree_hash: "v".into(),
        state: "PASSED".into(),
        patch_to_feedback_ms: 10,
        policy_json: serde_json::to_string(&sumex_policy::PolicyEvaluation {
            risk_level: sumex_policy::RiskLevel::Low,
            decision: sumex_policy::PolicyDecision::AutoMerge,
            violations: vec![],
            blast_radius_score: 0.0,
            blast_radius_contributors: vec![],
        })
        .unwrap(),
        steps_json: serde_json::to_string(&vec![step_res, empty_step]).unwrap(),
        diagnostics_json: "[]".into(),
        ..Default::default()
    })
    .await
    .unwrap();

    assert!(matches!(
        engine.get_step_logs(" ", "build", None, None).await,
        Err(StepLogsError::InvalidInput(_))
    ));
    assert!(matches!(
        engine.get_step_logs("run_logs", "", None, None).await,
        Err(StepLogsError::InvalidInput(_))
    ));
    assert!(matches!(
        engine.get_step_logs("missing", "build", None, None).await,
        Err(StepLogsError::RunNotFound(_))
    ));
    assert!(matches!(
        engine
            .get_step_logs("run_logs", "missing", None, None)
            .await,
        Err(StepLogsError::StepNotFound(_))
    ));
    let empty_logs = engine
        .get_step_logs("run_logs", "empty", None, None)
        .await
        .unwrap();
    assert!(empty_logs.logs.is_empty());
    assert_eq!(empty_logs.total_lines, 0);

    let logs = engine
        .get_step_logs("run_logs", "build", Some(2), None)
        .await
        .unwrap();
    assert!(!logs.logs.contains(&secret_val));
    assert!(logs.logs.contains("[REDACTED_BY_SUMEX]"));
    assert_eq!(logs.total_lines, 3);
    assert_eq!(logs.returned_lines, 2);
    assert!(logs.truncated);
    assert_eq!(logs.raw_log_cas_hash, raw_hash);

    // cancel_run validation & already-finished run behavior
    assert!(matches!(
        engine.cancel_run("  ").await,
        Err(CancelRunError::InvalidRunId(_))
    ));
    assert!(matches!(
        engine.cancel_run("nope").await,
        Err(CancelRunError::NotFound(_))
    ));
    let finished = engine.cancel_run("run_logs").await.unwrap();
    assert!(!finished.cancelled);
    assert_eq!(finished.state, "PASSED");

    // Cancel an active in-flight async run cooperatively.
    let repo_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
    std::fs::write(
        repo_dir.path().join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cancel-test",
  steps: [step("slow", { command: ["sleep", "5"] })],
});
"#,
    )
    .unwrap();
    let init_git = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(repo_dir.path())
            .status()
            .unwrap();
        assert!(st.success());
    };
    init_git(&["init"]);
    init_git(&["config", "user.email", "t@example.com"]);
    init_git(&["config", "user.name", "t"]);
    init_git(&["add", "."]);
    init_git(&["commit", "-m", "init"]);

    let engine_repo = Arc::new(SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        Some(repo_dir.path().to_path_buf()),
        None,
        AuditLog::open(dir.path().join("data/audit2.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    ));
    let accepted = engine_repo
        .submit_patch_async(
            PatchSubmission {
                repo_id: repo_dir.path().to_string_lossy().into_owned(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![],
                actor: AuditActor {
                    kind: "AGENT".into(),
                    identity: "bot".into(),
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
            4,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let cancel_out = engine_repo.cancel_run(&accepted.run_id).await.unwrap();
    assert!(cancel_out.cancelled);
    assert_eq!(cancel_out.state, "CANCELLING");
    assert!(engine_repo.drain_async_runs(Duration::from_secs(3)).await);
    let done = engine_repo
        .get_run(&accepted.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(done.state, "CANCELLED");

    let after_done = engine_repo.cancel_run(&accepted.run_id).await.unwrap();
    assert!(!after_done.cancelled);
    assert_eq!(after_done.state, "CANCELLED");

    let _direct_rx = engine_repo.register_cancellation("run-unreg-direct");
    engine_repo.unregister_cancellation("run-unreg-direct");
    assert!(matches!(
        engine_repo.cancel_run("run-unreg-direct").await,
        Err(CancelRunError::NotFound(_))
    ));
}

#[tokio::test]
async fn issue_355_verify_compiler_cache_bearer_dedicated_and_legacy_modes() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let admin = format!("adm_{}", "a".repeat(20));
    let worker = format!("wk_{}", "w".repeat(20));
    let kata = format!("kt_{}", "k".repeat(20));
    let cc_rw = format!("crw_{}", "r".repeat(20));
    let cc_ro = format!("cro_{}", "o".repeat(20));

    // 1. All None -> open ReadWrite (pool_a).
    let open_eng = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );
    let open_ctx = open_eng.verify_compiler_cache_bearer(None).unwrap();
    assert_eq!(open_ctx.access, CompilerCacheAccess::ReadWrite);
    assert_eq!(open_ctx.pool, "pool_a");

    // 2. Dedicated RW+RO mode rejects admin/worker/kata/whitespace/missing and separates RO/RW.
    let ded_eng = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        Some(admin.clone()),
        AuditLog::open(dir.path().join("audit2.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_worker_auth_tokens(Some(worker.clone()), Some(kata.clone()))
    .with_compiler_cache_auth_tokens(Some(cc_rw.clone()), Some(cc_ro.clone()));
    assert!(ded_eng.verify_compiler_cache_bearer(None).is_none());
    assert!(
        ded_eng
            .verify_compiler_cache_bearer(Some("Bearer   "))
            .is_none()
    );
    for rejected in [&admin, &worker, &kata] {
        assert!(
            ded_eng
                .verify_compiler_cache_bearer(Some(&format!("Bearer {rejected}")))
                .is_none()
        );
    }
    let ro_ctx = ded_eng
        .verify_compiler_cache_bearer(Some(&format!("Bearer {cc_ro}")))
        .unwrap();
    assert_eq!(ro_ctx.access, CompilerCacheAccess::ReadOnly);
    assert_eq!(ro_ctx.pool, "pool_b");
    let rw_ctx = ded_eng
        .verify_compiler_cache_bearer(Some(&format!("Bearer {cc_rw}")))
        .unwrap();
    assert_eq!(rw_ctx.access, CompilerCacheAccess::ReadWrite);
    assert_eq!(rw_ctx.pool, "pool_a");

    // 3. Dedicated RO-only (even with auth_token/worker/kata all None) enforces auth and rejects RW.
    let ro_only_eng = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("audit3.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_compiler_cache_auth_tokens(None, Some(cc_ro.clone()));
    assert!(ro_only_eng.verify_compiler_cache_bearer(None).is_none());
    assert_eq!(
        ro_only_eng
            .verify_compiler_cache_bearer(Some(&format!("Bearer {cc_ro}")))
            .unwrap()
            .access,
        CompilerCacheAccess::ReadOnly
    );

    // 4. Dedicated RW-only (even with auth_token/worker/kata all None) enforces auth.
    let rw_only_eng = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("audit4.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_compiler_cache_auth_tokens(Some(cc_rw.clone()), None);
    assert!(rw_only_eng.verify_compiler_cache_bearer(None).is_none());
    assert_eq!(
        rw_only_eng
            .verify_compiler_cache_bearer(Some(&format!("Bearer {cc_rw}")))
            .unwrap()
            .access,
        CompilerCacheAccess::ReadWrite
    );

    // 5. Equal dedicated RW and RO tokens fail closed to ReadOnly.
    let eq_eng = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("audit5.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_compiler_cache_auth_tokens(Some(cc_rw.clone()), Some(cc_rw.clone()));
    assert_eq!(
        eq_eng
            .verify_compiler_cache_bearer(Some(&format!("Bearer {cc_rw}")))
            .unwrap()
            .access,
        CompilerCacheAccess::ReadOnly
    );

    // 6. Legacy fallback (no dedicated tokens) uses worker_auth_token/kata_worker_auth_token.
    let leg_eng = SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        Some(admin.clone()),
        AuditLog::open(dir.path().join("audit6.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_worker_auth_tokens(Some(worker.clone()), Some(kata.clone()));
    assert!(
        leg_eng
            .verify_compiler_cache_bearer(Some(&format!("Bearer {admin}")))
            .is_none()
    );
    assert_eq!(
        leg_eng
            .verify_compiler_cache_bearer(Some(&format!("Bearer {kata}")))
            .unwrap()
            .access,
        CompilerCacheAccess::ReadOnly
    );
    assert_eq!(
        leg_eng
            .verify_compiler_cache_bearer(Some(&format!("Bearer {worker}")))
            .unwrap()
            .access,
        CompilerCacheAccess::ReadWrite
    );

    // 7. Whitespace configured tokens never authenticate.
    let ws_eng = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        AuditLog::open(dir.path().join("audit7.jsonl")).unwrap(),
        None,
        SecretVault::new(),
    )
    .with_compiler_cache_auth_tokens(Some("   ".into()), Some("   ".into()));
    assert!(
        ws_eng
            .verify_compiler_cache_bearer(Some("Bearer    "))
            .is_none()
    );
    assert!(ws_eng.verify_compiler_cache_bearer(None).is_none());
}

#[tokio::test]
async fn issue_356_provenance_signing_authorization_matrix_and_rejections() {
    use sumex_policy::PolicyDecision;

    let sha = "c3".repeat(20);
    // 1. Full truth table for is_provenance_signing_authorized.
    assert!(runner::is_provenance_signing_authorized(
        true,
        false,
        true,
        true,
        &PolicyDecision::AutoMerge,
        Some(&sha),
    ));
    assert!(runner::is_provenance_signing_authorized(
        true,
        false,
        true,
        true,
        &PolicyDecision::Allow,
        Some(&sha),
    ));
    assert!(!runner::is_provenance_signing_authorized(
        false,
        false,
        true,
        true,
        &PolicyDecision::AutoMerge,
        Some(&sha),
    ));
    assert!(!runner::is_provenance_signing_authorized(
        true,
        true,
        true,
        true,
        &PolicyDecision::AutoMerge,
        Some(&sha),
    ));
    assert!(!runner::is_provenance_signing_authorized(
        true,
        false,
        false,
        true,
        &PolicyDecision::AutoMerge,
        Some(&sha),
    ));
    assert!(!runner::is_provenance_signing_authorized(
        true,
        false,
        true,
        false,
        &PolicyDecision::AutoMerge,
        Some(&sha),
    ));
    assert!(!runner::is_provenance_signing_authorized(
        true,
        false,
        true,
        true,
        &PolicyDecision::HumanReviewRequired,
        Some(&sha),
    ));
    assert!(!runner::is_provenance_signing_authorized(
        true,
        false,
        true,
        true,
        &PolicyDecision::Block,
        Some(&sha),
    ));
    assert!(!runner::is_provenance_signing_authorized(
        true,
        false,
        true,
        true,
        &PolicyDecision::AutoMerge,
        None,
    ));

    // 2. Integration: fail_closed=true with a cosign binary that always fails proves cosign is
    // NEVER invoked for speculative/unauthorized runs.
    let dir = tempfile::tempdir().unwrap();
    let base_repo = dir.path().join("base");
    std::fs::create_dir_all(base_repo.join(".sumex")).unwrap();
    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "no-spec-sign",
  steps: [
    step("rel", { stage: "release", inputs: [".sumex/pipeline.ts"], command: ["true"] })
  ]
});"#;
    std::fs::write(base_repo.join(".sumex/pipeline.ts"), pipeline).unwrap();
    std::fs::write(base_repo.join("README.md"), "hello\n").unwrap();

    let python_bin = if std::path::Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let boom_cosign = dir.path().join("boom-cosign");
    std::fs::write(
        &boom_cosign,
        format!(
            "#!{python_bin}\nimport sys\nsys.stderr.write('should-not-run\\n')\nsys.exit(99)\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&boom_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    )
    .with_provenance_signing(crate::provenance::ProvenanceSigningConfig {
        mode: crate::provenance::ProvenanceSigningMode::CosignKeyless,
        cosign_bin: boom_cosign,
        stages: vec![Stage::PostMerge, Stage::Release],
        fail_closed: true,
        ..crate::provenance::ProvenanceSigningConfig::default()
    });

    let actor = AuditActor {
        kind: "AGENT".into(),
        identity: "mcp-client".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };

    // Speculative MCP/gRPC execute_patch (allow_provenance_signing=false) passes without signing.
    let spec_res = engine
        .execute_patch_with_options(
            PatchSubmission {
                repo_id: "fike/sumex".into(),
                base_commit: sha.clone(),
                unified_diff: String::new(),
                extra_files: vec![],
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![Stage::Release],
                speculative_queue: false,
                preapplied_diff: true,
            },
            TrustedExecutionOptions {
                trusted_base_repo: Some(base_repo.clone()),
                head_sha: Some(sha.clone()),
                allow_provenance_signing: false,
                ..TrustedExecutionOptions::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(spec_res.state, "PASSED");
    assert!(spec_res.provenance_bundle_cas_hash.is_none());

    // Even with allow_provenance_signing=true, each violated invariant blocks signing.
    let cases = vec![
        (
            "force_high_risk_isolation",
            true,
            true,
            vec![],
            String::new(),
            Some(sha.clone()),
        ),
        (
            "preapplied_diff_false",
            false,
            false,
            vec![],
            String::new(),
            Some(sha.clone()),
        ),
        (
            "non_empty_extra_files",
            false,
            true,
            vec![sumex_core::FileDelta {
                path: "notes.txt".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: b"extra".to_vec(),
                mode: None,
            }],
            String::new(),
            Some(sha.clone()),
        ),
        (
            "human_review_pipeline_diff",
            false,
            true,
            vec![],
            "diff --git a/.sumex/pipeline.ts b/.sumex/pipeline.ts\n--- a/.sumex/pipeline.ts\n+++ b/.sumex/pipeline.ts\n@@ -2,3 +2,3 @@\n export default definePipeline({\n-  name: \"no-spec-sign\",\n+  name: \"no-spec-sign-mod\",\n   steps: [\n".to_string(),
            Some(sha.clone()),
        ),
        (
            "missing_head_sha",
            false,
            true,
            vec![],
            String::new(),
            None,
        ),
    ];

    for (label, force_iso, preapplied, extra_files, diff, head_sha) in cases {
        let res = engine
            .execute_patch_with_options(
                PatchSubmission {
                    repo_id: "fike/sumex".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: diff,
                    extra_files,
                    actor: actor.clone(),
                    target_steps: vec![],
                    stages: vec![Stage::Release],
                    speculative_queue: false,
                    preapplied_diff: preapplied,
                },
                TrustedExecutionOptions {
                    trusted_base_repo: Some(base_repo.clone()),
                    trusted_pipeline_ts: force_iso.then(|| pipeline.to_string()),
                    force_high_risk_isolation: force_iso,
                    head_sha,
                    allow_provenance_signing: true,
                    ..TrustedExecutionOptions::default()
                },
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("case '{label}' must not invoke cosign: {e:#}"));
        assert!(
            res.provenance_bundle_cas_hash.is_none(),
            "case '{label}' must skip provenance signing"
        );
    }
}

#[tokio::test]
async fn issue_361_ready_queue_abort_drain_and_local_full_scan_serialization() {
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use sumex_runner::{RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput};

    // 1. Exhaustive 8-case truth table for should_defer_full_scan_until_in_flight_drains.
    for req_scan in [false, true] {
        for isolates in [false, true] {
            for has_in_flight in [false, true] {
                assert_eq!(
                    runner::should_defer_full_scan_until_in_flight_drains(
                        req_scan,
                        isolates,
                        has_in_flight
                    ),
                    req_scan && !isolates && has_in_flight,
                    "({req_scan}, {isolates}, {has_in_flight})"
                );
            }
        }
    }

    let test_actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "alice".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };

    // 2. Abort drain: ready-batch compute_ast_action_key failure must abort and fully drain in_flight siblings.
    struct ActiveGuard(Arc<AtomicUsize>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    struct AbortDrainRunner {
        active_tasks: Arc<AtomicUsize>,
        slow_started: Arc<tokio::sync::Notify>,
    }
    #[async_trait]
    impl SandboxRunner for AbortDrainRunner {
        fn backend_name(&self) -> &'static str {
            "mock_abort_drain"
        }
        fn isolates_workspace(&self) -> bool {
            true
        }
        async fn execute_step(
            &self,
            _ws: &std::path::Path,
            _step: &sumex_core::StepSpec,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            ws: &std::path::Path,
            step: &sumex_core::StepSpec,
            _ctx: &StepDispatchContext,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            match step.id.as_str() {
                "slow_sibling" => {
                    self.active_tasks.fetch_add(1, Ordering::SeqCst);
                    let _guard = ActiveGuard(Arc::clone(&self.active_tasks));
                    self.slow_started.notify_one();
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                "fast_setup" => {
                    self.slow_started.notified().await;
                    std::fs::remove_file(ws.join("src/lib.rs")).unwrap();
                    Ok(StepExecutionOutput {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        duration_ms: 1,
                        vm_boot_ms: 0,
                        runner_backend: "mock_abort_drain".into(),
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
                other => panic!("unexpected step '{other}'"),
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("abort-repo");
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::write(repo_dir.join("src/lib.rs"), "pub fn api() -> u8 { 1 }\n").unwrap();
    std::fs::write(repo_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
    let abort_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "abort-drain",
  steps: [
    step("slow_sibling", { command: ["true"], cache_policy: "disabled" }),
    step("fast_setup", { command: ["true"], inputs: ["src/lib.rs"], cache_policy: "disabled" }),
    step("ast_child", {
      depends_on: ["fast_setup"],
      command: ["true"],
      inputs: ["src/main.rs"],
      interface_inputs: ["src/lib.rs"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] },
      cache_policy: "read_only"
    })
  ]
});"#;
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), abort_pipeline).unwrap();

    let active_tasks = Arc::new(AtomicUsize::new(0));
    let slow_started = Arc::new(tokio::sync::Notify::new());
    let cas = CasStore::open(dir.path().join("cas-abort")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit-abort.jsonl")).unwrap();
    let engine_abort = SumexEngine::new(
        cas,
        Arc::new(AbortDrainRunner {
            active_tasks: Arc::clone(&active_tasks),
            slow_started,
        }),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );
    let err = engine_abort
        .execute_patch_with_options(
            PatchSubmission {
                repo_id: repo_dir.to_string_lossy().into_owned(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![
                    sumex_core::FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: abort_pipeline.as_bytes().to_vec(),
                        mode: None,
                    },
                    sumex_core::FileDelta {
                        path: "src/lib.rs".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: b"pub fn api() -> u8 { 1 }\n".to_vec(),
                        mode: None,
                    },
                    sumex_core::FileDelta {
                        path: "src/main.rs".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: b"fn main() {}\n".to_vec(),
                        mode: None,
                    },
                ],
                actor: test_actor.clone(),
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            },
            TrustedExecutionOptions::default(),
            None,
        )
        .await
        .expect_err("deleted upstream AST input must fail ready-batch");
    let err_msg = format!("{err:#}");
    assert!(
        err_msg.contains("No such file") || err_msg.contains("not found"),
        "expected compute_ast_action_key NotFound error, got: {err_msg}"
    );
    assert!(
        active_tasks.load(Ordering::SeqCst) == 0,
        "in_flight slow_sibling must be aborted and drained before returning error: {err_msg}"
    );

    // 3. Local FullScan drain: non-isolating runner must wait for in-flight siblings before FullScan.
    struct LocalScanRunner {
        b_active: Arc<AtomicBool>,
        b_started: Arc<tokio::sync::Notify>,
        child_saw_clean: Arc<AtomicBool>,
    }
    #[async_trait]
    impl SandboxRunner for LocalScanRunner {
        fn backend_name(&self) -> &'static str {
            "mock_local_scan"
        }
        fn isolates_workspace(&self) -> bool {
            false
        }
        async fn execute_step(
            &self,
            _ws: &std::path::Path,
            _step: &sumex_core::StepSpec,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            ws: &std::path::Path,
            step: &sumex_core::StepSpec,
            ctx: &StepDispatchContext,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            match step.id.as_str() {
                "slow_b" => {
                    self.b_active.store(true, Ordering::SeqCst);
                    self.b_started.notify_one();
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    std::fs::write(ws.join("b.txt"), "from-b\n").unwrap();
                    self.b_active.store(false, Ordering::SeqCst);
                }
                "fast_a" => {
                    self.b_started.notified().await;
                    std::fs::write(ws.join("a.txt"), "from-a\n").unwrap();
                }
                "child_c" => {
                    assert!(
                        !self.b_active.load(Ordering::SeqCst),
                        "FullScan must drain slow_b before launching child_c"
                    );
                    assert!(
                        ctx.file_hashes.contains_key("b.txt"),
                        "FullScan after drain must observe b.txt written by slow_b"
                    );
                    self.child_saw_clean.store(true, Ordering::SeqCst);
                }
                other => panic!("unexpected step '{other}'"),
            }
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "mock_local_scan".into(),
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

    let scan_repo = dir.path().join("scan-repo");
    std::fs::create_dir_all(scan_repo.join(".sumex")).unwrap();
    let scan_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "local-scan-drain",
  steps: [
    step("slow_b", { command: ["true"], cache_policy: "disabled" }),
    step("fast_a", { command: ["true"], cache_policy: "disabled" }),
    step("child_c", {
      depends_on: ["fast_a"],
      command: ["true"],
      inputs: ["a.txt", "b.txt"],
      cache_policy: "disabled"
    })
  ]
});"#;
    std::fs::write(scan_repo.join(".sumex/pipeline.ts"), scan_pipeline).unwrap();

    let b_active = Arc::new(AtomicBool::new(false));
    let b_started = Arc::new(tokio::sync::Notify::new());
    let child_saw_clean = Arc::new(AtomicBool::new(false));
    let cas_scan = CasStore::open(dir.path().join("cas-scan")).await.unwrap();
    let audit_scan = AuditLog::open(dir.path().join("audit-scan.jsonl")).unwrap();
    let engine_scan = SumexEngine::new(
        cas_scan,
        Arc::new(LocalScanRunner {
            b_active,
            b_started,
            child_saw_clean: Arc::clone(&child_saw_clean),
        }),
        None,
        None,
        audit_scan,
        None,
        SecretVault::new(),
    );
    let scan_res = engine_scan
        .execute_patch_with_options(
            PatchSubmission {
                repo_id: scan_repo.to_string_lossy().into_owned(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: scan_pipeline.as_bytes().to_vec(),
                    mode: None,
                }],
                actor: test_actor,
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            },
            TrustedExecutionOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(scan_res.state, "PASSED");
    assert!(child_saw_clean.load(Ordering::SeqCst));
}

#[tokio::test]
async fn issue_361_isolated_retry_skips_output_collection_on_failed_attempt() {
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use sumex_runner::{RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput};

    struct FlakyOversizedOutputRunner {
        attempts: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl SandboxRunner for FlakyOversizedOutputRunner {
        fn backend_name(&self) -> &'static str {
            "mock_flaky_oversized_output"
        }
        fn isolates_workspace(&self) -> bool {
            true
        }
        async fn execute_step(
            &self,
            _ws: &std::path::Path,
            _step: &sumex_core::StepSpec,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            ws: &std::path::Path,
            _step: &sumex_core::StepSpec,
            _ctx: &StepDispatchContext,
        ) -> std::result::Result<StepExecutionOutput, RunnerError> {
            let n = self.attempts.fetch_add(1, Ordering::SeqCst);
            let out_path = ws.join("out.txt");
            let exit_code = if n == 0 {
                let f = std::fs::File::create(&out_path).unwrap();
                f.set_len(sumex_core::patch::DEFAULT_MAX_OUTPUT_FILE_BYTES + 1)
                    .unwrap();
                1
            } else {
                let _ = std::fs::remove_file(&out_path);
                std::fs::write(&out_path, b"clean-ok\n").unwrap();
                0
            };
            Ok(StepExecutionOutput {
                exit_code,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "mock_flaky_oversized_output".into(),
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
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "flaky-output",
  steps: [
    step("flaky_out", {
      command: ["true"],
      outputs: ["out.txt"],
      flakiness: { retry_on_fail: true, max_retries: 1 },
      cache_policy: "disabled"
    })
  ]
});"#;
    let attempts = Arc::new(AtomicUsize::new(0));
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(FlakyOversizedOutputRunner {
            attempts: Arc::clone(&attempts),
        }),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );
    let res = engine
        .execute_patch_with_options(
            PatchSubmission {
                repo_id: repo_dir.to_string_lossy().into_owned(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipeline.as_bytes().to_vec(),
                    mode: None,
                }],
                actor: AuditActor {
                    kind: "HUMAN".into(),
                    identity: "alice".into(),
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
            TrustedExecutionOptions::default(),
            None,
        )
        .await
        .expect("failed attempt oversized output must not abort retry");
    assert_eq!(res.state, "PASSED");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(res.steps[0].flaky_detected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_451_run_lease_scope_guard_release_cancellation_falls_back_to_drop_cleanup() {
    use crate::cluster::{K8sSandboxConfig, K8sSandboxPoolRunner, WorkerRegistry};
    use crate::engine::runner::RunLeaseScopeGuard;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use sumex_runner::SandboxRunner;

    struct PingWorker;
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for PingWorker {
        async fn ping(
            &self,
            _req: tonic::Request<pb::WorkerPingRequest>,
        ) -> Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status> {
            Ok(tonic::Response::new(pb::WorkerPingResponse {
                worker_id: "w-451-guard".into(),
                backend: "local_isolated".into(),
                kernel_release: "6.12-kata".into(),
                ready: true,
                max_slots: 1,
            }))
        }
        async fn execute_remote_step(
            &self,
            _req: tonic::Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status> {
            Ok(tonic::Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                runner_backend: "mock_kata_guard".into(),
                worker_id: "w-451-guard".into(),
                ..Default::default()
            }))
        }
    }

    let deletes = Arc::new(AtomicUsize::new(0));
    let del_cnt = Arc::clone(&deletes);
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
            get(|| async {
                Json(serde_json::json!({
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "sb-451-guard", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(move || {
                let c = Arc::clone(&del_cnt);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
    let k8s_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_l.local_addr().unwrap();
    let k8s_srv = tokio::spawn(async move {
        let _ = axum::serve(k8s_l, k8s_app).await;
    });

    let w_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_port = w_l.local_addr().unwrap().port();
    let w_srv = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(PingWorker))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_l))
            .await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let ws = tempfile::tempdir().unwrap();
    let cas = CasStore::open(tmp.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let pool_b = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ci".into(),
                warm_pool: "wp".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: w_port,
                control_plane_advertise_url: "http://127.0.0.1:1".into(),
                claim_timeout: Duration::from_secs(3),
                worker_auth_token: None,
            },
            reg,
        )
        .unwrap(),
    );

    let step = sumex_core::StepSpec {
        id: "seed-451".into(),
        name: None,
        stage: Stage::PrePr,
        command: vec!["true".into()],
        commands: vec![],
        workdir: ".".into(),
        depends_on: vec![],
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        env_allowlist: vec![],
        env: std::collections::BTreeMap::new(),
        cache_policy: sumex_core::CachePolicy::Disabled,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: sumex_core::FlakinessConfig::default(),
        resources: sumex_core::ResourceLimits::default(),
        distiller: sumex_core::DistillerKind::Generic,
        isolation: sumex_core::IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    pool_b
        .execute_step_with_context(
            ws.path(),
            &step,
            &sumex_runner::StepDispatchContext {
                run_id: Some("run-451-cancel".into()),
                repo_id: "org/guard".into(),
                risk_level: "HIGH".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(pool_b.has_run_lease("run-451-cancel").await);

    let lock_guard = pool_b.hold_run_leases_lock_for_test().await;
    let scope_guard = RunLeaseScopeGuard::new(Some(Arc::clone(&pool_b)), "run-451-cancel");
    let mut release_fut = Box::pin(scope_guard.release());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut release_fut)
            .await
            .is_err(),
        "release() must block while run_leases lock is held"
    );
    // Cancel release() mid-await; Drop must remain armed and spawn fallback cleanup.
    drop(release_fut);
    drop(lock_guard);

    pool_b.drain_claim_cleanups(Duration::from_secs(2)).await;
    assert!(
        !pool_b.has_run_lease("run-451-cancel").await,
        "cancelled release() must fall back to Drop cleanup and remove the run lease"
    );
    assert_eq!(deletes.load(Ordering::SeqCst), 1);

    w_srv.abort();
    k8s_srv.abort();
}
