// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

mod script;

use anyhow::{Context, Result, bail};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::CasStore;
use sumex_core::cas::StoredRun;
use sumex_core::merge_queue::{QueueItemStatus, QueuedPatch};
use sumex_policy::{AuditActor, AuditLog, AuditRecord, SecretVault};
use sumex_runner::LocalIsolatedRunner;
use sumex_server::cluster::WorkerRegistry;
use sumex_server::engine::{SumexEngine, pb};
use sumex_server::mcp::build_http_router;
use tokio::net::TcpListener;
use tokio::process::Command;

const COMPLETED_RUN_ID: &str = "run_01JABC0123456789ABCDEFGHJK";
const LIVE_RUN_ID: &str = "run_01JLIVE0000000000000000001";
const BACKOFF_RUN_ID: &str = "run_01JBACKOFF00000000000001";

fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_chrome() -> Option<PathBuf> {
    if let Some(env_bin) = std::env::var_os("SUMEX_CHROME_BIN") {
        let path = PathBuf::from(env_bin);
        if path.is_file() {
            return Some(path);
        }
    }
    for name in ["google-chrome", "chromium", "chromium-browser"] {
        if let Some(found) = find_executable_in_path(name) {
            return Some(found);
        }
    }
    None
}

fn find_python3() -> Option<PathBuf> {
    find_executable_in_path("python3")
}

fn require_browser_enabled() -> bool {
    std::env::var("SUMEX_REQUIRE_BROWSER").as_deref() == Ok("1")
}

fn ensure_host_tools() -> Result<Option<(PathBuf, PathBuf)>> {
    let chrome = find_chrome();
    let python3 = find_python3();
    match (chrome, python3) {
        (Some(c), Some(p)) => Ok(Some((c, p))),
        (missing_chrome, missing_python) => {
            let reason = format!(
                "missing browser test prerequisite(s): chrome={} python3={}",
                if missing_chrome.is_some() {
                    "ok"
                } else {
                    "missing"
                },
                if missing_python.is_some() {
                    "ok"
                } else {
                    "missing"
                },
            );
            if require_browser_enabled() {
                bail!("SUMEX_REQUIRE_BROWSER=1 set, but {reason}");
            }
            eprintln!("SKIP ui_cdp_a11y: {reason}");
            Ok(None)
        }
    }
}

fn sample_diagnostics_json(run_id: &str, raw_log_cas_hash: &str) -> String {
    json!([
        {
            "schema_version": "1",
            "run_id": run_id,
            "step_id": "test",
            "flakiness": {
                "verified_deterministic": true,
                "reexecutions": 0,
                "flaky_detected": false
            },
            "compression": {
                "raw_bytes": 120,
                "distilled_bytes": 60,
                "compression_ratio": 0.5,
                "estimated_tokens_saved": 15
            },
            "raw_log_cas_hash": raw_log_cas_hash,
            "diagnostics": [
                {
                    "id": "diag-1",
                    "severity": "error",
                    "category": "test_failure",
                    "code": "E0425",
                    "file": "src/service.rs",
                    "line": 42,
                    "column": 9,
                    "end_line": 42,
                    "symbol_signature": "pub fn check_policy()",
                    "ast_context": {
                        "enclosing_symbol": "check_policy",
                        "snippet": "assert_eq!(status, Status::Ok);"
                    },
                    "message": "assertion failed in check_policy",
                    "clean_stack_trace": ["src/service.rs:42"],
                    "hint": "verify policy rule threshold"
                }
            ],
            "truncated_count": 0
        }
    ])
    .to_string()
}

fn seed_worker_registry(registry: &WorkerRegistry) {
    let workers = [
        ("w-ready", "warm", "overlay", 42_u64, 0.0_f64),
        ("w-throttled", "warm", "overlay", 17_u64, 50.0_f64),
        ("w-shedding", "isolated", "firecracker", 5_u64, 90.0_f64),
    ];
    for (id, pool, backend, l1_blobs, psi_cpu) in workers {
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: id.into(),
            endpoint: format!("http://127.0.0.1:1900{}", l1_blobs % 10),
            pool: pool.into(),
            backend: backend.into(),
            max_slots: 4,
            capacity_vcpus: 8,
            capacity_memory_mb: 16_384,
            boot_nonce: format!("nonce-{id}"),
        });
        let _ = registry.heartbeat(&pb::HeartbeatRequest {
            worker_id: id.into(),
            active_slots: 0,
            l1_cached_blobs: l1_blobs,
            pressure: Some(pb::WorkerPressureTelemetry {
                psi_cpu_some_avg10: psi_cpu,
                host_vcpus: 8,
                ..Default::default()
            }),
        });
    }
}

fn seed_merge_queue(engine: &SumexEngine) -> Result<()> {
    let mut mq = engine
        .merge_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mk_patch = |id: &str, path: &str| QueuedPatch {
        patch_id: id.into(),
        repo_id: "acme/platform-service".into(),
        base_commit: "deadbeef".into(),
        touched_paths: vec![path.into()],
        unified_diff: String::new(),
        extra_files: Vec::new(),
        status: QueueItemStatus::Pending,
    };
    if !mq.enqueue(mk_patch("patch-merged-ok", "src/merged.rs")) {
        bail!("failed to enqueue patch-merged-ok");
    }
    let _ = mq.plan_speculative_batches(4);
    mq.report_outcome("patch-merged-ok", true);
    if !mq.enqueue(mk_patch("patch-rejected-fail", "src/rejected.rs")) {
        bail!("failed to enqueue patch-rejected-fail");
    }
    let _ = mq.plan_speculative_batches(4);
    mq.report_outcome("patch-rejected-fail", false);
    if !mq.enqueue(mk_patch("patch-head-spec", "src/head.rs")) {
        bail!("failed to enqueue patch-head-spec");
    }
    if !mq.enqueue(mk_patch("patch-wait-head", "src/wait.rs")) {
        bail!("failed to enqueue patch-wait-head");
    }
    let _ = mq.plan_speculative_batches(4);
    mq.report_outcome("patch-wait-head", true);
    if !mq.enqueue(mk_patch("patch-pending", "src/pending.rs")) {
        bail!("failed to enqueue patch-pending");
    }
    Ok(())
}

async fn wait_for_receiver_count(
    tx: &tokio::sync::broadcast::Sender<pb::RunEvent>,
    predicate: impl Fn(usize) -> bool,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate(tx.receiver_count()) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

fn write_script(dir: &Path) -> Result<PathBuf> {
    let script_path = dir.join("verify_ui_a11y.py");
    std::fs::write(&script_path, script::VERIFY_UI_A11Y_PY)
        .with_context(|| format!("write {}", script_path.display()))?;
    Ok(script_path)
}

#[tokio::test]
async fn issue_407_428_embedded_ui_cdp_a11y_and_sse() -> Result<()> {
    let Some((chrome_bin, python3_bin)) = ensure_host_tools()? else {
        return Ok(());
    };

    let dir = tempfile::tempdir().context("create tempdir")?;
    let cas = CasStore::open(dir.path().join("data"))
        .await
        .context("open cas")?;
    let mut audit = AuditLog::open(dir.path().join("data/audit.jsonl")).context("open audit")?;
    audit
        .append(AuditRecord {
            timestamp_unix_ms: 1_744_122_130_000,
            actor: AuditActor {
                kind: "AGENT".into(),
                identity: "claude-code-agent".into(),
                model_name: Some("claude-sonnet".into()),
                model_version: None,
                session_id: Some("sess-408".into()),
                origin_ref: None,
            },
            run_id: COMPLETED_RUN_ID.into(),
            repo_id: "acme/platform-service".into(),
            base_commit: "deadbeef1234".into(),
            virtual_tree_hash: "sha256:completed".into(),
            run_state: "BLOCKED_BY_POLICY".into(),
            policy_decision: "HUMAN_REVIEW_REQUIRED".into(),
            risk_level: "HIGH".into(),
            provenance_cas_hash: String::new(),
        })
        .context("append audit record")?;
    let token = format!("sumex-ui-cdp-{}", "t".repeat(16));
    let fake_secret = format!("ghp_{}", "z".repeat(36));
    let mut vault = SecretVault::new();
    vault.insert("GH_TOKEN", fake_secret.clone());

    let registry = Arc::new(WorkerRegistry::new(cas.clone(), 60_000));
    seed_worker_registry(&registry);

    let engine = Arc::new(
        SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            Some(token.clone()),
            audit,
            None,
            vault,
        )
        .with_worker_registry(registry),
    );
    seed_merge_queue(&engine)?;

    let ok_log_hash = cas.put_blob(b"lint ok").await.context("store lint log")?;
    let fail_log_payload = format!("prefix-line\nleak={fake_secret}\nlast-err-line");
    let fail_log_hash = cas
        .put_blob(fail_log_payload.as_bytes())
        .await
        .context("store test log")?;

    let completed_steps = json!([
        {
            "step_id": "lint",
            "state": "PASSED",
            "cache_hit": "EXACT_CAS",
            "duration_ms": 120,
            "exit_code": 0,
            "flaky_detected": false,
            "runner_backend": "overlay",
            "raw_log_cas_hash": ok_log_hash
        },
        {
            "step_id": "test",
            "state": "FAILED",
            "cache_hit": "NONE",
            "duration_ms": 1300,
            "exit_code": 1,
            "flaky_detected": true,
            "runner_backend": "overlay",
            "worker_id": "w-ready",
            "queue_wait_ms": 45,
            "vm_boot_ms": 110,
            "raw_log_cas_hash": fail_log_hash
        }
    ])
    .to_string();

    let completed_policy = json!({
        "risk_level": "HIGH",
        "decision": "HUMAN_REVIEW_REQUIRED",
        "violations": ["touches .sumex/pipeline.ts"],
        "blast_radius_score": 0.72,
        "blast_radius_contributors": [".sumex/pipeline.ts (+0.50)"]
    })
    .to_string();

    cas.upsert_run(&StoredRun {
        run_id: COMPLETED_RUN_ID.into(),
        repo_id: "acme/platform-service".into(),
        base_commit: "deadbeef1234".into(),
        virtual_tree_hash: "sha256:completed".into(),
        state: "BLOCKED_BY_POLICY".into(),
        patch_to_feedback_ms: 1420,
        policy_json: completed_policy,
        steps_json: completed_steps,
        diagnostics_json: sample_diagnostics_json(COMPLETED_RUN_ID, &fail_log_hash),
        actor_id: "claude-code-agent".into(),
        actor_kind: "AGENT".into(),
        model_name: Some("claude-sonnet".into()),
        session_id: Some("sess-408".into()),
        attempt_number: 2,
        tokens_saved: 4200,
        compute_vcpu_ms: 9800,
        cache_hits_exact: 3,
        cache_hits_ast: 2,
        cache_misses: 1,
        ..Default::default()
    })
    .await
    .context("seed completed run")?;

    let live_policy = json!({
        "risk_level": "LOW",
        "decision": "AUTO_MERGE",
        "violations": [],
        "blast_radius_score": 0.1
    })
    .to_string();

    let live_running_steps = json!([
        {
            "step_id": "build",
            "state": "RUNNING",
            "cache_hit": "NONE",
            "duration_ms": 0,
            "exit_code": 0,
            "flaky_detected": false,
            "runner_backend": "overlay",
            "raw_log_cas_hash": ""
        }
    ])
    .to_string();

    cas.upsert_run(&StoredRun {
        run_id: LIVE_RUN_ID.into(),
        repo_id: "acme/platform-service".into(),
        base_commit: "cafebabe5678".into(),
        virtual_tree_hash: "sha256:live".into(),
        state: "RUNNING".into(),
        patch_to_feedback_ms: 0,
        policy_json: live_policy.clone(),
        steps_json: live_running_steps,
        diagnostics_json: "[]".into(),
        actor_id: "dev".into(),
        actor_kind: "HUMAN".into(),
        ..Default::default()
    })
    .await
    .context("seed live run")?;

    let live_tx = engine.register_events(LIVE_RUN_ID);
    let sse_engine = Arc::clone(&engine);
    let sse_cas = cas.clone();
    let sse_task = tokio::spawn(async move {
        let timeout = Duration::from_secs(20);
        if !wait_for_receiver_count(&live_tx, |n| n > 0, timeout).await {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = live_tx.send(pb::RunEvent {
            run_id: LIVE_RUN_ID.into(),
            timestamp_unix_ms: 1_744_122_191_000,
            payload: Some(pb::run_event::Payload::StepStarted(pb::StepStartedEvent {
                step_id: "build".into(),
                runner_backend: "overlay".into(),
                vm_boot_ms: 0,
                worker_id: "w-ready".into(),
                queue_wait_ms: 0,
            })),
        });

        // Confirm tab switch aborts the active SSE connection on the server.
        if !wait_for_receiver_count(&live_tx, |n| n == 0, timeout).await {
            return false;
        }

        // Wait for the second Stream Events click, persist PASSED state, and emit run_completed.
        if !wait_for_receiver_count(&live_tx, |n| n > 0, timeout).await {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        let live_done_steps = json!([
            {
                "step_id": "build",
                "state": "PASSED",
                "cache_hit": "NONE",
                "duration_ms": 210,
                "exit_code": 0,
                "flaky_detected": false,
                "runner_backend": "overlay",
                "raw_log_cas_hash": ""
            }
        ])
        .to_string();
        if sse_cas
            .upsert_run(&StoredRun {
                run_id: LIVE_RUN_ID.into(),
                repo_id: "acme/platform-service".into(),
                base_commit: "cafebabe5678".into(),
                virtual_tree_hash: "sha256:live".into(),
                state: "PASSED".into(),
                patch_to_feedback_ms: 210,
                policy_json: live_policy,
                steps_json: live_done_steps,
                diagnostics_json: "[]".into(),
                actor_id: "dev".into(),
                actor_kind: "HUMAN".into(),
                ..Default::default()
            })
            .await
            .is_err()
        {
            return false;
        }
        let _ = live_tx.send(pb::RunEvent {
            run_id: LIVE_RUN_ID.into(),
            timestamp_unix_ms: 1_744_122_192_000,
            payload: Some(pb::run_event::Payload::RunCompleted(
                pb::RunCompletedEvent {
                    final_state: pb::RunState::Passed as i32,
                    patch_to_feedback_ms: 210,
                    ..Default::default()
                },
            )),
        });
        sse_engine.unregister_events(LIVE_RUN_ID);
        true
    });

    let backoff_steps = json!([
        {
            "step_id": "compile",
            "state": "RUNNING",
            "cache_hit": "NONE",
            "duration_ms": 0,
            "exit_code": 0,
            "flaky_detected": false,
            "runner_backend": "overlay",
            "raw_log_cas_hash": ""
        }
    ])
    .to_string();

    cas.upsert_run(&StoredRun {
        run_id: BACKOFF_RUN_ID.into(),
        repo_id: "acme/platform-service".into(),
        base_commit: "faceb00c9999".into(),
        virtual_tree_hash: "sha256:backoff".into(),
        state: "RUNNING".into(),
        patch_to_feedback_ms: 0,
        policy_json: json!({
            "risk_level": "LOW",
            "decision": "AUTO_MERGE",
            "violations": [],
            "blast_radius_score": 0.1
        })
        .to_string(),
        steps_json: backoff_steps,
        diagnostics_json: "[]".into(),
        actor_id: "dev".into(),
        actor_kind: "HUMAN".into(),
        ..Default::default()
    })
    .await
    .context("seed backoff run")?;

    let backoff_tx = engine.register_events(BACKOFF_RUN_ID);
    let backoff_engine = Arc::clone(&engine);
    let backoff_task = tokio::spawn(async move {
        let timeout = Duration::from_secs(20);
        if !wait_for_receiver_count(&backoff_tx, |n| n > 0, timeout).await {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = backoff_tx.send(pb::RunEvent {
            run_id: BACKOFF_RUN_ID.into(),
            timestamp_unix_ms: 1_744_122_195_000,
            payload: Some(pb::run_event::Payload::StepStarted(pb::StepStartedEvent {
                step_id: "compile".into(),
                runner_backend: "overlay".into(),
                vm_boot_ms: 0,
                worker_id: "w-ready".into(),
                queue_wait_ms: 0,
            })),
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        backoff_engine.unregister_events(BACKOFF_RUN_ID);
        drop(backoff_tx);
        true
    });

    let app = build_http_router(Arc::clone(&engine), None, None);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind loopback listener")?;
    let addr = listener.local_addr().context("local addr")?;
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base_url = format!("http://{addr}");
    let script_path = write_script(dir.path())?;
    let output = Command::new(&python3_bin)
        .arg(&script_path)
        .arg(&chrome_bin)
        .arg(&base_url)
        .arg(COMPLETED_RUN_ID)
        .arg(LIVE_RUN_ID)
        .arg(BACKOFF_RUN_ID)
        .env("SUMEX_UI_TEST_TOKEN", &token)
        .env("SUMEX_UI_TEST_SECRET", &fake_secret)
        .kill_on_drop(true)
        .output()
        .await
        .context("spawn Headless Chrome CDP verifier")?;

    server_task.abort();
    let sse_observed = sse_task.await.unwrap_or(false);
    let backoff_observed = backoff_task.await.unwrap_or(false);

    if !output.status.success() {
        bail!(
            "CDP UI verifier failed (status={:?}, sse_observed={sse_observed}, backoff_observed={backoff_observed})\nstdout:\n{}\nstderr:\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    if !sse_observed {
        bail!(
            "SSE driver task did not observe both tab-switch disconnect and reconnect completion"
        );
    }
    if !backoff_observed {
        bail!("Backoff SSE driver task did not observe client connection and EOF drop");
    }
    Ok(())
}
