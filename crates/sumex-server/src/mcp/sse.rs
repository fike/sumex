// SPDX-License-Identifier: Apache-2.0

use super::HttpState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::stream;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::convert::Infallible;

pub(super) fn pb_run_state_str(state: i32) -> &'static str {
    use crate::engine::pb::RunState;
    match RunState::try_from(state) {
        Ok(RunState::Queued) => "QUEUED",
        Ok(RunState::Running) => "RUNNING",
        Ok(RunState::Passed) => "PASSED",
        Ok(RunState::Failed) => "FAILED",
        Ok(RunState::BlockedByPolicy) => "BLOCKED_BY_POLICY",
        Ok(RunState::Cancelled) => "CANCELLED",
        Ok(RunState::AdvisoryFailed) => "ADVISORY_FAILED",
        Ok(RunState::Unspecified) | Err(_) => "UNSPECIFIED",
    }
}

pub(super) fn pb_cache_hit_str(hit: i32) -> &'static str {
    use crate::engine::pb::CacheHitKind;
    match CacheHitKind::try_from(hit) {
        Ok(CacheHitKind::CacheHitExactCas) => "EXACT_CAS",
        Ok(CacheHitKind::CacheHitAstEarlyCutoff) => "AST_EARLY_CUTOFF",
        Ok(CacheHitKind::CacheHitNone) | Err(_) => "NONE",
    }
}

pub(super) fn normalize_policy_decision_str(raw: &str) -> &str {
    match raw {
        "HUMANREVIEWREQUIRED" => "HUMAN_REVIEW_REQUIRED",
        "AUTOMERGE" => "AUTO_MERGE",
        other => other,
    }
}

pub(super) fn pb_policy_to_json(p: &crate::engine::pb::PolicySummary) -> Value {
    json!({
        "risk_level": p.risk_level,
        "decision": normalize_policy_decision_str(&p.decision),
        "violations": p.violations,
        "blast_radius_score": p.blast_radius_score,
    })
}

pub(super) fn pb_step_to_json(s: &crate::engine::pb::StepSummary) -> Value {
    json!({
        "step_id": s.step_id,
        "state": pb_run_state_str(s.state),
        "cache_hit": pb_cache_hit_str(s.cache_hit),
        "duration_ms": s.duration_ms,
        "exit_code": s.exit_code,
        "flaky_detected": s.flaky_detected,
        "raw_log_cas_hash": s.raw_log_cas_hash,
        "runner_backend": s.runner_backend,
        "vm_boot_ms": s.vm_boot_ms,
        "worker_id": (!s.worker_id.is_empty()).then_some(&s.worker_id),
        "l1_cache_hits": s.l1_cache_hits,
        "blobs_fetched": s.blobs_fetched,
        "advisory": s.advisory,
        "queue_wait_ms": s.queue_wait_ms,
    })
}

#[cfg(test)]
pub(super) fn run_event_to_sse(ev: &crate::engine::pb::RunEvent) -> Option<(&'static str, String)> {
    run_event_to_sse_with_bundle(ev, None)
}

pub(super) fn run_event_to_sse_with_bundle(
    ev: &crate::engine::pb::RunEvent,
    provenance_bundle_cas_hash: Option<&str>,
) -> Option<(&'static str, String)> {
    use crate::engine::pb::run_event::Payload;
    let payload = ev.payload.as_ref()?;
    let (name, val) = match payload {
        Payload::StepQueued(q) => (
            "step_queued",
            json!({
                "run_id": ev.run_id,
                "step_id": q.step_id,
                "concurrency_group": q.concurrency_group,
                "queue_position": q.queue_position,
                "reason": q.reason,
            }),
        ),
        Payload::StepStarted(s) => (
            "step_started",
            json!({
                "run_id": ev.run_id,
                "step_id": s.step_id,
                "runner_backend": s.runner_backend,
                "vm_boot_ms": s.vm_boot_ms,
                "worker_id": (!s.worker_id.is_empty()).then_some(&s.worker_id),
                "queue_wait_ms": s.queue_wait_ms,
            }),
        ),
        Payload::StepFinished(f) => (
            "step_finished",
            json!({
                "run_id": ev.run_id,
                "step_id": f.summary.as_ref().map(|s| s.step_id.as_str()).unwrap_or(""),
                "duration_ms": f.summary.as_ref().map(|s| s.duration_ms).unwrap_or(0),
                "exit_code": f.summary.as_ref().map(|s| s.exit_code).unwrap_or(-1),
            }),
        ),
        Payload::DiagnosticsReady(d) => (
            "diagnostics_ready",
            json!({
                "run_id": ev.run_id,
                "step_id": d.step_id,
                "compression_ratio": d.compression_ratio,
            }),
        ),
        Payload::PolicyEvaluated(p) => (
            "policy_evaluated",
            json!({
                "run_id": ev.run_id,
                "decision": p.policy.as_ref().map(|x| normalize_policy_decision_str(&x.decision)).unwrap_or(""),
                "risk_level": p.policy.as_ref().map(|x| x.risk_level.as_str()).unwrap_or(""),
            }),
        ),
        Payload::RunCompleted(c) => (
            "run_completed",
            json!({
                "run_id": ev.run_id,
                "state": pb_run_state_str(c.final_state),
                "patch_to_feedback_ms": c.patch_to_feedback_ms,
                "provenance_cas_hash": c.provenance_cas_hash,
                "provenance_bundle_cas_hash": provenance_bundle_cas_hash,
                "policy": c.policy.as_ref().map(pb_policy_to_json),
                "steps": c.steps.iter().map(pb_step_to_json).collect::<Vec<_>>(),
            }),
        ),
        Payload::LogChunk(l) => (
            "log_chunk",
            json!({
                "run_id": ev.run_id,
                "step_id": l.step_id,
                "is_stderr": l.is_stderr,
                "bytes": l.chunk.len(),
            }),
        ),
    };
    Some((name, val.to_string()))
}

pub(super) fn run_event_to_mcp_progress(
    ev: &crate::engine::pb::RunEvent,
    progress_token: &Value,
    seq: u64,
) -> Option<Value> {
    use crate::engine::pb::run_event::Payload;
    let message = match ev.payload.as_ref()? {
        Payload::StepQueued(q) => format!("step '{}' queued ({})", q.step_id, q.reason),
        Payload::StepStarted(s) => format!("step '{}' started ({})", s.step_id, s.runner_backend),
        Payload::StepFinished(f) => {
            let (step_id, exit_code, duration_ms) = match f.summary.as_ref() {
                Some(s) => (s.step_id.as_str(), s.exit_code, s.duration_ms),
                None => ("", -1, 0),
            };
            format!("step '{step_id}' finished (exit={exit_code}, {duration_ms}ms)")
        }
        Payload::DiagnosticsReady(d) => format!("diagnostics ready for step '{}'", d.step_id),
        Payload::PolicyEvaluated(p) => {
            let (decision, risk) = match p.policy.as_ref() {
                Some(pol) => (
                    normalize_policy_decision_str(&pol.decision),
                    pol.risk_level.as_str(),
                ),
                None => ("", ""),
            };
            format!("policy evaluated ({decision}, risk={risk})")
        }
        Payload::RunCompleted(c) => {
            format!("run completed ({})", pb_run_state_str(c.final_state))
        }
        Payload::LogChunk(_) => return None,
    };
    Some(json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {
            "progressToken": progress_token,
            "progress": seq,
            "message": message,
        }
    }))
}

pub(super) fn is_terminal_run_state(state: &str) -> bool {
    matches!(
        state,
        "PASSED" | "FAILED" | "BLOCKED_BY_POLICY" | "CANCELLED"
    )
}

pub(super) fn run_completed_sse_event(run: &crate::engine::RunResult) -> Event {
    let ev = crate::engine::run_result_to_completed_event(run);
    let data = run_event_to_sse_with_bundle(&ev, run.provenance_bundle_cas_hash.as_deref())
        .map(|(_, d)| d)
        .unwrap_or_else(|| "{}".to_string());
    Event::default().event("run_completed").data(data)
}

pub(super) async fn stream_run_events_sse(
    State(state): State<HttpState>,
    Path(run_id): Path<String>,
) -> Result<Response, StatusCode> {
    let sse_permit = state
        .sse_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let idle_timeout = state.sse_idle_timeout;
    let live_sub = match state.engine.subscribe_async_run(&run_id).await {
        Some((history, rx)) => Some((VecDeque::from(history), rx)),
        None => state
            .engine
            .subscribe_events(&run_id)
            .await
            .map(|rx| (VecDeque::new(), rx)),
    };
    if let Some((pending, rx)) = live_sub {
        let engine = state.engine.clone();
        let shutdown_rx = engine.shutdown_rx();
        let sse_stream = stream::unfold(
            (
                pending,
                rx,
                engine,
                run_id,
                false,
                sse_permit,
                idle_timeout,
                shutdown_rx,
            ),
            |(mut pending, mut rx, engine, run_id, done, permit, idle_timeout, mut shutdown_rx)| async move {
                if done {
                    return None;
                }
                loop {
                    let ev = if let Some(ev) = pending.pop_front() {
                        ev
                    } else {
                        let recv_res = tokio::select! {
                            () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => return None,
                            res = tokio::time::timeout(idle_timeout, rx.recv()) => res,
                        };
                        match recv_res {
                            Err(_) => {
                                if engine.is_run_active(&run_id).await {
                                    let hb = Event::default().event("heartbeat").data(
                                        json!({
                                            "run_id": run_id,
                                            "state": "RUNNING",
                                        })
                                        .to_string(),
                                    );
                                    return Some((
                                        Ok::<Event, Infallible>(hb),
                                        (
                                            pending,
                                            rx,
                                            engine,
                                            run_id,
                                            false,
                                            permit,
                                            idle_timeout,
                                            shutdown_rx,
                                        ),
                                    ));
                                }
                                if let Ok(Some(run)) = engine.get_run(&run_id).await
                                    && is_terminal_run_state(&run.state)
                                {
                                    return Some((
                                        Ok::<Event, Infallible>(run_completed_sse_event(&run)),
                                        (
                                            pending,
                                            rx,
                                            engine,
                                            run_id,
                                            true,
                                            permit,
                                            idle_timeout,
                                            shutdown_rx,
                                        ),
                                    ));
                                }
                                return None;
                            }
                            Ok(Ok(ev)) => ev,
                            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                                if let Ok(Some(run)) = engine.get_run(&run_id).await
                                    && is_terminal_run_state(&run.state)
                                {
                                    return Some((
                                        Ok::<Event, Infallible>(run_completed_sse_event(&run)),
                                        (
                                            pending,
                                            rx,
                                            engine,
                                            run_id,
                                            true,
                                            permit,
                                            idle_timeout,
                                            shutdown_rx,
                                        ),
                                    ));
                                }
                                continue;
                            }
                            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                                if let Ok(Some(run)) = engine.get_run(&run_id).await
                                    && is_terminal_run_state(&run.state)
                                {
                                    return Some((
                                        Ok::<Event, Infallible>(run_completed_sse_event(&run)),
                                        (
                                            pending,
                                            rx,
                                            engine,
                                            run_id,
                                            true,
                                            permit,
                                            idle_timeout,
                                            shutdown_rx,
                                        ),
                                    ));
                                }
                                return None;
                            }
                        }
                    };
                    let terminal = matches!(
                        ev.payload,
                        Some(crate::engine::pb::run_event::Payload::RunCompleted(_))
                    );
                    let bundle_hash = if terminal {
                        engine
                            .get_run(&run_id)
                            .await
                            .ok()
                            .flatten()
                            .and_then(|r| r.provenance_bundle_cas_hash)
                    } else {
                        None
                    };
                    if let Some((ev_name, data)) =
                        run_event_to_sse_with_bundle(&ev, bundle_hash.as_deref())
                    {
                        let event = Event::default().event(ev_name).data(data);
                        return Some((
                            Ok::<Event, Infallible>(event),
                            (
                                pending,
                                rx,
                                engine,
                                run_id,
                                terminal,
                                permit,
                                idle_timeout,
                                shutdown_rx,
                            ),
                        ));
                    }
                }
            },
        );
        return Ok(Sse::new(sse_stream)
            .keep_alive(KeepAlive::default())
            .into_response());
    }

    match state.engine.get_run(&run_id).await {
        Ok(Some(run)) if is_terminal_run_state(&run.state) => {
            let sse_stream = stream::once(async move {
                let _permit = sse_permit;
                Ok::<Event, Infallible>(run_completed_sse_event(&run))
            });
            Ok(Sse::new(sse_stream)
                .keep_alive(KeepAlive::default())
                .into_response())
        }
        Ok(Some(_)) => Err(StatusCode::CONFLICT),
        Ok(None) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}
pub(super) async fn handle_mcp_sse(
    State(state): State<HttpState>,
) -> Result<Sse<impl futures::Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    let sse_permit = state
        .sse_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let idle_timeout = state.sse_idle_timeout;
    let shutdown_rx = state.engine.shutdown_rx();
    let sse_stream = stream::unfold(
        (true, sse_permit, idle_timeout, shutdown_rx),
        |(first, permit, timeout, mut shutdown_rx)| async move {
            if first {
                let ev = Event::default().event("endpoint").data("/mcp");
                Some((
                    Ok::<Event, Infallible>(ev),
                    (false, permit, timeout, shutdown_rx),
                ))
            } else {
                tokio::select! {
                    () = tokio::time::sleep(timeout) => {}
                    () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {}
                }
                drop(permit);
                None
            }
        },
    );
    Ok(Sse::new(sse_stream).keep_alive(
        KeepAlive::new()
            .interval(std::time::Duration::from_secs(15))
            .text("keepalive"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_226_run_event_to_sse_serializes_step_queued() {
        let ev = crate::engine::pb::RunEvent {
            run_id: "run_1".into(),
            timestamp_unix_ms: 42,
            payload: Some(crate::engine::pb::run_event::Payload::StepQueued(
                crate::engine::pb::StepQueuedEvent {
                    step_id: "test-mutation".into(),
                    concurrency_group: "mutation".into(),
                    queue_position: 3,
                    reason: "waiting for concurrency group 'mutation' (2/2 active)".into(),
                },
            )),
        };
        let (event_name, data) = run_event_to_sse(&ev).unwrap();
        assert_eq!(event_name, "step_queued");
        let parsed: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(parsed["run_id"], "run_1");
        assert_eq!(parsed["step_id"], "test-mutation");
        assert_eq!(parsed["concurrency_group"], "mutation");
        assert_eq!(parsed["queue_position"], 3);
        assert_eq!(
            parsed["reason"],
            "waiting for concurrency group 'mutation' (2/2 active)"
        );
    }

    #[test]
    fn issue_70_run_completed_sse_includes_provenance_bundle_cas_hash() {
        let ev = crate::engine::pb::RunEvent {
            run_id: "run_70".into(),
            timestamp_unix_ms: 99,
            payload: Some(crate::engine::pb::run_event::Payload::RunCompleted(
                crate::engine::pb::RunCompletedEvent {
                    final_state: crate::engine::pb::RunState::Passed as i32,
                    patch_to_feedback_ms: 12,
                    steps: vec![],
                    policy: None,
                    provenance_cas_hash: "sha256:prov".into(),
                    provenance_bundle_cas_hash: String::new(),
                    eval_verdicts: vec![],
                },
            )),
        };

        let (name_none, data_none) = run_event_to_sse_with_bundle(&ev, None).unwrap();
        assert_eq!(name_none, "run_completed");
        let parsed_none: Value = serde_json::from_str(&data_none).unwrap();
        assert!(parsed_none.get("provenance_bundle_cas_hash").is_some());
        assert!(parsed_none["provenance_bundle_cas_hash"].is_null());

        let (name_some, data_some) =
            run_event_to_sse_with_bundle(&ev, Some("sha256:bundle")).unwrap();
        assert_eq!(name_some, "run_completed");
        let parsed_some: Value = serde_json::from_str(&data_some).unwrap();
        assert_eq!(parsed_some["provenance_cas_hash"], "sha256:prov");
        assert_eq!(parsed_some["provenance_bundle_cas_hash"], "sha256:bundle");

        let run = crate::engine::RunResult {
            run_id: "run_70".into(),
            repo_id: "fike/sumex".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:tree".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 12,
            policy: sumex_policy::PolicyEvaluation {
                risk_level: sumex_policy::RiskLevel::Low,
                decision: sumex_policy::PolicyDecision::AutoMerge,
                violations: vec![],
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            },
            steps: vec![],
            diagnostics: vec![],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: Some("sha256:bundle".into()),
        };
        let sse_ev = run_completed_sse_event(&run);
        let dbg = format!("{sse_ev:?}");
        assert!(dbg.contains("sha256:bundle"), "missing bundle hash: {dbg}");
    }

    #[test]
    fn issue_301_run_event_to_mcp_progress_maps_lifecycle_and_skips_log_chunks() {
        let tok = json!("tok-301");
        let queued = crate::engine::pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 1,
            payload: Some(crate::engine::pb::run_event::Payload::StepQueued(
                crate::engine::pb::StepQueuedEvent {
                    step_id: "test".into(),
                    concurrency_group: "cg".into(),
                    queue_position: 1,
                    reason: "slot wait".into(),
                },
            )),
        };
        let p_q = run_event_to_mcp_progress(&queued, &tok, 1).unwrap();
        assert_eq!(p_q["method"], "notifications/progress");
        assert_eq!(p_q["params"]["progressToken"], "tok-301");
        assert_eq!(p_q["params"]["progress"], 1);
        assert!(
            p_q["params"]["message"]
                .as_str()
                .unwrap()
                .contains("queued")
        );

        let started = crate::engine::pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 2,
            payload: Some(crate::engine::pb::run_event::Payload::StepStarted(
                crate::engine::pb::StepStartedEvent {
                    step_id: "test".into(),
                    runner_backend: "local".into(),
                    vm_boot_ms: 0,
                    worker_id: "warm-2".into(),
                    queue_wait_ms: 42,
                },
            )),
        };
        let (started_name, started_json) = run_event_to_sse(&started).unwrap();
        assert_eq!(started_name, "step_started");
        let started_val: Value = serde_json::from_str(&started_json).unwrap();
        assert_eq!(started_val["worker_id"], "warm-2");
        assert_eq!(started_val["queue_wait_ms"], 42);
        assert!(
            run_event_to_mcp_progress(&started, &tok, 2).unwrap()["params"]["message"]
                .as_str()
                .unwrap()
                .contains("started (local)")
        );

        let finished = crate::engine::pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 3,
            payload: Some(crate::engine::pb::run_event::Payload::StepFinished(
                crate::engine::pb::StepFinishedEvent {
                    summary: Some(crate::engine::pb::StepSummary {
                        step_id: "test".into(),
                        exit_code: 0,
                        duration_ms: 12,
                        ..Default::default()
                    }),
                },
            )),
        };
        assert!(
            run_event_to_mcp_progress(&finished, &tok, 3).unwrap()["params"]["message"]
                .as_str()
                .unwrap()
                .contains("exit=0, 12ms")
        );
        let finished_empty = crate::engine::pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 3,
            payload: Some(crate::engine::pb::run_event::Payload::StepFinished(
                crate::engine::pb::StepFinishedEvent { summary: None },
            )),
        };
        assert!(
            run_event_to_mcp_progress(&finished_empty, &tok, 3).unwrap()["params"]["message"]
                .as_str()
                .unwrap()
                .contains("exit=-1, 0ms")
        );

        let diag = crate::engine::pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 4,
            payload: Some(crate::engine::pb::run_event::Payload::DiagnosticsReady(
                crate::engine::pb::DiagnosticsReadyEvent {
                    step_id: "test".into(),
                    distilled_json: "{}".into(),
                    compression_ratio: 0.9,
                },
            )),
        };
        assert!(
            run_event_to_mcp_progress(&diag, &tok, 4).unwrap()["params"]["message"]
                .as_str()
                .unwrap()
                .contains("diagnostics ready")
        );

        let pol = crate::engine::pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 5,
            payload: Some(crate::engine::pb::run_event::Payload::PolicyEvaluated(
                crate::engine::pb::PolicyEvaluatedEvent {
                    policy: Some(crate::engine::pb::PolicySummary {
                        decision: "AUTOMERGE".into(),
                        risk_level: "LOW".into(),
                        ..Default::default()
                    }),
                },
            )),
        };
        assert!(
            run_event_to_mcp_progress(&pol, &tok, 5).unwrap()["params"]["message"]
                .as_str()
                .unwrap()
                .contains("AUTO_MERGE, risk=LOW")
        );

        let done = crate::engine::pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 6,
            payload: Some(crate::engine::pb::run_event::Payload::RunCompleted(
                crate::engine::pb::RunCompletedEvent {
                    final_state: crate::engine::pb::RunState::Passed as i32,
                    ..Default::default()
                },
            )),
        };
        assert!(
            run_event_to_mcp_progress(&done, &tok, 6).unwrap()["params"]["message"]
                .as_str()
                .unwrap()
                .contains("PASSED")
        );

        let log_chunk = crate::engine::pb::RunEvent {
            run_id: "r1".into(),
            timestamp_unix_ms: 7,
            payload: Some(crate::engine::pb::run_event::Payload::LogChunk(
                crate::engine::pb::StepLogChunkEvent {
                    step_id: "test".into(),
                    is_stderr: false,
                    chunk: b"hi".to_vec(),
                },
            )),
        };
        assert!(run_event_to_mcp_progress(&log_chunk, &tok, 7).is_none());

        assert_eq!(
            pb_run_state_str(crate::engine::pb::RunState::AdvisoryFailed as i32),
            "ADVISORY_FAILED"
        );
        let adv_json = pb_step_to_json(&crate::engine::pb::StepSummary {
            step_id: "adv".into(),
            state: crate::engine::pb::RunState::AdvisoryFailed as i32,
            advisory: true,
            queue_wait_ms: 17,
            ..Default::default()
        });
        assert_eq!(adv_json["state"], "ADVISORY_FAILED");
        assert_eq!(adv_json["advisory"], true);
        assert_eq!(adv_json["queue_wait_ms"], 17);
    }
}
