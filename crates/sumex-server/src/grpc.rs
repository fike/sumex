use crate::engine::{
    PatchSubmission, RunResult, RunStepResult, SumexEngine, pb, policy_to_pb,
    run_result_to_completed_event, state_str_to_pb, step_to_pb,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use sumex_core::cas::unix_now_ms;
use sumex_core::{FileDelta, FileDeltaOp, StoredRun};
use sumex_distill::DistilledDiagnostics;
use sumex_policy::{AuditActor, PolicyDecision, PolicyEvaluation, RiskLevel};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::warn;
use ulid::Ulid;

const LOG_CHUNK_BYTES: usize = 64 * 1024;
const MAX_ASYNC_RUN_HISTORY: usize = 1024;
pub const DEFAULT_MAX_ACTIVE_ASYNC_RUNS: usize = 64;

struct AsyncRunState {
    state: String,
    policy: Option<PolicyEvaluation>,
    steps: Vec<RunStepResult>,
    diagnostics: Vec<DistilledDiagnostics>,
    eval_verdicts: Vec<sumex_distill::EvalVerdict>,
    provenance_cas_hash: String,
    provenance_bundle_cas_hash: Option<String>,
    patch_to_feedback_ms: u64,
    history: VecDeque<pb::RunEvent>,
    tx: broadcast::Sender<pb::RunEvent>,
}

impl AsyncRunState {
    fn push_history(&mut self, ev: pb::RunEvent) {
        if self.history.len() >= MAX_ASYNC_RUN_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(ev);
    }
}

struct AsyncRunGuard {
    async_runs: Arc<std::sync::RwLock<HashMap<String, Arc<Mutex<AsyncRunState>>>>>,
    engine: Arc<SumexEngine>,
    run_id: String,
    active_async_runs: Arc<std::sync::atomic::AtomicUsize>,
    drain_notify: Arc<tokio::sync::Notify>,
}

impl Drop for AsyncRunGuard {
    fn drop(&mut self) {
        self.async_runs
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.run_id);
        self.engine.unregister_events(&self.run_id);
        if self
            .active_async_runs
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.drain_notify.notify_waiters();
        }
    }
}

struct ActiveAsyncSlotReservation {
    active_async_runs: Arc<std::sync::atomic::AtomicUsize>,
    drain_notify: Arc<tokio::sync::Notify>,
    armed: bool,
}

impl ActiveAsyncSlotReservation {
    fn try_acquire(
        active_async_runs: &Arc<std::sync::atomic::AtomicUsize>,
        drain_notify: &Arc<tokio::sync::Notify>,
        max_active: usize,
    ) -> Option<Self> {
        let mut cur = active_async_runs.load(std::sync::atomic::Ordering::Acquire);
        loop {
            if cur >= max_active {
                return None;
            }
            match active_async_runs.compare_exchange_weak(
                cur,
                cur + 1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active_async_runs: Arc::clone(active_async_runs),
                        drain_notify: Arc::clone(drain_notify),
                        armed: true,
                    });
                }
                Err(next) => cur = next,
            }
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ActiveAsyncSlotReservation {
    fn drop(&mut self) {
        if self.armed
            && self
                .active_async_runs
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
                == 1
        {
            self.drain_notify.notify_waiters();
        }
    }
}

#[derive(Clone)]
pub struct ControlPlaneService {
    engine: Arc<SumexEngine>,
    async_runs: Arc<std::sync::RwLock<HashMap<String, Arc<Mutex<AsyncRunState>>>>>,
    active_async_runs: Arc<std::sync::atomic::AtomicUsize>,
    drain_notify: Arc<tokio::sync::Notify>,
    max_active_async_runs: usize,
}

impl ControlPlaneService {
    pub fn new(engine: Arc<SumexEngine>) -> Self {
        Self {
            engine,
            async_runs: Arc::new(std::sync::RwLock::new(HashMap::new())),
            active_async_runs: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            drain_notify: Arc::new(tokio::sync::Notify::new()),
            max_active_async_runs: DEFAULT_MAX_ACTIVE_ASYNC_RUNS,
        }
    }

    pub fn with_max_active_async_runs(mut self, max: usize) -> Self {
        self.max_active_async_runs = max.max(1);
        self
    }

    /// Waits up to `timeout` for all accepted async `submit_patch` runs to finish.
    pub async fn drain_async_runs(&self, timeout: std::time::Duration) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.drain_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self
                    .active_async_runs
                    .load(std::sync::atomic::Ordering::Acquire)
                    == 0
                {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }

    fn check_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let auth = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        if self.engine.verify_bearer(auth) {
            Ok(())
        } else {
            Err(Status::unauthenticated("invalid or missing bearer token"))
        }
    }
}

fn parse_grpc_actor(actor: Option<pb::Actor>) -> Result<AuditActor, Status> {
    match actor {
        Some(a) => {
            let kind = match pb::actor::Kind::try_from(a.kind) {
                Ok(pb::actor::Kind::Human) => "HUMAN".to_string(),
                Ok(pb::actor::Kind::Agent) => "AGENT".to_string(),
                Ok(pb::actor::Kind::Unspecified) | Err(_) => {
                    return Err(Status::invalid_argument(format!(
                        "invalid or unspecified actor kind {}",
                        a.kind
                    )));
                }
            };
            let identity = if a.identity.trim().is_empty() {
                "anonymous".into()
            } else {
                a.identity
            };
            Ok(AuditActor {
                kind,
                identity,
                model_name: (!a.model_name.is_empty()).then_some(a.model_name),
                model_version: (!a.model_version.is_empty()).then_some(a.model_version),
                session_id: (!a.session_id.is_empty()).then_some(a.session_id),
                origin_ref: (!a.origin_ref.is_empty()).then_some(a.origin_ref),
            })
        }
        None => Ok(AuditActor {
            kind: "AGENT".into(),
            identity: "anonymous".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        }),
    }
}

fn parse_grpc_extra_files(files: Vec<pb::FileDelta>) -> Result<Vec<FileDelta>, Status> {
    let mut out = Vec::with_capacity(files.len());
    for f in files {
        let op = match pb::file_delta::Op::try_from(f.op) {
            Ok(pb::file_delta::Op::Upsert) => FileDeltaOp::Upsert,
            Ok(pb::file_delta::Op::Delete) => FileDeltaOp::Delete,
            Ok(pb::file_delta::Op::Unspecified) | Err(_) => {
                return Err(Status::invalid_argument(format!(
                    "invalid or unspecified file_delta op {} for '{}'",
                    f.op, f.path
                )));
            }
        };
        out.push(FileDelta {
            path: f.path,
            op,
            content: f.content,
            mode: (f.mode != 0).then_some(f.mode),
        });
    }
    Ok(out)
}

fn default_queued_policy() -> PolicyEvaluation {
    PolicyEvaluation {
        risk_level: RiskLevel::Low,
        decision: PolicyDecision::Allow,
        violations: vec![],
        blast_radius_score: 0.0,
        blast_radius_contributors: vec![],
    }
}

fn is_terminal_run_state(state: &str) -> bool {
    matches!(
        state,
        "PASSED" | "FAILED" | "BLOCKED_BY_POLICY" | "CANCELLED"
    )
}

async fn emit_cas_log_chunks_for_step(
    engine: &SumexEngine,
    run_id: &str,
    step_id: &str,
    raw_log_cas_hash: &str,
    out_tx: &mpsc::Sender<Result<pb::RunEvent, Status>>,
) -> bool {
    if raw_log_cas_hash.is_empty() {
        return true;
    }
    let Ok(bytes) = engine.cas.get_blob(raw_log_cas_hash).await else {
        return true;
    };
    if bytes.is_empty() {
        return true;
    }
    let bytes = engine.redact_bytes(&bytes);
    for chunk in bytes.chunks(LOG_CHUNK_BYTES) {
        let log_ev = pb::RunEvent {
            run_id: run_id.to_string(),
            timestamp_unix_ms: unix_now_ms(),
            payload: Some(pb::run_event::Payload::LogChunk(pb::StepLogChunkEvent {
                step_id: step_id.to_string(),
                is_stderr: false,
                chunk: chunk.to_vec(),
            })),
        };
        if out_tx.send(Ok(log_ev)).await.is_err() {
            return false;
        }
    }
    true
}

async fn forward_stream_event(
    ev: pb::RunEvent,
    include_raw_logs: bool,
    engine: &SumexEngine,
    seen_log_steps: &mut HashSet<String>,
    out_tx: &mpsc::Sender<Result<pb::RunEvent, Status>>,
) -> Result<bool, ()> {
    match &ev.payload {
        Some(pb::run_event::Payload::LogChunk(lc)) => {
            if !include_raw_logs {
                return Ok(false);
            }
            seen_log_steps.insert(lc.step_id.clone());
            out_tx.send(Ok(ev)).await.map_err(|_| ())?;
            Ok(false)
        }
        Some(pb::run_event::Payload::StepFinished(sf)) => {
            if include_raw_logs
                && let Some(summary) = &sf.summary
                && !seen_log_steps.contains(&summary.step_id)
            {
                if !emit_cas_log_chunks_for_step(
                    engine,
                    &ev.run_id,
                    &summary.step_id,
                    &summary.raw_log_cas_hash,
                    out_tx,
                )
                .await
                {
                    return Err(());
                }
                seen_log_steps.insert(summary.step_id.clone());
            }
            out_tx.send(Ok(ev)).await.map_err(|_| ())?;
            Ok(false)
        }
        Some(pb::run_event::Payload::RunCompleted(_)) => {
            out_tx.send(Ok(ev)).await.map_err(|_| ())?;
            Ok(true)
        }
        _ => {
            out_tx.send(Ok(ev)).await.map_err(|_| ())?;
            Ok(false)
        }
    }
}

async fn replay_completed_run_events(
    engine: &SumexEngine,
    run: &RunResult,
    include_raw_logs: bool,
    seen_log_steps: &mut HashSet<String>,
    out_tx: &mpsc::Sender<Result<pb::RunEvent, Status>>,
) {
    if include_raw_logs {
        for step in &run.steps {
            if seen_log_steps.contains(&step.step_id) {
                continue;
            }
            if !emit_cas_log_chunks_for_step(
                engine,
                &run.run_id,
                &step.step_id,
                &step.raw_log_cas_hash,
                out_tx,
            )
            .await
            {
                return;
            }
            seen_log_steps.insert(step.step_id.clone());
        }
    }
    let _ = out_tx.send(Ok(run_result_to_completed_event(run))).await;
}

async fn drive_live_stream(
    engine: Arc<SumexEngine>,
    run_id: String,
    include_raw_logs: bool,
    history: Vec<pb::RunEvent>,
    mut rx: broadcast::Receiver<pb::RunEvent>,
    out_tx: mpsc::Sender<Result<pb::RunEvent, Status>>,
) {
    let mut seen_log_steps = HashSet::new();
    let mut shutdown_rx = engine.shutdown_rx();
    for ev in history {
        match forward_stream_event(ev, include_raw_logs, &engine, &mut seen_log_steps, &out_tx)
            .await
        {
            Ok(true) | Err(()) => return,
            Ok(false) => {}
        }
    }
    loop {
        let recv_res = tokio::select! {
            () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => return,
            res = rx.recv() => res,
        };
        match recv_res {
            Ok(ev) => {
                match forward_stream_event(
                    ev,
                    include_raw_logs,
                    &engine,
                    &mut seen_log_steps,
                    &out_tx,
                )
                .await
                {
                    Ok(true) | Err(()) => return,
                    Ok(false) => {}
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                if let Ok(Some(run)) = engine.get_run(&run_id).await
                    && is_terminal_run_state(&run.state)
                {
                    replay_completed_run_events(
                        &engine,
                        &run,
                        include_raw_logs,
                        &mut seen_log_steps,
                        &out_tx,
                    )
                    .await;
                    return;
                }
            }
            Err(broadcast::error::RecvError::Closed) => {
                if let Ok(Some(run)) = engine.get_run(&run_id).await
                    && is_terminal_run_state(&run.state)
                {
                    replay_completed_run_events(
                        &engine,
                        &run,
                        include_raw_logs,
                        &mut seen_log_steps,
                        &out_tx,
                    )
                    .await;
                }
                return;
            }
        }
    }
}

#[tonic::async_trait]
impl pb::control_plane_server::ControlPlane for ControlPlaneService {
    async fn submit_patch(
        &self,
        request: Request<pb::SubmitPatchRequest>,
    ) -> Result<Response<pb::SubmitPatchResponse>, Status> {
        self.check_auth(&request)?;
        if self.engine.is_shutting_down() {
            return Err(Status::unavailable("server is shutting down"));
        }
        let req = request.into_inner();

        let actor = parse_grpc_actor(req.actor)?;
        let extra_files = parse_grpc_extra_files(req.extra_files)?;
        let stages = crate::engine::parse_stage_filter(Some(&req.stage))
            .map_err(Status::invalid_argument)?;

        let sub = PatchSubmission {
            repo_id: req.repo_id,
            base_commit: req.base_commit,
            unified_diff: req.unified_diff,
            extra_files,
            actor,
            target_steps: req.target_steps,
            stages,
            speculative_queue: req.speculative_queue,
            preapplied_diff: false,
        };

        let accepted_at_unix_ms = unix_now_ms();

        if !req.wait_for_completion {
            let mut slot_reservation = ActiveAsyncSlotReservation::try_acquire(
                &self.active_async_runs,
                &self.drain_notify,
                self.max_active_async_runs,
            )
            .ok_or_else(|| {
                Status::resource_exhausted(format!(
                    "too many concurrent async submit_patch runs (limit={})",
                    self.max_active_async_runs
                ))
            })?;
            let run_id = format!("run_{}", Ulid::generate());
            let queued_policy = default_queued_policy();
            let queued_row = StoredRun {
                run_id: run_id.clone(),
                repo_id: sub.repo_id.clone(),
                base_commit: sub.base_commit.clone(),
                virtual_tree_hash: String::new(),
                state: "QUEUED".to_string(),
                patch_to_feedback_ms: 0,
                policy_json: serde_json::to_string(&queued_policy)
                    .map_err(|e| Status::internal(self.engine.redact_str(&e.to_string())))?,
                steps_json: "[]".to_string(),
                diagnostics_json: "[]".to_string(),
                provenance_cas_hash: String::new(),
                actor_json: serde_json::to_string(&sub.actor).unwrap_or_default(),
                actor_id: sub.actor.identity.clone(),
                actor_kind: sub.actor.kind.clone(),
                model_name: sub.actor.model_name.clone(),
                session_id: sub.actor.session_id.clone(),
                eval_verdicts_json: "[]".to_string(),
                ..Default::default()
            };
            self.engine
                .cas
                .upsert_run(&queued_row)
                .await
                .map_err(|e| Status::internal(self.engine.redact_str(&e.to_string())))?;

            let (tx, _) = broadcast::channel(128);
            let entry = Arc::new(Mutex::new(AsyncRunState {
                state: "QUEUED".to_string(),
                policy: None,
                steps: vec![],
                diagnostics: vec![],
                eval_verdicts: vec![],
                provenance_cas_hash: String::new(),
                provenance_bundle_cas_hash: None,
                patch_to_feedback_ms: 0,
                history: VecDeque::new(),
                tx,
            }));
            self.async_runs
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(run_id.clone(), Arc::clone(&entry));
            // Register live broadcast channel before returning QUEUED so immediate SSE
            // subscribers never fall through to SQLite and emit a premature QUEUED completion.
            let _ = self.engine.register_events(&run_id);

            slot_reservation.disarm();
            let async_guard = AsyncRunGuard {
                async_runs: Arc::clone(&self.async_runs),
                engine: Arc::clone(&self.engine),
                run_id: run_id.clone(),
                active_async_runs: Arc::clone(&self.active_async_runs),
                drain_notify: Arc::clone(&self.drain_notify),
            };
            let engine = Arc::clone(&self.engine);
            let run_id_bg = run_id.clone();
            let repo_id_bg = sub.repo_id.clone();
            let base_commit_bg = sub.base_commit.clone();
            let actor_bg = sub.actor.clone();

            tokio::spawn(async move {
                let _async_guard = async_guard;
                {
                    let mut guard = entry.lock().await;
                    guard.state = "RUNNING".to_string();
                }
                let mut running_row = queued_row;
                running_row.state = "RUNNING".to_string();
                if let Err(e) = engine.cas.upsert_run(&running_row).await {
                    let redacted = engine.redact_str(&e.to_string());
                    warn!(run_id = %run_id_bg, error = %redacted, "failed persisting RUNNING state for async submit_patch");
                }

                let (obs_tx, mut obs_rx) =
                    mpsc::channel::<pb::RunEvent>(crate::engine::RUN_EVENT_CHANNEL_CAPACITY);
                let exec_fut = engine.execute_patch_with_events_and_id(
                    sub,
                    Some(obs_tx),
                    Some(run_id_bg.clone()),
                );
                let forward_fut = async {
                    while let Some(mut ev) = obs_rx.recv().await {
                        ev.run_id = run_id_bg.clone();
                        match &ev.payload {
                            Some(pb::run_event::Payload::RunCompleted(_)) => {
                                continue;
                            }
                            Some(pb::run_event::Payload::DiagnosticsReady(d)) => {
                                let diag =
                                    serde_json::from_str::<DistilledDiagnostics>(&d.distilled_json)
                                        .ok();
                                let mut guard = entry.lock().await;
                                if let Some(parsed) = diag {
                                    guard.diagnostics.push(parsed);
                                }
                                guard.push_history(ev.clone());
                                let _ = guard.tx.send(ev);
                            }
                            _ => {
                                let mut guard = entry.lock().await;
                                guard.push_history(ev.clone());
                                let _ = guard.tx.send(ev);
                            }
                        }
                    }
                };

                let (exec_res, ()) = tokio::join!(exec_fut, forward_fut);

                match exec_res {
                    Ok(res) => {
                        let ev = run_result_to_completed_event(&res);
                        let mut guard = entry.lock().await;
                        guard.state = res.state;
                        guard.policy = Some(res.policy);
                        guard.steps = res.steps;
                        guard.diagnostics = res.diagnostics;
                        guard.eval_verdicts = res.eval_verdicts;
                        guard.provenance_cas_hash = res.provenance_cas_hash;
                        guard.provenance_bundle_cas_hash = res.provenance_bundle_cas_hash;
                        guard.patch_to_feedback_ms = res.patch_to_feedback_ms;
                        guard.push_history(ev.clone());
                        let _ = guard.tx.send(ev);
                    }
                    Err(err) => {
                        let redacted_err = engine.redact_str(&err.to_string());
                        warn!(run_id = %run_id_bg, error = %redacted_err, "async submit_patch execution failed");
                        let elapsed_ms = unix_now_ms().saturating_sub(accepted_at_unix_ms);
                        let fail_policy = default_queued_policy();
                        let needs_failed_row = match engine.cas.get_run(&run_id_bg).await {
                            Ok(None) => true,
                            Ok(Some(StoredRun { state, .. })) => {
                                matches!(state.as_str(), "QUEUED" | "RUNNING")
                            }
                            Err(_) => false,
                        };
                        if needs_failed_row {
                            let stored = StoredRun {
                                run_id: run_id_bg.clone(),
                                repo_id: repo_id_bg,
                                base_commit: base_commit_bg,
                                virtual_tree_hash: String::new(),
                                state: "FAILED".to_string(),
                                patch_to_feedback_ms: elapsed_ms,
                                policy_json: serde_json::to_string(&fail_policy)
                                    .unwrap_or_else(|_| "{}".to_string()),
                                steps_json: "[]".to_string(),
                                diagnostics_json: "[]".to_string(),
                                provenance_cas_hash: String::new(),
                                actor_json: serde_json::to_string(&actor_bg).unwrap_or_default(),
                                actor_id: actor_bg.identity.clone(),
                                actor_kind: actor_bg.kind.clone(),
                                model_name: actor_bg.model_name.clone(),
                                session_id: actor_bg.session_id.clone(),
                                eval_verdicts_json: "[]".to_string(),
                                ..Default::default()
                            };
                            let _ = engine.cas.upsert_run(&stored).await;
                            engine.invalidate_metrics_finops_cache().await;
                        }
                        let ev = pb::RunEvent {
                            run_id: run_id_bg.clone(),
                            timestamp_unix_ms: unix_now_ms(),
                            payload: Some(pb::run_event::Payload::RunCompleted(
                                pb::RunCompletedEvent {
                                    final_state: pb::RunState::Failed as i32,
                                    patch_to_feedback_ms: elapsed_ms,
                                    steps: vec![],
                                    policy: Some(policy_to_pb(&fail_policy)),
                                    provenance_cas_hash: String::new(),
                                    provenance_bundle_cas_hash: String::new(),
                                    eval_verdicts: vec![],
                                },
                            )),
                        };
                        let mut guard = entry.lock().await;
                        guard.state = "FAILED".to_string();
                        guard.policy = Some(fail_policy);
                        guard.patch_to_feedback_ms = elapsed_ms;
                        guard.push_history(ev.clone());
                        let _ = guard.tx.send(ev);
                    }
                }
            });

            return Ok(Response::new(pb::SubmitPatchResponse {
                run_id,
                virtual_tree_hash: String::new(),
                state: pb::RunState::Queued as i32,
                policy: None,
                accepted_at_unix_ms,
                patch_to_feedback_ms: 0,
                steps: vec![],
                distilled_diagnostics_json: vec![],
                provenance_cas_hash: String::new(),
                provenance_bundle_cas_hash: String::new(),
                eval_verdicts: vec![],
            }));
        }

        let result = self.engine.execute_patch(sub).await.map_err(|e| {
            if crate::engine::is_overloaded_error(&e) {
                Status::resource_exhausted(e.to_string())
            } else {
                Status::internal(self.engine.redact_str(&e.to_string()))
            }
        })?;

        let distilled_diagnostics_json = result
            .diagnostics
            .iter()
            .filter_map(|d| serde_json::to_string(d).ok())
            .collect();

        Ok(Response::new(pb::SubmitPatchResponse {
            run_id: result.run_id,
            virtual_tree_hash: result.virtual_tree_hash,
            state: state_str_to_pb(&result.state),
            policy: Some(policy_to_pb(&result.policy)),
            accepted_at_unix_ms,
            patch_to_feedback_ms: result.patch_to_feedback_ms,
            steps: result.steps.iter().map(step_to_pb).collect(),
            distilled_diagnostics_json,
            provenance_cas_hash: result.provenance_cas_hash.clone(),
            provenance_bundle_cas_hash: result
                .provenance_bundle_cas_hash
                .clone()
                .unwrap_or_default(),
            eval_verdicts: result
                .eval_verdicts
                .iter()
                .map(crate::engine::eval_verdict_to_pb)
                .collect(),
        }))
    }

    type StreamRunEventsStream =
        Pin<Box<dyn Stream<Item = Result<pb::RunEvent, Status>> + Send + 'static>>;

    async fn stream_run_events(
        &self,
        request: Request<pb::StreamRunEventsRequest>,
    ) -> Result<Response<Self::StreamRunEventsStream>, Status> {
        self.check_auth(&request)?;
        if self.engine.is_shutting_down() {
            return Err(Status::unavailable("server is shutting down"));
        }
        let req = request.into_inner();
        let run_id = req.run_id;
        let include_raw_logs = req.include_raw_logs;

        let entry = self
            .async_runs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&run_id)
            .cloned();
        if let Some(entry) = entry {
            let (history, rx) = {
                let guard = entry.lock().await;
                (
                    guard.history.iter().cloned().collect(),
                    guard.tx.subscribe(),
                )
            };
            let engine = Arc::clone(&self.engine);
            let (out_tx, out_rx) = mpsc::channel::<Result<pb::RunEvent, Status>>(128);
            tokio::spawn(drive_live_stream(
                engine,
                run_id,
                include_raw_logs,
                history,
                rx,
                out_tx,
            ));
            return Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))));
        }

        if let Some(rx) = self.engine.subscribe_events(&run_id).await {
            let engine = Arc::clone(&self.engine);
            let (out_tx, out_rx) = mpsc::channel::<Result<pb::RunEvent, Status>>(128);
            tokio::spawn(drive_live_stream(
                engine,
                run_id,
                include_raw_logs,
                Vec::new(),
                rx,
                out_tx,
            ));
            return Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))));
        }

        let run = self
            .engine
            .get_run(&run_id)
            .await
            .map_err(|e| Status::internal(self.engine.redact_str(&e.to_string())))?
            .ok_or_else(|| Status::not_found(format!("run '{run_id}' not found")))?;
        let engine = Arc::clone(&self.engine);
        let (out_tx, out_rx) = mpsc::channel::<Result<pb::RunEvent, Status>>(32);
        tokio::spawn(async move {
            let mut seen_log_steps = HashSet::new();
            replay_completed_run_events(
                &engine,
                &run,
                include_raw_logs,
                &mut seen_log_steps,
                &out_tx,
            )
            .await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn get_run_status(
        &self,
        request: Request<pb::GetRunStatusRequest>,
    ) -> Result<Response<pb::GetRunStatusResponse>, Status> {
        self.check_auth(&request)?;
        if self.engine.is_shutting_down() {
            return Err(Status::unavailable("server is shutting down"));
        }
        let req = request.into_inner();

        let entry = self
            .async_runs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&req.run_id)
            .cloned();
        if let Some(entry) = entry {
            let guard = entry.lock().await;
            let distilled_diagnostics_json = guard
                .diagnostics
                .iter()
                .filter_map(|d| serde_json::to_string(d).ok())
                .collect();
            return Ok(Response::new(pb::GetRunStatusResponse {
                run_id: req.run_id,
                state: state_str_to_pb(&guard.state),
                patch_to_feedback_ms: guard.patch_to_feedback_ms,
                steps: guard.steps.iter().map(step_to_pb).collect(),
                policy: guard.policy.as_ref().map(policy_to_pb),
                distilled_diagnostics_json,
                provenance_cas_hash: guard.provenance_cas_hash.clone(),
                provenance_bundle_cas_hash: guard
                    .provenance_bundle_cas_hash
                    .clone()
                    .unwrap_or_default(),
                eval_verdicts: guard
                    .eval_verdicts
                    .iter()
                    .map(crate::engine::eval_verdict_to_pb)
                    .collect(),
            }));
        }

        let run = self
            .engine
            .get_run(&req.run_id)
            .await
            .map_err(|e| Status::internal(self.engine.redact_str(&e.to_string())))?
            .ok_or_else(|| Status::not_found(format!("run '{}' not found", req.run_id)))?;

        let distilled_diagnostics_json = run
            .diagnostics
            .iter()
            .filter_map(|d| serde_json::to_string(d).ok())
            .collect();

        Ok(Response::new(pb::GetRunStatusResponse {
            run_id: run.run_id,
            state: state_str_to_pb(&run.state),
            patch_to_feedback_ms: run.patch_to_feedback_ms,
            steps: run.steps.iter().map(step_to_pb).collect(),
            policy: Some(policy_to_pb(&run.policy)),
            distilled_diagnostics_json,
            provenance_cas_hash: run.provenance_cas_hash,
            provenance_bundle_cas_hash: run.provenance_bundle_cas_hash.unwrap_or_default(),
            eval_verdicts: run
                .eval_verdicts
                .iter()
                .map(crate::engine::eval_verdict_to_pb)
                .collect(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::control_plane_server::ControlPlane;
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    #[tokio::test]
    async fn grpc_service_handles_auth_submit_patch_status_and_stream() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine);

        let unauth_req = Request::new(pb::GetRunStatusRequest {
            run_id: "r1".into(),
        });
        assert_eq!(
            svc.get_run_status(unauth_req).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
        let unauth_submit = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: None,
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: true,
        });
        assert_eq!(
            svc.submit_patch(unauth_submit).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
        let unauth_stream = Request::new(pb::StreamRunEventsRequest {
            run_id: "r1".into(),
            include_raw_logs: false,
        });
        assert_eq!(
            svc.stream_run_events(unauth_stream)
                .await
                .err()
                .expect("expected unauthenticated error")
                .code(),
            tonic::Code::Unauthenticated
        );

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "grpc-test",
  steps: [step("ok", { command: ["sh", "-c", "echo grpc-ok"] })]
});"#;
        let mut req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![pb::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: pb::file_delta::Op::Upsert as i32,
                content: pipeline.as_bytes().to_vec(),
                mode: 0o100644,
            }],
            actor: Some(pb::Actor {
                kind: pb::actor::Kind::Agent as i32,
                identity: "bot".into(),
                model_name: "m1".into(),
                model_version: "v1".into(),
                session_id: "s1".into(),
                origin_ref: "pr#1".into(),
            }),
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: true,
        });
        req.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let resp = svc.submit_patch(req).await.unwrap().into_inner();
        assert_eq!(resp.state, pb::RunState::Passed as i32);

        let mut st_req = Request::new(pb::GetRunStatusRequest {
            run_id: resp.run_id.clone(),
        });
        st_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let st_resp = svc.get_run_status(st_req).await.unwrap().into_inner();
        assert_eq!(st_resp.state, pb::RunState::Passed as i32);

        let mut stream_req = Request::new(pb::StreamRunEventsRequest {
            run_id: resp.run_id,
            include_raw_logs: false,
        });
        stream_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        assert!(svc.stream_run_events(stream_req).await.is_ok());

        let mut bad_stage_req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: None,
            target_steps: vec![],
            stage: "nonexistent_stage".into(),
            speculative_queue: false,
            wait_for_completion: true,
        });
        bad_stage_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        assert_eq!(
            svc.submit_patch(bad_stage_req).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn issue_116_red_stream_run_events_terminates_after_run_completed() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine.clone());

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "grpc-stream",
  steps: [step("ok", { command: ["sleep", "0.05"] })]
});"#;
        let mut req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![pb::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: pb::file_delta::Op::Upsert as i32,
                content: pipeline.as_bytes().to_vec(),
                mode: 0o100644,
            }],
            actor: None,
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: false,
        });
        req.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let resp = svc.submit_patch(req).await.unwrap().into_inner();

        let mut s_req = Request::new(pb::StreamRunEventsRequest {
            run_id: resp.run_id,
            include_raw_logs: false,
        });
        s_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let mut stream = svc.stream_run_events(s_req).await.unwrap().into_inner();
        let collected = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut items = Vec::new();
            while let Some(item) = futures::StreamExt::next(&mut stream).await {
                items.push(item.unwrap());
            }
            items
        })
        .await
        .expect("stream_run_events must terminate after RunCompleted");
        assert!(
            collected
                .iter()
                .any(|ev| matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_))))
        );
    }

    #[tokio::test]
    async fn issue_119_red_grpc_rejects_invalid_op_actor_and_enforces_agent_policy() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let audit = AuditLog::open(&audit_path).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine);

        let authed = |inner: pb::SubmitPatchRequest| {
            let mut req = Request::new(inner);
            req.metadata_mut()
                .insert("authorization", "Bearer tok".parse().unwrap());
            req
        };

        // 1. Reject OP_UNSPECIFIED (0) and unknown FileDelta.op values with InvalidArgument
        for bad_op in [pb::file_delta::Op::Unspecified as i32, 99] {
            let err = svc
                .submit_patch(authed(pb::SubmitPatchRequest {
                    repo_id: "mem".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![pb::FileDelta {
                        path: "a.txt".into(),
                        op: bad_op,
                        content: b"hi".to_vec(),
                        mode: 0,
                    }],
                    actor: Some(pb::Actor {
                        kind: pb::actor::Kind::Human as i32,
                        identity: "alice".into(),
                        ..Default::default()
                    }),
                    target_steps: vec![],
                    stage: "pre_pr".into(),
                    speculative_queue: false,
                    wait_for_completion: true,
                }))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }

        // 2. Reject KIND_UNSPECIFIED (0) and unknown Actor.kind values with InvalidArgument
        for bad_kind in [pb::actor::Kind::Unspecified as i32, 42] {
            let err = svc
                .submit_patch(authed(pb::SubmitPatchRequest {
                    repo_id: "mem".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: Some(pb::Actor {
                        kind: bad_kind,
                        identity: "spoof".into(),
                        ..Default::default()
                    }),
                    target_steps: vec![],
                    stage: "pre_pr".into(),
                    speculative_queue: false,
                    wait_for_completion: true,
                }))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }

        // 3. Omitted Actor (None) must NOT default to HUMAN: `.sumex/pipeline.ts` must trigger
        //    PIPELINE_MODIFIED_BY_AGENT + HUMAN_REVIEW_REQUIRED, AuditLog records AGENT, and
        //    executable FileDelta.mode (0o100755) must execute `./bin/run.sh` cleanly!
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "grpc-mode-policy",
  steps: [step("exec", { command: ["./bin/run.sh"] })]
});"#;
        let resp = svc
            .submit_patch(authed(pb::SubmitPatchRequest {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![
                    pb::FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: pb::file_delta::Op::Upsert as i32,
                        content: pipeline.as_bytes().to_vec(),
                        mode: 0o100644,
                    },
                    pb::FileDelta {
                        path: "bin/run.sh".into(),
                        op: pb::file_delta::Op::Upsert as i32,
                        content: b"#!/bin/sh\necho exec-ok\n".to_vec(),
                        mode: 0o100755,
                    },
                ],
                actor: None,
                target_steps: vec![],
                stage: "pre_pr".into(),
                speculative_queue: false,
                wait_for_completion: true,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.state, pb::RunState::Passed as i32);
        let policy = resp.policy.expect("policy summary");
        assert_eq!(policy.decision, "HUMAN_REVIEW_REQUIRED");
        assert!(
            policy
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string()),
            "omitted actor must not bypass .sumex/ agent policy: {:?}",
            policy.violations
        );

        let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
        let entry: serde_json::Value =
            serde_json::from_str(audit_raw.lines().last().unwrap()).unwrap();
        assert_eq!(entry["actor"]["kind"], "AGENT");
    }

    #[tokio::test]
    async fn issue_119_red_grpc_records_accepted_at_before_exec_and_honors_async_and_raw_logs() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let secret_val = format!("sumex_grpc_sec_{}", "x".repeat(20));
        let mut vault = SecretVault::new();
        vault.insert("GRPC_SEC", &secret_val);
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            vault,
        ));
        let svc = ControlPlaneService::new(engine);

        let slow_pipeline = format!(
            r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "grpc-async",
  steps: [step("slow", {{ cache_policy: "disabled", command: ["sh", "-c", "sleep 0.8 && echo 'hello-raw {secret_val}'"] }})]
}});"#
        );

        // 1. Synchronous run records accepted_at_unix_ms BEFORE execution starts
        let mut sync_req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![pb::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: pb::file_delta::Op::Upsert as i32,
                content: slow_pipeline.as_bytes().to_vec(),
                mode: 0o100644,
            }],
            actor: Some(pb::Actor {
                kind: pb::actor::Kind::Human as i32,
                identity: "tester".into(),
                ..Default::default()
            }),
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: true,
        });
        sync_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let t_before = unix_now_ms();
        let sync_resp = svc.submit_patch(sync_req).await.unwrap().into_inner();
        let t_after = unix_now_ms();
        assert!(sync_resp.accepted_at_unix_ms >= t_before);
        assert!(
            t_after.saturating_sub(sync_resp.accepted_at_unix_ms) >= 250,
            "accepted_at_unix_ms ({}) must be captured before execution (t_after={t_after})",
            sync_resp.accepted_at_unix_ms
        );

        // 2. Async run (wait_for_completion = false) returns immediately with QUEUED state
        let mut async_req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![pb::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: pb::file_delta::Op::Upsert as i32,
                content: slow_pipeline.as_bytes().to_vec(),
                mode: 0o100644,
            }],
            actor: Some(pb::Actor {
                kind: pb::actor::Kind::Human as i32,
                identity: "tester".into(),
                ..Default::default()
            }),
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: false,
        });
        async_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let start = std::time::Instant::now();
        let async_resp = svc.submit_patch(async_req).await.unwrap().into_inner();
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "wait_for_completion=false must return immediately, took {:?}",
            start.elapsed()
        );
        assert_eq!(async_resp.state, pb::RunState::Queued as i32);

        // Immediate GetRunStatus must observe QUEUED or RUNNING (never NotFound or already Passed)
        let mut st_req = Request::new(pb::GetRunStatusRequest {
            run_id: async_resp.run_id.clone(),
        });
        st_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let st_early = svc.get_run_status(st_req).await.unwrap().into_inner();
        assert!(
            st_early.state == pb::RunState::Queued as i32
                || st_early.state == pb::RunState::Running as i32,
            "expected QUEUED or RUNNING while in-flight, got {}",
            st_early.state
        );

        // Live StreamRunEvents with include_raw_logs = true delivers redacted LogChunk + RunCompleted
        let mut s_raw_req = Request::new(pb::StreamRunEventsRequest {
            run_id: async_resp.run_id.clone(),
            include_raw_logs: true,
        });
        s_raw_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let mut raw_stream = svc.stream_run_events(s_raw_req).await.unwrap().into_inner();
        let live_events = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let mut items = Vec::new();
            while let Some(item) = futures::StreamExt::next(&mut raw_stream).await {
                items.push(item.unwrap());
            }
            items
        })
        .await
        .unwrap();
        let live_logs: String = live_events
            .iter()
            .filter_map(|ev| match &ev.payload {
                Some(pb::run_event::Payload::LogChunk(c)) => {
                    Some(String::from_utf8_lossy(&c.chunk).to_string())
                }
                _ => None,
            })
            .collect();
        assert!(
            live_logs.contains("hello-raw"),
            "expected live LogChunk when include_raw_logs=true, got {live_logs:?}"
        );
        assert!(
            !live_logs.contains(&secret_val),
            "LogChunk leaked unredacted secret"
        );
        assert!(
            live_events
                .iter()
                .any(|ev| matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_))))
        );

        // Post-completion GetRunStatus reports PASSED
        let mut st_done_req = Request::new(pb::GetRunStatusRequest {
            run_id: async_resp.run_id.clone(),
        });
        st_done_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let st_done = svc.get_run_status(st_done_req).await.unwrap().into_inner();
        assert_eq!(st_done.state, pb::RunState::Passed as i32);
        assert_eq!(st_done.steps.len(), 1);

        // Replay StreamRunEvents with include_raw_logs = false emits NO LogChunk; with true emits LogChunk
        let mut s_no_logs_req = Request::new(pb::StreamRunEventsRequest {
            run_id: async_resp.run_id.clone(),
            include_raw_logs: false,
        });
        s_no_logs_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let mut no_logs_stream = svc
            .stream_run_events(s_no_logs_req)
            .await
            .unwrap()
            .into_inner();
        let mut no_logs_items = Vec::new();
        while let Some(item) = futures::StreamExt::next(&mut no_logs_stream).await {
            no_logs_items.push(item.unwrap());
        }
        assert!(
            !no_logs_items
                .iter()
                .any(|ev| matches!(ev.payload, Some(pb::run_event::Payload::LogChunk(_)))),
            "include_raw_logs=false must suppress LogChunk events"
        );

        let mut s_replay_raw = Request::new(pb::StreamRunEventsRequest {
            run_id: async_resp.run_id,
            include_raw_logs: true,
        });
        s_replay_raw
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let mut replay_raw_stream = svc
            .stream_run_events(s_replay_raw)
            .await
            .unwrap()
            .into_inner();
        let mut replay_logs = String::new();
        while let Some(item) = futures::StreamExt::next(&mut replay_raw_stream).await {
            let ev = item.unwrap();
            if let Some(pb::run_event::Payload::LogChunk(c)) = ev.payload {
                replay_logs.push_str(&String::from_utf8_lossy(&c.chunk));
            }
        }
        assert!(replay_logs.contains("hello-raw"));
        assert!(!replay_logs.contains(&secret_val));

        // 3. Async failure (missing .sumex/pipeline.ts) resolves cleanly to FAILED
        let mut fail_req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: Some(pb::Actor {
                kind: pb::actor::Kind::Human as i32,
                identity: "tester".into(),
                ..Default::default()
            }),
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: false,
        });
        fail_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let fail_resp = svc.submit_patch(fail_req).await.unwrap().into_inner();
        let mut s_fail = Request::new(pb::StreamRunEventsRequest {
            run_id: fail_resp.run_id.clone(),
            include_raw_logs: false,
        });
        s_fail
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let mut fail_stream = svc.stream_run_events(s_fail).await.unwrap().into_inner();
        let fail_evs = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let mut items = Vec::new();
            while let Some(item) = futures::StreamExt::next(&mut fail_stream).await {
                items.push(item.unwrap());
            }
            items
        })
        .await
        .unwrap();
        assert!(fail_evs.iter().any(|ev| {
            matches!(
                &ev.payload,
                Some(pb::run_event::Payload::RunCompleted(c))
                    if c.final_state == pb::RunState::Failed as i32
            )
        }));
    }

    #[tokio::test]
    async fn issue_65_async_grpc_run_persists_single_finops_row() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine.clone());

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "grpc-finops",
  steps: [step("ok", { command: ["echo", "hi"], resources: { vcpus: 2 } })]
});"#;
        let mut req = Request::new(pb::SubmitPatchRequest {
            repo_id: "org/grpc-async".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![pb::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: pb::file_delta::Op::Upsert as i32,
                content: pipeline.as_bytes().to_vec(),
                mode: 0o100644,
            }],
            actor: Some(pb::Actor {
                kind: pb::actor::Kind::Agent as i32,
                identity: "grpc-bot".into(),
                model_name: "m-grpc".into(),
                model_version: "1.0".into(),
                session_id: "sess-grpc-1".into(),
                origin_ref: "pr#42".into(),
            }),
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: false,
        });
        req.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let resp = svc.submit_patch(req).await.unwrap().into_inner();

        let mut s_req = Request::new(pb::StreamRunEventsRequest {
            run_id: resp.run_id.clone(),
            include_raw_logs: false,
        });
        s_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let mut stream = svc.stream_run_events(s_req).await.unwrap().into_inner();
        while futures::StreamExt::next(&mut stream).await.is_some() {}

        let summary = engine.finops_summary(None, None).await.unwrap();
        assert_eq!(summary.total_runs, 1);
        assert_eq!(summary.passed_runs, 1);
        assert_eq!(summary.total_sessions, 1);
        assert_eq!(summary.converged_sessions, 1);

        let stored = engine.cas.get_run(&resp.run_id).await.unwrap().unwrap();
        assert_eq!(stored.state, "PASSED");
        assert_eq!(stored.actor_id, "grpc-bot");
        assert_eq!(stored.model_name.as_deref(), Some("m-grpc"));
        assert_eq!(stored.session_id.as_deref(), Some("sess-grpc-1"));
        assert_eq!(stored.attempt_number, 1);
        assert!(stored.compute_vcpu_ms >= 2);
        assert_eq!(stored.cache_misses, 1);
    }

    #[tokio::test]
    async fn issue_165_async_run_guard_cleans_up_async_runs_and_events_on_drop_and_completion() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine.clone());

        // 1. Task abort / panic dropping AsyncRunGuard removes both async_runs entry and events.
        let aborted_run_id = "run-abort-cleanup".to_string();
        let tx = engine.register_events(&aborted_run_id);
        let state = Arc::new(Mutex::new(AsyncRunState {
            state: "QUEUED".into(),
            policy: None,
            steps: Vec::new(),
            diagnostics: Vec::new(),
            patch_to_feedback_ms: 0,
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: None,
            eval_verdicts: Vec::new(),
            history: VecDeque::new(),
            tx,
        }));
        svc.async_runs
            .write()
            .unwrap()
            .insert(aborted_run_id.clone(), state);
        assert!(engine.subscribe_events(&aborted_run_id).await.is_some());
        assert!(svc.async_runs.read().unwrap().contains_key(&aborted_run_id));

        svc.active_async_runs
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let guard = AsyncRunGuard {
            async_runs: svc.async_runs.clone(),
            engine: engine.clone(),
            run_id: aborted_run_id.clone(),
            active_async_runs: svc.active_async_runs.clone(),
            drain_notify: svc.drain_notify.clone(),
        };
        let handle = tokio::spawn(async move {
            let _guard = guard;
            futures::future::pending::<()>().await;
        });
        handle.abort();
        let _ = handle.await;

        assert!(
            !svc.async_runs.read().unwrap().contains_key(&aborted_run_id),
            "aborting task must drop AsyncRunGuard and evict async_runs"
        );
        assert!(
            engine.subscribe_events(&aborted_run_id).await.is_none(),
            "aborting task must drop AsyncRunGuard and unregister engine.events"
        );

        // 2. Normal async submit_patch cleans up async_runs and engine.events once complete.
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "grpc-guard-cleanup",
  steps: [step("ok", { command: ["echo", "clean"] })]
});"#;
        let mut req = Request::new(pb::SubmitPatchRequest {
            repo_id: "org/grpc-cleanup".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![pb::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: pb::file_delta::Op::Upsert as i32,
                content: pipeline.as_bytes().to_vec(),
                mode: 0o100644,
            }],
            actor: None,
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: false,
        });
        req.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let resp = svc.submit_patch(req).await.unwrap().into_inner();
        assert_eq!(resp.state, pb::RunState::Queued as i32);

        let mut s_req = Request::new(pb::StreamRunEventsRequest {
            run_id: resp.run_id.clone(),
            include_raw_logs: false,
        });
        s_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let mut stream = svc.stream_run_events(s_req).await.unwrap().into_inner();
        while futures::StreamExt::next(&mut stream).await.is_some() {}

        // Poll briefly so the spawned task's post-send guard drop runs.
        for _ in 0..50 {
            if svc.async_runs.read().unwrap().is_empty()
                && engine.subscribe_events(&resp.run_id).await.is_none()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            !svc.async_runs.read().unwrap().contains_key(&resp.run_id),
            "async_runs entry should be cleaned up when async run finishes"
        );
        assert!(
            engine.subscribe_events(&resp.run_id).await.is_none(),
            "engine.events entry should be cleaned up when async run finishes"
        );
    }

    #[tokio::test]
    async fn issue_204_drive_live_stream_closes_on_shutdown_and_rejects_new_submit() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(sumex_runner::LocalIsolatedRunner),
                None,
                Some("tok".into()),
                audit,
                None,
                SecretVault::new(),
            )
            .with_shutdown(shut_rx),
        );
        let (_btx, brx) = broadcast::channel(8);
        let (out_tx, mut out_rx) = mpsc::channel(8);
        let task = tokio::spawn(drive_live_stream(
            engine.clone(),
            "r-open".into(),
            false,
            vec![],
            brx,
            out_tx,
        ));
        shut_tx.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("drive_live_stream must exit promptly on shutdown")
            .unwrap();
        assert!(out_rx.recv().await.is_none());

        let svc = ControlPlaneService::new(engine);
        let mut req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            ..Default::default()
        });
        req.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let err = svc.submit_patch(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert!(
            svc.drain_async_runs(std::time::Duration::from_millis(50))
                .await
        );
    }

    #[test]
    fn issue_204_async_run_state_bounds_history_ring() {
        let (tx, _rx) = broadcast::channel(8);
        let mut st = AsyncRunState {
            state: "RUNNING".into(),
            policy: None,
            steps: Vec::new(),
            diagnostics: Vec::new(),
            patch_to_feedback_ms: 0,
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: None,
            eval_verdicts: Vec::new(),
            history: VecDeque::new(),
            tx,
        };
        for i in 0..(MAX_ASYNC_RUN_HISTORY + 10) {
            st.push_history(pb::RunEvent {
                run_id: format!("r-{i}"),
                timestamp_unix_ms: i as u64,
                payload: None,
            });
        }
        assert_eq!(st.history.len(), MAX_ASYNC_RUN_HISTORY);
        assert_eq!(st.history.front().unwrap().run_id, "r-10");
        assert_eq!(
            st.history.back().unwrap().run_id,
            format!("r-{}", MAX_ASYNC_RUN_HISTORY + 9)
        );
    }

    #[tokio::test]
    async fn wave_a2_emit_cas_log_chunks_re_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let dyn_secret = format!("ghp_{}", "s".repeat(36));
        let mut vault = SecretVault::new();
        vault.insert("GRPC_LOG_SEC", &dyn_secret);
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let blob_hash = cas
            .put_blob(format!("hello {dyn_secret} world").as_bytes())
            .await
            .unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault,
        );
        let (tx, mut rx) = mpsc::channel(4);
        assert!(emit_cas_log_chunks_for_step(&engine, "r1", "s1", &blob_hash, &tx).await);
        drop(tx);
        let ev = rx.recv().await.expect("expected LogChunk event").unwrap();
        let Some(pb::run_event::Payload::LogChunk(lc)) = ev.payload else {
            panic!("expected LogChunk");
        };
        let text = String::from_utf8(lc.chunk).unwrap();
        assert!(!text.contains(&dyn_secret), "{text}");
        assert!(text.contains("[REDACTED_BY_SUMEX]"), "{text}");
    }

    #[tokio::test]
    async fn wave_b3_drain_async_runs_wakes_and_respects_timeout() {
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
        let svc = ControlPlaneService::new(engine);
        svc.active_async_runs
            .store(1, std::sync::atomic::Ordering::Release);
        assert!(
            !svc.drain_async_runs(std::time::Duration::from_millis(40))
                .await
        );
        let svc_wait = svc.clone();
        let waiter = tokio::spawn(async move {
            svc_wait
                .drain_async_runs(std::time::Duration::from_secs(2))
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        svc.active_async_runs
            .store(0, std::sync::atomic::Ordering::Release);
        svc.drain_notify.notify_waiters();
        assert!(waiter.await.unwrap());
    }

    #[tokio::test]
    async fn s1_async_submit_patch_enforces_concurrency_cap_before_db_insert() {
        use crate::engine::pb::control_plane_server::ControlPlane as _;
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine).with_max_active_async_runs(1);
        svc.active_async_runs
            .store(1, std::sync::atomic::Ordering::Release);
        let mk_req = || {
            Request::new(pb::SubmitPatchRequest {
                repo_id: "acme/cap".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![],
                actor: Some(pb::Actor {
                    kind: pb::actor::Kind::Agent as i32,
                    identity: "bot".into(),
                    session_id: "cap-sess".into(),
                    ..Default::default()
                }),
                target_steps: vec![],
                stage: "pre_pr".into(),
                wait_for_completion: false,
                speculative_queue: false,
            })
        };
        let err = svc.submit_patch(mk_req()).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        assert_eq!(cas.count_session_runs("cap-sess").await.unwrap(), 0);

        // Releasing the slot lets the next async submit_patch proceed.
        svc.active_async_runs
            .store(0, std::sync::atomic::Ordering::Release);
        let resp = svc.submit_patch(mk_req()).await.unwrap().into_inner();
        assert!(!resp.run_id.is_empty());
        assert!(
            svc.drain_async_runs(std::time::Duration::from_secs(5))
                .await
        );

        // Reservation drop decrements counter and notifies drain waiters only on 1 -> 0.
        let r1 =
            ActiveAsyncSlotReservation::try_acquire(&svc.active_async_runs, &svc.drain_notify, 2)
                .unwrap();
        let r2 =
            ActiveAsyncSlotReservation::try_acquire(&svc.active_async_runs, &svc.drain_notify, 2)
                .unwrap();
        assert_eq!(
            svc.active_async_runs
                .load(std::sync::atomic::Ordering::Acquire),
            2
        );
        {
            let notified = svc.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            drop(r2);
            assert_eq!(
                svc.active_async_runs
                    .load(std::sync::atomic::Ordering::Acquire),
                1
            );
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(30), &mut notified)
                    .await
                    .is_err()
            );
            drop(r1);
            assert_eq!(
                svc.active_async_runs
                    .load(std::sync::atomic::Ordering::Acquire),
                0
            );
            assert!(
                tokio::time::timeout(std::time::Duration::from_secs(1), &mut notified)
                    .await
                    .is_ok()
            );
        }
        let mut r_disarm =
            ActiveAsyncSlotReservation::try_acquire(&svc.active_async_runs, &svc.drain_notify, 1)
                .unwrap();
        r_disarm.disarm();
        drop(r_disarm);
        assert_eq!(
            svc.active_async_runs
                .load(std::sync::atomic::Ordering::Acquire),
            1
        );
        svc.active_async_runs
            .store(0, std::sync::atomic::Ordering::Release);
    }

    #[tokio::test]
    async fn wave_d1_proto_conv_and_grpc_return_provenance_evals_and_contributors() {
        let eval = sumex_distill::EvalVerdict {
            eval_id: "safety".into(),
            model: "judge-1".into(),
            passed: true,
            score: 0.92,
            reasoning: "looks good".into(),
        };
        let pb_eval = crate::engine::eval_verdict_to_pb(&eval);
        assert_eq!(pb_eval.eval_id, "safety");
        assert_eq!(pb_eval.model, "judge-1");
        assert!(pb_eval.passed);
        assert!((pb_eval.score - 0.92).abs() < f64::EPSILON);
        assert_eq!(pb_eval.reasoning, "looks good");

        let pol = PolicyEvaluation {
            risk_level: sumex_policy::RiskLevel::Medium,
            decision: PolicyDecision::HumanReviewRequired,
            violations: vec!["V1".into()],
            blast_radius_score: 0.55,
            blast_radius_contributors: vec!["deploy/a.yaml (sensitive prefix 'deploy/')".into()],
        };
        let pb_pol = policy_to_pb(&pol);
        assert_eq!(pb_pol.risk_level, "MEDIUM");
        assert_eq!(pb_pol.decision, "HUMAN_REVIEW_REQUIRED");
        assert_eq!(
            pb_pol.blast_radius_contributors,
            vec!["deploy/a.yaml (sensitive prefix 'deploy/')"]
        );

        let run = crate::engine::RunResult {
            run_id: "run-d1".into(),
            repo_id: "org/repo".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 42,
            policy: pol,
            steps: vec![],
            diagnostics: vec![],
            eval_verdicts: vec![eval.clone()],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: Some("sha256:bundle".into()),
        };
        let completed = crate::engine::run_result_to_completed_event(&run);
        let Some(pb::run_event::Payload::RunCompleted(ev)) = completed.payload else {
            panic!("expected RunCompleted payload");
        };
        assert_eq!(ev.provenance_cas_hash, "sha256:prov");
        assert_eq!(ev.provenance_bundle_cas_hash, "sha256:bundle");
        assert_eq!(ev.eval_verdicts.len(), 1);
        assert_eq!(ev.eval_verdicts[0].eval_id, "safety");

        // Verify persisted CAS run & in-flight async run both surface fields via get_run_status.
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        cas.upsert_run(&sumex_core::StoredRun {
            run_id: run.run_id.clone(),
            repo_id: run.repo_id.clone(),
            base_commit: run.base_commit.clone(),
            virtual_tree_hash: run.virtual_tree_hash.clone(),
            state: run.state.clone(),
            patch_to_feedback_ms: run.patch_to_feedback_ms,
            policy_json: serde_json::to_string(&run.policy).unwrap(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: run.provenance_cas_hash.clone(),
            provenance_bundle_cas_hash: run.provenance_bundle_cas_hash.clone().unwrap_or_default(),
            eval_verdicts_json: serde_json::to_string(&run.eval_verdicts).unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine);

        let mut get_req = Request::new(pb::GetRunStatusRequest {
            run_id: "run-d1".into(),
        });
        get_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let st = svc.get_run_status(get_req).await.unwrap().into_inner();
        assert_eq!(st.provenance_cas_hash, "sha256:prov");
        assert_eq!(st.provenance_bundle_cas_hash, "sha256:bundle");
        assert_eq!(st.eval_verdicts.len(), 1);
        assert_eq!(st.eval_verdicts[0].eval_id, "safety");
        assert_eq!(
            st.policy.unwrap().blast_radius_contributors,
            vec!["deploy/a.yaml (sensitive prefix 'deploy/')"]
        );

        let (tx, _rx) = broadcast::channel(4);
        svc.async_runs.write().unwrap().insert(
            "run-async-d1".into(),
            Arc::new(Mutex::new(AsyncRunState {
                state: "PASSED".into(),
                policy: Some(run.policy.clone()),
                steps: vec![],
                diagnostics: vec![],
                eval_verdicts: vec![eval],
                provenance_cas_hash: "sha256:aprov".into(),
                provenance_bundle_cas_hash: Some("sha256:abundle".into()),
                patch_to_feedback_ms: 11,
                history: VecDeque::new(),
                tx,
            })),
        );
        let mut areq = Request::new(pb::GetRunStatusRequest {
            run_id: "run-async-d1".into(),
        });
        areq.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let ast = svc.get_run_status(areq).await.unwrap().into_inner();
        assert_eq!(ast.provenance_cas_hash, "sha256:aprov");
        assert_eq!(ast.provenance_bundle_cas_hash, "sha256:abundle");
        assert_eq!(ast.eval_verdicts.len(), 1);
        assert_eq!(ast.eval_verdicts[0].eval_id, "safety");

        // Sync submit_patch returns provenance_cas_hash + blast_radius_contributors.
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "grpc-d1-sync",
  steps: [step("ok", { command: ["echo", "hi"] })]
});"#;
        let mut sreq = Request::new(pb::SubmitPatchRequest {
            repo_id: "org/d1".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![
                pb::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: pb::file_delta::Op::Upsert as i32,
                    content: pipeline.as_bytes().to_vec(),
                    mode: 0o100644,
                },
                pb::FileDelta {
                    path: "deploy/app.yaml".into(),
                    op: pb::file_delta::Op::Upsert as i32,
                    content: b"k: v\n".to_vec(),
                    mode: 0o100644,
                },
            ],
            actor: None,
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: true,
        });
        sreq.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let sresp = svc.submit_patch(sreq).await.unwrap().into_inner();
        assert!(!sresp.provenance_cas_hash.is_empty());
        let spol = sresp.policy.unwrap();
        assert_eq!(spol.decision, "HUMAN_REVIEW_REQUIRED");
        assert!(
            spol.blast_radius_contributors
                .iter()
                .any(|c| c.contains("deploy/app.yaml")),
            "{:?}",
            spol.blast_radius_contributors
        );
    }
}
