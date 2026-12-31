// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(in crate::engine) enum EngineGateOutcome {
    WaveCancelled,
    Cancelled(String),
    QueueFull { group: String, max_depth: usize },
}

pub(in crate::engine) struct EngineConcurrencyGate {
    pub(in crate::engine) step_queue: Arc<crate::engine::queue::StepConcurrencyQueue>,
    pub(in crate::engine) run_id: String,
    pub(in crate::engine) repo_id: String,
    pub(in crate::engine) pr_key: String,
    pub(in crate::engine) step_id: String,
    pub(in crate::engine) group: String,
    pub(in crate::engine) pipeline_limit: Option<u32>,
    pub(in crate::engine) cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    pub(in crate::engine) wave_fail_rx: Option<tokio::sync::watch::Receiver<bool>>,
    pub(in crate::engine) tx: broadcast::Sender<pb::RunEvent>,
    pub(in crate::engine) observer: Option<mpsc::Sender<pb::RunEvent>>,
    pub(in crate::engine) metrics: Arc<crate::metrics::MetricsRegistry>,
    pub(in crate::engine) concurrency_wait_ms: Arc<std::sync::atomic::AtomicU64>,
    pub(in crate::engine) outcome: Arc<std::sync::Mutex<Option<EngineGateOutcome>>>,
}

impl EngineConcurrencyGate {
    fn set_outcome(&self, outcome: EngineGateOutcome) {
        *self.outcome.lock().unwrap_or_else(|p| p.into_inner()) = Some(outcome);
    }

    pub(in crate::engine) fn take_outcome(&self) -> Option<EngineGateOutcome> {
        self.outcome
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    }
}

#[async_trait::async_trait]
impl sumex_runner::StepConcurrencyGate for EngineConcurrencyGate {
    fn try_acquire(
        &self,
    ) -> std::result::Result<Option<sumex_runner::ConcurrencyPermitGuard>, sumex_runner::RunnerError>
    {
        if self.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            let reason = format!(
                "run cancelled before acquiring concurrency group '{}'",
                self.group
            );
            self.set_outcome(EngineGateOutcome::Cancelled(reason.clone()));
            return Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(reason));
        }
        if self.wave_fail_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            self.set_outcome(EngineGateOutcome::WaveCancelled);
            return Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(
                format!("step '{}' cancelled on wave failure", self.step_id),
            ));
        }
        Ok(self
            .step_queue
            .try_acquire(&self.group, self.pipeline_limit)
            .map(|p| Box::new(p) as sumex_runner::ConcurrencyPermitGuard))
    }

    async fn acquire(
        &self,
    ) -> std::result::Result<sumex_runner::ConcurrencyPermitGuard, sumex_runner::RunnerError> {
        if self.wave_fail_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            self.set_outcome(EngineGateOutcome::WaveCancelled);
            return Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(
                format!("step '{}' cancelled on wave failure", self.step_id),
            ));
        }
        let tx_q = self.tx.clone();
        let obs_q = self.observer.clone();
        let run_id_q = self.run_id.clone();
        let mut wave_fail_q = self.wave_fail_rx.clone();
        let on_queued = |info: crate::engine::StepQueuedInfo| {
            emit_run_event(
                &tx_q,
                obs_q.as_ref(),
                pb::RunEvent {
                    run_id: run_id_q.clone(),
                    timestamp_unix_ms: unix_now_ms(),
                    payload: Some(pb::run_event::Payload::StepQueued(pb::StepQueuedEvent {
                        step_id: info.step_id,
                        concurrency_group: info.group,
                        queue_position: info.queue_position,
                        reason: info.reason,
                    })),
                },
            );
        };
        let acquire_fut = self.step_queue.acquire(
            StepQueueRequest {
                run_id: self.run_id.clone(),
                repo_id: self.repo_id.clone(),
                pr_key: self.pr_key.clone(),
                step_id: self.step_id.clone(),
                group: self.group.clone(),
                pipeline_limit: self.pipeline_limit,
                queue_timeout: None,
            },
            self.cancel_rx.clone(),
            &on_queued,
        );
        let res = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut wave_fail_q) => {
                self.set_outcome(EngineGateOutcome::WaveCancelled);
                return Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(
                    format!("step '{}' cancelled on wave failure", self.step_id),
                ));
            }
            res = acquire_fut => res,
        };
        match res {
            Ok(permit) => {
                let waited = permit.waited_ms();
                self.metrics.record_queue_wait_ms(waited);
                self.concurrency_wait_ms
                    .fetch_add(waited, std::sync::atomic::Ordering::SeqCst);
                Ok(Box::new(permit) as sumex_runner::ConcurrencyPermitGuard)
            }
            Err(err) => {
                let msg = err.to_string();
                if let Some(cancel) = err.downcast_ref::<RunCancelledError>() {
                    self.set_outcome(EngineGateOutcome::Cancelled(cancel.reason.clone()));
                } else if let Some(full) = err.downcast_ref::<QueueFullError>() {
                    self.set_outcome(EngineGateOutcome::QueueFull {
                        group: full.group.clone(),
                        max_depth: full.max_depth,
                    });
                }
                Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(msg))
            }
        }
    }
}

pub(in crate::engine) struct RunLeaseScopeGuard {
    pub(in crate::engine) pool_b: Option<Arc<crate::cluster::K8sSandboxPoolRunner>>,
    pub(in crate::engine) run_id: String,
    pub(in crate::engine) armed: bool,
}

impl RunLeaseScopeGuard {
    pub(in crate::engine) fn new(
        pool_b: Option<Arc<crate::cluster::K8sSandboxPoolRunner>>,
        run_id: &str,
    ) -> Self {
        let armed = pool_b.is_some();
        Self {
            pool_b,
            run_id: run_id.to_string(),
            armed,
        }
    }

    pub(in crate::engine) async fn release(mut self) {
        if !self.armed {
            return;
        }
        if let Some(pool_b) = self.pool_b.as_ref() {
            pool_b.release_run_lease(&self.run_id).await;
        }
        self.armed = false;
        self.pool_b = None;
    }
}

impl Drop for RunLeaseScopeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        if let Some(pool_b) = self.pool_b.take() {
            pool_b.spawn_release_run_lease(std::mem::take(&mut self.run_id));
        }
    }
}
