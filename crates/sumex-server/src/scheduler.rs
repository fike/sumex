// SPDX-License-Identifier: Apache-2.0

use crate::engine::{PatchSubmission, SumexEngine};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
pub use sumex_core::CronSchedule;
use sumex_core::Stage;
use sumex_core::cas::{unix_now_ms, unix_now_secs};
use sumex_policy::AuditActor;
use tokio::sync::{Mutex, Notify, RwLock};
use tokio::time::MissedTickBehavior;
use tracing::{info, warn};

const MAX_RECENT_RUNS: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledRunRecord {
    pub repo_id: String,
    pub pipeline_name: String,
    pub run_id: String,
    pub state: String,
    pub triggered_at_unix_ms: u64,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SchedulerTelemetry {
    pub total_ticks: u64,
    pub triggered_runs: u64,
    pub last_tick_unix_ms: u64,
    pub recent_runs: Vec<ScheduledRunRecord>,
}

#[derive(Debug, Clone)]
struct ScheduledTarget {
    key: String,
    repo_id: String,
    repo_path: PathBuf,
    base_commit: String,
    pipeline_ts: String,
    mirror_lock: Option<Arc<tokio::sync::Mutex<()>>>,
}

const MAX_CRON_LOOKBACK_MINS: u64 = 1440;
const IDLE_TICK_PERSIST_INTERVAL_SECS: u64 = 60;

fn should_persist_tick_watermark(
    launched: usize,
    pruned: bool,
    last_persisted_secs: Option<u64>,
    now_unix_secs: u64,
) -> bool {
    launched > 0
        || pruned
        || last_persisted_secs
            .is_none_or(|p| now_unix_secs.saturating_sub(p) >= IDLE_TICK_PERSIST_INTERVAL_SECS)
}

fn is_transient_scheduler_abort(err: &anyhow::Error) -> bool {
    crate::engine::is_overloaded_error(err) || crate::engine::is_run_cancelled_error(err)
}

struct InFlightGuard {
    key: Option<String>,
    in_flight: Arc<Mutex<HashSet<String>>>,
    idle_notify: Arc<Notify>,
}

impl InFlightGuard {
    fn new(key: String, in_flight: Arc<Mutex<HashSet<String>>>, idle_notify: Arc<Notify>) -> Self {
        Self {
            key: Some(key),
            in_flight,
            idle_notify,
        }
    }

    async fn release(mut self) {
        if let Some(key) = self.key.take() {
            self.in_flight.lock().await.remove(&key);
            self.idle_notify.notify_waiters();
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        if let Ok(mut guard) = self.in_flight.try_lock() {
            guard.remove(&key);
            self.idle_notify.notify_waiters();
        } else {
            let in_flight = Arc::clone(&self.in_flight);
            let idle_notify = Arc::clone(&self.idle_notify);
            tokio::spawn(async move {
                in_flight.lock().await.remove(&key);
                idle_notify.notify_waiters();
            });
        }
    }
}

pub(crate) type SharedMirrorLocks =
    Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SchedulerPersistedState {
    #[serde(default)]
    last_tick_unix_secs: Option<u64>,
    #[serde(default)]
    last_cron_minute: HashMap<String, u64>,
    #[serde(default)]
    last_interval_secs: HashMap<String, u64>,
}

fn decode_mirror_repo_id(dir_name: &str) -> Option<String> {
    let stem = dir_name.strip_suffix(".git")?;
    let (owner, repo) = stem.split_once("__")?;
    let slug = format!("{owner}/{repo}");
    sumex_core::patch::is_safe_repo_slug(&slug).then_some(slug)
}

fn get_or_create_mirror_lock(
    locks: &SharedMirrorLocks,
    repo_id: &str,
) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(repo_id.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn resolve_state_parent(path: &Path) -> Option<&Path> {
    path.parent().filter(|p| !p.as_os_str().is_empty())
}

fn compute_interval_completed_secs(
    now_unix_secs: u64,
    wall_start_secs: u64,
    wall_now_secs: u64,
    elapsed_secs: u64,
) -> u64 {
    if now_unix_secs.abs_diff(wall_start_secs) <= 60 {
        wall_now_secs
    } else {
        now_unix_secs.saturating_add(elapsed_secs)
    }
}

fn push_recent_run(recent_runs: &mut Vec<ScheduledRunRecord>, rec: ScheduledRunRecord) {
    recent_runs.push(rec);
    while recent_runs.len() > MAX_RECENT_RUNS {
        recent_runs.remove(0);
    }
}

pub(crate) fn schedule_state_key(target_key: &str, group_id: &str) -> String {
    if group_id == "default" {
        target_key.to_string()
    } else {
        format!("{target_key}::{group_id}")
    }
}

pub(crate) fn is_schedule_key_active(
    state_key: &str,
    active_state_keys: &HashSet<String>,
    unparsed_target_keys: &HashSet<String>,
    in_flight: &HashSet<String>,
) -> bool {
    if in_flight.contains(state_key) || active_state_keys.contains(state_key) {
        return true;
    }
    let base_key = state_key.split_once("::").map_or(state_key, |(k, _)| k);
    unparsed_target_keys.contains(base_key)
}

async fn persist_scheduler_state(
    path: PathBuf,
    persist_lock: Arc<Mutex<()>>,
    last_tick_unix_secs: Arc<Mutex<Option<u64>>>,
    last_cron_minute: Arc<Mutex<HashMap<String, u64>>>,
    last_interval_secs: Arc<Mutex<HashMap<String, u64>>>,
) {
    let _guard = persist_lock.lock().await;
    let snapshot = SchedulerPersistedState {
        last_tick_unix_secs: *last_tick_unix_secs.lock().await,
        last_cron_minute: last_cron_minute.lock().await.clone(),
        last_interval_secs: last_interval_secs.lock().await.clone(),
    };
    let json = match serde_json::to_vec_pretty(&snapshot) {
        Ok(bytes) => bytes,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed serializing scheduler state");
            return;
        }
    };
    let write_res = tokio::task::spawn_blocking(move || -> Result<()> {
        use std::io::Write as _;
        let parent = resolve_state_parent(&path);
        if let Some(dir) = parent {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_file_name(format!(
            "{}.{}.tmp",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
            ulid::Ulid::generate()
        ));
        let mut file = std::fs::File::create(&tmp)?;
        if let Err(err) = file.write_all(&json).and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        drop(file);
        if let Err(err) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        #[cfg(unix)]
        if let Some(dir) = parent
            && let Ok(df) = std::fs::File::open(dir)
        {
            let _ = df.sync_all();
        }
        Ok(())
    })
    .await;
    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            warn!(error = %err, "failed atomically persisting scheduler state");
        }
        Err(err) => {
            warn!(error = %err, "scheduler state persist task panicked or cancelled");
        }
    }
}

/// Background scheduler executing `.sumex/pipeline.ts` pipelines with `schedule` blocks.
pub struct PipelineScheduler {
    engine: Arc<SumexEngine>,
    repo_root: Option<PathBuf>,
    mirrors_dir: Option<PathBuf>,
    mirror_locks: Option<SharedMirrorLocks>,
    state_path: Option<PathBuf>,
    state_persist_lock: Arc<Mutex<()>>,
    last_tick_unix_secs: Arc<Mutex<Option<u64>>>,
    last_persisted_tick_secs: Arc<Mutex<Option<u64>>>,
    last_cron_minute: Arc<Mutex<HashMap<String, u64>>>,
    last_interval_secs: Arc<Mutex<HashMap<String, u64>>>,
    in_flight: Arc<Mutex<HashSet<String>>>,
    idle_notify: Arc<Notify>,
    pub telemetry: Arc<RwLock<SchedulerTelemetry>>,
}

impl PipelineScheduler {
    pub fn new(
        engine: Arc<SumexEngine>,
        repo_root: Option<PathBuf>,
        mirrors_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            engine,
            repo_root,
            mirrors_dir,
            mirror_locks: None,
            state_path: None,
            state_persist_lock: Arc::new(Mutex::new(())),
            last_tick_unix_secs: Arc::new(Mutex::new(None)),
            last_persisted_tick_secs: Arc::new(Mutex::new(None)),
            last_cron_minute: Arc::new(Mutex::new(HashMap::new())),
            last_interval_secs: Arc::new(Mutex::new(HashMap::new())),
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            idle_notify: Arc::new(Notify::new()),
            telemetry: Arc::new(RwLock::new(SchedulerTelemetry::default())),
        }
    }

    /// Shares per-repository mirror locks with `GitHubPoller` so mirror reads never race with fetches.
    pub fn with_mirror_locks(mut self, mirror_locks: SharedMirrorLocks) -> Self {
        self.mirror_locks = Some(mirror_locks);
        self
    }

    /// Configures atomic persistence of scheduler watermarks (`last_tick_unix_secs`, cron, interval).
    pub fn with_state_path(mut self, path: PathBuf) -> Self {
        let _ = crate::http_util::sweep_stale_state_tmp_files(
            &path,
            crate::http_util::DEFAULT_STALE_STATE_TMP_AGE,
        );
        if path.exists() {
            match std::fs::read(&path) {
                Ok(bytes) => match serde_json::from_slice::<SchedulerPersistedState>(&bytes) {
                    Ok(state) => {
                        self.last_tick_unix_secs = Arc::new(Mutex::new(state.last_tick_unix_secs));
                        self.last_persisted_tick_secs =
                            Arc::new(Mutex::new(state.last_tick_unix_secs));
                        self.last_cron_minute = Arc::new(Mutex::new(state.last_cron_minute));
                        self.last_interval_secs = Arc::new(Mutex::new(state.last_interval_secs));
                    }
                    Err(err) => {
                        let quarantined = path.with_file_name(format!(
                            "{}.corrupt.{}",
                            path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
                            unix_now_ms()
                        ));
                        warn!(
                            path = %path.display(),
                            backup = %quarantined.display(),
                            error = %err,
                            "corrupt scheduler state JSON; quarantining and starting fresh"
                        );
                        let _ = std::fs::rename(&path, &quarantined);
                    }
                },
                Err(err) => {
                    warn!(
                        path = %path.display(),
                        error = %err,
                        "failed reading scheduler state; starting fresh"
                    );
                }
            }
        }
        self.state_path = Some(path);
        self
    }

    async fn persist_state_if_configured(&self) {
        if let Some(ref path) = self.state_path {
            persist_scheduler_state(
                path.clone(),
                Arc::clone(&self.state_persist_lock),
                Arc::clone(&self.last_tick_unix_secs),
                Arc::clone(&self.last_cron_minute),
                Arc::clone(&self.last_interval_secs),
            )
            .await;
        }
    }

    /// Waits until all currently spawned scheduled runs finish.
    pub async fn wait_for_idle(&self) {
        loop {
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.in_flight.lock().await.is_empty() {
                return;
            }
            notified.await;
        }
    }

    /// Spawns the background scheduler loop (no-op when `tick_secs == 0`).
    pub fn spawn(self: Arc<Self>, tick_secs: u64) {
        let shutdown_rx = self.engine.shutdown_rx();
        let _ = self.spawn_with_shutdown(tick_secs, shutdown_rx);
    }

    /// Spawns a shutdown-aware background scheduler loop (no-op when `tick_secs == 0`).
    pub fn spawn_with_shutdown(
        self: Arc<Self>,
        tick_secs: u64,
        mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if tick_secs == 0 {
            return None;
        }
        Some(tokio::spawn(async move {
            info!(tick_secs, "starting Sumex pipeline cron scheduler");
            let mut ticker = tokio::time::interval(Duration::from_secs(tick_secs));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            tokio::select! {
                _ = ticker.tick() => {}
                () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => return,
            }
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let now_secs = unix_now_ms() / 1000;
                        if let Err(e) = self.tick_at(now_secs).await {
                            let redacted_err = self.engine.redact_str(&format!("{e:#}"));
                            warn!(error = %redacted_err, "pipeline scheduler tick failed");
                        }
                    }
                    () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => break,
                }
            }
            if tokio::time::timeout(Duration::from_secs(12), self.wait_for_idle())
                .await
                .is_err()
            {
                warn!("timed out waiting for in-flight scheduled pipeline runs during shutdown");
            }
        }))
    }

    /// Evaluates all discovered pipelines over `(last_tick, now_unix_secs]` and spawns due runs asynchronously.
    pub async fn tick_at(&self, now_unix_secs: u64) -> Result<usize> {
        {
            let mut t = self.telemetry.write().await;
            t.total_ticks += 1;
            t.last_tick_unix_ms = now_unix_secs * 1000;
        }

        let prev_tick_secs = *self.last_tick_unix_secs.lock().await;

        let now_min = now_unix_secs / 60;
        let start_min = match prev_tick_secs {
            Some(prev) if now_unix_secs >= prev => {
                (prev / 60).max(now_min.saturating_sub(MAX_CRON_LOOKBACK_MINS))
            }
            _ => now_min,
        };

        let repo_root = self.repo_root.clone();
        let mirrors_dir = self.mirrors_dir.clone();
        let targets = if let Some(ref mirror_locks) = self.mirror_locks {
            let mut targets = tokio::task::spawn_blocking(move || {
                discover_targets_blocking(repo_root.as_deref(), None)
            })
            .await
            .context("discover_targets task failed")?;
            let mut seen_paths: HashSet<PathBuf> = targets
                .iter()
                .map(|t| {
                    std::fs::canonicalize(&t.repo_path).unwrap_or_else(|_| t.repo_path.clone())
                })
                .collect();
            if let Some(mirrors) = mirrors_dir {
                let candidates = tokio::task::spawn_blocking(move || sorted_dir_paths(&mirrors))
                    .await
                    .context("list mirror directories task failed")?;
                for path in candidates {
                    if !path.is_dir() {
                        continue;
                    }
                    let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if !dir_name.ends_with(".git") {
                        continue;
                    }
                    let decoded_slug = decode_mirror_repo_id(dir_name);
                    let lock = decoded_slug
                        .as_deref()
                        .map(|slug| get_or_create_mirror_lock(mirror_locks, slug));
                    let _mirror_guard = match lock.as_ref() {
                        Some(m) => Some(m.lock().await),
                        None => None,
                    };
                    let path_clone = path.clone();
                    let found = tokio::task::spawn_blocking(move || {
                        let head_sha = git_rev_parse_head_opt(&path_clone)?;
                        let ts = git_show_pipeline_at(&path_clone, &head_sha)?;
                        let (canon, key) = canonical_target_key(&path_clone);
                        Some((canon, key, head_sha, ts))
                    })
                    .await
                    .context("inspect mirror pipeline task failed")?;
                    if let Some((canon, key, base_commit, pipeline_ts)) = found
                        && seen_paths.insert(canon)
                    {
                        targets.push(ScheduledTarget {
                            key,
                            repo_id: decoded_slug
                                .unwrap_or_else(|| path.to_string_lossy().to_string()),
                            repo_path: path,
                            base_commit,
                            pipeline_ts,
                            mirror_lock: lock.clone(),
                        });
                    }
                }
            }
            targets
        } else {
            tokio::task::spawn_blocking(move || {
                discover_targets_blocking(repo_root.as_deref(), mirrors_dir.as_deref())
            })
            .await
            .context("discover_targets task failed")?
        };

        // First pass: evaluate pipelines so retired group_id watermarks can be pruned safely
        // while preserving keys belonging to targets with transient parse errors.
        let mut active_state_keys: HashSet<String> = HashSet::new();
        let mut unparsed_target_keys: HashSet<String> = HashSet::new();
        let mut evaluated_targets = Vec::with_capacity(targets.len());
        for target in targets {
            let dag = match self
                .engine
                .evaluate_pipeline_ts_offloaded(target.pipeline_ts.clone())
                .await
            {
                Ok(d) => d,
                Err(e) => {
                    let redacted_err = self.engine.redact_str(&format!("{e:#}"));
                    warn!(repo = %target.repo_id, error = %redacted_err, "skipping scheduled check due to invalid pipeline.ts");
                    unparsed_target_keys.insert(target.key);
                    continue;
                }
            };
            let groups = dag.resolved_schedule_groups();
            for group in &groups {
                active_state_keys.insert(schedule_state_key(&target.key, &group.group_id));
            }
            if !groups.is_empty() {
                evaluated_targets.push((target, dag, groups));
            }
        }

        let pruned_any = {
            let in_flight_snapshot = self.in_flight.lock().await.clone();
            let mut cron_map = self.last_cron_minute.lock().await;
            let cron_before = cron_map.len();
            cron_map.retain(|k, _| {
                is_schedule_key_active(
                    k,
                    &active_state_keys,
                    &unparsed_target_keys,
                    &in_flight_snapshot,
                )
            });
            let cron_after = cron_map.len();
            drop(cron_map);
            let mut iv_map = self.last_interval_secs.lock().await;
            let iv_before = iv_map.len();
            iv_map.retain(|k, _| {
                is_schedule_key_active(
                    k,
                    &active_state_keys,
                    &unparsed_target_keys,
                    &in_flight_snapshot,
                )
            });
            let iv_after = iv_map.len();
            cron_before != cron_after || iv_before != iv_after
        };

        let mut launched = 0usize;

        for (target, dag, groups) in evaluated_targets {
            for group in groups {
                let state_key = schedule_state_key(&target.key, &group.group_id);
                if self.in_flight.lock().await.contains(&state_key) {
                    continue;
                }

                let sched = &group.schedule;
                let mut is_interval_run = false;
                let mut matched_cron_min: Option<u64> = None;

                let due = if let Some(cron_expr) = &sched.cron {
                    match CronSchedule::parse(cron_expr) {
                        Ok(cron) => {
                            let seen = self.last_cron_minute.lock().await;
                            let last_seen = seen.get(&state_key).copied();
                            for m in (start_min..=now_min).rev() {
                                if last_seen.is_some_and(|s| m <= s) {
                                    break;
                                }
                                if cron.matches_unix_secs(m * 60) {
                                    matched_cron_min = Some(m);
                                    break;
                                }
                            }
                            matched_cron_min.is_some()
                        }
                        Err(e) => {
                            let redacted_err = self.engine.redact_str(&format!("{e:#}"));
                            warn!(repo = %target.repo_id, cron = %cron_expr, error = %redacted_err, "invalid cron schedule in pipeline.ts");
                            false
                        }
                    }
                } else if let Some(interval) = sched.interval_secs {
                    let seen = self.last_interval_secs.lock().await;
                    let is_due = seen
                        .get(&state_key)
                        .map(|prev| now_unix_secs.saturating_sub(*prev) >= interval)
                        .unwrap_or(true);
                    if is_due {
                        is_interval_run = true;
                    }
                    is_due
                } else {
                    false
                };

                if !due {
                    continue;
                }

                let target_steps = match dag.plan_for_schedule_group(&group) {
                    Ok(waves) => waves.into_iter().flatten().collect::<Vec<String>>(),
                    Err(e) => {
                        let redacted_err = self.engine.redact_str(&format!("{e:#}"));
                        warn!(repo = %target.repo_id, schedule_group = %group.group_id, error = %redacted_err, "failed planning scheduled step subset");
                        continue;
                    }
                };
                let stages = if group.step_ids.is_empty() {
                    vec![Stage::PrePr]
                } else {
                    vec![Stage::Scheduled]
                };

                {
                    let mut inflight = self.in_flight.lock().await;
                    if !inflight.insert(state_key.clone()) {
                        continue;
                    }
                }
                let prev_cron_min = if let Some(m) = matched_cron_min {
                    let prev = self
                        .last_cron_minute
                        .lock()
                        .await
                        .insert(state_key.clone(), m);
                    self.persist_state_if_configured().await;
                    prev
                } else {
                    None
                };

                info!(
                    repo = %target.repo_id,
                    pipeline = %dag.name,
                    schedule_group = %group.group_id,
                    ?stages,
                    step_count = target_steps.len(),
                    "triggering scheduled pipeline run"
                );

                launched += 1;

                let engine = Arc::clone(&self.engine);
                let telemetry = Arc::clone(&self.telemetry);
                let state_path = self.state_path.clone();
                let state_persist_lock = Arc::clone(&self.state_persist_lock);
                let last_tick_unix_secs = Arc::clone(&self.last_tick_unix_secs);
                let last_cron_minute = Arc::clone(&self.last_cron_minute);
                let last_interval_secs = Arc::clone(&self.last_interval_secs);
                let in_flight = Arc::clone(&self.in_flight);
                let idle_notify = Arc::clone(&self.idle_notify);
                let pipeline_name = dag.name.clone();
                let repo_id = target.repo_id.clone();
                let base_commit = target.base_commit.clone();
                let repo_path = target.repo_path.clone();
                let target_mirror_lock = target.mirror_lock.clone();

                tokio::spawn(async move {
                    let guard = InFlightGuard::new(
                        state_key.clone(),
                        Arc::clone(&in_flight),
                        Arc::clone(&idle_notify),
                    );
                    let wall_start_secs = unix_now_secs();
                    let exec_start = Instant::now();

                    let exec_res = engine
                        .execute_patch_with_options(
                            PatchSubmission {
                                repo_id: repo_id.clone(),
                                base_commit,
                                unified_diff: String::new(),
                                extra_files: vec![],
                                actor: AuditActor {
                                    kind: "SYSTEM".into(),
                                    identity: "sumex-scheduler".into(),
                                    model_name: None,
                                    model_version: None,
                                    session_id: Some(format!("cron-{state_key}-{now_unix_secs}")),
                                    origin_ref: Some("schedule".into()),
                                },
                                target_steps,
                                stages,
                                speculative_queue: false,
                                preapplied_diff: false,
                            },
                            build_scheduled_exec_options(repo_path, target_mirror_lock),
                            None,
                        )
                        .await;

                    let wall_now_secs = unix_now_secs();
                    let elapsed_secs = exec_start.elapsed().as_secs();
                    let completed_secs = compute_interval_completed_secs(
                        now_unix_secs,
                        wall_start_secs,
                        wall_now_secs,
                        elapsed_secs,
                    );
                    let transient_abort =
                        exec_res.as_ref().is_err_and(is_transient_scheduler_abort);
                    if transient_abort {
                        if let Some(m) = matched_cron_min {
                            let mut cron_map = last_cron_minute.lock().await;
                            if cron_map.get(&state_key).copied() == Some(m) {
                                match prev_cron_min {
                                    Some(prev) => {
                                        cron_map.insert(state_key.clone(), prev);
                                    }
                                    None => {
                                        cron_map.remove(&state_key);
                                    }
                                }
                                let retry_secs = m.saturating_mul(60);
                                let mut tick_guard = last_tick_unix_secs.lock().await;
                                *tick_guard = Some(match *tick_guard {
                                    Some(cur) => cur.min(retry_secs),
                                    None => retry_secs,
                                });
                            }
                            drop(cron_map);
                            if let Some(path) = state_path {
                                persist_scheduler_state(
                                    path,
                                    state_persist_lock,
                                    last_tick_unix_secs,
                                    last_cron_minute,
                                    last_interval_secs,
                                )
                                .await;
                            }
                        }
                    } else if is_interval_run {
                        last_interval_secs
                            .lock()
                            .await
                            .insert(state_key.clone(), completed_secs);
                        if let Some(path) = state_path {
                            persist_scheduler_state(
                                path,
                                state_persist_lock,
                                last_tick_unix_secs,
                                last_cron_minute,
                                last_interval_secs,
                            )
                            .await;
                        }
                    }

                    match exec_res {
                        Ok(res) => {
                            let mut t = telemetry.write().await;
                            t.triggered_runs += 1;
                            push_recent_run(
                                &mut t.recent_runs,
                                ScheduledRunRecord {
                                    repo_id,
                                    pipeline_name,
                                    run_id: res.run_id,
                                    state: res.state,
                                    triggered_at_unix_ms: now_unix_secs * 1000,
                                    latency_ms: res.patch_to_feedback_ms,
                                },
                            );
                        }
                        Err(e) => {
                            let redacted_err = engine.redact_str(&format!("{e:#}"));
                            warn!(repo = %repo_id, schedule_group = %group.group_id, error = %redacted_err, "scheduled run execution failed");
                        }
                    }

                    guard.release().await;
                });
            }
        }

        {
            let mut guard = self.last_tick_unix_secs.lock().await;
            *guard = Some(match *guard {
                Some(p) => p.max(now_unix_secs),
                None => now_unix_secs,
            });
        }
        let last_persisted = *self.last_persisted_tick_secs.lock().await;
        if should_persist_tick_watermark(launched, pruned_any, last_persisted, now_unix_secs) {
            self.persist_state_if_configured().await;
            *self.last_persisted_tick_secs.lock().await = Some(now_unix_secs);
        }

        Ok(launched)
    }
}

fn build_scheduled_exec_options(
    repo_path: PathBuf,
    mirror_lock: Option<Arc<tokio::sync::Mutex<()>>>,
) -> crate::engine::TrustedExecutionOptions {
    crate::engine::TrustedExecutionOptions {
        trusted_base_repo: Some(repo_path),
        materialize_lock: mirror_lock,
        ..Default::default()
    }
}

fn sorted_dir_paths(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    paths
}

fn canonical_target_key(path: &Path) -> (PathBuf, String) {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let key = canon.to_string_lossy().to_string();
    (canon, key)
}

fn discover_targets_blocking(
    repo_root: Option<&Path>,
    mirrors_dir: Option<&Path>,
) -> Vec<ScheduledTarget> {
    let mut targets = Vec::new();
    let mut seen_paths = HashSet::new();

    if let Some(root) = repo_root {
        if let Ok(ts) = crate::engine::read_confined_pipeline_ts(root) {
            let (canon, key) = canonical_target_key(root);
            if seen_paths.insert(canon) {
                targets.push(ScheduledTarget {
                    key,
                    repo_id: root.to_string_lossy().to_string(),
                    repo_path: root.to_path_buf(),
                    base_commit: git_rev_parse_head(root),
                    pipeline_ts: ts,
                    mirror_lock: None,
                });
            }
        } else {
            for path in sorted_dir_paths(root) {
                if !path.is_dir() {
                    continue;
                }
                if let Ok(ts) = crate::engine::read_confined_pipeline_ts(&path) {
                    let (canon, key) = canonical_target_key(&path);
                    if seen_paths.insert(canon) {
                        targets.push(ScheduledTarget {
                            key,
                            repo_id: path.to_string_lossy().to_string(),
                            repo_path: path.clone(),
                            base_commit: git_rev_parse_head(&path),
                            pipeline_ts: ts,
                            mirror_lock: None,
                        });
                    }
                }
            }
        }
    }

    if let Some(mirrors) = mirrors_dir {
        for path in sorted_dir_paths(mirrors) {
            if !path.is_dir() {
                continue;
            }
            let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !dir_name.ends_with(".git") {
                continue;
            }
            let (canon, key) = canonical_target_key(&path);
            if seen_paths.contains(&canon) {
                continue;
            }
            if let Some(head_sha) = git_rev_parse_head_opt(&path)
                && let Some(ts) = git_show_pipeline_at(&path, &head_sha)
            {
                seen_paths.insert(canon);
                targets.push(ScheduledTarget {
                    key,
                    repo_id: decode_mirror_repo_id(dir_name)
                        .unwrap_or_else(|| path.to_string_lossy().to_string()),
                    repo_path: path.clone(),
                    base_commit: head_sha,
                    pipeline_ts: ts,
                    mirror_lock: None,
                });
            }
        }
    }

    targets
}

fn git_command(repo_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_dir);
    sumex_core::patch::scrub_git_env(&mut cmd, std::env::vars_os().map(|(k, _)| k));
    if let Some(safe_dir) = sumex_core::patch::safe_directory_for_path(repo_dir) {
        cmd.arg("-c").arg(format!("safe.directory={safe_dir}"));
    }
    cmd
}

fn git_rev_parse_head_opt(repo_dir: &Path) -> Option<String> {
    sumex_core::patch::run_command_with_timeout(
        git_command(repo_dir).args(["rev-parse", "--verify", "HEAD"]),
        sumex_core::patch::DEFAULT_GIT_LOCAL_TIMEOUT,
        sumex_core::patch::DEFAULT_GIT_MAX_STDOUT_BYTES,
        sumex_core::patch::DEFAULT_GIT_MAX_STDERR_BYTES,
    )
    .ok()
    .filter(|o| o.status.success())
    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    .filter(|s| !s.is_empty() && sumex_core::SafeGitRev::parse(s).is_ok())
}

fn git_rev_parse_head(repo_dir: &Path) -> String {
    git_rev_parse_head_opt(repo_dir).unwrap_or_else(|| "HEAD".to_string())
}

fn parse_regular_pipeline_blob_oid(ls_tree_stdout: &str) -> Option<&str> {
    let mut lines = ls_tree_stdout.lines().filter(|l| !l.trim().is_empty());
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let (meta, path) = line.split_once('\t')?;
    if path != ".sumex/pipeline.ts" {
        return None;
    }
    let mut parts = meta.split_whitespace();
    let mode = parts.next()?;
    let obj_type = parts.next()?;
    let oid = parts.next()?;
    if parts.next().is_some()
        || !matches!(mode, "100644" | "100755")
        || obj_type != "blob"
        || oid.is_empty()
        || !oid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(oid)
}

#[cfg(test)]
fn read_bounded_utf8(reader: impl std::io::Read, max_bytes: usize) -> Option<String> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    reader
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn git_show_pipeline_at(repo_dir: &Path, rev: &str) -> Option<String> {
    if sumex_core::SafeGitRev::parse(rev).is_err() {
        return None;
    }
    let ls_out = sumex_core::patch::run_command_with_timeout(
        git_command(repo_dir).args(["ls-tree", "--", rev, ".sumex/pipeline.ts"]),
        sumex_core::patch::DEFAULT_GIT_LOCAL_TIMEOUT,
        sumex_core::patch::DEFAULT_GIT_MAX_STDOUT_BYTES,
        sumex_core::patch::DEFAULT_GIT_MAX_STDERR_BYTES,
    )
    .ok()?;
    if !ls_out.status.success() {
        return None;
    }
    let ls_text = std::str::from_utf8(&ls_out.stdout).ok()?;
    let oid = parse_regular_pipeline_blob_oid(ls_text)?;

    let size_out = sumex_core::patch::run_command_with_timeout(
        git_command(repo_dir).args(["cat-file", "-s", oid]),
        sumex_core::patch::DEFAULT_GIT_LOCAL_TIMEOUT,
        sumex_core::patch::DEFAULT_GIT_MAX_STDOUT_BYTES,
        sumex_core::patch::DEFAULT_GIT_MAX_STDERR_BYTES,
    )
    .ok()?;
    if !size_out.status.success() {
        return None;
    }
    let size: u64 = std::str::from_utf8(&size_out.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let max_bytes = sumex_dsl::MAX_PIPELINE_TS_BYTES;
    if size > max_bytes as u64 {
        return None;
    }

    let blob_out = sumex_core::patch::run_command_with_timeout(
        git_command(repo_dir).args(["cat-file", "blob", oid]),
        sumex_core::patch::DEFAULT_GIT_LOCAL_TIMEOUT,
        max_bytes as u64,
        sumex_core::patch::DEFAULT_GIT_MAX_STDERR_BYTES,
    )
    .ok()?;
    if !blob_out.status.success() || blob_out.stdout.len() > max_bytes {
        return None;
    }
    String::from_utf8(blob_out.stdout).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    #[test]
    fn cron_schedule_parses_and_matches_utc_timestamps() {
        // 2026-03-15 04:30:00 UTC is Sunday (dow 0)
        // Days from 1970-01-01 to 2026-03-15: 20527 days
        let ts_sun = 20_527 * 86_400 + 4 * 3600 + 30 * 60;

        let c1 = CronSchedule::parse("30 4 15 3 *").unwrap();
        assert!(c1.matches_unix_secs(ts_sun));
        assert!(!c1.matches_unix_secs(ts_sun + 60));

        // Test Sunday as `7` and step syntax
        let c2 = CronSchedule::parse("*/15 4 * 3 7").unwrap();
        assert!(c2.matches_unix_secs(ts_sun));

        // Standard cron OR semantics when both DOM and DOW are restricted:
        // Day 1 (not 15) OR Sunday (matches) -> true!
        let c3 = CronSchedule::parse("30 4 1 * 0").unwrap();
        assert!(c3.matches_unix_secs(ts_sun));

        // Both DOM (1) and DOW (1 = Monday) miss Sunday the 15th -> false
        let c4 = CronSchedule::parse("30 4 1 * 1").unwrap();
        assert!(!c4.matches_unix_secs(ts_sun));

        assert!(CronSchedule::parse("* * *").is_err());
        assert!(CronSchedule::parse("60 * * * *").is_err());
        assert!(CronSchedule::parse("*/0 * * * *").is_err());
        assert!(CronSchedule::parse("5-2 * * * *").is_err());
    }

    #[tokio::test]
    async fn scheduler_discovers_repos_and_deduplicates_cron_and_interval_ticks() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let cron_repo = repos_root.join("nightly");
        let iv_repo = repos_root.join("heartbeat");
        std::fs::create_dir_all(cron_repo.join(".sumex")).unwrap();
        std::fs::create_dir_all(iv_repo.join(".sumex")).unwrap();

        std::fs::write(
            cron_repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "nightly-cron",
  schedule: { cron: "30 4 * * *" },
  steps: [
    step("ci", { command: ["sh", "-c", "echo ci"] }),
    step("audit", { stage: "scheduled", command: ["sh", "-c", "echo audit-nightly"] })
  ]
});"#,
        )
        .unwrap();

        std::fs::write(
            iv_repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "interval-smoke",
  schedule: { interval_secs: 600 },
  steps: [step("ping", { command: ["sh", "-c", "echo ping"] })]
});"#,
        )
        .unwrap();

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            Some(repos_root.clone()),
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        let scheduler = PipelineScheduler::new(engine, Some(repos_root), None);
        // 04:30:10 UTC: both cron (30 4 * * *) and initial interval trigger once
        let ts = 20_527 * 86_400 + 4 * 3600 + 30 * 60 + 10;
        assert_eq!(scheduler.tick_at(ts).await.unwrap(), 2);
        scheduler.wait_for_idle().await;

        // Same UTC minute (+25s): cron must not re-fire, interval (600s) not yet due
        assert_eq!(scheduler.tick_at(ts + 25).await.unwrap(), 0);

        // +650s: interval triggers again, cron does not (hour 04:41)
        assert_eq!(scheduler.tick_at(ts + 650).await.unwrap(), 1);
        scheduler.wait_for_idle().await;

        let telemetry = scheduler.telemetry.read().await.clone();
        assert_eq!(telemetry.total_ticks, 3);
        assert_eq!(telemetry.triggered_runs, 3);
        assert_eq!(telemetry.recent_runs.len(), 3);
        assert!(telemetry.recent_runs.iter().all(|r| r.state == "PASSED"));
    }

    #[test]
    fn issue_119_red_cron_dow_step_and_wildcard_or_semantics() {
        // 2026-03-15 00:00:00 UTC is Sunday (dow = 0), 2026-03-16 is Monday (dow = 1),
        // 2026-03-17 is Tuesday (dow = 2), 2026-03-18 is Wednesday (dow = 3),
        // 2026-03-20 is Friday (dow = 5).
        let sun = 20_527 * 86_400;
        let mon = sun + 86_400;
        let tue = mon + 86_400;
        let wed = tue + 86_400;
        let fri = wed + 2 * 86_400;

        // `1/2` in day_of_week must match Mon(1), Wed(3), Fri(5) and MUST NOT wrap 7 -> 0 to match Sun(0)!
        let dow_1_2 = CronSchedule::parse("0 0 * * 1/2").unwrap();
        assert!(
            !dow_1_2.matches_unix_secs(sun),
            "1/2 must not enable Sunday"
        );
        assert!(dow_1_2.matches_unix_secs(mon));
        assert!(!dow_1_2.matches_unix_secs(tue));
        assert!(dow_1_2.matches_unix_secs(wed));
        assert!(dow_1_2.matches_unix_secs(fri));

        // `7/2` in day_of_week must match Sunday(0) only
        let dow_7_2 = CronSchedule::parse("0 0 * * 7/2").unwrap();
        assert!(dow_7_2.matches_unix_secs(sun));
        assert!(!dow_7_2.matches_unix_secs(mon));
        assert!(!dow_7_2.matches_unix_secs(tue));

        // `0 0 */1 * 1` must fire ONLY on Mondays, NOT daily!
        let dom_star1_mon = CronSchedule::parse("0 0 */1 * 1").unwrap();
        assert!(dom_star1_mon.matches_unix_secs(mon));
        assert!(
            !dom_star1_mon.matches_unix_secs(sun),
            "0 0 */1 * 1 must not match Sunday"
        );
        assert!(
            !dom_star1_mon.matches_unix_secs(tue),
            "0 0 */1 * 1 must not match Tuesday"
        );
    }

    #[tokio::test]
    async fn issue_119_red_scheduler_async_window_cooldown_and_mirror_collision() {
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let mirrors_dir = dir.path().join("mirrors");

        // 1. Two bare/non-checkout mirrors sharing basename `api` + a local `repos/api` checkout:
        //    NONE of them may collide or be skipped!
        let local_api = repos_root.join("api");
        std::fs::create_dir_all(local_api.join(".sumex")).unwrap();
        std::fs::write(
            local_api.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "local-api",
  schedule: { cron: "30 4 * * *" },
  steps: [step("slow", { cache_policy: "disabled", command: ["sleep", "0.25"] })]
});"#,
        )
        .unwrap();

        let mk_git_mirror = |slug: &str, cron_expr: &str| {
            let src = dir.path().join(format!("src_{slug}"));
            std::fs::create_dir_all(src.join(".sumex")).unwrap();
            std::fs::write(
                src.join(".sumex/pipeline.ts"),
                format!(
                    r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "{slug}",
  schedule: {{ cron: "{cron_expr}" }},
  steps: [step("ok", {{ cache_policy: "disabled", command: ["true"] }})]
}});"#
                ),
            )
            .unwrap();
            let git = |cwd: &Path, args: &[&str]| {
                let o = Command::new("git")
                    .args(args)
                    .current_dir(cwd)
                    .output()
                    .unwrap();
                assert!(o.status.success(), "git {args:?} failed");
            };
            git(&src, &["init"]);
            git(&src, &["config", "user.email", "s@example.com"]);
            git(&src, &["config", "user.name", "Sched"]);
            git(&src, &["add", "."]);
            git(&src, &["commit", "-m", "init"]);

            std::fs::create_dir_all(&mirrors_dir).unwrap();
            let mirror = mirrors_dir.join(format!("{slug}.git"));
            git(
                dir.path(),
                &[
                    "clone",
                    "--quiet",
                    "--no-checkout",
                    src.to_str().unwrap(),
                    mirror.to_str().unwrap(),
                ],
            );
        };

        mk_git_mirror("acme__api", "31 4 * * *");
        mk_git_mirror("other__api", "32 4 * * *");

        let iv_repo = repos_root.join("cooldown");
        let iv_barrier = dir.path().join("iv-cooldown-release");
        let iv_barrier_str = iv_barrier.display().to_string();
        std::fs::create_dir_all(iv_repo.join(".sumex")).unwrap();
        std::fs::write(
            iv_repo.join(".sumex/pipeline.ts"),
            format!(
                r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "iv-cooldown",
  schedule: {{ interval_secs: 60 }},
  steps: [step("slow_iv", {{ cache_policy: "disabled", command: ["sh", "-c", "while [ ! -f '{iv_barrier_str}' ]; do sleep 0.05; done"] }})]
}});"#
            ),
        )
        .unwrap();

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            Some(repos_root.clone()),
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let scheduler = PipelineScheduler::new(engine, Some(repos_root), Some(mirrors_dir));

        // Tick 1 at 04:30:10 UTC: `local-api` (cron 30 4) and `iv-cooldown` launch asynchronously.
        // `tick_at` MUST return immediately while `iv-cooldown` is still blocked on the barrier file.
        let ts_0430 = 20_527 * 86_400 + 4 * 3600 + 30 * 60 + 10;
        let t0 = std::time::Instant::now();
        let launched_1 = scheduler.tick_at(ts_0430).await.unwrap();
        assert_eq!(launched_1, 2);
        assert!(!iv_barrier.exists());
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "tick_at must spawn asynchronously without blocking on barrier, took {:?}",
            t0.elapsed()
        );

        // Tick 2 while `iv-cooldown` is still blocked on the barrier: must NOT duplicate `iv-cooldown`,
        // while jumping to 04:33:10 UTC (skipping 04:31 and 04:32!) discovers & fires BOTH
        // `acme__api` (31 4) AND `other__api` (32 4) via the `(last_tick, now]` window!
        let ts_0433 = ts_0430 + 180;
        let launched_2 = scheduler.tick_at(ts_0433).await.unwrap();
        assert_eq!(
            launched_2, 2,
            "both colliding-short-name mirrors must fire on skipped (last_tick, now] minutes"
        );

        // Release `iv-cooldown` and wait for all 4 background runs to finish.
        std::fs::write(&iv_barrier, "go").unwrap();
        scheduler.wait_for_idle().await;
        assert_eq!(scheduler.telemetry.read().await.triggered_runs, 4);

        // Read the recorded completion timestamp `done_secs` for `iv-cooldown`. With `interval_secs = 60`,
        // ticking at `done_secs + 59` MUST NOT re-fire, while ticking at `done_secs + 60` DOES re-fire!
        let done_secs = {
            let iv_map = scheduler.last_interval_secs.lock().await;
            assert_eq!(iv_map.len(), 1, "expected only iv-cooldown in interval map");
            *iv_map.values().next().unwrap()
        };
        assert_eq!(
            scheduler.tick_at(done_secs + 59).await.unwrap(),
            0,
            "interval cooldown must measure from completion timestamp, not start-of-tick"
        );
        assert_eq!(scheduler.tick_at(done_secs + 60).await.unwrap(), 1);
        scheduler.wait_for_idle().await;
        assert_eq!(scheduler.telemetry.read().await.triggered_runs, 5);
    }

    #[tokio::test]
    async fn issue_167_scheduler_tracks_updated_mirror_head_commit_and_pipeline() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src_repo");
        let mirrors_dir = dir.path().join("mirrors");
        std::fs::create_dir_all(src.join(".sumex")).unwrap();
        std::fs::write(
            src.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mirror-v1",
  schedule: { interval_secs: 60 },
  steps: [step("ok", { cache_policy: "disabled", command: ["true"] })]
});"#,
        )
        .unwrap();

        let git = |cwd: &Path, args: &[&str]| -> String {
            let o = Command::new("git")
                .args(args)
                .current_dir(cwd)
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        git(&src, &["init", "-q", "-b", "main"]);
        git(&src, &["config", "user.email", "s@example.com"]);
        git(&src, &["config", "user.name", "Sched"]);
        git(&src, &["add", "."]);
        git(&src, &["commit", "-q", "-m", "v1"]);
        let sha1 = git(&src, &["rev-parse", "HEAD"]);

        std::fs::create_dir_all(&mirrors_dir).unwrap();
        let mirror = mirrors_dir.join("acme__sched.git");
        git(
            dir.path(),
            &[
                "clone",
                "--quiet",
                "--no-checkout",
                src.to_str().unwrap(),
                mirror.to_str().unwrap(),
            ],
        );

        let targets_1 = discover_targets_blocking(None, Some(&mirrors_dir));
        assert_eq!(targets_1.len(), 1);
        assert_eq!(targets_1[0].base_commit, sha1);
        assert!(targets_1[0].pipeline_ts.contains("mirror-v1"));

        // Second commit updates `.sumex/pipeline.ts` and mirror advances `refs/heads/main` + `HEAD`.
        std::fs::write(
            src.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mirror-v2",
  schedule: { interval_secs: 60 },
  steps: [step("ok", { cache_policy: "disabled", command: ["true"] })]
});"#,
        )
        .unwrap();
        git(&src, &["add", "."]);
        git(&src, &["commit", "-q", "-m", "v2"]);
        let sha2 = git(&src, &["rev-parse", "HEAD"]);

        git(
            &mirror,
            &[
                "fetch",
                "--quiet",
                "--force",
                src.to_str().unwrap(),
                "+refs/heads/main:refs/sumex/branch-main",
            ],
        );
        git(
            &mirror,
            &["update-ref", "--no-deref", "refs/heads/main", &sha2],
        );
        git(&mirror, &["symbolic-ref", "HEAD", "refs/heads/main"]);

        let targets_2 = discover_targets_blocking(None, Some(&mirrors_dir));
        assert_eq!(targets_2.len(), 1);
        assert_eq!(targets_2[0].base_commit, sha2);
        assert!(targets_2[0].pipeline_ts.contains("mirror-v2"));
    }

    #[tokio::test]
    async fn issue_204_scheduler_exits_on_shutdown_and_prunes_deleted_repos() {
        let dir = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(dir.path().join("cas"))
            .await
            .unwrap();
        let audit = sumex_policy::AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(sumex_runner::LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                sumex_policy::SecretVault::new(),
            )
            .with_shutdown(rx),
        );
        let repo_root = dir.path().join("repos");
        std::fs::create_dir_all(&repo_root).unwrap();
        let sched = Arc::new(PipelineScheduler::new(engine, Some(repo_root), None));
        sched
            .last_cron_minute
            .lock()
            .await
            .insert("deleted-repo".into(), 123);
        sched
            .last_interval_secs
            .lock()
            .await
            .insert("deleted-repo".into(), 456);
        sched
            .in_flight
            .lock()
            .await
            .insert("active-inflight".into());
        sched
            .last_interval_secs
            .lock()
            .await
            .insert("active-inflight".into(), 789);

        let _ = sched.tick_at(1_000).await.unwrap();
        assert!(
            !sched
                .last_cron_minute
                .lock()
                .await
                .contains_key("deleted-repo")
        );
        assert!(
            !sched
                .last_interval_secs
                .lock()
                .await
                .contains_key("deleted-repo")
        );
        assert!(
            sched
                .last_interval_secs
                .lock()
                .await
                .contains_key("active-inflight")
        );

        let handle = sched
            .spawn_with_shutdown(3600, Some(tx.subscribe()))
            .unwrap();
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("scheduler must exit promptly on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn wave_b3_wait_for_idle_wakes_without_lost_wakeup() {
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
        let sched = Arc::new(PipelineScheduler::new(engine, None, None));
        sched.in_flight.lock().await.insert("job-1".into());
        let waiter = {
            let sched_c = Arc::clone(&sched);
            tokio::spawn(async move {
                sched_c.wait_for_idle().await;
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        sched.in_flight.lock().await.remove("job-1");
        sched.idle_notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("wait_for_idle must wake cleanly")
            .unwrap();
    }

    #[test]
    fn s1_scheduler_confines_worktree_and_git_pipeline_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside.ts");
        std::fs::write(&outside, "secret").unwrap();

        // 1. Symlinked worktree .sumex/pipeline.ts is rejected.
        let sym_repo = tmp.path().join("sym-repo");
        std::fs::create_dir_all(sym_repo.join(".sumex")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, sym_repo.join(".sumex/pipeline.ts")).unwrap();
        #[cfg(unix)]
        assert!(discover_targets_blocking(Some(&sym_repo), None).is_empty());

        // 2. Oversized worktree .sumex/pipeline.ts is rejected.
        let big_repo = tmp.path().join("big-repo");
        std::fs::create_dir_all(big_repo.join(".sumex")).unwrap();
        std::fs::write(
            big_repo.join(".sumex/pipeline.ts"),
            "a".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES + 1),
        )
        .unwrap();
        assert!(discover_targets_blocking(Some(&big_repo), None).is_empty());

        // 3. Git symlink (120000), oversized blob, and valid regular blob.
        let ok_oid = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_regular_pipeline_blob_oid(&format!("100644 blob {ok_oid}\t.sumex/pipeline.ts\n")),
            Some(ok_oid)
        );
        assert_eq!(
            parse_regular_pipeline_blob_oid(&format!("100755 blob {ok_oid}\t.sumex/pipeline.ts\n")),
            Some(ok_oid)
        );
        assert_eq!(
            parse_regular_pipeline_blob_oid(&format!("120000 blob {ok_oid}\t.sumex/pipeline.ts\n")),
            None
        );
        assert_eq!(
            parse_regular_pipeline_blob_oid(&format!("100644 tree {ok_oid}\t.sumex/pipeline.ts\n")),
            None
        );
        assert_eq!(
            parse_regular_pipeline_blob_oid(&format!(
                "100644 blob {ok_oid} extra\t.sumex/pipeline.ts\n"
            )),
            None
        );
        assert_eq!(
            parse_regular_pipeline_blob_oid("100644 blob nothex\t.sumex/pipeline.ts\n"),
            None
        );
        assert_eq!(
            read_bounded_utf8(&b"12345"[..], 5).as_deref(),
            Some("12345")
        );
        assert_eq!(read_bounded_utf8(&b"123456"[..], 5), None);
        assert_eq!(read_bounded_utf8(&b"\xff\xfe"[..], 5), None);
        assert_eq!(
            parse_regular_pipeline_blob_oid(&format!("100644 blob {ok_oid}\tother.ts\n")),
            None
        );
        assert_eq!(
            parse_regular_pipeline_blob_oid(&format!(
                "100644 blob {ok_oid}\t.sumex/pipeline.ts\n100644 blob {ok_oid}\t.sumex/pipeline.ts\n"
            )),
            None
        );

        let git_repo = tmp.path().join("git-repo");
        std::fs::create_dir_all(git_repo.join(".sumex")).unwrap();
        let run_git = |args: &[&str]| {
            let status = Command::new("git")
                .current_dir(&git_repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q", "-b", "main"]);
        run_git(&["config", "user.email", "test@sumex.local"]);
        run_git(&["config", "user.name", "Sumex Test"]);

        std::fs::write(git_repo.join(".sumex/pipeline.ts"), "export default {};\n").unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "regular"]);
        let regular_sha = git_rev_parse_head(&git_repo);
        assert_eq!(
            git_show_pipeline_at(&git_repo, &regular_sha).as_deref(),
            Some("export default {};\n")
        );

        #[cfg(unix)]
        {
            std::fs::remove_file(git_repo.join(".sumex/pipeline.ts")).unwrap();
            std::os::unix::fs::symlink("/etc/passwd", git_repo.join(".sumex/pipeline.ts")).unwrap();
            run_git(&["add", "."]);
            run_git(&["commit", "-q", "-m", "symlink"]);
            let sym_sha = git_rev_parse_head(&git_repo);
            assert_eq!(git_show_pipeline_at(&git_repo, &sym_sha), None);
        }

        let _ = std::fs::remove_file(git_repo.join(".sumex/pipeline.ts"));
        let exact_ok = "c".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES);
        std::fs::write(git_repo.join(".sumex/pipeline.ts"), &exact_ok).unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "exact-limit"]);
        let exact_sha = git_rev_parse_head(&git_repo);
        assert_eq!(
            git_show_pipeline_at(&git_repo, &exact_sha).as_deref(),
            Some(exact_ok.as_str())
        );

        let _ = std::fs::remove_file(git_repo.join(".sumex/pipeline.ts"));
        std::fs::write(
            git_repo.join(".sumex/pipeline.ts"),
            "b".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES + 1),
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "oversized"]);
        let big_sha = git_rev_parse_head(&git_repo);
        assert_eq!(git_show_pipeline_at(&git_repo, &big_sha), None);
    }

    #[tokio::test]
    async fn issue_304_scheduler_spawn_drains_in_flight_run_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "drain-sched",
  schedule: { interval_secs: 60 },
  steps: [step("slow", { cache_policy: "disabled", command: ["sleep", "0.35"] })]
});"#,
        )
        .unwrap();

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            Some(repo_dir.clone()),
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let scheduler = Arc::new(PipelineScheduler::new(engine, Some(repo_dir), None));
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let handle = scheduler
            .clone()
            .spawn_with_shutdown(1, Some(shut_rx))
            .unwrap();

        // Wait until the scheduled run is launched and in-flight.
        tokio::time::timeout(Duration::from_secs(5), async {
            while scheduler.in_flight.lock().await.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("scheduled run must start");
        assert_eq!(scheduler.telemetry.read().await.triggered_runs, 0);

        shut_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("scheduler must drain and exit cleanly")
            .unwrap();
        assert_eq!(
            scheduler.telemetry.read().await.triggered_runs,
            1,
            "spawn_with_shutdown must await wait_for_idle() so in-flight run completes"
        );
    }

    #[tokio::test]
    async fn issue_304_scheduler_mirror_slug_decode_shared_lock_and_state_persistence() {
        // 1. decode_mirror_repo_id validation
        assert_eq!(
            decode_mirror_repo_id("acme__api.git").as_deref(),
            Some("acme/api")
        );
        assert_eq!(
            decode_mirror_repo_id("org-1__repo.rs_2.git").as_deref(),
            Some("org-1/repo.rs_2")
        );
        assert_eq!(
            decode_mirror_repo_id("acme__my__repo.git").as_deref(),
            Some("acme/my__repo")
        );
        assert_eq!(decode_mirror_repo_id("acme__api"), None);
        assert_eq!(decode_mirror_repo_id("noslash.git"), None);
        assert_eq!(decode_mirror_repo_id("..__bad.git"), None);
        assert_eq!(decode_mirror_repo_id("acme__-bad.git"), None);

        // 2. Shared mirror_locks blocks discovery while GitHubPoller holds the repo mirror lock.
        let dir = tempfile::tempdir().unwrap();
        let mirrors_dir = dir.path().join("mirrors");
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join(".sumex")).unwrap();
        std::fs::write(
            src.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mirror-cron",
  schedule: { cron: "15 5 * * *" },
  steps: [step("ok", { cache_policy: "disabled", command: ["true"] })]
});"#,
        )
        .unwrap();
        let git = |cwd: &Path, args: &[&str]| {
            let o = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .output()
                .unwrap();
            assert!(o.status.success(), "git {args:?} failed");
        };
        git(&src, &["init", "-q"]);
        git(&src, &["config", "user.email", "s@example.com"]);
        git(&src, &["config", "user.name", "Sched"]);
        git(&src, &["add", "."]);
        git(&src, &["commit", "-q", "-m", "init"]);
        std::fs::create_dir_all(&mirrors_dir).unwrap();
        let mirror = mirrors_dir.join("acme__api.git");
        git(
            dir.path(),
            &[
                "clone",
                "--quiet",
                "--no-checkout",
                src.to_str().unwrap(),
                mirror.to_str().unwrap(),
            ],
        );

        let targets = discover_targets_blocking(None, Some(&mirrors_dir));
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].repo_id, "acme/api");

        let state_path = dir.path().join("scheduler_state.json");
        let mirror_locks: SharedMirrorLocks = Arc::new(std::sync::Mutex::new(HashMap::new()));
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
        let scheduler = Arc::new(
            PipelineScheduler::new(engine.clone(), None, Some(mirrors_dir.clone()))
                .with_mirror_locks(Arc::clone(&mirror_locks))
                .with_state_path(state_path.clone()),
        );
        let ts_0515 = 20_527 * 86_400 + 5 * 3600 + 15 * 60 + 5;
        let held_lock = get_or_create_mirror_lock(&mirror_locks, "acme/api");
        let guard = held_lock.lock_owned().await;
        let sched_c = Arc::clone(&scheduler);
        let tick_task = tokio::spawn(async move { sched_c.tick_at(ts_0515).await });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !tick_task.is_finished(),
            "scheduler tick must wait for shared mirror lock before reading mirror"
        );
        drop(guard);
        assert_eq!(tick_task.await.unwrap().unwrap(), 1);
        scheduler.wait_for_idle().await;
        assert_eq!(
            scheduler.telemetry.read().await.recent_runs[0].repo_id,
            "acme/api"
        );

        // 3. Restarting with persisted state must NOT re-fire already-completed cron minute.
        let restarted = PipelineScheduler::new(engine.clone(), None, Some(mirrors_dir.clone()))
            .with_state_path(state_path.clone());
        assert_eq!(restarted.tick_at(ts_0515).await.unwrap(), 0);

        // 4. Interval watermark persists across restart.
        let iv_root = dir.path().join("iv");
        std::fs::create_dir_all(iv_root.join(".sumex")).unwrap();
        std::fs::write(
            iv_root.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "iv-persist",
  schedule: { interval_secs: 3600 },
  steps: [step("ok", { cache_policy: "disabled", command: ["true"] })]
});"#,
        )
        .unwrap();
        let iv_state = dir.path().join("iv_state.json");
        let s_iv1 = PipelineScheduler::new(engine.clone(), Some(iv_root.clone()), None)
            .with_state_path(iv_state.clone());
        let now_secs = unix_now_ms() / 1000;
        assert_eq!(s_iv1.tick_at(now_secs).await.unwrap(), 1);
        s_iv1.wait_for_idle().await;
        let s_iv2 =
            PipelineScheduler::new(engine.clone(), Some(iv_root), None).with_state_path(iv_state);
        assert_eq!(s_iv2.tick_at(now_secs + 10).await.unwrap(), 0);

        // 5. Corrupt state JSON is quarantined and recovered cleanly.
        let corrupt_path = dir.path().join("corrupt_sched.json");
        std::fs::write(&corrupt_path, b"{not json").unwrap();
        let _s_corrupt =
            PipelineScheduler::new(engine, None, None).with_state_path(corrupt_path.clone());
        assert!(!corrupt_path.exists());

        // 6. Bare relative filenames have no parent dir to create/sync.
        assert_eq!(resolve_state_parent(Path::new("state.json")), None);
        assert_eq!(
            resolve_state_parent(Path::new("/tmp/x/state.json")),
            Some(Path::new("/tmp/x"))
        );
    }

    #[tokio::test]
    async fn issue_333_multi_cadence_scheduler_isolation_persistence_and_concurrency() {
        // Pure helper checks.
        assert_eq!(schedule_state_key("/repo/a", "default"), "/repo/a");
        assert_eq!(
            schedule_state_key("/repo/a", "cron:0 3 * * *"),
            "/repo/a::cron:0 3 * * *"
        );
        let active_states = HashSet::from(["/repo/a::cron:0 3 * * *".to_string()]);
        let unparsed = HashSet::from(["/repo/unparsed".to_string()]);
        let inflight = HashSet::from(["/repo/b::interval:60".to_string()]);
        assert!(!is_schedule_key_active(
            "/repo/a",
            &active_states,
            &unparsed,
            &inflight
        ));
        assert!(is_schedule_key_active(
            "/repo/a::cron:0 3 * * *",
            &active_states,
            &unparsed,
            &inflight
        ));
        assert!(!is_schedule_key_active(
            "/repo/a::cron:0 9 * * *",
            &active_states,
            &unparsed,
            &inflight
        ));
        assert!(is_schedule_key_active(
            "/repo/unparsed::cron:0 3 * * *",
            &active_states,
            &unparsed,
            &inflight
        ));
        assert!(is_schedule_key_active(
            "/repo/b::interval:60",
            &active_states,
            &unparsed,
            &inflight
        ));
        assert!(!is_schedule_key_active(
            "/repo/deleted::cron:0 3 * * *",
            &active_states,
            &unparsed,
            &inflight
        ));

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo = repos_root.join("multi");
        std::fs::create_dir_all(repo.join(".sumex")).unwrap();
        std::fs::write(
            repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "multi-cadence",
  schedule: { cron: "35 14 * * 0" },
  concurrency_limits: { sweep: 1 },
  steps: [
    step("prep", { cache_policy: "disabled", command: ["echo", "prep"] }),
    step("nightly-sweep", {
      stage: "scheduled",
      schedule: { cron: "0 3 * * *" },
      concurrency_group: "sweep",
      cache_policy: "disabled",
      depends_on: ["prep"],
      command: ["echo", "nightly-ran"],
    }),
    step("weekly-sweep", {
      stage: "scheduled",
      concurrency_group: "sweep",
      cache_policy: "disabled",
      depends_on: ["prep"],
      command: ["echo", "weekly-ran"],
    }),
    step("iv-smoke", {
      stage: "scheduled",
      schedule: { interval_secs: 600 },
      concurrency_group: "sweep",
      cache_policy: "disabled",
      command: ["echo", "iv-ran"],
    }),
  ],
});"#,
        )
        .unwrap();

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            Some(repos_root.clone()),
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let state_path = dir.path().join("sched_state.json");
        let sched = PipelineScheduler::new(engine.clone(), Some(repos_root.clone()), None)
            .with_state_path(state_path.clone());

        // 2026-03-16 03:00:10 UTC (Monday): triggers nightly (0 3 * * *) AND initial interval (600s),
        // NOT weekly (35 14 * * 0).
        let ts_mon_0300 = 20_528 * 86_400 + 3 * 3600 + 10;
        assert_eq!(sched.tick_at(ts_mon_0300).await.unwrap(), 2);
        sched.wait_for_idle().await;
        let runs = sched.telemetry.read().await.recent_runs.clone();
        assert_eq!(runs.len(), 2);
        assert_eq!(sched.telemetry.read().await.triggered_runs, 2);
        assert!(runs.iter().all(|r| r.state == "PASSED"));
        assert!(
            runs.iter()
                .all(|r| r.triggered_at_unix_ms == ts_mon_0300 * 1000)
        );
        assert_eq!(
            compute_interval_completed_secs(1_060, 1_000, 1_065, 5),
            1_065
        );
        assert_eq!(
            compute_interval_completed_secs(1_000, 1_060, 1_065, 5),
            1_065
        );
        assert_eq!(
            compute_interval_completed_secs(1_061, 1_000, 1_065, 5),
            1_066
        );

        // push_recent_run retains exactly MAX_RECENT_RUNS newest entries.
        let mut ring = Vec::new();
        for i in 0..MAX_RECENT_RUNS {
            push_recent_run(
                &mut ring,
                ScheduledRunRecord {
                    repo_id: "r".into(),
                    pipeline_name: "p".into(),
                    run_id: format!("r-{i}"),
                    state: "PASSED".into(),
                    triggered_at_unix_ms: i as u64,
                    latency_ms: 0,
                },
            );
        }
        assert_eq!(ring.len(), MAX_RECENT_RUNS);
        assert_eq!(ring[0].run_id, "r-0");
        push_recent_run(
            &mut ring,
            ScheduledRunRecord {
                repo_id: "r".into(),
                pipeline_name: "p".into(),
                run_id: format!("r-{MAX_RECENT_RUNS}"),
                state: "PASSED".into(),
                triggered_at_unix_ms: MAX_RECENT_RUNS as u64,
                latency_ms: 0,
            },
        );
        assert_eq!(ring.len(), MAX_RECENT_RUNS);
        assert_eq!(ring[0].run_id, "r-1");
        assert_eq!(
            ring[MAX_RECENT_RUNS - 1].run_id,
            format!("r-{MAX_RECENT_RUNS}")
        );

        let mut executed_steps: Vec<Vec<String>> = Vec::new();
        for r in &runs {
            let stored = cas.get_run(&r.run_id).await.unwrap().unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&stored.steps_json).unwrap();
            let mut ids: Vec<String> = parsed
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["step_id"].as_str().unwrap().to_string())
                .collect();
            ids.sort();
            executed_steps.push(ids);
        }
        executed_steps.sort();
        assert_eq!(
            executed_steps,
            vec![vec!["iv-smoke"], vec!["nightly-sweep", "prep"]]
        );

        // Restarting scheduler must NOT re-fire nightly or interval at +10s, and MUST retain custom keys.
        let restarted = PipelineScheduler::new(engine.clone(), Some(repos_root.clone()), None)
            .with_state_path(state_path.clone());
        assert_eq!(restarted.tick_at(ts_mon_0300 + 10).await.unwrap(), 0);
        let cron_keys: Vec<String> = restarted
            .last_cron_minute
            .lock()
            .await
            .keys()
            .cloned()
            .collect();
        assert!(cron_keys.iter().any(|k| k.ends_with("::cron:0 3 * * *")));

        // 2026-03-15 14:35:10 UTC (Sunday) on a fresh scheduler: fires ONLY weekly + prep (plus initial interval).
        let fresh_sched = PipelineScheduler::new(engine, Some(repos_root), None);
        let ts_sun_1435 = 20_527 * 86_400 + 14 * 3600 + 35 * 60 + 10;
        assert_eq!(fresh_sched.tick_at(ts_sun_1435).await.unwrap(), 2);
        fresh_sched.wait_for_idle().await;
        let sun_runs = fresh_sched.telemetry.read().await.recent_runs.clone();
        assert_eq!(sun_runs.len(), 2);
        let mut sun_steps: Vec<Vec<String>> = Vec::new();
        for r in &sun_runs {
            assert_eq!(r.state, "PASSED");
            let stored = cas.get_run(&r.run_id).await.unwrap().unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&stored.steps_json).unwrap();
            let mut ids: Vec<String> = parsed
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["step_id"].as_str().unwrap().to_string())
                .collect();
            ids.sort();
            sun_steps.push(ids);
        }
        sun_steps.sort();
        assert_eq!(
            sun_steps,
            vec![vec!["iv-smoke"], vec!["prep", "weekly-sweep"]]
        );
    }

    #[tokio::test]
    async fn issue_362_scheduler_idle_persist_rollback_group_prune_and_materialize_lock() {
        // 1. Pure helper checks.
        assert!(should_persist_tick_watermark(0, false, None, 1_000));
        assert!(!should_persist_tick_watermark(0, false, Some(1_000), 1_059));
        assert!(should_persist_tick_watermark(0, false, Some(1_000), 1_060));
        assert!(should_persist_tick_watermark(1, false, Some(1_000), 1_005));
        assert!(should_persist_tick_watermark(0, true, Some(1_000), 1_005));
        assert!(is_transient_scheduler_abort(&anyhow::Error::new(
            crate::engine::ServerOverloadedError
        )));
        assert!(is_transient_scheduler_abort(&anyhow::Error::new(
            crate::engine::RunCancelledError {
                reason: "shut".into()
            }
        )));
        assert!(!is_transient_scheduler_abort(&anyhow::anyhow!("boom")));

        let probe_lock = Arc::new(tokio::sync::Mutex::new(()));
        assert!(
            build_scheduled_exec_options(PathBuf::from("/tmp/r"), Some(probe_lock))
                .materialize_lock
                .is_some()
        );
        assert!(
            build_scheduled_exec_options(PathBuf::from("/tmp/r"), None)
                .materialize_lock
                .is_none()
        );

        // 2. Idle tick persistence (throttled < 60s, persisted at >= 60s) + restart catches missed cron.
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo = repos_root.join("svc");
        std::fs::create_dir_all(repo.join(".sumex")).unwrap();
        std::fs::write(
            repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "idle-persist",
  steps: [
    step("nightly", {
      stage: "scheduled",
      schedule: { cron: "0 3 * * *" },
      cache_policy: "disabled",
      command: ["true"],
    }),
  ],
});"#,
        )
        .unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                Some(repos_root.clone()),
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_max_concurrent_runs(1),
        );
        let state_path = dir.path().join("sched_state.json");
        let sched = PipelineScheduler::new(engine.clone(), Some(repos_root.clone()), None)
            .with_state_path(state_path.clone());
        let ts_0258 = 20_528 * 86_400 + 2 * 3600 + 58 * 60;
        assert_eq!(sched.tick_at(ts_0258).await.unwrap(), 0);
        let saved_1: SchedulerPersistedState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(saved_1.last_tick_unix_secs, Some(ts_0258));

        // Throttled idle tick at +59s does not overwrite persisted file watermark.
        assert_eq!(sched.tick_at(ts_0258 + 59).await.unwrap(), 0);
        let saved_2: SchedulerPersistedState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(saved_2.last_tick_unix_secs, Some(ts_0258));

        // Idle tick at +60s persists updated watermark.
        assert_eq!(sched.tick_at(ts_0258 + 60).await.unwrap(), 0);
        let saved_3: SchedulerPersistedState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(saved_3.last_tick_unix_secs, Some(ts_0258 + 60));

        // Restart at 03:05 catches missed 03:00 cron window using persisted idle watermark.
        let restarted = PipelineScheduler::new(engine.clone(), Some(repos_root.clone()), None)
            .with_state_path(state_path.clone());
        let ts_0305 = 20_528 * 86_400 + 3 * 3600 + 5 * 60;
        let permit = engine.try_acquire_run_permit_for_test().unwrap();
        assert_eq!(restarted.tick_at(ts_0305).await.unwrap(), 1);
        restarted.wait_for_idle().await;
        // Overload must roll back cron watermark so re-ticking after release executes it.
        assert!(
            restarted.last_cron_minute.lock().await.is_empty(),
            "overloaded cron run must roll back last_cron_minute"
        );
        drop(permit);
        assert_eq!(restarted.tick_at(ts_0305).await.unwrap(), 1);
        restarted.wait_for_idle().await;
        assert_eq!(restarted.telemetry.read().await.triggered_runs, 1);

        // 3. Retired group_id keys are pruned independently when pipeline cadence changes
        //    and immediately persist the updated watermark even within the 60s idle throttle.
        let key_base = canonical_target_key(&repo).1;
        restarted
            .last_cron_minute
            .lock()
            .await
            .insert(schedule_state_key(&key_base, "cron:0 9 * * *"), 100);
        assert_eq!(restarted.tick_at(ts_0305 + 10).await.unwrap(), 0);
        assert!(
            !restarted
                .last_cron_minute
                .lock()
                .await
                .contains_key(&schedule_state_key(&key_base, "cron:0 9 * * *"))
        );
        let saved_prune_cron: SchedulerPersistedState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(saved_prune_cron.last_tick_unix_secs, Some(ts_0305 + 10));

        restarted
            .last_interval_secs
            .lock()
            .await
            .insert(schedule_state_key(&key_base, "interval:600"), 100);
        assert_eq!(restarted.tick_at(ts_0305 + 20).await.unwrap(), 0);
        assert!(
            !restarted
                .last_interval_secs
                .lock()
                .await
                .contains_key(&schedule_state_key(&key_base, "interval:600"))
        );
        let saved_prune_iv: SchedulerPersistedState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(saved_prune_iv.last_tick_unix_secs, Some(ts_0305 + 20));

        // 4. Overload does not advance last_interval_secs.
        let iv_root = dir.path().join("iv_repos");
        let iv_repo = iv_root.join("iv");
        std::fs::create_dir_all(iv_repo.join(".sumex")).unwrap();
        std::fs::write(
            iv_repo.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "iv-overload",
  schedule: { interval_secs: 3600 },
  steps: [step("ok", { cache_policy: "disabled", command: ["true"] })]
});"#,
        )
        .unwrap();
        let iv_sched = PipelineScheduler::new(engine.clone(), Some(iv_root), None);
        let permit2 = engine.try_acquire_run_permit_for_test().unwrap();
        assert_eq!(iv_sched.tick_at(ts_0305).await.unwrap(), 1);
        iv_sched.wait_for_idle().await;
        assert!(
            iv_sched.last_interval_secs.lock().await.is_empty(),
            "overloaded interval run must not advance last_interval_secs"
        );
        drop(permit2);
        assert_eq!(iv_sched.tick_at(ts_0305 + 1).await.unwrap(), 1);
        iv_sched.wait_for_idle().await;
        assert_eq!(iv_sched.telemetry.read().await.triggered_runs, 1);

        // 5. Mirror lock held during materialization, released before slow step completes.
        let src = dir.path().join("src_lock");
        let mirrors_dir = dir.path().join("mirrors_lock");
        std::fs::create_dir_all(src.join(".sumex")).unwrap();
        std::fs::write(
            src.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mirror-lock",
  schedule: { interval_secs: 60 },
  steps: [step("slow", { cache_policy: "disabled", command: ["sleep", "0.4"] })]
});"#,
        )
        .unwrap();
        let run_git = |cwd: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(cwd)
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success());
        };
        run_git(&src, &["init", "-b", "main"]);
        run_git(&src, &["config", "user.email", "t@sumex.local"]);
        run_git(&src, &["config", "user.name", "Sumex"]);
        run_git(&src, &["add", "."]);
        run_git(&src, &["commit", "-m", "init"]);
        std::fs::create_dir_all(&mirrors_dir).unwrap();
        let bare = mirrors_dir.join("acme__lock.git");
        let out = Command::new("git")
            .args([
                "clone",
                "--bare",
                &src.to_string_lossy(),
                &bare.to_string_lossy(),
            ])
            .output()
            .expect("git clone --bare");
        assert!(out.status.success());

        let mirror_locks: SharedMirrorLocks = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let lock_sched = PipelineScheduler::new(engine, None, Some(mirrors_dir))
            .with_mirror_locks(mirror_locks.clone());
        assert_eq!(lock_sched.tick_at(ts_0305).await.unwrap(), 1);
        // Mirror lock must become acquirable well before the 400ms sleep step completes.
        let lock_arc = get_or_create_mirror_lock(&mirror_locks, "acme/lock");
        let acquired = tokio::time::timeout(Duration::from_millis(250), lock_arc.lock())
            .await
            .expect("materialize_lock must be released before slow step execution finishes");
        assert_eq!(
            lock_sched.telemetry.read().await.triggered_runs,
            0,
            "lock must be released while slow step is still running"
        );
        drop(acquired);
        lock_sched.wait_for_idle().await;
        assert_eq!(lock_sched.telemetry.read().await.triggered_runs, 1);
    }
}
